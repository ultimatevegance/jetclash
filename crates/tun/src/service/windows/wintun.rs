//! Unexpected process exit closes Wintun's software-device handle, but
//! skips its class-installer call. Only retire the exact unplugged instance
//! seen at Commit. Never open Wintun, enumerate removal candidates, remove
//! a driver package or change IP configuration here.
use super::{
    INVALID, Policy, assets, network,
    ownership::{Device, remove_unplugged},
    settle, wide,
};
use anyhow::{Context, Result, ensure};
use std::{path::Path, ptr::null_mut, time::Duration};
use windows_sys::Win32::{
    Devices::{DeviceAndDriverInstallation::*, Properties::*},
    Foundation::DEVPROPKEY,
};

const RECORD: &str = "wintun.json";

struct Node(u32);

impl Node {
    fn property(&self, key: DEVPROPKEY, expected: DEVPROPTYPE) -> Result<Vec<u8>> {
        let mut bytes = vec![0; 1024];
        let mut len = bytes.len() as u32;
        let mut kind = 0;
        // SAFETY: the local Config Manager node is borrowed for this call.
        // Only successful, typed and bounded property reads are accepted.
        let result = unsafe {
            CM_Get_DevNode_PropertyW(self.0, &key, &mut kind, bytes.as_mut_ptr(), &mut len, 0)
        };
        ensure!(
            result == CR_SUCCESS && kind == expected && (1..=bytes.len()).contains(&(len as usize)),
            INVALID
        );
        bytes.truncate(len as usize);
        Ok(bytes)
    }

    fn text(&self, key: DEVPROPKEY, list: bool) -> Result<String> {
        let kind = if list {
            DEVPROP_TYPE_STRING_LIST
        } else {
            DEVPROP_TYPE_STRING
        };
        let bytes = self.property(key, kind)?;
        let (pairs, tail) = bytes.as_chunks::<2>();
        ensure!(tail.is_empty(), INVALID);
        let mut words = pairs
            .iter()
            .copied()
            .map(u16::from_le_bytes)
            .collect::<Vec<_>>();
        // The pinned device has one hardware ID, followed by the extra
        // MULTI_SZ terminator. Reject additional matches or malformed text.
        ensure!(!list || words.pop() == Some(0), INVALID);
        ensure!(
            words.pop() == Some(0) && !words.is_empty() && !words.contains(&0),
            INVALID
        );
        Ok(String::from_utf16(&words)?)
    }

    fn date(&self, key: DEVPROPKEY) -> Result<u64> {
        let bytes = self.property(key, DEVPROP_TYPE_FILETIME)?;
        Ok(u64::from_le_bytes(bytes.try_into().ok().context(INVALID)?))
    }

    fn device(&self, policy: &Policy, id: network::Interface, present: bool) -> Result<Device> {
        let flag = if present { DEVPROP_TRUE } else { DEVPROP_FALSE };
        ensure!(
            self.property(DEVPKEY_Device_IsPresent, DEVPROP_TYPE_BOOLEAN)? == [flag]
                && self.text(network::WINTUN_NAME, false)? == policy.adapter.device
                && self
                    .text(DEVPKEY_Device_Service, false)?
                    .eq_ignore_ascii_case("wintun")
                && self
                    .text(DEVPKEY_Device_HardwareIds, true)?
                    .eq_ignore_ascii_case("wintun"),
            INVALID
        );
        let device = Device {
            instance: network::instance(policy)?,
            luid: id.luid,
            index: id.index,
            driver: self.text(DEVPKEY_Device_Driver, false)?,
            first: self.date(DEVPKEY_Device_FirstInstallDate)?,
            installed: self.date(DEVPKEY_Device_InstallDate)?,
            arrived: self.date(DEVPKEY_Device_LastArrivalDate)?,
        };
        ensure!(
            network::device_node(policy, !present)? == Some(self.0),
            INVALID
        );
        Ok(device)
    }
}

pub(super) fn capture(policy: &Policy, luid: u64) -> Result<Device> {
    let id = network::live_device(policy)?;
    ensure!(id.luid == luid, INVALID);
    let node = Node(network::device_node(policy, false)?.context(INVALID)?);
    let device = node.device(policy, id, true)?;
    ensure!(network::live_device(policy)? == id, INVALID);
    Ok(device)
}

pub(super) fn record(dir: &Path, policy: &Policy, device: Device) -> Result<()> {
    assets::publish(
        &dir.join(RECORD),
        &device.record(dir, &policy.adapter.device)?,
    )
}

struct Set(HDEVINFO);
impl Drop for Set {
    fn drop(&mut self) {
        // SAFETY: the set is owned by this object and cannot be reused.
        unsafe {
            SetupDiDestroyDeviceInfoList(self.0);
        }
    }
}

fn prepare(policy: &Policy, node: &Node) -> Result<((Set, SP_DEVINFO_DATA), u32)> {
    // SAFETY: restrict this empty set to local network devices.
    let raw = unsafe { SetupDiCreateDeviceInfoList(&GUID_DEVCLASS_NET, null_mut()) };
    ensure!(raw != -1, INVALID);
    let set = Set(raw);
    let mut info = SP_DEVINFO_DATA {
        cbSize: size_of::<SP_DEVINFO_DATA>() as u32,
        ..Default::default()
    };
    let instance = wide(network::instance(policy)?);
    let mut options = SP_DEVINSTALL_PARAMS_W {
        cbSize: size_of::<SP_DEVINSTALL_PARAMS_W>() as u32,
        ..Default::default()
    };
    let params = SP_REMOVEDEVICE_PARAMS {
        ClassInstallHeader: SP_CLASSINSTALL_HEADER {
            cbSize: size_of::<SP_CLASSINSTALL_HEADER>() as u32,
            InstallFunction: DIF_REMOVE,
        },
        Scope: DI_REMOVEDEVICE_GLOBAL,
        HwProfile: 0,
    };
    // SAFETY: instance is an exact terminated SWD ID. No cancellation of a
    // pending removal. All buffers use the native SDK sizes and live set.
    unsafe {
        ensure!(
            SetupDiOpenDeviceInfoW(set.0, instance.as_ptr(), null_mut(), 0, &mut info) != 0
                && info.DevInst == node.0
                && SetupDiGetDeviceInstallParamsW(set.0, &info, &mut options) != 0,
            INVALID
        );
        options.Flags |= DI_QUIETINSTALL;
        ensure!(
            SetupDiSetDeviceInstallParamsW(set.0, &info, &options) != 0
                && SetupDiSetClassInstallParamsW(
                    set.0,
                    &info,
                    &params.ClassInstallHeader,
                    size_of_val(&params) as u32
                ) != 0,
            INVALID
        );
    }
    Ok(((set, info), options.Flags))
}

fn uninstall((set, info): (Set, SP_DEVINFO_DATA)) -> Result<u32> {
    let mut options = SP_DEVINSTALL_PARAMS_W {
        cbSize: size_of::<SP_DEVINSTALL_PARAMS_W>() as u32,
        ..Default::default()
    };
    // SAFETY: target only the rechecked device element. The caller has
    // verified process exit and holds the exclusive workspace lock.
    unsafe {
        ensure!(
            SetupDiCallClassInstaller(DIF_REMOVE, set.0, &info) != 0
                && SetupDiGetDeviceInstallParamsW(set.0, &info, &mut options) != 0,
            INVALID
        );
    }
    Ok(options.Flags)
}

pub(super) fn reconcile(dir: &Path, policy: &Policy) -> Result<()> {
    if network::device_node(policy, true)?.is_none() {
        return Ok(());
    }
    // Unplug is asynchronous. A missing Commit record conveys no removal
    // authority. The caller still requires full OS absence in all cases.
    let Some(saved) = assets::journal(&dir.join(RECORD))? else {
        return Ok(());
    };
    ensure!(
        settle(Duration::from_secs(2), || {
            matches!(network::device_node(policy, true), Ok(None))
                || network::unplugged(policy).is_ok()
        }),
        INVALID
    );
    if let Some(node) = network::device_node(policy, true)? {
        let node = Node(node);
        remove_unplugged(
            || {
                let id = network::unplugged(policy)?;
                let device = node.device(policy, id, false)?;
                device.verify(
                    dir,
                    &policy.adapter.device,
                    &saved,
                    node.date(DEVPKEY_Device_LastRemovalDate)?,
                )?;
                ensure!(network::device_node(policy, false)?.is_none(), INVALID);
                Ok(())
            },
            || prepare(policy, &node),
            uninstall,
        )?;
    }
    Ok(())
}
