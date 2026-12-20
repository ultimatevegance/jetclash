//! Read-only SetupAPI inventory. Do not load Wintun to probe for conflicts:
//! even opening or closing an adapter can queue driver cleanup.
use super::INVALID;
use anyhow::{Result, bail, ensure};
use std::ptr::{null, null_mut};
use windows_sys::{
    Win32::{
        Devices::{
            DeviceAndDriverInstallation::{
                DIGCF_PRESENT, GUID_DEVCLASS_NET, HDEVINFO, MAX_DEVICE_ID_LEN, SP_DEVINFO_DATA,
                SetupDiDestroyDeviceInfoList, SetupDiEnumDeviceInfo, SetupDiGetClassDevsW,
                SetupDiGetDeviceInstanceIdW, SetupDiGetDevicePropertyW,
            },
            Properties::{DEVPROP_TYPE_STRING, DEVPROPID_FIRST_USABLE},
        },
        Foundation::{DEVPROPKEY, ERROR_NO_MORE_ITEMS, GetLastError},
    },
    core::GUID,
};

// The property queried by WintunOpenAdapter in the pinned Wintun 0.14.1 API.
pub(super) const NAME: DEVPROPKEY = DEVPROPKEY {
    fmtid: GUID::from_u128(0x3361c968_2f2e_4660_b47e_699cdc4c32b9),
    pid: DEVPROPID_FIRST_USABLE + 1,
};

struct Devices(HDEVINFO);
impl Drop for Devices {
    fn drop(&mut self) {
        // SAFETY: the set was created by SetupDiGetClassDevsW and is unique.
        unsafe {
            SetupDiDestroyDeviceInfoList(self.0);
        }
    }
}

fn text(buffer: &[u16], len: u32) -> Result<String> {
    let len = len as usize;
    ensure!(
        (2..=buffer.len()).contains(&len)
            && buffer[len - 1] == 0
            && !buffer[..len - 1].contains(&0),
        INVALID
    );
    Ok(String::from_utf16(&buffer[..len - 1])?)
}

pub(super) fn devices() -> Result<Vec<(String, String)>> {
    // Include disabled devices and those still initializing. Do not include
    // phantom devices: WintunOpenAdapter only considers present instances.
    // SAFETY: a local network device set with no window or remote host.
    let set =
        unsafe { SetupDiGetClassDevsW(&GUID_DEVCLASS_NET, null(), null_mut(), DIGCF_PRESENT) };
    ensure!(set != -1, INVALID);
    let set = Devices(set);
    let mut found = Vec::new();
    for index in 0..16384 {
        let mut info = SP_DEVINFO_DATA {
            cbSize: size_of::<SP_DEVINFO_DATA>() as u32,
            ..Default::default()
        };
        // SAFETY: info and both UTF-16 buffers remain writable for the
        // duration of each call. The ID size is in WCHARs, the property in bytes.
        unsafe {
            if SetupDiEnumDeviceInfo(set.0, index, &mut info) == 0 {
                ensure!(GetLastError() == ERROR_NO_MORE_ITEMS, INVALID);
                return Ok(found);
            }
            let mut id = [0; MAX_DEVICE_ID_LEN as usize];
            let mut len = 0;
            ensure!(
                SetupDiGetDeviceInstanceIdW(
                    set.0,
                    &info,
                    id.as_mut_ptr(),
                    MAX_DEVICE_ID_LEN,
                    &mut len
                ) != 0,
                INVALID
            );
            let instance = text(&id, len)?;
            if !instance
                .get(..r"SWD\Wintun\".len())
                .is_some_and(|s| s.eq_ignore_ascii_case(r"SWD\Wintun\"))
            {
                continue;
            }
            let mut property = [0u16; 256];
            let mut kind = 0;
            ensure!(
                SetupDiGetDevicePropertyW(
                    set.0,
                    &info,
                    &NAME,
                    &mut kind,
                    property.as_mut_ptr().cast(),
                    size_of_val(&property) as u32,
                    &mut len,
                    0
                ) != 0
                    && kind == DEVPROP_TYPE_STRING
                    && len.is_multiple_of(2),
                INVALID
            );
            found.push((instance, text(&property, len / 2)?));
        }
    }
    bail!(INVALID)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_device_strings_fail_closed() -> Result<()> {
        let sample = [65, 66, 0, 0];
        assert_eq!(text(&sample, 3)?, "AB");
        for size in [0, 1, 2, 4, 5, u32::MAX] {
            assert!(text(&sample, size).is_err());
        }
        assert!(text(&[0xd800, 0], 2).is_err());
        Ok(())
    }

    #[test]
    fn setupapi_can_inventory_present_adapters_without_loading_the_driver() -> Result<()> {
        // Exercise the SDK's length conventions on real data. Never print
        // instance IDs or names: unrelated adapters belong to other apps.
        let _ = devices()?;
        Ok(())
    }
}
