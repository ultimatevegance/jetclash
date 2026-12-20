//! Read-only IP Helper observations shared by the desktop and the service.
//! Never configure, flush or delete a pre-existing adapter.
pub use super::snapshot::Interface;
use super::{
    INVALID,
    snapshot::{self, Adapters},
};
use crate::hosted::Policy;
use anyhow::{Result, bail, ensure};
use ipnet::IpNet;
pub use pnp::NAME as WINTUN_NAME;
use std::{
    collections::BTreeSet,
    ptr::{null, null_mut},
};
use windows_sys::Win32::{
    Foundation::ERROR_BUFFER_OVERFLOW,
    NetworkManagement::{IpHelper::*, Ndis::NET_LUID_LH},
    Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_INET},
    Security::Cryptography::{BCRYPT_MD5_ALG_HANDLE, BCryptHash},
};

mod pnp;

fn guid(name: &str) -> Result<[u8; 16]> {
    // Interoperability only: sing-tun derives the requested Windows GUID
    // from these 16 bytes. This is never a signature or a trust decision.
    let input = format!("wintun{name}");
    let mut out = [0; 16];
    // SAFETY: use the system pseudo-handle and initialized byte slices.
    ensure!(
        unsafe {
            BCryptHash(
                BCRYPT_MD5_ALG_HANDLE,
                null(),
                0,
                input.as_ptr(),
                input.len().try_into()?,
                out.as_mut_ptr(),
                16,
            )
        } == 0,
        INVALID
    );
    Ok(out)
}

struct Mib(*const std::ffi::c_void);
impl Drop for Mib {
    fn drop(&mut self) {
        // SAFETY: the IP Helper table was successfully allocated by the OS.
        unsafe {
            FreeMibTable(self.0);
        }
    }
}

// The SDK models the variable-length trailing table as a one-element
// array. Borrow the complete allocation only until FreeMibTable is called.
macro_rules! rows {
    ($get:ident,$arg:expr,$rows:ident:$ty:ty,$body:expr) => {{
        let mut ptr = null_mut();
        // SAFETY: the table pointer receives an OS allocation on success.
        ensure!(
            unsafe { $get($arg, &mut ptr) } == 0 && !ptr.is_null(),
            INVALID
        );
        let _guard = Mib(ptr.cast());
        // SAFETY: the count and trailing array belong to the same OS snapshot.
        let $rows = unsafe {
            let count = (*ptr).NumEntries as usize;
            ensure!(count <= 1_048_576, INVALID);
            std::slice::from_raw_parts((&raw const (*ptr).Table).cast::<$ty>(), count)
        };
        $body
    }};
}

fn interface(name: &str, active: bool) -> Result<Option<Interface>> {
    let wanted = guid(name)?;
    if !active {
        rows!(GetIfTable2Ex,MibIfTableNormal,rows:MIB_IF_ROW2,
            snapshot::interface(rows,name,wanted,false))?;
    }
    rows!(GetIfTable2Ex,MibIfTableRaw,rows:MIB_IF_ROW2,
        snapshot::interface(rows,name,wanted,active))
}

pub fn instance(policy: &Policy) -> Result<String> {
    let id = uuid::Uuid::from_bytes_le(guid(&policy.adapter.device)?);
    Ok(format!(r"SWD\Wintun\{}", id.braced()))
}

/// An unplugged instance can retain properties and a persistent NDIS
/// registration. Do not reuse its GUID, even if DIGCF_PRESENT omits it.
pub fn device_node(policy: &Policy, include_unplugged: bool) -> Result<Option<u32>> {
    use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
        CM_LOCATE_DEVNODE_NORMAL, CM_LOCATE_DEVNODE_PHANTOM, CM_Locate_DevNodeW,
        CR_NO_SUCH_DEVNODE, CR_SUCCESS,
    };
    let flags = if include_unplugged {
        CM_LOCATE_DEVNODE_PHANTOM
    } else {
        CM_LOCATE_DEVNODE_NORMAL
    };
    let id = super::wide(instance(policy)?);
    let mut node = 0;
    // SAFETY: the ID is always a nonempty, local, terminated Wintun
    // instance. Neither flag cancels pending removal.
    match unsafe { CM_Locate_DevNodeW(&mut node, id.as_ptr(), flags) } {
        CR_SUCCESS if node != 0 => Ok(Some(node)),
        CR_NO_SUCH_DEVNODE => Ok(None),
        _ => bail!(INVALID),
    }
}

/// Only used at activation and cleanup boundaries. The heartbeat checks
/// the pinned LUID and live IP tables without enumerating plug-and-play.
pub fn check_device(policy: &Policy, active: bool) -> Result<()> {
    let name = &policy.adapter.device;
    snapshot::wintun_identity(&pnp::devices()?, name, guid(name)?, active)?;
    ensure!(device_node(policy, !active)?.is_some() == active, INVALID);
    Ok(())
}

pub fn live_device(policy: &Policy) -> Result<Interface> {
    check_device(policy, true)?;
    interface(&policy.adapter.device, true)?.ok_or_else(|| anyhow::anyhow!(INVALID))
}

/// Independent, read-only precondition for retiring a disconnected
/// instance. There must be no IP binding or dependency left on either
/// identifier, including routes outside the synthetic address ranges.
pub fn unplugged(policy: &Policy) -> Result<Interface> {
    let name = &policy.adapter.device;
    let wanted = guid(name)?;
    snapshot::wintun_identity(&pnp::devices()?, name, wanted, false)?;
    ensure!(device_node(policy, false)?.is_none(), INVALID);
    let id = rows!(GetIfTable2Ex,MibIfTableRaw,rows:MIB_IF_ROW2,
        snapshot::unplugged(rows,name,wanted))?;
    rows!(GetIpInterfaceTable,AF_UNSPEC,rows:MIB_IPINTERFACE_ROW,
        ensure!(rows.iter().all(|r| id.distinct(r.InterfaceLuid,r.InterfaceIndex)), INVALID));
    rows!(GetUnicastIpAddressTable,AF_UNSPEC,rows:MIB_UNICASTIPADDRESS_ROW,{
        ensure!(rows.iter().all(|r| id.distinct(r.InterfaceLuid,r.InterfaceIndex)), INVALID);
        snapshot::addresses(rows,None,policy.ipv6)
    })?;
    rows!(GetIpForwardTable2,AF_UNSPEC,rows:MIB_IPFORWARD_ROW2,{
        ensure!(rows.iter().all(|r| id.distinct(r.InterfaceLuid,r.InterfaceIndex)), INVALID);
        snapshot::routes(rows,None,&BTreeSet::new())
    })?;
    snapshot::dns_on(&adapters()?, policy, None, best_route)?;
    let normal = rows!(GetIfTable2Ex,MibIfTableNormal,rows:MIB_IF_ROW2,
        snapshot::unplugged(rows,name,wanted))?;
    ensure!(
        normal == id && device_node(policy, false)?.is_none(),
        INVALID
    );
    Ok(id)
}

fn options(id: Interface, policy: &Policy) -> Result<()> {
    for family in [AF_INET, AF_INET6] {
        if family == AF_INET6 && !policy.ipv6 {
            continue;
        }
        let mut row = MIB_IPINTERFACE_ROW {
            Family: family,
            InterfaceLuid: NET_LUID_LH { Value: id.luid },
            ..Default::default()
        };
        // SAFETY: the row identifies the exact LUID and family to query.
        ensure!(unsafe { GetIpInterfaceEntry(&mut row) } == 0, INVALID);
        snapshot::options(&row, family, id, policy)?;
    }
    Ok(())
}

fn adapters() -> Result<Adapters> {
    let flags = GAA_FLAG_INCLUDE_ALL_INTERFACES
        | GAA_FLAG_SKIP_ANYCAST
        | GAA_FLAG_SKIP_MULTICAST
        | GAA_FLAG_SKIP_UNICAST
        | GAA_FLAG_SKIP_FRIENDLY_NAME;
    let mut size = 15 * 1024u32;
    for _ in 0..4 {
        ensure!((1..=16 << 20).contains(&size), INVALID);
        let mut words = vec![0u64; (size as usize).div_ceil(8)];
        // SAFETY: the aligned buffer has room for size bytes and is
        // never reallocated while the returned pointers are in use.
        match unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC.into(),
                flags,
                null(),
                words.as_mut_ptr().cast(),
                &mut size,
            )
        } {
            0 => return Ok(Adapters(words)),
            ERROR_BUFFER_OVERFLOW => continue,
            _ => bail!(INVALID),
        }
    }
    bail!(INVALID)
}

fn best_route(socket: &SOCKADDR_INET) -> Result<MIB_IPFORWARD_ROW2> {
    let mut route = MIB_IPFORWARD_ROW2::default();
    let mut source = SOCKADDR_INET::default();
    // SAFETY: query the actual unconstrained route without sending
    // any packets, using two writable SDK result records.
    ensure!(
        unsafe { GetBestRoute2(null(), 0, null(), socket, 0, &mut route, &mut source) } == 0,
        INVALID
    );
    Ok(route)
}

pub(super) fn dns(policy: &Policy, active: bool) -> Result<()> {
    let id = interface(&policy.adapter.device, active)?;
    snapshot::dns_on(&adapters()?, policy, id, best_route)
}

pub fn inspect(
    policy: &Policy,
    expected: &BTreeSet<IpNet>,
    active: bool,
) -> Result<Option<Interface>> {
    if !active {
        check_device(policy, false)?;
    }
    let id = interface(&policy.adapter.device, active)?;
    if let Some(id) = id {
        options(id, policy)?;
    }
    rows!(GetUnicastIpAddressTable,AF_UNSPEC,rows:MIB_UNICASTIPADDRESS_ROW,
        snapshot::addresses(rows,id,policy.ipv6))?;
    rows!(GetIpForwardTable2,AF_UNSPEC,rows:MIB_IPFORWARD_ROW2,
        snapshot::routes(rows,id,expected))?;
    snapshot::dns_on(&adapters()?, policy, id, best_route)?;
    ensure!(interface(&policy.adapter.device, active)? == id, INVALID);
    Ok(id)
}

#[cfg(test)]
#[derive(Eq, PartialEq)]
pub(crate) struct Observation {
    id: Interface,
    properties: Vec<Option<Vec<u8>>>,
}

#[cfg(test)]
fn properties(wanted: [u8; 16]) -> Vec<Option<Vec<u8>>> {
    use windows_sys::Win32::Devices::{
        DeviceAndDriverInstallation::{
            CM_Get_DevNode_PropertyW, CM_LOCATE_DEVNODE_PHANTOM, CM_Locate_DevNodeW, CR_SUCCESS,
        },
        Properties::*,
    };
    let instance = super::wide(format!(
        r"SWD\Wintun\{}",
        uuid::Uuid::from_bytes_le(wanted).braced()
    ));
    let mut dev = 0;
    // SAFETY: read only this fixture's specific device, including if unplugged.
    if unsafe { CM_Locate_DevNodeW(&mut dev, instance.as_ptr(), CM_LOCATE_DEVNODE_PHANTOM) }
        != CR_SUCCESS
    {
        return vec![];
    }
    [
        pnp::NAME,
        DEVPKEY_Device_Service,
        DEVPKEY_Device_HardwareIds,
        DEVPKEY_Device_FirstInstallDate,
        DEVPKEY_Device_InstallDate,
        DEVPKEY_Device_LastArrivalDate,
        DEVPKEY_Device_LastRemovalDate,
        DEVPKEY_Device_IsPresent,
        DEVPKEY_Device_Driver,
    ]
    .iter()
    .map(|key| {
        let mut out = vec![0u8; 1024];
        let mut len = out.len() as u32;
        let mut kind = 0;
        // SAFETY: bounded local buffer. No property value is logged.
        let result =
            unsafe { CM_Get_DevNode_PropertyW(dev, key, &mut kind, out.as_mut_ptr(), &mut len, 0) };
        (result == CR_SUCCESS && (1..=1024).contains(&len)).then(|| {
            out.truncate(len as usize);
            out.extend(kind.to_le_bytes());
            out
        })
    })
    .collect()
}

#[cfg(test)]
pub(crate) fn observe(policy: &Policy) -> Result<Observation> {
    let name = &policy.adapter.device;
    Ok(Observation {
        id: interface(name, true)?.ok_or_else(|| anyhow::anyhow!(INVALID))?,
        properties: properties(guid(name)?),
    })
}

// Test diagnostics must not log names, addresses, interface IDs or system
// tables. Evaluate each absence check separately even if the first fails.
#[cfg(test)]
pub(crate) fn removal_report(policy: &Policy, previous: &Observation) -> Result<String> {
    use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
        CM_Get_DevNode_Status, CM_LOCATE_DEVNODE_NORMAL, CM_Locate_DevNodeW, CR_SUCCESS,
    };
    let name = &policy.adapter.device;
    let wanted = guid(name)?;
    let instance = super::wide(format!(
        r"SWD\Wintun\{}",
        uuid::Uuid::from_bytes_le(wanted).braced()
    ));
    let mut dev = 0;
    let (mut status, mut problem) = (0, 0);
    // SAFETY: read only the test session's exact instance and its status.
    let node = unsafe {
        let result = CM_Locate_DevNodeW(&mut dev, instance.as_ptr(), CM_LOCATE_DEVNODE_NORMAL);
        if result == CR_SUCCESS {
            CM_Get_DevNode_Status(&mut status, &mut problem, dev, 0)
        } else {
            result
        }
    };
    let inventory = pnp::devices();
    let pnp = inventory
        .as_ref()
        .is_ok_and(|list| snapshot::wintun_identity(list, name, wanted, false).is_ok());
    let table = |level| -> Result<bool> {
        rows!(GetIfTable2Ex,level,rows:MIB_IF_ROW2,
            snapshot::interface(rows,name,wanted,false))
        .map(|id| id.is_none())
    };
    let raw = table(MibIfTableRaw).unwrap_or(false);
    let normal = table(MibIfTableNormal).unwrap_or(false);
    let residue = rows!(GetIfTable2Ex,MibIfTableRaw,rows:MIB_IF_ROW2,{
        rows.iter().find(|row| snapshot::bytes(row.InterfaceGuid) == wanted).map(|row| {
            let alias = row.Alias.iter().copied().take_while(|v| *v != 0).eq(name.encode_utf16());
            // SAFETY: Value is the 64-bit representation of a LUID.
            let luid = unsafe { row.InterfaceLuid.Value } == previous.id.luid;
            let index = row.InterfaceIndex == previous.id.index;
            format!("{alias}/{luid}/{index}/{}/{}/{}", row.OperStatus, row.MediaConnectState, row.Type)
        }).unwrap_or_default()
    });
    let props: String = previous
        .properties
        .iter()
        .zip(properties(wanted))
        .map(|(a, b)| match (a, b) {
            (Some(old), Some(new)) if *old == new => '=',
            (Some(_), Some(_)) => '!',
            (None, Some(_)) => '+',
            (Some(_), None) => '-',
            (None, None) => '?',
        })
        .collect();
    let ip_rows = rows!(GetIpInterfaceTable,AF_UNSPEC,rows:MIB_IPINTERFACE_ROW,
        // SAFETY: the live SDK row contains the complete LUID.
        rows.iter().filter(|row| unsafe { row.InterfaceLuid.Value } == previous.id.luid).count());
    let addresses = rows!(GetUnicastIpAddressTable,AF_UNSPEC,rows:MIB_UNICASTIPADDRESS_ROW,
        snapshot::addresses(rows,None,policy.ipv6))
    .is_ok();
    let routes = rows!(GetIpForwardTable2,AF_UNSPEC,rows:MIB_IPFORWARD_ROW2,
        snapshot::routes(rows,None,&BTreeSet::new()))
    .is_ok();
    let dns = snapshot::dns_on(&adapters()?, policy, None, best_route).is_ok();
    Ok(format!(
        "cfgmgr={node}/{status}/{problem}, inventory={}, clear: pnp={pnp} raw={raw} normal={normal} addresses={addresses} routes={routes} dns={dns} row={residue} properties={props} ip={ip_rows}",
        inventory.is_ok()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_requested_instance_uses_windows_guid_byte_order() -> Result<()> {
        let id = uuid::Uuid::from_bytes_le(guid("JetClash-test")?);
        assert_eq!(id.to_string(), "4a8f9454-ab68-7dc3-3f15-70d46e3e7783");
        Ok(())
    }
}
