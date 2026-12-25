//! Verify IP Helper snapshots independently of the APIs that collect them.
//! The same record parsers run against synthetic SDK tables on macOS.
use crate::hosted::{DNS4, DNS6, Policy, V4, V6};
use anyhow::{Context, Result, bail, ensure};
use ipnet::IpNet;
use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};
use windows_sys::{
    Win32::{
        NetworkManagement::{
            IpHelper::*,
            Ndis::{
                IfOperStatusDown, IfOperStatusUp, MediaConnectStateConnected,
                MediaConnectStateDisconnected, MediaConnectStateUnknown, NET_LUID_LH,
            },
        },
        Networking::WinSock::{
            AF_INET, AF_INET6, IpDadStatePreferred, MIB_IPPROTO_LOCAL, RouterDiscoveryDisabled,
            SOCKADDR_IN, SOCKADDR_IN6, SOCKADDR_INET, SOCKET_ADDRESS,
        },
    },
    core::GUID,
};

const INVALID: &str = "Could not verify the network adapter";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Interface {
    pub luid: u64,
    pub index: u32,
}

/// Wintun 0.14.1 looks up an existing device by DEVPKEY_Wintun_Name, which
/// need not follow a renamed IP Helper alias. Its software-device instance
/// uses the requested GUID even before an IP interface has been published.
pub(super) fn wintun_identity(
    devices: &[(String, String)],
    name: &str,
    wanted: [u8; 16],
    active: bool,
) -> Result<()> {
    let expected = format!(r"SWD\Wintun\{}", uuid::Uuid::from_bytes_le(wanted).braced());
    let mut found = false;
    for (instance, property) in devices {
        let same = instance.eq_ignore_ascii_case(&expected);
        if same || property.eq_ignore_ascii_case(name) {
            ensure!(active && same && property == name && !found, INVALID);
            found = true;
        }
    }
    ensure!(found == active, INVALID);
    Ok(())
}

pub(super) fn bytes(id: GUID) -> [u8; 16] {
    let mut out = [0; 16];
    out[..4].copy_from_slice(&id.data1.to_le_bytes());
    out[4..6].copy_from_slice(&id.data2.to_le_bytes());
    out[6..8].copy_from_slice(&id.data3.to_le_bytes());
    out[8..].copy_from_slice(&id.data4);
    out
}

fn luid(id: NET_LUID_LH) -> u64 {
    // SAFETY: Value is the complete 64-bit representation of NET_LUID.
    unsafe { id.Value }
}

impl Interface {
    fn distinct(self, other: NET_LUID_LH, index: u32) -> bool {
        self.luid != luid(other) && self.index != index
    }

    fn unique(self, rows: &[MIB_IF_ROW2]) -> bool {
        rows.iter()
            .filter(|row| !self.distinct(row.InterfaceLuid, row.InterfaceIndex))
            .count()
            == 1
    }

    // Unplugging can leave IP Helper rows behind while either identifier is
    // still in use. Even a route unrelated to the fake address pools counts.
    pub(super) fn unbound(
        self,
        interfaces: &[MIB_IPINTERFACE_ROW],
        addresses: &[MIB_UNICASTIPADDRESS_ROW],
        routes: &[MIB_IPFORWARD_ROW2],
    ) -> Result<()> {
        ensure!(
            interfaces
                .iter()
                .all(|r| self.distinct(r.InterfaceLuid, r.InterfaceIndex))
                && addresses
                    .iter()
                    .all(|r| self.distinct(r.InterfaceLuid, r.InterfaceIndex))
                && routes
                    .iter()
                    .all(|r| self.distinct(r.InterfaceLuid, r.InterfaceIndex)),
            INVALID
        );
        Ok(())
    }
}

fn alias(row: &MIB_IF_ROW2) -> Result<String> {
    let end = row.Alias.iter().position(|n| *n == 0).context(INVALID)?;
    Ok(String::from_utf16(&row.Alias[..end])?)
}

fn ip(address: &SOCKADDR_INET) -> Result<IpAddr> {
    // SAFETY: only read the union arm selected by the OS family.
    unsafe {
        match address.si_family {
            AF_INET => Ok(Ipv4Addr::from(address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes()).into()),
            AF_INET6 => Ok(Ipv6Addr::from(address.Ipv6.sin6_addr.u.Byte).into()),
            _ => bail!(INVALID),
        }
    }
}

pub(super) fn interface(
    rows: &[MIB_IF_ROW2],
    name: &str,
    wanted: [u8; 16],
    active: bool,
) -> Result<Option<Interface>> {
    let mut found = None;
    for row in rows {
        let alias = alias(row)?;
        let matched = bytes(row.InterfaceGuid) == wanted;
        if !matched && !alias.eq_ignore_ascii_case(name) {
            continue;
        }
        let id = Interface {
            luid: luid(row.InterfaceLuid),
            index: row.InterfaceIndex,
        };
        ensure!(
            active
                && matched
                && alias == name
                && found.is_none()
                && id.luid != 0
                && id.index != 0
                && row.Type == IF_TYPE_PROP_VIRTUAL
                && row.OperStatus == IfOperStatusUp
                && row.MediaConnectState == MediaConnectStateConnected,
            INVALID
        );
        found = Some(id);
    }
    ensure!(
        found.is_some() == active && found.is_none_or(|id| id.unique(rows)),
        INVALID
    );
    Ok(found)
}

/// A surprise-unplugged Wintun can leave an NDIS row after both IP
/// bindings disappear. This is evidence for a separate cleanup operation,
/// never sufficient for either activation or a successful stop receipt.
pub(super) fn unplugged(rows: &[MIB_IF_ROW2], name: &str, wanted: [u8; 16]) -> Result<Interface> {
    let mut found = None;
    for row in rows {
        let alias = alias(row)?;
        let matched = bytes(row.InterfaceGuid) == wanted;
        if !matched && !alias.eq_ignore_ascii_case(name) {
            continue;
        }
        let id = Interface {
            luid: luid(row.InterfaceLuid),
            index: row.InterfaceIndex,
        };
        ensure!(
            matched
                && alias == name
                && found.is_none()
                && id.luid != 0
                && id.index != 0
                && row.Type == IF_TYPE_PROP_VIRTUAL
                && row.OperStatus == IfOperStatusDown
                && [MediaConnectStateUnknown, MediaConnectStateDisconnected]
                    .contains(&row.MediaConnectState),
            INVALID
        );
        found = Some(id);
    }
    let id = found.context(INVALID)?;
    ensure!(id.unique(rows), INVALID);
    Ok(id)
}

pub(super) fn options(
    row: &MIB_IPINTERFACE_ROW,
    family: u16,
    id: Interface,
    policy: &Policy,
) -> Result<()> {
    ensure!(
        row.Family == family
            && luid(row.InterfaceLuid) == id.luid
            && row.InterfaceIndex == id.index
            && row.Connected
            && row.NlMtu == u32::from(policy.adapter.mtu)
            && row.RouterDiscoveryBehavior == RouterDiscoveryDisabled
            && row.DadTransmits == 0
            && !row.ManagedAddressConfigurationSupported
            && !row.OtherStatefulConfigurationSupported
            && (family != AF_INET || row.ForwardingEnabled)
            && (!policy.adapter.auto_route
                || (!row.UseAutomaticMetric && row.Metric == 0 && !row.DisableDefaultRoutes)),
        INVALID
    );
    Ok(())
}

pub(super) fn addresses(
    rows: &[MIB_UNICASTIPADDRESS_ROW],
    id: Option<Interface>,
    ipv6: bool,
) -> Result<()> {
    let mut want = BTreeSet::<IpNet>::new();
    if id.is_some() {
        want.insert(V4.parse()?);
        if ipv6 {
            want.insert(V6.parse()?);
        }
    }
    let range4: IpNet = "198.18.0.0/16".parse()?;
    let range6: IpNet = "fdfe:dcba:9876::/64".parse()?;
    for row in rows {
        let addr = ip(&row.Address)?;
        let ours = Some(Interface {
            luid: luid(row.InterfaceLuid),
            index: row.InterfaceIndex,
        }) == id;
        if !range4.contains(&addr.to_canonical()) && !range6.contains(&addr) {
            ensure!(
                !ours || matches!(addr,IpAddr::V6(ip) if ip.is_unicast_link_local()),
                INVALID
            );
            continue;
        }
        ensure!(
            ours && !row.SkipAsSource
                && row.ValidLifetime != 0
                && row.PreferredLifetime != 0
                && row.DadState == IpDadStatePreferred
                && want.remove(&IpNet::new(addr, row.OnLinkPrefixLength)?),
            INVALID
        );
    }
    ensure!(want.is_empty(), INVALID);
    Ok(())
}

pub(super) fn routes(
    rows: &[MIB_IPFORWARD_ROW2],
    id: Option<Interface>,
    expected: &BTreeSet<IpNet>,
) -> Result<()> {
    let gateways = [DNS4.parse::<IpAddr>()?, DNS6.parse()?];
    let mut seen = BTreeSet::new();
    for row in rows {
        let gw = ip(&row.NextHop)?;
        let ours = Some(Interface {
            luid: luid(row.InterfaceLuid),
            index: row.InterfaceIndex,
        }) == id;
        if !gateways.contains(&gw.to_canonical()) {
            // Windows also installs connected and link-local routes.
            ensure!(
                !ours
                    || (gw.is_unspecified()
                        && row.Protocol == MIB_IPPROTO_LOCAL
                        && row.DestinationPrefix.PrefixLength > 0),
                INVALID
            );
            continue;
        }
        let prefix = &row.DestinationPrefix;
        let net = IpNet::new(ip(&prefix.Prefix)?, prefix.PrefixLength)?;
        ensure!(
            ours && gateways.contains(&gw)
                && row.Metric == 0
                && row.ValidLifetime != 0
                && !row.Loopback
                && net.addr().is_ipv4() == gw.is_ipv4()
                && expected.contains(&net)
                && seen.insert(net),
            INVALID
        );
    }
    ensure!(id.is_none() || &seen == expected, INVALID);
    Ok(())
}

/// Bounds-check all of the linked DNS and sockaddr records against the
/// caller-owned GetAdaptersAddresses buffer. They do not own allocations.
pub(super) struct Adapters(pub(super) Vec<u64>);
impl Adapters {
    fn record<T: Copy>(&self, ptr: *const T) -> Result<T> {
        let start = self.0.as_ptr() as usize;
        let length = size_of_val(self.0.as_slice());
        ensure!(
            (ptr as usize)
                .checked_sub(start)
                .is_some_and(|n| n <= length && size_of::<T>() <= length - n),
            INVALID
        );
        // SAFETY: SDK records are plain data in the checked, live buffer.
        Ok(unsafe { ptr.read_unaligned() })
    }

    fn address(&self, addr: SOCKET_ADDRESS) -> Result<SOCKADDR_INET> {
        let family = self.record(addr.lpSockaddr.cast::<u16>())?;
        let len = usize::try_from(addr.iSockaddrLength)?;
        Ok(match family {
            AF_INET if len >= size_of::<SOCKADDR_IN>() => SOCKADDR_INET {
                Ipv4: self.record(addr.lpSockaddr.cast())?,
            },
            AF_INET6 if len >= size_of::<SOCKADDR_IN6>() => SOCKADDR_INET {
                Ipv6: self.record(addr.lpSockaddr.cast())?,
            },
            _ => bail!(INVALID),
        })
    }
}

pub(super) fn dns_on(
    records: &Adapters,
    policy: &Policy,
    id: Option<Interface>,
    mut best_route: impl FnMut(&SOCKADDR_INET) -> Result<MIB_IPFORWARD_ROW2>,
) -> Result<()> {
    let reserved = [DNS4.parse::<IpAddr>()?, DNS6.parse()?];
    let mut expected = BTreeSet::new();
    if id.is_some() && policy.adapter.registers_dns() {
        expected.insert(reserved[0]);
        if policy.ipv6 {
            expected.insert(reserved[1]);
        }
    }
    let mut current = records.0.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
    let mut count = 0;
    let mut found = false;
    while !current.is_null() {
        count += 1;
        ensure!(count <= 16384, INVALID);
        let entry = records.record(current)?;
        // SAFETY: these union members represent the SDK header and flags.
        let (header, flags) = unsafe { (entry.Anonymous1.Anonymous, entry.Anonymous2.Flags) };
        ensure!(
            header.Length as usize >= size_of::<IP_ADAPTER_ADDRESSES_LH>(),
            INVALID
        );
        current = entry.Next;
        let ours = id.is_some_and(|id| luid(entry.Luid) == id.luid);
        if ours {
            ensure!(
                !found
                    && entry.OperStatus == IfOperStatusUp
                    && flags & IP_ADAPTER_DDNS_ENABLED == 0
                    && id.is_some_and(|id| id.index == header.IfIndex
                        && (!policy.ipv6 || id.index == entry.Ipv6IfIndex)),
                INVALID
            );
            found = true;
        }
        let mut next = entry.FirstDnsServerAddress;
        let mut n = 0;
        while !next.is_null() {
            n += 1;
            ensure!(n <= 256, INVALID);
            let dns = records.record(next)?;
            // SAFETY: Length is the first DWORD in each DNS server record.
            ensure!(
                unsafe { dns.Anonymous.Anonymous.Length } as usize
                    >= size_of::<IP_ADAPTER_DNS_SERVER_ADDRESS_XP>(),
                INVALID
            );
            next = dns.Next;
            let socket = records.address(dns.Address)?;
            let addr = ip(&socket)?;
            if !ours {
                ensure!(!reserved.contains(&addr.to_canonical()), INVALID);
                continue;
            }
            if !policy.adapter.registers_dns() {
                // Windows may list its three legacy site-local placeholders
                // on an adapter with no manually configured DNS servers.
                ensure!(
                    matches!(addr,IpAddr::V6(v) if matches!(v.segments(),[0xfec0,0,0,0xffff,0,0,0,1..=3])),
                    INVALID
                );
                continue;
            }
            // SAFETY: address() already validated the length and family.
            if addr.is_ipv6() {
                ensure!(unsafe { socket.Ipv6.Anonymous.sin6_scope_id } == 0, INVALID);
            }
            ensure!(expected.remove(&addr), INVALID);
            let route = best_route(&socket)?;
            ensure!(
                id.is_some_and(
                    |id| id.index == route.InterfaceIndex && id.luid == luid(route.InterfaceLuid)
                ),
                INVALID
            );
        }
    }
    ensure!(found == id.is_some() && expected.is_empty(), INVALID);
    Ok(())
}

#[cfg(test)]
#[path = "snapshot_tests.rs"]
mod tests;
