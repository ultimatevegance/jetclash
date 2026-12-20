//! No live adapter lookup, service token, route changes or DNS queries.
use super::*;
use crate::hosted::Adapter;
use std::ptr::null_mut;

const ID: Interface = Interface {
    luid: 0x35000000000001,
    index: 17,
};
const NAME: &str = "JetClash-test";
const GUID_BYTES: [u8; 16] = [4, 3, 2, 1, 6, 5, 8, 7, 9, 10, 11, 12, 13, 14, 15, 16];

#[test]
fn hidden_or_renamed_wintun_devices_cannot_be_reused() -> Result<()> {
    let instance = r"SWD\WINTUN\{01020304-0506-0708-090A-0B0C0D0E0F10}";
    let other = r"SWD\WINTUN\{00000000-0000-0000-0000-000000000001}";
    let device = (instance.to_string(), NAME.to_string());
    let unrelated = (other.to_string(), "another".into());
    let check = |rows: &[(String, String)], active| wintun_identity(rows, NAME, GUID_BYTES, active);
    check(&[], false)?;
    check(std::slice::from_ref(&unrelated), false)?;
    check(&[unrelated, device.clone()], true)?;
    assert!(check(&[], true).is_err());
    assert!(check(std::slice::from_ref(&device), false).is_err());
    assert!(check(&[device.clone(), device.clone()], true).is_err());
    for conflict in [
        (instance.into(), "renamed".into()),
        (instance.into(), NAME.to_ascii_lowercase()),
        (other.into(), NAME.into()),
        (other.into(), NAME.to_ascii_uppercase()),
        ("other".into(), NAME.into()),
    ] {
        for active in [false, true] {
            assert!(check(std::slice::from_ref(&conflict), active).is_err());
        }
        assert!(check(&[device.clone(), conflict], true).is_err());
    }
    Ok(())
}

fn policy(ipv6: bool, dns: bool) -> Policy {
    let adapter = Adapter {
        device: NAME.into(),
        dns_mode: if dns { "hijack" } else { "disabled" }.into(),
        ..Default::default()
    };
    Policy {
        adapter,
        ipv6,
        mixed: 18080,
        http: None,
        socks: None,
        lan: false,
        dns: None,
    }
}

fn socket(value: IpAddr) -> SOCKADDR_INET {
    let mut socket = SOCKADDR_INET::default();
    match value {
        IpAddr::V4(v) => {
            socket.Ipv4.sin_family = AF_INET;
            socket.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(v.octets());
        }
        IpAddr::V6(v) => {
            socket.Ipv6.sin6_family = AF_INET6;
            socket.Ipv6.sin6_addr.u.Byte = v.octets();
        }
    }
    socket
}

#[test]
fn name_and_guid_must_both_be_new_and_belong_to_one_live_adapter() -> Result<()> {
    let mut row = MIB_IF_ROW2 {
        InterfaceLuid: NET_LUID_LH { Value: ID.luid },
        InterfaceIndex: ID.index,
        InterfaceGuid: GUID::from_u128(0x01020304_0506_0708_090a_0b0c0d0e0f10),
        Type: IF_TYPE_PROP_VIRTUAL,
        OperStatus: IfOperStatusUp,
        MediaConnectState: MediaConnectStateConnected,
        ..Default::default()
    };
    for (slot, c) in row.Alias.iter_mut().zip(NAME.encode_utf16()) {
        *slot = c;
    }
    let inspect = |rows: &[MIB_IF_ROW2], active| interface(rows, NAME, GUID_BYTES, active);
    assert_eq!(inspect(&[], false)?, None);
    assert!(inspect(&[], true).is_err());
    assert_eq!(inspect(&[row], true)?, Some(ID));
    assert!(inspect(&[row], false).is_err());
    assert!(inspect(&[row, row], true).is_err());
    for n in 0..8 {
        let mut other = row;
        match n {
            0 => other.InterfaceIndex = 0,
            1 => other.InterfaceLuid.Value = 0,
            2 => other.OperStatus = 0,
            3 => other.MediaConnectState = 0,
            4 => other.InterfaceGuid.data1 ^= 1,
            5 => other.Alias[0] = b'j'.into(),
            6 => other.Type = 6,
            _ => other.Alias[0] = b'T'.into(),
        }
        for active in [true, false] {
            assert!(inspect(&[other], active).is_err(), "{n}, active={active}");
        }
    }
    let mut other = row;
    other.InterfaceGuid.data1 ^= 1;
    other.Alias[0] = b'T'.into();
    assert!(inspect(&[other], false)?.is_none());
    assert!(inspect(&[row, other], true).is_err());
    other.InterfaceIndex += 1;
    assert!(inspect(&[row, other], true).is_err());
    other.InterfaceLuid.Value = ID.luid + 1;
    assert_eq!(inspect(&[row, other], true)?, Some(ID));
    other.InterfaceIndex = ID.index;
    assert!(inspect(&[row, other], true).is_err());
    Ok(())
}

#[test]
fn unplugged_rows_must_be_unique_down_and_distinct_from_every_other_interface() -> Result<()> {
    let mut row = MIB_IF_ROW2 {
        InterfaceLuid: NET_LUID_LH { Value: ID.luid },
        InterfaceIndex: ID.index,
        InterfaceGuid: GUID::from_u128(0x01020304_0506_0708_090a_0b0c0d0e0f10),
        Type: IF_TYPE_PROP_VIRTUAL,
        OperStatus: IfOperStatusDown,
        MediaConnectState: MediaConnectStateUnknown,
        ..Default::default()
    };
    for (slot, c) in row.Alias.iter_mut().zip(NAME.encode_utf16()) {
        *slot = c;
    }
    let check = |rows: &[MIB_IF_ROW2]| unplugged(rows, NAME, GUID_BYTES);
    assert!(check(&[]).is_err());
    assert_eq!(check(&[row])?, ID);
    assert!(check(&[row, row]).is_err());
    for active in [true, false] {
        assert!(interface(&[row], NAME, GUID_BYTES, active).is_err());
    }
    row.MediaConnectState = MediaConnectStateDisconnected;
    assert_eq!(check(&[row])?, ID);
    for n in 0..9 {
        let mut bad = row;
        match n {
            0 => bad.InterfaceLuid.Value = 0,
            1 => bad.InterfaceIndex = 0,
            2 => bad.OperStatus = IfOperStatusUp,
            3 => bad.MediaConnectState = MediaConnectStateConnected,
            4 => bad.MediaConnectState = 99,
            5 => bad.Type = 6,
            6 => bad.InterfaceGuid.data1 ^= 1,
            7 => bad.Alias[0] = b'j'.into(),
            _ => bad.Alias.fill(1),
        }
        assert!(check(&[bad]).is_err());
        assert!(check(&[row, bad]).is_err());
    }
    let other = MIB_IF_ROW2::default();
    assert_eq!(check(&[other, row])?, ID);
    let mut conflict = other;
    conflict.InterfaceIndex = ID.index;
    assert!(check(&[conflict, row]).is_err());
    conflict = other;
    conflict.InterfaceLuid.Value = ID.luid;
    assert!(check(&[row, conflict]).is_err());
    Ok(())
}

#[test]
fn each_family_must_have_the_requested_mtu_and_route_metric() -> Result<()> {
    for family in [AF_INET, AF_INET6] {
        let mut p = policy(true, true);
        let row = MIB_IPINTERFACE_ROW {
            Family: family,
            InterfaceLuid: NET_LUID_LH { Value: ID.luid },
            InterfaceIndex: ID.index,
            NlMtu: 1500,
            Connected: true,
            ForwardingEnabled: family == AF_INET,
            RouterDiscoveryBehavior: RouterDiscoveryDisabled,
            ..Default::default()
        };
        options(&row, family, ID, &p)?;
        for n in 0..12 {
            let mut other = row;
            match n {
                0 => other.Family = 0,
                1 => other.InterfaceLuid.Value = 1,
                2 => other.InterfaceIndex += 1,
                3 => other.NlMtu = 1280,
                4 => other.Connected = false,
                5 => other.DadTransmits = 1,
                6 => other.ManagedAddressConfigurationSupported = true,
                7 => other.OtherStatefulConfigurationSupported = true,
                8 => other.UseAutomaticMetric = true,
                9 => other.Metric = 1,
                10 => other.DisableDefaultRoutes = true,
                _ => other.ForwardingEnabled = false,
            }
            assert_eq!(
                options(&other, family, ID, &p).is_ok(),
                n == 11 && family == AF_INET6,
                "{n}"
            );
        }
        p.adapter.auto_route = false;
        options(
            &MIB_IPINTERFACE_ROW {
                UseAutomaticMetric: true,
                Metric: 10,
                ..row
            },
            family,
            ID,
            &p,
        )?;
    }
    Ok(())
}

fn unicast(s: &str) -> MIB_UNICASTIPADDRESS_ROW {
    let net: IpNet = s.parse().unwrap();
    MIB_UNICASTIPADDRESS_ROW {
        Address: socket(net.addr()),
        OnLinkPrefixLength: net.prefix_len(),
        InterfaceLuid: NET_LUID_LH { Value: ID.luid },
        InterfaceIndex: ID.index,
        DadState: IpDadStatePreferred,
        ValidLifetime: u32::MAX,
        PreferredLifetime: u32::MAX,
        ..Default::default()
    }
}

#[test]
fn missing_stale_duplicate_and_foreign_addresses_block_success() -> Result<()> {
    let a = unicast(V4);
    let b = unicast(V6);
    let link = unicast("fe80::1/64");
    addresses(&[a], Some(ID), false)?;
    addresses(&[link, a, b], Some(ID), true)?;
    assert!(addresses(&[a, b], Some(ID), false).is_err());
    assert!(addresses(&[a], Some(ID), true).is_err());
    for s in [
        V4,
        V6,
        "198.18.73.9/32",
        "fdfe:dcba:9876::123/128",
        "::ffff:198.18.0.2/128",
    ] {
        let mut foreign = unicast(s);
        foreign.InterfaceIndex += 1;
        assert!(addresses(&[foreign], None, true).is_err());
        assert!(addresses(&[a, b, foreign], Some(ID), true).is_err());
    }
    for extra in [a, b, unicast("192.0.2.1/24"), unicast("2001:db8::1/64")] {
        assert!(addresses(&[a, b, extra], Some(ID), true).is_err());
    }
    for n in 0..7 {
        let mut other = a;
        match n {
            0 => other.OnLinkPrefixLength = 31,
            1 => other.ValidLifetime = 0,
            2 => other.PreferredLifetime = 0,
            3 => other.SkipAsSource = true,
            4 => other.DadState = 0,
            5 => other.InterfaceLuid.Value = 1,
            _ => other.Address = SOCKADDR_INET::default(),
        }
        assert!(addresses(&[other, b], Some(ID), true).is_err(), "{n}");
    }
    Ok(())
}

fn route(net: IpNet, gateway: &str) -> MIB_IPFORWARD_ROW2 {
    MIB_IPFORWARD_ROW2 {
        DestinationPrefix: IP_ADDRESS_PREFIX {
            Prefix: socket(net.addr()),
            PrefixLength: net.prefix_len(),
        },
        NextHop: socket(gateway.parse().unwrap()),
        InterfaceLuid: NET_LUID_LH { Value: ID.luid },
        InterfaceIndex: ID.index,
        ValidLifetime: u32::MAX,
        ..Default::default()
    }
}

#[test]
fn removal_requires_both_identifiers_to_be_free_in_every_ip_table() -> Result<()> {
    ID.unbound(&[], &[], &[])?;
    for family in [AF_INET, AF_INET6] {
        for (luid, index) in [
            (ID.luid, ID.index),
            (ID.luid, ID.index + 1),
            (ID.luid + 1, ID.index),
            (ID.luid + 1, ID.index + 1),
        ] {
            let free = luid != ID.luid && index != ID.index;
            let binding = MIB_IPINTERFACE_ROW {
                Family: family,
                InterfaceLuid: NET_LUID_LH { Value: luid },
                InterfaceIndex: index,
                ..Default::default()
            };
            let (mut addr, mut path) = if family == AF_INET {
                (
                    unicast("192.0.2.5/24"),
                    route("192.0.2.0/24".parse()?, "192.0.2.1"),
                )
            } else {
                (
                    unicast("2001:db8::5/64"),
                    route("2001:db8::/64".parse()?, "2001:db8::1"),
                )
            };
            addr.InterfaceLuid.Value = luid;
            addr.InterfaceIndex = index;
            path.InterfaceLuid.Value = luid;
            path.InterfaceIndex = index;
            addresses(&[addr], None, true)?;
            routes(&[path], None, &BTreeSet::new())?;
            assert_eq!(ID.unbound(&[binding], &[], &[]).is_ok(), free);
            assert_eq!(ID.unbound(&[], &[addr], &[]).is_ok(), free);
            assert_eq!(ID.unbound(&[], &[], &[path]).is_ok(), free);
            assert_eq!(ID.unbound(&[binding], &[addr], &[path]).is_ok(), free);
        }
    }
    Ok(())
}

#[test]
fn a_successful_last_route_cannot_hide_partial_installation_or_cleanup() -> Result<()> {
    let expected: BTreeSet<IpNet> = ["0.0.0.0/1", "128.0.0.0/1", "::/0"]
        .map(|s| s.parse().unwrap())
        .into();
    let mut rows = expected
        .iter()
        .map(|net| route(*net, if net.addr().is_ipv4() { DNS4 } else { DNS6 }))
        .collect::<Vec<_>>();
    let mut local = route("198.18.0.0/30".parse()?, "0.0.0.0");
    local.Protocol = MIB_IPPROTO_LOCAL;
    rows.push(local);
    routes(&rows, Some(ID), &expected)?;
    routes(&[local], Some(ID), &BTreeSet::new())?;
    routes(&[], None, &expected)?;
    for i in 0..expected.len() {
        let mut partial = rows.clone();
        let missing = partial.remove(i);
        assert!(routes(&partial, Some(ID), &expected).is_err());
        assert!(routes(&[missing], None, &expected).is_err());
        partial.extend([missing, missing]);
        assert!(routes(&partial, Some(ID), &expected).is_err());
    }
    for n in 0..8 {
        let mut broken = rows.clone();
        let row = &mut broken[0];
        match n {
            0 => row.InterfaceIndex += 1,
            1 => row.InterfaceLuid.Value = 1,
            2 => row.Metric = 10,
            3 => row.Loopback = true,
            4 => row.ValidLifetime = 0,
            5 => row.NextHop = socket(DNS6.parse()?),
            6 => row.NextHop = socket("192.0.2.1".parse()?),
            _ => row.DestinationPrefix.PrefixLength = 2,
        }
        assert!(routes(&broken, Some(ID), &expected).is_err(), "{n}");
    }
    for gw in ["0.0.0.0", "::ffff:198.18.0.2", "192.0.2.1"] {
        let mut extra = rows.clone();
        extra.push(route("0.0.0.0/0".parse()?, gw));
        assert!(routes(&extra, Some(ID), &expected).is_err());
    }
    Ok(())
}

type Header = IP_ADAPTER_ADDRESSES_LH;
type Server = IP_ADAPTER_DNS_SERVER_ADDRESS_XP;

// Model the SDK's one allocation with interior pointers. It is never moved
// or resized after construction; no pointers into a real OS table are used.
fn servers(addresses: &[&str]) -> Adapters {
    let mut table = Adapters(vec![0; 512]);
    assert!(addresses.len() <= 8);
    // SAFETY: 4 KiB is sufficient for one header and eight server/socket
    // pairs. All offsets are 8-byte aligned and the records do not overlap.
    unsafe {
        let ptr = table.0.as_mut_ptr();
        let entry = &mut *ptr.cast::<Header>();
        entry.Anonymous1.Anonymous.Length = size_of::<Header>() as u32;
        entry.Anonymous1.Anonymous.IfIndex = ID.index;
        entry.Ipv6IfIndex = ID.index;
        entry.Luid.Value = ID.luid;
        entry.OperStatus = IfOperStatusUp;
        let mut link = &mut entry.FirstDnsServerAddress;
        for (i, s) in addresses.iter().enumerate() {
            let value = s.parse::<IpAddr>().unwrap();
            let server = ptr.add(128 + i * 16).cast::<Server>();
            let addr = ptr.add(136 + i * 16).cast::<SOCKADDR_INET>();
            addr.write(socket(value));
            (*server).Anonymous.Anonymous.Length = size_of::<Server>() as u32;
            (*server).Address.lpSockaddr = addr.cast();
            (*server).Address.iSockaddrLength = if value.is_ipv4() {
                size_of::<SOCKADDR_IN>()
            } else {
                size_of::<SOCKADDR_IN6>()
            } as i32;
            *link = server;
            link = &mut (*server).Next;
        }
    }
    table
}

#[test]
fn resolver_list_route_and_interface_must_agree() -> Result<()> {
    let p = policy(true, true);
    let best = |_: &SOCKADDR_INET| Ok(route("0.0.0.0/0".parse()?, DNS4));
    for list in [[DNS4, DNS6], [DNS6, DNS4]] {
        dns_on(&servers(&list), &p, Some(ID), best)?;
    }
    dns_on(&servers(&[DNS4]), &policy(false, true), Some(ID), best)?;
    for list in [
        &[][..],
        &[DNS4],
        &[DNS6],
        &[DNS4, DNS4, DNS6],
        &[DNS4, DNS6, "192.0.2.53"],
    ] {
        assert!(dns_on(&servers(list), &p, Some(ID), best).is_err());
    }
    let disabled = policy(false, false);
    dns_on(&servers(&[]), &disabled, Some(ID), best)?;
    dns_on(&servers(&["fec0:0:0:ffff::1"]), &disabled, Some(ID), best)?;
    assert!(dns_on(&servers(&[DNS4]), &disabled, Some(ID), best).is_err());
    for s in [DNS4, DNS6, "::ffff:198.18.0.2"] {
        assert!(dns_on(&servers(&[s]), &p, None, best).is_err());
    }
    dns_on(&servers(&["192.0.2.53"]), &p, None, best)?;
    for n in 0..3 {
        assert!(
            dns_on(&servers(&[DNS4, DNS6]), &p, Some(ID), |addr| {
                let mut row = best(addr)?;
                match n {
                    0 => row.InterfaceIndex += 1,
                    1 => row.InterfaceLuid.Value = 1,
                    _ => bail!("missing route"),
                }
                Ok(row)
            })
            .is_err()
        );
    }
    Ok(())
}

#[test]
fn malformed_adapter_and_sockaddr_records_fail_closed() {
    for n in 0..13 {
        let mut t = servers(&[DNS4, DNS6]);
        // SAFETY: use only the original, valid allocation to inject a bad
        // pointer or length. The parser must reject it before dereferencing.
        unsafe {
            let entry = &mut *t.0.as_mut_ptr().cast::<Header>();
            let dns = &mut *entry.FirstDnsServerAddress;
            match n {
                0 => entry.Next = std::ptr::dangling_mut(),
                1 => entry.Anonymous1.Anonymous.Length = 8,
                2 => entry.Anonymous1.Anonymous.IfIndex = 1,
                3 => entry.Ipv6IfIndex = 1,
                4 => entry.Luid.Value = 2,
                5 => entry.OperStatus = 0,
                6 => entry.Anonymous2.Flags = IP_ADAPTER_DDNS_ENABLED,
                7 => dns.Address.lpSockaddr = null_mut(),
                8 => dns.Address.iSockaddrLength = 4,
                9 => dns.Next = entry.FirstDnsServerAddress,
                10 => dns.Anonymous.Anonymous.Length = 0,
                11 => dns.Address.iSockaddrLength = -1,
                _ => {
                    (*(*dns.Next).Address.lpSockaddr.cast::<SOCKADDR_IN6>())
                        .Anonymous
                        .sin6_scope_id = 1
                }
            }
        }
        assert!(
            dns_on(&t, &policy(true, true), Some(ID), |_| Ok(route(
                "::/0".parse()?,
                DNS6
            )))
            .is_err(),
            "{n}"
        );
    }
}
