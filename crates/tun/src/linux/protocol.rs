use anyhow::{Result, ensure};

pub(super) const STATUS: u8 = 1;
pub(super) const PREPARE: u8 = 2;
pub(super) const COMMIT: u8 = 3;
pub(super) const CHECK: u8 = 4;
pub(super) const STOP: u8 = 5;
pub(super) const READY: u8 = 10;
pub(super) const BUSY: u8 = 11;
pub(super) const DENIED: u8 = 12;
pub(super) const FAILED: u8 = 13;
pub(super) type Frame = [u8; 36];

pub(super) fn frame(op: u8) -> Frame {
    let mut msg = [0; 36];
    msg[0] = op;
    msg[33..].copy_from_slice(b"JC1");
    msg
}

// A success must name the operation it acknowledges. In particular, a
// heartbeat reply cannot be accepted as confirmation of network cleanup.
// Prepare has its own distinct response: two names and a device descriptor.
pub(super) fn receipt(op: u8) -> Frame {
    let mut msg = frame(READY);
    msg[1] = op;
    msg
}

pub(super) fn prepare_frame(ipv6: bool, mtu: u16) -> Result<Frame> {
    ensure!((1280..=9000).contains(&mtu), "invalid mtu");
    let mut msg = frame(PREPARE);
    msg[1] = ipv6.into();
    msg[2..4].copy_from_slice(&mtu.to_be_bytes());
    Ok(msg)
}

pub(super) fn parse_prepare(msg: Frame) -> Result<(bool, u16)> {
    let mtu = u16::from_be_bytes([msg[2], msg[3]]);
    let ipv6 = msg[1] == 1;
    ensure!(msg == prepare_frame(ipv6, mtu)?, "invalid prepare");
    Ok((ipv6, mtu))
}

pub(super) fn parse_grant(s: &str) -> Result<u32> {
    let uid: u32 = s
        .trim_end()
        .strip_prefix("jetclash-tund-v1:")
        .unwrap_or("")
        .parse()?;
    ensure!(
        (1000..=60000).contains(&uid) && s == format!("jetclash-tund-v1:{uid}\n"),
        "invalid grant"
    );
    Ok(uid)
}

pub(super) fn valid_name(s: &str) -> bool {
    (1..=15).contains(&s.len())
        && s.as_bytes()[0].is_ascii_alphabetic()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

pub(super) fn name(buf: &[u8]) -> Result<String> {
    let n = buf.iter().position(|b| *b == 0).unwrap_or(buf.len());
    let s = std::str::from_utf8(&buf[..n])?;
    ensure!(
        valid_name(s) && buf[n..].iter().all(|b| *b == 0),
        "invalid device"
    );
    Ok(s.into())
}

pub(super) fn default_device(routes: &str) -> Result<String> {
    let mut defaults = routes.lines().filter(|l| l.starts_with("default "));
    let line = defaults
        .next()
        .ok_or_else(|| anyhow::anyhow!("no default route"))?;
    ensure!(defaults.next().is_none(), "ambiguous default route");
    let fields: Vec<_> = line.split_ascii_whitespace().collect();
    ensure!(
        !fields
            .iter()
            .any(|f| matches!(*f, "linkdown" | "dead" | "nexthop")),
        "unsupported default route"
    );
    let mut devs = fields.windows(2).filter(|p| p[0] == "dev");
    let dev = devs
        .next()
        .ok_or_else(|| anyhow::anyhow!("missing default device"))?[1];
    ensure!(
        devs.next().is_none() && valid_name(dev),
        "invalid default device"
    );
    Ok(dev.into())
}

// Include covering prefixes as well as subnets of our address pools.
pub(super) fn overlaps_pool(value: &str) -> bool {
    use std::net::IpAddr;
    let (addr, prefix) = value.split_once('/').unwrap_or((value, ""));
    let (ip, base, bits, pool) = match addr.parse::<IpAddr>() {
        Ok(IpAddr::V4(v)) => (u32::from(v) as u128, 0xc612_0000u128, 32, 15),
        Ok(IpAddr::V6(v)) => (
            u128::from(v),
            0xfdfe_dcba_9876_0000_0000_0000_0000_0000,
            128,
            64,
        ),
        _ => return false,
    };
    let len = prefix.parse::<u32>().unwrap_or(bits);
    len > 0 && (ip ^ base) >> (bits - len.min(pool)) == 0
}

/// `ip -o addr show`. The provider can allocate fake addresses anywhere
/// in the pool. An alias or a prefix without a connected route still counts.
pub(super) fn check_addresses(addresses: &str, own: Option<&str>, ipv6: bool) -> Result<()> {
    let (mut v4, mut v6) = (false, false);
    for line in addresses.lines() {
        let mut fields = line.split_ascii_whitespace();
        let Some(device) = fields.nth(1) else {
            anyhow::bail!("invalid address record");
        };
        let base = device.split('@').next().unwrap_or_default();
        let (family, addr) = (fields.next(), fields.next().unwrap_or_default());
        let ip = addr.split('/').next().unwrap_or_default();
        match family {
            Some("inet6") => {
                let ip = ip.parse::<std::net::Ipv6Addr>()?;
                if ip.is_unicast_link_local() || ip.is_loopback() {
                    continue;
                }
                ensure!(ipv6, "IPv6 address on IPv4-only capture");
            }
            Some("inet") => {
                ip.parse::<std::net::Ipv4Addr>()?;
            }
            _ => anyhow::bail!("unexpected address family"),
        }
        if Some(base) == own {
            match addr {
                "198.18.0.1/30" if !v4 => v4 = true,
                "fdfe:dcba:9876::1/126" if ipv6 && !v6 => v6 = true,
                _ => anyhow::bail!("unexpected adapter address"),
            }
        } else {
            ensure!(!overlaps_pool(addr), "existing local address conflict");
        }
    }
    ensure!(
        own.is_none() || (v4 && v6 == ipv6),
        "missing adapter address"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn conflicting_networks() {
        for s in [
            "198.18.0.1",
            "198.19.1.0/24",
            "198.16.0.0/14",
            "fdfe:dcba:9876::/64",
            "fdfe:dcba:9876::2",
            "fdfe:dcba:9876::4/126",
            "fdfe:dcba:9876:0:ffff:ffff:ffff:ffff",
            "fdfe:dcba:9876::/48",
        ] {
            assert!(overlaps_pool(s));
        }
        for s in [
            "default",
            "0.0.0.0/0",
            "10.0.0.0/8",
            "198.20.0.0/16",
            "fdfe:dcba:9876:1::/64",
            "::/0",
        ] {
            assert!(!overlaps_pool(s));
        }
    }

    #[test]
    fn ipv4_only_disallows_nonlocal_ipv6_and_checks_the_adapter() {
        let base = "1: lo inet6 ::1/128 scope host\n2: eth0 inet6 fe80::1234/64 scope link\n";
        let v4 = format!("{base}3: jctun0 inet 198.18.0.1/30 scope global\n");
        let dual = format!("{v4}3: jctun0 inet6 fdfe:dcba:9876::1/126 scope global\n");
        let own = Some("jctun0");
        check_addresses(base, None, false).unwrap();
        check_addresses(&v4, own, false).unwrap();
        check_addresses(&dual, own, true).unwrap();
        assert!(check_addresses(&v4, own, true).is_err());
        assert!(check_addresses(&dual, own, false).is_err());
        assert!(check_addresses(&dual, None, true).is_err());
        for extra in ["2001:db8::1/64", "fd00::1/64", "fdfe:dcba:9876::5/128"] {
            assert!(check_addresses(&format!("{v4}4: eth1 inet6 {extra}"), own, false).is_err());
        }
        for extra in [
            "4: vlan2@eth0 inet6 fdfe:dcba:9876::f000/128",
            "4: vlan2 inet 198.18.200.1/30",
            "3: jctun0 inet 192.0.2.1/24",
            "3: jctun0 inet 198.18.0.1/30",
            "3: jctun0 inet6 invalid",
        ] {
            assert!(check_addresses(&format!("{dual}{extra}"), own, true).is_err());
        }
    }
    #[test]
    fn fixed_protocol() {
        for ipv6 in [false, true] {
            for mtu in [1280, 1500, 9000] {
                let msg = prepare_frame(ipv6, mtu).unwrap();
                assert_eq!(parse_prepare(msg).unwrap(), (ipv6, mtu));
                for i in (0..2).chain(4..36) {
                    let mut bad = msg;
                    bad[i] ^= 0x80;
                    assert!(parse_prepare(bad).is_err());
                }
            }
        }
        for mtu in [0, 1279, 9001, 65535] {
            assert!(prepare_frame(false, mtu).is_err());
        }
    }
    #[test]
    fn reject_ambiguous_or_unsafe_input() {
        for s in [
            "",
            "-all",
            "ens/1",
            "e\n",
            "a b",
            "a;id",
            "eth0:1",
            "012",
            "1234567890123456",
        ] {
            assert!(!valid_name(s));
        }
        assert!(name(b"eth0\0z").is_err());
        for routes in [
            "",
            "default dev eth0 linkdown",
            "default dev eth0\ndefault dev wlan0",
            "default nexthop dev eth0",
            "default dev -all",
        ] {
            assert!(default_device(routes).is_err());
        }
        assert_eq!(
            default_device("default via 192.0.2.1 dev enp1s0 proto dhcp\n").unwrap(),
            "enp1s0"
        );
        for bad in [
            "1000",
            "jetclash-tund-v1:0\n",
            "jetclash-tund-v1:01000\n",
            "jetclash-tund-v1:1000\nx",
        ] {
            assert!(parse_grant(bad).is_err());
        }
        assert_eq!(parse_grant("jetclash-tund-v1:1000\n").unwrap(), 1000);
    }
}
