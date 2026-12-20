use super::*;
use jetclash::data::{ForwardProtocol, PortForward};

#[cfg(target_os = "macos")]
#[test]
#[ignore = "requires the verified native Mihomo executable"]
fn unsafe_udp_targets_cannot_be_activated_or_replace_a_running_listener() -> Result<()> {
    let root = tempfile::tempdir()?;
    let mut ports = FixturePorts::default();
    let mut s = ports.state()?;
    let mut core = Mihomo::new(root.path());
    let (tcp, udp, port) = ports.pair(HOST)?;
    let target = ports.udp(HOST)?;
    s.network.forwards.push(PortForward {
        enabled: false,
        protocol: ForwardProtocol::Udp,
        local_port: port,
        target_host: HOST.to_string(),
        target_port: target.local_addr()?.port(),
        proxy: "DIRECT".into(),
    });
    drop((tcp, udp));
    core.start(&s)?;
    let before = core.status();
    for protocol in [ForwardProtocol::Udp, ForwardProtocol::Both] {
        for host in [
            "127.0.0.1",
            "::ffff:127.0.0.1",
            "[::ffff:7f00:1]",
            "localhost",
            "service.invalid",
        ] {
            let item = &mut s.network.forwards[0];
            item.enabled = true;
            item.protocol = protocol;
            item.target_host = host.into();
            let error = core.apply(&s, false, || panic!("committed unsafe UDP target"));
            assert!(error.unwrap_err().to_string().contains("IPv6"));
            assert_eq!(core.status(), before);
            assert_eq!(core.api()?.mode()?, "rule");
            UdpSocket::bind((HOST, port))?;
            TcpListener::bind((HOST, port))?;
        }
    }
    core.stop()?;
    assert!(core.start(&s).is_err());
    assert!(!core.status().running);
    Ok(())
}

#[cfg(target_os = "macos")]
#[test]
#[ignore = "requires the verified native Mihomo executable"]
fn udp_safety_is_checked_again_when_the_profile_changes() -> Result<()> {
    let root = tempfile::tempdir()?;
    let mut ports = FixturePorts::default();
    let mut s = ports.state()?;
    let mut core = Mihomo::new(root.path());
    let proxy = ports.tcp()?;
    proxy.set_nonblocking(true)?;
    let target = ports.udp(UDP_TARGET)?;
    target.set_read_timeout(Some(Duration::from_secs(4)))?;
    let client = ports.udp(HOST)?;
    let (_guard, local, _) = ports.pair(HOST)?;
    let addr = local.local_addr()?;
    s.network.forwards.push(PortForward {
        enabled: true,
        protocol: ForwardProtocol::Udp,
        local_port: addr.port(),
        target_host: "[::1]".into(),
        target_port: target.local_addr()?.port(),
        proxy: "Route".into(),
    });
    drop(local);
    core.start(&s)?;
    let before = core.status();
    let updated = format!(
        "proxies:\n  - {{name: Route, type: socks5, server: {HOST}, port: {}, udp: true}}\nrules: ['MATCH,Route']",
        proxy.local_addr()?.port()
    );
    s.profiles[0].yaml = updated.into();
    for policy in ["Route", "", "GLOBAL"] {
        s.network.forwards[0].proxy = policy.into();
        assert!(core.preview(&s, s.active()).is_err());
        assert!(core.validate(&s, s.active()).is_err());
        for restart in [false, true] {
            let outcome = core.apply(&s, restart, || panic!("committed an IPv4-capable relay"));
            assert!(outcome.unwrap_err().to_string().contains("macOS"));
            assert_eq!(core.status(), before);
        }
    }
    // The previous route still works. No request reached the proposed relay.
    client.send_to(b"original", addr)?;
    let mut packet = [0; 16];
    let n = target.recv(&mut packet)?;
    assert_eq!(&packet[..n], b"original");
    assert_eq!(
        proxy.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    core.stop()
}

#[test]
#[ignore = "requires the verified native Mihomo executable"]
fn incompatible_udp_transport_leaves_the_previous_route_running() -> Result<()> {
    let root = tempfile::tempdir()?;
    let mut core = Mihomo::new(root.path());
    let mut ports = FixturePorts::default();
    let mut s = ports.state()?;
    let peer = ports.tcp()?;
    peer.set_nonblocking(true)?;
    let target = ports.udp(UDP_TARGET)?;
    let client = ports.udp(HOST)?;
    target.set_read_timeout(Some(Duration::from_secs(4)))?;
    client.set_read_timeout(Some(Duration::from_secs(4)))?;
    let (_tcp, udp, port) = ports.pair(HOST)?;
    s.network.builtins = false;
    s.network.forwards.push(PortForward {
        enabled: true,
        protocol: ForwardProtocol::Udp,
        local_port: port,
        target_host: UDP_TARGET.to_string(),
        target_port: target.local_addr()?.port(),
        proxy: "DIRECT".into(),
    });
    drop(udp);
    core.start(&s)?;
    let before = core.status();
    s.profiles[0].yaml = format!(
        "proxies: [{{name: Pin, type: vless, server: {HOST}, port: {}, uuid: {}, udp: true, tls: true, network: h2}}]\nrules: ['MATCH,REJECT']",
        peer.local_addr()?.port(),
        uuid::Uuid::new_v4(),
    )
    .into();
    s.network.forwards[0].proxy = "Pin".into();
    for protocol in [ForwardProtocol::Udp, ForwardProtocol::Both] {
        s.network.forwards[0].protocol = protocol;
        assert!(core.preview(&s, s.active()).is_err());
        assert!(core.validate(&s, s.active()).is_err());
        for restart in [false, true] {
            let result = core.apply(&s, restart, || panic!("committed a broken UDP route"));
            assert!(result.unwrap_err().to_string().contains("VLESS"));
            assert_eq!(core.status(), before);
        }
    }
    client.send_to(b"request", (HOST, port))?;
    let mut buf = [0; 16];
    let (n, from) = target.recv_from(&mut buf)?;
    assert_eq!(&buf[..n], b"request");
    target.send_to(b"reply", from)?;
    let (n, from) = client.recv_from(&mut buf)?;
    assert_eq!(from, (HOST, port).into());
    assert_eq!(&buf[..n], b"reply");
    assert_eq!(
        peer.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    core.stop()?;
    assert!(core.start(&s).unwrap_err().to_string().contains("VLESS"));
    assert!(!core.status().running);
    UdpSocket::bind((HOST, port))?;
    Ok(())
}

#[test]
#[ignore = "requires the verified native Mihomo executable"]
fn forwarding_udp_initial_burst_keeps_one_peer() -> Result<()> {
    let root = tempfile::tempdir()?;
    let mut ports = FixturePorts::default();
    let mut s = ports.state()?;
    let mut core = Mihomo::new(root.path());
    let (local, reserved, port) = ports.pair(HOST)?;
    let client = ports.udp(HOST)?;
    let target = ports.udp(UDP_TARGET)?;
    target.set_read_timeout(Some(Duration::from_secs(3)))?;
    s.network.forwards.push(PortForward {
        enabled: true,
        protocol: ForwardProtocol::Udp,
        local_port: port,
        target_host: UDP_TARGET.to_string(),
        target_port: target.local_addr()?.port(),
        proxy: "DIRECT".into(),
    });
    drop((local, reserved));
    core.start(&s)?;
    let mut seen = [false; 32];
    for seq in 0..seen.len() {
        client.send_to(&[seq as u8], (HOST, port))?;
    }
    let mut peer = None;
    for _ in 0..seen.len() {
        let mut packet = [0; 2];
        let (len, from) = target.recv_from(&mut packet)?;
        assert_eq!(len, 1);
        assert_eq!(*peer.get_or_insert(from), from);
        seen[usize::from(packet[0])] = true;
    }
    assert!(seen.into_iter().all(|received| received));
    core.stop()?;
    Ok(())
}

#[test]
#[ignore = "requires the verified native Mihomo executable"]
fn forwarding_udp_retarget_discards_packets_from_a_rejected_change() -> Result<()> {
    use anyhow::Context;

    let root = tempfile::tempdir()?;
    let mut ports = FixturePorts::default();
    let mut s = ports.state()?;
    let mut core = Mihomo::new(root.path());
    let (guard, local, _) = ports.pair(HOST)?;
    let addr = local.local_addr()?;
    let client = ports.udp(HOST)?;
    let a = ports.udp(UDP_TARGET)?;
    let b = ports.udp(UDP_TARGET)?;
    s.network.forwards.push(PortForward {
        enabled: true,
        protocol: ForwardProtocol::Udp,
        local_port: addr.port(),
        target_host: UDP_TARGET.to_string(),
        target_port: a.local_addr()?.port(),
        proxy: "DIRECT".into(),
    });
    drop(local);
    core.start(&s)?;
    let before = core.status();

    let timeout = Some(Duration::from_secs(3));
    client.set_read_timeout(timeout)?;
    let exchange = |target: &UdpSocket, marker: &[u8]| -> Result<()> {
        target.set_read_timeout(timeout)?;
        client.send_to(marker, addr)?;
        let mut buf = [0; 32];
        let (n, peer) = target.recv_from(&mut buf)?;
        assert_eq!(&buf[..n], marker);
        target.send_to(&buf[..n], peer)?;
        let (n, source) = client.recv_from(&mut buf)?;
        assert_eq!(source, addr);
        assert_eq!(&buf[..n], marker);
        Ok(())
    };
    let quiet = |phase: &str| -> Result<()> {
        for (name, target) in [("A", &a), ("B", &b)] {
            target.set_read_timeout(Some(Duration::from_millis(200)))?;
            let mut buf = [0; 32];
            match target.recv_from(&mut buf) {
                Ok(_) => bail!("{phase}: target {name} received an unexpected datagram"),
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    };

    exchange(&a, b"original").context("initial exchange with A")?;
    s.network.forwards[0].target_port = b.local_addr()?.port();
    let mut rejected = false;
    let result = core.apply(&s, false, || {
        client.send_to(b"rejected", addr)?;
        quiet("before commit")?;
        rejected = true;
        bail!("disk full")
    });
    if !rejected {
        result.context("failed before intentional persistence rejection")?;
        bail!("persistence callback was skipped");
    }
    assert!(format!("{:#}", result.unwrap_err()).contains("disk full"));
    assert_eq!(core.status(), before);
    quiet("after rollback")?;
    // A fresh packet on the same flow must not flush a queued datagram.
    exchange(&a, b"restored").context("restored exchange with A")?;
    quiet("after restored exchange")?;

    core.apply(&s, false, || Ok(())).context("retarget to B")?;
    assert_eq!(core.status(), before);
    exchange(&b, b"committed").context("committed exchange with B")?;
    quiet("after committed exchange")?;
    // A listener pending removal is still ours until persistence succeeds.
    let (_next_guard, next, _) = ports.pair(HOST)?;
    let next_addr = next.local_addr()?;
    drop((guard, next));
    for edit in ["pause", "remove", "move", "tcp"] {
        let mut candidate = s.clone();
        match edit {
            "pause" => candidate.network.forwards[0].enabled = false,
            "remove" => candidate.network.forwards.clear(),
            "move" => candidate.network.forwards[0].local_port = next_addr.port(),
            "tcp" => candidate.network.forwards[0].protocol = ForwardProtocol::Tcp,
            _ => unreachable!(),
        }
        let mut reached = false;
        let result = core.apply(&candidate, false, || {
            assert_eq!(
                UdpSocket::bind(addr).unwrap_err().kind(),
                std::io::ErrorKind::AddrInUse,
                "gave up the port before committing {edit}"
            );
            client.send_to(b"discard", addr)?;
            if edit == "move" {
                client.send_to(b"discard", next_addr)?;
            }
            reached = true;
            bail!("disk full")
        });
        assert!(reached && format!("{:#}", result.unwrap_err()).contains("disk full"));
        assert_eq!(core.status(), before);
        UdpSocket::bind(next_addr)?;
        TcpListener::bind(addr)?;
        exchange(&b, edit.as_bytes()).context("restored after rejected removal")?;
        quiet("after rejected removal")?;
    }
    s.network.forwards.clear();
    core.apply(&s, false, || Ok(()))?;
    UdpSocket::bind(addr)?;
    core.stop()
}
