use super::*;
use jetclash::data::{ForwardProtocol, PortForward};

#[cfg(target_os = "macos")]
#[test]
#[ignore = "requires the verified native Mihomo executable"]
fn unsafe_udp_targets_cannot_be_activated_or_replace_a_running_listener() -> Result<()> {
    let root = tempfile::tempdir()?;
    let mut s = state()?;
    let mut core = Mihomo::new(root.path());
    let (tcp, udp, port) = socket_pair()?;
    let target = UdpSocket::bind((HOST, 0))?;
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
    let mut s = state()?;
    let mut core = Mihomo::new(root.path());
    let proxy = TcpListener::bind((HOST, 0))?;
    proxy.set_nonblocking(true)?;
    let target = UdpSocket::bind((UDP_TARGET, 0))?;
    target.set_read_timeout(Some(Duration::from_secs(4)))?;
    let client = UdpSocket::bind((HOST, 0))?;
    let local = UdpSocket::bind((HOST, 0))?;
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
    let mut s = state()?;
    let peer = TcpListener::bind((HOST, 0))?;
    peer.set_nonblocking(true)?;
    let target = UdpSocket::bind((UDP_TARGET, 0))?;
    let client = UdpSocket::bind((HOST, 0))?;
    target.set_read_timeout(Some(Duration::from_secs(4)))?;
    client.set_read_timeout(Some(Duration::from_secs(4)))?;
    let (_tcp, udp, port) = socket_pair()?;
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
    let mut s = state()?;
    let mut core = Mihomo::new(root.path());
    let (local, reserved, port) = socket_pair()?;
    let client = UdpSocket::bind((HOST, 0))?;
    let target = UdpSocket::bind((UDP_TARGET, 0))?;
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
