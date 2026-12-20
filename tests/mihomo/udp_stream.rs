use super::*;
use jetclash::data::{ForwardProtocol, PortForward};

#[test]
#[ignore = "requires the verified native Mihomo executable"]
fn pinned_vless_udp_forward_preserves_clients_and_ports_in_direct_mode() -> Result<()> {
    let root = tempfile::tempdir()?;
    let mut ports = FixturePorts::default();
    let mut s = ports.state()?;
    let server = ports.tcp()?;
    let canary = ports.udp(HOST)?;
    let target_port = canary.local_addr()?.port();
    let fixture = vless::Fixture::new()?;
    s.network.builtins = false;
    s.profile_mut(s.active)?.yaml = format!(
        "proxies:\n  - {{name: fixture, {}}}\nrules: ['MATCH,DIRECT']\n",
        fixture.node(server.local_addr()?.port())
    )
    .into();
    let (_first_guard, first, _) = ports.pair(HOST)?;
    let (_second_guard, second, _) = ports.pair(HOST)?;
    let a = first.local_addr()?;
    let b = second.local_addr()?;
    for local in [a, b] {
        s.network.forwards.push(PortForward {
            enabled: true,
            protocol: ForwardProtocol::Udp,
            local_port: local.port(),
            target_host: HOST.to_string(),
            target_port,
            proxy: "fixture".into(),
        });
    }
    let one = ports.udp(HOST)?;
    let two = ports.udp(HOST)?;
    let timeout = Some(Duration::from_secs(4));
    for client in [&one, &two] {
        client.set_read_timeout(timeout)?;
        client.set_write_timeout(timeout)?;
    }
    let mut core = Mihomo::new(root.path());
    drop((first, second));
    core.start(&s)?;
    core.set_mode(Mode::Direct)?;
    assert_eq!(core.api()?.mode()?, "direct");

    let mut pending = Vec::new();
    for (client, local, tag) in [(&one, a, 1), (&two, a, 2), (&one, b, 3)] {
        let request = [tag, 0, 255];
        client.send_to(&request, local)?;
        let socket = accept(&server)?;
        socket.set_write_timeout(timeout)?;
        let (stream, frame) = fixture.receive(socket, target_port, &request)?;
        pending.push((client, local, tag, stream, frame));
    }
    // Reply out of order, preserving the session ID and source endpoint.
    for (client, local, tag, mut stream, mut frame) in pending.into_iter().rev() {
        frame[2] = 2; // KEEP with DATA
        let reply = [0xff, tag, 0, tag];
        let mut response = vec![0, 0, 0, 12]; // VLESS response, XUDP header length
        response.extend(frame);
        response.extend(u16::try_from(reply.len())?.to_be_bytes());
        response.extend(reply);
        stream.write_all(&response)?;
        stream.flush()?;
        let mut buf = [0; 16];
        let (n, source) = client.recv_from(&mut buf)?;
        assert_eq!(source, local);
        assert_eq!(&buf[..n], &reply);
    }
    core.stop()?;
    // The canary stayed bound and unread throughout the engine's lifetime.
    canary.set_nonblocking(true)?;
    assert_eq!(
        canary.recv_from(&mut [0; 16]).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock,
        "pinned UDP traffic leaked to DIRECT"
    );
    Ok(())
}

#[cfg(target_os = "macos")]
#[test]
#[ignore = "requires the verified native Mihomo executable"]
fn a_retired_udp_policy_cannot_be_reassigned_in_the_same_process() -> Result<()> {
    for pause_first in [false, true] {
        let root = tempfile::tempdir()?;
        let mut ports = FixturePorts::default();
        let mut s = ports.state()?;
        let fixture = vless::Fixture::new()?;
        let server = ports.tcp()?;
        let port = server.local_addr()?.port();
        let target = ports.udp(HOST)?;
        let dest = target.local_addr()?.port();
        let client = ports.udp(HOST)?;
        let (_guard, local, _) = ports.pair(HOST)?;
        let addr = local.local_addr()?;
        s.profiles[0].yaml = format!(
            "proxies:\n  - {{name: Test, {}}}\nrules: ['MATCH,REJECT']",
            fixture.node(port)
        )
        .into();
        s.network.forwards.push(PortForward {
            enabled: true,
            protocol: ForwardProtocol::Udp,
            local_port: addr.port(),
            target_host: HOST.to_string(),
            target_port: dest,
            proxy: "Test".into(),
        });
        drop(local);
        let mut core = Mihomo::new(root.path());
        core.start(&s)?;
        let first = core.status().instance;
        client.send_to(b"approved", addr)?;
        let socket = accept(&server)?;
        socket.set_write_timeout(Some(Duration::from_secs(4)))?;
        let _peer = fixture.receive(socket, dest, b"approved")?;
        if pause_first {
            s.network.forwards[0].enabled = false;
            core.apply(&s, false, || Ok(()))?;
            assert_eq!(first, core.status().instance, "pause should stay hot");
        }
        // Once accepted, a packet may still be waiting for Mihomo to select
        // a policy, even with an empty tracker table and no active forwards.
        s.network.forwards.clear();
        s.profiles[0].yaml = format!(
            "proxies:\n  - {{name: Test, type: socks5, server: {HOST}, port: {port}, udp: true}}\nrules: ['MATCH,REJECT']"
        )
        .into();
        core.apply(&s, false, || Ok(()))?;
        let replacement = core.status().instance;
        assert_ne!(
            first, replacement,
            "reused a process with a retired UDP pin"
        );
        assert!(replacement.is_some());
        UdpSocket::bind(addr)?;
        s.profiles[0].yaml = STARTER.into();
        core.apply(&s, false, || Ok(()))?;
        assert_eq!(replacement, core.status().instance);
        core.stop()?;
    }
    Ok(())
}
