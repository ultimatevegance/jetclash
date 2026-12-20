//! `cargo test --test mihomo -- --ignored`. The only destination is an
//! ephemeral loopback fixture; this suite never touches system networking.
#[path = "mihomo/privacy.rs"]
mod privacy;
#[path = "support/vless.rs"]
mod vless;

use anyhow::{Result, bail, ensure};
use jetclash::{
    controller::Controller,
    data::{Mode, STARTER, State},
    runtime::Mihomo,
};
use std::{
    io::{Read, Write},
    net::{IpAddr, Ipv4Addr, TcpListener, TcpStream, UdpSocket},
    time::Duration,
};

const HOST: Ipv4Addr = Ipv4Addr::LOCALHOST;
// Public forward listeners and their clients are IPv4 on every platform.
// Use an IPv6 destination on Darwin to avoid dual-stack UDP reply collisions.
#[cfg(target_os = "macos")]
const UDP_TARGET: IpAddr = IpAddr::V6(std::net::Ipv6Addr::LOCALHOST);
#[cfg(not(target_os = "macos"))]
const UDP_TARGET: IpAddr = IpAddr::V4(HOST);

#[test]
fn jetclash_core_supervisor() -> Result<()> {
    jetclash::watchdog::libtest_entry()
}

fn state() -> Result<State> {
    FixturePorts::default().state()
}

fn socket_pair() -> Result<(TcpListener, UdpSocket, u16)> {
    FixturePorts::default().pair(HOST)
}

// Validation compares port numbers even when the OS separates protocols
// or address families. Remember numbers after releasing a listener for startup.
#[derive(Default)]
struct FixturePorts(std::collections::HashSet<u16>);

impl FixturePorts {
    fn state(&mut self) -> Result<State> {
        jetclash::watchdog::libtest_entry()?;
        let mut s = State::default();
        s.network.mixed_port = self.pair(HOST)?.2;
        Ok(s)
    }

    fn tcp(&mut self) -> Result<TcpListener> {
        for _ in 0..64 {
            let tcp = TcpListener::bind((HOST, 0))?;
            if self.0.insert(tcp.local_addr()?.port()) {
                return Ok(tcp);
            }
        }
        bail!("no distinct loopback TCP port")
    }

    fn udp(&mut self, host: impl Into<IpAddr>) -> Result<UdpSocket> {
        let host = host.into();
        for _ in 0..64 {
            let udp = UdpSocket::bind((host, 0))?;
            if self.0.insert(udp.local_addr()?.port()) {
                return Ok(udp);
            }
        }
        bail!("no distinct UDP port on {host}")
    }

    fn pair(&mut self, host: impl Into<IpAddr>) -> Result<(TcpListener, UdpSocket, u16)> {
        let host = host.into();
        for _ in 0..64 {
            // On Darwin, an outbound datagram can take a released ephemeral
            // port while another test is validating its profile. Request a
            // random user port below the default ephemeral range instead.
            #[cfg(target_os = "macos")]
            let candidate = 16384 + uuid::Uuid::new_v4().as_fields().1 % 16384;
            #[cfg(not(target_os = "macos"))]
            let candidate = 0;
            let tcp = match TcpListener::bind((host, candidate)) {
                Ok(tcp) => tcp,
                Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => continue,
                Err(e) => return Err(e.into()),
            };
            let port = tcp.local_addr()?.port();
            if !self.0.insert(port) {
                continue;
            }
            match UdpSocket::bind((host, port)) {
                Ok(udp) => return Ok((tcp, udp, port)),
                Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => continue,
                Err(e) => return Err(e.into()),
            }
        }
        bail!("no distinct TCP/UDP port on {host}")
    }
}

fn accept(server: &TcpListener) -> Result<TcpStream> {
    server.set_nonblocking(true)?;
    let start = std::time::Instant::now();
    let origin = loop {
        match server.accept() {
            Ok((socket, _)) => break socket,
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    && start.elapsed() < Duration::from_secs(4) =>
            {
                std::thread::sleep(Duration::from_millis(2));
            }
            Err(e) => return Err(e.into()),
        }
    };
    // Darwin inherits O_NONBLOCK from the accepting socket.
    origin.set_nonblocking(false)?;
    origin.set_read_timeout(Some(Duration::from_secs(4)))?;
    Ok(origin)
}

fn closed(mut stream: TcpStream) -> Result<()> {
    // Set the timeout while connecting. On Darwin setsockopt can return
    // EINVAL on a socket that was reset before accept().
    assert!(stream.read_timeout().is_ok_and(|timeout| timeout.is_some()));
    match stream.read(&mut [0; 1]) {
        Ok(0) => Ok(()),
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
            ) =>
        {
            Ok(())
        }
        other => bail!("revoked forward retained a connection: {other:?}"),
    }
}

fn read_http_request(stream: &mut TcpStream) -> Result<Vec<u8>> {
    let mut request = Vec::new();
    while !request.ends_with(b"\r\n\r\n") {
        ensure!(request.len() < 8192, "oversized fixture request");
        let mut buf = [0; 1024];
        let size = stream.read(&mut buf)?;
        ensure!(size > 0, "truncated fixture request");
        request.extend_from_slice(&buf[..size]);
    }
    Ok(request)
}

#[test]
#[ignore = "requires the verified native Mihomo executable"]
fn actual_proxy_controller_selection_and_shutdown() -> Result<()> {
    let root = tempfile::tempdir()?;
    let mut s = state()?;
    let mut core = Mihomo::new(root.path());
    core.start(&s)?;
    let status = core.status();
    assert!(status.running && !status.system && !status.tun && !status.service);
    assert_ne!(status.controller, status.mixed);
    assert!(
        Controller::new(status.controller, "invalid")
            .version()
            .is_err()
    );
    let api = core.api()?.clone();
    let config = api.config()?;
    assert_eq!(config.mixed_port, status.mixed);
    assert!(!config.allow_lan);
    assert_eq!(api.mode()?, "rule");
    assert!(api.rules()?.len() >= 8);
    assert!(
        api.proxies()?
            .iter()
            .any(|g| g.name == "Route" && g.selectable && g.now == "DIRECT")
    );
    for mode in [Mode::Global, Mode::Direct, Mode::Rule] {
        core.set_mode(mode)?;
        assert_eq!(api.mode()?, mode.as_str());
    }
    api.select("Route", "REJECT")?;
    assert_eq!(
        api.proxies()?
            .iter()
            .find(|g| g.name == "Route")
            .unwrap()
            .now,
        "REJECT"
    );
    api.select("Route", "DIRECT")?;
    s.network.log_level = "warning".into();
    core.set_log_level("warning")?;
    assert_eq!(api.config()?.log_level, "warning");
    api.flush_dns()?;
    api.providers()?;

    // Hold the HTTP exchange open long enough to observe and select the
    // connection through the authenticated controller.
    let server = TcpListener::bind((HOST, 0))?;
    let target = server.local_addr()?;
    let timeout = Some(Duration::from_secs(4));
    let mut client = TcpStream::connect((HOST, status.mixed))?;
    client.set_read_timeout(timeout)?;
    write!(
        client,
        "GET http://{target}/test HTTP/1.1\r\nHost: {target}\r\nConnection: close\r\n\r\n"
    )?;
    let mut origin = accept(&server)?;
    ensure!(
        read_http_request(&mut origin)?.starts_with(b"GET /test "),
        "Expected forwarded origin request"
    );
    let live = api.connections()?;
    assert!(
        live.items
            .iter()
            .any(|r| r.destination == target.to_string())
    );
    origin
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nJetClash")?;
    drop(origin);
    let mut response = String::new();
    client.read_to_string(&mut response)?;
    assert!(response.ends_with("JetClash"));
    api.close(None)?;
    let text = core.preview(&s, s.active())?;
    assert!(text.contains("<hidden>"));
    core.stop()?;
    assert!(!core.status().running);
    assert!(api.version().is_err());
    assert!(!root.path().join("runtime/config.yaml").exists());
    Ok(())
}

#[cfg(windows)]
#[test]
#[ignore = "requires the verified native Mihomo executable"]
fn stop_waits_for_the_engine_before_reusing_the_runtime() -> Result<()> {
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use windows_sys::Win32::{
        Foundation::WAIT_OBJECT_0,
        System::Threading::{OpenProcess, PROCESS_SYNCHRONIZE, WaitForSingleObject},
    };

    let root = tempfile::tempdir()?;
    let mut s = state()?;
    s.network.builtins = false;
    s.profile_mut(s.active)?.yaml = "rules: ['MATCH,REJECT']\n".into();
    let mut core = Mihomo::new(root.path());
    for _ in 0..3 {
        core.start(&s)?;
        let pid = core.status().pid.expect("running engine");
        // SAFETY: independently hold the running engine for a nonblocking
        // exit check. Never obtain termination rights or reuse the PID.
        let engine = unsafe {
            let handle = OpenProcess(PROCESS_SYNCHRONIZE, 0, pid);
            ensure!(!handle.is_null());
            OwnedHandle::from_raw_handle(handle)
        };
        core.stop()?;
        // SAFETY: the owned handle is live for the entire wait.
        let state = unsafe { WaitForSingleObject(engine.as_raw_handle(), 0) };
        assert_eq!(state, WAIT_OBJECT_0, "stop returned before engine exit");
        assert!(!root.path().join("runtime/config.yaml").try_exists()?);
        core.stop()?;
    }
    root.close()?;
    Ok(())
}

#[test]
#[ignore = "requires the verified native Mihomo executable"]
fn local_tcp_udp_forwarding_rolls_back_and_releases_both_sockets() -> Result<()> {
    use jetclash::data::{ForwardProtocol, PortForward};
    let root = tempfile::tempdir()?;
    let mut ports = FixturePorts::default();
    let mut s = ports.state()?;
    let mut core = Mihomo::new(root.path());
    core.start(&s)?;
    let before = core.status();
    let (server, echo, target_port) = ports.pair(UDP_TARGET)?;
    let (tcp, udp, port) = ports.pair(HOST)?;
    drop(tcp);
    s.network.forwards.push(PortForward {
        enabled: true,
        protocol: ForwardProtocol::Tcp,
        local_port: port,
        target_host: UDP_TARGET.to_string(),
        target_port,
        proxy: "DIRECT".into(),
    });
    // A TCP-only listener must coexist with an unrelated UDP socket.
    core.apply(&s, false, || Ok(()))?;
    s.network.forwards[0].protocol = ForwardProtocol::Both;
    assert!(
        core.apply(&s, false, || panic!("occupied UDP socket committed"))
            .is_err()
    );
    assert_eq!(core.status(), before);
    drop(udp);
    core.apply(&s, false, || Ok(()))?;
    assert_eq!(core.status(), before);
    let budget = Duration::from_secs(4);
    let timeout = Some(budget);
    server.set_nonblocking(true)?;
    // The readiness check must never contact the forwarding destination.
    assert_eq!(
        server.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    let mut client = TcpStream::connect((HOST, port))?;
    client.set_read_timeout(timeout)?;
    client.write_all(b"local")?;
    let mut origin = accept(&server)?;
    let mut buf = [0; 5];
    origin.read_exact(&mut buf)?;
    assert_eq!(&buf, b"local");
    origin.write_all(b"reply")?;
    client.read_exact(&mut buf)?;
    assert_eq!(&buf, b"reply");
    let mut send = || -> Result<()> {
        let sender = ports.udp(HOST)?;
        sender.set_read_timeout(timeout)?;
        echo.set_read_timeout(timeout)?;
        sender.send_to(b"local", (HOST, port))?;
        let mut buf = [0; 16];
        let (len, peer) = echo.recv_from(&mut buf)?;
        assert_eq!(&buf[..len], b"local");
        echo.send_to(b"reply", peer)?;
        let (len, addr) = sender.recv_from(&mut buf)?;
        assert_eq!(addr.port(), port);
        assert_eq!(&buf[..len], b"reply");
        Ok(())
    };
    send()?;
    let mut paused = s.clone();
    paused.network.forwards[0].enabled = false;
    assert!(core.apply(&paused, false, || bail!("disk full")).is_err());
    assert_eq!(core.status(), before);
    send()?;
    core.apply(&paused, false, || Ok(()))?;
    assert!(UdpSocket::bind((HOST, port)).is_ok());
    assert!(TcpStream::connect((HOST, port)).is_err());
    // Pausing has to terminate an *established* stream as well as the listener.
    closed(client)?;
    closed(origin)?;
    assert_eq!(core.status(), before);
    core.stop()?;
    Ok(())
}

#[test]
#[ignore = "requires the verified native Mihomo executable"]
fn forwarding_pause_reclaims_udp_and_half_closed_tcp_only() -> Result<()> {
    use jetclash::data::{ForwardProtocol, PortForward};
    let root = tempfile::tempdir()?;
    let mut ports = FixturePorts::default();
    let mut s = ports.state()?;
    let mut core = Mihomo::new(root.path());
    let (tcp, udp, target_port) = ports.pair(UDP_TARGET)?;
    let (local_tcp, local_udp, port) = ports.pair(HOST)?;
    s.network.forwards.push(PortForward {
        enabled: true,
        protocol: ForwardProtocol::Both,
        local_port: port,
        target_host: UDP_TARGET.to_string(),
        target_port,
        proxy: String::new(),
    });
    drop((local_tcp, local_udp));
    core.start(&s)?;
    let status = core.status();
    let api = core.api()?.clone();
    let timeout = Some(Duration::from_secs(4));
    // Maintain an ordinary proxy connection to the same host and port.
    let mut other = TcpStream::connect((HOST, status.mixed))?;
    other.set_read_timeout(timeout)?;
    let target = tcp.local_addr()?;
    write!(
        other,
        "GET http://{target}/test HTTP/1.1\r\nHost: {target}\r\nConnection: close\r\n\r\n"
    )?;
    let mut ordinary = accept(&tcp)?;
    assert!(read_http_request(&mut ordinary)?.starts_with(b"GET /test "));
    let mut client = TcpStream::connect((HOST, port))?;
    client.set_read_timeout(timeout)?;
    client.write_all(b"ping")?;
    let mut origin = accept(&tcp)?;
    let mut buf = [0; 4];
    origin.read_exact(&mut buf)?;
    assert_eq!(buf, *b"ping");
    client.shutdown(std::net::Shutdown::Write)?;
    assert_eq!(origin.read(&mut buf)?, 0);
    origin.write_all(b"pong")?;
    client.read_exact(&mut buf)?;
    assert_eq!(buf, *b"pong");
    let sender = ports.udp(HOST)?;
    udp.set_read_timeout(timeout)?;
    sender.send_to(b"data", (HOST, port))?;
    let (n, _) = udp.recv_from(&mut buf)?;
    assert_eq!(&buf[..n], b"data");
    let snapshot = api.connections()?;
    let active: Vec<_> = snapshot
        .items
        .iter()
        .filter(|r| r.kind.eq_ignore_ascii_case("vless"))
        .collect();
    assert!(active.iter().any(|r| r.network == "udp"));
    assert!(active.iter().any(|r| r.network == "tcp"));
    s.network.forwards[0].enabled = false;
    core.apply(&s, false, || Ok(()))?;
    assert_eq!(status, core.status());
    let snapshot = api.connections()?;
    let orphans: Vec<_> = snapshot
        .items
        .iter()
        .filter(|r| active.iter().any(|old| r.id == old.id))
        .map(|r| r.network.as_str())
        .collect();
    assert!(
        orphans.is_empty(),
        "paused forward retained core trackers: {orphans:?}"
    );
    assert!(
        snapshot
            .items
            .iter()
            .any(|r| r.destination_port == Some(target_port))
    );
    closed(client)?;
    ordinary.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nokay")?;
    drop(ordinary);
    let mut response = String::new();
    other.read_to_string(&mut response)?;
    assert!(response.ends_with("okay"));
    core.stop()?;
    Ok(())
}

#[test]
#[ignore = "requires the verified native Mihomo executable"]
fn profile_switch_restores_live_selection_and_isolates_identical_group_names() -> Result<()> {
    use jetclash::data::{ForwardProtocol, PortForward};
    let root = tempfile::tempdir()?;
    let mut core = Mihomo::new(root.path());
    let mut original = state()?;
    let (reserved, _unused, port) = socket_pair()?;
    let destination = TcpListener::bind((HOST, 0))?;
    original.network.forwards.push(PortForward {
        enabled: true,
        protocol: ForwardProtocol::Tcp,
        local_port: port,
        target_host: HOST.to_string(),
        target_port: destination.local_addr()?.port(),
        proxy: "Route".into(),
    });
    drop(reserved);
    core.start(&original)?;
    let api = core.api()?.clone();
    let route = || -> Result<String> {
        Ok(api
            .proxies()?
            .into_iter()
            .find(|g| g.name == "Route")
            .unwrap()
            .now)
    };
    let mut candidate = original.clone();
    let mut copy = original.active().clone();
    copy.id = uuid::Uuid::new_v4();
    copy.selected.insert("Route".into(), "REJECT".into());
    candidate.active = copy.id;
    candidate.profiles.push(copy);
    for restart in [false, true] {
        assert_eq!(route()?, "DIRECT");
        let mut attempted = false;
        assert!(
            core.apply(&candidate, restart, || {
                assert_eq!(route().unwrap(), "REJECT");
                attempted = true;
                bail!("disk full")
            })
            .is_err()
        );
        assert!(attempted);
        assert_eq!(route()?, "DIRECT", "a rejected pin escaped rollback");
        let mut client = TcpStream::connect((HOST, port))?;
        client.set_read_timeout(Some(Duration::from_secs(4)))?;
        accept(&destination)?.write_all(b"restored")?;
        let mut buf = [0; 8];
        client.read_exact(&mut buf)?;
        assert_eq!(buf, *b"restored");
        // A dashboard can change the actual route without modifying state.
        api.select("Route", "REJECT")?;
        api.set_mode("global")?;
        api.set_log_level("error")?;
        assert!(
            core.apply(&original, restart, || bail!("disk full"))
                .is_err()
        );
        assert_eq!(route()?, "REJECT", "lost a live selection during rollback");
        assert_eq!(api.mode()?, "global", "lost a live mode during rollback");
        assert_eq!(
            api.config()?.log_level,
            "error",
            "lost a live log level during rollback"
        );
        core.apply(&candidate, restart, || Ok(()))?;
        assert_eq!(api.mode()?, "rule");
        assert_eq!(api.config()?.log_level, original.network.log_level);
        assert_eq!(route()?, "REJECT");
        core.apply(&original, restart, || Ok(()))?;
        assert_eq!(route()?, "DIRECT", "profiles shared the same group cache");
    }
    core.stop()?;
    Ok(())
}

#[test]
#[ignore = "requires the verified native Mihomo executable"]
fn forwarding_is_validated_on_activation_without_blocking_inactive_profiles() -> Result<()> {
    use jetclash::data::{ForwardProtocol, PortForward};
    let root = tempfile::tempdir()?;
    let mut s = state()?;
    let mut core = Mihomo::new(root.path());
    let (local, _original_udp, port) = socket_pair()?;
    let destination = TcpListener::bind((HOST, 0))?;
    s.network.forwards.push(PortForward {
        enabled: true,
        protocol: ForwardProtocol::Tcp,
        local_port: port,
        target_host: HOST.to_string(),
        target_port: destination.local_addr()?.port(),
        proxy: "Route".into(),
    });
    drop(local);
    core.start(&s)?;
    let status = core.status();
    let mut inactive = s.active().clone();
    inactive.id = uuid::Uuid::new_v4();
    inactive.yaml = STARTER.replace("Route", "Other").into();
    core.validate(&s, &inactive)?;
    assert!(
        !core
            .preview(&s, &inactive)?
            .contains(&format!("127.0.0.1:{port}"))
    );
    s.active = inactive.id;
    s.profiles.push(inactive);
    assert!(
        core.apply(&s, false, || panic!("invalid policy committed"))
            .is_err()
    );
    assert_eq!(core.status(), status);
    // A server-first protocol must not have to wait for any client payload.
    let mut client = TcpStream::connect((HOST, port))?;
    client.set_read_timeout(Some(Duration::from_secs(4)))?;
    accept(&destination)?.write_all(b"hello")?;
    let mut buf = [0; 5];
    client.read_exact(&mut buf)?;
    assert_eq!(buf, *b"hello");
    core.stop()?;
    Ok(())
}

#[test]
#[ignore = "requires the verified native Mihomo executable"]
fn forwarding_retarget_rolls_back_then_restarts_and_releases_on_delete() -> Result<()> {
    use jetclash::data::{ForwardProtocol, PortForward};
    let root = tempfile::tempdir()?;
    let mut s = state()?;
    let mut core = Mihomo::new(root.path());
    let (a, _unused, first) = socket_pair()?;
    let (b, _also_unused, second) = socket_pair()?;
    let (local, _udp, port) = socket_pair()?;
    s.network.forwards.push(PortForward {
        enabled: true,
        protocol: ForwardProtocol::Tcp,
        local_port: port,
        target_host: "localhost".into(),
        target_port: first,
        proxy: "DIRECT".into(),
    });
    drop(local);
    core.start(&s)?;
    let before = core.status();
    let connect = |target: &TcpListener| -> Result<_> {
        let mut client = TcpStream::connect((HOST, port))?;
        client.set_read_timeout(Some(Duration::from_secs(4)))?;
        client.write_all(b"hello")?;
        let mut source = accept(target)?;
        let mut buf = [0; 5];
        source.read_exact(&mut buf)?;
        assert_eq!(buf, *b"hello");
        Ok((client, source))
    };
    let close_pair = |(client, source)| -> Result<()> {
        closed(client)?;
        closed(source)
    };
    let pair = connect(&a)?;
    s.network.forwards[0].target_port = second;
    b.set_nonblocking(true)?;
    let mut committed = false;
    assert!(
        core.apply(&s, false, || {
            committed = true;
            bail!("disk full")
        })
        .is_err()
    );
    assert!(committed);
    assert_eq!(core.status(), before);
    close_pair(pair)?;
    let pair = connect(&a)?;
    assert_eq!(
        b.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    core.apply(&s, false, || Ok(()))?;
    assert_eq!(core.status(), before);
    close_pair(pair)?;
    let pair = connect(&b)?;
    core.apply(&s, true, || Ok(()))?;
    assert_ne!(core.status().instance, before.instance);
    close_pair(pair)?;
    let pair = connect(&b)?;
    s.network.forwards.clear();
    core.apply(&s, false, || Ok(()))?;
    close_pair(pair)?;
    assert!(TcpStream::connect((HOST, port)).is_err());
    core.stop()?;
    Ok(())
}

#[test]
#[ignore = "requires the verified native Mihomo executable"]
fn forwarding_never_delivers_to_an_uncommitted_target() -> Result<()> {
    use jetclash::data::{ForwardProtocol, PortForward};
    let root = tempfile::tempdir()?;
    let mut ports = FixturePorts::default();
    let mut s = ports.state()?;
    let mut core = Mihomo::new(root.path());
    let (tcp, udp, target_port) = ports.pair(UDP_TARGET)?;
    let (local_tcp, local_udp, port) = ports.pair(HOST)?;
    let sender = ports.udp(HOST)?;
    core.start(&s)?;
    let before = core.status();
    s.network.forwards.push(PortForward {
        enabled: true,
        protocol: ForwardProtocol::Both,
        local_port: port,
        target_host: UDP_TARGET.to_string(),
        target_port,
        proxy: "Route".into(),
    });
    let preview = core.preview(&s, s.active())?;
    assert!(preview.contains(&format!("127.0.0.1:{port}")));
    assert!(preview.contains("<hidden>"));
    for marker in ["jetclash-forward-", "private-key", "certificate:", "uuid:"] {
        assert!(!preview.contains(marker));
    }
    drop((local_tcp, local_udp));
    let mut pending = None;
    let mut reached_commit = false;
    let result = core.apply(&s, false, || {
        let mut client = TcpStream::connect((HOST, port))?;
        client.set_read_timeout(Some(Duration::from_secs(2)))?;
        client.write_all(b"pending")?;
        pending = Some(client);
        sender.send_to(b"pending", (HOST, port))?;
        udp.set_read_timeout(Some(Duration::from_millis(350)))?;
        assert!(
            matches!(udp.recv_from(&mut [0; 16]), Err(e)
            if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)),
            "an uncommitted destination received a packet"
        );
        reached_commit = true;
        bail!("disk full")
    });
    assert!(result.is_err() && reached_commit);
    closed(pending.unwrap())?;
    tcp.set_nonblocking(true)?;
    assert_eq!(
        tcp.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    assert!(UdpSocket::bind((HOST, port)).is_ok());
    assert!(TcpStream::connect((HOST, port)).is_err());
    assert_eq!(core.status(), before);
    // A successful retry can accept fresh connections, never queued old data.
    core.apply(&s, false, || Ok(()))?;
    sender.send_to(b"committed", (HOST, port))?;
    udp.set_read_timeout(Some(Duration::from_secs(4)))?;
    let mut buf = [0; 16];
    let (size, _) = udp.recv_from(&mut buf)?;
    assert_eq!(&buf[..size], b"committed");
    assert_eq!(
        tcp.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    assert!(
        core.logs()
            .iter()
            .all(|r| !r.message.contains("PRIVATE KEY"))
    );
    core.stop()?;
    assert!(!root.path().join("runtime/config.yaml").exists());
    Ok(())
}

#[test]
#[ignore = "requires the verified native Mihomo executable"]
fn forwarding_oversized_udp_does_not_break_the_next_packet_or_change_the_peer() -> Result<()> {
    use jetclash::data::{ForwardProtocol, PortForward};
    let root = tempfile::tempdir()?;
    let mut ports = FixturePorts::default();
    let mut s = ports.state()?;
    let mut core = Mihomo::new(root.path());
    let (local, reserved, port) = ports.pair(HOST)?;
    let client = ports.udp(HOST)?;
    let echo = ports.udp(UDP_TARGET)?;
    // Allow a large local datagram even on macOS, where the default UDP
    // send buffer may only accommodate 9216 bytes.
    socket2::SockRef::from(&client).set_send_buffer_size(128 * 1024)?;
    for socket in [&client, &echo] {
        socket.set_read_timeout(Some(Duration::from_secs(3)))?;
    }
    s.network.forwards.push(PortForward {
        enabled: true,
        protocol: ForwardProtocol::Udp,
        local_port: port,
        target_host: UDP_TARGET.to_string(),
        target_port: echo.local_addr()?.port(),
        proxy: "DIRECT".into(),
    });
    drop((local, reserved));
    core.start(&s)?;
    let exchange = |payload: &[u8]| -> Result<_> {
        let mut buf = [0; 32768];
        client.send_to(payload, (HOST, port))?;
        let (n, peer) = echo.recv_from(&mut buf)?;
        assert_eq!(&buf[..n], payload);
        echo.send_to(payload, peer)?;
        let (n, from) = client.recv_from(&mut buf)?;
        assert_eq!(from.port(), port);
        assert_eq!(&buf[..n], payload);
        Ok(peer)
    };
    let peer = exchange(&[7; 4096])?;
    // An oversized frame terminates Mihomo's VLESS packet reader. Drop this
    // one datagram at ingress so the next valid packet keeps its NAT mapping.
    client.send_to(&[8; 16385], (HOST, port))?;
    assert_eq!(exchange(b"after oversize")?, peer);
    assert_eq!(exchange(b"still alive")?, peer);
    core.stop()?;
    Ok(())
}

#[test]
#[ignore = "requires the verified native Mihomo executable"]
fn forwarding_udp_reuse_preserves_distinct_policies_and_reply_ports() -> Result<()> {
    use anyhow::Context;
    use jetclash::data::{ForwardProtocol, PortForward};
    let root = tempfile::tempdir()?;
    let mut ports = FixturePorts::default();
    let mut s = ports.state()?;
    let mut core = Mihomo::new(root.path());
    let client = ports.udp(HOST)?;
    client.set_read_timeout(Some(Duration::from_secs(3)))?;
    let echo = ports.udp(UDP_TARGET)?;
    echo.set_read_timeout(Some(Duration::from_secs(3)))?;
    let blocked = ports.udp(UDP_TARGET)?;
    let (_first_guard, first, _) = ports.pair(HOST)?;
    let (_other_guard, other, _) = ports.pair(HOST)?;
    let a = first.local_addr()?;
    let b = other.local_addr()?;
    for (local, target, policy) in [(a, &echo, "DIRECT"), (b, &blocked, "REJECT")] {
        s.network.forwards.push(PortForward {
            enabled: true,
            protocol: ForwardProtocol::Udp,
            local_port: local.port(),
            target_host: UDP_TARGET.to_string(),
            target_port: target.local_addr()?.port(),
            proxy: policy.into(),
        });
    }
    drop((first, other));
    core.start(&s).context("start DIRECT and REJECT forwards")?;
    let exchange = |local, server: &UdpSocket| -> Result<_> {
        server.set_read_timeout(Some(Duration::from_secs(3)))?;
        let mut buf = [0; 16];
        client.send_to(b"request", local)?;
        let (len, peer) = server
            .recv_from(&mut buf)
            .context("request at UDP target")?;
        assert_eq!(&buf[..len], b"request");
        server.send_to(b"response", peer)?;
        let (len, source) = client.recv_from(&mut buf).context("UDP reply at client")?;
        assert_eq!(source, local);
        assert_eq!(&buf[..len], b"response");
        Ok(())
    };
    let reject = || -> Result<()> {
        blocked.set_read_timeout(Some(Duration::from_millis(400)))?;
        client.send_to(b"blocked", b)?;
        assert!(
            matches!(blocked.recv_from(&mut [0; 16]), Err(e)
            if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)),
            "a second listener inherited the first one's DIRECT policy"
        );
        Ok(())
    };
    exchange(a, &echo).context("first DIRECT exchange")?;
    reject()?;
    exchange(a, &echo).context("original DIRECT session after REJECT")?;
    s.network.forwards[1].proxy = "DIRECT".into();
    core.apply(&s, false, || Ok(()))
        .context("switch second UDP forward to DIRECT")?;
    exchange(b, &blocked).context("second port switched to DIRECT")?;
    s.network.forwards[1].proxy = "REJECT".into();
    core.apply(&s, false, || Ok(()))
        .context("restore REJECT on second UDP forward")?;
    reject()?;
    exchange(a, &echo).context("first port after restoring REJECT")?;
    core.stop().context("stop UDP policy fixture")?;
    Ok(())
}

#[test]
#[ignore = "requires the verified native Mihomo executable"]
fn bad_profiles_port_conflicts_and_commit_errors_restore_previous_route() -> Result<()> {
    let root = tempfile::tempdir()?;
    let mut s = state()?;
    let mut core = Mihomo::new(root.path());
    let held = TcpListener::bind((HOST, 0))?;
    s.network.mixed_port = held.local_addr()?.port();
    core.start(&s)?;
    let before = core.status();
    assert_ne!(before.mixed, s.network.mixed_port);
    let mut invalid = s.clone();
    invalid.profiles[0].yaml = "proxies: []\nrules: ['MATCH,missing-group']".into();
    assert!(
        core.apply(&invalid, false, || panic!("invalid config committed"))
            .is_err()
    );
    assert_eq!(before, core.status());
    assert_eq!(core.api()?.mode()?, "rule");
    let mut next = s.clone();
    next.profiles[0].yaml = STARTER.replace("Route", "Different").into();
    assert!(core.apply(&next, false, || bail!("disk full")).is_err());
    assert_eq!(core.status().pid, before.pid);
    assert!(core.api()?.proxies()?.iter().any(|g| g.name == "Route"));
    core.apply(&next, false, || Ok(()))?;
    assert_eq!(
        core.status().pid,
        before.pid,
        "profile switch should hot-reload"
    );
    assert!(core.api()?.proxies()?.iter().any(|g| g.name == "Different"));
    let blocked = TcpListener::bind((HOST, 0))?;
    let mut other = next.clone();
    other.network.mixed_port = blocked.local_addr()?.port();
    assert!(
        core.apply(&other, true, || panic!("occupied port committed"))
            .is_err()
    );
    assert_eq!(core.status().pid, before.pid);
    assert!(
        core.apply(&next, true, || bail!("simulated write failure"))
            .is_err()
    );
    assert_eq!(core.status().mixed, before.mixed);
    assert!(core.api()?.proxies()?.iter().any(|g| g.name == "Different"));
    core.stop()?;
    Ok(())
}

#[path = "mihomo/udp.rs"]
mod udp;
#[cfg(target_os = "macos")]
#[path = "mihomo/udp_interop.rs"]
mod udp_interop;
#[path = "mihomo/udp_stream.rs"]
mod udp_stream;
