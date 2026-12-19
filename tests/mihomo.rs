//! `cargo test --test mihomo -- --ignored`. The only destination is an
//! ephemeral loopback fixture; this suite never touches system networking.
use anyhow::{Result, bail, ensure};
use jetclash::{
    controller::Controller,
    data::{Mode, STARTER, State},
    runtime::Mihomo,
};
use std::{
    io::{Read, Write},
    net::{Ipv4Addr, TcpListener, TcpStream},
    time::Duration,
};

const HOST: Ipv4Addr = Ipv4Addr::LOCALHOST;

#[test]
fn jetclash_core_supervisor() -> Result<()> {
    jetclash::watchdog::libtest_entry()
}

fn state() -> Result<State> {
    jetclash::watchdog::libtest_entry()?;
    let mut s = State::default();
    s.network.mixed_port = TcpListener::bind((HOST, 0))?.local_addr()?.port();
    Ok(s)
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
    server.set_nonblocking(true)?;
    let start = std::time::Instant::now();
    let mut origin = loop {
        match server.accept() {
            Ok((origin, _)) => break origin,
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    && start.elapsed() < Duration::from_secs(3) =>
            {
                std::thread::yield_now()
            }
            Err(e) => return Err(e.into()),
        }
    };
    // Darwin inherits O_NONBLOCK from the accepting socket.
    origin.set_nonblocking(false)?;
    origin.set_read_timeout(timeout)?;
    let mut buf = [0; 1024];
    let n = origin.read(&mut buf)?;
    ensure!(
        String::from_utf8_lossy(&buf[..n]).starts_with("GET /test "),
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
