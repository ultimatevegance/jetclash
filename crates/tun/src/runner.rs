//! Compiled only into the libtest client used by scripts/ci-service.py.
use anyhow::{Context, Result, ensure};

pub(crate) fn guard(system: &str) -> Result<()> {
    let sha = option_env!("JETCLASH_SERVICE_CI").context("Missing manual CI build opt-in")?;
    ensure!(
        sha.len() == 40
            && sha.bytes().all(|b| b.is_ascii_hexdigit())
            && matches!(
                std::env::var("GITHUB_REF").as_deref(),
                Ok("refs/heads/feat/authorized-tun" | "refs/heads/main")
            )
    );
    for (key, expected) in [
        ("JETCLASH_SERVICE_CI", sha),
        ("GITHUB_SHA", sha),
        ("GITHUB_ACTIONS", "true"),
        ("GITHUB_EVENT_NAME", "workflow_dispatch"),
        ("GITHUB_REPOSITORY", "ultimatevegance/jetclash"),
        ("RUNNER_ENVIRONMENT", "github-hosted"),
        ("RUNNER_OS", system),
        ("CARGO_NET_OFFLINE", "true"),
    ] {
        ensure!(
            std::env::var(key).as_deref() == Ok(expected),
            "Expected a disposable service test runner"
        );
    }
    Ok(())
}

#[cfg(target_os = "macos")]
pub(crate) fn disabled_session(while_busy: impl FnOnce() -> Result<()>) -> Result<()> {
    use crate::hosted::{Adapter, Reservation, interrupted};
    use serde_json::{Value, json};
    use std::{
        net::{TcpListener, UdpSocket},
        time::Duration,
    };
    let desktop = tempfile::tempdir()?;
    let tcp = TcpListener::bind(("127.0.0.1", 0))?;
    let addr = tcp.local_addr()?;
    let udp = UdpSocket::bind(addr)?;
    let mut adapter = Adapter::settings(
        json!({"auto-route":false, "dns-mode":"disabled", "dns-hijack":[]}),
        "mixed",
    )?;
    adapter.allocate()?;
    let document = json!({
        "mixed-port":addr.port(), "allow-lan":false, "bind-address":"127.0.0.1",
        "profile":{"store-selected":false}, "mode":"rule", "log-level":"silent",
        "ipv6":false, "tun":adapter.render(false),
        "dns":{"enable":true,"ipv6":false,"fake-ip-range":"198.18.0.1/16",
               "nameserver":["127.0.0.1:1"],"default-nameserver":["127.0.0.1:1"]},
        "proxy-groups":[{"name":"Local","type":"select","proxies":["REJECT"]}],
        "rules":["MATCH,REJECT"]
    });
    let lease = Reservation::new(document, desktop.path()).context("Reservation")?;
    drop((tcp, udp));
    let mut session = lease.launch().context("Disabled core launch")?;
    let access = session.access();
    let check = || -> Result<()> {
        let mut response = access.request("GET", "/configs", None, Duration::from_secs(4))?;
        ensure!(response.status() == 200);
        let config: Value = serde_json::from_slice(&response.body_mut().read_to_vec()?)?;
        ensure!(config["tun"]["enable"] == false && config["mixed-port"] == addr.port());
        ensure!(interrupted(desktop.path()) && session.healthy());
        Ok(())
    };
    // Intentionally never commit the session: no adapter, routes or DNS.
    check()?;
    while_busy()?;
    check()?;
    session.stop().context("Stop receipt")?;
    ensure!(access.exited() && !access.alive() && !interrupted(desktop.path()));
    drop((TcpListener::bind(addr)?, UdpSocket::bind(addr)?));
    Ok(())
}
