//! Compiled only into the libtest client used by scripts/ci-service.py.
pub(crate) mod adapter;
pub(crate) mod recovery;
use crate::hosted::{Adapter, Policy, Reservation, Session, interrupted};
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::{
    net::{TcpListener, UdpSocket},
    path::Path,
    time::Duration,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Generation {
    Single,
    Previous,
    Upgrade,
}

pub(crate) fn generation() -> Result<Generation> {
    Ok(
        match (
            option_env!("JETCLASH_TEST_SCOPE"),
            option_env!("JETCLASH_TEST_GENERATION"),
        ) {
            (Some("service"), Some("previous")) => Generation::Previous,
            (Some("service"), Some("upgrade")) => Generation::Upgrade,
            (Some("adapter" | "resolver"), None) => Generation::Single,
            _ => anyhow::bail!("Invalid test generation"),
        },
    )
}

pub(crate) fn guard(system: &str) -> Result<()> {
    let sha = option_env!("JETCLASH_SERVICE_CI").context("Missing manual CI build opt-in")?;
    let scope = option_env!("JETCLASH_TEST_SCOPE").context("Missing manual CI scope")?;
    ensure!(
        sha.len() == 40
            && matches!(scope, "service" | "adapter" | "resolver")
            && sha.bytes().all(|b| b.is_ascii_hexdigit())
            && matches!(
                std::env::var("GITHUB_REF").as_deref(),
                Ok("refs/heads/feat/authorized-tun" | "refs/heads/main")
            )
    );
    for (key, expected) in [
        ("JETCLASH_SERVICE_CI", sha),
        ("JETCLASH_TEST_SCOPE", scope),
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

fn exercise(
    adapter: Adapter,
    ipv6: bool,
    run: impl FnOnce(&mut Session, &Value) -> Result<()>,
) -> Result<()> {
    let desktop = tempfile::tempdir()?;
    exercise_at(desktop.path(), adapter, ipv6, run)
}

// The two ephemeral port allocators are independent. Only retry a conflict
// while allocating a fresh pair. Cleanup always rebinds the original port.
pub(crate) fn port_pair() -> Result<(TcpListener, UdpSocket)> {
    for _ in 0..32 {
        let tcp = TcpListener::bind(("127.0.0.1", 0))?;
        match UdpSocket::bind(tcp.local_addr()?) {
            Ok(udp) => return Ok((tcp, udp)),
            Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => continue,
            Err(error) => return Err(error.into()),
        }
    }
    anyhow::bail!("No free loopback port pair")
}

fn exercise_at(
    root: &Path,
    mut adapter: Adapter,
    ipv6: bool,
    run: impl FnOnce(&mut Session, &Value) -> Result<()>,
) -> Result<()> {
    let (tcp, udp) = port_pair()?;
    let addr = tcp.local_addr()?;
    adapter.allocate()?;
    let mut document = json!({
        "mixed-port":addr.port(), "allow-lan":false, "bind-address":"127.0.0.1",
        "profile":{"store-selected":false}, "mode":"rule", "log-level":"silent",
        "ipv6":ipv6, "tun":adapter.render(ipv6),
        "dns":{"enable":true,"ipv6":ipv6,"enhanced-mode":"fake-ip","fake-ip-range":"198.18.0.1/16",
               "use-system-hosts":false,"fake-ip-filter-mode":"whitelist","fake-ip-filter":["+.jetclash.test"],
               "nameserver":["127.0.0.1:1"],"default-nameserver":["127.0.0.1:1"]},
        "proxy-groups":[{"name":"Local","type":"select","proxies":["REJECT"]}],
        "rules":["MATCH,REJECT"]
    });
    if ipv6 {
        document["dns"]["fake-ip-range6"] = "fdfe:dcba:9876::1/64".into();
    }
    let lease = Reservation::new(document.clone(), root).context("Reservation")?;
    drop((tcp, udp));
    let mut session = lease.launch().context("Disabled core launch")?;
    let access = session.access();
    ensure!(interrupted(root));
    let result = check(&session, &document, false).and_then(|_| run(&mut session, &document));
    let stop = session.stop();
    if let Err(e) = result {
        return Err(e.context(format!("Cleanup confirmed: {}", stop.is_ok())));
    }
    stop.context("Stop receipt")?;
    ensure!(access.exited() && !access.alive() && !interrupted(root));
    drop((TcpListener::bind(addr)?, UdpSocket::bind(addr)?));
    Ok(())
}

fn check(session: &Session, doc: &Value, active: bool) -> Result<()> {
    let mut response = session
        .access()
        .request("GET", "/configs", None, Duration::from_secs(4))?;
    ensure!(response.status() == 200);
    let config: Value = serde_json::from_slice(&response.body_mut().read_to_vec()?)?;
    ensure!(Policy::check(doc)?.matches(&config, active) && session.healthy());
    Ok(())
}

pub(crate) fn disabled_session(while_busy: impl FnOnce() -> Result<()>) -> Result<()> {
    let adapter = Adapter::settings(
        json!({"auto-route":false,"dns-mode":"disabled","dns-hijack":[]}),
        "mixed",
    )?;
    exercise(adapter, false, |session, doc| {
        while_busy()?;
        check(session, doc, false)
    })
}
