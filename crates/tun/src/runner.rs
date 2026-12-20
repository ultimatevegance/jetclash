//! Compiled only into the libtest client used by scripts/ci-service.py.
pub(crate) mod adapter;
pub(crate) mod desktop;
pub(crate) mod fixture;
pub(crate) mod installed;
pub(crate) mod recovery;
pub(crate) mod window;
use crate::hosted::{Adapter, Policy, Reservation, Session, interrupted};
use anyhow::{Context, Result, ensure};
pub(crate) use fixture::{guard, port_pair};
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
            (Some("adapter" | "resolver" | "takeover"), None) => Generation::Single,
            _ => anyhow::bail!("Invalid test generation"),
        },
    )
}

fn exercise(
    adapter: Adapter,
    ipv6: bool,
    run: impl FnOnce(&mut Session, &Value) -> Result<()>,
) -> Result<()> {
    let desktop = tempfile::tempdir()?;
    exercise_at(desktop.path(), adapter, ipv6, run)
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
    let started = std::time::Instant::now();
    let stop = session.stop().with_context(|| {
        format!(
            "Stop receipt: elapsed={:?}, exited={}, marker={}, service={:?}",
            started.elapsed(),
            access.exited(),
            interrupted(root),
            crate::status()
        )
    });
    if let Err(e) = result {
        return Err(match stop {
            Ok(()) => e.context("Cleanup confirmed"),
            Err(cleanup) => e.context(format!("Cleanup unconfirmed: {cleanup:#}")),
        });
    }
    stop?;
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

fn disabled() -> Result<Adapter> {
    Adapter::settings(
        json!({"auto-route":false,"dns-mode":"disabled","dns-hijack":[]}),
        "mixed",
    )
}

pub(crate) fn disabled_session(while_busy: impl FnOnce() -> Result<()>) -> Result<()> {
    exercise(disabled()?, false, |session, doc| {
        while_busy()?;
        check(session, doc, false)
    })
}
