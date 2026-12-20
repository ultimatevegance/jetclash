//! Disposable Windows runner only. No UAC, SCM registration, TUN creation,
//! policy changes, external requests or user profiles. The named pipe is
//! private to administrators on the runner; shipping builds only allow SYSTEM.
use super::{Policy, assets::Workspace, child, controller, filters, firewall, identity, network};
use crate::{
    api::Api,
    host::Changes,
    network::{Audit, settle},
};
use anyhow::{Context, Result, ensure};
use jetclash_tun::hosted::{Adapter, wire::Call};
use serde_json::{Value, json};
use std::{
    fs,
    net::{TcpListener, UdpSocket},
    os::windows::fs::OpenOptionsExt,
    time::Duration,
};

pub(super) fn hosted_runner() -> Result<()> {
    for (key, expected) in [
        ("GITHUB_ACTIONS", "true"),
        ("RUNNER_ENVIRONMENT", "github-hosted"),
        ("RUNNER_OS", "Windows"),
    ] {
        ensure!(
            std::env::var(key).as_deref() == Ok(expected),
            "Requires a disposable hosted Windows runner"
        );
    }
    // The hosted account already has an administrator token. Never request
    // elevation and never run the fixture under the service's identity.
    identity::elevated(false)
}

fn document(port: u16, ipv6: bool) -> Result<Value> {
    let mut adapter = Adapter::settings(json!({"dns-mode":"hijack"}), "mixed")?;
    adapter.allocate()?;
    let mut doc = json!({
        "mixed-port":port, "allow-lan":false, "bind-address":"127.0.0.1",
        "profile":{"store-selected":false}, "mode":"rule", "log-level":"silent",
        "ipv6":ipv6, "tun":adapter.render(ipv6),
        "dns":{"enable":true,"ipv6":ipv6,"fake-ip-range":"198.18.0.1/16",
            "nameserver":["127.0.0.1:1"],"default-nameserver":["127.0.0.1:1"]},
        "proxy-providers":{"Fixture":{"type":"inline","health-check":{"enable":false},
            "payload":[{"name":"NeverDial","type":"reject"}]}},
        "proxy-groups":[{"type":"select","name":"Local","use":["Fixture"]}],
        "rules":["MATCH,REJECT"]
    });
    if ipv6 {
        doc["dns"]["fake-ip-range6"] = "fdfe:dcba:9876::1/64".into();
    }
    Ok(doc)
}

#[test]
#[ignore = "read-only Windows IP Helper, SetupAPI, firewall and WFP on a clean hosted runner"]
fn clean_runner_passes_read_only_network_preflight() -> Result<()> {
    hosted_runner()?;
    let policy = Policy::check(&document(18080, true)?)?;
    let audit = Audit::new(policy)?;
    network::check_device(&audit.policy, false).context("Device inventory")?;
    audit.before().context("IP Helper preflight")?;
    let tmp = tempfile::tempdir()?;
    firewall::absent(&tmp.path().join("mihomo.exe")).context("Firewall enumeration")?;
    filters::observe_runner().context("WFP enumeration")?;
    audit.before().context("IP Helper recheck")?;
    Ok(())
}

fn reserve() -> Result<(TcpListener, UdpSocket)> {
    for _ in 0..32 {
        let tcp = TcpListener::bind(("127.0.0.1", 0))?;
        if let Ok(udp) = UdpSocket::bind(tcp.local_addr()?) {
            return Ok((tcp, udp));
        }
    }
    anyhow::bail!("No free loopback port pair")
}

#[test]
#[ignore = "pinned disabled Mihomo in a temporary Windows job with a private test pipe"]
fn disabled_core_checks_its_private_pipe_and_listener_before_and_after_reload() -> Result<()> {
    hosted_runner()?;
    for ipv6 in [false, true] {
        let temp = tempfile::Builder::new()
            .prefix("JetClash test ")
            .tempdir()?;
        let ports = reserve()?;
        let mut doc = document(ports.0.local_addr()?.port(), ipv6)?;
        let (policy, listeners) = Policy::validate(&doc)?;
        let work = Workspace::disabled_fixture(temp.path(), doc.clone())?;
        let initial = fs::read(&work.config)?;
        let file: Value = serde_json::from_slice(&initial)?;
        ensure!(
            file["tun"]["enable"] == false
                && file["external-controller-pipe"] == work.controller.to_str().unwrap()
                && file.get("external-controller").is_none()
                && file["allow-lan"] == false
        );
        let lock = temp.path().join("owner");
        let reopen = || fs::File::options().read(true).share_mode(0).open(&lock);
        let endpoint = work.controller.clone();
        let config = work.config.clone();
        drop(ports);
        let mut process = child::spawn_fixture(&work).context("Contained launch")?;
        let pid = process.id();
        let api = Api::new(endpoint.clone(), pid);
        drop(work);
        ensure!(
            settle(crate::host::CORE_READY, || {
                api.version() && api.check(&policy, false).is_ok() && listeners.owned_by(pid)
            }),
            "Disabled core was not ready"
        );
        ensure!(process.running()? && reopen().is_err());
        ensure!(controller(&endpoint, std::process::id(), Duration::from_secs(2)).is_err());
        ensure!(!listeners.owned_by(std::process::id()));
        let changes = Changes::new(listeners);
        let verify = |ports: &jetclash_tun::hosted::Listeners| {
            api.check(&policy, false)?;
            ensure!(ports.owned_by(pid));
            Ok(())
        };
        let patch = Call {
            method: "PATCH".into(),
            path: "/configs".into(),
            argument: Some(json!({"mode":"direct"})),
            timeout_ms: 2500,
        };
        ensure!(changes.change(None, || api.patch(&patch), verify, Ok)?);
        let read = |path| api.read(path, Duration::from_secs(3));
        ensure!(
            read("/configs")?["mode"]
                .as_str()
                .is_some_and(|s| s.eq_ignore_ascii_case("direct"))
        );
        ensure!(read("/proxies/Local")?["now"] == "NeverDial");
        doc["proxy-providers"]["Fixture"]["payload"][0]["name"] = "Replacement".into();
        let (next, replacement) = Policy::validate(&doc)?;
        ensure!(next == policy);
        doc["tun"]["enable"] = false.into();
        ensure!(changes.change(Some(replacement), || api.reload(doc), verify, Ok)?);
        ensure!(read("/proxies/Local")?["now"] == "Replacement");
        ensure!(fs::read(&config)? == initial && process.running()?);
        process.stop()?;
        ensure!(!process.running()? && !api.version());
        drop(reopen()?);
        temp.close()?;
    }
    Ok(())
}
