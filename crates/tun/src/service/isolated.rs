//! Offline integration test. Only the bundled, hash-checked executable and a
//! synthetic configuration are used. No launchd registration, TUN or system
//! network mutation. The child is sandboxed even on a developer workstation.
use super::{
    api::Api,
    assets::{self, Workspace},
    host::{CORE_READY, Changes},
    network::{Audit, settle},
    platform,
};
use anyhow::{Context, Result, ensure};
use jetclash_tun::hosted::{
    Adapter, Listeners, Policy,
    wire::{self, Call, Channel, Reply},
};
use serde_json::{Value, json};
use std::{
    fs,
    io::Read,
    net::{TcpListener, UdpSocket},
    os::unix::{
        fs::{MetadataExt, PermissionsExt},
        net::UnixStream,
    },
    path::Path,
    process::Command,
    time::Duration,
};

const IO: Duration = Duration::from_secs(3);

fn relay(api: &Api, verb: &str, path: &str, body: Option<Value>, status: u16) -> Result<Value> {
    let (client, service) = UnixStream::pair()?;
    let mut ch = Channel::new(client, IO);
    let mut out = Channel::new(service, IO);
    let call = Call {
        method: verb.into(),
        path: path.into(),
        argument: body,
        timeout_ms: 2500,
    };
    api.relay(call, &mut out)?;
    ensure!(
        ch.reply()? == Reply::Http(status),
        "Unexpected private HTTP status"
    );
    let mut received = Vec::new();
    wire::Body::new(ch).read_to_end(&mut received)?;
    if status == 204 || status >= 400 {
        ensure!(received.is_empty());
        return Ok(Value::Null);
    }
    Ok(serde_json::from_slice(&received)?)
}

struct Fixture {
    process: platform::Process,
    work: Workspace,
    api: Api,
    policy: Policy,
    doc: Value,
    initial: Vec<u8>,
    temp: tempfile::TempDir,
    next_gateway: TcpListener,
    blocker: Option<Port>,
}

struct Port {
    number: u16,
    tcp: Option<TcpListener>,
    udp: Option<UdpSocket>,
}

impl Port {
    fn reserve() -> Result<Self> {
        for _ in 0..32 {
            let tcp = TcpListener::bind(("127.0.0.1", 0))?;
            let addr = tcp.local_addr()?;
            if let Ok(udp) = UdpSocket::bind(addr) {
                return Ok(Self {
                    number: addr.port(),
                    tcp: Some(tcp),
                    udp: Some(udp),
                });
            }
        }
        anyhow::bail!("No free loopback port pair")
    }
}

fn gateway(port: u16) -> Result<Value> {
    let key = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()])?;
    Ok(json!({
        "name":format!("jetclash-forward-{}",uuid::Uuid::new_v4().simple()),
        "type":"vless","listen":"127.0.0.1","port":port,"proxy":"REJECT",
        "users":[{"username":"jetclash","uuid":uuid::Uuid::new_v4()}],
        "certificate":key.cert.pem(),"private-key":key.signing_key.serialize_pem()
    }))
}

fn start(stack: &str, ipv6: bool, conflict: Option<usize>) -> Result<Fixture> {
    // SAFETY: no-argument identity query. Never run this test as a service.
    ensure!(unsafe { libc::geteuid() != 0 && libc::geteuid() == libc::getuid() });
    let temp = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()?;
    let root = temp.path().canonicalize()?;
    let dir = root.join("run");
    let lock = assets::lock(&root)?;
    let source = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../engines")
        .canonicalize()?;
    let mut ports = (0..6)
        .map(|_| Port::reserve())
        .collect::<Result<Vec<_>>>()?;
    let binds = ports
        .iter()
        .map(|p| format!("(local ip \"localhost:{}\")", p.number))
        .collect::<Vec<_>>()
        .join(" ");
    let mut adapter = Adapter::settings(
        json!({"dns-mode":"hijack",
        "strict-route":true, "route-exclude-address":["192.0.2.0/24","2001:db8::/32"]}),
        stack,
    )?;
    adapter.allocate()?;
    let mut doc = json!({
        "mixed-port":ports[0].number, "port":ports[1].number,"socks-port":ports[2].number,
        "mode":"rule", "log-level":"warning", "ipv6":ipv6,
        "allow-lan":false,"bind-address":"127.0.0.1","profile":{"store-selected":false},
        "tun":adapter.render(ipv6),
        "dns":{"enable":true,"ipv6":ipv6,"fake-ip-range":"198.18.0.1/16",
            "listen":format!("127.0.0.1:{}",ports[3].number),
            "nameserver":["192.0.2.53"],"default-nameserver":["192.0.2.53"]},
        "listeners":[gateway(ports[4].number)?],
        "proxy-groups":[{"type":"select","name":"Local","proxies":["REJECT","DIRECT"]}],
        "rule-providers":{"LocalSet":{"type":"inline","behavior":"domain",
            "format":"text","payload":["a.invalid","b.invalid"]}},
        "rules":["RULE-SET,LocalSet,Local","MATCH,REJECT"]
    });
    if ipv6 {
        doc["dns"]["fake-ip-range6"] = "fdfe:dcba:9876::1/64".into();
    }
    let (policy, listeners) = Policy::validate(&doc)?;
    fs::rename(assets::begin_session(&root, &policy)?, &dir)?;
    let mut work = Workspace::create(dir, lock, &source.join("mihomo"), &source, doc.clone())?;
    let path = work
        .dir
        .to_str()
        .context("Unexpected temporary directory")?;
    ensure!(
        path.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-/".contains(&b))
    );
    let security = format!(
        r#"(version 1)
(allow default)
(deny network*)
(allow network-bind {binds} (local unix-socket (subpath "{path}")))
(allow network-inbound {binds} (local unix-socket (subpath "{path}")))
(deny process-fork)
(deny file-write*)
(allow file-write* (subpath "{path}") (literal "/dev/null"))"#
    );
    let mut command = Command::new("/usr/bin/sandbox-exec");
    command.arg("-p").arg(security).arg(&work.bin);
    let initial = fs::read(&work.config)?;
    let file: Value = serde_json::from_slice(&initial)?;
    ensure!(file["tun"]["enable"] == false && file.get("external-controller").is_none());
    let next_gateway = ports[5].tcp.take().context("Missing reservation")?;
    let blocker = conflict.map(|index| {
        let mut held = ports.swap_remove(index);
        // For paired listeners, obstruct only UDP. The TCP half can
        // succeed and the controller can still report a configured port.
        if index == 1 || index == 4 {
            held.udp = None;
        } else {
            held.tcp = None;
        }
        held
    });
    drop(ports);
    work.retain_for_recovery();
    let mut process = platform::spawn_command(command, &work)?;
    let api = Api::new(work.controller.clone(), process.id());
    // Mihomo starts the controller before applying the inbound configuration.
    // Match Child::ready before attempting the first readback or reload. A
    // deliberately obstructed launch checks the unblocked subset separately.
    ensure!(
        settle(CORE_READY, || {
            api.version()
                && (conflict.is_some()
                    || (api.check(&policy, false).is_ok() && listeners.owned_by(process.id())))
        }),
        "Disabled core was not ready: conflict={conflict:?}, running={}",
        process.running()?
    );
    ensure!(process.running()? && fs::metadata(&root)?.mode() & 0o077 == 0);
    Ok(Fixture {
        process,
        work,
        api,
        policy,
        doc,
        initial,
        temp,
        next_gateway,
        blocker,
    })
}

fn sample(stack: &str, ipv6: bool) -> Result<()> {
    let Fixture {
        mut process,
        mut work,
        api,
        policy,
        mut doc,
        initial,
        temp: _temp,
        next_gateway,
        ..
    } = start(stack, ipv6, None)?;
    let result = (|| -> Result<()> {
        ensure!(platform::controller(&work.controller, std::process::id(), IO).is_err());
        let (_, listeners) = Policy::validate(&doc)?;
        let status = api.read("/configs", IO)?;
        ensure!(
            policy.matches(&status, false),
            "Unexpected synthetic readback: {}",
            status["tun"]
        );
        ensure!(listeners.owned_by(process.id()) && !listeners.owned_by(std::process::id()));
        api.check(&policy, false)?;
        let get = |path| relay(&api, "GET", path, None, 200);
        ensure!(get("/proxies/Local")?["now"] == "REJECT");
        relay(
            &api,
            "PUT",
            "/proxies/Local",
            Some(json!({"name":"DIRECT"})),
            204,
        )?;
        ensure!(get("/proxies/Local")?["now"] == "DIRECT");
        ensure!(get("/rules")?["rules"][0]["payload"] == "LocalSet");
        ensure!(get("/providers/rules")?["providers"]["LocalSet"]["ruleCount"] == 2);
        let changes = Changes::new(Policy::validate(&doc)?.1);
        let verify = |ports: &Listeners| {
            api.check(&policy, false)?;
            ensure!(ports.owned_by(process.id()));
            Ok(())
        };
        let patch = Call {
            method: "PATCH".into(),
            path: "/configs".into(),
            argument: Some(json!({"mode":"global"})),
            timeout_ms: 2500,
        };
        ensure!(relay(&api, "PATCH", "/configs", patch.argument.clone(), 204).is_err());
        ensure!(changes.change(None, || api.patch(&patch), verify, Ok)?);
        ensure!(
            get("/configs")?["mode"]
                .as_str()
                .is_some_and(|s| s.eq_ignore_ascii_case("global"))
        );
        api.check(&policy, false)?;
        doc["listeners"] = json!([gateway(next_gateway.local_addr()?.port())?]);
        doc["rules"] = json!(["DOMAIN,test.invalid,REJECT", "MATCH,REJECT"]);
        let (next, rotated) = Policy::validate(&doc)?;
        ensure!(next == policy && !rotated.owned_by(process.id()));
        let replacement = Policy::validate(&doc)?.1;
        doc["tun"]["enable"] = false.into();
        let mut invalid = doc.clone();
        invalid["rules"] = json!(["INVALID-RULE,REJECT"]);
        ensure!(!changes.change(Some(replacement), || api.reload(invalid), verify, Ok)?);
        ensure!(
            changes.open() && listeners.owned_by(process.id()) && !rotated.owned_by(process.id())
        );
        drop(next_gateway);
        ensure!(changes.change(Some(rotated), || api.reload(doc.clone()), verify, Ok)?);
        api.check(&policy, false)?;
        ensure!(changes.open() && !listeners.owned_by(process.id()));
        ensure!(changes.change(None, || api.patch(&patch), verify, Ok)?);
        ensure!(get("/rules")?["rules"][0]["payload"] == "test.invalid");
        ensure!(fs::read(&work.config)? == initial);
        Ok(())
    })();
    process.stop()?;
    ensure!(!process.running()? && work.finish(&policy, false) && !work.dir.try_exists()?);
    result
}

#[test]
#[ignore = "sandboxed core; ephemeral inline credentials, no network egress or TUN"]
fn inline_outbound_formats_and_same_name_replacements() -> Result<()> {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use rcgen::PublicKeyData;
    use std::collections::BTreeSet;

    // Use an ephemeral SEC1 EC key for MASQUE. Keep both keys in memory
    // only, with no keychain, user config, diagnostic output or files.
    let key = Command::new("/usr/bin/openssl")
        .env_clear()
        .env("OPENSSL_CONF", "/dev/null")
        .args([
            "ecparam",
            "-name",
            "prime256v1",
            "-genkey",
            "-noout",
            "-outform",
            "DER",
        ])
        .output()?;
    ensure!(key.status.success());
    let private = zeroize::Zeroizing::new(key.stdout);
    let peer = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()])?;
    let Fixture {
        mut process,
        mut work,
        api,
        policy,
        mut doc,
        initial,
        temp: _temp,
        ..
    } = start("mixed", false, None)?;
    let mut payload = json!([
        {"name":"Masque","type":"masque","server":"127.0.0.1","port":1,"network":"h3-l4proxy",
         "private-key":STANDARD.encode(&*private),"public-key":STANDARD.encode(peer.signing_key.subject_public_key_info())},
        {"name":"LocalTLS","type":"http","server":"127.0.0.1","port":1,"tls":true,
         "certificate":peer.cert.pem(),"private-key":peer.signing_key.serialize_pem()},
        {"name":"Relay","type":"gost-relay","server":"127.0.0.1","port":1},
        {"name":"Quic","type":"shadowquic","server":"127.0.0.1","port":1,"username":"test","password":"test"},
        {"name":"LocalDNS","type":"dns"},
        {"name":"Again","type":"rematch","target-rematch-name":"test"},
        {"name":"Deny","type":"reject"},
        {"name":"Same","type":"socks5","server":"127.0.0.1","port":1,"username":"test","password":"one"}
    ]);
    let expected = payload.as_array().unwrap();
    let names: Vec<_> = expected.iter().map(|row| row["name"].clone()).collect();
    doc["proxy-groups"] = json!([{"type":"select","name":"Choice","use":["Test"]}]);
    doc["rules"] = json!(["MATCH,REJECT"]);
    let mut old = BTreeSet::new();
    for password in ["one", "two", "one"] {
        payload[names.len() - 1]["password"] = password.into();
        doc["proxy-providers"] =
            json!({"Test":{"type":"inline","health-check":{"enable":false},"payload":payload}});
        let (expected, listeners) = Policy::validate(&doc)?;
        ensure!(expected == policy);
        let mut next = doc.clone();
        next["tun"]["enable"] = false.into();
        ensure!(api.reload(next)?, "Core rejected inline outbounds");
        api.check(&policy, false)?;
        ensure!(listeners.owned_by(process.id()));
        let providers = api.read("/providers/proxies", IO)?;
        let nodes = providers["providers"]["Test"]["proxies"]
            .as_array()
            .context("Missing outbounds")?;
        ensure!(nodes.len() == names.len());
        for (node, name) in nodes.iter().zip(&names) {
            ensure!(&node["name"] == name && node.get("all").is_none());
            let id = uuid::Uuid::parse_str(node["id"].as_str().context("Missing ID")?)?;
            ensure!(id.get_version_num() == 4 && old.insert(id));
        }
        ensure!(fs::read(&work.config)? == initial);
    }
    process.stop()?;
    ensure!(work.finish(&policy, false) && !work.dir.try_exists()?);
    Ok(())
}

#[test]
#[ignore = "sandboxed private controller; synthetic inline providers, no TUN or network egress"]
fn a_proxy_snapshot_is_filtered_and_replaced_only_by_a_checked_reload() -> Result<()> {
    let Fixture {
        mut process,
        mut work,
        api,
        policy,
        mut doc,
        initial,
        temp: _temp,
        ..
    } = start("mixed", false, None)?;
    let changes = Changes::new(Policy::validate(&doc)?.1);
    let apply = |mut next: Value| -> Result<bool> {
        let (expected, ports) = Policy::validate(&next)?;
        ensure!(expected == policy);
        next["tun"]["enable"] = false.into();
        changes.change(
            Some(ports),
            || api.reload(next).context("Apply provider snapshot"),
            |listeners| {
                api.check(&policy, false)
                    .context("Verify disabled policy")?;
                ensure!(listeners.owned_by(process.id()));
                Ok(())
            },
            Ok,
        )
    };
    let snapshot = |names: &[&str]| -> Result<()> {
        let providers = relay(&api, "GET", "/providers/proxies", None, 200)
            .context("Read provider snapshot")?;
        let feed = &providers["providers"]["Region"];
        ensure!(
            feed["vehicleType"]
                .as_str()
                .is_some_and(|v| v.eq_ignore_ascii_case("inline"))
        );
        let nodes = feed["proxies"]
            .as_array()
            .context("Missing provider nodes")?;
        ensure!(nodes.len() == names.len());
        let selector =
            relay(&api, "GET", "/proxies/Choice", None, 200).context("Read provider selection")?;
        ensure!(selector["all"] == json!(names));
        for (node, name) in nodes.iter().zip(names) {
            ensure!(node["name"] == *name && node["type"] == "Direct");
        }
        Ok(())
    };
    doc["proxy-providers"] = json!({"Region":{
        "type":"inline","filter":"^Node","exclude-filter":"hidden","exclude-type":"reject",
        "override":{"additional-prefix":"Group/","additional-suffix":"!"},
        "health-check":{"enable":false},
        "payload":[{"type":"direct","name":"Node1"},{"type":"direct","name":"Node1"},
            {"type":"reject","name":"Node2"},{"type":"direct","name":"Node-hidden"},
            {"type":"direct","name":"Other"},{"type":"direct","name":"Node3"}]
    }});
    doc["proxy-groups"] = json!([{"type":"select","name":"Choice","use":["Region"]}]);
    doc["rules"] = json!(["MATCH,Choice"]);
    ensure!(apply(doc.clone()).context("Initial snapshot")?);
    snapshot(&["Group/Node1!", "Group/Node3!"])?;
    ensure!(relay(&api, "PUT", "/providers/proxies/Region", None, 204).is_err());
    let mut rejected = doc.clone();
    rejected["proxy-providers"]["Region"]["filter"] = "^Missing".into();
    ensure!(!apply(rejected).context("Rejected snapshot")? && changes.open());
    snapshot(&["Group/Node1!", "Group/Node3!"])?;
    doc["proxy-providers"]["Region"]["payload"] = json!([{"type":"direct","name":"Node4"}]);
    ensure!(apply(doc).context("Replacement snapshot")?);
    snapshot(&["Group/Node4!"])?;
    ensure!(fs::read(&work.config)? == initial);
    process.stop()?;
    ensure!(work.finish(&policy, false) && !work.dir.try_exists()?);
    Ok(())
}

#[test]
#[ignore = "disabled sandboxed Mihomo; synthetic reload with an occupied gateway"]
fn partial_reload_revokes_the_session_even_after_http_success() -> Result<()> {
    let Fixture {
        mut process,
        mut work,
        api,
        policy,
        mut doc,
        temp: _temp,
        next_gateway,
        ..
    } = start("mixed", true, None)?;
    let (_, initial) = Policy::validate(&doc)?;
    let changes = Changes::new(initial);
    doc["listeners"] = json!([gateway(next_gateway.local_addr()?.port())?]);
    doc["rules"] = json!(["DOMAIN,changed.invalid,REJECT", "MATCH,REJECT"]);
    let (_, replacement) = Policy::validate(&doc)?;
    doc["tun"]["enable"] = false.into();
    let mut accepted = false;
    let result = changes.change(
        Some(replacement),
        || {
            accepted = api.reload(doc)?;
            Ok(accepted)
        },
        |ports| {
            api.check(&policy, false)?;
            ensure!(ports.owned_by(process.id()), "Missing listener");
            Ok(())
        },
        Ok,
    );
    ensure!(accepted && result.is_err() && !changes.open());
    ensure!(api.read("/rules", IO)?["rules"][0]["payload"] == "changed.invalid");
    ensure!(
        changes
            .change(None, || panic!("unexpected second write"), |_| Ok(()), Ok)
            .is_err()
    );
    process.stop()?;
    ensure!(work.finish(&policy, false) && !work.dir.try_exists()?);
    ensure!(next_gateway.local_addr()?.ip().is_loopback());
    Ok(())
}

#[test]
#[ignore = "conflicts on random loopback ports only; disabled sandboxed Mihomo"]
fn another_owners_listener_never_completes_a_partial_start() -> Result<()> {
    for conflict in 0..5 {
        let Fixture {
            mut process,
            mut work,
            api,
            policy,
            doc,
            blocker,
            temp: _temp,
            ..
        } = start("mixed", false, Some(conflict))?;
        let (_, listeners) = Policy::validate(&doc)?;
        let held = blocker.context("Missing listener")?;
        ensure!(held.tcp.is_some() != held.udp.is_some());
        // Wait for a different, unblocked listener. This distinguishes a
        // genuine partial startup from a process still parsing its config.
        let mut other = doc.clone();
        match conflict {
            0 => {
                other["mixed-port"] = doc["socks-port"].clone();
                other.as_object_mut().unwrap().shift_remove("socks-port");
            }
            1 => {
                other.as_object_mut().unwrap().shift_remove("port");
            }
            2 => {
                other.as_object_mut().unwrap().shift_remove("socks-port");
            }
            3 => {
                other["dns"].as_object_mut().unwrap().shift_remove("listen");
            }
            _ => {
                other.as_object_mut().unwrap().shift_remove("listeners");
            }
        }
        let (_, rest) = Policy::validate(&other)?;
        ensure!(
            settle(IO, || rest.owned_by(process.id())),
            "Partial startup failed: {conflict}"
        );
        ensure!(process.running()? && api.read("/configs", IO)?["tun"]["enable"] == false);
        ensure!(
            !listeners.owned_by(process.id()),
            "Accepted occupied port: {conflict}"
        );
        process.stop()?;
        ensure!(work.finish(&policy, false) && !work.dir.try_exists()?);
        ensure!(
            held.tcp
                .as_ref()
                .map(TcpListener::local_addr)
                .or_else(|| held.udp.as_ref().map(UdpSocket::local_addr))
                .unwrap()?
                .port()
                == held.number
        );
    }
    Ok(())
}

#[test]
#[ignore = "sandboxed ordinary process; no network changes or system service"]
fn inherited_lock_and_crash_journal_outlive_the_original_supervisor() -> Result<()> {
    let Fixture {
        mut process,
        work,
        api,
        policy,
        temp,
        ..
    } = start("mixed", true, None)?;
    // A developer workstation may already have a different VPN using the
    // same Fake IP range. Record the read-only precondition while the
    // sandboxed child is disabled. Never take over or remove that device.
    let baseline = Audit::new(policy.clone())?.before().is_ok();
    let root = temp.path().canonicalize()?;
    let dir = work.dir.clone();
    let config = work.config.clone();
    let socket = work.controller.clone();
    api.check(&policy, false)?;
    // Simulate loss immediately after publishing intent. Never send PATCH.
    work.arm(&policy)?;
    // Release all supervisor handles except the test harness's child wait
    // handle. The real, exec'd Mihomo must hold the only remaining lock.
    drop((work, api));
    ensure!(
        assets::lock(&root).is_err(),
        "The core did not inherit the lifetime lock"
    );
    ensure!(assets::recover_at(&root, |_| panic!("child still alive")).is_err());
    ensure!(config.is_file() && process.running()?);
    // SAFETY: this is our unreaped direct child. A stopped child will not
    // respond to SIGTERM; exercise the same bounded escalation as the service.
    ensure!(unsafe { libc::kill(process.id() as i32, libc::SIGSTOP) } == 0);
    ensure!(settle(IO, || {
        let mut status = 0;
        // SAFETY: wait only for this direct child, retaining its process identity.
        unsafe {
            libc::waitpid(
                process.id() as i32,
                &mut status,
                libc::WUNTRACED | libc::WNOHANG,
            ) > 0
                && libc::WIFSTOPPED(status)
        }
    }));
    process.stop()?;
    ensure!(!process.running()? && platform::controller(&socket, process.id(), IO).is_err());
    drop(assets::lock(&root)?);
    // The Darwin test path is deliberately short while the Unix socket is in
    // use. Recover the exact same files using the production directory shape.
    let old = root.join(format!("session-{}", uuid::Uuid::new_v4().simple()));
    fs::rename(dir, &old)?;
    ensure!(
        assets::recover_at(&root, |audit| {
            assert_eq!(audit.policy.adapter, policy.adapter);
            assert!(audit.policy.ipv6);
            false
        })
        .is_err()
    );
    ensure!(fs::read_dir(&old)?.count() == 1 && old.join("device.json").is_file());
    let recovered = assets::recover_at(&root, Audit::removed);
    ensure!(
        recovered.is_ok() == baseline,
        "Host network precondition changed"
    );
    if !baseline {
        // The live observation must keep the journal when a conflict is
        // present. Only simulate its later resolution in this temporary tree.
        ensure!(fs::read_dir(&old)?.count() == 1 && old.join("device.json").is_file());
        assets::recover_at(&root, |audit| audit.policy.adapter == policy.adapter)?;
    }
    ensure!(!old.try_exists()? && fs::read_dir(&root)?.count() == 1);
    assets::recover_at(&root, |_| panic!("nothing left to recover"))?;
    Ok(())
}

#[test]
#[ignore = "sandboxed, verified macOS Mihomo; private Unix controller and random loopback only"]
fn disabled_start_private_relay_reload_and_stop() -> Result<()> {
    for stack in ["mixed", "mips", "system", "gvisor"] {
        for ipv6 in [false, true] {
            sample(stack, ipv6).with_context(|| format!("stack={stack}, ipv6={ipv6}"))?;
        }
    }
    Ok(())
}
