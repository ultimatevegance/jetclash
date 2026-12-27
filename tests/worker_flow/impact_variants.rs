use super::*;
use jetclash::{
    rules::{
        Binding, Layout, Placement,
        impact::{Match, Membership, Outcome, Route, Routes},
    },
    worker::{RuleChange, RuleImpact},
};

fn binding(source: &str, entry: &str) -> Result<Binding> {
    let body = format!("payload:\n  - {entry}\n");
    Ok(Binding {
        snapshot: serde_json::from_value(serde_json::json!({
            "source": source,
            "downloaded": now(),
            "sha256": jetclash_updates::digest(body.as_bytes()),
            "body": body,
        }))?,
        target: "Route".into(),
        placement: Placement::First,
        enabled: true,
    })
}

fn request(w: &Session, feed: &Feed, host: &str) -> Result<(TcpStream, TcpStream)> {
    use socket2::{Domain, Protocol, Socket, Type};
    use std::net::SocketAddrV4;

    let authority = format!("{host}:{}", feed.0.local_addr()?.port());
    // Linux connect() may reuse a source port in TIME_WAIT for another
    // destination. Mihomo looks up the process by source IP and port only.
    // Reserve an unused loopback port before connecting, without SO_REUSEADDR.
    let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
    socket.bind(&SocketAddrV4::new(HOST, 0).into())?;
    socket.connect(&SocketAddrV4::new(HOST, w.core.mixed).into())?;
    let mut client = TcpStream::from(socket);
    write!(
        client,
        "GET http://{authority}/feed?token={TOKEN} HTTP/1.1\r\nHost: {authority}\r\n\r\n"
    )?;
    Ok((client, feed.request()?))
}

fn impact(w: &mut Session, command: Command) -> Result<Arc<RuleImpact>> {
    let ticket = w.client.send(command)?;
    w.finish(ticket)?.map_err(anyhow::Error::msg)?;
    let result = w.impacts.remove(&ticket).context("missing impact")?;
    assert!(result.current(&w.state, &w.core));
    Ok(result)
}

fn apply(w: &mut Session, candidate: Binding) -> Result<Arc<RuleImpact>> {
    let id = candidate.source().id;
    let change = RuleChange::new(
        w.state.clone(),
        w.core.instance.context("missing core instance")?,
        vec![candidate],
        id,
        &Layout::from_state(&w.state)?,
    )?;
    let preview = impact(w, Command::PreviewImpact(Arc::new(change), Arc::default()))?;
    assert_eq!(preview.baseline().connections(), 1);
    assert_eq!(preview.baseline().targets.len(), 1);
    impact(w, Command::ApplyImpact(preview))
}

fn single(routes: &Routes) -> Result<&Route> {
    assert_eq!(routes.total(), 1);
    routes.counts.keys().next().context("missing route")
}

fn changed(result: &RuleImpact, membership: Membership) -> Result<(&Route, &Route)> {
    let target = &result.baseline().targets[0];
    assert_eq!(target.membership(), membership);
    let (_, rows) = result.observations().context("missing check")?;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].old, 1);
    assert_eq!(target.outcome(&rows[0]), Outcome::Changed);
    assert_eq!(result.baseline().matched(&rows[0]), Match::ThisList);
    let new = single(&rows[0].new)?;
    assert_eq!(new.rule, "RuleSet");
    assert_eq!(new.payload, result.change().candidate().snapshot.provider());
    Ok((single(&target.routes)?, new))
}

#[test]
#[ignore = "requires bundled stable Mihomo"]
fn domain_update_changes_only_the_rule_payload() -> Result<()> {
    const DOMAIN: &str = "feed.impact.invalid";
    let feed = Feed::bind()?;
    let mut profile = Profile::local(
        "Loopback",
        format!("hosts:\n  {DOMAIN}: {HOST}\n{}", yaml("Route")),
    );
    let previous = binding("direct", DOMAIN)?;
    let provider = previous.snapshot.provider();
    profile.rule_library.push(previous);
    let mut w = Session::start(vec![profile])?;
    // Check the effective static mapping before each request, including after reload.
    let connect = |w: &mut Session| -> Result<_> {
        w.run(Command::Preview(w.state.active))?;
        let (_, yaml) = w.preview.take().context("missing preview")?;
        let config: serde_json::Value = serde_saphyr::from_str(&yaml)?;
        assert_eq!(config["hosts"][DOMAIN], HOST.to_string());
        request(w, &feed, DOMAIN)
    };
    let _old = connect(&mut w)?;
    let applied = apply(&mut w, binding("direct", "+.impact.invalid")?)?;
    let _fresh = connect(&mut w)?;
    let result = impact(&mut w, Command::CheckImpact(applied, Arc::default()))?;
    let (old, new) = changed(&result, Membership::Retained)?;
    assert_eq!(old.rule, new.rule);
    assert_eq!(old.payload, provider);
    assert_ne!(old.payload, new.payload);
    assert_eq!(old.chain, ["DIRECT", "Route"]);
    assert_eq!(old.chain, new.chain);
    assert_eq!(old.providers, new.providers);
    Ok(())
}

#[test]
#[ignore = "requires bundled stable Mihomo"]
fn nested_route_changes_only_the_middle_selector() -> Result<()> {
    let feed = Feed::bind()?;
    let mut profile = Profile::local(
        "Loopback",
        "proxies: []
proxy-groups:
  - {name: A, type: select, proxies: [DIRECT]}
  - {name: B, type: select, proxies: [DIRECT]}
  - {name: Route, type: select, proxies: [A, B]}
rules: ['DOMAIN,unused.invalid,REJECT', 'MATCH,DIRECT']
",
    );
    // Move the same list past a rule that cannot match our numeric destination.
    let mut candidate = binding("lan", "127.0.0.1/32")?;
    profile.rule_library.push(candidate.clone());
    candidate.placement = Placement::BeforeMatch;
    let mut w = Session::start(vec![profile])?;
    let _old = request(&w, &feed, "127.0.0.1")?;
    let applied = apply(&mut w, candidate)?;
    w.api().select("Route", "B")?;
    let _fresh = request(&w, &feed, "127.0.0.1")?;
    let result = impact(&mut w, Command::CheckImpact(applied, Arc::default()))?;
    let (old, new) = changed(&result, Membership::Retained)?;
    assert_eq!(old.rule, new.rule);
    assert_eq!(old.payload, new.payload);
    assert_eq!(old.providers, new.providers);
    assert_eq!(old.chain, ["DIRECT", "A", "Route"]);
    assert_eq!(new.chain, ["DIRECT", "B", "Route"]);
    Ok(())
}

#[test]
#[ignore = "requires bundled stable Mihomo"]
fn process_name_requires_evidence_from_the_owned_socket() -> Result<()> {
    let exe = std::env::current_exe()?;
    let name = exe
        .file_name()
        .and_then(|n| n.to_str())
        .context("test binary name")?;
    for mode in ["always", "off"] {
        let feed = Feed::bind()?;
        // Force a lookup even with lazy discovery. A native process rule also
        // independently checks whether Mihomo could identify the socket owner.
        let document = yaml("Route").replace(
            "'MATCH,Route'",
            &format!("'PROCESS-NAME,{name},Route', 'MATCH,Route'"),
        );
        let profile = Profile::local(
            "Loopback",
            format!("find-process-mode: '{mode}'\n{document}"),
        );
        let mut w = Session::start(vec![profile])?;
        w.run(Command::Preview(w.state.active))?;
        let (_, yaml) = w.preview.take().context("missing preview")?;
        let config: serde_json::Value = serde_saphyr::from_str(&yaml)?;
        assert_eq!(config["find-process-mode"], mode);
        let _old = request(&w, &feed, "127.0.0.1")?;
        let live = w.api().connections()?.items;
        assert_eq!(live.len(), 1);
        let observed = !live[0].process.is_empty();
        eprintln!("find-process-mode={mode}: socket owner observed={observed}");
        // The native Linux integration runner can observe this same-user
        // loopback socket through inet_diag and /proc. Require positive
        // coverage there; other platforms may legitimately withhold owners.
        #[cfg(target_os = "linux")]
        if mode == "always" {
            ensure!(observed, "Linux fixture did not identify its own socket");
        }
        if mode == "off" {
            assert!(!observed);
        }
        if observed || live[0].rule != "Match" {
            assert_eq!(live[0].process, name);
            assert_eq!(live[0].rule, "ProcessName");
        }
        let candidate = binding("applications", &format!("PROCESS-NAME,{name}"))?;
        let applied = apply(&mut w, candidate)?;
        let _fresh = request(&w, &feed, "127.0.0.1")?;
        let result = impact(&mut w, Command::CheckImpact(applied, Arc::default()))?;
        let target = &result.baseline().targets[0];
        if observed {
            let current = w.api().connections()?.items;
            assert_eq!(current.len(), 2);
            let fresh = current
                .iter()
                .find(|row| row.id != live[0].id)
                .context("missing fresh connection after reload")?;
            ensure!(
                fresh.process == name && fresh.process_path == live[0].process_path,
                "fresh socket owner mismatch: name_present={}, path_present={}, rule={}",
                !fresh.process.is_empty(),
                !fresh.process_path.is_empty(),
                fresh.rule,
            );
            assert_eq!(target.process(), Some(name));
            let (old, new) = changed(&result, Membership::Added)?;
            assert_eq!(old.rule, "ProcessName");
            assert_eq!(old.chain, new.chain);
        } else {
            let live = w.api().connections()?.items;
            assert_eq!(live.len(), 2);
            assert!(
                live.iter()
                    .all(|c| c.process.is_empty() && c.rule == "Match")
            );
            assert_eq!(target.process(), None);
            assert_eq!(target.membership(), Membership::Unknown);
            let (_, rows) = result.observations().context("missing check")?;
            assert_eq!(target.outcome(&rows[0]), Outcome::Unknown);
            assert_eq!(result.baseline().matched(&rows[0]), Match::Unknown);
        }
    }
    Ok(())
}
