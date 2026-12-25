use super::*;
use jetclash::{
    rules::{
        Binding, Layout, Placement,
        impact::{Match, Membership, Outcome},
    },
    worker::{RuleChange, RuleImpact},
};
use std::sync::atomic::AtomicBool;

fn binding(cidr: &str) -> Result<Binding> {
    let body = format!("payload:\n  - {cidr}\n");
    Ok(Binding {
        snapshot: serde_json::from_value(serde_json::json!({
            "source": "lan",
            "downloaded": now(),
            "sha256": jetclash_updates::digest(body.as_bytes()),
            "body": body,
        }))?,
        target: "Route".into(),
        placement: Placement::First,
        enabled: true,
    })
}

fn start(rows: Vec<Binding>) -> Result<Session> {
    let mut profile = Profile::local(
        "Loopback",
        yaml("Route").replace("MATCH,Route", "MATCH,DIRECT"),
    );
    profile.rule_library = rows;
    Session::start(vec![profile])
}

pub(super) fn proposal(w: &Session) -> Result<Arc<RuleChange>> {
    Ok(Arc::new(RuleChange::new(
        w.state.clone(),
        w.core.instance.context("missing core instance")?,
        vec![binding("127.0.0.1/32")?],
        "lan",
        &Layout::from_state(&w.state)?,
    )?))
}

fn impact(w: &mut Session, command: Command) -> Result<Arc<RuleImpact>> {
    let ticket = w.client.send(command)?;
    w.finish(ticket)?.map_err(anyhow::Error::msg)?;
    let result = w
        .impacts
        .remove(&ticket)
        .context("missing impact before Done")?;
    assert!(result.current(&w.state, &w.core));
    Ok(result)
}

pub(super) fn preview(w: &mut Session) -> Result<Arc<RuleImpact>> {
    let change = proposal(w)?;
    impact(w, Command::PreviewImpact(change, Arc::default()))
}

// Keep both halves open until the comparison has read the live tracker.
fn request(w: &Session, feed: &Feed) -> Result<(TcpStream, TcpStream)> {
    let mut client = TcpStream::connect((HOST, w.core.mixed))?;
    write!(
        client,
        "GET {} HTTP/1.1\r\nHost: {}\r\n\r\n",
        feed.url()?,
        feed.0.local_addr()?
    )?;
    Ok((client, feed.request()?))
}

#[test]
#[ignore = "requires bundled stable Mihomo"]
fn first_apply_distinguishes_surviving_and_fresh_trackers_then_undoes() -> Result<()> {
    let feed = Feed::bind()?;
    let mut w = start(vec![])?;
    let _old = request(&w, &feed)?;
    let before = preview(&mut w)?;
    assert!(before.change().previous().is_none());
    assert!(before.applied_at().is_none() && before.observations().is_none());
    assert_eq!(before.baseline().connections(), 1);
    let target = &before.baseline().targets[0];
    assert_eq!(target.membership(), Membership::Added);
    let route = target
        .routes
        .counts
        .keys()
        .next()
        .context("missing original route")?;
    assert_eq!(route.rule, "Match");
    assert!(route.payload.is_empty());
    assert_eq!(route.chain, ["DIRECT"]);
    let provider = before.change().candidate().snapshot.provider();
    let applied = impact(&mut w, Command::ApplyImpact(before.clone()))?;
    assert!(!before.current(&w.state, &w.core));
    assert!(applied.applied_at().context("missing apply timestamp")? >= before.baseline().captured);
    assert!(applied.observations().is_none());
    assert_eq!(
        w.state.active().rule_library[0].snapshot.provider(),
        provider
    );
    let old = impact(&mut w, Command::CheckImpact(applied, Arc::default()))?;
    let (_, rows) = old.observations().context("missing first check")?;
    assert_eq!(rows[0].old, 1);
    assert_eq!(target.outcome(&rows[0]), Outcome::OldOnly);
    assert_eq!(old.baseline().matched(&rows[0]), Match::Unknown);

    let _fresh = request(&w, &feed)?;
    let checked = impact(&mut w, Command::CheckImpact(old, Arc::default()))?;
    let (_, rows) = checked.observations().context("missing second check")?;
    assert_eq!(rows[0].old, 1);
    assert_eq!(rows[0].new.total(), 1);
    assert_eq!(target.outcome(&rows[0]), Outcome::Changed);
    assert_eq!(checked.baseline().matched(&rows[0]), Match::ThisList);
    let route = rows[0]
        .new
        .counts
        .keys()
        .next()
        .context("missing new route")?;
    assert_eq!(route.rule, "RuleSet");
    assert_eq!(route.payload, provider);
    assert_eq!(route.chain, ["DIRECT", "Route"]);
    w.run(Command::UndoImpact(checked.clone()))?;
    assert!(!checked.current(&w.state, &w.core));
    assert!(w.api().providers()?.iter().all(|p| p.name != provider));
    assert!(w.reopen()?.active().rule_library.is_empty());
    Ok(())
}

#[test]
#[ignore = "requires bundled stable Mihomo"]
fn undo_restores_enabled_or_disabled_snapshot_and_policy() -> Result<()> {
    for enabled in [true, false] {
        let mut previous = binding("127.0.0.2/32")?;
        previous.enabled = enabled;
        previous.target = "DIRECT".into();
        previous.placement = Placement::BeforeMatch;
        let original = vec![previous];
        let mut w = start(original.clone())?;
        let rules = w.api().rules()?;
        let before = preview(&mut w)?;
        assert!(before.change().previous() == original.first());
        let applied = impact(&mut w, Command::ApplyImpact(before))?;
        let provider = applied.change().candidate().snapshot.provider();
        assert!(w.api().providers()?.iter().any(|p| p.name == provider));
        w.run(Command::UndoImpact(applied))?;
        assert!(w.api().rules()?.iter().eq(rules.iter()));
        let live = w.api().providers()?;
        assert!(live.iter().all(|p| p.name != provider));
        assert_eq!(
            live.iter()
                .any(|p| p.name == original[0].snapshot.provider()),
            enabled
        );
        assert!(w.reopen()?.active().rule_library == original);
    }
    Ok(())
}

#[test]
#[ignore = "requires bundled stable Mihomo"]
fn cancellation_and_route_changes_reject_obsolete_evidence() -> Result<()> {
    let mut w = start(vec![])?;
    let cancelled = Arc::new(AtomicBool::new(true));
    w.rejected(Command::PreviewImpact(proposal(&w)?, cancelled.clone()))?;
    let before = preview(&mut w)?;
    w.run(Command::Mode(Mode::Direct))?;
    w.run(Command::Mode(Mode::Rule))?;
    assert!(!before.current(&w.state, &w.core));
    w.rejected(Command::ApplyImpact(before))?;
    let fresh = preview(&mut w)?;
    let applied = impact(&mut w, Command::ApplyImpact(fresh))?;
    w.rejected(Command::CheckImpact(applied.clone(), cancelled))?;
    assert!(applied.current(&w.state, &w.core));
    w.run(Command::Mode(Mode::Direct))?;
    w.run(Command::Mode(Mode::Rule))?;
    w.rejected(Command::CheckImpact(applied.clone(), Arc::default()))?;
    w.rejected(Command::UndoImpact(applied))?;
    assert!(w.impacts.is_empty());
    assert_eq!(w.reopen()?.active().rule_library.len(), 1);
    Ok(())
}

#[test]
#[ignore = "requires bundled stable Mihomo"]
fn external_mode_drift_during_confirmation_invalidates_only_the_expired_experiment() -> Result<()> {
    let mut w = start(vec![])?;
    let before = preview(&mut w)?;
    let previous = w.state.encode()?;
    let rules = w.api().rules()?;
    w.api().set_mode("direct")?;
    w.rejected(Command::ApplyImpact(before.clone()))?;
    assert_eq!(w.api().mode()?, "direct");
    assert!(w.api().rules()?.iter().eq(rules.iter()));
    assert!(previous == w.state.encode()?);
    assert!(!before.current(&w.state, &w.core));
    w.api().set_mode("rule")?;
    w.rejected(Command::ApplyImpact(before))?;
    let current = preview(&mut w)?;
    let applied = impact(&mut w, Command::ApplyImpact(current))?;
    w.api().set_mode("direct")?;
    w.rejected(Command::UndoImpact(applied.clone()))?;
    assert!(!applied.current(&w.state, &w.core));
    w.api().set_mode("rule")?;
    w.rejected(Command::UndoImpact(applied))?;
    assert_eq!(w.reopen()?.active().rule_library.len(), 1);
    Ok(())
}

#[test]
#[ignore = "requires bundled stable Mihomo"]
fn rule_apply_and_undo_preserve_dashboard_choices() -> Result<()> {
    let feed = Feed::bind()?;
    let yaml = yaml("Route").replace(
        "rules:",
        &format!("  - name: Auto\n    type: fallback\n    url: {}\n    interval: 0\n    proxies: [DIRECT, REJECT]\nrules:", feed.url()?),
    );
    let mut profile = Profile::local("Loopback", yaml);
    profile.selected.insert("Route".into(), "DIRECT".into());
    let mut w = Session::start(vec![profile])?;
    let pinned = |w: &Session| -> Result<bool> {
        Ok(w.api()
            .proxies()?
            .into_iter()
            .find(|g| g.name == "Auto")
            .context("missing Auto")?
            .pinned)
    };
    let before = preview(&mut w)?;
    w.api().select("Route", "REJECT")?;
    w.api().select("Auto", "DIRECT")?;
    w.api().set_log_level("error")?;
    assert_eq!(w.live("Route")?, "REJECT");
    assert!(pinned(&w)?);
    let applied = impact(&mut w, Command::ApplyImpact(before))?;
    assert_eq!(w.live("Route")?, "REJECT");
    assert!(pinned(&w)?);
    assert_eq!(w.api().config()?.log_level, "error");
    w.api().unpin("Auto")?;
    w.api().set_log_level("debug")?;
    w.run(Command::UndoImpact(applied))?;
    assert_eq!(w.live("Route")?, "REJECT");
    assert!(!pinned(&w)?);
    assert_eq!(w.api().config()?.log_level, "debug");
    assert_eq!(w.reopen()?.active().selected["Route"], "DIRECT");
    Ok(())
}

#[test]
#[ignore = "requires bundled stable Mihomo"]
fn approved_rules_keep_live_mode_without_leaking_choices_to_another_profile() -> Result<()> {
    let first = Profile::local("First", yaml("Route"));
    let mut second = Profile::local("Second", yaml("Route"));
    second.selected.insert("Route".into(), "DIRECT".into());
    let id = second.id;
    let mut w = Session::start(vec![first, second])?;
    let row = binding("127.0.0.1/32")?;
    let approval = Layout::from_state(&w.state)?.approve(&row, 1);
    w.api().set_mode("global")?;
    w.api().select("Route", "REJECT")?;
    w.run(Command::ApplyRules(
        w.state.clone(),
        vec![row],
        Some(approval),
    ))?;
    assert_eq!(w.api().mode()?, "global");
    assert_eq!(w.live("Route")?, "REJECT");
    w.run(Command::Activate(id))?;
    assert_eq!(w.api().mode()?, "rule");
    assert_eq!(w.live("Route")?, "DIRECT");
    Ok(())
}

#[test]
#[ignore = "requires bundled stable Mihomo"]
fn failed_apply_rolls_back_provider_without_publishing_impact() -> Result<()> {
    let mut w = start(vec![])?;
    let before = preview(&mut w)?;
    w.api().select("Route", "REJECT")?;
    w.api().set_log_level("error")?;
    let provider = before.change().candidate().snapshot.provider();
    let state = w.root.path().join("state.json");
    let held = w.root.path().join("held.json");
    fs::rename(&state, &held)?;
    fs::create_dir(&state)?;
    w.rejected(Command::ApplyImpact(before))?;
    fs::remove_dir(&state)?;
    fs::rename(&held, &state)?;
    assert!(w.impacts.is_empty());
    assert_eq!(w.live("Route")?, "REJECT");
    assert_eq!(w.api().config()?.log_level, "error");
    assert!(w.api().providers()?.iter().all(|p| p.name != provider));
    assert!(w.reopen()?.active().rule_library.is_empty());
    Ok(())
}
