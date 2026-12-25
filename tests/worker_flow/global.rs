use super::*;

fn start() -> Result<Session> {
    // Neither selector reaches a proxy until the saved Exit choice is replayed.
    let mut profile = Profile::local(
        "Loopback",
        r#"proxies:
  - {name: Local, type: socks5, server: 127.0.0.1, port: 1}
proxy-groups:
  - {name: Route, type: select, proxies: [Exit, DIRECT]}
  - {name: Exit, type: select, proxies: [DIRECT, Local]}
rules: ['MATCH,Route']
"#,
    );
    profile.selected.insert("Exit".into(), "Local".into());
    Session::start(vec![profile])
}

fn check_global(w: &mut Session, choice: &str) -> Result<()> {
    assert_eq!(w.api().mode()?, "global");
    assert_eq!(w.live("GLOBAL")?, choice);
    assert_eq!(w.live("Route")?, "Exit");
    assert_eq!(w.live("Exit")?, "Local");
    w.until("GLOBAL group snapshot", |s| {
        s.groups.get("GLOBAL").is_some_and(|n| n == choice)
            && s.groups.get("Route").is_some_and(|n| n == "Exit")
            && s.groups.get("Exit").is_some_and(|n| n == "Local")
    })
}

#[test]
#[ignore = "requires bundled stable Mihomo"]
fn automatic_choice_follows_restored_chain_without_saving_a_pin() -> Result<()> {
    let mut w = start()?;
    assert_eq!(w.api().mode()?, "rule");
    assert_eq!(w.live("GLOBAL")?, "DIRECT");
    let saved = w.state.active().selected.clone();
    assert!(!saved.contains_key("GLOBAL"));
    w.run(Command::Mode(Mode::Global))?;
    check_global(&mut w, "Route")?;
    assert_eq!(w.state.active().selected, saved);
    w.run(Command::Stop)?;
    w.groups.clear();
    w.run(Command::Start)?;
    check_global(&mut w, "Route")?;
    let state = w.reopen()?;
    assert_eq!(state.network.mode, Mode::Global);
    assert_eq!(state.active().selected, saved);
    Ok(())
}

#[test]
#[ignore = "requires bundled stable Mihomo"]
fn first_global_entry_after_rule_apply() -> Result<()> {
    first_global_after_rule_change(false)
}

#[test]
#[ignore = "requires bundled stable Mihomo"]
fn first_global_entry_after_rule_apply_rollback() -> Result<()> {
    first_global_after_rule_change(true)
}

fn first_global_after_rule_change(rollback: bool) -> Result<()> {
    for dashboard in [None, Some("REJECT")] {
        let mut w = start()?;
        let saved = w.state.active().selected.clone();
        assert!(!saved.contains_key("GLOBAL"));
        assert_eq!(w.live("GLOBAL")?, "DIRECT");
        let before = impact::preview(&mut w)?;
        let provider = before.change().candidate().snapshot.provider();
        if let Some(choice) = dashboard {
            w.api().select("GLOBAL", choice)?;
        }
        let apply = Command::ApplyImpact(before);
        if rollback {
            // Fail the store commit after Mihomo has loaded the new rules.
            let state = w.root.path().join("state.json");
            let held = w.root.path().join("held.json");
            fs::rename(&state, &held)?;
            fs::create_dir(&state)?;
            w.rejected(apply)?;
            fs::remove_dir(&state)?;
            fs::rename(&held, &state)?;
            assert!(w.impacts.is_empty());
        } else {
            w.run(apply)?;
        }
        assert_eq!(
            w.api().providers()?.iter().any(|p| p.name == provider),
            !rollback
        );
        assert_eq!(w.api().mode()?, "rule");
        assert_eq!(w.live("GLOBAL")?, dashboard.unwrap_or("DIRECT"));
        assert_eq!(w.state.active().selected, saved);
        w.run(Command::Mode(Mode::Global))?;
        check_global(&mut w, dashboard.unwrap_or("Route"))?;
        let state = w.reopen()?;
        assert_eq!(state.network.mode, Mode::Global);
        assert_eq!(state.active().rule_library.is_empty(), rollback);
        assert_eq!(state.active().selected, saved);
    }
    Ok(())
}

#[test]
#[ignore = "requires bundled stable Mihomo"]
fn explicit_builtins_survive_mode_switch_and_restart() -> Result<()> {
    for choice in ["DIRECT", "REJECT"] {
        let mut w = start()?;
        w.run(Command::Mode(Mode::Global))?;
        check_global(&mut w, "Route")?;
        w.run(select("GLOBAL", choice))?;
        assert_eq!(w.state.active().selected["GLOBAL"], choice);
        w.run(Command::Mode(Mode::Rule))?;
        assert_eq!(w.api().mode()?, "rule");
        w.run(Command::Mode(Mode::Global))?;
        check_global(&mut w, choice)?;
        w.run(Command::Stop)?;
        w.groups.clear();
        w.run(Command::Start)?;
        check_global(&mut w, choice)?;
        let state = w.reopen()?;
        assert_eq!(state.active().selected["GLOBAL"], choice);
        assert_eq!(state.active().selected["Exit"], "Local");
    }
    Ok(())
}

#[test]
#[ignore = "requires bundled stable Mihomo"]
fn failed_mode_save_rolls_back_global_and_allows_retry() -> Result<()> {
    let mut w = start()?;
    assert_eq!(w.live("GLOBAL")?, "DIRECT");
    let route = w.root.path().join("routing.json");
    fs::create_dir(&route)?;
    w.rejected(Command::Mode(Mode::Global))?;
    fs::remove_dir(&route)?;
    assert_eq!(w.api().mode()?, "rule");
    assert_eq!(w.live("GLOBAL")?, "DIRECT");
    assert_eq!(w.live("Exit")?, "Local");
    w.run(Command::Mode(Mode::Global))?;
    check_global(&mut w, "Route")?;
    let held = w.root.path().join("held.json");
    fs::rename(&route, &held)?;
    fs::create_dir(&route)?;
    w.rejected(select("GLOBAL", "REJECT"))?;
    fs::remove_dir(&route)?;
    fs::rename(&held, &route)?;
    assert_eq!(w.live("GLOBAL")?, "Route");
    assert!(w.selections.is_empty());
    assert!(!w.reopen()?.active().selected.contains_key("GLOBAL"));
    Ok(())
}

#[test]
#[ignore = "requires bundled stable Mihomo"]
fn builtins_only_leave_global_at_its_default() -> Result<()> {
    let mut w = Session::start(vec![Profile::local("Local", yaml("Route"))])?;
    assert_eq!(w.live("GLOBAL")?, "DIRECT");
    w.run(Command::Mode(Mode::Global))?;
    assert_eq!(w.api().mode()?, "global");
    assert_eq!(w.live("GLOBAL")?, "DIRECT");
    assert!(!w.reopen()?.active().selected.contains_key("GLOBAL"));
    Ok(())
}
