use super::*;
use serde_json::Value;

const OVERRIDE: &str = "\
dns:
  ipv6: false
  fallback: []
  respect-rules: true
  nameserver-policy: {}
hosts: {local.invalid: 127.0.0.1}
";

fn profile(rule: &str) -> String {
    format!(
        "{}dns:
  enable: false
  ipv6: true
  nameserver: [127.0.0.1]
  fallback: [127.0.0.1]
  proxy-server-nameserver: [127.0.0.1]
  nameserver-policy: {{'{rule}': 127.0.0.1}}
hosts: {{provider.invalid: 127.0.0.1}}
",
        yaml("Route")
    )
}

fn save(w: &Session, enabled: bool) -> Command {
    Command::ProfileDns {
        expected: w.state.clone(),
        enabled,
        yaml: OVERRIDE.into(),
    }
}

fn check(w: &mut Session, enabled: bool, paused: bool) -> Result<Value> {
    assert_eq!(w.state.active().dns_enabled(&w.state.network), enabled);
    assert_eq!(w.state.active().dns_needs_review(), paused);
    w.run(Command::Preview(w.state.active))?;
    let (_, text) = w.preview.take().context("missing preview")?;
    let cfg: Value = serde_saphyr::from_str(&text)?;
    let dns = &cfg["dns"];
    assert_eq!(dns["enable"], enabled);
    assert_eq!(dns["ipv6"], !enabled);
    assert_eq!(dns["nameserver"][0], "127.0.0.1");
    assert_eq!(dns["proxy-server-nameserver"][0], "127.0.0.1");
    assert_eq!(dns["fallback"].as_array().unwrap().is_empty(), enabled);
    assert_eq!(
        dns["nameserver-policy"].as_object().unwrap().is_empty(),
        enabled
    );
    assert_eq!(cfg["hosts"].get("local.invalid").is_some(), enabled);
    assert_eq!(cfg["hosts"].get("provider.invalid").is_some(), !enabled);
    assert!(dns.get("listen").is_none() && !w.api().config()?.allow_lan);
    assert_eq!(w.live("Route")?, "DIRECT");
    Ok(cfg)
}

#[test]
#[ignore = "requires bundled stable Mihomo and a loopback subscription"]
fn profile_dns_pauses_on_policy_or_source_change_and_requires_new_approval() -> Result<()> {
    let feed = Feed::bind()?;
    let mut remote = feed.remote("First")?;
    let first = profile("+.first.invalid");
    remote.yaml = first.clone().into();
    let id = remote.id;
    let mut w = Session::start(vec![remote])?;
    let network = w.state.network.clone();
    let refresh = |w: &mut Session, body: &str| -> Result<()> {
        let ticket = w.client.send(Command::Update(Some(id)))?;
        respond(feed.request()?, 200, body, 10)?;
        w.finish(ticket)?.map_err(anyhow::Error::msg)
    };
    check(&mut w, false, false)?;
    w.run(save(&w, true))?;
    check(&mut w, true, false)?;
    assert_eq!(w.state.active().yaml.as_ref(), first);
    refresh(&mut w, &format!("{first}# unrelated comment\n"))?;
    check(&mut w, true, false)?;
    let stale = save(&w, true);
    refresh(&mut w, &profile("+.second.invalid"))?;
    check(&mut w, false, true)?;
    w.rejected(stale)?;
    refresh(&mut w, &first)?;
    check(&mut w, false, true)?;
    w.run(save(&w, true))?;
    let mut changed = w.state.active().clone();
    changed.source.as_mut().unwrap().url = Feed::bind()?.url()?;
    w.run(Command::Edit {
        profile: Box::new(changed),
        previous: Box::new(w.state.active().clone()),
    })?;
    check(&mut w, false, true)?;
    assert!(network == w.state.network);
    let state = w.reopen()?;
    assert!(state.active().dns_needs_review());
    assert_eq!(state.active().network_with_dns(&network).dns_yaml, OVERRIDE);
    Ok(())
}

#[test]
#[ignore = "requires bundled stable Mihomo and isolated TCP/UDP loopback sockets"]
fn dns_listener_conflicts_preserve_the_current_route_and_restore_needs_review() -> Result<()> {
    use std::net::UdpSocket;
    let a = Profile::local("A", profile("+.synthetic.invalid"));
    let b = Profile::local("B", a.yaml.clone());
    let b_id = b.id;
    let mut w = Session::start(vec![a, b])?;
    let initial = w.state.encode()?;
    let reserve = TcpListener::bind((HOST, 0))?;
    let address = reserve.local_addr()?;
    let udp = UdpSocket::bind(address)?;
    let command = |w: &Session| Command::ProfileDns {
        expected: w.state.clone(),
        enabled: true,
        yaml: format!("listen: '{address}'\nnameserver: [127.0.0.1]\n"),
    };
    drop(reserve);
    w.rejected(command(&w))?;
    assert_eq!(w.live("Route")?, "DIRECT");
    assert!(w.state.encode()? == initial);
    let tcp = TcpListener::bind(address)?;
    drop(udp);
    w.rejected(command(&w))?;
    assert_eq!(w.live("Route")?, "DIRECT");
    assert!(w.state.encode()? == initial);
    drop(tcp);
    w.run(command(&w))?;
    for error in [
        TcpListener::bind(address).unwrap_err(),
        UdpSocket::bind(address).unwrap_err(),
    ] {
        assert_eq!(error.kind(), std::io::ErrorKind::AddrInUse);
    }
    let snapshot = w.state.encode()?;
    w.run(Command::Activate(b_id))?;
    let _tcp = TcpListener::bind(address)?;
    let _udp = UdpSocket::bind(address)?;
    w.run(Command::Restore(Box::new(State::decode(&snapshot)?)))?;
    assert!(w.state.active().dns_needs_review());
    assert!(!w.state.active().dns_enabled(&w.state.network));
    assert_eq!(w.live("Route")?, "DIRECT");
    assert!(w.reopen()?.active().dns_needs_review());
    Ok(())
}

#[test]
#[ignore = "requires bundled stable Mihomo and a loopback subscription"]
fn imported_feed_keeps_its_own_dns_with_a_saved_shared_template() -> Result<()> {
    // No resolver policy: automatic policy review cannot mask inheritance.
    let body = format!(
        "{}dns: {{enable: false, ipv6: true, nameserver: [127.0.0.2]}}\n",
        yaml("Imported")
    );
    let mut w = Session::start(vec![Profile::local("Legacy", yaml("Legacy"))])?;
    let mut legacy = (*w.state).clone();
    legacy.network.dns_enabled = true;
    legacy.network.dns_yaml = "nameserver: [127.0.0.1]\nipv6: false\n".into();
    let backup = legacy.encode()?;
    w.run(Command::Restore(Box::new(State::decode(&backup)?)))?;
    assert!(w.state.active().dns_enabled(&w.state.network));

    let feed = Feed::bind()?;
    let mut request = Import::new(Input::Text(feed.url()?));
    request.interval = Some(0);
    let ticket = w.client.send(Command::Import(request))?;
    respond(feed.request()?, 200, &body, 10)?;
    w.finish(ticket)?.map_err(anyhow::Error::msg)?;
    let imported = w.state.active;
    assert_ne!(imported, legacy.active);
    assert!(!w.state.active().dns_enabled(&w.state.network));
    assert!(!w.state.active().dns_needs_review());
    assert_eq!(w.live("Imported")?, "DIRECT");
    w.run(Command::Preview(imported))?;
    let (_, text) = w.preview.take().context("missing preview")?;
    let cfg: Value = serde_saphyr::from_str(&text)?;
    let dns = &cfg["dns"];
    assert_eq!(dns["enable"], false);
    assert_eq!(dns["ipv6"], true);
    assert_eq!(dns["nameserver"], serde_json::json!(["127.0.0.2"]));
    assert!(dns.get("listen").is_none());

    let saved = w.reopen()?;
    assert_eq!(saved.active, imported);
    assert!(saved.network.dns_enabled);
    assert_eq!(saved.network.dns_yaml, legacy.network.dns_yaml);
    assert!(saved.profile(legacy.active)?.dns_enabled(&saved.network));
    assert!(!saved.active().dns_enabled(&saved.network));
    assert!(!saved.active().dns_needs_review());
    assert_eq!(saved.active().yaml.as_ref(), body);
    Ok(())
}

#[test]
#[ignore = "requires bundled stable Mihomo"]
fn dns_approval_is_scoped_to_one_profile_across_copy_edit_switch_and_restore() -> Result<()> {
    let a = Profile::local("A", profile("+.first.invalid"));
    let b = Profile::local("B", a.yaml.clone());
    let (a_id, b_id) = (a.id, b.id);
    let mut w = Session::start(vec![a, b])?;
    let old = save(&w, false);
    w.run(save(&w, true))?;
    w.rejected(old)?;
    let stale = save(&w, false);
    w.run(Command::Activate(b_id))?;
    check(&mut w, false, false)?;
    w.rejected(stale)?;
    w.run(Command::Activate(a_id))?;
    check(&mut w, true, false)?;
    w.run(Command::Duplicate(a_id))?;
    let copy = w.state.profiles.last().unwrap().id;
    let revised = OVERRIDE.replace("local.invalid: 127.0.0.1", "local.invalid: 127.0.0.2");
    w.run(Command::ProfileDns {
        expected: w.state.clone(),
        enabled: true,
        yaml: revised.clone(),
    })?;
    w.run(Command::Activate(copy))?;
    check(&mut w, false, true)?;
    assert_eq!(
        w.state.active().network_with_dns(&w.state.network).dns_yaml,
        OVERRIDE
    );
    w.run(Command::Activate(a_id))?;
    let cfg = check(&mut w, true, false)?;
    assert_eq!(cfg["hosts"]["local.invalid"], "127.0.0.2");
    let backup = w.state.encode()?;
    w.run(Command::Activate(copy))?;
    w.run(save(&w, true))?;
    let cfg = check(&mut w, true, false)?;
    assert_eq!(cfg["hosts"]["local.invalid"], "127.0.0.1");
    w.run(save(&w, false))?;
    check(&mut w, false, false)?;
    w.run(Command::Activate(a_id))?;
    let mut edited = w.state.active().clone();
    edited.yaml = profile("+.second.invalid").into();
    w.run(Command::Edit {
        profile: Box::new(edited),
        previous: Box::new(w.state.active().clone()),
    })?;
    check(&mut w, false, true)?;
    w.run(Command::Restore(Box::new(State::decode(&backup)?)))?;
    check(&mut w, true, false)?;
    w.rejected(Command::ProfileDns {
        expected: w.state.clone(),
        enabled: true,
        yaml: "dns: {nameserver: []}".into(),
    })?;
    check(&mut w, true, false)?;
    let saved = w.reopen()?;
    assert!(!saved.profile(b_id)?.dns_enabled(&saved.network));
    let copied = saved.profile(copy)?;
    assert!(!copied.dns_enabled(&saved.network));
    assert!(copied.dns_needs_review());
    assert_eq!(copied.network_with_dns(&saved.network).dns_yaml, OVERRIDE);
    assert!(saved.active().dns_enabled(&saved.network));
    assert_eq!(
        saved.active().network_with_dns(&saved.network).dns_yaml,
        revised
    );
    Ok(())
}
