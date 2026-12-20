use super::*;

const SUPERSEDED: &str = "已切换到更新的选择 · Profile selection superseded";

fn switch(intervening_watch: bool) -> Result<(Session, Vec<String>)> {
    let a = Profile::local("Alpha", yaml("Alpha"));
    let b = Profile::local("Bravo", yaml("Bravo"));
    let mut c = Profile::local("Charlie", yaml("Charlie"));
    c.selected.insert("Charlie".into(), "REJECT".into());
    let (middle, last) = (b.id, c.id);
    let mut w = Session::start(vec![a, b, c])?;
    w.client.send(Command::Watch(Watch::Rules, true))?;
    w.until("Alpha lists", |s| {
        s.groups.contains_key("Alpha") && s.rules.last() == Some(&1)
    })?;

    // Leave Alpha reads in flight and queue both switches without waiting for either.
    w.client.send(Command::Watch(Watch::Connections, true))?;
    let first = w.client.send(Command::Activate(middle))?;
    if intervening_watch {
        w.client.send(Command::Watch(Watch::Proxies, true))?;
    }
    let final_ticket = w.client.send(Command::Activate(last))?;
    for page in [Watch::Proxies, Watch::Connections, Watch::Rules] {
        w.client.send(Command::Watch(page, true))?;
    }

    let mut commits = Vec::new();
    while !w.done.contains_key(&final_ticket) || !w.done.contains_key(&first) {
        let before = w.published;
        w.until("activation publication or completion", |s| {
            s.published != before
                || (s.done.contains_key(&final_ticket) && s.done.contains_key(&first))
        })?;
        if w.published != before {
            commits.push(w.state.active().name.clone());
        }
    }
    w.finish(final_ticket)?.map_err(anyhow::Error::msg)?;
    assert_eq!(w.finish(first)?.unwrap_err(), SUPERSEDED);
    assert_eq!(w.state.active, last);
    assert_eq!(w.core.fallback.as_deref(), Some("Charlie"));
    assert_eq!(w.live("Charlie")?, "REJECT");
    Ok((w, commits))
}

#[test]
#[ignore = "requires bundled stable Mihomo"]
fn routing_change_separates_activation_bursts() -> Result<()> {
    let mut w = Session::start(
        ["Alpha", "Bravo", "Charlie"]
            .map(|name| Profile::local(name, yaml(name)))
            .into(),
    )?;
    let first = w.client.send(Command::Activate(w.state.profiles[1].id))?;
    let barrier = w.client.send(Command::Mode(Mode::Global))?;
    let last = w.client.send(Command::Activate(w.state.profiles[2].id))?;
    w.finish(first)?.map_err(anyhow::Error::msg)?;
    assert_eq!(w.state.active().name, "Bravo");
    assert_eq!(w.state.network.mode, Mode::Rule);
    w.finish(barrier)?.map_err(anyhow::Error::msg)?;
    assert_eq!(w.state.active().name, "Bravo");
    assert_eq!(w.state.network.mode, Mode::Global);
    w.finish(last)?.map_err(anyhow::Error::msg)?;
    assert_eq!(w.live("Charlie")?, "DIRECT");
    assert_eq!(w.api().mode()?, "global");
    let saved = w.reopen()?;
    assert_eq!(saved.active().name, "Charlie");
    assert_eq!(saved.network.mode, Mode::Global);
    Ok(())
}

#[test]
#[ignore = "requires bundled stable Mihomo"]
fn failed_latest_activation_keeps_original_and_completes_every_ticket() -> Result<()> {
    let mut w = Session::start(vec![
        Profile::local("Alpha", yaml("Alpha")),
        Profile::local("Bravo", yaml("Bravo")),
        Profile::local("Broken", INVALID),
    ])?;
    let before = w.state.encode()?;
    let first = w.client.send(Command::Activate(w.state.profiles[1].id))?;
    let second = w.client.send(Command::Activate(w.state.active))?;
    let last = w.client.send(Command::Activate(w.state.profiles[2].id))?;
    for ticket in [first, second] {
        assert_eq!(w.finish(ticket)?.unwrap_err(), SUPERSEDED);
    }
    assert_ne!(w.finish(last)?.unwrap_err(), SUPERSEDED);
    assert_eq!(w.published, 0);
    assert_eq!(w.live("Alpha")?, "DIRECT");
    w.until("traffic after failed burst", |s| s.samples.len() >= 2)?;
    assert!(w.done.is_empty() && w.failures.is_empty());
    assert!(w.reopen()?.encode()? == before);
    Ok(())
}

#[test]
#[ignore = "requires bundled stable Mihomo"]
fn shutdown_interrupts_activation_and_releases_store() -> Result<()> {
    let mut w = Session::start(vec![
        Profile::local("Alpha", yaml("Alpha")),
        Profile::local("Bravo", yaml("Bravo")),
    ])?;
    let api = w.api();
    w.client.send(Command::Activate(w.state.profiles[1].id))?;
    w.shutdown.stop();
    assert!(api.version().is_err());
    assert!(w.client.send(Command::Refresh).is_err());
    assert!(!w.root.path().join("runtime/config.yaml").exists());
    assert_eq!(reopened_state(&w.root)?.active().name, "Alpha");
    Ok(())
}

#[test]
#[ignore = "requires bundled stable Mihomo"]
fn only_final_activation_is_published() -> Result<()> {
    let (w, commits) = switch(false)?;
    assert_eq!(w.reopen()?.active().name, "Charlie");
    assert_eq!(commits, ["Charlie"], "active profiles published to the UI");
    Ok(())
}

#[test]
#[ignore = "requires bundled stable Mihomo"]
fn cross_page_snapshots_follow_final_route() -> Result<()> {
    let (mut w, commits) = switch(true)?;
    assert_eq!(commits, ["Charlie"]);
    let api = w.api();
    let rules = api.rules()?;
    assert_eq!(rules.len(), 1);
    assert_eq!(rules.get(0).unwrap().target, "Charlie");
    assert_eq!(w.core.rule_count, rules.len());

    // Session normally reduces rules to counts and traffic to timestamps. Inspect
    // the actual payloads here: all three profiles have the same rule count.
    let snapshots = |w: &mut Session, node: &str, tracker: Option<&str>| -> Result<()> {
        let deadline = Instant::now() + LIMIT;
        let (mut groups, mut table, mut traffic) = (false, false, false);
        while !(groups && table && traffic) {
            ensure!(
                Instant::now() < deadline,
                "missing {node} snapshots: groups={groups}, rules={table}, traffic={traffic}"
            );
            match w.events.try_recv() {
                Ok(Event::Groups(rows)) => {
                    assert!(
                        !rows
                            .iter()
                            .any(|g| matches!(g.name.as_str(), "Alpha" | "Bravo"))
                    );
                    let group = rows
                        .iter()
                        .find(|g| g.name == "Charlie")
                        .context("missing Charlie")?;
                    assert_eq!(group.now, node);
                    groups = true;
                }
                Ok(Event::Rules(rows)) => {
                    assert!(rows.iter().eq(rules.iter()), "stale rule table");
                    table = true;
                }
                Ok(Event::Traffic(_, live)) => {
                    if let Some(id) = tracker {
                        if live.items.is_empty() && !traffic {
                            continue; // A sample queued before the connection opened.
                        }
                        assert_eq!(live.items.len(), 1);
                        assert_eq!(live.items[0].id, id);
                        assert!(live.items[0].chains.iter().any(|name| name == "Charlie"));
                    } else {
                        assert!(live.items.is_empty());
                    }
                    traffic = true;
                }
                Ok(Event::Core(core)) => {
                    assert!(core.running && !core.system && !core.tun && core.pid.is_some());
                    assert_eq!(core.fallback.as_deref(), Some("Charlie"));
                    w.core = core;
                }
                Ok(Event::Error(e)) => bail!("{e}"),
                Ok(Event::State(_) | Event::Selection(..) | Event::Done(..)) => {
                    bail!("unexpected extra publication or completion")
                }
                Ok(_) => (),
                Err(async_channel::TryRecvError::Closed) => bail!("worker stopped"),
                Err(async_channel::TryRecvError::Empty) => thread::sleep(Duration::from_millis(5)),
            }
        }
        Ok(())
    };
    snapshots(&mut w, "REJECT", None)?;
    w.run(select("Charlie", "DIRECT"))?;
    assert_eq!(w.selections, [("Charlie".into(), Some("DIRECT".into()))]);
    assert_eq!(w.live("Charlie")?, "DIRECT");

    let feed = Feed::bind()?;
    let mut client = TcpStream::connect((HOST, w.core.mixed))?;
    write!(
        client,
        "GET {} HTTP/1.1\r\nHost: {}\r\n\r\n",
        feed.url()?,
        feed.0.local_addr()?
    )?;
    let held = feed.request()?;
    let live = api.connections()?;
    assert_eq!(live.items.len(), 1);
    assert_eq!(live.items[0].destination, feed.0.local_addr()?.to_string());
    for page in [Watch::Connections, Watch::Proxies, Watch::Rules] {
        w.client.send(Command::Watch(page, true))?;
    }
    snapshots(&mut w, "DIRECT", Some(&live.items[0].id))?;
    drop((held, client));
    assert!(w.failures.is_empty(), "{:?}", w.failures);
    let saved = w.reopen()?;
    assert_eq!(saved.active().name, "Charlie");
    assert_eq!(saved.active().selected["Charlie"], "DIRECT");
    Ok(())
}
