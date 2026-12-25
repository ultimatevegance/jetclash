use super::*;
use crate::data::{Profile, State};

fn binding(id: &str, bytes: &[u8], target: &str, placement: Placement) -> Binding {
    Binding {
        snapshot: Arc::new(Snapshot::parse(source(id).unwrap(), bytes.into()).unwrap()),
        target: target.into(),
        placement,
        enabled: true,
    }
}

fn domain() -> Binding {
    binding(
        "github",
        b"# Sample\n+.example.org\napi.example.org\n",
        "Route",
        Placement::BeforeMatch,
    )
}

#[test]
fn library_never_treats_an_untrusted_body_as_a_profile_or_policy() {
    for (id, payload) in [
        ("github", ""),
        ("github", "# just a comment"),
        ("github", "<html>429</html>"),
        ("github", "nope"),
        ("github", "+.example.org\n*"),
        ("github", "+.example.org\n+."),
        ("github", "+.example.org\nexample.com,REJECT"),
        ("github", "proxy-groups: []"),
        ("github", "no..example.org"),
        ("github", "xn--bad.example\u{0000}"),
        (
            "reject",
            "payload:\n  - '+.example.org'\ntun:\n  enable: true",
        ),
        ("private", "other:\n  - 'lan.test'"),
        ("private", "payload:\n  - *alias"),
        ("lan", "payload:\n  - '0.0.0.0/0'"),
        ("lan", "payload:\n  - '10.0.0.0/33'"),
        ("lan", "payload:\n  - 'fe80::/129'"),
        ("applications", "payload:\n  - MATCH,REJECT"),
        ("applications", "payload:\n  - PROCESS-NAME,tool,DIRECT"),
    ] {
        assert!(
            Snapshot::parse(source(id).unwrap(), payload.as_bytes().to_vec()).is_err(),
            "{id}: {payload}"
        );
    }
    assert!(Snapshot::parse(source("github").unwrap(), vec![0; LIMIT + 1]).is_err());
    assert!(fetch(source("youtube").unwrap(), None, &|| true).is_err());
    assert!(fetch(source("youtube").unwrap(), Some(0), &|| false).is_err());
    assert!(source("../remote").is_none());
}

#[test]
fn library_rejects_partial_downloads_even_if_the_prefix_is_a_valid_list() -> Result<()> {
    let list = "+.example.org\n";
    let download = |status, range: Option<&str>| {
        let mut response = Response::builder()
            .status(status)
            .header("Content-Length", list.len());
        if let Some(value) = range {
            response = response.header("Content-Range", value);
        }
        let response = response.body(ureq::Body::builder().data(list.as_bytes()))?;
        read_snapshot(source("github").unwrap(), response, &|| false)
    };
    let full = download(200, None)?;
    assert_eq!(full.sample().collect::<Vec<_>>(), ["+.example.org"]);
    for (status, range) in [
        (206, Some("bytes 0-13/28")),
        (206, None),
        (200, Some("bytes 0-13/28")),
        (200, Some("")),
    ] {
        let Err(error) = download(status, range) else {
            panic!("accepted partial list: {status}, Content-Range {range:?}");
        };
        assert_eq!(error.to_string(), UNAVAILABLE);
    }
    Ok(())
}

#[test]
fn library_catalog_uses_unique_ids_and_official_https_sources() {
    let mut seen = HashSet::new();
    for entry in CATALOG {
        assert!(seen.insert(entry.id));
        assert!(
            entry
                .id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b == b'-')
        );
        let url = url::Url::parse(&entry.url()).unwrap();
        assert_eq!(url.host_str(), Some("raw.githubusercontent.com"));
        assert_eq!(url.scheme(), "https");
        assert!(url.query().is_none() && url.fragment().is_none());
        assert!(url.path().ends_with(entry.file));
    }
}

#[test]
fn library_survives_offline_backups_but_rejects_tampering_and_duplicates() -> Result<()> {
    let mut state = State::default();
    let mut row = domain();
    state.profiles[0].rule_library.push(row.clone());
    let data = state.encode()?;
    let decoded = State::decode(&data)?;
    let loaded = &decoded.active().rule_library[0];
    assert!(*loaded == row);
    assert_eq!(loaded.snapshot.count(), 2);
    assert_eq!(
        loaded.snapshot.sample().collect::<Vec<_>>(),
        ["+.example.org", "api.example.org"]
    );
    let mut invalid: Value = serde_json::from_slice(&data)?;
    invalid["profiles"][0]["rule_library"][0]["snapshot"]["body"] = "different.example".into();
    assert!(State::decode(&serde_json::to_vec(&invalid)?).is_err());
    state.profiles[0].rule_library.push(row.clone());
    assert!(state.encode().is_err());
    row.target = "Route,no-resolve".into();
    assert!(validate(&[row]).is_err());
    Ok(())
}

#[test]
fn library_first_and_fallback_blocks_follow_visible_order_without_editing_source_yaml() -> Result<()>
{
    let mut state = State::default();
    let original = state.active().yaml.clone();
    let mut paused = binding("google", b"+.test.example\n", "removed", Placement::First);
    paused.enabled = false;
    let rows = vec![
        domain(),
        binding(
            "lan",
            b"payload:\n  - 'fc00::/7'\n  - '192.168.0.0/16'\n",
            "DIRECT",
            Placement::First,
        ),
        binding(
            "applications",
            b"payload:\n  - PROCESS-NAME,Desktop Tool\n",
            "REJECT",
            Placement::BeforeMatch,
        ),
        paused,
    ];
    state.profiles[0].rule_library = rows.clone();
    let root = tempfile::tempdir()?;
    let preview = crate::runtime::Mihomo::new(root.path()).preview(&state, state.active())?;
    let value: Value = serde_saphyr::from_str(&preview)?;
    let rules = value["rules"].as_array().unwrap();
    let names = rows
        .iter()
        .map(|b| b.snapshot.provider())
        .collect::<Vec<_>>();
    assert_eq!(rules[0], format!("RULE-SET,{},DIRECT,no-resolve", names[1]));
    assert_eq!(rules[1], "DOMAIN,localhost,DIRECT");
    assert_eq!(
        rules[rules.len() - 3],
        format!("RULE-SET,{},Route", names[0])
    );
    assert_eq!(
        rules[rules.len() - 2],
        format!("RULE-SET,{},REJECT", names[2])
    );
    assert_eq!(rules.last().unwrap(), "MATCH,Route");
    assert_eq!(value["rule-providers"][&names[1]]["type"], "file");
    assert!(value["rule-providers"][&names[3]].is_null());
    assert!(!preview.contains("raw.githubusercontent.com"));
    assert!(Arc::ptr_eq(&original, &state.active().yaml));
    let mut alternative = Profile::local("Other", "rules: ['MATCH,DIRECT']");
    assert!(alternative.rule_library.is_empty());
    alternative.rule_library = rows.clone();
    let core = crate::runtime::Mihomo::new(root.path());
    assert!(core.preview(&state, &alternative).is_err());
    alternative.rule_library[0].target = "DIRECT".into();
    alternative.yaml =
        "rules: ['MATCH,DIRECT']\nrule-providers: {jetclash-github: {type: inline}}".into();
    assert!(core.preview(&state, &alternative).is_err());
    alternative.yaml =
        "rules: []\nproxy-providers: {other: {path: ./jetclash-rules/owned.list}}".into();
    assert!(core.preview(&state, &alternative).is_err());
    Ok(())
}

#[test]
fn library_repairs_modified_or_missing_staged_files_before_reuse() -> Result<()> {
    let root = tempfile::tempdir()?;
    let old = stage(root.path(), &[domain()], &[])?;
    let path = &old[0].path;
    let expected = std::fs::read(path)?;
    std::fs::write(path, b"+.example.net\napi.example.net\n")?;
    let repaired = stage(root.path(), &[domain()], &old)?;
    assert_eq!(
        std::fs::read(path)?,
        expected,
        "same-sized file was altered"
    );
    assert!(Arc::ptr_eq(&old[0], &repaired[0]));
    std::fs::remove_file(path)?;
    let restored = stage(root.path(), &[domain()], &old)?;
    assert_eq!(std::fs::read(path)?, expected);
    drop(restored);
    assert!(path.exists());
    Ok(())
}

#[test]
fn library_readback_rejects_stale_counts_targets_and_order() -> Result<()> {
    use crate::controller::Rule;
    let dir = tempfile::tempdir()?;
    let rows = [
        domain(),
        binding("apple", b"test.example\n", "REJECT", Placement::First),
    ];
    let mut config = json!({"rules": ["MATCH,DIRECT"], "proxy-groups": [{"name": "Route"}]});
    inject(config.as_object_mut().unwrap(), &rows)?;
    let plan = RulePlan::prepare(dir.path(), &rows, None, &config)?;
    let names = rows.each_ref().map(|r| r.snapshot.provider());
    let mut counts = BTreeMap::from([
        (names[0].clone(), 2),
        (names[1].clone(), 1),
        ("foreign".into(), 12),
    ]);
    assert!(plan.matches_counts(&counts));
    assert!(!RulePlan::default().matches_counts(&counts));
    counts.insert(names[1].clone(), 2);
    assert!(!plan.matches_counts(&counts));
    counts.remove(&names[1]);
    counts.insert("jetclash-apple-1111111111111111".into(), 1);
    assert!(!plan.matches_counts(&counts));
    let mut rules = [1, 0].map(|i| {
        (
            1 - i,
            Rule {
                kind: "RuleSet".into(),
                payload: names[i].clone(),
                target: rows[i].target.clone(),
            },
        )
    });
    assert!(plan.matches_routes(&rules));
    rules.swap(0, 1);
    assert!(!plan.matches_routes(&rules));
    rules.swap(0, 1);
    rules[1].1.target = "DIRECT".into();
    assert!(!plan.matches_routes(&rules));
    assert!(!plan.matches_routes(&rules[..1]));
    Ok(())
}

#[test]
fn library_global_changes_cannot_orphan_an_inactive_policy() -> Result<()> {
    let mut state = State::default();
    let mut other = Profile::local("Second", "rules: ['MATCH,DIRECT']");
    other.rule_library = vec![domain()];
    state.profiles.push(other);
    state.global.merge = "proxy-groups: [{name: Route, type: select, proxies: [DIRECT]}]".into();
    check_inactive(&state)?;
    state.global.merge = "proxy-groups: []".into();
    assert!(check_inactive(&state).is_err());
    state.profiles[1].rule_library[0].enabled = false;
    check_inactive(&state)?;
    Ok(())
}

#[test]
fn library_confirmation_binds_the_order_and_line_shown_to_the_user() -> Result<()> {
    let mut state = State::default();
    let row = domain();
    let layout = Layout::from_state(&state)?;
    let approval = layout.approve(&row, layout.before_match + 1);
    state.profiles[0].rule_library.push(row);
    let root = tempfile::tempdir()?;
    let core = crate::runtime::Mihomo::new(root.path());
    let mut compiled: Value = serde_saphyr::from_str(&core.preview(&state, state.active())?)?;
    approval.check(&compiled)?;
    let rules = compiled["rules"].as_array_mut().unwrap();
    rules.swap(0, 1);
    assert!(approval.check(&compiled).is_err());
    let rules = compiled["rules"].as_array_mut().unwrap();
    rules.swap(0, 1);
    rules.swap(layout.before_match, 0);
    assert!(approval.check(&compiled).is_err());
    Ok(())
}

#[test]
fn library_rollback_keeps_the_exact_previous_file_until_retirement() -> Result<()> {
    let root = tempfile::tempdir()?;
    let old = stage(root.path(), &[domain()], &[])?;
    let path = old[0].path.clone();
    let unchanged = stage(root.path(), &[domain()], &old)?;
    assert!(Arc::ptr_eq(&old[0], &unchanged[0]));
    let replaced = stage(
        root.path(),
        &[binding(
            "github",
            b"+.example.test\n",
            "REJECT",
            Placement::First,
        )],
        &old,
    )?;
    assert_ne!(path, replaced[0].path);
    assert_eq!(
        std::fs::read_to_string(&path)?,
        "+.example.org\napi.example.org\n"
    );
    let temporary = replaced[0].path.clone();
    drop(replaced);
    assert!(!temporary.exists());
    drop(old);
    assert!(path.exists());
    drop(unchanged);
    assert!(!path.exists());
    Ok(())
}

#[test]
#[ignore = "requires verified local Mihomo and GeoData; isolated loopback only"]
fn library_real_core_preserves_last_known_good_rules_on_failure() -> Result<()> {
    crate::watchdog::libtest_entry()?;
    let root = tempfile::tempdir()?;
    let mut state = State::default();
    state.network.mixed_port = std::net::TcpListener::bind(("127.0.0.1", 0))?
        .local_addr()?
        .port();
    let mut core = crate::runtime::Mihomo::new(&root.path().canonicalize()?);
    core.start(&state)?;
    let before = core.status();
    state.profiles[0].rule_library = vec![domain()];
    core.apply(&state, false, || Ok(()))?;
    let counts = core.api()?.rule_counts()?;
    let name = state.active().rule_library[0].snapshot.provider();
    assert_eq!(counts[&name], 2);
    assert_eq!(core.status().instance, before.instance);
    let mut next = state.clone();
    next.profiles[0].rule_library[0] = binding(
        "github",
        b"changed.example\nsecond.example\n",
        "REJECT",
        Placement::First,
    );
    assert!(
        core.apply(&next, false, || anyhow::bail!("synthetic write failure"))
            .is_err()
    );
    assert_eq!(core.api()?.rule_counts()?, counts);
    assert_eq!(core.status().instance, before.instance);
    assert!(
        core.api()?
            .rules()?
            .iter()
            .any(|r| r.payload == name && r.target == "Route")
    );
    core.apply(&next, false, || Ok(()))?;
    let updated = core.api()?.rule_counts()?;
    assert_eq!(
        updated[&next.active().rule_library[0].snapshot.provider()],
        2
    );
    assert!(!updated.contains_key(&name));
    assert_eq!(core.api()?.rules()?.get(0).unwrap().target, "REJECT");
    state.profiles[0].rule_library.clear();
    core.apply(&state, false, || Ok(()))?;
    assert!(core.api()?.rule_counts()?.is_empty());
    assert_eq!(
        std::fs::read_dir(root.path().join("runtime").join(DIRECTORY))?.count(),
        0
    );
    core.stop()
}

#[test]
#[ignore = "manual validation of public upstream responses in target/rule-test"]
fn library_verify_cached_catalog_against_mihomo() -> Result<()> {
    crate::watchdog::libtest_entry()?;
    let root = tempfile::tempdir()?;
    let mut state = State::default();
    state.network.mixed_port = std::net::TcpListener::bind(("127.0.0.1", 0))?
        .local_addr()?
        .port();
    for entry in CATALOG {
        let bytes = std::fs::read(Path::new("target/rule-test").join(entry.file))?;
        let snapshot = Snapshot::parse(entry, bytes).with_context(|| entry.id)?;
        println!("{}: {}", entry.id, snapshot.count());
        state.profiles[0].rule_library.push(Binding {
            target: "REJECT".into(),
            snapshot: Arc::new(snapshot),
            enabled: true,
            placement: Placement::BeforeMatch,
        });
    }
    let saved = state.encode()?;
    let state = State::decode(&saved)?;
    let mut core = crate::runtime::Mihomo::new(&root.path().canonicalize()?);
    core.start(&state)?;
    assert_eq!(core.api()?.rule_counts()?.len(), CATALOG.len());
    let status = core.status();
    assert!(!status.system && !status.tun && status.pid.is_some());
    core.stop()
}

#[test]
#[ignore = "requires verified local Mihomo and GeoData; isolated loopback only"]
fn library_stops_uncommitted_rules_when_the_rollback_file_cannot_be_restored() -> Result<()> {
    crate::watchdog::libtest_entry()?;
    let root = tempfile::tempdir()?;
    let mut state = State::default();
    state.network.mixed_port = std::net::TcpListener::bind(("127.0.0.1", 0))?
        .local_addr()?
        .port();
    state.profiles[0].rule_library = vec![domain()];
    let old = root
        .path()
        .join("runtime")
        .join(domain().snapshot.filename());
    let mut core = crate::runtime::Mihomo::new(&root.path().canonicalize()?);
    core.start(&state)?;
    let before = core.status();
    let api = core.api()?.clone();
    let mut next = state.clone();
    next.profiles[0].rule_library[0] = binding(
        "github",
        b"changed.example\nsecond.example\n",
        "REJECT",
        Placement::First,
    );
    let name = next.active().rule_library[0].snapshot.provider();
    let mut committed = false;
    let result = core.apply(&next, false, || {
        // The new, equal-sized rule set is already live at this boundary.
        assert_eq!(api.rule_counts()?[&name], 2);
        std::fs::remove_file(&old)?;
        std::fs::create_dir(&old)?;
        committed = true;
        anyhow::bail!("synthetic state write failure")
    });
    assert!(committed && result.is_err());
    assert!(core.api().is_err(), "uncommitted controller still usable");
    assert!(!core.status().running);
    assert!(api.version().is_err());
    for port in [before.mixed, before.controller] {
        assert!(std::net::TcpStream::connect(("127.0.0.1", port)).is_err());
    }
    std::fs::remove_dir(old)?;
    core.start(&state)?;
    assert_ne!(core.status().instance, before.instance);
    assert_eq!(core.api()?.rule_counts()?[&domain().snapshot.provider()], 2);
    core.stop()
}

#[test]
#[ignore = "explicit network check of a public catalog endpoint"]
fn library_online_github() -> Result<()> {
    let list = fetch(source("github").unwrap(), None, &|| false)?;
    assert!(list.count() > 1);
    assert!(list.raw.body.contains("github.com"));
    Ok(())
}
