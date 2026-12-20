use super::*;
use serde_json::json;
use std::fs;

const URL: &str = "https://feed.invalid/list?key=secret";
const ORIGINAL: &[u8] = b"proxies: [{type: direct, name: First}]\n";
const NEW: &[u8] = b"proxies: [{type: direct, name: Second}]\n";

fn fixture(source: Value) -> Value {
    json!({"proxy-providers":{"feed":source}})
}

fn remote() -> Value {
    json!({"type":"http","url":URL,"interval":3600,"size-limit":1024,
           "header":{"Authorization":["Bearer secret"],"User-Agent":["private"]},
           "filter":"First","exclude-filter":"Skip","exclude-type":"reject",
           "override":{"additional-prefix":"group/","udp":true},
           "dialer-proxy":"DIRECT","health-check":{"enable":false}})
}

fn prepared(dir: &Path, mut doc: Value, profile: Uuid, old: Option<&Plan>) -> Result<Plan> {
    let mut plan = super::super::tests::plan();
    plan.feeds = Feeds::prepare(&mut doc, &dir.canonicalize()?, profile, old)?;
    plan.hosted = Some(Arc::new(doc));
    Ok(plan)
}

fn batch(plan: &Plan) -> ProviderTransfers {
    ProviderTransfers {
        instance: Uuid::new_v4(),
        port: 0,
        access: None,
        feeds: plan.feeds.clone(),
        updates: Default::default(),
        budget: TOTAL,
    }
}

impl ProviderTransfers {
    pub(crate) fn file_fixture(dir: &Path, names: &[String]) -> Result<Self> {
        let mut doc = json!({"proxy-providers":{}});
        for name in names {
            doc["proxy-providers"][name] = json!({"type":"file","path":format!("{name}.yaml")});
        }
        Ok(batch(&prepared(dir, doc, Uuid::new_v4(), None)?))
    }
}

fn downloaded(bytes: &[u8]) -> Result<Update> {
    let payload = provider_payload(bytes)?;
    Ok(Update {
        cost: cost(&payload, bytes.len())?,
        bytes: bytes.to_vec(),
        payload,
        updated: Timestamp::now(),
    })
}

#[test]
fn readback_detects_stale_partial_and_foreign_provider_members() {
    let mut row = json!({
        "payload":[
            {"name":"A","type":"reject"},{"name":"B","type":"direct"},
            {"name":"A","type":"direct"},{"name":"B","type":"direct"},{"name":"C","type":"direct"}
        ],
        "exclude-type":"SSH|Reject","override":{"additional-prefix":"region/","additional-suffix":"!"}
    });
    let check = |row: &Value, names: &[&str]| {
        matches_nodes(
            row,
            &names.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
        )
    };
    assert!(check(&row, &["region/B!", "region/A!", "region/C!"]));
    for rejected in [
        vec![],
        vec!["region/A!"],
        vec!["region/B!", "region/A!", "region/old!"],
        vec!["region/A!", "region/B!", "region/C!"],
        vec!["B!", "region/A!", "region/C!"],
    ] {
        assert!(!check(&row, &rejected));
    }
    row["exclude-filter"] = "B".into();
    assert!(check(&row, &["region/A!", "region/C!"]));
    assert!(!check(&row, &["region/C!", "region/A!"]));
    assert!(!check(&row, &["region/A!", "region/A!"]));
    row["override"] = Value::Null;
    row["filter"] = "C`A".into();
    assert!(check(&row, &["C", "A"]));
    assert!(!check(&row, &["C", "C"]));
    assert!(!check(&row, &["old"]));
    row["override"] =
        json!({"additional-prefix":"new/","proxy-name":[{"pattern":"A","target":"D"}]});
    assert!(check(&row, &["new/C", "new/D"]));
    assert!(!check(&row, &["new/C", "D"]));
}

#[test]
#[ignore = "bundled low-privilege Mihomo, synthetic inline snapshots and random loopback ports; TUN disabled"]
fn snapshot_reload_preserves_live_choices_or_restores_the_previous_plan() -> Result<()> {
    use super::super::{Target, unused};
    use crate::data::State;
    crate::watchdog::libtest_entry()?;
    let temp = tempfile::tempdir()?;
    let root = temp.path().canonicalize()?;
    let cache = root.join("runtime");
    fs::create_dir(&cache)?;
    let file = cache.join("feed.yaml");
    let nodes = |names: &[&str]| {
        serde_json::to_vec(&json!({"proxies":names.iter()
        .map(|name|json!({"type":"direct","name":name})).collect::<Vec<_>>()}))
    };
    let initial = nodes(&["One", "Two", "Two"])?;
    let accepted = nodes(&["Three", "Two"])?;
    fs::write(&file, &initial)?;
    let mut state = State::default();
    state.network.mixed_port = unused(&state.network, &[])?;
    let doc = json!({"proxy-providers":{"feed":{
        "type":"http","url":URL,"path":"feed.yaml","interval":600,"health-check":{"enable":false},
        "override":{"additional-prefix":"Region/"}
    }},"proxy-groups":[{"name":"Choice","type":"select","use":["feed"]}],"rules":["MATCH,REJECT"]});
    let mut snapshot = prepared(&cache, doc.clone(), state.active, None)?;
    let inline = |plan: &Plan| -> Result<Arc<str>> {
        let doc = plan.hosted.as_deref().unwrap();
        assert_eq!(doc["proxy-providers"]["feed"]["type"], "inline");
        assert!(doc.get("tun").is_none() && !doc.to_string().contains("feed.invalid"));
        Ok(serde_json::to_string(doc)?.into())
    };
    state.profiles[0].yaml = inline(&snapshot)?;
    let mut core = Mihomo::new(&root);
    core.start(&state)?;
    let status = core.status();
    let api = core.api()?.clone();
    assert!(!status.tun && !status.system && !status.tun_unknown);
    snapshot.feeds.verify(&api, snapshot.hosted.as_deref())?;
    api.choose("Choice", Some("Region/Two"))?;
    api.set_mode("direct")?;
    api.set_log_level("warning")?;
    let selected = api.selections()?;
    for fault in ["none", "missing-pin", "cache-changed"] {
        let bytes = match fault {
            "none" => accepted.clone(),
            "missing-pin" => nodes(&["Four"])?,
            _ => nodes(&["Four", "Two"])?,
        };
        let mut batch = batch(&snapshot);
        batch.updates.insert("feed".into(), downloaded(&bytes)?);
        let mut candidate = snapshot.clone();
        let writes = batch.prepare(&mut candidate)?;
        let previous = snapshot.feeds.before_reload(&api, &candidate.feeds)?;
        assert_eq!(previous.as_ref().unwrap().len(), 2);
        assert!(
            snapshot
                .feeds
                .verify_after(&api, snapshot.hosted.as_deref(), previous.as_ref())
                .is_err()
        );
        assert!(
            candidate
                .feeds
                .verify(&api, candidate.hosted.as_deref())
                .is_err()
        );
        // Exercise the same exact replay and cache commit on a local child.
        // The service's private transport is exercised in its sandbox suite.
        state.profiles[0].yaml = inline(&candidate)?;
        let prev = core.live.as_ref().unwrap().plan.clone();
        let next = Plan::build(
            &root,
            &state,
            state.active(),
            Some(&prev),
            Target::Local,
            None,
            None,
        )?;
        next.validate()?;
        let mut committing = false;
        let result = core.transition(
            prev,
            next,
            false,
            Replay::Exact,
            || Ok(()),
            || {
                committing = true;
                candidate.feeds.verify_after(
                    &api,
                    candidate.hosted.as_deref(),
                    previous.as_ref(),
                )?;
                if fault == "cache-changed" {
                    fs::write(&file, b"another owner")?;
                }
                WriteBack::publish(&writes)
            },
        );
        assert_eq!(committing, fault != "missing-pin");
        if fault == "none" {
            result?;
            snapshot = candidate;
        } else {
            assert!(
                result
                    .unwrap_err()
                    .to_string()
                    .contains("Previous configuration restored")
            );
        }
        snapshot
            .feeds
            .verify_after(&api, snapshot.hosted.as_deref(), previous.as_ref())?;
        assert_eq!(api.selections()?, selected);
        assert_eq!(api.mode()?, "direct");
        let cfg = api.config()?;
        assert_eq!(cfg.tun_enabled(), Some(false));
        assert_eq!(cfg.log_level, "warning");
        assert_eq!(core.status(), status, "{fault}");
        assert_eq!(
            fs::read(&file)?,
            if fault == "cache-changed" {
                b"another owner".to_vec()
            } else {
                accepted.clone()
            }
        );
        if fault != "cache-changed" {
            let reopened = prepared(&cache, doc.clone(), state.active, None)?;
            assert_eq!(reopened.hosted, snapshot.hosted);
            reopened.feeds.verify(&api, reopened.hosted.as_deref())?;
            let persisted = &reopened.feeds.0["feed"];
            let live = &snapshot.feeds.0["feed"];
            assert!(persisted.source == live.source);
            assert_eq!(persisted.digest, live.digest);
            let visible = |feeds: &Feeds| {
                let mut rows = [Provider {
                    name: "feed".into(),
                    kind: "Inline".into(),
                    ..Default::default()
                }];
                feeds.describe(&mut rows);
                let [row] = rows;
                (row.kind, row.updated)
            };
            let metadata = visible(&reopened.feeds);
            assert_eq!(metadata.0, "HTTP");
            assert!(!metadata.1.is_empty());
            assert_eq!(metadata, visible(&snapshot.feeds));
        } else {
            assert!(prepared(&cache, doc.clone(), state.active, None).is_err());
        }
    }
    // The core uses multiple .NET filter passes and mutates a mapping in
    // place when applying overrides. Two different payloads can give the
    // same ordered list even when the proxy objects have all changed.
    let mut spec = doc;
    let row = &mut spec["proxy-providers"]["feed"];
    row["filter"] = "^Two$`^(Three|Four)$".into();
    row["override"]["proxy-name"] = json!([{"pattern":"^(Three|Four)$","target":"Other"}]);
    for first in ["Three", "Four"] {
        let mut candidate = prepared(&cache, spec.clone(), state.active, Some(&snapshot))?;
        Arc::make_mut(candidate.hosted.as_mut().unwrap())["proxy-providers"]["feed"]["payload"]
            [0]["name"] = first.into();
        let previous = snapshot.feeds.before_reload(&api, &candidate.feeds)?;
        if first == "Four" {
            candidate.feeds.verify(&api, candidate.hosted.as_deref())?;
            assert!(
                candidate
                    .feeds
                    .verify_after(&api, candidate.hosted.as_deref(), previous.as_ref())
                    .is_err()
            );
        }
        state.profiles[0].yaml = inline(&candidate)?;
        let prev = core.live.as_ref().unwrap().plan.clone();
        let next = Plan::build(
            &root,
            &state,
            state.active(),
            Some(&prev),
            Target::Local,
            None,
            None,
        )?;
        next.validate()?;
        core.transition(
            prev,
            next,
            false,
            Replay::Exact,
            || Ok(()),
            || {
                candidate
                    .feeds
                    .verify_after(&api, candidate.hosted.as_deref(), previous.as_ref())
            },
        )?;
        assert_eq!(
            api.inline_proxy_providers()?.names["feed"],
            ["Region/Two", "Region/Other"]
        );
        assert_eq!(api.selections()?, selected);
        snapshot = candidate;
    }
    core.stop()?;
    assert!(!cache.join("config.yaml").exists());
    Ok(())
}

#[test]
fn only_the_validated_snapshot_and_filter_settings_cross_the_service_boundary() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let id = Uuid::new_v4();
    let mut doc = fixture(remote());
    doc["rule-providers"] =
        json!({"web":{"type":"http","url":"https://rules.invalid/set","path":"a-cache.txt"}});
    let err = prepared(dir.path(), doc.clone(), id, None).err().unwrap();
    assert_eq!(err.to_string(), MISSING);
    assert!(dir.path().read_dir()?.next().is_none());
    let path = dir.path().join("proxies/9e7b0d326e1d4ca6d5abff8f2910231e");
    fs::create_dir(path.parent().unwrap())?;
    fs::write(&path, ORIGINAL)?;
    let plan = prepared(dir.path(), doc.clone(), id, None)?;
    let hosted = plan.hosted.as_deref().unwrap();
    let serialized = hosted.to_string();
    for secret in [
        "secret",
        "feed.invalid",
        "private",
        "a-cache.txt",
        "9e7b0d326",
    ] {
        assert!(!serialized.contains(secret));
    }
    let row = &hosted["proxy-providers"]["feed"];
    assert_eq!(row["type"], "inline");
    assert_eq!(row["payload"][0]["name"], "First");
    for key in [
        "filter",
        "exclude-filter",
        "exclude-type",
        "override",
        "health-check",
        "dialer-proxy",
    ] {
        assert_eq!(row[key], remote()[key]);
    }
    let mut rows = [
        Provider {
            name: "feed".into(),
            kind: "Inline".into(),
            ..Default::default()
        },
        Provider {
            name: "feed".into(),
            kind: "Inline".into(),
            rules: true,
            ..Default::default()
        },
    ];
    plan.feeds.describe(&mut rows);
    assert_eq!(rows[0].kind, "HTTP");
    assert!(!rows[0].updated.is_empty());
    assert_eq!(rows[1].kind, "Inline");
    let feed = &plan.feeds.0["feed"];
    let time = feed.updated.unwrap();
    assert!(!feed.due(time));
    assert!(feed.due(Timestamp::from_second(time.as_second() + 3600)?));
    let mut update = batch(&plan);
    assert!(update.fetch("feed", &|| true).is_err());
    assert!(update.fetch("missing", &|| false).is_err());
    assert!(update.updates.is_empty());
    // Model a successful HTTPS response without making a request.
    update.updates.insert("feed".into(), downloaded(NEW)?);
    let mut next = plan.clone();
    let writes = update.prepare(&mut next)?;
    assert_eq!(fs::read(&path)?, ORIGINAL);
    assert_eq!(
        plan.hosted.as_ref().unwrap()["proxy-providers"]["feed"]["payload"][0]["name"],
        "First"
    );
    assert_eq!(
        next.hosted.as_ref().unwrap()["proxy-providers"]["feed"]["payload"][0]["name"],
        "Second"
    );
    WriteBack::publish(&writes)?;
    assert_eq!(fs::read(&path)?, NEW);
    let again = prepared(dir.path(), doc, id, None)?;
    assert_eq!(again.hosted, next.hosted);
    Ok(())
}

#[test]
fn file_updates_are_bounded_cancellable_and_bound_to_the_active_source() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("nodes.yaml");
    fs::write(&path, ORIGINAL)?;
    let doc = fixture(json!({"type":"file","path":"./nodes.yaml"}));
    let id = Uuid::new_v4();
    let plan = prepared(dir.path(), doc.clone(), id, None)?;
    assert!(!plan.feeds.0["feed"].due(Timestamp::now()));
    fs::write(&path, NEW)?;
    let mut same = prepared(dir.path(), doc.clone(), id, Some(&plan))?;
    assert_eq!(plan.hosted, same.hosted);
    let mut changed = prepared(dir.path(), doc, Uuid::new_v4(), Some(&plan))?;
    assert_ne!(changed.hosted, same.hosted);
    let mut updates = batch(&plan);
    let count = std::cell::Cell::new(0);
    assert!(
        updates
            .fetch("feed", &|| {
                count.set(count.get() + 1);
                count.get() > 1
            })
            .is_err()
    );
    assert!(updates.updates.is_empty());
    updates.fetch("feed", &|| false)?;
    assert!(updates.prepare(&mut changed).is_err());
    let mut stale = batch(&plan);
    stale.fetch("feed", &|| false)?;
    fs::write(&path, ORIGINAL)?;
    assert!(stale.prepare(&mut same).is_err());
    fs::write(&path, NEW)?;
    let mut updates = batch(&plan);
    updates.fetch("feed", &|| false)?;
    assert!(updates.prepare(&mut same)?.is_empty());
    assert_eq!(changed.hosted, same.hosted);
    fs::write(
        &path,
        b"proxies: [{name: test, type: ssh, Private_Key: private}]",
    )?;
    let mut updates = batch(&plan);
    let error = updates.fetch("feed", &|| false).unwrap_err();
    assert!(!format!("{error:#}").contains("private"));
    assert!(updates.updates.is_empty());
    fs::write(&path, NEW)?;
    updates.budget = NEW.len() - 1;
    assert!(updates.fetch("feed", &|| false).is_err());
    assert!(updates.updates.is_empty());
    Ok(())
}

#[test]
fn unexpected_cache_changes_roll_back_only_the_published_files() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path().canonicalize()?;
    let a = Cache::new(&root, "a.yaml", None)?;
    let b = Cache::new(&root, "proxies/b.yaml", None)?;
    let c = Cache::new(&root, "c.yaml", None)?;
    fs::write(dir.path().join("a.yaml"), ORIGINAL)?;
    let before = a.modified(LIMIT)?;
    let body = || Contents {
        bytes: NEW.to_vec(),
        modified: Timestamp::now(),
    };
    let digest = jetclash_updates::digest(ORIGINAL);
    assert!(WriteBack::new(&a, None, body()).is_err());
    let batch = [
        WriteBack::new(&a, Some(&digest), body())?,
        WriteBack::new(&b, None, body())?,
        WriteBack::new(&c, None, body())?,
    ];
    fs::write(dir.path().join("c.yaml"), b"owned by another source")?;
    assert!(WriteBack::publish(&batch).is_err());
    assert_eq!(fs::read(dir.path().join("a.yaml"))?, ORIGINAL);
    assert_eq!(a.modified(LIMIT)?, before);
    assert!(!dir.path().join("proxies/b.yaml").exists());
    assert_eq!(
        fs::read(dir.path().join("c.yaml"))?,
        b"owned by another source"
    );
    Ok(())
}

#[test]
fn fallback_edits_do_not_reuse_stale_nodes_or_discard_downloaded_data() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let profile = Uuid::new_v4();
    let mut row = remote();
    row["payload"] = provider_payload(ORIGINAL)?;
    row["path"] = "cache.yaml".into();
    let plan = prepared(dir.path(), fixture(row.clone()), profile, None)?;
    row["payload"] = provider_payload(NEW)?;
    let next = prepared(dir.path(), fixture(row.clone()), profile, Some(&plan))?;
    assert_ne!(plan.hosted, next.hosted);
    assert!(next.feeds.clone().attempted(&plan.feeds).is_err());
    row.as_object_mut().unwrap().shift_remove("payload");
    assert!(prepared(dir.path(), fixture(row.clone()), profile, Some(&next)).is_err());
    fs::write(dir.path().join("cache.yaml"), NEW)?;
    let loaded = prepared(dir.path(), fixture(row.clone()), profile, None)?;
    row["payload"] = provider_payload(ORIGINAL)?;
    let next = prepared(dir.path(), fixture(row), profile, Some(&loaded))?;
    assert_eq!(loaded.hosted, next.hosted);
    Ok(())
}

#[test]
fn a_short_interval_or_failed_batch_does_not_starve_other_providers() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let now = Timestamp::now();
    let mut doc = json!({"proxy-providers":{}});
    for index in 0..9 {
        let mut row = remote();
        row["path"] = format!("p{index}.yaml").into();
        row["payload"] = provider_payload(ORIGINAL)?;
        row["interval"] = 1.into();
        doc["proxy-providers"][format!("p{index}")] = row;
    }
    let mut plan = prepared(dir.path(), doc, Uuid::new_v4(), None)?;
    assert_eq!(plan.feeds.due(now), ["p0", "p1", "p2", "p3"]);
    let mut attempted = plan.feeds.clone();
    attempted.0.retain(|name, _| name.as_str() < "p4");
    plan.feeds.attempted(&attempted)?;
    assert_eq!(plan.feeds.due(now), ["p4", "p5", "p6", "p7"]);
    for name in attempted.0.keys() {
        let feed = plan.feeds.0.get_mut(name).unwrap();
        assert!(!feed.due(now));
        feed.retry = false;
        assert!(feed.due(now));
    }
    assert_eq!(plan.feeds.due(now), ["p4", "p5", "p6", "p7"]);
    Ok(())
}

#[test]
fn malformed_sources_and_aliases_never_use_the_fallback_payload() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let profile = Uuid::new_v4();
    let mut provider = remote();
    provider["payload"] = provider_payload(ORIGINAL)?;
    let plan = prepared(dir.path(), fixture(provider.clone()), profile, None)?;
    assert!(plan.feeds.0["feed"].updated.is_none());
    assert!(plan.feeds.0["feed"].due(Timestamp::now()));
    for (key, value) in [
        ("type", json!("unsupported")),
        ("url", json!("http://node.invalid")),
        ("header", json!({"Host":["private"]})),
        ("proxy", json!("DIRECT")),
        ("age-secret-key", json!("private")),
        ("interval", json!(-1)),
        ("size-limit", json!("bad")),
    ] {
        let mut row = provider.clone();
        row[key] = value;
        let err = prepared(dir.path(), fixture(row), profile, None)
            .err()
            .unwrap();
        assert!(!format!("{err:#}").contains("private"));
    }
    for path in [
        "../outside",
        "/absolute",
        "a/../../bad",
        "C:\\drive",
        "pipe:stream",
        "AUX",
        "nul.yaml",
        "COM1",
        "LPT².log",
        "cache.db",
        "Config.yaml",
        "a/geoip.dat",
        "engine.lock",
        "folder/engine.lock.",
        "JETCLASH-RULES/data",
        ".private",
        "./",
    ] {
        assert!(Cache::new(dir.path(), path, None).is_err(), "{path}");
    }
    let bad = dir.path().join("bad");
    fs::write(
        &bad,
        b"proxies: [{name: forbidden, type: ssh, private-key: local}]",
    )?;
    provider["path"] = "bad".into();
    assert!(prepared(dir.path(), fixture(provider.clone()), profile, None).is_err());
    fs::write(&bad, ORIGINAL)?;
    let mut both = fixture(provider.clone());
    provider["path"] = "./BAD".into();
    both["proxy-providers"]["duplicate"] = provider;
    assert!(prepared(dir.path(), both, profile, None).is_err());
    fs::hard_link(&bad, dir.path().join("hard"))?;
    assert!(Cache::new(dir.path(), "hard", None)?.read(LIMIT).is_err());
    #[cfg(target_os = "macos")]
    {
        std::os::unix::fs::symlink(&bad, dir.path().join("link"))?;
        std::os::unix::fs::symlink(dir.path(), dir.path().join("alias"))?;
        for path in ["link", "alias/bad", "alias/missing"] {
            assert!(Cache::new(dir.path(), path, None)?.read(LIMIT).is_err());
        }
        assert!(
            Cache::new(&dir.path().join("alias"), "missing", None)?
                .read(LIMIT)
                .is_err()
        );
    }
    Ok(())
}
