use super::*;

fn fixture() -> Value {
    json!({"proxies":{
        "GLOBAL":{"type":"Selector","now":"DIRECT","all":["DIRECT","REJECT","Leaf","Route","Auto"]},
        "DIRECT":{"type":"Direct"},
        "REJECT":{"type":"Reject"},
        "Leaf":{"type":"Vless"},
        "Route":{"type":"Selector","now":"Auto","all":["DIRECT","Auto"]},
        "Auto":{"type":"URLTest","fixed":"Down","now":"Leaf","all":["Down","Leaf"]},
        "Down":{"type":"Trojan","alive":false}
    }})
}

fn pick(snapshot: Value) -> Result<Option<(String, String)>> {
    serde_json::from_value::<Catalog>(snapshot)?.initial(&BTreeMap::new(), None)
}

#[test]
fn global_checks_shared_direct_group_membership_once() -> Result<()> {
    let mut doc = fixture();
    let proxies = &mut doc["proxies"];
    let mut candidates = vec!["DIRECT".to_owned(), "Leaf".to_owned()];
    for i in 0..4096 {
        let name = format!("Selector-{i}");
        proxies[&name] = json!({"type":"Selector","now":"Shared","all":["Shared"]});
        candidates.push(name);
    }
    let mut members = candidates[2..].to_vec();
    members.extend(["Leaf".into(), "DIRECT".into()]);
    proxies["Shared"] = json!({"type":"Selector","now":"DIRECT","all":members});
    candidates.push("Route".into());
    proxies["GLOBAL"]["all"] = json!(candidates);

    let catalog: Catalog = serde_json::from_value(doc)?;
    let saved = BTreeMap::from([("Shared".into(), "Leaf".into())]);
    assert_eq!(
        catalog.initial(&saved, None)?,
        Some(("DIRECT".into(), "Route".into()))
    );
    // One check each for the current member and the saved pin.
    assert_eq!(catalog.proxies["Shared"].membership_checks.get(), 2);
    Ok(())
}

#[test]
fn global_retries_shared_path_with_each_candidates_depth_budget() -> Result<()> {
    let mut doc = fixture();
    let proxies = &mut doc["proxies"];
    let mut next = "Leaf".to_owned();
    for i in 0..64 {
        proxies[format!("G{i}")] = json!({"type":"Selector","now":next,"all":[next]});
        next = format!("G{i}");
    }
    // G63 exhausts the limit before reaching Leaf; G62 reaches it on step 64.
    proxies["GLOBAL"]["all"] = json!(["DIRECT", "G63", "G62", "Route"]);
    assert_eq!(pick(doc)?, Some(("DIRECT".into(), "G62".into())));
    Ok(())
}

#[test]
fn global_prefers_the_first_working_group_even_during_pin_failover() -> Result<()> {
    let catalog: Catalog = serde_json::from_value(fixture())?;
    let saved = BTreeMap::from([("Auto".into(), "Down".into())]);
    assert_eq!(
        catalog.initial(&saved, None)?,
        Some(("DIRECT".into(), "Route".into()))
    );
    Ok(())
}

#[test]
fn global_skips_unsafe_and_unresolved_paths() -> Result<()> {
    for invalid in [
        json!({"type":"LoadBalance","all":["Leaf"],"now":"Leaf"}),
        json!({"type":"Selector","all":["Leaf"],"now":"Missing"}),
        json!({"type":"Selector","all":["Auto"],"now":"Auto"}),
        json!({"type":"Selector","all":["Route"],"now":"Route"}),
        json!({"type":"Selector","all":["DIRECT"],"now":"DIRECT"}),
        json!({"type":"Fallback","hidden":true,"all":["Leaf"],"now":"Leaf"}),
        json!({"type":"Direct"}),
        json!({"type":"PassRule"}),
        json!({"type":"Unknown"}),
        json!({"type":"Trojan","alive":false}),
        json!({"type":"Vless","hidden":true}),
    ] {
        let mut doc = fixture();
        doc["proxies"]["Auto"] = invalid;
        assert_eq!(pick(doc)?, Some(("DIRECT".into(), "Leaf".into())));
    }
    let mut doc = fixture();
    doc["proxies"]["GLOBAL"]["all"] = json!(["DIRECT", "REJECT", "Missing", "Down"]);
    assert_eq!(pick(doc)?, None);
    Ok(())
}

#[test]
fn global_respects_manual_choices_defaults_and_custom_groups() -> Result<()> {
    let catalog: Catalog = serde_json::from_value(fixture())?;
    for name in ["DIRECT", "REJECT", "Route", "Leaf"] {
        let saved = BTreeMap::from([("GLOBAL".into(), name.into())]);
        assert_eq!(catalog.initial(&saved, None)?, None);
        assert_eq!(catalog.initial(&BTreeMap::new(), Some(name))?, None);
    }
    let broken = BTreeMap::from([("GLOBAL".into(), "Gone".into())]);
    assert!(catalog.initial(&broken, None).is_err());
    let broken_path = BTreeMap::from([
        ("GLOBAL".into(), "Route".into()),
        ("Route".into(), "Removed".into()),
    ]);
    assert!(catalog.initial(&broken_path, None).is_err());
    assert!(catalog.initial(&BTreeMap::new(), Some("Gone")).is_err());
    for now in ["Route", "Leaf", "REJECT", "Gone", ""] {
        let mut doc = fixture();
        doc["proxies"]["GLOBAL"]["now"] = json!(now);
        assert_eq!(pick(doc)?, None);
    }
    for kind in ["LoadBalance", "URLTest", "Fallback"] {
        let mut doc = fixture();
        doc["proxies"]["GLOBAL"]["type"] = json!(kind);
        assert_eq!(pick(doc)?, None);
    }
    let mut doc = fixture();
    doc["proxies"]["GLOBAL"] = json!({"type":"select","now":"REJECT","all":["REJECT","Leaf"]});
    assert_eq!(pick(doc.clone())?, Some(("REJECT".into(), "Leaf".into())));
    doc["proxies"]["GLOBAL"]["hidden"] = json!(true);
    assert_eq!(pick(doc)?, None);
    Ok(())
}
