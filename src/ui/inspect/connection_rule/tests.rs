use super::{
    Arc, Command, Condition, Connection, Profile, Uuid, Value, command, conditions, current,
    domain, json, preview,
};

fn snapshot(metadata: Value) -> Connection {
    serde_json::from_value(json!({
        "id": "fixture", "metadata": metadata, "upload": 0, "download": 0
    }))
    .unwrap()
}

#[test]
fn use_only_reported_targets_and_never_guess_parent_domains() {
    let c = snapshot(json!({
        "host":"fallback.test", "sniffHost":"Api.Shop.Example.co.uk.",
        "destinationIP":"2001:db8::1", "destinationPort":443,
        "remoteDestination":"192.0.2.2", "process":"Browser", "processPath":"/My Apps/Browser"
    }));
    assert_eq!(
        conditions(&c),
        [
            Condition("DOMAIN", "api.shop.example.co.uk".into()),
            Condition("DOMAIN-SUFFIX", "api.shop.example.co.uk".into()),
            Condition("IP-CIDR6", "2001:db8::1/128".into()),
            Condition("PROCESS-NAME", "Browser".into()),
            Condition("PROCESS-PATH", "/My Apps/Browser".into()),
        ]
    );
    for remote in ["gateway.test", "192.0.2.2", "2001:db8::1"] {
        assert!(conditions(&snapshot(json!({"remoteDestination":remote}))).is_empty());
    }
    assert_eq!(
        conditions(&snapshot(json!({"destinationIP":"192.0.2.1"}))),
        [Condition("IP-CIDR", "192.0.2.1/32".into())]
    );
}

#[test]
fn reject_unsafe_metadata_and_policy_names() {
    let rule = Condition("DOMAIN", "example.test".into());
    for value in [
        "",
        "x,REJECT",
        "x\ny",
        "x\0",
        "x\u{202e}",
        " x",
        &"a".repeat(4097),
    ] {
        let c = snapshot(json!({"host":value, "process":value, "processPath":value}));
        assert!(conditions(&c).is_empty());
        assert!(preview("", &rule, value).is_err());
    }
    for host in [
        "*.test",
        "a..b",
        "-a.test",
        "a.test:443",
        "2001:db8::1",
        &"a".repeat(64),
    ] {
        assert!(domain(host).is_none());
    }
}

#[test]
fn prepend_then_edit_first_match_without_touching_other_rules() {
    let rule = Condition("DOMAIN", "example.test".into());
    let source = "prepend: ['DOMAIN-SUFFIX,example.test,DIRECT']\nappend: ['MATCH,DIRECT']\ndelete: ['MATCH,REJECT']";
    let created = preview(source, &rule, "Office: #1").unwrap();
    assert!(created.old.is_none());
    let edited = preview(&created.rules, &rule, "REJECT").unwrap();
    assert_eq!(
        edited.old.as_deref(),
        Some("DOMAIN,example.test,Office: #1")
    );
    assert_eq!(
        serde_saphyr::from_str::<Value>(&edited.rules).unwrap(),
        json!({
            "prepend":["DOMAIN,example.test,REJECT", "DOMAIN-SUFFIX,example.test,DIRECT"],
            "append":["MATCH,DIRECT"], "delete":["MATCH,REJECT"]
        })
    );
}

#[test]
fn ipv6_append_keeps_position_and_resolution_option() {
    let rule = Condition("IP-CIDR6", "2001:db8::1/128".into());
    let source = "append: ['DOMAIN,x.test,DIRECT', 'IP-CIDR,2001:0db8::1/128,DIRECT,no-resolve']";
    let edit = preview(source, &rule, "REJECT").unwrap();
    assert_eq!((edit.section, edit.index), ("append", 1));
    assert_eq!(edit.line, "IP-CIDR,2001:0db8::1/128,REJECT,no-resolve");
    assert_eq!(edit.rules, source.replace("/128,DIRECT", "/128,REJECT"));
}

#[test]
fn preserve_comments_unicode_spacing_and_duplicate_priority() {
    let source = "# 规则\r\nprepend: # local\r\n  - DOMAIN,Example.TEST, DIRECT  # first\r\n  - 'DOMAIN,example.test,DIRECT'\r\nappend: []\r\n";
    let rule = Condition("DOMAIN", "example.test".into());
    let edit = preview(source, &rule, "节点").unwrap();
    assert_eq!(edit.rules, source.replacen("DIRECT", "节点", 1));
    let edit = preview(&edit.rules, &rule, "Office: #1").unwrap();
    assert_eq!(
        edit.rules,
        source.replace(
            "DOMAIN,Example.TEST, DIRECT",
            "\"DOMAIN,Example.TEST, Office: #1\""
        )
    );
}

#[test]
fn insertion_keeps_yaml_style_and_comments() {
    let rule = Condition("DOMAIN", "example.test".into());
    for (source, expected) in [
        (
            "# keep",
            "# keep\nprepend:\n  - \"DOMAIN,example.test,DIRECT\"\n",
        ),
        (
            "# keep\nappend: []",
            "# keep\nprepend: [\"DOMAIN,example.test,DIRECT\"]\nappend: []",
        ),
        (
            "{append: []}",
            "{\"prepend\": [\"DOMAIN,example.test,DIRECT\"], append: []}",
        ),
        (
            "prepend: [] # keep",
            "prepend: [\"DOMAIN,example.test,DIRECT\"] # keep",
        ),
        (
            "prepend: # keep\r\n  - MATCH,REJECT",
            "prepend: # keep\r\n  - \"DOMAIN,example.test,DIRECT\"\r\n  - MATCH,REJECT",
        ),
        (
            "prepend:\n- MATCH,REJECT",
            "prepend:\n- \"DOMAIN,example.test,DIRECT\"\n- MATCH,REJECT",
        ),
    ] {
        assert_eq!(preview(source, &rule, "DIRECT").unwrap().rules, expected);
    }
}

#[test]
fn process_match_retains_original_case_and_quotes() {
    let rule = Condition("PROCESS-NAME", "Browser".into());
    let source = "append: ['PROCESS-NAME,BROWSER,DIRECT'] # keep";
    assert_eq!(
        preview(source, &rule, "Joe's group").unwrap().rules,
        source.replace("DIRECT", "Joe''s group")
    );
}

#[test]
fn do_not_change_shared_aliases_or_discard_multiline_comments() {
    let rule = Condition("DOMAIN", "example.test".into());
    for source in [
        "prepend: [&shared 'DOMAIN,example.test,DIRECT', *shared]",
        "prepend:\n  - >- # keep\n    DOMAIN,example.test,DIRECT\n",
    ] {
        assert!(preview(source, &rule, "REJECT").is_err());
    }
}

#[test]
fn command_changes_only_the_local_sequence() {
    let mut original = Profile::local("fixture", "rules: ['MATCH,DIRECT']");
    original.enhancement.merge = "ipv6: false".into();
    let rule = Condition("PROCESS-NAME", "Browser".into());
    let edit = preview("", &rule, "REJECT").unwrap();
    let Command::EditConnectionRule { previous, rules } =
        command(&original, &original, &edit.rules).unwrap()
    else {
        panic!("expected an edit")
    };
    assert!(current(&previous, &original));
    assert_eq!(rules, edit.rules);
    let mut profile = previous.clone();
    profile.enhancement.rules = rules;
    assert!(command(&original, &profile, &edit.rules).is_err());
    profile.enhancement.rules.clear();
    assert!(current(&profile, &original));
}

#[test]
fn reject_ambiguous_edits_and_stale_snapshots() {
    let rule = Condition("DOMAIN", "example.test".into());
    for source in [
        "[",
        "prepend: oops",
        "other: []",
        "append: ['DOMAIN,example.test,A,extra']",
    ] {
        assert!(preview(source, &rule, "DIRECT").is_err());
    }
    let profile = Profile::local("fixture", "rules: []");
    assert!(current(&profile, &profile.clone()));
    let mut other = profile.clone();
    other.id = Uuid::new_v4();
    assert!(!current(&profile, &other));
    let mut changed = profile.clone();
    changed.enhancement.rules = "prepend: []".into();
    assert!(!current(&profile, &changed));
    let mut refreshed = profile.clone();
    refreshed.yaml = Arc::from(profile.yaml.as_ref());
    assert!(!current(&profile, &refreshed));
}
