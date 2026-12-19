use super::{Arc, Command, Document, Profile, Section, State, current};
use Section::*;
use serde_json::json;

const SAMPLE: &str = r#"
proxies:
  - {name: A, type: ss, server: a.example, port: 443, cipher: aes-128-gcm, password: 1234, plugin-opts: {tls: true}}
proxy-groups:
  - {name: B, type: select, proxies: [A, DIRECT], hidden: true}
rules: [ "DOMAIN,example.org,B", "AND,((NETWORK,TCP),(DST-PORT,443)),DIRECT", "MATCH,DIRECT" ]
custom: {nested: [null, true, "012", {key: abc}]}
"#;

#[test]
fn round_trip_preserves_advanced_data_and_original_identity() {
    let original = Profile::local("test", SAMPLE);
    let mut doc = Document::load(SAMPLE).unwrap();
    let mut proxy = Nodes.fields(doc.items(Nodes).first()).unwrap();
    proxy[3] = "8080".into();
    doc.put(Nodes, Some(0), &proxy).unwrap();
    let mut group = Groups.fields(doc.items(Groups).first()).unwrap();
    group[2] = "DIRECT\nA".into();
    doc.put(Groups, Some(0), &group).unwrap();
    let Command::Edit { profile, previous } = doc.command(&original).unwrap() else {
        panic!()
    };
    assert!(Arc::ptr_eq(&previous.yaml, &original.yaml));
    let mut expected: serde_json::Value = serde_saphyr::from_str(SAMPLE).unwrap();
    expected["proxies"][0]["port"] = json!(8080);
    expected["proxy-groups"][0]["proxies"] = json!(["DIRECT", "A"]);
    let actual: serde_json::Value = serde_saphyr::from_str(&profile.yaml).unwrap();
    assert_eq!(actual, expected);
}

#[test]
fn invalid_shapes_and_unrecognized_entries_are_not_replaced() {
    for bad in [
        "rules: null",
        "Proxies: []",
        "proxy-groups: {}",
        "rules: []\nrules: []",
        "---\nrules: []\n---\nmode: direct",
    ] {
        assert!(Document::load(bad).is_none());
    }
    let mut doc =
        Document::load("proxies: [{name: A, type: ss, password: {secret: true}}]\nrules: [42]")
            .unwrap();
    for s in [Rules, Nodes] {
        assert!(!doc.remove(s, 0));
        assert!(doc.put(s, Some(0), &s.fields(None).unwrap()).is_err());
    }
}

#[test]
fn edits_are_atomic_and_validate_names_addresses_ports_and_members() {
    let mut doc = Document::load(SAMPLE).unwrap();
    let mut proxy = Nodes.fields(None).unwrap();
    proxy[0] = "B".into();
    proxy[2] = "node.example".into();
    proxy[3] = "1080".into();
    assert!(doc.put(Nodes, None, &proxy).is_err());
    proxy[0] = "C".into();
    for bad in ["0", "65536", "80.5", ""] {
        proxy[3] = bad.into();
        assert!(doc.put(Nodes, None, &proxy).is_err());
    }
    proxy[3] = "1080".into();
    proxy[2] = "bad host".into();
    assert!(doc.put(Nodes, None, &proxy).is_err());
    proxy[2] = "::1".into();
    assert_eq!(doc.put(Nodes, None, &proxy), Ok(1));
    let mut group = Groups.fields(doc.items(Groups).first()).unwrap();
    for bad in ["B", "A\nA", ""] {
        group[2] = bad.into();
        assert!(doc.put(Groups, Some(0), &group).is_err());
    }
    assert_eq!(doc.items(Groups)[0]["proxies"], json!(["A", "DIRECT"]));
}

#[test]
fn rules_can_move_around_opaque_rules_without_rewriting_them() {
    let mut doc = Document::load(SAMPLE).unwrap();
    let opaque = doc.items(Rules)[1].clone();
    assert!(!doc.remove(Rules, 1));
    let mut rule = Rules.fields(None).unwrap();
    for bad in ["", "example.com,REJECT", "example.com\nMATCH"] {
        rule[1] = bad.into();
        assert!(doc.put(Rules, None, &rule).is_err());
    }
    rule[0] = "IP-CIDR".into();
    rule[1] = "192.0.2.1/33".into();
    assert!(doc.put(Rules, None, &rule).is_err());
    rule[1] = "192.0.2.0/24".into();
    rule[3] = "no-resolve".into();
    assert_eq!(doc.put(Rules, None, &rule), Ok(2));
    assert!(doc.move_to(Rules, 2, 1));
    assert_eq!(doc.items(Rules)[2], opaque);
    assert!(doc.move_to(Rules, 1, 2));
    assert_eq!(
        doc.items(Rules)[2],
        "IP-CIDR,192.0.2.0/24,DIRECT,no-resolve"
    );
    assert!(doc.remove(Rules, 0));
    assert_eq!(doc.items(Rules)[0], opaque);
    assert_eq!(doc.items(Rules)[2], "MATCH,DIRECT");
}

#[test]
fn equal_text_from_a_new_snapshot_is_stale() {
    let mut state = State::default();
    let original = state.active().clone();
    assert!(current(&original, &state));
    state.profile_mut(original.id).unwrap().yaml = Arc::from(original.yaml.as_ref());
    assert!(!current(&original, &state));
}
