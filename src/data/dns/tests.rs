use super::*;
use crate::data::Source;
use serde_json::json;
use uuid::Uuid;

fn raw(dns: &str) -> Arc<str> {
    format!("proxies: []\ndns: {{{dns}}}\nrules: ['MATCH,DIRECT']\n").into()
}

#[test]
fn legacy_dns_overrides_require_review_for_every_nonempty_resolver_policy() -> Result<()> {
    let mut state = State::default();
    state.network.dns_enabled = true;
    state.network.dns_yaml = "nameserver: [127.0.0.1]".into();
    let mut cases = vec![
        ("", false),
        ("nameserver-policy: {}, proxy-server-nameserver: []", false),
        ("proxy-server-nameserver-policy: null", false),
        ("nameserver: [127.0.0.1]", false),
        ("proxy-server-nameserver: [127.0.0.1]", true),
        ("nameserver-policy: {'+.example': system}", true),
        (
            "proxy-server-nameserver-policy: {'+.example': system}",
            true,
        ),
        (
            "nameserver-policy: {'+.example': system}, NAMESERVER-POLICY: {}",
            true,
        ),
    ];
    for (yaml, _) in &cases {
        state.profiles.push(Profile::local("Policy", raw(yaml)));
    }
    let legacy = state.encode()?;
    let saved = State::decode(&legacy)?;
    assert!(saved.active().dns_enabled(&saved.network));
    for ((yaml, pause), profile) in cases.drain(..).zip(&saved.profiles[1..]) {
        assert_eq!(profile.dns_needs_review(), pause, "{yaml}");
        assert_eq!(profile.dns_enabled(&saved.network), !pause);
        assert_eq!(profile.dns_yaml(&saved.network), saved.network.dns_yaml);
        assert!(
            serde_json::to_value(profile)?["dns_override"]
                .get("yaml")
                .is_none()
        );
    }
    assert!(State::decode(&saved.encode()?)?.profiles == saved.profiles);
    Ok(())
}

#[test]
fn mixed_case_root_dns_keys_follow_the_effective_document_order() -> Result<()> {
    use crate::runtime::config::{Endpoints, compile};
    let ep = Endpoints {
        mixed: 8787,
        controller: 12345,
        secret: "test-only".into(),
    };
    let policy = "{proxy-server-nameserver: [127.0.0.2], listen: '127.0.0.1:5053'}";
    for (first, last, review) in [(policy, "{}", false), ("{}", policy, true)] {
        for (a, b) in [("dns", "DNS"), ("Dns", "dns")] {
            let mut state = State::default();
            state.network.dns_enabled = true;
            state.network.dns_yaml = "nameserver: [127.0.0.3]".into();
            state.profiles[0].yaml =
                format!("{a}: {first}\n{b}: {last}\nrules: ['MATCH,DIRECT']").into();
            assert_eq!(state.review_dns(), review);
            let doc = compile(&state, state.active(), &ep)?;
            assert_eq!(doc["dns"].get("proxy-server-nameserver").is_some(), review);
            assert_eq!(doc["dns"].get("nameserver").is_some(), !review);
            assert!(doc["dns"].get("listen").is_none());
        }
    }
    Ok(())
}

#[test]
fn dns_review_binds_order_and_identity_and_stays_paused_after_reversion() -> Result<()> {
    const ORIGINAL: &str = "nameserver-policy: {'+.example': system, 'app.example': 127.0.0.1}";
    let mut p = Profile::local("Source", raw(ORIGINAL));
    p.source = Some(Source {
        url: "https://source.invalid/a?token=synthetic".into(),
        ..Default::default()
    });
    p.set_dns(true, "nameserver-policy: {}".into())?;
    let metadata = serde_json::to_string(&p.dns_override)?;
    assert!(!metadata.contains("app.example") && !metadata.contains("synthetic"));
    let defaults = Network::default();
    let mut same = p.clone();
    same.yaml = raw(&format!("ipv6: false, {ORIGINAL}"));
    assert!(!same.review_dns(&defaults, false));
    assert!(same.dns_enabled(&defaults));
    for field in [
        "nameserver-policy: {'app.example': 127.0.0.1, '+.example': system}",
        "nameserver-policy: {'+.example': system, 'app.example': 127.0.0.2}",
        "nameserver-policy: {}",
        "nameserver-policy: {'+.example': system, 'app.example': 127.0.0.1}, proxy-server-nameserver: [system]",
    ] {
        let mut changed = p.clone();
        changed.yaml = raw(field);
        assert!(changed.review_dns(&defaults, false));
        assert!(!changed.dns_enabled(&defaults));
        changed.yaml = p.yaml.clone();
        assert!(!changed.review_dns(&defaults, false));
        assert!(changed.dns_needs_review());
        assert!(!changed.permits_dns(&parse(&changed.yaml)?)?);
        changed.set_dns(true, "nameserver-policy: {}".into())?;
        assert!(changed.permits_dns(&parse(&changed.yaml)?)?);
    }
    let mut copy = p.clone();
    copy.id = Uuid::new_v4();
    assert!(copy.review_dns(&defaults, false));
    assert!(p.review_dns(&defaults, true));
    assert!(!p.dns_enabled(&defaults));
    assert_eq!(
        serde_json::to_value(&p)?["dns_override"]["mode"],
        json!("review")
    );
    Ok(())
}

#[test]
fn stale_or_modified_dns_decisions_cannot_override_the_effective_profile() -> Result<()> {
    use crate::runtime::config::{Endpoints, compile};
    let mut state = State::default();
    let ep = Endpoints {
        mixed: 8787,
        controller: 12345,
        secret: "test-only".into(),
    };
    state.profiles[0].yaml = raw("nameserver: [127.0.0.1]");
    state.profiles[0].set_dns(true, "nameserver: [127.0.0.2]".into())?;
    let effective = |s: &State| compile(s, s.active(), &ep);
    assert_eq!(effective(&state)?["dns"]["nameserver"][0], "127.0.0.2");
    let approved = state.clone();
    state.profiles[0].yaml = raw("nameserver: [127.0.0.1], proxy-server-nameserver: [system]");
    assert_eq!(effective(&state)?["dns"]["nameserver"][0], "127.0.0.1");
    let restored = State::decode(&state.encode()?)?;
    assert!(restored.active().dns_needs_review());
    assert_eq!(effective(&restored)?["dns"]["nameserver"][0], "127.0.0.1");
    let mut changed = approved.clone();
    changed.profiles[0].set_dns(false, String::new())?;
    assert!(!crate::rules::same_context(&approved, &changed));
    Ok(())
}
