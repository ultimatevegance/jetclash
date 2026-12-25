use super::{
    Coverage::{Hit, Miss, Unknown},
    Input, Snapshot, evaluate,
};
use crate::rules::source;

fn snapshot(id: &str, body: &str) -> Snapshot {
    Snapshot::parse(source(id).unwrap(), body.as_bytes().to_vec()).unwrap()
}

fn domain(host: &str) -> Input<'_> {
    Input {
        domain: Some(host),
        ..Input::default()
    }
}

fn ip(address: &str) -> Input<'static> {
    Input {
        ip: Some(address.parse().unwrap()),
        ..Input::default()
    }
}

fn process(name: &str) -> Input<'_> {
    Input {
        process: Some(name),
        ..Input::default()
    }
}

#[test]
fn domain_boundaries_and_original_spelling() {
    let rules = snapshot(
        "reject",
        "\u{feff}payload:\n # ignored\n - '.Sub.test'\n - +.Both.test\n - \"Only.test\"\n - +.deep.sub.test\n",
    );
    let inputs = [
        "sub.test",
        "DEEP.SUB.test",
        "a.b.sub.test",
        "notsub.test",
        "both.test",
        "a.Both.test",
        "both.test.",
        "only.TEST",
        "x.only.test",
        "a.b.sub.test",
        "other.test",
    ]
    .map(domain);
    assert_eq!(
        evaluate(&rules, &inputs),
        [
            Miss,
            Hit(".Sub.test".into()),
            Hit(".Sub.test".into()),
            Miss,
            Hit("+.Both.test".into()),
            Hit("+.Both.test".into()),
            Miss,
            Hit("Only.test".into()),
            Miss,
            Hit(".Sub.test".into()),
            Miss,
        ]
    );
}

#[test]
fn process_is_the_entire_name() {
    let rules = snapshot(
        "applications",
        "payload:\n - 'PROCESS-NAME,Some App.exe'\n - PROCESS-NAME,Agent\n",
    );
    let inputs = [
        "SOME APP.EXE",
        "Some App",
        "agent",
        "/bin/Agent",
        "Agent ",
        "Agent2",
        "",
        " ",
        "ſome App.exe",
    ]
    .map(process);
    assert_eq!(
        evaluate(&rules, &inputs),
        [
            Hit("PROCESS-NAME,Some App.exe".into()),
            Miss,
            Hit("PROCESS-NAME,Agent".into()),
            Miss,
            Miss,
            Miss,
            Unknown,
            Unknown,
            Unknown
        ]
    );
}

#[test]
fn cidr_masks_host_bits_and_keeps_address_families_separate() {
    let rules = snapshot(
        "cn-ip",
        "192.0.2.129/25\n2001:db8::7/126\n::ffff:198.51.100.0/120\n203.0.113.1/32\n::1/128\n",
    );
    let inputs = [
        "192.0.2.127",
        "192.0.2.128",
        "192.0.2.255",
        "::ffff:192.0.2.128",
        "2001:db8::3",
        "2001:db8::4",
        "2001:db8::7",
        "2001:db8::8",
        "198.51.100.1",
        "::ffff:198.51.100.1",
        "203.0.113.1",
        "::1",
        "0.0.0.1",
    ]
    .map(ip);
    let v4 = Hit("192.0.2.129/25".into());
    let v6 = Hit("2001:db8::7/126".into());
    assert_eq!(
        evaluate(&rules, &inputs),
        [
            Miss,
            v4.clone(),
            v4.clone(),
            v4,
            Miss,
            v6.clone(),
            v6,
            Miss,
            Miss,
            Miss,
            Hit("203.0.113.1/32".into()),
            Hit("::1/128".into()),
            Miss
        ]
    );
}

#[test]
fn missing_or_unsafe_values_never_imply_a_miss() {
    let huge = "x".repeat(1 << 20);
    let rules = snapshot("ads", "+.example.test\n");
    let inputs = [
        Input::default(),
        ip("192.0.2.1"),
        process("example.test"),
        domain(""),
        domain(".example.test"),
        domain("+.example.test"),
        domain("x..example.test"),
        domain("é.example.test"),
        domain("192.0.2.1"),
        domain(&huge),
    ];
    assert_eq!(evaluate(&rules, &inputs), vec![Unknown; inputs.len()]);
    assert!(evaluate(&rules, &[]).is_empty());
    let apps = snapshot("applications", "payload:\n - PROCESS-NAME,app\n");
    assert_eq!(
        evaluate(&apps, &[domain("app"), process(&huge)]),
        [Unknown, Unknown]
    );
    let nets = snapshot("cn-ip", "192.0.2.0/24");
    assert_eq!(
        evaluate(&nets, &[domain("192.0.2.1"), domain("example.test")]),
        [Unknown, Unknown]
    );
}

#[test]
fn cancellation_discards_partial_hits_and_stops_the_scan() {
    let body = "early.test\n".repeat(8000) + "late.test\n";
    let rules = snapshot("ads", &body);
    let attempts = std::cell::Cell::new(0);
    let stopped = || {
        attempts.set(attempts.get() + 1);
        attempts.get() >= 4
    };
    let result = super::evaluate_until(
        &rules,
        &[domain("early.test"), domain("late.test")],
        &stopped,
    );
    assert!(result.is_none());
    assert_eq!(attempts.get(), 4);
    assert!(super::evaluate_until(&rules, &[], &|| true).is_none());
}

#[test]
fn full_snapshot_with_overlapping_suffixes_and_late_hits() {
    let body = ".early.test\n".repeat(499_999) + "+.late.test\n";
    let rules = snapshot("ads", &body);
    let hosts: Vec<_> = (0..4096)
        .map(|i| format!("{i}.{}.test", ["early", "late", "other"][i % 3]))
        .collect();
    let inputs: Vec<_> = hosts.iter().map(|host| domain(host)).collect();
    let results = evaluate(&rules, &inputs);
    assert_eq!(results.len(), inputs.len());
    let expected = [Hit(".early.test".into()), Hit("+.late.test".into()), Miss];
    for (i, result) in results.iter().enumerate() {
        assert_eq!(result, &expected[i % 3], "input {i}");
    }
}
