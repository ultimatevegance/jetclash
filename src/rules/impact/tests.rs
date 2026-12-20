use super::*;
use crate::rules::{Placement, source};
use serde_json::json;
use std::sync::Arc;

fn list(id: &str, entries: &str) -> Snapshot {
    Snapshot::parse(source(id).unwrap(), entries.as_bytes().to_vec()).unwrap()
}

fn at(seconds: i64) -> Timestamp {
    Timestamp::from_second(seconds).unwrap()
}

fn tracker(id: u128, host: &str, start: i64) -> Tracker {
    serde_json::from_value(json!({
        "id": Uuid::from_u128(id), "start": at(start).to_string(),
        "metadata": {
            "type":"Https", "network":"tcp", "inboundName":"local-test",
            "host": host, "sourceIP":"127.0.0.1", "sourcePort": 24567,
            "destinationIP":"192.0.2.1", "destinationPort":"443",
            "process":"example-app", "processPath":"/private/example-app"
        },
        "rule":"DomainSuffix", "rulePayload":"example.test",
        "chains":["private.exit","hop","local group"], "providerChains":["private-provider","",""]
    }))
    .unwrap()
}

fn before() -> Baseline {
    Baseline::capture(
        vec![tracker(1, "a.example.test", 1)],
        None,
        &list("github", "+.example.test\n"),
        at(3),
    )
}

fn route_result(row: Tracker) -> Outcome {
    let baseline = before();
    let observed = baseline.compare(vec![row], at(4), at(10));
    baseline.targets[0].outcome(&observed[0])
}

#[test]
fn stopping_between_versions_discards_the_candidate_result() {
    let old = Binding {
        snapshot: Arc::new(list("github", "old.test\n")),
        target: "DIRECT".into(),
        placement: Placement::First,
        enabled: true,
    };
    let calls = std::cell::Cell::new(0);
    let result = Baseline::try_capture(
        vec![tracker(1, "new.test", 1)],
        Some(&old),
        &list("github", "new.test\n"),
        at(3),
        &|| {
            calls.set(calls.get() + 1);
            calls.get() >= 4
        },
    );
    assert!(result.is_none());
    assert_eq!(calls.get(), 4);
}

#[test]
fn one_snapshot_records_actual_entries_and_disabled_is_absent() {
    let mut old = Binding {
        snapshot: Arc::new(list("github", "+.was.test\n+.both.test\n")),
        target: "DIRECT".into(),
        placement: Placement::First,
        enabled: true,
    };
    let next = list("github", "+.now.test\nboth.test\n");
    let rows = || {
        let mut a = tracker(1, "ignored.test", 1);
        a.metadata.as_mut().unwrap().sniff_host = "x.now.test".into();
        vec![
            a,
            tracker(2, "was.test", 1),
            tracker(3, "both.test", 1),
            tracker(4, "other.test", 1),
            tracker(5, "", 1),
            tracker(6, "OTHER.TEST", 2),
        ]
    };
    let baseline = Baseline::capture(rows(), Some(&old), &next, at(3));
    let stats = baseline.counts(None);
    assert_eq!(
        stats,
        Counts {
            connections: 6,
            targets: 5,
            added: 1,
            removed: 1,
            retained: 1,
            outside: 1,
            unknown: 1,
            ..Counts::default()
        }
    );
    assert_eq!(
        baseline.targets[0].candidate,
        Coverage::Hit("+.now.test".into())
    );
    assert_eq!(
        baseline.targets[1].before,
        Some(Coverage::Hit("+.was.test".into()))
    );
    assert_eq!(baseline.targets[4].routes.total(), 2);
    old.enabled = false;
    let baseline = Baseline::capture(rows(), Some(&old), &next, at(3));
    assert!(baseline.targets.iter().all(|t| t.before.is_none()));
    assert_eq!(baseline.counts(None).added, 2);
    assert_eq!(baseline.counts(None).removed, 0);
}

#[test]
fn excludes_old_ids_inflight_times_and_unmatched_targets() {
    let host = "a.example.test";
    assert_eq!(route_result(tracker(1, host, 8)), Outcome::OldOnly);
    for time in [1, 3, 4] {
        assert_eq!(route_result(tracker(2, host, time)), Outcome::OldOnly);
    }
    assert_eq!(route_result(tracker(2, host, 11)), Outcome::Unknown);
    let mut row = tracker(2, host, 8);
    row.start = None;
    assert_eq!(route_result(row), Outcome::Unknown);
    // A shared IP without a hostname cannot prove a match or absence.
    assert_eq!(route_result(tracker(2, "", 5)), Outcome::Unknown);
    for name in ["b.example.test", "a.example.test."] {
        assert_eq!(route_result(tracker(2, name, 5)), Outcome::NoNew);
    }
    for change in [
        |m: &mut Metadata| m.process_path.push_str(".other"),
        |m: &mut Metadata| m.port = Some(80),
        |m: &mut Metadata| m.network = "udp".into(),
        |m: &mut Metadata| m.source = Some("127.0.0.2".parse().unwrap()),
        |m: &mut Metadata| m.inbound_name = "other".into(),
    ] {
        let mut row = tracker(2, host, 5);
        change(row.metadata.as_mut().unwrap());
        assert_eq!(route_result(row), Outcome::NoNew);
    }
    assert_eq!(route_result(tracker(2, host, 5)), Outcome::Same);
}

#[test]
fn fresh_identity_gaps_prevent_old_only_and_same() {
    let host = "a.example.test";
    let base = before();
    for change in [
        |m: &mut Metadata| m.source = None,
        |m: &mut Metadata| m.source = Some("::".parse().unwrap()),
        |m: &mut Metadata| m.port = None,
        |m: &mut Metadata| m.network.clear(),
        |m: &mut Metadata| m.network = "invalid".into(),
        |m: &mut Metadata| m.kind.clear(),
        |m: &mut Metadata| m.inbound_name.clear(),
        |m: &mut Metadata| m.inbound_port = Some(9876),
        |m: &mut Metadata| m.host.clear(),
        |m: &mut Metadata| m.host = "bad host".into(),
        |m: &mut Metadata| *m = Metadata::default(),
    ] {
        for complete in [false, true] {
            let mut partial = tracker(2, host, 6);
            change(partial.metadata.as_mut().unwrap());
            let mut rows = vec![tracker(1, host, 1), partial];
            if complete {
                rows.push(tracker(3, host, 7));
            }
            let seen = base.compare(rows, at(4), at(10));
            assert_eq!(seen[0].old, 1);
            assert_eq!(seen[0].uncertain, 1);
            assert_eq!(seen[0].new.total(), usize::from(complete));
            assert_eq!(base.targets[0].outcome(&seen[0]), Outcome::Unknown);
            assert_eq!(base.matched(&seen[0]), Match::Unknown);
        }
    }
    let mut row = tracker(2, host, 5);
    row.metadata = None;
    assert_eq!(route_result(row), Outcome::Unknown);
}

#[test]
fn malformed_wire_fields_and_missing_domain_are_inconclusive() {
    for (source, port) in [("bad", "443"), ("127.0.0.1", "bad")] {
        let row = serde_json::from_value(json!({
            "id": Uuid::from_u128(2), "start": at(6).to_string(),
            "metadata": {
                "network": "tcp", "type": "Https", "inboundName": "local-test",
                "host": "a.example.test", "sourceIP": source, "destinationPort": port,
                "process": "example-app", "processPath": "/private/example-app"
            }
        }))
        .unwrap();
        let seen = before().compare(vec![row], at(4), at(10));
        assert_eq!(seen[0].uncertain, 1);
        assert_eq!(seen[0].new.total(), 0);
    }
    let base = Baseline::capture(
        vec![tracker(1, "", 1)],
        None,
        &list("github", "+.example.test\n"),
        at(3),
    );
    let seen = base.compare(vec![tracker(2, "", 6)], at(4), at(10));
    assert_eq!(base.targets[0].outcome(&seen[0]), Outcome::Unknown);
}

#[test]
fn compatible_gaps_respect_known_conflicts_and_age_across_words() {
    let host = "a.example.test";
    let mut first = tracker(1, host, 1);
    first.metadata.as_mut().unwrap().inbound_port = Some(9876);
    let base = Baseline::capture(
        vec![first],
        None,
        &list("github", "+.example.test\n"),
        at(3),
    );
    let mut old = tracker(1, host, 1);
    old.metadata.as_mut().unwrap().inbound_port = Some(9876);
    let mut rows = vec![old];
    for id in 2..=130 {
        let mut row = tracker(id, host, 5);
        let m = row.metadata.as_mut().unwrap();
        m.port = None;
        match id % 8 {
            0 => m.process.push_str("-other"),
            1 => m.process_path.push_str("-other"),
            2 => m.source = Some("127.0.0.2".parse().unwrap()),
            3 => m.network = "udp".into(),
            4 => m.inbound_port = Some(8888),
            5 => m.host = "other.test".into(),
            6 => {
                m.host.clear();
                m.destination = Some("192.0.2.2".parse().unwrap());
            }
            _ => row.start = Some(at(4).to_string()),
        }
        rows.push(row);
    }
    let seen = base.compare(rows, at(4), at(10));
    assert_eq!(base.targets[0].outcome(&seen[0]), Outcome::OldOnly);
    let rows = (2..=130).map(|id| tracker(id, host, 5)).collect();
    let seen = base.compare(rows, at(4), at(10));
    assert_eq!(seen[0].uncertain, 129);
    assert_eq!(base.targets[0].outcome(&seen[0]), Outcome::Unknown);
}

#[test]
fn missing_host_only_affects_targets_sharing_address_and_process() {
    for list in [
        list("github", "+.example.test\n"),
        list("cn-ip", "192.0.2.0/24\n"),
    ] {
        let mut rows = vec![
            tracker(1, "a.example.test", 1),
            tracker(2, "b.example.test", 1),
            tracker(3, "c.example.test", 1),
            tracker(4, "a.example.test", 1),
        ];
        rows[1].metadata.as_mut().unwrap().destination = Some("192.0.2.2".parse().unwrap());
        rows[2]
            .metadata
            .as_mut()
            .unwrap()
            .process
            .push_str("-other");
        for i in [2, 3] {
            rows[i].metadata.as_mut().unwrap().destination = Some("192.0.2.3".parse().unwrap());
        }
        let base = Baseline::capture(rows, None, &list, at(3));
        let mut row = tracker(5, "", 6);
        let m = row.metadata.as_mut().unwrap();
        m.destination = Some("192.0.2.3".parse().unwrap());
        m.source = None;
        let seen = base.compare(vec![row], at(4), at(10));
        let counts = base.counts(Some(&seen));
        assert_eq!(counts.incomplete, 1);
        assert_eq!(counts.no_new, counts.targets - 1);
    }
}

#[test]
fn lazy_process_lookups_never_prove_a_match_or_absence() {
    let host = "a.example.test";
    for clear in [
        |m: &mut Metadata| m.process.clear(),
        |m: &mut Metadata| m.process_path.clear(),
        |m: &mut Metadata| {
            m.process.clear();
            m.process_path.clear();
        },
    ] {
        let mut later = tracker(2, host, 5);
        clear(later.metadata.as_mut().unwrap());
        assert_eq!(route_result(later), Outcome::Unknown);
        let mut first = tracker(1, host, 1);
        clear(first.metadata.as_mut().unwrap());
        let baseline = Baseline::capture(
            vec![first],
            None,
            &list("github", "+.example.test\n"),
            at(3),
        );
        let mut other = tracker(3, host, 7);
        other.metadata.as_mut().unwrap().process = "different".into();
        let seen = baseline.compare(vec![tracker(2, host, 5), other], at(4), at(10));
        assert_eq!(baseline.targets[0].outcome(&seen[0]), Outcome::Unknown);
        assert_eq!(seen[0].new.total(), 0);
    }

    let mut different = tracker(2, host, 5);
    let meta = different.metadata.as_mut().unwrap();
    meta.process = "other-app".into();
    meta.process_path.clear();
    assert_eq!(route_result(different), Outcome::NoNew);
    let base = Baseline::capture(
        vec![tracker(1, host, 1)],
        None,
        &list("applications", "payload:\n - PROCESS-NAME,example-app\n"),
        at(3),
    );
    let mut later = tracker(2, host, 5);
    later.metadata.as_mut().unwrap().process.clear();
    let seen = base.compare(vec![later], at(4), at(10));
    assert_eq!(base.targets[0].outcome(&seen[0]), Outcome::Unknown);
}

#[test]
fn a_tracker_compatible_with_multiple_baselines_cannot_prove_either_route() {
    let host = "a.example.test";
    let anonymous = |id, start| {
        let mut row = tracker(id, host, start);
        let meta = row.metadata.as_mut().unwrap();
        meta.process.clear();
        meta.process_path.clear();
        row
    };
    let candidate = list("github", "+.example.test\n");
    let base = Baseline::capture(
        vec![tracker(1, host, 1), anonymous(2, 2)],
        None,
        &candidate,
        at(3),
    );
    assert_eq!(base.targets.len(), 2);
    for fresh in [anonymous(3, 6), tracker(3, host, 6)] {
        let mut batch: Vec<_> = (4..=67).map(|id| tracker(id, "other.test", 5)).collect();
        batch.push(fresh);
        let seen = base.compare(batch, at(4), at(10));
        for (target, row) in base.targets.iter().zip(&seen) {
            assert_eq!(target.outcome(row), Outcome::Unknown);
            assert_eq!(base.matched(row), Match::Unknown);
            assert_eq!((row.uncertain, row.new.total()), (1, 0));
        }
        assert_eq!(base.counts(Some(&seen)).new, 0);
    }
    // An unrelated baseline must not interfere when both snapshots lack a
    // process name, a normal situation with process lookup disabled.
    let base = Baseline::capture(
        vec![tracker(1, "other.test", 1), anonymous(2, 2)],
        None,
        &candidate,
        at(3),
    );
    let seen = base.compare(vec![anonymous(3, 6)], at(4), at(10));
    assert_eq!(base.counts(Some(&seen)).same, 1);
}

#[test]
fn incomplete_baselines_also_prevent_exclusive_attribution() {
    let host = "a.example.test";
    let domains = list("github", "+.example.test\n");
    let cidrs = list("cn-ip", "192.0.2.0/24\n");
    let apps = list("applications", "payload:\n - PROCESS-NAME,example-app\n");
    for (candidate, gap) in [
        (&domains, "source"),
        (&domains, "port"),
        (&domains, "network"),
        (&domains, "kind"),
        (&domains, "domain"),
        (&cidrs, "destination"),
        (&apps, "process"),
        (&domains, "metadata"),
    ] {
        let mut partial = tracker(2, host, 2);
        let m = partial.metadata.as_mut().unwrap();
        match gap {
            "source" => m.source = None,
            "port" => m.port = None,
            "network" => m.network.clear(),
            "kind" => m.kind.clear(),
            "domain" => m.host.clear(),
            "destination" => m.destination = None,
            "process" => m.process.clear(),
            "metadata" => partial.metadata = None,
            _ => unreachable!(),
        }
        let base = Baseline::capture(vec![tracker(1, host, 1), partial], None, candidate, at(3));
        for size in [1, 64, 65, 128, 129] {
            let mut rows: Vec<_> = (0..size - 1)
                .map(|i| tracker(i + 4, "other.test", 5))
                .collect();
            let mut fresh = tracker(3, host, 6);
            if size % 2 == 0 {
                fresh.rule = Some("RuleSet".into());
                fresh.payload = Some(candidate.provider());
            }
            rows.push(fresh);
            let seen = base.compare(rows, at(4), at(10));
            let counts = base.counts(Some(&seen));
            assert_eq!(counts.incomplete, 2, "gap={gap} size={size}: {counts:?}");
            assert_eq!(counts.new, 0);
            assert_eq!(counts.same + counts.changed + counts.list + counts.other, 0);
            for (target, row) in base.targets.iter().zip(&seen) {
                // Every fixture shares the same IP, so the unnamed baseline
                // cannot exclude the other hosts either.
                let expected = if !target.key.comparable && matches!(gap, "domain" | "metadata") {
                    size as usize
                } else {
                    1
                };
                assert_eq!(row.uncertain, expected, "gap={gap} size={size}");
                assert_eq!(row.new.total(), 0);
                assert_eq!(base.matched(row), Match::Unknown);
            }
        }
    }
}

#[test]
fn conflicting_partial_baselines_leave_unrelated_routes_comparable() {
    let host = "a.example.test";
    for change in [
        |m: &mut Metadata| m.process.push_str("-other"),
        |m: &mut Metadata| m.port = Some(8443),
        |m: &mut Metadata| m.network = "udp".into(),
        |m: &mut Metadata| m.inbound_name = "other".into(),
        |m: &mut Metadata| m.host = "other.test".into(),
        |m: &mut Metadata| {
            m.host.clear();
            m.destination = Some("192.0.2.2".parse().unwrap());
        },
    ] {
        let mut partial = tracker(2, host, 2);
        let meta = partial.metadata.as_mut().unwrap();
        meta.source = None;
        change(meta);
        let base = Baseline::capture(
            vec![partial, tracker(1, host, 1)],
            None,
            &list("github", "+.example.test\n"),
            at(3),
        );
        let seen = base.compare(vec![tracker(3, host, 6)], at(4), at(10));
        let counts = base.counts(Some(&seen));
        assert_eq!(
            (counts.incomplete, counts.new, counts.same, counts.other),
            (1, 1, 1, 1)
        );
    }
}

#[test]
fn retired_provider_and_rotating_forward_inbound_are_inconclusive() {
    let host = "a.example.test";
    let mut later = tracker(2, host, 5);
    later.rule = Some("RuleSet".into());
    later.payload = Some(list("github", "+.retired.test\n").provider());
    let base = before();
    let seen = base.compare(vec![later], at(4), at(10));
    assert_eq!(base.targets[0].outcome(&seen[0]), Outcome::Unknown);
    assert_eq!(base.matched(&seen[0]), Match::Unknown);
    assert_eq!(seen[0].new.total(), 0);
    let mut other_list = tracker(3, host, 6);
    other_list.rule = Some("RuleSet".into());
    other_list.payload = Some(list("gitlab", "+.example.test\n").provider());
    let seen = base.compare(vec![other_list], at(4), at(10));
    assert_eq!(base.matched(&seen[0]), Match::OtherRule);

    let mut row = tracker(1, host, 1);
    row.metadata.as_mut().unwrap().inbound_name =
        format!("jetclash-forward-{}", Uuid::new_v4().simple());
    let base = Baseline::capture(vec![row], None, &list("github", "+.example.test\n"), at(3));
    assert_eq!(base.targets[0].membership(), Membership::Added);
    assert_eq!(
        base.targets[0].outcome(&Observation::default()),
        Outcome::Unknown
    );
}

#[test]
fn authentication_rules_compare_without_retaining_their_payloads() {
    let host = "a.example.test";
    for kind in ["InUser", "AND", "OR", "NOT", "SubRules"] {
        let rule = |id, user: &str| {
            let mut row = tracker(id, host, if id == 1 { 1 } else { 5 });
            row.rule = Some(kind.to_owned());
            row.payload = Some(if kind == "InUser" {
                user.into()
            } else {
                format!("((InUser,{user}) && (Network,TCP))")
            });
            row
        };
        let base = Baseline::capture(
            vec![rule(1, "alice/bob")],
            None,
            &list("github", "+.example.test\n"),
            at(3),
        );
        let target = &base.targets[0];
        let route = target.routes.counts.keys().next().unwrap();
        assert!(route.payload.is_empty(), "{kind}");
        for (user, outcome) in [
            ("alice/bob", Outcome::Same),
            ("alice/carol", Outcome::Changed),
        ] {
            let seen = base.compare(vec![rule(2, user)], at(4), at(10));
            assert_eq!(target.outcome(&seen[0]), outcome);
            assert_eq!(
                target.hidden_payload_changed(&seen[0]),
                outcome == Outcome::Changed
            );
        }
        let mut changed = rule(2, "alice/carol");
        changed.chains.as_mut().unwrap().swap(0, 1);
        let seen = base.compare(vec![changed], at(4), at(10));
        assert_eq!(target.outcome(&seen[0]), Outcome::Changed);
        assert!(target.hidden_payload_changed(&seen[0]));
        let mut chain_only = rule(2, "alice/bob");
        chain_only.chains.as_mut().unwrap().swap(0, 1);
        let seen = base.compare(vec![chain_only], at(4), at(10));
        assert_eq!(target.outcome(&seen[0]), Outcome::Changed);
        assert!(!target.hidden_payload_changed(&seen[0]));
        let seen = base.compare(
            vec![rule(2, "alice/carol"), rule(3, "alice/bob")],
            at(4),
            at(10),
        );
        assert!(!target.hidden_payload_changed(&seen[0]));
        let mut seen = base.compare(vec![rule(2, "alice/carol")], at(4), at(10));
        seen[0].uncertain = 1;
        assert!(!target.hidden_payload_changed(&seen[0]));
    }
}

#[test]
fn compares_ordered_hops_and_payload_even_if_the_exit_stays_the_same() {
    for change in [
        |t: &mut Tracker| t.payload = Some("other.test".into()),
        |t: &mut Tracker| t.rule = Some("Domain".into()),
        |t: &mut Tracker| t.chains.as_mut().unwrap()[1] = "changed".into(),
        |t: &mut Tracker| t.chains.as_mut().unwrap().swap(1, 2),
        |t: &mut Tracker| t.provider_chains.as_mut().unwrap()[1] = "other".into(),
    ] {
        let mut row = tracker(2, "a.example.test", 5);
        change(&mut row);
        let base = before();
        let seen = base.compare(vec![row], at(4), at(10));
        assert_eq!(base.targets[0].outcome(&seen[0]), Outcome::Changed);
        assert!(!base.targets[0].hidden_payload_changed(&seen[0]));
    }
    for change in [
        |t: &mut Tracker| t.rule = None,
        |t: &mut Tracker| t.payload = None,
        |t: &mut Tracker| t.chains = Some(vec![]),
        |t: &mut Tracker| t.chains.as_mut().unwrap()[1] = "a\nb".into(),
    ] {
        let mut row = tracker(2, "a.example.test", 5);
        change(&mut row);
        assert_eq!(route_result(row), Outcome::Unknown);
    }
}

#[test]
fn missing_or_truncated_provider_chains_are_not_route_evidence() {
    let host = "a.example.test";
    let candidate = list("github", "+.example.test\n");
    for length in [None, Some(0), Some(2), Some(4)] {
        let partial = |id, start| {
            let mut row = tracker(id, host, start);
            row.provider_chains = length.map(|n| vec![String::new(); n]);
            row
        };
        for first in [tracker(1, host, 1), partial(1, 1)] {
            let base = Baseline::capture(vec![first], None, &candidate, at(3));
            let seen = base.compare(vec![partial(2, 5)], at(4), at(10));
            assert_eq!(
                base.targets[0].outcome(&seen[0]),
                Outcome::Unknown,
                "{length:?}"
            );
            assert_eq!(base.matched(&seen[0]), Match::Unknown);
            assert_eq!(seen[0].new.missing, 1);
        }
        let base = Baseline::capture(vec![partial(1, 1)], None, &candidate, at(3));
        let seen = base.compare(vec![tracker(2, host, 5)], at(4), at(10));
        assert_eq!(base.targets[0].outcome(&seen[0]), Outcome::Unknown);
    }
    let mut inline = tracker(2, host, 6);
    inline.provider_chains = Some(vec![String::new(); 3]);
    assert_eq!(route_result(inline), Outcome::Changed);
}

#[test]
fn mixed_results_are_distinct_from_only_old_and_no_new() {
    let baseline = before();
    let row = |id| tracker(id, "a.example.test", 6);
    let mut hit = row(2);
    hit.rule = Some("RuleSet".into());
    hit.payload = Some(baseline.provider.clone());
    let seen = baseline.compare(vec![row(1), hit, row(3)], at(4), at(10));
    assert_eq!(seen[0].old, 1);
    assert_eq!(seen[0].new.total(), 2);
    assert_eq!(baseline.targets[0].outcome(&seen[0]), Outcome::Mixed);
    assert_eq!(baseline.matched(&seen[0]), Match::Mixed);
    let mixed = baseline.counts(Some(&seen));
    assert_eq!(
        (mixed.new, mixed.mixed, mixed.both, mixed.changed),
        (2, 1, 1, 0)
    );
    let empty = baseline.compare(vec![], at(4), at(10));
    assert_eq!(baseline.counts(Some(&empty)).no_new, 1);
    let old = baseline.compare(vec![row(1)], at(4), at(10));
    assert_eq!(baseline.counts(Some(&old)).old_only, 1);
    let seen = baseline.compare(vec![row(1), row(3)], at(4), at(10));
    assert_eq!(baseline.matched(&seen[0]), Match::OtherRule);
    let mut row = row(4);
    row.rule = Some("RuleSet".into());
    row.payload = Some(baseline.provider.clone());
    let seen = baseline.compare(vec![row], at(4), at(10));
    assert_eq!(baseline.matched(&seen[0]), Match::ThisList);
}

#[test]
fn missing_cidr_ip_prevents_conclusive_route_comparisons() {
    let host = "a.example.test";
    let base = Baseline::capture(
        vec![tracker(1, host, 1)],
        None,
        &list("cn-ip", "192.0.2.0/24\n"),
        at(3),
    );
    for (old, complete) in [
        (true, None),
        (false, None),
        (false, Some(false)),
        (true, Some(true)),
    ] {
        let mut partial = tracker(2, host, 6);
        partial.metadata.as_mut().unwrap().destination = None;
        let mut rows = vec![partial];
        if old {
            rows.push(tracker(1, host, 1));
        }
        if let Some(changed) = complete {
            let mut row = tracker(3, host, 7);
            if changed {
                row.payload = Some("other.test".into());
            }
            rows.push(row);
        }
        let seen = base.compare(rows, at(4), at(10));
        assert_eq!(base.targets[0].outcome(&seen[0]), Outcome::Unknown);
        assert_eq!(base.matched(&seen[0]), Match::Unknown);
        assert_eq!(seen[0].uncertain, 1);
        assert_eq!(seen[0].old, usize::from(old));
        assert_eq!(seen[0].new.total(), usize::from(complete.is_some()));
        assert_eq!(base.counts(Some(&seen)).incomplete, 1);
    }
}

#[test]
fn cidr_uncertainty_respects_known_process_and_ip_conflicts() {
    let host = "a.example.test";
    let base = Baseline::capture(
        vec![tracker(1, host, 1)],
        None,
        &list("cn-ip", "192.0.2.0/24\n"),
        at(3),
    );
    for change in [
        |m: &mut Metadata| m.process.push_str("-other"),
        |m: &mut Metadata| m.process_path.push_str("-other"),
        |m: &mut Metadata| m.destination = Some("192.0.2.2".parse().unwrap()),
        |m: &mut Metadata| m.port = Some(80),
    ] {
        let mut row = tracker(2, host, 6);
        let m = row.metadata.as_mut().unwrap();
        m.destination = None;
        m.process.clear();
        m.process_path.clear();
        change(m);
        let seen = base.compare(vec![row], at(4), at(10));
        assert_eq!(base.targets[0].outcome(&seen[0]), Outcome::NoNew);
    }
    let mut row = tracker(2, host, 6);
    let m = row.metadata.as_mut().unwrap();
    m.destination = Some("::".parse().unwrap());
    m.process.clear();
    let seen = base.compare(vec![row], at(4), at(10));
    assert_eq!(seen[0].uncertain, 1);
}

#[test]
fn ip_coverage_requires_a_reported_ip_and_process_requires_a_name() {
    let host = "a.example.test";
    let mut partial = tracker(3, host, 2);
    let m = partial.metadata.as_mut().unwrap();
    m.destination = None;
    m.process.clear();
    let ip = list("cn-ip", "192.0.2.0/24\n");
    let apps = list("applications", "payload:\n - PROCESS-NAME,EXAMPLE-APP\n");
    let app = Baseline::capture(vec![partial], None, &apps, at(3));
    assert_eq!(app.counts(None).unknown, 1);
    let mut row = tracker(1, host, 2);
    row.metadata.as_mut().unwrap().destination = None;
    let base = Baseline::capture(vec![row, tracker(2, host, 2)], None, &ip, at(3));
    assert_eq!(base.counts(None).unknown, 1);
    assert_eq!(base.counts(None).added, 1);
    let mut row = tracker(4, host, 8);
    row.metadata.as_mut().unwrap().destination = Some("192.0.2.2".parse().unwrap());
    let new = base.compare(vec![row], at(5), at(10));
    assert_eq!(base.counts(Some(&new)).new, 0);
    assert_eq!(base.counts(Some(&new)).no_new, 1);
    assert_eq!(base.counts(Some(&new)).incomplete, 1);
    let app = Baseline::capture(vec![tracker(2, host, 2)], None, &apps, at(3));
    assert_eq!(app.counts(None).added, 1);
}

#[test]
fn report_is_counts_only_and_does_not_claim_an_unchecked_result() {
    let base = before();
    let preview = base.counts(None).report();
    assert!(!preview.contains("Routes"));
    let mut row = tracker(0xfeed, "a.example.test", 7);
    row.chains = Some(vec!["https://sensitive.invalid/?token=hidden".into()]);
    row.provider_chains = Some(vec!["private-provider".into()]);
    let observations = base.compare(vec![row], at(6), at(9));
    let report = base.counts(Some(&observations)).report();
    assert_eq!(
        report,
        "Rule list comparison\nBaseline: 1 connections, 1 targets\nMembership (targets): added 1, removed 0, retained 0, outside 0, unknown 0\nNew trackers for baseline targets: 1\nRoutes (targets): changed 1, same 0, mixed 0, old only 0, none 0, unknown 0\nMatches (targets): this list 0, other rules 1, both 0\n"
    );
    assert!(!report.contains(&base.provider));
}
