use super::*;
use std::cell::RefCell;

fn snapshot(node: &str) -> BTreeMap<String, String> {
    BTreeMap::from([("Route".into(), node.into())])
}

#[test]
fn lightweight_changes_stop_at_each_failed_service_identity_check() {
    // Four identity checks bracket the mutation and the recovery separately.
    let sequence = [
        "confirm", "apply", "confirm", "save", "confirm", "undo", "confirm",
    ];
    for failure in [0, 2, 4, 6, 7] {
        let calls = RefCell::new(Vec::new());
        let step = |label| {
            let mut calls = calls.borrow_mut();
            calls.push(label);
            ensure!(calls.len() - 1 != failure, "identity changed");
            Ok(())
        };
        let outcome = change_route(
            || step("confirm"),
            || step("apply"),
            || {
                step("save")?;
                bail!("disk full")
            },
            || step("undo"),
        );
        match failure {
            0 => assert!(matches!(outcome, Outcome::Rejected(_))),
            7 => assert!(matches!(outcome, Outcome::Restored(_))),
            _ => assert!(matches!(outcome, Outcome::Uncertain(_))),
        }
        assert_eq!(
            *calls.borrow(),
            sequence[..(failure + 1).min(sequence.len())]
        );
    }
}

#[test]
fn lightweight_service_changes_do_not_commit_a_failed_readback() {
    assert!(matches!(
        change_route(
            || Ok(()),
            || bail!("readback failed"),
            || panic!("unverified change committed"),
            || Ok(())
        ),
        Outcome::Restored(_)
    ));
    assert!(matches!(
        change_route(
            || Ok(()),
            || Ok(()),
            || Ok(()),
            || panic!("rolled back a committed change")
        ),
        Outcome::Committed
    ));
    assert!(matches!(
        change_route(
            || Ok(()),
            || Ok(()),
            || bail!("disk full"),
            || bail!("rollback lost")
        ),
        Outcome::Uncertain(_)
    ));
}

#[test]
fn rule_change_requires_exact_readback_before_service_commit() {
    let mut previous = super::super::tests::plan();
    previous.service = true;
    let mut next = previous.clone();
    next.selected = snapshot("saved");
    previous.selected = snapshot("dashboard");
    previous.selected.insert("Auto".into(), "preferred".into());
    previous.net.mode = Mode::Global;
    previous.net.log_level = "warning".into();
    next.inherit_route(&previous);
    assert!(compatible(&previous, &next));
    assert_eq!(next.selected, previous.selected);
    assert!(
        next.document()
            .starts_with("mode: global\nlog-level: warning\n")
    );

    for drift in ["none", "selector", "pin", "mode", "level"] {
        let mut stages = 0;
        let outcome = change(
            &previous,
            &next,
            Replay::Exact,
            |plan, replay| {
                stages += 1;
                let mut actual = previous.selected.clone();
                let mut config = crate::controller::LiveConfig {
                    mixed_port: plan.endpoints.mixed,
                    mode: "global".into(),
                    allow_lan: false,
                    log_level: "warning".into(),
                    tun: Default::default(),
                };
                if stages == 1 {
                    match drift {
                        "selector" => {
                            actual.insert("Route".into(), "saved".into());
                        }
                        "pin" => {
                            actual.remove("Auto");
                        }
                        "mode" => config.mode = "rule".into(),
                        "level" => config.log_level = "info".into(),
                        _ => (),
                    };
                }
                restore_verified(
                    replay,
                    || Ok(()),
                    || Ok(()),
                    || {
                        plan.verify_selections(actual)?;
                        plan.verify_route_config(&config)
                    },
                )?;
                Ok(Applied::Loaded)
            },
            || {
                assert_eq!(drift, "none");
                Ok(())
            },
        );
        if drift == "none" {
            assert!(matches!(outcome, Outcome::Committed));
            assert_eq!(stages, 1);
        } else {
            assert!(matches!(outcome, Outcome::Restored(_)));
            assert_eq!(stages, 2);
        }
    }
}

#[test]
fn rollback_requires_the_whole_live_snapshot_even_when_empty() {
    let mut previous = super::super::tests::plan();
    let mut next = previous.clone();
    next.selected = snapshot("new");
    let mut extra = snapshot("dashboard");
    extra.insert("Auto".into(), "stale pin".into());
    for (expected, actual, restored) in [
        (snapshot("dashboard"), snapshot("dashboard"), true),
        (snapshot("dashboard"), snapshot("new"), false),
        (snapshot("dashboard"), BTreeMap::new(), false),
        (snapshot("dashboard"), extra, false),
        (BTreeMap::new(), snapshot("new"), false),
        (BTreeMap::new(), BTreeMap::new(), true),
    ] {
        previous.selected = expected;
        let mut reads = 0;
        let outcome = change(
            &previous,
            &next,
            Replay::Profile,
            |plan, replay| {
                restore_verified(
                    replay,
                    || Ok(()),
                    || Ok(()),
                    || {
                        assert_eq!(plan.selected, previous.selected);
                        reads += 1;
                        plan.verify_selections(actual.clone())
                    },
                )?;
                Ok(Applied::Loaded)
            },
            || bail!("save failed"),
        );
        assert_eq!(reads, 1);
        match outcome {
            Outcome::Restored(_) if restored => (),
            Outcome::Uncertain(error) if !restored => {
                assert!(error.to_string().contains("Selection mismatch"));
            }
            _ => panic!("incorrect rollback outcome"),
        }
    }
}

#[test]
fn every_failed_rollback_step_blocks_success_and_stops_the_sequence() {
    let previous = super::super::tests::plan();
    let next = previous.clone();
    let order = ["confirm", "restore", "read", "confirm"];
    for failure in 1..=order.len() {
        let calls = RefCell::new(Vec::new());
        let step = |name| {
            let mut calls = calls.borrow_mut();
            calls.push(name);
            ensure!(calls.len() != failure, "failed {name}");
            Ok(())
        };
        let outcome = change(
            &previous,
            &next,
            Replay::Profile,
            |_, replay| {
                if matches!(replay, Replay::Profile) {
                    bail!("lost stage reply");
                }
                restore_verified(
                    replay,
                    || step("confirm"),
                    || step("restore"),
                    || {
                        step("read")?;
                        Ok(())
                    },
                )?;
                Ok(Applied::Loaded)
            },
            || panic!("must not commit"),
        );
        assert!(matches!(outcome, Outcome::Uncertain(_)));
        assert_eq!(*calls.borrow(), order[..failure]);
    }
}
