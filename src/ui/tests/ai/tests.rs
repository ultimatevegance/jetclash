use super::{
    Diagnostic, Diagnostics, Event, Finding, HashMap, O, Outcome, Probe, Profile, Request, Service,
    State, Target, TestPath,
};
use std::fs;

const PATH: TestPath = TestPath::Mihomo(Some(7899));
const CLAUDE: Target = Target::Region(Service::Claude);
const WEB: Target = Target::Web(Service::ChatGpt);

fn batch() -> Vec<Finding> {
    let ip = "192.0.2.42".parse().unwrap();
    vec![
        Finding {
            target: Target::Reputation,
            result: O::Reputation(Profile {
                ip,
                country: Some("JP".into()),
                city: Some("Tokyo".into()),
                asn: Some(64512),
                org: Some("Private ISP".into()),
                risk: Some(97),
                datacenter: Some(true),
                vpn: None,
                proxy: Some(false),
                tor: Some(false),
                mobile: None,
            }),
        },
        Finding {
            target: Target::DualStack,
            result: O::DualStack {
                v4: Some("JP".into()),
                v6: Some("SG".into()),
            },
        },
        Finding {
            target: CLAUDE,
            result: O::Region {
                country: "JP".into(),
                ip: Some(ip),
            },
        },
        Finding {
            target: Target::Region(Service::ChatGpt),
            result: O::Region {
                country: "SG".into(),
                ip: Some("198.51.100.99".parse().unwrap()),
            },
        },
        Finding {
            target: WEB,
            result: O::Http { code: 403, ms: 81 },
        },
    ]
}

#[test]
fn health_scores_are_positive_and_distinguish_unknown_from_zero() {
    let mut row = batch().remove(0);
    for (risk, health) in [
        (Some(0), "100/100"),
        (Some(28), "72/100"),
        (Some(100), "0/100"),
        (None, "—"),
    ] {
        let O::Reputation(profile) = &mut row.result else {
            unreachable!()
        };
        profile.risk = risk;
        let detail = super::labels::profile_detail(profile, true);
        assert!(!detail.contains("192.0.2.") && !detail.contains("Tokyo"));
        if let Some(raw) = risk {
            assert!(
                detail.contains(&format!("IP risk score · {raw}/100")),
                "{detail}"
            );
        } else {
            assert!(!detail.contains("/100"));
        }
        let mut status = super::concise(&row);
        assert_eq!(status, format!("IP health score · {health}"));
        super::history_summary(&row, &mut status);
        assert_eq!(status, health);
        assert_eq!(super::history_title(row.target.id()), "IP health score");
    }
}

#[test]
fn restart_keeps_typed_results_and_only_replaces_the_retested_row() -> anyhow::Result<()> {
    let temp = tempfile::tempdir()?;
    let mut state = State::default();
    state.profiles[0]
        .selected
        .insert("secret-group".into(), "secret-node".into());
    let mut tests = Diagnostics::load(temp.path(), &state);
    tests.stage(Event::Ai(batch()));
    assert!(tests.finish(1, PATH, &Diagnostic::Ai(Request::All), None));
    tests.save(temp.path())?;
    state.preferences.hide_public_ip = true;
    let mut restored = Diagnostics::load(temp.path(), &state);
    assert_eq!(restored.history.len(), 5);
    let reading = restored.ai_reading(PATH, Target::Reputation).unwrap();
    let Outcome::Ai(row) = &reading.result else {
        unreachable!()
    };
    assert!(matches!(&row.result, O::Reputation(p) if p.risk == Some(97)));
    assert_eq!(super::concise(row), "IP health score · 3/100");
    assert!(restored.ai_reading(TestPath::Direct, WEB).is_none());
    assert!(
        restored
            .ai_reading(TestPath::Mihomo(Some(7898)), WEB)
            .is_none()
    );
    assert_eq!(restored.same_exit(PATH, CLAUDE), Some(true));
    assert_eq!(
        restored.same_exit(PATH, Target::Region(Service::ChatGpt)),
        Some(false)
    );
    for row in &restored.history {
        if row.key != WEB.id() {
            assert!(matches!(row.result.displayed(true), Outcome::HiddenAddress));
            assert_eq!(row.result.displayed(true).detail(), "");
        }
    }
    let new = Finding {
        target: WEB,
        result: O::Http { code: 200, ms: 19 },
    };
    restored.stage(Event::Ai(vec![new, batch()[0].clone()]));
    assert!(restored.ai_report(PATH).contains("HTTP 403"));
    assert!(restored.finish(2, PATH, &Diagnostic::Ai(Request::One(WEB)), None));
    assert_eq!(restored.history.len(), 6);
    restored.save(temp.path())?;
    let latest = Diagnostics::load(temp.path(), &state);
    assert_eq!(latest.history.len(), 5);
    let report = latest.ai_report(PATH);
    assert!(report.contains("HTTP 200") && !report.contains("HTTP 403"));
    state.profiles[0].selected.clear();
    assert!(Diagnostics::load(temp.path(), &state).latest.is_empty());
    Ok(())
}

#[test]
fn compare_only_the_same_batch_and_address_family() {
    let mut tests = Diagnostics::default();
    let mut rows = batch();
    if let O::Region { ip, .. } = &mut rows[3].result {
        *ip = Some("2001:db8::8".parse().unwrap());
    }
    tests.stage(Event::Ai(rows));
    assert!(tests.finish(1, PATH, &Diagnostic::Ai(Request::All), None));
    assert_eq!(tests.same_exit(PATH, CLAUDE), Some(true));
    assert_eq!(
        tests.same_exit(PATH, Target::Region(Service::ChatGpt)),
        None
    );
    tests.stage(Event::Ai(batch()));
    assert!(tests.finish(2, PATH, &Diagnostic::Ai(Request::One(CLAUDE)), None));
    assert_eq!(tests.same_exit(PATH, CLAUDE), None);
    assert!(!tests.ai_report(PATH).contains(super::exit_label(true)));
}

#[test]
fn report_rejects_private_fields_and_untrusted_error_text() {
    let mut tests = Diagnostics::default();
    tests.stage(Event::Ai(batch()));
    assert!(tests.finish(1, PATH, &Diagnostic::Ai(Request::All), None));
    let local = Diagnostic::Ai(Request::One(Target::ProxyEnv));
    assert!(tests.finish(
        2,
        PATH,
        &local,
        Some("private config https://secret@localhost:4000")
    ));
    let report = tests.ai_report(PATH);
    for value in [
        "IP health score · 3/100",
        "VPN",
        "HTTP 403",
        "81 ms",
        "Claude",
        "ChatGPT",
    ] {
        assert!(report.contains(value), "{value}");
    }
    for private in [
        "97/100",
        "JP",
        "SG",
        "Tokyo",
        "64512",
        "Private ISP",
        "192.0.2.",
        "198.51.100.",
        "127.0.0.",
        "7899",
        "4000",
        "secret",
        "private config",
        "localhost",
    ] {
        assert!(!report.contains(private), "{private}");
    }
    assert_eq!(tests.ai_report(TestPath::Direct).lines().count(), 1);
}

#[test]
fn retired_or_malformed_results_cannot_be_saved_or_cross_services() -> anyhow::Result<()> {
    let temp = tempfile::tempdir()?;
    let state = State::default();
    let mut tests = Diagnostics::load(temp.path(), &state);
    let task = Diagnostic::Ai(Request::All);
    tests.invalidate(&HashMap::from([(3, Probe::Via(PATH, task.clone()))]));
    tests.stage(Event::Ai(batch()));
    assert!(!tests.finish(3, PATH, &task, None));
    assert!(tests.latest.is_empty() && tests.history.is_empty());
    tests.stage(Event::Ai(vec![Finding {
        target: WEB,
        result: O::Cli(true),
    }]));
    assert!(!tests.finish(4, PATH, &task, None));
    let service = Diagnostic::Ai(Request::Service(Service::Claude));
    tests.stage(Event::Ai(batch()));
    assert!(tests.finish(5, PATH, &service, None));
    assert_eq!(tests.latest.len(), 1);
    assert!(tests.ai_reading(PATH, CLAUDE).is_some());
    tests.save(temp.path())?;
    let file = temp.path().join("diagnostics-v1.json");
    let data = fs::read_to_string(&file)?;
    fs::write(&file, data.replace(CLAUDE.id(), WEB.id()))?;
    assert!(Diagnostics::load(temp.path(), &state).latest.is_empty());
    Ok(())
}
