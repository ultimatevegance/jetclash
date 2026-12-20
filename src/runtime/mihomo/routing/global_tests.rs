use super::*;
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Read};

fn fixture(
    steps: Vec<(&'static str, Value, Value)>,
    run: impl FnOnce(&Controller) -> Result<()>,
) -> Result<()> {
    let listener = TcpListener::bind((LOCAL, 0))?;
    let addr = listener.local_addr()?;
    let api = Controller::new(addr.port(), "");
    let server = thread::spawn(move || -> Result<()> {
        for (path, body, reply) in steps {
            let (mut stream, _) = listener.accept()?;
            stream.set_read_timeout(Some(Duration::from_secs(2)))?;
            let mut reader = BufReader::new(&stream);
            let mut line = String::new();
            reader.read_line(&mut line)?;
            assert_eq!(line.trim(), format!("{path} HTTP/1.1"));
            let mut length = 0;
            loop {
                line.clear();
                if reader.read_line(&mut line)? == 0 || line.trim().is_empty() {
                    break;
                }
                if let Some(n) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    length = n.trim().parse()?;
                }
            }
            let mut bytes = vec![0; length];
            reader.read_exact(&mut bytes)?;
            if !body.is_null() {
                assert_eq!(serde_json::from_slice::<Value>(&bytes)?, body);
            }
            let data = reply.to_string();
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{data}",
                data.len()
            )?;
        }
        Ok(())
    });
    let result = run(&api);
    // Wake a remaining accept if the client skipped any expected requests.
    drop(TcpStream::connect(addr));
    server.join().unwrap()?;
    result
}

fn catalog(now: &str) -> Value {
    json!({"proxies":{
        "GLOBAL":{"type":"Selector","now":now,"all":["REJECT","DIRECT","Route"]},
        "Route":{"type":"Fallback","fixed":"B","now":"A","all":["A","B"]},
        "REJECT":{"type":"Reject"},"DIRECT":{"type":"Direct"},
        "A":{"type":"Trojan"},"B":{"type":"Vless","alive":false}
    }})
}

fn config(mode: &str) -> Value {
    json!({"mixed-port":50001,"allow-lan":false,"mode":mode,"log-level":"info"})
}

fn get_global(now: &str) -> (&'static str, Value, Value) {
    (
        "GET /proxies/GLOBAL",
        Value::Null,
        catalog(now)["proxies"]["GLOBAL"].take(),
    )
}

fn put_global(node: &str) -> (&'static str, Value, Value) {
    ("PUT /proxies/GLOBAL", json!({"name":node}), Value::Null)
}

fn capture_builtin(plan: &mut Plan, mode: &str, node: &str) -> Result<Value> {
    let mut proxies = catalog(node);
    if node == "DIRECT" {
        proxies["proxies"]["GLOBAL"]["all"] = json!(["DIRECT", "REJECT", "Route"]);
    }
    fixture(
        vec![
            ("GET /configs", Value::Null, config(mode)),
            ("GET /proxies", Value::Null, proxies.clone()),
        ],
        |api| plan.capture_route(api),
    )?;
    Ok(proxies)
}

#[test]
fn global_first_entry_survives_exact_replay_and_rollback() -> Result<()> {
    let mut rollback = super::super::tests::plan();
    capture_builtin(&mut rollback, "rule", "DIRECT")?;
    let proxies = capture_builtin(&mut rollback, "rule", "DIRECT")?;
    let mut next = super::super::tests::plan();
    next.global_visited = true;
    next.inherit_route(&rollback);
    for plan in [&mut next, &mut rollback] {
        assert_eq!(plan.selected["GLOBAL"], "DIRECT");
        let mut missing = plan.selected.clone();
        missing.remove("GLOBAL");
        assert!(plan.verify_selections(missing).is_err());
        fixture(
            vec![
                ("GET /proxies", Value::Null, proxies.clone()),
                ("GET /proxies", Value::Null, proxies.clone()),
                ("GET /configs", Value::Null, config("rule")),
                ("GET /configs", Value::Null, config("rule")),
                ("GET /proxies", Value::Null, proxies.clone()),
                get_global("DIRECT"),
                put_global("Route"),
                get_global("Route"),
                ("PATCH /configs", json!({"mode":"global"}), Value::Null),
                ("GET /configs", Value::Null, config("global")),
            ],
            |api| {
                plan.apply_selections(api)?;
                plan.verify_route(api)?;
                let change = ModeChange::prepare(api, plan, Mode::Global)?;
                change.apply(api)?;
                change.committed(plan);
                assert_eq!(plan.selected["GLOBAL"], "Route");
                assert!(plan.global_visited);
                Ok(())
            },
        )?;
    }
    Ok(())
}

#[test]
fn global_capture_preserves_saved_choices_explicit_picks_and_visits() -> Result<()> {
    for node in ["DIRECT", "REJECT"] {
        for source in ["saved", "picked", "visited", "dashboard"] {
            let mut previous = super::super::tests::plan();
            if source == "saved" {
                previous.selected.insert("GLOBAL".into(), node.into());
            }
            if source == "dashboard" {
                capture_builtin(&mut previous, "global", node)?;
            }
            previous.global_visited |= source == "visited";
            if source == "picked" {
                capture_builtin(&mut previous, "rule", node)?;
                previous.remember("GLOBAL".into(), Some(node.into()));
            }
            let proxies = capture_builtin(&mut previous, "rule", node)?;
            let mut next = super::super::tests::plan();
            next.inherit_route(&previous);
            for plan in [&previous, &next] {
                fixture(
                    vec![
                        ("GET /configs", Value::Null, config("rule")),
                        ("GET /proxies", Value::Null, proxies.clone()),
                    ],
                    |api| {
                        let change = ModeChange::prepare(api, plan, Mode::Global)?;
                        assert!(change.initial.is_none());
                        Ok(())
                    },
                )?;
            }
        }
    }
    Ok(())
}

#[test]
fn global_start_uses_live_pin_without_persisting_a_synthetic_choice() -> Result<()> {
    let mut plan = super::super::tests::plan();
    let offline = Controller::new(0, "");
    for mode in [Mode::Rule, Mode::Direct] {
        plan.net.mode = mode;
        plan.apply_selections(&offline)?;
    }
    plan.net.mode = Mode::Global;
    plan.selected.insert("Route".into(), "B".into());
    let saved = plan.selected.clone();
    fixture(
        vec![
            ("GET /proxies", Value::Null, catalog("REJECT")),
            ("GET /proxies", Value::Null, catalog("REJECT")),
            get_global("REJECT"),
            put_global("Route"),
            get_global("Route"),
        ],
        |api| plan.apply_selections(api),
    )?;
    assert_eq!(plan.selected, saved);
    Ok(())
}

#[test]
fn global_failed_switch_restores_actual_mode_and_choice_even_after_failed_readback() -> Result<()> {
    for failed_readback in [true, false] {
        let plan = super::super::tests::plan();
        let mut steps = vec![
            ("GET /configs", Value::Null, config("direct")),
            ("GET /proxies", Value::Null, catalog("REJECT")),
            get_global("REJECT"),
            put_global("Route"),
            get_global(if failed_readback { "REJECT" } else { "Route" }),
        ];
        if !failed_readback {
            steps.extend([
                ("PATCH /configs", json!({"mode":"global"}), Value::Null),
                ("GET /configs", Value::Null, config("global")),
                ("PATCH /configs", json!({"mode":"direct"}), Value::Null),
                ("GET /configs", Value::Null, config("direct")),
            ]);
        }
        steps.extend([put_global("REJECT"), get_global("REJECT")]);
        fixture(steps, |api| {
            let change = ModeChange::prepare(api, &plan, Mode::Global)?;
            assert_eq!(change.apply(api).is_err(), failed_readback);
            // The same recovery runs if the disk commit failed after PATCH.
            change.rollback(api)
        })?;
        assert!(plan.selected.is_empty());
    }
    Ok(())
}

#[test]
fn global_reentry_preserves_a_dashboard_return_to_the_first_member() -> Result<()> {
    let mut plan = super::super::tests::plan();
    plan.global_visited = true;
    fixture(
        vec![
            ("GET /configs", Value::Null, config("rule")),
            ("PATCH /configs", json!({"mode":"global"}), Value::Null),
            ("GET /configs", Value::Null, config("global")),
        ],
        |api| ModeChange::prepare(api, &plan, Mode::Global)?.apply(api),
    )
}

#[test]
fn global_explicit_profile_default_and_captured_dashboard_choice_win() -> Result<()> {
    let mut plan = super::super::tests::plan();
    plan.net.mode = Mode::Global;
    plan.global_default = global_default(&json!({"proxy-groups":[
        {"name":"Other","default-selected":"A"},
        {"name":"GLOBAL","default-selected":"REJECT"}
    ]}));
    assert_eq!(plan.global_default.as_deref(), Some("REJECT"));
    fixture(
        vec![("GET /proxies", Value::Null, catalog("REJECT"))],
        |api| plan.apply_selections(api),
    )?;
    fixture(
        vec![
            ("GET /configs", Value::Null, config("global")),
            ("GET /proxies", Value::Null, catalog("DIRECT")),
            ("GET /proxies", Value::Null, catalog("REJECT")),
            put_global("DIRECT"),
            get_global("DIRECT"),
            ("GET /proxies", Value::Null, catalog("DIRECT")),
        ],
        |api| {
            plan.capture_route(api)?;
            assert_eq!(plan.selected["GLOBAL"], "DIRECT");
            assert_eq!(plan.selected["Route"], "B");
            plan.apply_selections(api)
        },
    )
}
