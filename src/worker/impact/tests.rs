use super::*;
use crate::rules::Placement;
use serde_json::{Value, json};
use std::{
    io::{BufRead, BufReader, Write},
    net::{TcpListener, TcpStream},
    sync::atomic::AtomicUsize,
};

fn binding(source: &str, body: &str, placement: Placement) -> Result<Binding> {
    Ok(Binding {
        snapshot: serde_json::from_value(json!({
            "source": source, "downloaded": now(), "body": body,
            "sha256": jetclash_updates::digest(body.as_bytes()),
        }))?,
        target: "DIRECT".into(),
        placement,
        enabled: true,
    })
}

fn fixture() -> Result<State> {
    let mut state = State::default();
    state.profiles[0].rule_library = vec![
        binding("github", "+.example.org\n", Placement::BeforeMatch)?,
        binding("lan", "payload:\n  - 127.0.0.1/32\n", Placement::First)?,
    ];
    Ok(state)
}

fn bounded_client() -> (Client, mpsc::Receiver<Message>) {
    let (tx, messages) = mpsc::sync_channel(1);
    let client = Client {
        tx,
        ticket: Arc::new(AtomicU64::new(1)),
        stopped: Default::default(),
    };
    (client, messages)
}

#[test]
fn bounded_client_rejects_then_retries_without_displacing_the_first_command() -> Result<()> {
    let (client, messages) = bounded_client();
    let first = client.send(Command::Refresh)?;
    let error = client.send(Command::FlushDns).unwrap_err();
    assert!(error.to_string().contains("Too many pending actions"));
    assert!(matches!(messages.try_recv()?, Message::Run(t, Command::Refresh) if t == first));
    let retry = client.send(Command::FlushDns)?;
    assert_ne!(first, retry);
    assert!(matches!(messages.try_recv()?, Message::Run(t, Command::FlushDns) if t == retry));
    assert!(matches!(
        messages.try_recv(),
        Err(mpsc::TryRecvError::Empty)
    ));
    Ok(())
}

#[test]
fn bounded_pool_retries_impact_and_only_accepted_maintenance_expires_evidence() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (store, mut state) = Store::open(dir.path().into())?;
    state.preferences.start_core = false;
    let (client, messages) = bounded_client();
    let (tx, events) = async_channel::unbounded();
    let (pool, jobs) = async_channel::bounded(1);
    let mut worker = Worker::new(store, Arc::new(state), &client, tx, pool.clone(), pool);
    let instance = Uuid::new_v4();
    let core = CoreStatus {
        running: true,
        mixed: 7890,
        instance: Some(instance),
        ..Default::default()
    };
    let change = RuleChange::new(
        worker.state.clone(),
        instance,
        vec![binding("github", "+.example.org\n", Placement::First)?],
        "github",
        &Layout::from_state(&worker.state)?,
    )?;
    let evidence = Arc::new(RuleImpact {
        baseline: Arc::new(Baseline::capture(
            vec![],
            change.previous(),
            &change.candidate().snapshot,
            Timestamp::now(),
        )),
        change: Arc::new(change),
        route: worker.impact_epoch.clone(),
        applied: None,
        observed: None,
    });
    assert!(evidence.current(&worker.state, &core));

    // No executor: a single inert job keeps the pool full until explicitly drained.
    worker.pool.try_send(Box::new(|| ())).unwrap();
    for kind in [Kind::Impact, Kind::Maintenance] {
        let error = worker
            .submit(1, kind, || unreachable!())
            .err()
            .context("accepted into full pool")?;
        assert!(error.to_string().contains("Background queue full"));
        assert!(Arc::ptr_eq(&worker.impact_epoch, &evidence.route));
        assert!(evidence.current(&worker.state, &core));
        assert_eq!(worker.pending_mutations, 0);
        assert!(events.is_empty());
    }
    jobs.try_recv()?();
    let finish = |worker: &mut Worker, expected, expected_kind| -> Result<()> {
        jobs.try_recv()?();
        let Message::Finish {
            ticket,
            generation,
            kind,
            cancelled,
            result,
        } = messages.try_recv()?
        else {
            bail!("expected job completion")
        };
        assert_eq!((ticket, kind), (expected, expected_kind));
        assert!(!cancelled.load(Ordering::Acquire));
        worker.finish(ticket, generation, kind, false, result);
        Ok(())
    };
    let preview = Event::RuleImpact(2, evidence.clone());
    assert!(matches!(
        worker.submit(2, Kind::Impact, move || Ok(Output::Event(preview)))?,
        Dispatch::Deferred
    ));
    finish(&mut worker, 2, Kind::Impact)?;
    assert!(
        matches!(events.try_recv()?, Event::RuleImpact(2, row) if Arc::ptr_eq(&row, &evidence))
    );
    assert!(matches!(events.try_recv()?, Event::Done(2, Ok(()))));
    assert!(events.is_empty());
    assert!(evidence.current(&worker.state, &core));

    worker.submit(3, Kind::Maintenance, || bail!("maintenance failed"))?;
    assert_eq!(worker.pending_mutations, 1);
    assert!(evidence.route.load(Ordering::Acquire));
    assert!(!evidence.current(&worker.state, &core));
    assert!(!worker.impact_epoch.load(Ordering::Acquire));
    assert!(matches!(events.try_recv()?, Event::ImpactExpired));
    assert!(events.is_empty());
    finish(&mut worker, 3, Kind::Maintenance)?;
    assert_eq!(worker.pending_mutations, 0);
    assert!(!evidence.current(&worker.state, &core));
    assert!(
        matches!(events.try_recv()?, Event::Done(3, Err(e)) if e.contains("maintenance failed"))
    );
    assert!(events.is_empty());
    Ok(())
}

// Reply by resource so a missing request fails an assertion instead of
// blocking the mock waiting for a fixed number of requests.
fn controller(
    reply: impl FnMut(&str) -> Value + Send,
    run: impl FnOnce(&Controller),
) -> Result<()> {
    controller_with_status("", "200 OK", reply, run)
}

fn controller_with_status(
    resource: &str,
    status_line: &str,
    mut reply: impl FnMut(&str) -> Value + Send,
    run: impl FnOnce(&Controller),
) -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    thread::scope(|scope| {
        let server = scope.spawn(move || -> Result<()> {
            for client in listener.incoming() {
                let mut client = client?;
                let mut lines = BufReader::new(&client).lines();
                let Some(request) = lines.next().transpose()? else {
                    break;
                };
                assert!(request.starts_with("GET "));
                assert!(
                    lines
                        .map(|line| line.unwrap())
                        .take_while(|s| !s.is_empty())
                        .any(|s| s.eq_ignore_ascii_case("Authorization: Bearer test"))
                );
                let path = request.split_whitespace().nth(1).unwrap();
                let body = reply(path);
                let status = if body.is_null() {
                    "401 Unauthorized"
                } else if path == resource {
                    status_line
                } else {
                    "200 OK"
                };
                let body = body.to_string();
                write!(
                    client,
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )?;
            }
            Ok(())
        });
        struct Wake(std::net::SocketAddr);
        impl Drop for Wake {
            fn drop(&mut self) {
                let _ = TcpStream::connect(self.0);
            }
        }
        let wake = Wake(addr);
        run(&Controller::new(addr.port(), "test"));
        drop(wake);
        server.join().unwrap()
    })
}

fn response(state: &State, path: &str, fault: &str) -> Value {
    let bindings = &state.active().rule_library;
    match path {
        "/configs" if fault == "auth" => Value::Null,
        "/configs" => json!({
            "mode": if fault == "mode" { "global" } else { "rule" },
            "mixed-port": if fault == "port" { 9999 } else { 7890 },
            "allow-lan": false, "log-level": "info",
        }),
        "/connections" => json!({"connections":[]}),
        "/providers/rules" => {
            let mut providers = json!({"external":{"ruleCount":42}});
            for b in bindings {
                providers[b.snapshot.provider()] =
                    json!({"ruleCount": if fault == "count" { 2 } else { 1 }});
            }
            json!({"providers":providers})
        }
        "/rules" => {
            let mut rules: Vec<_> = bindings
                .iter()
                .rev()
                .map(|b| {
                    json!({
                        "type":"RuleSet", "payload":b.snapshot.provider(), "proxy":b.target,
                    })
                })
                .collect();
            if fault == "order" {
                rules.reverse();
            }
            if !rules.is_empty() {
                rules.insert(
                    1,
                    json!({"type":"Domain","payload":"example.org","proxy":"DIRECT"}),
                );
            }
            match fault {
                "line" => rules.swap(1, 2),
                "target" => rules[0]["proxy"] = json!("REJECT"),
                "provider" => rules[0]["payload"] = json!("jetclash-lan-0123456789abcdef"),
                "extra" => rules.push(json!({"type":"RuleSet","payload":"jetclash-lan-0123456789abcdef","proxy":"DIRECT"})),
                _ => {}
            }
            rules.push(json!({"type":"Match","proxy":"DIRECT"}));
            json!({"rules":rules})
        }
        _ => panic!("unexpected controller resource"),
    }
}

#[test]
fn comparison_rejects_positional_connection_envelope() -> Result<()> {
    let state = fixture()?;
    controller(
        |path| match path {
            "/connections" => json!([[]]),
            _ => response(&state, path, ""),
        },
        |api| {
            let error = read(api, 7890, &state, 1, &|| false)
                .err()
                .expect("accepted HTTP 200 [[]] as an empty snapshot");
            assert_eq!(format!("{error:#}"), READ_FAILED);
        },
    )
}

#[test]
fn comparison_rejects_positional_route_envelopes() -> Result<()> {
    let state = fixture()?;
    for resource in ["/configs", "/rules", "/providers/rules"] {
        controller(
            |path| {
                let body = response(&state, path, "");
                if path != resource {
                    return body;
                }
                match path {
                    "/configs" => json!([7890, "rule", false, "info", null]),
                    "/rules" => json!([body["rules"]]),
                    _ => json!([body["providers"]]),
                }
            },
            |api| {
                assert!(read(api, 7890, &state, 1, &|| false).is_err(), "{resource}");
            },
        )?;
    }
    Ok(())
}

#[test]
fn comparison_rejects_partial_http_snapshots() -> Result<()> {
    let state = fixture()?;
    for status in [
        "206 Partial Content",
        "200 OK\r\nContent-Range: bytes 0-17/36",
    ] {
        for resource in ["/connections", "/configs", "/rules", "/providers/rules"] {
            controller_with_status(
                resource,
                status,
                |path| response(&state, path, ""),
                |api| {
                    assert!(
                        read(api, 7890, &state, 1, &|| false).is_err(),
                        "accepted {resource} with {status}"
                    );
                },
            )?;
        }
    }
    Ok(())
}

#[test]
fn failed_connection_reads_are_private_and_can_be_retried() -> Result<()> {
    let state = fixture()?;
    let mut attempts = 0;
    let id = Uuid::new_v4();
    controller(
        |path| {
            if path != "/connections" {
                return response(&state, path, "");
            }
            attempts += 1;
            match attempts {
                1 => Value::Null, // HTTP 401 from the tracker endpoint itself
                2 => json!({"message":"sensitive.invalid"}),
                3 => json!({"connections":[{"id":id},{"id":"sensitive.invalid"}]}),
                4 => json!({"connections":[{"id":id},{"id":id}]}),
                5 => json!({"connections":[{"id":id}]}),
                _ => panic!("unexpected extra read"),
            }
        },
        |api| {
            for _ in 0..4 {
                let error = read(api, 7890, &state, 1, &|| false).err().unwrap();
                assert_eq!(format!("{error:#}"), READ_FAILED);
            }
            let (rows, _) = read(api, 7890, &state, 1, &|| false).unwrap();
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].id, id);
        },
    )?;
    assert_eq!(attempts, 5);
    Ok(())
}

#[test]
fn cancellation_while_connections_are_in_flight_discards_the_reply() -> Result<()> {
    let state = fixture()?;
    let cancelled = AtomicBool::new(false);
    let (started, pending) = mpsc::sync_channel(1);
    let (resume, paused) = mpsc::sync_channel(1);
    let flag = &cancelled;
    let profile = &state;
    controller(
        move |path| {
            assert!(!flag.load(Ordering::Acquire), "request after cancellation");
            if path == "/connections" {
                started.send(()).unwrap();
                paused.recv_timeout(Duration::from_secs(4)).unwrap();
                return json!({"connections":[{"id":Uuid::new_v4()}]});
            }
            response(profile, path, "")
        },
        |api| {
            thread::scope(|scope| {
                let read =
                    scope.spawn(|| read(api, 7890, profile, 1, &|| flag.load(Ordering::Acquire)));
                pending.recv_timeout(Duration::from_secs(4)).unwrap();
                flag.store(true, Ordering::Release);
                resume.send(()).unwrap();
                let error = read.join().unwrap().err().unwrap();
                assert!(error.to_string().contains("Cancelled"));
            });
        },
    )
}

#[test]
fn reject_drift_during_capture_then_allow_a_fresh_read() -> Result<()> {
    let state = fixture()?;
    for fault in [
        "mode", "port", "auth", "count", "line", "order", "target", "provider",
    ] {
        let mut captures = 0;
        let recover = AtomicBool::new(false);
        controller(
            |path| {
                captures += usize::from(path == "/connections");
                let changed = captures > 0 && !recover.load(Ordering::Acquire);
                response(&state, path, if changed { fault } else { "" })
            },
            |api| {
                assert!(read(api, 7890, &state, 1, &|| false).is_err(), "{fault}");
                recover.store(true, Ordering::Release);
                assert!(read(api, 7890, &state, 1, &|| false).is_ok());
            },
        )?;
    }
    Ok(())
}

#[test]
fn first_install_requires_absent_managed_lines_but_allows_user_rules() -> Result<()> {
    let state = State::default();
    for fault in ["", "extra"] {
        controller(
            |path| response(&state, path, fault),
            |api| {
                assert_eq!(
                    read(api, 7890, &state, 0, &|| false).is_ok(),
                    fault.is_empty()
                );
            },
        )?;
    }
    Ok(())
}

#[test]
fn confirmation_and_undo_require_the_current_route_without_reading_connections() -> Result<()> {
    let state = fixture()?;
    for fault in [
        "", "auth", "mode", "port", "count", "line", "target", "order", "provider", "extra",
    ] {
        controller(
            |path| {
                assert_ne!(path, "/connections");
                response(&state, path, fault)
            },
            |api| {
                assert_eq!(
                    verify_live(api, 7890, &state, 1, &|| false).is_ok(),
                    fault.is_empty(),
                    "{fault}"
                );
            },
        )?;
    }
    Ok(())
}

#[test]
fn mode_switched_after_confirmation_fails_the_persistence_guard() -> Result<()> {
    let state = fixture()?;
    let switched = AtomicBool::new(false);
    controller(
        |path| {
            response(
                &state,
                path,
                if switched.load(Ordering::Acquire) {
                    "mode"
                } else {
                    ""
                },
            )
        },
        |api| {
            verify_live(api, 7890, &state, 1, &|| false).unwrap();
            switched.store(true, Ordering::Release);
            assert_eq!(
                check_config(api, 7890, &|| false).unwrap_err().to_string(),
                RULE_MODE
            );
        },
    )
}

#[test]
fn cancellation_stops_before_each_following_request() -> Result<()> {
    let state = fixture()?;
    for limit in 0..=7 {
        let requests = AtomicUsize::new(0);
        controller(
            |path| {
                requests.fetch_add(1, Ordering::Release);
                response(&state, path, "")
            },
            |api| {
                let cancelled = || requests.load(Ordering::Acquire) >= limit;
                let error = read(api, 7890, &state, 1, &cancelled).err().unwrap();
                assert!(error.to_string().contains("Cancelled"));
            },
        )?;
        assert_eq!(requests.load(Ordering::Acquire), limit);
    }
    Ok(())
}
