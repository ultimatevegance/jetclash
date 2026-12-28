//! Exercise the real framing and transaction locks without invoking the
//! installer, creating a device or starting any executable.
use super::*;
use std::io::Write;

const IO: Duration = Duration::from_secs(3);
const SHORT: Duration = Duration::from_millis(80);
static TRANSACTION: Mutex<()> = Mutex::new(());

fn pair() -> Result<(Channel, Channel)> {
    let (a, b) = Stream::pair()?;
    Ok((Channel::new(a, IO), Channel::new(b, IO)))
}

#[test]
fn reservation_owns_the_slot_before_the_first_launch_ack() -> Result<()> {
    let _serial = TRANSACTION.lock().unwrap();
    let owner = Owner(501, 4000);
    let other = Owner(501, 4001);
    let (mut client, mut service) = pair()?;
    let start = || Request::Start {
        document: Value::Null,
    };
    let server = thread::spawn(move || {
        let _exclusive = EXCLUSIVE.lock().unwrap();
        reserve(&mut service)
    });
    let Reply::Reserved { id } = client.reply()? else {
        panic!("missing reservation")
    };
    assert!(!id.is_nil() && occupied());
    for request in [Request::Probe, start(), Request::Drain { id }] {
        let (mut a, mut b) = pair()?;
        dispatch_authenticated(&mut b, other, request)?;
        assert_eq!(a.reply()?, Reply::Busy);
    }
    assert_eq!(receipt(id, owner, Duration::ZERO)?, Reply::Denied);
    wire::write(&mut client, &wire::Launch { id: Uuid::new_v4() }, 1024)?;
    assert!(server.join().unwrap().is_err());
    assert!(!occupied());
    // Even an idle listener cannot attest an old process or another user.
    assert_eq!(receipt(id, owner, Duration::ZERO)?, Reply::Denied);
    let (mut a, mut b) = pair()?;
    dispatch_authenticated(&mut b, owner, start())?;
    assert_eq!(a.reply()?, Reply::Rejected);
    for clean in [false, true] {
        *LAST.lock().unwrap() = Some(Receipt { id, owner, clean });
        assert_eq!(receipt(id, other, Duration::ZERO)?, Reply::Denied);
        assert_eq!(
            receipt(id, Owner(502, owner.1), Duration::ZERO)?,
            Reply::Denied
        );
        assert_eq!(
            receipt(Uuid::new_v4(), owner, Duration::ZERO)?,
            Reply::Denied
        );
        assert_eq!(
            receipt(id, owner, Duration::ZERO)?,
            Reply::Stopped { clean }
        );
    }
    *LAST.lock().unwrap() = None;
    Ok(())
}

#[test]
fn failed_spawn_requires_verified_recovery_before_any_acknowledgement() -> Result<()> {
    let _serial = TRANSACTION.lock().unwrap();
    let owner = Owner(501, 4000);
    let id = Uuid::new_v4();
    for clean in [true, false] {
        let (mut client, mut service) = pair()?;
        let result = {
            let _exclusive = EXCLUSIVE.lock().unwrap();
            serve_reserved(
                &mut service,
                id,
                || {
                    assert!(UNCLEAN.load(Ordering::Acquire));
                    anyhow::bail!("spawn interrupted")
                },
                || {
                    assert!(UNCLEAN.load(Ordering::Acquire));
                    ensure!(clean, "lifetime lock still held");
                    Ok(())
                },
            )
        };
        drop(service);
        assert_eq!(result.is_ok(), clean);
        assert_eq!(occupied(), !clean);
        if clean {
            assert_eq!(client.reply()?, Reply::NotStarted { id });
        } else {
            assert!(client.reply().is_err());
            for (request, expected) in [
                (Request::Probe, Reply::Busy),
                (
                    Request::Start {
                        document: Value::Null,
                    },
                    Reply::Denied,
                ),
            ] {
                let (mut a, mut b) = pair()?;
                dispatch_authenticated(&mut b, owner, request)?;
                assert_eq!(a.reply()?, expected);
            }
        }
        assert_eq!(receipt(id, owner, Duration::ZERO)?, Reply::Denied);
        UNCLEAN.store(false, Ordering::Release);
    }
    Ok(())
}

#[test]
fn a_late_process_exit_is_audited_and_published_under_the_original_reservation() -> Result<()> {
    let _serial = TRANSACTION.lock().unwrap();
    let owner = Owner(501, 4000);
    for (failures, clean) in [(0, true), (1, true), (1, false), (2, true)] {
        let id = Uuid::new_v4();
        let (mut client, mut service) = pair()?;
        let mut waits = 0;
        let mut audits = 0;
        {
            let _exclusive = EXCLUSIVE.lock().unwrap();
            UNCLEAN.store(true, Ordering::Release);
            let result = stop_owned(
                || {
                    waits += 1;
                    ensure!(waits > failures, "process still exiting");
                    Ok(())
                },
                || {
                    assert!(UNCLEAN.load(Ordering::Acquire));
                    audits += 1;
                    Receipt { owner, id, clean }
                },
            );
            publish_stop(&mut service, result)?;
        }
        drop(service);
        assert_eq!(waits, (failures + 1).min(2));
        assert_eq!(audits, usize::from(failures < 2));
        assert_eq!(occupied(), failures == 2 || !clean);
        assert_eq!(
            receipt(id, Owner(501, 4001), Duration::ZERO)?,
            Reply::Denied
        );
        if failures == 2 {
            assert!(client.reply().is_err());
            assert_eq!(receipt(id, owner, Duration::ZERO)?, Reply::Denied);
        } else {
            assert_eq!(client.reply()?, Reply::Stopped { clean });
            assert_eq!(
                receipt(id, owner, Duration::ZERO)?,
                Reply::Stopped { clean }
            );
        }
        *LAST.lock().unwrap() = None;
        UNCLEAN.store(false, Ordering::Release);
    }
    Ok(())
}

#[test]
fn late_receipt_waits_for_exclusive_stop_and_requires_the_same_owner() -> Result<()> {
    let _serial = TRANSACTION.lock().unwrap();
    let owner = Owner(501, 4000);
    let id = Uuid::new_v4();
    let lock = EXCLUSIVE.lock().unwrap();
    let waiter = thread::spawn(move || receipt(id, owner, IO));
    assert_eq!(receipt(id, owner, SHORT)?, Reply::Denied);
    *LAST.lock().unwrap() = Some(Receipt {
        id,
        owner,
        clean: true,
    });
    drop(lock);
    assert_eq!(waiter.join().unwrap()?, Reply::Stopped { clean: true });
    assert_eq!(receipt(id, Owner(owner.0, owner.1 + 1), IO)?, Reply::Denied);
    *LAST.lock().unwrap() = None;
    Ok(())
}

#[test]
fn activation_diagnostics_are_limited_to_the_failed_commit() -> Result<()> {
    for op in [Operation::Commit, Operation::Check] {
        let (mut client, mut service) = pair()?;
        let task = thread::spawn(move || {
            let result = lease(&mut service, IO, IO, |_, _| {
                Err(anyhow::anyhow!("private details").context(wire::TcpIssue::Firewall))
            });
            assert!(result.is_err());
            service.respond(Reply::Stopped { clean: false })
        });
        wire::write(&mut client, &op, 1024)?;
        if op == Operation::Commit {
            assert_eq!(
                client.reply()?,
                Reply::TcpNotReady(wire::TcpIssue::Firewall)
            );
        }
        assert_eq!(client.reply()?, Reply::Stopped { clean: false });
        task.join().unwrap()?;
    }
    Ok(())
}

#[test]
fn only_one_commit_can_reach_the_network_callback() -> Result<()> {
    for duplicate in [false, true] {
        let (mut client, mut service) = pair()?;
        let task = thread::spawn(move || {
            let mut ops = Vec::new();
            let result = lease(&mut service, IO, IO, |op, _| {
                ops.push(op);
                Ok(())
            });
            (result, ops)
        });
        for op in [Operation::Check, Operation::Commit, Operation::Check] {
            wire::write(&mut client, &op, 1024)?;
            assert_eq!(
                client.reply()?,
                if op == Operation::Check {
                    Reply::Checked
                } else {
                    Reply::Committed
                }
            );
        }
        wire::write(
            &mut client,
            &if duplicate {
                Operation::Commit
            } else {
                Operation::Stop
            },
            1024,
        )?;
        let (result, ops) = task.join().unwrap();
        assert_eq!(result.is_err(), duplicate);
        assert!(ops == [Operation::Check, Operation::Commit, Operation::Check]);
    }
    Ok(())
}

#[test]
fn stalled_frames_and_preparation_expiry_revoke_the_lease() -> Result<()> {
    for mode in ["partial", "dropped", "preparing", "silent", "other-stream"] {
        let (mut client, mut service) = pair()?;
        let task = thread::spawn(move || {
            let prepare = if mode == "preparing" { SHORT } else { IO };
            let heartbeat = if mode == "preparing" { IO } else { SHORT };
            lease(&mut service, heartbeat, prepare, |op, _| {
                assert!(op == Operation::Check);
                Ok(())
            })
        });
        let begin = Instant::now();
        match mode {
            "partial" => client.write_all(b"JCSVC")?,
            "dropped" => drop(client),
            "other-stream" => {
                let (mut api, _server) = pair()?;
                wire::write(&mut api, &Operation::Check, 1024)?;
            }
            "preparing" => {
                // A live client cannot use pre-commit heartbeats forever.
                while !task.is_finished() && begin.elapsed() < IO {
                    if wire::write(&mut client, &Operation::Check, 1024).is_err()
                        || client.reply().is_err()
                    {
                        break;
                    }
                    thread::sleep(Duration::from_millis(10));
                }
            }
            _ => {}
        }
        assert!(task.join().unwrap().is_err());
        assert!(begin.elapsed() < IO);
    }
    Ok(())
}

#[test]
fn failed_network_verification_never_acknowledges_activation() -> Result<()> {
    let (mut client, mut service) = pair()?;
    wire::write(&mut client, &Operation::Commit, 1024)?;
    let result = lease(&mut service, IO, IO, |_, _| anyhow::bail!("audit refused"));
    assert!(result.is_err());
    drop(service);
    assert!(client.reply().is_err());
    Ok(())
}

fn changes() -> Result<Changes> {
    let mut adapter = jetclash_tun::hosted::Adapter::default();
    adapter.allocate()?;
    let (_, listeners) = Policy::validate(&serde_json::json!({
        "tun":adapter.render(false),"mixed-port":18080,"allow-lan":false,
        "bind-address":"127.0.0.1","mode":"rule","log-level":"warning","ipv6":false,
        "profile":{"store-selected":false},
        "dns":{"enable":true,"ipv6":false,"fake-ip-range":"198.18.0.1/16"}
    }))?;
    Ok(Changes::new(listeners))
}

#[test]
fn changes_require_two_checks_and_never_retry_an_uncertain_write() -> Result<()> {
    use std::cell::Cell;
    for fault in ["before", "after", "timeout", "rejected", "success"] {
        let state = changes()?;
        let checks = Cell::new(0);
        let mut writes = 0;
        let result = state.change(
            None,
            || {
                writes += 1;
                ensure!(fault != "timeout", "Timeout");
                Ok(fault != "rejected")
            },
            |_| {
                checks.set(checks.get() + 1);
                ensure!(
                    !matches!((checks.get(), fault), (1, "before") | (2, "after")),
                    "Audit failed"
                );
                Ok(())
            },
            Ok,
        );
        assert_eq!(writes, usize::from(fault != "before"));
        assert_eq!(
            checks.get(),
            if matches!(fault, "before" | "timeout") {
                1
            } else {
                2
            }
        );
        let clean = matches!(fault, "rejected" | "success");
        assert_eq!(result.ok(), clean.then_some(fault == "success"));
        assert_eq!(state.open(), clean);
        assert_eq!(state.check(|_| Ok(())).is_ok(), clean);
        assert_eq!(
            state
                .change(
                    None,
                    || {
                        assert!(clean);
                        Ok(true)
                    },
                    |_| Ok(()),
                    Ok
                )
                .is_ok(),
            clean
        );
    }
    Ok(())
}

#[test]
fn a_stalled_change_cannot_block_heartbeats_or_shutdown() -> Result<()> {
    let state = changes()?;
    thread::scope(|scope| -> Result<()> {
        let (start, started) = std::sync::mpsc::channel();
        let (finish, finished) = std::sync::mpsc::channel();
        let shared = &state;
        let task = scope.spawn(move || {
            shared.change(
                None,
                || {
                    start.send(())?;
                    finished.recv_timeout(IO)?;
                    Ok(true)
                },
                |_| Ok(()),
                Ok,
            )
        });
        started.recv_timeout(IO)?;
        state.check(|_| panic!("controller read during reload"))?;
        assert!(
            state
                .change(None, || panic!("concurrent write"), |_| Ok(()), Ok)
                .is_err()
        );
        assert!(state.open());
        state.close();
        assert!(state.check(|_| panic!("read after shutdown")).is_err());
        finish.send(())?;
        assert!(task.join().unwrap().is_err());
        assert!(!state.open());
        Ok(())
    })
}

#[test]
fn a_missing_acknowledgement_closes_the_session_before_another_write() -> Result<()> {
    let state = changes()?;
    let (client, mut service) = pair()?;
    drop(client);
    let result = state.change(
        None,
        || Ok(true),
        |_| Ok(()),
        |applied| {
            assert!(applied);
            assert!(
                state
                    .change(
                        None,
                        || panic!("write before acknowledgement"),
                        |_| Ok(()),
                        Ok
                    )
                    .is_err()
            );
            service.respond(Reply::Reloaded)
        },
    );
    assert!(result.is_err() && !state.open());
    assert!(
        state
            .change(
                None,
                || panic!("rollback after a lost reply"),
                |_| Ok(()),
                Ok
            )
            .is_err()
    );
    Ok(())
}

#[test]
fn stalled_commit_check_cannot_extend_the_deadline_or_publish_a_late_success() -> Result<()> {
    use std::sync::mpsc;

    let (_client, service) = pair()?;
    let total = Commit::new(&service);
    assert!(total.remaining()? + RESPONSE < wire::CHANGE_TIMEOUT);
    let commit = total.limit(SHORT);
    let (release, blocked) = mpsc::channel();
    let begin = Instant::now();
    let result = commit.limit(IO).run(move || {
        let _ = blocked.recv_timeout(IO);
        Ok(true)
    });
    assert!(result.is_err());
    assert!(begin.elapsed() < IO);
    assert!(
        commit
            .run(|| -> Result<()> { panic!("expired commit retried") })
            .is_err()
    );
    release.send(())?;
    Ok(())
}

#[test]
fn client_timeout_stops_child_and_audits_network_before_a_stalled_check_returns() -> Result<()> {
    use std::sync::mpsc;

    let _serial = TRANSACTION.lock().unwrap();
    let id = Uuid::new_v4();
    let owner = Owner(501, 4000);
    let (mut client, mut service) = pair()?;
    let (started, wait) = mpsc::channel();
    let (release, blocked) = mpsc::channel();
    let (events, observed) = mpsc::channel();
    let task = thread::spawn(move || {
        let _exclusive = EXCLUSIVE.lock().unwrap();
        UNCLEAN.store(true, Ordering::Release);
        let mut check = Some(blocked);
        serve_child(
            &mut service,
            &mut check,
            |check, ch| {
                lease(ch, IO, IO, |op, channel| {
                    assert!(op == Operation::Commit);
                    let blocked = check.take().unwrap();
                    let started = started.clone();
                    Commit::new(channel).run(move || {
                        started.send(())?;
                        let _ = blocked.recv_timeout(IO);
                        Ok(())
                    })
                })
            },
            |_| {
                stop_owned(
                    || {
                        events.send("stop")?;
                        Ok(())
                    },
                    || {
                        events.send("audit").unwrap();
                        Receipt {
                            id,
                            owner,
                            clean: true,
                        }
                    },
                )
            },
        )
    });
    wire::write(&mut client, &Operation::Commit, 1024)?;
    wait.recv_timeout(IO)?;
    client.reset(SHORT);
    assert!(client.reply().is_err());
    drop(client);
    for expected in ["stop", "audit"] {
        assert_eq!(observed.recv_timeout(Duration::from_secs(1))?, expected);
    }
    release.send(())?;
    assert!(task.join().unwrap().is_err(), "client already disconnected");
    assert_eq!(receipt(id, owner, SHORT)?, Reply::Stopped { clean: true });
    *LAST.lock().unwrap() = None;
    assert!(!occupied());
    Ok(())
}
