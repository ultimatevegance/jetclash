//! Anonymous socket pairs or per-test local pipes with deterministic approval
//! checks. No request goes to ServiceManagement, SCM or a real system service.
use super::*;
use std::sync::atomic::AtomicUsize;
use wire::Stream;

#[derive(Default)]
struct Guard {
    deny: bool,
    changed_before: bool,
    changed_after: bool,
    revoke_after_commit: bool,
    stale_dns: bool,
    check_dns: Option<Box<dyn Fn(usize) -> bool + Send>>,
    checks: AtomicUsize,
}

impl Approval for Guard {
    fn approved(&self) -> bool {
        !self.deny && !(self.revoke_after_commit && self.checks.load(Ordering::Relaxed) > 0)
    }
    fn before(&self) -> bool {
        !self.changed_before
    }
    fn verify(&self, first: bool) -> bool {
        let prior = self.checks.fetch_add(1, Ordering::Relaxed);
        assert_eq!(first, prior == 0);
        !self.changed_after && self.check_dns.as_ref().is_none_or(|verify| verify(prior))
    }
    fn removed(&self) -> bool {
        !self.stale_dns
    }
}

const IO: Duration = Duration::from_secs(3);
const INTERVAL: Duration = Duration::from_millis(20);
fn read(ch: &mut Channel) -> Result<Operation> {
    ch.reset(IO);
    wire::read(ch, 1024)
}

fn exercise(
    guard: Guard,
    run: impl FnOnce(&mut Channel, &mpsc::Sender<Command>) -> Result<()>,
) -> Result<(Cleanup, bool, usize, Option<&'static str>)> {
    let (a, b) = Stream::pair()?;
    let (tx, rx) = mpsc::channel();
    let child = thread::spawn(move || {
        let life = Life::new();
        let clean = monitor(
            &mut Channel::new(a, IO),
            rx,
            &life,
            &guard,
            INTERVAL,
            || Ok(()),
        );
        assert!(!life.alive.load(Ordering::Acquire));
        (
            clean,
            life.exited.load(Ordering::Acquire),
            guard.checks.load(Ordering::Relaxed),
            life.interruption.get().copied(),
        )
    });
    let mut ch = Channel::new(b, IO);
    run(&mut ch, &tx)?;
    drop((ch, tx));
    Ok(child.join().unwrap())
}

fn commit(tx: &mpsc::Sender<Command>) -> mpsc::Receiver<bool> {
    let (reply, rx) = mpsc::sync_channel(1);
    tx.send(Command::Commit(reply)).unwrap();
    rx
}

// Drive the real monitor over one anonymous channel. Every simulated DNS
// observation must follow a successful attestation on that same lease.
#[cfg(target_os = "macos")]
pub(crate) fn replay_dns(
    check: impl Fn(usize) -> bool + Send + 'static,
    heartbeats: usize,
    interrupted: bool,
    restored: bool,
) -> Result<()> {
    let guard = Guard {
        stale_dns: !restored,
        check_dns: Some(Box::new(check)),
        ..Default::default()
    };
    let result = exercise(guard, |ch, tx| {
        assert!(read(ch)? == Operation::Check);
        let committed = commit(tx);
        ch.respond(Reply::Checked)?;
        assert!(read(ch)? == Operation::Commit);
        ch.respond(Reply::Committed)?;
        assert!(committed.recv_timeout(IO)?);
        for tick in 1..=heartbeats {
            assert!(read(ch)? == Operation::Check, "lease lost at tick {tick}");
            if tick == heartbeats && !interrupted {
                tx.send(Command::Stop).unwrap();
            }
            ch.respond(Reply::Checked)?;
        }
        assert!(read(ch)? == Operation::Stop);
        ch.respond(Reply::Stopped { clean: true })
    })?;
    let expected = if restored { Ok(()) } else { Err(UNRESTORED) };
    assert_eq!(
        result,
        (
            expected,
            true,
            heartbeats + 1,
            interrupted.then_some(ACTIVE_DNS)
        )
    );
    Ok(())
}

#[test]
fn checks_cannot_activate_and_only_a_clean_receipt_confirms_cleanup() -> Result<()> {
    for clean in [false, true] {
        for stale_dns in [false, true] {
            let guard = Guard {
                stale_dns,
                ..Default::default()
            };
            let result = exercise(guard, |ch, tx| {
                assert!(read(ch)? == Operation::Check);
                let rx = commit(tx);
                ch.respond(Reply::Checked)?;
                assert!(read(ch)? == Operation::Commit);
                ch.respond(Reply::Committed)?;
                assert!(rx.recv_timeout(IO)?);
                assert!(read(ch)? == Operation::Check);
                tx.send(Command::Stop).unwrap();
                ch.respond(Reply::Checked)?;
                assert!(read(ch)? == Operation::Stop);
                ch.respond(Reply::Stopped { clean })
            })?;
            let expected = match (clean, stale_dns) {
                (false, _) => Err(UNCLEAN),
                (true, true) => Err(UNRESTORED),
                (true, false) => Ok(()),
            };
            assert_eq!(result, (expected, true, 2, None));
        }
    }
    Ok(())
}

#[test]
fn tcp_diagnostics_never_authorize_commit_or_attest_cleanup() -> Result<()> {
    for issue in [wire::TcpIssue::Listeners, wire::TcpIssue::Firewall] {
        for clean in [Some(true), Some(false), None] {
            let result = exercise(Guard::default(), |ch, tx| {
                let rx = commit(tx);
                assert!(read(ch)? == Operation::Commit);
                ch.respond(Reply::TcpNotReady(issue))?;
                assert!(!rx.recv_timeout(IO)?);
                if let Some(clean) = clean {
                    ch.respond(Reply::Stopped { clean })?;
                }
                Ok(())
            })?;
            let expected = match clean {
                Some(true) => Ok(()),
                Some(false) => Err(UNCLEAN),
                None => Err(UNCONFIRMED),
            };
            assert_eq!(
                result,
                (expected, clean.is_some(), 0, Some(issue.message()))
            );
        }
    }
    Ok(())
}

#[test]
fn approval_revocation_and_dns_changes_close_the_lease() -> Result<()> {
    for mode in ["denied", "before", "publish", "revoked", "duplicate"] {
        let guard = Guard {
            deny: mode == "denied",
            changed_before: mode == "before",
            changed_after: mode == "publish",
            revoke_after_commit: mode == "revoked",
            ..Default::default()
        };
        let attempted = !matches!(mode, "denied" | "before");
        let result = exercise(guard, |ch, tx| {
            let rx = commit(tx);
            if attempted {
                assert!(read(ch)? == Operation::Commit);
                let duplicate = (mode == "duplicate").then(|| commit(tx));
                ch.respond(Reply::Committed)?;
                assert_eq!(rx.recv_timeout(IO)?, !matches!(mode, "publish" | "revoked"));
                if let Some(rx) = duplicate {
                    assert!(!rx.recv_timeout(IO)?);
                }
            }
            assert!(read(ch)? == Operation::Stop);
            ch.respond(Reply::Stopped { clean: true })
        })?;
        let reason = match mode {
            "denied" | "revoked" => Some(UNAUTHORIZED),
            "before" => Some(UNVERIFIED),
            "publish" => Some(ACTIVE_DNS),
            _ => None,
        };
        assert_eq!(result, (Ok(()), true, usize::from(attempted), reason));
    }
    Ok(())
}

#[test]
fn disconnect_and_unrelated_replies_never_attest_exit() -> Result<()> {
    for reply in [
        None,
        Some(Reply::Ready),
        Some(Reply::Checked),
        Some(Reply::Reloaded),
    ] {
        let result = exercise(Guard::default(), |ch, tx| {
            tx.send(Command::Stop).unwrap();
            assert!(read(ch)? == Operation::Stop);
            if let Some(r) = reply {
                ch.respond(r)?;
            }
            Ok(())
        })?;
        assert_eq!(result, (Err(UNCONFIRMED), false, 0, None));
    }
    let result = exercise(Guard::default(), |ch, _| {
        assert!(read(ch)? == Operation::Check);
        Ok(())
    })?;
    assert_eq!(result, (Err(UNCONFIRMED), false, 0, None));
    Ok(())
}

#[test]
fn service_initiated_stop_and_cleanup_result_are_independent() -> Result<()> {
    for clean in [false, true] {
        let result = exercise(Guard::default(), |ch, _| {
            assert!(read(ch)? == Operation::Check);
            ch.respond(Reply::Stopped { clean })
        })?;
        let expected = if clean { Ok(()) } else { Err(UNCLEAN) };
        assert_eq!(result, (expected, true, 0, Some(SESSION_ENDED)));
    }
    Ok(())
}

#[test]
fn only_complete_config_replies_allow_the_session_to_continue() -> Result<()> {
    use std::io::Write;
    for (reload, reply, terminal, expected) in [
        (true, Reply::Reloaded, None, Some(true)),
        (true, Reply::Rejected, None, Some(false)),
        (true, Reply::Http(204), None, None),
        (false, Reply::Http(204), Some(0u32), Some(true)),
        (false, Reply::Http(400), Some(0), Some(false)),
        (false, Reply::Reloaded, None, None),
        (false, Reply::Http(204), None, None),
        (false, Reply::Http(400), Some(1), None),
        (false, Reply::Http(500), Some(0), None),
    ] {
        let life = Life::new();
        let (client, server) = Stream::pair()?;
        let task = thread::spawn(move || -> Result<()> {
            let mut server = Channel::new(server, IO);
            let _: Request = wire::read(&mut server, 1024)?;
            server.respond(reply)?;
            if let Some(end) = terminal {
                server.write_all(&end.to_be_bytes())?;
            }
            Ok(())
        });
        let id = Uuid::new_v4();
        let request = if reload {
            Request::Reload {
                id,
                document: Value::Null,
            }
        } else {
            Request::Api {
                id,
                call: Call {
                    method: "PATCH".into(),
                    path: "/configs".into(),
                    argument: Some(serde_json::json!({"mode":"rule"})),
                    timeout_ms: 8000,
                },
            }
        };
        let mut channel = Channel::new(client, IO);
        let result = life.change(&mut channel, &request);
        task.join().unwrap()?;
        assert_eq!(result.ok(), expected);
        assert_eq!(life.alive.load(Ordering::Acquire), expected.is_some());
        assert!(!life.exited.load(Ordering::Acquire));
        if expected.is_none() {
            let (client, server) = Stream::pair()?;
            let (tx, rx) = mpsc::channel();
            let mut service = Channel::new(server, IO);
            thread::scope(|scope| -> Result<()> {
                let task = scope.spawn(|| {
                    monitor(
                        &mut Channel::new(client, IO),
                        rx,
                        &life,
                        &Guard::default(),
                        INTERVAL,
                        || panic!("unexpected commit"),
                    )
                });
                assert!(read(&mut service)? == Operation::Stop);
                service.respond(Reply::Stopped { clean: true })?;
                assert_eq!(task.join().unwrap(), Ok(()));
                Ok(())
            })?;
            drop(tx);
        }
    }
    Ok(())
}

#[test]
fn a_late_success_cannot_revive_a_writer_or_a_buffered_controller_reply() -> Result<()> {
    let life = Arc::new(Life::new());
    let mut body = SessionBody {
        life: life.clone(),
        input: b"two chunks".as_slice(),
    };
    let mut first = [0; 3];
    body.read_exact(&mut first)?;
    assert_eq!(&first, b"two");
    let (client, server) = Stream::pair()?;
    let id = Uuid::new_v4();
    let request = || Request::Reload {
        id,
        document: Value::Null,
    };
    let writer = life.clone();
    let write = request();
    let task = thread::spawn(move || writer.change(&mut Channel::new(client, IO), &write));
    let mut server = Channel::new(server, IO);
    let Request::Reload { id: received, .. } = wire::read(&mut server, 1024)? else {
        panic!("missing reload")
    };
    assert_eq!(received, id);
    let (competing, other) = Stream::pair()?;
    let mut competing = Channel::new(competing, IO);
    assert!(life.change(&mut competing, &request()).is_err());
    assert!(life.alive.load(Ordering::Acquire));
    life.revoke();
    server.respond(Reply::Reloaded)?;
    assert!(task.join().unwrap().is_err());
    assert!(!life.alive.load(Ordering::Acquire) && !life.exited.load(Ordering::Acquire));
    assert_eq!(
        body.read(&mut first).unwrap_err().kind(),
        io::ErrorKind::ConnectionAborted
    );
    assert!(life.change(&mut competing, &request()).is_err());
    drop(competing);
    assert!(wire::read::<Request>(&mut Channel::new(other, IO), 1024).is_err());
    Ok(())
}

#[test]
fn an_abandoned_commit_immediately_stops_instead_of_renewing_the_lease() -> Result<()> {
    let result = exercise(Guard::default(), |ch, tx| {
        let receiver = commit(tx);
        assert!(read(ch)? == Operation::Commit);
        drop(receiver);
        ch.respond(Reply::Committed)?;
        assert!(read(ch)? == Operation::Stop);
        ch.respond(Reply::Stopped { clean: true })
    })?;
    assert_eq!(result, (Ok(()), true, 1, None));
    Ok(())
}

#[test]
fn a_stop_during_the_durability_barrier_prevents_commit() -> Result<()> {
    let (client, server) = Stream::pair()?;
    let (tx, rx) = mpsc::channel();
    let result = commit(&tx);
    let task = thread::spawn(move || {
        let life = Life::new();
        let guard = Guard {
            stale_dns: true,
            ..Default::default()
        };
        monitor(
            &mut Channel::new(client, IO),
            rx,
            &life,
            &guard,
            INTERVAL,
            || {
                life.revoke();
                Ok(())
            },
        )
    });
    let mut server = Channel::new(server, IO);
    assert!(read(&mut server)? == Operation::Stop);
    server.respond(Reply::Stopped { clean: true })?;
    assert!(!result.recv_timeout(IO).unwrap_or(false));
    assert_eq!(task.join().unwrap(), Ok(()));
    Ok(())
}

fn sample_policy(id: Uuid) -> Result<Policy> {
    wire::Interrupted {
        id,
        device: "utun2048".into(),
        ipv6: true,
        dns: true,
    }
    .policy()
}

#[test]
fn reserving_or_abandoning_a_slot_never_sends_launch() -> Result<()> {
    let id = Uuid::new_v4();
    for reply in [
        Reply::Ready,
        Reply::Busy,
        Reply::NetworkUnavailable,
        Reply::Denied,
        Reply::Rejected,
        Reply::Reserved { id: Uuid::nil() },
        Reply::Reserved { id },
    ] {
        let (a, b) = Stream::pair()?;
        let service = thread::spawn(move || -> Result<()> {
            let mut ch = Channel::new(a, IO);
            let Request::Start { document } = wire::read(&mut ch, 1024)? else {
                panic!("unexpected operation")
            };
            assert_eq!(document, Value::Null);
            ch.respond(reply)?;
            assert!(wire::read::<wire::Launch>(&mut ch, 1024).is_err());
            Ok(())
        });
        let result = reserve(&mut Channel::new(b, IO), Value::Null);
        service.join().unwrap()?;
        match reply {
            Reply::Reserved { id: other } if other == id => assert_eq!(result?, id),
            Reply::NetworkUnavailable => assert_eq!(result.unwrap_err().to_string(), UNVERIFIED),
            _ => assert!(result.is_err()),
        }
    }
    Ok(())
}

#[test]
fn only_accounted_launch_failures_release_the_desktop_fence() -> Result<()> {
    let id = Uuid::new_v4();
    let policy = sample_policy(id)?;
    for (reply, unknown) in [
        (None, true),
        (Some(Reply::Rejected), true),
        (Some(Reply::Ready), true),
        (Some(Reply::NotStarted { id: Uuid::new_v4() }), true),
        (
            Some(Reply::Started {
                id: Uuid::new_v4(),
                pid: 222,
            }),
            true,
        ),
        (Some(Reply::Started { id, pid: 1 }), true),
        (Some(Reply::Stopped { clean: false }), true),
        (Some(Reply::Stopped { clean: true }), false),
        (Some(Reply::NotStarted { id }), false),
    ] {
        let temp = tempfile::tempdir()?;
        let root = temp.path().to_owned();
        let (a, b) = Stream::pair()?;
        let server = thread::spawn(move || -> Result<()> {
            let mut ch = Channel::new(a, IO);
            let request: wire::Launch = wire::read(&mut ch, 1024)?;
            assert_eq!(request.id, id);
            assert!(interrupted(&root));
            if let Some(r) = reply {
                ch.respond(r)?;
            }
            Ok(())
        });
        let err = launch(&mut Channel::new(b, IO), temp.path(), &policy, id, || true)
            .err()
            .unwrap();
        server.join().unwrap()?;
        assert_eq!(err.is::<UnknownLaunch>(), unknown, "{reply:?}");
        assert_eq!(interrupted(temp.path()), unknown, "{reply:?}");
    }
    Ok(())
}

#[test]
fn failed_persistence_sends_no_launch_or_config_to_another_session() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let id = Uuid::new_v4();
    let policy = sample_policy(id)?;
    let prior = Pending::publish(temp.path(), Uuid::new_v4(), &policy)?;
    let (a, b) = Stream::pair()?;
    let error = launch(&mut Channel::new(a, IO), temp.path(), &policy, id, || true)
        .err()
        .unwrap();
    assert!(error.is::<UnknownLaunch>());
    let mut ch = Channel::new(b, IO);
    assert!(wire::read::<wire::Launch>(&mut ch, 1024).is_err());
    prior.clear()?;
    Ok(())
}

#[test]
fn an_expired_reservation_withdraws_only_its_own_marker_and_never_launches() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let id = Uuid::new_v4();
    let policy = sample_policy(id)?;
    let (a, b) = Stream::pair()?;
    let result = launch(&mut Channel::new(a, IO), temp.path(), &policy, id, || {
        assert!(interrupted(temp.path()));
        false
    });
    assert!(!result.err().unwrap().is::<UnknownLaunch>());
    assert!(!interrupted(temp.path()));
    assert!(wire::read::<wire::Launch>(&mut Channel::new(b, IO), 1024).is_err());
    Ok(())
}

#[test]
fn drain_does_not_require_removal_of_another_owners_dns_or_adapter() -> Result<()> {
    for mode in [
        "busy",
        "denied",
        "wrong-id",
        "ready",
        "reconciled",
        "drained",
    ] {
        let temp = tempfile::tempdir()?;
        let id = Uuid::new_v4();
        let pending = Pending::publish(temp.path(), id, &sample_policy(id)?)?;
        let (a, b) = Stream::pair()?;
        let server = thread::spawn(move || -> Result<()> {
            let mut ch = Channel::new(a, IO);
            let Request::Drain { id: received } = wire::read(&mut ch, 1024)? else {
                panic!("expected drain")
            };
            assert_eq!(received, id);
            ch.respond(match mode {
                "busy" => Reply::Busy,
                "denied" => Reply::Denied,
                "ready" => Reply::Ready,
                "wrong-id" => Reply::Drained { id: Uuid::new_v4() },
                "reconciled" => Reply::Reconciled { id },
                _ => Reply::Drained { id },
            })
        });
        let changed = || Guard {
            changed_before: true,
            stale_dns: true,
            ..Default::default()
        };
        let result = pending.retry(&changed(), Err(anyhow::anyhow!("lost service")), |policy| {
            assert!(!policy.adapter.registers_dns());
            Ok((Channel::new(b, IO), changed()))
        });
        server.join().unwrap()?;
        assert_eq!(result.is_ok(), mode == "drained");
        assert_eq!(interrupted(temp.path()), result.is_err());
    }
    Ok(())
}

#[test]
fn arm_precedes_commit_even_if_the_reply_is_lost_and_failure_prevents_sending() -> Result<()> {
    for write_ok in [false, true] {
        let temp = tempfile::tempdir()?;
        let id = Uuid::new_v4();
        let pending = Arc::new(Pending::publish(temp.path(), id, &sample_policy(id)?)?);
        let marker = pending.clone();
        let (a, b) = Stream::pair()?;
        let (tx, rx) = mpsc::channel();
        let response = commit(&tx);
        let task = thread::spawn(move || {
            let life = Life::new();
            let guard = Guard {
                stale_dns: true,
                ..Default::default()
            };
            monitor(
                &mut Channel::new(a, IO),
                rx,
                &life,
                &guard,
                INTERVAL,
                || {
                    ensure!(write_ok, "storage failure");
                    marker.arm()
                },
            )
        });
        let mut ch = Channel::new(b, IO);
        let op = read(&mut ch)?;
        assert_eq!(pending.armed(), write_ok);
        if write_ok {
            assert!(op == Operation::Commit);
        } else {
            assert!(op == Operation::Stop);
            ch.respond(Reply::Stopped { clean: true })?;
        }
        drop(ch);
        assert!(!response.recv_timeout(IO).unwrap_or(false));
        assert_eq!(task.join().unwrap().is_ok(), !write_ok);
        pending.clear()?;
    }
    Ok(())
}

#[test]
fn fresh_service_audit_preserves_the_original_dns_requirement() -> Result<()> {
    for mode in [
        "dead",
        "busy",
        "ready",
        "foreign",
        "drained",
        "old-dns",
        "new-dns",
        "changed",
        "recovered",
    ] {
        let temp = tempfile::tempdir()?;
        let id = Uuid::new_v4();
        let policy = sample_policy(id)?;
        let pending = Pending::publish(temp.path(), id, &policy)?;
        pending.arm()?;
        let original = Guard {
            stale_dns: mode == "old-dns",
            ..Guard::default()
        };
        let old = if mode == "dead" {
            Err(anyhow::anyhow!("old service exited"))
        } else {
            Ok(false)
        };
        let (a, b) = Stream::pair()?;
        let server = thread::spawn(move || -> Result<()> {
            let mut ch = Channel::new(a, IO);
            let request = wire::read::<Request>(&mut ch, 2048);
            if mode == "changed" {
                assert!(request.is_err());
                return Ok(());
            }
            let Request::Reconcile { session } = request? else {
                panic!("unexpected recovery request")
            };
            assert_eq!(session.id, id);
            assert_eq!(session.device, "utun2048");
            assert!(session.ipv6 && session.dns);
            ch.respond(match mode {
                "busy" => Reply::Busy,
                "ready" => Reply::Ready,
                "foreign" => Reply::Reconciled { id: Uuid::new_v4() },
                "drained" => Reply::Drained { id },
                _ => Reply::Reconciled { id },
            })
        });
        let result = pending.retry(&original, old, |actual| {
            assert_eq!(actual, &policy);
            let fresh = Guard {
                changed_before: mode == "changed",
                stale_dns: mode == "new-dns",
                ..Guard::default()
            };
            Ok((Channel::new(b, IO), fresh))
        });
        server.join().unwrap()?;
        assert_eq!(
            result.is_ok(),
            matches!(mode, "dead" | "recovered"),
            "{mode}"
        );
        assert_eq!(interrupted(temp.path()), result.is_err(), "{mode}");
    }
    Ok(())
}

#[test]
fn late_receipt_never_starts_another_service_or_skips_dns() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let id = Uuid::new_v4();
    let pending = Pending::publish(temp.path(), id, &sample_policy(id)?)?;
    pending.arm()?;
    let never = |_: &Policy| -> Result<(Channel, Guard)> { panic!("unexpected recovery request") };
    let stale = Guard {
        stale_dns: true,
        ..Guard::default()
    };
    let error = pending.retry(&stale, Ok(true), never).unwrap_err();
    assert_eq!(error.to_string(), UNRESTORED);
    #[cfg(target_os = "macos")]
    assert!(error.is::<DnsNotRestored>());
    assert_ne!(UNRESTORED, UNCONFIRMED);
    assert!(interrupted(temp.path()));
    pending.retry(&Guard::default(), Ok(true), never)?;
    assert!(!interrupted(temp.path()));
    Ok(())
}
