//! Only the serial owner may issue destructive requests: a replacement core
//! can reuse both the previous controller port and its secret.
use super::*;

const DELETE_TIMEOUT: Duration = Duration::from_millis(200);
const BUDGET: Duration = Duration::from_secs(5);

pub(super) fn previous_target(enabled: bool, old: &str, new: Option<&str>) -> Option<String> {
    // Unpinning does not tell us which target the automatic group will use.
    (enabled && !old.is_empty() && new? != old).then(|| old.to_owned())
}

fn matching(snapshot: Connections, previous: &str) -> VecDeque<String> {
    snapshot
        .items
        .into_iter()
        .filter(|row| row.chains.iter().any(|name| name == previous))
        .map(|row| row.id)
        .collect()
}

pub(super) struct Batch {
    started: Instant,
    ids: Option<VecDeque<String>>,
    failures: usize,
}

impl Batch {
    pub(super) fn ready(&self) -> bool {
        self.ids.is_some()
    }

    // Yield to the command queue and housekeeping after every request.
    fn step(&mut self, close: impl FnOnce(&str) -> Result<()>) -> Result<bool> {
        let Some(ids) = &mut self.ids else {
            return Ok(true);
        };
        if let Some(id) = ids.pop_front() {
            ensure!(
                self.started.elapsed() < BUDGET,
                "Connection cleanup timed out"
            );
            if close(&id).is_err() {
                self.failures += 1;
            }
        }
        if !ids.is_empty() {
            return Ok(true);
        }
        ensure!(
            self.failures == 0,
            "Failed to close {} connections",
            self.failures
        );
        Ok(false)
    }
}

impl Worker {
    // Unlike user-requested chain cleanup, a retired inbound remains retired
    // through subsequent hot reloads. Only a new process ends its lifetime.
    pub(super) fn recheck_forwards(&mut self, instance: Uuid) {
        if self.forward_cleanup.is_some() {
            return;
        }
        let started = Instant::now();
        let Some(scan) = self.runtime.retired_scan() else {
            return;
        };
        let tx = self.tx.clone();
        let job = Box::new(move || {
            let _ = tx.send(Message::ForwardCleanup(instance, scan()));
        });
        if self.monitor.try_send(job).is_ok() {
            self.forward_cleanup = Some((
                instance,
                Batch {
                    started,
                    ids: None,
                    failures: 0,
                },
            ));
        } else {
            self.log(Level::Warning, "Forwarding cleanup queue full");
        }
    }

    pub(super) fn forward_snapshot(&mut self, instance: Uuid, result: Result<Vec<String>>) {
        let Some((owner, batch)) = &mut self.forward_cleanup else {
            return;
        };
        if *owner != instance {
            return;
        }
        match result {
            Ok(ids) if !ids.is_empty() => batch.ids = Some(ids.into()),
            Ok(_) => {
                self.runtime.retired_clear(instance, batch.started);
                self.forward_cleanup = None;
            }
            Err(_) => {
                self.forward_cleanup = None;
                self.log(
                    Level::Warning,
                    "Unable to recheck retired forwarding connections",
                );
            }
        }
    }

    pub(super) fn cleanup_all(&mut self) {
        if self.state.preferences.close_on_switch
            && let Ok(api) = self.runtime.api()
            && let Err(err) = api.close_with_timeout(None, DELETE_TIMEOUT)
        {
            self.done(0, Err(err));
        }
    }

    pub(super) fn cleanup_target(&mut self, previous: String) {
        let Ok(api) = self.runtime.api().cloned() else {
            return;
        };
        let generation = self.generation;
        let route = self.route.clone();
        let tx = self.tx.clone();
        let started = Instant::now();
        let job = Box::new(move || {
            if route.load(Ordering::Acquire) {
                return;
            }
            let result = api
                .connections()
                .map(|snapshot| matching(snapshot, &previous));
            let _ = tx.send(Message::Cleanup(generation, result));
        });
        if self.pool.try_send(job).is_err() {
            self.done(0, Err(anyhow!("Connection cleanup queue full")));
            return;
        }
        self.cleanup = Some(Batch {
            started,
            ids: None,
            failures: 0,
        });
    }

    pub(super) fn cleanup_snapshot(&mut self, generation: u64, result: Result<VecDeque<String>>) {
        let Some(batch) = &mut self.cleanup else {
            return;
        };
        if generation != self.generation {
            return;
        }
        match result {
            Ok(ids) => batch.ids = Some(ids),
            Err(err) => {
                self.cleanup = None;
                self.done(0, Err(err));
            }
        }
    }

    pub(super) fn cleanup_step(&mut self) {
        if self
            .forward_cleanup
            .as_ref()
            .is_some_and(|(_, batch)| batch.ready())
            && let Some((instance, mut batch)) = self.forward_cleanup.take()
        {
            if self.runtime.status().instance == Some(instance) {
                let result = batch.step(|id| {
                    self.runtime
                        .api()?
                        .close_with_timeout(Some(id), DELETE_TIMEOUT)
                });
                match result {
                    Ok(true) => self.forward_cleanup = Some((instance, batch)),
                    Ok(false) => (),
                    Err(_) => self.log(
                        Level::Warning,
                        "Unable to close retired forwarding connections",
                    ),
                }
            }
            return;
        }
        let Some(mut batch) = self.cleanup.take() else {
            return;
        };
        let result = batch.step(|id| {
            self.runtime
                .api()?
                .close_with_timeout(Some(id), DELETE_TIMEOUT)
        });
        match result {
            Ok(true) => self.cleanup = Some(batch),
            Ok(false) => {}
            Err(err) => self.done(0, Err(err)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::controller::Connection;

    fn pending() -> Batch {
        Batch {
            started: Instant::now(),
            ids: None,
            failures: 0,
        }
    }

    #[test]
    fn only_explicit_switches_match_exact_previous_chain_members() {
        assert_eq!(previous_target(true, "A", Some("B")).as_deref(), Some("A"));
        assert_eq!(previous_target(false, "A", Some("B")), None);
        assert_eq!(previous_target(true, "", Some("B")), None);
        assert_eq!(previous_target(true, "A", Some("A")), None);
        assert_eq!(previous_target(true, "A", None), None);
        let row = |id: &str, chain: &[&str]| Connection {
            id: id.into(),
            chains: chain.iter().map(|s| s.to_string()).collect(),
            ..Default::default()
        };
        let snapshot = Connections {
            items: vec![
                row("1", &["A", "G"]),
                row("2", &["B", "G"]),
                row("3", &["AA", "G"]),
                row("4", &["hop", "A", "other"]),
                row("5", &[]),
                row("6", &["a"]),
            ],
            ..Default::default()
        };
        assert_eq!(matching(snapshot, "A"), ["1", "4"]);
    }

    #[test]
    fn one_delete_per_turn_continues_after_failure_and_expires() {
        let mut batch = pending();
        batch.ids = Some(["fail".into(), "ok".into()].into());
        let mut closed = vec![];
        let mut close = |id: &str| {
            closed.push(id.to_owned());
            ensure!(id != "fail", "mock failure");
            Ok(())
        };
        assert!(batch.step(&mut close).unwrap());
        assert!(batch.step(&mut close).is_err());
        assert_eq!(closed, ["fail", "ok"]);
        batch.started -= BUDGET;
        batch.ids = Some(["late".into()].into());
        assert!(batch.step(|_| panic!("expired delete")).is_err());
    }

    #[test]
    fn stale_snapshot_opt_out_and_rollback_discard_work() -> Result<()> {
        // Inert worker: no control loop, running engine or system changes.
        let dir = tempfile::tempdir()?;
        let (store, mut state) = Store::open(dir.path().into())?;
        state.preferences.close_on_switch = true;
        store.save(&state)?;
        let client = Client {
            tx: mpsc::sync_channel(1).0,
            ticket: Default::default(),
            stopped: Default::default(),
        };
        let (events, _rx) = async_channel::bounded(64);
        let (pool, _jobs) = async_channel::bounded(1);
        let mut worker = Worker::new(store, Arc::new(state), &client, events, pool.clone(), pool);
        let retired = Uuid::new_v4();
        let replacement = Uuid::new_v4();
        worker.forward_cleanup = Some((retired, pending()));
        worker.forward_snapshot(replacement, Ok(vec!["other".into()]));
        assert!(!worker.forward_cleanup.as_ref().unwrap().1.ready());
        worker.revoke_route();
        worker.forward_snapshot(retired, Ok(vec!["retired".into()]));
        assert!(worker.forward_cleanup.as_ref().unwrap().1.ready());
        worker.emit_status(CoreStatus {
            instance: Some(replacement),
            ..Default::default()
        });
        assert!(worker.forward_cleanup.is_none());
        worker.forward_cleanup = Some((replacement, pending()));
        worker.forward_snapshot(retired, Ok(vec!["late".into()]));
        assert!(!worker.forward_cleanup.as_ref().unwrap().1.ready());
        worker.emit_status(CoreStatus {
            instance: Some(replacement),
            control_unavailable: true,
            ..Default::default()
        });
        assert!(worker.forward_cleanup.is_none());
        worker.emit_status(CoreStatus::default());
        worker.cleanup = Some(pending());
        worker.cleanup_snapshot(worker.generation, Ok(["old".into()].into()));
        assert!(worker.cleanup.as_ref().unwrap().ready());
        worker.invalidate();
        assert!(worker.cleanup.is_none());
        worker.cleanup = Some(pending());
        worker.cleanup_snapshot(0, Ok(["stale".into()].into()));
        assert!(!worker.cleanup.as_ref().unwrap().ready());
        worker.cleanup_snapshot(worker.generation, Err(anyhow!("mock read failure")));
        assert!(worker.cleanup.is_none());
        worker.cleanup = Some(pending());
        let mut next = (*worker.state).clone();
        next.preferences.close_on_switch = false;
        worker.publish(next.clone());
        next.preferences.close_on_switch = true;
        worker.publish(next);
        worker.cleanup_snapshot(worker.generation, Ok(["late".into()].into()));
        assert!(worker.cleanup.is_none());

        worker.cleanup = Some(pending());
        let original = worker.state.network.mode;
        let changed = if original == Mode::Global {
            Mode::Rule
        } else {
            Mode::Global
        };
        std::fs::create_dir(dir.path().join("routing.json"))?;
        assert!(worker.mode(changed).is_err());
        assert_eq!(worker.state.network.mode, original);
        assert!(worker.cleanup.is_none());
        Ok(())
    }
}
