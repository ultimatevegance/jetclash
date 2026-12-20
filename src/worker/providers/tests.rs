//! Run the real worker queue and parser with inert jobs and synthetic files.
//! The fixture deliberately has no live service. A delivered snapshot must
//! therefore fail the final instance check, even after a successful read.
use super::*;
use crate::runtime::ProviderTransfers;
use std::fs;

struct Queue {
    worker: Worker,
    events: async_channel::Receiver<Event>,
    jobs: async_channel::Receiver<Job>,
    messages: mpsc::Receiver<Message>,
    _dir: tempfile::TempDir,
}

impl Queue {
    fn new() -> Result<Self> {
        let dir = tempfile::tempdir()?;
        let (store, mut state) = Store::open(dir.path().canonicalize()?)?;
        state.preferences.start_core = false;
        let (tx, messages) = mpsc::sync_channel(40);
        let client = Client {
            tx,
            ticket: Default::default(),
            stopped: Default::default(),
        };
        let (send, events) = async_channel::unbounded();
        let (pool, jobs) = async_channel::bounded(1);
        let worker = Worker::new(store, Arc::new(state), &client, send, pool.clone(), pool);
        Ok(Self {
            worker,
            events,
            jobs,
            messages,
            _dir: dir,
        })
    }

    fn queue(&mut self, ticket: u64, names: &[&str]) -> Result<()> {
        let names: Vec<String> = names.iter().map(|&s| s.into()).collect();
        let dir = &self.worker.store.root;
        for name in &names {
            fs::write(
                dir.join(format!("{name}.yaml")),
                b"proxies: [{type: direct, name: Test}]",
            )?;
        }
        let batch = ProviderTransfers::file_fixture(dir, &names)?;
        let dispatch = self.worker.queue_providers(
            ticket,
            names,
            false,
            Updater::Snapshots(Box::new(batch)),
        )?;
        assert!(matches!(dispatch, Dispatch::Deferred));
        Ok(())
    }

    fn finish(&mut self) -> Result<()> {
        let Message::Finish {
            ticket,
            generation,
            kind,
            cancelled,
            result,
        } = self.messages.try_recv()?
        else {
            bail!("expected provider completion")
        };
        self.worker.finish(
            ticket,
            generation,
            kind,
            cancelled.load(Ordering::Acquire),
            result,
        );
        Ok(())
    }

    fn progress(&self) -> Vec<Event> {
        std::iter::from_fn(|| self.events.try_recv().ok())
            .filter(|e| {
                matches!(
                    e,
                    Event::ProviderProgress { .. } | Event::Done(..) | Event::Error(_)
                )
            })
            .collect()
    }
}

#[test]
fn a_full_queue_does_not_consume_a_ticket_or_publish_progress() -> Result<()> {
    let mut q = Queue::new()?;
    q.worker.pool.try_send(Box::new(|| {})).unwrap();
    let epoch = q.worker.impact_epoch.clone();
    for ticket in [0, 12] {
        assert!(q.queue(ticket, &["File"]).is_err());
        assert_eq!(q.worker.pending_mutations, 0);
        assert!(q.worker.provider_tickets.is_empty() && q.progress().is_empty());
        assert!(!epoch.load(Ordering::Acquire));
    }
    q.jobs.try_recv()?();
    q.queue(12, &["File"])?;
    assert_eq!(q.worker.provider_tickets.get(&false), Some(&12));
    assert_eq!(q.worker.pending_mutations, 1);
    assert!(epoch.load(Ordering::Acquire));
    assert!(
        q.worker
            .update_providers(13, vec!["File".into()], false)
            .is_err()
    );
    assert!(matches!(
        q.progress().as_slice(),
        [Event::ProviderProgress {
            ticket: 12,
            done: 0,
            total: 1,
            ..
        }]
    ));
    q.worker.revoke_route();
    q.jobs.try_recv()?();
    q.finish()?;
    assert_eq!(q.worker.pending_mutations, 0);
    assert!(matches!(q.progress().as_slice(), [Event::Done(12, Err(_))]));
    Ok(())
}

#[test]
fn scheduled_and_manual_results_cannot_clear_a_newer_batch() -> Result<()> {
    for ticket in [0, 14] {
        for completed in [false, true] {
            let mut q = Queue::new()?;
            q.queue(ticket, &["Old"])?;
            let job = q.jobs.try_recv()?;
            let old = q.worker.route.clone();
            if completed {
                job();
                q.worker.revoke_route();
            } else {
                q.worker.revoke_route();
                job();
            }
            assert!(old.load(Ordering::Acquire));
            let events = q.progress();
            if ticket == 0 {
                assert!(events.is_empty());
            } else {
                assert!(matches!(
                    events.as_slice(),
                    [
                        Event::ProviderProgress {
                            ticket: 14,
                            done: 0,
                            ..
                        },
                        Event::Done(14, Err(_))
                    ]
                ));
            }
            assert!(q.worker.provider_tickets.is_empty());
            // Scheduled jobs all use ticket zero, so only the route generation
            // can distinguish this completion from the new one.
            q.queue(ticket, &["New"])?;
            let generation = q.worker.generation;
            assert_eq!(q.worker.pending_mutations, 2);
            q.progress();
            q.finish()?;
            assert_eq!(q.worker.generation, generation);
            assert_eq!(q.worker.provider_tickets.get(&false), Some(&ticket));
            assert!(q.progress().is_empty());
            assert_eq!(q.worker.pending_mutations, 1);
            q.jobs.try_recv()?();
            q.finish()?;
            assert_eq!(q.worker.pending_mutations, 0);
            assert!(q.worker.provider_tickets.is_empty());
            let result = q.progress();
            if ticket == 0 {
                assert!(result.is_empty());
            } else {
                assert!(
                    matches!(result.as_slice(),[Event::ProviderProgress{ticket:14,done:1,total:1,failed,..},
                    Event::Done(14,Err(_))] if failed==&["New"])
                );
            }
        }
    }
    Ok(())
}

#[test]
fn a_rejected_batch_reports_download_and_commit_failures_once() -> Result<()> {
    let mut q = Queue::new()?;
    q.queue(41, &["File", "Bad", "Last"])?;
    fs::write(
        q.worker.store.root.join("Bad.yaml"),
        b"proxies: [{type: ssh, name: node, private-key: private-value}]",
    )?;
    q.jobs.try_recv()?();
    for index in 1..3 {
        let Message::ProviderProgress(
            generation,
            Event::ProviderProgress {
                ticket: 41,
                rules: false,
                done,
                total: 3,
                failed,
            },
        ) = q.messages.try_recv()?
        else {
            bail!("missing progress")
        };
        assert_eq!((generation, done), (q.worker.generation, index));
        if index == 1 {
            assert!(failed.is_empty());
        } else {
            assert_eq!(failed, ["Bad"]);
        }
    }
    q.finish()?;
    assert!(matches!(q.progress().as_slice(),[
        Event::ProviderProgress{ticket:41,done:0,total:3,..},
        Event::ProviderProgress{ticket:41,done:3,total:3,failed,..},
        Event::Done(41,Err(error))
    ] if failed==&["Bad","File","Last"] && !error.contains("private-value")));
    assert!(
        q.worker
            .pending_logs
            .iter()
            .all(|row| !row.message.contains("private-value"))
    );
    assert_eq!(q.worker.pending_mutations, 0);
    assert!(q.worker.provider_tickets.is_empty());
    Ok(())
}
