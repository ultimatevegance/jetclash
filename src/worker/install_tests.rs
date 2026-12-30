use super::*;

#[test]
fn install_carries_only_confirmed_live_states_and_rejects_corrupt_frames() -> Result<()> {
    let (worker, _jobs, _dir) = fixture()?;
    for (running, system, tun) in [
        (false, false, false),
        (true, false, false),
        (true, true, false),
        (true, false, true),
        (true, true, true),
    ] {
        let core = CoreStatus {
            running,
            system,
            tun,
            mixed: if running { 7890 } else { 0 },
            ..Default::default()
        };
        let original = UpdateSession::capture(&core, &worker.store)?;
        let mut bytes = original.encode();
        let decoded = UpdateSession::decode(bytes)?;
        assert_eq!(decoded.running(), running);
        assert_eq!(decoded.system(), system);
        assert_eq!(decoded.tun(), tun);
        for bad in [2, 4, 6, 8, 255] {
            bytes[0] = bad;
            assert!(UpdateSession::decode(bytes).is_err());
        }
        for changed in [
            CoreStatus {
                running: false,
                tun: true,
                ..core.clone()
            },
            CoreStatus {
                tun_unknown: true,
                ..core.clone()
            },
            CoreStatus {
                control_unavailable: true,
                ..core.clone()
            },
            CoreStatus {
                recovery: true,
                ..core.clone()
            },
        ] {
            assert!(UpdateSession::capture(&changed, &worker.store).is_err());
        }
    }
    Ok(())
}

#[test]
fn a_changed_base_or_routing_overlay_cannot_resume_the_previous_session() -> Result<()> {
    for overlay in [false, true] {
        let (mut worker, _jobs, _dir) = fixture()?;
        let core = CoreStatus {
            running: true,
            mixed: 7890,
            tun: true,
            system: true,
            ..Default::default()
        };
        let session = UpdateSession::capture(&core, &worker.store)?;
        let mut changed = (*worker.state).clone();
        changed.network.mode = Mode::Direct;
        if overlay {
            worker.store.save_routing(&changed)?;
        } else {
            worker.store.save(&changed)?;
        }
        assert!(
            worker
                .resume_with_service(session, || panic!("stale session"))
                .is_err()
        );
        assert_eq!(worker.runtime.status(), CoreStatus::default());
    }
    Ok(())
}

#[test]
#[ignore = "requires verified local Mihomo and GeoData"]
fn update_waiting_for_repair_runs_an_ordinary_core_without_touching_the_service() -> Result<()> {
    use crate::fixture_ports::FixturePorts;
    use jetclash_tun::Status;
    crate::watchdog::libtest_entry()?;
    for authorized in [true, false] {
        let (mut worker, _jobs, _dir) = fixture()?;
        let mut ports = FixturePorts::default();
        let port = ports.pair(std::net::Ipv4Addr::LOCALHOST)?.2;
        Arc::make_mut(&mut worker.state).network.mixed_port = port;
        worker.store.save(&worker.state)?;
        let (send, events) = async_channel::unbounded();
        worker.events = send;
        let before = CoreStatus {
            running: true,
            mixed: port,
            tun: true,
            ..Default::default()
        };
        let session = UpdateSession::capture(&before, &worker.store)?;
        let request = if authorized {
            session
        } else {
            UpdateSession::decode(session.encode())?
        };
        worker.resume_with_service(request, || {
            assert!(
                authorized,
                "a frame alone must not authorize a service request"
            );
            Status::NeedsRepair
        })?;
        let now = worker.runtime.status();
        assert_eq!(now.usable_port(), Some(port));
        assert!(!now.tun && !now.tun_unknown && !now.system);
        let mut reports = Vec::new();
        while let Ok(event) = events.try_recv() {
            if let Event::UpdateTun(status) = event {
                reports.push(status);
            }
        }
        assert_eq!(
            reports,
            [if authorized {
                Status::NeedsRepair
            } else {
                Status::Failed
            }]
        );
        worker.stop_core()?;
    }
    Ok(())
}

#[test]
fn aborted_install_only_its_owner_can_resume_once() -> Result<()> {
    let (mut worker, _jobs, _dir) = fixture()?;
    let owner = Arc::new(UpdateLease::new());
    worker.handle(1, Command::StopForUpdate(Arc::downgrade(&owner)))?;
    assert!(!owner.get().unwrap().running());
    assert!(
        worker
            .handle(2, Command::ResumeAfterUpdate(Arc::default()))
            .is_err()
    );
    assert!(worker.handle(3, Command::Stop).is_err());
    worker.handle(4, Command::ResumeAfterUpdate(owner.clone()))?;
    assert!(worker.handle(5, Command::ResumeAfterUpdate(owner)).is_err());
    worker.handle(6, Command::Stop)?;
    Ok(())
}

// No control thread or executors. Drive completions explicitly so a cancelled
// request can remain in the queue while another ticket finishes.
fn fixture() -> Result<(Worker, async_channel::Receiver<Job>, tempfile::TempDir)> {
    let dir = tempfile::tempdir()?;
    let (store, mut state) = Store::open(dir.path().into())?;
    state.preferences.start_core = false;
    state.preferences.auto_backup_hours = 0;
    let client = Client {
        tx: mpsc::sync_channel(1).0,
        ticket: Default::default(),
        stopped: Default::default(),
    };
    let (pool, jobs) = async_channel::bounded(32);
    let worker = Worker::new(
        store,
        Arc::new(state),
        &client,
        async_channel::unbounded().0,
        pool.clone(),
        pool,
    );
    Ok((worker, jobs, dir))
}

#[test]
fn install_waits_for_every_job_even_after_cancellation_or_duplicate_finish() -> Result<()> {
    let (mut worker, _jobs, _dir) = fixture()?;
    let owner = Arc::new(UpdateLease::new());
    let stop = Command::StopForUpdate(Arc::downgrade(&owner));
    for kind in [
        Kind::Update(worker.state.active, false),
        Kind::ScheduledBackup,
        Kind::Backup,
        Kind::CoreDownload,
        Kind::CoreCheck,
        Kind::StartupCheck,
        Kind::Import,
        Kind::ProxyImport,
        Kind::RetryImport,
        Kind::FetchRules,
        Kind::Read,
        Kind::Probe,
        Kind::Delays,
        Kind::TunService,
        Kind::Maintenance,
        Kind::UpdateProviders(false),
        Kind::Impact,
    ] {
        worker.submit(0, kind, || unreachable!())?;
        assert!(worker.handle(2, stop.clone()).is_err(), "{kind:?}");
        assert_eq!(worker.generation, 0);
        assert!(!worker.route.load(Ordering::Acquire));
        assert!(!worker.transfers.load(Ordering::Acquire));
        worker.finish(0, 0, kind, true, Ok(Output::Nothing));
        worker.ensure_update_idle()?;
    }
    for ticket in [3, 4] {
        worker.submit(ticket, Kind::Read, || unreachable!())?;
    }
    worker.revoke_route();
    for _ in 0..2 {
        worker.finish(3, 0, Kind::Read, true, Ok(Output::Nothing));
    }
    assert!(worker.handle(5, stop.clone()).is_err());
    worker.finish(4, 0, Kind::Read, true, Ok(Output::Nothing));
    worker.handle(6, stop)?;
    Ok(())
}

#[test]
fn install_lease_blocks_commands_and_scheduling_until_window_releases_it() -> Result<()> {
    let (mut worker, jobs, _dir) = fixture()?;
    worker.submit(0, Kind::Poll, || unreachable!())?;
    let owner = Arc::new(UpdateLease::new());
    worker.handle(1, Command::StopForUpdate(Arc::downgrade(&owner)))?;
    assert!(worker.handle(2, Command::Stop).is_err());
    assert!(worker.handle(3, Command::TunService(None)).is_err());
    assert_eq!(worker.generation, 1);
    Arc::make_mut(&mut worker.state)
        .preferences
        .auto_backup_hours = 1;
    worker.last_schedule = Instant::now() - Duration::from_secs(10);
    worker.tick_unless_installing();
    assert_eq!(jobs.len(), 1);
    drop(owner);
    worker.tick_unless_installing();
    assert_eq!(jobs.len(), 2);
    assert!(worker.backup_activity == BackupActivity::Other);
    Ok(())
}

#[test]
fn abandoned_confirmation_and_pending_retry_leave_worker_untouched() -> Result<()> {
    let (mut worker, _jobs, _dir) = fixture()?;
    assert!(
        worker
            .handle(1, Command::StopForUpdate(Weak::new()))
            .is_err()
    );
    let retry = Instant::now();
    worker.retry = Some(retry);
    let owner = Arc::new(UpdateLease::new());
    let stop = Command::StopForUpdate(Arc::downgrade(&owner));
    assert!(worker.handle(2, stop.clone()).is_err());
    assert_eq!(worker.retry, Some(retry));
    worker.retry = None;
    Arc::make_mut(&mut worker.state).network.tun = true;
    assert!(worker.handle(3, stop).is_err());
    assert_eq!(worker.generation, 0);
    worker.handle(4, Command::Stop)?;
    Ok(())
}
