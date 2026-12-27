use super::*;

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
    let owner = Arc::new(());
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
    let owner = Arc::new(());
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
    let owner = Arc::new(());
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
