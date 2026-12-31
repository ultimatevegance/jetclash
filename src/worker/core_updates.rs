//! Network work produces opaque offers and verified payloads. Only the
//! serialized control worker may authorize a download or replace a process.
use super::*;
use std::sync::{Mutex, MutexGuard};

/// Consent applies only to the process and normal-mode slots the user saw.
#[derive(Clone, Debug)]
pub struct CoreTarget {
    core: CoreStatus,
    selection: Option<update::Status>,
}

impl CoreTarget {
    pub fn new(core: &CoreStatus, selection: Option<&update::Status>) -> Box<Self> {
        Box::new(Self {
            core: core.clone(),
            selection: selection.cloned(),
        })
    }

    pub fn matches(&self, core: &CoreStatus, selection: Option<&update::Status>) -> bool {
        &self.core == core && self.selection.as_ref() == selection
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum InstallPhase {
    #[default]
    Checking,
    Downloading {
        received: u64,
        total: u64,
    },
    Verifying,
    Switching,
    Cancelled,
}

/// The GUI may cancel through the last validation step even if the worker
/// queue is blocked. Only the control thread may cross into Switching.
#[derive(Clone, Default)]
pub struct CoreProgress(Arc<Mutex<InstallPhase>>);

impl CoreProgress {
    fn lock(&self) -> MutexGuard<'_, InstallPhase> {
        self.0.lock().unwrap_or_else(|poison| poison.into_inner())
    }

    pub fn phase(&self) -> InstallPhase {
        *self.lock()
    }

    pub fn cancel(&self) -> bool {
        let mut phase = self.lock();
        if matches!(*phase, InstallPhase::Switching | InstallPhase::Cancelled) {
            return false;
        }
        *phase = InstallPhase::Cancelled;
        true
    }

    fn received(&self, received: u64, total: u64) {
        let mut phase = self.lock();
        if matches!(
            *phase,
            InstallPhase::Checking | InstallPhase::Downloading { .. }
        ) {
            *phase = if received == total {
                InstallPhase::Verifying
            } else {
                InstallPhase::Downloading { received, total }
            };
        }
    }

    fn begin_switch(&self) -> Result<()> {
        let mut phase = self.lock();
        ensure!(*phase == InstallPhase::Verifying, msgid!("Cancelled"));
        *phase = InstallPhase::Switching;
        Ok(())
    }
}

#[derive(Default)]
pub(super) struct Protocol {
    startup_pending: bool,
    manual: Option<ManualRequest>,
    offered: Option<update::Offer>,
    published: Option<update::Status>,
}

// A cancelled job may still be draining in the bounded pool when another
// request starts on the same route. Only its ticket identifies the owner.
struct ManualRequest {
    ticket: u64,
    download: Option<CoreProgress>,
}

impl ManualRequest {
    fn cancelled(&self) -> bool {
        self.download
            .as_ref()
            .is_some_and(|p| p.phase() == InstallPhase::Cancelled)
    }
}

fn ordinary(status: &CoreStatus, require_running: bool) -> Result<()> {
    ensure!(
        !status.control_unavailable,
        msgid!("Cannot confirm core status")
    );
    ensure!(
        !status.tun_unknown,
        msgid!("Turn off TUN before switching cores.")
    );
    ensure!(
        !require_running || status.running,
        msgid!("Start Mihomo first")
    );
    Ok(())
}

impl Worker {
    fn update_proxy(&self) -> Option<String> {
        self.runtime
            .status()
            .usable_port()
            .map(|port| format!("http://127.0.0.1:{port}"))
    }

    fn publish_core_selection(&mut self) -> Result<update::Status> {
        let status = self.runtime.core_update_status();
        self.core_updates.published = status.as_ref().ok().cloned();
        self.emit(Event::CoreUpdateStatus(self.core_updates.published.clone()));
        status
    }

    pub(super) fn init_core_updates(&mut self) {
        update::prune_superseded(&self.store.root);
        if let Err(error) = self.publish_core_selection() {
            self.log(Level::Warning, &scrub(&error.to_string()));
            return;
        }
        let driven = cfg!(all(debug_assertions, feature = "ui-driver"))
            && std::env::var_os("GPUI_KIT_DRIVER").is_some();
        if self.state.preferences.auto_check_update && !driven {
            let proxy = self.update_proxy();
            self.core_updates.startup_pending = self
                .submit(0, Kind::StartupCheck, move || {
                    Ok(Output::CoreChecked(update::check_via(proxy.as_deref())?))
                })
                .is_ok();
        }
    }

    fn core_idle(&mut self) -> Result<()> {
        if let Some(old) = self
            .core_updates
            .manual
            .take_if(|request| request.cancelled())
        {
            self.done(old.ticket, Ok(()));
        }
        ensure!(
            self.core_updates.manual.is_none(),
            msgid!("Core update in progress")
        );
        Ok(())
    }

    pub(super) fn cancel_core_requests(&mut self) {
        self.core_updates.startup_pending = false;
        if let Some(old) = self.core_updates.manual.take() {
            let result = if old.download.as_ref().is_some_and(|p| !p.cancel()) {
                Ok(())
            } else {
                Err(anyhow!(msgid!("Request cancelled")))
            };
            self.done(old.ticket, result);
        }
    }

    pub(super) fn accept_core_result(&mut self, ticket: u64, generation: u64, kind: Kind) -> bool {
        if generation != self.generation {
            return false;
        }
        let Some(request) = self.core_updates.manual.take_if(|request| {
            request.ticket == ticket && request.download.is_some() == (kind == Kind::CoreDownload)
        }) else {
            return false;
        };
        if request.cancelled() {
            self.done(ticket, Ok(()));
            return false;
        }
        true
    }

    fn submit_manual(
        &mut self,
        ticket: u64,
        download: Option<CoreProgress>,
        work: impl FnOnce(&dyn Fn() -> bool) -> Result<Output> + Send + 'static,
    ) -> Result<Dispatch> {
        let kind = if download.is_some() {
            Kind::CoreDownload
        } else {
            Kind::CoreCheck
        };
        let dispatch = self.submit_cancellable(ticket, kind, work)?;
        self.core_updates.manual = Some(ManualRequest { ticket, download });
        Ok(dispatch)
    }

    pub(super) fn check_core(&mut self, ticket: u64) -> Result<Dispatch> {
        self.core_idle()?;
        self.core_updates.startup_pending = false;
        self.core_updates.offered = None;
        self.publish_core_selection()?;
        let proxy = self.update_proxy();
        self.submit_manual(ticket, None, move |_| {
            Ok(Output::CoreChecked(update::check_via(proxy.as_deref())?))
        })
    }

    pub(super) fn core_checked(&mut self, offer: update::Offer, startup: bool) -> Result<()> {
        if startup {
            if std::mem::take(&mut self.core_updates.startup_pending)
                && self.state.preferences.auto_check_update
                && offer.newer_than(&self.runtime.core_update_status()?.current)?
            {
                self.emit(Event::CoreAvailable(offer.tag().into()));
            }
            return Ok(());
        }
        let status = self.confirmed_selection()?;
        if offer.newer_than(&status.current)? {
            self.core_updates.offered = Some(offer.clone());
            self.emit(Event::CoreOffer(offer));
        } else {
            self.emit(Event::CoreCurrent(offer.tag().into()));
        }
        Ok(())
    }

    // Compare with the selection the UI actually saw, including the rollback
    // target. A stale confirmation must not affect a different installation.
    fn confirmed_selection(&self) -> Result<update::Status> {
        let status = self.runtime.core_update_status()?;
        ensure!(
            self.core_updates.published.as_ref() == Some(&status),
            msgid!("Core selection changed; check again")
        );
        Ok(status)
    }

    fn require_target(&mut self, expected: &CoreTarget) -> Result<()> {
        let selected = self.runtime.core_update_status().ok();
        if !expected.matches(&self.runtime.status(), selected.as_ref())
            || self.core_updates.published != selected
        {
            self.core_updates.published = selected.clone();
            self.emit(Event::CoreUpdateStatus(selected));
            bail!(msgid!("Core selection changed; check again"));
        }
        Ok(())
    }

    pub(super) fn install_core(
        &mut self,
        ticket: u64,
        offer: update::Offer,
        expected: Box<CoreTarget>,
        progress: CoreProgress,
    ) -> Result<Dispatch> {
        self.core_idle()?;
        self.require_target(&expected)?;
        ordinary(&self.runtime.status(), true)?;
        ensure!(
            self.core_updates.offered.as_ref() == Some(&offer)
                && offer.newer_than(&self.confirmed_selection()?.current)?,
            msgid!("Check for stable updates again")
        );
        let events = self.events.clone();
        let proxy = self.update_proxy();
        let dispatch = self.submit_manual(ticket, Some(progress.clone()), move |cancelled| {
            let payload = jetclash_updates::download_with_progress_via(
                &offer,
                proxy.as_deref(),
                &|| cancelled() || progress.phase() == InstallPhase::Cancelled,
                &mut |received, total| {
                    progress.received(received, total);
                    if !cancelled() && progress.phase() != InstallPhase::Cancelled {
                        let _ = events.try_send(Event::CoreProgress(ticket));
                    }
                },
            );
            if progress.phase() == InstallPhase::Cancelled {
                return Ok(Output::Nothing);
            }
            Ok(Output::CoreDownloaded(payload?, expected, progress))
        })?;
        self.core_updates.offered = None;
        Ok(dispatch)
    }

    pub(super) fn apply_download(
        &mut self,
        ticket: u64,
        prepared: update::Prepared,
        expected: &CoreTarget,
        progress: &CoreProgress,
    ) -> Result<()> {
        if progress.phase() == InstallPhase::Cancelled {
            return Ok(());
        }
        self.require_target(expected)?;
        ordinary(&self.runtime.status(), true)?;
        self.confirmed_selection()?;
        let events = self.events.clone();
        let stopped = self.stopped.clone();
        let result = self
            .runtime
            .apply_core_update_when(&self.state, prepared, || {
                ensure!(!stopped.load(Ordering::Acquire), msgid!("Cancelled"));
                progress.begin_switch()?;
                let _ = events.try_send(Event::CoreProgress(ticket));
                Ok(())
            });
        match progress.phase() {
            InstallPhase::Cancelled => Ok(()),
            InstallPhase::Switching => self.core_changed(result),
            _ => result,
        }
    }

    pub(super) fn rollback_core(&mut self, expected: &CoreTarget) -> Result<()> {
        self.core_idle()?;
        self.require_target(expected)?;
        ordinary(&self.runtime.status(), false)?;
        ensure!(
            self.confirmed_selection()?.previous.is_some(),
            msgid!("No previous stable core")
        );
        self.core_updates.startup_pending = false;
        self.core_updates.offered = None;
        self.retry = None;
        let result = self.runtime.rollback_core_update(&self.state);
        self.core_changed(result)
    }

    pub(super) fn reset_core(&mut self, expected: &CoreTarget) -> Result<()> {
        self.core_idle()?;
        self.require_target(expected)?;
        ensure!(
            !self.runtime.status().running,
            msgid!("Stop the current core first")
        );
        self.core_updates.startup_pending = false;
        self.core_updates.offered = None;
        self.retry = None;
        self.runtime
            .reset_core_update(&self.state, expected.selection.as_ref())?;
        let status = self.publish_core_selection()?;
        self.emit(Event::CoreSelected(status.current));
        Ok(())
    }

    fn core_changed(&mut self, result: Result<()>) -> Result<()> {
        // Only live ordinary core switches restart the running engine; TUN
        // sessions keep running uninterrupted on the verified bundled core.
        if !self.runtime.status().tun {
            self.cancel_transfers();
            self.reloaded();
        }
        let selection = self.publish_core_selection();
        result?;
        let status = selection?;
        self.emit(Event::CoreSelected(status.current));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data::Source;
    use std::fs;

    // No control loop, credentials, network threads or running engine. Jobs
    // stay in an inert queue; feed their terminal results to finish directly.
    struct Fixture {
        worker: Worker,
        events: async_channel::Receiver<Event>,
        jobs: async_channel::Receiver<Job>,
        _dir: tempfile::TempDir,
    }

    impl Fixture {
        fn new() -> Result<Self> {
            let dir = tempfile::tempdir()?;
            let (store, mut state) = Store::open(dir.path().into())?;
            state.preferences.start_core = false;
            state.profiles[0].source = Some(Source {
                url: "https://example.invalid/feed".into(),
                timeout_secs: 10,
                ..Default::default()
            });
            let client = Client {
                tx: mpsc::sync_channel(1).0,
                ticket: Default::default(),
                stopped: Default::default(),
            };
            let (tx, events) = async_channel::bounded(64);
            let (pool, jobs) = async_channel::bounded(16);
            let worker = Worker::new(store, Arc::new(state), &client, tx, pool.clone(), pool);
            Ok(Self {
                worker,
                events,
                jobs,
                _dir: dir,
            })
        }

        fn finish(&mut self, ticket: u64, cancelled: bool, result: Result<Output>) -> Vec<Event> {
            let id = self.worker.state.active;
            self.worker
                .finish(ticket, 0, Kind::Update(id, false), cancelled, result);
            std::iter::from_fn(|| self.events.try_recv().ok()).collect()
        }
    }

    #[test]
    fn cancelling_a_download_prevents_a_late_switch() {
        for bytes in [0, 6, 12] {
            let ui = CoreProgress::default();
            let io = ui.clone();
            if bytes > 0 {
                io.received(bytes, 12);
            }
            assert!(ui.cancel());
            io.received(12, 12);
            assert!(io.begin_switch().is_err());
            assert_eq!(ui.phase(), InstallPhase::Cancelled);
        }
        let progress = CoreProgress::default();
        assert!(progress.begin_switch().is_err());
        progress.received(1, 3);
        assert_eq!(
            progress.phase(),
            InstallPhase::Downloading {
                received: 1,
                total: 3
            }
        );
        progress.received(3, 3);
        assert_eq!(progress.phase(), InstallPhase::Verifying);
        progress.begin_switch().unwrap();
        assert!(!progress.cancel());
        assert!(progress.begin_switch().is_err());
        assert_eq!(progress.phase(), InstallPhase::Switching);
    }

    #[test]
    fn rollback_requires_the_displayed_process_and_slot_pair() -> Result<()> {
        let mut f = Fixture::new()?;
        let stopped = f.worker.runtime.status();
        let selection = f.worker.publish_core_selection()?;
        let running = CoreStatus {
            running: true,
            pid: Some(42),
            version: selection.current.clone(),
            ..stopped.clone()
        };
        let offline = CoreTarget::new(&stopped, Some(&selection));
        assert!(!offline.matches(&running, Some(&selection)));
        let online = CoreTarget::new(&running, Some(&selection));
        assert!(!online.matches(
            &CoreStatus {
                pid: Some(43),
                ..running.clone()
            },
            Some(&selection)
        ));
        assert!(f.worker.rollback_core(&online).is_err());
        let different = update::Status {
            previous: Some("v1.0.1".into()),
            ..selection.clone()
        };
        assert!(!offline.matches(&stopped, Some(&different)));
        assert!(!offline.matches(&stopped, None));
        assert!(f.worker.require_target(&offline).is_ok());
        assert!(f.jobs.is_empty());
        Ok(())
    }

    #[test]
    fn delay_cancellation_only_publishes_once_for_a_live_measurement() -> Result<()> {
        let mut f = Fixture::new()?;
        f.worker.cancel_delays();
        assert!(f.events.is_empty());
        f.worker.active.insert((Kind::Delays, 0));
        f.worker.cancel_delays();
        f.worker.cancel_delays();
        assert!(matches!(f.events.try_recv(), Ok(Event::Testing(false))));
        assert!(f.events.is_empty());
        Ok(())
    }

    #[test]
    fn unreadable_selection_is_published_as_unavailable_and_never_auto_reset() -> Result<()> {
        let mut f = Fixture::new()?;
        let dir = f.worker.store.root.join("core-updates");
        crate::data::private_dir(&dir)?;
        let file = dir.join("selection.json");
        crate::data::atomic_write(&file, b"truncated")?;
        f.worker.init_core_updates();
        assert!(matches!(
            f.events.try_recv(),
            Ok(Event::CoreUpdateStatus(None))
        ));
        assert!(f.worker.check_core(2).is_err());
        assert!(f.jobs.is_empty());
        assert_eq!(fs::read(&file)?, b"truncated");
        let reset = CoreTarget::new(&f.worker.runtime.status(), None);
        fs::remove_file(&file)?;
        assert!(f.worker.reset_core(&reset).is_err());
        assert!(!file.exists());
        Ok(())
    }

    #[test]
    #[ignore = "requires bundled stable Mihomo for offline validation"]
    fn recover_corrupt_metadata_without_starting_any_listener() -> Result<()> {
        let mut f = Fixture::new()?;
        let dir = f.worker.store.root.join("core-updates");
        crate::data::private_dir(&dir)?;
        let path = dir.join("selection.json");
        crate::data::atomic_write(&path, b"truncated")?;
        f.worker.init_core_updates();
        let reset = CoreTarget::new(&f.worker.runtime.status(), None);
        f.worker.reset_core(&reset)?;
        assert!(!f.worker.runtime.status().running);
        assert_eq!(
            f.worker.runtime.core_update_status()?.current,
            update::BUNDLED
        );
        assert!(
            f.worker.reset_core(&reset).is_err(),
            "stale recovery confirmation"
        );
        assert!(!dir.join("launch.json").exists());
        assert!(f.jobs.is_empty());
        Ok(())
    }

    #[test]
    fn cancelled_download_releases_slot_before_io_finishes() -> Result<()> {
        let mut f = Fixture::new()?;
        let old = CoreProgress::default();
        f.worker
            .submit_manual(1, Some(old.clone()), |_| unreachable!())?;
        assert!(f.worker.check_core(2).is_err());
        old.received(4, 8);
        assert!(old.cancel());
        f.worker.check_core(3)?;
        assert_eq!(f.jobs.len(), 2);
        assert!(matches!(f.events.try_recv()?, Event::Done(1, Ok(()))));
        assert!(matches!(f.events.try_recv()?, Event::CoreUpdateStatus(_)));
        f.worker
            .finish(3, 0, Kind::CoreCheck, false, Ok(Output::Nothing));
        assert!(matches!(f.events.try_recv()?, Event::Done(3, Ok(()))));

        let new = CoreProgress::default();
        f.worker
            .submit_manual(4, Some(new.clone()), |_| unreachable!())?;
        f.worker
            .finish(1, 0, Kind::CoreDownload, false, Err(anyhow!("late")));
        f.worker
            .finish(1, 0, Kind::CoreDownload, false, Ok(Output::Nothing));
        assert!(f.events.is_empty());
        assert!(f.worker.check_core(5).is_err());
        assert!(new.cancel());
        f.worker
            .finish(4, 0, Kind::CoreDownload, true, Err(anyhow!("late")));
        assert!(matches!(f.events.try_recv()?, Event::Done(4, Ok(()))));
        assert!(f.events.is_empty());
        f.worker.core_idle()
    }

    #[test]
    fn repeated_cancellation_keeps_queue_bounded_and_rejection_leaves_no_owner() -> Result<()> {
        let mut f = Fixture::new()?;
        for ticket in 1..=16 {
            f.worker.core_idle()?;
            let progress = CoreProgress::default();
            f.worker
                .submit_manual(ticket, Some(progress.clone()), |_| unreachable!())?;
            assert!(progress.cancel());
        }
        assert!(f.worker.check_core(17).is_err());
        assert_eq!(f.jobs.len(), 16);
        drop(f.jobs.try_recv()?);
        f.worker.check_core(18)?;
        assert_eq!(f.jobs.len(), 16);
        Ok(())
    }

    #[test]
    fn route_change_stops_verification_and_completes_download_once() -> Result<()> {
        for user_cancelled in [false, true] {
            let mut f = Fixture::new()?;
            let progress = CoreProgress::default();
            f.worker
                .submit_manual(7, Some(progress.clone()), |_| unreachable!())?;
            progress.received(8, 8);
            if user_cancelled {
                assert!(progress.cancel());
            }
            f.worker.reloaded();
            assert!(progress.begin_switch().is_err());
            assert!(
                matches!(f.events.try_recv()?, Event::Done(7, result) if result.is_ok() == user_cancelled)
            );
            f.worker.check_core(8)?;
            assert!(matches!(f.events.try_recv()?, Event::CoreUpdateStatus(_)));
            f.worker
                .finish(7, 0, Kind::CoreDownload, true, Err(anyhow!("late")));
            assert!(f.events.is_empty());
            assert!(f.worker.check_core(9).is_err());
        }
        Ok(())
    }

    #[test]
    fn route_change_releases_check_and_discards_late_results() -> Result<()> {
        let mut f = Fixture::new()?;
        f.worker.check_core(10)?;
        f.worker.reloaded();
        f.worker.check_core(11)?;
        assert!(matches!(f.events.try_recv()?, Event::CoreUpdateStatus(_)));
        assert!(matches!(f.events.try_recv()?, Event::Done(10, Err(_))));
        assert!(matches!(f.events.try_recv()?, Event::CoreUpdateStatus(_)));
        f.worker
            .finish(10, 0, Kind::CoreCheck, true, Err(anyhow!("late")));
        f.worker
            .finish(10, 0, Kind::CoreCheck, false, Ok(Output::Nothing));
        assert!(f.events.is_empty());
        assert!(f.worker.check_core(12).is_err());
        f.worker
            .finish(11, 1, Kind::CoreCheck, false, Err(anyhow!("offline")));
        assert!(matches!(f.events.try_recv()?, Event::Done(11, Err(_))));
        assert!(f.events.is_empty());
        Ok(())
    }

    #[test]
    fn startup_and_manual_checks_have_distinct_outcomes() -> Result<()> {
        let mut f = Fixture::new()?;
        f.worker.init_core_updates();
        assert!(
            matches!(f.events.try_recv()?, Event::CoreUpdateStatus(Some(status)) if status.current==update::BUNDLED)
        );
        assert!(f.jobs.is_empty());
        let target = CoreTarget::new(
            &f.worker.runtime.status(),
            f.worker.core_updates.published.as_ref(),
        );
        assert!(f.worker.handle(1, Command::RollbackCore(target)).is_err());
        f.worker
            .finish(0, 0, Kind::StartupCheck, false, Err(anyhow!("offline")));
        assert!(f.events.is_empty());
        f.worker.handle(2, Command::Probe(Probe::CoreRelease))?;
        assert_eq!(f.jobs.len(), 1);
        assert!(f.worker.check_core(3).is_err());
        f.worker
            .finish(2, 0, Kind::CoreCheck, false, Err(anyhow!("offline")));
        assert!(matches!(f.events.try_recv()?, Event::CoreUpdateStatus(_)));
        assert!(matches!(f.events.try_recv()?, Event::Done(2, Err(_))));
        assert!(f.events.is_empty());
        Ok(())
    }

    #[test]
    fn unknown_tun_blocks_switches_while_active_tun_and_stopped_rollback_work() {
        let active_tun = CoreStatus {
            running: true,
            tun: true,
            ..Default::default()
        };
        assert!(ordinary(&active_tun, true).is_ok());
        assert!(ordinary(&active_tun, false).is_ok());

        for core in [
            CoreStatus {
                running: true,
                tun_unknown: true,
                ..Default::default()
            },
            CoreStatus {
                running: true,
                control_unavailable: true,
                ..Default::default()
            },
        ] {
            assert!(ordinary(&core, true).is_err());
            assert!(ordinary(&core, false).is_err());
        }
        assert!(ordinary(&CoreStatus::default(), true).is_err());
        assert!(ordinary(&CoreStatus::default(), false).is_ok());
    }

    #[test]
    fn failed_single_batch_and_scheduled_refreshes_report_once() -> Result<()> {
        for (ticket, batch) in [(1, false), (2, true), (0, false)] {
            let mut f = Fixture::new()?;
            let id = f.worker.state.active;
            let before = now();
            if ticket == 0 {
                let p = &mut Arc::make_mut(&mut f.worker.state).profiles[0];
                p.updated = 0;
                p.source.as_mut().unwrap().interval = 60;
                f.worker.schedule();
            } else {
                f.worker
                    .handle(ticket, Command::Update((!batch).then_some(id)))?;
            }
            assert_eq!(f.jobs.len(), 1);
            let events = f.finish(
                if batch { 0 } else { ticket },
                false,
                Err(anyhow!("download failed")),
            );
            assert!(matches!(&events[..],[
                Event::Updating(a,true),Event::Updating(b,false),Event::RefreshFailed(c,failure),..
            ] if *a==id && *b==id && *c==id && (before..=now()).contains(&failure.at)));
            assert_eq!(events.len(), if batch { 5 } else { 4 });
            if batch {
                assert!(matches!(
                    events[3],
                    Event::RefreshSummary {
                        ticket: 2,
                        succeeded: 0,
                        failed: 1
                    }
                ));
            }
            if ticket == 0 {
                assert!(matches!(events.last(), Some(Event::Error(_))));
            } else {
                assert!(matches!(events.last(),Some(Event::Done(t,Err(_))) if *t==ticket));
            }
        }
        Ok(())
    }

    #[test]
    fn validation_and_storage_failures_are_terminal_but_success_publishes_state() -> Result<()> {
        for (invalid, fail_save) in [(true, false), (false, true), (false, false)] {
            let mut f = Fixture::new()?;
            let profile = f.worker.state.active().clone();
            f.worker.handle(5, Command::Update(Some(profile.id)))?;
            if fail_save {
                let file = f.worker.store.root.join("state.json");
                fs::remove_file(&file)?;
                fs::create_dir(file)?;
            }
            let data = Downloaded {
                yaml: if invalid {
                    String::new()
                } else {
                    profile.yaml.to_string()
                },
                name: None,
                usage: None,
                web_page: None,
                interval_minutes: None,
            };
            let events = f.finish(5, false, Ok(Output::Updated(Box::new(profile), data)));
            if invalid || fail_save {
                assert!(matches!(
                    &events[..],
                    [_, _, Event::RefreshFailed(..), Event::Done(5, Err(_))]
                ));
            } else {
                assert!(matches!(
                    &events[..],
                    [_, _, Event::State(_), Event::Done(5, Ok(()))]
                ));
            }
        }
        Ok(())
    }

    #[test]
    fn cancellation_and_superseded_sources_do_not_report_failed_downloads() -> Result<()> {
        for case in ["cancel", "replace", "restore", "delete"] {
            let mut f = Fixture::new()?;
            let id = f.worker.state.active;
            f.worker.handle(7, Command::Update(Some(id)))?;
            let mut next = (*f.worker.state).clone();
            match case {
                "replace" => next.profiles[0]
                    .source
                    .as_mut()
                    .unwrap()
                    .url
                    .push_str("/new"),
                "restore" => next = State::decode(&next.encode()?)?,
                "delete" => next = State::default(),
                _ => {}
            }
            f.worker.publish(next);
            f.worker.finish(
                7,
                0,
                Kind::Update(id, false),
                case == "cancel",
                Err(anyhow!("late failure")),
            );
            let events: Vec<_> = std::iter::from_fn(|| f.events.try_recv().ok()).collect();
            assert!(
                matches!(
                    &events[..],
                    [
                        Event::Updating(_, true),
                        Event::State(_),
                        Event::Updating(_, false),
                        Event::Done(7, Err(_))
                    ]
                ),
                "{case}"
            );
        }
        Ok(())
    }

    #[test]
    fn update_proxy_is_none_without_a_running_usable_port() -> Result<()> {
        let f = Fixture::new()?;
        assert_eq!(f.worker.update_proxy(), None);
        Ok(())
    }
}
