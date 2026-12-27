use super::*;

struct DelayJob {
    name: String,
    url: Arc<str>,
    groups: Vec<Arc<str>>,
}

fn delay_jobs(
    state: &State,
    groups: &[Group],
    manual: Option<(DelayTarget, Vec<String>)>,
) -> Result<Vec<DelayJob>> {
    let mut jobs = Vec::new();
    if let Some((target, names)) = manual {
        let group = target.resolve(state, groups)?;
        crate::data::validate_test_url(&target.url)?;
        let mut requested: HashSet<_> = names.into_iter().collect();
        for node in &group.nodes {
            if !node.kind.is_empty() && !node.name.is_empty() && requested.remove(&node.name) {
                jobs.push(DelayJob {
                    name: node.name.clone(),
                    url: target.url.clone(),
                    groups: vec![target.group.clone()],
                });
            }
        }
        ensure!(requested.is_empty(), msgid!("Node unavailable"));
    } else {
        // One scheduled request per distinct (node, URL), even when many
        // selectors share a default. Invalid groups never inherit by accident.
        let mut seen = HashMap::new();
        for group in groups {
            if group.now.is_empty()
                || !group
                    .nodes
                    .iter()
                    .any(|n| n.name == group.now && !n.kind.is_empty())
            {
                continue;
            }
            let url = group.latency_url(state);
            if crate::data::validate_test_url(url).is_err() {
                continue;
            }
            let index = *seen.entry((&group.now, url)).or_insert_with(|| {
                jobs.push(DelayJob {
                    name: group.now.clone(),
                    url: url.into(),
                    groups: vec![],
                });
                jobs.len() - 1
            });
            jobs[index].groups.push(group.name.as_str().into());
        }
    }
    ensure!(!jobs.is_empty(), msgid!("No proxies to test"));
    Ok(jobs)
}

fn all_delay_jobs(state: &State, groups: &[Group]) -> Result<Vec<DelayJob>> {
    let mut jobs = Vec::new();
    let mut seen = HashMap::new();
    for group in groups {
        let url = group.latency_url(state);
        if crate::data::validate_test_url(url).is_err() {
            continue;
        }
        for node in &group.nodes {
            if node.kind.is_empty() || node.name.is_empty() {
                continue;
            }
            let index = *seen.entry((node.name.as_str(), url)).or_insert_with(|| {
                jobs.push(DelayJob {
                    name: node.name.clone(),
                    url: url.into(),
                    groups: vec![],
                });
                jobs.len() - 1
            });
            let group_name: Arc<str> = group.name.as_str().into();
            if !jobs[index].groups.contains(&group_name) {
                jobs[index].groups.push(group_name);
            }
        }
    }
    ensure!(!jobs.is_empty(), msgid!("No proxies to test"));
    Ok(jobs)
}

pub(super) fn same_delay_sources(old: &[Group], new: &[Group]) -> bool {
    if old.len() != new.len() {
        return false;
    }
    let mut switched = HashSet::new();
    for (a, b) in old.iter().zip(new) {
        if !a.same_delay_source(b) {
            return false;
        }
        if a.now != b.now {
            switched.insert(a.name.as_str());
        }
    }
    // An in-flight measurement of a group member could still describe its old exit.
    switched.is_empty()
        || !new
            .iter()
            .flat_map(|g| &g.nodes)
            .any(|n| switched.contains(n.name.as_str()))
}

impl Preferences {
    pub fn tray_shows_proxy_groups(&self) -> bool {
        self.tray_proxy_groups_display_mode != "hidden"
            && (self.tray_menu.is_empty()
                || self
                    .tray_menu
                    .iter()
                    .any(|key| jetclash_desktop::tray_key(key) == "proxies"))
    }
}

fn group_interval(page: Watch, quiet: bool, prefs: &Preferences) -> Option<Duration> {
    if quiet {
        return prefs
            .tray_shows_proxy_groups()
            .then_some(Duration::from_secs(60));
    }
    Some(Duration::from_secs(if page == Watch::Proxies {
        12
    } else {
        30
    }))
}

// A second window taking focus should not punch holes in the visible charts.
// When hidden, only the menu bar needs live traffic.
fn sample_interval(
    page: Watch,
    quiet: bool,
    tray_speed: bool,
    configured_ms: u64,
) -> Option<Duration> {
    let ms = match page {
        Watch::Hidden if !tray_speed => return None,
        Watch::Home | Watch::Connections | Watch::Traffic => {
            configured_ms.max(if quiet { 1000 } else { 250 })
        }
        _ => 1000,
    };
    Some(Duration::from_millis(ms))
}

fn periodic_sample(anchor: Instant, now: Instant, interval: Duration) -> Option<Instant> {
    let late = now.duration_since(anchor).checked_sub(interval)?;
    // Keep a late wake from shifting every later deadline. Leave at least
    // half a period before the next attempt and skip any missed periods.
    Some(if late >= interval {
        now
    } else {
        now - late.min(interval / 2)
    })
}

impl Worker {
    pub(super) fn port(&self) -> Option<u16> {
        self.runtime.status().usable_port()
    }
    pub(super) fn start(&mut self) -> Result<()> {
        self.retry = None;
        self.runtime.start(&self.state)?;
        let status = self.runtime.status();
        self.log(
            Level::Info,
            &format!("Mihomo {} · 127.0.0.1:{}", status.version, status.mixed),
        );
        if self.state.network.mixed_port != status.mixed {
            self.emit(Event::Notice(format!(
                "Temporary port: {} -> {}",
                self.state.network.mixed_port, status.mixed
            )));
        }
        self.reloaded();
        Ok(())
    }
    fn advance_route(&mut self) {
        self.revoke_route();
        self.emit_status(self.runtime.status());
    }
    pub(super) fn revoke_route(&mut self) {
        self.cleanup = None;
        self.memory.clear();
        self.cancel_delays();
        self.auto_delay_on_groups = false;
        self.generation = self.generation.wrapping_add(1);
        self.route.store(true, Ordering::Release);
        self.revoke_impact();
        self.cancel_core_requests();
        for (_, ticket) in std::mem::take(&mut self.provider_tickets) {
            if ticket == 0 {
                continue;
            }
            self.done(ticket, Err(anyhow!(msgid!("Provider update cancelled"))));
        }
        self.route = Arc::new(AtomicBool::new(false));
        self.failures = 0;
    }
    pub(super) fn invalidate(&mut self) {
        self.discard_runtime();
        self.emit_status(self.runtime.status());
    }
    fn discard_runtime(&mut self) {
        self.revoke_route();
        self.cancel_transfers();
        self.clear_lists();
    }
    pub(super) fn unexpected_exit(&mut self, current: &CoreStatus) {
        self.discard_runtime();
        if self.last_status.system {
            self.emit(Event::Notice(msgid!("Check system proxy settings").into()));
        }
        // A crashed tunnel needs a new explicit request. Do not reinterpret
        // a missing adapter report or an active lease as an ordinary crash.
        if !self.last_status.tun
            && !self.last_status.tun_unknown
            && !self.last_status.control_unavailable
            && !current.tun_unknown
            && !current.control_unavailable
            && !current.system
            && !current.recovery
            && self.state.preferences.auto_restart
        {
            self.retry_after_crash();
        }
    }
    pub(super) fn clear_lists(&mut self) {
        self.pending_reads.clear();
        self.groups = Arc::new(vec![]);
        self.emit(Event::Groups(self.groups.clone()));
        self.emit(Event::Rules(Arc::default()));
        self.emit(Event::Providers(Arc::new(vec![])));
    }
    pub(super) fn reloaded(&mut self) {
        self.last_adapter = Instant::now();
        let status = self.runtime.status();
        if status.control_unavailable {
            self.publish_status(status);
            return;
        }
        if !status.running {
            // An offline profile validation/commit is not a Stop. In
            // particular the last item of an offline batch can still commit.
            if self.last_status.running {
                self.invalidate();
            } else {
                self.advance_route();
            }
            return;
        }
        self.advance_route();
        self.groups = Arc::new(vec![]);
        self.emit(Event::Groups(self.groups.clone()));
        if self.watch == Watch::Rules {
            self.emit(Event::Rules(Arc::default()));
        }
        if !self.low_activity() {
            self.poll();
        }
        self.lists(true);
    }
    pub(super) fn route_changed(&mut self) {
        if self.runtime.status().control_unavailable {
            self.refresh_status();
            return;
        }
        self.advance_route();
        if !self.last_status.running {
            return;
        }
        self.reissue_lists();
        if !self.low_activity() {
            self.poll();
        }
        self.lists(false);
    }
    pub(super) fn reissue_lists(&mut self) {
        // Route changes leave the catalogue intact. Reissue only unfinished
        // reads after their obsolete requests have drained.
        for kind in [Kind::Groups, Kind::Rules, Kind::Providers] {
            if self.active.iter().any(|(k, _)| *k == kind) {
                self.pending_reads.insert(kind);
            }
        }
    }
    pub(super) fn mode(&mut self, mode: Mode) -> Result<()> {
        let previous = self.state.network.mode;
        let mut next = (*self.state).clone();
        next.network.mode = mode;
        if mode == previous {
            return Ok(());
        }
        if let Err(err) = self
            .runtime
            .commit_mode(mode, || self.store.save_routing(&next))
        {
            self.routing_failed();
            return Err(err);
        }
        self.cleanup_all();
        self.publish(next);
        self.route_changed();
        Ok(())
    }
    fn routing_failed(&mut self) {
        let status = self.runtime.status();
        if status.control_unavailable || (self.last_status.running && !status.running) {
            self.publish_status(status);
        } else {
            self.route_changed();
        }
    }
    pub(super) fn log_level(&mut self, level: String) -> Result<()> {
        let mut next = (*self.state).clone();
        next.network.log_level = level;
        next.network.validate()?;
        self.runtime
            .commit_log_level(&next.network.log_level, || self.store.save_routing(&next))?;
        self.publish(next);
        Ok(())
    }
    pub(super) fn select(&mut self, group: String, node: Option<String>) -> Result<()> {
        let current = self
            .groups
            .iter()
            .find(|g| g.name == group)
            .context(msgid!("Unknown group"))?;
        ensure!(current.selectable, msgid!("Automatic group"));
        let mut next = (*self.state).clone();
        let profile = next.profile_mut(next.active)?;
        if let Some(name) = &node {
            ensure!(
                current
                    .nodes
                    .iter()
                    .any(|n| n.name == *name && !n.kind.is_empty()),
                msgid!("Node unavailable")
            );
            profile.selected.insert(group.clone(), name.clone());
        } else {
            profile.selected.remove(&group);
        }
        let link = next.preferences.auto_select_parent
            && next.network.mode == Mode::Rule
            && !current.hidden;
        let save = |parent: Option<&str>| {
            if let Some(name) = parent {
                next.profile_mut(next.active)?
                    .selected
                    .insert(name.into(), group.clone());
            }
            self.store.save_routing(&next)
        };
        let result = self
            .runtime
            .commit_selection(&group, node.as_deref(), link, save);
        let (effective, parent) = match result {
            Ok(outcome) => outcome,
            Err(err) => {
                self.routing_failed();
                return Err(err);
            }
        };
        // One cleanup batch per generation. For a linked switch retire the
        // parent's old route, unless it is also the newly chosen node.
        let previous = cleanup::previous_target(
            next.preferences.close_on_switch,
            &effective,
            node.as_deref(),
        );
        // A second click can arrive before the new Groups response. Keep
        // the previous-chain cleanup target current in the meantime.
        for current in Arc::make_mut(&mut self.groups) {
            if current.name == group {
                current.record_selection(node.clone());
            } else if Some(&current.name) == parent.as_ref() {
                current.record_selection(Some(group.clone()));
            }
        }
        self.publish(next);
        // Let the UI compare the complete route before Selection mutates its
        // previous snapshot, including both legs of a linked switch.
        self.emit(Event::Groups(self.groups.clone()));
        if let Some(parent) = parent {
            self.emit(Event::Selection(parent, Some(group.clone())));
        }
        self.emit(Event::Selection(group, node));
        self.route_changed();
        if let Some(previous) = previous {
            self.cleanup_target(previous);
        }
        Ok(())
    }

    pub(super) fn cancel_delays(&mut self) {
        self.pending_delays.clear();
        if self.active.contains(&(Kind::Delays, self.generation))
            && !self.cancel.swap(true, Ordering::AcqRel)
        {
            self.emit(Event::Testing(false));
        }
    }

    pub(super) fn receive_delay(&mut self, generation: u64, row: DelayRow) {
        if generation == self.generation
            && !self.cancel.load(Ordering::Acquire)
            && self.active.contains(&(Kind::Delays, generation))
        {
            self.pending_delays.push(row);
            if self.pending_delays.len() >= 100 {
                self.flush_delays();
            }
        }
    }

    pub(super) fn delay(
        &mut self,
        ticket: u64,
        manual: Option<(DelayTarget, Vec<String>)>,
    ) -> Result<Dispatch> {
        let work = delay_jobs(&self.state, &self.groups, manual)?;
        self.start_delay_jobs(ticket, work)
    }

    pub(super) fn delay_all(&mut self) -> Result<Dispatch> {
        let work = all_delay_jobs(&self.state, &self.groups)?;
        self.start_delay_jobs(0, work)
    }

    fn start_delay_jobs(&mut self, ticket: u64, work: Vec<DelayJob>) -> Result<Dispatch> {
        ensure!(
            !self.active.contains(&(Kind::Delays, self.generation)),
            msgid!("Test already running")
        );
        let api = self.runtime.api()?.clone();
        let work = Arc::new(work);
        let timeout = self.state.preferences.timeout_ms;
        let tx = self.tx.clone();
        let generation = self.generation;
        let cancellation = Arc::new(AtomicBool::new(false));
        self.cancel = cancellation.clone();
        let jobs = work.clone();
        let result = self.submit(ticket, Kind::Delays, move || {
            let index = std::sync::atomic::AtomicUsize::new(0);
            thread::scope(|scope| {
                for _ in 0..jobs.len().min(8) {
                    scope.spawn(|| {
                        while !cancellation.load(Ordering::Acquire) {
                            let Some(job) = jobs.get(index.fetch_add(1, Ordering::Relaxed)) else {
                                break;
                            };
                            let measure = || match api
                                .delay_with_timeout(&job.name, &job.url, timeout)
                            {
                                Ok(ms) => Delay::classify(i64::try_from(ms).ok(), timeout),
                                Err(err) if err.to_string().contains("timed out") => Delay::Timeout,
                                Err(_) => Delay::Error,
                            };
                            let mut delay = measure();
                            // Retry once on transient timeout before reporting Timeout
                            // to reduce false timeouts from momentary network jitter.
                            if delay == Delay::Timeout && !cancellation.load(Ordering::Acquire) {
                                delay = measure();
                            }
                            for group in &job.groups {
                                if cancellation.load(Ordering::Acquire)
                                    || tx
                                        .send(Message::Delay(
                                            generation,
                                            (group.clone(), job.name.clone(), delay),
                                        ))
                                        .is_err()
                                {
                                    return;
                                }
                            }
                        }
                    });
                }
            });
            Ok(Output::Nothing)
        })?;
        self.emit(Event::Testing(true));
        self.emit(Event::Delays(
            work.iter()
                .flat_map(|job| {
                    job.groups
                        .iter()
                        .map(|group| (group.clone(), job.name.clone(), Delay::Testing))
                })
                .collect(),
        ));
        Ok(result)
    }
    pub(super) fn flush_delays(&mut self) {
        if !self.pending_delays.is_empty() {
            let values = std::mem::take(&mut self.pending_delays);
            self.emit(Event::Delays(values));
        }
    }
    pub(super) fn flush_logs(&mut self) {
        self.pending_logs.extend(self.runtime.logs());
        if self.pending_logs.is_empty() {
            return;
        }
        let mut records = std::mem::take(&mut self.pending_logs);
        let prefs = &self.state.preferences;
        if self.journal.write(&records, prefs).is_err()
            && prefs.log_app_level.allows(Level::Warning)
        {
            records.push(Record::new(
                Level::Warning,
                msgid!("Log storage unavailable"),
            ));
        }
        self.emit(Event::Logs(records));
    }
    fn retry_after_crash(&mut self) {
        self.crashes
            .retain(|t| t.elapsed() < Duration::from_secs(90));
        if self.crashes.len() >= 3 {
            self.emit(Event::Error(
                msgid!("Repeated exits, auto-restart paused").into(),
            ));
            return;
        }
        let delay = Duration::from_secs(1 << self.crashes.len());
        self.crashes.push_back(Instant::now());
        self.retry = Some(Instant::now() + delay);
    }
    pub(super) fn tick(&mut self) {
        self.flush_logs();
        self.flush_delays();
        if self.last_schedule.elapsed() >= Duration::from_secs(5) {
            self.last_schedule = Instant::now();
            if let Some((oversized, saturated)) = self.runtime.take_forward_drops() {
                self.log(
                    Level::Warning,
                    &format!("UDP forwarding drops: oversized={oversized}, capacity={saturated}"),
                );
            }
            self.schedule();
            #[cfg(any(target_os = "macos", windows))]
            self.schedule_providers();
        }
        if let Some(at) = self.retry
            && at <= Instant::now()
        {
            self.retry = None;
            // A crash ends ownership of the system proxy. A user or another
            // application may have changed it during backoff. Never reclaim it.
            if !self.state.preferences.auto_restart
                || self.last_status.running
                || self.last_status.tun_unknown
                || self.last_status.control_unavailable
                || self.last_status.system
                || self.last_status.recovery
            {
                return;
            }
            match self.start() {
                Ok(()) => {
                    self.emit(Event::Notice(msgid!("Core restarted").into()));
                }
                Err(err) => {
                    self.done(0, Err(err));
                    self.retry_after_crash();
                }
            }
        }
        if !self.last_status.running {
            return;
        }
        let status = self.last_status.clone();
        if let Err(err) = self.runtime.check_alive() {
            if !status.tun_unknown || !self.runtime.status().running {
                self.done(0, Err(err));
            }
            self.refresh_status();
            return;
        }
        if status.control_unavailable {
            return;
        }
        if let Some(instance) = status.instance {
            self.recheck_forwards(instance);
        }
        let interval = if self.low_activity() { 30 } else { 5 };
        let monitored = cfg!(any(target_os = "macos", target_os = "linux", windows)) && status.tun;
        if !monitored && self.last_adapter.elapsed() >= Duration::from_secs(interval) {
            self.last_adapter = Instant::now();
            self.controller_read(Kind::Adapter);
        }
        let guard = self.state.network.guard_seconds;
        if status.system && guard > 0 && self.last_guard.elapsed().as_secs() >= guard {
            self.last_guard = Instant::now();
            match self.runtime.guard() {
                Ok(true) => self.emit(Event::Notice(msgid!("Proxy restored").into())),
                Ok(false) => {}
                Err(e) => self.done(0, Err(e)),
            }
            self.refresh_status();
            if !self.last_status.running {
                return;
            }
        }
        if let Some(interval) =
            group_interval(self.watch, self.low_activity(), &self.state.preferences)
            && self.last_groups.elapsed() >= interval
        {
            self.lists(false);
        }
    }

    pub(super) fn low_activity(&self) -> bool {
        self.watch == Watch::Hidden || (!self.focused && self.state.preferences.pause_on_blur)
    }

    // Wake on the sample deadline itself, independently of housekeeping.
    // A slow request is coalesced; missed intervals never cause catch-up bursts.
    pub(super) fn sample_deadline(&mut self, limit: Duration) -> Duration {
        let p = &self.state.preferences;
        if self.last_status.usable_port().is_none() {
            return limit;
        }
        let Some(interval) = sample_interval(
            self.watch,
            self.low_activity(),
            p.tray_speed,
            p.live_interval_ms,
        ) else {
            return limit;
        };
        if let Some(anchor) = periodic_sample(self.sample_anchor, Instant::now(), interval) {
            self.sample_anchor = anchor;
            self.controller_read(Kind::Poll);
        }
        interval
            .saturating_sub(self.sample_anchor.elapsed())
            .min(limit)
    }
}

#[cfg(test)]
mod latency_tests {
    use super::*;

    #[test]
    fn tray_route_refresh_only_runs_in_background_for_a_visible_proxy_menu() {
        let mut prefs = Preferences::default();
        let seconds = |n| Some(Duration::from_secs(n));
        for page in [Watch::Hidden, Watch::Proxies, Watch::Rules, Watch::Home] {
            prefs.tray_menu.clear();
            prefs.tray_proxy_groups_display_mode.clear();
            assert_eq!(group_interval(page, true, &prefs), seconds(60));
            prefs.tray_menu = vec!["tray_speed".into()];
            assert_eq!(group_interval(page, true, &prefs), None);
            prefs.tray_menu.push("tray_proxies".into());
            assert_eq!(group_interval(page, true, &prefs), seconds(60));
            prefs.tray_proxy_groups_display_mode = "hidden".into();
            assert_eq!(group_interval(page, true, &prefs), None);
        }
        assert_eq!(group_interval(Watch::Proxies, false, &prefs), seconds(12));
        assert_eq!(group_interval(Watch::Home, false, &prefs), seconds(30));
    }

    #[test]
    fn tray_route_change_fences_in_flight_parent_measurements() {
        let mut parent = group("G", None);
        parent.nodes[0].name = "H".into();
        parent.now = "H".into();
        let old = [parent, group("H", None)];
        let mut new = old.clone();
        new[1].now = "B".into();
        assert!(!same_delay_sources(&old, &new));
    }

    #[test]
    fn only_hiding_the_window_suspends_visible_traffic() {
        let ms = |n| Some(Duration::from_millis(n));
        for page in [Watch::Home, Watch::Connections, Watch::Traffic] {
            assert_eq!(sample_interval(page, false, false, 250), ms(250));
            assert_eq!(sample_interval(page, true, false, 250), ms(1000));
            assert_eq!(sample_interval(page, true, true, 5000), ms(5000));
        }
        assert_eq!(sample_interval(Watch::Hidden, true, false, 250), None);
        assert_eq!(sample_interval(Watch::Hidden, true, true, 250), ms(1000));
    }

    #[test]
    fn sampling_corrects_late_wakes_without_replaying_missed_intervals() {
        let start = Instant::now();
        let ms = Duration::from_millis;
        let mut anchor = start;
        let interval = ms(250);
        for (late, expected) in [(100, 350), (155, 655), (100, 880), (155, 1185), (100, 1410)] {
            let now = anchor + interval + ms(late);
            assert_eq!(now, start + ms(expected));
            anchor = periodic_sample(anchor, now, interval).unwrap();
            let wait = anchor + interval - now;
            assert!(wait >= interval / 2 && wait <= interval);
            assert!(periodic_sample(anchor, now + wait - ms(1), interval).is_none());
        }
        // A long stall or a freshly dispatched manual read starts a new period.
        let resumed = start + ms(5000);
        assert_eq!(periodic_sample(anchor, resumed, interval), Some(resumed));
        assert_eq!(periodic_sample(resumed, resumed + interval, ms(1000)), None);
        let due = resumed + ms(1000);
        assert_eq!(periodic_sample(resumed, due, ms(1000)), Some(due));
        assert_eq!(
            periodic_sample(resumed, resumed + interval * 2, interval),
            Some(resumed + interval * 2)
        );
    }

    fn group(name: &str, url: Option<&str>) -> Group {
        Group {
            name: name.into(),
            now: "shared".into(),
            nodes: vec![crate::controller::Node {
                name: "shared".into(),
                kind: "Direct".into(),
                delay: None,
            }],
            test_url: url.map(str::to_owned),
            ..Default::default()
        }
    }

    #[test]
    fn latency_plan_scopes_shared_nodes_and_clears_profile_override() -> Result<()> {
        let mut state = State::default();
        assert_eq!(state.preferences.auto_delay_minutes, 0);
        state.preferences.test_url = "https://default.test/".into();
        let groups = [group("A", Some("https://a.test/")), group("B", None)];
        let jobs = delay_jobs(&state, &groups, None)?;
        assert_eq!(jobs.len(), 2);
        assert_eq!(&*jobs[0].url, "https://a.test/");
        assert_eq!(&*jobs[1].url, "https://default.test/");
        assert_eq!(&*jobs[0].groups[0], "A");
        assert_eq!(&*jobs[1].groups[0], "B");
        let stale = DelayTarget::new(&state, &groups[0]);
        state
            .profile_mut(state.active)?
            .set_group_test_url("A", " https://default.test/ ")?;
        assert!(delay_jobs(&state, &groups, Some((stale, vec!["shared".into()]))).is_err());
        let mut state = State::decode(&state.encode()?)?;
        let jobs = delay_jobs(&state, &groups, None)?;
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].groups.len(), 2);
        let target = DelayTarget::new(&state, &groups[0]);
        let jobs = delay_jobs(
            &state,
            &groups,
            Some((target.clone(), vec!["shared".into(); 2])),
        )?;
        assert_eq!(jobs.len(), 1);
        assert_eq!(&*jobs[0].url, "https://default.test/");
        assert_eq!(jobs[0].groups.len(), 1);
        assert!(
            delay_jobs(
                &state,
                &groups,
                Some((target.clone(), vec!["missing".into()]))
            )
            .is_err()
        );
        let first = state.active;
        let other = Profile::local("other", "mode: rule");
        state.active = other.id;
        state.profiles.push(other);
        assert_eq!(groups[0].latency_url(&state), "https://a.test/");
        assert!(target.resolve(&state, &groups).is_err());
        state.active = first;
        state.profile_mut(first)?.set_group_test_url("A", "  ")?;
        assert!(state.active().group_test_urls.is_empty());
        assert_eq!(groups[0].latency_url(&state), "https://a.test/");
        Ok(())
    }

    #[test]
    fn latency_invalid_sources_never_fall_back() {
        let mut state = State::default();
        for invalid in [
            "file:///secret",
            "https://me:pw@host/",
            "http:host",
            "https:///host",
            "http://a.test/\nb",
            "http://a.test\\@b.test/",
        ] {
            let groups = [group("A", Some(invalid)), group("B", None)];
            let target = DelayTarget::new(&state, &groups[0]);
            assert!(delay_jobs(&state, &groups, Some((target, vec!["shared".into()]))).is_err());
            let jobs = delay_jobs(&state, &groups, None).unwrap();
            assert_eq!(jobs.len(), 1);
            assert_eq!(&*jobs[0].groups[0], "B");
            assert!(
                state
                    .profile_mut(state.active)
                    .unwrap()
                    .set_group_test_url("A", invalid)
                    .is_err()
            );
        }
    }

    #[test]
    fn latency_cancel_discards_pending_and_rejects_late_results() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let (store, state) = Store::open(dir.path().into())?;
        let client = Client {
            tx: mpsc::sync_channel(1).0,
            ticket: Default::default(),
            stopped: Default::default(),
        };
        let (events, _rx) = async_channel::bounded(32);
        let (pool, _jobs) = async_channel::bounded(1);
        let mut worker = Worker::new(store, Arc::new(state), &client, events, pool.clone(), pool);
        let row = || ("A".into(), "shared".into(), Delay::Measured(12));
        worker.active.insert((Kind::Delays, 0));
        worker.receive_delay(0, row());
        assert_eq!(worker.pending_delays.len(), 1);
        worker.handle(0, Command::CancelDelay)?;
        worker.receive_delay(0, row());
        assert!(worker.pending_delays.is_empty());
        worker.generation = 1;
        worker.cancel = Default::default();
        worker.active.insert((Kind::Delays, 1));
        worker.receive_delay(0, row());
        assert!(worker.pending_delays.is_empty());
        worker.receive_delay(1, row());
        assert_eq!(worker.pending_delays.len(), 1);
        let mut next = (*worker.state).clone();
        next.profile_mut(next.active)?
            .set_group_test_url("A", "https://new.test/")?;
        worker.publish(next);
        worker.receive_delay(1, row());
        assert!(worker.pending_delays.is_empty());
        assert!(worker.cancel.load(Ordering::Acquire));
        Ok(())
    }

    #[test]
    fn all_delay_jobs_tests_every_node_once_and_fans_out_to_groups() -> Result<()> {
        let state = State::default();
        let make = |name: &str, nodes: &[&str]| Group {
            name: name.into(),
            now: nodes[0].into(),
            nodes: nodes
                .iter()
                .map(|n| crate::controller::Node {
                    name: (*n).into(),
                    kind: "AnyTLS".into(),
                    delay: None,
                })
                .collect(),
            test_url: Some("https://a.test/".into()),
            ..Default::default()
        };
        let groups = vec![
            make("Main", &["n1", "n2"]),
            make("Backup", &["n1", "n2", "n3"]),
        ];
        let jobs = all_delay_jobs(&state, &groups)?;
        assert_eq!(jobs.len(), 3);
        assert_eq!(jobs[0].name, "n1");
        assert_eq!(jobs[0].groups.len(), 2);
        assert_eq!(jobs[1].name, "n2");
        assert_eq!(jobs[1].groups.len(), 2);
        assert_eq!(jobs[2].name, "n3");
        assert_eq!(jobs[2].groups.len(), 1);
        Ok(())
    }
}

#[cfg(test)]
mod selection_tests {
    use super::*;

    #[test]
    fn nested_selection_is_opt_in_for_legacy_preferences() -> Result<()> {
        let mut prefs: crate::data::Preferences = serde_json::from_str("{}")?;
        assert!(!prefs.auto_select_parent);
        prefs.auto_select_parent = true;
        let saved = serde_json::to_vec(&prefs)?;
        assert!(serde_json::from_slice::<crate::data::Preferences>(&saved)?.auto_select_parent);
        Ok(())
    }

    #[test]
    fn rapid_switch_after_unpin_has_no_stale_cleanup_target() {
        let mut group = Group {
            kind: "URLTest".into(),
            ..Group::default()
        };
        group.record_selection(Some("old".into()));
        assert!(group.pinned);
        group.record_selection(None);
        assert!(!group.pinned);
        assert_eq!(
            cleanup::previous_target(true, &group.now, Some("new")),
            None
        );
        group.record_selection(Some("new".into()));
        assert!(group.pinned);
        assert_eq!(
            cleanup::previous_target(true, &group.now, Some("next")).as_deref(),
            Some("new")
        );
    }
}
