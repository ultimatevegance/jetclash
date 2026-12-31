use super::*;
use crate::runtime::import;

const DNS_PAUSED: &str =
    msgid!("The source or DNS policy changed. Review the DNS override in Network settings.");

enum Once {
    Direct,
    Mihomo(u16),
    System,
}

/// Only carry a fixed message or an HTTP status into the persistent row.
/// Provider errors can contain subscription URLs, credentials and YAML.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefreshReason {
    Message(&'static str),
    Http(u16),
}

#[derive(Clone, Copy, Debug)]
pub struct RefreshFailure {
    pub at: u64,
    pub reason: RefreshReason,
}

impl RefreshFailure {
    pub(super) fn new(error: &anyhow::Error, applying: bool) -> Self {
        use RefreshReason::{Http, Message};
        use jetclash_subscription::TransferError;
        let reason = match error.downcast_ref::<TransferError>() {
            Some(TransferError::Timeout) => Message(msgid!("Timeout")),
            Some(TransferError::Request) => Message(msgid!("HTTP request failed")),
            Some(TransferError::Body) => Message(msgid!("Could not read subscription")),
            Some(TransferError::Status(code)) => Http(*code),
            None => match error.to_string().as_str() {
                "Start Mihomo before updating" => Message(msgid!("Start Mihomo before updating")),
                "Mihomo port changed" => Message(msgid!("Mihomo port changed")),
                "Subscription changed during refresh" => {
                    Message(msgid!("Subscription changed during refresh"))
                }
                "Cannot inspect system proxy"
                | "A manual system proxy is required"
                | "Required system proxy unavailable" => {
                    Message(msgid!("Required system proxy unavailable"))
                }
                _ if applying => Message(msgid!("Could not apply subscription")),
                _ => Message(msgid!("Refresh failed")),
            },
        };
        Self { at: now(), reason }
    }
}

// Retain one immutable snapshot and a cursor rather than enqueueing a closure
// and a cloned profile for every subscription. The active profile runs last:
// its hot reload can invalidate transfers using the previous proxy route.
pub(super) struct Batch {
    ticket: u64,
    snapshot: Arc<State>,
    targets: Option<HashSet<Uuid>>,
    total: usize,
    cursor: usize,
    running: HashSet<Uuid>,
    failed: usize,
}

fn retain_edit_history(profile: &mut Profile, old: &Profile) {
    profile.selected.clone_from(&old.selected);
    profile.group_test_urls.clone_from(&old.group_test_urls);
    profile.rule_library.clone_from(&old.rule_library);
    profile.dns_override.clone_from(&old.dns_override);
    profile.updated = old.updated;
    let yaml_changed = profile.yaml != old.yaml;
    if yaml_changed
        || profile.enhancement.merge != old.enhancement.merge
        || profile.source.as_ref().map(|s| &s.url) != old.source.as_ref().map(|s| &s.url)
    {
        profile.paused_providers = None;
    }
    if !yaml_changed {
        profile.yaml = old.yaml.clone();
    }
    if let Some(src) = &mut profile.source {
        if let Some(live) = old.source.as_ref().filter(|s| s.url == src.url) {
            src.usage.clone_from(&live.usage);
            src.web_page.clone_from(&live.web_page);
            // Keep a legacy source equal to an in-flight download snapshot
            // unless we need to freeze its fallback before changing updated.
            src.refreshed = live.refreshed;
            if yaml_changed {
                src.refreshed.get_or_insert(old.updated);
            }
        } else {
            src.usage = None;
            src.web_page = None;
            src.trusted_redirect_hosts.clear();
            src.paused_interval = None;
            src.refreshed = Some(0);
            profile.updated = now();
            return;
        }
    }
    if yaml_changed || (profile.source.is_none() && profile != old) {
        profile.updated = now();
    }
}

impl Worker {
    fn profile(&self, id: Uuid) -> Result<&Profile> {
        self.state.profile(id)
    }

    pub(super) fn profiles(&mut self, ticket: u64, cmd: Command) -> Result<Dispatch> {
        use Command::*;
        match cmd {
            Import(request) => {
                if request.system_proxy {
                    self.runtime.status().check_system_route()?;
                }
                let port = self.port();
                let kind = if request.retry_via.is_some() {
                    // A retry is scoped to the active local listener. Only one
                    // can be pending, even if two submissions reach the queue.
                    ensure!(
                        !self
                            .active
                            .iter()
                            .any(|(kind, _)| *kind == Kind::RetryImport),
                        msgid!("Already updating")
                    );
                    Kind::RetryImport
                } else if request.use_proxy || request.system_proxy {
                    Kind::ProxyImport
                } else {
                    Kind::Import
                };
                let transfers = self.transfers.clone();
                return self.submit_cancellable(ticket, kind, move |cancelled| {
                    let activate = request.activate;
                    let profile = request.run_cancellable(port, &|| {
                        transfers.load(Ordering::Acquire) || cancelled()
                    })?;
                    Ok(Output::Imported(Box::new(profile), activate))
                });
            }
            EditConnectionRule { previous, rules } => {
                // A connection carries no profile ID. The active profile the
                // user explicitly approved must still be active at commit.
                let active = self.state.active();
                ensure!(
                    previous.as_ref() == active && Arc::ptr_eq(&previous.yaml, &active.yaml),
                    msgid!("The profile changed while editing")
                );
                let mut next = (*self.state).clone();
                next.profile_mut(next.active)?.enhancement.rules = rules;
                self.commit(next, true, true)?;
            }
            Edit {
                profile,
                mut previous,
            } => {
                let mut profile = *profile;
                let old = self.profile(profile.id)?;
                // Refresh metadata and selection belong to the runtime. Let
                // those advance during an edit, while rejecting stale inputs.
                previous.updated = old.updated;
                previous.selected.clone_from(&old.selected);
                previous.group_test_urls.clone_from(&old.group_test_urls);
                if let (Some(before), Some(live)) = (&mut previous.source, &old.source) {
                    before.usage.clone_from(&live.usage);
                    before.web_page.clone_from(&live.web_page);
                    before.refreshed = live.refreshed;
                }
                ensure!(
                    Arc::ptr_eq(&old.yaml, &previous.yaml) && old == previous.as_ref(),
                    msgid!("The profile changed while editing")
                );
                if let (Some(live), Some(edit)) = (&old.source, &profile.source) {
                    ensure!(
                        live.paused_interval.is_none()
                            || live.url == edit.url
                            || edit.interval == 0,
                        msgid!("Save the new URL before enabling automatic updates.")
                    );
                }
                retain_edit_history(&mut profile, old);
                profile.validate()?;
                let replaced_source =
                    profile.source.as_ref().map(|s| &s.url) != old.source.as_ref().map(|s| &s.url);
                let paused = (replaced_source || !Arc::ptr_eq(&profile.yaml, &old.yaml))
                    && profile.review_dns(&self.state.network, replaced_source);
                let changed = profile.yaml != old.yaml
                    || paused
                    || profile.name != old.name
                    || profile.chain != old.chain
                    || profile.enhancement != old.enhancement;
                let active = profile.id == self.state.active;
                let mut next = (*self.state).clone();
                let id = profile.id;
                *next.profile_mut(id)? = profile;
                if !active && changed {
                    self.runtime.validate(&next, next.profile(id)?)?;
                }
                self.commit(next, active && changed, false)?;
                if paused {
                    self.emit(Event::Notice(DNS_PAUSED.into()));
                }
            }
            Activate(id) => {
                let mut next = (*self.state).clone();
                self.profile(id)?;
                next.active = id;
                self.commit(next, true, false)?;
                if !self.runtime.status().running && self.state.preferences.start_core {
                    self.start()?;
                }
            }
            Delete(id) => {
                let mut next = (*self.state).clone();
                ensure!(next.profiles.len() > 1, msgid!("Keep at least one profile"));
                let index = next
                    .profiles
                    .iter()
                    .position(|p| p.id == id)
                    .context("Profile not found")?;
                next.profiles.remove(index);
                let active = id == next.active;
                if active {
                    next.active = next.profiles[index.min(next.profiles.len() - 1)].id;
                }
                self.commit(next, active, true)?;
            }
            Duplicate(id) => {
                let mut copy = self.profile(id)?.clone();
                copy.name = format!("{} · Copy", copy.name.chars().take(150).collect::<String>());
                copy.id = Uuid::new_v4();
                copy.source = None;
                // Keep the editable template, never a different profile's
                // authorization to replace resolver policies.
                copy.review_dns(&self.state.network, true);
                copy.paused_providers = None;
                copy.updated = now();
                let mut next = (*self.state).clone();
                next.profiles.push(copy);
                self.commit(next, false, false)?;
            }
            DeleteSelected(snapshot, ids) => {
                self.require_current(&snapshot)?;
                ensure!(
                    !ids.is_empty()
                        && !ids.contains(&self.state.active)
                        && ids.len() < self.state.profiles.len(),
                    msgid!("Select inactive profiles")
                );
                let mut next = (*self.state).clone();
                next.profiles.retain(|p| !ids.contains(&p.id));
                ensure!(
                    next.profiles.len() + ids.len() == self.state.profiles.len(),
                    msgid!("Selection changed")
                );
                self.commit(next, false, true)?;
                self.cooldown.retain(|id, _| !ids.contains(id));
            }
            MoveOnto(snapshot, id, target) => {
                self.require_current(&snapshot)?;
                let index = self
                    .state
                    .profiles
                    .iter()
                    .position(|p| p.id == target)
                    .context("Profile not found")?;
                if id != target {
                    self.move_profile(id, index)?;
                }
            }
            Move(id, index) => self.move_profile(id, index)?,
            UpdateDirect(id, snapshot) => {
                self.require_current(&snapshot)?;
                return self.update_profile(ticket, id, Some(Once::Direct));
            }
            UpdateMihomo(id, snapshot, expected) => {
                self.require_current(&snapshot)?;
                return self.update_profile(ticket, id, Some(Once::Mihomo(expected)));
            }
            UpdateSystem(id, snapshot) => {
                self.require_current(&snapshot)?;
                return self.update_profile(ticket, id, Some(Once::System));
            }
            Update(Some(id)) => {
                return self.update_profile(ticket, id, None);
            }
            Update(None) => return self.begin_batch(ticket, None),
            UpdateSelected(snapshot, targets) => {
                self.require_current(&snapshot)?;
                return self.begin_batch(ticket, Some(targets));
            }
            Enhance(scope, edits) => {
                let mut next = (*self.state).clone();
                if let Some(id) = scope {
                    let profile = next.profile_mut(id)?;
                    if profile.enhancement.merge != edits.merge {
                        profile.paused_providers = None;
                    }
                    profile.enhancement = *edits;
                    if id != next.active {
                        self.runtime.validate(&next, next.profile(id)?)?;
                    }
                } else {
                    if next.global.merge != edits.merge {
                        next.global_timers.clear();
                        for profile in &mut next.profiles {
                            profile.paused_providers = None;
                        }
                    }
                    next.global = *edits;
                }
                let apply = scope.is_none_or(|id| id == next.active);
                self.commit(next, apply, false)?;
            }
            ConnectChain { id, hops, group } => {
                ensure!(id == self.state.active, msgid!("Profile is not active"));
                ensure!(hops.len() >= 2, msgid!("At least two hops required"));
                let exit = hops.last().context("Missing exit")?.clone();
                let api = self.runtime.api()?.clone();
                let target = || -> Result<Group> {
                    let current = api
                        .proxies()?
                        .into_iter()
                        .find(|g| g.name == group)
                        .context(msgid!("Unknown group"))?;
                    ensure!(current.selectable, msgid!("Automatic group"));
                    ensure!(
                        current.nodes.iter().any(|n| n.name == exit),
                        msgid!("Exit unavailable in group")
                    );
                    Ok(current)
                };
                target()?;
                let mut next = (*self.state).clone();
                let profile = next.profile_mut(id)?;
                profile.chain = Some(hops);
                profile.selected.insert(group.clone(), exit.clone());
                // Check the effective exit as well as the pin. The runtime
                // restores all previous selections before resuming traffic.
                self.commit_checked(next, true, Change::Edit, None, || {
                    let live = target()?;
                    ensure!(
                        live.now == exit && (live.pinned || is_selector(&live)),
                        msgid!("Chain exit selection failed")
                    );
                    Ok(())
                })?;
                self.emit(Event::Selection(group, Some(exit)));
            }
            Chain(id, hops) => {
                let mut next = (*self.state).clone();
                next.profile_mut(id)?.chain = hops;
                if id != next.active {
                    self.runtime.validate(&next, next.profile(id)?)?;
                }
                self.commit(next, id == self.state.active, false)?;
            }
            Preview(id) => {
                let p = self.profile(id)?;
                let yaml = self.runtime.preview(&self.state, p)?;
                self.emit(Event::Yaml(p.name.clone(), yaml));
            }
            ScriptLogs(id) => {
                let logs = crate::runtime::config::script_logs(&self.state, self.profile(id)?)?;
                let body = if logs.is_empty() {
                    msgid!("No script output.").into()
                } else {
                    logs.into_iter()
                        .map(|entry| format!("[{}:{}] {}", entry.scope, entry.level, entry.message))
                        .collect::<Vec<_>>()
                        .join("\n")
                };
                self.emit(Event::Detail(msgid!("Script output").into(), body));
            }
            Validate(id) => {
                self.runtime.validate(&self.state, self.profile(id)?)?;
                self.emit(Event::Notice(msgid!("Configuration valid").into()));
            }
            Export(id, path) => {
                let content = self.profile(id)?.yaml.clone();
                return self.submit(ticket, Kind::Read, move || {
                    crate::data::atomic_write(&path, content.as_bytes())?;
                    Ok(Output::Event(Event::Notice(
                        msgid!("Profile exported").into(),
                    )))
                });
            }
            Backup { cloud, action } => return self.backup(ticket, cloud, action),
            Restore(mut state) => {
                let status = self.runtime.status();
                ensure!(
                    !status.tun && !status.tun_unknown,
                    msgid!("Turn off TUN before restoring a backup.")
                );
                ensure!(
                    !state.network.tun
                        && !state.network.allow_lan
                        && state.network.active_forwards().next().is_none(),
                    "Unsafe backup network settings"
                );
                ensure!(
                    !self.runtime.status().system,
                    msgid!("Disable system proxy before restoring")
                );
                // Rebind at approval: the local credential can have changed
                // while an asynchronous restore preview was open.
                vault::keep_local_credentials(&mut state, &self.state);
                state.pause_restored_dns_listeners()?;
                state.review_dns();
                // Matching global settings do not imply unchanged profiles.
                // Validate before cancelling any in-flight subscription work.
                crate::rules::check_inactive(&state)?;
                self.commit_checked(*state, true, Change::Restore, None, || Ok(()))?;
                self.retry = None;
                self.cooldown.clear();
                self.emit(Event::Notice(
                    msgid!("Restored, previous state backed up").into(),
                ));
            }
            _ => bail!("Unexpected profile operation"),
        }
        Ok(Dispatch::Immediate)
    }
    fn require_current(&self, snapshot: &Arc<State>) -> Result<()> {
        ensure!(
            Arc::ptr_eq(snapshot, &self.state),
            msgid!("Profiles changed, try again")
        );
        Ok(())
    }
    fn move_profile(&mut self, id: Uuid, index: usize) -> Result<()> {
        let mut next = (*self.state).clone();
        let old = next
            .profiles
            .iter()
            .position(|p| p.id == id)
            .context("Profile not found")?;
        ensure!(index < next.profiles.len(), "Invalid position");
        let moved = next.profiles.remove(old);
        next.profiles.insert(index, moved);
        self.commit(next, false, false)
    }
    pub(super) fn imported(&mut self, mut profile: Profile, activate: bool) -> Result<()> {
        if let Some(src) = &profile.source {
            ensure!(
                !self
                    .state
                    .profiles
                    .iter()
                    .filter_map(|p| p.source.as_ref())
                    .any(|s| s.url == src.url),
                msgid!("Subscription already exists")
            );
        }
        // A legacy global override belongs to the existing profiles. An
        // imported feed starts with its own DNS, even after migration.
        if self.state.network.dns_enabled {
            profile.use_profile_dns();
        }
        let mut next = (*self.state).clone();
        if activate {
            next.active = profile.id;
        } else {
            self.runtime.validate(&next, &profile)?;
        }
        next.profiles.push(profile);
        self.commit(next, activate, false)?;
        if activate && self.runtime.status().running {
            self.auto_delay_on_groups = true;
        }
        self.emit(Event::Notice(msgid!("Profile imported").into()));
        Ok(())
    }
    fn updating(&self, id: Uuid) -> bool {
        self.active
            .iter()
            .any(|(kind, _)| matches!(kind,Kind::Update(other,_) if *other==id))
    }
    pub(super) fn cancel_transfers(&mut self) {
        for cancel in self.refresh_cancel.values() {
            cancel.store(true, Ordering::Release);
        }
        self.transfers.store(true, Ordering::Release);
        self.transfers = Arc::new(AtomicBool::new(false));
        if let Some(batch) = self.batch.take() {
            self.done(batch.ticket, Err(anyhow!(msgid!("Batch cancelled"))));
        }
    }
    fn begin_batch(&mut self, ticket: u64, targets: Option<HashSet<Uuid>>) -> Result<Dispatch> {
        ensure!(
            self.batch.is_none()
                && !self
                    .active
                    .iter()
                    .any(|(kind, _)| matches!(kind, Kind::Update(..))),
            msgid!("Subscription update in progress")
        );
        let total = self
            .state
            .profiles
            .iter()
            .filter(|p| {
                p.source.is_some() && targets.as_ref().is_none_or(|ids| ids.contains(&p.id))
            })
            .count();
        ensure!(
            targets.as_ref().is_none_or(|ids| ids.len() == total),
            msgid!("Profiles changed, try again")
        );
        ensure!(total > 0, msgid!("No remote profiles"));
        self.batch = Some(Batch {
            ticket,
            snapshot: self.state.clone(),
            targets,
            total,
            cursor: 0,
            running: HashSet::new(),
            failed: 0,
        });
        self.pump_batch();
        Ok(Dispatch::Deferred)
    }
    pub(super) fn complete_batch_item(&mut self, kind: Kind, success: bool) -> bool {
        let Some(batch) = &mut self.batch else {
            return false;
        };
        let member = matches!(kind,Kind::Update(id,_) if batch.running.remove(&id));
        if member && !success {
            batch.failed += 1;
        }
        self.pump_batch();
        member
    }
    fn pump_batch(&mut self) {
        let Some(mut batch) = self.batch.take() else {
            return;
        };
        let profiles = &batch.snapshot.profiles;
        while batch.running.len() < 4
            && !self.pool.is_full()
            && !self.stopped.load(Ordering::Acquire)
        {
            let item = if let Some(profile) = profiles.get(batch.cursor) {
                batch.cursor += 1;
                if profile.id == batch.snapshot.active {
                    continue;
                }
                profile
            } else if !batch.running.is_empty() {
                break;
            } else if batch.cursor == profiles.len() {
                batch.cursor += 1;
                batch.snapshot.active()
            } else {
                let result = if batch.failed == 0 {
                    Ok(())
                } else {
                    Err(anyhow!("{} profile updates failed", batch.failed))
                };
                self.emit(Event::RefreshSummary {
                    ticket: batch.ticket,
                    succeeded: batch.total - batch.failed,
                    failed: batch.failed,
                });
                self.done(batch.ticket, result);
                return;
            };
            if item.source.is_none()
                || batch
                    .targets
                    .as_ref()
                    .is_some_and(|ids| !ids.contains(&item.id))
            {
                continue;
            }
            if !self
                .state
                .profile(item.id)
                .is_ok_and(|live| live.source == item.source && Arc::ptr_eq(&live.yaml, &item.yaml))
            {
                // Never tag a replacement source as the one that failed.
                batch.failed += 1;
                continue;
            }
            match self.update_profile(0, item.id, None) {
                Ok(_) => {
                    batch.running.insert(item.id);
                }
                Err(error) => {
                    batch.failed += 1;
                    self.emit(Event::RefreshFailed(
                        item.id,
                        RefreshFailure::new(&error, false),
                    ));
                }
            }
        }
        self.batch = Some(batch);
    }
    fn update_profile(&mut self, ticket: u64, id: Uuid, once: Option<Once>) -> Result<Dispatch> {
        ensure!(self.batch.is_none(), msgid!("Update all in progress"));
        let profile = self.profile(id)?.clone();
        ensure!(!self.updating(id), msgid!("Already updating"));
        // Keep the unmodified source for refresh's stale-result check.
        let mut source = profile.source.clone().context(msgid!("No remote source"))?;
        let port = self.port();
        let mut verify = None;
        if let Some(route) = once {
            if let Once::Mihomo(expected) = route {
                ensure!(
                    expected != 0 && port == Some(expected),
                    msgid!("Start Mihomo first")
                );
                verify = Some((self.runtime.api()?.clone(), expected));
            }
            source.use_proxy = matches!(route, Once::Mihomo(_));
            source.system_proxy = matches!(route, Once::System);
        }
        if source.system_proxy {
            self.runtime.status().check_system_route()?;
        }
        let proxied = source.use_proxy || source.system_proxy;
        let result =
            self.submit_cancellable(ticket, Kind::Update(id, proxied), move |cancelled| {
                if let Some((api, expected)) = verify {
                    ensure!(
                        api.config()?.mixed_port == expected,
                        msgid!("Mihomo port changed")
                    );
                }
                let data = import::download_cancellable(&source, port, cancelled)?;
                Ok(Output::Updated(Box::new(profile), data))
            })?;
        self.emit(Event::Updating(id, true));
        self.cooldown.insert(id, Instant::now());
        Ok(result)
    }
    pub(super) fn updated(&mut self, profile: &Profile, data: Downloaded) -> Result<()> {
        let mut next = (*self.state).clone();
        let changed = data.yaml != profile.yaml.as_ref();
        import::refresh(next.profile_mut(profile.id)?, profile, data)?;
        if changed {
            next.profile_mut(profile.id)?.paused_providers = None;
        }
        let paused = changed
            && next
                .profile_mut(profile.id)?
                .review_dns(&self.state.network, false);
        let active = next.active == profile.id;
        if !active && changed {
            self.runtime.validate(&next, next.profile(profile.id)?)?;
        }
        self.commit(next, active && changed, false)?;
        if paused {
            self.emit(Event::Notice(DNS_PAUSED.into()));
        }
        Ok(())
    }
    pub(super) fn schedule(&mut self) {
        let time = now();
        let due: Vec<_> = self
            .state
            .profiles
            .iter()
            .filter_map(|p| {
                let minutes = p.source.as_ref()?.interval;
                (self.batch.is_none()
                    && p.next_refresh().is_some_and(|at| time >= at)
                    && !self.updating(p.id)
                    && self
                        .cooldown
                        .get(&p.id)
                        .is_none_or(|last| last.elapsed().as_secs() >= minutes.min(5) * 60))
                .then_some(p.id)
            })
            .take(4)
            .collect();
        for id in due {
            if let Err(err) = self.update_profile(0, id, None) {
                self.log(Level::Warning, &err.to_string());
            }
        }
        let hours = self.state.preferences.auto_backup_hours;
        if self.backup_activity == BackupActivity::Idle
            && hours != 0
            && self
                .backup_schedule
                .get_or_insert_with(|| vault::Schedule::load(&self.store.root))
                .due(time, hours)
        {
            let local = vault::local(&self.store.root);
            let state = self.state.clone();
            match self.submit(0, Kind::ScheduledBackup, move || {
                let snapshot =
                    local.create_automatic(&vault::snapshot(&state)?, Automatic::Scheduled)?;
                Ok(Output::ScheduledBackup(snapshot))
            }) {
                Ok(_) => self.backup_activity = BackupActivity::Other,
                Err(error) => {
                    self.record_backup(false);
                    self.done(0, Err(error));
                }
            }
        }
        let minutes = self.state.preferences.auto_delay_minutes;
        if self.runtime.status().running
            && minutes > 0
            && self.last_delay.elapsed().as_secs() >= minutes * 60
        {
            self.last_delay = Instant::now();
            let _ = self.delay(0, None);
        }
    }

    pub(super) fn record_backup(&mut self, created: bool) {
        if let Some(schedule) = &mut self.backup_schedule
            && let Err(error) = schedule.record(&self.store.root, now(), created)
        {
            self.log(Level::Warning, &format!("Backup schedule: {error}"));
        }
    }

    pub(super) fn snapshot_created(&mut self, snapshot: Snapshot) {
        match snapshot.entries {
            Ok(entries) => self.emit(Event::Backups {
                cloud: false,
                entries,
            }),
            Err(error) => self.log(Level::Warning, &format!("Backup retention: {error}")),
        }
    }

    fn backup(&mut self, ticket: u64, cloud: bool, action: Backup) -> Result<Dispatch> {
        ensure!(
            self.backup_activity == BackupActivity::Idle,
            msgid!("Backup operation in progress")
        );
        let root = self.store.root.clone();
        let state = self.state.clone();
        let remote = self.remote.clone();
        let deleting_local = !cloud && matches!(action, Backup::Delete(_));
        let dispatch = self.submit(ticket, Kind::Backup, move || {
            Ok(Output::Backup(
                cloud,
                vault::run(&root, remote, cloud, action, &state)?,
            ))
        })?;
        self.backup_activity = if deleting_local {
            BackupActivity::DeletingLocal
        } else {
            BackupActivity::Other
        };
        Ok(dispatch)
    }
    pub(super) fn vault_response(&mut self, cloud: bool, response: vault::Response) {
        match response {
            vault::Response::Connected(client, entries, remembered) => {
                self.remote = Some(client);
                self.emit(Event::WebDav {
                    connected: true,
                    remembered,
                });
                self.emit(Event::Backups {
                    cloud: true,
                    entries,
                });
            }
            vault::Response::Disconnected => {
                self.remote = None;
                self.emit(Event::WebDav {
                    connected: false,
                    remembered: false,
                });
                self.emit(Event::Backups {
                    cloud: true,
                    entries: vec![],
                });
            }
            vault::Response::Entries(entries) => self.emit(Event::Backups { cloud, entries }),
            vault::Response::Preview(next, warnings) => self.emit(Event::Restore(next, warnings)),
            vault::Response::Exported => self.emit(Event::Notice(msgid!("Backup exported").into())),
        }
    }
}

fn is_selector(group: &Group) -> bool {
    crate::controller::is_selector(&group.kind)
}

#[cfg(test)]
mod tests {
    use super::*;
    use jetclash_subscription::Usage;

    // Keep jobs inert until the edit commits. A nonblocking loopback listener
    // detects even an attempted TCP connection without serving any credentials.
    struct Queue {
        worker: Worker,
        jobs: async_channel::Receiver<Job>,
        messages: mpsc::Receiver<Message>,
        events: async_channel::Receiver<Event>,
        listener: std::net::TcpListener,
        id: Uuid,
        _dir: tempfile::TempDir,
    }

    impl Queue {
        fn new(active: bool) -> Result<Self> {
            let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
            listener.set_nonblocking(true)?;
            let dir = tempfile::tempdir()?;
            let (store, mut state) = Store::open(dir.path().into())?;
            state.preferences.start_core = false;
            state.preferences.auto_backup_hours = 0;
            let mut profile = Profile::local("Feed", "proxies: []");
            let id = profile.id;
            profile.updated = 1;
            profile.source = Some(crate::data::Source {
                url: format!("http://{}/feed", listener.local_addr()?),
                timeout_secs: 1,
                interval: 1,
                ..Default::default()
            });
            state.profiles.push(profile);
            if active {
                state.active = id;
            }
            let (tx, messages) = mpsc::sync_channel(8);
            let client = Client {
                tx,
                ticket: Default::default(),
                stopped: Default::default(),
            };
            let (events_tx, events) = async_channel::unbounded();
            let (pool, jobs) = async_channel::bounded(8);
            let worker = Worker::new(
                store,
                Arc::new(state),
                &client,
                events_tx,
                pool.clone(),
                pool,
            );
            Ok(Self {
                worker,
                jobs,
                messages,
                events,
                listener,
                id,
                _dir: dir,
            })
        }

        fn edit(&mut self, route: bool) -> Result<()> {
            let previous = self.worker.profile(self.id)?.clone();
            let mut profile = previous.clone();
            let source = profile.source.as_mut().unwrap();
            if route {
                source.use_proxy = !source.use_proxy;
            } else {
                source.url.push_str("/changed");
            }
            self.worker.handle(
                20,
                Command::Edit {
                    previous: Box::new(previous),
                    profile: Box::new(profile),
                },
            )?;
            Ok(())
        }

        fn drain_cancelled(&mut self) -> Result<Vec<Event>> {
            self.jobs.try_recv()?();
            let Message::Finish {
                ticket,
                generation,
                kind,
                cancelled,
                result,
            } = self.messages.try_recv()?
            else {
                bail!("expected completion")
            };
            assert!(result.is_err());
            self.worker.finish(
                ticket,
                generation,
                kind,
                cancelled.load(Ordering::Acquire),
                result,
            );
            assert!(
                matches!(self.listener.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock)
            );
            assert!(!self.worker.updating(self.id));
            assert!(self.worker.refresh_cancel.is_empty() && self.worker.batch.is_none());
            Ok(std::iter::from_fn(|| self.events.try_recv().ok()).collect())
        }
    }

    #[test]
    fn refresh_errors_keep_only_actionable_non_sensitive_details() {
        use jetclash_subscription::TransferError;
        for (error, expected) in [
            (TransferError::Timeout, RefreshReason::Message("Timeout")),
            (TransferError::Status(403), RefreshReason::Http(403)),
            (
                TransferError::Body,
                RefreshReason::Message("Could not read subscription"),
            ),
        ] {
            let error =
                anyhow::Error::new(error).context("https://example.invalid/private?key=secret");
            assert_eq!(RefreshFailure::new(&error, false).reason, expected);
        }
        let err = anyhow!("provider content: private values");
        assert_eq!(
            RefreshFailure::new(&err, true).reason,
            RefreshReason::Message("Could not apply subscription")
        );
        assert_eq!(
            RefreshFailure::new(&err, false).reason,
            RefreshReason::Message("Refresh failed")
        );
    }

    #[test]
    fn scoped_batch_excludes_hidden_profiles_and_rejects_stale_or_local_ids() -> Result<()> {
        let mut q = Queue::new(true)?;
        let local = q.worker.state.profiles[0].id;
        let mut visible = q.worker.state.active().clone();
        visible.id = Uuid::new_v4();
        let id = visible.id;
        visible.source.as_mut().unwrap().url.push_str("/other");
        let stale = q.worker.state.clone();
        Arc::make_mut(&mut q.worker.state).profiles.push(visible);
        let snapshot = q.worker.state.clone();
        for cmd in [
            Command::UpdateSelected(stale, HashSet::from([q.id])),
            Command::UpdateSelected(snapshot.clone(), HashSet::new()),
            Command::UpdateSelected(snapshot.clone(), HashSet::from([id, local])),
            Command::UpdateSelected(snapshot.clone(), HashSet::from([Uuid::new_v4()])),
        ] {
            assert!(q.worker.handle(3, cmd).is_err());
        }
        assert!(q.jobs.is_empty());
        q.worker
            .handle(4, Command::UpdateSelected(snapshot, HashSet::from([id])))?;
        assert!(q.worker.updating(id) && !q.worker.updating(q.id));
        q.worker.finish(
            0,
            0,
            Kind::Update(id, false),
            false,
            Err(jetclash_subscription::TransferError::Status(503).into()),
        );
        assert!(q.worker.batch.is_none());
        assert_eq!(q.jobs.len(), 1);
        let events: Vec<_> = std::iter::from_fn(|| q.events.try_recv().ok()).collect();
        assert!(matches!(&events[..], [
            Event::Updating(a,true), Event::Updating(b,false),
            Event::RefreshFailed(c, RefreshFailure{reason:RefreshReason::Http(503),..}),
            Event::RefreshSummary{ticket:4,succeeded:0,failed:1}, Event::Done(4, Err(_))
        ] if *a == id && *b == id && *c == id));
        Ok(())
    }

    #[test]
    fn losing_control_revokes_queued_routes_once_and_leaves_direct_refreshes_alone() -> Result<()> {
        let mut q = Queue::new(false)?;
        let before = CoreStatus {
            running: true,
            mixed: q.listener.local_addr()?.port(),
            instance: Some(Uuid::new_v4()),
            ..Default::default()
        };
        q.worker.publish_status(before.clone());
        let initial = q.worker.state.clone();
        q.worker.handle(1, Command::UpdateSystem(q.id, initial))?;
        let route = q.worker.route.clone();
        let transfers = q.worker.transfers.clone();
        let generation = q.worker.generation;
        let mut unavailable = before;
        unavailable.control_unavailable = true;
        unavailable.tun_unknown = true;
        q.worker.publish_status(unavailable.clone());
        assert!(
            route.load(Ordering::Acquire),
            "unverified proxy work is still live"
        );
        assert!(!transfers.load(Ordering::Acquire));
        assert_eq!(q.worker.generation, generation + 1);
        unavailable.system = true;
        q.worker.publish_status(unavailable);
        assert_eq!(q.worker.generation, generation + 1);
        let events = q.drain_cancelled()?;
        assert!(events.iter().any(|e| matches!(e, Event::Done(1, Err(_)))));
        assert!(
            events
                .iter()
                .any(|e| matches!(e, Event::Providers(rows) if rows.is_empty()))
        );
        Ok(())
    }

    #[test]
    fn unexpected_exit_before_the_next_tick_revokes_the_route_exactly_once() -> Result<()> {
        for (tun, tun_unknown, system, recovery, retry) in [
            (false, false, false, false, true),
            (false, false, true, true, false),
            (true, false, false, false, false),
            (false, true, false, false, false),
        ] {
            let mut q = Queue::new(false)?;
            Arc::make_mut(&mut q.worker.state).preferences.auto_restart = true;
            q.worker.publish_status(CoreStatus {
                running: true,
                tun,
                tun_unknown,
                system,
                mixed: q.listener.local_addr()?.port(),
                instance: Some(Uuid::new_v4()),
                ..Default::default()
            });
            q.worker
                .handle(1, Command::UpdateSystem(q.id, q.worker.state.clone()))?;
            q.worker.pending_reads.insert(Kind::Rules);
            let route = q.worker.route.clone();
            let generation = q.worker.generation;
            // A foreground command can observe the exit before the timer does.
            let stopped = CoreStatus {
                recovery,
                ..Default::default()
            };
            q.worker.publish_status(stopped.clone());
            q.worker.publish_status(stopped.clone());
            assert!(route.load(Ordering::Acquire), "dead listener still usable");
            assert_eq!(q.worker.generation, generation + 1);
            assert_eq!(q.worker.retry.is_some(), retry);
            assert!(q.worker.pending_reads.is_empty());
            assert_eq!(q.worker.last_status, stopped);
            let events = q.drain_cancelled()?;
            assert!(events.iter().any(|e| matches!(e, Event::Done(1, Err(_)))));
            assert_eq!(
                events
                    .iter()
                    .filter(|e| matches!(e, Event::Groups(rows) if rows.is_empty()))
                    .count(),
                1
            );
            assert!(
                events
                    .iter()
                    .any(|e| matches!(e, Event::Rules(rows) if rows.is_empty()))
            );
            assert!(
                events
                    .iter()
                    .any(|e| matches!(e, Event::Providers(rows) if rows.is_empty()))
            );
        }
        Ok(())
    }

    #[test]
    fn failed_system_restore_cancels_queued_system_requests_once() -> Result<()> {
        let mut q = Queue::new(false)?;
        let mut status = CoreStatus {
            running: true,
            system: true,
            mixed: q.listener.local_addr()?.port(),
            instance: Some(Uuid::new_v4()),
            ..Default::default()
        };
        q.worker.publish_status(status.clone());
        q.worker
            .handle(1, Command::UpdateSystem(q.id, q.worker.state.clone()))?;
        let route = q.worker.route.clone();
        let direct = q.worker.transfers.clone();
        let generation = q.worker.generation;
        status.system = false;
        status.recovery = true;
        q.worker.publish_status(status.clone());
        q.worker.publish_status(status);
        assert!(route.load(Ordering::Acquire));
        assert!(!direct.load(Ordering::Acquire));
        assert_eq!(q.worker.generation, generation + 1);
        let events = q.drain_cancelled()?;
        assert!(events.iter().any(|e| matches!(e, Event::Done(1, Err(_)))));
        Ok(())
    }

    #[test]
    fn malformed_bypass_cannot_be_saved_or_echoed() -> Result<()> {
        let mut q = Queue::new(false)?;
        let mut n = q.worker.state.network.clone();
        n.bypass = "localhost, https://private.example/credential".into();
        let result = q.worker.handle(2, Command::Network(Box::new(n)));
        let err = result
            .err()
            .context("Invalid list was accepted")?
            .to_string();
        assert!(
            err.contains('2') && !err.contains("private.example"),
            "{err}"
        );
        assert!(q.worker.state.network.bypass.is_empty());
        Ok(())
    }

    #[test]
    fn restore_rejects_stranded_inactive_rules_before_cancelling_work() -> Result<()> {
        let mut q = Queue::new(false)?;
        let current = q.worker.state.clone();
        let mut backup = (*current).clone();
        let body = "example.invalid\n";
        let row = serde_json::from_value(serde_json::json!({
            "snapshot": {
                "source": "github", "downloaded": 1, "body": body,
                "sha256": jetclash_updates::digest(body.as_bytes())
            },
            "enabled": true, "target": "MissingGroup", "placement": "first"
        }))?;
        backup.profile_mut(q.id)?.rule_library.push(row);
        let backup = State::decode(&backup.encode()?)?;
        let transfers = q.worker.transfers.clone();
        assert!(
            q.worker
                .handle(22, Command::Restore(Box::new(backup)))
                .is_err()
        );
        assert!(Arc::ptr_eq(&current, &q.worker.state));
        assert!(!transfers.load(Ordering::Acquire));
        assert!(q.events.is_empty());
        Ok(())
    }

    #[test]
    fn one_shot_uses_effective_route_and_preserves_stale_guards() -> Result<()> {
        let mut q = Queue::new(false)?;
        let initial = q.worker.state.clone();
        for command in [
            Command::UpdateMihomo(q.id, initial.clone(), 0),
            Command::UpdateMihomo(q.id, initial.clone(), 7890),
            Command::UpdateDirect(initial.active, initial.clone()),
        ] {
            assert!(q.worker.handle(1, command).is_err());
        }
        assert!(q.jobs.is_empty());
        q.worker
            .handle(1, Command::UpdateSystem(q.id, initial.clone()))?;
        assert!(
            q.worker
                .active
                .contains(&(Kind::Update(q.id, true), q.worker.generation))
        );
        // Cancel before the background job can inspect system settings.
        q.worker.route_changed();
        q.drain_cancelled()?;
        q.edit(true)?;
        assert!(
            q.worker
                .handle(2, Command::UpdateDirect(q.id, initial))
                .is_err()
        );
        let saved = q.worker.state.clone();
        q.worker
            .handle(3, Command::UpdateDirect(q.id, saved.clone()))?;
        assert!(
            q.worker
                .active
                .contains(&(Kind::Update(q.id, false), q.worker.generation))
        );
        assert!(q.worker.handle(4, Command::Update(None)).is_err());
        assert!(
            q.worker
                .handle(5, Command::UpdateSystem(q.id, saved))
                .is_err()
        );
        q.edit(false)?;
        q.drain_cancelled()?;
        Ok(())
    }

    #[test]
    fn direct_once_downloads_locally_without_replacing_saved_proxy() -> Result<()> {
        use std::io::{BufRead, BufReader, Write};
        let mut q = Queue::new(false)?;
        let state = Arc::make_mut(&mut q.worker.state);
        let profile = state.profile_mut(q.id)?;
        profile.yaml = "proxies: []\nrules: ['MATCH,DIRECT']\n".into();
        let src = profile.source.as_mut().unwrap();
        src.use_proxy = true;
        src.interval = 0;
        src.paused_interval = Some(90);
        src.trusted_redirect_hosts = vec!["cdn.example.com".into()];
        src.user_agent = "JetClash-test".into();
        let mut expected = src.clone();
        let body = profile.yaml.clone();
        q.worker
            .handle(1, Command::UpdateDirect(q.id, q.worker.state.clone()))?;
        let job = q.jobs.try_recv()?;
        let task = std::thread::spawn(job);
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut stream = loop {
            match q.listener.accept() {
                Ok((stream, _)) => break stream,
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < deadline =>
                {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(e) => return Err(e.into()),
            }
        };
        stream.set_nonblocking(false)?;
        stream.set_read_timeout(Some(Duration::from_secs(2)))?;
        let mut lines = BufReader::new(&stream).lines();
        assert!(lines.next().unwrap()?.starts_with("GET /feed HTTP/"));
        let mut agent = false;
        for line in lines {
            let line = line?;
            if line.is_empty() {
                break;
            }
            agent |= line.eq_ignore_ascii_case("User-Agent: JetClash-test");
        }
        assert!(agent);
        write!(
            stream,
            "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\nSubscription-Userinfo: download=42; total=100\r\nProfile-Update-Interval: 2\r\n\r\n{body}",
            body.len()
        )?;
        task.join().unwrap();
        let Message::Finish {
            ticket,
            generation,
            kind,
            cancelled,
            result,
        } = q.messages.try_recv()?
        else {
            bail!("expected completion")
        };
        assert_eq!(kind, Kind::Update(q.id, false));
        q.worker.finish(
            ticket,
            generation,
            kind,
            cancelled.load(Ordering::Acquire),
            result,
        );
        let live = q.worker.profile(q.id)?;
        expected.refreshed = Some(live.updated);
        expected.usage = Some(Usage {
            download: 42,
            total: 100,
            ..Default::default()
        });
        assert!(live.source.as_ref() == Some(&expected));
        assert!(live.next_refresh().is_none());
        Ok(())
    }

    #[test]
    fn selection_is_atomic_and_drag_requires_live_snapshot() -> Result<()> {
        use jetclash_backup::Backups;
        let mut q = Queue::new(false)?;
        let extra = Profile::local("Extra", crate::data::STARTER);
        let other = extra.id;
        Arc::make_mut(&mut q.worker.state).profiles.push(extra);
        let old = q.worker.state.clone();
        let active = old.active;
        for ids in [
            HashSet::new(),
            HashSet::from([active, q.id]),
            HashSet::from([q.id, Uuid::new_v4()]),
        ] {
            assert!(
                q.worker
                    .handle(1, Command::DeleteSelected(old.clone(), ids))
                    .is_err()
            );
        }
        assert!(Arc::ptr_eq(&old, &q.worker.state));
        q.worker
            .handle(2, Command::MoveOnto(old.clone(), other, active))?;
        assert_eq!(q.worker.state.profiles[0].id, other);
        assert_eq!(q.worker.state.active, active);
        assert!(
            q.worker
                .handle(3, Command::MoveOnto(old.clone(), active, other))
                .is_err()
        );
        let ids = HashSet::from([q.id, other]);
        assert!(
            q.worker
                .handle(4, Command::DeleteSelected(old, ids.clone()))
                .is_err()
        );
        let current = q.worker.state.clone();
        let delete = Command::DeleteSelected(current.clone(), ids);
        let blocked = q.worker.store.root.join("backups");
        std::fs::write(&blocked, b"blocked")?;
        assert!(q.worker.handle(5, delete.clone()).is_err());
        assert!(Arc::ptr_eq(&current, &q.worker.state));
        std::fs::remove_file(blocked)?;
        q.worker.handle(6, Command::UpdateDirect(q.id, current))?;
        q.worker.handle(7, delete)?;
        q.drain_cancelled()?;
        assert_eq!(q.worker.state.profiles.len(), 1);
        assert_eq!(q.worker.state.active, active);
        assert_eq!(vault::local(&q.worker.store.root).list()?.len(), 1);
        Ok(())
    }

    #[test]
    fn scheduled_backup_records_completion_and_retries_without_duplicate_jobs() -> Result<()> {
        use jetclash_backup::Backups;
        let mut q = Queue::new(false)?;
        let state = Arc::make_mut(&mut q.worker.state);
        state.profile_mut(q.id)?.source = None;
        state.preferences.auto_backup_hours = 1;
        state.network.controller_secret = Uuid::new_v4().simple().to_string();
        let root = q.worker.store.root.clone();
        let blocked = root.join("backups");
        std::fs::write(&blocked, b"blocked")?;
        for success in [false, true] {
            q.worker.schedule();
            q.worker.schedule();
            assert_eq!(q.jobs.len(), 1);
            assert!(vault::Schedule::load(&root).due(now(), 1));
            q.jobs.try_recv()?();
            let Message::Finish {
                ticket,
                generation,
                kind,
                result,
                ..
            } = q.messages.try_recv()?
            else {
                bail!("expected scheduled backup completion")
            };
            assert_eq!(kind, Kind::ScheduledBackup);
            assert_eq!(result.is_ok(), success);
            q.worker.finish(ticket, generation, kind, false, result);
            assert!(q.worker.backup_activity == BackupActivity::Idle);
            q.worker.schedule();
            assert!(q.jobs.is_empty());
            let mut schedule = vault::Schedule::load(&root);
            assert!(!schedule.due(now(), 1));
            assert_eq!(schedule.due(now() + 301, 1), !success);
            if !success {
                std::fs::remove_file(&blocked)?;
                schedule.record(&root, now() - 301, false)?;
                q.worker.backup_schedule = None;
            }
        }
        let state = (*q.worker.state).clone();
        q.worker.commit(state, false, true)?;
        let entries = vault::local(&root).list()?;
        assert_eq!(entries.len(), 1);
        assert!(entries[0].name.contains("-auto-scheduled-"));
        let archive = vault::local(&root).restore(&entries[0].name)?;
        let mut portable = (*q.worker.state).clone();
        assert!(!portable.network.controller_secret.is_empty());
        portable.network.controller_secret.clear();
        assert!(
            archive == portable.encode()?,
            "scheduled backup included local credentials"
        );
        Ok(())
    }

    #[test]
    fn queued_local_delete_blocks_reuse_until_completion() -> Result<()> {
        use jetclash_backup::Backups;
        let mut q = Queue::new(false)?;
        let local = vault::local(&q.worker.store.root);
        let original = q.worker.state.encode()?;
        let saved = local
            .create_automatic(&original, Automatic::Scheduled)?
            .entries?;
        q.worker
            .backup(1, false, Backup::Delete(saved[0].name.clone()))?;
        let mut next = (*q.worker.state).clone();
        next.profile_mut(q.id)?.source = None;
        let error = q.worker.commit(next.clone(), false, true).unwrap_err();
        assert!(error.to_string().contains("Backup operation in progress"));
        assert_eq!(q.worker.state.encode()?, original);
        q.jobs.try_recv()?();
        let Message::Finish {
            ticket,
            generation,
            kind,
            result,
            ..
        } = q.messages.try_recv()?
        else {
            bail!("expected delete completion")
        };
        assert!(result.is_ok());
        q.worker.finish(ticket, generation, kind, false, result);
        assert!(local.list()?.is_empty());
        q.worker.commit(next, false, true)?;
        let entries = local.list()?;
        assert_eq!(entries.len(), 1);
        assert_eq!(local.restore(&entries[0].name)?, original);
        Ok(())
    }

    #[test]
    fn rejected_scheduled_backup_is_throttled_across_restart() -> Result<()> {
        let mut q = Queue::new(false)?;
        let state = Arc::make_mut(&mut q.worker.state);
        state.profile_mut(q.id)?.source = None;
        state.preferences.auto_backup_hours = 1;
        q.jobs.close();
        q.worker.schedule();
        assert!(q.worker.backup_activity == BackupActivity::Idle);
        let schedule = vault::Schedule::load(&q.worker.store.root);
        assert!(!schedule.due(now(), 1));
        assert!(schedule.due(now() + 301, 1));
        Ok(())
    }

    #[test]
    fn queued_refresh_is_revoked_before_io_and_drains_once() -> Result<()> {
        for active in [false, true] {
            for mode in ["single", "batch", "scheduled"] {
                for change in ["url", "route", "delete"] {
                    let mut q = Queue::new(active)?;
                    match mode {
                        "scheduled" => q.worker.schedule(),
                        "batch" => {
                            q.worker.handle(1, Command::Update(None))?;
                        }
                        _ => {
                            q.worker.handle(1, Command::Update(Some(q.id)))?;
                        }
                    }
                    assert_eq!(q.jobs.len(), 1);
                    match change {
                        "route" => {
                            q.edit(true)?;
                            q.edit(true)?; // restoring the old route cannot revive the job
                        }
                        "delete" if active => {
                            // Simulate active deletion without invoking the engine validator.
                            let mut next = (*q.worker.state).clone();
                            next.active = next.profiles[0].id;
                            next.profiles.retain(|p| p.id != q.id);
                            q.worker.publish(next);
                        }
                        "delete" => {
                            q.worker.handle(2, Command::Delete(q.id))?;
                        }
                        _ => q.edit(false)?,
                    }
                    assert!(q.worker.handle(3, Command::Update(Some(q.id))).is_err());
                    let events = q.drain_cancelled()?;
                    let flags: Vec<_> = events
                        .iter()
                        .filter_map(|e| match e {
                            Event::Updating(id, flag) if *id == q.id => Some(*flag),
                            _ => None,
                        })
                        .collect();
                    assert_eq!(flags, [true, false]);
                    assert!(
                        !events
                            .iter()
                            .any(|e| matches!(e, Event::RefreshFailed(..) | Event::Error(_)))
                    );
                    assert_eq!(
                        events
                            .iter()
                            .filter(|e| matches!(e, Event::Done(1, Err(_))))
                            .count(),
                        usize::from(mode != "scheduled")
                    );
                    if change != "delete" {
                        q.worker.handle(4, Command::Update(Some(q.id)))?;
                        assert_eq!(q.jobs.len(), 1);
                    }
                }
            }
        }
        Ok(())
    }

    #[test]
    fn cancelled_proxy_job_skips_work_and_failed_enqueue_leaves_no_flag() -> Result<()> {
        let mut q = Queue::new(false)?;
        q.edit(true)?;
        let kind = Kind::Update(q.id, true);
        q.worker
            .submit_cancellable(1, kind, |_| panic!("obsolete proxy request ran"))?;
        q.edit(true)?;
        q.drain_cancelled()?;
        q.worker.pool.close();
        assert!(q.worker.handle(2, Command::Update(Some(q.id))).is_err());
        assert!(!q.worker.updating(q.id));
        assert!(q.worker.refresh_cancel.is_empty());
        assert!(q.events.is_empty());
        Ok(())
    }

    #[test]
    fn in_flight_success_after_route_edit_cannot_publish_or_cancel_sibling() -> Result<()> {
        let mut q = Queue::new(false)?;
        let before = q.worker.profile(q.id)?.clone();
        let mut sibling = before.clone();
        sibling.id = Uuid::new_v4();
        let other = sibling.id;
        Arc::make_mut(&mut q.worker.state).profiles.push(sibling);
        q.worker.handle(1, Command::Update(Some(q.id)))?;
        q.worker.handle(2, Command::Update(Some(other)))?;
        q.edit(true)?;
        q.edit(true)?;
        assert!(!q.worker.refresh_cancel[&other].load(Ordering::Acquire));
        let data = Downloaded {
            yaml: before.yaml.to_string(),
            name: None,
            interval_minutes: None,
            usage: None,
            web_page: Some("https://example.invalid/new".into()),
        };
        let kind = Kind::Update(q.id, false);
        q.worker.finish(
            1,
            0,
            kind,
            false,
            Ok(Output::Updated(Box::new(before.clone()), data)),
        );
        q.worker
            .finish(1, 0, kind, false, Err(anyhow!("duplicate completion")));
        assert!(q.worker.profile(q.id)? == &before);
        assert!(q.worker.updating(other) && !q.worker.updating(q.id));
        let events: Vec<_> = std::iter::from_fn(|| q.events.try_recv().ok()).collect();
        assert_eq!(
            events
                .iter()
                .filter(|e| matches!(e, Event::Done(1, Err(_))))
                .count(),
            1
        );
        assert!(!events.iter().any(|e| matches!(e, Event::RefreshFailed(..))));
        Ok(())
    }

    #[test]
    fn restore_boundary_cancels_queued_import_before_io() -> Result<()> {
        let mut q = Queue::new(false)?;
        let url = q.worker.profile(q.id)?.source.as_ref().unwrap().url.clone();
        q.worker
            .handle(1, Command::Import(Import::new(import::Input::Text(url))))?;
        q.worker.cancel_transfers();
        q.worker.reloaded();
        let events = q.drain_cancelled()?;
        assert!(events.iter().any(|e| matches!(e, Event::Done(1, Err(_)))));
        Ok(())
    }

    #[test]
    fn paused_schedule_belongs_only_to_the_migrated_url() -> Result<()> {
        let mut old = Profile::local("Test", "proxies: []");
        old.source = Some(serde_json::from_value(serde_json::json!({
            "url": "https://example.invalid/a", "paused_interval": 60, "timeout_secs": 20,
            "web_page": "https://example.invalid/home"
        }))?);
        let mut edit = old.clone();
        edit.source.as_mut().unwrap().url.push_str("/new");
        retain_edit_history(&mut edit, &old);
        assert_eq!(edit.next_refresh(), None);
        let source = edit.source.unwrap();
        assert_eq!(source.paused_interval, None);
        assert!(source.web_page.is_none());
        Ok(())
    }

    #[test]
    fn provider_marker_survives_notes_but_not_source_or_document_changes() -> Result<()> {
        let (state, _) = crate::migration::convert(jetclash_backup::VergeData {
            profiles: serde_json::json!({"items": [{
                "uid":"A","type":"remote","name":"Feed","url":"https://example.invalid/feed"
            }]}),
            files: [(
                "A.yaml".into(),
                "rule-providers: {rules: {interval: 60}}".into(),
            )]
            .into(),
            verge: serde_json::json!({}),
            clash: serde_json::json!({}),
            dns: None,
        })?;
        let old = state.active();
        for change in 0..4 {
            let mut edit = old.clone();
            match change {
                0 => edit.description = "new notes".into(),
                1 => edit.source.as_mut().unwrap().url.push_str("/other"),
                2 => edit.yaml = "rules: []".into(),
                _ => edit.enhancement.merge = "rule-providers: {}".into(),
            }
            retain_edit_history(&mut edit, old);
            assert_eq!(edit.has_paused_providers(), change == 0);
        }
        let mut edit = old.clone();
        state.resume_providers(&mut edit)?;
        retain_edit_history(&mut edit, old);
        assert!(!edit.has_paused_providers());
        assert!(old.has_paused_providers());
        Ok(())
    }

    #[test]
    fn legacy_edits_preserve_download_history_only_for_the_same_url() -> Result<()> {
        let mut old = Profile::local("Test", "proxies: []");
        old.updated = 42;
        old.source = Some(serde_json::from_value(serde_json::json!({
            "url": "https://example.invalid/a", "interval": 2, "timeout_secs": 10,
            "web_page": "https://example.invalid/home",
            "usage": {"upload": 1, "download": 5, "total": 0}
        }))?);
        assert_eq!(old.last_refresh(), Some(42));
        assert_eq!(old.next_refresh(), Some(162));

        let mut edit = old.clone();
        edit.description = "Notes".into();
        edit.yaml = old.yaml.to_string().into();
        edit.source.as_mut().unwrap().usage = None;
        edit.source.as_mut().unwrap().web_page = None;
        retain_edit_history(&mut edit, &old);
        assert!(edit.source == old.source && Arc::ptr_eq(&edit.yaml, &old.yaml));

        edit.yaml = "proxies: []\n".into();
        retain_edit_history(&mut edit, &old);
        assert!(edit.updated > 42);
        assert_eq!(edit.last_refresh(), Some(42));
        assert_eq!(edit.next_refresh(), Some(162));
        let usage = |p: &Profile| p.source.as_ref()?.usage.clone();
        assert_eq!(usage(&edit), usage(&old));

        let mut replacement = edit.clone();
        replacement.source.as_mut().unwrap().url.push_str("/new");
        retain_edit_history(&mut replacement, &edit);
        assert_eq!(replacement.last_refresh(), None);
        assert_eq!(replacement.next_refresh(), Some(replacement.updated + 120));
        assert_eq!(usage(&replacement), None);
        assert!(replacement.source.as_ref().unwrap().web_page.is_none());

        let mut stale = replacement.clone();
        stale.source.as_mut().unwrap().usage = Some(Usage::default());
        stale.yaml = "proxies: []".into();
        retain_edit_history(&mut stale, &replacement);
        assert_eq!(stale.last_refresh(), None);
        assert_eq!(usage(&stale), None);
        Ok(())
    }

    #[test]
    fn script_logs_command_emits_empty_and_formatted_detail_events() -> Result<()> {
        let mut q = Queue::new(true)?;
        q.worker.handle(1, Command::ScriptLogs(q.id))?;
        match q.events.try_recv()? {
            Event::Detail(title, body) => {
                assert_eq!(title, "Script output");
                assert_eq!(body, "No script output.");
            }
            _ => anyhow::bail!("expected Event::Detail"),
        }
        let state = Arc::make_mut(&mut q.worker.state);
        state.global.script = "function main(config) { console.info('g1'); return config; }".into();
        state.profile_mut(q.id)?.enhancement.script =
            "function main(config) { console.error('p1'); return config; }".into();
        q.worker.handle(2, Command::ScriptLogs(q.id))?;
        match q.events.try_recv()? {
            Event::Detail(title, body) => {
                assert_eq!(title, "Script output");
                assert_eq!(body, "[global:info] g1\n[profile:error] p1");
            }
            _ => anyhow::bail!("expected Event::Detail"),
        }
        assert!(q.jobs.is_empty());
        Ok(())
    }
}
