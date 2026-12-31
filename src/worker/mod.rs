//! Serialized control plane with bounded queues. GPUI owns only view state.
//! Long reads, transfers and tests hand results back with a generation; a
//! result from a previous route must never update the current dashboard.
mod activation;
mod app_update;
mod background;
mod cleanup;
mod core_updates;
mod impact;
#[cfg(test)]
mod install_tests;
mod memory;
mod profiles;
mod providers;
mod routing;

pub use activation::SUPERSEDED as PROFILE_SUPERSEDED;
pub use app_update::{UpdateLease, UpdateSession};
pub use core_updates::{CoreProgress, CoreTarget, InstallPhase};
pub use impact::{RuleChange, RuleImpact};
pub use profiles::{RefreshFailure, RefreshReason};

use crate::{
    controller::{Connections, Group, Provider, RuleTable},
    data::{Mode, Network, Preferences, Profile, State, Store, now},
    display::Delay,
    runtime::{
        CoreStatus, Mihomo,
        import::Import,
        log::{Journal, Level, Record, scrub},
        update,
        vault::{self, Backup},
    },
};
use anyhow::{Context, Result, anyhow, bail, ensure};
use jetclash_backup::{Automatic, Entry, Snapshot, WebDav};
use jetclash_diagnostics::{Check, Interface, IpInfo, ai};
use jetclash_enhance::Enhancement;
use jetclash_subscription::Downloaded;
use std::{
    collections::{HashMap, HashSet, VecDeque},
    path::PathBuf,
    sync::{
        Arc, Weak,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
use uuid::Uuid;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub enum Watch {
    #[default]
    Home,
    Proxies,
    Profiles,
    Connections,
    Traffic,
    Rules,
    Logs,
    Tests,
    Settings,
    Hidden,
}

#[derive(Clone, PartialEq, Eq, Hash)]
pub enum Probe {
    Ip,
    Ai(ai::Request),
    Media(Option<String>),
    /// Stable site ID, or all sites in preference order.
    Sites(Option<String>),
    Via(TestPath, Diagnostic),
    Interfaces,
    System,
    CoreRelease,
    HostProxy,
}

/// Capture the displayed listener at dispatch so a queued test cannot
/// silently change between a local proxy and a direct connection.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, serde::Serialize, serde::Deserialize)]
pub enum TestPath {
    Auto(Option<u16>),
    Direct,
    System,
    Mihomo(Option<u16>),
}

#[derive(Clone, PartialEq, Eq, Hash)]
pub enum Diagnostic {
    Ip,
    Ai(ai::Request),
    Media(Option<String>),
    Sites(Option<String>, Vec<crate::data::TestSite>),
}

#[derive(Clone)]
pub struct DelayTarget {
    profile: Uuid,
    yaml: Arc<str>,
    group: Arc<str>,
    url: Arc<str>,
    timeout: u64,
}

impl DelayTarget {
    pub fn new(state: &State, group: &Group) -> Self {
        Self {
            profile: state.active,
            yaml: state.active().yaml.clone(),
            group: group.name.as_str().into(),
            url: group.latency_url(state).into(),
            timeout: state.preferences.timeout_ms,
        }
    }

    fn resolve<'a>(&self, state: &State, groups: &'a [Group]) -> Result<&'a Group> {
        groups
            .iter()
            .find(|g| {
                g.name == self.group.as_ref()
                    && self.profile == state.active
                    && Arc::ptr_eq(&self.yaml, &state.active().yaml)
                    && self.timeout == state.preferences.timeout_ms
                    && self.url.as_ref() == g.latency_url(state)
            })
            .context(msgid!("Refresh group before switching"))
    }
}

type DelayRow = (Arc<str>, String, Delay);

#[derive(Clone)]
pub enum Command {
    Start,
    Stop,
    /// Only the confirming window owns the handoff, through launch and quit.
    StopForUpdate(Weak<UpdateLease>),
    /// Abort before handing control to the installer, using the same lease.
    ResumeAfterUpdate(Arc<UpdateLease>),
    Restart,
    /// Explicit confirmation of the last manual CoreOffer. Consumed on submission.
    InstallCore {
        offer: update::Offer,
        expected: Box<CoreTarget>,
        progress: CoreProgress,
    },
    /// Explicit user request for the previous stable engine.
    RollbackCore(Box<CoreTarget>),
    /// Discard a broken local selection while the normal core is stopped.
    ResetCore(Box<CoreTarget>),
    Reactivate,
    Mode(Mode),
    LogLevel(String),
    System(bool),
    /// None only inspects our own helper. No registration action is implicit.
    TunService(Option<jetclash_tun::Action>),
    Tun {
        enabled: bool,
        snapshot: Arc<State>,
        expected: Box<CoreStatus>,
    },
    Network(Box<Network>),
    ProfileDns {
        expected: Arc<State>,
        enabled: bool,
        yaml: String,
    },
    Forwards(Arc<State>, Vec<crate::data::PortForward>),
    Preferences(Box<Preferences>),
    Select {
        group: String,
        node: Option<String>,
    },
    Delay(DelayTarget, Vec<String>),
    GroupTestUrl(DelayTarget, String),
    CancelDelay,
    Close(Option<String>),
    Refresh,
    FetchRules {
        snapshot: Arc<State>,
        id: &'static str,
        via: Option<(Uuid, u16)>,
        cancel: Arc<AtomicBool>,
    },
    ApplyRules(
        Arc<State>,
        Vec<crate::rules::Binding>,
        Option<crate::rules::Approval>,
    ),
    PreviewImpact(Arc<RuleChange>, Arc<AtomicBool>),
    ApplyImpact(Arc<RuleImpact>),
    CheckImpact(Arc<RuleImpact>, Arc<AtomicBool>),
    UndoImpact(Arc<RuleImpact>),
    UpdateProvider(String, bool),
    UpdateProviders(Vec<String>, bool),
    HealthcheckProvider(String),
    UpdateGeo,
    FlushDns,
    Dashboard(String),
    Import(Import),
    Edit {
        profile: Box<Profile>,
        previous: Box<Profile>,
    },
    EditConnectionRule {
        previous: Box<Profile>,
        rules: String,
    },
    Activate(Uuid),
    Delete(Uuid),
    Duplicate(Uuid),
    Move(Uuid, usize),
    Update(Option<Uuid>),
    /// A filtered or retry-only batch must still refer to the displayed sources.
    UpdateSelected(Arc<State>, HashSet<Uuid>),
    UpdateDirect(Uuid, Arc<State>),
    UpdateMihomo(Uuid, Arc<State>, u16),
    UpdateSystem(Uuid, Arc<State>),
    DeleteSelected(Arc<State>, HashSet<Uuid>),
    MoveOnto(Arc<State>, Uuid, Uuid),
    Enhance(Option<Uuid>, Box<Enhancement>),
    Chain(Uuid, Option<Vec<String>>),
    ConnectChain {
        id: Uuid,
        hops: Vec<String>,
        group: String,
    },
    Preview(Uuid),
    ScriptLogs(Uuid),
    Validate(Uuid),
    Export(Uuid, PathBuf),
    Backup {
        cloud: bool,
        action: Backup,
    },
    Restore(Box<State>),
    Probe(Probe),
    Watch(Watch, bool),
}

pub enum Event {
    /// Initial route (including a possible update resume) is now settled.
    StartupComplete,
    UpdateTun(jetclash_tun::Status),
    State(Arc<State>),
    Core(CoreStatus),
    /// The persisted selection may differ from the running version.
    CoreUpdateStatus(Option<update::Status>),
    CoreAvailable(String),
    CoreCurrent(String),
    CoreSelected(String),
    CoreProgress(u64),
    /// Only an explicit check can open an installation confirmation.
    CoreOffer(update::Offer),
    Traffic(u64, Connections),
    Groups(Arc<Vec<Group>>),
    Selection(String, Option<String>),
    Rules(Arc<RuleTable>),
    RulePreview(u64, Arc<crate::rules::Snapshot>),
    RuleImpact(u64, Arc<RuleImpact>),
    /// A route mutation can start and fail without publishing a new state.
    ImpactExpired,
    Providers(Arc<Vec<Provider>>),
    ProviderProgress {
        ticket: u64,
        rules: bool,
        done: usize,
        total: usize,
        failed: Vec<String>,
    },
    Logs(Vec<Record>),
    Delays(Vec<DelayRow>),
    Testing(bool),
    Updating(Uuid, bool),
    RetryImport(u64),
    /// Failure time and a safe reason for a still-current subscription.
    RefreshFailed(Uuid, RefreshFailure),
    RefreshSummary {
        ticket: u64,
        succeeded: usize,
        failed: usize,
    },
    Ip(IpInfo),
    Ai(Vec<ai::Finding>),
    Media(Vec<Check>),
    Sites(Vec<(String, Result<u64, String>)>),
    Interfaces(Vec<Interface>),
    TunService(Option<jetclash_tun::Action>, jetclash_tun::Status),
    Detail(String, String),
    Yaml(String, String),
    Dashboard(String),
    Backups {
        cloud: bool,
        entries: Vec<Entry>,
    },
    WebDav {
        connected: bool,
        remembered: bool,
    },
    Restore(Box<State>, Vec<String>),
    Notice(String),
    Error(String),
    Done(u64, Result<(), String>),
}

enum Output {
    Event(Event),
    Adapter(Uuid, Option<bool>),
    Imported(Box<Profile>, bool),
    Updated(Box<Profile>, Downloaded),
    CoreChecked(update::Offer),
    CoreDownloaded(update::Prepared, Box<CoreTarget>, CoreProgress),
    Backup(bool, vault::Response),
    ScheduledBackup(Snapshot),
    ProvidersUpdated(bool, usize, Vec<String>),
    #[cfg(any(target_os = "macos", windows))]
    ProviderSnapshots(Box<crate::runtime::ProviderTransfers>, usize, Vec<String>),
    Refresh,
    Nothing,
}

#[derive(Debug, Clone, Copy, Hash, PartialEq, Eq)]
enum Kind {
    Poll,
    Adapter,
    Groups,
    Rules,
    Providers,
    Delays,
    Update(Uuid, bool),
    Import,
    ProxyImport,
    RetryImport,
    Backup,
    ScheduledBackup,
    Maintenance,
    UpdateProviders(bool),
    FetchRules,
    Impact,
    Probe,
    StartupCheck,
    CoreCheck,
    CoreDownload,
    TunService,
    Read,
}
impl Kind {
    fn recurring(self) -> bool {
        matches!(
            self,
            Self::Poll | Self::Groups | Self::Rules | Self::Providers | Self::Adapter
        )
    }
}

enum Message {
    Run(u64, Command),
    Cleanup(u64, Result<VecDeque<String>>),
    ForwardCleanup(Uuid, Result<Vec<String>>),
    Finish {
        ticket: u64,
        generation: u64,
        kind: Kind,
        cancelled: Arc<AtomicBool>,
        result: Result<Output>,
    },
    Delay(u64, DelayRow),
    ProviderProgress(u64, Event),
    Wake,
}
type Job = Box<dyn FnOnce() + Send + 'static>;

fn pool(
    name: &str,
    threads: usize,
    capacity: usize,
    stopped: &Arc<AtomicBool>,
) -> Result<async_channel::Sender<Job>> {
    let (pool, jobs) = async_channel::bounded::<Job>(capacity);
    for i in 0..threads {
        let (stop, jobs) = (stopped.clone(), jobs.clone());
        thread::Builder::new()
            .name(format!("jet-{name}-{i}"))
            .spawn(move || {
                while let Ok(job) = jobs.recv_blocking() {
                    if stop.load(Ordering::Acquire) {
                        break;
                    }
                    job();
                }
            })?;
    }
    Ok(pool)
}

#[derive(Clone)]
pub struct Client {
    tx: mpsc::SyncSender<Message>,
    ticket: Arc<AtomicU64>,
    stopped: Arc<AtomicBool>,
}
impl Client {
    pub fn send(&self, cmd: Command) -> Result<u64> {
        ensure!(
            !self.stopped.load(Ordering::Acquire),
            msgid!("Control worker stopped")
        );
        let ticket = self.ticket.fetch_add(1, Ordering::Relaxed);
        self.tx
            .try_send(Message::Run(ticket, cmd))
            .map_err(|err| match err {
                mpsc::TrySendError::Full(_) => {
                    anyhow!(msgid!("Too many pending actions"))
                }
                mpsc::TrySendError::Disconnected(_) => {
                    anyhow!(msgid!("Control worker stopped"))
                }
            })?;
        Ok(ticket)
    }
}

pub struct Shutdown {
    stopped: Arc<AtomicBool>,
    tx: mpsc::SyncSender<Message>,
    events: async_channel::Sender<Event>,
    exited: mpsc::Receiver<()>,
    handle: Option<JoinHandle<()>>,
}
impl Shutdown {
    pub fn stop(&mut self) {
        self.stopped.store(true, Ordering::Release);
        self.events.close();
        let _ = self.tx.try_send(Message::Wake);
        if let Some(worker) = self.handle.take() {
            // Closing events unblocks a backpressured publisher. A synchronous
            // controller call may still be inside its own timeout. In that
            // case leave cleanup and the store lock with its sole owner.
            if !matches!(
                self.exited.recv_timeout(Duration::from_secs(4)),
                Err(mpsc::RecvTimeoutError::Timeout)
            ) {
                let _ = worker.join();
            }
        }
    }
}
impl Drop for Shutdown {
    fn drop(&mut self) {
        self.stop();
    }
}

pub struct Worker {
    store: Store,
    state: Arc<State>,
    runtime: Mihomo,
    tx: mpsc::SyncSender<Message>,
    events: async_channel::Sender<Event>,
    pool: async_channel::Sender<Job>,
    monitor: async_channel::Sender<Job>,
    memory: memory::Fallback,
    active: HashSet<(Kind, u64)>,
    // Unlike active (coalescing), retain every non-monitor ticket, including
    // cancelled work whose terminal message has yet to reach the control loop.
    inflight: HashSet<(u64, u64, Kind)>,
    install: Weak<UpdateLease>,
    // One entry per queued or in-flight subscription until Finish drains it.
    refresh_cancel: HashMap<Uuid, Arc<AtomicBool>>,
    core_updates: core_updates::Protocol,
    pending_reads: HashSet<Kind>,
    batch: Option<profiles::Batch>,
    provider_tickets: HashMap<bool, u64>,
    // Even after a ticket is cancelled, a PUT may still be draining. Rule
    // comparisons must wait for the actual mutation jobs to finish.
    pending_mutations: usize,
    impact_epoch: Arc<AtomicBool>,
    cleanup: Option<cleanup::Batch>,
    forward_cleanup: Option<(Uuid, cleanup::Batch)>,
    route: Arc<AtomicBool>,
    transfers: Arc<AtomicBool>,
    stopped: Arc<AtomicBool>,
    generation: u64,
    cancel: Arc<AtomicBool>,
    pending_delays: Vec<DelayRow>,
    auto_delay_on_groups: bool,
    watch: Watch,
    focused: bool,
    journal: Journal,
    pending_logs: Vec<Record>,
    sample_anchor: Instant,
    last_groups: Instant,
    last_adapter: Instant,
    last_guard: Instant,
    last_delay: Instant,
    last_schedule: Instant,
    backup_schedule: Option<vault::Schedule>,
    last_status: CoreStatus,
    retry: Option<Instant>,
    crashes: VecDeque<Instant>,
    failures: usize,
    cooldown: HashMap<Uuid, Instant>,
    remote: Option<Arc<WebDav>>,
    backup_activity: BackupActivity,
    groups: Arc<Vec<Group>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BackupActivity {
    Idle,
    DeletingLocal,
    Other,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Change {
    Edit,
    Protected,
    Restore,
}

impl Worker {
    pub fn spawn(
        store: Store,
        state: Arc<State>,
    ) -> Result<(Client, async_channel::Receiver<Event>, Shutdown)> {
        Self::spawn_with_update(store, state, None)
    }

    pub fn spawn_with_update(
        store: Store,
        state: Arc<State>,
        resume: Option<UpdateSession>,
    ) -> Result<(Client, async_channel::Receiver<Event>, Shutdown)> {
        let (tx, rx) = mpsc::sync_channel(256);
        let (events, receive) = async_channel::bounded(160);
        let stopped = Arc::new(AtomicBool::new(false));
        // At most one outstanding read of each kind. Transfers, diagnostics
        // and maintenance must never occupy both controller readers.
        let monitor = pool("monitor", 2, 4, &stopped)?;
        let pool = pool("io", 4, 48, &stopped)?;
        let client = Client {
            tx: tx.clone(),
            ticket: Arc::new(AtomicU64::new(1)),
            stopped: stopped.clone(),
        };
        let mut worker = Self::new(store, state, &client, events.clone(), pool, monitor);
        let (exit, exited) = mpsc::channel();
        let handle = thread::Builder::new()
            .name("jet-control".into())
            .spawn(move || {
                worker.run(rx, resume);
                drop(worker);
                drop(exit);
            })?;
        Ok((
            client,
            receive,
            Shutdown {
                stopped,
                tx,
                events,
                exited,
                handle: Some(handle),
            },
        ))
    }

    fn new(
        store: Store,
        state: Arc<State>,
        client: &Client,
        events: async_channel::Sender<Event>,
        pool: async_channel::Sender<Job>,
        monitor: async_channel::Sender<Job>,
    ) -> Self {
        let time = Instant::now();
        Self {
            runtime: Mihomo::new(&store.root),
            journal: Journal::new(&store.root),
            store,
            state,
            tx: client.tx.clone(),
            events,
            pool,
            monitor,
            memory: Default::default(),
            active: HashSet::new(),
            inflight: HashSet::new(),
            install: Weak::new(),
            refresh_cancel: HashMap::new(),
            core_updates: Default::default(),
            pending_reads: HashSet::new(),
            batch: None,
            provider_tickets: HashMap::new(),
            pending_mutations: 0,
            impact_epoch: Arc::default(),
            cleanup: None,
            forward_cleanup: None,
            route: Arc::new(AtomicBool::new(false)),
            transfers: Arc::new(AtomicBool::new(false)),
            stopped: client.stopped.clone(),
            generation: 0,
            cancel: Arc::new(AtomicBool::new(false)),
            pending_delays: vec![],
            auto_delay_on_groups: false,
            watch: Watch::Home,
            focused: true,
            pending_logs: vec![],
            sample_anchor: time,
            last_groups: time,
            last_adapter: time,
            last_guard: time,
            last_delay: time,
            last_schedule: time,
            backup_schedule: None,
            last_status: CoreStatus::default(),
            retry: None,
            crashes: VecDeque::new(),
            failures: 0,
            cooldown: HashMap::new(),
            remote: None,
            backup_activity: BackupActivity::Idle,
            groups: Arc::new(vec![]),
        }
    }

    fn emit(&self, event: Event) {
        // flush_logs always drains the core and writes the journal first.
        if self.state.preferences.log_paused && matches!(event, Event::Logs(_)) {
            return;
        }
        let _ = self.events.send_blocking(event);
    }
    fn log(&mut self, level: Level, text: &str) {
        if self.state.preferences.log_app_level.allows(level) {
            self.pending_logs.push(Record::new(level, text));
        }
    }
    fn done(&mut self, ticket: u64, result: Result<()>) {
        let output = result.map_err(|e| {
            let reason = scrub(&format!("{e:#}"));
            self.log(Level::Error, &reason);
            Mihomo::cleanup_warning(&e).unwrap_or(reason)
        });
        if ticket != 0 {
            self.emit(Event::Done(ticket, output));
        } else if let Err(err) = output {
            self.emit(Event::Error(err));
        }
    }
    fn refresh_status(&mut self) {
        self.publish_status(self.runtime.status());
    }
    fn publish_status(&mut self, current: CoreStatus) {
        if self.last_status.running && !current.running {
            // A foreground command can discover an exit before the health
            // timer. Explicit stops already published their state in invalidate.
            self.unexpected_exit(&current);
        } else if current.control_unavailable && !self.last_status.control_unavailable {
            // A failed health check can arrive without any foreground command.
            // Supersede jobs holding the old listener before publishing the loss.
            self.revoke_route();
            self.clear_lists();
        } else if !current.control_unavailable
            && !self.last_status.control_unavailable
            && ((current.recovery && !self.last_status.recovery)
                || (self.last_status.system && !current.system))
        {
            // A failed guard or restore may change the OS route without a
            // successful System command. Supersede old requests exactly once.
            self.revoke_route();
            self.reissue_lists();
        }
        self.emit_status(current);
    }
    fn emit_status(&mut self, current: CoreStatus) {
        if current.control_unavailable || current.instance != self.last_status.instance {
            self.forward_cleanup = None;
        }
        if self.last_status != current {
            self.last_status = current.clone();
            self.emit(Event::Core(current));
        }
    }

    fn recover_system_proxy(&mut self) -> Result<()> {
        if !self.runtime.status().recovery {
            return Ok(());
        }
        // disable() takes the journal lock before opening any OS settings.
        // A live owner or an invalid backup must keep blocking a new lease.
        match self.runtime.set_proxy(false) {
            Ok(()) => self.log(Level::Info, "Recovered system proxy settings"),
            Err(error) if self.runtime.status().recovery => {
                return Err(error.context("System proxy recovery failed"));
            }
            // External changes can be preserved and the journal retired.
            // A new enable will independently validate the current settings.
            Err(error) => self.log(Level::Warning, &format!("System proxy recovery: {error:#}")),
        }
        Ok(())
    }

    fn run(&mut self, rx: mpsc::Receiver<Message>, resume: Option<UpdateSession>) {
        self.emit(Event::WebDav {
            connected: false,
            remembered: vault::remembered(&self.store.root),
        });
        if let Err(error) = self.recover_system_proxy() {
            self.log(Level::Warning, &format!("{error:#}"));
        }
        if let Some(session) = resume {
            let result = self.resume_update(session);
            self.done(0, result);
        } else if self.state.preferences.start_core {
            let result = self.start();
            self.done(0, result);
        }
        self.refresh_status();
        self.emit(Event::StartupComplete);
        self.init_core_updates();
        let mut input = activation::Input::new(rx);
        let mut tick = Instant::now();
        while !self.stopped.load(Ordering::Acquire) && !self.events.is_closed() {
            let period = if !self.pending_delays.is_empty() {
                Duration::from_millis(75)
            } else if self.low_activity() {
                Duration::from_secs(1)
            } else {
                Duration::from_millis(200)
            };
            if tick.elapsed() >= period {
                self.tick_unless_installing();
                tick = Instant::now();
            }
            let wait = self.sample_deadline(period.saturating_sub(tick.elapsed()));
            // Never queue a long run of DELETEs ahead of a route change.
            let message = input.recv_timeout(
                if self.cleanup.as_ref().is_some_and(cleanup::Batch::ready)
                    || self
                        .forward_cleanup
                        .as_ref()
                        .is_some_and(|(_, batch)| batch.ready())
                {
                    Duration::ZERO
                } else {
                    wait
                },
            );
            if self.stopped.load(Ordering::Acquire) {
                break;
            }
            if let Ok(Message::Run(ticket, Command::Activate(_))) = &message
                && input.superseded(*ticket)
            {
                self.emit(Event::Done(*ticket, Err(activation::SUPERSEDED.into())));
                continue;
            }
            match message {
                Ok(Message::Cleanup(generation, result)) => {
                    self.cleanup_snapshot(generation, result)
                }
                Ok(Message::ForwardCleanup(instance, result)) => {
                    self.forward_snapshot(instance, result)
                }
                Err(mpsc::RecvTimeoutError::Timeout) => self.cleanup_step(),
                Ok(Message::Run(ticket, cmd)) => {
                    let quiet = matches!(cmd, Command::Watch(..));
                    let generation = self.generation;
                    let outcome = self.handle(ticket, cmd);
                    // Direct downloads can coexist with a sibling subscription
                    // reload, but must not cross an explicit route change.
                    if self.generation != generation {
                        self.cancel_transfers();
                    }
                    self.refresh_status();
                    if !quiet {
                        match outcome {
                            Ok(Dispatch::Immediate) => self.done(ticket, Ok(())),
                            Ok(Dispatch::Deferred) => {}
                            Err(error) => self.done(ticket, Err(error)),
                        }
                    }
                }
                Ok(Message::Finish {
                    ticket,
                    generation,
                    kind,
                    cancelled,
                    result,
                }) => self.finish(
                    ticket,
                    generation,
                    kind,
                    cancelled.load(Ordering::Acquire),
                    result,
                ),
                Ok(Message::ProviderProgress(generation, progress))
                    if generation == self.generation =>
                {
                    let _ = self.events.try_send(progress);
                }
                Ok(Message::Delay(generation, row)) => self.receive_delay(generation, row),
                Ok(_) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
        self.cancel.store(true, Ordering::Release);
        self.route.store(true, Ordering::Release);
        self.transfers.store(true, Ordering::Release);
        self.monitor.close();
        self.pool.close();
        if let Err(err) = self.runtime.shutdown() {
            self.log(Level::Error, &format!("Shutdown: {err}"));
        }
        self.flush_logs();
    }

    fn tick_unless_installing(&mut self) {
        if self.install.upgrade().is_none() {
            self.tick();
        }
    }

    fn ensure_update_idle(&self) -> Result<()> {
        ensure!(
            !self.state.network.tun,
            msgid!("Cannot confirm core status")
        );
        self.runtime.status().check_update_handoff()?;
        ensure!(
            self.inflight.is_empty()
                && self.active.iter().all(|(kind, _)| kind.recurring())
                && self.refresh_cancel.is_empty()
                && self.batch.is_none()
                && self.backup_activity == BackupActivity::Idle
                && self.pending_mutations == 0
                && self.provider_tickets.is_empty()
                && self.cleanup.is_none()
                && self.forward_cleanup.is_none()
                && self.retry.is_none(),
            msgid!("JetClash can’t restart safely yet. Finish pending tasks and try again.")
        );
        Ok(())
    }

    fn handle(&mut self, ticket: u64, cmd: Command) -> Result<Dispatch> {
        use Command::*;
        ensure!(
            matches!(cmd, Watch(..) | ResumeAfterUpdate(_)) || self.install.upgrade().is_none(),
            msgid!("Restarting JetClash…")
        );
        match cmd {
            Start => self.start()?,
            InstallCore {
                offer,
                expected,
                progress,
            } => return self.install_core(ticket, offer, expected, progress),
            RollbackCore(expected) => self.rollback_core(&expected)?,
            ResetCore(expected) => self.reset_core(&expected)?,
            Stop => self.stop_core()?,
            StopForUpdate(lease) => self.stop_for_update(lease)?,
            ResumeAfterUpdate(owner) => self.abort_update(owner)?,
            Restart | Reactivate => {
                if self.runtime.status().running {
                    let result = self
                        .runtime
                        .apply(&self.state, matches!(cmd, Restart), || Ok(()));
                    self.reloaded();
                    result?;
                } else {
                    self.start()?;
                }
            }
            System(enabled) => {
                self.retry = None;
                if enabled {
                    self.recover_system_proxy()?;
                    if !self.runtime.status().running {
                        self.start()?;
                    }
                }
                let disabling = !enabled && self.runtime.status().system;
                self.runtime.set_proxy(enabled)?;
                if disabling {
                    self.cleanup_all();
                }
                self.route_changed();
            }
            TunService(action) => return self.manage_tun_service(ticket, action),
            Tun {
                enabled,
                snapshot,
                expected,
            } => self.set_tun(enabled, &snapshot, &expected)?,
            Forwards(snapshot, forwards) => {
                ensure!(
                    Arc::ptr_eq(&snapshot, &self.state),
                    msgid!("Network settings changed. Reopen this form.")
                );
                let mut next = (*self.state).clone();
                next.network.forwards = forwards;
                // A stopped core, a damaged update slot or an occupied port on
                // another entry must not prevent revoking an existing request.
                let changed = next
                    .network
                    .active_forwards()
                    .ne(self.state.network.active_forwards());
                let reload = changed
                    && (self.runtime.status().running
                        || next.network.active_forwards().any(|entry| {
                            !self.state.network.active_forwards().any(|old| old == entry)
                        }));
                self.commit(next, reload, false)?;
            }
            ProfileDns {
                expected,
                enabled,
                yaml,
            } => {
                ensure!(
                    crate::rules::same_context(&expected, &self.state),
                    msgid!("The profile changed while editing")
                );
                let mut next = (*self.state).clone();
                next.profile_mut(next.active)?.set_dns(enabled, yaml)?;
                self.commit(next, true, false)?;
            }
            Network(mut network) => {
                ensure!(
                    network.tun == self.state.network.tun
                        && network.dns_enabled == self.state.network.dns_enabled
                        && network.dns_yaml == self.state.network.dns_yaml
                        && network.forwards == self.state.network.forwards,
                    msgid!("State changed; confirm again")
                );
                let old = &self.state.network;
                if network.bypass != old.bypass
                    || network.use_default_bypass != old.use_default_bypass
                    || (old.pac && !network.pac)
                {
                    crate::system_proxy::validate_manual(
                        &network.bypass,
                        network.use_default_bypass,
                    )?;
                }
                // A settings form can predate a newer Mode command.
                network.mode = self.state.network.mode;
                let mut next = (*self.state).clone();
                next.network = *network;
                self.commit(next, true, false)?;
            }
            Preferences(prefs) => {
                prefs.validate()?;
                jetclash_desktop::bindings(&prefs.hotkeys)?;
                let mut next = (*self.state).clone();
                next.preferences = *prefs;
                self.commit(next, false, false)?;
            }
            Mode(mode) => self.mode(mode)?,
            LogLevel(level) => self.log_level(level)?,
            Select { group, node } => self.select(group, node)?,
            Delay(target, names) => return self.delay(ticket, Some((target, names))),
            GroupTestUrl(target, url) => {
                let group = target.resolve(&self.state, &self.groups)?;
                let mut next = (*self.state).clone();
                next.profile_mut(next.active)?
                    .set_group_test_url(&group.name, &url)?;
                self.commit(next, false, false)?;
            }
            CancelDelay => self.cancel_delays(),
            Close(id) => {
                self.runtime.api()?.close(id.as_deref())?;
                self.poll();
            }
            Refresh => self.lists(true),
            FetchRules {
                snapshot,
                id,
                via,
                cancel,
            } => {
                ensure!(
                    crate::rules::same_context(&snapshot, &self.state),
                    msgid!("Profiles changed, try again")
                );
                let source = crate::rules::source(id).context("Unknown rule source")?;
                let verify = if let Some((instance, port)) = via {
                    let status = self.runtime.status();
                    ensure!(
                        Some(instance) == status.instance && port == status.mixed,
                        msgid!("Download route changed")
                    );
                    Some((self.runtime.api()?.clone(), port))
                } else {
                    None
                };
                return self.submit_cancellable(ticket, Kind::FetchRules, move |cancelled| {
                    let stop = || cancelled() || cancel.load(Ordering::Acquire);
                    if let Some((api, expected)) = verify {
                        ensure!(
                            api.config()?.mixed_port == expected,
                            msgid!("Mihomo port changed")
                        );
                    }
                    let rules = crate::rules::fetch(source, via.map(|(_, port)| port), &stop)?;
                    ensure!(!stop(), msgid!("Cancelled"));
                    Ok(Output::Event(Event::RulePreview(ticket, Arc::new(rules))))
                });
            }
            PreviewImpact(change, cancel) => return self.preview_impact(ticket, change, cancel),
            ApplyImpact(before) => self.apply_impact(ticket, &before, false)?,
            UndoImpact(after) => self.apply_impact(ticket, &after, true)?,
            CheckImpact(after, cancel) => return self.check_impact(ticket, after, cancel),
            ApplyRules(snapshot, bindings, approval) => {
                ensure!(
                    crate::rules::same_context(&snapshot, &self.state),
                    msgid!("Profiles changed, try again")
                );
                let mut next = (*self.state).clone();
                next.profile_mut(next.active)?.rule_library = bindings;
                self.commit_checked(next, true, Change::Protected, approval.as_ref(), || Ok(()))?;
                self.emit(Event::Notice(msgid!("Rule library saved").into()));
            }
            UpdateProvider(name, rules) => return self.update_providers(ticket, vec![name], rules),
            UpdateProviders(names, rules) => return self.update_providers(ticket, names, rules),
            HealthcheckProvider(name) => return self.healthcheck_provider(ticket, name),
            UpdateGeo | FlushDns => {
                let api = self.runtime.api()?.clone();
                return self.submit(ticket, Kind::Maintenance, move || {
                    match cmd {
                        UpdateGeo => api.update_geo()?,
                        _ => api.flush_dns()?,
                    }
                    Ok(Output::Refresh)
                });
            }
            Dashboard(url) => {
                crate::data::web_url(&url)?;
                ensure!(
                    self.state.preferences.web_dashboards.contains(&url),
                    "Unknown dashboard"
                );
                self.emit(Event::Dashboard(url));
            }
            Probe(probe) => return self.probe(ticket, probe),
            Watch(page, focused) => {
                let was_hidden = self.watch == crate::worker::Watch::Hidden;
                let was_quiet = self.low_activity();
                self.watch = page;
                self.focused = focused;
                if page != crate::worker::Watch::Home {
                    self.memory.clear();
                }
                if self.last_status.running && page != crate::worker::Watch::Hidden {
                    if was_hidden
                        || (focused && (was_quiet || page == crate::worker::Watch::Connections))
                    {
                        self.poll();
                    }
                    if focused
                        && (was_quiet
                            || matches!(
                                page,
                                crate::worker::Watch::Rules | crate::worker::Watch::Proxies
                            ))
                    {
                        self.lists(page == crate::worker::Watch::Rules);
                    }
                }
            }
            other => return self.profiles(ticket, other),
        }
        Ok(Dispatch::Immediate)
    }

    fn commit(&mut self, next: State, reload: bool, force_backup: bool) -> Result<()> {
        let change = if force_backup {
            Change::Protected
        } else {
            Change::Edit
        };
        self.commit_checked(next, reload, change, None, || Ok(()))
    }

    fn ensure_tun_idle(&self) -> Result<()> {
        ensure!(
            !self
                .active
                .iter()
                .any(|(kind, _)| *kind == Kind::TunService),
            msgid!("Wait for the TUN service operation to finish.")
        );
        Ok(())
    }

    fn manage_tun_service(
        &mut self,
        ticket: u64,
        action: Option<jetclash_tun::Action>,
    ) -> Result<Dispatch> {
        self.ensure_tun_idle()?;
        if action.is_some() {
            let core = self.runtime.status();
            ensure!(
                !core.tun && !core.tun_unknown && !core.control_unavailable,
                msgid!("Turn off TUN before managing the service.")
            );
        }
        // OS authorization may take as long as the user needs. Continue to
        // service the controller, guard and stop requests during the prompt.
        self.submit(ticket, Kind::TunService, move || {
            let status = action.map_or_else(jetclash_tun::status, jetclash_tun::manage);
            Ok(Output::Event(Event::TunService(action, status)))
        })
    }

    fn set_tun(
        &mut self,
        enabled: bool,
        snapshot: &Arc<State>,
        expected: &CoreStatus,
    ) -> Result<()> {
        ensure!(
            Arc::ptr_eq(snapshot, &self.state) && *expected == self.runtime.status(),
            msgid!("State changed; confirm again")
        );
        if enabled {
            self.ensure_tun_idle()?;
        }
        self.retry = None;
        // Turning off an owned local adapter must be possible even when the
        // controller has already been quarantined or the device was lost.
        if expected.running && enabled {
            self.runtime.check_alive()?;
        }
        #[cfg(any(target_os = "macos", target_os = "linux", windows))]
        let result = self.runtime.set_managed_tun(&self.state, enabled);
        #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
        let result = {
            ensure!(
                !enabled,
                msgid!("TUN service is unavailable on this system. Use the system proxy.")
            );
            self.runtime.revoke_unmanaged_tun()
        };
        // The saved profile and automatic restart must remain ordinary.
        // A failed preflight does not invalidate existing connections.
        if self.runtime.status() != *expected {
            self.reloaded();
        }
        result
    }

    fn commit_checked(
        &mut self,
        next: State,
        reload: bool,
        change: Change,
        approval: Option<&crate::rules::Approval>,
        verify: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        self.commit_guarded(next, reload, change, approval, || Ok(()), verify)
    }

    fn commit_guarded(
        &mut self,
        next: State,
        reload: bool,
        change: Change,
        approval: Option<&crate::rules::Approval>,
        before: impl FnOnce() -> Result<()>,
        verify: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        next.validate()?;
        if next.global != self.state.global
            || next.network.builtins != self.state.network.builtins
            || next.network.dns_enabled != self.state.network.dns_enabled
            || next.network.extra_yaml != self.state.network.extra_yaml
        {
            crate::rules::check_inactive(&next)?;
        }
        // Preflight (including the real core's validator) must succeed before
        // an edit consumes a recovery point. No runtime change precedes it.
        let mut snapshot = None;
        let mut started = false;
        let before_change = || -> Result<()> {
            before()?;
            if change != Change::Edit || (reload && self.state.preferences.backup_on_change) {
                // A queued delete could remove the very snapshot we would reuse.
                ensure!(
                    self.backup_activity != BackupActivity::DeletingLocal,
                    msgid!("Backup operation in progress")
                );
                snapshot = Some(
                    vault::local(&self.store.root)
                        .create_automatic(&vault::snapshot(&self.state)?, Automatic::PreChange)
                        .context(msgid!("Backup failed"))?,
                );
            }
            // Revoke only after preflight and backup, before the first mutation.
            // A restore supersedes even transfers with identical source IDs.
            if change == Change::Restore {
                self.transfers.store(true, Ordering::Release);
            }
            Self::cancel_changed_refreshes(&self.refresh_cancel, &self.state, &next, change);
            started = true;
            Ok(())
        };
        let result = if reload {
            self.runtime
                .apply_reviewed(&next, false, approval, before_change, || {
                    verify()?;
                    self.store.save(&next)
                })
        } else {
            before_change()?;
            self.store.save(&next)
        };
        if let Some(snapshot) = snapshot {
            self.snapshot_created(snapshot);
        }
        if started && change == Change::Restore {
            self.cancel_transfers();
        }
        // Even a rollback can change process identity or clear connections.
        if reload && started && result.is_err() {
            self.reloaded();
        }
        result?;
        if change != Change::Restore && self.state.active != next.active {
            self.cancel_transfers();
        }
        self.publish(next);
        if reload {
            self.reloaded();
        }
        Ok(())
    }
    fn cancel_changed_refreshes(
        pending: &HashMap<Uuid, Arc<AtomicBool>>,
        current: &State,
        next: &State,
        change: Change,
    ) {
        for (&id, cancel) in pending {
            if change == Change::Restore || !same_subscription(current, next, id) {
                cancel.store(true, Ordering::Release);
            }
        }
    }
    fn publish(&mut self, next: State) {
        if self.state.active != next.active
            || self.state.preferences.test_url != next.preferences.test_url
            || self.state.preferences.timeout_ms != next.preferences.timeout_ms
            || self.state.active().group_test_urls != next.active().group_test_urls
        {
            self.cancel_delays();
        }
        // Also cover publications outside commit_checked. Never un-cancel a
        // job if a later edit restores its original source before Finish.
        Self::cancel_changed_refreshes(&self.refresh_cancel, &self.state, &next, Change::Edit);
        if self.state.preferences.log_paused && !next.preferences.log_paused {
            // The core pipe holds 1024 records; runtime.logs() takes up to
            // 512 per call. Drain both halves under the old delivery policy
            // without looping indefinitely on a busy core.
            self.pending_logs.extend(self.runtime.logs());
            self.flush_logs();
        }
        if !next.preferences.auto_restart {
            self.retry = None;
        }
        if !next.preferences.close_on_switch {
            self.cleanup = None;
        }
        if !next.preferences.show_memory {
            self.memory.clear();
        }
        self.state = Arc::new(next);
        self.emit(Event::State(self.state.clone()));
    }
}

fn same_subscription(before: &State, after: &State, id: Uuid) -> bool {
    matches!((before.profile(id), after.profile(id)), (Ok(old), Ok(new))
        if old.source.is_some() && old.source == new.source && Arc::ptr_eq(&old.yaml, &new.yaml))
}

enum Dispatch {
    Immediate,
    Deferred,
}

#[cfg(any(target_os = "macos", windows, target_os = "linux"))]
#[test]
fn system_proxy_startup_checks_the_lock_and_enable_retries_before_starting_core() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (store, mut state) = Store::open(dir.path().into())?;
    state.preferences.start_core = false;
    state.preferences.auto_check_update = false;
    state.preferences.log_app_level = Level::Info;
    // Both failures occur before opening a native backend. An invalid journal
    // also makes an accidental attempt to touch host settings impossible.
    for journal in [
        "system-proxy-v1.json",
        "system-proxy-wininet-v1.json",
        "system-proxy-gnome-v1.json",
        "system-proxy-kde-v1.json",
    ] {
        std::fs::write(dir.path().join(journal), b"{")?;
    }
    let lock = std::fs::File::create(dir.path().join("system-proxy.lock"))?;
    lock.try_lock()?;
    let client = Client {
        tx: mpsc::sync_channel(1).0,
        ticket: Default::default(),
        stopped: Arc::new(AtomicBool::new(true)), // run startup and shutdown only
    };
    let (tx, events) = async_channel::unbounded();
    let (pool, _jobs) = async_channel::bounded(1);
    let mut worker = Worker::new(store, Arc::new(state), &client, tx, pool.clone(), pool);
    worker.run(mpsc::channel().1, None);
    assert!(worker.last_status.recovery && !worker.last_status.running);
    assert!(std::iter::from_fn(|| events.try_recv().ok()).any(|event| {
        matches!(event, Event::Logs(rows) if rows.iter().any(|row|
            row.level == Level::Warning && row.message.contains("busy in another instance")))
    }));
    drop(lock);
    let error = worker
        .handle(1, Command::System(true))
        .err()
        .context("Expected invalid backup")?;
    assert!(format!("{error:#}").contains("Invalid system proxy backup"));
    assert!(worker.runtime.status().recovery && !worker.runtime.status().running);
    Ok(())
}

#[test]
fn log_app_threshold_keeps_core_records_and_filters_ui_and_disk() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (store, mut state) = Store::open(dir.path().into())?;
    state.preferences.start_core = false;
    state.preferences.log_app_level = Level::Warning;
    let client = Client {
        tx: mpsc::sync_channel(1).0,
        ticket: Default::default(),
        stopped: Default::default(),
    };
    let (tx, events) = async_channel::unbounded();
    let (pool, _jobs) = async_channel::bounded(1);
    let mut worker = Worker::new(store, Arc::new(state), &client, tx, pool.clone(), pool);
    worker.log(Level::Info, "filtered");
    worker.flush_logs();
    assert!(events.is_empty());
    worker.log(Level::Warning, "kept");
    worker.pending_logs.push(Record::new(Level::Debug, "core"));
    worker.flush_logs();
    assert!(matches!(events.try_recv(), Ok(Event::Logs(rows))
        if rows.len() == 2 && rows[0].message == "kept" && rows[1].message == "core"));
    let mut journal = String::new();
    for entry in std::fs::read_dir(dir.path().join("logs"))? {
        journal.push_str(&std::fs::read_to_string(entry?.path())?);
    }
    assert!(journal.contains("kept") && journal.contains("core") && !journal.contains("filtered"));
    Ok(())
}

#[test]
fn log_view_pause_journals_without_delivery_or_resume_backfill() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (store, mut state) = Store::open(dir.path().into())?;
    state.preferences.start_core = false;
    state.preferences.log_paused = true;
    let client = Client {
        tx: mpsc::sync_channel(1).0,
        ticket: Default::default(),
        stopped: Default::default(),
    };
    let (tx, events) = async_channel::unbounded();
    let (pool, _jobs) = async_channel::bounded(1);
    let mut worker = Worker::new(store, Arc::new(state), &client, tx, pool.clone(), pool);
    worker.log(Level::Info, "paused first");
    worker.flush_logs();
    assert!(events.is_empty());
    worker.log(Level::Warning, "paused partial");
    let mut next = (*worker.state).clone();
    next.preferences.log_paused = false;
    worker.publish(next);
    assert!(matches!(events.try_recv(), Ok(Event::State(_))));
    assert!(worker.pending_logs.is_empty());
    let mut journal = String::new();
    for entry in std::fs::read_dir(dir.path().join("logs"))? {
        journal.push_str(&std::fs::read_to_string(entry?.path())?);
    }
    assert!(journal.contains("paused first") && journal.contains("paused partial"));
    worker.log(Level::Info, "live");
    worker.flush_logs();
    assert!(matches!(events.try_recv(), Ok(Event::Logs(rows))
        if rows.len() == 1 && rows[0].message == "live"));
    assert!(events.is_empty());
    Ok(())
}
