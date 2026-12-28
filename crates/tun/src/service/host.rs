//! One lifetime connection owns one child. API workers can neither renew
//! its lease nor extend its shutdown. No intent is restored on service boot.
use super::{
    api::Api,
    assets::{self, Workspace},
    network::Audit,
    platform,
};
use anyhow::{Context, Result, ensure};
use jetclash_tun::hosted::{
    Listeners, Policy,
    wire::{self, Channel, Operation, Reply, Request, Stream},
};
use serde_json::Value;
use std::{
    sync::{
        Arc, Mutex, OnceLock, TryLockError,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
use uuid::Uuid;

const INVALID: &str = "Session unavailable";
pub(super) const CORE_READY: Duration = Duration::from_secs(10);
const REQUEST: Duration = Duration::from_secs(12);
const LEASE: Duration = Duration::from_secs(8);
const PREPARE: Duration = Duration::from_secs(60);
const DRAIN: Duration = Duration::from_secs(12);
const RESPONSE: Duration = Duration::from_secs(3);
const MAX_WORKERS: usize = 64;
static WORKERS: AtomicUsize = AtomicUsize::new(0);
static HALT: AtomicBool = AtomicBool::new(false);
static UNCLEAN: AtomicBool = AtomicBool::new(false);
static EXCLUSIVE: Mutex<()> = Mutex::new(());
static CURRENT: Mutex<Option<Arc<Running>>> = Mutex::new(None);
static LAST: Mutex<Option<Receipt>> = Mutex::new(None);

/// OS-verified user/session identifier and original client process.
#[derive(PartialEq, Eq, Copy, Clone)]
pub(super) struct Owner(pub u32, pub u32);

#[derive(Copy, Clone)]
struct Receipt {
    id: Uuid,
    owner: Owner,
    clean: bool,
}

struct Running {
    id: Uuid,
    owner: Owner,
    api: Api,
    pid: u32,
    policy: Policy,
    active: OnceLock<Active>,
    changes: Changes,
}

// Published only after Commit has verified the original OS identity. Checks
// during a long reload cannot be blocked by the controller transaction.
struct Active {
    audit: Audit,
    #[cfg(windows)]
    guard: platform::Guard,
}

impl Active {
    fn verify(&self, pid: u32) -> Result<()> {
        self.audit.verify(pid)?;
        #[cfg(windows)]
        self.guard.verify(
            false,
            &self.audit.policy,
            pid,
            self.audit.index.context(INVALID)?,
        )?;
        Ok(())
    }
}

pub(super) struct Changes {
    closing: AtomicBool,
    writer: Mutex<()>,
    listeners: Mutex<Listeners>,
}

impl Changes {
    pub(super) fn new(listeners: Listeners) -> Self {
        Self {
            closing: AtomicBool::new(false),
            writer: Mutex::new(()),
            listeners: Mutex::new(listeners),
        }
    }

    fn close(&self) {
        self.closing.store(true, Ordering::Release);
    }
    pub(super) fn open(&self) -> bool {
        !self.closing.load(Ordering::Acquire)
    }

    fn check(&self, verify: impl FnOnce(&Listeners) -> Result<()>) -> Result<()> {
        ensure!(self.open(), INVALID);
        match self.listeners.try_lock() {
            Ok(listeners) => verify(&listeners)?,
            // The writer owns both checks for the duration of its request.
            Err(TryLockError::WouldBlock) => {}
            Err(TryLockError::Poisoned(_)) => anyhow::bail!(INVALID),
        }
        ensure!(self.open(), INVALID);
        Ok(())
    }

    pub(super) fn change<T>(
        &self,
        next: Option<Listeners>,
        apply: impl FnOnce() -> Result<bool>,
        verify: impl Fn(&Listeners) -> Result<()>,
        acknowledge: impl FnOnce(bool) -> Result<T>,
    ) -> Result<T> {
        // Wait for a racing readback, but never queue a second write behind
        // one which might still be applying after the client's timeout.
        let _writer = self.writer.try_lock().ok().context(INVALID)?;
        let mut current = self.listeners.lock().ok().context(INVALID)?;
        let result = (|| {
            ensure!(self.open(), INVALID);
            verify(&current)?;
            ensure!(self.open(), INVALID);
            let applied = apply()?;
            if applied && let Some(next) = next {
                *current = next;
            }
            verify(&current)?;
            ensure!(self.open(), INVALID);
            // A caller may have timed out after ApplyConfig. Keep the write
            // slot until we have delivered the entire reply, so its rollback
            // cannot race an unsuccessful acknowledgement.
            acknowledge(applied)
        })();
        // Fail closed before releasing the listener lock. A failed check
        // must not let a subsequent PUT recreate a lost TUN implicitly.
        result.inspect_err(|_| self.close())
    }
}

impl Running {
    fn attached(&self) -> bool {
        self.changes.open() && !halting() && platform::owner_present(self.owner)
    }

    fn current(id: Uuid, owner: Owner) -> Result<Arc<Self>> {
        let entry = CURRENT
            .lock()
            .ok()
            .context(INVALID)?
            .clone()
            .context(INVALID)?;
        ensure!(
            entry.id == id && entry.owner == owner && entry.attached(),
            INVALID
        );
        Ok(entry)
    }

    fn change(
        &self,
        ch: &mut Channel,
        next: Option<Listeners>,
        apply: impl FnOnce() -> Result<bool>,
    ) -> Result<()> {
        let active = self.active.get().context(INVALID)?;
        let reload = next.is_some();
        self.changes.change(
            next,
            apply,
            |listeners| {
                self.api.check(&self.policy, true)?;
                active.verify(self.pid)?;
                ensure!(listeners.owned_by(self.pid) && self.attached(), INVALID);
                Ok(())
            },
            |applied| {
                ch.reset(RESPONSE);
                ensure!(self.attached(), INVALID);
                if reload {
                    ch.respond(if applied {
                        Reply::Reloaded
                    } else {
                        Reply::Rejected
                    })?;
                } else {
                    ch.respond(Reply::Http(if applied { 204 } else { 400 }))?;
                    wire::stream(&mut std::io::empty(), ch)?;
                }
                Ok(())
            },
        )
    }

    fn reload(&self, ch: &mut Channel, document: Value) -> Result<()> {
        let Ok((policy, listeners)) = Policy::validate(&document) else {
            return ch.respond(Reply::Rejected);
        };
        if policy != self.policy {
            return ch.respond(Reply::Rejected);
        }
        // An ambiguous write closes the stream. Rejected exclusively means
        // the candidate was refused before the core mutated anything.
        self.change(ch, Some(listeners), || self.api.reload(document))
    }
}

struct Worker;
impl Drop for Worker {
    fn drop(&mut self) {
        WORKERS.fetch_sub(1, Ordering::AcqRel);
    }
}

pub(super) fn occupied() -> bool {
    WORKERS.load(Ordering::Acquire) != 0
        || EXCLUSIVE.try_lock().is_err()
        || UNCLEAN.load(Ordering::Acquire)
}

pub(super) fn halting() -> bool {
    HALT.load(Ordering::Acquire)
}

pub(super) fn shutdown() {
    HALT.store(true, Ordering::Release);
}

pub(super) fn drain() -> bool {
    let end = Instant::now() + Duration::from_secs(18);
    while Instant::now() < end {
        if EXCLUSIVE.try_lock().is_ok() {
            return true;
        }
        thread::sleep(Duration::from_millis(40));
    }
    false
}

pub(super) fn accept(stream: Stream, owner: Owner) -> bool {
    #[cfg(target_os = "macos")]
    let Ok(admission) = platform::admit() else {
        return false;
    };
    if halting()
        || WORKERS
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < MAX_WORKERS).then_some(n + 1)
            })
            .is_err()
    {
        return false;
    }
    let worker = Worker;
    thread::Builder::new()
        .name("service-request".into())
        .spawn(move || {
            #[cfg(target_os = "macos")]
            let _admission = admission;
            let _worker = worker;
            let mut ch = Channel::new(stream, REQUEST);
            let _ = dispatch(&mut ch, owner);
        })
        .is_ok()
}

fn dispatch(ch: &mut Channel, owner: Owner) -> Result<()> {
    let request: Request = wire::read(ch, wire::CONFIG_LIMIT)?;
    if halting() || !platform::owner_present(owner) {
        return ch.respond(Reply::Denied);
    }
    dispatch_authenticated(ch, owner, request)
}

fn dispatch_authenticated(ch: &mut Channel, owner: Owner, request: Request) -> Result<()> {
    match request {
        Request::Probe => {
            let idle = EXCLUSIVE.try_lock().is_ok() && !UNCLEAN.load(Ordering::Acquire);
            ch.respond(if idle { Reply::Ready } else { Reply::Busy })
        }
        Request::Receipt { id } => {
            ch.reset(DRAIN + RESPONSE);
            ch.respond(receipt(id, owner, DRAIN)?)
        }
        Request::Drain { id } => {
            let Ok(_exclusive) = EXCLUSIVE.try_lock() else {
                return ch.respond(Reply::Busy);
            };
            ensure!(
                id.get_version_num() == 4 && id.get_variant() == uuid::Variant::RFC4122,
                INVALID
            );
            ch.reset(DRAIN);
            // Even a client which never sent Commit must prove the child
            // exited. Always audit *all* service-owned armed journals. There
            // is no authority here to attest a client-supplied device.
            assets::recover()?;
            UNCLEAN.store(false, Ordering::Release);
            ch.respond(Reply::Drained { id })
        }
        Request::Reconcile { session } => {
            let Ok(_exclusive) = EXCLUSIVE.try_lock() else {
                return ch.respond(Reply::Busy);
            };
            let audit = Audit::new(session.policy()?)?;
            ch.reset(DRAIN);
            // A replacement service can verify absence, but cannot issue an
            // exit receipt in the old process's name. The system lock is
            // inherited by the child even when the original daemon dies.
            assets::recover_interrupted(&audit)?;
            UNCLEAN.store(false, Ordering::Release);
            ch.respond(Reply::Reconciled { id: session.id })
        }
        Request::Api { id, call } => {
            let api = Running::current(id, owner)?;
            // PATCH in Mihomo also refreshes the listener set; serialize it
            // with Commit and reload. Selection and reads are independent.
            if call.method == "PATCH" {
                Api::validate(&call)?;
                return api.change(ch, None, || api.api.patch(&call));
            }
            ensure!(api.attached(), INVALID);
            api.api.relay(call, ch)
        }
        Request::Reload { id, document } => Running::current(id, owner)?.reload(ch, document),
        Request::Start { document } => {
            let Ok(_exclusive) = EXCLUSIVE.try_lock() else {
                return ch.respond(Reply::Busy);
            };
            if halting() || UNCLEAN.load(Ordering::Acquire) {
                return ch.respond(Reply::Denied);
            }
            let Ok((audit, listeners)) = Policy::validate(&document)
                .and_then(|(policy, listeners)| Ok((Audit::new(policy)?, listeners)))
            else {
                return ch.respond(Reply::Rejected);
            };
            // A pre-existing adapter belongs to someone else. No session
            // directory or journal should claim it, even transiently. Check
            // before asking the desktop to stop a working ordinary proxy.
            if audit.before().is_err() {
                return ch.respond(Reply::NetworkUnavailable);
            }
            let id = reserve(ch)?;
            if halting() || !platform::owner_present(owner) || audit.before().is_err() {
                return ch.respond(Reply::NotStarted { id });
            }
            serve_reserved(
                ch,
                id,
                || Child::launch(document, owner, id, audit, listeners),
                assets::recover,
            )
        }
    }
}

// Called under EXCLUSIVE, after the desktop has published the recovery ID.
fn serve_reserved(
    ch: &mut Channel,
    id: Uuid,
    launch: impl FnOnce() -> Result<Child>,
    recover: impl FnOnce() -> Result<()>,
) -> Result<()> {
    UNCLEAN.store(true, Ordering::Release);
    let Ok(mut child) = launch() else {
        // A failed spawn may already own a suspended process, an inherited
        // lock and OS journals. Drop alone cannot prove those are gone.
        recover()?;
        UNCLEAN.store(false, Ordering::Release);
        ch.reset(RESPONSE);
        return ch.respond(Reply::NotStarted { id });
    };
    serve_child(ch, &mut child, Child::serve, Child::stop)
}

fn serve_child<T>(
    ch: &mut Channel,
    child: &mut T,
    serve: impl FnOnce(&mut T, &mut Channel) -> Result<()>,
    stop: impl FnOnce(&mut T) -> Option<Receipt>,
) -> Result<()> {
    let _ = serve(child, ch);
    publish_stop(ch, stop(child))
}

fn publish_stop(ch: &mut Channel, result: Option<Receipt>) -> Result<()> {
    let Some(receipt) = result else {
        return Ok(());
    };
    UNCLEAN.store(!receipt.clean, Ordering::Release);
    *LAST.lock().ok().context(INVALID)? = Some(receipt);
    ch.reset(RESPONSE);
    ch.respond(Reply::Stopped {
        clean: receipt.clean,
    })
}

fn receipt(id: Uuid, owner: Owner, timeout: Duration) -> Result<Reply> {
    let until = Instant::now() + timeout;
    loop {
        // Read LAST after inspecting the lock. A stop that released the
        // lock has already published its receipt, including a failed audit.
        let idle = EXCLUSIVE.try_lock().is_ok();
        if let Some(receipt) = *LAST.lock().ok().context(INVALID)?
            && receipt.id == id
            && owner == receipt.owner
        {
            return Ok(Reply::Stopped {
                clean: receipt.clean,
            });
        }
        if idle || Instant::now() >= until {
            return Ok(Reply::Denied);
        }
        thread::sleep(Duration::from_millis(50));
    }
}

fn reserve(ch: &mut Channel) -> Result<Uuid> {
    let id = Uuid::new_v4();
    ch.reset(REQUEST);
    ch.respond(Reply::Reserved { id })?;
    let launch: wire::Launch = wire::read(ch, 1024)?;
    ensure!(launch.id == id, INVALID);
    Ok(id)
}

// Leave room for the response and for the client to receive it. No worker
// owns the child, lifetime pipe, workspace lock or journal writes.
#[cfg(any(windows, test))]
#[derive(Clone, Copy)]
pub(super) struct Commit<'a> {
    ch: &'a Channel,
    end: Instant,
}

#[cfg(any(windows, test))]
impl<'a> Commit<'a> {
    fn new(ch: &'a Channel) -> Self {
        Self {
            ch,
            end: Instant::now() + (wire::CHANGE_TIMEOUT - RESPONSE - Duration::from_secs(1)),
        }
    }

    pub(super) fn limit(self, budget: Duration) -> Self {
        Self {
            end: self.end.min(Instant::now() + budget),
            ..self
        }
    }

    pub(super) fn remaining(self) -> Result<Duration> {
        ensure!(!halting() && self.ch.awaiting_reply(), INVALID);
        self.end
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .context(INVALID)
    }

    pub(super) fn run<T: Send + 'static>(
        self,
        check: impl FnOnce() -> Result<T> + Send + 'static,
    ) -> Result<T> {
        use std::sync::mpsc::{self, RecvTimeoutError};
        self.remaining()?;
        let (tx, rx) = mpsc::channel();
        let end = self.end;
        thread::Builder::new()
            .name("tun-commit".into())
            .spawn(move || {
                // A stuck OS query must not accumulate more workers on retries.
                #[cfg(windows)]
                static QUERY: Mutex<()> = Mutex::new(());
                #[cfg(windows)]
                let Ok(slot) = QUERY.try_lock() else { return };
                if Instant::now() >= end {
                    return;
                }
                let result = check();
                #[cfg(windows)]
                drop(slot);
                let _ = tx.send(result);
            })?;
        loop {
            let wait = self.remaining()?.min(Duration::from_millis(50));
            match rx.recv_timeout(wait) {
                Ok(result) => {
                    self.remaining()?;
                    return result;
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => anyhow::bail!(INVALID),
            }
        }
    }
}

fn lease(
    ch: &mut Channel,
    heartbeat: Duration,
    prepare: Duration,
    mut apply: impl FnMut(Operation, &Channel) -> Result<()>,
) -> Result<()> {
    let deadline = Instant::now() + prepare;
    let mut active = false;
    loop {
        let limit = if active {
            heartbeat
        } else {
            heartbeat.min(deadline.saturating_duration_since(Instant::now()))
        };
        ch.reset(limit);
        let op = wire::read::<Operation>(ch, 1024)?;
        if op == Operation::Stop {
            return Ok(());
        }
        ensure!(active || Instant::now() < deadline, INVALID);
        ensure!(op != Operation::Commit || !active, INVALID);
        if let Err(error) = apply(op, ch) {
            if op == Operation::Commit
                && let Some(issue) = error.downcast_ref::<wire::TcpIssue>()
            {
                ch.reset(RESPONSE);
                ch.respond(Reply::TcpNotReady(*issue))?;
            }
            return Err(error);
        }
        let reply = if op == Operation::Commit {
            active = true;
            Reply::Committed
        } else {
            Reply::Checked
        };
        ch.reset(RESPONSE);
        ch.respond(reply)?;
    }
}

struct Child {
    state: Arc<Running>,
    work: Workspace,
    process: platform::Process,
    audit: Audit,
    attempted: bool,
    stopping: bool,
}

fn stop_owned(
    mut stop: impl FnMut() -> Result<()>,
    finish: impl FnOnce() -> Receipt,
) -> Option<Receipt> {
    // Keep the second bounded wait under the original reservation. A late
    // exit seen only by Drop would lose both the audit and its receipt.
    stop().or_else(|_| stop()).ok()?;
    Some(finish())
}

impl Child {
    fn launch(
        document: Value,
        owner: Owner,
        id: Uuid,
        audit: Audit,
        listeners: Listeners,
    ) -> Result<Self> {
        let policy = audit.policy.clone();
        let mut work = Workspace::stage(&policy, document)?;
        audit.before()?;
        ensure!(!halting() && platform::owner_present(owner), INVALID);
        work.retain_for_recovery();
        let process = platform::spawn(&work)?;
        let state = Arc::new(Running {
            id,
            owner,
            policy,
            pid: process.id(),
            api: Api::new(work.controller.clone(), process.id()),
            active: OnceLock::new(),
            changes: Changes::new(listeners),
        });
        Ok(Self {
            state,
            work,
            process,
            audit,
            attempted: false,
            stopping: false,
        })
    }

    fn ready(&mut self) -> Result<()> {
        let until = Instant::now() + CORE_READY;
        while Instant::now() < until {
            ensure!(self.state.attached() && self.process.running()?, INVALID);
            if self.state.api.version()
                && self.state.api.check(&self.state.policy, false).is_ok()
                && self
                    .state
                    .changes
                    .listeners
                    .try_lock()
                    .is_ok_and(|l| l.owned_by(self.process.id()))
            {
                return Ok(());
            }
            thread::sleep(Duration::from_millis(50));
        }
        anyhow::bail!(INVALID)
    }

    fn serve(&mut self, ch: &mut Channel) -> Result<()> {
        self.ready()?;
        let state = Arc::clone(&self.state);
        let pid = self.process.id();
        *CURRENT.lock().ok().context(INVALID)? = Some(state.clone());
        ch.reset(RESPONSE);
        ch.respond(Reply::Started { id: state.id, pid })?;
        lease(ch, LEASE, PREPARE, |op, _ch| {
            let active = state.active.get();
            if op == Operation::Commit {
                #[cfg(windows)]
                let commit = Commit::new(_ch);
                ensure!(self.process.running()?, INVALID);
                ensure!(active.is_none() && !self.attempted, INVALID);
                let listeners = state.changes.listeners.try_lock().ok().context(INVALID)?;
                #[cfg(target_os = "macos")]
                {
                    ensure!(state.attached(), INVALID);
                    state.api.check(&state.policy, false)?;
                    self.audit.before()?;
                    ensure!(state.attached() && listeners.owned_by(pid), INVALID);
                    self.work.arm(&state.policy)?;
                    self.attempted = true;
                    state.api.toggle(&state.policy, true)?;
                    self.audit.confirm(pid)?;
                    ensure!(state.attached() && listeners.owned_by(pid), INVALID);
                }
                #[cfg(windows)]
                let guard = self.commit_windows(commit, &listeners)?;
                ensure!(self.process.running()?, INVALID);
                state
                    .active
                    .set(Active {
                        audit: self.audit.clone(),
                        #[cfg(windows)]
                        guard,
                    })
                    .ok()
                    .context(INVALID)?;
            } else {
                ensure!(state.attached() && self.process.running()?, INVALID);
                state.changes.check(|listeners| {
                    state.api.check(&state.policy, active.is_some())?;
                    ensure!(listeners.owned_by(pid), INVALID);
                    Ok(())
                })?;
                if let Some(active) = active {
                    active.verify(pid)?;
                }
                ensure!(state.attached() && self.process.running()?, INVALID);
            }
            Ok(())
        })
    }

    #[cfg(windows)]
    fn commit_windows(
        &mut self,
        commit: Commit<'_>,
        listeners: &Listeners,
    ) -> Result<platform::Guard> {
        let state = self.state.clone();
        let pid = state.pid;
        let bin = self.work.bin.clone();
        let guard = commit.run(move || {
            ensure!(state.attached(), INVALID);
            state.api.check(&state.policy, false)?;
            platform::Guard::prepare(&bin, &state.policy)
        })?;
        let state = &self.state;
        guard.record(&self.work, &state.policy)?;
        // Keep the listener lock on the lease thread. A blocked IP Helper
        // snapshot must not prevent stop from taking the lock for cleanup.
        let listeners = listeners.clone();
        let running = state.clone();
        let audit = self.audit.clone();
        let listeners = commit.run(move || {
            audit.before()?;
            ensure!(running.attached() && listeners.owned_by(pid), INVALID);
            Ok(listeners)
        })?;
        self.work.arm(&state.policy)?;
        self.attempted = true;

        // The only write sent by a worker is to this child's unique private
        // controller. Never race a timed-out PATCH with a second toggle.
        let running = state.clone();
        commit.run(move || {
            let _writer = running.changes.writer.try_lock().ok().context(INVALID)?;
            ensure!(running.changes.open(), INVALID);
            running.api.toggle(&running.policy, true)
        })?;
        let mut audit = self.audit.clone();
        self.audit = commit.run(move || {
            audit.confirm(pid)?;
            Ok(audit)
        })?;
        let guard = guard.capture(&self.work, &self.audit, pid, commit)?;
        let audit = self.audit.clone();
        let running = state.clone();
        commit.run(move || {
            audit.verify(pid)?;
            ensure!(running.attached() && listeners.owned_by(pid), INVALID);
            Ok(())
        })?;
        Ok(guard)
    }

    fn stop(&mut self) -> Option<Receipt> {
        if self.stopping {
            return None;
        }
        self.stopping = true;
        self.state.changes.close();
        if let Ok(mut entry) = CURRENT.lock() {
            *entry = None;
        }
        // A concurrent reload or unresponsive API cannot pin the child.
        if self.attempted
            && self.process.running().unwrap_or(false)
            && let Ok(_writer) = self.state.changes.writer.try_lock()
            && let Ok(_lock) = self.state.changes.listeners.try_lock()
        {
            if cfg!(windows) && self.state.active.get().is_none() {
                // Give the controller a short chance to release Wintun. The
                // job and journal still determine actual exit and cleanup.
                let _ = self.state.api.abort_activation();
            } else {
                let _ = self.state.api.toggle(&self.state.policy, false);
            }
        }
        // No exit receipt until wait() on our own process handle succeeds.
        stop_owned(
            || self.process.stop(),
            || Receipt {
                id: self.state.id,
                owner: self.state.owner,
                clean: self.work.finish(&self.state.policy, self.attempted),
            },
        )
    }
}

impl Drop for Child {
    fn drop(&mut self) {
        if !self.stopping {
            let _ = self.stop();
        }
    }
}

pub(super) fn boot() -> bool {
    !halting() && assets::recover().is_ok()
}

#[cfg(all(test, target_os = "macos"))]
mod tests;
