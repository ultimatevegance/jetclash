//! Desktop side of a single user-authorized session. The privileged core's
//! private socket/pipe is never returned to the user or opened over TCP.
mod adapter;
mod listeners;
mod policy;
mod recovery;
#[cfg(windows)]
pub use listeners::tunnel_tcp;
pub use listeners::{Listeners, owns_dns};
use recovery::Pending;
pub use recovery::{interrupted, reconcile};
pub mod wire;
use crate::platform::Broker;
pub use adapter::{Adapter, DNS4, DNS6, V4, V6};
use anyhow::{Context, Result, bail, ensure};
pub use policy::Policy;
use serde_json::Value;
use std::{
    io::{self, Read},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, RecvTimeoutError},
    },
    thread,
    time::{Duration, Instant},
};
use uuid::Uuid;
use wire::{Call, Channel, Operation, Reply, Request};

const LOST: &str = msgid!("TUN service disconnected.");
const REFUSED: &str = msgid!("Check the service installation and core configuration.");
const UNVERIFIED: &str = msgid!("Could not verify the TUN device, routes or DNS.");
const UNCONFIRMED: &str = msgid!("No TUN cleanup receipt.");
const UNAUTHORIZED: &str = msgid!("Could not verify TUN service authorization.");
const SESSION_ENDED: &str = msgid!("The TUN service stopped this session.");
const ACTIVE_DNS: &str = msgid!("Could not verify the active TUN DNS settings.");
const UNCLEAN: &str = msgid!("The TUN service could not confirm network cleanup.");
const RECORD_ERROR: &str = msgid!("Could not clear the TUN recovery record.");
#[cfg(target_os = "macos")]
const UNRESTORED: &str = msgid!("Could not verify that the original DNS settings were restored.");
#[cfg(windows)]
const UNRESTORED: &str = UNVERIFIED;
const START: Duration = Duration::from_secs(20);
const CHANGE: Duration = Duration::from_secs(15);
const CHECK: Duration = Duration::from_secs(5);

/// A launch request reached the service but its result could not be read.
/// Keep the local recovery record until a matching receipt or a fresh OS
/// audit under the inherited process lock proves it is safe to continue.
#[derive(Debug)]
pub struct UnknownLaunch;
impl std::fmt::Display for UnknownLaunch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(UNCONFIRMED)
    }
}
impl std::error::Error for UnknownLaunch {}

/// The service confirmed a clean stop but the desktop has not yet seen
/// the original DNS resolver return. The recovery record is still required.
#[cfg(target_os = "macos")]
#[derive(Debug)]
pub struct DnsNotRestored;

#[cfg(target_os = "macos")]
impl std::fmt::Display for DnsNotRestored {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(UNRESTORED)
    }
}

#[cfg(target_os = "macos")]
impl std::error::Error for DnsNotRestored {}

// This applies only to the original desktop's audit after a confirmed stop.
// A failed probe of a replacement service cannot establish that the core exited.
fn cleanup_error(reason: &'static str) -> anyhow::Error {
    #[cfg(target_os = "macos")]
    if reason == UNRESTORED {
        return DnsNotRestored.into();
    }
    anyhow::Error::msg(reason)
}

struct Life {
    alive: AtomicBool,
    exited: AtomicBool,
    interruption: OnceLock<&'static str>,
    writer: Mutex<()>,
}

impl Life {
    fn new() -> Self {
        Self {
            alive: AtomicBool::new(true),
            exited: AtomicBool::new(false),
            interruption: OnceLock::new(),
            writer: Mutex::new(()),
        }
    }

    fn revoke(&self) {
        self.alive.store(false, Ordering::Release);
    }

    fn interrupt(&self, reason: &'static str) {
        let _ = self.interruption.set(reason);
        self.revoke();
    }

    /// Once a config write starts, only a complete, operation-specific
    /// response can leave the session usable. A timeout can outlive both the
    /// caller and its stream. Retire all Access clones before returning it.
    fn change(&self, ch: &mut Channel, request: &Request) -> Result<bool> {
        // A competing clone must not queue a rollback while an earlier
        // request can still become ambiguous. No bytes have been sent yet.
        let _write = self
            .writer
            .try_lock()
            .ok()
            .context("Configuration change in progress")?;
        ensure!(self.alive.load(Ordering::Acquire), LOST);
        let reload = matches!(request, Request::Reload { .. });
        let frame = wire::encode(
            request,
            if reload {
                wire::CONFIG_LIMIT
            } else {
                wire::API_LIMIT
            },
        )?;
        ensure!(self.alive.load(Ordering::Acquire), LOST);
        (|| {
            wire::write_frame(ch, &frame)?;
            let applied = match (reload, ch.reply()?) {
                (true, Reply::Reloaded) => true,
                (true, Reply::Rejected) => false,
                (false, Reply::Http(status @ (204 | 400))) => {
                    // The PATCH reply has exactly one empty terminal frame.
                    let mut end = [0; 4];
                    std::io::Read::read_exact(ch, &mut end)?;
                    ensure!(end == [0; 4], LOST);
                    status == 204
                }
                _ => bail!(LOST),
            };
            ensure!(self.alive.load(Ordering::Acquire), LOST);
            Ok(applied)
        })()
        .inspect_err(|_| self.revoke())
    }
}

// Existing controller responses can outlive their Access clone. Never let
// bytes buffered before a failed write attest the state of a revoked route.
struct SessionBody<T> {
    life: Arc<Life>,
    input: T,
}

impl<T: Read> Read for SessionBody<T> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let check = || {
            if self.life.alive.load(Ordering::Acquire) {
                Ok(())
            } else {
                Err(io::Error::new(io::ErrorKind::ConnectionAborted, LOST))
            }
        };
        check()?;
        let count = self.input.read(buf)?;
        check()?;
        Ok(count)
    }
}

/// Cloning an API reference cannot renew a lease or affect any other session.
#[derive(Clone)]
pub struct Access {
    broker: Arc<Broker>,
    id: Uuid,
    pid: u32,
    life: Arc<Life>,
}

impl Access {
    pub fn pid(&self) -> u32 {
        self.pid
    }
    pub fn alive(&self) -> bool {
        self.life.alive.load(Ordering::Acquire)
    }
    pub fn exited(&self) -> bool {
        self.life.exited.load(Ordering::Acquire)
    }

    fn open(&self, timeout: Duration) -> Result<Channel> {
        ensure!(self.alive(), LOST);
        let stream = self.broker.connect()?;
        ensure!(self.alive(), LOST);
        Ok(Channel::new(stream, timeout))
    }

    pub fn request(
        &self,
        method: &str,
        path: &str,
        argument: Option<Value>,
        timeout: Duration,
    ) -> Result<ureq::http::Response<ureq::Body>> {
        let call = Call {
            method: method.into(),
            path: path.into(),
            argument,
            timeout_ms: u32::try_from(timeout.as_millis().max(1))?,
        };
        let request = Request::Api { id: self.id, call };
        if method == "PATCH" {
            // The service also checks the controller, original adapter and
            // socket owners on both sides of the core's own timeout.
            let mut ch = self.open(CHANGE + CHECK)?;
            let applied = self.life.change(&mut ch, &request)?;
            return Ok(ureq::http::Response::builder()
                .status(if applied { 204 } else { 400 })
                .body(ureq::Body::builder().reader(std::io::empty()))?);
        }
        let frame = wire::encode(&request, wire::API_LIMIT)?;
        let mut ch = self.open(timeout)?;
        wire::write_frame(&mut ch, &frame)?;
        let Reply::Http(status) = ch.reply()? else {
            bail!("Service controller request refused")
        };
        ensure!(self.alive(), LOST);
        let body = SessionBody {
            life: self.life.clone(),
            input: wire::Body::new(ch),
        };
        Ok(ureq::http::Response::builder()
            .status(status)
            .body(ureq::Body::builder().reader(body))?)
    }

    pub fn reload(&self, document: Value) -> Result<()> {
        Policy::check(&document)?;
        let mut ch = self.open(Duration::from_secs(65))?;
        ensure!(
            self.life.change(
                &mut ch,
                &Request::Reload {
                    id: self.id,
                    document
                }
            )?,
            "Service rejected the new configuration"
        );
        Ok(())
    }
}

enum Command {
    Commit(mpsc::SyncSender<bool>),
    Stop,
}

type Cleanup = Result<(), &'static str>;

pub struct Session {
    access: Access,
    tx: mpsc::Sender<Command>,
    monitor: Option<thread::JoinHandle<Cleanup>>,
    pending: Arc<Pending>,
    cleanup: Cleanup,
}

/// The service holds the exclusive slot while the desktop still has its
/// ordinary proxy. A dropped reservation never starts a child or writes a
/// recovery marker. Only this stream can complete the handoff.
pub struct Reservation {
    broker: Arc<Broker>,
    ch: Channel,
    id: Uuid,
    root: PathBuf,
    policy: Policy,
    expires: Instant,
}

fn reserve(ch: &mut Channel, document: Value) -> Result<Uuid> {
    wire::write(ch, &Request::Start { document }, wire::CONFIG_LIMIT)?;
    match ch.reply()? {
        Reply::Reserved { id }
            if id.get_version_num() == 4 && id.get_variant() == uuid::Variant::RFC4122 =>
        {
            Ok(id)
        }
        Reply::NetworkUnavailable => bail!(UNVERIFIED),
        _ => bail!(REFUSED),
    }
}

fn launch(
    ch: &mut Channel,
    root: &Path,
    policy: &Policy,
    id: Uuid,
    valid: impl FnOnce() -> bool,
) -> Result<(Pending, u32)> {
    ensure!(!id.is_nil(), REFUSED);
    let pending = Pending::publish(root, id, policy).map_err(|e| {
        if interrupted(root) {
            e.context(UnknownLaunch)
        } else {
            e
        }
    })?;
    // File creation and the durability barrier can outlast the reservation.
    // No launch frame was sent, so this exact marker can still be withdrawn.
    if !valid() {
        pending.clear().context(UnknownLaunch)?;
        bail!(REFUSED)
    }
    ch.reset(START);
    wire::write(ch, &wire::Launch { id }, 1024).context(UnknownLaunch)?;
    match ch.reply().context(UnknownLaunch)? {
        Reply::Started { id: started, pid } if pid > 1 && started == id => Ok((pending, pid)),
        Reply::NotStarted { id: failed } if failed == id => {
            pending.clear().context(UnknownLaunch)?;
            bail!(REFUSED)
        }
        // A child may have exited during its readiness checks.
        Reply::Stopped { clean: true } => {
            pending.clear().context(UnknownLaunch)?;
            bail!(REFUSED)
        }
        _ => Err(UnknownLaunch.into()),
    }
}

impl Reservation {
    pub fn new(document: Value, root: &Path) -> Result<Self> {
        ensure!(!interrupted(root), UnknownLaunch);
        let policy = Policy::check(&document)?;
        let broker = Arc::new(Broker::new(&policy)?);
        let mut ch = Channel::new(broker.connect()?, START);
        let id = reserve(&mut ch, document)?;
        // Leave room for writing the marker before the service's 12 s
        // deadline. No Launch will be sent after a slow local shutdown.
        Ok(Self {
            broker,
            ch,
            id,
            root: root.to_owned(),
            policy,
            expires: Instant::now() + Duration::from_secs(10),
        })
    }

    pub fn launch(self) -> Result<Session> {
        let Self {
            broker,
            mut ch,
            id,
            root,
            policy,
            expires,
        } = self;
        ensure!(broker.authorized() && Instant::now() < expires, REFUSED);
        let (pending, pid) = launch(&mut ch, &root, &policy, id, || {
            broker.authorized() && Instant::now() < expires
        })?;
        let pending = Arc::new(pending);
        let marker = pending.clone();
        let life = Arc::new(Life::new());
        let access = Access {
            broker: broker.clone(),
            id,
            pid,
            life: life.clone(),
        };
        let (tx, rx) = mpsc::channel();
        let monitor = thread::Builder::new()
            .name("jetclash-service-lease".into())
            .spawn(move || {
                let cleanup = monitor(
                    &mut ch,
                    rx,
                    &life,
                    broker.as_ref(),
                    Duration::from_secs(1),
                    || marker.arm(),
                );
                drop(ch);
                if life.exited.load(Ordering::Acquire) {
                    return cleanup;
                }
                // A late stop receipt may be fetched through a fresh authenticated
                // connection. A probe, a different session or a new daemon cannot
                // attest the old process's exit.
                if let Ok(clean) = receipt(&broker, id) {
                    life.exited.store(true, Ordering::Release);
                    return confirm_cleanup(clean, marker.armed(), broker.as_ref());
                }
                Err(UNCONFIRMED)
            })
            .context(UnknownLaunch)?;
        Ok(Session {
            access,
            tx,
            monitor: Some(monitor),
            pending,
            cleanup: Err(UNCONFIRMED),
        })
    }
}

impl Session {
    pub fn access(&self) -> Access {
        self.access.clone()
    }
    pub fn healthy(&self) -> bool {
        self.access.alive() && self.monitor.as_ref().is_some_and(|m| !m.is_finished())
    }
    pub fn interruption(&self) -> Option<&'static str> {
        self.access.life.interruption.get().copied()
    }
    pub fn commit(&self) -> Result<()> {
        let (tx, rx) = mpsc::sync_channel(1);
        if !self.healthy()
            || self.tx.send(Command::Commit(tx)).is_err()
            || !rx.recv_timeout(CHANGE + CHECK).unwrap_or(false)
            || !self.healthy()
        {
            self.access.life.revoke();
            bail!(self.interruption().unwrap_or(UNVERIFIED));
        }
        Ok(())
    }
    pub fn stop(&mut self) -> Result<()> {
        if let Some(monitor) = self.monitor.take() {
            // Revocation starts now. Other threads must not start a new
            // controller request or follow a provider redirect during join.
            self.access.life.revoke();
            let _ = self.tx.send(Command::Stop);
            self.cleanup = monitor.join().unwrap_or(Err(UNCONFIRMED)).and_then(|()| {
                if !self.access.exited() {
                    return Err(UNCONFIRMED);
                }
                self.pending.clear().map_err(|_| RECORD_ERROR)
            });
        }
        self.cleanup.map_err(cleanup_error)?;
        ensure!(self.access.exited(), UNCONFIRMED);
        Ok(())
    }

    /// Explicit Stop retry only. The first attempt and Drop never turn an
    /// uncertain shutdown into success based on a probe or reconnection.
    pub fn retry_cleanup(&mut self) -> Result<()> {
        if self.cleanup.is_ok() || self.monitor.is_some() {
            return Ok(());
        }
        let broker = self.access.broker.as_ref();
        self.pending
            .retry(broker, receipt(broker, self.access.id), recovery::connect)?;
        self.access.life.exited.store(true, Ordering::Release);
        self.cleanup = Ok(());
        Ok(())
    }
}

fn receipt(broker: &Broker, id: Uuid) -> Result<bool> {
    let mut ch = Channel::new(broker.connect()?, CHANGE);
    wire::write(&mut ch, &Request::Receipt { id }, 1024)?;
    let Reply::Stopped { clean } = ch.reply()? else {
        bail!(UNCONFIRMED)
    };
    Ok(clean)
}
impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

trait Approval {
    fn approved(&self) -> bool;
    fn before(&self) -> bool;
    fn before_recovery(&self) -> bool {
        self.before()
    }
    fn verify(&self, first: bool) -> bool;
    fn removed(&self) -> bool;
}

impl Approval for Broker {
    fn approved(&self) -> bool {
        self.authorized()
    }
    fn before(&self) -> bool {
        self.before_commit()
    }
    #[cfg(windows)]
    fn before_recovery(&self) -> bool {
        self.can_reconcile()
    }
    fn verify(&self, first: bool) -> bool {
        self.verify_dns(first)
    }
    fn removed(&self) -> bool {
        self.dns_removed()
    }
}

// The service can attest process exit even if its network audit failed.
// A clean service receipt still needs the desktop's original DNS baseline.
fn confirm_cleanup(clean: bool, attempted: bool, guard: &impl Approval) -> Cleanup {
    if !clean {
        return Err(UNCLEAN);
    }
    if attempted && !guard.removed() {
        return Err(UNRESTORED);
    }
    Ok(())
}

fn monitor(
    ch: &mut Channel,
    rx: mpsc::Receiver<Command>,
    life: &Life,
    guard: &impl Approval,
    interval: Duration,
    arm: impl Fn() -> Result<()>,
) -> Cleanup {
    let mut active = false;
    let mut attempted = false;
    let mut stopped = None;
    let mut service_stopping = false;
    loop {
        let commit = match rx.recv_timeout(interval) {
            Ok(Command::Stop) | Err(RecvTimeoutError::Disconnected) => break,
            Ok(Command::Commit(tx)) if !active => Some(tx),
            Ok(Command::Commit(tx)) => {
                let _ = tx.send(false);
                break;
            }
            Err(RecvTimeoutError::Timeout) => None,
        };
        if !life.alive.load(Ordering::Acquire) {
            break;
        }
        if !guard.approved() {
            life.interrupt(UNAUTHORIZED);
            break;
        }
        if commit.is_some() && !guard.before() {
            life.interrupt(UNVERIFIED);
            break;
        }
        let (op, expected) = if commit.is_some() {
            if arm().is_err() || !guard.approved() || !life.alive.load(Ordering::Acquire) {
                break;
            }
            attempted = true;
            ch.reset(CHANGE);
            (Operation::Commit, Reply::Committed)
        } else {
            ch.reset(CHECK);
            (Operation::Check, Reply::Checked)
        };
        let result = wire::write(ch, &op, 1024).and_then(|()| ch.reply());
        let ok = match result {
            Ok(Reply::Stopped { clean }) => {
                life.interrupt(SESSION_ENDED);
                stopped = Some(clean);
                false
            }
            Ok(Reply::TcpNotReady(issue)) if commit.is_some() => {
                life.interrupt(issue.message());
                service_stopping = true;
                false
            }
            Ok(r) if r != expected => false,
            Ok(_) if (active || commit.is_some()) && !guard.verify(commit.is_some()) => {
                life.interrupt(ACTIVE_DNS);
                false
            }
            Ok(_) if commit.is_some() && !guard.approved() => {
                life.interrupt(UNAUTHORIZED);
                false
            }
            Ok(_) => life.alive.load(Ordering::Acquire),
            // The stream is no longer framed. Dropping it also revokes the
            // service lease; a late response cannot attest another operation.
            Err(_) => {
                life.revoke();
                return Err(UNCONFIRMED);
            }
        };
        if let Some(tx) = commit {
            active = ok;
            if tx.send(ok).is_err() {
                break;
            }
        }
        if !ok {
            break;
        }
    }
    life.revoke();
    ch.reset(CHANGE);
    let receipt = stopped.or_else(|| {
        // A failed Commit has already ended the service's command loop.
        // Its diagnostic is not a receipt: still require a separate Stopped.
        if !service_stopping {
            wire::write(ch, &Operation::Stop, 1024).ok()?;
        }
        match ch.reply().ok()? {
            Reply::Stopped { clean } => Some(clean),
            _ => None,
        }
    });
    life.exited.store(receipt.is_some(), Ordering::Release);
    confirm_cleanup(receipt.ok_or(UNCONFIRMED)?, attempted, guard)
}

#[cfg(test)]
pub(crate) mod tests;
