//! A single, explicit Install and restart continues the live session. Ordinary
//! launches, crashes and imported preferences cannot request this transition.
use super::*;
use jetclash_tun::Status;
use std::sync::OnceLock;

// The worker is the only writer. Never infer the pre-stop state from a
// possibly stale view or the user's ordinary launch preferences.
pub type UpdateLease = OnceLock<UpdateSession>;

#[derive(Clone, Copy)]
pub struct UpdateSession {
    flags: u8,
    fingerprint: [u8; 64],
    // A frame carries a request, never the authority to open a TUN lease.
    trusted_tun_source: bool,
}

impl UpdateSession {
    const RUNNING: u8 = 1;
    const SYSTEM: u8 = 2;
    const TUN: u8 = 4;
    pub const SIZE: usize = 65;

    pub(super) fn capture(core: &CoreStatus, store: &Store) -> Result<Self> {
        core.check_update_handoff()?;
        let flags = (u8::from(core.running) * Self::RUNNING)
            | (u8::from(core.system) * Self::SYSTEM)
            | (u8::from(core.tun) * Self::TUN);
        Ok(Self {
            flags,
            fingerprint: store.update_fingerprint()?.as_bytes().try_into()?,
            trusted_tun_source: true,
        })
    }

    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut bytes = [0; Self::SIZE];
        bytes[0] = self.flags;
        bytes[1..].copy_from_slice(&self.fingerprint);
        bytes
    }

    pub fn decode(bytes: [u8; Self::SIZE]) -> Result<Self> {
        let flags = bytes[0];
        ensure!(matches!(flags, 0 | 1 | 3 | 5 | 7), "Invalid update session");
        ensure!(
            bytes[1..].iter().all(u8::is_ascii_hexdigit),
            "Invalid update identity"
        );
        Ok(Self {
            flags,
            fingerprint: bytes[1..].try_into()?,
            trusted_tun_source: false,
        })
    }

    #[cfg(target_os = "macos")]
    pub fn confirm_tun_source(&mut self) {
        self.trusted_tun_source = true;
    }

    pub(super) fn running(self) -> bool {
        self.flags & Self::RUNNING != 0
    }
    pub(super) fn system(self) -> bool {
        self.flags & Self::SYSTEM != 0
    }
    pub fn tun(self) -> bool {
        self.flags & Self::TUN != 0
    }
}

impl Worker {
    pub(super) fn stop_core(&mut self) -> Result<()> {
        self.retry = None;
        let result = self.runtime.stop();
        self.invalidate();
        if self.last_status.running {
            self.lists(true);
        }
        result?;
        self.log(Level::Info, "Mihomo stopped");
        Ok(())
    }

    pub(super) fn stop_for_update(&mut self, lease: Weak<UpdateLease>) -> Result<()> {
        self.ensure_update_idle()?;
        let owner = lease.upgrade().context(msgid!("Cancelled"))?;
        ensure!(owner.get().is_none(), msgid!("Cancelled"));
        let mut session = UpdateSession::capture(&self.runtime.update_status()?, &self.store)?;
        if let Err(error) = self.stop_core() {
            // Do not try to open another session when cleanup is uncertain.
            if self.runtime.status() == CoreStatus::default() {
                // A failed restore can mean another program changed the OS
                // settings. Do not take those back after a failed stop.
                session.flags &= !UpdateSession::SYSTEM;
                self.resume_update(session)?;
            }
            return Err(error);
        }
        ensure!(
            self.runtime.status() == CoreStatus::default(),
            msgid!("Cannot confirm core status")
        );
        ensure!(owner.set(session).is_ok(), msgid!("Cancelled"));
        self.install = lease;
        Ok(())
    }

    pub(super) fn abort_update(&mut self, owner: Arc<UpdateLease>) -> Result<()> {
        ensure!(
            self.install.ptr_eq(&Arc::downgrade(&owner)),
            msgid!("Cancelled")
        );
        self.install = Weak::new();
        self.resume_update(*owner.get().context(msgid!("Cancelled"))?)
    }

    pub(super) fn resume_update(&mut self, session: UpdateSession) -> Result<()> {
        self.resume_with_service(session, jetclash_tun::status)
    }

    pub(super) fn resume_with_service(
        &mut self,
        session: UpdateSession,
        inspect: impl Fn() -> Status,
    ) -> Result<()> {
        if !session.running() {
            return Ok(());
        }
        let stopped = self.runtime.status();
        ensure!(
            stopped == CoreStatus::default(),
            msgid!("Cannot confirm core status")
        );
        ensure!(
            self.store.update_fingerprint()?.as_bytes() == session.fingerprint,
            msgid!("State changed; confirm again")
        );
        let mut service = session.tun().then(|| {
            if session.trusted_tun_source {
                inspect()
            } else {
                Status::Failed
            }
        });
        if service == Some(Status::Ready) {
            let snapshot = self.state.clone();
            if let Err(error) = self.set_tun(true, &snapshot, &stopped) {
                // A service can become stale between the probe and activation.
                // Recheck only after confirmed cleanup and never retry a lease.
                if self.runtime.status() == CoreStatus::default()
                    && inspect() == Status::NeedsRepair
                {
                    service = Some(Status::NeedsRepair);
                } else {
                    self.done(0, Err(error));
                }
            }
        }
        // Keep the ordinary core and any requested system proxy usable while
        // the user decides whether to repair the service. Never overlap an
        // unconfirmed TUN lease, or publish a proxy before listener readback.
        let result = (|| {
            if self.runtime.status() == CoreStatus::default() {
                self.start()?;
            }
            if session.system() {
                self.runtime
                    .status()
                    .usable_port()
                    .context(msgid!("Cannot confirm core status"))?;
                self.runtime.set_proxy(true)?;
                self.route_changed();
            }
            Ok(())
        })();
        self.refresh_status();
        if let Some(status) = service.filter(|s| *s != Status::Ready) {
            self.emit(Event::UpdateTun(status));
        }
        result
    }
}
