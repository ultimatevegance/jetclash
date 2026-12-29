//! Thin ownership boundary for the system ServiceManagement and XPC client.
mod dns;
mod local;

use crate::{Action, Status, hosted::Policy};
use anyhow::{Context, Result, ensure};
use std::{
    ffi::{c_int, c_void},
    os::{fd::FromRawFd, unix::net::UnixStream},
    ptr::NonNull,
    sync::Mutex,
};

unsafe extern "C" {
    fn jc_tun_status() -> c_int;
    fn jc_tun_manage(action: c_int) -> c_int;
    fn jc_service_peer() -> *mut c_void;
    fn jc_service_release(peer: *mut c_void);
    fn jc_service_channel(peer: *mut c_void) -> c_int;
    fn jc_service_approved() -> c_int;
}

pub(crate) fn decode(value: c_int) -> Status {
    match value {
        0 => Status::NotInstalled,
        1 => Status::ApprovalRequired,
        2 => Status::Ready,
        3 => Status::NeedsRepair,
        4 => Status::Unsupported,
        5 => Status::Untrusted,
        6 => Status::Relocate,
        7 => Status::Busy,
        8 => Status::Cancelled,
        _ => Status::Failed,
    }
}

pub(crate) fn status() -> Status {
    if crate::mac_install::local_build() {
        return local::status();
    }
    // SAFETY: no pointers, the native bridge checks system availability.
    decode(unsafe { jc_tun_status() })
}

pub(crate) fn manage(action: Action) -> Status {
    if crate::mac_install::local_build() {
        return local::manage(action);
    }
    let request = match action {
        Action::Install => 1,
        Action::OpenSettings => 2,
        Action::Repair => 3,
        Action::Uninstall => 4,
    };
    // SAFETY: the action comes from the closed set above.
    decode(unsafe { jc_tun_manage(request) })
}

enum Peer {
    Developer(NonNull<c_void>),
    Local(crate::mac_install::Grant),
}

pub(crate) struct Broker {
    peer: Peer,
    dns: Dns,
}

enum Dns {
    Disabled,
    Session(Mutex<dns::Audit>),
    Recovery,
}

// SAFETY: the pin is an immutable NSString or an owned hash. Each connection has
// its own native dispatch state. DNS observations are serialized separately.
unsafe impl Send for Broker {}
unsafe impl Sync for Broker {}

impl Broker {
    pub(crate) fn new(policy: &Policy) -> Result<Self> {
        Self::with_dns(if policy.adapter.registers_dns() {
            Dns::Session(Mutex::new(dns::Audit::prepare(policy.ipv6)?))
        } else {
            Dns::Disabled
        })
    }

    // A new desktop recovering a marker has no live uplink baseline. Check
    // for absence on both sides of Reconcile, even if Wi-Fi is still down.
    pub(crate) fn for_recovery(policy: &Policy) -> Result<Self> {
        Self::with_dns(if policy.adapter.registers_dns() {
            Dns::Recovery
        } else {
            Dns::Disabled
        })
    }

    fn with_dns(dns: Dns) -> Result<Self> {
        let peer = if crate::mac_install::local_build() {
            Peer::Local(local::peer()?)
        } else {
            // SAFETY: on success the native bridge transfers one retained object.
            Peer::Developer(
                NonNull::new(unsafe { jc_service_peer() }).context("TUN service unavailable")?,
            )
        };
        Ok(Self { peer, dns })
    }

    pub(crate) fn connect(&self) -> Result<UnixStream> {
        // SAFETY: the retained pin lives through this borrow. The bridge
        // transfers a fresh, connected, close-on-exec AF_UNIX stream.
        let fd = match &self.peer {
            Peer::Developer(handle) => unsafe { jc_service_channel(handle.as_ptr()) },
            Peer::Local(grant) => local::channel(&grant.service),
        };
        ensure!(fd >= 0, "Could not authenticate TUN service");
        Ok(unsafe { UnixStream::from_raw_fd(fd) })
    }

    pub(crate) fn authorized(&self) -> bool {
        // SAFETY: bounded, read-only ServiceManagement status query.
        match &self.peer {
            Peer::Developer(_) => unsafe { jc_service_approved() == 1 },
            Peer::Local(grant) => local::approved(grant),
        }
    }

    fn audit(&self, check: impl FnOnce(&mut dns::Audit) -> Result<()>) -> bool {
        match &self.dns {
            Dns::Disabled => true,
            Dns::Recovery => false,
            Dns::Session(audit) => audit
                .lock()
                .is_ok_and(|mut audit| check(&mut audit).is_ok()),
        }
    }

    pub(crate) fn before_commit(&self) -> bool {
        self.audit(dns::Audit::before_commit)
    }

    pub(crate) fn can_reconcile(&self) -> bool {
        match self.dns {
            Dns::Disabled => true,
            Dns::Recovery => dns::verify_removal().is_ok(),
            Dns::Session(_) => false,
        }
    }

    pub(crate) fn verify_dns(&self, first: bool) -> bool {
        self.audit(|a| if first { a.published() } else { a.check() })
    }

    pub(crate) fn dns_removed(&self) -> bool {
        match self.dns {
            Dns::Recovery => self.can_reconcile(),
            _ => self.audit(dns::Audit::removed),
        }
    }
}

impl Drop for Broker {
    fn drop(&mut self) {
        // SAFETY: this is the single owner of the retained peer requirement.
        if let Peer::Developer(handle) = self.peer {
            unsafe { jc_service_release(handle.as_ptr()) }
        }
    }
}

#[test]
fn only_explicit_ready_response_is_accepted() {
    for value in -1..=12 {
        assert_eq!(decode(value) == Status::Ready, value == 2);
    }
}
