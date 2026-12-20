//! Thin ownership boundary for the system ServiceManagement and XPC client.
mod dns;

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

fn decode(value: c_int) -> Status {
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
    // SAFETY: no pointers, the native bridge checks system availability.
    decode(unsafe { jc_tun_status() })
}

pub(crate) fn manage(action: Action) -> Status {
    let request = match action {
        Action::Install => 1,
        Action::OpenSettings => 2,
        Action::Repair => 3,
        Action::Uninstall => 4,
    };
    // SAFETY: the action comes from the closed set above.
    decode(unsafe { jc_tun_manage(request) })
}

pub(crate) struct Broker {
    handle: NonNull<c_void>,
    dns: Mutex<Option<dns::Audit>>,
}

// SAFETY: the retained object is an immutable NSString. Each connection has
// its own native dispatch state. DNS observations are serialized separately.
unsafe impl Send for Broker {}
unsafe impl Sync for Broker {}

impl Broker {
    pub(crate) fn new(policy: &Policy) -> Result<Self> {
        let dns = policy
            .adapter
            .registers_dns()
            .then(|| dns::Audit::prepare(policy.ipv6))
            .transpose()?;
        // SAFETY: on success the native bridge transfers one retained object.
        let handle =
            NonNull::new(unsafe { jc_service_peer() }).context("TUN service unavailable")?;
        Ok(Self {
            handle,
            dns: Mutex::new(dns),
        })
    }

    pub(crate) fn connect(&self) -> Result<UnixStream> {
        // SAFETY: the retained pin lives through this borrow. The bridge
        // transfers a fresh, connected, close-on-exec AF_UNIX stream.
        let fd = unsafe { jc_service_channel(self.handle.as_ptr()) };
        ensure!(fd >= 0, "Could not authenticate TUN service");
        Ok(unsafe { UnixStream::from_raw_fd(fd) })
    }

    pub(crate) fn authorized(&self) -> bool {
        // SAFETY: bounded, read-only ServiceManagement status query.
        unsafe { jc_service_approved() == 1 }
    }

    fn audit(&self, check: impl FnOnce(&mut dns::Audit) -> Result<()>) -> bool {
        self.dns
            .lock()
            .is_ok_and(|mut audit| audit.as_mut().is_none_or(|a| check(a).is_ok()))
    }

    pub(crate) fn before_commit(&self) -> bool {
        self.audit(dns::Audit::before_commit)
    }

    pub(crate) fn verify_dns(&self, first: bool) -> bool {
        self.audit(|a| if first { a.published() } else { a.check() })
    }

    pub(crate) fn dns_removed(&self) -> bool {
        self.audit(dns::Audit::removed)
    }
}

impl Drop for Broker {
    fn drop(&mut self) {
        // SAFETY: this is the single owner of the retained peer requirement.
        unsafe { jc_service_release(self.handle.as_ptr()) }
    }
}

#[test]
fn only_explicit_ready_response_is_accepted() {
    for value in -1..=12 {
        assert_eq!(decode(value) == Status::Ready, value == 2);
    }
}
