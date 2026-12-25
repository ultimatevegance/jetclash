//! A protected Program Files installation, a separate UAC transaction and
//! an owner-bound, demand-start SCM service. None of this elevates the UI.
mod acl;
pub mod identity;
pub mod network;
mod pipe;
pub mod scm;
mod snapshot;
use crate::{
    Action, Status,
    hosted::{
        Policy,
        wire::{self, Channel, Reply, Request},
    },
};
use anyhow::{Context, Result, ensure};
pub use identity::Installation;
pub use pipe::{Listener, Pipe};
use scm::Service;
use std::{
    ffi::OsStr,
    os::windows::{
        ffi::OsStrExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::Path,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{
        ERROR_CANCELLED, ERROR_SERVICE_SPECIFIC_ERROR, GetLastError, WAIT_OBJECT_0, WAIT_TIMEOUT,
    },
    System::{
        Com::{COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoInitializeEx, CoUninitialize},
        Services::{SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STOP_PENDING, SERVICE_STOPPED},
        Threading::{GetExitCodeProcess, WaitForSingleObject},
    },
    UI::Shell::{SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW},
};

const INVALID: &str = "Could not verify JetClash service";
const PROBE: Duration = Duration::from_secs(3);

pub fn wide(s: impl AsRef<OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain([0]).collect()
}

fn probe(install: &Installation, pid: u32) -> Result<Status> {
    let _server = install.verify_server(pid)?;
    let mut ch = Channel::new(Pipe::connect(Path::new(pipe::NAME), pid, PROBE)?, PROBE);
    wire::write(&mut ch, &Request::Probe, 1024)?;
    Ok(match ch.reply()? {
        Reply::Ready => Status::Ready,
        Reply::Busy => Status::Busy,
        _ => Status::NeedsRepair,
    })
}

fn inspect(install: &Installation) -> Result<Status> {
    let Some(service) = Service::open(false)? else {
        return Ok(Status::NotInstalled);
    };
    if !service.current(install)? {
        return Ok(Status::NeedsRepair);
    }
    let state = service.status()?;
    Ok(match state.dwCurrentState {
        // Inspection never starts a stopped service. A new authorized lease
        // or an explicit attempt to recover a journal may demand-start it.
        SERVICE_STOPPED if state.dwWin32ExitCode == ERROR_SERVICE_SPECIFIC_ERROR => {
            Status::NeedsRepair
        }
        SERVICE_STOPPED => Status::Ready,
        SERVICE_START_PENDING | SERVICE_STOP_PENDING => Status::Busy,
        SERVICE_RUNNING => probe(install, state.dwProcessId).unwrap_or(Status::NeedsRepair),
        _ => Status::NeedsRepair,
    })
}

pub(crate) fn status() -> Status {
    if !std::env::current_exe().ok().is_some_and(|exe| {
        identity::program_dir()
            .ok()
            .is_some_and(|root| exe.parent() == Some(root.as_path()))
    }) {
        return Status::Relocate;
    }
    Installation::desktop()
        .and_then(|install| inspect(&install))
        .unwrap_or(Status::Untrusted)
}

struct Apartment;
impl Drop for Apartment {
    fn drop(&mut self) {
        // SAFETY: one successful CoInitializeEx on this thread.
        unsafe {
            CoUninitialize();
        }
    }
}

fn elevate(action: Action) -> Result<Status> {
    let install = Installation::desktop()?;
    let current = inspect(&install)?;
    let operation = match (action, current) {
        (Action::Install, Status::NotInstalled) => "--install",
        (Action::Repair, Status::Ready | Status::NeedsRepair) => "--repair",
        (Action::Uninstall, Status::Ready | Status::NeedsRepair) => "--uninstall",
        _ => return Ok(current),
    };
    let file = wide(install.helper());
    let dir = wide(&install.root);
    let args = wide(format!("{operation} {}", std::process::id()));
    let verb = wide("runas");
    // SAFETY: a fresh worker owns a single apartment, the protected helper
    // remains locked and UAC receives no paths or commands from preferences.
    let process = unsafe {
        ensure!(
            CoInitializeEx(
                std::ptr::null(),
                (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32
            ) >= 0,
            INVALID
        );
        let _apartment = Apartment;
        let mut info = SHELLEXECUTEINFOW {
            cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
            fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
            lpVerb: verb.as_ptr(),
            lpFile: file.as_ptr(),
            lpDirectory: dir.as_ptr(),
            lpParameters: args.as_ptr(),
            ..Default::default()
        };
        if ShellExecuteExW(&mut info) == 0 {
            return Ok(if GetLastError() == ERROR_CANCELLED {
                Status::Cancelled
            } else {
                Status::Failed
            });
        }
        ensure!(!info.hProcess.is_null(), INVALID);
        OwnedHandle::from_raw_handle(info.hProcess)
    };
    let mut code = 1;
    // SAFETY: the elevated helper's wait handle remains open across the query.
    unsafe {
        ensure!(
            WaitForSingleObject(process.as_raw_handle(), 60_000) == WAIT_OBJECT_0
                && GetExitCodeProcess(process.as_raw_handle(), &mut code) != 0
                && code == 0,
            INVALID
        );
    }
    let end = Instant::now() + PROBE;
    loop {
        match inspect(&install) {
            Ok(Status::NotInstalled) if action == Action::Uninstall => {
                return Ok(Status::NotInstalled);
            }
            Ok(result) if action != Action::Uninstall => return Ok(result),
            _ if Instant::now() >= end => return Ok(Status::Failed),
            _ => std::thread::sleep(Duration::from_millis(60)),
        }
    }
}

pub(crate) fn manage(action: Action) -> Status {
    std::thread::Builder::new()
        .name("jetclash-uac".into())
        .spawn(move || elevate(action))
        .ok()
        .and_then(|thread| thread.join().ok())
        .and_then(Result::ok)
        .unwrap_or(Status::Failed)
}

pub(crate) struct Broker {
    install: Installation,
    pid: u32,
    server: OwnedHandle,
    session: u32,
    policy: Policy,
}

impl Broker {
    pub(crate) fn new(policy: &Policy) -> Result<Self> {
        let client = identity::Desktop::open(std::process::id())?;
        let install = Installation::desktop()?;
        let service = Service::open(false)?.context(INVALID)?;
        let pid = service.start(&install)?;
        let server = install.verify_server(pid)?;
        Ok(Self {
            install,
            pid,
            server,
            session: client.session,
            policy: policy.clone(),
        })
    }

    fn check(&self) -> Result<()> {
        // SAFETY: retain the live process handle so an old broker can never
        // attach to a replacement that happens to receive the same PID.
        ensure!(
            identity::active_session(self.session)
                && unsafe { WaitForSingleObject(self.server.as_raw_handle(), 0) } == WAIT_TIMEOUT,
            INVALID
        );
        let service = Service::open(false)?.context(INVALID)?;
        let state = service.status()?;
        ensure!(
            state.dwCurrentState == SERVICE_RUNNING
                && state.dwProcessId == self.pid
                && service.current(&self.install)?,
            INVALID
        );
        Ok(())
    }

    pub(crate) fn authorized(&self) -> bool {
        self.check().is_ok()
    }

    pub(crate) fn connect(&self) -> Result<Pipe> {
        self.check()?;
        Ok(Pipe::connect(Path::new(pipe::NAME), self.pid, PROBE)?)
    }

    pub(crate) fn before_commit(&self) -> bool {
        self.dns_removed()
    }
    pub(crate) fn can_reconcile(&self) -> bool {
        // An unplugged instance with no IP bindings, DNS or routes can
        // still require the service's protected Commit evidence. Only
        // explicit recovery may request that audit. The final check and
        // every new activation continue to require complete absence.
        self.dns_removed() || network::unplugged(&self.policy).is_ok()
    }
    pub(crate) fn verify_dns(&self, _first: bool) -> bool {
        network::dns(&self.policy, true).is_ok()
    }
    pub(crate) fn dns_removed(&self) -> bool {
        network::check_device(&self.policy, false).is_ok()
            && network::dns(&self.policy, false).is_ok()
    }
}
