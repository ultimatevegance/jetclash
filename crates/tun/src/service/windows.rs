//! LocalSystem service and its separate, UAC-approved maintenance entry.
//! No paths, profile data or command lines cross the elevation boundary.
mod child;
mod filter_snapshot;
mod filters;
mod firewall;
#[cfg(test)]
mod isolated;
mod ownership;
mod wintun;
use super::{
    assets,
    host::{self, Commit, Owner},
    network::{Audit, settle, try_settle},
};
use anyhow::{Context, Result, bail, ensure};
pub(super) use child::{Process, spawn};
use jetclash_tun::{
    Action,
    hosted::{Policy, wire::TcpIssue},
    windows::{
        Installation, Listener, Pipe,
        identity::{self, Desktop},
        network, scm, wide,
    },
};
use serde_json::Value;
use std::{
    ffi::c_void,
    fs::{self, File},
    io,
    os::windows::{
        fs::{MetadataExt, OpenOptionsExt},
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::{Path, PathBuf},
    ptr::{null, null_mut},
    sync::{
        Mutex, OnceLock,
        atomic::{AtomicBool, AtomicPtr, Ordering},
    },
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{
        ERROR_BUSY, ERROR_CALL_NOT_IMPLEMENTED, ERROR_SERVICE_SPECIFIC_ERROR, WAIT_OBJECT_0,
    },
    Storage::FileSystem::{
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
    },
    System::{
        LibraryLoader::{LOAD_LIBRARY_SEARCH_SYSTEM32, SetDefaultDllDirectories},
        Services::*,
        Threading::{CreateEventW, SetEvent, WaitForSingleObject},
    },
};

const INVALID: &str = "Service unavailable";
const CORE: &str = "mihomo.exe";
static INSTALL: OnceLock<Installation> = OnceLock::new();
static STOP: OnceLock<OwnedHandle> = OnceLock::new();
static STATUS: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static GATE: Mutex<()> = Mutex::new(());
static SUCCESS: AtomicBool = AtomicBool::new(false);

fn installation() -> Result<&'static Installation> {
    INSTALL.get().context(INVALID)
}

pub(super) fn run() -> Result<()> {
    // SAFETY: this is a dedicated executable. No UI/plugin DLLs are loaded.
    ensure!(
        unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) } != 0,
        INVALID
    );
    let args = std::env::args_os()
        .skip(1)
        .map(|s| s.into_string().ok().context(INVALID))
        .collect::<Result<Vec<_>>>()?;
    match args.as_slice() {
        [operation, pid] => {
            let action = match operation.as_str() {
                "--install" => Action::Install,
                "--repair" => Action::Repair,
                "--uninstall" => Action::Uninstall,
                _ => bail!(INVALID),
            };
            identity::elevated(false)?;
            let client = Desktop::open(pid.parse()?)?;
            ensure!(client.pid.to_string() == *pid, INVALID);
            let install = Installation::open(client.owner.clone())?;
            install.verify_helper()?;
            if action != Action::Uninstall {
                let engines = install.engines()?;
                assets::verify_source(&engines.join(CORE), &engines)?;
            }
            ensure!(client.alive(), INVALID);
            scm::maintain(&install, action, || maintenance(&install.root, action))
        }
        [service, sid, helper, app] if service == "--service" => {
            identity::elevated(true)?;
            let install = Installation::open(sid.clone())?;
            install.verify_helper()?;
            ensure!(
                install.service_hash == *helper && install.desktop_hash == *app,
                INVALID
            );
            INSTALL.set(install).ok().context(INVALID)?;
            let mut name = wide(scm::NAME);
            let table = [
                SERVICE_TABLE_ENTRYW {
                    lpServiceName: name.as_mut_ptr(),
                    lpServiceProc: Some(service_main),
                },
                SERVICE_TABLE_ENTRYW::default(),
            ];
            // SAFETY: the table and its name outlive the blocking dispatcher.
            ensure!(
                unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } != 0
                    && SUCCESS.load(Ordering::Acquire),
                INVALID
            );
            Ok(())
        }
        _ => bail!(INVALID),
    }
}

fn maintenance(root: &Path, action: Action) -> Result<()> {
    if root.join("service-data").try_exists()? {
        assets::recover()?;
        if action == Action::Uninstall {
            let dir = private_root()?;
            // The exclusive maintenance operation disabled demand-start.
            // Never recursively remove an unknown installation directory.
            fs::remove_file(dir.join("owner"))?;
            fs::remove_dir(dir)?;
        }
    }
    Ok(())
}

fn report(state: u32, error: bool) -> Result<()> {
    let handle = STATUS.load(Ordering::Acquire);
    ensure!(!handle.is_null(), INVALID);
    let pending = matches!(state, SERVICE_START_PENDING | SERVICE_STOP_PENDING);
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: if state == SERVICE_RUNNING {
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
        } else {
            0
        },
        dwWin32ExitCode: if error {
            ERROR_SERVICE_SPECIFIC_ERROR
        } else {
            0
        },
        dwServiceSpecificExitCode: u32::from(error),
        dwCheckPoint: u32::from(pending),
        dwWaitHint: if pending { 25_000 } else { 0 },
    };
    // SAFETY: the handle was returned by the active SCM dispatcher.
    ensure!(unsafe { SetServiceStatus(handle, &status) } != 0, INVALID);
    Ok(())
}

unsafe extern "system" fn control(
    code: u32,
    _kind: u32,
    _data: *mut c_void,
    _ctx: *mut c_void,
) -> u32 {
    match code {
        SERVICE_CONTROL_INTERROGATE => return 0,
        SERVICE_CONTROL_SHUTDOWN | SERVICE_CONTROL_STOP | scm::MAINTENANCE => {}
        _ => return ERROR_CALL_NOT_IMPLEMENTED,
    }
    // Serialize with admitting the already-authenticated connection. The
    // idle check and closing admissions must be one transaction.
    let Ok(_gate) = GATE.lock() else {
        return ERROR_BUSY;
    };
    if code == scm::MAINTENANCE && host::occupied() {
        return ERROR_BUSY;
    }
    let Some(stop) = STOP.get() else {
        return ERROR_BUSY;
    };
    if !host::halting() {
        host::shutdown();
        let _ = report(SERVICE_STOP_PENDING, false);
    }
    // SAFETY: STOP owns the manual-reset event until process exit.
    unsafe {
        SetEvent(stop.as_raw_handle());
    }
    0
}

unsafe extern "system" fn service_main(argc: u32, _argv: *mut *mut u16) {
    // SAFETY: handler and context have process lifetime.
    let handle =
        unsafe { RegisterServiceCtrlHandlerExW(wide(scm::NAME).as_ptr(), Some(control), null()) };
    if handle.is_null() {
        return;
    }
    STATUS.store(handle, Ordering::Release);
    let ok = argc == 1 && serve().is_ok();
    host::shutdown();
    let clean = host::drain() && ok;
    SUCCESS.store(clean, Ordering::Release);
    let _ = report(SERVICE_STOPPED, !clean);
}

fn serve() -> Result<()> {
    report(SERVICE_START_PENDING, false)?;
    let install = installation()?;
    scm::verify_registration(install)?;
    identity::allow_server_query(install)?;
    // SAFETY: manual reset, no name, no inheritance, one static owner.
    let stop = unsafe { CreateEventW(null(), 1, 0, null()) };
    ensure!(!stop.is_null(), INVALID);
    STOP.set(unsafe { OwnedHandle::from_raw_handle(stop) })
        .ok()
        .context(INVALID)?;
    let stop = STOP.get().context(INVALID)?;
    ensure!(host::boot(), INVALID);
    let mut listener = Listener::new(install)?;
    report(SERVICE_RUNNING, false)?;
    while !host::halting() {
        let Some(pipe) = listener.accept(stop)? else {
            continue;
        };
        let peer = pipe.peer().context(INVALID)?;
        let owner = Owner(peer.session, peer.pid);
        let _gate = GATE.lock().ok().context(INVALID)?;
        if !host::halting() && peer.alive() {
            host::accept(pipe, owner);
        }
    }
    // SAFETY: no worker or handler can release the process-wide event.
    ensure!(
        unsafe { WaitForSingleObject(stop.as_raw_handle(), 1000) } == WAIT_OBJECT_0,
        INVALID
    );
    Ok(())
}

pub(super) fn owner_present(owner: Owner) -> bool {
    installation().is_ok_and(|i| {
        Desktop::open(owner.1)
            .is_ok_and(|d| d.session == owner.0 && d.owner == i.owner && d.alive())
    })
}

pub(super) fn private_root() -> Result<PathBuf> {
    identity::private_root()
}
pub(super) fn source() -> Result<(PathBuf, PathBuf)> {
    let dir = installation()?.engines()?;
    Ok((dir.join(CORE), dir))
}
pub(super) fn open_asset(path: &Path) -> Result<File> {
    let file = File::options()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let meta = file.metadata()?;
    ensure!(
        meta.is_file() && meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0,
        INVALID
    );
    Ok(file)
}
pub(super) fn stage_binary(source: &Path, dir: &Path) -> Result<PathBuf> {
    let bin = dir.join(CORE);
    assets::copy(source, &bin, assets::pin()?)?;
    identity::private_file(&open_asset(&bin)?)?;
    Ok(bin)
}
pub(super) fn endpoint(_dir: &Path) -> PathBuf {
    PathBuf::from(format!(
        r"\\.\pipe\JetClash-{}",
        uuid::Uuid::new_v4().simple()
    ))
}
pub(super) fn configure(document: &mut Value, path: &Path) -> Result<()> {
    document["external-controller-pipe"] = path.to_str().context(INVALID)?.into();
    Ok(())
}
pub(super) fn controller(path: &Path, pid: u32, timeout: Duration) -> io::Result<Pipe> {
    Pipe::connect(path, pid, timeout)
}
pub(super) fn absent(audit: &Audit) -> bool {
    network::inspect(&audit.policy, &audit.expected, false).is_ok_and(|id| id.is_none())
}
pub(super) fn active(audit: &Audit, _pid: u32) -> Option<u64> {
    Some(
        network::inspect(&audit.policy, &audit.expected, true)
            .ok()??
            .luid,
    )
}

/// A session directory is never reused. Before enabling the adapter,
/// record whether we observed the exact firewall rule name to be absent.
/// If the service is killed, only that directory can authorize cleanup.
pub(super) struct Guard {
    filters: Option<filters::Audit>,
}
impl Guard {
    pub fn prepare(bin: &Path, policy: &Policy) -> Result<Self> {
        firewall::absent(bin)?;
        let filters = policy
            .adapter
            .strict_route
            .then(|| filters::Audit::prepare(bin))
            .transpose()?;
        Ok(Self { filters })
    }

    pub fn record(&self, work: &assets::Workspace, policy: &Policy) -> Result<()> {
        if let Some(filters) = &self.filters {
            filters.record(&work.dir)?;
        }
        assets::publish(
            &work.dir.join("network.pending"),
            &ownership::intent(&work.dir, policy, assets::pin()?)?,
        )
    }

    pub fn verify(&self, initial: bool, policy: &Policy, pid: u32, index: u64) -> Result<()> {
        if let Some(filters) = &self.filters {
            filters.verify(initial, policy, pid, index)?;
        }
        Ok(())
    }

    pub fn capture(
        self,
        work: &assets::Workspace,
        audit: &Audit,
        pid: u32,
        commit: Commit<'_>,
    ) -> Result<Self> {
        let index = audit.index.context(INVALID)?;
        let policy = audit.policy.clone();
        let device = commit.run(move || wintun::capture(&policy, index))?;
        wintun::record(&work.dir, &audit.policy, device)?;
        let policy = audit.policy.clone();
        let guard = commit.run(move || {
            self.verify(true, &policy, pid, index)?;
            Ok(self)
        })?;
        if let Some(filters) = &guard.filters {
            filters.record(&work.dir)?;
        }

        let policy = &audit.policy;
        if ownership::system_tcp(policy) {
            let tcp = commit.limit(Duration::from_secs(2));
            let mut ready = ownership::TcpReady::default();
            try_settle(tcp.remaining()?, || {
                let (ipv6, dns) = (policy.ipv6, policy.dns);
                let ports = tcp
                    .run(move || Ok(jetclash_tun::hosted::tunnel_tcp(pid, ipv6, dns)))
                    .context(TcpIssue::Listeners)?;
                ready.observe(Instant::now(), ports, || {
                    let bin = work.bin.clone();
                    tcp.run(move || firewall::present(&bin))
                        .context(TcpIssue::Firewall)
                })
            })?
            .then_some(())
            .context(TcpIssue::Listeners)?;
        }
        Ok(guard)
    }
}

pub(super) fn reconcile(dir: &Path, policy: &Policy) -> Result<()> {
    // Only an armed device record reaches here. The pre-activation
    // firewall proof must have been published before arming the session.
    let pending = assets::journal(&dir.join("network.pending"))?.context(INVALID)?;
    let baseline = assets::journal(&dir.join("wfp.pending"))?;
    let active = assets::journal(&dir.join("wfp.json"))?;
    let can_remove = ownership::verify(
        dir,
        policy,
        assets::pin()?,
        &pending,
        baseline.is_some(),
        active.is_some(),
    )?;
    let evidence = baseline
        .as_deref()
        .map(|bytes| {
            filter_snapshot::Evidence::parse(
                policy.ipv6,
                policy.adapter.dns_mode == "hijack",
                bytes,
                active.as_deref(),
            )
        })
        .transpose()?;
    let bin = dir.join(CORE);
    identity::private_file(&open_asset(&bin)?)?;
    ensure!(assets::hash(&bin)? == assets::pin()?, INVALID);
    // Still check WFP and release an owned unplugged adapter if the
    // firewall is busy. No clean receipt until every check succeeds.
    let firewall = if can_remove {
        firewall::remove_owned(&bin)
    } else {
        firewall::absent(&bin)
    };
    if let Some(evidence) = evidence {
        ensure!(
            settle(Duration::from_secs(3), || filters::removed(&evidence)
                .is_ok()),
            INVALID
        );
    }
    wintun::reconcile(dir, policy)?;
    // Retain all proof until the session directory is atomically retired.
    firewall
}
