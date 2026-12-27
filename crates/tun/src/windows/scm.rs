//! The Service Control Manager is the persistent grant. The installed
//! command contains only a protected helper path, a SID and two file hashes.
//! The grant permits demand start and queries, never configuration or stop.
use super::{INVALID, Installation, identity, wide};
use crate::Action;
use anyhow::{Context, Result, bail, ensure};
use std::{
    fs::File,
    os::windows::fs::OpenOptionsExt,
    ptr::{null, null_mut},
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_DOES_NOT_EXIST, GetLastError},
    Security::{DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION},
    Storage::FileSystem::{FILE_FLAG_DELETE_ON_CLOSE, FILE_FLAG_OPEN_REPARSE_POINT, READ_CONTROL},
    System::Services::*,
};

#[cfg(test)]
mod runner;
mod transition;

pub const NAME: &str = "JetClashTun";
const DISPLAY: &str = "JetClash TUN";
pub const MAINTENANCE: u32 = 128;
const USER_ACCESS: u32 = SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS | SERVICE_START | READ_CONTROL;
const SECURITY: u32 = DACL_SECURITY_INFORMATION | OWNER_SECURITY_INFORMATION;
const TIMEOUT: Duration = Duration::from_secs(20);

struct Handle(SC_HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: exactly one owner for each successful SCM call.
        unsafe {
            CloseServiceHandle(self.0);
        }
    }
}
impl Handle {
    fn manager(create: bool) -> Result<Self> {
        let access = SC_MANAGER_CONNECT | if create { SC_MANAGER_CREATE_SERVICE } else { 0 };
        // SAFETY: null machine and database address the local, active SCM.
        let manager = unsafe { OpenSCManagerW(null(), null(), access) };
        ensure!(!manager.is_null(), INVALID);
        Ok(Self(manager))
    }
}

pub(super) struct Service(Handle);

fn command(install: &Installation) -> String {
    format!(
        "\"{}\" --service {} {} {}",
        install.helper().display(),
        install.owner,
        install.service_hash,
        install.desktop_hash
    )
}

// Maintenance may replace two obsolete digests at this exact installation.
// It cannot convert an unrelated service, arbitrary command, or another
// user's grant into a JetClash service.
fn binding(expected: &str, actual: &str) -> Result<bool> {
    let (prefix, _) = expected
        .rsplit_once(' ')
        .and_then(|(s, _)| s.rsplit_once(' '))
        .context(INVALID)?;
    let hashes = actual
        .strip_prefix(prefix)
        .and_then(|s| s.strip_prefix(' '))
        .context(INVALID)?;
    let (a, b) = hashes.split_once(' ').context(INVALID)?;
    ensure!(
        [a, b].iter().all(|s| s.len() == 64
            && s.bytes()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())),
        INVALID
    );
    Ok(expected == actual)
}

impl Service {
    pub(super) fn open(admin: bool) -> Result<Option<Self>> {
        let manager = Handle::manager(false)?;
        let name = wide(NAME);
        let access = if admin {
            SERVICE_ALL_ACCESS
        } else {
            USER_ACCESS
        };
        // SAFETY: the handle and service name remain live until OpenService returns.
        let raw = unsafe { OpenServiceW(manager.0, name.as_ptr(), access) };
        if raw.is_null() {
            ensure!(
                unsafe { GetLastError() } == ERROR_SERVICE_DOES_NOT_EXIST,
                INVALID
            );
            return Ok(None);
        }
        Ok(Some(Self(Handle(raw))))
    }

    fn raw(&self) -> SC_HANDLE {
        self.0.0
    }

    pub(super) fn status(&self) -> Result<SERVICE_STATUS_PROCESS> {
        let mut status = SERVICE_STATUS_PROCESS::default();
        let mut size = 0;
        // SAFETY: the buffer matches SC_STATUS_PROCESS_INFO.
        ensure!(
            unsafe {
                QueryServiceStatusEx(
                    self.raw(),
                    SC_STATUS_PROCESS_INFO,
                    (&raw mut status).cast(),
                    size_of_val(&status) as u32,
                    &mut size,
                )
            } != 0,
            INVALID
        );
        ensure!(status.dwServiceType == SERVICE_WIN32_OWN_PROCESS, INVALID);
        Ok(status)
    }

    pub(super) fn current(&self, install: &Installation) -> Result<bool> {
        // QueryServiceConfigW caps the size at 8 KiB, including strings.
        let mut buffer = [0usize; 8192 / size_of::<usize>()];
        let mut needed = 0;
        let ptr = buffer.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>();
        // SAFETY: the fixed-size aligned allocation remains live while fields
        // and their referenced strings are copied and compared.
        let cfg = unsafe {
            ensure!(
                QueryServiceConfigW(self.raw(), ptr, 8192, &mut needed) != 0,
                INVALID
            );
            &*ptr
        };
        let text = |s: *const u16| -> Result<String> {
            let begin = buffer.as_ptr() as usize;
            let end = begin + size_of_val(&buffer);
            ensure!(
                (begin..end).contains(&(s as usize)) && s.is_aligned(),
                INVALID
            );
            // SAFETY: every returned pointer is range-checked against the
            // aligned caller buffer, including its terminating NUL.
            let words = unsafe { std::slice::from_raw_parts(s, (end - s as usize) / 2) };
            let len = words.iter().position(|n| *n == 0).context(INVALID)?;
            Ok(String::from_utf16(&words[..len])?)
        };
        ensure!(
            cfg.dwServiceType == SERVICE_WIN32_OWN_PROCESS
                && matches!(cfg.dwStartType, SERVICE_DEMAND_START | SERVICE_DISABLED)
                && text(cfg.lpServiceStartName)?.eq_ignore_ascii_case("LocalSystem")
                && text(cfg.lpDisplayName)? == DISPLAY,
            INVALID
        );
        let matches = binding(&command(install), &text(cfg.lpBinaryPathName)?)?;
        self.verify_grant(install)?;
        Ok(matches && cfg.dwStartType == SERVICE_DEMAND_START)
    }

    fn wait(&self, want: u32) -> Result<u32> {
        let end = Instant::now() + TIMEOUT;
        loop {
            let state = self.status()?;
            if state.dwCurrentState == want {
                return Ok(state.dwProcessId);
            }
            ensure!(
                Instant::now() < end
                    && matches!(
                        state.dwCurrentState,
                        SERVICE_START_PENDING | SERVICE_STOP_PENDING
                    ),
                INVALID
            );
            std::thread::sleep(Duration::from_millis(80));
        }
    }

    pub(super) fn start(&self, install: &Installation) -> Result<u32> {
        ensure!(self.current(install)?, INVALID);
        if self.status()?.dwCurrentState == SERVICE_STOPPED {
            // SAFETY: no service arguments are supplied at start time.
            unsafe {
                ensure!(
                    StartServiceW(self.raw(), 0, null()) != 0
                        || GetLastError() == ERROR_SERVICE_ALREADY_RUNNING,
                    INVALID
                );
            }
        }
        let pid = self.wait(SERVICE_RUNNING)?;
        ensure!(pid > 4 && self.current(install)?, INVALID);
        Ok(pid)
    }

    fn grant(&self, install: &Installation) -> Result<()> {
        let acl = identity::grant_descriptor(&install.owner, SERVICE_ALL_ACCESS, USER_ACCESS)?;
        // SAFETY: explicit administrator operation holds WRITE_DAC and
        // WRITE_OWNER. The requesting user must not own the SCM object.
        ensure!(
            unsafe { SetServiceObjectSecurity(self.raw(), SECURITY, acl.ptr()) } != 0,
            INVALID
        );
        self.verify_grant(install)
    }

    fn verify_grant(&self, install: &Installation) -> Result<()> {
        let mut data = [0usize; 8192 / size_of::<usize>()];
        let mut needed = 0;
        let ptr = data.as_mut_ptr().cast();
        // SAFETY: QueryServiceObjectSecurity returns a self-relative security
        // descriptor in this aligned 8 KiB buffer, including its owner and DACL.
        unsafe {
            ensure!(
                QueryServiceObjectSecurity(self.raw(), SECURITY, ptr, 8192, &mut needed) != 0,
                INVALID
            );
            identity::verify_grant(ptr, &install.owner, SERVICE_ALL_ACCESS, USER_ACCESS)
        }
    }

    fn configure(&self, install: Option<&Installation>, enabled: bool) -> Result<()> {
        let image = install.map(|i| wide(command(i)));
        let start = if enabled {
            SERVICE_DEMAND_START
        } else {
            SERVICE_DISABLED
        };
        // SAFETY: only the start type and optionally the fixed quoted command
        // can change. No password, arbitrary path, account or dependency list.
        ensure!(
            unsafe {
                ChangeServiceConfigW(
                    self.raw(),
                    SERVICE_NO_CHANGE,
                    start,
                    SERVICE_NO_CHANGE,
                    image.as_ref().map_or(null(), |s| s.as_ptr()),
                    null(),
                    null_mut(),
                    null(),
                    null(),
                    null(),
                    null(),
                )
            } != 0,
            INVALID
        );
        Ok(())
    }

    fn quiesce(&self) -> Result<()> {
        const GRACE: Duration = Duration::from_millis(500);
        let retry_until = Instant::now() + GRACE;
        let running = || {
            let state = self.status()?;
            match state.dwCurrentState {
                SERVICE_RUNNING => Ok(Some(state.dwProcessId)),
                SERVICE_STOP_PENDING | SERVICE_STOPPED => Ok(None),
                _ => bail!(INVALID),
            }
        };
        while let Some(pid) = running()? {
            let mut status = SERVICE_STATUS::default();
            // SAFETY: only an administrator may issue this private control.
            // The running service refuses it until every lease is closed.
            if unsafe { ControlService(self.raw(), MAINTENANCE, &mut status) } != 0 {
                // QueryServiceStatusEx can lag a successful control. Allow a
                // full transition interval even if a status probe delayed us.
                let transition_until = Instant::now() + GRACE;
                transition::await_departure(pid, running, || {
                    let left = transition_until.saturating_duration_since(Instant::now());
                    if left.is_zero() {
                        return false;
                    }
                    std::thread::sleep(left.min(Duration::from_millis(25)));
                    true
                })?;
                break;
            }
            // Retry briefly so an in-flight read-only status probe does not
            // race with maintenance, while an active lease still fails fast.
            ensure!(Instant::now() < retry_until, INVALID);
            std::thread::sleep(Duration::from_millis(25));
        }
        self.wait(SERVICE_STOPPED)?;
        self.configure(None, false)?;
        // A concurrent demand start in the stop/disable interval must also
        // be stopped by a fresh, explicit maintenance operation.
        ensure!(self.status()?.dwCurrentState == SERVICE_STOPPED, INVALID);
        Ok(())
    }

    fn delete(&self) -> Result<()> {
        // SAFETY: caller retains the verified, stopped SCM object.
        ensure!(unsafe { DeleteService(self.raw()) } != 0, INVALID);
        Ok(())
    }

    fn create(install: &Installation) -> Result<Self> {
        let manager = Handle::manager(true)?;
        // SAFETY: initially disabled. Null account selects LocalSystem. No
        // client may start it until the owner-only DACL has been applied.
        let raw = unsafe {
            CreateServiceW(
                manager.0,
                wide(NAME).as_ptr(),
                wide(DISPLAY).as_ptr(),
                SERVICE_ALL_ACCESS,
                SERVICE_WIN32_OWN_PROCESS,
                SERVICE_DISABLED,
                SERVICE_ERROR_NORMAL,
                wide(command(install)).as_ptr(),
                null(),
                null_mut(),
                null(),
                null(),
                null(),
            )
        };
        ensure!(!raw.is_null(), INVALID);
        let service = Self(Handle(raw));
        if let Err(e) = service
            .grant(install)
            .and_then(|_| service.configure(None, true))
        {
            let _ = service.delete();
            return Err(e);
        }
        Ok(service)
    }
}

/// Verify the grant from the LocalSystem side as well, including demand
/// starts performed by SCM when no desktop client has connected yet.
pub fn verify_registration(install: &Installation) -> Result<()> {
    ensure!(
        Service::open(false)?.context(INVALID)?.current(install)?,
        INVALID
    );
    Ok(())
}

/// Entry point of the separately elevated, fixed-operation utility. A
/// stopped service after a crash may still have a network journal: verify
/// that under the lifetime lock before removal or changing either pin.
pub fn maintain(
    install: &Installation,
    action: Action,
    cleanup: impl FnOnce() -> Result<()>,
) -> Result<()> {
    super::identity::elevated(false)?;
    install.verify_helper()?;
    let _lock = File::options()
        .write(true)
        .create_new(true)
        .share_mode(0)
        .custom_flags(FILE_FLAG_DELETE_ON_CLOSE | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(install.root.join(".service-maintenance"))?;
    let service = match (Service::open(true)?, action) {
        (None, Action::Install) => Service::create(install)?,
        (Some(service), Action::Uninstall | Action::Repair) => {
            let was_current = service.current(install)?;
            service.quiesce()?;
            if let Err(error) = cleanup() {
                if was_current {
                    let _ = service.configure(None, true);
                }
                return Err(error);
            }
            if action == Action::Uninstall {
                return service.delete();
            }
            service.grant(install)?;
            service.configure(Some(install), true)?;
            service
        }
        _ => bail!(INVALID),
    };
    service.start(install)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn maintenance_only_accepts_the_same_account_and_quoted_command() -> Result<()> {
        let prefix =
            r#""C:\Program Files\JetClash\jetclash-service.exe" --service S-1-5-21-1-2-3-1000"#;
        let command = format!("{prefix} {} {}", "1".repeat(64), "a".repeat(64));
        assert!(binding(&command, &command)?);
        assert!(!binding(
            &command,
            &command.replace(&"a".repeat(64), &"b".repeat(64))
        )?);
        for other in [
            command.replace("1000", "1001"),
            command.replace('"', ""),
            command.replace("Program Files", "Users"),
            format!("{command} --extra"),
            command.replace("service.exe", "foo.exe"),
            command.replace("--service", "--install"),
        ] {
            assert!(binding(&command, &other).is_err());
        }
        Ok(())
    }

    #[test]
    fn service_acl_rejects_extra_rights_foreign_owners_and_duplicate_grants() -> Result<()> {
        use windows_sys::Win32::Storage::FileSystem::{DELETE, WRITE_DAC, WRITE_OWNER};
        let user = "S-1-5-21-1-2-3-1001";
        let accept = |sd: identity::Local| {
            // SAFETY: fixtures are valid Windows-owned security descriptors.
            unsafe { identity::verify_grant(sd.ptr(), user, SERVICE_ALL_ACCESS, USER_ACCESS) }
                .is_ok()
        };
        for extra in [
            0,
            SERVICE_STOP,
            SERVICE_CHANGE_CONFIG,
            SERVICE_USER_DEFINED_CONTROL,
            WRITE_DAC,
            WRITE_OWNER,
            DELETE,
        ] {
            assert_eq!(
                accept(identity::grant_descriptor(
                    user,
                    SERVICE_ALL_ACCESS,
                    USER_ACCESS | extra
                )?),
                extra == 0
            );
        }
        assert!(!accept(identity::grant_descriptor(
            "S-1-5-21-1-2-3-1002",
            SERVICE_ALL_ACCESS,
            USER_ACCESS
        )?));
        let valid = format!(
            "O:BAD:P(A;;0x{SERVICE_ALL_ACCESS:x};;;SY)(A;;0x{SERVICE_ALL_ACCESS:x};;;BA)(A;;0x{USER_ACCESS:x};;;{user})"
        );
        for value in [
            valid.replace("O:BA", &format!("O:{user}")),
            valid.replace(";;;SY", ";;;BA"),
            valid.replace(";;;BA", ";;;BU"),
            format!("{valid}(A;;GR;;;WD)"),
            valid.replace("(A;;", "(A;OI;"),
            valid.replace("(A;;", "(D;;"),
            "O:BAD:P".into(),
        ] {
            assert!(!accept(identity::Local::descriptor(&value)?));
        }
        Ok(())
    }
}
