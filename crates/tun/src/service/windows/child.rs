//! Atomic Job Object membership closes the gap between CreateProcess and
//! AssignProcessToJobObject, including a hard kill of the service itself.
use super::{INVALID, assets::Workspace, identity, wide};
use anyhow::{Result, ensure};
use std::{
    fs::File,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    path::Path,
    ptr::{null, null_mut},
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{DUPLICATE_SAME_ACCESS, DuplicateHandle, HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT},
    System::{JobObjects::*, SystemInformation::GetSystemWindowsDirectoryW, Threading::*},
};

fn job() -> Result<OwnedHandle> {
    // SAFETY: this unnamed, non-inheritable job has a single owner. No
    // breakaway is enabled, even for helpers created by the Wintun driver.
    unsafe {
        let handle = CreateJobObjectW(null(), null());
        ensure!(!handle.is_null(), INVALID);
        let job = OwnedHandle::from_raw_handle(handle);
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        ensure!(
            SetInformationJobObject(
                handle,
                JobObjectExtendedLimitInformation,
                (&raw const limits).cast(),
                size_of_val(&limits) as u32
            ) != 0,
            INVALID
        );
        Ok(job)
    }
}

fn inherit(file: &File) -> Result<OwnedHandle> {
    let mut handle = null_mut();
    // SAFETY: duplicate the open file object, not its path. The share-mode
    // exclusion on the workspace lock will remain until the last copy closes.
    unsafe {
        let current = GetCurrentProcess();
        ensure!(
            DuplicateHandle(
                current,
                file.as_raw_handle(),
                current,
                &mut handle,
                0,
                1,
                DUPLICATE_SAME_ACCESS
            ) != 0,
            INVALID
        );
        Ok(OwnedHandle::from_raw_handle(handle))
    }
}

struct Attributes(Vec<usize>);
impl Attributes {
    fn new() -> Result<Self> {
        let mut size = 0;
        // SAFETY: the first call requests the required length; the second
        // writes to an aligned, non-moving allocation of at least that size.
        unsafe {
            InitializeProcThreadAttributeList(null_mut(), 2, 0, &mut size);
            ensure!((1..=65536).contains(&size), INVALID);
            let mut storage = vec![0usize; size.div_ceil(size_of::<usize>())];
            ensure!(
                InitializeProcThreadAttributeList(storage.as_mut_ptr().cast(), 2, 0, &mut size)
                    != 0,
                INVALID
            );
            Ok(Self(storage))
        }
    }
    fn ptr(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.0.as_mut_ptr().cast()
    }
    fn add(&mut self, key: u32, values: &[HANDLE]) -> Result<()> {
        // SAFETY: both handle arrays remain live until after CreateProcessW
        // and destruction of the attribute list in create().
        ensure!(
            unsafe {
                UpdateProcThreadAttribute(
                    self.ptr(),
                    0,
                    key as usize,
                    values.as_ptr().cast(),
                    size_of_val(values),
                    null_mut(),
                    null(),
                )
            } != 0,
            INVALID
        );
        Ok(())
    }
}
impl Drop for Attributes {
    fn drop(&mut self) {
        // SAFETY: only initialized lists construct Attributes.
        unsafe {
            DeleteProcThreadAttributeList(self.ptr());
        }
    }
}

enum Controller {
    System,
    // No LocalSystem process, service registration or elevation on CI.
    // This variant is absent from every packaged binary.
    #[cfg(test)]
    HostedRunner,
}

fn environment(dir: &Path, controller: Controller) -> Result<Vec<u16>> {
    let mut buf = [0u16; 32768];
    // SAFETY: query the OS rather than trusting the elevated caller's PATH.
    let n = unsafe { GetSystemWindowsDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    ensure!((3..buf.len()).contains(&n), INVALID);
    let windows = String::from_utf16(&buf[..n])?;
    let dir = dir.display();
    let acl = match controller {
        Controller::System => "D:P(A;;GA;;;SY)",
        #[cfg(test)]
        Controller::HostedRunner => "D:P(A;;GA;;;BA)",
    };
    // CreateProcess expects sorted, NUL-separated UTF-16 records with a
    // second terminator. No CLASH_ overrides, hooks, UI, proxy or tokens.
    let mut env = Vec::new();
    for entry in [
        format!("LISTEN_NAMEDPIPE_SDDL={acl}"),
        format!(r"PATH={windows}\System32"),
        "SKIP_SYSTEM_IPV6_CHECK=1".into(),
        format!("SystemRoot={windows}"),
        format!("TEMP={dir}"),
        format!("TMP={dir}"),
        format!("USERPROFILE={dir}"),
        format!("windir={windows}"),
    ] {
        env.extend(wide(entry));
    }
    env.push(0);
    Ok(env)
}

fn create(
    work: &Workspace,
    job: &OwnedHandle,
    controller: Controller,
) -> Result<PROCESS_INFORMATION> {
    let lock = inherit(&work.lock)?;
    let sink = inherit(&File::options().write(true).open(r"\\.\NUL")?)?;
    let handles = [lock.as_raw_handle(), sink.as_raw_handle()];
    let jobs = [job.as_raw_handle()];
    let mut attributes = Attributes::new()?;
    attributes.add(PROC_THREAD_ATTRIBUTE_HANDLE_LIST, &handles)?;
    attributes.add(PROC_THREAD_ATTRIBUTE_JOB_LIST, &jobs)?;
    let startup = STARTUPINFOEXW {
        lpAttributeList: attributes.ptr(),
        StartupInfo: STARTUPINFOW {
            cb: size_of::<STARTUPINFOEXW>() as u32,
            dwFlags: STARTF_USESTDHANDLES,
            hStdInput: handles[0],
            hStdOutput: handles[1],
            hStdError: handles[1],
            ..Default::default()
        },
    };
    let mut info = PROCESS_INFORMATION::default();
    let bin = wide(&work.bin);
    let dir = wide(&work.dir);
    let mut command = wide(format!(
        r#""{}" -d "{}" -f "{}""#,
        work.bin.display(),
        work.dir.display(),
        work.config.display()
    ));
    let env = environment(&work.dir, controller)?;
    let flags = CREATE_SUSPENDED
        | EXTENDED_STARTUPINFO_PRESENT
        | CREATE_NO_WINDOW
        | CREATE_UNICODE_ENVIRONMENT;
    // SAFETY: pass the executable separately; all command paths are generated
    // inside the protected installation. Only two standard handles are in
    // the explicit inheritance list. The job handle itself is not inherited.
    ensure!(
        unsafe {
            CreateProcessW(
                bin.as_ptr(),
                command.as_mut_ptr(),
                null(),
                null(),
                1,
                flags,
                env.as_ptr().cast(),
                dir.as_ptr(),
                &startup.StartupInfo,
                &mut info,
            )
        } != 0,
        INVALID
    );
    Ok(info)
}

pub(crate) struct Process {
    child: OwnedHandle,
    job: OwnedHandle,
    pid: u32,
    stopped: bool,
}

pub(crate) fn spawn(work: &Workspace) -> Result<Process> {
    spawn_as(work, Controller::System)
}

#[cfg(test)]
pub(super) fn spawn_fixture(work: &Workspace) -> Result<Process> {
    super::isolated::hosted_runner()?;
    spawn_as(work, Controller::HostedRunner)
}

fn spawn_as(work: &Workspace, controller: Controller) -> Result<Process> {
    let job = job()?;
    let info = create(work, &job, controller)?;
    // SAFETY: CreateProcessW transferred two distinct live handles.
    let child = unsafe { OwnedHandle::from_raw_handle(info.hProcess) };
    let thread = unsafe { OwnedHandle::from_raw_handle(info.hThread) };
    let process = Process {
        child,
        job,
        pid: info.dwProcessId,
        stopped: false,
    };
    identity::image(&process.child, &work.bin)?;
    let mut member = 0;
    // SAFETY: use only the handles returned by this suspended creation.
    unsafe {
        ensure!(
            process.pid > 4
                && IsProcessInJob(
                    process.child.as_raw_handle(),
                    process.job.as_raw_handle(),
                    &mut member
                ) != 0
                && member != 0
                && ResumeThread(thread.as_raw_handle()) == 1,
            INVALID
        );
    }
    Ok(process)
}

impl Process {
    pub fn id(&self) -> u32 {
        self.pid
    }
    pub fn running(&self) -> Result<bool> {
        // SAFETY: the process is identified by its original handle.
        Ok(
            match unsafe { WaitForSingleObject(self.child.as_raw_handle(), 0) } {
                WAIT_TIMEOUT => true,
                WAIT_OBJECT_0 => false,
                _ => anyhow::bail!(INVALID),
            },
        )
    }
    fn empty(&self) -> Result<bool> {
        let mut info = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
        // SAFETY: the class and output buffer are the corresponding SDK pair.
        ensure!(
            unsafe {
                QueryInformationJobObject(
                    self.job.as_raw_handle(),
                    JobObjectBasicAccountingInformation,
                    (&raw mut info).cast(),
                    size_of_val(&info) as u32,
                    null_mut(),
                )
            } != 0,
            INVALID
        );
        Ok(info.ActiveProcesses == 0)
    }
    pub fn stop(&mut self) -> Result<()> {
        if self.stopped {
            return Ok(());
        }
        // The host first attempts a normal TUN shutdown over the controller.
        // SAFETY: stop only our own unnamed job, never an untrusted PID.
        unsafe {
            TerminateJobObject(self.job.as_raw_handle(), 1);
        }
        let end = Instant::now() + Duration::from_secs(3);
        while self.running()? || !self.empty()? {
            ensure!(Instant::now() < end, INVALID);
            std::thread::sleep(Duration::from_millis(20));
        }
        self.stopped = true;
        Ok(())
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::windows::fs::OpenOptionsExt;

    #[test]
    fn child_environment_contains_only_private_paths_and_system_pipe_acl() -> Result<()> {
        let path = Path::new(r"C:\Program Files\JetClash\service-data\session-test");
        let values = environment(path, Controller::System)?;
        assert!(values.ends_with(&[0, 0]));
        let text = String::from_utf16(&values[..values.len() - 2])?;
        let mut entries = std::collections::BTreeMap::new();
        for part in text.split('\0') {
            let (key, value) = part.split_once('=').unwrap();
            assert!(entries.insert(key, value).is_none());
        }
        assert_eq!(entries.len(), 8);
        assert_eq!(entries["LISTEN_NAMEDPIPE_SDDL"], "D:P(A;;GA;;;SY)");
        assert_eq!(entries["SKIP_SYSTEM_IPV6_CHECK"], "1");
        assert_eq!(entries["windir"], entries["SystemRoot"]);
        assert_eq!(entries["PATH"], format!(r"{}\System32", entries["windir"]));
        for name in ["TEMP", "TMP", "USERPROFILE"] {
            assert_eq!(entries[name], path.to_str().unwrap());
        }
        Ok(())
    }

    #[test]
    #[ignore = "local suspended copy of this test binary; no service, network or elevated process"]
    fn suspended_child_inherits_the_lock_and_dies_with_the_job() -> Result<()> {
        // Never resume the initial thread. Test the atomic job/handle lists
        // and a supervisor loss without executing any of the child's code.
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        let reopen = || {
            File::options()
                .read(true)
                .write(true)
                .share_mode(0)
                .open(root.join("owner"))
        };
        for crash in [false, true] {
            let work = Workspace::suspended_fixture(root)?;
            let job = job()?;
            let info = create(&work, &job, Controller::System)?;
            // SAFETY: the two distinct handles are owned by this test after
            // successful suspended creation. The job remains kill-on-close.
            let child = unsafe { OwnedHandle::from_raw_handle(info.hProcess) };
            let thread = unsafe { OwnedHandle::from_raw_handle(info.hThread) };
            let mut member = 0;
            // SAFETY: all three handles are still owned; no process is resumed.
            unsafe {
                ensure!(
                    IsProcessInJob(child.as_raw_handle(), job.as_raw_handle(), &mut member) != 0
                        && member != 0
                        && WaitForSingleObject(child.as_raw_handle(), 0) == WAIT_TIMEOUT,
                    INVALID
                );
            }
            drop((work, thread));
            assert_eq!(
                reopen().unwrap_err().raw_os_error(),
                Some(windows_sys::Win32::Foundation::ERROR_SHARING_VIOLATION as i32)
            );
            if crash {
                drop(job);
                // SAFETY: wait only on the original handle for the suspended copy.
                ensure!(
                    unsafe { WaitForSingleObject(child.as_raw_handle(), 5000) } == WAIT_OBJECT_0,
                    INVALID
                );
            } else {
                let mut process = Process {
                    child,
                    job,
                    pid: info.dwProcessId,
                    stopped: false,
                };
                process.stop()?;
                assert!(process.empty()? && !process.running()?);
                process.stop()?;
            }
            drop(reopen()?);
            std::fs::remove_file(root.join("owner"))?;
        }
        Ok(())
    }
}
