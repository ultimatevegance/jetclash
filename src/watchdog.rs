//! The desktop holds a lifetime handle, never a PID-based kill switch.
//! The private entry point accepts no paths, options, profiles or commands.
use crate::{
    data::Store,
    runtime::{log, resources},
};
use anyhow::{Context, Result, ensure};
use std::{
    env, fs, io,
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    sync::{OnceLock, mpsc::Receiver},
    thread,
    time::{Duration, Instant},
};

const SWITCH: &str = "--jetclash-core-supervisor";
const START_TIMEOUT: Duration = Duration::from_secs(5);

/// Only the supervisor can signal the engine. Its ID here is for display.
pub struct Managed {
    supervisor: Child,
    lifetime: Option<platform::Lifetime>,
    engine_id: u32,
}

impl Managed {
    pub fn id(&self) -> u32 {
        self.engine_id
    }

    pub fn pipes(&mut self) -> Receiver<log::Record> {
        log::pipes(&mut self.supervisor)
    }

    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        self.supervisor.try_wait()
    }

    pub fn stop(&mut self) -> Result<()> {
        drop(self.lifetime.take());
        self.supervisor.wait()?;
        Ok(())
    }
}

impl Drop for Managed {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

fn engine_paths(root: &Path) -> Result<(PathBuf, PathBuf)> {
    // The launcher and child must inspect the receipt for this exact data
    // directory, including when libtest uses an isolated temporary store.
    let (bin, _) = resources(root)?;
    let dir = root.join("runtime");
    let executable = fs::symlink_metadata(&bin)?;
    let folder = fs::symlink_metadata(&dir)?;
    let config = fs::symlink_metadata(dir.join("config.yaml"))?;
    ensure!(
        bin.is_absolute() && executable.is_file() && folder.is_dir() && config.is_file(),
        "Invalid managed engine paths"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: these process-identity queries have no preconditions.
        let (uid, euid) = unsafe { (libc::getuid(), libc::geteuid()) };
        ensure!(
            uid == euid
                && folder.uid() == uid
                && folder.mode() & 0o077 == 0
                && config.uid() == uid
                && config.mode() & 0o077 == 0
                && config.nlink() == 1
                && executable.mode() & 0o6022 == 0,
            "Unsafe managed engine permissions"
        );
    }
    Ok((bin, dir.canonicalize()?))
}

// Integration tests link the library without cfg(test) and libtest owns their
// main(). Opt-in is by Rust call only, never an environment variable or flag.
static LIBTEST: OnceLock<()> = OnceLock::new();
const TEST_ARGS: [&str; 3] = ["--exact", "jetclash_core_supervisor", "--nocapture"];

/// In the integration test binary, call this from fixture setup and from a
/// top-level `#[test] fn jetclash_core_supervisor()`. Even in this mode both
/// sides must be the same executable and use the same inherited channel.
#[doc(hidden)]
pub fn libtest_entry() -> Result<()> {
    if env::args_os().skip(1).eq(TEST_ARGS) {
        platform::dispatch()
    } else {
        LIBTEST.get_or_init(|| ());
        Ok(())
    }
}

/// Called after Plan::write. The validator and elevated service remain separate.
pub fn spawn(bin: &Path, dir: &Path) -> Result<Managed> {
    let mut supervisor = Command::new(env::current_exe()?);
    let root = if LIBTEST.get().is_some() {
        let scratch = dir.parent().context("Missing test directory")?;
        supervisor.args(TEST_ARGS).env("JETCLASH_HOME", scratch);
        scratch.to_owned()
    } else {
        supervisor.arg(SWITCH);
        Store::location()?
    };
    let (expected, runtime) = engine_paths(&root)?;
    ensure!(
        bin == expected && dir == runtime,
        "Unexpected managed engine location"
    );
    supervisor.stdout(Stdio::piped()).stderr(Stdio::piped());
    platform::start(supervisor)
}

/// Call before normal CLI parsing, app locking or starting any worker threads.
/// A rejected supervisor request is an error, never a normal application launch.
pub fn dispatch() -> Result<bool> {
    let mut args = env::args_os().skip(1);
    if !args.next().is_some_and(|arg| arg == SWITCH) {
        return Ok(false);
    }
    ensure!(args.next().is_none(), "Unexpected supervisor argument");
    platform::dispatch()?;
    Ok(true)
}

fn engine_command() -> Result<Command> {
    let (bin, dir) = engine_paths(&Store::location()?)?;
    let mut cmd = Command::new(bin);
    // Keep -d/-f and safe-path policy aligned with runtime::mihomo::command.
    // The wrapper never writes, removes or repairs any runtime files.
    cmd.current_dir(&dir)
        .arg("-d")
        .arg(&dir)
        .arg("-f")
        .arg(dir.join("config.yaml"))
        .env_remove("SKIP_SAFE_PATH_CHECK")
        .env_remove("SAFE_PATHS")
        .env_remove("CLASH_HOME_DIR")
        .env_remove("CLASH_CONFIG_FILE")
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    Ok(cmd)
}

#[cfg(unix)]
mod platform {
    use super::*;
    use std::{
        io::{Read, Write},
        os::{
            fd::{AsFd, AsRawFd, OwnedFd},
            unix::{net::UnixStream, process::CommandExt},
        },
        sync::atomic::{AtomicBool, Ordering},
    };

    pub(super) type Lifetime = UnixStream;

    static STOP: AtomicBool = AtomicBool::new(false);

    extern "C" fn request_stop(_: libc::c_int) {
        STOP.store(true, Ordering::Relaxed);
    }

    pub(super) fn start(mut cmd: Command) -> Result<Managed> {
        let (app, helper) = UnixStream::pair()?;
        app.set_read_timeout(Some(START_TIMEOUT))?;
        // Separate the supervisor/core from the terminal's foreground group.
        cmd.process_group(0).stdin(OwnedFd::from(helper));
        let supervisor = cmd.spawn()?;
        drop(cmd);
        // Install ownership before fallible I/O so a rejected handshake closes
        // our socket *before* waiting for the supervisor.
        let mut managed = Managed {
            supervisor,
            lifetime: Some(app),
            engine_id: 0,
        };
        let mut id = [0; 4];
        managed
            .lifetime
            .as_mut()
            .context("Missing lifetime channel")?
            .read_exact(&mut id)
            .context("Core supervisor failed to start")?;
        managed.engine_id = u32::from_ne_bytes(id);
        Ok(managed)
    }

    #[cfg(target_os = "macos")]
    fn verify_peer(fd: i32, parent: libc::pid_t) -> Result<()> {
        use std::{ffi::OsStr, os::unix::ffi::OsStrExt};
        let mut peer: libc::pid_t = 0;
        let mut size = size_of_val(&peer) as libc::socklen_t;
        let mut path = [0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
        // SAFETY: fixed-size outputs have the exact types and sizes expected by
        // Darwin. No descriptor or process ownership is transferred here.
        let n = unsafe {
            ensure!(
                libc::getsockopt(
                    fd,
                    libc::SOL_LOCAL,
                    libc::LOCAL_PEERPID,
                    (&mut peer as *mut libc::pid_t).cast(),
                    &mut size
                ) == 0
                    && peer == parent,
                "Invalid supervisor peer"
            );
            libc::proc_pidpath(parent, path.as_mut_ptr().cast(), path.len() as u32)
        };
        // proc_pidpath reports the physical path. macOS can return the launch
        // spelling from current_exe, e.g. /var instead of /private/var for a
        // freshly extracted application. Keep the exact peer and path checks.
        ensure!(n > 0, "Missing supervisor parent path");
        let caller = Path::new(OsStr::from_bytes(&path[..n as usize]));
        ensure!(
            caller == env::current_exe()?.canonicalize()?,
            "Invalid supervisor parent"
        );
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn verify_peer(fd: i32, parent: libc::pid_t) -> Result<()> {
        use std::os::unix::fs::MetadataExt;
        let mut peer = libc::ucred {
            pid: 0,
            uid: 0,
            gid: 0,
        };
        let mut size = size_of_val(&peer) as libc::socklen_t;
        // SAFETY: getsockopt writes at most size bytes into a live ucred.
        unsafe {
            ensure!(
                libc::getsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_PEERCRED,
                    (&mut peer as *mut libc::ucred).cast(),
                    &mut size
                ) == 0
                    && peer.pid == parent
                    && peer.uid == libc::geteuid(),
                "Invalid supervisor peer"
            );
        }
        let caller = fs::metadata(format!("/proc/{parent}/exe"))?;
        let this = fs::metadata("/proc/self/exe")?;
        ensure!(
            (caller.dev(), caller.ino()) == (this.dev(), this.ino()),
            "Invalid supervisor parent"
        );
        Ok(())
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    fn verify_peer(_: i32, _: libc::pid_t) -> Result<()> {
        anyhow::bail!("Core supervision unavailable on this platform")
    }

    pub(super) fn dispatch() -> Result<()> {
        let stdin = io::stdin();
        // SAFETY: only used for peer validation, never to signal the parent.
        let parent = unsafe { libc::getppid() };
        ensure!(parent > 1, "Missing supervisor parent");
        verify_peer(stdin.as_raw_fd(), parent)?;
        let control = UnixStream::from(stdin.as_fd().try_clone_to_owned()?);
        // We are a dedicated single-threaded supervisor. An inherited SIG_IGN
        // or SA_NOCLDWAIT would otherwise allow PID reuse before our wait.
        // SAFETY: valid signal/disposition; done before spawning our sole child.
        unsafe {
            ensure!(
                libc::signal(libc::SIGCHLD, libc::SIG_DFL) != libc::SIG_ERR,
                "Cannot establish child ownership"
            );
            // Catch termination of the wrapper itself, too. Caught dispositions
            // revert to defaults when the engine execs; the handler only stores
            // an atomic flag. No waiting, signaling or logging in the handler.
            for signal in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
                ensure!(
                    libc::signal(signal, request_stop as *const () as libc::sighandler_t)
                        != libc::SIG_ERR,
                    "Cannot install supervisor signal handler"
                );
            }
        }
        let mut cmd = engine_command()?;
        #[cfg(target_os = "linux")]
        // SAFETY: the post-fork closure only uses async-signal-safe system
        // calls. Recheck the parent after arming to cover death during fork.
        unsafe {
            let owner = libc::getpid();
            cmd.pre_exec(move || {
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0 {
                    return Err(io::Error::last_os_error());
                }
                if libc::getppid() != owner {
                    return Err(io::Error::from_raw_os_error(libc::ECHILD));
                }
                Ok(())
            });
        }
        supervise(control, &mut cmd)
    }

    fn disconnected(control: &UnixStream, timeout_ms: i32) -> io::Result<bool> {
        let mut fd = libc::pollfd {
            fd: control.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: poll borrows one initialized descriptor for this call only.
        let n = unsafe { libc::poll(&mut fd, 1, timeout_ms) };
        if n < 0 {
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
        // EOF, a channel error, or *any* incoming data requests shutdown.
        Ok(n > 0 || STOP.load(Ordering::Relaxed))
    }

    fn supervise(mut control: UnixStream, cmd: &mut Command) -> Result<()> {
        ensure!(
            !disconnected(&control, 0)?,
            "Supervisor parent disconnected"
        );
        let mut child = cmd.spawn().context("Failed to start bundled engine")?;
        let result = (|| -> Result<()> {
            control.write_all(&child.id().to_ne_bytes())?;
            while !disconnected(&control, 250)? {
                if child.try_wait()?.is_some() {
                    break;
                }
            }
            Ok(())
        })();
        stop_owned(&mut child)?;
        result
    }

    fn stop_owned(child: &mut Child) -> Result<()> {
        if child.try_wait()?.is_some() {
            return Ok(());
        }
        // The sole waiter owns this still-unreaped child. Even if it exits
        // immediately after try_wait, its zombie reserves that PID. No ID from
        // a file, request, status or process lookup ever reaches kill().
        let pid = libc::pid_t::try_from(child.id())?;
        ensure!(pid > 1, "Invalid engine child");
        // SAFETY: positive PID of the unreaped direct child, SIGCHLD default.
        unsafe {
            libc::kill(pid, libc::SIGTERM);
        }
        let deadline = Instant::now() + Duration::from_millis(1300);
        while Instant::now() < deadline {
            if child.try_wait()?.is_some() {
                return Ok(());
            }
            thread::sleep(Duration::from_millis(12));
        }
        if child.try_wait()?.is_none() {
            child.kill()?;
        }
        child.wait()?;
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::os::unix::process::ExitStatusExt;

        // Re-exec only the test binary, never the installed engine. Keep a
        // finite lifetime even if the test runner itself is interrupted.
        #[test]
        fn synthetic_core() {
            if env::var_os("JETCLASH_TEST_SLEEPER").is_some() {
                thread::sleep(Duration::from_secs(6));
            }
        }

        fn fixture(dir: &Path) -> Command {
            let mut cmd = Command::new(env::current_exe().unwrap());
            cmd.args(["--exact", "watchdog::platform::tests::synthetic_core"])
                .env("JETCLASH_TEST_SLEEPER", "1")
                .current_dir(dir)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            cmd
        }

        #[test]
        fn disconnected_parent_stops_and_reaps_its_child() -> Result<()> {
            let scratch = tempfile::tempdir()?;
            let (mut app, helper) = UnixStream::pair()?;
            app.set_read_timeout(Some(START_TIMEOUT))?;
            let mut cmd = fixture(scratch.path());
            let worker = thread::spawn(move || supervise(helper, &mut cmd));
            let mut id = [0; 4];
            app.read_exact(&mut id)?;
            assert_ne!(u32::from_ne_bytes(id), 0);
            drop(app);
            worker.join().unwrap()?;
            Ok(())
        }

        #[test]
        fn owned_child_gets_term_then_forced_exit_if_needed() -> Result<()> {
            let scratch = tempfile::tempdir()?;
            for ignore in [false, true] {
                let mut cmd = fixture(scratch.path());
                // SAFETY: install only a signal disposition after fork; the
                // parent test runner's signal handlers are left untouched.
                unsafe {
                    cmd.pre_exec(move || {
                        let disposition = if ignore { libc::SIG_IGN } else { libc::SIG_DFL };
                        if libc::signal(libc::SIGTERM, disposition) == libc::SIG_ERR {
                            return Err(io::Error::last_os_error());
                        }
                        Ok(())
                    });
                }
                let mut child = cmd.spawn()?;
                stop_owned(&mut child)?;
                let expected = if ignore { libc::SIGKILL } else { libc::SIGTERM };
                assert_eq!(child.try_wait()?.and_then(|s| s.signal()), Some(expected));
                // Repeated stop cannot target a subsequently reused PID.
                stop_owned(&mut child)?;
            }
            Ok(())
        }

        #[test]
        fn no_launch_after_disconnect() -> Result<()> {
            let scratch = tempfile::tempdir()?;
            let (app, helper) = UnixStream::pair()?;
            drop(app);
            assert!(supervise(helper, &mut fixture(scratch.path())).is_err());
            Ok(())
        }
    }
}

#[cfg(windows)]
mod platform {
    use super::*;
    use std::{
        ffi::OsString,
        io::{Read, Write},
        os::windows::{
            ffi::OsStringExt,
            io::{AsRawHandle, FromRawHandle, OwnedHandle},
            process::CommandExt,
        },
        ptr::{null, null_mut},
    };
    use windows_sys::Win32::System::{
        JobObjects::*,
        Pipes::GetNamedPipeServerProcessId,
        Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW},
    };

    pub(super) type Lifetime = OwnedHandle;
    const NO_WINDOW: u32 = 0x08000000;
    const GATE: &[u8; 8] = b"JCLSTART";

    fn job() -> Result<OwnedHandle> {
        // SAFETY: anonymous non-inheritable job, handle adopted exactly once.
        let job = unsafe {
            let raw = CreateJobObjectW(null(), null());
            if raw.is_null() {
                return Err(io::Error::last_os_error().into());
            }
            OwnedHandle::from_raw_handle(raw)
        };
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        // SAFETY: buffer layout and size match JobObjectExtendedLimitInformation.
        if unsafe {
            SetInformationJobObject(
                job.as_raw_handle(),
                JobObjectExtendedLimitInformation,
                (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                size_of_val(&limits) as u32,
            )
        } == 0
        {
            return Err(io::Error::last_os_error().into());
        }
        Ok(job)
    }

    pub(super) fn start(mut cmd: Command) -> Result<Managed> {
        let job = job()?;
        let mut child = cmd
            .creation_flags(NO_WINDOW)
            .stdin(Stdio::piped())
            .spawn()?;
        // Until assignment succeeds the wrapper only waits for the gate. If
        // this app dies during setup, EOF prevents it from starting the core.
        // SAFETY: both handles are live and owned by this process.
        if unsafe { AssignProcessToJobObject(job.as_raw_handle(), child.as_raw_handle()) } == 0 {
            let error = io::Error::last_os_error();
            drop(child.stdin.take());
            let _ = child.wait();
            return Err(error.into());
        }
        let mut managed = Managed {
            supervisor: child,
            lifetime: Some(job),
            engine_id: 0,
        };
        managed
            .supervisor
            .stdin
            .take()
            .context("Missing launch gate")?
            .write_all(GATE)?;
        let deadline = Instant::now() + START_TIMEOUT;
        loop {
            // Variable-length JOBOBJECT_BASIC_PROCESS_ID_LIST, with room for
            // the two processes in this private job. IDs are display only.
            #[repr(C)]
            #[derive(Default)]
            struct Members {
                assigned: u32,
                count: u32,
                ids: [usize; 2],
            }
            let mut list = Members::default();
            let handle = managed
                .lifetime
                .as_ref()
                .context("Missing job")?
                .as_raw_handle();
            // SAFETY: the job remains open and list is sized for two entries.
            if unsafe {
                QueryInformationJobObject(
                    handle,
                    JobObjectBasicProcessIdList,
                    (&mut list as *mut Members).cast(),
                    size_of_val(&list) as u32,
                    null_mut(),
                )
            } == 0
            {
                return Err(io::Error::last_os_error().into());
            }
            if list.count == 2
                && let Some(pid) = list
                    .ids
                    .into_iter()
                    .find(|id| *id != managed.supervisor.id() as usize)
            {
                managed.engine_id = pid.try_into()?;
                return Ok(managed);
            }
            ensure!(
                managed.try_wait()?.is_none() && Instant::now() < deadline,
                "Core supervisor failed to start"
            );
            thread::sleep(Duration::from_millis(10));
        }
    }

    pub(super) fn dispatch() -> Result<()> {
        let mut stdin = io::stdin();
        let mut pid = 0;
        // SAFETY: GetNamedPipeServerProcessId checks the inherited input handle.
        // The queried process handle has no termination rights.
        let caller = unsafe {
            ensure!(
                GetNamedPipeServerProcessId(stdin.as_raw_handle(), &mut pid) != 0,
                "Invalid supervisor pipe"
            );
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            ensure!(!handle.is_null(), "Missing supervisor parent");
            OwnedHandle::from_raw_handle(handle)
        };
        let mut buf = vec![0u16; 32768];
        let mut len = buf.len() as u32;
        // SAFETY: buffer length is given in UTF-16 units and caller is live.
        ensure!(
            unsafe {
                QueryFullProcessImageNameW(caller.as_raw_handle(), 0, buf.as_mut_ptr(), &mut len)
            } != 0,
            "Cannot verify supervisor parent"
        );
        let exe = PathBuf::from(OsString::from_wide(&buf[..len as usize]));
        ensure!(
            exe.canonicalize()? == env::current_exe()?.canonicalize()?,
            "Invalid supervisor parent"
        );
        let mut gate = [0; 8];
        stdin.read_exact(&mut gate)?;
        ensure!(&gate == GATE, "Invalid supervisor gate");
        engine_command()?
            .creation_flags(NO_WINDOW)
            .spawn()?
            .wait()?;
        Ok(())
    }
}
