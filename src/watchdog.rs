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

#[cfg(target_os = "macos")]
mod darwin;
#[cfg(target_os = "macos")]
pub(crate) use darwin::ordinary_idle;
#[cfg(any(target_os = "macos", target_os = "linux"))]
mod descriptor;
#[cfg(target_os = "linux")]
mod tunnel;
#[cfg(target_os = "linux")]
pub(crate) use tunnel::DEVICE_FD;

/// Stop through the private lifetime channel or job, never by process ID.
pub struct Managed {
    supervisor: Child,
    lifetime: Option<platform::Lifetime>,
    #[cfg(windows)]
    engine: Option<std::os::windows::io::OwnedHandle>,
    #[cfg(target_os = "macos")]
    exit: darwin::Exit,
    engine_id: u32,
}

impl Managed {
    pub fn id(&self) -> u32 {
        self.engine_id
    }

    pub fn pipes(&mut self) -> Receiver<log::Record> {
        log::pipes(&mut self.supervisor)
    }

    /// The lease monitor may revoke this particular supervisor while the
    /// control worker is waiting for a configuration reload. No PID lookup.
    #[cfg(target_os = "linux")]
    pub(crate) fn tunnel_lifetime(&self) -> Result<std::os::unix::net::UnixStream> {
        Ok(self
            .lifetime
            .as_ref()
            .context("Missing supervisor channel")?
            .try_clone()?)
    }

    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        #[cfg(target_os = "macos")]
        let status = self.exit.wait(&mut self.supervisor, false)?;
        #[cfg(not(target_os = "macos"))]
        let status = self.supervisor.try_wait()?;
        #[cfg(windows)]
        if status.is_some()
            && let Some(engine) = &self.engine
        {
            // A crashed supervisor also ends the job. Report exit only after
            // the engine is gone, including after a previous Stop timed out.
            drop(self.lifetime.take());
            platform::wait_engine(engine, 0)?;
        }
        Ok(status)
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    pub(crate) fn adopt_config(&mut self, file: &std::fs::File) -> anyhow::Result<()> {
        let receipt = platform::receipt(&file.metadata()?)?;
        let channel = self.lifetime.as_mut().context("Missing lifetime channel")?;
        match platform::exchange(channel, &receipt) {
            Ok(true) => Ok(()),
            Ok(false) => anyhow::bail!("Supervisor rejected runtime configuration identity"),
            Err(error) => {
                // A late reply must never acknowledge a subsequent rollback.
                // A managed TUN session also holds a copy of this endpoint.
                // Revocation must affect every copy before retrying Stop.
                let _ = channel.shutdown(std::net::Shutdown::Both);
                drop(self.lifetime.take());
                Err(error.context("Lost supervisor configuration acknowledgement"))
            }
        }
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn publish_config(&mut self, dir: &Path, file: fs::File) -> Result<fs::File> {
        let control = self
            .lifetime
            .as_mut()
            .context("Missing supervisor channel")?;
        let result = platform::publication::send(control, dir, file, true);
        if result.is_err() {
            // A partial frame or delayed receipt must never authorize rollback.
            let _ = control.shutdown(std::net::Shutdown::Both);
            drop(self.lifetime.take());
        }
        result
    }

    pub fn stop(&mut self) -> Result<()> {
        drop(self.lifetime.take());
        #[cfg(target_os = "macos")]
        self.exit
            .wait(&mut self.supervisor, true)?
            .context("Core exit unconfirmed")?;
        #[cfg(not(target_os = "macos"))]
        self.supervisor.wait()?;
        // Job closure can terminate the supervisor before Mihomo releases its
        // listeners. Keep the wait handle on failure so Stop can be retried.
        #[cfg(windows)]
        if let Some(engine) = &self.engine {
            platform::wait_engine(engine, 5000)?;
            self.engine = None;
        }
        Ok(())
    }
}

impl Drop for Managed {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

fn engine_location(root: &Path) -> Result<(PathBuf, PathBuf)> {
    // The launcher and child must inspect the receipt for this exact data
    // directory, including when libtest uses an isolated temporary store.
    let (bin, _) = resources(root)?;
    let dir = root.join("runtime");
    let executable = fs::symlink_metadata(&bin)?;
    let folder = fs::symlink_metadata(&dir)?;
    ensure!(
        bin.is_absolute() && executable.is_file() && folder.is_dir(),
        "Invalid managed engine paths"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        crate::runtime::startup::require_desktop_user()?;
        // SAFETY: these process-identity queries have no preconditions.
        let (uid, euid) = unsafe { (libc::getuid(), libc::geteuid()) };
        ensure!(
            uid == euid
                && folder.uid() == uid
                && folder.mode() & 0o077 == 0
                && executable.mode() & 0o6022 == 0,
            "Unsafe managed engine permissions"
        );
    }
    Ok((bin, dir.canonicalize()?))
}

#[cfg(not(target_os = "macos"))]
fn engine_paths(root: &Path) -> Result<(PathBuf, PathBuf, fs::Metadata)> {
    let (bin, dir) = engine_location(root)?;
    let config = fs::symlink_metadata(dir.join("config.yaml"))?;
    ensure!(config.is_file(), "Invalid managed engine paths");
    #[cfg(unix)]
    platform::receipt(&config)?;
    Ok((bin, dir, config))
}

// Integration tests link the library without cfg(test) and libtest owns their
// main(). Opt-in is by Rust call only, never an environment variable or flag.
static LIBTEST: OnceLock<()> = OnceLock::new();
const TEST_ARGS: [&str; 3] = ["--exact", "jetclash_core_supervisor", "--nocapture"];

// Integration binaries can stop at the publication boundary without racing
// the real controller. No environment variable or CLI switch enables this.
#[cfg(target_os = "macos")]
static ON_PUBLISH: OnceLock<fn()> = OnceLock::new();

#[cfg(target_os = "macos")]
#[doc(hidden)]
pub fn libtest_on_publish(action: fn()) {
    assert!(LIBTEST.get().is_some());
    assert!(ON_PUBLISH.set(action).is_ok());
}

#[cfg(target_os = "macos")]
pub(crate) fn published() {
    if let Some(action) = ON_PUBLISH.get() {
        action();
    }
}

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

/// Called after publishing the runtime file for the ordinary user process.
#[cfg(not(target_os = "macos"))]
pub fn spawn(bin: &Path, dir: &Path) -> Result<Managed> {
    platform::start(supervisor(bin, dir)?)
}

#[cfg(target_os = "macos")]
pub(crate) fn spawn_with_config(
    bin: &Path,
    dir: &Path,
    file: fs::File,
    published: impl FnOnce(fs::File) -> Result<()>,
) -> Result<Managed> {
    platform::start_with(supervisor(bin, dir)?, |control| {
        published(platform::publication::send(control, dir, file, false)?)
    })
}

#[cfg(target_os = "linux")]
pub(crate) fn spawn_tun(bin: &Path, dir: &Path, device: std::os::fd::OwnedFd) -> Result<Managed> {
    platform::start_with(supervisor(bin, dir)?, |control| {
        descriptor::send(control, Some(device))
    })
}

fn supervisor(bin: &Path, dir: &Path) -> Result<Command> {
    let mut supervisor = Command::new(env::current_exe()?);
    let root = if LIBTEST.get().is_some() {
        let scratch = dir.parent().context("Missing test directory")?;
        supervisor.args(TEST_ARGS).env("JETCLASH_HOME", scratch);
        scratch.to_owned()
    } else {
        supervisor.arg(SWITCH);
        Store::location()?
    };
    #[cfg(target_os = "macos")]
    let (expected, runtime) = engine_location(&root)?;
    #[cfg(not(target_os = "macos"))]
    let (expected, runtime, _) = engine_paths(&root)?;
    ensure!(
        bin == expected && dir == runtime,
        "Unexpected managed engine location"
    );
    supervisor.stdout(Stdio::piped()).stderr(Stdio::piped());
    Ok(supervisor)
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

#[cfg(all(unix, not(target_os = "macos")))]
fn engine_command() -> Result<(Command, fs::Metadata)> {
    let (bin, dir, config) = engine_paths(&Store::location()?)?;
    let mut cmd = crate::runtime::engine_process(&bin, &dir, &dir.join("config.yaml"));
    cmd.stdout(Stdio::inherit()).stderr(Stdio::inherit());
    Ok((cmd, config))
}

#[cfg(all(unix, test))]
mod cleanup_tests;

#[cfg(unix)]
mod platform {
    use super::*;
    #[cfg(any(not(target_os = "macos"), test))]
    use std::os::unix::process::CommandExt;
    use std::{
        fs::File,
        io::{Read, Write},
        os::{
            fd::{AsFd, AsRawFd, FromRawFd, OwnedFd},
            unix::{
                fs::{MetadataExt, OpenOptionsExt},
                net::UnixStream,
            },
        },
        sync::atomic::{AtomicBool, Ordering},
    };

    pub(super) type Lifetime = UnixStream;

    #[cfg(target_os = "macos")]
    pub(super) mod publication;

    // Same executable at both ends. No paths, file contents or variable lengths.
    const PREFIX: &[u8; 8] = b"JCLFILE1";
    type Receipt = [u8; 48];
    const IO_TIMEOUT: Duration = Duration::from_secs(1);

    pub(super) fn receipt(meta: &fs::Metadata) -> Result<Receipt> {
        // SAFETY: geteuid has no preconditions.
        let uid = unsafe { libc::geteuid() };
        ensure!(
            meta.is_file() && meta.uid() == uid && meta.nlink() == 1 && meta.mode() & 0o077 == 0,
            "Unsafe runtime configuration"
        );
        let mut bytes = [0; 48];
        bytes[..8].copy_from_slice(PREFIX);
        bytes[8..16].copy_from_slice(&meta.dev().to_ne_bytes());
        bytes[16..24].copy_from_slice(&meta.ino().to_ne_bytes());
        bytes[24..32].copy_from_slice(&meta.len().to_ne_bytes());
        bytes[32..40].copy_from_slice(&meta.ctime().to_ne_bytes());
        bytes[40..].copy_from_slice(&meta.ctime_nsec().to_ne_bytes());
        Ok(bytes)
    }

    #[cfg(any(not(target_os = "macos"), test))]
    pub(super) fn exchange(control: &mut UnixStream, bytes: &Receipt) -> Result<bool> {
        control.set_write_timeout(Some(IO_TIMEOUT))?;
        control.set_read_timeout(Some(IO_TIMEOUT))?;
        ensure!(control.write(bytes)? == bytes.len(), "Short identity write");
        let mut ack = [0];
        control.read_exact(&mut ack)?;
        ensure!(ack[0] <= 1, "Invalid supervisor acknowledgement");
        Ok(ack[0] == 1)
    }

    // Pin the last authenticated inode through wait(). A replacement needs
    // its own receipt from the publisher's still-open persist() result.
    pub(super) struct LaunchFile {
        directory: File,
        config: File,
        identity: Receipt,
        lock: File,
    }

    fn same(a: &fs::Metadata, b: &fs::Metadata) -> bool {
        (a.dev(), a.ino()) == (b.dev(), b.ino())
    }

    fn open_root(dir: &Path) -> Result<File> {
        ensure!(dir.file_name().is_some_and(|n| n == "runtime"));
        File::options()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(dir.parent().context("Missing application root")?)
            .context("Cannot open application root")
    }

    fn open_at(dir: &File, name: &std::ffi::CStr, extra: i32) -> io::Result<File> {
        let flags = libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK | extra;
        // SAFETY: the directory and constant C string outlive the call. Only
        // a successful open transfers ownership of a fresh descriptor.
        unsafe {
            let fd = libc::openat(dir.as_raw_fd(), name.as_ptr(), flags);
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(File::from_raw_fd(fd))
        }
    }

    impl LaunchFile {
        fn location(dir: &Path) -> Result<Option<(File, File)>> {
            let root = open_root(dir)?;
            let lock = match open_at(&root, c"app.lock", 0) {
                Ok(lock) => lock,
                // Store-less launches can never acquire cleanup authority later.
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
                Err(e) => return Err(e.into()),
            };
            let directory = open_at(&root, c"runtime", libc::O_DIRECTORY)?;
            let meta = lock.metadata()?;
            // SAFETY: geteuid has no preconditions.
            let uid = unsafe { libc::geteuid() };
            ensure!(meta.is_file() && meta.nlink() == 1 && meta.uid() == uid);
            let folder = directory.metadata()?;
            ensure!(folder.uid() == uid && folder.mode() & 0o077 == 0);
            Ok(Some((directory, lock)))
        }

        #[cfg(any(not(target_os = "macos"), test))]
        pub(super) fn pin(dir: &Path, original: fs::Metadata) -> Result<Option<Self>> {
            let Some((directory, lock)) = Self::location(dir)? else {
                return Ok(None);
            };
            let config = open_at(&directory, c"config.yaml", 0)?;
            let identity = receipt(&original)?;
            ensure!(identity == receipt(&config.metadata()?)?);
            Ok(Some(Self {
                directory,
                config,
                identity,
                lock,
            }))
        }

        fn check_location(&self, dir: &Path) -> Result<()> {
            let root = open_root(dir)?;
            let lock = open_at(&root, c"app.lock", 0)?.metadata()?;
            ensure!(lock.nlink() == 1 && same(&lock, &self.lock.metadata()?));
            let folder = open_at(&root, c"runtime", libc::O_DIRECTORY)?.metadata()?;
            // SAFETY: geteuid has no preconditions.
            let uid = unsafe { libc::geteuid() };
            ensure!(
                same(&folder, &self.directory.metadata()?)
                    && folder.mode() & 0o077 == 0
                    && folder.uid() == uid
                    && lock.uid() == uid
            );
            Ok(())
        }

        pub(super) fn adopt(&mut self, dir: &Path, identity: Receipt) -> Result<()> {
            self.check_location(dir)?;
            let next = open_at(&self.directory, c"config.yaml", 0)?;
            ensure!(receipt(&next.metadata()?)? == identity);
            self.config = next;
            self.identity = identity;
            Ok(())
        }

        pub(super) fn retire(self, dir: &Path) -> Result<()> {
            // Store owns this lock throughout normal operation. Never wait for
            // it: a live desktop may itself be waiting for the supervisor.
            self.lock.try_lock()?;
            self.check_location(dir)?;
            let now = self.config.metadata()?;
            ensure!(receipt(&now)? == self.identity);
            let fd = self.directory.as_raw_fd();
            let mut current = std::mem::MaybeUninit::<libc::stat>::uninit();
            // SAFETY: pinned directory, fixed basename, valid stat storage.
            // Do not open or follow a replacement (including a FIFO or link).
            unsafe {
                if libc::fstatat(
                    fd,
                    c"config.yaml".as_ptr(),
                    current.as_mut_ptr(),
                    libc::AT_SYMLINK_NOFOLLOW,
                ) != 0
                {
                    return Err(io::Error::last_os_error().into());
                }
                let current = current.assume_init();
                // dev_t and ino_t widths differ across Darwin and Linux.
                #[allow(clippy::unnecessary_cast)]
                let matches =
                    current.st_dev as u64 == now.dev() && current.st_ino as u64 == now.ino();
                ensure!(matches);
                if libc::unlinkat(fd, c"config.yaml".as_ptr(), 0) != 0 {
                    return Err(io::Error::last_os_error().into());
                }
            }
            Ok(())
        }
    }

    static STOP: AtomicBool = AtomicBool::new(false);

    extern "C" fn request_stop(_: libc::c_int) {
        STOP.store(true, Ordering::Relaxed);
    }

    #[cfg(any(not(target_os = "macos"), test))]
    pub(super) fn start(cmd: Command) -> Result<Managed> {
        #[cfg(target_os = "linux")]
        return start_with(cmd, |channel| descriptor::send(channel, None));
        #[cfg(not(target_os = "linux"))]
        start_with(cmd, |_| Ok(()))
    }

    pub(super) fn start_with(
        mut cmd: Command,
        prepare: impl FnOnce(&mut UnixStream) -> Result<()>,
    ) -> Result<Managed> {
        let (app, helper) = UnixStream::pair()?;
        app.set_read_timeout(Some(START_TIMEOUT))?;
        // Separate the supervisor/core from the terminal's foreground group.
        #[cfg(target_os = "macos")]
        darwin::isolate(&mut cmd)?;
        #[cfg(not(target_os = "macos"))]
        cmd.process_group(0);
        cmd.stdin(OwnedFd::from(helper));
        let supervisor = cmd.spawn()?;
        drop(cmd);
        // Install ownership before fallible I/O so a rejected handshake closes
        // our socket *before* waiting for the supervisor.
        let mut managed = Managed {
            supervisor,
            lifetime: Some(app),
            engine_id: 0,
            #[cfg(target_os = "macos")]
            exit: Default::default(),
        };
        prepare(
            managed
                .lifetime
                .as_mut()
                .context("Missing supervisor channel")?,
        )?;
        #[cfg(target_os = "macos")]
        managed.exit.arm(
            managed.supervisor.id(),
            managed.lifetime.as_mut().context("Missing launch gate")?,
        )?;
        let mut id = [0; 4];
        managed
            .lifetime
            .as_mut()
            .context("Missing lifetime channel")?
            .read_exact(&mut id)
            .context("Core supervisor failed to start")?;
        managed.engine_id = u32::from_ne_bytes(id);
        #[cfg(target_os = "macos")]
        ensure!(
            managed.exit.matches(managed.engine_id),
            "Unexpected supervised process"
        );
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
        #[cfg(not(target_os = "macos"))]
        let (mut cmd, launch) = {
            let (cmd, config) = engine_command()?;
            let dir = cmd.get_current_dir().context("Missing runtime directory")?;
            let launch = LaunchFile::pin(dir, config)?;
            (cmd, launch)
        };
        #[cfg(target_os = "macos")]
        let (cmd, launch) = {
            let (bin, dir) = engine_location(&Store::location()?)?;
            let mut cmd = crate::runtime::engine_process(&bin, &dir, &dir.join("config.yaml"));
            cmd.stdout(Stdio::inherit()).stderr(Stdio::inherit());
            // Hold engine.lock before making any configuration visible.
            darwin::gate(&mut cmd, &control)?;
            let mut launch = None;
            if let Err(error) = publication::receive(&control, &dir, &mut launch, false) {
                if let Some(owned) = launch {
                    let _ = owned.retire(&dir);
                }
                return Err(error);
            }
            (cmd, launch)
        };
        #[cfg(target_os = "linux")]
        if let Some(device) = tunnel::receive(&control)? {
            crate::runtime::update::verify_bundle(Path::new(cmd.get_program()))?;
            tunnel::attach(&mut cmd, device)?;
        }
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
        supervise(control, cmd, launch)
    }

    fn readable(control: &UnixStream, timeout_ms: i32) -> io::Result<bool> {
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
        Ok(n > 0 || STOP.load(Ordering::Relaxed))
    }

    // One deadline for the whole frame. Darwin may reject setsockopt after
    // peer shutdown; poll for fragments and let read observe EOF directly.
    pub(super) fn receive(
        control: &mut UnixStream,
        dir: &Path,
        launch: &mut Option<LaunchFile>,
    ) -> Result<bool> {
        let deadline = Instant::now() + IO_TIMEOUT;
        let mut bytes = [0; 48];
        let mut used = 0;
        while used < bytes.len() {
            let left = deadline
                .checked_duration_since(Instant::now())
                .context("Incomplete identity")?;
            ensure!(
                readable(control, left.as_millis().max(1) as i32)? && !STOP.load(Ordering::Relaxed),
                "Incomplete identity"
            );
            let n = control.read(&mut bytes[used..])?;
            if n == 0 {
                ensure!(used == 0, "Truncated identity");
                return Ok(false);
            }
            used += n;
        }
        #[cfg(target_os = "macos")]
        if bytes == publication::RELOAD {
            publication::receive(control, dir, launch, true)?;
            return Ok(true);
        }
        ensure!(bytes.starts_with(PREFIX), "Invalid identity frame");
        let accepted = launch
            .as_mut()
            .is_none_or(|file| file.adopt(dir, bytes).is_ok());
        control.write_all(&[u8::from(accepted)])?;
        Ok(true)
    }

    fn supervise(
        mut control: UnixStream,
        mut cmd: Command,
        mut launch: Option<LaunchFile>,
    ) -> Result<()> {
        let dir = cmd
            .get_current_dir()
            .context("Missing runtime directory")?
            .to_owned();
        let started = (|| -> Result<_> {
            ensure!(!readable(&control, 0)?, "Supervisor parent disconnected");
            control.set_write_timeout(Some(IO_TIMEOUT))?;
            cmd.spawn().context("Failed to start bundled engine")
        })();
        let mut child = match started {
            Ok(child) => child,
            Err(error) => {
                if let Some(file) = launch {
                    let _ = file.retire(&dir);
                }
                return Err(error);
            }
        };
        drop(cmd); // release the supervisor's last copy of the device after exec
        let result = (|| -> Result<()> {
            control.write_all(&child.id().to_ne_bytes())?;
            loop {
                let input = readable(&control, 250)?;
                if STOP.load(Ordering::Relaxed)
                    || child.try_wait()?.is_some()
                    || (input && !receive(&mut control, &dir, &mut launch)?)
                {
                    break;
                }
            }
            Ok(())
        })();
        stop_owned(&mut child)?;
        if let Some(launch) = launch {
            let _ = launch.retire(&dir);
        }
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
                #[cfg(target_os = "macos")]
                {
                    if env::var_os("JETCLASH_TEST_IGNORE_TERM").is_some() {
                        // SAFETY: this subprocess is a bounded test fixture.
                        unsafe {
                            libc::signal(libc::SIGTERM, libc::SIG_IGN);
                        }
                    }
                    if env::var_os("JETCLASH_TEST_GATE").is_some() {
                        fs::write("ready", b"ready").unwrap();
                    }
                }
                thread::sleep(Duration::from_secs(6));
            }
        }

        #[cfg(target_os = "macos")]
        #[test]
        fn gated_supervisor() -> Result<()> {
            if env::var_os("JETCLASH_TEST_GATE").is_none() {
                return Ok(());
            }
            let control = UnixStream::from(io::stdin().as_fd().try_clone_to_owned()?);
            let mut cmd = fixture(&env::current_dir()?);
            darwin::gate(&mut cmd, &control)?;
            supervise(control, cmd, None)
        }

        #[cfg(target_os = "macos")]
        #[test]
        fn supervisor_death_requires_an_independent_exit_event() -> Result<()> {
            use std::os::unix::process::ExitStatusExt;
            for force in [false, true] {
                let dir = tempfile::tempdir()?;
                let mut cmd = Command::new(env::current_exe()?);
                cmd.args(["--exact", "watchdog::platform::tests::gated_supervisor"])
                    .env("JETCLASH_TEST_GATE", "1")
                    .current_dir(dir.path())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null());
                if force {
                    cmd.env("JETCLASH_TEST_IGNORE_TERM", "1");
                }
                let mut managed = start(cmd)?;
                let until = Instant::now() + START_TIMEOUT;
                while !dir.path().join("ready").is_file() {
                    ensure!(Instant::now() < until && managed.try_wait()?.is_none());
                    thread::sleep(Duration::from_millis(10));
                }
                assert!(ordinary_idle(dir.path()).is_err());
                managed.supervisor.kill()?;
                if force {
                    managed.stop()?;
                } else {
                    while managed.try_wait()?.is_none() {
                        ensure!(Instant::now() < until);
                        thread::sleep(Duration::from_millis(10));
                    }
                }
                assert_eq!(managed.try_wait()?.unwrap().signal(), Some(libc::SIGKILL));
                ordinary_idle(dir.path())?;
                managed.stop()?;
            }
            Ok(())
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
            let cmd = fixture(scratch.path());
            let worker = thread::spawn(move || supervise(helper, cmd, None));
            let mut id = [0; 4];
            app.read_exact(&mut id)?;
            assert_ne!(u32::from_ne_bytes(id), 0);
            drop(app);
            worker.join().unwrap()?;
            Ok(())
        }

        #[test]
        fn disconnect_retires_acknowledged_reload() -> Result<()> {
            let scratch = tempfile::tempdir()?;
            let dir = scratch.path().join("runtime");
            crate::data::private_dir(&dir)?;
            let owner = File::create(scratch.path().join("app.lock"))?;
            owner.try_lock()?;
            let path = dir.join("config.yaml");
            crate::data::atomic_write(&path, b"initial")?;
            let pinned = LaunchFile::pin(&dir, fs::symlink_metadata(&path)?)?;
            let (mut app, helper) = UnixStream::pair()?;
            app.set_read_timeout(Some(START_TIMEOUT))?;
            let cmd = fixture(&dir);
            let worker = thread::spawn(move || supervise(helper, cmd, pinned));
            app.read_exact(&mut [0; 4])?;
            let next = tempfile::NamedTempFile::new_in(&dir)?.persist(&path)?;
            assert!(exchange(&mut app, &receipt(&next.metadata()?)?)?);
            assert!(path.is_file());
            drop(owner);
            drop(app);
            worker.join().unwrap()?;
            assert!(!path.try_exists()?);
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
            assert!(supervise(helper, fixture(scratch.path()), None).is_err());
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
            fs::OpenOptionsExt,
            io::{AsRawHandle, FromRawHandle, OwnedHandle},
            process::{ChildExt, CommandExt},
        },
        ptr::{null, null_mut},
    };
    use windows_sys::Win32::{
        Foundation::{WAIT_FAILED, WAIT_OBJECT_0},
        Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT,
        System::{
            JobObjects::*,
            Pipes::{GetNamedPipeServerProcessId, PeekNamedPipe},
            Threading::{
                CREATE_NO_WINDOW, CREATE_SUSPENDED, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
                PROCESS_SYNCHRONIZE, QueryFullProcessImageNameW, ResumeThread, WaitForSingleObject,
            },
        },
    };

    pub(super) type Lifetime = OwnedHandle;
    const GATE: &[u8; 8] = b"JCLSTART";
    const RECEIPT: &[u8; 8] = b"JCLCHILD";
    const RESUME: &[u8; 8] = b"JCLREADY";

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

    fn engine_handle(job: &Lifetime, pid: u32) -> Result<OwnedHandle> {
        // SAFETY: the process handle is non-inheritable, has no termination
        // rights, and is adopted once. The supervisor holds the child suspended
        // until we verify membership on this exact object and retain the handle.
        unsafe {
            let access = PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE;
            let raw = OpenProcess(access, 0, pid);
            if raw.is_null() {
                return Err(io::Error::last_os_error().into());
            }
            let engine = OwnedHandle::from_raw_handle(raw);
            let mut member = 0;
            if IsProcessInJob(engine.as_raw_handle(), job.as_raw_handle(), &mut member) == 0 {
                return Err(io::Error::last_os_error().into());
            }
            ensure!(member != 0, "Engine left its private job");
            Ok(engine)
        }
    }

    pub(super) fn wait_engine(engine: &OwnedHandle, timeout_ms: u32) -> io::Result<()> {
        // SAFETY: the borrowed handle has SYNCHRONIZE rights and stays open.
        match unsafe { WaitForSingleObject(engine.as_raw_handle(), timeout_ms) } {
            WAIT_OBJECT_0 => Ok(()),
            WAIT_FAILED => Err(io::Error::last_os_error()),
            _ => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "Engine exit not yet confirmed",
            )),
        }
    }

    // Until RESUME, the supervisor alone can write to this pipe. Read exactly
    // the fixed header, leaving both engine log streams intact for log::pipes.
    fn receive<const N: usize>(supervisor: &mut Child) -> Result<[u8; N]> {
        let deadline = Instant::now() + START_TIMEOUT;
        loop {
            ensure!(
                supervisor.try_wait()?.is_none() && Instant::now() < deadline,
                "Core supervisor failed to start"
            );
            let pipe = supervisor.stderr.as_mut().context("Missing reply pipe")?;
            let mut available = 0;
            // SAFETY: this is a live, exclusively borrowed read end. Peek
            // requests only the byte count and has no concurrent reader.
            if unsafe {
                PeekNamedPipe(
                    pipe.as_raw_handle(),
                    null_mut(),
                    0,
                    null_mut(),
                    &mut available,
                    null_mut(),
                )
            } == 0
            {
                return Err(io::Error::last_os_error().into());
            }
            if available as usize >= N {
                let mut bytes = [0; N];
                pipe.read_exact(&mut bytes)?;
                return Ok(bytes);
            }
            thread::sleep(Duration::from_millis(10));
        }
    }

    pub(super) fn start(mut cmd: Command) -> Result<Managed> {
        let job = job()?;
        let mut child = cmd
            .creation_flags(CREATE_NO_WINDOW)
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
            engine: None,
            engine_id: 0,
        };
        let mut gate = managed
            .supervisor
            .stdin
            .take()
            .context("Missing launch gate")?;
        gate.write_all(GATE)?;
        // A job can contain additional processes, even transiently. A snapshot
        // of its first two members cannot identify the supervisor's child.
        let reply = receive::<12>(&mut managed.supervisor)?;
        ensure!(reply.starts_with(RECEIPT), "Invalid supervisor receipt");
        let pid = u32::from_le_bytes(reply[8..].try_into()?);
        ensure!(pid != 0 && pid != managed.supervisor.id(), "Invalid child");
        let job = managed.lifetime.as_ref().context("Missing job")?;
        managed.engine = Some(engine_handle(job, pid)?);
        managed.engine_id = pid;
        gate.write_all(RESUME)?;
        Ok(managed)
    }

    fn supervise(
        cmd: &mut Command,
        mut gate: impl Read,
        mut reply: impl Write,
        config: Option<fs::File>,
    ) -> Result<()> {
        let mut child = cmd
            .creation_flags(CREATE_NO_WINDOW | CREATE_SUSPENDED)
            .spawn()?;
        let handshake = (|| -> Result<()> {
            reply.write_all(RECEIPT)?;
            reply.write_all(&child.id().to_le_bytes())?;
            reply.flush()?;
            let mut ack = [0; 8];
            gate.read_exact(&mut ack)?;
            ensure!(&ack == RESUME, "Invalid launch acknowledgement");
            // SAFETY: the borrowed main thread belongs to the child we just
            // created suspended inside the private kill-on-close job.
            let count = unsafe { ResumeThread(child.main_thread_handle().as_raw_handle()) };
            if count == u32::MAX {
                return Err(io::Error::last_os_error().into());
            }
            ensure!(count == 1, "Unexpected child suspension count");
            // Feed only the confirmed job member. A pipe gives the engine EOF
            // without leaving it a file handle that would block hot reload.
            if let Some(mut file) = config {
                let mut input = child.stdin.take().context("Missing core input pipe")?;
                io::copy(&mut file, &mut input)?;
            }
            Ok(())
        })();
        if handshake.is_err() {
            // Child::kill uses the owned process handle. Never signal a PID.
            let _ = child.kill();
        }
        child.wait()?;
        handshake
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
        // Go's path-based reader does not share delete access. Open with
        // delete sharing here and use the same -f - input as the validator.
        let (bin, dir, _) = engine_paths(&Store::location()?)?;
        let config = fs::File::options()
            .read(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(dir.join("config.yaml"))?;
        ensure!(config.metadata()?.is_file(), "Invalid engine input");
        let mut cmd = crate::runtime::engine_process(&bin, &dir, Path::new("-"));
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit());
        supervise(&mut cmd, stdin, io::stderr(), Some(config))
    }

    #[test]
    fn wait_handle_rejects_a_process_outside_the_private_job() -> Result<()> {
        assert!(engine_handle(&job()?, std::process::id()).is_err());
        Ok(())
    }

    #[cfg(test)]
    fn fixture(role: &str) -> Result<Command> {
        let mut command = Command::new(env::current_exe()?);
        command
            .args([
                "--exact",
                "watchdog::platform::synthetic_job_member",
                "--nocapture",
            ])
            .env("JETCLASH_JOB_TEST_ROLE", role)
            .stdout(Stdio::null());
        Ok(command)
    }

    #[test]
    fn synthetic_job_member() -> Result<()> {
        match env::var("JETCLASH_JOB_TEST_ROLE").as_deref() {
            Ok("supervisor") => {
                let mut gate = io::stdin();
                let mut bytes = [0; 8];
                gate.read_exact(&mut bytes)?;
                assert_eq!(&bytes, GATE);
                // Deliberately create an unrelated job member first. All three
                // processes even use the same executable, like a test harness.
                let (reader, _hold) = io::pipe()?;
                let mut engine = fixture("engine")?;
                engine.stdin(reader);
                let mut extra = fixture("extra")?
                    .stdin(Stdio::piped())
                    .stderr(Stdio::null())
                    .spawn()?;
                let result = supervise(&mut engine, gate, io::stderr(), None);
                extra.wait()?;
                result
            }
            Ok(role @ ("extra" | "engine")) => {
                if role == "engine" {
                    // The first engine log bytes follow the consumed receipt.
                    io::stderr().write_all(&std::process::id().to_le_bytes())?;
                }
                let _ = io::stdin().read(&mut [0])?;
                Ok(())
            }
            Ok("read-config") => {
                let mut input = vec![];
                io::stdin().read_to_end(&mut input)?;
                ensure!(input == vec![42; 256 * 1024]);
                io::stderr().write_all(b"OK")?;
                Ok(())
            }
            _ => Ok(()),
        }
    }

    #[test]
    fn confirmed_core_gets_large_configuration_and_eof() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let config = dir.path().join("config.yaml");
        fs::write(&config, vec![42; 256 * 1024])?;
        let (mut output, writer) = io::pipe()?;
        let mut cmd = fixture("read-config")?;
        cmd.stdin(Stdio::piped()).stderr(writer);
        let mut reply = vec![];
        supervise(
            &mut cmd,
            RESUME.as_slice(),
            &mut reply,
            Some(fs::File::open(&config)?),
        )?;
        drop(cmd);
        let mut receipt = vec![];
        output.read_to_end(&mut receipt)?;
        assert_eq!(receipt, b"OK");
        assert!(reply.starts_with(RECEIPT) && reply.len() == 12);
        fs::remove_file(config)?;
        Ok(())
    }

    #[test]
    fn launch_tracks_the_reported_child_with_extra_job_members() -> Result<()> {
        let mut cmd = fixture("supervisor")?;
        cmd.stderr(Stdio::piped());
        let mut managed = start(cmd)?;
        let engine = u32::from_le_bytes(receive(&mut managed.supervisor)?);
        assert_eq!(managed.id(), engine);
        let handle = managed.engine.as_ref().unwrap();
        assert_eq!(
            wait_engine(handle, 0).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        // Reproduce the insufficient two-PID buffer from the packaged build.
        // Some versions return a partial list, others ERROR_MORE_DATA.
        #[repr(C)]
        #[derive(Default)]
        struct Pair {
            assigned: u32,
            count: u32,
            ids: [usize; 2],
        }
        let mut pair = Pair::default();
        // SAFETY: the test job and the two-entry buffer remain live.
        let ok = unsafe {
            QueryInformationJobObject(
                managed.lifetime.as_ref().unwrap().as_raw_handle(),
                JobObjectBasicProcessIdList,
                (&mut pair as *mut Pair).cast(),
                size_of_val(&pair) as u32,
                null_mut(),
            )
        };
        if ok == 0 {
            assert_eq!(
                io::Error::last_os_error().raw_os_error(),
                Some(windows_sys::Win32::Foundation::ERROR_MORE_DATA as i32)
            );
        } else {
            assert!(pair.assigned > pair.count && pair.count <= 2);
        }
        managed.stop()?;
        assert!(managed.try_wait()?.is_some());
        Ok(())
    }

    #[test]
    fn missing_or_invalid_acknowledgement_never_runs_the_engine() -> Result<()> {
        for ack in [b"".as_slice(), b"JCL", b"JCLWRONG"] {
            let (mut output, writer) = io::pipe()?;
            let mut reply = Vec::new();
            let mut cmd = fixture("engine")?;
            cmd.stdin(Stdio::null()).stderr(writer);
            assert!(supervise(&mut cmd, ack, &mut reply, None).is_err());
            drop(cmd);
            assert!(reply.starts_with(RECEIPT) && reply.len() == 12);
            assert_eq!(output.read(&mut [0])?, 0, "unconfirmed child ran");
        }
        Ok(())
    }

    #[test]
    fn supervisor_exit_alone_cannot_release_an_unconfirmed_engine() -> Result<()> {
        const CHILD: &str = "JETCLASH_WAIT_TEST_CHILD";
        if env::var_os(CHILD).is_some() {
            io::stdin().read_exact(&mut [0])?;
            return Ok(());
        }
        let exe = env::current_exe()?;
        let mut supervisor = Command::new(&exe)
            .arg("--list")
            .stdout(Stdio::null())
            .spawn()?;
        supervisor.wait()?;
        // Model the interval after closing the job with an independent child
        // that cannot exit until the test releases its input gate.
        let mut child = Command::new(exe)
            .args([
                "--exact",
                "watchdog::platform::supervisor_exit_alone_cannot_release_an_unconfirmed_engine",
            ])
            .env(CHILD, "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()?;
        let mut gate = child.stdin.take().unwrap();
        let mut managed = Managed {
            supervisor,
            lifetime: None,
            engine_id: child.id(),
            engine: Some(child.into()),
        };
        for _ in 0..2 {
            assert_eq!(
                managed.try_wait().unwrap_err().kind(),
                io::ErrorKind::TimedOut
            );
        }
        gate.write_all(&[1])?;
        managed.stop()?;
        assert!(managed.try_wait()?.is_some());
        Ok(())
    }
}
