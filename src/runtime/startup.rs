//! Blocking operations for a background worker. Only a manual chooser and a
//! separate confirmation may call inspect/register. Never part of State.
use anyhow::{Context, Result, ensure};
use jetclash_updates::digest;
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File},
    io::{Read, Write},
    path::{Component, Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    fn fixture(cancelled: &AtomicBool) -> (tempfile::TempDir, Local<'_>, PathBuf) {
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().canonicalize().unwrap();
        let root = base.join("data");
        fs::create_dir(&root).unwrap();
        let local = Local::at(&root, base.join("private"), &base.join("app"), cancelled).unwrap();
        let script = base.join("my script.sh");
        fs::write(&script, b"fixture only").unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o600)).unwrap();
        (temp, local, script)
    }

    #[test]
    fn approval_is_explicit_scoped_and_once_only() {
        let cancelled = AtomicBool::new(false);
        let (_temp, local, script) = fixture(&cancelled);
        if platform::ordinary_user().is_err() {
            assert!(local.inspect(&script).is_err());
            return;
        }
        let candidate = local.inspect(&script).unwrap().0;
        assert!(local.approved().unwrap().is_none());
        assert!(!local.dir.exists());
        local.register(&candidate).unwrap();
        let other = Local::at(
            &local.root,
            local.dir.clone(),
            Path::new("/other"),
            &cancelled,
        )
        .unwrap();
        assert!(other.approved().unwrap().is_none());
        assert!(other.register(&candidate).is_err());
        let other_root = Local::at(
            script.parent().unwrap(),
            local.dir.clone(),
            &script.parent().unwrap().join("app"),
            &cancelled,
        )
        .unwrap();
        assert_ne!(other_root.binding, local.binding);
        let started = AtomicBool::new(false);
        assert!(
            local
                .run(&started, |path, bytes| {
                    assert_eq!(path, script);
                    assert_eq!(bytes, b"fixture only");
                    Ok(())
                })
                .unwrap()
        );
        assert!(!local.run(&started, |_, _| panic!()).unwrap());
        cancelled.store(true, Ordering::Release);
        assert!(local.run(&AtomicBool::new(false), |_, _| panic!()).is_err());
        assert!(local.forget().is_err());
        assert!(local.record().exists());
        cancelled.store(false, Ordering::Release);
        local.forget().unwrap();
        assert!(local.approved().unwrap().is_none());
        cancelled.store(true, Ordering::Release);
        assert!(local.register(&candidate).is_err());
        assert!(!local.record().exists());
    }

    #[test]
    fn changes_and_removal_revoke_approval() {
        let cancelled = AtomicBool::new(false);
        let (_temp, local, script) = fixture(&cancelled);
        if platform::ordinary_user().is_err() {
            assert!(local.inspect(&script).is_err());
            return;
        }
        let candidate = local.inspect(&script).unwrap().0;
        fs::write(&script, b"replacement").unwrap();
        assert!(local.register(&candidate).is_err());
        let changed = local.inspect(&script).unwrap().0;
        local.register(&changed).unwrap();
        fs::write(&script, b"changed again").unwrap();
        assert!(local.run(&AtomicBool::new(false), |_, _| panic!()).is_err());
        fs::write(&script, b"replacement").unwrap();
        assert!(local.approved().unwrap().is_none());
        local.register(&changed).unwrap();
        fs::remove_file(script).unwrap();
        assert!(local.approved().is_err());
        assert!(local.approved().unwrap().is_none());
    }

    #[test]
    fn refuses_links_permissions_generated_data_and_bad_paths() {
        let cancelled = AtomicBool::new(false);
        let (_temp, local, script) = fixture(&cancelled);
        if platform::ordinary_user().is_err() {
            assert!(local.inspect(&script).is_err());
            return;
        }
        let alias = script.with_file_name("alias.sh");
        symlink(&script, &alias).unwrap();
        assert!(local.inspect(&alias).is_err());
        for name in ["runtime", "service"] {
            let dir = local.root.join(name);
            fs::create_dir(&dir).unwrap();
            let generated = dir.join("generated.sh");
            fs::copy(&script, &generated).unwrap();
            assert!(local.inspect(&generated).is_err());
            let outside = script.with_file_name(name);
            fs::rename(&dir, &outside).unwrap();
            symlink(&outside, &dir).unwrap();
            assert!(local.inspect(&outside.join("generated.sh")).is_err());
        }
        for name in ["bad\nname.sh", "config.yaml"] {
            let file = script.with_file_name(name);
            fs::copy(&script, &file).unwrap();
            assert!(local.inspect(&file).is_err());
        }
        assert!(local.inspect(Path::new("relative.sh")).is_err());
        let candidate = local.inspect(&script).unwrap().0;
        symlink(&local.root, &local.dir).unwrap();
        assert!(local.register(&candidate).is_err());
        fs::set_permissions(&script, fs::Permissions::from_mode(0o666)).unwrap();
        assert!(local.inspect(&script).is_err());
    }

    #[test]
    fn supervision_stops_on_timeout_cancellation_and_exit() {
        let cancel = AtomicBool::new(false);
        let expired = Instant::now() - LIMIT;
        assert!(monitor(&cancel, expired, || panic!()).is_err());
        assert!(monitor(&cancel, Instant::now(), || Ok(true)).is_ok());
        assert!(
            monitor(&cancel, Instant::now(), || {
                cancel.store(true, Ordering::Release);
                Ok(false)
            })
            .is_err()
        );
    }
}

const UNSAFE: &str = "Unsafe startup script";
const STORAGE: &str = "Unsafe startup storage";
const CHANGED: &str = "Reselect startup script";
const FAILED: &str = "Startup script failed";
const PRIVILEGES: &str = "Unsafe startup privileges";
static LOCK: Mutex<()> = Mutex::new(());
static STARTED: AtomicBool = AtomicBool::new(false);
const LIMIT: Duration = Duration::from_secs(30);

/// Run this before resolving a user's home or accepting an import. The only
/// processes permitted to hold network privileges are the dedicated helpers.
pub fn require_desktop_user() -> Result<()> {
    platform::ordinary_user()
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Candidate {
    pub path: PathBuf,
    pub digest: String,
    binding: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Approval {
    binding: String,
    path: PathBuf,
    digest: String,
}

struct Local<'a> {
    root: PathBuf,
    dir: PathBuf,
    binding: String,
    cancelled: &'a AtomicBool,
}

type Checked = (Candidate, Vec<u8>, Vec<File>);

impl<'a> Local<'a> {
    fn new(root: &Path, cancelled: &'a AtomicBool) -> Result<Self> {
        ensure!(!cancelled.load(Ordering::Acquire), FAILED);
        let dir = platform::config()?.join("JetClash-Startup");
        let exe = std::env::current_exe().context(STORAGE)?;
        Self::at(root, dir, &exe, cancelled)
    }

    fn at(root: &Path, dir: PathBuf, exe: &Path, cancelled: &'a AtomicBool) -> Result<Self> {
        let root = root.canonicalize().context(STORAGE)?;
        let binding = digest(&serde_json::to_vec(&("startup-v1", &root, exe)).context(STORAGE)?);
        Ok(Self {
            root,
            dir,
            binding,
            cancelled,
        })
    }

    fn record(&self) -> PathBuf {
        self.dir.join(format!("{}.json", self.binding))
    }

    fn storage(&self, create: bool) -> Result<bool> {
        ensure!(
            !inside(&self.dir, &self.root) && !inside(&self.root, &self.dir),
            STORAGE
        );
        if !self.dir.try_exists().context(STORAGE)? {
            if !create {
                return Ok(false);
            }
            ensure!(!self.cancelled.load(Ordering::Acquire), FAILED);
            platform::create(&self.dir)?;
        }
        platform::trusted(&self.dir, true, true).context(STORAGE)?;
        let dir = self.dir.canonicalize().context(STORAGE)?;
        ensure!(
            !inside(&dir, &self.root) && !inside(&self.root, &dir),
            STORAGE
        );
        Ok(true)
    }

    fn inspect(&self, path: &Path) -> Result<Checked> {
        platform::ordinary_user()?;
        let text = path.to_str().context(UNSAFE)?;
        ensure!(
            path.is_absolute()
                && !text.chars().any(|c| c.is_control()
                    || matches!(c, '\u{061c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}'))
                && !path.components().any(|c| c == Component::ParentDir),
            UNSAFE
        );
        platform::validate(path)?;
        let canonical = path.canonicalize().context(UNSAFE)?;
        ensure!(!inside(&canonical, &self.root), UNSAFE);
        for name in ["runtime", "service"] {
            match self.root.join(name).canonicalize() {
                Ok(dir) => ensure!(!inside(&canonical, &dir), UNSAFE),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => anyhow::bail!(UNSAFE),
            }
        }
        if canonical != path {
            platform::validate(&canonical)?;
        }
        let (bytes, file) = read(path, false, 1024 * 1024)?;
        ensure!(!bytes.is_empty() && !bytes.contains(&0), UNSAFE);
        let path = canonical;
        let candidate = Candidate {
            path,
            digest: digest(&bytes),
            binding: self.binding.clone(),
        };
        Ok((candidate, bytes, file))
    }

    fn register(&self, candidate: &Candidate) -> Result<()> {
        ensure!(candidate.binding == self.binding, CHANGED);
        let (checked, _, _) = self.inspect(&candidate.path).context(CHANGED)?;
        ensure!(&checked == candidate, CHANGED);
        self.storage(true)?;
        let approval = Approval {
            path: checked.path,
            digest: checked.digest,
            binding: checked.binding,
        };
        // Staging and sync can block past the shutdown deadline. Check again
        // immediately before publishing the grant.
        ensure!(!self.cancelled.load(Ordering::Acquire), FAILED);
        let mut tmp = tempfile::NamedTempFile::new_in(&self.dir).context(STORAGE)?;
        tmp.write_all(&serde_json::to_vec(&approval).context(STORAGE)?)
            .context(STORAGE)?;
        tmp.as_file().sync_all().context(STORAGE)?;
        let record = self.record();
        ensure!(!self.cancelled.load(Ordering::Acquire), FAILED);
        tmp.persist(record).map_err(|e| e.error).context(STORAGE)?;
        Ok(())
    }

    fn forget(&self) -> Result<()> {
        platform::ordinary_user()?;
        if self.storage(false)? {
            let record = self.record();
            ensure!(!self.cancelled.load(Ordering::Acquire), FAILED);
            match fs::remove_file(record) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                    return Err(e).context(STORAGE);
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn approved(&self) -> Result<Option<Checked>> {
        if !self.storage(false)? || !self.record().try_exists().context(STORAGE)? {
            return Ok(None);
        }
        platform::ordinary_user()?;
        let (data, _) = read(&self.record(), true, 64 * 1024).context(STORAGE)?;
        let approval: Approval = serde_json::from_slice(&data).context(CHANGED)?;
        ensure!(approval.binding == self.binding, CHANGED);
        let checked = self.inspect(&approval.path);
        if let Ok((ref candidate, _, _)) = checked
            && candidate.path == approval.path
            && candidate.digest == approval.digest
        {
            return checked.map(Some);
        }
        // Reverting a changed file must not silently reactivate a revoked grant.
        self.forget()?;
        anyhow::bail!(CHANGED)
    }

    fn run(
        &self,
        started: &AtomicBool,
        runner: impl FnOnce(&Path, &[u8]) -> Result<()>,
    ) -> Result<bool> {
        if started.swap(true, Ordering::AcqRel) {
            return Ok(false);
        }
        ensure!(!self.cancelled.load(Ordering::Acquire), FAILED);
        let approved = {
            let _guard = LOCK.lock().map_err(|_| anyhow::anyhow!(STORAGE))?;
            ensure!(!self.cancelled.load(Ordering::Acquire), FAILED);
            self.approved()?
        };
        let Some((candidate, bytes, _guard)) = approved else {
            return Ok(false);
        };
        ensure!(!self.cancelled.load(Ordering::Acquire), FAILED);
        // Keep the file and Windows ancestor handles through execution.
        runner(&candidate.path, &bytes)?;
        Ok(true)
    }
}

fn inside(path: &Path, root: &Path) -> bool {
    path.ancestors()
        .any(|p| p == root || p.as_os_str().eq_ignore_ascii_case(root.as_os_str()))
}

fn read(path: &Path, private: bool, limit: u64) -> Result<(Vec<u8>, Vec<File>)> {
    #[cfg(windows)]
    let mut guards = platform::pin_parents(path)?;
    #[cfg(unix)]
    let mut guards = Vec::new();
    platform::trusted(path, false, private)?;
    let mut options = File::options();
    options.read(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::custom_flags(
        &mut options,
        libc::O_NOFOLLOW | libc::O_NONBLOCK,
    );
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.share_mode(1).custom_flags(0x00200000); // OPEN_REPARSE_POINT
    }
    let file = options.open(path).context(UNSAFE)?;
    ensure!(file.metadata().context(UNSAFE)?.is_file(), UNSAFE);
    #[cfg(windows)]
    {
        platform::trusted(path, false, private)?;
        if !private {
            platform::validate(path)?;
        }
    }
    let mut bytes = Vec::new();
    (&file)
        .take(limit + 1)
        .read_to_end(&mut bytes)
        .context(UNSAFE)?;
    ensure!(bytes.len() as u64 <= limit, UNSAFE);
    guards.push(file);
    Ok((bytes, guards))
}

pub fn inspect(path: &Path, cancelled: &AtomicBool) -> Result<Candidate> {
    let root = crate::data::Store::location().context(STORAGE)?;
    Ok(Local::new(&root, cancelled)?.inspect(path)?.0)
}

/// Call only after the user confirms the displayed path and digest.
pub fn register(root: &Path, candidate: &Candidate, cancelled: &AtomicBool) -> Result<()> {
    let _guard = LOCK.lock().map_err(|_| anyhow::anyhow!(STORAGE))?;
    Local::new(root, cancelled)?.register(candidate)
}

pub fn status(root: &Path, cancelled: &AtomicBool) -> Result<Option<Candidate>> {
    let _guard = LOCK.lock().map_err(|_| anyhow::anyhow!(STORAGE))?;
    Ok(Local::new(root, cancelled)?
        .approved()?
        .map(|(candidate, _, _)| candidate))
}

pub fn forget(root: &Path, cancelled: &AtomicBool) -> Result<()> {
    let _guard = LOCK.lock().map_err(|_| anyhow::anyhow!(STORAGE))?;
    Local::new(root, cancelled)?.forget()
}

/// Invoke once after acquiring the primary instance lock, before enabling edits.
pub fn run_once(root: &Path, cancelled: &AtomicBool) -> Result<bool> {
    let local = Local::new(root, cancelled)?;
    local.run(&STARTED, |path, bytes| {
        let mut cmd = platform::command(path)?;
        cmd.current_dir(path.parent().context(UNSAFE)?)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        platform::execute(cmd, bytes, &local.dir, cancelled).map_err(|_| anyhow::anyhow!(FAILED))
    })
}

// Caller handles teardown while it still owns the child.
fn monitor(
    cancelled: &AtomicBool,
    start: Instant,
    mut exited: impl FnMut() -> Result<bool>,
) -> Result<()> {
    loop {
        ensure!(
            !cancelled.load(Ordering::Acquire) && start.elapsed() < LIMIT,
            FAILED
        );
        if exited()? {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[cfg(unix)]
mod platform {
    use super::*;
    use std::{
        io::{Seek, Write},
        os::fd::{AsRawFd, FromRawFd, OwnedFd},
        os::unix::{
            ffi::OsStrExt,
            fs::{DirBuilderExt, MetadataExt},
            process::CommandExt,
        },
    };

    pub fn ordinary_user() -> Result<()> {
        // SAFETY: process identity getters take no arguments.
        unsafe {
            ensure!(
                libc::getuid() != 0
                    && libc::getuid() == libc::geteuid()
                    && libc::getgid() == libc::getegid()
                    && libc::getegid() != 0,
                PRIVILEGES
            );
        }
        #[cfg(target_os = "linux")]
        ensure!(
            unprivileged_caps(&fs::read_to_string("/proc/self/status")?),
            PRIVILEGES
        );
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn unprivileged_caps(status: &str) -> bool {
        // File capabilities and ambient grants can give a non-root account
        // network privileges. The bounding set alone grants no capabilities.
        ["CapPrm:", "CapEff:", "CapAmb:"].iter().all(|key| {
            let mut entries = status.lines().filter_map(|line| line.strip_prefix(key));
            entries
                .next()
                .is_some_and(|s| u64::from_str_radix(s.trim(), 16) == Ok(0))
                && entries.next().is_none()
        })
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn desktop_refuses_partial_or_privileged_capability_sets() {
        let ordinary = "CapPrm:\t0000\nCapEff:\t0000\nCapBnd:\tffff\nCapAmb:\t0000\n";
        assert!(unprivileged_caps(ordinary));
        for field in ["CapPrm:", "CapEff:", "CapAmb:"] {
            let valid = format!("{field}\t0000\n");
            for replacement in ["", "invalid", "1000", "0000\nCapEff:\t0000"] {
                assert!(!unprivileged_caps(
                    &ordinary.replace(&valid, &format!("{field}\t{replacement}\n"))
                ));
            }
        }
    }

    fn home() -> Result<PathBuf> {
        // Ignore HOME and XDG overrides for the authorization store.
        let mut buf = [0i8; 16384];
        let mut entry = std::mem::MaybeUninit::uninit();
        let mut result = std::ptr::null_mut();
        // SAFETY: passwd and its backing buffer live through the owned copy.
        unsafe {
            ensure!(
                libc::getpwuid_r(
                    libc::getuid(),
                    entry.as_mut_ptr(),
                    buf.as_mut_ptr().cast(),
                    buf.len(),
                    &mut result
                ) == 0
                    && !result.is_null()
                    && !(*result).pw_dir.is_null(),
                STORAGE
            );
            let bytes = std::ffi::CStr::from_ptr((*result).pw_dir).to_bytes();
            let path = PathBuf::from(std::ffi::OsStr::from_bytes(bytes));
            ensure!(path.is_absolute() && path.parent().is_some(), STORAGE);
            Ok(path)
        }
    }

    pub fn config() -> Result<PathBuf> {
        Ok(home()?.join(if cfg!(target_os = "macos") {
            "Library/Application Support"
        } else {
            ".config"
        }))
    }

    pub fn create(path: &Path) -> Result<()> {
        let parent = path.parent().context(STORAGE)?;
        if !parent.try_exists().context(STORAGE)? {
            trusted(parent.parent().context(STORAGE)?, true, false).context(STORAGE)?;
            fs::DirBuilder::new()
                .mode(0o700)
                .create(parent)
                .context(STORAGE)?;
        }
        trusted(parent, true, false).context(STORAGE)?;
        fs::DirBuilder::new()
            .mode(0o700)
            .create(path)
            .context(STORAGE)
    }

    pub fn trusted(path: &Path, dir: bool, private: bool) -> Result<()> {
        // SAFETY: geteuid takes no arguments.
        let uid = unsafe { libc::geteuid() };
        for parent in path.ancestors().skip(1) {
            let m = parent.symlink_metadata().context(UNSAFE)?;
            ensure!(
                m.is_dir()
                    && (m.uid() == uid || m.uid() == 0)
                    && (m.mode() & 0o022 == 0 || (m.uid() == 0 && m.mode() & 0o1000 != 0)),
                UNSAFE
            );
        }
        let m = path.symlink_metadata().context(UNSAFE)?;
        ensure!(
            m.uid() == uid
                && m.mode() & (if private { 0o6077 } else { 0o6022 }) == 0
                && if dir {
                    m.is_dir()
                } else {
                    m.is_file() && m.nlink() == 1
                },
            UNSAFE
        );
        Ok(())
    }

    pub fn validate(path: &Path) -> Result<()> {
        ensure!(
            path.extension().is_some_and(|e| e == "sh"),
            "Unsupported startup script"
        );
        #[cfg(target_os = "macos")]
        {
            let name = std::ffi::CString::new(path.as_os_str().as_bytes()).context(UNSAFE)?;
            // SAFETY: both names are NUL terminated. A null buffer queries size.
            let size = unsafe {
                libc::getxattr(
                    name.as_ptr(),
                    c"com.apple.quarantine".as_ptr(),
                    std::ptr::null_mut(),
                    0,
                    0,
                    libc::XATTR_NOFOLLOW,
                )
            };
            ensure!(
                size == -1 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ENOATTR),
                UNSAFE
            );
        }
        Ok(())
    }

    pub fn command(path: &Path) -> Result<Command> {
        let mut cmd = Command::new("/bin/bash");
        cmd.env_clear()
            .args([
                "--noprofile",
                "--norc",
                "-c",
                r#"source "/dev/fd/$JETCLASH_SCRIPT_FD""#,
            ])
            .arg(path) // bash -c's $0, never part of the command text
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", home()?)
            .process_group(0);
        Ok(cmd)
    }

    pub fn execute(
        mut cmd: Command,
        bytes: &[u8],
        dir: &Path,
        cancelled: &AtomicBool,
    ) -> Result<()> {
        // No pipe or writer thread. The snapshot has no pathname, and only
        // this child inherits a descriptor outside the standard streams.
        let mut snapshot = tempfile::tempfile_in(dir)?;
        snapshot.write_all(bytes)?;
        snapshot.rewind()?;
        // SAFETY: duplicate a live file; adopt the new descriptor exactly once.
        let inherited = unsafe {
            let fd = libc::fcntl(snapshot.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 10);
            ensure!(fd >= 10, FAILED);
            OwnedFd::from_raw_fd(fd)
        };
        let fd = inherited.as_raw_fd();
        cmd.env("JETCLASH_SCRIPT_FD", fd.to_string());
        // SAFETY: inherited remains open through spawn; fcntl is async-signal-safe.
        unsafe {
            cmd.pre_exec(move || {
                if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        ensure!(!cancelled.load(Ordering::Acquire), FAILED);
        let start = Instant::now();
        // Auto-reaping would invalidate WNOWAIT's PID reservation between
        // observation and signalling. Refuse it without changing signal policy.
        // SAFETY: null act queries the disposition into a writable buffer.
        unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            ensure!(
                libc::sigaction(libc::SIGCHLD, std::ptr::null(), &mut action) == 0
                    && action.sa_sigaction != libc::SIG_IGN
                    && action.sa_flags & libc::SA_NOCLDWAIT == 0,
                FAILED
            );
        }
        let mut child = cmd.spawn()?;
        let pid = child.id() as libc::pid_t;
        supervise(
            cancelled,
            start,
            || observe(pid),
            || {
                // SAFETY: process_group(0) made the reserved child group leader.
                if unsafe { libc::kill(-pid, libc::SIGKILL) } != 0 && !observe(pid)? {
                    let _ = child.kill();
                }
                ensure!(child.wait()?.success(), FAILED);
                Ok(())
            },
        )
    }

    fn observe(pid: libc::pid_t) -> std::io::Result<bool> {
        loop {
            // SAFETY: valid child PID and writable siginfo buffer.
            unsafe {
                let mut info: libc::siginfo_t = std::mem::zeroed();
                if libc::waitid(
                    libc::P_PID,
                    pid as _,
                    &mut info,
                    libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
                ) < 0
                {
                    let error = std::io::Error::last_os_error();
                    if error.kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(error);
                }
                return Ok(info.si_pid() == pid);
            }
        }
    }

    fn supervise(
        cancelled: &AtomicBool,
        start: Instant,
        mut poll: impl FnMut() -> std::io::Result<bool>,
        teardown: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let result = monitor(cancelled, start, || Ok(poll()?));
        // ECHILD is terminal: even another successful probe might refer to a
        // reused PID. Cancellation and timeout can bypass polling altogether.
        if let Err(error) = &result {
            if error
                .downcast_ref::<std::io::Error>()
                .and_then(|e| e.raw_os_error())
                == Some(libc::ECHILD)
            {
                return result;
            }
            poll()?;
        }
        teardown()?;
        result
    }

    #[test]
    fn lost_child_never_signalled() {
        for (cancel, start) in [
            (false, Instant::now()),
            (true, Instant::now()),
            (false, Instant::now() - LIMIT),
        ] {
            let mut probes = 0;
            assert!(
                supervise(
                    &AtomicBool::new(cancel),
                    start,
                    || {
                        probes += 1;
                        Err(std::io::Error::from_raw_os_error(libc::ECHILD))
                    },
                    || panic!("lost PID")
                )
                .is_err()
            );
            assert_eq!(probes, 1);
        }
    }
}

#[cfg(windows)]
mod platform {
    use super::*;
    use std::{
        os::windows::{
            ffi::{OsStrExt, OsStringExt},
            fs::{MetadataExt, OpenOptionsExt},
            io::{AsRawHandle, FromRawHandle, OwnedHandle},
            process::{ChildExt, CommandExt},
        },
        path::Prefix,
        ptr::{addr_of_mut, null_mut},
    };
    use windows_sys::Win32::{
        Security::*,
        System::{
            JobObjects::*,
            Threading::{
                CREATE_NO_WINDOW, CREATE_SUSPENDED, GetCurrentProcess, OpenProcessToken,
                ResumeThread,
            },
        },
    };

    fn token() -> Result<OwnedHandle> {
        let mut handle = null_mut();
        // SAFETY: a successful call returns a new owned handle.
        unsafe {
            ensure!(
                OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut handle) != 0,
                PRIVILEGES
            );
            Ok(OwnedHandle::from_raw_handle(handle))
        }
    }

    pub fn ordinary_user() -> Result<()> {
        let mut elevated = 0u32;
        let mut len = 0;
        // SAFETY: TOKEN_ELEVATION contains a single DWORD.
        unsafe {
            ensure!(
                GetTokenInformation(
                    token()?.as_raw_handle(),
                    TokenElevation,
                    (&mut elevated as *mut u32).cast(),
                    4,
                    &mut len
                ) != 0
                    && elevated == 0,
                PRIVILEGES
            );
        }
        Ok(())
    }

    pub fn config() -> Result<PathBuf> {
        Ok(directories::BaseDirs::new()
            .context(STORAGE)?
            .config_local_dir()
            .to_owned())
    }

    pub fn create(path: &Path) -> Result<()> {
        trusted(path.parent().context(STORAGE)?, true, false).context(STORAGE)?;
        fs::create_dir(path).context(STORAGE)
    }

    fn acl(path: &Path, ancestor: bool) -> Result<()> {
        let name = path
            .as_os_str()
            .encode_wide()
            .chain([0])
            .collect::<Vec<_>>();
        let mut user = [0usize; 64];
        let mut descriptor = [0usize; 2048];
        let sd = descriptor.as_mut_ptr().cast();
        let (mut owner, mut acl, mut present, mut defaulted, mut len) =
            (null_mut(), null_mut(), 0, 0, 0);
        // SAFETY: aligned buffers hold the token and self-relative descriptor;
        // pointers returned by Windows are consumed while both buffers live.
        unsafe {
            ensure!(
                GetTokenInformation(
                    token()?.as_raw_handle(),
                    TokenUser,
                    user.as_mut_ptr().cast(),
                    size_of_val(&user) as u32,
                    &mut len
                ) != 0,
                UNSAFE
            );
            let sid = (*user.as_ptr().cast::<TOKEN_USER>()).User.Sid;
            ensure!(
                GetFileSecurityW(
                    name.as_ptr(),
                    OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                    sd,
                    size_of_val(&descriptor) as u32,
                    &mut len
                ) != 0
                    && GetSecurityDescriptorOwner(sd, &mut owner, &mut defaulted) != 0
                    && !owner.is_null()
                    && (EqualSid(sid, owner) != 0
                        || (ancestor
                            && (IsWellKnownSid(owner, WinLocalSystemSid) != 0
                                || IsWellKnownSid(owner, WinBuiltinAdministratorsSid) != 0)))
                    && GetSecurityDescriptorDacl(sd, &mut present, &mut acl, &mut defaulted) != 0
                    && present != 0
                    && !acl.is_null(),
                UNSAFE
            );
            for i in 0..(*acl).AceCount {
                let mut ptr = null_mut();
                ensure!(GetAce(acl, i.into(), &mut ptr) != 0, UNSAFE);
                let header = &*ptr.cast::<ACE_HEADER>();
                if header.AceType == 1 || u32::from(header.AceFlags) & INHERIT_ONLY_ACE != 0 {
                    continue;
                }
                // Accept ordinary allow entries only. Reject write, delete,
                // change-owner and change-ACL grants to other principals.
                ensure!(header.AceType == 0, UNSAFE);
                let ace = ptr.cast::<ACCESS_ALLOWED_ACE>();
                if (*ace).Mask & 0x500d_0156 != 0 {
                    let trustee = addr_of_mut!((*ace).SidStart).cast();
                    ensure!(
                        EqualSid(sid, trustee) != 0
                            || IsWellKnownSid(trustee, WinLocalSystemSid) != 0
                            || IsWellKnownSid(trustee, WinBuiltinAdministratorsSid) != 0,
                        UNSAFE
                    );
                }
            }
        }
        Ok(())
    }

    pub fn pin_parents(path: &Path) -> Result<Vec<File>> {
        // Attribute-only opens do not participate in share checks.
        const FILE_LIST_DIRECTORY: u32 = 1;
        const FILE_READ_ATTRIBUTES: u32 = 0x80;
        // Open top down, excluding the drive root. No FILE_SHARE_DELETE:
        // the interpreter must resolve the same directory entries we checked.
        let parents = path.ancestors().skip(1).collect::<Vec<_>>();
        let mut guards = Vec::new();
        for parent in parents.into_iter().rev().filter(|p| p.parent().is_some()) {
            let guard = File::options()
                .access_mode(FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES)
                .share_mode(3)
                .custom_flags(0x02000000 | 0x00200000) // BACKUP_SEMANTICS | OPEN_REPARSE_POINT
                .open(parent)
                .context(UNSAFE)?;
            let metadata = guard.metadata().context(UNSAFE)?;
            ensure!(
                metadata.is_dir() && metadata.file_attributes() & 0x400 == 0,
                UNSAFE
            );
            guards.push(guard);
        }
        Ok(guards)
    }

    #[test]
    fn pinned_parent_denies_rename_until_released() {
        let temp = tempfile::tempdir().unwrap();
        let parent = temp.path().join("parent");
        let moved = temp.path().join("moved");
        fs::create_dir(&parent).unwrap();
        let guards = pin_parents(&parent.join("fixture.ps1")).unwrap();
        assert!(fs::rename(&parent, &moved).is_err());
        drop(guards);
        fs::rename(parent, moved).unwrap();
    }

    pub fn trusted(path: &Path, dir: bool, _: bool) -> Result<()> {
        let base = directories::BaseDirs::new().context(UNSAFE)?;
        let home = base.home_dir().canonicalize().context(UNSAFE)?;
        let canonical = path.canonicalize().context(UNSAFE)?;
        ensure!(canonical.starts_with(&home), UNSAFE);
        for ancestor in path.ancestors() {
            let m = ancestor.symlink_metadata().context(UNSAFE)?;
            ensure!(m.file_attributes() & 0x400 == 0, UNSAFE);
        }
        for item in canonical.ancestors().take_while(|p| p.starts_with(&home)) {
            acl(item, item != canonical || (dir && item == home))?;
        }
        let m = path.metadata().context(UNSAFE)?;
        ensure!(if dir { m.is_dir() } else { m.is_file() }, UNSAFE);
        Ok(())
    }

    pub fn validate(path: &Path) -> Result<()> {
        ensure!(
            matches!(path.components().next(), Some(Component::Prefix(p))
            if matches!(p.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_))),
            UNSAFE
        );
        ensure!(
            matches!(
                path.extension().and_then(|e| e.to_str()),
                Some("ps1" | "bat")
            ),
            "Unsupported startup script"
        );
        // Avoid best-fit code page conversions to cmd.exe metacharacters.
        if path.extension().is_some_and(|e| e == "bat") {
            ensure!(path.as_os_str().is_ascii(), UNSAFE);
        }
        for part in path.components() {
            if let Component::Normal(name) = part {
                let name = name.to_str().context(UNSAFE)?;
                ensure!(
                    !name.ends_with([' ', '.'])
                        && !name.contains([':', '"', '%', '!', '^', '&', '|', '<', '>', '(', ')']),
                    UNSAFE
                );
            }
        }
        let mut zone = path.as_os_str().to_owned();
        zone.push(":Zone.Identifier");
        ensure!(!Path::new(&zone).try_exists().context(UNSAFE)?, UNSAFE);
        Ok(())
    }

    pub fn command(path: &Path) -> Result<Command> {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn GetSystemDirectoryW(buffer: *mut u16, size: u32) -> u32;
        }
        let mut buf = [0u16; 512];
        // SAFETY: buffer size is in UTF-16 code units.
        let len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
        ensure!(len > 0 && len < buf.len(), FAILED);
        let system = PathBuf::from(std::ffi::OsString::from_wide(&buf[..len]));
        let path = path.to_str().context(UNSAFE)?;
        let path = path.strip_prefix(r"\\?\").unwrap_or(path);
        let mut cmd = if path.ends_with(".ps1") {
            let mut cmd = Command::new(system.join(r"WindowsPowerShell\v1.0\powershell.exe"));
            cmd.args(["-NoLogo", "-NoProfile", "-NonInteractive", "-File", path]);
            cmd
        } else {
            let mut cmd = Command::new(system.join("cmd.exe"));
            cmd.args(["/d", "/v:off", "/s", "/c"])
                .raw_arg(format!("\"\"{path}\"\""));
            cmd
        };
        cmd.creation_flags(CREATE_NO_WINDOW | CREATE_SUSPENDED)
            .env_clear()
            .env("SystemRoot", system.parent().context(FAILED)?)
            .env("PATH", &system);
        Ok(cmd)
    }

    pub fn execute(mut cmd: Command, _: &[u8], _: &Path, cancelled: &AtomicBool) -> Result<()> {
        // SAFETY: create a private, non-inheritable job with a typed limits buffer.
        let job = unsafe {
            let raw = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            ensure!(!raw.is_null(), FAILED);
            let job = OwnedHandle::from_raw_handle(raw);
            let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
            limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            ensure!(
                SetInformationJobObject(
                    raw,
                    JobObjectExtendedLimitInformation,
                    (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                    size_of_val(&limits) as u32
                ) != 0,
                FAILED
            );
            job
        };
        ensure!(!cancelled.load(Ordering::Acquire), FAILED);
        let start = Instant::now();
        let mut child = cmd.spawn()?;
        // SAFETY: both handles and the suspended child's main thread are live.
        // Never resume an interpreter outside the job, even on setup failure.
        let running = unsafe {
            AssignProcessToJobObject(job.as_raw_handle(), child.as_raw_handle()) != 0
                && !cancelled.load(Ordering::Acquire)
                && ResumeThread(child.main_thread_handle().as_raw_handle()) == 1
        };
        let result = monitor(cancelled, start, || {
            ensure!(running, FAILED);
            Ok(child.try_wait()?.is_some())
        });
        drop(job); // Also terminate descendants of a normally exited interpreter.
        if result.is_err() {
            let _ = child.kill();
        }
        let status = child.wait()?;
        result?;
        ensure!(status.success(), FAILED);
        Ok(())
    }
}
