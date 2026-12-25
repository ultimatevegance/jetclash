//! The desktop observes the actual engine before it can exec. A killed
//! supervisor is never taken as an engine exit receipt. Its unreaped child
//! identity reserves the private session/group until NOTE_EXIT arrives.
use super::*;
use std::{
    fs::File,
    io::{Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::{
            fs::{MetadataExt, OpenOptionsExt},
            net::UnixStream,
            process::CommandExt,
        },
    },
    ptr,
};

const LOST: &str = "Core exit unconfirmed";
const POLL: Duration = Duration::from_millis(10);
const STOP: Duration = Duration::from_millis(2500);
const FORCE: Duration = Duration::from_millis(1500);
const GO: u8 = b'G';

fn lock(dir: &Path) -> Result<File> {
    ensure!(!dir.as_os_str().is_empty(), LOST);
    let file = File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(dir.join("engine.lock"))?;
    let m = file.metadata()?;
    // SAFETY: no-argument identity query.
    ensure!(
        m.is_file()
            && m.nlink() == 1
            && m.uid() == unsafe { libc::geteuid() }
            && m.mode() & 0o077 == 0,
        LOST
    );
    file.try_lock().context(LOST)?;
    Ok(file)
}

pub(crate) fn ordinary_idle(dir: &Path) -> Result<()> {
    // A simultaneous loss of both observers must not allow a new desktop
    // to overwrite a still running core's configuration.
    drop(lock(dir)?);
    Ok(())
}

pub(super) fn isolate(cmd: &mut Command) -> Result<()> {
    // SAFETY: read the SIGCHLD disposition without modifying the GUI's
    // signal handlers. Only the dedicated supervisor resets its handlers.
    unsafe {
        let mut action = std::mem::zeroed::<libc::sigaction>();
        ensure!(
            libc::sigaction(libc::SIGCHLD, ptr::null(), &mut action) == 0
                && action.sa_sigaction != libc::SIG_IGN
                && action.sa_flags & libc::SA_NOCLDWAIT == 0,
            "Cannot establish supervisor ownership"
        );
        // A new session has no controlling terminal and no unrelated process
        // can join its group. No allocation or library locks after fork.
        cmd.pre_exec(|| {
            if libc::setsid() == -1 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    Ok(())
}

pub(super) fn gate(cmd: &mut Command, control: &UnixStream) -> Result<()> {
    let fd = control.as_raw_fd();
    let lease = lock(cmd.get_current_dir().context(LOST)?)?;
    // Mihomo reads only the explicitly supplied config. fd 0 carries a
    // non-secret lifetime lock, including across exec and orphaning.
    cmd.stdin(lease);
    // SAFETY: these syscalls are async-signal-safe. The supervisor cannot
    // consume the reply because spawn waits for this exec to finish. The
    // control fd is CLOEXEC; Mihomo never receives the desktop channel.
    unsafe {
        let owner = libc::getpid();
        cmd.pre_exec(move || {
            let id = libc::getpid().to_ne_bytes();
            let mut ack = 0u8;
            let mut poll = libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
            if libc::getppid() != owner
                || libc::write(fd, id.as_ptr().cast(), 4) != 4
                || libc::poll(&mut poll, 1, 5000) != 1
                || libc::read(fd, (&raw mut ack).cast(), 1) != 1
                || ack != GO
                || libc::getppid() != owner
            {
                return Err(io::Error::from_raw_os_error(libc::ECHILD));
            }
            Ok(())
        });
    }
    Ok(())
}

#[derive(Default)]
pub(super) struct Exit {
    watch: Option<Watch>,
    reaped: Option<ExitStatus>,
}

struct Watch {
    queue: OwnedFd,
    engine: u32,
    gone: bool,
}

impl Exit {
    pub(super) fn arm(&mut self, leader: u32, control: &mut UnixStream) -> Result<()> {
        let mut id = [0; 4];
        control
            .read_exact(&mut id)
            .context("Supervisor launch gate failed")?;
        let engine = i32::from_ne_bytes(id);
        let leader = i32::try_from(leader)?;
        ensure!(leader > 1 && engine > 1 && engine != leader, LOST);
        // SAFETY: read-only checks on the gated process and a fresh private
        // queue. No raw identifier from the handshake is ever signalled.
        unsafe {
            let belongs = || libc::getpgid(engine) == leader && libc::getsid(engine) == leader;
            ensure!(belongs(), LOST);
            let fd = libc::kqueue();
            ensure!(fd >= 0, LOST);
            let queue = OwnedFd::from_raw_fd(fd);
            ensure!(libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) == 0, LOST);
            let change = libc::kevent {
                ident: engine as usize,
                filter: libc::EVFILT_PROC,
                flags: libc::EV_ADD | libc::EV_ENABLE | libc::EV_ONESHOT,
                fflags: libc::NOTE_EXIT,
                data: 0,
                udata: ptr::null_mut(),
            };
            ensure!(
                libc::kevent(fd, &change, 1, ptr::null_mut(), 0, ptr::null()) == 0 && belongs(),
                LOST
            );
            self.watch = Some(Watch {
                queue,
                engine: engine as u32,
                gone: false,
            });
        }
        control.set_write_timeout(Some(START_TIMEOUT))?;
        control.write_all(&[GO])?;
        Ok(())
    }

    pub(super) fn matches(&self, pid: u32) -> bool {
        self.watch.as_ref().is_some_and(|w| w.engine == pid)
    }

    pub(super) fn wait(&mut self, child: &mut Child, stop: bool) -> io::Result<Option<ExitStatus>> {
        if self.reaped.is_some() {
            return Ok(self.reaped);
        }
        let owner = child.id();
        let end = Instant::now() + STOP;
        while !exited(owner)? {
            if !stop {
                return Ok(None);
            }
            if Instant::now() >= end {
                // Still our own unreaped direct child.
                child.kill()?;
                break;
            }
            thread::sleep(POLL);
        }
        if let Some(watch) = &mut self.watch {
            for signal in [libc::SIGTERM, libc::SIGKILL] {
                if watch.observe(Duration::ZERO)? {
                    break;
                }
                // Do not reap the session leader before the last group signal.
                // waitid rejects ECHILD, including an externally reaped job.
                let _ = exited(owner)?;
                // SAFETY: the sole Child waiter reserves this session leader's
                // identity. Only descendants can belong to its isolated group.
                let sent = unsafe { libc::killpg(owner as i32, signal) };
                if sent != 0 {
                    let err = io::Error::last_os_error();
                    if err.raw_os_error() != Some(libc::ESRCH) {
                        return Err(err);
                    }
                }
                if watch.observe(FORCE)? {
                    break;
                }
            }
            if !watch.gone {
                return Err(io::Error::other(LOST));
            }
        }
        let end = Instant::now() + FORCE;
        while !exited(owner)? {
            if Instant::now() >= end {
                return Err(io::Error::other(LOST));
            }
            thread::sleep(POLL);
        }
        self.reaped = Some(child.wait()?);
        Ok(self.reaped)
    }
}

fn exited(pid: u32) -> io::Result<bool> {
    loop {
        // SAFETY: output has the SDK layout. WNOWAIT retains our sole direct
        // child's identity even after a signal killed the supervisor.
        unsafe {
            let mut info = std::mem::zeroed::<libc::siginfo_t>();
            if libc::waitid(
                libc::P_PID,
                pid,
                &mut info,
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            ) == 0
            {
                return Ok(info.si_pid as u32 == pid);
            }
        }
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
}

impl Watch {
    fn observe(&mut self, timeout: Duration) -> io::Result<bool> {
        if self.gone {
            return Ok(true);
        }
        let end = Instant::now() + timeout;
        loop {
            let left = end.saturating_duration_since(Instant::now());
            let ts = libc::timespec {
                tv_sec: left.as_secs() as _,
                tv_nsec: left.subsec_nanos().into(),
            };
            // SAFETY: a single initialized result slot and bounded relative
            // timeout, with the exclusively owned queue held open throughout.
            let mut event = unsafe { std::mem::zeroed::<libc::kevent>() };
            let count =
                unsafe { libc::kevent(self.queue.as_raw_fd(), ptr::null(), 0, &mut event, 1, &ts) };
            if count < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted && Instant::now() < end {
                    continue;
                }
                return Err(err);
            }
            if count == 0 {
                return Ok(false);
            }
            if event.ident != self.engine as usize
                || event.filter != libc::EVFILT_PROC
                || event.flags & libc::EV_ERROR != 0
                || event.fflags & libc::NOTE_EXIT == 0
            {
                return Err(io::Error::other(LOST));
            }
            self.gone = true;
            return Ok(true);
        }
    }
}
