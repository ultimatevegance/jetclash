use super::*;
use std::{
    os::fd::AsRawFd,
    sync::atomic::{AtomicBool, Ordering},
};

static EXIT: AtomicBool = AtomicBool::new(false);
extern "C" fn terminate(_: i32) {
    EXIT.store(true, Ordering::Relaxed);
}

const HEARTBEAT: Duration = Duration::from_secs(8);
const CHECK_INTERVAL: Duration = Duration::from_secs(5);
const IDLE: Duration = Duration::from_secs(1);
const MAX_PENDING: usize = 8;

fn watch(fd: i32) -> libc::pollfd {
    libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    }
}

fn wait(fds: &mut [libc::pollfd], timeout: Duration) -> io::Result<()> {
    let ms = timeout.as_nanos().div_ceil(1_000_000).min(i32::MAX as u128);
    let n = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as _, ms as i32) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

struct Peer {
    c: Channel,
    cred: libc::ucred,
    pidfd: OwnedFd,
}

// Reject user-loaded shared objects (including LD_PRELOAD), writable code,
// anonymous/JIT code and deleted mappings. This is defense in depth: the
// authorized account must also protect the client from same-uid injection.
fn verified_code(pid: i32) -> Result<()> {
    use std::io::Read;
    const MAX: u64 = 2 * 1024 * 1024;
    let mut maps = String::new();
    fs::File::open(format!("/proc/{pid}/maps"))?
        .take(MAX)
        .read_to_string(&mut maps)?;
    ensure!(
        !maps.is_empty() && maps.len() < MAX as usize,
        "invalid maps"
    );
    let mut app = false;
    for line in maps.lines() {
        let mut fields = line.split_ascii_whitespace();
        let perms = fields.nth(1).unwrap_or("");
        if !perms.contains('x') {
            continue;
        }
        ensure!(!perms.contains('w'), "writable executable memory");
        let dev = fields.nth(1).unwrap_or("");
        let inode = fields.next().unwrap_or("");
        let path = fields.next().unwrap_or("");
        if matches!(path, "[vdso]" | "[vsyscall]") {
            continue;
        }
        ensure!(
            path.starts_with("/usr/")
                && fields.next().is_none()
                && !path.split('/').any(|c| matches!(c, "." | "..")),
            "unsupported executable mapping"
        );
        let meta = trusted(path)?;
        let (major, minor) = dev
            .split_once(':')
            .ok_or_else(|| anyhow::anyhow!("invalid mapping"))?;
        ensure!(
            meta.is_file()
                && meta.ino() == inode.parse::<u64>()?
                && libc::major(meta.dev()) == u32::from_str_radix(major, 16)?
                && libc::minor(meta.dev()) == u32::from_str_radix(minor, 16)?,
            "untrusted executable mapping"
        );
        app |= path == APP;
    }
    ensure!(app, "client mapping missing");
    Ok(())
}

impl Peer {
    fn authenticate(c: Channel) -> Result<Self> {
        let cred = c.peer()?;
        ensure!(Some(cred.uid) == grant()?, "not authorized");
        let pidfd = match c.peer_pidfd() {
            Ok(fd) => fd,
            Err(e) => {
                if e.downcast_ref::<io::Error>()
                    .and_then(io::Error::raw_os_error)
                    == Some(libc::ENOPROTOOPT)
                {
                    let _ = c.send(&frame(DENIED), None);
                }
                return Err(e);
            }
        };
        let peer = Self { c, cred, pidfd };
        if let Err(e) = peer.verify() {
            let _ = peer.reject(DENIED);
            return Err(e);
        }
        Ok(peer)
    }

    fn verify(&self) -> Result<()> {
        ensure!(grant()? == Some(self.cred.uid), "authorization revoked");
        identity(self.cred.pid, APP)?;
        let proc = format!("/proc/{}", self.cred.pid);
        let status = fs::read_to_string(format!("{proc}/status"))?;
        let ids = status
            .lines()
            .find_map(|l| l.strip_prefix("Uid:"))
            .unwrap_or("");
        ensure!(
            ids.split_whitespace()
                .map(str::parse::<u32>)
                .collect::<Result<Vec<_>, _>>()?
                == [self.cred.uid; 4]
                && status.lines().any(|l| l == "TracerPid:\t0"),
            "unexpected caller"
        );
        // ProtectSystem creates a different mount namespace for this daemon.
        for ns in ["user", "mnt", "net", "pid"] {
            ensure!(
                fs::read_link(format!("{proc}/ns/{ns}"))?
                    == fs::read_link(format!("/proc/1/ns/{ns}"))?,
                "namespace mismatch"
            );
        }
        let mut pid = [watch(self.pidfd.as_raw_fd())];
        wait(&mut pid, Duration::ZERO)?;
        ensure!(pid[0].revents == 0, "client exited");
        Ok(())
    }

    fn read(&self) -> Result<Frame> {
        let (msg, _, cred) = self.c.recv(false)?;
        ensure!(
            cred.is_some_and(|s| s.pid == self.cred.pid
                && s.uid == self.cred.uid
                && s.gid == self.cred.gid),
            "forwarded request"
        );
        if let Err(e) = self.verify().and_then(|()| verified_code(self.cred.pid)) {
            let _ = self.reject(DENIED);
            return Err(e);
        }
        Ok(msg)
    }

    fn reject(&self, code: u8) -> Result<()> {
        self.c.send(&frame(code), None)
    }

    fn confirm(&self, op: u8) -> Result<()> {
        self.c.send(&receipt(op), None)
    }
}

struct Active {
    peer: Peer,
    lease: network::Lease,
    deadline: Instant,
    next_check: Instant,
    committed: bool,
}

impl Active {
    fn start(peer: Peer, msg: Frame) -> Result<Self> {
        let (ipv6, mtu) = parse_prepare(msg)?;
        let lease = match network::bounded(15, || network::Lease::prepare(ipv6, mtu)) {
            Ok(l) => l,
            Err(e) => {
                let _ = peer.reject(FAILED);
                return Err(e);
            }
        };
        peer.verify()?;
        verified_code(peer.cred.pid)?;
        let mut response = frame(READY);
        response[1..1 + lease.tun.len()].copy_from_slice(lease.tun.as_bytes());
        response[17..17 + lease.uplink().len()].copy_from_slice(lease.uplink().as_bytes());
        peer.c.send(&response, Some(&lease.fd))?;
        let now = Instant::now();
        Ok(Self {
            peer,
            lease,
            deadline: now + Duration::from_secs(45),
            next_check: now + CHECK_INTERVAL,
            committed: false,
        })
    }

    fn tick(&mut self, ready: bool, exited: bool) -> Result<bool> {
        ensure!(!exited, "client exited");
        ensure!(Instant::now() < self.deadline, "lease expired");
        if ready && !self.handle()? {
            return Ok(false);
        }
        let start = Instant::now();
        if start >= self.next_check {
            self.peer.verify()?;
            network::bounded(5, || self.lease.check())?;
            let end = Instant::now();
            // A synchronous network audit cannot process queued renewals.
            // Pause only the committed heartbeat, never the prepare window.
            if self.committed {
                self.deadline += end - start;
            }
            self.next_check = end + CHECK_INTERVAL;
        }
        Ok(true)
    }

    fn handle(&mut self) -> Result<bool> {
        let msg = self.peer.read()?;
        if msg == frame(STOP) {
            network::bounded(10, || self.lease.stop())?;
            self.peer.confirm(STOP)?;
            return Ok(false);
        } else if msg == frame(COMMIT) && !self.committed {
            network::bounded(15, || self.lease.commit())?;
            self.committed = true;
            self.peer.verify()?;
            self.next_check = Instant::now() + CHECK_INTERVAL;
        } else {
            ensure!(self.committed && msg == frame(CHECK), "unexpected request");
        }
        self.deadline = Instant::now() + HEARTBEAT;
        self.peer.confirm(msg[0])?;
        Ok(true)
    }
}

fn request(c: Channel, active: &mut Option<Active>) -> Result<()> {
    let peer = Peer::authenticate(c)?;
    let msg = peer.read()?;
    if active.is_some() {
        return peer.reject(BUSY);
    }
    if msg == frame(STATUS) {
        return if stub::check().is_ok() {
            peer.confirm(STATUS)
        } else {
            peer.reject(DENIED)
        };
    }
    *active = Some(Active::start(peer, msg)?);
    Ok(())
}

#[cfg(test)]
#[test]
fn poll_wakes_for_active_or_listener_while_other_peer_is_idle() -> Result<()> {
    use std::{io::Write, os::unix::net::UnixStream};
    let (listener, mut incoming) = UnixStream::pair()?;
    let (active, mut client) = UnixStream::pair()?;
    let (idle, _other) = UnixStream::pair()?;
    let mut fds = [
        watch(listener.as_raw_fd()),
        watch(active.as_raw_fd()),
        watch(-1),
        watch(idle.as_raw_fd()),
    ];
    wait(&mut fds, Duration::ZERO)?;
    assert!(fds.iter().all(|fd| fd.revents == 0));
    client.write_all(&[CHECK])?;
    wait(&mut fds, Duration::ZERO)?;
    assert_ne!(fds[1].revents & libc::POLLIN, 0);
    assert_eq!(fds[0].revents | fds[2].revents | fds[3].revents, 0);
    incoming.write_all(&[STATUS])?;
    wait(&mut fds, Duration::ZERO)?;
    assert_ne!(fds[0].revents & libc::POLLIN, 0);
    assert_ne!(fds[1].revents & libc::POLLIN, 0);
    Ok(())
}

pub(super) fn serve() -> Result<()> {
    ensure!(
        unsafe { libc::geteuid() == 0 && libc::getppid() == 1 } && std::env::args_os().count() == 1,
        "system service only"
    );
    identity(std::process::id() as i32, DAEMON)?;
    for sig in [libc::SIGTERM, libc::SIGINT] {
        ensure!(
            unsafe { libc::signal(sig, terminate as *const () as libc::sighandler_t) }
                != libc::SIG_ERR,
            "signal handler"
        );
    }
    let listener = Channel::listen()?;
    let mut active: Option<Active> = None;
    // Do not authenticate or block on an idle connection. Bound both the
    // number of retained channels and the lifetime of their first packet.
    let mut pending: Vec<(Channel, Instant)> = Vec::with_capacity(MAX_PENDING);
    let mut next_grant = Instant::now();
    while !EXIT.load(Ordering::Relaxed) {
        if Instant::now() >= next_grant {
            let uid = grant()?;
            if uid.is_none()
                || active
                    .as_ref()
                    .is_some_and(|a| Some(a.peer.cred.uid) != uid)
            {
                break;
            }
            next_grant = Instant::now() + IDLE;
        }
        let mut fds = [watch(-1); 3 + MAX_PENDING];
        let mut wake = next_grant;
        if pending.len() < MAX_PENDING {
            fds[0] = watch(listener.raw());
        }
        if let Some(a) = &active {
            fds[1] = watch(a.peer.c.raw());
            fds[2] = watch(a.peer.pidfd.as_raw_fd());
            wake = wake.min(a.deadline).min(a.next_check);
        }
        for (slot, (c, expires)) in fds[3..].iter_mut().zip(&pending) {
            *slot = watch(c.raw());
            wake = wake.min(*expires);
        }
        match wait(
            &mut fds[..3 + pending.len()],
            wake.saturating_duration_since(Instant::now()),
        ) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            result => result?,
        }
        if EXIT.load(Ordering::Relaxed) {
            break;
        }
        let polled_at = Instant::now();
        // Always service the active lease before new requests.
        if let Some(a) = active.as_mut() {
            match a.tick(fds[1].revents != 0, fds[2].revents != 0) {
                Ok(true) => (),
                Ok(false) => active = None,
                Err(e) => {
                    eprintln!("jetclash-tund: lease ended: {e}");
                    let _ = network::bounded(10, || a.lease.stop());
                    let _ = a.peer.reject(FAILED);
                    active = None;
                }
            }
        }
        if let Some(i) = (0..pending.len()).find(|i| fds[3 + i].revents != 0) {
            let (c, _) = pending.remove(i);
            if fds[3 + i].revents & libc::POLLIN != 0 {
                let _ = request(c, &mut active);
            }
        }
        // Do not discard a request that arrived while an audit was running.
        pending.retain(|(c, expires)| {
            *expires > polled_at
                || fds[3..]
                    .iter()
                    .any(|p| p.fd == c.raw() && p.revents & libc::POLLIN != 0)
        });
        if fds[0].revents != 0 {
            match listener.accept() {
                Ok(c) => pending.push((c, Instant::now() + IDLE)),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => (),
                Err(e) => return Err(e.into()),
            }
        }
    }
    Ok(())
}
