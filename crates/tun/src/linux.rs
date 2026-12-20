//! Linux client and the entry point used exclusively by jetclash-tund.
use crate::{Action, Options, Status, utility::run};
use anyhow::{Result, ensure};
use std::{
    fs, io,
    os::fd::OwnedFd,
    os::unix::fs::MetadataExt,
    path::Path,
    process::Command,
    time::{Duration, Instant},
};

mod ipc;
mod network;
mod protocol;
mod server;
mod stub;
use ipc::Channel;
use protocol::*;

const APP: &str = "/usr/lib/jetclash/jetclash";
const DAEMON: &str = "/usr/lib/jetclash/jetclash-tund";
const ADMIN: &str = "/usr/lib/jetclash/jetclash-tun-authorize";
const PKEXEC: &str = "/usr/bin/pkexec";
const RUN: &str = "/run/jetclash-tund";
const SOCKET: &str = "/run/jetclash-tund/control";
const GRANT: &str = "/etc/jetclash-tund/authorized";

fn trusted(path: &str) -> Result<fs::Metadata> {
    let path = Path::new(path);
    for dir in path.ancestors().skip(1) {
        let m = dir.symlink_metadata()?;
        ensure!(
            m.is_dir() && m.uid() == 0 && m.mode() & 0o022 == 0,
            "unsafe directory"
        );
    }
    let m = path.symlink_metadata()?;
    ensure!(
        m.uid() == 0 && !m.is_symlink() && m.mode() & 0o022 == 0,
        "unsafe owner/mode"
    );
    Ok(m)
}

fn binary(path: &str) -> Result<fs::Metadata> {
    let m = trusted(path)?;
    ensure!(
        m.is_file() && m.mode() & 0o111 != 0 && (path == PKEXEC || m.mode() & 0o6000 == 0),
        "unsafe binary"
    );
    Ok(m)
}

fn identity(pid: i32, path: &str) -> Result<()> {
    let expected = binary(path)?;
    let exe = format!("/proc/{pid}/exe");
    let actual = fs::metadata(&exe)?;
    ensure!(
        fs::read_link(exe)? == Path::new(path)
            && actual.dev() == expected.dev()
            && actual.ino() == expected.ino(),
        "unexpected executable"
    );
    Ok(())
}

fn package() -> Result<(), Status> {
    if unsafe { libc::getuid() } == 0 || unsafe { libc::getuid() != libc::geteuid() } {
        return Err(Status::Untrusted);
    }
    if fs::read_link("/proc/self/exe").ok().as_deref() != Some(Path::new(APP)) {
        return Err(Status::Relocate);
    }
    for path in [APP, DAEMON, ADMIN] {
        if !Path::new(path).try_exists().unwrap_or(true) {
            return Err(Status::Relocate);
        }
        binary(path).map_err(|_| Status::Untrusted)?;
    }
    identity(std::process::id() as i32, APP).map_err(|_| Status::Untrusted)
}

fn grant() -> Result<Option<u32>> {
    if !Path::new(GRANT).try_exists()? {
        return Ok(None);
    }
    let m = trusted(GRANT)?;
    ensure!(
        m.is_file() && m.nlink() == 1 && m.len() <= 40,
        "invalid authorization"
    );
    Ok(Some(parse_grant(&fs::read_to_string(GRANT)?)?))
}

pub(crate) fn status() -> Status {
    if let Err(s) = package() {
        return s;
    }
    match grant() {
        Ok(None) => return Status::NotInstalled,
        Ok(Some(uid)) if uid != unsafe { libc::getuid() } => return Status::Untrusted,
        Err(_) => return Status::Untrusted,
        _ => {}
    }
    match Channel::connect().and_then(|c| c.call(STATUS)) {
        Ok(READY) => Status::Ready,
        Ok(BUSY) => Status::Busy,
        Ok(DENIED) => Status::Incompatible,
        _ => Status::NeedsRepair,
    }
}

pub(crate) fn manage(action: Action) -> Status {
    let op = match action {
        Action::OpenSettings => return Status::Unsupported,
        Action::Install => "install",
        Action::Repair => "repair",
        Action::Uninstall => "uninstall",
    };
    if let Err(s) = package() {
        return s;
    }
    // pkexec needs its distribution-provided setuid-root installation.
    if !binary(PKEXEC).is_ok_and(|m| m.mode() & 0o6000 == 0o4000) {
        return Status::Unsupported;
    }
    let mut cmd = Command::new(PKEXEC);
    cmd.args(["--disable-internal-agent", ADMIN, op]);
    match run(&mut cmd, Duration::from_secs(120)) {
        Ok((0, _)) => {
            // Allow TimeoutStopSec=35s plus one grant poll and runtime-dir removal.
            let deadline = Instant::now()
                + Duration::from_secs(if action == Action::Uninstall { 40 } else { 5 });
            loop {
                let state = status();
                let pending = if action == Action::Uninstall {
                    state == Status::NotInstalled && Path::new(SOCKET).try_exists().unwrap_or(true)
                } else {
                    state == Status::NeedsRepair
                };
                if !pending {
                    return state;
                }
                if Instant::now() >= deadline {
                    return Status::NeedsRepair;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        }
        Ok((126, _)) => Status::Cancelled,
        Ok((127, _)) => Status::ApprovalRequired,
        _ => Status::Failed,
    }
}

pub(crate) enum Session {
    Open(Channel),
    Lost,
    Stopped,
}

impl Session {
    pub(crate) fn prepare(options: Options) -> Result<(Self, OwnedFd, String, String)> {
        ensure!(package().is_ok(), "trusted system installation required");
        let c = Channel::connect()?;
        c.send(&prepare_frame(options.ipv6, options.mtu)?, None)?;
        let (reply, fd, _) = c.recv(true)?;
        ensure!(reply[0] == READY, "TUN preparation refused ({})", reply[0]);
        let tun = name(&reply[1..17])?;
        let uplink = name(&reply[17..33])?;
        let fd = fd.ok_or_else(|| anyhow::anyhow!("missing tun descriptor"))?;
        ensure!(
            network::device_name(&fd)? == tun && tun != uplink,
            "unexpected device"
        );
        Ok((Self::Open(c), fd, tun, uplink))
    }
    fn request(&mut self, op: u8) -> Result<()> {
        let Self::Open(c) = self else {
            anyhow::bail!("session ended");
        };
        if !matches!(c.call(op), Ok(READY)) {
            // EOF requests revocation, but only a valid stop reply proves it.
            *self = Self::Lost;
            anyhow::bail!("TUN session operation failed ({op})");
        }
        Ok(())
    }
    pub(crate) fn commit(&mut self) -> Result<()> {
        self.request(COMMIT)
    }
    pub(crate) fn check(&mut self) -> Result<()> {
        self.request(CHECK)
    }
    pub(crate) fn stop(&mut self) -> Result<()> {
        if !matches!(self, Self::Stopped) {
            self.request(STOP)?;
            *self = Self::Stopped;
        }
        Ok(())
    }
}

pub fn daemon() -> Result<()> {
    server::serve()
}
