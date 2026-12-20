use super::{
    assets::{self, Workspace},
    host::{self, Owner},
    network::Audit,
};
use anyhow::{Context, Result, ensure};
use ipnet::IpNet;
use jetclash_tun::mac_install as install;
#[path = "darwin/maintenance.rs"]
mod maintenance;
pub(super) use maintenance::admit;
use serde_json::Value;
use std::{
    collections::BTreeSet,
    ffi::{CString, c_char, c_int},
    fs::{self, File},
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            fs::{DirBuilderExt, PermissionsExt},
            net::UnixStream,
        },
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

const INVALID: &str = "Invalid system service";
// /private/var/run is group-writable by daemon on stock macOS. Place both
// the lifecycle lock and crash journal under a root-only writable parent.
const ROOT: &str = "/private/var/db/jetclash";

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct Route {
    ip: [u8; 16],
    size: u8,
    prefix: u8,
}

unsafe extern "C" {
    fn jc_service_run(
        accept: extern "C" fn(c_int, u32, i32) -> c_int,
        occupied: extern "C" fn() -> c_int,
        shutdown: extern "C" fn(),
        boot: extern "C" fn() -> c_int,
        owner: u32,
        desktop: *const u8,
    ) -> c_int;
    fn jc_service_console(uid: u32) -> c_int;
    fn jc_interface(name: *const c_char, index: u32, mtu: c_int, ipv6: c_int, dns: c_int) -> c_int;
    fn jc_routes(index: u32, routes: *mut Route, capacity: usize) -> c_int;
    fn jetclash_owns_utun(pid: i32, unit: u32) -> c_int;
}

extern "C" fn accept(fd: i32, uid: u32, pid: i32) -> c_int {
    // SAFETY: the bridge unconditionally transfers this end of the pair.
    let stream = unsafe { UnixStream::from_raw_fd(fd) };
    host::accept(stream, Owner(uid, pid as u32)).into()
}
extern "C" fn occupied() -> c_int {
    host::occupied().into()
}
extern "C" fn boot() -> c_int {
    host::boot().into()
}
extern "C" fn shutdown() {
    host::shutdown();
    std::thread::spawn(|| std::process::exit(if host::drain() { 0 } else { 1 }));
}

pub(super) fn run() -> Result<()> {
    let grant = if install::local_build() {
        if std::env::args_os().len() != 1 {
            return maintenance::manage();
        }
        Some(maintenance::daemon()?)
    } else {
        ensure!(std::env::args_os().len() == 1, INVALID);
        None
    };
    let (owner, desktop) = grant
        .as_ref()
        .map_or((0, std::ptr::null()), |g| (g.uid, g.desktop.as_ptr()));
    // SAFETY: all callbacks have static lifetime. The bridge verifies the
    // launchd parent and root. For the local job we have checked the grant
    // and the bridge copies its 20-byte pin before installing any handler.
    ensure!(
        unsafe { jc_service_run(accept, occupied, shutdown, boot, owner, desktop) } == 0,
        INVALID
    );
    Ok(())
}

pub(super) fn owner_present(owner: Owner) -> bool {
    // SAFETY: the signed XPC peer supplied the two integral identifiers.
    // Signal zero checks liveness; no signal is delivered.
    maintenance::authorized(owner.0)
        && unsafe {
            owner.1 > 1 && jc_service_console(owner.0) == 1 && libc::kill(owner.1 as i32, 0) == 0
        }
}

fn check_parent(root: &Path) -> Result<()> {
    for path in root
        .ancestors()
        .skip(1)
        .take_while(|p| p.parent().is_some())
    {
        install::protected(path, true, None)?;
    }
    Ok(())
}

pub(super) fn private_root() -> Result<PathBuf> {
    let root = PathBuf::from(ROOT);
    check_parent(&root)?;
    if let Err(err) = fs::DirBuilder::new().mode(0o700).create(&root) {
        ensure!(err.kind() == io::ErrorKind::AlreadyExists, INVALID);
    }
    install::protected(&root, true, Some(0o700))?;
    Ok(root)
}

#[cfg(test)]
#[test]
fn system_workspace_fits_unix_sockets_under_a_protected_parent() -> Result<()> {
    // Check the actual system ancestors without creating the private root.
    let root = Path::new(ROOT);
    check_parent(root)?;
    let dir = root.join(format!("session-{}", uuid::Uuid::new_v4().simple()));
    configure(&mut serde_json::json!({}), &endpoint(&dir))
}

pub(super) fn source() -> Result<(PathBuf, PathBuf)> {
    if install::local_build() {
        let dir = PathBuf::from(install::DIR);
        return Ok((dir.join(install::CORE), dir));
    }
    let executable = std::env::current_exe()?.canonicalize()?;
    let bin = executable.parent().context(INVALID)?;
    ensure!(
        bin.ends_with("Contents/MacOS") && bin.starts_with("/Applications"),
        INVALID
    );
    Ok((
        bin.join("mihomo"),
        bin.parent().context(INVALID)?.join("Resources/engines"),
    ))
}

pub(super) fn open_asset(path: &Path) -> Result<File> {
    install::open(path, false)
}

pub(super) fn stage_binary(source: &Path, dir: &Path) -> Result<PathBuf> {
    let dest = dir.join("mihomo");
    assets::copy(source, &dest, assets::pin()?)?;
    fs::set_permissions(&dest, fs::Permissions::from_mode(0o500))?;
    Ok(dest)
}

pub(super) fn endpoint(dir: &Path) -> PathBuf {
    dir.join("controller.sock")
}

pub(super) fn configure(doc: &mut Value, path: &Path) -> Result<()> {
    let socket = path.to_str().context(INVALID)?;
    ensure!(socket.len() < 104, INVALID);
    doc["external-controller-unix"] = socket.into();
    Ok(())
}

pub(super) fn controller(path: &Path, pid: u32, _timeout: Duration) -> io::Result<UnixStream> {
    let stream = UnixStream::connect(path)?;
    let mut peer = 0i32;
    let mut len = size_of_val(&peer) as libc::socklen_t;
    // SAFETY: the kernel writes at most len bytes to the pid_t output.
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_LOCAL,
            libc::LOCAL_PEERPID,
            (&raw mut peer).cast(),
            &mut len,
        )
    };
    if result != 0 || len as usize != size_of_val(&peer) || peer <= 1 || peer as u32 != pid {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(stream)
}

pub(super) struct Process(Child);

pub(super) fn spawn(work: &Workspace) -> Result<Process> {
    spawn_command(Command::new(&work.bin), work)
}

pub(super) fn spawn_command(mut cmd: Command, work: &Workspace) -> Result<Process> {
    // Keep the launchd process group. If the service itself is killed,
    // launchd tears down the group. The inherited advisory lock independently
    // prevents a subsequent service from assuming cleanup already completed.
    let child = cmd
        .arg("-d")
        .arg(&work.dir)
        .arg("-f")
        .arg(&work.config)
        .current_dir(&work.dir)
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        // Keep an explicitly requested tunnel IPv6 address even on an IPv4
        // uplink. The native interface itself does not exist at parse time.
        // ipv6:false still disables the address in Mihomo.
        .env("SKIP_SYSTEM_IPV6_CHECK", "1")
        .env("HOME", &work.dir)
        .env("TMPDIR", &work.dir)
        .stdin(work.lock.try_clone()?)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    Ok(Process(child))
}

impl Process {
    pub fn id(&self) -> u32 {
        self.0.id()
    }
    pub fn running(&mut self) -> Result<bool> {
        Ok(self.0.try_wait()?.is_none())
    }
    pub fn stop(&mut self) -> Result<()> {
        if !self.running()? {
            return Ok(());
        }
        // SAFETY: only this Child reaps the process. Its PID cannot be
        // recycled between the nonblocking wait and this signal.
        unsafe {
            libc::kill(self.id() as i32, libc::SIGTERM);
        }
        for timeout in [Duration::from_millis(1200), Duration::from_secs(2)] {
            let until = Instant::now() + timeout;
            while Instant::now() < until {
                if !self.running()? {
                    return Ok(());
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            let _ = self.0.kill();
        }
        ensure!(!self.running()?, INVALID);
        Ok(())
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        if self.0.try_wait().is_ok_and(|v| v.is_none()) && self.0.kill().is_ok() {
            let _ = self.0.wait();
        }
    }
}

pub(super) fn reconcile(_: &Path, _: &jetclash_tun::hosted::Policy) -> Result<()> {
    // Native utun and configd keys have process lifetime. Audit::removed
    // checks both; there is no persistent firewall entry on Darwin.
    Ok(())
}

fn routes(index: u32, expected: &BTreeSet<IpNet>) -> bool {
    let mut rows = vec![Route::default(); expected.len().max(1)];
    // SAFETY: repr(C) Route has byte alignment and the buffer is writable
    // for the supplied capacity. The shim rejects incomplete snapshots.
    let count = unsafe { jc_routes(index, rows.as_mut_ptr(), rows.len()) };
    if count < 0 || count as usize != expected.len() {
        return false;
    }
    let mut seen = BTreeSet::new();
    for row in rows.into_iter().take(count as usize) {
        let addr = match row.size {
            4 => IpAddr::V4(Ipv4Addr::new(row.ip[0], row.ip[1], row.ip[2], row.ip[3])),
            16 => IpAddr::V6(Ipv6Addr::from(row.ip)),
            _ => return false,
        };
        let Ok(net) = IpNet::new(addr, row.prefix) else {
            return false;
        };
        if !expected.contains(&net) || !seen.insert(net) {
            return false;
        }
    }
    true
}

fn interface(audit: &Audit, name: &CString, index: u32) -> bool {
    let p = &audit.policy;
    // SAFETY: the interface name is a live C string; remaining inputs are scalars.
    unsafe {
        jc_interface(
            name.as_ptr(),
            index,
            p.adapter.mtu.into(),
            p.ipv6.into(),
            p.adapter.registers_dns().into(),
        ) == 1
    }
}

pub(super) fn absent(audit: &Audit) -> bool {
    let Ok(name) = CString::new(audit.policy.adapter.device.as_str()) else {
        return false;
    };
    interface(audit, &name, 0) && routes(0, &BTreeSet::new())
}

pub(super) fn active(audit: &Audit, pid: u32) -> Option<u64> {
    let device = &audit.policy.adapter.device;
    let unit = device
        .strip_prefix("utun")?
        .parse::<u32>()
        .ok()?
        .checked_add(1)?;
    let name = CString::new(device.as_str()).ok()?;
    // SAFETY: checked interface name and supervised integral process id.
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    if index == 0 || unsafe { jetclash_owns_utun(pid as i32, unit) } != 1 {
        return None;
    }
    (interface(audit, &name, index) && routes(index, &audit.expected)).then_some(index.into())
}
