//! Shared by the two libtest clients. No test entry point or opt-in is
//! compiled into the installed desktop or service in a distribution.
use anyhow::{Context, Result, ensure};
use ipnet::IpNet;
use std::{
    io::{ErrorKind, Read, Write},
    net::{TcpListener, TcpStream, UdpSocket},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

pub(crate) fn guard(system: &str) -> Result<()> {
    let sha = option_env!("JETCLASH_SERVICE_CI").context("Missing manual CI build opt-in")?;
    let scope = option_env!("JETCLASH_TEST_SCOPE").context("Missing manual CI scope")?;
    ensure!(
        sha.len() == 40
            && matches!(
                scope,
                "service"
                    | "adapter"
                    | "resolver"
                    | "desktop"
                    | "takeover"
                    | "installed"
                    | "window"
            )
            && sha.bytes().all(|b| b.is_ascii_hexdigit())
            && matches!(
                std::env::var("GITHUB_REF").as_deref(),
                Ok("refs/heads/feat/authorized-tun" | "refs/heads/main")
            )
    );
    let approved = if scope == "takeover" { sha } else { "" };
    ensure!(
        option_env!("JETCLASH_TEST_TAKEOVER").unwrap_or_default() == approved
            && std::env::var_os("JETCLASH_TEST_TAKEOVER").unwrap_or_default() == approved,
        "VM default routing requires an independent approval for this build"
    );
    for (key, expected) in [
        ("JETCLASH_SERVICE_CI", sha),
        ("JETCLASH_TEST_SCOPE", scope),
        ("GITHUB_SHA", sha),
        ("GITHUB_ACTIONS", "true"),
        ("GITHUB_EVENT_NAME", "workflow_dispatch"),
        ("GITHUB_REPOSITORY", "ultimatevegance/jetclash"),
        ("RUNNER_ENVIRONMENT", "github-hosted"),
        ("RUNNER_OS", system),
        ("CARGO_NET_OFFLINE", "true"),
    ] {
        ensure!(
            std::env::var(key).as_deref() == Ok(expected),
            "Expected a disposable service test runner"
        );
    }
    Ok(())
}

pub(crate) fn desktop_only() -> Result<()> {
    guard(if cfg!(windows) { "Windows" } else { "macOS" })?;
    ensure!(option_env!("JETCLASH_TEST_SCOPE") == Some("desktop"));
    ensure!(option_env!("JETCLASH_TEST_GENERATION").is_none());
    Ok(())
}

/// A child that will deliberately lose its lease gets no credentials, paths
/// to a real profile, or handles to the coordinator's control connection.
pub(crate) fn lease_child(root: &Path, test: &str) -> Result<Command> {
    guard(if cfg!(windows) { "Windows" } else { "macOS" })?;
    let mut command = Command::new(std::env::current_exe()?);
    command
        .args([
            "--ignored",
            "--exact",
            test,
            "--test-threads=1",
            "--color=never",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .current_dir(root)
        .env_clear();
    for key in [
        "CARGO_NET_OFFLINE",
        "GITHUB_ACTIONS",
        "GITHUB_EVENT_NAME",
        "GITHUB_REF",
        "GITHUB_REPOSITORY",
        "GITHUB_SHA",
        "JETCLASH_SERVICE_CI",
        "JETCLASH_TEST_SCOPE",
        "RUNNER_ENVIRONMENT",
        "RUNNER_OS",
        "HOME",
        "TMPDIR",
        "ProgramFiles",
        "SystemRoot",
        "TEMP",
        "TMP",
        "USERPROFILE",
        "windir",
    ] {
        if let Some(value) = std::env::var_os(key) {
            command.env(key, value);
        }
    }
    Ok(command)
}

pub(crate) fn empty_child_root(prefix: &str) -> Result<PathBuf> {
    let root = std::env::current_dir()?.canonicalize()?;
    ensure!(
        root.parent() == Some(std::env::temp_dir().canonicalize()?.as_path())
            && root
                .file_name()
                .and_then(|s| s.to_str())
                .is_some_and(|n| n.starts_with(prefix))
            && std::fs::read_dir(&root)?.next().is_none()
    );
    Ok(root)
}

// The two ephemeral port allocators are independent. Only retry a conflict
// while allocating a fresh pair. Cleanup always rebinds the original port.
pub(crate) fn port_pair() -> Result<(TcpListener, UdpSocket)> {
    let mut last = std::io::Error::from(ErrorKind::AddrInUse);
    for _ in 0..32 {
        // On Windows a consecutive block of TCP dynamic ports may be
        // excluded for UDP. Pick independent numbers for the guest fixture.
        #[cfg(windows)]
        let port = 16384 + uuid::Uuid::new_v4().as_fields().1 % 16384;
        #[cfg(not(windows))]
        let port = 0;
        let tcp = match TcpListener::bind(("127.0.0.1", port)) {
            Ok(tcp) => tcp,
            #[cfg(windows)]
            Err(e) if e.kind() == ErrorKind::AddrInUse || e.raw_os_error() == Some(10013) => {
                last = e;
                continue;
            }
            Err(e) => return Err(e.into()),
        };
        match UdpSocket::bind(tcp.local_addr()?) {
            Ok(udp) => return Ok((tcp, udp)),
            Err(e) if e.kind() == ErrorKind::AddrInUse => last = e,
            #[cfg(windows)]
            Err(e) if e.raw_os_error() == Some(10013) => last = e,
            Err(error) => return Err(error.into()),
        }
    }
    Err(last).context("No free loopback port pair after 32 attempts")
}

// Remove the opposite half at each bit on the path to the desired CIDR.
// Confirm coverage independently before sending the exclusion list.
pub(crate) fn exclusions(pool: IpNet) -> Result<Vec<String>> {
    let mut subnet = IpNet::new(pool.addr(), 0)?.trunc();
    let mut out = Vec::new();
    for bits in 1..=pool.prefix_len() {
        let mut halves = subnet.subnets(bits)?;
        let a = halves.next().context("Missing lower half")?;
        let b = halves.next().context("Missing upper half")?;
        let (keep, exclude) = if a.contains(&pool) { (a, b) } else { (b, a) };
        ensure!(keep.contains(&pool) && !exclude.contains(&pool));
        out.push(exclude);
        subnet = keep;
    }
    ensure!(subnet == pool && !out.is_empty());
    let mut all = out.clone();
    all.push(pool);
    ensure!(IpNet::aggregate(&all) == [IpNet::new(pool.addr(), 0)?.trunc()]);
    Ok(out.into_iter().map(|n| n.to_string()).collect())
}

const WAIT: Duration = Duration::from_secs(3);

fn accept(listener: &TcpListener) -> Result<TcpStream> {
    listener.set_nonblocking(true)?;
    let end = Instant::now() + WAIT;
    let (mut stream, addr) = loop {
        match listener.accept() {
            Ok(pair) => break pair,
            Err(e) if e.kind() == ErrorKind::WouldBlock && Instant::now() < end => {
                thread::sleep(Duration::from_millis(5));
            }
            Err(e) => return Err(e).context("Missing loopback proxy request"),
        }
    };
    ensure!(addr.ip().is_loopback());
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(WAIT))?;
    stream.set_write_timeout(Some(WAIT))?;
    let mut greeting = [0; 3];
    stream.read_exact(&mut greeting)?;
    ensure!(greeting == [5, 1, 0]);
    stream.write_all(&[5, 0])?;
    Ok(stream)
}

pub(crate) fn address(prefix: [u8; 3], port: u16) -> [u8; 10] {
    let [a, b, c] = prefix;
    let [hi, lo] = port.to_be_bytes();
    [a, b, c, 1, 127, 0, 0, 1, hi, lo]
}

// Test the desktop's mixed proxy via our own loopback SOCKS server. The
// destination stays bound throughout and must never be dialed directly.
pub(crate) fn exchange(mixed: u16, proxy: &TcpListener) -> Result<()> {
    use std::net::Ipv4Addr;
    let wait = Duration::from_secs(5);
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let port = target.local_addr()?.port();
    let mut stream = TcpStream::connect_timeout(&(Ipv4Addr::LOCALHOST, mixed).into(), wait)?;
    stream.set_read_timeout(Some(wait))?;
    stream.set_write_timeout(Some(wait))?;
    stream.write_all(&[5, 1, 0])?;
    let mut greeting = [0; 2];
    stream.read_exact(&mut greeting)?;
    ensure!(greeting == [5, 0]);
    let mut nonce = *uuid::Uuid::new_v4().as_bytes();
    stream.write_all(&address([5, 1, 0], port))?;
    stream.write_all(&nonce)?;
    let _upstream = respond(proxy, None, port, nonce)?;
    let mut reply = [0; 10];
    stream.read_exact(&mut reply)?;
    ensure!(reply[..4] == [5, 0, 0, 1]);
    let mut data = [0; 16];
    stream.read_exact(&mut data)?;
    nonce.reverse();
    ensure!(data == nonce);
    drop(stream);
    target.set_nonblocking(true)?;
    ensure!(matches!(target.accept(), Err(e) if e.kind() == ErrorKind::WouldBlock));
    Ok(())
}

/// A loopback SOCKS responder. Never dial or forward to the target.
pub(crate) fn respond(
    proxy: &TcpListener,
    udp: Option<&UdpSocket>,
    target: u16,
    nonce: [u8; 16],
) -> Result<TcpStream> {
    let mut control = accept(proxy)?;
    let mut request = [0; 10];
    control.read_exact(&mut request)?;
    let mut reply = nonce;
    reply.reverse();
    if let Some(socket) = udp {
        ensure!(request == [5, 3, 0, 1, 0, 0, 0, 0, 0, 0]);
        control.write_all(&address([5, 0, 0], socket.local_addr()?.port()))?;
        socket.set_read_timeout(Some(WAIT))?;
        let mut packet = [0; 64];
        let (n, peer) = socket
            .recv_from(&mut packet)
            .context("Missing SOCKS datagram")?;
        ensure!(peer.ip().is_loopback() && n == nonce.len() + 10);
        ensure!(packet[..10] == address([0; 3], target) && packet[10..n] == nonce);
        packet[10..n].copy_from_slice(&reply);
        ensure!(socket.send_to(&packet[..n], peer)? == n);
    } else {
        ensure!(request == address([5, 1, 0], target));
        control.write_all(&address([5, 0, 0], proxy.local_addr()?.port()))?;
        let mut data = [0; 16];
        control.read_exact(&mut data)?;
        ensure!(data == nonce);
        control.write_all(&reply)?;
    }
    // Retain the connection until the caller has checked its live tracker.
    Ok(control)
}
