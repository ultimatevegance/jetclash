//! Exercise the unmodified GPUI binary through its ordinary launch, window
//! and single-instance interfaces. There is no driver in the application.
use super::fixture;
use anyhow::{Context, Result, ensure};
use serde_json::json;
use std::{
    fs::{self, File, TryLockError},
    io::{ErrorKind, Write},
    net::{Ipv4Addr, TcpListener, TcpStream, UdpSocket},
    path::Path,
    thread,
    time::{Duration, Instant},
};
use uuid::Uuid;

#[cfg(target_os = "macos")]
mod macos;

const HOST: Ipv4Addr = Ipv4Addr::LOCALHOST;
const WAIT: Duration = Duration::from_secs(15);
#[cfg(target_os = "macos")]
const FORCED: i32 = -libc::SIGKILL;
#[cfg(windows)]
pub(crate) const FORCED: i32 = 93;

pub(crate) trait Window {
    fn exited(&mut self) -> Result<Option<i32>>;
    fn visible(&self) -> Result<bool>;
    #[cfg(target_os = "macos")]
    fn hidden(&self) -> Result<bool>;
    #[cfg(windows)]
    fn hide(&self) -> Result<()>;
    fn quit(&self) -> Result<()>;
    fn kill(&mut self) -> Result<()>;
}

fn until(limit: Duration, mut check: impl FnMut() -> Result<bool>) -> Result<()> {
    let end = Instant::now() + limit;
    while !check()? {
        ensure!(Instant::now() < end, "Timed out");
        thread::sleep(Duration::from_millis(80));
    }
    Ok(())
}

fn alive(child: &mut impl Window) -> Result<()> {
    if let Some(code) = child.exited()? {
        anyhow::bail!("Desktop exited early: {code}");
    }
    Ok(())
}

fn expect_exit(mut child: impl Window, expected: i32) -> Result<()> {
    until(WAIT, || {
        let Some(code) = child.exited()? else {
            return Ok(false);
        };
        ensure!(
            code == expected,
            "Unexpected exit: {code}, expected {expected}"
        );
        Ok(true)
    })
}

fn seed(id: Uuid, mixed: u16, controller: u16, upstream: u16, silent: bool) -> Result<Vec<u8>> {
    let profile = json!({
        "proxies":[{"name":"Echo","type":"socks5","server":"127.0.0.1","port":upstream}],
        "rules":["IP-CIDR,127.0.0.1/32,Echo,no-resolve","MATCH,REJECT"]
    });
    Ok(serde_json::to_vec(&json!({
        "format":1, "active":id, "profiles":[{
            "id":id, "name":"Offline", "updated":1, "source":null, "yaml":profile.to_string()
        }],
        "preferences":{
            "language":"en", "background":false, "hotkeys_enabled":false,
            "start_core":true, "auto_restart":true, "silent":silent,
            "check_app_on_launch":false, "auto_check_update":false,
            "auto_delay_minutes":0, "test_sites":[], "home_ip":false, "home_sites":false
        },
        "network":{
            "mixed_port":mixed, "controller_port":controller, "builtins":false, "ipv6":false,
            "tun":false, "allow_lan":false, "pac":false, "guard_seconds":0
        }
    }))?)
}

fn listening(port: u16) -> Result<bool> {
    // Winsock may retransmit SYNs for a closed loopback port for ~2 seconds.
    // Never treat a timeout as proof that a listener has gone away.
    match TcpStream::connect_timeout(&(HOST, port).into(), Duration::from_secs(4)) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == ErrorKind::ConnectionRefused => Ok(false),
        Err(e) => Err(e.into()),
    }
}

fn isolated(home: &Path, state: &[u8]) -> Result<()> {
    ensure!(
        fs::read(home.join("state.json"))? == state,
        "Unexpected state change"
    );
    for name in [
        "system-proxy-v1.json",
        "system-proxy-wininet-v1.json",
        "tun-recovery.json",
    ] {
        ensure!(!home.join(name).try_exists()?, "Unexpected network journal");
    }
    Ok(())
}

#[cfg(windows)]
pub(crate) fn reject_headless<W: Window>(
    home: &Path,
    launch: impl FnOnce() -> Result<W>,
) -> Result<()> {
    // The noninteractive station used by the service tests makes GPUI
    // reject the window. Require the actual release app to unwind startup.
    ensure!(home.is_absolute() && home.read_dir()?.next().is_none());
    let proxy = TcpListener::bind((HOST, 0))?;
    let pair = fixture::port_pair()?;
    let control = TcpListener::bind((HOST, 0))?;
    let mixed = pair.0.local_addr()?.port();
    let controller = control.local_addr()?.port();
    let state = seed(
        Uuid::new_v4(),
        mixed,
        controller,
        proxy.local_addr()?.port(),
        false,
    )?;
    let saved = b"[ 954, 666 ]\n";
    File::create_new(home.join("window.json"))?.write_all(saved)?;
    File::create_new(home.join("state.json"))?.write_all(&state)?;
    drop((pair, control));
    expect_exit(launch()?, 25).context("Noninteractive GPUI launch")?;
    isolated(home, &state)?;
    ensure!(fs::read(home.join("window.json"))? == saved);
    ensure!(!home.join(".launch").try_exists()?);
    ensure!(!home.join("runtime/config.yaml").try_exists()?);
    File::options()
        .read(true)
        .write(true)
        .open(home.join("app.lock"))?
        .try_lock()?;
    ensure!(!listening(mixed)? && !listening(controller)?);
    drop(UdpSocket::bind((HOST, mixed))?);
    println!("PASS: headless launch rejected, window size preserved and startup cleaned up");
    Ok(())
}

pub(crate) fn run<W: Window>(home: &Path, mut launch: impl FnMut() -> Result<W>) -> Result<()> {
    ensure!(home.is_absolute() && home.read_dir()?.next().is_none());
    let proxy = TcpListener::bind((HOST, 0))?;
    let pair = fixture::port_pair()?;
    let control = TcpListener::bind((HOST, 0))?;
    let mixed = pair.0.local_addr()?.port();
    let controller = control.local_addr()?.port();
    let profile = Uuid::new_v4();
    let input = home.join("state.json");
    let config = home.join("runtime/config.yaml");
    let record = home.join(".launch");
    let geometry = home.join("window.json");
    let lock = || {
        File::options()
            .read(true)
            .write(true)
            .open(home.join("app.lock"))
    };
    let mut previous = Vec::new();
    drop((pair, control));
    for crash in [true, false] {
        // AppKit may refuse another process's hide request. Exercise the
        // actual tray and silent startup, then cold-start normally after loss.
        // On the private Windows desktop there is no Explorer tray.
        let silent = crash && cfg!(target_os = "macos");
        let state = seed(
            profile,
            mixed,
            controller,
            proxy.local_addr()?.port(),
            silent,
        )?;
        if crash {
            File::create_new(&input)?.write_all(&state)?;
        } else if cfg!(target_os = "macos") {
            fs::write(&input, &state)?;
        }
        let mut primary = launch().context("Launch GPUI desktop")?;
        let mut saw_config = false;
        let mut listeners = (false, false);
        until(Duration::from_secs(45), || {
            alive(&mut primary)?;
            if !record.is_file() || !config.is_file() {
                return Ok(false);
            }
            saw_config = true;
            listeners = (listening(controller)?, listening(mixed)?);
            Ok(listeners == (true, true) && (silent || primary.visible()?))
        })
        .with_context(|| {
            // A disappearing runtime file can be the result of a rejected
            // window and the Worker shutting down. Never print the journal,
            // configuration, paths, launch record or actual port numbers.
            let locked = lock()
                .ok()
                .map(|f| matches!(f.try_lock(), Err(TryLockError::WouldBlock)));
            let visible = primary.visible().ok();
            format!(
                "Window and ordinary core: relaunch={}, visible={visible:?}, lock={locked:?}, \
                 bridge={}, data={}, config={}, saw_config={saw_config}, \
                 listeners={listeners:?}, geometry={}",
                !crash,
                record.is_file(),
                home.join("runtime/geosite.dat").is_file(),
                config.is_file(),
                geometry.is_file(),
            )
        })?;
        isolated(home, &state)?;
        let current = fs::read(&record)?;
        ensure!(!current.is_empty() && current != previous);
        ensure!(matches!(lock()?.try_lock(), Err(TryLockError::WouldBlock)));
        if crash {
            #[cfg(windows)]
            primary.hide().context("Hide the test window")?;
            until(WAIT, || {
                alive(&mut primary)?;
                #[cfg(target_os = "macos")]
                return primary.hidden();
                #[cfg(windows)]
                Ok(!primary.visible()?)
            })
            .context("Waiting for the hidden primary")?;
            fixture::exchange(mixed, &proxy).context("Hidden window traffic")?;
            println!("PASS: hidden packaged desktop routed loopback traffic");
            expect_exit(launch()?, 0).context("Second launch")?;
            until(WAIT, || {
                alive(&mut primary)?;
                primary.visible()
            })
            .context("Second launch did not reopen the primary window")?;
            ensure!(fs::read(&record)? == current && !geometry.try_exists()?);
            fixture::exchange(mixed, &proxy).context("Reopened window traffic")?;
            println!(
                "PASS: second launch showed the primary native window and kept the ordinary proxy"
            );
            primary.kill()?;
        } else {
            fixture::exchange(mixed, &proxy).context("Relaunched window traffic")?;
            println!(
                "PASS: relaunch replaced the stale launch record and restored loopback traffic"
            );
            primary.quit()?;
        }
        expect_exit(primary, if crash { FORCED } else { 0 }).context("Desktop shutdown")?;
        let mut remaining = (true, true, true);
        until(WAIT, || {
            remaining = (config.try_exists()?, listening(mixed)?, listening(controller)?);
            Ok(remaining == (false, false, false))
        })
        .with_context(|| {
            let (config, mixed, controller) = remaining;
            format!(
                "Incomplete shutdown: forced={crash}, config={config}, mixed={mixed}, controller={controller}"
            )
        })?;
        drop(UdpSocket::bind((HOST, mixed))?);
        lock()?.try_lock()?;
        isolated(home, &state)?;
        if crash {
            ensure!(fs::read(&record)? == current && !geometry.try_exists()?);
            previous = current;
            println!("PASS: forced exit released the runtime file, lock and listeners");
        } else {
            ensure!(!record.try_exists()?);
            let (width, height) = parse_saved_window(&fs::read(&geometry)?)?;
            ensure!(width >= 820 && height >= 560);
            println!(
                "PASS: normal quit saved window size and removed the launch record and runtime file"
            );
        }
    }
    Ok(())
}

#[derive(serde::Deserialize)]
#[serde(untagged)]
enum SavedWindow {
    Geometry {
        width: u32,
        height: u32,
        #[serde(default)]
        x: Option<i32>,
        #[serde(default)]
        y: Option<i32>,
    },
    Legacy(u32, u32),
}

fn parse_saved_window(bytes: &[u8]) -> Result<(u32, u32)> {
    match serde_json::from_slice::<SavedWindow>(bytes)? {
        SavedWindow::Geometry {
            width,
            height,
            x,
            y,
        } => {
            ensure!(x.is_some() && y.is_some());
            Ok((width, height))
        }
        SavedWindow::Legacy(width, height) => Ok((width, height)),
    }
}

#[test]
fn parses_saved_window_geometry_object_and_legacy_tuple() -> Result<()> {
    assert_eq!(
        parse_saved_window(br#"{"width":1120,"height":742,"x":120,"y":80}"#)?,
        (1120, 742)
    );
    assert_eq!(parse_saved_window(b"[ 954, 666 ]\n")?, (954, 666));
    assert!(parse_saved_window(br#"{"width":1120,"height":742}"#).is_err());
    Ok(())
}

#[test]
fn only_loopback_can_reach_the_synthetic_outbound() -> Result<()> {
    let id = Uuid::new_v4();
    let state = seed(id, 30001, 30002, 30003, false)?;
    let data: serde_json::Value = serde_json::from_slice(&state)?;
    let mut silent: serde_json::Value =
        serde_json::from_slice(&seed(id, 30001, 30002, 30003, true)?)?;
    assert_eq!(silent["preferences"]["silent"], true);
    silent["preferences"]["silent"] = false.into();
    assert_eq!(silent, data);
    for key in [
        "hotkeys_enabled",
        "background",
        "home_ip",
        "home_sites",
        "check_app_on_launch",
        "auto_check_update",
    ] {
        assert_eq!(data["preferences"][key], false);
    }
    let profile = &data["profiles"][0];
    let yaml: serde_json::Value = serde_json::from_str(profile["yaml"].as_str().unwrap())?;
    assert!(profile["source"].is_null() && data["active"] == profile["id"]);
    assert_eq!(yaml["proxies"][0]["server"], "127.0.0.1");
    assert_eq!(yaml["proxies"][0]["port"], 30003);
    assert_eq!(
        yaml["rules"],
        json!(["IP-CIDR,127.0.0.1/32,Echo,no-resolve", "MATCH,REJECT"])
    );
    assert_eq!(data["network"]["mixed_port"], 30001);
    assert_eq!(data["network"]["controller_port"], 30002);
    for key in ["builtins", "allow_lan", "tun", "pac"] {
        assert_eq!(data["network"][key], false);
    }
    let dir = tempfile::tempdir()?;
    fs::write(dir.path().join("state.json"), &state)?;
    isolated(dir.path(), &state)?;
    for name in [
        "system-proxy-v1.json",
        "system-proxy-wininet-v1.json",
        "tun-recovery.json",
        "state.json",
    ] {
        let path = dir.path().join(name);
        fs::write(&path, b"")?;
        assert!(isolated(dir.path(), &state).is_err());
        fs::remove_file(path)?;
    }
    Ok(())
}
