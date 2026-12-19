//! Headless, offline check of the same non-service launch path used by the UI.
use anyhow::{Result, bail, ensure};
use jetclash::{
    controller::Controller,
    data::{State, Store},
    runtime::Mihomo,
};
use jetclash_updates::BUNDLED;
use std::{
    env,
    net::{Ipv4Addr, TcpListener, TcpStream},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

const SWITCH: &str = "--verify-install";
const CHILD: &str = "JETCLASH_VERIFY_CHILD";
const PREFIX: &str = "jetclash-verify-";
const DIRECTORIES: [&str; 5] = ["HOME", "USERPROFILE", "TMPDIR", "TMP", "TEMP"];
const LOCAL: Ipv4Addr = Ipv4Addr::LOCALHOST;

pub fn dispatch() -> Result<bool> {
    let mut args = env::args_os().skip(1);
    if !args.next().is_some_and(|arg| arg == SWITCH) {
        return Ok(false);
    }
    ensure!(args.next().is_none(), "Unexpected verification argument");
    let child = env::var_os(CHILD).is_some();
    let mut stage = "isolation";
    let check = if child {
        probe(&mut stage)
    } else {
        isolated(&mut stage)
    };
    // Only fixed stages and numeric OS errors may reach the package runner.
    // Engine errors can include configuration, paths and controller details.
    if let Err(error) = check {
        if let Some(code) = error
            .downcast_ref::<std::io::Error>()
            .and_then(std::io::Error::raw_os_error)
        {
            bail!("JetClash verification: {stage} (OS error {code})");
        }
        bail!("JetClash verification: {stage}");
    }
    if !child {
        println!("JetClash verified Mihomo {BUNDLED}");
    }
    Ok(true)
}

// Set the watchdog's home by inheritance, without changing process-wide
// variables. The parent owns the outer directory even if the probe times out.
fn isolated(stage: &mut &'static str) -> Result<()> {
    let scratch = tempfile::Builder::new().prefix(PREFIX).tempdir()?;
    let base = scratch.path().canonicalize()?;
    *stage = "launch";
    let mut cmd = Command::new(env::current_exe()?);
    cmd.arg(SWITCH)
        .env_clear()
        .env(CHILD, "1")
        .env("JETCLASH_HOME", base.join("home"))
        .current_dir(&base)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit());
    for key in DIRECTORIES {
        cmd.env(key, &base);
    }
    #[cfg(windows)]
    if let Some(system) = env::var_os("SystemRoot") {
        cmd.env("SystemRoot", system);
    }
    let mut child = cmd.spawn()?;
    *stage = "worker";
    let start = Instant::now();
    let result = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if start.elapsed() < Duration::from_secs(45) => {
                thread::sleep(Duration::from_millis(40));
            }
            _ => {
                let _ = child.kill();
                child.wait()?;
                bail!("Installation check timed out or lost its child");
            }
        }
    };
    *stage = "scratch";
    scratch.close()?;
    *stage = "worker";
    ensure!(result.success(), "Bundled Mihomo check failed");
    Ok(())
}

fn probe(stage: &mut &'static str) -> Result<()> {
    // The marker alone grants no access to an existing store. Exclusively
    // create the fixed child directory before consulting any runtime files.
    // Windows can expand an 8.3 alias or drop the verbatim prefix when setting
    // a process's working directory. Compare the same physical spelling on
    // both sides, while still requiring *every* inherited path to match.
    let base = env::current_dir()?.canonicalize()?;
    ensure!(
        env::var_os(CHILD).is_some_and(|value| value == "1")
            && DIRECTORIES
                .iter()
                .all(|key| env::var_os(key).as_deref() == Some(base.as_os_str()))
            && base
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with(PREFIX))
            && env::var_os("JETCLASH_HOME").as_deref() == Some(base.join("home").as_os_str())
            && base.read_dir()?.next().is_none()
    );
    *stage = "home";
    let home = tempfile::Builder::new()
        .prefix("home")
        .rand_bytes(0)
        .tempdir_in(&base)?;
    ensure!(Store::location()? == home.path());
    *stage = "profile";
    let mut state = State::default();
    state.network.mixed_port = TcpListener::bind((LOCAL, 0))?.local_addr()?.port();
    state.network.builtins = false;
    state.profile_mut(state.active)?.yaml = "rules: [\"MATCH,REJECT\"]\n".into();
    let mut core = Mihomo::new(home.path());
    *stage = "start";
    core.start(&state)?;
    *stage = "status";
    let status = core.status();
    ensure!(
        status.running
            && status.pid.is_some()
            && !status.service
            && !status.system
            && !status.recovery
            && !status.tun
            && status.version == BUNDLED
            && status.controller != 0
            && status.mixed != 0
            && status.controller != status.mixed
    );
    *stage = "authentication";
    ensure!(
        Controller::new(status.controller, "invalid")
            .version()
            .is_err_and(|e| e.to_string().ends_with("HTTP 401"))
    );
    *stage = "controller";
    let api = core.api()?;
    let config = api.config()?;
    let rules = api.rules()?;
    ensure!(
        api.version()? == BUNDLED
            && config.mode == "rule"
            && !config.allow_lan
            && config.mixed_port == status.mixed
            && config.tun["enable"] != true
            && rules.len() == 1
            && rules.get(0).is_some_and(|rule| rule.target == "REJECT")
    );
    core.check_alive()?;
    *stage = "stop";
    core.stop()?;
    *stage = "configuration";
    ensure!(!core.status().running && !home.path().join("runtime/config.yaml").try_exists()?);
    *stage = "listeners";
    for port in [status.controller, status.mixed] {
        ensure!(TcpStream::connect_timeout(&(LOCAL, port).into(), Duration::from_secs(1)).is_err());
    }
    drop(core);
    *stage = "cleanup";
    home.close()?;
    Ok(())
}
