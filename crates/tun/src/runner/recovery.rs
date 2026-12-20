//! Terminate only the test client we spawned. A second, independently
//! authenticated client must prove the child and adapter are gone before
//! clearing the record left by the lost lease.
use super::*;
use crate::{
    Status,
    hosted::{UnknownLaunch, reconcile},
};
use std::{
    fs,
    io::Read,
    process::{Command, Stdio},
    time::Instant,
};

const READY: &str = "lease-ready";
const MARKER: &str = "tun-recovery.json";
const PREFIX: &str = "jetclash-lost-";
const PHASE: &str = "JETCLASH_TEST_PHASE";

fn require_adapter() -> Result<()> {
    guard(if cfg!(windows) { "Windows" } else { "macOS" })?;
    ensure!(adapter::enabled());
    Ok(())
}

#[test]
#[ignore = "only the disposable adapter test's child process"]
fn lease_client() -> Result<()> {
    require_adapter()?;
    let armed = match std::env::var(PHASE)?.as_str() {
        "prepared" => false,
        "armed" => true,
        _ => anyhow::bail!("Invalid test phase"),
    };
    let root = std::env::current_dir()?.canonicalize()?;
    ensure!(
        root.parent() == Some(std::env::temp_dir().canonicalize()?.as_path())
            && root
                .file_name()
                .and_then(|s| s.to_str())
                .is_some_and(|n| n.starts_with(PREFIX))
            && fs::read_dir(&root)?.next().is_none()
    );
    let adapter = adapter::CASES[1].settings()?;
    exercise_at(&root, adapter, false, |session, doc| {
        if armed {
            session.commit()?;
            check(session, doc, true)?;
            adapter::exchange(false)?;
        }
        let port = doc["mixed-port"].as_u64().context("Missing mixed port")?;
        let tmp = root.join("ready.tmp");
        fs::write(&tmp, port.to_string())?;
        fs::rename(tmp, root.join(READY))?;
        // The parent keeps stdin open. On a parent failure, also drop our
        // session normally on EOF so there is no orphaned test process.
        let _ = std::io::stdin().read_exact(&mut [0u8; 1]);
        anyhow::bail!("Lease test was not terminated by its parent")
    })
}

fn blocked(root: &Path, armed: bool) -> Result<()> {
    ensure!(interrupted(root));
    let record: Value = serde_json::from_slice(&fs::read(root.join(MARKER))?)?;
    ensure!(record.get("prepared").is_none() == armed);
    let refused = Reservation::new(Value::Null, root);
    ensure!(matches!(refused, Err(error) if error.is::<UnknownLaunch>()));
    Ok(())
}

pub(crate) fn lost_desktop(armed: bool) -> Result<()> {
    require_adapter()?;
    let desktop = tempfile::Builder::new().prefix(PREFIX).tempdir()?;
    let root = desktop.path();
    let mut command = Command::new(std::env::current_exe()?);
    command
        .args([
            "--ignored",
            "--exact",
            "runner::recovery::lease_client",
            "--test-threads=1",
            "--color=never",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .current_dir(root)
        .env_clear()
        .env(PHASE, if armed { "armed" } else { "prepared" });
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
    let mut child = command.spawn()?;
    let result = (|| -> Result<u16> {
        let deadline = Instant::now() + Duration::from_secs(35);
        while !root.join(READY).try_exists()? {
            ensure!(child.try_wait()?.is_none(), "Lease client exited early");
            ensure!(Instant::now() < deadline, "Lease client readiness timeout");
            std::thread::sleep(Duration::from_millis(60));
        }
        let port = fs::read_to_string(root.join(READY))?.parse::<u16>()?;
        ensure!(port > 1023 && crate::status() == Status::Busy);
        blocked(root, armed)?;
        ensure!(reconcile(root).is_err(), "Reconciled a live session");
        blocked(root, armed)?;
        Ok(port)
    })();
    let kill = child.kill();
    let status = child.wait()?;
    let port = result?;
    kill?;
    ensure!(!status.success());
    let deadline = Instant::now() + Duration::from_secs(16);
    while crate::status() != Status::Ready {
        ensure!(Instant::now() < deadline, "Lost lease was not released");
        std::thread::sleep(Duration::from_millis(150));
    }
    blocked(root, armed)?;
    reconcile(root).context("Explicit recovery by another desktop")?;
    ensure!(!interrupted(root) && crate::status() == Status::Ready);
    drop((
        TcpListener::bind(("127.0.0.1", port))?,
        UdpSocket::bind(("127.0.0.1", port))?,
    ));
    Ok(())
}
