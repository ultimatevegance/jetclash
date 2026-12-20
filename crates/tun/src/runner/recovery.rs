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
    let case = adapter::interruption(false)?;
    exercise_at(&root, case.settings()?, false, |session, doc| {
        if armed {
            session.commit()?;
            check(session, doc, true)?;
            case.verify_traffic()?;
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

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub(crate) enum Loss {
    Core,
    Service,
}

pub(crate) const LOSSES: [Loss; 2] = [Loss::Core, Loss::Service];

#[cfg(windows)]
pub(crate) enum Proof {
    HoldAndStopCore(u32),
    Missing,
    Mismatched,
    Release,
}

// Only the administrator side of the disposable fixture can hold open the
// service's sealed Commit record. The standard client sees the same failure
// as a real user: process exit is confirmed, but network cleanup is not.
#[cfg(windows)]
pub(crate) fn unavailable_proof(mut step: impl FnMut(Proof) -> Result<()>) -> Result<()> {
    use crate::windows::network;
    require_adapter()?;
    ensure!(matches!(adapter::selected(), Some(("adapter", _))));
    let desktop = tempfile::tempdir()?;
    let root = desktop.path();
    let case = adapter::interruption(true)?;
    exercise_at(root, case.settings()?, true, |session, doc| {
        session.commit()?;
        check(session, doc, true)?;
        case.verify_traffic()?;
        let policy = Policy::check(doc)?;
        let device = network::live_device(&policy)?;
        let old = session.access();
        step(Proof::HoldAndStopCore(old.pid()))?;
        ensure!(session.stop().is_err() && old.exited() && !old.alive());
        blocked(root, true)?;
        let end = Instant::now() + Duration::from_secs(5);
        while network::unplugged(&policy).ok() != Some(device) {
            ensure!(Instant::now() < end, "Missing unplugged test device");
            std::thread::sleep(Duration::from_millis(80));
        }
        // The first retry sees a sharing violation. The second has no
        // Commit record, so only the final OS absence check can rule out
        // success. The third sees valid JSON for a different arrival.
        for change in [None, Some(Proof::Missing), Some(Proof::Mismatched)] {
            if let Some(change) = change {
                step(change)?;
            }
            ensure!(crate::status() == Status::Busy && session.retry_cleanup().is_err());
            blocked(root, true)?;
            ensure!(network::unplugged(&policy)? == device);
            ensure!(network::check_device(&policy, false).is_err());
            // Exercise service admission independently of the desktop
            // recovery file. A missing local file must not reopen the slot.
            let broker = crate::windows::Broker::new(&policy)?;
            let mut ch =
                crate::hosted::wire::Channel::new(broker.connect()?, Duration::from_secs(5));
            crate::hosted::wire::write(
                &mut ch,
                &crate::hosted::wire::Request::Start {
                    document: doc.clone(),
                },
                crate::hosted::wire::CONFIG_LIMIT,
            )?;
            ensure!(ch.reply()? == crate::hosted::wire::Reply::Denied);
        }
        step(Proof::Release)?;
        // Lock release alone does not clear either journal or re-enable
        // admission. A fresh, explicit audit must remove this very device.
        ensure!(network::unplugged(&policy)? == device && crate::status() == Status::Busy);
        blocked(root, true)?;
        session
            .retry_cleanup()
            .context("Retry after proof release")?;
        network::check_device(&policy, false)?;
        ensure!(!interrupted(root) && crate::status() == Status::Ready);
        Ok(())
    })
}

// Invalidate the existing grant while its core is running. This is a test
// of the production authorization checks, independent of process loss or
// user interaction with the administrator sheet. Do not enable TUN here.
pub(crate) fn revoked(
    status: Status,
    mut invalidate: impl FnMut(bool) -> Result<()>,
) -> Result<()> {
    guard(if cfg!(windows) { "Windows" } else { "macOS" })?;
    ensure!(generation()? == Generation::Upgrade);
    let adapter = Adapter::settings(
        json!({"auto-route":false,"dns-mode":"disabled","dns-hijack":[]}),
        "mixed",
    )?;
    exercise(adapter, false, |session, _| {
        let old = session.access();
        ensure!(old.alive() && crate::status() == Status::Busy);
        invalidate(true)?;
        let revoked = (|| -> Result<()> {
            ensure!(crate::status() == status, "Invalid grant was accepted");
            let end = Instant::now() + Duration::from_secs(10);
            while session.healthy() {
                ensure!(
                    Instant::now() < end,
                    "Grant revocation did not stop the lease"
                );
                std::thread::sleep(Duration::from_millis(100));
            }
            ensure!(!old.alive());
            session.stop().context("Revoked grant cleanup")?;
            ensure!(old.exited() && crate::status() == status);
            Ok(())
        })();
        invalidate(false)?;
        revoked?;
        ensure!(!old.alive() && !session.healthy());
        ensure!(
            old.request("GET", "/configs", None, Duration::from_secs(1))
                .is_err()
        );
        Ok(())
    })
}

pub(crate) fn lost_process(which: Loss, interrupt: impl FnOnce(u32) -> Result<()>) -> Result<()> {
    require_adapter()?;
    let desktop = tempfile::tempdir()?;
    let root = desktop.path();
    // Strict dual-stack forces Windows to account for its dynamic WFP
    // session even after the process owning the filters has been lost.
    let case = adapter::interruption(true)?;
    exercise_at(root, case.settings()?, true, |session, doc| {
        session.commit().context("Commit before interruption")?;
        check(session, doc, true)?;
        case.verify_traffic()?;
        let old = session.access();
        blocked(root, true)?;
        #[cfg(windows)]
        let previous = crate::windows::network::observe(&Policy::check(doc)?)?;
        let started = Instant::now();
        interrupt(old.pid())?;
        let until = Instant::now() + Duration::from_secs(18);
        while session.healthy() {
            ensure!(
                Instant::now() < until,
                "Process loss did not revoke the lease"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
        ensure!(!old.alive());
        ensure!(
            old.request("GET", "/configs", None, Duration::from_secs(1))
                .is_err()
        );
        let first = session.stop();
        if which == Loss::Service {
            // A replacement cannot manufacture the old process's receipt.
            ensure!(
                first.is_err() && !old.exited(),
                "Unverified service exit accepted"
            );
            blocked(root, true)?;
            // launchd may throttle the replacement after an abrupt exit.
            // A ready probe alone must never clear the unresolved marker.
            let until = Instant::now() + Duration::from_secs(20);
            while crate::status() != Status::Ready {
                ensure!(Instant::now() < until, "Replacement service unavailable");
                std::thread::sleep(Duration::from_millis(200));
            }
            blocked(root, true)?;
            session
                .retry_cleanup()
                .context("Authenticate replacement and audit recovery")?;
        } else if let Err(error) = first {
            let elapsed = started.elapsed();
            let exited = old.exited();
            blocked(root, true)?;
            let state = crate::status();
            #[cfg(windows)]
            let observed = {
                use crate::windows::network;
                let policy = Policy::check(doc)?;
                let first = network::removal_report(&policy, &previous)?;
                // Characterize delayed OS release after a failed receipt.
                // Keep the original failure regardless of subsequent results.
                let end = Instant::now() + Duration::from_secs(12);
                while network::inspect(&policy, &Default::default(), false).is_err()
                    && Instant::now() < end
                {
                    std::thread::sleep(Duration::from_millis(250));
                }
                let last = network::removal_report(&policy, &previous)?;
                format!(", {first}; after {:?}: {last}", started.elapsed())
            };
            #[cfg(not(windows))]
            let observed = "";
            let retry = session.retry_cleanup().is_ok();
            return Err(error.context(format!(
                "Missing core cleanup: elapsed={elapsed:?}, exited={exited}, state={state:?}{observed}, explicit recovery={retry}"
            )));
        }
        ensure!(old.exited() && !old.alive() && !interrupted(root));
        ensure!(crate::status() == Status::Ready);
        Ok(())
    })
    .with_context(|| format!("Interrupted {which:?}"))
}
