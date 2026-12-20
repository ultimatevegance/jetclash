//! Real desktop loss on disposable guests. The parent retains the loopback
//! responder but no worker, store lock or service lease from the lost client.
use super::*;

pub(super) const PREFIX: &str = "jetclash-lost-worker-";
const PORT: &str = "JETCLASH_TEST_ECHO_PORT";
const READY: &str = "worker-ready";
const MARKER: &str = "tun-recovery.json";

pub(super) fn blocked_status() -> CoreStatus {
    CoreStatus {
        tun_unknown: true,
        control_unavailable: true,
        ..Default::default()
    }
}

fn blocked(root: &Path) -> Result<Desktop> {
    let (store, state) = Store::open(root.to_owned())?;
    let port = state.network.mixed_port;
    let mut desktop = Desktop::spawn(store, state, true)?;
    desktop.until("blocked automatic launch", |d| {
        !d.expect_cleanup_warning && d.core == blocked_status()
    })?;
    for command in [Command::Start, Command::Restart, Command::Reactivate] {
        ensure!(desktop.refused(command)?.contains(UNCONFIRMED));
    }
    ensure!(interrupted(root) && !root.join("runtime/config.yaml").try_exists()?);
    drop((
        TcpListener::bind((HOST, port))?,
        UdpSocket::bind((HOST, port))?,
    ));
    Ok(desktop)
}

#[test]
fn malformed_receipt_survives_shutdown_and_blocks_new_workers() -> Result<()> {
    // Invalid input fails locally before the recovery code can contact any
    // installed service. This case runs in ordinary CI without authorization.
    let root = tempfile::tempdir()?;
    let proxy = TcpListener::bind((HOST, 0))?;
    drop(Desktop::seed(root.path(), proxy.local_addr()?.port())?);
    let path = root.path().join(MARKER);
    fs::write(&path, b"{")?;
    for _ in 0..2 {
        let mut desktop = blocked(root.path())?;
        ensure!(
            desktop
                .refused(desktop.request(false))?
                .contains(UNCONFIRMED)
        );
        ensure!(desktop.refused(Command::Stop)?.contains(UNCONFIRMED));
        desktop.shutdown.stop();
        ensure!(fs::read(&path)? == b"{");
    }
    Ok(())
}

#[test]
#[ignore = "only the disposable desktop test's child"]
fn active_worker() -> Result<()> {
    fixture::desktop_only()?;
    let root = fixture::empty_child_root(PREFIX)?;
    let port: u16 = std::env::var(PORT)?.parse()?;
    ensure!(port > 1023);
    let mut desktop = Desktop::selected(&root, port)?;
    desktop.inspect(Status::Ready)?;
    let mixed = desktop.core.mixed;
    desktop.run(desktop.request(true))?;
    desktop.inspect(Status::Busy)?;
    ensure!(
        desktop.core.tun
            && desktop.core.controller == 0
            && desktop.core.usable_port() == Some(mixed)
    );
    let tmp = root.join("ready.tmp");
    fs::write(&tmp, serde_json::to_vec(&(mixed, desktop.marker()?))?)?;
    fs::rename(tmp, root.join(READY))?;
    // On error or loss of the parent, release normally instead of orphaning
    // a worker. Success requires the parent to terminate this process.
    let _ = std::io::stdin().read_exact(&mut [0u8; 1]);
    bail!("Lost-worker test did not terminate the client")
}

pub(super) fn lost_worker(root: &Path, ch: &mut Channel, proxy: &TcpListener) -> Result<Desktop> {
    fixture::desktop_only()?;
    let mut child = fixture::lease_child(root, "recovery::active_worker")?
        .env(PORT, proxy.local_addr()?.port().to_string())
        .spawn()?;
    let result = (|| -> Result<_> {
        let end = Instant::now() + COMMAND;
        while !root.join(READY).try_exists()? {
            ensure!(
                child.try_wait()?.is_none(),
                "Worker child exited before activation"
            );
            ensure!(Instant::now() < end, "Worker child activation timeout");
            thread::sleep(Duration::from_millis(60));
        }
        let (mixed, marker): (u16, Interrupted) =
            serde_json::from_slice(&fs::read(root.join(READY))?)?;
        ensure!(fs::read(root.join(MARKER))? == serde_json::to_vec(&marker)?);
        ensure!(jetclash_tun::status() == Status::Busy && Store::open(root.to_owned()).is_err());
        exchange(mixed, proxy)?;
        step(ch, "terminating", "observed")?;
        Ok((mixed, marker))
    })();
    let killed = child.kill();
    let status = child.wait()?;
    let (mixed, marker) = result?;
    killed?;
    ensure!(!status.success());
    let deadline = Instant::now() + Duration::from_secs(18);
    while jetclash_tun::status() != Status::Ready {
        ensure!(Instant::now() < deadline, "Worker lease was not released");
        thread::sleep(Duration::from_millis(150));
    }
    let mut desktop = blocked(root)?;
    ensure!(desktop.marker()? == marker && desktop.state.network.mixed_port == mixed);
    ensure!(
        desktop
            .refused(desktop.request(true))?
            .contains(UNCONFIRMED)
    );
    for action in [Action::Repair, Action::Uninstall] {
        let reason = desktop.refused(Command::TunService(Some(action)))?;
        ensure!(reason.contains("Turn off TUN before managing the service"));
    }
    desktop.inspect(Status::Ready)?;
    ensure!(desktop.marker()? == marker && desktop.core == blocked_status());
    desktop.shutdown.stop();
    drop(desktop);
    let mut reopened = blocked(root)?;
    ensure!(reopened.marker()? == marker);
    for stale in [
        Command::Tun {
            enabled: false,
            snapshot: reopened.state.clone(),
            expected: Box::default(),
        },
        Command::Tun {
            enabled: false,
            snapshot: Arc::new((*reopened.state).clone()),
            expected: Box::new(reopened.core.clone()),
        },
    ] {
        ensure!(
            reopened
                .refused(stale)?
                .contains("State changed; confirm again")
        );
        ensure!(reopened.marker()? == marker);
    }
    reopened.recovering = false;
    // The GPUI recovery button confirms this exact snapshot. Success clears
    // the receipt but still requires a separate explicit ordinary startup.
    reopened.run(reopened.request(false))?;
    ensure!(!interrupted(root) && reopened.core == CoreStatus::default());
    ensure!(!root.join("runtime/config.yaml").try_exists()?);
    reopened.run(Command::Start)?;
    reopened.verify(false, BEFORE, proxy)?;
    Ok(reopened)
}
