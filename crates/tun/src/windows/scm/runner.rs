//! Manually dispatched disposable Windows VM. The elevated runner launches
//! the production maintenance helper and a separate standard client.
mod package;
mod standard;
mod window;
use super::*;
use crate::{
    Status,
    hosted::wire::{self, Channel},
    runner::{
        Generation, adapter, generation,
        recovery::{self, Loss, Proof},
    },
    windows::{Pipe, identity::Desktop, pipe, probe},
};
use std::{fs, path::Path, process::Command};
use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;

fn send(ch: &mut Channel, step: &str) -> Result<()> {
    ch.reset(TIMEOUT);
    wire::write(ch, &step, 1024)
}

fn expect(ch: &mut Channel, step: &str) -> Result<()> {
    ch.reset(Duration::from_secs(90));
    let actual: String = wire::read(ch, 1024).with_context(|| format!("Awaiting {step}"))?;
    ensure!(actual == step, "Expected {step}, received {actual}");
    Ok(())
}

fn client(ch: &mut Channel) -> Result<()> {
    let generation = generation()?;
    let install = Installation::desktop().context("Standard client identity")?;
    let before = crate::status();
    if generation == Generation::Upgrade {
        ensure!(before == Status::NeedsRepair, "Upgrade state: {before:?}");
        let old = Service::open(false)?.context("Old registration")?;
        ensure!(old.start(&install).is_err() && old.status()?.dwCurrentState == SERVICE_STOPPED);
    } else {
        ensure!(before == Status::NotInstalled, "Initial state: {before:?}");
    }
    send(ch, "standard")?;
    expect(ch, "registered")?;
    ensure!(Service::open(true).is_err());
    ensure!(matches!(fs::read_dir(install.root.join("service-data")),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied));
    let pid = Service::open(false)?
        .context("Missing registration")?
        .status()?
        .dwProcessId;
    ensure!(probe(&install, pid).context("Ordinary desktop probe")? == Status::Ready);
    let status = crate::status();
    ensure!(status == Status::Ready, "Registered state: {status:?}");
    send(ch, "ready")?;
    expect(ch, "stopped")?;
    ensure!(crate::status() == Status::Ready);
    ensure!(
        Service::open(false)?
            .context(INVALID)?
            .status()?
            .dwCurrentState
            == SERVICE_STOPPED
    );
    if generation == Generation::Previous {
        return send(ch, "parked");
    }
    crate::runner::disabled_session(|| {
        ensure!(crate::status() == Status::Busy);
        send(ch, "busy")?;
        expect(ch, "preserved")
    })?;
    ensure!(crate::status() == Status::Ready);
    send(ch, "clean")?;
    if let Some((_, cases)) = adapter::selected() {
        for case in cases {
            expect(ch, "adapter")?;
            let verified = case.run()?;
            send(ch, "released")?;
            wire::write(ch, &verified, 1024)?;
        }
    }
    for case in adapter::takeover::selected() {
        expect(ch, "takeover")?;
        case.run()?;
        send(ch, "restored")?;
    }
    if adapter::enabled() {
        for armed in [false, true] {
            expect(ch, "terminate")?;
            recovery::lost_desktop(armed)?;
            send(ch, "recovered")?;
        }
        for which in recovery::LOSSES {
            expect(ch, "interrupt")?;
            recovery::lost_process(which, |pid| {
                send(ch, &format!("active {pid}"))?;
                expect(ch, "interrupted")
            })?;
            send(ch, "recovered")?;
        }
        if matches!(adapter::selected(), Some(("adapter", _))) {
            expect(ch, "interrupt")?;
            recovery::unavailable_proof(|step| match step {
                Proof::HoldAndStopCore(pid) => {
                    send(ch, &format!("active {pid}"))?;
                    expect(ch, "interrupted")
                }
                Proof::Missing => {
                    send(ch, "blocked")?;
                    expect(ch, "missing")
                }
                Proof::Mismatched => {
                    send(ch, "still blocked")?;
                    expect(ch, "mismatched")
                }
                Proof::Release => {
                    send(ch, "still blocked")?;
                    expect(ch, "unlocked")
                }
            })?;
            send(ch, "recovered")?;
        }
    }
    if generation == Generation::Upgrade {
        for persistent in [false, true] {
            expect(ch, "sharing")?;
            recovery::sharing(persistent, |hold| {
                if hold {
                    send(ch, "active")?;
                    expect(ch, "held")
                } else {
                    send(ch, "blocked")?;
                    expect(ch, "unlocked")
                }
            })?;
            send(ch, "clean")?;
        }
        expect(ch, "lease")?;
        recovery::revoked(Status::NeedsRepair, |invalidate| {
            if invalidate {
                send(ch, "revoke")?;
                expect(ch, "revoked")
            } else {
                send(ch, "restore")?;
                expect(ch, "restored")
            }
        })?;
        ensure!(crate::status() == Status::Ready);
        send(ch, "retired")?;
        expect(ch, "contended")?;
        let service = Service::open(false)?.context(INVALID)?;
        ensure!(
            service.start(&install).is_err(),
            "Started with the owner lock held"
        );
        let stopped = service.status()?;
        ensure!(
            stopped.dwCurrentState == SERVICE_STOPPED
                && stopped.dwWin32ExitCode
                    == windows_sys::Win32::Foundation::ERROR_SERVICE_SPECIFIC_ERROR
                && stopped.dwServiceSpecificExitCode != 0,
            "Unexpected failed start: {}/{}/{}",
            stopped.dwCurrentState,
            stopped.dwWin32ExitCode,
            stopped.dwServiceSpecificExitCode
        );
        ensure!(crate::status() == Status::NeedsRepair);
        ensure!(service.status()?.dwCurrentState == SERVICE_STOPPED);
        send(ch, "failed")?;
        expect(ch, "disabled")?;
        ensure!(crate::status() == Status::NeedsRepair);
        ensure!(
            service.start(&install).is_err() && service.status()?.dwCurrentState == SERVICE_STOPPED
        );
        send(ch, "blocked")?;
    }
    expect(ch, "repaired")?;
    ensure!(crate::status() == Status::Ready);
    send(ch, "verified")?;
    expect(ch, "removed")?;
    ensure!(crate::status() == Status::NotInstalled);
    send(ch, "done")
}

#[test]
#[ignore = "only the standard-user child of the disposable SCM test"]
fn standard_client() -> Result<()> {
    crate::runner::guard("Windows")?;
    let name = std::env::var("JETCLASH_TEST_PIPE")?;
    let parent = std::env::var("JETCLASH_TEST_PARENT")?.parse()?;
    ensure!(
        name.strip_prefix(r"\\.\pipe\JetClash-test-")
            .is_some_and(|s| s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit()))
    );
    // No console or inherited handles: if the control channel itself fails,
    // return the Win32 error to the fixture through the child's exit status.
    let pipe = Pipe::connect(Path::new(&name), parent, TIMEOUT)
        .unwrap_or_else(|e| std::process::exit(0x10000 + e.raw_os_error().unwrap_or_default()));
    let mut ch = Channel::new(pipe, TIMEOUT);
    client(&mut ch).inspect_err(|error| {
        let _ = send(&mut ch, &format!("Standard client: {error:#}"));
    })
}

fn helper(install: &Installation, pid: u32, action: Action, success: bool) -> Result<()> {
    let arg = match action {
        Action::Install => "--install",
        Action::Repair => "--repair",
        Action::Uninstall => "--uninstall",
        _ => anyhow::bail!(INVALID),
    };
    let status = Command::new(install.helper())
        .current_dir(&install.root)
        .arg(arg)
        .arg(pid.to_string())
        .status()?;
    ensure!(
        status.code() == Some(i32::from(!success)),
        "Unexpected {arg} result: {status}"
    );
    Ok(())
}

fn running(install: &Installation) -> Result<u32> {
    verify_registration(install).context("SCM grant")?;
    let service = Service::open(false)?.context("Missing service")?;
    let status = service.status()?;
    ensure!(status.dwCurrentState == SERVICE_RUNNING);
    let pid = status.dwProcessId;
    let _handle = install
        .verify_server(pid)
        .context("Service process identity")?;
    ensure!(probe(install, pid).is_err(), "Elevated client was accepted");
    ensure!(service.status()?.dwProcessId == pid);
    Ok(pid)
}

/// On failure, distinguish an unretired session, interrupted file removal
/// and a missing client acknowledgement. Never log names, IDs or contents.
fn report_cleanup() -> Result<()> {
    crate::runner::guard("Windows")?;
    let mut sessions = 0;
    let mut retired = 0;
    for entry in fs::read_dir(identity::private_root()?)? {
        let entry = entry?;
        if entry.file_name() == "owner" {
            continue;
        }
        let dir = entry.path();
        identity::private_directory(&dir)?;
        let name = entry.file_name();
        let name = name.to_str().context(INVALID)?;
        sessions += usize::from(name.starts_with("session-"));
        retired += usize::from(name.starts_with("retired-"));
        println!(
            "VM cleanup: device={}, network={}, config={}, image={}, files={}",
            dir.join("device.json").try_exists()?,
            dir.join("network.pending").try_exists()?,
            dir.join("config.yaml").try_exists()?,
            dir.join("mihomo.exe").try_exists()?,
            fs::read_dir(&dir)?.count(),
        );
    }
    println!("VM cleanup: sessions={sessions}, retired={retired}");
    Ok(())
}

/// Park the original Commit record on the same VM volume, outside the
/// recovery scan. Do not synthesize a replacement for the real grant.
fn challenge_record(install: &Installation, ch: &mut Channel, record: &Path) -> Result<()> {
    use std::io::Write;
    crate::runner::guard("Windows")?;
    ensure!(matches!(adapter::selected(), Some(("adapter", _))));
    let directory = record.parent().context(INVALID)?;
    identity::private_directory(directory)?;
    ensure!(directory.parent() == Some(identity::private_root()?.as_path()));
    let original = fs::read(record)?;
    let mut other: serde_json::Value = serde_json::from_slice(&original)?;
    ensure!(serde_json::to_vec(&other)? == original);
    let arrival = other[2]["arrived"].as_u64().context(INVALID)?;
    ensure!(arrival > 1);
    other[2]["arrived"] = (arrival - 1).into();
    let mismatch = serde_json::to_vec(&other)?;
    let parked = install
        .root
        .join(format!(".test-{}", uuid::Uuid::new_v4().simple()));
    ensure!(!parked.try_exists()?);
    fs::rename(record, &parked)?;
    let rejected = (|| -> Result<()> {
        identity::private_file(&File::open(&parked)?)?;
        send(ch, "missing")?;
        expect(ch, "still blocked")?;
        ensure!(!record.try_exists()?);
        let mut file = File::create_new(record)?;
        identity::private_file(&file)?;
        file.write_all(&mismatch)?;
        file.sync_all()?;
        drop(file);
        send(ch, "mismatched")?;
        expect(ch, "still blocked")?;
        ensure!(fs::read(record)? == mismatch);
        for name in ["device.json", "network.pending", "wfp.pending", "wfp.json"] {
            identity::private_file(&File::open(directory.join(name))?)?;
        }
        Ok(())
    })();
    ensure!(fs::read(&parked)? == original);
    if record.try_exists()? {
        ensure!(fs::read(record)? == mismatch);
    }
    fs::rename(parked, record)?;
    identity::private_file(&File::open(record)?)?;
    ensure!(fs::read(record)? == original);
    rejected
}

fn workspace() -> Result<std::path::PathBuf> {
    crate::runner::guard("Windows")?;
    let mut work = None;
    for entry in fs::read_dir(identity::private_root()?)? {
        let entry = entry?;
        if entry.file_name() == "owner" {
            continue;
        }
        let name = entry.file_name();
        let id = name
            .to_str()
            .and_then(|n| n.strip_prefix("session-"))
            .context(INVALID)?;
        ensure!(
            entry.file_type()?.is_dir() && uuid::Uuid::parse_str(id)?.simple().to_string() == id
        );
        ensure!(work.replace(entry.path()).is_none());
    }
    let work = work.context("No live session")?;
    identity::private_directory(&work)?;
    Ok(work)
}

fn sharing(install: &Installation, ch: &mut Channel, client: u32, persistent: bool) -> Result<()> {
    use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ, FILE_SHARE_WRITE};
    crate::runner::guard("Windows")?;
    ensure!(generation()? == Generation::Upgrade);
    send(ch, "sharing")?;
    expect(ch, "active")?;
    let dir = workspace()?;
    let config = dir.join("config.yaml");
    ensure!(config.is_file() && !dir.join("network.pending").try_exists()?);
    let file = File::options()
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(dir.join(if persistent {
            "geoip.dat"
        } else {
            "mihomo.exe"
        }))?;
    identity::private_file(&file)?;
    let server = running(install)?;
    send(ch, "held")?;
    if persistent {
        expect(ch, "blocked")?;
        ensure!(!config.try_exists()? && workspace()? == dir);
        identity::private_file(&File::open(dir.join("device.json"))?)?;
        helper(install, client, Action::Repair, false)?;
        helper(install, client, Action::Uninstall, false)?;
        drop(file);
        send(ch, "unlocked")?;
    } else {
        // Start the overlap at the service's first deletion, independently
        // of the time spent on the controller check and process exit.
        let until = Instant::now() + Duration::from_secs(10);
        while config.try_exists()? {
            ensure!(Instant::now() < until, "Disabled core did not stop");
            std::thread::sleep(Duration::from_millis(10));
        }
        std::thread::sleep(Duration::from_millis(150));
        drop(file);
    }
    expect(ch, "clean")?;
    ensure!(running(install)? == server && fs::read_dir(identity::private_root()?)?.count() == 1);
    Ok(())
}

fn interrupt(
    install: &Installation,
    ch: &mut Channel,
    which: Loss,
    withhold_for: Option<u32>,
) -> Result<()> {
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use windows_sys::Win32::{Foundation::WAIT_OBJECT_0, System::Threading::*};

    crate::runner::guard("Windows")?;
    ensure!(adapter::enabled());
    send(ch, "interrupt")?;
    ch.reset(Duration::from_secs(50));
    let step: String = wire::read(ch, 1024)?;
    let core = step
        .strip_prefix("active ")
        .with_context(|| format!("Awaiting core: {step}"))?
        .parse::<u32>()?;
    let server = running(install)?;
    let _service = install.verify_server(server)?;
    ensure!(core > 4 && core != server);
    let image = workspace()?.join("mihomo.exe");
    identity::private_file(&File::open(&image)?)?;
    let record = image.with_file_name("wintun.json");
    identity::private_file(&File::open(&record)?)?;
    let held = if let Some(client) = withhold_for {
        ensure!(which == Loss::Core && matches!(adapter::selected(), Some(("adapter", _))));
        let file = File::options()
            .read(true)
            .share_mode(0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&record)?;
        identity::private_file(&file)?;
        ensure!(File::open(&record).is_err());
        Some((client, file))
    } else {
        None
    };
    let open = |pid: u32, expected: &Path, target: Loss| -> Result<OwnedHandle> {
        let mut access = PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE;
        if which == target {
            access |= PROCESS_TERMINATE;
        }
        // SAFETY: the retained process handle pins identity across validation
        // and termination. No operation uses the reported PID alone.
        unsafe {
            let handle = OpenProcess(access, 0, pid);
            if handle.is_null() {
                return Err(std::io::Error::last_os_error()).context("Open test process");
            }
            let handle = OwnedHandle::from_raw_handle(handle);
            identity::image(&handle, expected)?;
            Ok(handle)
        }
    };
    let child = open(core, &image, Loss::Core)?;
    let service = open(server, &install.helper(), Loss::Service)?;
    ensure!(running(install)? == server);
    let target = if which == Loss::Service {
        &service
    } else {
        &child
    };
    // SAFETY: only the above verified test processes on the disposable VM.
    unsafe {
        ensure!(TerminateProcess(target.as_raw_handle(), 1) != 0);
        ensure!(WaitForSingleObject(target.as_raw_handle(), 5000) == WAIT_OBJECT_0);
        ensure!(WaitForSingleObject(child.as_raw_handle(), 5000) == WAIT_OBJECT_0);
    }
    drop((child, service, _service));
    send(ch, "interrupted")?;
    if let Some((client, file)) = held {
        expect(ch, "blocked")?;
        ensure!(!image.with_file_name("config.yaml").try_exists()?);
        for name in ["device.json", "network.pending", "wfp.pending", "wfp.json"] {
            identity::private_file(&File::open(image.with_file_name(name))?)?;
        }
        helper(install, client, Action::Repair, false)?;
        helper(install, client, Action::Uninstall, false)?;
        ensure!(running(install)? == server && File::open(&record).is_err());
        drop(file);
        identity::private_file(&File::open(&record)?)?;
        challenge_record(install, ch, &record)?;
        ensure!(running(install)? == server);
        send(ch, "unlocked")?;
    }
    expect(ch, "recovered").inspect_err(|_| {
        // Only report presence bits for the disposable session we verified.
        if let Some(dir) = image.parent() {
            println!(
                "VM recovery: session={}, device={}, wintun={}, wfp={}, config={}, image={}",
                dir.exists(),
                dir.join("device.json").exists(),
                dir.join("wintun.json").exists(),
                dir.join("wfp.json").exists(),
                dir.join("config.yaml").exists(),
                image.exists()
            );
        }
    })
}

fn administrator() -> Result<(Installation, u32)> {
    crate::runner::guard("Windows")?;
    identity::elevated(false)?;
    let mut session = 0;
    // SAFETY: read only the session ID of this process.
    ensure!(unsafe { ProcessIdToSessionId(std::process::id(), &mut session) } != 0);
    ensure!(identity::active_session(session), "No active local console");
    let install = Installation::open(identity::test_account()?).context("Program Files ACL")?;
    let pin = std::hint::black_box(option_env!("JETCLASH_PACKAGED_SERVICE")).context("No pin")?;
    ensure!(pin == format!("jetclash-service:{}", install.service_hash));
    ensure!(Desktop::open(std::process::id()).is_err());
    Ok((install, session))
}

fn park(install: &Installation) -> Result<()> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::{Foundation::WAIT_OBJECT_0, System::Threading::WaitForSingleObject};

    let old = install.verify_server(running(install)?)?;
    let service = Service::open(true)?.context(INVALID)?;
    service.quiesce()?;
    // SAFETY: the original service process handle remains pinned here.
    ensure!(unsafe { WaitForSingleObject(old.as_raw_handle(), 10_000) } == WAIT_OBJECT_0);
    service.configure(None, true)?;
    ensure!(service.current(install)? && service.status()?.dwCurrentState == SERVICE_STOPPED);
    Ok(())
}

#[test]
#[ignore = "launches the installed desktop test on a disposable Windows VM"]
fn installed_desktop() -> Result<()> {
    crate::runner::fixture::desktop_only()?;
    let (install, session) = administrator()?;
    let data = install.root.join("service-data");
    ensure!(!data.try_exists()? && Service::open(true)?.is_none());
    let mut station = standard::Station::create(&install.owner)?;
    let (channel, process, client) =
        pipe::test_client(&install.owner, |name| standard::spawn(name, &mut station))?;
    let mut ch = Channel::new(channel, TIMEOUT);
    let desktop = Desktop::open(client)?;
    ensure!(desktop.session == session && desktop.owner == install.owner);
    crate::runner::desktop::run(&mut ch, |action| {
        ensure!(desktop.alive());
        if action == Action::Uninstall {
            ensure!(fs::read_dir(&data)?.count() == 1);
            running(&install)?;
        }
        helper(&install, client, action, true)?;
        if action == Action::Install {
            running(&install)?;
        }
        Ok(())
    })?;
    standard::exited(process)?;
    ensure!(Service::open(true)?.is_none() && !data.try_exists()?);
    ensure!(!install.root.join(".service-maintenance").try_exists()?);
    println!("PASS: desktop test exited and service removal was verified");
    Ok(())
}

#[test]
#[ignore = "installs a real LocalSystem service on a disposable, manually selected GitHub runner"]
fn installed_service() -> Result<()> {
    let generation = generation()?;
    let (install, session) = administrator()?;
    ensure!(std::env::current_exe()? == install.root.join("jetclash.exe"));
    if generation == Generation::Upgrade {
        let service = Service::open(true)?.context("Old registration")?;
        ensure!(service.status()?.dwCurrentState == SERVICE_STOPPED && !service.current(&install)?);
        ensure!(fs::read_dir(identity::private_root()?)?.count() == 1);
    } else {
        ensure!(!install.root.join("service-data").try_exists()? && Service::open(true)?.is_none());
    }
    helper(&install, std::process::id(), Action::Install, false)?;
    ensure!(Service::open(true)?.is_some() == (generation == Generation::Upgrade));
    println!("PASS: protected installation and elevated desktop rejected");
    let mut station = standard::Station::create(&install.owner)?;
    let (channel, process, client) =
        pipe::test_client(&install.owner, |name| standard::spawn(name, &mut station))?;
    let mut ch = Channel::new(channel, TIMEOUT);
    expect(&mut ch, "standard")?;
    let desktop = Desktop::open(client)?;
    ensure!(desktop.session == session && desktop.owner == install.owner);
    if generation == Generation::Upgrade {
        helper(&install, client, Action::Install, false)?;
        ensure!(verify_registration(&install).is_err());
        helper(&install, client, Action::Repair, true).context("Upgrade")?;
        verify_registration(&install)?;
        println!("PASS: upgrade rejected stale authorization and bound both new binaries");
    } else {
        helper(&install, client, Action::Install, true).context("Install")?;
    }
    if generation == Generation::Previous {
        send(&mut ch, "registered")?;
        expect(&mut ch, "ready")?;
        park(&install)?;
        send(&mut ch, "stopped")?;
        expect(&mut ch, "parked")?;
        standard::exited(process)?;
        let service = Service::open(true)?.context(INVALID)?;
        ensure!(service.current(&install)? && service.status()?.dwCurrentState == SERVICE_STOPPED);
        println!("PASS: previous generation idle and registered for upgrade");
        return Ok(());
    }
    let result = (|| -> Result<()> {
        let pid = running(&install)?;
        let original = install.verify_server(pid)?;
        let data = identity::private_root().context("Private workspace ACL")?;
        ensure!(data == install.root.join("service-data"));
        ensure!(fs::read_dir(&data)?.count() == 1);
        identity::private_file(&File::open(data.join("owner"))?).context("Owner lock ACL")?;
        send(&mut ch, "registered")?;
        expect(&mut ch, "ready")?;
        println!(
            "PASS: LocalSystem, medium-integrity desktop, protected ACL and authenticated pipe"
        );
        let service = Service::open(true)?.context("Missing service")?;
        let other = Installation::open("S-1-5-21-1-2-3-1002".into())?;
        ensure!(service.current(&other).is_err());
        let mut obsolete = Installation::open(install.owner.clone())?;
        obsolete.desktop_hash = "0".repeat(64);
        ensure!(!service.current(&obsolete)?);
        ensure!(service.start(&obsolete).is_err());
        ensure!(service.status()?.dwProcessId == pid);
        println!("PASS: foreign account and obsolete desktop grant rejected");
        service.quiesce()?;
        ensure!(!service.current(&install)?);
        service.configure(None, true)?;
        send(&mut ch, "stopped")?;
        expect(&mut ch, "busy")?;
        let active = running(&install)?;
        ensure!(active != pid);
        drop(original);
        let held = install.verify_server(active)?;
        helper(&install, client, Action::Repair, false).context("Reject busy repair")?;
        helper(&install, client, Action::Uninstall, false).context("Reject busy removal")?;
        ensure!(running(&install)? == active);
        send(&mut ch, "preserved")?;
        expect(&mut ch, "clean")?;
        ensure!(fs::read_dir(&data)?.count() == 1);
        println!("PASS: demand start, disabled service core, busy repair rejected and clean stop");
        if let Some((scope, cases)) = adapter::selected() {
            for case in cases {
                send(&mut ch, "adapter")?;
                expect(&mut ch, "released")?;
                ensure!(fs::read_dir(&data)?.count() == 1);
                case.report(wire::read(&mut ch, 1024)?)?;
            }
            println!("PASS: isolated {scope} matrix");
        }
        for case in adapter::takeover::selected() {
            send(&mut ch, "takeover")?;
            expect(&mut ch, "restored")?;
            ensure!(fs::read_dir(&data)?.count() == 1 && running(&install)? == active);
            case.report();
        }
        if adapter::enabled() {
            for armed in [false, true] {
                send(&mut ch, "terminate")?;
                expect(&mut ch, "recovered")?;
                ensure!(fs::read_dir(&data)?.count() == 1);
                println!("PASS: desktop termination and explicit recovery, armed={armed}");
            }
            for which in recovery::LOSSES {
                interrupt(&install, &mut ch, which, None)?;
                ensure!(fs::read_dir(&data)?.count() == 1);
                let current = running(&install)?;
                ensure!((current != active) == (which == Loss::Service));
                println!("PASS: {which:?} termination and verified cleanup");
            }
            if matches!(adapter::selected(), Some(("adapter", _))) {
                let server = running(&install)?;
                interrupt(&install, &mut ch, Loss::Core, Some(client))?;
                ensure!(running(&install)? == server && fs::read_dir(&data)?.count() == 1);
                println!(
                    "PASS: unreadable Wintun proof blocked cleanup and maintenance until explicit retry"
                );
                println!(
                    "PASS: missing and mismatched Wintun proof preserved the device and blocked new sessions"
                );
            }
        }
        let before_repair = running(&install)?;
        let _previous = install.verify_server(before_repair)?;
        if generation == Generation::Upgrade {
            sharing(&install, &mut ch, client, false).context("Transient image lock")?;
            sharing(&install, &mut ch, client, true).context("Persistent database lock")?;
            println!(
                "PASS: transient image lock cleared and persistent database lock required explicit recovery"
            );
            send(&mut ch, "lease")?;
            expect(&mut ch, "revoke")?;
            ensure!(running(&install)? == before_repair);
            service.configure(None, false)?;
            send(&mut ch, "revoked")?;
            expect(&mut ch, "restore")?;
            ensure!(service.status()?.dwProcessId == before_repair && !service.current(&install)?);
            service.configure(None, true)?;
            send(&mut ch, "restored")?;
            expect(&mut ch, "retired")?;
            ensure!(running(&install)? == before_repair && fs::read_dir(&data)?.count() == 1);
            println!("PASS: grant revocation stopped the core and retired the lease");
            let maintenance = File::options()
                .write(true)
                .create_new(true)
                .share_mode(0)
                .custom_flags(FILE_FLAG_DELETE_ON_CLOSE | FILE_FLAG_OPEN_REPARSE_POINT)
                .open(install.root.join(".service-maintenance"))?;
            helper(&install, client, Action::Repair, false).context("Competing maintenance")?;
            ensure!(running(&install)? == before_repair);
            drop(maintenance);
            // Model a former child that still holds the private workspace
            // lock. Neither a demand start nor maintenance may adopt it.
            service.quiesce()?;
            let held_owner = File::options()
                .read(true)
                .write(true)
                .share_mode(0)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .open(data.join("owner"))?;
            identity::private_file(&held_owner)?;
            service.configure(None, true)?;
            send(&mut ch, "contended")?;
            expect(&mut ch, "failed")?;
            helper(&install, client, Action::Repair, false).context("Repair with live owner")?;
            helper(&install, client, Action::Uninstall, false)
                .context("Uninstall with live owner")?;
            ensure!(
                service.status()?.dwCurrentState == SERVICE_STOPPED && service.current(&install)?
            );
            ensure!(fs::read_dir(&data)?.count() == 1);
            drop(held_owner);
            println!("PASS: failed demand start preserved the owner lock and registration");
            // Interrupt after disabling demand start. A probe must leave
            // the registration disabled until the explicit repair below.
            service.quiesce()?;
            send(&mut ch, "disabled")?;
            expect(&mut ch, "blocked")?;
            ensure!(
                service.status()?.dwCurrentState == SERVICE_STOPPED
                    && !service.current(&install)?
            );
        }
        helper(&install, client, Action::Repair, true).context("Repair")?;
        ensure!(running(&install)? != before_repair);
        drop(held);
        send(&mut ch, "repaired")?;
        expect(&mut ch, "verified")?;
        println!("PASS: verified repair via installed maintenance helper");
        if generation == Generation::Upgrade {
            println!("PASS: explicit repair restored an interrupted registration");
        }
        Ok(())
    })();
    if result.is_err() && report_cleanup().is_err() {
        println!("VM cleanup: workspace unavailable");
    }
    let removal = helper(&install, client, Action::Uninstall, true);
    result?;
    removal.context("Uninstall")?;
    send(&mut ch, "removed")?;
    expect(&mut ch, "done")?;
    standard::exited(process)?;
    ensure!(Service::open(true)?.is_none());
    ensure!(!install.root.join("service-data").try_exists()?);
    ensure!(!install.root.join(".service-maintenance").try_exists()?);
    println!("PASS: removed service and private workspace");
    Ok(())
}
