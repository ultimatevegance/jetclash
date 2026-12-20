//! Manually dispatched disposable Windows VM. The elevated runner tests SCM
//! directly and must never authenticate as the interactive desktop.
use super::*;
use crate::windows::{identity::Desktop, probe};
use std::fs;
use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;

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

#[test]
#[ignore = "installs a real LocalSystem service on a disposable, manually selected GitHub runner"]
fn installed_service() -> Result<()> {
    crate::runner::guard("Windows")?;
    identity::elevated(false)?;
    let mut session = 0;
    // SAFETY: read only the session ID of this process.
    ensure!(unsafe { ProcessIdToSessionId(std::process::id(), &mut session) } != 0);
    println!(
        "Runner in foreground console: {}",
        identity::active_session(session)
    );
    let install = Installation::open(identity::test_account()?).context("Program Files ACL")?;
    ensure!(std::env::current_exe()? == install.root.join("jetclash.exe"));
    let pin = std::hint::black_box(option_env!("JETCLASH_PACKAGED_SERVICE")).context("No pin")?;
    ensure!(pin == format!("jetclash-service:{}", install.service_hash));
    ensure!(Desktop::open(std::process::id()).is_err());
    ensure!(!install.root.join("service-data").try_exists()? && Service::open(true)?.is_none());
    println!("PASS: protected installation and elevated desktop rejected");
    apply(&install, Action::Install, || {
        anyhow::bail!("Unexpected cleanup")
    })
    .context("Install")?;
    let result = (|| -> Result<()> {
        let pid = running(&install)?;
        let original = install.verify_server(pid)?;
        let data = identity::private_root().context("Private workspace ACL")?;
        ensure!(data == install.root.join("service-data"));
        ensure!(fs::read_dir(&data)?.count() == 1);
        identity::private_file(&File::open(data.join("owner"))?).context("Owner lock ACL")?;
        println!("PASS: demand start, LocalSystem identity, private ACL and pipe refusal");
        let service = Service::open(true)?.context("Missing service")?;
        let other = Installation::open("S-1-5-21-1-2-3-1002".into())?;
        ensure!(service.current(&other).is_err());
        let mut obsolete = Installation::open(install.owner.clone())?;
        obsolete.desktop_hash = "0".repeat(64);
        ensure!(!service.current(&obsolete)?);
        ensure!(service.start(&obsolete).is_err());
        ensure!(service.status()?.dwProcessId == pid);
        println!("PASS: foreign account and obsolete desktop grant rejected");
        apply(&install, Action::Repair, || {
            ensure!(service.status()?.dwCurrentState == SERVICE_STOPPED);
            ensure!(!service.current(&install)?);
            Ok(())
        })
        .context("Repair")?;
        ensure!(running(&install)? != pid);
        drop(original);
        println!("PASS: stopped, disabled and repaired the same SCM registration");
        Ok(())
    })();
    let removal = apply(&install, Action::Uninstall, || {
        let root = identity::private_root()?;
        identity::private_file(&File::open(root.join("owner"))?)?;
        fs::remove_file(root.join("owner"))?;
        fs::remove_dir(root)?;
        Ok(())
    });
    result?;
    removal.context("Uninstall")?;
    ensure!(Service::open(true)?.is_none());
    ensure!(!install.root.join("service-data").try_exists()?);
    ensure!(!install.root.join(".service-maintenance").try_exists()?);
    println!("PASS: removed service and private workspace");
    Ok(())
}
