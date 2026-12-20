//! Run only as the signed test client on a fresh, disposable macOS VM.
//! The VM already grants sudo. This does not test the administrator sheet.
use super::*;
use crate::runner::adapter;
use anyhow::Context;
use std::{fs, os::unix::fs::MetadataExt, time::Instant};

fn maintenance(action: Action, grant: &Grant, success: bool) -> Result<()> {
    let script = bootstrap(action, grant)?;
    execute(&script, success).with_context(|| format!("Maintenance: {action:?}"))
}

fn execute(script: &str, success: bool) -> Result<()> {
    let (code, _) = utility::run(
        Command::new("/usr/bin/sudo").args(["-n", "/bin/sh", "-c", script]),
        Duration::from_secs(50),
    )?;
    ensure!(
        (code == 0) == success,
        "Unexpected maintenance result: {code}"
    );
    Ok(())
}

fn expired(grant: &Grant) -> Result<()> {
    let script = bootstrap(Action::Install, grant)?;
    let (line, script) = script.split_once('\n').context("Missing bootstrap")?;
    let (args, _) = line.rsplit_once(' ').context("Missing deadline")?;
    execute(&format!("{args} 0\n{script}"), false)?;
    ensure!(status() == Status::NotInstalled && !job_loaded()?);
    ensure!(!exists(Path::new("/private/var/db/jetclash"))?);
    Ok(())
}

// The only extra ACL in this fixture *denies* writes. Even this conservative
// change must invalidate the grant. Remove exactly the entry we added.
fn changed_acl(grant: &Grant) -> Result<()> {
    ensure!(grant.current());
    let record = Path::new(DIR).join(GRANT);
    let chmod = |flag: &str| -> Result<()> {
        let (code, _) = utility::run(
            Command::new("/usr/bin/sudo")
                .args(["-n", "/bin/chmod", flag, "everyone deny write"])
                .arg(&record),
            Duration::from_secs(5),
        )?;
        ensure!(code == 0, "Could not change the test grant ACL");
        Ok(())
    };
    chmod("+a")?;
    let result = (|| -> Result<()> {
        ensure!(!grant.current() && status() == Status::Untrusted && peer().is_err());
        maintenance(Action::Repair, grant, false)
    })();
    chmod("-a")?;
    result?;
    ready(grant)?;
    Ok(())
}

fn ready(grant: &Grant) -> Result<()> {
    let installed = Installation::inspect()?;
    ensure!(installed.matches(grant) && job_loaded()? && grant.current());
    let end = Instant::now() + Duration::from_secs(15);
    loop {
        let observed = state(grant, &installed);
        if observed == Status::Ready {
            break;
        }
        ensure!(
            Instant::now() < end,
            "System consent: {:?}, service state: {observed:?}",
            consent(false)
        );
        std::thread::sleep(Duration::from_millis(250));
    }
    ensure!(peer()? == *grant);
    Ok(())
}

#[test]
#[ignore = "installs a real LaunchDaemon on a disposable, manually selected GitHub runner"]
fn installed_service() -> Result<()> {
    crate::runner::guard("macOS")?;
    ensure!(local_build() && status() == Status::NotInstalled && !job_loaded()?);
    let (grant, _) = inspect().map_err(|_| anyhow::anyhow!("Test client identity"))?;
    ensure!(fs::metadata("/dev/console")?.uid() == grant.uid);
    ensure!(!exists(Path::new("/private/var/db/jetclash"))?);
    expired(&grant).context("Reject expired authorization")?;
    println!("PASS: expired installation rejected before registration");
    let mut wrong = grant.clone();
    wrong.desktop[0] ^= 1;
    maintenance(Action::Install, &wrong, false).context("Reject incorrect desktop hash")?;
    ensure!(status() == Status::NotInstalled && !job_loaded()?);
    println!("PASS: unapproved desktop rejected before installation");
    maintenance(Action::Install, &grant, true).context("Install")?;
    let result = (|| -> Result<()> {
        ready(&grant).context("Verify installed job, consent and XPC")?;
        let previous = fs::metadata(DIR)?.ino();
        let mut wrong = grant.service;
        wrong[0] ^= 1;
        ensure!(channel(&wrong) == -1);
        println!("PASS: protected install, system consent, demand start and mutual XPC");
        changed_acl(&grant).context("Untrusted authorization record")?;
        ensure!(fs::metadata(DIR)?.ino() == previous);
        println!("PASS: unexpected ACL blocked use and replacement of the grant");
        crate::runner::disabled_session(|| {
            ensure!(status() == Status::Busy);
            maintenance(Action::Repair, &grant, false).context("Reject busy repair")?;
            ensure!(fs::metadata(DIR)?.ino() == previous);
            Ok(())
        })?;
        println!("PASS: disabled service core, maintenance exclusion and clean stop");
        if let Some((scope, cases)) = adapter::selected() {
            for case in cases {
                ready(&grant)?;
                case.run()?;
                println!("PASS: {case:?}");
            }
            println!("PASS: isolated {scope} matrix");
        }
        if adapter::enabled() {
            for armed in [false, true] {
                ready(&grant)?;
                crate::runner::recovery::lost_desktop(armed)?;
                println!("PASS: desktop termination and explicit recovery, armed={armed}");
            }
        }
        ready(&grant)?;
        maintenance(Action::Repair, &grant, true).context("Repair")?;
        ready(&grant).context("Verify repaired job and XPC")?;
        ensure!(fs::metadata(DIR)?.ino() != previous);
        println!("PASS: repaired generation");
        Ok(())
    })();
    let removal = maintenance(Action::Uninstall, &grant, true);
    result?;
    removal.context("Uninstall")?;
    ensure!(status() == Status::NotInstalled && !job_loaded()?);
    for name in [DIR, PLIST, "/private/var/db/jetclash"] {
        ensure!(!exists(Path::new(name))?);
    }
    println!("PASS: unregistered and removed service, assets and journals");
    Ok(())
}
