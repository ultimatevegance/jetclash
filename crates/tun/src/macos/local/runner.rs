//! Run only as the signed test client on a fresh, disposable macOS VM.
//! The VM already grants sudo. This does not test the administrator sheet.
use super::*;
use crate::runner::{
    Generation, adapter, generation,
    recovery::{self, Loss},
};
use anyhow::Context;
use std::{fs, os::unix::fs::MetadataExt, time::Instant};

mod package;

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
fn change_acl(invalidate: bool) -> Result<()> {
    crate::runner::guard("macOS")?;
    let record = Path::new(DIR).join(GRANT);
    let flag = if invalidate { "+a" } else { "-a" };
    let (code, _) = utility::run(
        Command::new("/usr/bin/sudo")
            .args(["-n", "/bin/chmod", flag, "everyone deny write"])
            .arg(&record),
        Duration::from_secs(5),
    )?;
    ensure!(code == 0, "Could not change the test grant ACL");
    Ok(())
}

fn changed_acl(grant: &Grant) -> Result<()> {
    ensure!(grant.current());
    change_acl(true)?;
    let result = (|| -> Result<()> {
        ensure!(!grant.current() && status() == Status::Untrusted && peer().is_err());
        maintenance(Action::Repair, grant, false)
    })();
    change_acl(false)?;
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

fn upgrade() -> Result<Grant> {
    let (grant, installed) = inspect().map_err(|_| anyhow::anyhow!("Upgraded identity"))?;
    let old = installed.grant.as_ref().context("Old service missing")?;
    ensure!(
        old.uid == grant.uid
            && old.desktop != grant.desktop
            && old.service != grant.service
            && old.sha256 != grant.sha256
            && old.current()
            && job_loaded()?
    );
    ensure!(status() == Status::NeedsRepair && peer().is_err());
    // Even knowing the old service pin must not let the new client in.
    ensure!(channel(&old.service) == -1 && channel(&grant.service) == -1);
    maintenance(Action::Install, &grant, false)?;
    maintenance(Action::Repair, old, false)?;
    ensure!(Installation::inspect()? == installed && old.current() && job_loaded()?);
    maintenance(Action::Repair, &grant, true)?;
    ready(&grant)?;
    ensure!(!old.current() && channel(&old.service) == -1);
    println!("PASS: upgrade rejected stale authorization and bound both new binaries");
    Ok(grant)
}

fn unloaded(grant: &Grant) -> Result<()> {
    // Reproduce the durable state after bootout but before an installer can
    // exchange the protected tree. Never disable or enable a background item.
    ready(grant)?;
    let (code, _) = utility::run(
        Command::new("/usr/bin/sudo").args(["-n", "/bin/launchctl", "bootout", "system", PLIST]),
        Duration::from_secs(10),
    )?;
    ensure!(code == 0 && grant.current() && !job_loaded()?);
    let state = status();
    ensure!(state == Status::NeedsRepair, "Unloaded job: {state:?}");
    maintenance(Action::Install, grant, false)?;
    ensure!(!job_loaded()?);
    maintenance(Action::Repair, grant, true)?;
    ready(grant)?;
    println!("PASS: explicit repair restored an interrupted registration");
    Ok(())
}

// An idle job may still have an administrator transaction in flight, or
// a former child holding the workspace lock. Use the OS BSD lock on each
// existing object, with no creation or unlink, before running the helper.
fn contended(grant: &Grant) -> Result<()> {
    crate::runner::guard("macOS")?;
    ensure!(generation()? == Generation::Upgrade);
    ready(grant)?;
    let prior = fs::metadata(DIR)?.ino();
    let plist = fs::metadata(PLIST)?.ino();
    for lock in ["/private/var/db/jetclash", "/private/var/db/jetclash/owner"] {
        for action in [Action::Repair, Action::Uninstall] {
            let script = format!("echo held\n{}", bootstrap(action, grant)?);
            let (code, output) = utility::run(
                Command::new("/usr/bin/sudo").args([
                    "-n",
                    "/usr/bin/lockf",
                    "-kns",
                    "-t",
                    "5",
                    lock,
                    "/bin/sh",
                    "-c",
                    &script,
                ]),
                Duration::from_secs(50),
            )?;
            ensure!(
                code == 1 && output == "held\n",
                "Contended {action:?}: {code}"
            );
            ensure!(fs::metadata(DIR)?.ino() == prior && fs::metadata(PLIST)?.ino() == plist);
            ready(grant)?;
        }
    }
    println!("PASS: maintenance and owner locks blocked repair and removal");
    Ok(())
}

// Make only this VM's sealed service directory temporarily immutable. The
// production uninstaller must restore the plist and job after bootout and
// unlink succeed but the directory rename fails. Hold the old file open
// so an early rejection cannot look like a successful rollback.
fn rollback(grant: &Grant) -> Result<()> {
    use std::os::macos::fs::MetadataExt as _;
    crate::runner::guard("macOS")?;
    ensure!(generation()? == Generation::Upgrade);
    ready(grant)?;
    let prior = protected(Path::new(DIR), true, Some(0o755))?.metadata()?;
    let old = protected(Path::new(PLIST), false, Some(0o644))?;
    ensure!(prior.st_flags() & libc::UF_IMMUTABLE == 0);
    let immutable = |set: bool| -> Result<()> {
        let now = protected(Path::new(DIR), true, Some(0o755))?.metadata()?;
        ensure!(now.dev() == prior.dev() && now.ino() == prior.ino());
        let flag = if set { "uchg" } else { "nouchg" };
        let (code, _) = utility::run(
            Command::new("/usr/bin/sudo").args(["-n", "/usr/bin/chflags", flag, DIR]),
            Duration::from_secs(5),
        )?;
        ensure!(code == 0, "Could not change the test directory flag");
        Ok(())
    };
    immutable(true)?;
    let rejected = maintenance(Action::Uninstall, grant, false);
    immutable(false)?;
    rejected?;
    ensure!(fs::metadata(DIR)?.st_flags() == prior.st_flags());
    ensure!(old.metadata()?.nlink() == 0 && fs::metadata(PLIST)?.ino() != old.metadata()?.ino());
    ready(grant)?;
    crate::runner::disabled_session(|| Ok(()))?;
    ready(grant)?;
    println!("PASS: failed uninstall restored the previous grant, job and service");
    Ok(())
}

fn interrupt(grant: &Grant, which: Loss, child: u32) -> Result<()> {
    crate::runner::guard("macOS")?;
    ensure!(adapter::enabled() && peer()? == *grant && job_loaded()? && status() == Status::Busy);
    let mut command = Command::new("/usr/bin/sudo");
    command.arg("-n");
    match which {
        Loss::Service => {
            command.args(["/bin/launchctl", "kill", "SIGKILL", LABEL]);
        }
        Loss::Core => {
            let (code, job) = utility::run(
                Command::new("/bin/launchctl").args(["print", LABEL]),
                Duration::from_secs(3),
            )?;
            let mut pids = job
                .lines()
                .filter_map(|line| line.trim().strip_prefix("pid = "));
            let parent = pids.next().context("Test daemon PID")?.parse::<u32>()?;
            ensure!(code == 0 && parent > 1 && pids.next().is_none());
            let parent = parent.to_string();
            // Scope both the check and the signal to the verified launchd
            // job's only root-owned child with this exact executable name.
            let filter = ["-P", &parent, "-u", "0", "-x", CORE];
            let (code, children) = utility::run(
                Command::new("/usr/bin/pgrep").args(filter),
                Duration::from_secs(3),
            )?;
            ensure!(
                code == 0 && children.trim() == child.to_string(),
                "Unexpected test child"
            );
            command.args(["/usr/bin/pkill", "-KILL"]).args(filter);
        }
    }
    let (code, _) = utility::run(&mut command, Duration::from_secs(5))?;
    ensure!(code == 0, "Could not interrupt test process");
    Ok(())
}

#[test]
#[ignore = "launches the installed desktop test on a disposable macOS VM"]
fn installed_desktop() -> Result<()> {
    use std::{
        os::{fd::OwnedFd, unix::net::UnixStream},
        process::Stdio,
    };
    crate::runner::fixture::desktop_only()?;
    ensure!(local_build() && !job_loaded()?);
    let uid = fs::metadata("/dev/console")?.uid();
    // SAFETY: only inspect our own effective user.
    ensure!(uid > 0 && uid == unsafe { libc::geteuid() });
    for path in [DIR, PLIST, "/private/var/db/jetclash"] {
        ensure!(!exists(Path::new(path))?);
    }
    let pin = option_env!("JETCLASH_PACKAGED_SERVICE")
        .and_then(|p| p.strip_prefix("jetclash-service:"))
        .context(INVALID)?;
    let (parent, child) = UnixStream::pair()?;
    let mut worker = Command::new(Path::new(APP).join("Contents/MacOS/jetclash"))
        .args([
            "--ignored",
            "--exact",
            "installed_desktop",
            "--test-threads=1",
            "--color=never",
        ])
        .env("JETCLASH_TEST_PARENT", std::process::id().to_string())
        .stdin(Stdio::from(OwnedFd::from(child)))
        .stdout(Stdio::null())
        .spawn()?;
    let pid = worker.id();
    let mut ch = crate::hosted::wire::Channel::new(parent, Duration::from_secs(10));
    let result = crate::runner::desktop::run(&mut ch, |action| {
        ensure!(worker.try_wait()?.is_none());
        let grant = Grant::from_bundle(pid.try_into()?, uid, pin)?;
        ensure!(grant.current() == (action == Action::Uninstall));
        execute(&bootstrap_for(action, &grant, pid)?, true)?;
        ensure!(job_loaded()? == (action == Action::Install));
        ensure!(grant.current() == (action == Action::Install));
        Ok(())
    });
    drop(ch);
    let status = worker.wait()?;
    result?;
    ensure!(status.success());
    for path in [DIR, PLIST, "/private/var/db/jetclash"] {
        ensure!(!exists(Path::new(path))?);
    }
    println!("PASS: desktop test exited and service removal was verified");
    Ok(())
}

#[test]
#[ignore = "installs a real LaunchDaemon on a disposable, manually selected GitHub runner"]
fn installed_service() -> Result<()> {
    crate::runner::guard("macOS")?;
    ensure!(local_build());
    let generation = generation()?;
    let grant = if generation == Generation::Upgrade {
        upgrade().context("Replace old service")?
    } else {
        ensure!(status() == Status::NotInstalled && !job_loaded()?);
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
        grant
    };
    if generation == Generation::Previous {
        ready(&grant)?;
        crate::runner::disabled_session(|| Ok(()))?;
        ready(&grant)?;
        println!("PASS: previous generation idle and registered for upgrade");
        return Ok(());
    }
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
            maintenance(Action::Uninstall, &grant, false).context("Reject busy removal")?;
            ensure!(fs::metadata(DIR)?.ino() == previous);
            Ok(())
        })?;
        println!("PASS: disabled service core, maintenance exclusion and clean stop");
        if generation == Generation::Upgrade {
            ready(&grant)?;
            recovery::revoked(Status::Untrusted, change_acl)?;
            ready(&grant)?;
            println!("PASS: grant revocation stopped the core and retired the lease");
            contended(&grant).context("Competing maintenance")?;
        }
        if let Some((scope, cases)) = adapter::selected() {
            for case in cases {
                ready(&grant)?;
                case.report(case.run()?)?;
            }
            println!("PASS: isolated {scope} matrix");
        }
        for case in adapter::takeover::selected() {
            ready(&grant)?;
            case.run()?;
            case.report();
        }
        if adapter::enabled() {
            for armed in [false, true] {
                ready(&grant)?;
                recovery::lost_desktop(armed)?;
                println!("PASS: desktop termination and explicit recovery, armed={armed}");
            }
            for which in recovery::LOSSES {
                ready(&grant)?;
                recovery::lost_process(which, |pid| interrupt(&grant, which, pid))?;
                println!("PASS: {which:?} termination and verified cleanup");
            }
        }
        ready(&grant)?;
        maintenance(Action::Repair, &grant, true).context("Repair")?;
        ready(&grant).context("Verify repaired job and XPC")?;
        ensure!(fs::metadata(DIR)?.ino() != previous);
        println!("PASS: repaired generation");
        if generation == Generation::Upgrade {
            unloaded(&grant)?;
            rollback(&grant).context("Restore a partially removed registration")?;
        }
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
