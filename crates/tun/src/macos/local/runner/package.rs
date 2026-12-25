//! Exercise the ZIP's signed executables from /Applications. The test
//! coordinator remains outside the bundle and never receives a grant.
use super::*;
use crate::runner::installed::{self, Probe};
use std::process::Stdio;

fn absent() -> Result<()> {
    ensure!(!job_loaded()?);
    for path in [DIR, PLIST, "/private/var/db/jetclash"] {
        ensure!(!exists(Path::new(path))?);
    }
    Ok(())
}

fn registered(grant: &Grant) -> Result<()> {
    ensure!(grant.current() && Installation::inspect()?.matches(grant) && job_loaded()?);
    ensure!(consent(false) == Status::Ready);
    // Only the actual desktop may connect, even if the test coordinator
    // knows the exact service pin.
    ensure!(channel(&grant.service) == -1);
    Ok(())
}

fn maintain(action: Action, pid: u32, uid: u32, pin: &str) -> Result<()> {
    let grant = Grant::from_bundle(pid.try_into()?, uid, pin)?;
    match action {
        Action::Install => absent()?,
        Action::Repair => {
            let old = Installation::inspect()?.grant.context(INVALID)?;
            ensure!(
                old.uid == uid
                    && old.current()
                    && old.desktop != grant.desktop
                    && old.service != grant.service
                    && old.sha256 != pin
            );
            execute(&bootstrap_for(Action::Install, &grant, pid)?, false)?;
            ensure!(old.current() && job_loaded()?);
        }
        Action::Uninstall => ensure!(grant.current()),
        Action::OpenSettings => anyhow::bail!(INVALID),
    }
    execute(&bootstrap_for(action, &grant, pid)?, true)?;
    ensure!(grant.current() == (action != Action::Uninstall));
    Ok(())
}

#[test]
#[ignore = "installs two verified application packages only on a disposable macOS VM"]
fn installed_package() -> Result<()> {
    let exe = Path::new(APP).join("Contents/MacOS/jetclash");
    let generation = installed::generation(&exe)?;
    let uid = fs::metadata("/dev/console")?.uid();
    // SAFETY: read-only comparison with the current console user.
    ensure!(local_build() && uid > 0 && uid == unsafe { libc::geteuid() });
    let pin = option_env!("JETCLASH_PACKAGED_SERVICE")
        .and_then(|s| s.strip_prefix("jetclash-service:"))
        .context(INVALID)?;
    let grant = Grant {
        desktop: code(Path::new(APP), false, 0, 0)?,
        service: code(Path::new(BUNDLED), true, 0, 0)?,
        uid,
        sha256: pin.to_owned(),
    };
    ensure!(digest(open(Path::new(BUNDLED), false)?)? == pin);
    if generation == Generation::Previous {
        absent()?;
    } else {
        ensure!(job_loaded()? && !grant.current());
    }
    let scratch = tempfile::tempdir()?;
    let unused = scratch.path().join("unused");
    installed::run(generation, |probe| {
        let mut child = Command::new(&exe)
            .args(probe.args())
            .current_dir(scratch.path())
            .env_clear()
            .env("HOME", scratch.path())
            .env("TMPDIR", scratch.path())
            .env("JETCLASH_HOME", &unused)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let result = (|| -> Result<()> {
            if let Some(action) = probe.action() {
                maintain(action, child.id(), uid, pin)?;
            }
            let end = Instant::now() + Duration::from_secs(80);
            let status = loop {
                if let Some(status) = child.try_wait()? {
                    break status;
                }
                ensure!(Instant::now() < end, "Packaged desktop timed out");
                std::thread::sleep(Duration::from_millis(50));
            };
            ensure!(
                status.code() == Some(probe.code() as i32),
                "Unexpected packaged exit: {status}"
            );
            ensure!(!unused.try_exists()?);
            match probe {
                Probe::Missing => absent()?,
                Probe::Ready => registered(&grant)?,
                _ => {}
            }
            Ok(())
        })();
        if result.is_err() {
            let _ = child.kill();
            let _ = child.wait();
        }
        result
    })?;
    if generation == Generation::Previous {
        registered(&grant)?;
        println!("PASS: first package left an idle registration for replacement");
    }
    Ok(())
}
