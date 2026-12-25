//! No test application or environment is installed in Program Files. A
//! separate coordinator performs the VM's administrator transactions.
use super::*;
use crate::runner::installed::{self, Probe};

pub(super) fn absent(install: &Installation) -> Result<()> {
    ensure!(Service::open(true)?.is_none());
    for name in ["service-data", ".service-maintenance"] {
        ensure!(!install.root.join(name).try_exists()?);
    }
    Ok(())
}

fn stale(install: &Installation) -> Result<()> {
    let service = Service::open(true)?.context("Old registration")?;
    ensure!(service.status()?.dwCurrentState == SERVICE_STOPPED && !service.current(install)?);
    ensure!(fs::read_dir(identity::private_root()?)?.count() == 1);
    Ok(())
}

#[test]
#[ignore = "installs two verified application packages only on a disposable Windows VM"]
fn installed_package() -> Result<()> {
    let generation = installed::generation(&identity::program_dir()?.join("jetclash.exe"))?;
    let (install, session) = administrator()?;
    if generation == Generation::Previous {
        absent(&install)?;
    } else {
        stale(&install)?;
    }
    let mut station = standard::Station::create(&install.owner)?;
    installed::run(generation, |probe| {
        // A stopped SCM registration can also report Ready. Require a live,
        // authenticated pipe probe against the same service process.
        let server = (probe == Probe::Ready)
            .then(|| running(&install))
            .transpose()?;
        let (process, pid) = standard::packaged(probe, &mut station)?;
        if let Some(action) = probe.action() {
            let desktop = Desktop::open(pid)?;
            ensure!(desktop.session == session && desktop.owner == install.owner);
            match action {
                Action::Install => absent(&install)?,
                Action::Repair => {
                    helper(&install, pid, Action::Install, false)?;
                    stale(&install)?;
                }
                Action::Uninstall => {
                    ensure!(fs::read_dir(identity::private_root()?)?.count() == 1);
                }
                Action::OpenSettings => bail!(INVALID),
            }
            ensure!(desktop.alive());
            helper(&install, pid, action, true)?;
        }
        standard::exit_code(process, 80_000, probe.code())?;
        ensure!(!install.root.join("unused").try_exists()?);
        if let Some(server) = server {
            ensure!(running(&install)? == server);
            let dir = identity::private_root()?;
            ensure!(fs::read_dir(&dir)?.count() == 1);
            identity::private_file(&File::open(dir.join("owner"))?)?;
        }
        if probe == Probe::Missing {
            absent(&install)?;
        }
        Ok(())
    })?;
    if generation == Generation::Previous {
        park(&install)?;
        println!("PASS: first package left an idle registration for replacement");
    }
    Ok(())
}
