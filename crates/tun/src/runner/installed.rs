//! External libtest coordinator only. Both programs in the installation
//! directory come from the verified ZIP. Neither has a test control channel.
use super::{Generation, guard};
use crate::Action;
use anyhow::{Context, Result, bail, ensure};
use sha2::{Digest, Sha256};
use std::{fs::File, path::Path};

pub(crate) fn generation(desktop: &Path) -> Result<Generation> {
    guard(if cfg!(windows) { "Windows" } else { "macOS" })?;
    ensure!(option_env!("JETCLASH_TEST_SCOPE") == Some("installed"));
    let generation =
        option_env!("JETCLASH_TEST_GENERATION").context("Missing package generation")?;
    ensure!(std::env::var("JETCLASH_TEST_GENERATION").as_deref() == Ok(generation));
    verify_desktop(desktop)?;
    match generation {
        "previous" => Ok(Generation::Previous),
        "upgrade" => Ok(Generation::Upgrade),
        _ => bail!("Invalid package generation"),
    }
}

pub(crate) fn verify_desktop(desktop: &Path) -> Result<()> {
    let pin = option_env!("JETCLASH_TEST_DESKTOP").context("Missing desktop pin")?;
    let mut digest = Sha256::new();
    ensure!(std::env::current_exe()? != desktop);
    std::io::copy(&mut File::open(desktop)?, &mut digest)?;
    ensure!(
        format!("{:x}", digest.finalize()) == pin,
        "Wrong packaged desktop"
    );
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Probe {
    Missing,
    Stale,
    Ready,
    Ordinary,
    Install,
    Repair,
    Remove,
}

impl Probe {
    // The packaged process can only observe maintenance. The external
    // coordinator invokes the verified helper with the VM's existing rights.
    pub(crate) fn args(self) -> &'static [&'static str] {
        match self {
            Self::Missing | Self::Stale | Self::Ready => &["--tun-service-status"],
            Self::Ordinary => &["--verify-install"],
            Self::Install | Self::Repair => &["--tun-service-status", "--wait-for=ready"],
            Self::Remove => &["--tun-service-status", "--wait-for=not-installed"],
        }
    }

    pub(crate) fn action(self) -> Option<Action> {
        match self {
            Self::Install => Some(Action::Install),
            Self::Repair => Some(Action::Repair),
            Self::Remove => Some(Action::Uninstall),
            _ => None,
        }
    }

    pub(crate) fn code(self) -> u32 {
        match self {
            Self::Missing => 10,
            Self::Stale => 12,
            _ => 0,
        }
    }
}

pub(crate) fn run(
    generation: Generation,
    mut invoke: impl FnMut(Probe) -> Result<()>,
) -> Result<()> {
    use Probe::*;
    let mut check = |steps: &[Probe]| -> Result<()> {
        for &step in steps {
            invoke(step).with_context(|| format!("Packaged {generation:?} desktop: {step:?}"))?;
        }
        Ok(())
    };
    match generation {
        Generation::Previous => {
            check(&[Missing, Install, Ready, Ordinary, Ready])?;
            println!("PASS: first package verified its service and ordinary core");
        }
        Generation::Upgrade => {
            check(&[Stale])?;
            println!("PASS: upgraded desktop rejected the old grant and required repair");
            check(&[Repair, Ready, Ordinary, Ready])?;
            println!("PASS: upgraded package verified the replacement service and ordinary core");
            check(&[Remove, Missing])?;
            println!("PASS: upgraded desktop verified service removal");
            check(&[Install, Ready, Ordinary, Ready])?;
            println!(
                "PASS: fresh installation of the new package verified service and ordinary core"
            );
            check(&[Remove, Missing])?;
            println!("PASS: service, authorization and private workspace removed");
        }
        Generation::Single => bail!("Expected two packaged builds"),
    }
    Ok(())
}

#[test]
fn only_external_maintenance_may_change_a_packaged_registration() -> Result<()> {
    use Probe::*;
    for (generation, expected) in [
        (
            Generation::Previous,
            &[Missing, Install, Ready, Ordinary, Ready][..],
        ),
        (
            Generation::Upgrade,
            &[
                Stale, Repair, Ready, Ordinary, Ready, Remove, Missing, Install, Ready, Ordinary,
                Ready, Remove, Missing,
            ],
        ),
    ] {
        let mut actual = Vec::new();
        run(generation, |probe| {
            ensure!(probe.args().len() == 1 + usize::from(probe.action().is_some()));
            ensure!(matches!(
                probe.args()[0],
                "--tun-service-status" | "--verify-install"
            ));
            actual.push(probe);
            Ok(())
        })?;
        assert_eq!(actual, expected);
        for fault in 0..expected.len() {
            let mut calls = 0;
            let result = run(generation, |_| {
                calls += 1;
                ensure!(calls != fault + 1);
                Ok(())
            });
            assert!(result.is_err() && calls == fault + 1);
        }
    }
    assert!(run(Generation::Single, |_| unreachable!()).is_err());
    Ok(())
}
