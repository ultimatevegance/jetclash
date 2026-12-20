//! Read-only service diagnostics for a standard user, including on machines
//! where the GPUI window cannot open. Never read the store or request a lease.
use anyhow::{Result, bail, ensure};
use jetclash_tun::Status;
use std::{
    env,
    io::Write,
    process::ExitCode,
    time::{Duration, Instant},
};

const SWITCH: &str = "--tun-service-status";
const USAGE: &str =
    "Usage: jetclash --tun-service-status [--wait-for=ready|--wait-for=not-installed]";

fn report(status: Status) -> (&'static str, u8) {
    match status {
        Status::Ready => ("ready", 0),
        Status::NotInstalled => ("not-installed", 10),
        Status::ApprovalRequired => ("approval-required", 11),
        Status::NeedsRepair => ("needs-repair", 12),
        Status::Unsupported => ("unsupported", 13),
        Status::Untrusted => ("untrusted", 14),
        Status::Incompatible => ("incompatible", 15),
        Status::Relocate => ("relocate", 16),
        Status::Busy => ("busy", 17),
        Status::Cancelled => ("cancelled", 18),
        Status::Failed => ("failed", 19),
    }
}

fn observe(
    target: Option<Status>,
    mut check: impl FnMut() -> Status,
    mut wait: impl FnMut() -> bool,
) -> (&'static str, u8) {
    loop {
        let status = check();
        let (label, code) = report(status);
        let Some(target) = target else {
            return (label, code);
        };
        if status == target {
            return (label, 0);
        }
        if matches!(status, Status::Unsupported | Status::Relocate) || !wait() {
            return (label, 1);
        }
    }
}

pub fn dispatch() -> Result<Option<ExitCode>> {
    let mut args = env::args_os().skip(1);
    if !args.next().is_some_and(|arg| arg == SWITCH) {
        return Ok(None);
    }
    let target = match args.next() {
        None => None,
        Some(arg) if arg == "--wait-for=ready" => Some(Status::Ready),
        Some(arg) if arg == "--wait-for=not-installed" => Some(Status::NotInstalled),
        _ => bail!(USAGE),
    };
    ensure!(args.next().is_none(), USAGE);
    jetclash::runtime::startup::require_desktop_user()?;
    let end = Instant::now() + Duration::from_secs(60);
    let (label, code) = observe(target, jetclash_tun::status, || {
        if end.saturating_duration_since(Instant::now()) < Duration::from_secs(1) {
            return false;
        }
        std::thread::sleep(Duration::from_secs(1));
        Instant::now() < end
    });
    // Windows GUI processes can have no console. The exit code is available
    // to the caller even if it did not supply a standard output handle.
    let _ = writeln!(std::io::stdout().lock(), "{label}");
    Ok(Some(code.into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use Status::*;

    #[test]
    fn one_probe_per_invocation_unless_explicitly_waiting() {
        for (status, label, code) in [
            (Ready, "ready", 0),
            (NotInstalled, "not-installed", 10),
            (ApprovalRequired, "approval-required", 11),
            (NeedsRepair, "needs-repair", 12),
            (Unsupported, "unsupported", 13),
            (Untrusted, "untrusted", 14),
            (Incompatible, "incompatible", 15),
            (Relocate, "relocate", 16),
            (Busy, "busy", 17),
            (Cancelled, "cancelled", 18),
            (Failed, "failed", 19),
        ] {
            assert_eq!(observe(None, || status, || panic!()), (label, code));
        }
    }

    #[test]
    fn waiting_requires_the_requested_state_and_stops_at_the_deadline() {
        for (before, after, label) in [
            (NotInstalled, Ready, "ready"),
            (NeedsRepair, Ready, "ready"),
            (Ready, NotInstalled, "not-installed"),
        ] {
            let mut states = [before, Busy, after].into_iter();
            assert_eq!(
                observe(Some(after), || states.next().unwrap(), || true),
                (label, 0)
            );
            assert_eq!(states.next(), None);
            assert_eq!(observe(Some(after), || before, || false).1, 1);
        }
        for status in [Unsupported, Relocate] {
            assert_eq!(observe(Some(Ready), || status, || panic!()).1, 1);
        }
    }
}
