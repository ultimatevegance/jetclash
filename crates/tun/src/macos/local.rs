//! Direct distribution without a Developer ID. A system prompt authorizes a
//! single maintenance operation; installation never requests a TUN session.
use super::decode;
use crate::{Action, Status, mac_install::*, utility};
use anyhow::{Result, ensure};
use std::{ffi::c_int, path::Path, process::Command, time::Duration};

#[cfg(test)]
mod runner;

const INVALID: &str = "Unverified local TUN service";

unsafe extern "C" {
    fn jc_local_connect(hash: *const u8, channel: c_int) -> c_int;
}

pub(super) fn approved(grant: &Grant) -> bool {
    grant.current() && consent(false) == Status::Ready
}

pub(super) fn channel(hash: &[u8; 20]) -> i32 {
    // SAFETY: the bridge copies this pin and transfers an owned stream.
    unsafe { jc_local_connect(hash.as_ptr(), 1) }
}

fn inspect() -> Result<(Grant, Installation), Status> {
    if consent(false) == Status::Unsupported {
        return Err(Status::Unsupported);
    }
    let exe = std::env::current_exe().map_err(|_| Status::Untrusted)?;
    if exe != Path::new(APP).join("Contents/MacOS/jetclash") {
        return Err(Status::Relocate);
    }
    // SAFETY: read-only process identity queries.
    let (uid, euid, pid) = unsafe { (libc::getuid(), libc::geteuid(), libc::getpid()) };
    if uid == 0 || uid != euid {
        return Err(Status::Untrusted);
    }
    let pin = std::hint::black_box(option_env!("JETCLASH_PACKAGED_SERVICE"))
        .and_then(|pin| pin.strip_prefix("jetclash-service:"))
        .ok_or(Status::Untrusted)?;
    let grant = Grant::from_bundle(pid, uid, pin).map_err(|_| Status::Untrusted)?;
    let installed = Installation::inspect().map_err(|_| Status::Untrusted)?;
    if installed
        .grant
        .as_ref()
        .is_some_and(|prior| prior.uid != uid)
    {
        return Err(Status::Untrusted);
    }
    Ok((grant, installed))
}

pub(super) fn peer() -> Result<Grant> {
    let (grant, installation) = inspect().map_err(|_| anyhow::anyhow!(INVALID))?;
    ensure!(installation.matches(&grant) && approved(&grant), INVALID);
    Ok(grant)
}

fn state(grant: &Grant, installed: &Installation) -> Status {
    if installed.grant.is_none() {
        return Status::NotInstalled;
    }
    registration(grant, installed, consent(false), || {
        // SAFETY: the bridge only probes the pinned root Mach service.
        decode(unsafe { jc_local_connect(grant.service.as_ptr(), 0) })
    })
}

fn registration(
    grant: &Grant,
    installed: &Installation,
    consent: Status,
    probe: impl FnOnce() -> Status,
) -> Status {
    if installed.registered && consent == Status::ApprovalRequired {
        return consent;
    }
    if !installed.matches(grant) {
        return Status::NeedsRepair;
    }
    match consent {
        Status::Ready => probe(),
        Status::NotInstalled => Status::NeedsRepair,
        status => status,
    }
}

pub(super) fn status() -> Status {
    match inspect() {
        Ok((grant, installed)) => state(&grant, &installed),
        Err(status) => status,
    }
}

// Use the system authentication sheet. The application never handles a
// password, keeps an authorization reference or installs a setuid binary.
const PROMPT: &str = r#"on run argv
    try
        do shell script (item 1 of argv) with administrator privileges with prompt "JetClash TUN"
        return "completed"
    on error number n
        if n is -128 or n is -60006 or n is -60005 then return "cancelled"
        return "failed"
    end try
end run"#;

fn bootstrap(action: Action, grant: &Grant) -> Result<String> {
    bootstrap_for(action, grant, std::process::id())
}

fn bootstrap_for(action: Action, grant: &Grant, pid: u32) -> Result<String> {
    let action = match action {
        Action::Install => "--install",
        Action::Repair => "--repair",
        Action::Uninstall => "--uninstall",
        Action::OpenSettings => anyhow::bail!(INVALID),
    };
    let sha = &grant.sha256;
    ensure!(
        (2..=i32::MAX as u32).contains(&pid)
            && grant.uid != 0
            && grant.uid != u32::MAX
            && sha.len() == 64
            && sha
                .bytes()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
        INVALID
    );
    let desktop = grant
        .desktop
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    Ok(format!(
        "set -- {action} {pid} {} {desktop} {sha} {}\n{}",
        grant.uid,
        monotonic()? + 105,
        include_str!("bootstrap.sh")
    ))
}

fn may_prompt(action: Action, current: Status, installed: &Installation) -> bool {
    match action {
        Action::OpenSettings => false,
        Action::Install => current == Status::NotInstalled && installed.grant.is_none(),
        Action::Repair => {
            installed.grant.is_some() && matches!(current, Status::NeedsRepair | Status::Ready)
        }
        Action::Uninstall => installed.grant.is_some() && current != Status::Busy,
    }
}

pub(super) fn manage(action: Action) -> Status {
    let (grant, installed) = match inspect() {
        Ok(pair) => pair,
        Err(status) => return status,
    };
    let current = state(&grant, &installed);
    if action == Action::OpenSettings && current == Status::ApprovalRequired {
        return consent(true);
    }
    if !may_prompt(action, current, &installed) {
        return current;
    }
    let Ok(command) = bootstrap(action, &grant) else {
        return Status::Untrusted;
    };
    let result = utility::run(
        Command::new("/usr/bin/osascript").args(["-e", PROMPT, &command]),
        Duration::from_secs(135),
    );
    match result {
        Ok((0, text)) if text.trim() == "cancelled" => Status::Cancelled,
        Ok((0, text)) if text.trim() == "completed" => {
            let observed = status();
            if (action == Action::Uninstall) == (observed == Status::NotInstalled) {
                observed
            } else {
                Status::Failed
            }
        }
        _ => Status::Failed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn revoked_background_access_precedes_repair_and_does_not_probe_or_restart_the_job() {
        let current = Grant {
            uid: 501,
            desktop: [1; 20],
            service: [2; 20],
            sha256: "a".repeat(64),
        };
        let mut next = current.clone();
        next.desktop[0] ^= 1;
        let installed = Installation {
            registered: true,
            grant: Some(current.clone()),
        };
        let no_probe = || panic!("must not demand-start a disabled or obsolete service");
        for grant in [&current, &next] {
            let state = registration(grant, &installed, Status::ApprovalRequired, no_probe);
            assert_eq!(state, Status::ApprovalRequired);
            for action in [Action::Install, Action::Repair, Action::OpenSettings] {
                assert!(!may_prompt(action, state, &installed));
            }
            assert!(may_prompt(Action::Uninstall, state, &installed));
        }
        for status in [Status::Failed, Status::Unsupported, Status::Untrusted] {
            assert_eq!(registration(&current, &installed, status, no_probe), status);
            assert!(!may_prompt(Action::Repair, status, &installed));
        }
        let stale = registration(&next, &installed, Status::Ready, no_probe);
        assert_eq!(stale, Status::NeedsRepair);
        assert!(may_prompt(Action::Repair, stale, &installed));
        let busy = registration(&current, &installed, Status::Ready, || Status::Busy);
        assert_eq!(busy, Status::Busy);
        assert!(!may_prompt(Action::Repair, busy, &installed));
        assert!(!may_prompt(Action::Uninstall, busy, &installed));
    }

    #[test]
    fn only_closed_operations_and_validated_hashes_reach_the_authorization_sheet() -> Result<()> {
        let mut grant = Grant {
            uid: 502,
            desktop: [0xab; 20],
            service: [2; 20],
            sha256: "f".repeat(64),
        };
        assert!(bootstrap(Action::OpenSettings, &grant).is_err());
        for (action, flag) in [
            (Action::Install, "--install"),
            (Action::Repair, "--repair"),
            (Action::Uninstall, "--uninstall"),
        ] {
            let script = bootstrap(action, &grant)?;
            let args = script
                .lines()
                .next()
                .unwrap()
                .split_ascii_whitespace()
                .collect::<Vec<_>>();
            assert_eq!(args.len(), 8);
            assert_eq!(args[2], flag);
            assert_eq!(args[3], std::process::id().to_string());
            assert_eq!(args[4], "502");
            assert_eq!(args[5], "ab".repeat(20));
            assert_eq!(args[6], grant.sha256);
            assert!(args[7].parse::<u64>()? > monotonic()?);
            assert!(script.contains(BUNDLED));
            assert!(script.find("openssl dgst").unwrap() < script.find("/usr/bin/env -i").unwrap());
            // Parse only. Never invoke administrator approval or the installer.
            assert!(
                Command::new("/bin/sh")
                    .args(["-n", "-c", &script])
                    .status()?
                    .success()
            );
        }
        for bad in [
            "f".repeat(63),
            format!("{};", "0".repeat(63)),
            "x".repeat(64),
            "A".repeat(64),
        ] {
            grant.sha256 = bad;
            assert!(bootstrap(Action::Install, &grant).is_err());
        }
        Ok(())
    }
}
