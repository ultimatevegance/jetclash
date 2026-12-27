//! Explicitly authorized TUN sessions. macOS and Windows use the verified
//! service core. Linux delegates device setup and keeps a user-owned core.
#[cfg(any(target_os = "macos", windows))]
macro_rules! msgid {
    ($en:literal $(,)?) => {
        $en
    };
}

#[cfg(any(target_os = "macos", windows))]
pub mod hosted;
#[cfg(all(test, any(target_os = "macos", windows)))]
mod runner;
#[cfg(windows)]
pub mod windows;
#[cfg(all(test, target_os = "macos"))]
#[path = "windows/acl.rs"]
mod windows_acl;
#[cfg(all(test, target_os = "macos"))]
#[path = "windows/snapshot.rs"]
mod windows_snapshot;
#[cfg(all(test, target_os = "macos"))]
#[path = "windows/scm/transition.rs"]
mod windows_transition;
#[cfg(windows)]
use windows as platform;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
#[path = "macos/installation.rs"]
pub mod mac_install;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(any(target_os = "macos", target_os = "linux"))]
mod utility;

#[cfg(target_os = "linux")]
use linux as platform;
#[cfg(target_os = "linux")]
pub use linux::daemon;
#[cfg(target_os = "macos")]
use macos as platform;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Install,
    OpenSettings,
    Repair,
    Uninstall,
}

/// `Ready` means the helper is available. It never attests a running tunnel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    NotInstalled,
    ApprovalRequired,
    Ready,
    NeedsRepair,
    Unsupported,
    Untrusted,
    /// The package and grant were verified, but this desktop session cannot
    /// use the helper. A confirmed revocation must remain available.
    Incompatible,
    Relocate,
    Busy,
    Cancelled,
    Failed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Options {
    pub ipv6: bool,
    pub mtu: u16,
}

/// The stable core accepts these names case-insensitively. Keep the spelling
/// used by the wire policy independent of the labels used by the editor.
pub fn stack_name(input: &str) -> Option<&'static str> {
    ["mixed", "gvisor", "system", "mips"]
        .into_iter()
        .find(|name| name.eq_ignore_ascii_case(input))
}

pub fn status() -> Status {
    #[cfg(any(target_os = "macos", target_os = "linux", windows))]
    return platform::status();
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    Status::Unsupported
}

/// Call only after the corresponding action has been approved explicitly.
pub fn manage(action: Action) -> Status {
    #[cfg(any(target_os = "macos", target_os = "linux", windows))]
    return platform::manage(action);
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    {
        let _ = action;
        Status::Unsupported
    }
}

#[cfg(target_os = "linux")]
mod lease;
#[cfg(target_os = "linux")]
pub use lease::{Session, device_name};
