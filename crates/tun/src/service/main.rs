//! Installed privileged helper. No interactive launch, generic command, path
//! or config-file arguments exist on the service interface.
#![cfg_attr(all(windows, not(test)), windows_subsystem = "windows")]
#[cfg(any(target_os = "macos", windows))]
mod api;
#[cfg(any(target_os = "macos", windows))]
mod assets;
#[cfg(any(target_os = "macos", windows))]
mod host;
#[cfg(all(test, target_os = "macos"))]
mod isolated;
#[cfg(any(target_os = "macos", windows))]
mod network;
#[cfg(target_os = "macos")]
#[path = "darwin.rs"]
mod platform;
#[cfg(windows)]
mod windows;
#[cfg(all(test, target_os = "macos"))]
#[path = "windows/filter_snapshot.rs"]
mod windows_filters;
#[cfg(all(test, target_os = "macos"))]
#[path = "windows/ownership.rs"]
mod windows_ownership;
#[cfg(windows)]
use windows as platform;

fn main() -> std::process::ExitCode {
    #[cfg(any(target_os = "macos", windows))]
    {
        // Never include command lines, file paths, profiles or responses in
        // platform event logs, including errors from third-party libraries.
        std::panic::set_hook(Box::new(|_| {}));
        if platform::run().is_ok() {
            return std::process::ExitCode::SUCCESS;
        }
    }
    std::process::ExitCode::FAILURE
}
