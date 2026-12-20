//! Linux system service entry. The macOS helper is a separate signed launch daemon.
fn main() -> std::process::ExitCode {
    #[cfg(target_os = "linux")]
    if jetclash_tun::daemon().is_ok() {
        return std::process::ExitCode::SUCCESS;
    }
    std::process::ExitCode::FAILURE
}
