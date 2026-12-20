//! Local, unprivileged macOS smoke test of a verified temporary ZIP copy.
//! No maintenance commands, AppleScript, input injection or screen capture.
use super::{Window, run};
use crate::{mac_install, runner::installed, utility};
use anyhow::{Context, Result, ensure};
use std::{
    fs,
    os::unix::{fs::MetadataExt, process::ExitStatusExt},
    path::Path,
    process::{Child, Command, Stdio},
    time::Duration,
};

const PROFILE: &str = r#"(version 1)
(allow default)
(deny network-outbound (remote ip "*:*"))
(allow network-outbound (remote ip "localhost:*"))
(deny network-bind (local ip "*:*"))
(allow network-bind (local ip "localhost:*"))
(deny file-write*)
(allow file-write* (subpath (param "SCRATCH")) (literal "/dev/null"))
(deny process-exec)
(allow process-exec (literal (param "DESKTOP")) (literal (param "CORE")))"#;

struct Desktop<'a> {
    child: Child,
    exe: &'a Path,
    observer: &'a Path,
}

impl Desktop<'_> {
    fn observe(&self, action: &str) -> Result<i32> {
        let (code, _) = utility::run(
            Command::new(self.observer)
                .arg(self.child.id().to_string())
                .arg(self.exe)
                .arg(action),
            Duration::from_secs(5),
        )?;
        ensure!(
            code == 0 || (matches!(action, "visible" | "hidden") && code == 1),
            "Window {action}: {code}"
        );
        Ok(code)
    }
}

impl Window for Desktop<'_> {
    fn exited(&mut self) -> Result<Option<i32>> {
        Ok(self
            .child
            .try_wait()?
            .map(|status| status.code().unwrap_or(-status.signal().unwrap_or(1))))
    }
    fn visible(&self) -> Result<bool> {
        Ok(self.observe("visible")? == 0)
    }
    fn hidden(&self) -> Result<bool> {
        Ok(self.observe("hidden")? == 0)
    }
    fn quit(&self) -> Result<()> {
        self.observe("quit").map(drop)
    }
    fn kill(&mut self) -> Result<()> {
        Ok(self.child.kill()?)
    }
}

impl Drop for Desktop<'_> {
    fn drop(&mut self) {
        if self.child.try_wait().is_ok_and(|v| v.is_none()) && self.child.kill().is_ok() {
            let _ = self.child.wait();
        }
    }
}

#[test]
#[ignore = "opens a sandboxed, uninstalled macOS release copy via scripts/smoke-window.py"]
fn packaged_window() -> Result<()> {
    let root = std::env::current_dir()?.canonicalize()?;
    let meta = root.symlink_metadata()?;
    // SAFETY: read-only identity queries. Never launch from an installed path.
    let (uid, euid) = unsafe { (libc::getuid(), libc::geteuid()) };
    ensure!(
        option_env!("JETCLASH_TEST_SCOPE") == Some("window")
            && std::env::var("JETCLASH_TEST_SCOPE").as_deref() == Ok("window")
            && option_env!("JETCLASH_SERVICE_CI").is_none()
            && option_env!("JETCLASH_TEST_GENERATION").is_none()
            && option_env!("JETCLASH_TEST_TAKEOVER").is_none()
            && std::env::var_os("JETCLASH_SERVICE_CI").is_none()
            && std::env::var_os("JETCLASH_TEST_TAKEOVER").is_none()
            && std::env::var_os("JETCLASH_TEST_GENERATION").is_none()
            && std::env::var_os("GITHUB_ACTIONS").is_none()
            && uid == euid
            && uid > 0
            && fs::metadata("/dev/console")?.uid() == uid
            && meta.is_dir()
            && meta.uid() == uid
            && meta.mode() & 0o077 == 0
            && root
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("jetclash-window-"))
            && root.parent() == Some(std::env::temp_dir().canonicalize()?.as_path())
            && !root.starts_with("/Applications")
    );
    for path in [mac_install::APP, mac_install::DIR, mac_install::PLIST] {
        ensure!(!mac_install::exists(Path::new(path))?);
    }
    let app = root.join("JetClash.app");
    let exe = app.join("Contents/MacOS/jetclash");
    let core = exe.with_file_name("mihomo");
    let service = exe.with_file_name("jetclash-service");
    for path in [&exe, &core, &service] {
        ensure!(path.canonicalize()? == *path);
    }
    installed::verify_desktop(&exe)?;
    let pin = option_env!("JETCLASH_PACKAGED_SERVICE").context("No service pin")?;
    ensure!(
        format!(
            "jetclash-service:{}",
            mac_install::digest(fs::File::open(&service)?)?
        ) == pin
    );
    mac_install::code(&app, false, 0, 0)?;
    mac_install::code(&service, true, 0, 0)?;
    let observer = root.join("observe");
    let scratch = root.join("scratch");
    let home = scratch.join("data");
    fs::create_dir(&scratch)?;
    fs::create_dir(&home)?;
    ensure!(observer.is_file() && observer.canonicalize()? == observer);
    run(&home, || {
        let child = Command::new("/usr/bin/sandbox-exec")
            .args(["-D", &format!("SCRATCH={}", scratch.display())])
            .args(["-D", &format!("DESKTOP={}", exe.display())])
            .args(["-D", &format!("CORE={}", core.display())])
            .args(["-p", PROFILE])
            .arg(&exe)
            .current_dir(&scratch)
            .env_clear()
            .env("HOME", &scratch)
            .env("TMPDIR", &scratch)
            .env("JETCLASH_HOME", &home)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        Ok(Desktop {
            child,
            exe: &exe,
            observer: &observer,
        })
    })
}
