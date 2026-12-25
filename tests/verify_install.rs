//! `cargo test --test verify_install -- --include-ignored` with native engines.
use anyhow::Result;
use std::{fs, path::Path, process::Command};

fn check(base: &Path) -> Command {
    check_binary(base, Path::new(env!("CARGO_BIN_EXE_jetclash")))
}

fn check_binary(base: &Path, binary: &Path) -> Command {
    let mut cmd = Command::new(binary);
    // Match the extracted-package runner's minimal environment.
    cmd.env_clear();
    #[cfg(windows)]
    cmd.env("SystemRoot", std::env::var_os("SystemRoot").unwrap());
    cmd.arg("--verify-install")
        .current_dir(base)
        .env("JETCLASH_HOME", base.join("home"))
        .env("HOME", base)
        .env("USERPROFILE", base)
        .env("TMPDIR", base)
        .env("TEMP", base)
        .env("TMP", base);
    cmd
}

#[cfg(any(target_os = "macos", windows))]
#[test]
fn service_diagnostics_reject_operations_and_paths_before_opening_the_store() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    for args in [
        &["--install"][..],
        &["--repair"],
        &["--uninstall"],
        &["--wait-for=active"],
        &["--wait-for=ready", "--wait-for=not-installed"],
        &["--wait-for=not-installed", "private.yaml"],
        &["--verify-install"],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_jetclash"))
            .arg("--tun-service-status")
            .args(args)
            .current_dir(tmp.path())
            .env("JETCLASH_HOME", tmp.path().join("private"))
            .output()?;
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert_eq!(
            String::from_utf8(output.stderr)?.trim(),
            "Error: Usage: jetclash --tun-service-status [--wait-for=ready|--wait-for=not-installed]"
        );
        assert!(tmp.path().read_dir()?.next().is_none());
    }
    Ok(())
}

#[cfg(target_os = "macos")]
#[test]
#[ignore = "requires the verified native Mihomo executable"]
fn supervisor_accepts_launch_through_directory_alias() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let bin = Path::new(env!("CARGO_BIN_EXE_jetclash"));
    let alias = tmp.path().join("alias");
    std::os::unix::fs::symlink(bin.parent().unwrap(), &alias)?;
    let alternate = alias.join(bin.file_name().unwrap());
    assert_ne!(alternate, bin);
    assert_eq!(alternate.canonicalize()?, bin.canonicalize()?);
    let link = tmp.path().join("jetclash");
    std::os::unix::fs::symlink(bin, &link)?;
    // The debug fallback can hide a lookup relative to the alias. A partial
    // engines directory beside the link must never override the real install.
    fs::create_dir(tmp.path().join("engines"))?;
    fs::write(tmp.path().join("engines/mihomo"), b"")?;
    for path in [alternate.as_path(), &link, &bin.canonicalize()?] {
        let output = check_binary(tmp.path(), path).output()?;
        assert!(output.status.success(), "verification via executable alias");
        assert!(output.stderr.is_empty());
    }
    Ok(())
}

#[test]
fn rejects_arguments_and_preexisting_worker_home() -> Result<()> {
    let tmp = tempfile::Builder::new()
        .prefix("jetclash-verify-")
        .tempdir()?;
    let base = tmp.path().canonicalize()?;
    let extra = check(&base).arg("unexpected").output()?;
    assert!(!extra.status.success() && extra.stdout.is_empty());
    assert!(base.read_dir()?.next().is_none());
    fs::create_dir(base.join("home"))?;
    let forged = check(&base).env("JETCLASH_VERIFY_CHILD", "1").output()?;
    assert!(!forged.status.success() && forged.stdout.is_empty());
    assert_eq!(
        String::from_utf8(forged.stderr)?.trim(),
        "Error: JetClash verification: isolation"
    );
    assert!(base.join("home").read_dir()?.next().is_none());
    Ok(())
}

#[test]
fn rejects_each_mismatched_worker_directory_without_disclosing_it() -> Result<()> {
    let tmp = tempfile::Builder::new()
        .prefix("jetclash-verify-")
        .tempdir()?;
    let base = tmp.path().canonicalize()?;
    for key in [
        "HOME",
        "USERPROFILE",
        "TMPDIR",
        "TMP",
        "TEMP",
        "JETCLASH_HOME",
    ] {
        let output = check(&base)
            .env("JETCLASH_VERIFY_CHILD", "1")
            .env(key, base.join("private-directory"))
            .output()?;
        assert!(
            !output.status.success() && output.stdout.is_empty(),
            "{key}"
        );
        assert_eq!(
            String::from_utf8(output.stderr)?.trim(),
            "Error: JetClash verification: isolation"
        );
        assert!(base.read_dir()?.next().is_none());
    }
    Ok(())
}

#[cfg(windows)]
#[test]
#[ignore = "requires the verified native Mihomo executable"]
fn accepts_a_verbatim_worker_home_with_a_normalized_working_directory() -> Result<()> {
    let tmp = tempfile::Builder::new()
        .prefix("jetclash-verify-")
        .tempdir()?;
    let base = tmp.path().canonicalize()?;
    let output = check(&base)
        .current_dir(tmp.path())
        .env("JETCLASH_VERIFY_CHILD", "1")
        .output()?;
    assert!(output.status.success());
    assert!(output.stdout.is_empty() && output.stderr.is_empty());
    assert!(base.read_dir()?.next().is_none());
    Ok(())
}

#[test]
#[ignore = "requires the verified native Mihomo executable"]
fn runs_headless_without_using_inherited_home() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let base = tmp.path();
    fs::write(base.join("home"), b"untouched")?;
    let output = check(base).output()?;
    assert!(output.status.success());
    assert_eq!(
        String::from_utf8(output.stdout)?.trim(),
        format!("JetClash verified Mihomo {}", jetclash_updates::BUNDLED)
    );
    assert!(output.stderr.is_empty());
    assert_eq!(fs::read(base.join("home"))?, b"untouched");
    assert_eq!(base.read_dir()?.count(), 1);
    Ok(())
}
