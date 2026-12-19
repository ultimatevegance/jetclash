//! `cargo test --test verify_install -- --include-ignored` with native engines.
use anyhow::Result;
use std::{fs, path::Path, process::Command};

fn check(base: &Path) -> Command {
    check_binary(base, Path::new(env!("CARGO_BIN_EXE_jetclash")))
}

fn check_binary(base: &Path, binary: &Path) -> Command {
    let mut cmd = Command::new(binary);
    cmd.arg("--verify-install")
        .current_dir(base)
        .env_remove("JETCLASH_VERIFY_CHILD")
        .env("JETCLASH_HOME", base.join("home"))
        .env("HOME", base)
        .env("USERPROFILE", base)
        .env("TMPDIR", base)
        .env("TEMP", base)
        .env("TMP", base);
    cmd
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
    for path in [alternate.as_path(), &bin.canonicalize()?] {
        let output = check_binary(tmp.path(), path).output()?;
        assert!(
            output.status.success(),
            "verification via {}",
            path.display()
        );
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
    assert!(base.join("home").read_dir()?.next().is_none());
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
