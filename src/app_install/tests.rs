use super::*;

fn member_hashes(payload: &[u8]) -> std::collections::BTreeMap<PathBuf, String> {
    inventory::layout()
        .into_iter()
        .filter(|(_, dir)| !dir)
        .map(|(name, _)| {
            (
                Path::new(PACKAGE).join(name),
                jetclash_updates::digest(payload),
            )
        })
        .collect()
}

fn package(parent: &Path, payload: &[u8]) -> Result<PathBuf> {
    let path = parent.join(PACKAGE);
    for (name, dir) in inventory::layout() {
        if dir {
            fs::create_dir(path.join(name))?;
        } else {
            fs::write(path.join(name), payload)?;
        }
    }
    Ok(path)
}

fn fixture() -> Result<(tempfile::TempDir, Install, Stage, File)> {
    let temp = tempfile::tempdir()?;
    let parent = temp.path().canonicalize()?;
    let data = parent.join("data");
    fs::create_dir(&data)?;
    fs::write(data.join("state.json"), b"personal")?;
    let lock = File::create_new(data.join("app.lock"))?;
    lock.try_lock()?;
    let old = package(&parent, b"old")?;
    let installed = Install::inspect(&old.join(PROGRAM), &data, true)?;
    let stage = Stage::extract(&installed, |dir| {
        package(dir, b"new")?;
        Ok(member_hashes(b"new"))
    })?;
    Ok((temp, installed, stage, lock))
}

#[test]
fn extraction_checks_every_member_before_accepting_the_first_inventory() -> Result<()> {
    let (_temp, old, stage, _lock) = fixture()?;
    stage.verify(&stage.tree)?;
    for (name, dir) in inventory::layout() {
        if dir {
            continue;
        }
        let result = Stage::extract(&old, |dir| {
            let path = package(dir, b"new")?;
            let hashes = member_hashes(b"new");
            fs::write(path.join(&name), b"bad")?;
            Ok(hashes)
        });
        assert!(result.is_err(), "accepted changed {name:?}");
    }
    Ok(())
}

#[test]
fn replacing_the_stage_parent_cannot_authorize_a_swap_or_cleanup() -> Result<()> {
    let (_temp, old, stage, lock) = fixture()?;
    let parent = stage.parent()?.to_owned();
    let moved = parent.with_file_name("moved");
    fs::rename(&parent, &moved)?;
    fs::create_dir(&parent)?;
    fs::rename(moved.join(PACKAGE), &stage.path)?;
    assert_eq!(Tree::read(&stage.path, true)?, stage.tree);
    assert!(stage.verify(&stage.tree).is_err());
    assert!(
        replace(&old, &stage, lock, |exe| {
            assert_eq!(fs::read(exe)?, b"old");
            Ok(restart::Outcome::Ready)
        })
        .is_err()
    );
    drop(stage);
    assert_eq!(fs::read(parent.join(PACKAGE).join(PROGRAM))?, b"new");
    Ok(())
}

#[cfg(unix)]
#[test]
fn helper_liveness_tracks_exit_without_waiting() -> Result<()> {
    let mut prepared = Prepared {
        child: Some(Command::new("/bin/sleep").arg("5").spawn()?),
    };
    assert!(prepared.is_alive());
    let child = prepared.child.as_mut().unwrap();
    child.kill()?;
    child.wait()?;
    assert!(!prepared.is_alive());
    prepared.child.take();
    assert!(!prepared.is_alive());
    Ok(())
}

#[test]
fn bad_or_incomplete_handoff_cannot_commit() {
    fn send<T: Send>() {}
    send::<Prepared>();
    assert!(expect(&mut &READY[..], COMMIT).is_err());
    assert!(expect(&mut &COMMIT[..7], COMMIT).is_err());
    assert!(receive(&u32::MAX.to_le_bytes()[..]).is_err());
    let mut bad = Vec::new();
    for field in [&b"v99.0.0"[..], b"manifest", &[0; 64], b"zip"] {
        bad.extend((field.len() as u32).to_le_bytes());
        bad.extend(field);
    }
    assert!(receive(&bad[..]).is_err());
}

#[test]
fn only_new_relaunches_accept_an_exact_valid_session() -> Result<()> {
    let mut bytes = [b'c'; 16 + UpdateSession::SIZE];
    bytes[16] = 7;
    let mut legacy = &bytes[..];
    assert!(
        restart::read_challenge(&mut legacy, true)?
            .session
            .is_none()
    );
    assert_eq!(legacy, &bytes[16..]);
    let mut input = &bytes[..];
    let session = restart::read_challenge(&mut input, false)?.session.unwrap();
    assert!(session.tun() && input.is_empty());
    assert_eq!(&session.encode(), &bytes[16..]);
    for n in 0..bytes.len() {
        assert!(restart::read_challenge(&mut &bytes[..n], false).is_err());
    }
    bytes[16] = 4;
    assert!(restart::read_challenge(&mut &bytes[..], false).is_err());
    bytes[16] = 7;
    bytes[18] = 0;
    assert!(restart::read_challenge(&mut &bytes[..], false).is_err());
    Ok(())
}

#[cfg(unix)]
#[test]
fn only_the_installed_or_swapped_package_can_relaunch() -> Result<()> {
    let (_temp, old, stage, _lock) = fixture()?;
    let exe = old.path.join(PROGRAM);
    let previous = stage.path.join(PROGRAM);
    assert_eq!(platform::relaunch_bundle(&exe, &exe)?, old.path);
    assert_eq!(platform::relaunch_bundle(&previous, &exe)?, stage.path);
    for foreign in [
        exe.with_file_name("other"),
        old.parent().join("elsewhere").join(PACKAGE).join(PROGRAM),
        old.root
            .join(".jetclash-update-copy")
            .join(PACKAGE)
            .join(PROGRAM),
        previous.with_file_name("other"),
    ] {
        assert!(platform::relaunch_bundle(&foreign, &exe).is_err());
    }
    Ok(())
}

#[test]
fn rejects_mixed_portable_and_overlapping_layouts() -> Result<()> {
    let (_temp, old, stage, _lock) = fixture()?;
    let exe = old.path.join(PROGRAM);
    for root in [&old.path, old.parent(), exe.parent().unwrap()] {
        assert!(Install::inspect(&exe, root, false).is_err());
    }
    for name in [".portable", "JetClashData", "personal"] {
        let extra = exe.with_file_name(name);
        fs::write(&extra, b"keep")?;
        assert!(Install::inspect(&exe, &old.root, false).is_err());
        fs::remove_file(extra)?;
    }
    let dir = stage.path.parent().unwrap().to_owned();
    drop(stage);
    assert!(!dir.exists());
    assert_eq!(fs::read(exe)?, b"old");
    Ok(())
}

#[cfg(unix)]
#[test]
fn start_failure_rolls_back_and_only_restarts_original() -> Result<()> {
    let (_temp, old, stage, lock) = fixture()?;
    let mut attempts = Vec::new();
    let result = replace(&old, &stage, lock, |exe| {
        attempts.push(fs::read(exe)?);
        ensure!(attempts.len() == 2, "simulated start failure");
        Ok(restart::Outcome::Ready)
    });
    assert!(result.is_err());
    assert_eq!(attempts, [b"new", b"old"]);
    assert_eq!(Tree::read(&old.path, true)?, old.tree);
    assert_eq!(fs::read(old.root.join("state.json"))?, b"personal");
    Ok(())
}

#[cfg(unix)]
#[test]
fn success_preserves_the_data_directory_and_removes_backup() -> Result<()> {
    let (_temp, old, stage, lock) = fixture()?;
    replace(&old, &stage, lock, |exe| {
        assert_eq!(fs::read(exe)?, b"new");
        old.lock()?.try_lock()?;
        Ok(restart::Outcome::Ready)
    })?;
    assert!(!stage.path.exists());
    assert_eq!(fs::read(old.root.join("state.json"))?, b"personal");
    Ok(())
}

#[test]
fn changed_install_is_never_executed_or_removed() -> Result<()> {
    let (_temp, old, stage, lock) = fixture()?;
    fs::write(old.path.join(PROGRAM), b"changed")?;
    assert!(replace(&old, &stage, lock, |_| panic!()).is_err());
    assert_eq!(fs::read(old.path.join(PROGRAM))?, b"changed");
    Ok(())
}

#[test]
fn a_replaced_lock_does_not_authorize_an_exchange() -> Result<()> {
    let (_temp, old, stage, lock) = fixture()?;
    let path = old.root.join("app.lock");
    fs::rename(&path, old.root.join("old.lock"))?;
    File::create_new(&path)?;
    assert!(replace(&old, &stage, lock, |_| panic!()).is_err());
    assert_eq!(Tree::read(&old.path, true)?, old.tree);
    Ok(())
}

#[cfg(unix)]
#[test]
fn rollback_never_overwrites_an_intervening_change() -> Result<()> {
    let (_temp, old, stage, lock) = fixture()?;
    let backup = stage.path.clone();
    let result = replace(&old, &stage, lock, |exe| {
        fs::write(exe.with_file_name("personal"), b"keep")?;
        anyhow::bail!("simulated start failure")
    });
    assert!(result.is_err());
    drop(stage);
    assert_eq!(Tree::read(&backup, true)?, old.tree);
    assert_eq!(
        fs::read(old.path.join(PROGRAM).with_file_name("personal"))?,
        b"keep"
    );
    Ok(())
}

#[test]
fn changed_stage_is_never_installed_or_recursively_removed() -> Result<()> {
    let (_temp, old, stage, lock) = fixture()?;
    let file = stage.path.join("unexpected");
    fs::write(&file, b"keep")?;
    let mut restarted = false;
    assert!(
        replace(&old, &stage, lock, |exe| {
            assert_eq!(fs::read(exe)?, b"old");
            restarted = true;
            Ok(restart::Outcome::Ready)
        })
        .is_err()
    );
    assert!(restarted);
    drop(stage);
    assert_eq!(fs::read(file)?, b"keep");
    Ok(())
}

#[cfg(unix)]
#[test]
fn inconclusive_launch_preserves_both_packages() -> Result<()> {
    let (_temp, old, stage, lock) = fixture()?;
    let backup = stage.path.clone();
    assert!(replace(&old, &stage, lock, |_| Ok(restart::Outcome::Unknown)).is_err());
    assert_eq!(Tree::read(&old.path, true)?, stage.tree);
    drop(stage);
    assert_eq!(Tree::read(&backup, true)?, old.tree);
    Ok(())
}

#[cfg(unix)]
#[test]
fn stalled_startup_is_bounded_without_killing_the_app() -> Result<()> {
    let mut child = Command::new("/bin/sleep")
        .arg("5")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let result = restart::confirm(&mut child, vec![42; 16], Duration::from_millis(100));
    assert!(child.try_wait()?.is_none());
    child.kill()?;
    child.wait()?;
    assert_eq!(result?, restart::Outcome::Unknown);
    Ok(())
}

#[test]
fn extraction_and_inventory_errors_clean_only_release_members() -> Result<()> {
    let (_temp, old, _stage, _lock) = fixture()?;
    for fail_unpack in [true, false] {
        let mut scratch = PathBuf::new();
        let result = Stage::extract(&old, |dir| {
            scratch = dir.to_owned();
            let path = package(dir, b"new")?;
            fs::write(path.join(PROGRAM), b"")?;
            ensure!(!fail_unpack, "simulated extraction error");
            Ok(member_hashes(b"new"))
        });
        assert!(result.is_err());
        assert!(!scratch.exists());
    }
    let mut extra = PathBuf::new();
    let result = Stage::extract(&old, |dir| {
        extra = package(dir, b"new")?.join("personal");
        fs::write(&extra, b"keep")?;
        Ok(member_hashes(b"new"))
    });
    assert!(result.is_err());
    assert_eq!(fs::read(&extra)?, b"keep");
    assert!(!extra.with_file_name(PROGRAM).exists());
    Ok(())
}

#[cfg(unix)]
#[test]
fn release_directories_keep_private_modes_inside_private_stage() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let (_temp, old, _stage, _lock) = fixture()?;
    let mode =
        |path: &Path| -> io::Result<u32> { Ok(path.metadata()?.permissions().mode() & 0o777) };
    let inner = inventory::layout()
        .into_iter()
        .find(|(p, d)| *d && !p.as_os_str().is_empty())
        .unwrap()
        .0;
    for root_mode in [0o755, 0o700] {
        fs::set_permissions(&old.path, fs::Permissions::from_mode(root_mode))?;
        fs::set_permissions(old.path.join(&inner), fs::Permissions::from_mode(0o750))?;
        let installed = Install::inspect(&old.path.join(PROGRAM), &old.root, true)?;
        let stage = Stage::extract(&installed, |dir| {
            let path = package(dir, b"new")?;
            for (name, directory) in inventory::layout() {
                if directory {
                    fs::set_permissions(path.join(name), fs::Permissions::from_mode(0o700))?;
                }
            }
            Ok(member_hashes(b"new"))
        })?;
        assert_eq!(mode(stage.path.parent().unwrap())?, 0o700);
        assert_eq!(mode(&stage.path)?, root_mode);
        assert_eq!(mode(&stage.path.join(&inner))?, 0o750);
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn restart_requires_the_child_ack_even_after_half_a_second() -> Result<()> {
    for (script, succeeds) in [
        (
            "sleep 0.65; dd bs=16 count=1 2>/dev/null; exec sleep 5",
            true,
        ),
        ("sleep 0.65; exit 0", false),
        ("printf 0123456789abcdef; sleep 0.65", false),
    ] {
        let mut child = Command::new("/bin/sh")
            .args(["-c", script])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let start = Instant::now();
        let result = restart::confirm(&mut child, vec![42; 16], Duration::from_secs(4));
        if child.try_wait()?.is_none() {
            child.kill()?;
            child.wait()?;
        }
        assert!(start.elapsed() > Duration::from_millis(500));
        if succeeds {
            assert_eq!(result?, restart::Outcome::Ready);
        } else {
            assert!(result.is_err());
        }
    }
    Ok(())
}

#[cfg(windows)]
#[test]
fn helper_cleanup_requires_same_identity_and_bytes() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let dir = private_dir(&temp.path().canonicalize()?, ".jetclash-helper-")?;
    let path = dir.join(PROGRAM);
    fs::write(&path, b"original")?;
    let file = inventory::id(&path, false)?;
    let hash = inventory::hash(&path)?;
    fs::write(&path, b"changed")?;
    assert!(platform::remove_copy(&path, file, &hash).is_err());
    assert_eq!(fs::read(&path)?, b"changed");
    fs::rename(&path, dir.join("other"))?;
    fs::write(&path, b"original")?;
    assert!(platform::remove_copy(&path, file, &hash).is_err());
    platform::remove_copy(&path, inventory::id(&path, false)?, &hash)?;
    assert!(!path.exists());
    assert_eq!(fs::read(dir.join("other"))?, b"changed");
    Ok(())
}

#[cfg(unix)]
#[test]
fn symlink_and_hard_link_cannot_substitute_for_a_file() -> Result<()> {
    let (_temp, old, _stage, _lock) = fixture()?;
    let exe = old.path.join(PROGRAM);
    let state = old.root.join("state.json");
    fs::remove_file(&exe)?;
    std::os::unix::fs::symlink(&state, &exe)?;
    assert!(Install::inspect(&exe, &old.root, false).is_err());
    fs::remove_file(&exe)?;
    fs::hard_link(&state, &exe)?;
    assert!(Install::inspect(&exe, &old.root, false).is_err());
    assert_eq!(fs::read(state)?, b"personal");
    Ok(())
}

#[cfg(windows)]
#[test]
fn windows_cannot_move_the_installed_tree() -> Result<()> {
    let (_temp, old, stage, _lock) = fixture()?;
    assert!(platform::exchange(&old.path, &stage.path).is_err());
    assert_eq!(Tree::read(&old.path, true)?, old.tree);
    stage.verify(&stage.tree)
}

#[test]
fn manual_download_never_replaces_an_existing_file_or_publishes_a_cancelled_zip() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let name = "JetClash-v1.0.5-windows-x86_64";
    let save = |bytes: &[u8]| save_zip(dir.path(), name, bytes, || false);
    let old = save(b"existing")?;
    assert_eq!(old, dir.path().join(format!("{name}.zip")));
    let next = save(b"verified")?;
    assert_eq!(fs::read(old)?, b"existing");
    assert_eq!(fs::read(next)?, b"verified");
    let cancelled = std::cell::Cell::new(false);
    assert!(
        save_zip(dir.path(), "cancelled", b"partial", || cancelled
            .replace(true))
        .is_err()
    );
    assert_eq!(fs::read_dir(dir.path())?.count(), 2);
    Ok(())
}

#[cfg(unix)]
#[test]
fn cancelled_or_expired_handoff_reaps_a_helper_that_never_reads_or_replies() -> Result<()> {
    use nix::{
        errno::Errno,
        sys::wait::{WaitPidFlag, waitpid},
        unistd::Pid,
    };
    use std::os::unix::process::{CommandExt, ExitStatusExt};
    for (size, cancel) in [(8 << 20, false), (1, false), (8 << 20, true), (1, true)] {
        let mut child = Command::new("/bin/sleep")
            .arg("5")
            .process_group(0)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let begin = Instant::now();
        let short = Duration::from_millis(100);
        let preparation = Preparation {
            deadline: begin
                + if cancel {
                    Duration::from_secs(4)
                } else {
                    short
                },
            cancelled: &|| cancel && begin.elapsed() >= short,
        };
        let result = preparation.handshake(&mut child, move |input| {
            input.write_all(&vec![42; size])?;
            Ok(())
        });
        let err = result.unwrap_err().downcast::<io::Error>()?;
        assert_eq!(
            err.kind(),
            if cancel {
                io::ErrorKind::Interrupted
            } else {
                io::ErrorKind::TimedOut
            }
        );
        assert!(begin.elapsed() < Duration::from_secs(2));
        assert_eq!(
            waitpid(Pid::from_raw(child.id() as i32), Some(WaitPidFlag::WNOHANG)),
            Err(Errno::ECHILD),
            "the helper must already be reaped"
        );
        assert_eq!(child.try_wait()?.unwrap().signal(), Some(libc::SIGKILL));
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn ready_handoff_keeps_the_pipe_for_an_explicit_commit() -> Result<()> {
    use std::os::unix::process::CommandExt;
    let mut child = Command::new("/bin/sh")
        .args([
            "-c",
            r#"printf JCREADY1; test "$(dd bs=8 count=1 2>/dev/null)" = JCAPPLY1"#,
        ])
        .process_group(0)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let preparation = Preparation {
        deadline: Instant::now() + Duration::from_secs(3),
        cancelled: &|| false,
    };
    preparation.handshake(&mut child, |_| Ok(()))?;
    assert!(child.try_wait()?.is_none());
    child.stdin.take().unwrap().write_all(COMMIT)?;
    assert!(child.wait()?.success());
    Ok(())
}

#[cfg(target_os = "macos")]
#[test]
fn signature_check_rejects_cancelled_or_expired_preparations_before_launch() -> Result<()> {
    for cancelled in [false, true] {
        let preparation = Preparation {
            deadline: Instant::now(),
            cancelled: &|| cancelled,
        };
        let error = platform::signature(Path::new("missing"), &preparation).unwrap_err();
        let reason = error.downcast::<io::Error>()?.kind();
        assert_eq!(
            reason,
            if cancelled {
                io::ErrorKind::Interrupted
            } else {
                io::ErrorKind::TimedOut
            }
        );
    }
    Ok(())
}
