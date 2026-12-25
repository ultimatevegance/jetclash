use super::{platform::LaunchFile, *};
use crate::data::{atomic_write, private_dir};
use std::{
    io::Write,
    os::unix::{
        fs::{PermissionsExt, symlink},
        net::UnixStream,
    },
};

fn fixture() -> Result<(tempfile::TempDir, PathBuf, LaunchFile)> {
    let scratch = tempfile::tempdir()?;
    let dir = scratch.path().join("runtime");
    private_dir(&dir)?;
    atomic_write(&scratch.path().join("app.lock"), b"")?;
    let path = dir.join("config.yaml");
    atomic_write(&path, b"original")?;
    let launch = LaunchFile::pin(&dir, fs::symlink_metadata(path)?)?.context("missing lock")?;
    Ok((scratch, dir, launch))
}

#[test]
fn retire_only_original_with_exclusive_lock() -> Result<()> {
    let (scratch, dir, launch) = fixture()?;
    let service = scratch.path().join("service");
    private_dir(&service)?;
    let other = service.join("config.yaml");
    atomic_write(&other, b"service")?;
    assert!(LaunchFile::pin(&service, fs::symlink_metadata(&other)?).is_err());
    let path = dir.join("config.yaml");
    let lock = fs::File::open(scratch.path().join("app.lock"))?;
    lock.try_lock()?;
    // Model a concurrent fork holding a copy of the descriptor until exec.
    let _inherited = lock.try_clone()?;
    let blocked = launch.retire(&dir).unwrap_err();
    assert!(matches!(
        blocked.downcast_ref::<fs::TryLockError>(),
        Some(fs::TryLockError::WouldBlock)
    ));
    assert!(path.is_file());
    // Closing one descriptor need not release a shared open file description.
    lock.unlock()?;
    LaunchFile::pin(&dir, fs::symlink_metadata(&path)?)?
        .context("lock")?
        .retire(&dir)?;
    assert!(!path.try_exists()? && other.is_file());
    Ok(())
}

#[test]
fn replacement_and_in_place_edits_survive() -> Result<()> {
    let (_scratch, dir, launch) = fixture()?;
    let path = dir.join("config.yaml");
    atomic_write(&path, b"new plan")?;
    assert!(launch.retire(&dir).is_err());
    assert!(fs::read(&path)? == b"new plan");
    let launch = LaunchFile::pin(&dir, fs::symlink_metadata(&path)?)?.context("lock")?;
    fs::write(&path, b"changed in place")?;
    assert!(launch.retire(&dir).is_err());
    assert!(fs::read(path)? == b"changed in place");
    Ok(())
}

#[test]
fn links_and_replaced_paths_survive() -> Result<()> {
    let (scratch, dir, launch) = fixture()?;
    let path = dir.join("config.yaml");
    let target = scratch.path().join("other");
    fs::hard_link(&path, &target)?;
    assert!(launch.retire(&dir).is_err());
    fs::remove_file(&target)?;
    let launch = LaunchFile::pin(&dir, fs::symlink_metadata(&path)?)?.context("lock")?;
    fs::rename(&path, &target)?;
    symlink(&target, &path)?;
    assert!(launch.retire(&dir).is_err());
    assert!(path.is_symlink() && target.is_file());
    assert!(LaunchFile::pin(&dir, fs::metadata(&target)?).is_err());

    let (scratch, dir, launch) = fixture()?;
    let moved = scratch.path().join("service");
    fs::rename(&dir, &moved)?;
    symlink(&moved, &dir)?;
    assert!(launch.retire(&dir).is_err());
    assert!(moved.join("config.yaml").is_file());

    let (scratch, dir, launch) = fixture()?;
    atomic_write(&scratch.path().join("app.lock"), b"")?;
    assert!(launch.retire(&dir).is_err());
    assert!(dir.join("config.yaml").is_file());

    let (scratch, dir, launch) = fixture()?;
    let lock = scratch.path().join("app.lock");
    let other = scratch.path().join("other.lock");
    fs::rename(&lock, &other)?;
    symlink(&other, &lock)?;
    assert!(launch.retire(&dir).is_err());
    assert!(dir.join("config.yaml").is_file());
    Ok(())
}

fn persist(dir: &Path) -> Result<fs::File> {
    let mut temp = tempfile::NamedTempFile::new_in(dir)?;
    temp.write_all(b"synthetic")?;
    Ok(temp.persist(dir.join("config.yaml"))?)
}

#[test]
fn acknowledge_only_current_persisted_identity() -> Result<()> {
    let (_scratch, dir, launch) = fixture()?;
    let (mut app, mut helper) = UnixStream::pair()?;
    let runtime = dir.clone();
    let worker = thread::spawn(move || -> Result<()> {
        let mut pinned = Some(launch);
        while platform::receive(&mut helper, &runtime, &mut pinned)? {}
        pinned.context("lost lock")?.retire(&runtime)
    });
    let first = persist(&dir)?;
    let old = platform::receipt(&first.metadata()?)?;
    assert!(platform::exchange(&mut app, &old)?);
    let next = persist(&dir)?;
    assert!(!platform::exchange(&mut app, &old)?);
    let identity = platform::receipt(&next.metadata()?)?;
    for offset in [8, 16, 24, 32, 40] {
        let mut stale = identity;
        stale[offset] ^= 1;
        assert!(!platform::exchange(&mut app, &stale)?);
    }
    assert!(platform::exchange(&mut app, &identity)?);
    drop(app);
    worker.join().unwrap()?;
    assert!(!dir.join("config.yaml").try_exists()?);
    Ok(())
}

#[test]
fn reject_unsafe_reload_locations() -> Result<()> {
    let (scratch, dir, mut launch) = fixture()?;
    let file = persist(&dir)?;
    let identity = platform::receipt(&file.metadata()?)?;
    let path = dir.join("config.yaml");
    let other = scratch.path().join("other");
    fs::hard_link(&path, &other)?;
    assert!(launch.adopt(&dir, identity).is_err());
    fs::remove_file(&other)?;
    file.set_permissions(fs::Permissions::from_mode(0o644))?;
    assert!(launch.adopt(&dir, identity).is_err());
    fs::rename(&path, &other)?;
    symlink(&other, &path)?;
    assert!(launch.adopt(&dir, identity).is_err());
    let next = persist(&dir)?;
    let receipt = platform::receipt(&next.metadata()?)?;
    atomic_write(&scratch.path().join("app.lock"), b"")?;
    assert!(launch.adopt(&dir, receipt).is_err());
    assert!(launch.retire(&dir).is_err());
    assert!(path.is_file() && other.is_file());

    let (scratch, dir, mut launch) = fixture()?;
    fs::rename(&dir, scratch.path().join("previous"))?;
    private_dir(&dir)?;
    let next = persist(&dir)?;
    assert!(
        launch
            .adopt(&dir, platform::receipt(&next.metadata()?)?)
            .is_err()
    );
    assert!(dir.join("config.yaml").is_file());
    Ok(())
}

#[test]
fn missing_startup_lock_is_permanent() -> Result<()> {
    let (scratch, dir, _) = fixture()?;
    let lock = scratch.path().join("app.lock");
    fs::remove_file(&lock)?;
    let mut launch = LaunchFile::pin(&dir, fs::metadata(dir.join("config.yaml"))?)?;
    assert!(launch.is_none());
    atomic_write(&lock, b"")?;
    let file = persist(&dir)?;
    let (mut app, mut helper) = UnixStream::pair()?;
    let identity = platform::receipt(&file.metadata()?)?;
    let worker = thread::spawn(move || platform::exchange(&mut app, &identity));
    assert!(platform::receive(&mut helper, &dir, &mut launch)?);
    assert!(worker.join().unwrap()? && launch.is_none());
    assert!(dir.join("config.yaml").is_file());
    Ok(())
}

#[test]
fn malformed_or_stalled_channel_is_bounded() -> Result<()> {
    let (_scratch, dir, launch) = fixture()?;
    let mut pinned = Some(launch);
    for (count, close) in [(48, false), (3, true), (1, false)] {
        let (mut app, mut helper) = UnixStream::pair()?;
        app.write_all(&[0; 48][..count])?;
        if close {
            app.shutdown(std::net::Shutdown::Write)?;
        }
        let start = Instant::now();
        assert!(platform::receive(&mut helper, &dir, &mut pinned).is_err());
        assert!(start.elapsed() < Duration::from_secs(3));
    }
    let (mut app, _helper) = UnixStream::pair()?;
    let start = Instant::now();
    assert!(platform::exchange(&mut app, &[0; 48]).is_err());
    assert!(start.elapsed() < Duration::from_secs(3));
    assert!(dir.join("config.yaml").is_file());
    Ok(())
}
