//! macOS ordinary core only. The desktop writes to an unlinked file, so even
//! an exit before authentication cannot leave a named copy. Only the verified
//! supervisor publishes it, under engine.lock, and pins it before replying.
use super::*;

// Keep the fixed-size frame distinct from an inode receipt and malformed
// zero-filled input. The descriptor follows in its own sendmsg.
pub(super) const RELOAD: Receipt = [b'P'; 48];

pub(in crate::watchdog) fn send(
    control: &mut UnixStream,
    dir: &Path,
    file: File,
    reload: bool,
) -> Result<File> {
    control.set_read_timeout(Some(START_TIMEOUT))?;
    control.set_write_timeout(Some(START_TIMEOUT))?;
    if reload {
        control.write_all(&RELOAD)?;
    }
    descriptor::send(control, Some(file.into()))?;
    let mut identity = [0; 48];
    control
        .read_exact(&mut identity)
        .context("Missing publication receipt")?;
    published();
    let root = open_root(dir)?;
    let directory = open_at(&root, c"runtime", libc::O_DIRECTORY)?;
    let config = open_at(&directory, c"config.yaml", 0)?;
    ensure!(
        receipt(&config.metadata()?)? == identity,
        "Runtime file changed"
    );
    Ok(config)
}

pub(super) fn receive(
    mut control: &UnixStream,
    dir: &Path,
    launch: &mut Option<LaunchFile>,
    reload: bool,
) -> Result<()> {
    let mut input = File::from(descriptor::receive(control)?.context("Missing configuration")?);
    let meta = input.metadata()?;
    // SAFETY: read-only process identity query.
    let uid = unsafe { libc::geteuid() };
    ensure!(
        meta.is_file()
            && meta.uid() == uid
            && meta.nlink() == 0
            && meta.mode() & 0o077 == 0
            && meta.len() > 0,
        "Expected anonymous runtime configuration"
    );
    let location = if reload {
        // Never acquire authority that the original launch did not have.
        None
    } else {
        LaunchFile::location(dir)?
    };
    let mut temp = tempfile::NamedTempFile::new_in(dir)?;
    ensure!(io::copy(&mut input, &mut temp)? == meta.len());
    drop(input);
    temp.as_file().sync_all()?;
    if let Some(old) = launch.as_ref() {
        old.check_location(dir)?;
        let current = open_at(&old.directory, c"config.yaml", 0)?;
        ensure!(
            receipt(&current.metadata()?)? == old.identity,
            "Runtime file changed"
        );
    }
    let file = temp.persist(dir.join("config.yaml")).map_err(|e| e.error)?;
    let identity = receipt(&file.metadata()?)?;
    if let Some(old) = launch.as_mut() {
        old.config = file;
        old.identity = identity;
    } else if let Some((directory, lock)) = location {
        *launch = Some(LaunchFile {
            directory,
            lock,
            config: file,
            identity,
        });
    }
    control.set_write_timeout(Some(IO_TIMEOUT))?;
    control.write_all(&identity)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data::{atomic_write, private_dir};
    use std::io::Seek;

    fn queue(channel: &UnixStream, data: &[u8]) -> Result<()> {
        let mut file = tempfile::tempfile()?;
        file.write_all(data)?;
        file.rewind()?;
        descriptor::send(channel, Some(file.into()))
    }

    #[test]
    fn failed_launch_or_disconnect_retires_only_the_published_file() -> Result<()> {
        for disconnect in [false, true] {
            let root = tempfile::tempdir()?;
            let dir = root.path().join("runtime");
            private_dir(&dir)?;
            let keep = [
                "app.lock",
                "state.json",
                "routing.json",
                "diagnostics.json",
                "tun-recovery.json",
                "system-proxy.json",
                "runtime/unrelated",
            ];
            for name in keep {
                atomic_write(&root.path().join(name), b"keep")?;
            }
            let (app, helper) = UnixStream::pair()?;
            let mut launch = None;
            queue(&app, b"synthetic")?;
            receive(&helper, &dir, &mut launch, false)?;
            assert!(dir.join("config.yaml").exists());
            let mut cmd = Command::new(dir.join("missing-executable"));
            cmd.current_dir(&dir);
            if disconnect {
                drop(app);
            }
            assert!(supervise(helper, cmd, launch).is_err());
            assert!(!dir.join("config.yaml").try_exists()?);
            for name in keep {
                assert!(fs::read(root.path().join(name))? == b"keep");
            }
        }
        Ok(())
    }

    #[test]
    fn reject_named_inputs_and_replaced_reload_destinations() -> Result<()> {
        let root = tempfile::tempdir()?;
        let dir = root.path().join("runtime");
        private_dir(&dir)?;
        let lock = root.path().join("app.lock");
        atomic_write(&lock, b"keep")?;
        let (app, helper) = UnixStream::pair()?;
        let mut launch = None;
        descriptor::send(&app, Some(File::open(&lock)?.into()))?;
        assert!(receive(&helper, &dir, &mut launch, false).is_err());
        let path = dir.join("config.yaml");
        assert!(!path.try_exists()?);
        queue(&app, b"synthetic")?;
        receive(&helper, &dir, &mut launch, false)?;
        atomic_write(&path, b"intervening change")?;
        queue(&app, b"uncommitted")?;
        assert!(receive(&helper, &dir, &mut launch, true).is_err());
        assert!(launch.unwrap().retire(&dir).is_err());
        assert!(fs::read(&path)? == b"intervening change");
        assert_eq!(fs::read_dir(&dir)?.count(), 1);
        Ok(())
    }
}
