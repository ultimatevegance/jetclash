//! Track only the exact runtime file published for the supervised user process.
use super::*;
use std::fs::File;

pub(super) struct RuntimeFile {
    pub(super) file: File,
    #[cfg(unix)]
    path: PathBuf,
    #[cfg(unix)]
    original: fs::Metadata,
    #[cfg(windows)]
    armed: bool,
}

impl RuntimeFile {
    pub(super) fn publish(plan: &Plan) -> Result<Self> {
        let path = plan.dir.join("config.yaml");
        let mut tmp = tempfile::NamedTempFile::new_in(&plan.dir)?;
        plan.write_to(&mut tmp)?;
        tmp.as_file().sync_all()?;
        let file = tmp.persist(&path).map_err(|e| e.error)?;
        Ok(Self {
            #[cfg(unix)]
            path,
            #[cfg(unix)]
            original: file.metadata()?,
            #[cfg(windows)]
            armed: false,
            file,
        })
    }

    #[cfg(windows)]
    pub(super) fn delete_on_close(&mut self) -> Result<()> {
        use std::os::windows::io::{AsRawHandle, FromRawHandle};
        use windows_sys::Win32::{
            Foundation::INVALID_HANDLE_VALUE,
            Storage::FileSystem::{
                DELETE, FILE_FLAG_DELETE_ON_CLOSE, FILE_SHARE_DELETE, FILE_SHARE_READ,
                FILE_SHARE_WRITE, ReOpenFile,
            },
        };
        // The engine must finish its initial read before we require delete
        // sharing. Reopen by handle so a replacement path can never be armed.
        // SAFETY: the original file lives through the call. A successful
        // ReOpenFile returns a distinct handle, adopted exactly once.
        unsafe {
            let raw = ReOpenFile(
                self.file.as_raw_handle(),
                DELETE,
                FILE_SHARE_DELETE | FILE_SHARE_READ | FILE_SHARE_WRITE,
                FILE_FLAG_DELETE_ON_CLOSE,
            );
            if raw == INVALID_HANDLE_VALUE {
                return Err(std::io::Error::last_os_error().into());
            }
            self.file = File::from_raw_handle(raw);
        }
        self.armed = true;
        Ok(())
    }
}

impl Drop for RuntimeFile {
    fn drop(&mut self) {
        #[cfg(windows)]
        if !self.armed {
            // Startup failed before the controller became ready.
            let _ = self.delete_on_close();
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let old = &self.original;
            // The open handle prevents inode reuse. A later plan, a link, or
            // an in-place edit no longer belongs to this lifetime.
            if let Ok(now) = fs::symlink_metadata(&self.path)
                && now.is_file()
                && now.nlink() == 1
                && now.dev() == old.dev()
                && now.ino() == old.ino()
                && now.ctime() == old.ctime()
                && now.ctime_nsec() == old.ctime_nsec()
                && now.len() == old.len()
                && now.uid() == old.uid()
                && {
                    #[cfg(target_os = "macos")]
                    {
                        self.path
                            .parent()
                            .is_some_and(|dir| crate::watchdog::ordinary_idle(dir).is_ok())
                    }
                    #[cfg(not(target_os = "macos"))]
                    {
                        true
                    }
                }
            {
                let _ = fs::remove_file(&self.path);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn published_config_does_not_own_a_later_replacement() -> Result<()> {
        let root = tempfile::tempdir()?;
        let mut plan = super::super::tests::plan();
        plan.dir = root.path().into();
        let path = plan.dir.join("config.yaml");
        let first = RuntimeFile::publish(&plan)?;
        let replacement = RuntimeFile::publish(&plan)?;
        drop(first);
        assert!(path.is_file());
        drop(replacement);
        assert!(!path.try_exists()?);
        Ok(())
    }

    #[test]
    fn published_config_remains_readable_and_can_be_republished_after_close() -> Result<()> {
        let root = tempfile::tempdir()?;
        let mut plan = super::super::tests::plan();
        plan.dir = root.path().into();
        let path = plan.dir.join("config.yaml");
        for mode in [Mode::Rule, Mode::Direct] {
            plan.net.mode = mode;
            let config = RuntimeFile::publish(&plan)?;
            #[cfg(windows)]
            let config = {
                let mut file = config;
                file.delete_on_close()?;
                file
            };
            assert!(
                fs::read(&path)? == plan.document().as_bytes(),
                "published configuration mismatch"
            );
            drop(config);
            assert!(!path.try_exists()?);
        }
        // A failed startup can drop the file before readiness.
        drop(RuntimeFile::publish(&plan)?);
        assert!(!path.try_exists()?);
        Ok(())
    }
}
