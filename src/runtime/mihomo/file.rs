//! Track only the exact runtime file published for the supervised user process.
use super::*;
use std::fs::File;

pub(super) struct RuntimeFile {
    #[cfg(windows)]
    _lifetime: File,
    #[cfg(unix)]
    pub(super) file: File,
    #[cfg(unix)]
    path: PathBuf,
    #[cfg(unix)]
    original: fs::Metadata,
}

impl RuntimeFile {
    #[cfg(target_os = "macos")]
    pub(super) fn pending(plan: &Plan) -> Result<File> {
        use std::{io::Seek, os::unix::fs::MetadataExt};
        let mut input = tempfile::tempfile_in(&plan.dir)?;
        ensure!(
            input.metadata()?.nlink() == 0,
            "Expected anonymous configuration"
        );
        plan.write_to(&mut input)?;
        input.rewind()?;
        Ok(input)
    }

    #[cfg(target_os = "macos")]
    pub(super) fn confirmed(plan: &Plan, file: File) -> Result<Self> {
        Ok(Self {
            path: plan.dir.join("config.yaml"),
            original: file.metadata()?,
            file,
        })
    }

    #[cfg(any(not(target_os = "macos"), test))]
    pub(super) fn publish(plan: &Plan) -> Result<Self> {
        let path = plan.dir.join("config.yaml");
        #[cfg(unix)]
        let mut tmp = tempfile::NamedTempFile::new_in(&plan.dir)?;
        // Protect the file before writing any credentials. A forcibly killed
        // desktop cannot run Drop, even between publication and core startup.
        #[cfg(windows)]
        let mut tmp = tempfile::Builder::new().make_in(&plan.dir, |path| {
            use std::os::windows::fs::OpenOptionsExt;
            use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_DELETE_ON_CLOSE;
            File::options()
                .create_new(true)
                .read(true)
                .write(true)
                .custom_flags(FILE_FLAG_DELETE_ON_CLOSE)
                .open(path)
        })?;
        plan.write_to(&mut tmp)?;
        tmp.as_file().sync_all()?;
        let file = tmp.persist(&path).map_err(|e| e.error)?;
        Ok(Self {
            #[cfg(unix)]
            path,
            #[cfg(unix)]
            original: file.metadata()?,
            #[cfg(windows)]
            _lifetime: file,
            #[cfg(unix)]
            file,
        })
    }
}

#[cfg(unix)]
impl Drop for RuntimeFile {
    fn drop(&mut self) {
        use std::os::unix::fs::MetadataExt;
        let old = &self.original;
        // The open handle prevents inode reuse. A later plan, a link, or
        // an in-place edit no longer belongs to this lifetime.
        if let Ok(now) = fs::symlink_metadata(&self.path)
            && self
                .file
                .metadata()
                .is_ok_and(|m| m.ino() == old.ino() && m.dev() == old.dev())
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

    #[cfg(windows)]
    #[test]
    fn owner_exit_before_core_start_removes_runtime_credentials() -> Result<()> {
        const CHILD: &str = "JETCLASH_TEST_EARLY_CONFIG_EXIT";
        if env::var_os(CHILD).is_some() {
            let root = tempfile::tempdir_in(".")?;
            let mut plan = super::super::tests::plan();
            plan.dir = root.path().to_owned();
            let _config = RuntimeFile::publish(&plan)?;
            assert!(plan.dir.join("config.yaml").is_file());
            // Skip destructors before the first controller request.
            std::process::exit(93);
        }
        let scratch = tempfile::tempdir()?;
        let status = Command::new(env::current_exe()?)
            .args([
                "--exact",
                "runtime::mihomo::file::tests::owner_exit_before_core_start_removes_runtime_credentials",
            ])
            .current_dir(scratch.path())
            .env(CHILD, "1")
            .status()?;
        assert_eq!(status.code(), Some(93));
        let mut dirs = scratch.path().read_dir()?;
        let runtime = dirs.next().context("Missing child runtime directory")??;
        assert!(runtime.path().read_dir()?.next().is_none());
        assert!(dirs.next().is_none());
        Ok(())
    }
}
