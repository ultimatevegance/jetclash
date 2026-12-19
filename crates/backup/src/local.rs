use super::{Backups, Entry, MAX_ARCHIVE, MAX_ENTRIES, Store, archive, bounded, valid};
use anyhow::{Result, ensure};
use std::{
    fs::File,
    io::Write,
    path::{Path, PathBuf},
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};

pub struct Local(PathBuf);

#[derive(Clone, Copy)]
pub enum Automatic {
    Scheduled,
    PreChange,
}

const KEEP: usize = 20;

pub struct Snapshot {
    /// Post-publication listing or retention error.
    pub entries: Result<Vec<Entry>>,
}

// Only names matching the full automatic writer format are disposable.
fn automatic(name: &str) -> bool {
    let Some(stem) = name
        .strip_prefix("jetclash-")
        .and_then(|s| s.strip_suffix(".zip"))
    else {
        return false;
    };
    let Some((stamp, rest)) = stem.split_once('-') else {
        return false;
    };
    let Some((fraction, rest)) = rest.split_once('-') else {
        return false;
    };
    let Some((trigger, id)) = rest.rsplit_once('-') else {
        return false;
    };
    stamp.len() == 20
        && stamp.bytes().all(|b| b.is_ascii_digit())
        && fraction.len() == 6
        && fraction.bytes().all(|b| b.is_ascii_digit())
        && matches!(trigger, "auto-scheduled" | "auto-pre-change")
        && id.len() == 32
        && id.bytes().all(|b| b.is_ascii_hexdigit())
}

impl Local {
    pub fn new(dir: &Path) -> Self {
        Self(dir.to_owned())
    }

    /// Success reports publication; cleanup errors must never cause
    /// a second archive to be written or block a protected configuration edit.
    pub fn create_automatic(&self, state: &[u8], trigger: Automatic) -> Result<Snapshot> {
        let data = archive::encode(state)?;
        // A scheduled job can overlap a synchronous pre-change snapshot.
        static WRITER: Mutex<()> = Mutex::new(());
        let _guard = WRITER.lock().unwrap_or_else(|e| e.into_inner());
        // A rejected runtime change can leave a perfectly good snapshot.
        // Only reuse the latest automatic file, after checking its contents.
        // A missing or damaged file must never count as protection.
        if matches!(trigger, Automatic::PreChange)
            && let Ok(entries) = self.list()
            && let Some(last) = entries.iter().find(|item| automatic(&item.name))
            && last.size == data.len() as u64
            && self.get(&last.name).is_ok_and(|bytes| bytes == data)
        {
            return Ok(Snapshot {
                entries: Ok(entries),
            });
        }
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?;
        let trigger = match trigger {
            Automatic::Scheduled => "auto-scheduled",
            Automatic::PreChange => "auto-pre-change",
        };
        let name = format!(
            "jetclash-{:020}-{:06}-{trigger}-{}.zip",
            now.as_millis(),
            now.subsec_nanos() % 1_000_000,
            uuid::Uuid::new_v4().simple()
        );
        self.put(&name, data)?;
        Ok(Snapshot {
            entries: self.prune(&name),
        })
    }

    fn prune(&self, published: &str) -> Result<Vec<Entry>> {
        let mut entries = self.list()?;
        // Always keep the just-published snapshot, even after a clock rollback.
        let mut remaining = KEEP - 1;
        let mut failure = None;
        entries.retain(|entry| {
            if entry.name == published || !automatic(&entry.name) {
                return true;
            }
            if remaining > 0 {
                remaining -= 1;
                return true;
            }
            if let Err(error) = self.delete(&entry.name) {
                failure = Some(error);
                return true;
            }
            false
        });
        match failure {
            Some(error) => Err(error),
            None => Ok(entries),
        }
    }
}

fn checked(file: File) -> Result<File> {
    let meta = file.metadata()?;
    ensure!(meta.is_file(), "expected regular backup file");
    #[cfg(unix)]
    ensure!(
        std::os::unix::fs::MetadataExt::nlink(&meta) == 1,
        "linked backup file"
    );
    Ok(file)
}

pub(super) fn read(path: &Path) -> Result<Vec<u8>> {
    read_limit(path, MAX_ARCHIVE)
}

pub(super) fn read_limit(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let file = checked(platform::open(path)?)?;
    ensure!(
        file.metadata()?.len() <= limit,
        "backup size limit exceeded"
    );
    bounded(file, limit)
}

pub(super) fn visit_existing(path: &Path, add: impl FnMut(&str) -> Result<()>) -> Result<()> {
    platform::visit(path, add)
}

pub(super) fn write_new(path: &Path, data: &[u8]) -> Result<()> {
    platform::publish(path, |mut file| {
        file.write_all(data)?;
        file.sync_all()?;
        Ok(())
    })
}

impl Store for Local {
    fn entries(&self) -> Result<Vec<Entry>> {
        let mut entries = Vec::new();
        platform::prepare(&self.0)?;
        platform::visit(&self.0, |name| {
            if valid(name) {
                let path = self.0.join(name);
                if let Ok(file) = platform::open(&path).and_then(checked) {
                    let meta = file.metadata()?;
                    entries.push(Entry {
                        name: name.to_owned(),
                        size: meta.len(),
                        modified: meta
                            .modified()
                            .ok()
                            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                            .map(|d| d.as_secs()),
                    });
                }
            }
            Ok(())
        })?;
        Ok(entries)
    }
    fn put(&self, name: &str, data: Vec<u8>) -> Result<()> {
        platform::prepare(&self.0)?;
        write_new(&self.0.join(name), &data)
    }
    fn remove(&self, name: &str) -> Result<()> {
        platform::remove(&self.0.join(name))
    }
    fn get(&self, name: &str) -> Result<Vec<u8>> {
        read(&self.0.join(name))
    }
}

#[cfg(unix)]
mod platform {
    use super::*;
    use rustix::{
        fd::OwnedFd,
        fs::{self, AtFlags, Mode, OFlags},
        io::Errno,
    };
    use std::{ffi::OsStr, path::Component};

    fn directory(path: &Path, create: bool) -> Result<OwnedFd> {
        // These system aliases are common in macOS file-picker and temp paths.
        #[cfg(target_os = "macos")]
        let mapped = ["/tmp", "/var", "/etc"]
            .iter()
            .find(|p| path.starts_with(p))
            .map(|_| Path::new("/private").join(path.strip_prefix("/").unwrap()));
        #[cfg(target_os = "macos")]
        let path = mapped.as_deref().unwrap_or(path);
        let flags = OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::RDONLY;
        let mut dir = fs::open(
            if path.is_absolute() { "/" } else { "." },
            flags,
            Mode::empty(),
        )?;
        for part in path.components() {
            let name = match part {
                Component::RootDir | Component::CurDir => continue,
                Component::Normal(name) => name,
                _ => anyhow::bail!("invalid backup directory"),
            };
            dir = match fs::openat(&dir, name, flags, Mode::empty()) {
                Err(Errno::NOENT) if create => {
                    match fs::mkdirat(&dir, name, Mode::RWXU) {
                        Ok(()) | Err(Errno::EXIST) => (),
                        Err(e) => return Err(e.into()),
                    }
                    fs::openat(&dir, name, flags, Mode::empty())?
                }
                result => result?,
            };
        }
        Ok(dir)
    }
    fn split(path: &Path) -> Result<(OwnedFd, &OsStr)> {
        let name = path
            .file_name()
            .ok_or_else(|| anyhow::anyhow!("invalid backup path"))?;
        Ok((directory(path.parent().unwrap(), false)?, name))
    }
    pub fn prepare(path: &Path) -> Result<()> {
        directory(path, true)?;
        Ok(())
    }
    pub fn visit(path: &Path, mut add: impl FnMut(&str) -> Result<()>) -> Result<()> {
        for (index, item) in fs::Dir::new(directory(path, false)?)?.enumerate() {
            ensure!(index < MAX_ENTRIES + 2, "backup directory too large");
            if let Ok(name) = item?.file_name().to_str() {
                add(name)?;
            }
        }
        Ok(())
    }
    fn open_at(dir: &OwnedFd, name: &OsStr) -> Result<File> {
        let stat = fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW)?;
        ensure!(
            fs::FileType::from_raw_mode(stat.st_mode) == fs::FileType::RegularFile,
            "expected regular file"
        );
        Ok(fs::openat(
            dir,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )?
        .into())
    }
    pub fn open(path: &Path) -> Result<File> {
        let (dir, name) = split(path)?;
        open_at(&dir, name)
    }
    pub fn remove(path: &Path) -> Result<()> {
        let (dir, name) = split(path)?;
        checked(open_at(&dir, name)?)?;
        fs::unlinkat(&dir, name, AtFlags::empty())?;
        Ok(())
    }
    pub fn publish(path: &Path, write: impl FnOnce(File) -> Result<()>) -> Result<()> {
        let (dir, name) = split(path)?;
        let tmp = format!(".{}.tmp", uuid::Uuid::new_v4());
        let file = fs::openat(
            &dir,
            &tmp,
            OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::RUSR | Mode::WUSR,
        )?;
        let result = write(file.into()).and_then(|()| {
            fs::linkat(&dir, &tmp, &dir, name, AtFlags::empty())?;
            Ok(())
        });
        let cleanup = fs::unlinkat(&dir, &tmp, AtFlags::empty());
        result?;
        cleanup?;
        Ok(())
    }
}

#[cfg(windows)]
mod platform {
    use super::*;
    use std::{
        fs,
        os::windows::fs::{MetadataExt, OpenOptionsExt},
        path::Component,
    };
    fn verify(path: &Path, create: bool) -> Result<()> {
        let mut current = PathBuf::new();
        for part in path.components() {
            current.push(part);
            match part {
                Component::Normal(s) => {
                    ensure!(!s.to_string_lossy().contains(':'), "invalid file name")
                }
                Component::ParentDir => anyhow::bail!("invalid backup path"),
                _ => continue,
            }
            if create && !current.try_exists()? {
                fs::create_dir(&current)?;
            }
            ensure!(
                fs::symlink_metadata(&current)?.file_attributes() & 0x400 == 0,
                "reparse point"
            );
        }
        Ok(())
    }
    pub fn prepare(path: &Path) -> Result<()> {
        verify(path, true)
    }
    pub fn visit(path: &Path, mut add: impl FnMut(&str) -> Result<()>) -> Result<()> {
        verify(path, false)?;
        for (index, item) in fs::read_dir(path)?.enumerate() {
            ensure!(index < MAX_ENTRIES, "backup directory too large");
            if let Some(name) = item?.file_name().to_str() {
                add(name)?;
            }
        }
        Ok(())
    }
    pub fn open(path: &Path) -> Result<File> {
        verify(path, false)?;
        Ok(File::options()
            .read(true)
            .custom_flags(0x00200000)
            .open(path)?)
    }
    pub fn remove(path: &Path) -> Result<()> {
        checked(open(path)?)?;
        fs::remove_file(path)?;
        Ok(())
    }
    pub fn publish(path: &Path, write: impl FnOnce(File) -> Result<()>) -> Result<()> {
        verify(
            path.parent()
                .ok_or_else(|| anyhow::anyhow!("invalid path"))?,
            false,
        )?;
        ensure!(
            !path
                .file_name()
                .is_none_or(|s| s.to_string_lossy().contains(':')),
            "invalid file name"
        );
        let file = File::create_new(path)?;
        let result = write(file);
        if result.is_err() {
            let _ = fs::remove_file(path);
        }
        result
    }
}
