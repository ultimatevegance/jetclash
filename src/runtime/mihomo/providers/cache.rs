//! Only the ordinary desktop process touches Mihomo's provider cache. An
//! incoming profile cannot use a provider path to replace runtime resources,
//! the process lock, or an approved rule-library snapshot.
use super::{INVALID, LIMIT};
use anyhow::{Context, Result, ensure};
use jiff::Timestamp;
use md5::{Digest, Md5};
use std::{
    fs::{self, File, Metadata},
    io::{ErrorKind, Read, Write},
    path::{Component, Path, PathBuf},
};

#[derive(Clone, PartialEq, Eq)]
pub(super) struct Cache {
    root: PathBuf,
    relative: PathBuf,
}

pub(super) struct Contents {
    pub bytes: Vec<u8>,
    pub modified: Timestamp,
}

fn regular(metadata: &Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return false;
        }
    }
    !metadata.is_symlink()
}

fn component(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    let stem = name.split('.').next().unwrap_or_default().trim_end();
    !name.starts_with('.')
        && !name.ends_with([' ', '.'])
        && !name.chars().any(char::is_control)
        && !name.contains([':', '\\', '*', '?', '"', '<', '>', '|'])
        && !matches!(stem, "con" | "prn" | "aux" | "nul" | "conin$" | "conout$")
        && !["com", "lpt"].iter().any(|prefix| {
            stem.strip_prefix(prefix).is_some_and(|n| {
                matches!(
                    n,
                    "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
                )
            })
        })
        && !matches!(
            name.as_str(),
            "engine.lock"
                | "config.yaml"
                | "cache.db"
                | "geoip.dat"
                | "geosite.dat"
                | "country.mmdb"
                | crate::rules::DIRECTORY
        )
}

impl Cache {
    pub(super) fn new(dir: &Path, path: &str, url: Option<&str>) -> Result<Self> {
        // The upstream cache filename is MD5(url). This is a compatibility
        // lookup only. Every byte is parsed and checked again on both sides.
        let path = if path.is_empty() {
            use std::fmt::Write as _;
            let mut key = String::from("proxies/");
            for byte in Md5::digest(url.context(INVALID)?.as_bytes()) {
                write!(key, "{byte:02x}")?;
            }
            key
        } else {
            path.to_owned()
        };
        ensure!(
            path.len() <= 1024 && (cfg!(windows) || !path.contains('\\')),
            INVALID
        );
        let mut relative = PathBuf::new();
        for part in Path::new(&path).components() {
            if part == Component::CurDir {
                continue;
            }
            let Component::Normal(name) = part else {
                anyhow::bail!(INVALID)
            };
            ensure!(name.to_str().is_some_and(component), INVALID);
            relative.push(name);
        }
        ensure!(
            relative.file_name().is_some() && relative.components().count() <= 16,
            INVALID
        );
        Ok(Self {
            root: dir.to_owned(),
            relative,
        })
    }

    pub(super) fn key(&self) -> String {
        self.relative.to_string_lossy().to_lowercase()
    }

    fn path(&self, create: bool) -> Result<PathBuf> {
        let mut dir = self.root.clone();
        let folder = self.relative.parent().context(INVALID)?;
        // A trailing slash can cause lstat to follow a symlink to a directory.
        let root = dir.symlink_metadata()?;
        ensure!(regular(&root) && root.is_dir(), INVALID);
        for part in folder {
            dir.push(part);
            if create
                && let Err(error) = fs::create_dir(&dir)
                && error.kind() != ErrorKind::AlreadyExists
            {
                return Err(error.into());
            }
            let meta = dir.symlink_metadata()?;
            ensure!(regular(&meta) && meta.is_dir(), INVALID);
        }
        Ok(dir.join(self.relative.file_name().context(INVALID)?))
    }

    fn open(&self, limit: usize) -> Result<(File, Metadata)> {
        let path = self.path(false)?;
        let meta = path.symlink_metadata()?;
        ensure!(
            regular(&meta) && meta.is_file() && meta.len() <= limit as u64,
            INVALID
        );
        let mut options = File::options();
        options.read(true);
        #[cfg(target_os = "macos")]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NOFOLLOW_ANY | libc::O_NONBLOCK);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
            options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        }
        let file = options.open(&path)?;
        let opened = file.metadata()?;
        ensure!(
            regular(&opened) && opened.is_file() && opened.len() == meta.len(),
            INVALID
        );
        #[cfg(target_os = "macos")]
        {
            use std::os::unix::fs::MetadataExt;
            // SAFETY: geteuid takes no arguments or pointers.
            ensure!(
                opened.dev() == meta.dev()
                    && opened.ino() == meta.ino()
                    && opened.nlink() == 1
                    && opened.uid() == unsafe { libc::geteuid() },
                INVALID
            );
        }
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawHandle;
            use windows_sys::Win32::Storage::FileSystem::{
                BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
            };
            let mut info = BY_HANDLE_FILE_INFORMATION::default();
            // SAFETY: the handle remains open for the whole query.
            ensure!(
                unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } != 0
                    && info.nNumberOfLinks == 1,
                INVALID
            );
        }
        Ok((file, opened))
    }

    pub(super) fn modified(&self, limit: usize) -> Result<Timestamp> {
        Ok(Timestamp::try_from(self.open(limit)?.1.modified()?)?)
    }

    pub(super) fn read(&self, limit: usize) -> Result<Option<Contents>> {
        let (file, meta) = match self.open(limit) {
            Ok(pair) => pair,
            Err(e)
                if e.downcast_ref::<std::io::Error>()
                    .is_some_and(|e| e.kind() == ErrorKind::NotFound) =>
            {
                return Ok(None);
            }
            Err(e) => return Err(e),
        };
        let mut bytes = Vec::new();
        (&file).take(limit as u64 + 1).read_to_end(&mut bytes)?;
        ensure!(
            bytes.len() as u64 == meta.len() && file.metadata()?.modified()? == meta.modified()?,
            INVALID
        );
        Ok(Some(Contents {
            bytes,
            modified: Timestamp::try_from(meta.modified()?)?,
        }))
    }

    fn replace(&self, expected: Option<&[u8]>, body: Option<&Contents>) -> Result<()> {
        let path = self.path(body.is_some())?;
        let pending = body
            .map(|contents| -> Result<_> {
                let mut file = tempfile::NamedTempFile::new_in(path.parent().context(INVALID)?)?;
                file.write_all(&contents.bytes)?;
                // Ordinary Mihomo uses mtime for its refresh interval. A rollback
                // must not make old data look newly downloaded after a restart.
                file.as_file().set_modified(contents.modified.into())?;
                file.as_file().sync_all()?;
                Ok(file)
            })
            .transpose()?;
        let current = self.read(LIMIT)?.map(|c| c.bytes);
        ensure!(current.as_deref() == expected, INVALID);
        match pending {
            None => fs::remove_file(path)?,
            Some(file) => {
                let result = if expected.is_some() {
                    file.persist(path)
                } else {
                    file.persist_noclobber(path)
                };
                result.map_err(|e| e.error)?;
            }
        }
        Ok(())
    }
}

/// Prepare all rollback material before starting a hot reload. Only the
/// verified successful transition can publish a downloaded HTTPS cache.
pub(super) struct WriteBack {
    cache: Cache,
    previous: Option<Contents>,
    next: Contents,
}

impl WriteBack {
    pub(super) fn new(cache: &Cache, expected: Option<&str>, next: Contents) -> Result<Self> {
        let previous = cache.read(LIMIT)?;
        ensure!(
            previous
                .as_ref()
                .map(|c| jetclash_updates::digest(&c.bytes))
                .as_deref()
                == expected,
            INVALID
        );
        Ok(Self {
            cache: cache.clone(),
            previous,
            next,
        })
    }

    pub(super) fn publish(batch: &[Self]) -> Result<()> {
        for (i, row) in batch.iter().enumerate() {
            let expected = row.previous.as_ref().map(|c| c.bytes.as_slice());
            if row.cache.replace(expected, Some(&row.next)).is_err() {
                let mut restored = true;
                for item in batch[..i].iter().rev() {
                    restored &= item
                        .cache
                        .replace(Some(&item.next.bytes), item.previous.as_ref())
                        .is_ok();
                }
                ensure!(
                    restored,
                    "提供器缓存恢复失败，请在普通模式下重新刷新。 · Provider cache recovery failed. Refresh in ordinary mode."
                );
                anyhow::bail!("无法写入代理集缓存 · Could not save provider cache");
            }
        }
        Ok(())
    }
}
