use super::*;
use std::collections::BTreeMap;

#[cfg(target_os = "macos")]
pub(super) const PACKAGE: &str = "JetClash.app";
#[cfg(windows)]
pub(super) const PACKAGE: &str = "JetClash-windows-x86_64";
#[cfg(not(any(windows, target_os = "macos")))]
pub(super) const PACKAGE: &str = "JetClash-linux-x86_64";

#[cfg(target_os = "macos")]
pub(super) const PROGRAM: &str = "Contents/MacOS/jetclash";
#[cfg(windows)]
pub(super) const PROGRAM: &str = "jetclash.exe";
#[cfg(not(any(windows, target_os = "macos")))]
pub(super) const PROGRAM: &str = "jetclash";

// Keep identical to the release packager. Include directories so an empty
// unrelated folder (or a portable installation) also prevents replacement.
pub(super) fn layout() -> BTreeMap<PathBuf, bool> {
    let mut entries = BTreeMap::new();
    let mut add = |path: PathBuf| {
        for dir in path.ancestors().skip(1) {
            entries.insert(dir.to_owned(), true);
        }
        entries.insert(path, false);
    };
    let resources = if cfg!(target_os = "macos") {
        "Contents/Resources"
    } else {
        ""
    };
    for name in [
        "LICENSE",
        "JetClash-NOTICES.md",
        "assets/phosphor/LICENSE",
        "engines/Country.mmdb",
        "engines/geoip.dat",
        "engines/geosite.dat",
        "engines/MIHOMO-LICENSE",
        "engines/META-RULES-DAT-LICENSE",
    ] {
        add(Path::new(resources).join(name));
    }
    add(PROGRAM.into());
    #[cfg(target_os = "macos")]
    for name in [
        "Info.plist",
        "_CodeSignature/CodeResources",
        "Resources/JetClash.icns",
        "MacOS/jetclash-service",
        "MacOS/mihomo",
    ] {
        add(Path::new("Contents").join(name));
    }
    #[cfg(windows)]
    for name in ["JetClash.svg", "jetclash-service.exe", "engines/mihomo.exe"] {
        add(name.into());
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    for name in ["JetClash.svg", "engines/mihomo"] {
        add(name.into());
    }
    entries
}

pub(super) fn plain(path: &Path, dir: bool) -> Result<fs::Metadata> {
    let meta = path.symlink_metadata()?;
    ensure!(if dir { meta.is_dir() } else { meta.is_file() });
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        ensure!(meta.file_attributes() & 0x400 == 0);
    }
    Ok(meta)
}

pub(super) fn parents(path: &Path) -> Result<()> {
    ensure!(
        path.is_absolute()
            && !path
                .components()
                .any(|c| c == std::path::Component::ParentDir)
    );
    for dir in path.ancestors() {
        plain(dir, true)?;
    }
    Ok(())
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub(super) struct Id(u64, u64);

pub(super) fn id(path: &Path, dir: bool) -> Result<Id> {
    let meta = plain(path, dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: geteuid takes no arguments.
        ensure!(meta.uid() == unsafe { libc::geteuid() } && (dir || meta.nlink() == 1));
        Ok(Id(meta.dev(), meta.ino()))
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::*;
        let handle = File::options()
            .access_mode(FILE_READ_ATTRIBUTES)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)?;
        ensure!(!meta.permissions().readonly());
        handle_id(&handle, dir)
    }
}

#[cfg(windows)]
pub(super) fn handle_id(handle: &File, dir: bool) -> Result<Id> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::*;
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: handle and output remain live during the call.
    ensure!(
        unsafe { GetFileInformationByHandle(handle.as_raw_handle(), &mut info) } != 0
            && info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT == 0
            && (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0) == dir
            && (dir || info.nNumberOfLinks == 1)
    );
    Ok(Id(
        info.dwVolumeSerialNumber.into(),
        (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow),
    ))
}

pub(super) fn hash(path: &Path) -> Result<String> {
    checked_hash(path, id(path, false)?)
}

fn checked_hash(path: &Path, expected: Id) -> Result<String> {
    let mut options = File::options();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
        };
        options
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .share_mode(FILE_SHARE_READ);
    }
    let file = options.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = file.metadata()?;
        ensure!(meta.is_file() && meta.nlink() == 1 && Id(meta.dev(), meta.ino()) == expected);
    }
    #[cfg(windows)]
    ensure!(handle_id(&file, false)? == expected);
    let digest = hash_file(&file)?;
    ensure!(id(path, false)? == expected);
    Ok(digest)
}

pub(super) fn hash_file(file: &File) -> Result<String> {
    let mut bytes = Vec::new();
    let max = 192 << 20;
    file.take(max + 1).read_to_end(&mut bytes)?;
    ensure!((1..=max).contains(&(bytes.len() as u64)));
    Ok(jetclash_updates::digest(&bytes))
}

#[derive(Debug, PartialEq, Eq)]
struct Entry {
    id: Id,
    permissions: fs::Permissions,
    modified: std::time::SystemTime,
    hash: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Tree(BTreeMap<PathBuf, Entry>);

impl Tree {
    pub(super) fn verify_members(&self, mut hashes: BTreeMap<PathBuf, String>) -> Result<()> {
        for (name, entry) in &self.0 {
            if let Some(hash) = &entry.hash {
                ensure!(
                    hashes.remove(&Path::new(PACKAGE).join(name)).as_ref() == Some(hash),
                    "Staged file differs from authenticated update"
                );
            }
        }
        ensure!(hashes.is_empty(), "Missing staged files");
        Ok(())
    }

    #[cfg(unix)]
    pub(super) fn restore_directory_modes(mut self, base: &Path, installed: &Self) -> Result<Self> {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        // The enclosing staging directory stays private through the exchange.
        for (name, entry) in &mut self.0 {
            if entry.hash.is_none() {
                let path = base.join(name);
                parents(&path)?;
                let handle = File::open(path)?;
                let meta = handle.metadata()?;
                ensure!(Id(meta.dev(), meta.ino()) == entry.id);
                let mode = installed.0[name].permissions.mode() & 0o755;
                handle.set_permissions(fs::Permissions::from_mode(mode))?;
                entry.permissions = handle.metadata()?.permissions();
            }
        }
        Ok(self)
    }

    pub(super) fn read(base: &Path, full: bool) -> Result<Self> {
        parents(base)?;
        let expected = layout();
        let mut seen = BTreeMap::new();
        let mut total = 0;
        for (name, &dir) in &expected {
            let path = base.join(name);
            let meta = plain(&path, dir)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                ensure!(meta.mode() & 0o6022 == 0 && !meta.permissions().readonly());
            }
            if dir {
                for child in path.read_dir()? {
                    ensure!(expected.contains_key(&name.join(child?.file_name())));
                }
            } else {
                ensure!((1..=192 << 20).contains(&meta.len()));
                total += meta.len();
                ensure!(total <= 512 << 20);
            }
            let identity = id(&path, dir)?;
            seen.insert(
                name.clone(),
                Entry {
                    id: identity,
                    permissions: meta.permissions(),
                    modified: meta.modified()?,
                    hash: (full && !dir)
                        .then(|| checked_hash(&path, identity))
                        .transpose()?,
                },
            );
        }
        Ok(Self(seen))
    }

    pub(super) fn program_hash(&self) -> &str {
        self.0[Path::new(PROGRAM)]
            .hash
            .as_deref()
            .expect("full inventory")
    }

    // Never recursively delete a path that may now hold someone else's files.
    pub(super) fn discard(&self, base: &Path) -> Result<()> {
        ensure!(Self::read(base, true)? == *self);
        for (name, entry) in self.0.iter().rev() {
            let path = base.join(name);
            parents(path.parent().context("Missing parent")?)?;
            ensure!(id(&path, entry.hash.is_none())? == entry.id);
            if entry.hash.is_some() {
                fs::remove_file(path)?;
            } else {
                fs::remove_dir(path)?;
            }
        }
        Ok(())
    }
}

// Before a complete inventory exists, only touch release members in the
// original private directory. Leave unexpected files, links and their parents.
pub(super) fn discard_partial(dir: &Path, original: Id) {
    let owned = || parents(dir).is_ok() && id(dir, true).is_ok_and(|id| id == original);
    for (name, directory) in layout().into_iter().rev() {
        let path = dir.join(PACKAGE).join(name);
        if owned()
            && path.parent().is_some_and(|p| parents(p).is_ok())
            && id(&path, directory).is_ok()
        {
            if directory {
                let _ = fs::remove_dir(path);
            } else {
                let _ = fs::remove_file(path);
            }
        }
    }
    if owned() {
        let _ = fs::remove_dir(dir);
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Install {
    pub path: PathBuf,
    pub root: PathBuf,
    pub lock: Id,
    pub tree: Tree,
}

impl Install {
    pub(super) fn inspect(exe: &Path, root: &Path, full: bool) -> Result<Self> {
        ensure!(cfg!(any(
            all(
                target_os = "macos",
                any(target_arch = "aarch64", target_arch = "x86_64")
            ),
            all(
                target_arch = "x86_64",
                any(windows, all(target_os = "linux", target_env = "gnu"))
            )
        )));
        let path = exe
            .ancestors()
            .nth(Path::new(PROGRAM).components().count())
            .context("Missing package")?;
        ensure!(path.file_name().is_some_and(|n| n == PACKAGE) && exe == path.join(PROGRAM));
        #[cfg(target_os = "linux")]
        ensure!(!path.starts_with("/usr"));
        parents(path)?;
        parents(root)?;
        let path = path.canonicalize()?;
        let root = root.canonicalize()?;
        ensure!(!path.starts_with(&root) && !root.starts_with(&path));
        let parent = path.parent().context("Missing parent")?;
        #[cfg(unix)]
        {
            use std::{
                ffi::CString,
                os::unix::{ffi::OsStrExt, fs::MetadataExt},
            };
            let meta = parent.metadata()?;
            ensure!(meta.dev() == path.metadata()?.dev() && meta.mode() & 0o002 == 0);
            let parent = CString::new(parent.as_os_str().as_bytes())?;
            // SAFETY: a live, NUL-terminated pathname.
            ensure!(unsafe { libc::access(parent.as_ptr(), libc::W_OK | libc::X_OK) } == 0);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            use windows_sys::Win32::Storage::FileSystem::{
                FILE_ADD_SUBDIRECTORY, FILE_FLAG_BACKUP_SEMANTICS,
            };
            File::options()
                .access_mode(FILE_ADD_SUBDIRECTORY)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
                .open(parent)?;
        }
        let lock = id(&root.join("app.lock"), false)?;
        let tree = Tree::read(&path, full)?;
        Ok(Self {
            path,
            root,
            lock,
            tree,
        })
    }
}
