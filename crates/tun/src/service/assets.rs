//! Session files exist only underneath a system-owned, access-controlled
//! directory. Verify the bytes actually written, even if the application
//! bundle was replaced after the service started.
use super::{network::Audit, platform};
use anyhow::{Context, Result, ensure};
use jetclash_tun::hosted::{Adapter, Policy};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

const INVALID: &str = "Invalid service installation";
const MAX_ASSET: u64 = 128 << 20;
const GEO: [(&str, &str); 3] = [
    (
        "Country.mmdb",
        "d6cdab811a93347bd21553e097a849b9a824ed47922342f284cf9126680e11ec",
    ),
    (
        "geoip.dat",
        "abfb82e23d03573848fd58c2504813a95ad409abec6e2b234f287a69bae54579",
    ),
    (
        "geosite.dat",
        "a2649047390a543369f7b48e473a18ee0074fb034e15f1a3fecb2d593988016a",
    ),
];
pub(super) fn pin() -> Result<&'static str> {
    let upstream = match (std::env::consts::OS, std::env::consts::ARCH) {
        ("macos", "aarch64") => "24601096e9fbee0c4917c5deb78b998c255308bce107727f65f7f92034e8e071",
        ("macos", "x86_64") => "550d3e66540dc99b2344633fab65132e4546aad5b3dde4f687db672c611a4a3e",
        ("windows", "x86_64") => "ab30f18dbe4daa7923ce119287e6493c190a63eb18ca12ecbc00ab2549ae7a89",
        ("windows", "aarch64") => {
            "3e673a3fe151bc27648a04a48067512fc51cf2995703869d4d0ce4045b9a4d16"
        }
        _ => anyhow::bail!(INVALID),
    };
    #[cfg(target_os = "macos")]
    if let Some(pin) = option_env!("JETCLASH_PACKAGED_MIHOMO") {
        let signed = std::hint::black_box(pin)
            .strip_prefix("jetclash-mihomo:")
            .and_then(|s| s.strip_prefix(upstream))
            .and_then(|s| s.strip_prefix(':'))
            .context(INVALID)?;
        ensure!(
            signed.len() == 64 && signed.bytes().all(|b| b.is_ascii_hexdigit()),
            INVALID
        );
        return Ok(signed);
    }
    Ok(upstream)
}

pub(super) fn hash(path: &Path) -> Result<String> {
    digest(platform::open_asset(path)?)
}

fn digest(file: File) -> Result<String> {
    let meta = file.metadata()?;
    ensure!(
        meta.is_file() && (1..=MAX_ASSET).contains(&meta.len()),
        INVALID
    );
    let mut digest = Sha256::new();
    ensure!(
        std::io::copy(&mut file.take(MAX_ASSET + 1), &mut digest)? == meta.len(),
        INVALID
    );
    Ok(format!("{:x}", digest.finalize()))
}

pub(super) fn copy(source: &Path, dest: &Path, expected: &str) -> Result<()> {
    #[cfg(windows)]
    let file = jetclash_tun::windows::identity::installed_file(source)?;
    #[cfg(target_os = "macos")]
    let file = platform::open_asset(source)?;
    copy_from(file, dest, expected)
}

fn copy_from(file: File, dest: &Path, expected: &str) -> Result<()> {
    let meta = file.metadata()?;
    ensure!(
        meta.is_file() && (1..=MAX_ASSET).contains(&meta.len()),
        INVALID
    );
    let mut out = File::create_new(dest)?;
    ensure!(
        std::io::copy(&mut file.take(MAX_ASSET + 1), &mut out)? == meta.len(),
        INVALID
    );
    out.sync_all()?;
    drop(out);
    ensure!(hash(dest)? == expected, INVALID);
    Ok(())
}

pub(super) fn copy_geo(source: &Path, dest: &Path) -> Result<()> {
    for (name, expected) in GEO {
        copy(&source.join(name), &dest.join(name), expected)?;
    }
    Ok(())
}

#[cfg(windows)]
pub(super) fn verify_source(bin: &Path, source: &Path) -> Result<()> {
    use jetclash_tun::windows::identity::installed_file;
    ensure!(digest(installed_file(bin)?)? == pin()?, INVALID);
    for (name, expected) in GEO {
        ensure!(
            digest(installed_file(&source.join(name))?)? == expected,
            INVALID
        );
    }
    Ok(())
}

/// The system-only lock outlives the core. On Darwin, the child's copy also
/// prevents a replacement daemon from racing launchd group cleanup.
pub(super) struct Workspace {
    pub lock: File,
    pub dir: PathBuf,
    pub bin: PathBuf,
    pub controller: PathBuf,
    pub config: PathBuf,
    retain: bool,
}

pub(super) fn lock(root: &Path) -> Result<File> {
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW_ANY | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
        // Windows byte-range locks are not inherited. Deny sharing at open
        // time and inherit the very same file object in the suspended child.
        options
            .share_mode(0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let lock = options.open(root.join("owner"))?;
    private_file(&lock)?;
    lock.try_lock().ok().context(INVALID)?;
    Ok(lock)
}

fn private_file(file: &File) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = file.metadata()?;
        // SAFETY: read-only query; production runs with real and effective UID 0.
        ensure!(
            meta.is_file()
                && meta.uid() == unsafe { libc::geteuid() }
                && meta.nlink() == 1
                && meta.mode() & 0o077 == 0,
            INVALID
        );
        Ok(())
    }
    #[cfg(windows)]
    jetclash_tun::windows::identity::private_file(file)
}

fn private_directory(dir: &Path) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = fs::symlink_metadata(dir)?;
        // SAFETY: read-only effective identity query.
        ensure!(
            meta.is_dir() && meta.uid() == unsafe { libc::geteuid() } && meta.mode() & 0o077 == 0,
            INVALID
        );
        Ok(())
    }
    #[cfg(windows)]
    jetclash_tun::windows::identity::private_directory(dir)
}

pub(super) fn journal(path: &Path) -> Result<Option<Vec<u8>>> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Ok(meta) => ensure!(meta.is_file(), INVALID),
        Err(e) => return Err(e.into()),
    }
    let file = platform::open_asset(path)?;
    private_file(&file)?;
    let mut bytes = Vec::new();
    file.take((64 << 10) + 1).read_to_end(&mut bytes)?;
    ensure!((1..=64 << 10).contains(&bytes.len()), INVALID);
    Ok(Some(bytes))
}

/// A crash during a write leaves only an uncommitted .new file. The
/// operation it describes must not run until the rename has succeeded.
pub(super) fn publish(path: &Path, record: &impl serde::Serialize) -> Result<()> {
    ensure!(!path.try_exists()?, INVALID);
    write_record(path, record, false)
}

fn write_record(path: &Path, record: &impl Serialize, replace: bool) -> Result<()> {
    let bytes = serde_json::to_vec(record)?;
    ensure!((1..=64 << 10).contains(&bytes.len()), INVALID);
    let mut name = path.as_os_str().to_owned();
    name.push(".new");
    let pending = PathBuf::from(name);
    let mut file = create_private(&pending)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    drop(file);
    #[cfg(target_os = "macos")]
    {
        ensure!(replace == path.try_exists()?, INVALID);
        fs::rename(pending, path)?;
        File::open(path.parent().context(INVALID)?)?.sync_all()?;
    }
    #[cfg(windows)]
    {
        use jetclash_tun::windows::wide;
        use windows_sys::Win32::Storage::FileSystem::{
            MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
        };
        let flags = MOVEFILE_WRITE_THROUGH
            | if replace {
                MOVEFILE_REPLACE_EXISTING
            } else {
                0
            };
        // SAFETY: both terminated names reside in the same private directory.
        // Do not begin a network operation until the rename is durable.
        ensure!(
            unsafe { MoveFileExW(wide(&pending).as_ptr(), wide(path).as_ptr(), flags) } != 0,
            INVALID
        );
    }
    Ok(())
}

// Check inheritance before publishing proof or writing any profile bytes.
fn create_private(path: &Path) -> Result<File> {
    let mut options = OpenOptions::new();
    options.read(true).write(true).create_new(true);
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.open(path)?;
    private_file(&file)?;
    Ok(file)
}

/// Only a positive, intact Disabled record proves this child could not have
/// changed the network. An incomplete or missing record proves nothing.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
enum Phase {
    Disabled,
    Armed,
}

fn device(buf: &[u8]) -> Result<(Audit, Phase)> {
    let (adapter, ipv6, phase): (Adapter, bool, Phase) =
        serde_json::from_slice(buf).ok().context(INVALID)?;
    // Adapter accepts defaults for UI input, but a journal must record
    // every field, in the exact format published by this service.
    ensure!(
        serde_json::to_vec(&(&adapter, ipv6, phase))? == buf,
        INVALID
    );
    let doc = serde_json::json!({"tun":adapter.render(ipv6),"ipv6":ipv6});
    ensure!(Adapter::from_rendered(&doc)? == adapter, INVALID);
    let audit = Audit::new(Policy {
        adapter,
        ipv6,
        mixed: 0,
        http: None,
        socks: None,
        lan: false,
        dns: None,
    })?;
    Ok((audit, phase))
}

fn record(dir: &Path) -> Result<(Audit, Phase)> {
    device(&journal(&dir.join("device.json"))?.context(INVALID)?)
}

fn arm(dir: &Path, policy: &Policy) -> Result<()> {
    let (audit, phase) = record(dir)?;
    ensure!(
        phase == Phase::Disabled
            && audit.policy.adapter == policy.adapter
            && audit.policy.ipv6 == policy.ipv6,
        INVALID
    );
    write_record(
        &dir.join("device.json"),
        &(&policy.adapter, policy.ipv6, Phase::Armed),
        true,
    )?;
    ensure!(record(dir)?.1 == Phase::Armed, INVALID);
    Ok(())
}

fn canonical_id(s: &str) -> bool {
    uuid::Uuid::parse_str(s).is_ok_and(|id| {
        id.get_version_num() == 4
            && id.get_variant() == uuid::Variant::RFC4122
            && id.simple().to_string() == s
    })
}

/// A session directory can only become visible with its complete recovery
/// record. A crash before the rename cannot have launched a core. Never infer
/// this from a missing file in a directory that may have been active.
pub(super) fn begin_session(root: &Path, policy: &Policy) -> Result<PathBuf> {
    let id = uuid::Uuid::new_v4().simple();
    let staging = root.join(format!("staging-{id}"));
    let session = root.join(format!("session-{id}"));
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(&staging)?;
    }
    #[cfg(windows)]
    fs::create_dir(&staging)?;
    private_directory(&staging)?;
    publish(
        &staging.join("device.json"),
        &(&policy.adapter, policy.ipv6, Phase::Disabled),
    )?;
    ensure!(!session.try_exists()?, INVALID);
    fs::rename(staging, &session)?;
    #[cfg(target_os = "macos")]
    File::open(root)?.sync_all()?;
    Ok(session)
}

// Windows can signal the process handle before the last share on an image,
// mapped database or working directory has been released. Only retry private
// file removal/rename, never a proof read, OS audit or device operation.
fn cleanup_files(mut operation: impl FnMut() -> io::Result<()>) -> io::Result<()> {
    #[cfg(windows)]
    return wait_for_files(&mut operation, std::time::Duration::from_millis(750));
    #[cfg(not(windows))]
    operation()
}

#[cfg(any(windows, test))]
fn wait_for_files(
    mut operation: impl FnMut() -> io::Result<()>,
    budget: std::time::Duration,
) -> io::Result<()> {
    use std::time::{Duration, Instant};
    use windows_sys::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_DIR_NOT_EMPTY, ERROR_LOCK_VIOLATION, ERROR_SHARING_VIOLATION,
    };
    let deadline = Instant::now() + budget;
    let mut delay = Duration::from_millis(20);
    loop {
        let Err(error) = operation() else {
            return Ok(());
        };
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero()
            || !matches!(
                error.raw_os_error().map(|code| code as u32),
                Some(
                    ERROR_ACCESS_DENIED
                        | ERROR_DIR_NOT_EMPTY
                        | ERROR_SHARING_VIOLATION
                        | ERROR_LOCK_VIOLATION
                )
            )
        {
            return Err(error);
        }
        std::thread::sleep(delay.min(left));
        delay = (delay * 2).min(Duration::from_millis(150));
    }
}

fn retire(dir: &Path) -> Result<()> {
    // Mark verification complete before deleting any journal. Even a crash
    // halfway through recursive deletion leaves an unambiguous state.
    let retired = dir.with_file_name(format!("retired-{}", uuid::Uuid::new_v4().simple()));
    cleanup_files(|| fs::rename(dir, &retired))?;
    cleanup_files(|| fs::remove_dir_all(&retired))?;
    Ok(())
}

fn scrub(dir: &Path) -> io::Result<()> {
    // The lifetime lock or a direct wait has already established exit.
    // Erase credentials first, even if a different file is still in use
    // or the network audit has to be retried later.
    match fs::remove_file(dir.join("config.yaml")) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if entry.file_name() == "device.json" {
            continue;
        }
        #[cfg(windows)]
        if matches!(
            entry.file_name().to_str(),
            Some("network.pending" | "wintun.json" | "wfp.json" | "wfp.pending" | "mihomo.exe")
        ) {
            continue;
        }
        if entry.file_type()?.is_dir() {
            fs::remove_dir_all(entry.path())?;
        } else {
            fs::remove_file(entry.path())?;
        }
    }
    Ok(())
}

// On forced service termination the lock and OS adapter must both be gone.
// Never kill a process by stale PID or delete a route owned by another app.
pub(super) fn reconcile(root: &Path) -> Result<()> {
    reconcile_with(root, Audit::removed)
}

fn close_session(
    path: &Path,
    expected: Option<(&Policy, bool)>,
    removed: impl FnOnce(&Audit) -> bool,
) -> Result<()> {
    cleanup_files(|| scrub(path))?;
    let (audit, phase) = record(path)?;
    if let Some((policy, attempted)) = expected {
        ensure!(
            audit.policy.adapter == policy.adapter
                && audit.policy.ipv6 == policy.ipv6
                && (phase == Phase::Armed) == attempted,
            INVALID
        );
    }
    if phase == Phase::Armed {
        platform::reconcile(path, &audit.policy)?;
        // In particular a successful Windows class-installer call does
        // not establish that the device or its IP Helper rows are gone.
        ensure!(removed(&audit), INVALID);
    }
    retire(path)
}

fn reconcile_with(root: &Path, removed: impl Fn(&Audit) -> bool) -> Result<()> {
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let path = entry.path();
        let name = entry.file_name();
        if name == "owner" {
            continue;
        }
        private_directory(&path)?;
        let name = name.to_str().context(INVALID)?;
        if name.strip_prefix("retired-").is_some_and(canonical_id) {
            cleanup_files(|| fs::remove_dir_all(&path))?;
            continue;
        }
        if name.strip_prefix("staging-").is_some_and(canonical_id) {
            // No executable or OS journal may be created during this phase.
            for row in fs::read_dir(&path)? {
                let row = row?;
                ensure!(
                    matches!(
                        row.file_name().to_str(),
                        Some("device.json" | "device.json.new")
                    ) && row.file_type()?.is_file(),
                    INVALID
                );
            }
            retire(&path)?;
            continue;
        }
        ensure!(
            name.strip_prefix("session-").is_some_and(canonical_id),
            INVALID
        );
        close_session(&path, None, &removed)?;
    }
    Ok(())
}

pub(super) fn recover() -> Result<()> {
    recover_at(&platform::private_root()?, Audit::removed)
}

pub(super) fn recover_at(root: &Path, removed: impl Fn(&Audit) -> bool) -> Result<()> {
    let _lock = lock(root)?;
    reconcile_with(root, removed)
}

pub(super) fn recover_interrupted(audit: &Audit) -> Result<()> {
    let root = platform::private_root()?;
    let _lock = lock(&root)?;
    reconcile(&root)?;
    ensure!(audit.removed(), INVALID);
    Ok(())
}

impl Workspace {
    #[cfg(all(test, windows))]
    pub(super) fn suspended_fixture(root: &Path) -> Result<Self> {
        use std::os::windows::fs::OpenOptionsExt;
        let lock = File::options()
            .read(true)
            .write(true)
            .create_new(true)
            .share_mode(0)
            .open(root.join("owner"))?;
        Ok(Self {
            lock,
            dir: root.to_owned(),
            bin: std::env::current_exe()?,
            controller: platform::endpoint(root),
            config: root.join("unused.yaml"),
            retain: true,
        })
    }

    #[cfg(all(test, windows))]
    pub(super) fn disabled_fixture(root: &Path, mut doc: Value) -> Result<Self> {
        // The CI checkout is outside Program Files. Pin every copy by content
        // and keep the test paths and the test-only inputs out of stage().
        let mut work = Self::suspended_fixture(root)?;
        let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../engines");
        work.bin = root.join("mihomo.exe");
        work.config = root.join("config.yaml");
        for (name, expected) in GEO.into_iter().chain([("mihomo.exe", pin()?)]) {
            copy_from(
                platform::open_asset(&source.join(name))?,
                &root.join(name),
                expected,
            )?;
        }
        Policy::validate(&doc)?;
        platform::configure(&mut doc, &work.controller)?;
        doc["tun"]["enable"] = false.into();
        File::create_new(&work.config)?.write_all(&serde_json::to_vec(&doc)?)?;
        Ok(work)
    }

    pub fn stage(policy: &Policy, document: Value) -> Result<Self> {
        let root = platform::private_root()?;
        let lock = lock(&root)?;
        reconcile(&root)?;
        let (bin, source) = platform::source()?;
        let dir = begin_session(&root, policy)?;
        Self::create(dir, lock, &bin, &source, document)
    }

    pub(super) fn create(
        dir: PathBuf,
        lock: File,
        bin: &Path,
        source: &Path,
        mut document: Value,
    ) -> Result<Self> {
        let mut work = Self {
            lock,
            bin: PathBuf::new(),
            config: dir.join("config.yaml"),
            controller: platform::endpoint(&dir),
            dir,
            retain: false,
        };
        work.bin = platform::stage_binary(bin, &work.dir)?;
        copy_geo(source, &work.dir)?;
        // The client may never provide these controller settings. Leave TUN
        // disabled in the file even after activation: a restart must not
        // recreate the interface without another explicit Commit.
        platform::configure(&mut document, &work.controller)?;
        document["tun"]["enable"] = false.into();
        let mut out = create_private(&work.config)?;
        out.write_all(&serde_json::to_vec(&document)?)?;
        out.sync_all()?;
        Ok(work)
    }

    /// Arm before attempting process creation. A partial launch must retain
    /// its journal until the inherited lock can be reacquired and audited.
    pub fn retain_for_recovery(&mut self) {
        self.retain = true;
    }

    /// A crash after this transition is indistinguishable from a lost reply
    /// to PATCH. Even if no adapter appeared, require a full system audit.
    pub fn arm(&self, policy: &Policy) -> Result<()> {
        arm(&self.dir, policy)
    }

    pub fn finish(&mut self, policy: &Policy, attempted: bool) -> bool {
        self.retain = true;
        close_session(&self.dir, Some((policy, attempted)), Audit::removed).is_ok()
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        if !self.retain {
            let _ = retire(&self.dir);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_file_cleanup_only_retries_transient_windows_errors() {
        use std::time::Duration;
        use windows_sys::Win32::Foundation::{
            ERROR_ACCESS_DENIED, ERROR_DIR_NOT_EMPTY, ERROR_FILE_NOT_FOUND, ERROR_INVALID_HANDLE,
            ERROR_LOCK_VIOLATION, ERROR_SHARING_VIOLATION,
        };
        for (code, retry) in [
            (ERROR_ACCESS_DENIED, true),
            (ERROR_DIR_NOT_EMPTY, true),
            (ERROR_SHARING_VIOLATION, true),
            (ERROR_LOCK_VIOLATION, true),
            (ERROR_FILE_NOT_FOUND, false),
            (ERROR_INVALID_HANDLE, false),
        ] {
            let mut calls = 0;
            let error = || io::Error::from_raw_os_error(code as i32);
            let result = wait_for_files(
                || {
                    calls += 1;
                    if calls == 1 { Err(error()) } else { Ok(()) }
                },
                Duration::from_secs(1),
            );
            assert_eq!(result.is_ok(), retry);
            assert_eq!(calls, if retry { 2 } else { 1 });
            let failure = wait_for_files(|| Err(error()), Duration::ZERO).unwrap_err();
            assert_eq!(failure.raw_os_error(), Some(code as i32));
        }
    }

    #[cfg(windows)]
    #[test]
    fn locked_files_never_retire_early_and_can_be_retried() -> Result<()> {
        use std::os::windows::fs::OpenOptionsExt;
        let tmp = tempfile::tempdir()?;
        let dir = tmp.path().join("session");
        fs::create_dir(&dir)?;
        let config = dir.join("config.yaml");
        let asset = dir.join("Country.mmdb");
        let journal = dir.join("device.json");
        let image = dir.join("mihomo.exe");
        for path in [&config, &asset, &journal, &image] {
            fs::write(path, b"fixture")?;
        }
        let hold = |path| File::options().read(true).share_mode(0).open(path);
        let database = hold(&asset)?;
        assert!(cleanup_files(|| scrub(&dir)).is_err());
        assert!(!config.try_exists()? && database.metadata()?.is_file() && journal.is_file());
        drop(database);
        cleanup_files(|| scrub(&dir))?;
        assert!(!asset.try_exists()? && image.is_file() && journal.is_file());
        let mapped = hold(&image)?;
        std::thread::scope(|scope| {
            scope.spawn(move || {
                std::thread::sleep(std::time::Duration::from_millis(120));
                drop(mapped);
            });
            retire(&dir)
        })?;
        assert_eq!(fs::read_dir(tmp.path())?.count(), 0);
        Ok(())
    }

    #[test]
    fn only_regular_verified_inputs_are_staged() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        let src = root.join("src");
        let dest = root.join("dest");
        fs::write(&src, b"abc")?;
        let hash = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        let attempt = || copy_from(platform::open_asset(&src)?, &dest, hash);
        attempt()?;
        assert!(attempt().is_err());
        fs::remove_file(&dest)?;
        fs::write(&src, b"x")?;
        assert!(attempt().is_err());
        #[cfg(unix)]
        {
            let link = root.join("link");
            std::os::unix::fs::symlink(&src, &link)?;
            assert!(platform::open_asset(&link).is_err());
        }
        Ok(())
    }

    #[test]
    fn a_journal_is_not_a_partial_editor_document() -> Result<()> {
        let mut adapter = Adapter {
            dns_mode: "disabled".into(),
            ..Adapter::default()
        };
        adapter.allocate()?;
        let data = serde_json::to_vec(&(&adapter, false, Phase::Disabled))?;
        assert_eq!(device(&data)?.0.policy.adapter, adapter);
        let mut doc = serde_json::to_value((&adapter, false, Phase::Disabled))?;
        assert!(device(&serde_json::to_vec(&(&adapter, false))?).is_err());
        assert!(device(&serde_json::to_vec(&(&adapter, false, "unknown"))?).is_err());
        for field in adapter.render(false).as_object().unwrap().keys() {
            let mut partial = doc.clone();
            if partial[0]
                .as_object_mut()
                .unwrap()
                .shift_remove(field)
                .is_some()
            {
                assert!(device(&serde_json::to_vec(&partial)?).is_err(), "{field}");
            }
        }
        doc[0]["device"] = "../other".into();
        assert!(device(&serde_json::to_vec(&doc)?).is_err());
        for n in 0..data.len() {
            assert!(device(&data[..n]).is_err());
        }
        Ok(())
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn interrupted_staging_and_retirement_are_distinct_from_active_sessions() -> Result<()> {
        use std::os::unix::fs::DirBuilderExt;
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        let dir = |prefix: &str| -> Result<PathBuf> {
            let path = root.join(format!("{prefix}-{}", uuid::Uuid::new_v4().simple()));
            fs::DirBuilder::new().mode(0o700).create(&path)?;
            Ok(path)
        };
        for name in ["staging", "retired"] {
            let path = dir(name)?;
            fs::write(path.join("device.json.new"), "[{")?;
            if name == "retired" {
                fs::write(path.join("device.json"), "partial")?;
                fs::write(path.join("config.yaml"), "synthetic")?;
            }
            recover_at(&root, |_| panic!("no published session"))?;
            assert!(!path.try_exists()?);
        }
        let live = dir("session")?;
        let file = live.join("device.json");
        let adapter = Adapter {
            device: "utun2048".into(),
            dns_mode: "hijack".into(),
            ..Default::default()
        };
        let record = (&adapter, true, Phase::Armed);
        publish(&file, &record)?;
        assert!(publish(&file, &record).is_err());
        fs::write(live.join("config.yaml"), "sensitive")?;
        fs::create_dir(live.join("cache"))?;
        fs::write(live.join("cache/providers"), "sensitive")?;
        let parent = lock(&root)?;
        let inherited = parent.try_clone()?;
        drop(parent);
        assert!(recover_at(&root, |_| panic!("child still owns lock")).is_err());
        assert!(live.join("config.yaml").is_file());
        drop(inherited);
        assert!(
            recover_at(&root, |audit| {
                assert_eq!(audit.policy.adapter, adapter);
                assert!(audit.policy.ipv6);
                false
            })
            .is_err()
        );
        assert_eq!(fs::read_dir(&live)?.count(), 1);
        assert_eq!(journal(&file)?.unwrap(), serde_json::to_vec(&record)?);
        recover_at(&root, |_| true)?;
        assert_eq!(fs::read_dir(&root)?.count(), 1);
        assert!(!live.try_exists()? && root.join("owner").is_file());
        Ok(())
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn an_interruption_before_commit_never_claims_someone_elses_device() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        let adapter = Adapter {
            device: "utun2048".into(),
            dns_mode: "hijack".into(),
            ..Default::default()
        };
        let policy = device(&serde_json::to_vec(&(&adapter, true, Phase::Disabled))?)?
            .0
            .policy;
        let dir = begin_session(&root, &policy)?;
        let mut foreign = policy.clone();
        foreign.adapter.device = "utun2049".into();
        assert!(arm(&dir, &foreign).is_err());
        assert_eq!(record(&dir)?.1, Phase::Disabled);
        fs::write(dir.join("config.yaml"), "sensitive")?;
        // A crash while writing the new record leaves the last complete
        // phase authoritative. The controller has not received a PATCH.
        fs::write(dir.join("device.json.new"), "[")?;
        assert!(arm(&dir, &policy).is_err());
        assert!(close_session(&dir, Some((&policy, true)), |_| panic!("phase mismatch")).is_err());
        assert!(dir.is_dir() && !dir.join("config.yaml").try_exists()?);
        recover_at(&root, |_| panic!("no network change was possible"))?;
        assert!(!dir.try_exists()?);

        let dir = begin_session(&root, &policy)?;
        arm(&dir, &policy)?;
        assert_eq!(record(&dir)?.1, Phase::Armed);
        assert!(arm(&dir, &policy).is_err());
        assert!(close_session(&dir, Some((&foreign, true)), |_| panic!("foreign device")).is_err());
        assert!(close_session(&dir, Some((&policy, false)), |_| panic!("wrong phase")).is_err());
        assert!(recover_at(&root, |_| false).is_err() && dir.is_dir());
        recover_at(&root, |audit| audit.policy == policy)?;
        assert!(!dir.try_exists()?);
        Ok(())
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn missing_or_misplaced_recovery_proof_cannot_confirm_an_exit() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        let _owner = lock(&root)?;
        let adapter = Adapter {
            device: "utun2048".into(),
            dns_mode: "disabled".into(),
            ..Default::default()
        };
        let policy = device(&serde_json::to_vec(&(&adapter, false, Phase::Disabled))?)?
            .0
            .policy;
        let path = begin_session(&root, &policy)?;
        let file = path.join("device.json");
        assert_eq!(device(&journal(&file)?.unwrap())?.0.policy, policy);
        fs::remove_file(&file)?;
        fs::write(path.join("config.yaml"), "synthetic")?;
        let reject = || assert!(reconcile_with(&root, |_| panic!("no proof")).is_err());
        reject();
        assert!(!path.join("config.yaml").try_exists()? && path.is_dir());
        let staging = root.join(format!("staging-{}", uuid::Uuid::new_v4().simple()));
        fs::rename(path, &staging)?;
        fs::write(staging.join("network.pending"), "unexpected")?;
        reject();
        assert!(staging.join("network.pending").is_file());
        Ok(())
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn foreign_paths_or_unreadable_journals_never_confirm_recovery() -> Result<()> {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?.join("private");
        fs::DirBuilder::new().mode(0o700).create(&root)?;
        let other = root.with_file_name("other");
        fs::DirBuilder::new().mode(0o700).create(&other)?;
        let target = other.join("untouched");
        fs::write(&target, "outside")?;
        let owner = root.join("owner");
        let reject = || assert!(recover_at(&root, |_| true).is_err());
        symlink(&target, &owner)?;
        reject();
        fs::remove_file(&owner)?;
        fs::hard_link(&target, &owner)?;
        reject();
        fs::remove_file(&owner)?;
        let id = uuid::Uuid::new_v4();
        for name in [
            "unrelated".to_owned(),
            format!("session-{id}"),
            "retired-invalid".to_owned(),
        ] {
            let dir = root.join(name);
            fs::DirBuilder::new().mode(0o700).create(&dir)?;
            reject();
            fs::remove_dir(dir)?;
        }
        let dir = root.join(format!("session-{}", id.simple()));
        symlink(&other, &dir)?;
        reject();
        fs::remove_file(&dir)?;
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        let file = dir.join("device.json");
        symlink(&target, &file)?;
        reject();
        fs::remove_file(&file)?;
        fs::write(&file, "[")?;
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600))?;
        reject();
        fs::write(&file, vec![b' '; (64 << 10) + 1])?;
        reject();
        assert_eq!(fs::read_to_string(&target)?, "outside");
        assert!(file.try_exists()?);
        Ok(())
    }
}
