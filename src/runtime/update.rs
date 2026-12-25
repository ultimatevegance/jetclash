//! Private to this installation. Neither the selection nor the slots are part
//! of State, profile imports, or backups. Only the control worker writes here.
use crate::data::{atomic_write, private_dir, read_limited};
use anyhow::{Context, Result, ensure};
pub use jetclash_updates::{
    BUNDLED, Offer, Prepared, check, check_via, download, download_with_progress_via,
};
use jetclash_updates::{MAX_BINARY, digest, version};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Status {
    pub current: String,
    pub previous: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) enum Engine {
    #[default]
    Bundled,
    Stable {
        slot: u8,
        tag: String,
        sha256: String,
    },
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    current: Engine,
    previous: Option<Engine>,
}

fn folder(root: &Path) -> Result<PathBuf> {
    let dir = root.join("core-updates");
    ensure!(!dir.is_symlink(), "Unsafe core update folder");
    if dir.try_exists()? {
        let metadata = fs::symlink_metadata(&dir)?;
        ensure!(metadata.is_dir(), "Invalid core update folder");
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            // SAFETY: geteuid has no preconditions.
            ensure!(
                metadata.uid() == unsafe { libc::geteuid() } && metadata.mode() & 0o077 == 0,
                "Unsafe core update permissions"
            );
        }
    }
    Ok(dir)
}

fn regular(path: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    ensure!(metadata.is_file(), "Unsafe core update file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: geteuid has no preconditions.
        ensure!(
            metadata.uid() == unsafe { libc::geteuid() }
                && metadata.nlink() == 1
                && metadata.mode() & 0o6077 == 0,
            "Unsafe core file permissions"
        );
    }
    Ok(())
}

fn slot_path(dir: &Path, slot: u8) -> PathBuf {
    dir.join(format!("mihomo-{slot}{}", std::env::consts::EXE_SUFFIX))
}

// Payload pins from scripts/prepare-engines.py. A signed macOS package
// binds the upstream digest to the re-signed bytes at build time.
pub(crate) fn verify_bundle(path: &Path) -> Result<()> {
    let upstream = match (std::env::consts::OS, std::env::consts::ARCH) {
        ("macos", "aarch64") => "24601096e9fbee0c4917c5deb78b998c255308bce107727f65f7f92034e8e071",
        ("macos", "x86_64") => "550d3e66540dc99b2344633fab65132e4546aad5b3dde4f687db672c611a4a3e",
        ("linux", "aarch64") => "482a2c247334e892356598d956d492067d100cc7cc874145b0e0c96e4529db13",
        ("linux", "x86_64") => "ab320356310bc646eb157cb0ad6e1778c7d3e7de3451d0e320ccf8f98e9d5031",
        ("windows", "aarch64") => {
            "3e673a3fe151bc27648a04a48067512fc51cf2995703869d4d0ce4045b9a4d16"
        }
        ("windows", "x86_64") => "ab30f18dbe4daa7923ce119287e6493c190a63eb18ca12ecbc00ab2549ae7a89",
        _ => anyhow::bail!("No pinned Mihomo payload for this platform"),
    };
    ensure!(
        fs::symlink_metadata(path)?.is_file(),
        "Invalid bundled Mihomo"
    );
    let actual = digest(&read_limited(path, MAX_BINARY)?);
    #[cfg(target_os = "macos")]
    let package = option_env!("JETCLASH_PACKAGED_MIHOMO");
    #[cfg(not(target_os = "macos"))]
    let package = None::<&str>;
    let matches = match package {
        Some(pin) => pin == format!("jetclash-mihomo:{upstream}:{actual}"),
        None => actual == upstream,
    };
    ensure!(matches, "Bundled Mihomo SHA-256 mismatch");
    Ok(())
}

impl Engine {
    pub(super) fn tag(&self) -> &str {
        match self {
            Self::Bundled => BUNDLED,
            Self::Stable { tag, .. } => tag,
        }
    }
    fn slot(&self) -> Option<u8> {
        match self {
            Self::Bundled => None,
            Self::Stable { slot, .. } => Some(*slot),
        }
    }
    // Stored records can predate the current application bundle. Validate
    // their structure before ever interpreting a superseded version.
    fn validate_record(&self) -> Result<()> {
        if let Self::Stable { slot, tag, sha256 } = self {
            version(tag)?;
            ensure!(
                *slot < 3 && sha256.len() == 64 && sha256.bytes().all(|b| b.is_ascii_hexdigit()),
                "Invalid core selection"
            );
        }
        Ok(())
    }
    pub(super) fn resolve(&self, root: &Path, bundled: PathBuf) -> Result<PathBuf> {
        self.validate_record()?;
        let Self::Stable { slot, tag, sha256 } = self else {
            return Ok(bundled);
        };
        // A launch receipt never gets the compatibility treatment applied
        // to saved preferences. Do not execute superseded slot contents.
        ensure!(version(tag)? > version(BUNDLED)?, "Outdated Mihomo slot");
        let path = slot_path(&folder(root)?, *slot);
        regular(&path)?;
        let bytes = read_limited(&path, MAX_BINARY)?;
        ensure!(
            !bytes.is_empty() && digest(&bytes) == *sha256,
            "Installed Mihomo SHA-256 mismatch"
        );
        Ok(path)
    }
}

impl Selection {
    fn read(root: &Path) -> Result<Self> {
        let file = folder(root)?.join("selection.json");
        if !file.is_symlink() && !file.try_exists()? {
            return Ok(Self::default());
        }
        regular(&file)?;
        let mut selection: Self = serde_json::from_slice(&read_limited(&file, 2048)?)?;
        selection.current.validate_record()?;
        if let Some(prev) = &selection.previous {
            prev.validate_record()?;
            ensure!(
                selection.current != Engine::Bundled
                    && prev.slot() != selection.current.slot()
                    && (*prev == Engine::Bundled
                        || version(prev.tag())? < version(selection.current.tag())?),
                "Invalid previous stable core"
            );
        }
        // The meaning of Bundled moves with an app upgrade. Never discard an
        // installed, newer engine just because its fallback is now obsolete.
        let bundle = version(BUNDLED)?;
        if version(selection.current.tag())? <= bundle {
            return Ok(Self::default());
        }
        if let Some(previous) = &mut selection.previous
            && version(previous.tag())? <= bundle
        {
            *previous = Engine::Bundled;
        }
        Ok(selection)
    }
    fn uses(&self, slot: u8) -> bool {
        self.current.slot() == Some(slot)
            || self.previous.as_ref().and_then(Engine::slot) == Some(slot)
    }
}
pub(super) fn current(root: &Path) -> Result<Engine> {
    Ok(Selection::read(root)?.current)
}
pub(super) fn status(root: &Path) -> Result<Status> {
    let selection = Selection::read(root)?;
    Ok(Status {
        current: selection.current.tag().into(),
        previous: selection.previous.map(|p| p.tag().into()),
    })
}

/// After an app upgrade whose bundled core equals or surpasses a previously
/// downloaded core, rewrite the superseded selection and reclaim old slot files.
pub(crate) fn prune_superseded(root: &Path) {
    let Ok(dir) = folder(root) else {
        return;
    };
    let file = dir.join("selection.json");
    if regular(&file).is_err() {
        return;
    }
    let Ok(raw) = read_limited(&file, 2048) else {
        return;
    };
    let Ok(stored) = serde_json::from_slice::<Selection>(&raw) else {
        return;
    };
    let Ok(effective) = Selection::read(root) else {
        return;
    };
    if stored.current == effective.current && stored.previous == effective.previous {
        return;
    }
    if effective.current == Engine::Bundled && effective.previous.is_none() {
        if fs::remove_file(&file).is_err() {
            return;
        }
    } else if serde_json::to_vec(&effective)
        .ok()
        .and_then(|bytes| atomic_write(&file, &bytes).ok())
        .is_none()
    {
        return;
    }
    for slot in 0..3 {
        if !effective.uses(slot) {
            let _ = fs::remove_file(slot_path(&dir, slot));
        }
    }
}

// The watchdog accepts no binary argument. Both sides independently verify
// this short-lived launch receipt; it never changes the committed selection.
pub(super) fn watchdog(root: &Path, bundled: PathBuf) -> Result<PathBuf> {
    let file = folder(root)?.join("launch.json");
    if !file.is_symlink() && !file.try_exists()? {
        return Ok(bundled);
    }
    regular(&file)?;
    let engine: Engine = serde_json::from_slice(&read_limited(&file, 1024)?)?;
    engine.resolve(root, bundled)
}
pub(super) fn launch<T>(
    root: &Path,
    engine: &Engine,
    spawn: impl FnOnce() -> Result<T>,
) -> Result<T> {
    let file = folder(root)?.join("launch.json");
    if file.is_symlink() || file.try_exists()? {
        fs::remove_file(&file)?;
    }
    if *engine == Engine::Bundled {
        return spawn();
    }
    atomic_write(&file, &serde_json::to_vec(engine)?)?;
    let result = spawn();
    fs::remove_file(file)?;
    result
}

/// Two committed slots plus one scratch slot until the health check passes.
pub(super) struct Change {
    dir: PathBuf,
    selection: Selection,
    staged: Option<PathBuf>,
}
impl Change {
    pub(super) fn install(root: &Path, prepared: Prepared) -> Result<Self> {
        Self::stage(root, prepared.tag(), prepared.bytes())
    }
    fn stage(root: &Path, tag: &str, bytes: &[u8]) -> Result<Self> {
        let old = Selection::read(root)?;
        ensure!(
            version(tag)? > version(old.current.tag())?,
            "Stable update is not newer"
        );
        let slot = (0..3)
            .find(|s| !old.uses(*s))
            .context("No free core slot")?;
        let dir = folder(root)?;
        private_dir(&dir)?;
        let path = slot_path(&dir, slot);
        let mut temp = tempfile::NamedTempFile::new_in(&dir)?;
        temp.write_all(bytes)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            temp.as_file()
                .set_permissions(fs::Permissions::from_mode(0o700))?;
        }
        temp.as_file().sync_all()?;
        temp.persist(&path).map_err(|e| e.error)?;
        let current = Engine::Stable {
            slot,
            tag: tag.into(),
            sha256: digest(bytes),
        };
        Ok(Self {
            dir,
            selection: Selection {
                current,
                previous: Some(old.current),
            },
            staged: Some(path),
        })
    }
    pub(super) fn rollback(root: &Path) -> Result<Self> {
        let current = Selection::read(root)?
            .previous
            .context("No previous stable core")?;
        Ok(Self {
            dir: folder(root)?,
            selection: Selection {
                current,
                previous: None,
            },
            staged: None,
        })
    }
    /// The selected engine or its metadata may be damaged. The only recovery
    /// target is the packaged core. Never follow links or open a slot here.
    pub(super) fn reset(root: &Path, expected: Option<&Status>) -> Result<Self> {
        let dir = folder(root)?;
        regular(&dir.join("selection.json"))?;
        ensure!(
            expected.is_none_or(|s| s.current != BUNDLED) && status(root).ok().as_ref() == expected,
            msgid!("Core selection changed; check again")
        );
        Ok(Self {
            dir,
            selection: Selection::default(),
            staged: None,
        })
    }
    pub(super) fn engine(&self) -> &Engine {
        &self.selection.current
    }
    pub(super) fn commit(&mut self) -> Result<()> {
        atomic_write(
            &self.dir.join("selection.json"),
            &serde_json::to_vec(&self.selection)?,
        )?;
        self.staged = None;
        // Never undo a successful atomic commit for a housekeeping failure.
        for slot in 0..3 {
            if !self.selection.uses(slot) {
                let _ = fs::remove_file(slot_path(&self.dir, slot));
            }
        }
        Ok(())
    }
}
impl Drop for Change {
    fn drop(&mut self) {
        if let Some(path) = &self.staged {
            let _ = fs::remove_file(path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn future(offset: u32) -> String {
        let [major, minor, patch] = version(BUNDLED).unwrap();
        format!("v{major}.{minor}.{}", patch + offset)
    }

    #[test]
    fn recovery_rejects_damaged_bundle() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let bin = temp.path().join("mihomo");
        assert!(verify_bundle(&bin).is_err());
        fs::write(&bin, b"damaged")?;
        assert!(verify_bundle(&bin).is_err());
        Ok(())
    }

    fn slot(slot: u8, tag: &str) -> Engine {
        Engine::Stable {
            slot,
            tag: tag.into(),
            sha256: digest(b"fixture"),
        }
    }

    #[test]
    fn newer_bundle_reconciles_both_slots_without_running_old_payloads() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        let dir = folder(root)?;
        private_dir(&dir)?;
        let file = dir.join("selection.json");
        let newer = future(1);
        let latest = future(2);
        for (active, previous, expected, rollback) in [
            ("v1.19.20", Some(Engine::Bundled), BUNDLED, None),
            ("v1.19.20", Some(slot(1, "v1.19.19")), BUNDLED, None),
            (BUNDLED, Some(Engine::Bundled), BUNDLED, None),
            (BUNDLED, None, BUNDLED, None),
            (
                newer.as_str(),
                Some(slot(1, BUNDLED)),
                &newer,
                Some(BUNDLED),
            ),
            (&newer, Some(slot(1, "v1.19.20")), &newer, Some(BUNDLED)),
            (
                &latest,
                Some(slot(1, &newer)),
                &latest,
                Some(newer.as_str()),
            ),
        ] {
            let selection = Selection {
                current: slot(0, active),
                previous,
            };
            let receipt = serde_json::to_vec(&selection)?;
            atomic_write(&file, &receipt)?;
            let selected = status(root)?;
            assert_eq!(selected.current, expected, "{active}");
            assert_eq!(selected.previous.as_deref(), rollback, "{active}");
            assert_eq!(fs::read(&file)?, receipt, "reading status must not write");
            if let Some(tag) = rollback {
                assert_eq!(Change::rollback(root)?.engine().tag(), tag);
            } else {
                assert!(Change::rollback(root).is_err());
            }
        }
        Ok(())
    }

    #[test]
    fn historical_metadata_never_weakens_structure_or_watchdog_checks() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        let dir = folder(root)?;
        private_dir(&dir)?;
        let file = dir.join("selection.json");
        for (current, previous) in [
            (slot(3, "v1.19.19"), None),
            (slot(0, "v1.19.19-beta"), None),
            (slot(0, BUNDLED), Some(slot(0, "v1.19.19"))),
            (slot(0, "v1.19.19"), Some(slot(1, BUNDLED))),
            (Engine::Bundled, Some(slot(1, "v1.19.19"))),
        ] {
            atomic_write(
                &file,
                &serde_json::to_vec(&Selection { current, previous })?,
            )?;
            assert!(status(root).is_err());
        }
        atomic_write(&slot_path(&dir, 0), b"fixture")?;
        for tag in ["v1.19.19", BUNDLED] {
            atomic_write(
                &dir.join("launch.json"),
                &serde_json::to_vec(&slot(0, tag))?,
            )?;
            assert!(watchdog(root, root.join("bundled")).is_err());
        }
        Ok(())
    }

    // A release engineer can qualify an already reviewed payload without
    // weakening the production downloader or using GitHub during the trial.
    // The test takes the expected digest separately from the candidate file.
    #[test]
    #[ignore = "requires a reviewed stable native payload, tag and SHA-256"]
    fn qualify_stable_upgrade_and_rollback() -> Result<()> {
        use crate::{data::State, runtime::Mihomo};
        use std::{
            env,
            net::{Ipv4Addr, TcpListener},
        };

        let Some(payload) = env::var_os("JETCLASH_CANDIDATE") else {
            eprintln!("No local release candidate supplied; skipping qualification");
            return Ok(());
        };
        let tag = env::var("JETCLASH_VERIFY_MIHOMO")?;
        let expected = env::var("JETCLASH_CANDIDATE_SHA256")?;
        let bytes = read_limited(Path::new(&payload), MAX_BINARY)?;
        ensure!(version(&tag)? > version(BUNDLED)? && digest(&bytes) == expected);
        crate::watchdog::libtest_entry()?;
        let home = tempfile::tempdir()?;
        let root = home.path().canonicalize()?;
        let mut state = State::default();
        state.network.mixed_port = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?
            .local_addr()?
            .port();
        let mut core = Mihomo::new(&root);
        core.start(&state)?;
        let before = core.status();
        assert_eq!(before.version, BUNDLED);
        assert!(!before.system && !before.tun && before.pid.is_some());

        // A candidate which starts but cannot be committed must leave the old
        // authenticated controller reachable and never become the next default.
        let record = folder(&root)?.join("selection.json");
        let failed = core.switch_core(|root| {
            let change = Change::stage(root, &tag, &bytes)?;
            fs::create_dir(&record)?;
            Ok(change)
        });
        assert!(failed.is_err());
        fs::remove_dir(&record)?;
        assert_ne!(
            before.pid,
            core.status().pid,
            "commit failed before the live switch"
        );
        assert_eq!(core.api()?.version()?, BUNDLED);
        assert_eq!(current(&root)?, Engine::Bundled);
        assert!(!slot_path(&folder(&root)?, 0).exists());

        core.switch_core(|root| Change::stage(root, &tag, &bytes))?;
        let after = core.status();
        assert_eq!(after.version, tag);
        assert_eq!(
            (after.mixed, after.controller),
            (before.mixed, before.controller)
        );
        assert!(!after.system && !after.tun && after.pid.is_some());
        assert_eq!(core.api()?.config()?.mixed_port, before.mixed);
        assert!(core.api()?.rules()?.len() >= 8);
        assert!(
            core.api()?
                .proxies()?
                .iter()
                .any(|g| g.name == "Route" && g.now == "DIRECT")
        );
        assert_eq!(status(&root)?.previous.as_deref(), Some(BUNDLED));
        core.stop()?;
        drop(core);

        let mut reopened = Mihomo::new(&root);
        reopened.start(&state)?;
        assert_eq!(reopened.api()?.version()?, tag);
        reopened.rollback_core_update(&state)?;
        assert_eq!(reopened.api()?.version()?, BUNDLED);
        assert_eq!(status(&root)?.previous, None);
        assert!(!folder(&root)?.join("launch.json").exists());
        reopened.stop()?;
        eprintln!("Verified failed commit recovery and {BUNDLED} → {tag} → restart → {BUNDLED}");
        Ok(())
    }

    #[test]
    fn abandoned_trial_never_selects_candidate() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        let bundled = root.join("bundle");
        fs::write(&bundled, b"original")?;
        let trial = Change::stage(root, &future(1), b"fixture")?;
        let path = trial.engine().resolve(root, bundled.clone())?;
        let failed: Result<()> = launch(root, trial.engine(), || {
            assert_eq!(watchdog(root, bundled.clone())?, path);
            assert_eq!(current(root)?, Engine::Bundled);
            anyhow::bail!("simulated failed startup")
        });
        assert!(failed.is_err());
        assert_eq!(watchdog(root, bundled.clone())?, bundled);
        drop(trial);
        assert!(!path.exists());
        assert_eq!(fs::read(bundled)?, b"original");
        assert_eq!(current(root)?, Engine::Bundled);
        Ok(())
    }
    #[test]
    fn commit_failure_removes_candidate() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        let mut trial = Change::stage(root, &future(1), b"fixture")?;
        let path = trial.staged.clone().unwrap();
        fs::create_dir(folder(root)?.join("selection.json"))?;
        assert!(trial.commit().is_err());
        drop(trial);
        assert!(!path.exists());
        Ok(())
    }
    #[test]
    fn only_one_previous_and_corrupt_slot_rejected() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        let dir = folder(root)?;
        for n in 1..=3 {
            Change::stage(root, &future(n.into()), &[n])?.commit()?;
        }
        assert!(!slot_path(&dir, 0).exists());
        assert!(Change::stage(root, &future(2), b"downgrade").is_err());
        assert_eq!(status(root)?.previous, Some(future(2)));
        fs::write(slot_path(&dir, 2), b"tampered")?;
        assert!(current(root)?.resolve(root, root.join("bundle")).is_err());
        let mut change = Change::rollback(root)?;
        change.engine().resolve(root, root.join("bundle"))?;
        change.commit()?;
        assert_eq!(status(root)?.current, future(2));
        assert!(!slot_path(&dir, 2).exists());
        assert!(Change::rollback(root).is_err());
        Ok(())
    }

    #[test]
    fn prune_superseded_reclaims_old_slots_and_preserves_newer_and_corrupt_metadata() -> Result<()>
    {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        let dir = folder(root)?;
        private_dir(&dir)?;

        // Case 1: Bundled core caught up to or surpassed downloaded current slot.
        let old_slot = slot_path(&dir, 0);
        atomic_write(&old_slot, b"old-binary")?;
        let superseded = Selection {
            current: Engine::Stable {
                slot: 0,
                tag: BUNDLED.into(),
                sha256: digest(b"old-binary"),
            },
            previous: None,
        };
        atomic_write(
            &dir.join("selection.json"),
            &serde_json::to_vec(&superseded)?,
        )?;
        prune_superseded(root);
        assert!(!dir.join("selection.json").exists());
        assert!(!old_slot.exists());

        // Case 2: Current is still newer than Bundled, while previous is superseded.
        let newer_slot = slot_path(&dir, 1);
        let stale_prev = slot_path(&dir, 0);
        atomic_write(&newer_slot, b"newer-binary")?;
        atomic_write(&stale_prev, b"stale-prev")?;
        let partial = Selection {
            current: Engine::Stable {
                slot: 1,
                tag: future(1),
                sha256: digest(b"newer-binary"),
            },
            previous: Some(Engine::Stable {
                slot: 0,
                tag: BUNDLED.into(),
                sha256: digest(b"stale-prev"),
            }),
        };
        atomic_write(&dir.join("selection.json"), &serde_json::to_vec(&partial)?)?;
        prune_superseded(root);
        assert!(newer_slot.exists());
        assert!(!stale_prev.exists());
        assert_eq!(status(root)?.current, future(1));
        assert_eq!(status(root)?.previous.as_deref(), Some(BUNDLED));

        // Case 3: Corrupt metadata is never silently deleted.
        atomic_write(&dir.join("selection.json"), b"truncated")?;
        prune_superseded(root);
        assert_eq!(fs::read(dir.join("selection.json"))?, b"truncated");
        Ok(())
    }
}
