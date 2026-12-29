//! A crash during Start or Stop must also fence a subsequent desktop
//! process. Keep only a short, non-secret recovery record in the user's
//! store. The service never sees a client filesystem path.
use super::{
    Approval, Broker, CHANGE, Policy, RECORD_ERROR, UNAUTHORIZED, UNCONFIRMED, UNRESTORED,
    wire::{self, Channel, Interrupted, Reply, Request},
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};
use uuid::Uuid;

const NAME: &str = "tun-recovery.json";
const MAX: u64 = 1024;

pub fn interrupted(root: &Path) -> bool {
    !matches!(fs::symlink_metadata(root.join(NAME)), Err(e) if e.kind() == io::ErrorKind::NotFound)
}

pub(super) struct Pending {
    path: PathBuf,
    record: Interrupted,
    // Only the lease monitor can advance this, and only before Commit.
    armed: AtomicBool,
}

// A legacy record has no phase. Treat it as potentially armed. Only the
// complete, canonical envelope proves that Commit has not been sent.
#[derive(Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum Marker {
    Prepared { prepared: Interrupted },
    Armed(Interrupted),
}

fn read(path: &Path) -> Result<(Interrupted, bool)> {
    let meta = fs::symlink_metadata(path)?;
    ensure!(meta.is_file() && meta.len() <= MAX, UNCONFIRMED);
    let mut options = File::options();
    options.read(true);
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT,
        };
        ensure!(
            meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0,
            UNCONFIRMED
        );
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = options.open(path)?;
    let opened = file.metadata()?;
    ensure!(opened.is_file() && opened.len() == meta.len(), UNCONFIRMED);
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: the effective user owns the desktop store.
        ensure!(
            opened.dev() == meta.dev()
                && opened.ino() == meta.ino()
                && opened.nlink() == 1
                && opened.uid() == unsafe { libc::geteuid() }
                && opened.mode() & 0o077 == 0,
            UNCONFIRMED
        );
    }
    #[cfg(windows)]
    crate::windows::identity::single_file(&file)?;
    let mut bytes = Vec::new();
    file.take(MAX + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() as u64 <= MAX, UNCONFIRMED);
    let marker: Marker = serde_json::from_slice(&bytes).ok().context(UNCONFIRMED)?;
    ensure!(serde_json::to_vec(&marker)? == bytes, UNCONFIRMED);
    let (record, armed) = match marker {
        Marker::Prepared { prepared } => (prepared, false),
        Marker::Armed(record) => (record, true),
    };
    record.policy()?;
    Ok((record, armed))
}

#[cfg(windows)]
fn persist(file: tempfile::NamedTempFile, path: &Path, replace: bool) -> Result<()> {
    use crate::windows::wide;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_NORMAL, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
        SetFileAttributesW,
    };
    let source = wide(file.path());
    let flags = MOVEFILE_WRITE_THROUGH
        | if replace {
            MOVEFILE_REPLACE_EXISTING
        } else {
            0
        };
    // SAFETY: tempfile creates named files with FILE_ATTRIBUTE_TEMPORARY.
    // Clear it before the write-through rename within this same store.
    ensure!(
        unsafe { SetFileAttributesW(source.as_ptr(), FILE_ATTRIBUTE_NORMAL) } != 0,
        UNCONFIRMED
    );
    file.as_file().sync_all()?;
    // SAFETY: both NUL-terminated paths and the source file are still live.
    ensure!(
        unsafe { MoveFileExW(source.as_ptr(), wide(path).as_ptr(), flags) } != 0,
        UNCONFIRMED
    );
    Ok(())
}

impl Pending {
    fn load(path: PathBuf) -> Result<Self> {
        let (record, armed) = read(&path)?;
        Ok(Self {
            path,
            record,
            armed: AtomicBool::new(armed),
        })
    }

    pub(super) fn armed(&self) -> bool {
        self.armed.load(Ordering::Acquire)
    }

    fn verify_marker(&self) -> Result<()> {
        let (record, armed) = read(&self.path)?;
        ensure!(record == self.record && armed == self.armed(), UNCONFIRMED);
        Ok(())
    }

    pub(super) fn publish(root: &Path, id: Uuid, policy: &Policy) -> Result<Self> {
        let path = root.join(NAME);
        let record = Interrupted {
            id,
            device: policy.adapter.device.clone(),
            ipv6: policy.ipv6,
            dns: policy.adapter.registers_dns(),
        };
        record.policy()?;
        let mut file = tempfile::NamedTempFile::new_in(root)?;
        file.write_all(&serde_json::to_vec(&Marker::Prepared {
            prepared: record.clone(),
        })?)?;
        #[cfg(target_os = "macos")]
        {
            file.as_file().sync_all()?;
            file.persist_noclobber(&path).map_err(|e| e.error)?;
            File::open(root)?.sync_all()?;
        }
        #[cfg(windows)]
        persist(file, &path, false)?;
        let pending = Self {
            path,
            record,
            armed: AtomicBool::new(false),
        };
        pending.verify_marker()?;
        Ok(pending)
    }

    /// This transition is one-way. Even an unanswered Commit must leave a
    /// marker requiring the full DNS and adapter audit after a restart.
    pub(super) fn arm(&self) -> Result<()> {
        ensure!(!self.armed(), UNCONFIRMED);
        let root = self.path.parent().context(UNCONFIRMED)?;
        let mut file = tempfile::NamedTempFile::new_in(root)?;
        file.write_all(&serde_json::to_vec(&Marker::Armed(self.record.clone()))?)?;
        self.verify_marker()?;
        #[cfg(target_os = "macos")]
        {
            file.as_file().sync_all()?;
            file.persist(&self.path).map_err(|e| e.error)?;
            self.armed.store(true, Ordering::Release);
            File::open(root)?.sync_all()?;
        }
        #[cfg(windows)]
        {
            persist(file, &self.path, true)?;
            self.armed.store(true, Ordering::Release);
        }
        self.verify_marker()
    }

    pub(super) fn clear(&self) -> Result<()> {
        self.verify_marker()?;
        fs::remove_file(&self.path)?;
        Ok(())
    }

    /// This is an independent OS audit under both the daemon transaction
    /// mutex and the inherited core lifetime lock. No Ready/Busy response
    /// can replace it, even if the installed daemon changed meanwhile.
    fn verify<B: Approval>(
        &self,
        open: impl FnOnce(&Policy) -> Result<(Channel, B)>,
    ) -> Result<()> {
        self.verify_marker()?;
        let session = self.record.clone();
        let mut policy = session.policy()?;
        if !self.armed() {
            // Authenticate the replacement service normally. No resolver
            // baseline belongs to a launch that could never have sent Commit.
            policy.adapter.dns_mode = "disabled".into();
            let (mut ch, broker) = open(&policy)?;
            ensure!(broker.approved(), UNAUTHORIZED);
            let id = session.id;
            wire::write(&mut ch, &Request::Drain { id }, 1024)?;
            ensure!(ch.reply()? == Reply::Drained { id }, UNCONFIRMED);
            ensure!(broker.approved(), UNAUTHORIZED);
            return Ok(());
        }
        // The old broker is pinned to the old service process on Windows.
        // Authenticate the current installation independently, and bracket
        // the service audit with ordinary desktop DNS observations.
        let (mut ch, broker) = open(&policy)?;
        ensure!(broker.approved(), UNAUTHORIZED);
        ensure!(broker.before_recovery(), UNRESTORED);
        wire::write(&mut ch, &Request::Reconcile { session }, 2048)?;
        ensure!(
            ch.reply()? == (Reply::Reconciled { id: self.record.id }),
            UNCONFIRMED
        );
        ensure!(broker.approved(), UNAUTHORIZED);
        ensure!(broker.removed(), UNRESTORED);
        Ok(())
    }

    pub(super) fn retry<B: Approval>(
        &self,
        original: &impl Approval,
        receipt: Result<bool>,
        open: impl FnOnce(&Policy) -> Result<(Channel, B)>,
    ) -> Result<()> {
        if receipt.ok() != Some(true) {
            self.verify(open)?;
        }
        // A service receipt cannot replace the desktop's final OS audit.
        if self.armed() && !original.removed() {
            return Err(super::cleanup_error(UNRESTORED));
        }
        self.clear().map_err(|_| anyhow::anyhow!(RECORD_ERROR))
    }
}

pub(super) fn connect(policy: &Policy) -> Result<(Channel, Broker)> {
    #[cfg(target_os = "macos")]
    let broker = Broker::for_recovery(policy)?;
    #[cfg(windows)]
    let broker = Broker::new(policy)?;
    Ok((Channel::new(broker.connect()?, CHANGE), broker))
}

pub fn reconcile(root: &Path) -> Result<()> {
    let pending = Pending::load(root.join(NAME))?;
    pending.verify(connect)?;
    pending.clear().map_err(|_| anyhow::anyhow!(RECORD_ERROR))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Result<Interrupted> {
        let mut adapter = super::super::Adapter::default();
        adapter.allocate()?;
        Ok(Interrupted {
            id: Uuid::new_v4(),
            device: adapter.device,
            ipv6: true,
            dns: true,
        })
    }

    #[test]
    fn a_lost_launch_survives_reopen_and_cannot_clear_a_replacement() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let dir = temp.path();
        assert!(!interrupted(dir));
        let s = sample()?;
        let policy = s.policy()?;
        let pending = Pending::publish(dir, s.id, &policy)?;
        assert!(interrupted(dir));
        assert!(Pending::publish(dir, Uuid::new_v4(), &policy).is_err());
        assert!(read(&pending.path)? == (s, false));
        let replacement = sample()?;
        fs::write(&pending.path, serde_json::to_vec(&replacement)?)?;
        assert!(pending.clear().is_err() && interrupted(dir));
        drop(pending);
        let reopened = Pending::load(dir.join(NAME))?;
        assert!(reopened.armed() && reopened.record == replacement);
        reopened.clear()?;
        assert!(!interrupted(dir));
        Ok(())
    }

    #[test]
    fn only_a_complete_pre_commit_envelope_can_skip_the_second_device_audit() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let dir = temp.path();
        let record = sample()?;
        let pending = Pending::publish(dir, record.id, &record.policy()?)?;
        let path = &pending.path;
        let preparing = fs::read(path)?;
        assert!(!Pending::load(path.clone())?.armed());
        pending.arm()?;
        assert!(pending.armed() && pending.arm().is_err());
        let armed = fs::read(path)?;
        assert_eq!(armed, serde_json::to_vec(&record)?);
        assert!(Pending::load(path.clone())?.armed());
        for bytes in [&preparing, &armed] {
            for n in 0..bytes.len() {
                fs::write(path, &bytes[..n])?;
                assert!(Pending::load(path.clone()).is_err() && interrupted(dir));
            }
            fs::write(path, [bytes.as_slice(), b" "].concat())?;
            assert!(Pending::load(path.clone()).is_err());
        }
        fs::write(path, &preparing)?;
        assert!(pending.clear().is_err());
        fs::write(path, &armed)?;
        let link = dir.join("second");
        fs::hard_link(path, &link)?;
        assert!(pending.clear().is_err());
        fs::remove_file(link)?;
        pending.clear()
    }

    #[test]
    fn unexpected_markers_block_launch_without_contacting_a_service() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join(NAME);
        for invalid in [
            b"{}".to_vec(),
            vec![b' '; MAX as usize + 1],
            b"null".to_vec(),
        ] {
            fs::write(&path, invalid)?;
            assert!(interrupted(temp.path()) && read(&path).is_err());
        }
        let mut record = sample()?;
        record.device = "../another".into();
        assert!(record.policy().is_err());
        fs::remove_file(&path)?;
        fs::create_dir(path)?;
        assert!(interrupted(temp.path()) && reconcile(temp.path()).is_err());
        Ok(())
    }
}
