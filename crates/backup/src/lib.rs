//! Blocking backup stores. Archives contain potentially sensitive plaintext.
//! Use a private directory/collection. Run on a worker thread outside Tokio.
//! The caller owns schema validation and atomic replacement of live state.

mod archive;
mod credentials;
mod dav;
mod local;
mod verge;

pub use archive::{encode_bundle, gunzip_bounded, gunzip_prefix, gzip_file};
pub use credentials::{forget_password, load_password, save_password};
pub use verge::{VergeData, read_verge};

use anyhow::{Result, anyhow, ensure};
pub use dav::WebDav;
pub use local::{Automatic, Local, Snapshot};
use std::{
    io::Read,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

const MAX_ARCHIVE: u64 = 65 * 1024 * 1024;
const MAX_ENTRIES: usize = 10_000;

#[derive(Clone, Debug)]
pub struct Entry {
    pub name: String,
    /// ZIP length in bytes.
    pub size: u64,
    /// Seconds since the Unix epoch, when available.
    pub modified: Option<u64>,
}

pub trait Backups: Send + Sync {
    fn list(&self) -> Result<Vec<Entry>>;
    fn create(&self, state: &[u8]) -> Result<Entry>;
    fn delete(&self, name: &str) -> Result<()>;
    fn restore(&self, name: &str) -> Result<Vec<u8>>;
    /// Create a new file; existing destinations are never overwritten.
    fn export(&self, name: &str, path: &Path) -> Result<()>;
    /// Validate and repack under a fresh name.
    fn import(&self, path: &Path) -> Result<Entry>;
}

trait Store: Send + Sync {
    fn entries(&self) -> Result<Vec<Entry>>;
    fn put(&self, name: &str, data: Vec<u8>) -> Result<()>;
    fn remove(&self, name: &str) -> Result<()>;
    fn get(&self, name: &str) -> Result<Vec<u8>>;
}

fn valid(name: &str) -> bool {
    name.len() <= 128
        && name
            .strip_prefix("jetclash-")
            .and_then(|s| s.strip_suffix(".zip"))
            .is_some_and(|s| {
                !s.is_empty()
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            })
}

fn bounded(reader: impl Read, max: u64) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    reader
        .take(max + 1)
        .read_to_end(&mut data)
        .map_err(|_| anyhow!("backup read failed"))?;
    ensure!(data.len() as u64 <= max, "backup size limit exceeded");
    Ok(data)
}

#[test]
fn bounded_read_stops_after_one_excess_byte() {
    let mut input = std::io::repeat(42).take(1_000);
    assert!(bounded(&mut input, 10).is_err());
    assert_eq!(input.limit(), 989);
}

impl<T: Store> Backups for T {
    fn list(&self) -> Result<Vec<Entry>> {
        let mut entries = self.entries()?;
        entries.sort_unstable_by(|a, b| b.name.cmp(&a.name));
        Ok(entries)
    }
    fn create(&self, state: &[u8]) -> Result<Entry> {
        let data = archive::encode(state)?;
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?;
        let name = format!(
            "jetclash-{:020}-{}.zip",
            now.as_millis(),
            uuid::Uuid::new_v4().simple()
        );
        let size = data.len() as u64;
        self.put(&name, data)?;
        Ok(Entry {
            name,
            size,
            modified: Some(now.as_secs()),
        })
    }
    fn delete(&self, name: &str) -> Result<()> {
        ensure!(valid(name), "invalid backup name");
        self.remove(name)
    }
    fn restore(&self, name: &str) -> Result<Vec<u8>> {
        ensure!(valid(name), "invalid backup name");
        archive::decode(&self.get(name)?)
    }
    fn export(&self, name: &str, path: &Path) -> Result<()> {
        ensure!(valid(name), "invalid backup name");
        let data = self.get(name)?;
        archive::decode(&data)?;
        local::write_new(path, &data)
    }
    fn import(&self, path: &Path) -> Result<Entry> {
        let state = archive::decode(&local::read(path)?)?;
        self.create(&state)
    }
}
