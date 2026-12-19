//! Backup transports never hold the state lock or run on GPUI's thread.
use crate::data::{State, atomic_write, read_limited};
use anyhow::{Context, Result, ensure};
use jetclash_backup::{Backups, Entry, Local, WebDav};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::Arc,
};
use uuid::Uuid;

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct Account {
    pub address: String,
    pub username: String,
    pub password: String,
}
impl Account {
    fn client(&self) -> Result<WebDav> {
        WebDav::new(&self.address, &self.username, &self.password)
    }
}

#[derive(Clone)]
pub enum Backup {
    Connect { account: Account, remember: bool },
    Reconnect,
    Forget,
    List,
    Create,
    Delete(String),
    Export(String, PathBuf),
    Import(PathBuf),
    Restore(String),
    Verge(PathBuf),
}

pub enum Response {
    Connected(Arc<WebDav>, Vec<Entry>, bool),
    Disconnected,
    Entries(Vec<Entry>),
    Preview(Box<State>, Vec<String>),
    Exported,
}

fn contact(root: &Path) -> PathBuf {
    root.join("dav-account")
}

fn account_id(root: &Path) -> Result<String> {
    let bytes = read_limited(&contact(root), 64)?;
    Ok(Uuid::parse_str(std::str::from_utf8(&bytes)?)?.to_string())
}

fn remember(root: &Path, user: &Account) -> Result<()> {
    let key = Uuid::new_v4().to_string();
    let old = account_id(root).ok();
    jetclash_backup::save_password(&key, &serde_json::to_string(user)?)?;
    if let Err(err) = atomic_write(&contact(root), key.as_bytes()) {
        let _ = jetclash_backup::forget_password(&key);
        return Err(err);
    }
    if let Some(old) = old {
        jetclash_backup::forget_password(&old)?;
    }
    Ok(())
}

fn forget(root: &Path) -> Result<()> {
    if contact(root).try_exists()? {
        let id = account_id(root)?;
        jetclash_backup::forget_password(&id)?;
        fs::remove_file(contact(root))?;
    }
    Ok(())
}

pub fn local(root: &Path) -> Local {
    Local::new(&root.join("backups"))
}

// Independent of restored preferences and of retention: frequent edits can
// evict every scheduled archive without changing when the next one is due.
#[derive(Default, Deserialize, Serialize)]
pub struct Schedule {
    success: Option<u64>,
    failure: Option<u64>,
}

impl Schedule {
    const FILE: &str = "backup-schedule.json";
    const RETRY: u64 = 300;

    pub fn load(root: &Path) -> Self {
        read_limited(&root.join(Self::FILE), 256)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default()
    }

    pub fn due(&self, now: u64, hours: u64) -> bool {
        // A backwards wall-clock jump must not suspend backups indefinitely.
        let elapsed = |then: u64| now.checked_sub(then).unwrap_or(u64::MAX);
        hours != 0
            && self
                .success
                .is_none_or(|t| elapsed(t) >= hours.saturating_mul(3600))
            && self.failure.is_none_or(|t| elapsed(t) >= Self::RETRY)
    }

    pub fn record(&mut self, root: &Path, now: u64, created: bool) -> Result<()> {
        if created {
            self.success = Some(now);
            self.failure = None;
        } else {
            self.failure = Some(now);
        }
        atomic_write(&root.join(Self::FILE), &serde_json::to_vec(self)?)
    }
}

pub fn remembered(root: &Path) -> bool {
    contact(root).is_file()
}

pub fn run(
    root: &Path,
    remote: Option<Arc<WebDav>>,
    cloud: bool,
    action: Backup,
    state: &State,
) -> Result<Response> {
    match action {
        Backup::Forget => {
            forget(root)?;
            return Ok(Response::Disconnected);
        }
        Backup::Connect {
            account,
            remember: save,
        } => {
            let client = Arc::new(account.client()?);
            let entries = client.list()?;
            if save {
                remember(root, &account)?;
            } else {
                forget(root)?;
            }
            return Ok(Response::Connected(client, entries, save));
        }
        Backup::Reconnect => {
            let id = account_id(root)?;
            let data = jetclash_backup::load_password(&id)?
                .context("找不到已保存的凭据 · No saved WebDAV credentials")?;
            let account: Account = serde_json::from_str(&data)
                .map_err(|_| anyhow::anyhow!("Invalid WebDAV account"))?;
            let client = Arc::new(account.client()?);
            let entries = client.list()?;
            return Ok(Response::Connected(client, entries, true));
        }
        Backup::Verge(path) => {
            let data = jetclash_backup::read_verge(&path)?;
            let (converted, warnings) = crate::migration::convert(data)?;
            return Ok(Response::Preview(Box::new(converted), warnings));
        }
        _ => {}
    }
    let local = local(root);
    let backend: &dyn Backups = if cloud {
        remote
            .as_deref()
            .context("请先连接 WebDAV · Connect WebDAV first")?
    } else {
        &local
    };
    match action {
        Backup::List => {}
        Backup::Create => {
            backend.create(&state.encode()?)?;
        }
        Backup::Delete(name) => backend.delete(&name)?,
        Backup::Import(path) => {
            ensure!(!cloud, "Import to local storage first");
            backend.import(&path)?;
        }
        Backup::Export(name, path) => {
            backend.export(&name, &path)?;
            return Ok(Response::Exported);
        }
        Backup::Restore(name) => {
            let bytes = backend.restore(&name)?;
            let mut next = State::decode(&bytes)?;
            let mut warnings = Vec::new();
            if next.network.tun || next.network.allow_lan || !next.preferences.hotkeys.is_empty() {
                warnings.push("恢复后需重新启用 TUN、局域网共享及全局快捷键。".into());
                next.network.tun = false;
                next.network.allow_lan = false;
                next.preferences.hotkeys.clear();
            }
            return Ok(Response::Preview(Box::new(next), warnings));
        }
        _ => unreachable!("account management and migration handled above"),
    }
    Ok(Response::Entries(backend.list()?))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn automatic_schedule_survives_restart_and_retries_failed_attempts() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        let mut schedule = Schedule::load(root);
        assert!(!schedule.due(10, 0));
        assert!(schedule.due(10, 1));
        schedule.record(root, 10, true)?;
        let mut schedule = Schedule::load(root);
        assert!(!schedule.due(3609, 1));
        assert!(schedule.due(3610, 1));
        schedule.record(root, 3610, false)?;
        let mut schedule = Schedule::load(root);
        assert_eq!(schedule.success, Some(10));
        assert!(!schedule.due(3909, 1));
        assert!(schedule.due(3910, 1));
        assert!(!schedule.due(3910, 2));
        schedule.record(root, 3911, true)?;
        let schedule = Schedule::load(root);
        assert!(!schedule.due(7510, 1));
        assert!(schedule.due(7511, 1));
        assert!(schedule.due(1, 1));
        Ok(())
    }

    #[test]
    fn local_restore_previews_without_overwriting_state_or_activating_host_changes() {
        let d = tempfile::tempdir().unwrap();
        let mut s = State::default();
        s.network.tun = true;
        let entry = local(d.path()).create(&s.encode().unwrap()).unwrap();
        let result = run(d.path(), None, false, Backup::Restore(entry.name), &s).unwrap();
        let Response::Preview(restored, warnings) = result else {
            panic!("missing preview")
        };
        assert!(!warnings.is_empty());
        assert!(!restored.network.tun);
        assert!(s.network.tun);
        assert!(!d.path().join("state.json").exists());
    }
}
