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

/// The controller authenticates clients on this computer. A portable backup
/// must neither disclose the local secret nor install one from another host.
pub(crate) fn snapshot(state: &State) -> Result<Vec<u8>> {
    if state.network.controller_secret.is_empty() {
        return state.encode();
    }
    let mut portable = state.clone();
    portable.network.controller_secret.clear();
    portable.encode()
}

pub(crate) fn keep_local_credentials(next: &mut State, local: &State) {
    next.network
        .controller_secret
        .clone_from(&local.network.controller_secret);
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
                .context(msgid!("No saved WebDAV credentials"))?;
            let account: Account = serde_json::from_str(&data)
                .map_err(|_| anyhow::anyhow!("Invalid WebDAV account"))?;
            let client = Arc::new(account.client()?);
            let entries = client.list()?;
            return Ok(Response::Connected(client, entries, true));
        }
        Backup::Verge(path) => {
            let data = jetclash_backup::read_verge(&path)?;
            let (mut converted, warnings) = crate::migration::convert(data)?;
            keep_local_credentials(&mut converted, state);
            return Ok(Response::Preview(Box::new(converted), warnings));
        }
        _ => {}
    }
    let local = local(root);
    let backend: &dyn Backups = if cloud {
        remote.as_deref().context(msgid!("Connect WebDAV first"))?
    } else {
        &local
    };
    match action {
        Backup::List => {}
        Backup::Create => {
            backend.create(&snapshot(state)?)?;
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
            keep_local_credentials(&mut next, state);
            let mut warnings = Vec::new();
            if next.pause_restored_dns_listeners()? {
                warnings.push(msgid!("Review DNS overrides with listeners after restore. DNS listen addresses were removed from advanced YAML.").into());
            }
            if next.network.active_forwards().next().is_some() {
                for item in &mut next.network.forwards {
                    item.enabled = false;
                }
                warnings.push(msgid!("Port forwards are paused after restoring a backup.").into());
            }
            if next.network.tun || next.network.allow_lan || !next.preferences.hotkeys.is_empty() {
                warnings.push(
                    msgid!(
                        "Re-enable TUN, LAN sharing and global shortcuts after restoring a backup."
                    )
                    .into(),
                );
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
    fn automatic_backup_reuse_ignores_only_a_changed_local_secret() -> Result<()> {
        use jetclash_backup::Automatic;
        let dir = tempfile::tempdir()?;
        let local = local(dir.path());
        let mut state = State::default();
        state.network.controller_secret = Uuid::new_v4().simple().to_string();
        local
            .create_automatic(&snapshot(&state)?, Automatic::Scheduled)?
            .entries?;
        state.network.controller_secret = Uuid::new_v4().simple().to_string();
        let reused = local
            .create_automatic(&snapshot(&state)?, Automatic::PreChange)?
            .entries?;
        assert_eq!(
            reused.len(),
            1,
            "identical portable state was archived twice"
        );
        assert!(
            State::decode(&local.restore(&reused[0].name)?)?
                .network
                .controller_secret
                .is_empty()
        );
        state.profiles[0].name.push_str(" changed");
        let fresh = local
            .create_automatic(&snapshot(&state)?, Automatic::PreChange)?
            .entries?;
        assert_eq!(fresh.len(), 2);
        Ok(())
    }

    #[test]
    fn migration_never_imports_a_remote_controller_credential() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let source = dir.path().join("legacy");
        fs::create_dir_all(source.join("profiles"))?;
        fs::write(
            source.join("profiles/sample.yaml"),
            "rules: ['MATCH,REJECT']\n",
        )?;
        fs::write(
            source.join("profiles.yaml"),
            "current: L\nitems: [{uid: L, type: local, name: Sample, file: sample.yaml}]\n",
        )?;
        fs::write(source.join("verge.yaml"), "{}")?;
        let foreign = Uuid::new_v4().simple().to_string();
        fs::write(source.join("config.yaml"), format!("secret: {foreign}\n"))?;
        let mut state = State::default();
        for value in [String::new(), Uuid::new_v4().simple().to_string()] {
            state.network.controller_secret = value;
            let Response::Preview(candidate, warnings) = run(
                dir.path(),
                None,
                false,
                Backup::Verge(source.clone()),
                &state,
            )?
            else {
                anyhow::bail!("missing migration preview");
            };
            assert!(
                candidate.network.controller_secret == state.network.controller_secret,
                "migration replaced the local controller secret"
            );
            assert!(warnings.iter().all(|message| !message.contains(&foreign)));
            assert!(!std::str::from_utf8(&candidate.encode()?)?.contains(&foreign));
        }
        Ok(())
    }

    #[test]
    fn webdav_upload_omits_the_controller_secret_and_restore_keeps_the_current_one() -> Result<()> {
        use std::{
            io::{BufRead, BufReader, Read, Write},
            net::TcpListener,
            thread,
            time::Duration,
        };
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        let mut state = State::default();
        state.network.controller_secret = Uuid::new_v4().simple().to_string();
        let old = local(root).create(&state.encode()?)?;
        let archive = fs::read(root.join("backups").join(&old.name))?;
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let remote = Arc::new(WebDav::new(
            &format!("http://{}/", listener.local_addr()?),
            "local",
            "test",
        )?);
        let server = thread::spawn(move || -> Result<Vec<u8>> {
            let mut upload = vec![];
            for method in ["PUT", "PROPFIND", "GET"] {
                let (mut stream, _) = listener.accept()?;
                stream.set_read_timeout(Some(Duration::from_secs(3)))?;
                let mut reader = BufReader::new(&stream);
                let mut headers = String::new();
                while !headers.ends_with("\r\n\r\n") {
                    ensure!(reader.read_line(&mut headers)? > 0 && headers.len() < 8192);
                }
                ensure!(headers.split_whitespace().next() == Some(method));
                let len = headers
                    .to_ascii_lowercase()
                    .lines()
                    .find_map(|s| s.strip_prefix("content-length: "))
                    .unwrap_or("0")
                    .parse::<usize>()?;
                ensure!(len < 1024 * 1024);
                let mut body = vec![0; len];
                reader.read_exact(&mut body)?;
                let (status, bytes): (&str, &[u8]) = match method {
                    "PUT" => {
                        upload = body;
                        ("201 Created", &[])
                    }
                    "PROPFIND" => ("207 Multi-Status", b"<multistatus xmlns='DAV:'/>"),
                    _ => ("200 OK", &archive),
                };
                write!(
                    stream,
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    bytes.len()
                )?;
                stream.write_all(bytes)?;
            }
            Ok(upload)
        });
        run(root, Some(remote.clone()), true, Backup::Create, &state)?;
        let portable = snapshot(&state)?;
        state.network.controller_secret = Uuid::new_v4().simple().to_string();
        let Response::Preview(restored, _) =
            run(root, Some(remote), true, Backup::Restore(old.name), &state)?
        else {
            anyhow::bail!("missing remote preview");
        };
        assert!(restored.network.controller_secret == state.network.controller_secret);
        let received = root.join("received.zip");
        fs::write(&received, server.join().unwrap()?)?;
        let uploaded = local(root).import(&received)?;
        let bytes = local(root).restore(&uploaded.name)?;
        assert!(State::decode(&bytes)?.network.controller_secret.is_empty());
        assert!(bytes == portable, "unexpected WebDAV archive contents");
        Ok(())
    }

    #[test]
    fn archives_leave_controller_credentials_on_the_local_machine() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        let mut s = State::default();
        s.network.controller_secret = Uuid::new_v4().simple().to_string();
        let secret = s.network.controller_secret.clone();
        let Response::Entries(entries) = run(root, None, false, Backup::Create, &s)? else {
            anyhow::bail!("no backup list")
        };
        let data = local(root).restore(&entries[0].name)?;
        assert!(
            !std::str::from_utf8(&data)?.contains(&secret),
            "controller secret in archive"
        );
        assert!(State::decode(&data)?.network.controller_secret.is_empty());
        assert!(s.network.controller_secret == secret);

        let mut foreign = s.clone();
        foreign.network.controller_secret = Uuid::new_v4().simple().to_string();
        let old = local(root).create(&foreign.encode()?)?;
        let Response::Preview(restored, _) = run(root, None, false, Backup::Restore(old.name), &s)?
        else {
            anyhow::bail!("no restore preview")
        };
        assert!(
            restored.network.controller_secret == secret,
            "imported foreign controller secret"
        );
        Ok(())
    }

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
    fn restoring_pauses_dns_listeners_even_on_inactive_profiles() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut state = State::default();
        state.network.dns_enabled = true;
        state.network.dns_yaml = "listen: '127.0.0.1:30305'".into();
        state.network.extra_yaml =
            "dns: {listen: '127.0.0.1:30307', ipv6: true}\nsniffer: {enable: false}".into();
        let mut other = crate::data::Profile::local("Other", "proxies: []");
        other.set_dns(true, "dns: {listen: '[::1]:30306'}".into())?;
        let mut safe = crate::data::Profile::local("Safe", "proxies: []");
        safe.set_dns(true, "ipv6: true".into())?;
        state.profiles.extend([other, safe]);
        let entry = local(dir.path()).create(&state.encode()?)?;
        let Response::Preview(restored, warnings) =
            run(dir.path(), None, false, Backup::Restore(entry.name), &state)?
        else {
            anyhow::bail!("missing preview")
        };
        assert!(warnings.iter().any(|s| s.contains("DNS")));
        for profile in &restored.profiles[..2] {
            assert!(profile.dns_needs_review());
            assert!(!profile.dns_enabled(&restored.network));
            assert!(
                profile
                    .network_with_dns(&restored.network)
                    .dns_yaml
                    .contains("listen")
            );
        }
        assert!(restored.profiles[2].dns_enabled(&restored.network));
        let extra: serde_json::Value = serde_saphyr::from_str(&restored.network.extra_yaml)?;
        assert_eq!(extra["dns"], serde_json::json!({"ipv6": true}));
        assert_eq!(extra["sniffer"]["enable"], false);
        assert!(state.active().dns_enabled(&state.network));
        assert!(state.network.extra_yaml.contains("listen"));
        assert!(State::decode(&restored.encode()?)?.profiles == restored.profiles);
        Ok(())
    }

    #[test]
    fn local_restore_previews_without_overwriting_state_or_activating_host_changes() {
        let d = tempfile::tempdir().unwrap();
        let mut s = State::default();
        s.network.tun = true;
        s.network.forwards = vec![crate::data::PortForward {
            enabled: true,
            protocol: crate::data::ForwardProtocol::Both,
            local_port: 30111,
            target_host: "127.0.0.1".into(),
            target_port: 30112,
            proxy: String::new(),
        }];
        let entry = local(d.path()).create(&s.encode().unwrap()).unwrap();
        let result = run(d.path(), None, false, Backup::Restore(entry.name), &s).unwrap();
        let Response::Preview(restored, warnings) = result else {
            panic!("missing preview")
        };
        assert_eq!(warnings.len(), 2);
        assert!(!restored.network.tun);
        assert!(!restored.network.forwards[0].enabled);
        assert!(s.network.forwards[0].enabled);
        assert_eq!(restored.network.forwards[0].target_port, 30112);
        assert!(s.network.tun);
        assert!(!d.path().join("state.json").exists());
    }
}
