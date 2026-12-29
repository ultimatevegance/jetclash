use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File},
    io::Read,
    path::{Path, PathBuf},
};

const JOURNAL: &str = "system-proxy-v1.json";
const MAX_BACKUP: u64 = 128 * 1024;
pub(super) const DEFAULT_BYPASS: &str =
    "127.0.0.1,192.168.0.0/16,10.0.0.0/8,172.16.0.0/12,localhost,*.local,*.crashlytics.com,<local>";
pub(super) const PROTOCOLS: [&str; 3] = ["HTTP", "HTTPS", "SOCKS"];

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Endpoint {
    // Absence and explicit zero have different plist representations.
    pub enabled: Option<u8>,
    pub host: Option<String>,
    pub port: Option<u16>,
}

impl Endpoint {
    fn local(port: u16) -> Self {
        Self {
            enabled: Some(1),
            host: Some("127.0.0.1".into()),
            port: Some(port),
        }
    }
}

#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Pac {
    pub enabled: Option<u8>,
    pub url: Option<String>,
}

impl Pac {
    fn target(url: &str) -> Result<Self> {
        ensure!(super::valid_pac_target(url), "Invalid loopback PAC URL");
        Ok(Self {
            enabled: Some(1),
            url: Some(url.into()),
        })
    }

    fn validate_original(&self) -> Result<()> {
        ensure!(
            self.enabled.unwrap_or_default() == 0,
            "PAC is already enabled"
        );
        if let Some(url) = &self.url {
            // Never journal userinfo, query parameters or inline scripts.
            ensure!(
                url.is_empty()
                    || ((url.starts_with("http://") || url.starts_with("https://"))
                        && url.len() <= 1024
                        && url
                            .bytes()
                            .all(|b| b.is_ascii_graphic() && !b"@?#\\".contains(&b))),
                "Cannot safely back up the previous PAC URL"
            );
        }
        Ok(())
    }
}

#[derive(Clone, Default, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Bypass {
    pub entries: Option<Vec<String>>,
    pub local: Option<u8>,
}

impl Bypass {
    fn parse(input: Option<&str>) -> Result<Self> {
        let input = input
            .map(super::bypass::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_BYPASS);
        super::bypass::Rules::Mac.validate(input)?;
        let mut local = false;
        let mut entries = Vec::new();
        for item in input
            .split([',', ';', '\r', '\n'])
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if item.eq_ignore_ascii_case("<local>") {
                local = true;
            } else if !entries.iter().any(|s| s == item) {
                entries.push(item.to_owned());
            }
        }
        ensure!(local || !entries.is_empty(), "Empty proxy bypass");
        let value = Self {
            entries: Some(entries),
            local: Some(local.into()),
        };
        value.validate()?;
        Ok(value)
    }

    fn validate(&self) -> Result<()> {
        ensure!(
            self.local.unwrap_or_default() <= 1,
            "Invalid simple hostname setting"
        );
        if let Some(entries) = &self.entries {
            ensure!(
                entries.len() <= 1024
                    && entries.iter().map(String::len).sum::<usize>() <= 32768
                    && entries.iter().all(|s| s.len() <= 1024
                        && !s.contains(['@', '?', '#', '\\'])
                        && !s.contains("://")
                        && !s.chars().any(char::is_control)),
                "Invalid proxy bypass list"
            );
        }
        Ok(())
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Setting<T> {
    original: T,
    target: T,
}

#[derive(Default)]
pub(super) struct Changes {
    pub endpoints: [Option<Endpoint>; 3],
    pub pac: Option<Pac>,
    pub bypass: Option<Bypass>,
}

impl Changes {
    pub fn dirty(&self) -> bool {
        self.endpoints.iter().any(Option::is_some) || self.pac.is_some() || self.bypass.is_some()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Backup {
    service: String,
    port: u16,
    original: [Endpoint; 3],
    pac: Option<Setting<Pac>>,
    bypass: Option<Setting<Bypass>>,
}

impl Backup {
    fn validate(&self) -> Result<()> {
        if let Some(pac) = &self.pac {
            ensure!(
                self.bypass.is_none() && pac.target.enabled == Some(1),
                "Invalid PAC backup"
            );
            Pac::target(pac.target.url.as_deref().context("Missing PAC URL")?)?;
            pac.original.validate_original()?;
        }
        if let Some(bypass) = &self.bypass {
            bypass.target.validate()?;
            bypass.original.validate()?;
        }
        ensure!(
            self.port != 0
                && !self.service.is_empty()
                && self.service.len() <= 128
                && self
                    .service
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-'),
            "Invalid proxy backup"
        );
        for endpoint in &self.original {
            ensure!(
                endpoint.enabled.unwrap_or(0) == 0,
                "A system proxy is already enabled"
            );
            if let Some(host) = &endpoint.host {
                ensure!(
                    host.len() <= 255
                        && host
                            .bytes()
                            .all(|b| { b.is_ascii_alphanumeric() || b".-_:[]%".contains(&b) }),
                    "Unsupported proxy hostname"
                );
            }
        }
        Ok(())
    }
}

pub(super) trait Backend {
    type Session: Session;
    fn unused(&self, addr: std::net::SocketAddr) -> bool {
        super::unused(addr)
    }
    /// None means the saved service was confirmed deleted. Lookup failures
    /// must return an error so a transient outage cannot discard a journal.
    fn open(&self, service: Option<&str>) -> Result<Option<Self::Session>>;
    fn primary(&self) -> Result<Self::Session> {
        self.open(None)?.context("Missing primary network service")
    }
    /// Whether this backend manages macOS's ExcludeSimpleHostnames flag.
    fn supports_local_bypass(&self) -> bool {
        true
    }
}

pub(super) trait Session {
    fn service(&self) -> &str;
    /// None means authenticated settings, never read their values.
    fn read(&self, protocol: &str) -> Result<Option<Endpoint>>;
    fn check_automatic(&self, allow_pac: bool) -> Result<()>;
    fn pac(&self) -> Result<Pac>;
    fn bypass(&self) -> Result<Bypass>;
    /// Only Some entries may be changed. Even with no changes, reapply after
    /// a possible crash between persistent commit and runtime notification.
    fn write(&mut self, changes: Changes) -> Result<()>;
}

struct ProxyLock(File);

impl Drop for ProxyLock {
    fn drop(&mut self) {
        // A concurrent child launch can briefly hold the same open file
        // description before exec. Release ownership at the end of the
        // transaction instead of waiting for every duplicate fd to close.
        let _ = self.0.unlock();
    }
}

struct Lease {
    _lock: ProxyLock,
    backup: Backup,
    guard_blocked: bool,
}

pub(super) struct Controller<B: Backend> {
    root: PathBuf,
    backend: B,
    lease: Option<Lease>,
    active: bool,
}

impl<B: Backend> Controller<B> {
    pub fn new(root: &Path, backend: B) -> Self {
        Self {
            root: root.into(),
            backend,
            lease: None,
            active: false,
        }
    }

    pub fn active(&self) -> bool {
        self.active
    }

    pub fn owns_lease(&self) -> bool {
        self.lease.is_some()
    }

    pub fn needs_recovery(&self) -> bool {
        !self.active && (self.owns_lease() || self.pending().unwrap_or(true))
    }

    fn pending(&self) -> Result<bool> {
        match fs::symlink_metadata(self.root.join(JOURNAL)) {
            Ok(meta) => {
                ensure!(meta.is_file(), "Unexpected system proxy backup file type");
                Ok(true)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    fn lock(&self) -> Result<ProxyLock> {
        fs::create_dir_all(&self.root)?;
        // Never unlink the lock file: an old fd and a new inode could both lock.
        let file = File::options()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(self.root.join("system-proxy.lock"))?;
        file.try_lock()
            .context("System proxy is busy in another instance")?;
        Ok(ProxyLock(file))
    }

    fn load(&self) -> Result<Backup> {
        ensure!(self.pending()?, "System proxy backup disappeared");
        let file = File::open(self.root.join(JOURNAL))?;
        ensure!(
            file.metadata()?.len() <= MAX_BACKUP,
            "Oversized system proxy backup"
        );
        let backup: Backup = serde_json::from_reader(file.take(MAX_BACKUP))
            .map_err(|_| anyhow::anyhow!("Invalid system proxy backup"))?;
        backup.validate()?;
        Ok(backup)
    }

    fn persist(&self, backup: &Backup, replace: bool) -> Result<()> {
        backup.validate()?;
        let mut tmp = tempfile::NamedTempFile::new_in(&self.root)?;
        serde_json::to_writer(&mut tmp, backup)?;
        ensure!(
            tmp.as_file().metadata()?.len() <= MAX_BACKUP,
            "Oversized proxy backup"
        );
        tmp.as_file().sync_all()?;
        if replace {
            let lease = self.lease.as_ref().context("Missing system proxy lease")?;
            ensure!(self.load()? == lease.backup, "System proxy backup changed");
            tmp.persist(self.root.join(JOURNAL))?;
        } else {
            tmp.persist_noclobber(self.root.join(JOURNAL))?;
        }
        Ok(())
    }

    #[cfg(test)]
    fn enable(&mut self, port: u16) -> Result<()> {
        self.enable_with(port, None, None)
    }

    pub fn enable_with(
        &mut self,
        port: u16,
        bypass: Option<&str>,
        pac_url: Option<&str>,
    ) -> Result<()> {
        ensure!(port != 0, "Invalid mixed port");
        let pac = pac_url.map(Pac::target).transpose()?;
        let mut bypass = if pac.is_none() {
            Some(Bypass::parse(bypass)?)
        } else {
            None
        };
        if !self.backend.supports_local_bypass()
            && let Some(b) = &mut bypass
        {
            b.local = None;
        }
        if let Some(lease) = &self.lease {
            ensure!(
                self.active
                    && lease.backup.port == port
                    && lease.backup.pac.as_ref().map(|p| &p.target) == pac.as_ref()
                    && lease.backup.bypass.as_ref().map(|b| &b.target) == bypass.as_ref(),
                "Disable system proxy first"
            );
            self.check_active(false)?;
            return Ok(());
        }
        let lock = self.lock()?;
        ensure!(!self.pending()?, "Recover the previous system proxy first");
        let mut session = self.backend.primary()?;
        // Only a new lease may take over a local proxy. Inspect PAC even in
        // manual mode, without relaxing the guard's active-competitor checks.
        session.check_automatic(true)?;
        let allow = super::takeover(port, pac_url, |addr| self.backend.unused(addr));
        let mut original_pac = session.pac()?;
        let mut changes = Changes {
            pac: pac.clone(),
            bypass: bypass.clone(),
            ..Changes::default()
        };
        if original_pac.enabled.unwrap_or_default() != 0 {
            ensure!(
                original_pac.enabled == Some(1)
                    && original_pac
                        .url
                        .as_deref()
                        .is_some_and(|url| super::loopback_pac(url, allow)),
                super::PROXY_CONFLICT
            );
            original_pac = Pac {
                enabled: Some(0),
                url: None,
            };
            if pac.is_none() {
                changes.pac = Some(original_pac.clone());
            }
        }
        let read = |name| {
            session
                .read(name)?
                .context("Authenticated proxy settings detected")
        };
        let [http, https, socks] = PROTOCOLS.map(read);
        let mut original = [http?, https?, socks?];
        for (endpoint, change) in original.iter_mut().zip(&mut changes.endpoints) {
            if endpoint.enabled.unwrap_or_default() != 0 {
                ensure!(
                    endpoint.enabled == Some(1)
                        && endpoint.host.as_deref().zip(endpoint.port).is_some_and(
                            |(host, port)| super::loopback_endpoint(host, port, allow)
                        ),
                    super::PROXY_CONFLICT
                );
                // Discard the stale address, including on crash recovery.
                *endpoint = Endpoint {
                    enabled: Some(0),
                    ..Endpoint::default()
                };
                if pac.is_some() {
                    *change = Some(endpoint.clone());
                }
            }
            if pac.is_none() {
                *change = Some(Endpoint::local(port));
            }
        }
        let backup = Backup {
            service: session.service().into(),
            port,
            original,
            pac: pac.map(|target| Setting {
                original: original_pac,
                target,
            }),
            bypass: match bypass {
                Some(target) => Some(Setting {
                    original: session.bypass()?,
                    target,
                }),
                None => None,
            },
        };
        self.persist(&backup, false)?;
        #[cfg(unix)]
        File::open(&self.root)?.sync_all()?;

        self.lease = Some(Lease {
            _lock: lock,
            backup,
            guard_blocked: false,
        });
        let result = session.write(changes);
        drop(session); // Discard uncommitted edits and release the OS lock before rollback.
        if let Err(error) = result {
            if let Err(restore) = self.disable() {
                bail!("System proxy failed: {error:#}; restore failed: {restore:#}");
            }
            return Err(error);
        }
        self.active = true;
        Ok(())
    }

    pub fn guard(&mut self) -> Result<bool> {
        if !self.active {
            return Ok(false);
        }
        self.check_active(true)
    }

    fn check_active(&mut self, repair: bool) -> Result<bool> {
        let lease = self.lease.as_ref().context("Missing system proxy lease")?;
        ensure!(
            !lease.guard_blocked,
            "Proxy guard paused after external changes; disable first"
        );
        let mut backup = self.load()?;
        ensure!(backup == lease.backup, "System proxy backup changed");
        let mut session = self.backend.primary()?;
        // Keep the lease so shutdown can restore any remaining owned fields.
        // After an active takeover, do not reclaim settings on a later timer tick.
        ensure!(
            session.service() == backup.service,
            "Primary network service changed"
        );
        // Switching Wi-Fi/Ethernet alone does not transfer ownership of
        // shared bypass rules on the original service.
        let lease = self.lease.as_mut().context("Missing system proxy lease")?;
        lease.guard_blocked = true;
        session.check_automatic(backup.pac.is_some())?;
        let mut changes = Changes::default();
        let target = Endpoint::local(backup.port);
        for ((name, original), change) in PROTOCOLS
            .into_iter()
            .zip(&mut backup.original)
            .zip(&mut changes.endpoints)
        {
            let now = session
                .read(name)?
                .context("Authenticated proxy settings detected")?;
            if backup.pac.is_none() && now == target {
                continue;
            }
            ensure!(
                now.enabled.unwrap_or_default() == 0,
                "Another {name} proxy is enabled"
            );
            if backup.pac.is_none() {
                // Toggling off leaves our address behind. Do not promote it
                // to the user's original dormant endpoint.
                if now.host != target.host || now.port != target.port {
                    *original = now;
                }
                *change = Some(target.clone());
            }
        }
        if let Some(pac) = &mut backup.pac {
            let now = session.pac()?;
            if now != pac.target {
                ensure!(
                    now.enabled.unwrap_or_default() == 0,
                    "Another PAC is enabled"
                );
                if now.url != pac.target.url {
                    pac.original = now;
                }
                changes.pac = Some(pac.target.clone());
            }
        }
        if let Some(bypass) = &mut backup.bypass {
            let now = session.bypass()?;
            if now != bypass.target {
                if now.entries != bypass.target.entries {
                    bypass.original.entries = now.entries;
                }
                if now.local != bypass.target.local {
                    bypass.original.local = now.local;
                }
                changes.bypass = Some(bypass.target.clone());
            }
        }
        lease.guard_blocked = false;
        if !changes.dirty() {
            return Ok(false);
        }
        ensure!(repair, "System proxy changed; disable first");
        if backup != lease.backup {
            self.persist(&backup, true)?;
            self.lease
                .as_mut()
                .context("Missing system proxy lease")?
                .backup = backup;
            #[cfg(unix)]
            File::open(&self.root)?.sync_all()?;
        }
        if let Err(error) = session.write(changes) {
            // The persistent commit may have succeeded before apply failed.
            // Require an explicit restore instead of claiming the guard is healthy.
            self.active = false;
            return Err(error.context("Guard failed; restore system proxy"));
        }
        Ok(true)
    }

    pub fn disable(&mut self) -> Result<()> {
        if self.lease.is_none() && !self.pending()? {
            return Ok(());
        }
        self.active = false;
        // Crash recovery never adopts ownership on failure: dropping
        // a controller must not retry another instance's transaction.
        let recovery_lock = if self.lease.is_none() {
            Some(self.lock()?)
        } else {
            None
        };
        let backup = self.load()?;
        if let Some(lease) = &self.lease {
            ensure!(lease.backup == backup, "System proxy backup changed");
        }
        let Some(mut session) = self.backend.open(Some(&backup.service))? else {
            // Never fall back to the current primary service.
            return self.retire(&backup);
        };
        ensure!(
            session.service() == backup.service,
            "Network service changed"
        );
        let target = Endpoint::local(backup.port);
        let mut conflicts = Vec::new();
        let mut changes = Changes::default();
        let mut shared_in_use = self.lease.as_ref().is_some_and(|lease| lease.guard_blocked);
        if let Some(pac) = &backup.pac {
            let now = session.pac()?;
            if self.lease.is_none()
                && now == pac.target
                && !now
                    .url
                    .as_deref()
                    .is_some_and(|url| super::loopback_pac(url, |addr| self.backend.unused(addr)))
            {
                conflicts.push("PAC");
            } else if now == pac.target
                || (now.enabled.unwrap_or_default() == 0 && now.url == pac.target.url)
            {
                // A disabled PAC may still contain our temporary URL/token.
                changes.pac = Some(pac.original.clone());
            } else if now != pac.original {
                conflicts.push("PAC");
            }
        } else {
            for ((name, original), change) in PROTOCOLS
                .into_iter()
                .zip(&backup.original)
                .zip(&mut changes.endpoints)
            {
                match session.read(name)? {
                    Some(now)
                        if self.lease.is_none()
                            && now == target
                            && !self
                                .backend
                                .unused((std::net::Ipv4Addr::LOCALHOST, backup.port).into()) =>
                    {
                        // Another process has reused the old port since the crash.
                        shared_in_use = true;
                        conflicts.push(name);
                    }
                    Some(now)
                        if now == target
                            || (now.enabled.unwrap_or_default() == 0
                                && now.host == target.host
                                && now.port == target.port) =>
                    {
                        *change = Some(original.clone())
                    }
                    Some(now) if now == *original => (),
                    other => {
                        shared_in_use |= other.is_none_or(|ep| ep.enabled.unwrap_or_default() != 0);
                        conflicts.push(name);
                    }
                }
            }
        }
        if backup.bypass.is_some() && (shared_in_use || session.check_automatic(false).is_err()) {
            // A new manual proxy or PAC can be relying on these shared rules.
            conflicts.push("shared bypass");
        } else if let Some(bypass) = &backup.bypass {
            let now = session.bypass()?;
            let mut restored = now.clone();
            if now.entries == bypass.target.entries {
                restored.entries.clone_from(&bypass.original.entries);
            } else if now.entries != bypass.original.entries {
                conflicts.push("bypass list");
            }
            if now.local == bypass.target.local {
                restored.local = bypass.original.local;
            } else if now.local != bypass.original.local {
                conflicts.push("simple hostnames");
            }
            if now != restored {
                changes.bypass = Some(restored);
            }
        }
        if conflicts.is_empty() || changes.dirty() {
            session.write(changes)?;
        }
        // Retire the journal even on external edits: a future coincidental
        // endpoint match must never revive ownership of a relinquished proxy.
        self.retire(&backup)?;
        drop(recovery_lock);
        ensure!(
            conflicts.is_empty(),
            "Preserved external changes: {}",
            conflicts.join(", ")
        );
        Ok(())
    }

    fn retire(&mut self, backup: &Backup) -> Result<()> {
        ensure!(*backup == self.load()?, "System proxy backup changed");
        fs::remove_file(self.root.join(JOURNAL))?;
        self.lease = None;
        #[cfg(unix)]
        File::open(&self.root)?.sync_all()?;
        Ok(())
    }
}

impl<B: Backend> Drop for Controller<B> {
    fn drop(&mut self) {
        if self.lease.is_some() {
            let _ = self.disable();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::RefCell, rc::Rc};

    #[derive(Clone, Default)]
    struct Fake(Rc<RefCell<State>>);

    #[derive(Default)]
    struct State {
        endpoints: [Endpoint; 3],
        pac: Pac,
        bypass: Bypass,
        authenticated: Option<usize>,
        opens: Vec<Option<String>>,
        writes: usize,
        fail_apply: usize,
        fail_open: bool,
        service_deleted: bool,
        busy_port: Option<u16>,
    }

    impl Backend for Fake {
        type Session = Self;

        fn unused(&self, addr: std::net::SocketAddr) -> bool {
            self.0.borrow().busy_port != Some(addr.port())
        }

        fn open(&self, service: Option<&str>) -> Result<Option<Self>> {
            let mut state = self.0.borrow_mut();
            state.opens.push(service.map(str::to_owned));
            ensure!(!state.fail_open, "Service unavailable");
            Ok((!state.service_deleted).then(|| self.clone()))
        }
    }

    impl Session for Fake {
        fn service(&self) -> &str {
            "service-123"
        }

        fn read(&self, protocol: &str) -> Result<Option<Endpoint>> {
            let i = PROTOCOLS.iter().position(|&p| p == protocol).unwrap();
            let state = self.0.borrow();
            Ok((state.authenticated != Some(i)).then(|| state.endpoints[i].clone()))
        }

        fn check_automatic(&self, pac_mode: bool) -> Result<()> {
            ensure!(
                pac_mode || self.pac()?.enabled.unwrap_or_default() == 0,
                "PAC enabled"
            );
            Ok(())
        }

        fn pac(&self) -> Result<Pac> {
            Ok(self.0.borrow().pac.clone())
        }

        fn bypass(&self) -> Result<Bypass> {
            Ok(self.0.borrow().bypass.clone())
        }

        fn write(&mut self, changes: Changes) -> Result<()> {
            let mut state = self.0.borrow_mut();
            state.writes += 1;
            if let Some(pac) = changes.pac {
                state.pac = pac;
            }
            if let Some(bypass) = changes.bypass {
                state.bypass = bypass;
            }
            for (old, new) in state.endpoints.iter_mut().zip(changes.endpoints) {
                if let Some(value) = new {
                    *old = value;
                }
            }
            if state.fail_apply > 0 {
                state.fail_apply -= 1;
                bail!("Apply failed after commit");
            }
            Ok(())
        }
    }

    fn fixture() -> (tempfile::TempDir, Fake, Controller<Fake>) {
        let dir = tempfile::tempdir().unwrap();
        let fake = Fake::default();
        fake.0.borrow_mut().endpoints[1] = Endpoint {
            enabled: Some(0),
            host: Some("old.example".into()),
            port: Some(8080),
        };
        let controller = Controller::new(dir.path(), fake.clone());
        (dir, fake, controller)
    }

    fn crash(mut controller: Controller<Fake>) {
        // Simulate process termination: OS locks close, Drop cannot restore.
        controller.lease.take();
    }

    #[cfg(unix)]
    #[test]
    fn recovery_can_lock_even_while_a_fork_still_has_the_old_descriptor() {
        let (dir, fake, mut owner) = fixture();
        owner.enable(7890).unwrap();
        let duplicate = owner.lease.as_ref().unwrap()._lock.0.try_clone().unwrap();
        let mut other = Controller::new(dir.path(), fake);
        assert!(other.disable().is_err());
        crash(owner);
        other.disable().unwrap();
        drop(duplicate);
    }

    const URL: &str = "http://127.0.0.1:12345/commands/pac?token=fixture";

    #[test]
    fn never_takes_a_live_loopback_proxy_or_a_reused_journal_port() {
        for pac in [None, Some(URL)] {
            let (dir, fake, mut c) = fixture();
            fake.0.borrow_mut().busy_port = Some(7890);
            fake.0.borrow_mut().endpoints[1] = Endpoint::local(7890);
            assert!(c.enable_with(7897, None, pac).is_err());
            assert_eq!(fake.0.borrow().writes, 0);
            assert!(!c.needs_recovery());
            fake.0.borrow_mut().endpoints[1] = Endpoint::local(7897);
            fake.0.borrow_mut().pac = Pac::target("http://127.0.0.1:7890/private").unwrap();
            assert!(c.enable_with(7897, None, pac).is_err());
            assert_eq!(fake.0.borrow().writes, 0);
            fake.0.borrow_mut().pac = Pac::default();
            fake.0.borrow_mut().busy_port = Some(7897);
            c.enable_with(7897, None, pac).unwrap();
            crash(c);
            let writes = fake.0.borrow().writes;
            let mut recovery = Controller::new(dir.path(), fake.clone());
            fake.0.borrow_mut().busy_port = Some(if pac.is_some() { 12345 } else { 7897 });
            assert!(recovery.disable().is_err());
            assert_eq!(fake.0.borrow().writes, writes);
            assert!(!recovery.needs_recovery());
        }
    }

    #[test]
    fn fresh_enable_adopts_only_active_loopback_fields_and_leaves_them_off() {
        for (host, old_url) in [
            ("127.0.0.1", "http://127.0.0.1:7897/old?token=private"),
            ("LocalHost.", "http://localhost:7890/proxy.pac"),
            ("::1", "http://[::1]:8080/pac"),
            ("[::1]", "http://LOCALHOST.:80/pac"),
        ] {
            for pac in [None, Some(URL)] {
                let (dir, fake, mut c) = fixture();
                let bypass = Bypass::parse(Some("*.internal,<local>")).unwrap();
                let mut expected = fake.0.borrow().endpoints.clone();
                {
                    let mut state = fake.0.borrow_mut();
                    state.bypass = bypass.clone();
                    state.pac = Pac {
                        enabled: Some(1),
                        url: Some(old_url.into()),
                    };
                    for i in [0, 2] {
                        state.endpoints[i] = Endpoint {
                            host: Some(host.into()),
                            ..Endpoint::local(if i == 0 { 7890 } else { 7897 })
                        };
                        expected[i].enabled = Some(0);
                    }
                }
                c.enable_with(7897, None, pac).unwrap();
                assert!(!c.guard().unwrap());
                let backup = c.load().unwrap();
                assert_eq!(backup.original, expected);
                let off = Pac {
                    enabled: Some(0),
                    url: None,
                };
                if pac.is_some() {
                    assert!(backup.pac.unwrap().original == off);
                    assert!(fake.0.borrow().pac == Pac::target(URL).unwrap());
                    assert_eq!(fake.0.borrow().endpoints, expected);
                    assert_eq!(fake.0.borrow().bypass, bypass);
                } else {
                    assert!(fake.0.borrow().pac == off);
                    assert_eq!(
                        fake.0.borrow().endpoints,
                        PROTOCOLS.map(|_| Endpoint::local(7897))
                    );
                    assert_eq!(backup.bypass.unwrap().original, bypass);
                }
                assert!(
                    !fs::read_to_string(dir.path().join(JOURNAL))
                        .unwrap()
                        .contains(old_url)
                );
                crash(c);
                let mut recovery = Controller::new(dir.path(), fake.clone());
                recovery.disable().unwrap();
                let state = fake.0.borrow();
                assert!(state.pac == off);
                assert_eq!(state.endpoints, expected);
                assert_eq!(state.bypass, bypass);
                assert!(!recovery.needs_recovery());
            }
        }
    }

    #[test]
    fn a_single_unsafe_active_field_prevents_either_takeover() {
        for pac in [None, Some(URL)] {
            let (dir, fake, mut c) = fixture();
            fake.0.borrow_mut().endpoints[0] = Endpoint::local(7890);
            for url in [
                None,
                Some("https://corp.example/pac"),
                Some("http://user@localhost:80/pac"),
            ] {
                fake.0.borrow_mut().pac = Pac {
                    enabled: Some(1),
                    url: url.map(String::from),
                };
                assert!(c.enable_with(7897, None, pac).is_err());
            }
            fake.0.borrow_mut().pac = Pac::target(URL).unwrap();
            for endpoint in [
                Endpoint {
                    host: Some("10.0.0.1".into()),
                    ..Endpoint::local(8080)
                },
                Endpoint {
                    host: None,
                    ..Endpoint::local(8080)
                },
                Endpoint::local(0),
                Endpoint {
                    enabled: Some(2),
                    ..Endpoint::local(8080)
                },
            ] {
                fake.0.borrow_mut().endpoints[2] = endpoint;
                assert!(c.enable_with(7897, None, pac).is_err());
            }
            fake.0.borrow_mut().endpoints[2] = Endpoint::local(7890);
            fake.0.borrow_mut().authenticated = Some(2);
            assert!(c.enable_with(7897, None, pac).is_err());
            assert_eq!(fake.0.borrow().writes, 0);
            assert!(!dir.path().join(JOURNAL).exists());
        }
    }

    #[test]
    fn pac_is_exclusive_and_guard_restores_latest_dormant_url_after_crash() {
        let (dir, fake, mut c) = fixture();
        let before = fake.0.borrow().endpoints.clone();
        assert!(!c.guard().unwrap());
        assert!(fake.0.borrow().opens.is_empty());
        c.enable_with(7890, Some("ignored.test"), Some(URL))
            .unwrap();
        assert_eq!(fake.0.borrow().endpoints, before);
        assert_eq!(fake.0.borrow().bypass, Bypass::default());
        assert_eq!(fake.0.borrow().pac.enabled, Some(1));
        assert_eq!(fake.0.borrow().pac.url.as_deref(), Some(URL));
        assert!(c.enable(7890).is_err());
        assert!(!c.guard().unwrap());
        assert_eq!(fake.0.borrow().writes, 1);
        fake.0.borrow_mut().pac.enabled = Some(0);
        assert!(c.guard().unwrap());
        fake.0.borrow_mut().pac = Pac {
            enabled: Some(0),
            url: Some("https://example.org/rules.pac".into()),
        };
        assert!(c.guard().unwrap());
        assert_eq!(fake.0.borrow().pac.url.as_deref(), Some(URL));
        crash(c);
        let mut recovery = Controller::new(dir.path(), fake.clone());
        assert!(!recovery.guard().unwrap());
        recovery.disable().unwrap();
        assert_eq!(fake.0.borrow().pac.enabled, Some(0));
        assert_eq!(
            fake.0.borrow().pac.url.as_deref(),
            Some("https://example.org/rules.pac")
        );
        assert_eq!(fake.0.borrow().endpoints, before);
    }

    #[test]
    fn guard_refuses_active_competitors_and_disable_preserves_them() {
        let (_dir, fake, mut c) = fixture();
        c.enable_with(7890, None, Some(URL)).unwrap();
        let other = "http://127.0.0.1:12345/commands/pac?token=other";
        fake.0.borrow_mut().pac.url = Some(other.to_owned());
        assert!(c.guard().is_err());
        assert_eq!(fake.0.borrow().writes, 1);
        assert!(c.disable().is_err());
        assert_eq!(fake.0.borrow().pac.url.as_deref(), Some(other));
        // Only an explicit fresh lease may replace that local PAC.
        c.enable(7890).unwrap();
        assert_eq!(fake.0.borrow().pac.enabled, Some(0));
        fake.0.borrow_mut().endpoints[2] = Endpoint::local(9876);
        fake.0.borrow_mut().endpoints[0].enabled = Some(0);
        assert!(c.guard().is_err());
        assert_eq!(fake.0.borrow().endpoints[0].enabled, Some(0));
        assert!(c.disable().is_err());
        assert_eq!(fake.0.borrow().endpoints[2], Endpoint::local(9876));
    }

    #[test]
    fn guard_never_reclaims_a_competitors_settings_after_they_switch_off() {
        let (_dir, fake, mut c) = fixture();
        c.enable(7890).unwrap();
        let bypass = fake.0.borrow().bypass.clone();
        fake.0.borrow_mut().endpoints[0] = Endpoint::local(9000);
        assert!(c.enable(7890).is_err());
        assert!(c.guard().is_err());
        fake.0.borrow_mut().endpoints[0].enabled = Some(0);
        assert!(c.guard().is_err());
        assert_eq!(fake.0.borrow().writes, 1);
        fake.0.borrow_mut().endpoints[0].enabled = Some(1);
        drop(c);
        let state = fake.0.borrow();
        assert_eq!(state.endpoints[0], Endpoint::local(9000));
        assert_eq!(state.endpoints[1].host.as_deref(), Some("old.example"));
        assert_eq!(state.bypass, bypass);
    }

    #[test]
    fn guard_reapplies_manual_and_bypass_and_journals_external_edits() {
        let (dir, fake, mut c) = fixture();
        let mut expected = fake.0.borrow().endpoints.clone();
        c.enable_with(7890, Some("*.internal; <local>,::1\n*.internal"), None)
            .unwrap();
        let desired = Bypass {
            entries: Some(vec!["*.internal".into(), "::1".into()]),
            local: Some(1),
        };
        assert_eq!(fake.0.borrow().bypass, desired);
        assert!(!c.guard().unwrap());
        expected[0] = Endpoint {
            enabled: Some(0),
            host: Some("updated.test".into()),
            port: Some(8888),
        };
        {
            let mut state = fake.0.borrow_mut();
            state.bypass.entries = Some(vec!["other.test".into()]);
            state.endpoints[0] = expected[0].clone();
            state.endpoints[1].enabled = Some(0);
        }
        assert!(c.guard().unwrap());
        assert_eq!(fake.0.borrow().bypass, desired);
        assert_eq!(
            fake.0.borrow().endpoints,
            PROTOCOLS.map(|_| Endpoint::local(7890))
        );
        crash(c);
        let mut recovery = Controller::new(dir.path(), fake.clone());
        recovery.disable().unwrap();
        assert_eq!(fake.0.borrow().endpoints, expected);
        assert_eq!(
            fake.0.borrow().bypass,
            Bypass {
                entries: Some(vec!["other.test".into()]),
                local: None
            }
        );
    }

    #[test]
    fn guard_requires_intact_journal_and_failed_apply_requires_recovery() {
        let (dir, fake, mut c) = fixture();
        c.enable(7890).unwrap();
        let path = dir.path().join(JOURNAL);
        let snapshot = fs::read(&path).unwrap();
        fs::write(&path, b"invalid").unwrap();
        fake.0.borrow_mut().endpoints[2].enabled = Some(0);
        assert!(c.guard().is_err());
        assert_eq!(fake.0.borrow().writes, 1);
        fs::write(&path, snapshot).unwrap();
        fake.0.borrow_mut().fail_apply = 1;
        assert!(c.guard().is_err());
        assert!(!c.active() && c.needs_recovery());
        assert!(!c.guard().unwrap());
        c.disable().unwrap();
        assert_eq!(fake.0.borrow().endpoints[2], Endpoint::default());
    }

    #[test]
    fn invalid_manual_bypass_stops_before_preferences_access() {
        let (dir, fake, mut c) = fixture();
        let merged = format!("{DEFAULT_BYPASS},bad..host");
        assert!(c.enable_with(7890, Some(&merged), None).is_err());
        assert!(fake.0.borrow().opens.is_empty());
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[test]
    fn validates_pac_and_bypass_before_opening_preferences() {
        let (_dir, fake, mut c) = fixture();
        for bad in [
            "https://example.org/a",
            "http://127.0.0.1:8080@remote/a",
            "http://127.0.0.1:0/a",
            "http://[::1]:99999/a",
            "http://127.0.0.1:80/a\nb",
        ] {
            assert!(c.enable_with(7890, None, Some(bad)).is_err());
        }
        for bad in ["abc\0def", "https://example.org", ",;", &"x".repeat(8193)] {
            assert!(c.enable_with(7890, Some(bad), None).is_err());
        }
        assert!(fake.0.borrow().opens.is_empty());
        c.enable(7890).unwrap();
        assert_eq!(fake.0.borrow().bypass.local, Some(1));
        assert!(
            fake.0
                .borrow()
                .bypass
                .entries
                .as_ref()
                .unwrap()
                .iter()
                .any(|s| s == "*.local")
        );
    }

    #[test]
    fn round_trip_preserves_disabled_values_and_missing_keys() {
        let (dir, fake, mut c) = fixture();
        let before = fake.0.borrow().endpoints.clone();
        c.disable().unwrap();
        assert!(fake.0.borrow().opens.is_empty());
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
        c.enable(7890).unwrap();
        assert!(c.active() && !c.needs_recovery());
        assert!(dir.path().join(JOURNAL).is_file());
        assert_eq!(
            fake.0.borrow().endpoints,
            PROTOCOLS.map(|_| Endpoint::local(7890))
        );
        c.enable(7890).unwrap();
        assert!(c.enable(7891).is_err());
        assert_eq!(fake.0.borrow().writes, 1);
        c.disable().unwrap();
        assert!(!c.active() && !c.needs_recovery());
        assert_eq!(fake.0.borrow().endpoints, before);
        assert_eq!(
            fake.0.borrow().opens,
            [None, None, Some("service-123".into())]
        );
    }

    #[test]
    fn refuses_active_authenticated_or_unsafe_values_before_writing() {
        let (dir, fake, mut c) = fixture();
        assert!(c.enable(0).is_err());
        assert!(fake.0.borrow().opens.is_empty());
        fake.0.borrow_mut().authenticated = Some(2);
        assert!(c.enable(7890).is_err());
        fake.0.borrow_mut().authenticated = None;
        fake.0.borrow_mut().endpoints[0] = Endpoint {
            host: Some("proxy.corp.example".into()),
            ..Endpoint::local(8080)
        };
        assert!(c.enable(7890).is_err());
        fake.0.borrow_mut().endpoints[0] = Endpoint {
            host: Some("user@example.org".into()),
            ..Endpoint::default()
        };
        assert!(c.enable(7890).is_err());
        assert!(!dir.path().join(JOURNAL).exists());
        assert_eq!(fake.0.borrow().writes, 0);
    }

    #[test]
    fn live_lease_prevents_recovery_by_another_instance_and_drop_restores() {
        let (dir, fake, mut owner) = fixture();
        let before = fake.0.borrow().endpoints.clone();
        owner.enable(7890).unwrap();
        let mut other = Controller::new(dir.path(), fake.clone());
        assert!(other.disable().is_err());
        assert!(other.enable(9000).is_err());
        drop(other);
        assert_eq!(fake.0.borrow().writes, 1);
        drop(owner);
        assert_eq!(fake.0.borrow().endpoints, before);
        assert!(!dir.path().join(JOURNAL).exists());
    }

    #[test]
    fn failed_restore_keeps_only_the_original_owner_responsible() {
        let (dir, fake, mut owner) = fixture();
        let original = fake.0.borrow().endpoints.clone();
        owner.enable(7890).unwrap();
        assert!(owner.owns_lease());
        fake.0.borrow_mut().fail_open = true;
        for _ in 0..2 {
            assert!(owner.disable().is_err());
            assert!(owner.owns_lease() && !owner.active() && owner.needs_recovery());
            assert_eq!(fake.0.borrow().endpoints[0], Endpoint::local(7890));
            let other = Controller::new(dir.path(), fake.clone());
            assert!(other.needs_recovery() && !other.owns_lease());
        }
        fake.0.borrow_mut().fail_open = false;
        owner.disable().unwrap();
        assert!(!owner.owns_lease() && !owner.needs_recovery());
        assert_eq!(fake.0.borrow().endpoints, original);
    }

    #[test]
    fn crash_recovery_is_explicit_and_targets_the_saved_service() {
        let (dir, fake, mut owner) = fixture();
        let before = fake.0.borrow().endpoints.clone();
        owner.enable(7890).unwrap();
        crash(owner);
        let mut other = Controller::new(dir.path(), fake.clone());
        assert!(!other.active() && other.needs_recovery());
        assert!(other.enable(9000).is_err());
        drop(other);
        assert_eq!(fake.0.borrow().opens, [None]);
        let mut recovery = Controller::new(dir.path(), fake.clone());
        fake.0.borrow_mut().fail_open = true;
        assert!(recovery.disable().is_err());
        assert!(recovery.needs_recovery());
        fake.0.borrow_mut().fail_open = false;
        recovery.disable().unwrap();
        assert_eq!(fake.0.borrow().endpoints, before);
        assert_eq!(
            fake.0.borrow().opens.last().unwrap().as_deref(),
            Some("service-123")
        );
    }

    #[test]
    fn deleted_service_retires_only_its_own_journal_without_writing() {
        for orphan in [false, true] {
            let (dir, fake, mut c) = fixture();
            c.enable(7897).unwrap();
            fake.0.borrow_mut().service_deleted = true;
            if orphan {
                crash(c);
                c = Controller::new(dir.path(), fake.clone());
            }
            c.disable().unwrap();
            assert!(!c.needs_recovery() && !c.owns_lease() && !c.active());
            assert!(!dir.path().join(JOURNAL).exists());
            assert_eq!(fake.0.borrow().opens, [None, Some("service-123".into())]);
            assert_eq!(fake.0.borrow().writes, 1);
            assert!(c.enable(7897).is_err());
            assert_eq!(fake.0.borrow().writes, 1);
            fake.0.borrow_mut().service_deleted = false;
            c.enable(7897).unwrap();
            c.disable().unwrap();
        }
    }

    #[test]
    fn external_edits_and_authentication_relinquish_only_affected_protocols() {
        let (_dir, fake, mut c) = fixture();
        let mut expected = fake.0.borrow().endpoints.clone();
        c.enable(7890).unwrap();
        let external = Endpoint {
            host: Some("elsewhere.example".into()),
            ..Endpoint::local(7890)
        };
        fake.0.borrow_mut().endpoints[0] = external.clone();
        fake.0.borrow_mut().authenticated = Some(2);
        expected[0] = external;
        expected[2] = Endpoint::local(7890);
        assert!(c.disable().is_err());
        assert!(!c.needs_recovery() && !c.active());
        drop(c);
        assert_eq!(fake.0.borrow().endpoints, expected);
    }

    #[test]
    fn failed_apply_rolls_back_or_retains_recoverable_backup() {
        for failures in [1, 2] {
            let (_dir, fake, mut c) = fixture();
            let before = fake.0.borrow().endpoints.clone();
            fake.0.borrow_mut().fail_apply = failures;
            assert!(c.enable(7890).is_err());
            assert!(!c.active());
            assert_eq!(c.needs_recovery(), failures == 2);
            assert_eq!(fake.0.borrow().endpoints, before);
            c.disable().unwrap();
            assert_eq!(fake.0.borrow().writes, failures + 1);
            assert!(!c.needs_recovery());
        }
    }

    #[test]
    fn invalid_or_replaced_backup_cannot_drive_a_write() {
        let (dir, fake, mut c) = fixture();
        c.enable(7890).unwrap();
        let mut backup = c.load().unwrap();
        backup.original[1].port = Some(9999);
        let path = dir.path().join(JOURNAL);
        fs::write(&path, serde_json::to_vec(&backup).unwrap()).unwrap();
        assert!(c.disable().is_err());
        drop(c);
        assert_eq!(fake.0.borrow().writes, 1);
        // Even a well-formed local proxy is never a valid restore target.
        backup.original[0] = Endpoint::local(7890);
        for data in [
            serde_json::to_vec(&backup).unwrap(),
            b"{".to_vec(),
            vec![0; 8193],
        ] {
            fs::write(&path, &data).unwrap();
            let mut recovery = Controller::new(dir.path(), fake.clone());
            assert!(recovery.disable().is_err());
            assert!(recovery.enable(8000).is_err());
            assert_eq!(fs::read(&path).unwrap(), data);
        }
        assert_eq!(fake.0.borrow().opens, [None]);
    }
}
