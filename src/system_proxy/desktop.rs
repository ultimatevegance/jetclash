//! GNOME and WinINet have one mode switch for the entire desktop. Restoring
//! individual protocols while a different proxy is active could turn dormant
//! values into live proxies. Treat the active server set as one ownership unit.

use super::ProxyLock;
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File},
    io::Read,
    path::{Path, PathBuf},
};

const LIMIT: u64 = 128 * 1024;

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(super) enum Platform {
    Windows,
    Gnome,
    Kde,
}

impl Platform {
    fn journal(self) -> &'static str {
        match self {
            Self::Windows => "system-proxy-wininet-v1.json",
            Self::Gnome => "system-proxy-gnome-v1.json",
            Self::Kde => "system-proxy-kde-v1.json",
        }
    }

    pub(super) fn defaults(self) -> &'static str {
        match self {
            Self::Gnome => "localhost,127.0.0.1,192.168.0.0/16,10.0.0.0/8,172.16.0.0/12,::1",
            Self::Kde => {
                "localhost,127.0.0.1,::1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,169.254.0.0/16,*.local"
            }
            Self::Windows => concat!(
                "localhost;127.*;192.168.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;",
                "172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;",
                "172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;<local>"
            ),
        }
    }

    fn bypass(self, input: Option<&str>) -> Result<Vec<String>> {
        let input = input
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| self.defaults());
        ensure!(input.len() <= 8192, "Proxy bypass exceeds 8192 bytes");
        let mut entries = Vec::new();
        for entry in input
            .split([',', ';', '\r', '\n'])
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            ensure!(
                !matches!(self, Self::Gnome | Self::Kde) || !entry.eq_ignore_ascii_case("<local>"),
                "{} requires explicit bypass hosts instead of <local>",
                if self == Self::Kde {
                    "KDE Plasma"
                } else {
                    "GNOME"
                }
            );
            ensure!(
                self != Self::Windows || !entry.contains('/'),
                "Use Windows wildcard bypass patterns instead of CIDR"
            );
            if !entries.iter().any(|s| s == entry) {
                entries.push(entry.to_owned());
            }
        }
        ensure!(!entries.is_empty(), "Empty proxy bypass list");
        Ok(entries)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum Mode {
    None,
    Manual,
    Auto,
    Other,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
pub(super) enum Config {
    Pac {
        url: String,
    },
    Windows {
        server: String,
        bypass: String,
    },
    Gnome {
        servers: [(String, u16); 3],
        bypass: Vec<String>,
        same: bool,
    },
    Kde {
        servers: [(String, u16); 3],
        bypass: Vec<String>,
        reversed: bool,
    },
}

fn safe_text(value: &str) -> bool {
    !value.contains(['@', '?', '#', '\\'])
        && !value.contains("://")
        && !value.chars().any(char::is_control)
}

fn windows_loopback(server: &str, allow: impl Fn(std::net::SocketAddr) -> bool + Copy) -> bool {
    if server.len() > 1024 {
        return false;
    }
    let server = server.trim_matches(' ').trim_end_matches(';');
    if !server.contains('=') {
        return super::loopback_authority(server, allow);
    }
    // Inspect the entire WinINet mapping, including entries that are
    // intentionally omitted from the redacted, bounded status display.
    let mut seen = [false; 3];
    server.split(';').all(|part| {
        let Some((key, value)) = part.split_once('=') else {
            return false;
        };
        let Some(i) = ["http", "https", "socks"]
            .iter()
            .position(|name| key.trim_matches(' ').eq_ignore_ascii_case(name))
        else {
            return false;
        };
        !std::mem::replace(&mut seen[i], true)
            && super::loopback_authority(value.trim_matches(' '), allow)
    })
}

impl Config {
    /// A fresh lease must never restore a dead listener, even as a dormant
    /// setting. Preserve independent bypass rules and desktop preferences.
    fn cleared_loopback(
        &self,
        allow: impl Fn(std::net::SocketAddr) -> bool + Copy,
    ) -> Result<Self> {
        let mut cleared = self.clone();
        match &mut cleared {
            Self::Pac { url } => {
                ensure!(super::loopback_pac(url, allow), super::PROXY_CONFLICT);
                url.clear();
            }
            Self::Windows { server, .. } => {
                ensure!(windows_loopback(server, allow), super::PROXY_CONFLICT);
                server.clear();
            }
            Self::Gnome { servers, .. } | Self::Kde { servers, .. } => {
                let mut found = false;
                for (host, port) in servers {
                    // Unconfigured protocols can still have a default port.
                    if !host.is_empty() {
                        ensure!(
                            super::loopback_endpoint(host, *port, allow),
                            super::PROXY_CONFLICT
                        );
                        host.clear();
                        *port = 0;
                        found = true;
                    }
                }
                ensure!(found, "Missing active proxy address");
            }
        }
        Ok(cleared)
    }

    fn desired(
        platform: Platform,
        port: u16,
        bypass: Option<&str>,
        pac: Option<&str>,
    ) -> Result<Self> {
        ensure!(port != 0, "Invalid mixed port");
        if let Some(url) = pac {
            ensure!(super::valid_pac_target(url), "Invalid loopback PAC URL");
            return Ok(Self::Pac { url: url.into() });
        }
        let bypass = platform.bypass(bypass)?;
        ensure!(
            bypass.len() <= 1024 && bypass.iter().all(|s| s.len() <= 1024 && safe_text(s)),
            "Invalid bypass list"
        );
        Ok(match platform {
            Platform::Windows => {
                let addr = format!("127.0.0.1:{port}");
                Self::Windows {
                    server: format!("http={addr};https={addr};socks={addr}"),
                    bypass: bypass.join(";"),
                }
            }
            Platform::Gnome => Self::Gnome {
                servers: std::array::from_fn(|_| ("127.0.0.1".into(), port)),
                bypass,
                same: false,
            },
            Platform::Kde => Self::Kde {
                servers: std::array::from_fn(|_| ("127.0.0.1".into(), port)),
                bypass,
                reversed: false,
            },
        })
    }

    fn mode(&self) -> Mode {
        if matches!(self, Self::Pac { .. }) {
            Mode::Auto
        } else {
            Mode::Manual
        }
    }

    fn valid_original(&self) -> bool {
        match self {
            Self::Pac { url } => {
                url.is_empty()
                    || ((url.starts_with("http://") || url.starts_with("https://"))
                        && url.len() <= 4096
                        && !url.contains(['@', '?', '#', '\\'])
                        && !url.chars().any(char::is_control))
            }
            Self::Windows { server, bypass } => {
                server.len() <= 8192
                    && bypass.len() <= 32768
                    && safe_text(server)
                    && safe_text(bypass)
            }
            Self::Gnome {
                servers, bypass, ..
            }
            | Self::Kde {
                servers, bypass, ..
            } => {
                servers
                    .iter()
                    .all(|(host, _)| host.len() <= 1024 && safe_text(host))
                    && bypass.len() <= 1024
                    && bypass.iter().all(|s| s.len() <= 1024 && safe_text(s))
            }
        }
    }

    fn same_servers(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Windows { server: a, .. }, Self::Windows { server: b, .. }) => a == b,
            (Self::Gnome { servers: a, .. }, Self::Gnome { servers: b, .. })
            | (Self::Kde { servers: a, .. }, Self::Kde { servers: b, .. }) => a == b,
            _ => self == other,
        }
    }

    // Rebase the restore snapshot only for fields that are no longer ours.
    // Also used when disabling: preserve independently edited bypass values.
    fn merge(&mut self, target: &Self, now: &Self) -> Result<()> {
        match (self, target, now) {
            (Self::Pac { url }, Self::Pac { url: t }, Self::Pac { url: n }) => {
                if n != t {
                    url.clone_from(n);
                }
            }
            (
                Self::Windows { server, bypass },
                Self::Windows {
                    server: ts,
                    bypass: tb,
                },
                Self::Windows {
                    server: ns,
                    bypass: nb,
                },
            ) => {
                if ns != ts {
                    server.clone_from(ns);
                }
                if nb != tb {
                    bypass.clone_from(nb);
                }
            }
            (
                Self::Gnome {
                    servers,
                    bypass,
                    same: flag,
                },
                Self::Gnome {
                    servers: ts,
                    bypass: tb,
                    same: tm,
                },
                Self::Gnome {
                    servers: ns,
                    bypass: nb,
                    same: nm,
                },
            )
            | (
                Self::Kde {
                    servers,
                    bypass,
                    reversed: flag,
                },
                Self::Kde {
                    servers: ts,
                    bypass: tb,
                    reversed: tm,
                },
                Self::Kde {
                    servers: ns,
                    bypass: nb,
                    reversed: nm,
                },
            ) => {
                for ((original, target), now) in servers.iter_mut().zip(ts).zip(ns) {
                    if now != target {
                        original.clone_from(now);
                    }
                }
                if nb != tb {
                    bypass.clone_from(nb);
                }
                if nm != tm {
                    *flag = *nm;
                }
            }
            _ => bail!("Proxy settings type changed"),
        }
        Ok(())
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct State {
    pub mode: Mode,
    pub config: Config,
}

pub(super) trait Backend {
    fn unused(&self, addr: std::net::SocketAddr) -> bool {
        super::unused(addr)
    }
    fn platform(&self) -> Platform;
    /// Only query data for the requested mode, plus the actual mode switch.
    fn read(&self, pac: bool) -> Result<State>;
    /// Recheck `expected` immediately before applying the grouped changes.
    fn replace(&self, expected: &State, desired: &State) -> Result<()>;
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Backup {
    platform: Platform,
    port: u16,
    target: Config,
    original: Config,
}

impl Backup {
    fn validate(&self, platform: Platform) -> Result<()> {
        let (bypass, pac) = match &self.target {
            Config::Pac { url } => (None, Some(url.as_str())),
            Config::Gnome { bypass, .. } | Config::Kde { bypass, .. } => {
                (Some(bypass.join(",")), None)
            }
            Config::Windows { bypass, .. } => (Some(bypass.clone()), None),
        };
        ensure!(
            self.platform == platform
                && self.target == Config::desired(platform, self.port, bypass.as_deref(), pac)?
                && std::mem::discriminant(&self.original) == std::mem::discriminant(&self.target)
                && self.original.valid_original(),
            "Unsafe or incompatible system proxy backup"
        );
        Ok(())
    }

    fn desired(&self) -> State {
        State {
            mode: self.target.mode(),
            config: self.target.clone(),
        }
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

    fn path(&self) -> PathBuf {
        self.root.join(self.backend.platform().journal())
    }

    fn pending(&self) -> Result<bool> {
        match fs::symlink_metadata(self.path()) {
            Ok(meta) => {
                ensure!(meta.is_file(), "Unexpected system proxy backup type");
                Ok(true)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    fn load(&self) -> Result<Backup> {
        ensure!(self.pending()?, "System proxy backup disappeared");
        let file = File::open(self.path())?;
        ensure!(file.metadata()?.len() <= LIMIT, "Oversized proxy backup");
        let backup: Backup = serde_json::from_reader(file.take(LIMIT))
            .map_err(|_| anyhow::anyhow!("Invalid system proxy backup"))?;
        backup.validate(self.backend.platform())?;
        if let Some(lease) = &self.lease {
            ensure!(lease.backup == backup, "System proxy backup changed");
        }
        Ok(backup)
    }

    fn persist(&mut self, backup: &Backup) -> Result<()> {
        backup.validate(self.backend.platform())?;
        let mut tmp = tempfile::NamedTempFile::new_in(&self.root)?;
        serde_json::to_writer(&mut tmp, backup)?;
        ensure!(
            tmp.as_file().metadata()?.len() <= LIMIT,
            "Oversized proxy backup"
        );
        tmp.as_file().sync_all()?;
        if self.lease.is_some() {
            self.load()?;
            tmp.persist(self.path())?;
            if let Some(lease) = &mut self.lease {
                lease.backup = backup.clone();
            }
        } else {
            tmp.persist_noclobber(self.path())?;
        }
        #[cfg(unix)]
        File::open(&self.root)?.sync_all()?;
        Ok(())
    }

    fn write(&self, before: &State, after: &State) -> Result<()> {
        self.backend.replace(before, after)?;
        ensure!(
            self.backend.read(after.config.mode() == Mode::Auto)? == *after,
            "System proxy verification failed"
        );
        Ok(())
    }

    pub fn enable_with(
        &mut self,
        port: u16,
        bypass: Option<&str>,
        pac: Option<&str>,
    ) -> Result<()> {
        let platform = self.backend.platform();
        // Config::desired also reconstructs old journals during recovery.
        // Apply stricter entry syntax only to new manual settings.
        if pac.is_none() {
            use super::bypass::Rules;
            let rules = match platform {
                Platform::Windows => Rules::Windows,
                Platform::Gnome | Platform::Kde => Rules::Gnome,
            };
            rules.validate(
                bypass
                    .map(super::bypass::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| platform.defaults()),
            )?;
        }
        let target = Config::desired(platform, port, bypass, pac)?;
        if let Some(lease) = &self.lease {
            ensure!(
                self.active && lease.backup.port == port && lease.backup.target == target,
                "Disable system proxy first"
            );
            self.check_active(false)?;
            return Ok(());
        }
        let lock = ProxyLock::acquire(&self.root)?;
        ensure!(!self.pending()?, "Recover the previous system proxy first");
        let mut before = self.backend.read(pac.is_some())?;
        let allow = super::takeover(port, pac, |addr| self.backend.unused(addr));
        let mut switch = None;
        let original = match before.mode {
            Mode::None => before.config.clone(),
            Mode::Other => bail!("Another proxy, PAC or automatic discovery is enabled"),
            mode if mode == target.mode() => before.config.cleared_loopback(allow)?,
            mode => {
                // The first read contains the requested mode's dormant data.
                // Read and compare the active settings separately, so a race
                // with a new external proxy cannot silently switch it off.
                let active = self.backend.read(mode == Mode::Auto)?;
                ensure!(
                    active.mode == mode && active.config.mode() == mode,
                    "System proxy changed during update"
                );
                let cleared = State {
                    mode: Mode::None,
                    config: active.config.cleared_loopback(allow)?,
                };
                switch = Some((active, cleared));
                before.config.clone()
            }
        };
        let backup = Backup {
            platform,
            port,
            target,
            original,
        };
        self.persist(&backup)?;
        let desired = backup.desired();
        self.lease = Some(Lease {
            _lock: lock,
            backup,
            guard_blocked: false,
        });
        let apply = || {
            if let Some((active, cleared)) = switch {
                self.write(&active, &cleared)?;
                // Only the global mode changed in the requested view.
                before.mode = Mode::None;
            }
            self.write(&before, &desired)
        };
        if let Err(error) = apply() {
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

    pub(super) fn check_active(&mut self, repair: bool) -> Result<bool> {
        let lease = self.lease.as_ref().context("Missing system proxy lease")?;
        ensure!(
            !lease.guard_blocked,
            "Proxy guard paused after external changes; disable first"
        );
        let mut backup = self.load()?;
        let target = backup.desired();
        let now = self.backend.read(target.mode == Mode::Auto)?;
        if now == target {
            return Ok(false);
        }
        if now.mode != Mode::None
            && (now.mode != target.mode || !now.config.same_servers(&target.config))
        {
            self.lease
                .as_mut()
                .context("Missing system proxy lease")?
                .guard_blocked = true;
            bail!("Another system proxy is active; guard paused");
        }
        ensure!(repair, "System proxy changed; disable first");
        backup.original.merge(&backup.target, &now.config)?;
        if self
            .lease
            .as_ref()
            .is_some_and(|lease| lease.backup != backup)
        {
            self.persist(&backup)?;
        }
        if let Err(error) = self.write(&now, &target) {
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
        let _recovery_lock = if self.lease.is_none() {
            Some(ProxyLock::acquire(&self.root)?)
        } else {
            None
        };
        let backup = self.load()?;
        let now = self.backend.read(backup.target.mode() == Mode::Auto)?;
        // Once we have observed a competing proxy, even a later disabled
        // configuration can contain its dormant values. Leave them intact.
        let relinquished = self.lease.as_ref().is_some_and(|lease| lease.guard_blocked);
        let owned = !relinquished
            && (now.mode == Mode::None
                || (now.mode == backup.target.mode()
                    && now.config.same_servers(&backup.target)
                    && (self.lease.is_some()
                        || now
                            .config
                            .cleared_loopback(|addr| self.backend.unused(addr))
                            .is_ok())));
        let mut restored = backup.original.clone();
        if owned {
            restored.merge(&backup.target, &now.config)?;
            self.write(
                &now,
                &State {
                    mode: Mode::None,
                    config: restored.clone(),
                },
            )?;
        }
        // Don't let a later coincidental match restore a superseded snapshot.
        self.load()?;
        fs::remove_file(self.path())?;
        self.lease = None;
        #[cfg(unix)]
        File::open(&self.root)?.sync_all()?;
        ensure!(
            owned && restored == backup.original,
            "Preserved external system proxy changes"
        );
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

    const PLATFORMS: [Platform; 3] = [Platform::Windows, Platform::Gnome, Platform::Kde];
    const PAC: &str = "http://127.0.0.1:49001/commands/pac?token=test";

    struct Fixture {
        state: State,
        other: Config,
        calls: usize,
        writes: usize,
        fail_after_commit: usize,
        ignore_update: bool,
        competing_write: Option<State>,
        busy_port: Option<u16>,
    }

    impl Fixture {
        // As on real desktops, the mode switch is shared but each read
        // returns only one of the two independent sets of settings.
        fn view(&self, pac: bool) -> State {
            if (self.state.config.mode() == Mode::Auto) == pac {
                self.state.clone()
            } else {
                State {
                    mode: self.state.mode,
                    config: self.other.clone(),
                }
            }
        }

        fn set(&mut self, state: State) {
            self.state.mode = state.mode;
            if self.state.config.mode() == state.config.mode() {
                self.state.config = state.config;
            } else {
                self.other = state.config;
            }
        }
    }

    #[derive(Clone)]
    struct Fake(Platform, Rc<RefCell<Fixture>>);

    impl Backend for Fake {
        fn unused(&self, addr: std::net::SocketAddr) -> bool {
            self.1.borrow().busy_port != Some(addr.port())
        }
        fn platform(&self) -> Platform {
            self.0
        }
        fn read(&self, pac: bool) -> Result<State> {
            let mut fixture = self.1.borrow_mut();
            fixture.calls += 1;
            Ok(fixture.view(pac))
        }
        fn replace(&self, expected: &State, desired: &State) -> Result<()> {
            let mut fixture = self.1.borrow_mut();
            if let Some(other) = fixture.competing_write.take() {
                fixture.set(other);
            }
            ensure!(
                fixture.view(desired.config.mode() == Mode::Auto) == *expected,
                "Lost race"
            );
            if !fixture.ignore_update {
                fixture.set(desired.clone());
                fixture.writes += 1;
            }
            if fixture.fail_after_commit > 0 {
                fixture.fail_after_commit -= 1;
                bail!("Notification failed");
            }
            Ok(())
        }
    }

    fn dormant(platform: Platform, pac: bool) -> Config {
        match (pac, platform) {
            (true, _) => Config::Pac {
                url: "https://example.org/original.pac".into(),
            },
            (_, Platform::Windows) => Config::Windows {
                server: "old.example:90".into(),
                bypass: "localhost;<local>".into(),
            },
            (_, Platform::Gnome) => Config::Gnome {
                servers: [
                    ("old.example".into(), 90),
                    ("".into(), 0),
                    ("".into(), 1080),
                ],
                bypass: vec!["localhost".into()],
                same: true,
            },
            (_, Platform::Kde) => Config::Kde {
                servers: [
                    ("old.example".into(), 90),
                    ("".into(), 0),
                    ("".into(), 1080),
                ],
                bypass: vec!["localhost".into()],
                reversed: true,
            },
        }
    }

    fn fixture(platform: Platform, pac: bool) -> (tempfile::TempDir, Fake, Controller<Fake>) {
        let dir = tempfile::tempdir().unwrap();
        let fake = Fake(
            platform,
            Rc::new(RefCell::new(Fixture {
                state: State {
                    mode: Mode::None,
                    config: dormant(platform, pac),
                },
                other: dormant(platform, !pac),
                calls: 0,
                writes: 0,
                fail_after_commit: 0,
                ignore_update: false,
                competing_write: None,
                busy_port: None,
            })),
        );
        let c = Controller::new(dir.path(), fake.clone());
        (dir, fake, c)
    }

    #[test]
    fn wininet_requires_every_protocol_and_address_to_be_local() {
        for server in [
            "127.0.0.1:7897",
            "LocalHost.:7890",
            "[::1]:1080",
            "http=127.0.0.1:80; HTTPS=localhost:443; socks=[::1]:1080;",
        ] {
            assert!(windows_loopback(server, |_| true), "{server}");
        }
        for server in [
            "",
            ";;",
            "127.0.0.1",
            "127.0.0.1:0",
            "127.0.0.1:7890;corp.example:80",
            "http=127.0.0.1:7890;ftp=127.0.0.1:80",
            "http=127.0.0.1:7890;custom=localhost:80",
            "http=127.0.0.1:7890;https=192.168.1.1:8080",
            "http=user:secret@localhost:7890",
            "http=127.0.0.1:7890;socks=",
            "http=localhost:80;invalid",
            "http=localhost:80;HTTP=localhost:81",
        ] {
            assert!(!windows_loopback(server, |_| true), "{server}");
        }
    }

    #[test]
    fn live_local_proxy_is_preserved_on_enable_and_orphan_recovery() {
        for platform in PLATFORMS {
            for old_pac in [false, true] {
                let (dir, fake, mut c) = fixture(platform, old_pac);
                let old = Config::desired(platform, 7890, None, old_pac.then_some(PAC)).unwrap();
                let live = State {
                    mode: old.mode(),
                    config: old,
                };
                fake.1.borrow_mut().set(live.clone());
                fake.1.borrow_mut().busy_port = Some(if old_pac { 49001 } else { 7890 });
                for pac in [None, Some("http://127.0.0.1:39000/pac")] {
                    assert!(c.enable_with(7897, None, pac).is_err());
                    assert!(fake.read(old_pac).unwrap() == live);
                    assert_eq!(fake.1.borrow().writes, 0);
                }
                fake.1.borrow_mut().busy_port = Some(7897);
                c.enable_with(7897, None, old_pac.then_some(PAC)).unwrap();
                c.lease.take();
                let writes = fake.1.borrow().writes;
                let mut recovery = Controller::new(dir.path(), fake.clone());
                fake.1.borrow_mut().busy_port = Some(if old_pac { 49001 } else { 7897 });
                assert!(recovery.disable().is_err());
                assert_eq!(fake.1.borrow().writes, writes);
                assert!(!recovery.needs_recovery());
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn recovery_can_lock_even_while_a_fork_still_has_the_old_descriptor() {
        let (dir, fake, mut owner) = fixture(Platform::Gnome, false);
        owner.enable_with(7897, None, None).unwrap();
        let duplicate = owner.lease.as_ref().unwrap()._lock.0.try_clone().unwrap();
        let mut recovery = Controller::new(dir.path(), fake);
        assert!(recovery.disable().is_err());
        owner.lease.take();
        recovery.disable().unwrap();
        drop(duplicate);
    }

    #[test]
    fn adopts_loopback_in_either_mode_and_recovers_to_off_with_bypass_intact() {
        for platform in PLATFORMS {
            for (host, old_url) in [
                ("127.0.0.1", "http://127.0.0.1:7890/pac?token=old"),
                ("LocalHost.", "http://localhost:80/pac"),
                ("[::1]", "http://[::1]:7897/proxy.pac"),
            ] {
                for (old_pac, new_pac) in
                    [(false, false), (false, true), (true, false), (true, true)]
                {
                    let (dir, fake, mut c) = fixture(platform, new_pac);
                    let mut local = dormant(platform, old_pac);
                    let mut off = local.clone();
                    match (&mut local, &mut off) {
                        (Config::Pac { url }, Config::Pac { url: prev }) => {
                            *url = old_url.into();
                            prev.clear();
                        }
                        (Config::Windows { server, .. }, Config::Windows { server: prev, .. }) => {
                            *server =
                                format!("http={host}:7890;https=127.0.0.1:7897;socks=[::1]:1080");
                            prev.clear();
                        }
                        (Config::Gnome { servers, .. }, Config::Gnome { servers: prev, .. })
                        | (Config::Kde { servers, .. }, Config::Kde { servers: prev, .. }) => {
                            servers[0] = (host.into(), 7890);
                            servers[1] = ("::1".into(), 7897);
                            prev[0] = Default::default();
                        }
                        _ => unreachable!(),
                    }
                    fake.1.borrow_mut().set(State {
                        mode: local.mode(),
                        config: local,
                    });
                    c.enable_with(7897, None, new_pac.then_some(PAC)).unwrap();
                    assert!(!c.guard().unwrap());
                    assert!(fake.read(new_pac).unwrap() == c.load().unwrap().desired());
                    assert!(!fs::read_to_string(c.path()).unwrap().contains(old_url));
                    if old_pac == new_pac {
                        c.disable().unwrap();
                    } else {
                        assert!(fake.read(old_pac).unwrap().config == off);
                        c.lease.take();
                        let mut recovery = Controller::new(dir.path(), fake.clone());
                        recovery.disable().unwrap();
                    }
                    assert!(
                        fake.read(old_pac).unwrap()
                            == State {
                                mode: Mode::None,
                                config: off
                            }
                    );
                    assert!(fake.read(!old_pac).unwrap().config == dormant(platform, !old_pac));
                    assert!(!c.needs_recovery());
                }
            }
        }
    }

    #[test]
    fn unsafe_active_settings_are_rejected_even_when_switching_modes() {
        for platform in PLATFORMS {
            for new_pac in [false, true] {
                let (_dir, fake, mut c) = fixture(platform, new_pac);
                let mut mixed = Config::desired(platform, 7890, None, None).unwrap();
                match &mut mixed {
                    Config::Windows { server, .. } => server.push_str(";ftp=localhost:80"),
                    Config::Gnome { servers, .. } | Config::Kde { servers, .. } => {
                        servers[2] = ("proxy.corp.example".into(), 8080);
                    }
                    _ => unreachable!(),
                }
                for (mode, config) in [
                    (Mode::Manual, mixed),
                    (
                        Mode::Other,
                        Config::desired(platform, 7890, None, None).unwrap(),
                    ),
                    (Mode::Auto, dormant(platform, true)),
                    (Mode::Auto, Config::Pac { url: String::new() }),
                    (
                        Mode::Auto,
                        Config::Pac {
                            url: "http://user@localhost:80/pac".into(),
                        },
                    ),
                ] {
                    let active = State { mode, config };
                    fake.1.borrow_mut().set(active.clone());
                    assert!(c.enable_with(7897, None, new_pac.then_some(PAC)).is_err());
                    assert!(fake.read(mode == Mode::Auto).unwrap() == active);
                    assert_eq!(fake.1.borrow().writes, 0);
                    assert!(!c.path().exists());
                }
            }
        }
    }

    #[test]
    fn mode_switch_rechecks_the_active_view_before_clearing_it() {
        for platform in PLATFORMS {
            for old_pac in [false, true] {
                let (_dir, fake, mut c) = fixture(platform, !old_pac);
                let local = Config::desired(platform, 7890, None, old_pac.then_some(PAC)).unwrap();
                let other = State {
                    mode: local.mode(),
                    config: dormant(platform, old_pac),
                };
                fake.1.borrow_mut().set(State {
                    mode: local.mode(),
                    config: local,
                });
                fake.1.borrow_mut().competing_write = Some(other.clone());
                assert!(
                    c.enable_with(7897, None, (!old_pac).then_some(PAC))
                        .is_err()
                );
                assert!(fake.read(old_pac).unwrap() == other);
                assert_eq!(fake.1.borrow().writes, 0);
                assert!(!c.needs_recovery());
            }
        }
    }

    #[test]
    fn invalid_manual_bypass_stops_before_desktop_access() {
        for platform in PLATFORMS {
            let (dir, fake, mut c) = fixture(platform, false);
            let merged = format!("{},bad..host", platform.defaults());
            assert!(c.enable_with(7890, Some(&merged), None).is_err());
            assert_eq!(fake.1.borrow().calls, 0);
            assert_eq!(fake.1.borrow().writes, 0);
            assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
        }
    }

    #[test]
    fn manual_platform_mapping_and_owned_drop() {
        for platform in PLATFORMS {
            let (dir, fake, mut c) = fixture(platform, false);
            let original = fake.1.borrow().state.clone();
            assert!(!c.guard().unwrap());
            c.disable().unwrap();
            assert_eq!(fake.1.borrow().calls, 0);
            assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
            c.enable_with(7890, Some("localhost,*.test;localhost"), None)
                .unwrap();
            assert!(c.active() && !c.needs_recovery());
            assert!(fake.1.borrow().state.mode == Mode::Manual);
            match &fake.1.borrow().state.config {
                Config::Windows { server, bypass } => {
                    assert_eq!(
                        server,
                        "http=127.0.0.1:7890;https=127.0.0.1:7890;socks=127.0.0.1:7890"
                    );
                    assert_eq!(bypass, "localhost;*.test");
                }
                Config::Gnome {
                    servers,
                    bypass,
                    same: flag,
                }
                | Config::Kde {
                    servers,
                    bypass,
                    reversed: flag,
                } => {
                    assert!(
                        servers
                            .iter()
                            .all(|(host, port)| host == "127.0.0.1" && *port == 7890)
                    );
                    assert_eq!(bypass, &["localhost", "*.test"]);
                    assert!(!flag);
                }
                _ => panic!("Expected manual proxy"),
            }
            assert!(!c.guard().unwrap());
            let mut other = Controller::new(dir.path(), fake.clone());
            assert!(other.disable().is_err());
            assert!(other.enable_with(9000, None, None).is_err());
            drop(other);
            assert_eq!(fake.1.borrow().writes, 1);
            drop(c);
            assert!(fake.1.borrow().state == original);
            assert!(!dir.path().join(platform.journal()).exists());
        }
    }

    #[test]
    fn pac_guard_and_explicit_crash_recovery_preserve_latest_external_url() {
        for platform in PLATFORMS {
            let (dir, fake, mut c) = fixture(platform, true);
            c.enable_with(7890, None, Some(PAC)).unwrap();
            let target = fake.1.borrow().state.clone();
            assert!(target.mode == Mode::Auto);
            assert!(matches!(&target.config, Config::Pac { url } if url == PAC));
            let updated = State {
                mode: Mode::None,
                config: Config::Pac {
                    url: "https://changed.example/pac".into(),
                },
            };
            fake.1.borrow_mut().state = updated.clone();
            assert!(c.guard().unwrap());
            assert!(fake.1.borrow().state == target);
            c.lease.take(); // simulate OS releasing handles after process termination
            drop(c);
            let mut recovery = Controller::new(dir.path(), fake.clone());
            assert!(recovery.needs_recovery() && !recovery.active());
            assert!(!recovery.guard().unwrap());
            assert!(recovery.enable_with(7890, None, Some(PAC)).is_err());
            assert!(fake.1.borrow().state == target);
            recovery.disable().unwrap();
            assert!(fake.1.borrow().state == updated);
        }
    }

    #[test]
    fn guard_updates_only_the_changed_bypass_snapshot() {
        for platform in PLATFORMS {
            let (_dir, fake, mut c) = fixture(platform, false);
            let mut restored = fake.1.borrow().state.clone();
            c.enable_with(7890, None, None).unwrap();
            for config in [&mut restored.config, &mut fake.1.borrow_mut().state.config] {
                match config {
                    Config::Windows { bypass, .. } => *bypass = "changed.example".into(),
                    Config::Gnome { bypass, .. } | Config::Kde { bypass, .. } => {
                        *bypass = vec!["changed.example".into()]
                    }
                    _ => unreachable!(),
                }
            }
            assert!(c.guard().unwrap());
            c.disable().unwrap();
            assert!(fake.1.borrow().state == restored);
        }
    }

    #[test]
    fn active_takeover_stops_future_guard_repairs() {
        for platform in PLATFORMS {
            let (_dir, fake, mut c) = fixture(platform, false);
            c.enable_with(7890, None, None).unwrap();
            let other = Config::desired(platform, 9000, Some("different.test"), None).unwrap();
            fake.1.borrow_mut().state.config = other.clone();
            assert!(c.enable_with(7890, None, None).is_err());
            fake.1.borrow_mut().state.mode = Mode::None;
            assert!(c.guard().is_err());
            assert_eq!(fake.1.borrow().writes, 1);
            drop(c);
            assert!(fake.1.borrow().state.config == other);
        }
    }

    #[test]
    fn competing_setting_between_read_and_commit_is_never_overwritten() {
        for platform in PLATFORMS {
            let (_dir, fake, mut c) = fixture(platform, false);
            let mut other = fake.1.borrow().state.clone();
            other.mode = Mode::Manual;
            fake.1.borrow_mut().competing_write = Some(other.clone());
            assert!(c.enable_with(7890, None, None).is_err());
            assert!(!c.active() && !c.needs_recovery());
            assert!(fake.1.borrow().state == other);
            assert_eq!(fake.1.borrow().writes, 0);
            assert!(c.enable_with(7890, None, None).is_err());
            fake.1.borrow_mut().state.mode = Mode::None;
            c.enable_with(7890, None, None).unwrap();
            fake.1.borrow_mut().state = other.clone();
            assert!(c.guard().is_err());
            assert!(c.disable().is_err());
            assert!(fake.1.borrow().state == other);
        }
    }

    #[test]
    fn failed_restore_keeps_only_the_original_owner_responsible() {
        for platform in PLATFORMS {
            for pac in [false, true] {
                let (dir, fake, mut owner) = fixture(platform, pac);
                let original = fake.1.borrow().state.clone();
                owner.enable_with(7890, None, pac.then_some(PAC)).unwrap();
                assert!(owner.owns_lease());
                let ours = fake.1.borrow().state.clone();
                fake.1.borrow_mut().ignore_update = true;
                for _ in 0..2 {
                    assert!(owner.disable().is_err());
                    assert!(owner.owns_lease() && !owner.active() && owner.needs_recovery());
                    assert!(fake.1.borrow().state == ours);
                    let other = Controller::new(dir.path(), fake.clone());
                    assert!(other.needs_recovery() && !other.owns_lease());
                }
                fake.1.borrow_mut().ignore_update = false;
                owner.disable().unwrap();
                assert!(!owner.owns_lease() && !owner.needs_recovery());
                assert!(fake.1.borrow().state == original);
            }
        }
    }

    #[test]
    fn verifies_writes_and_keeps_recovery_until_notifications_succeed() {
        for platform in PLATFORMS {
            let (_dir, fake, mut c) = fixture(platform, false);
            let original = fake.1.borrow().state.clone();
            fake.1.borrow_mut().ignore_update = true;
            assert!(c.enable_with(7890, None, None).is_err());
            assert!(!c.active() && !c.needs_recovery());
            fake.1.borrow_mut().ignore_update = false;
            fake.1.borrow_mut().fail_after_commit = 2;
            assert!(c.enable_with(7890, None, None).is_err());
            assert!(c.needs_recovery());
            assert!(fake.1.borrow().state == original);
            c.disable().unwrap();
            assert!(!c.needs_recovery());
        }
    }

    #[test]
    fn refuses_invalid_input_and_corrupted_journals_before_any_read() {
        for platform in PLATFORMS {
            let (_dir, fake, mut c) = fixture(platform, false);
            assert!(c.enable_with(0, None, None).is_err());
            assert!(c.enable_with(7890, Some("x\0y"), None).is_err());
            assert!(
                c.enable_with(7890, None, Some("http://127.0.0.1:123@host/pac"))
                    .is_err()
            );
            fs::write(c.path(), b"invalid").unwrap();
            assert!(c.disable().is_err());
            assert!(c.enable_with(7890, None, None).is_err());
            assert!(c.needs_recovery());
            assert_eq!(fake.1.borrow().calls, 0);
        }
    }
}
