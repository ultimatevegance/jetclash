//! Use the desktop's command/event protocol, ordinary supervisor and real
//! service client. Only the manually selected VM test may ask for a lease.
#![cfg(any(target_os = "macos", windows))]

#[path = "../crates/tun/src/runner/fixture.rs"]
mod fixture;
#[path = "tun_desktop/recovery.rs"]
mod recovery;

use anyhow::{Context, Result, bail, ensure};
use jetclash::{
    controller::{Controller, RuleTable},
    data::{Profile, State, Store},
    runtime::CoreStatus,
    worker::{Client, Command, Event, Shutdown, Watch, Worker},
};
use jetclash_tun::{
    Action, Status,
    hosted::{
        Adapter, interrupted,
        wire::{self, Channel, Interrupted},
    },
};
use serde_json::json;
use std::{
    fs,
    io::{ErrorKind, Read, Write},
    net::{Ipv4Addr, TcpListener, TcpStream, UdpSocket},
    path::{Path, PathBuf},
    sync::Arc,
    thread,
    time::{Duration, Instant},
};
use uuid::Uuid;

const HOST: Ipv4Addr = Ipv4Addr::LOCALHOST;
const WAIT: Duration = Duration::from_secs(5);
const COMMAND: Duration = Duration::from_secs(45);
const BEFORE: &str = "before.jetclash.test";
const AFTER: &str = "after.jetclash.test";
const UNCONFIRMED: &str = "Could not confirm TUN cleanup";

#[test]
fn jetclash_core_supervisor() -> Result<()> {
    jetclash::watchdog::libtest_entry()
}

fn settings() -> Result<String> {
    let cuts = fixture::exclusions("198.18.0.0/16".parse()?)?;
    let section = json!({
        "auto-route":true, "strict-route":false, "auto-detect-interface":true,
        "dns-mode":"disabled", "dns-hijack":["any:53"], "route-exclude-address":cuts,
    });
    let adapter = Adapter::settings(section.clone(), "mixed")?;
    ensure!(!adapter.registers_dns() && adapter.route_exclude_address.len() == 16);
    Ok(serde_json::to_string(&section)?)
}

fn profile(port: u16, domain: &str) -> String {
    json!({
        "dns":{"enable":true, "ipv6":false, "enhanced-mode":"fake-ip",
               "use-system-hosts":false, "fake-ip-filter-mode":"whitelist",
               "fake-ip-filter":["+.jetclash.test"], "nameserver":["127.0.0.1:1"],
               "default-nameserver":["127.0.0.1:1"]},
        "proxies":[{"name":"Echo","type":"socks5","server":"127.0.0.1","port":port}],
        "proxy-groups":[{"name":"Local","type":"select","proxies":["REJECT","Echo"]}],
        "rules":[format!("DOMAIN,{domain},REJECT"),"IP-CIDR,127.0.0.1/32,Local,no-resolve","MATCH,REJECT"]
    }).to_string()
}

// Check the same mixed listener through a non-default, explicitly selected
// proxy. The destination stays bound but must never be dialed directly.
fn exchange(mixed: u16, proxy: &TcpListener) -> Result<()> {
    let target = TcpListener::bind((HOST, 0))?;
    let port = target.local_addr()?.port();
    let mut stream = TcpStream::connect_timeout(&(HOST, mixed).into(), WAIT)?;
    stream.set_read_timeout(Some(WAIT))?;
    stream.set_write_timeout(Some(WAIT))?;
    stream.write_all(&[5, 1, 0])?;
    let mut greeting = [0; 2];
    stream.read_exact(&mut greeting)?;
    ensure!(greeting == [5, 0]);
    let mut nonce = *Uuid::new_v4().as_bytes();
    stream.write_all(&fixture::address([5, 1, 0], port))?;
    stream.write_all(&nonce)?;
    let _upstream = fixture::respond(proxy, None, port, nonce)?;
    let mut reply = [0; 10];
    stream.read_exact(&mut reply)?;
    ensure!(reply[..4] == [5, 0, 0, 1]);
    let mut data = [0; 16];
    stream.read_exact(&mut data)?;
    nonce.reverse();
    ensure!(data == nonce);
    drop(stream);
    target.set_nonblocking(true)?;
    ensure!(matches!(target.accept(), Err(e) if e.kind() == ErrorKind::WouldBlock));
    Ok(())
}

struct Desktop {
    shutdown: Shutdown,
    root: PathBuf,
    state: Arc<State>,
    client: Client,
    events: async_channel::Receiver<Event>,
    core: CoreStatus,
    service: Option<Status>,
    selected: Option<String>,
    rules: Arc<RuleTable>,
    done: Option<(u64, Result<(), String>)>,
    recovering: bool,
    expect_cleanup_warning: bool,
}

impl Desktop {
    fn open(store: Store, state: State) -> Result<Self> {
        let mut desktop = Self::spawn(store, state, false)?;
        desktop.until("ordinary startup", |d| d.core.running)?;
        ensure!(!desktop.core.tun && desktop.core.controller != 0);
        Ok(desktop)
    }

    fn spawn(store: Store, state: State, interrupted_launch: bool) -> Result<Self> {
        jetclash::watchdog::libtest_entry()?;
        let root = store.root.clone();
        let state = Arc::new(state);
        ensure!(
            !state.network.tun
                && state.preferences.start_core
                && state.preferences.auto_restart
                && interrupted(&root) == interrupted_launch
        );
        let (client, events, shutdown) = Worker::spawn(store, state.clone())?;
        client.send(Command::Watch(Watch::Rules, true))?;
        Ok(Self {
            shutdown,
            root,
            state,
            client,
            events,
            core: CoreStatus::default(),
            service: None,
            selected: None,
            rules: Arc::default(),
            done: None,
            recovering: interrupted_launch,
            expect_cleanup_warning: interrupted_launch,
        })
    }

    fn seed(root: &Path, port: u16) -> Result<(Store, State)> {
        let (store, mut state) = Store::open(root.to_owned())?;
        let local = Profile::local("Offline", profile(port, BEFORE));
        state.active = local.id;
        state.profiles = vec![local];
        state.preferences.auto_check_update = false;
        state.preferences.test_sites.clear();
        state.preferences.auto_delay_minutes = 0;
        state.preferences.start_core = true;
        state.preferences.auto_restart = true;
        state.network.ipv6 = false;
        state.network.tun_stack = "mixed".into();
        state.network.tun_yaml = settings()?;
        state.network.mixed_port = fixture::port_pair()?.0.local_addr()?.port();
        state.network.controller_secret = Uuid::new_v4().simple().to_string();
        store.save(&state)?;
        Ok((store, state))
    }

    fn selected(root: &Path, port: u16) -> Result<Self> {
        let (store, state) = Self::seed(root, port)?;
        let mut desktop = Self::open(store, state)?;
        desktop.until("initial selection", |d| {
            d.selected.as_deref() == Some("REJECT")
        })?;
        desktop.select("Echo")?;
        Ok(desktop)
    }

    fn create(root: &Path, proxy: &TcpListener) -> Result<Self> {
        let mut desktop = Self::selected(root, proxy.local_addr()?.port())?;
        desktop.verify(false, BEFORE, proxy)?;
        Ok(desktop)
    }

    fn until(&mut self, step: &str, ready: impl Fn(&Self) -> bool) -> Result<()> {
        let end = Instant::now() + COMMAND;
        while !ready(self) {
            ensure!(Instant::now() < end, "Worker timeout: {step}");
            match self.events.try_recv() {
                Ok(Event::State(state)) => {
                    ensure!(!state.network.tun);
                    self.state = state;
                }
                Ok(Event::Core(core)) => {
                    if self.recovering {
                        ensure!(core == recovery::blocked_status() && interrupted(&self.root));
                    } else {
                        ensure!(!core.tun_unknown && !core.control_unavailable);
                    }
                    ensure!(!core.system && !core.recovery);
                    ensure!(
                        core.running == core.instance.is_some()
                            && core.running == core.pid.is_some()
                    );
                    self.core = core;
                }
                Ok(Event::TunService(None, status)) => {
                    ensure!(self.service.replace(status).is_none())
                }
                Ok(Event::Groups(groups)) => {
                    self.selected = groups
                        .iter()
                        .find(|g| g.name == "Local")
                        .map(|g| g.now.clone());
                }
                Ok(Event::Rules(rules)) => self.rules = rules,
                Ok(Event::Done(id, result)) => ensure!(self.done.replace((id, result)).is_none()),
                Ok(Event::Error(error))
                    if self.expect_cleanup_warning && error.contains(UNCONFIRMED) =>
                {
                    self.expect_cleanup_warning = false;
                }
                Ok(Event::Error(error)) => bail!("Worker: {error}"),
                Ok(
                    Event::TunService(Some(_), _)
                    | Event::Updating(..)
                    | Event::Ip(_)
                    | Event::Sites(_),
                ) => {
                    bail!("Unexpected maintenance, subscription or diagnostic activity")
                }
                Ok(_) => (),
                Err(async_channel::TryRecvError::Closed) => bail!("Worker stopped during {step}"),
                Err(async_channel::TryRecvError::Empty) => thread::sleep(Duration::from_millis(5)),
            }
        }
        Ok(())
    }

    fn finish(&mut self, command: Command) -> Result<Result<(), String>> {
        let ticket = self.client.send(command)?;
        self.until("command", |d| d.done.is_some())?;
        let (id, result) = self.done.take().context("Missing command receipt")?;
        ensure!(id == ticket);
        Ok(result)
    }

    fn run(&mut self, command: Command) -> Result<()> {
        self.finish(command)?.map_err(anyhow::Error::msg)
    }

    fn refused(&mut self, command: Command) -> Result<String> {
        let core = self.core.clone();
        let state = self.state.clone();
        let reason = self
            .finish(command)?
            .err()
            .context("Unexpected command success")?;
        ensure!(self.core == core && Arc::ptr_eq(&self.state, &state));
        Ok(reason)
    }

    fn inspect(&mut self, expected: Status) -> Result<()> {
        self.run(Command::TunService(None))?;
        let status = self.service.take().context("Missing inspection result")?;
        ensure!(
            status == expected,
            "Service: {status:?}, expected {expected:?}"
        );
        Ok(())
    }

    fn request(&self, enabled: bool) -> Command {
        Command::Tun {
            enabled,
            snapshot: self.state.clone(),
            expected: Box::new(self.core.clone()),
        }
    }

    fn select(&mut self, name: &str) -> Result<()> {
        self.run(Command::Select {
            group: "Local".into(),
            node: Some(name.into()),
        })?;
        ensure!(self.state.active().selected["Local"] == name);
        Ok(())
    }

    fn verify(&mut self, active: bool, domain: &str, proxy: &TcpListener) -> Result<()> {
        self.selected = None;
        self.rules = Arc::default();
        self.run(Command::Refresh)?;
        self.until("group and rule readback", |d| {
            d.selected.is_some() && !d.rules.is_empty()
        })?;
        ensure!(self.selected.as_deref() == Some("Echo"));
        ensure!(self.rules.len() == 3 && self.core.rule_count == 3);
        ensure!(
            self.rules
                .get(0)
                .is_some_and(|r| r.kind == "Domain" && r.payload == domain && r.target == "REJECT")
        );
        ensure!(self.rules.get(1).is_some_and(|r| r.target == "Local"));
        ensure!(
            self.rules
                .get(2)
                .is_some_and(|r| r.kind == "Match" && r.target == "REJECT")
        );
        let core = &self.core;
        ensure!(core.usable_port() == Some(self.state.network.mixed_port));
        ensure!(
            core.tun == active
                && (core.controller == 0) == active
                && interrupted(&self.root) == active
        );
        ensure!(self.state.active().selected["Local"] == "Echo");
        let saved: serde_json::Value =
            serde_json::from_slice(&fs::read(self.root.join("state.json"))?)?;
        ensure!(saved["network"]["tun"] == false);
        if active {
            ensure!(!self.root.join("runtime/config.yaml").try_exists()?);
        } else {
            let api = Controller::new(core.controller, &self.state.network.controller_secret);
            let config = api.config()?;
            ensure!(api.version()? == core.version && config.tun_enabled() == Some(false));
            ensure!(config.mixed_port == core.mixed && !config.allow_lan);
            ensure!(config.log_level == self.state.network.log_level);
        }
        exchange(core.mixed, proxy).context("Mixed proxy exchange")
    }

    fn switch(&mut self, on: bool, domain: &str, proxy: &TcpListener) -> Result<()> {
        fixture::desktop_only()?;
        let previous = self.core.clone();
        self.run(self.request(on))?;
        ensure!(self.core.instance != previous.instance && self.core.mixed == previous.mixed);
        ensure!(self.core.version == previous.version);
        self.inspect(if on { Status::Busy } else { Status::Ready })?;
        if on {
            ensure!(
                matches!(TcpStream::connect_timeout(&(HOST, previous.controller).into(), WAIT),
                Err(e) if e.kind() == ErrorKind::ConnectionRefused)
            );
        }
        self.verify(on, domain, proxy)
    }

    fn marker(&self) -> Result<Interrupted> {
        let bytes = fs::read(self.root.join("tun-recovery.json"))?;
        let marker: Interrupted = serde_json::from_slice(&bytes)?;
        ensure!(serde_json::to_vec(&marker)? == bytes && !marker.ipv6 && !marker.dns);
        marker.policy()?;
        Ok(marker)
    }

    fn reload(&mut self, proxy: &TcpListener) -> Result<()> {
        let instance = self.core.instance;
        let pid = self.core.pid;
        self.run(Command::LogLevel("error".into()))?;
        let mut next = self.state.active().clone();
        next.yaml = profile(proxy.local_addr()?.port(), AFTER).into();
        self.run(Command::Edit {
            previous: Box::new(self.state.active().clone()),
            profile: Box::new(next),
        })?;
        self.verify(self.core.tun, AFTER, proxy)?;
        ensure!(self.core.instance == instance && self.core.pid == pid);
        Ok(())
    }

    fn close(mut self) -> Result<(Store, State)> {
        let port = self.core.mixed;
        self.shutdown.stop();
        ensure!(self.client.send(Command::Refresh).is_err());
        let (store, state) = Store::open(self.root.clone())?;
        ensure!(state.encode()? == self.state.encode()? && !state.network.tun);
        ensure!(!interrupted(&self.root) && !self.root.join("runtime/config.yaml").try_exists()?);
        drop((
            TcpListener::bind((HOST, port))?,
            UdpSocket::bind((HOST, port))?,
        ));
        Ok((store, state))
    }
}

#[test]
#[ignore = "requires bundled stable Mihomo; loopback only, no service or TUN"]
fn ordinary_worker_fixture() -> Result<()> {
    let root = tempfile::tempdir()?;
    let proxy = TcpListener::bind((HOST, 0))?;
    let mut desktop = Desktop::create(root.path(), &proxy)?;
    desktop.reload(&proxy)?;
    let (store, state) = desktop.close()?;
    let mut reopened = Desktop::open(store, state)?;
    reopened.verify(false, AFTER, &proxy)?;
    reopened.close()?;
    Ok(())
}

fn step(ch: &mut Channel, name: &str, expected: &str) -> Result<()> {
    ch.reset(Duration::from_secs(80));
    wire::write(ch, &name, 2048)?;
    let response: String = wire::read(ch, 2048)?;
    ensure!(response == expected);
    Ok(())
}

fn lifecycle(ch: &mut Channel) -> Result<()> {
    fixture::desktop_only()?;
    let root = tempfile::tempdir()?;
    let proxy = TcpListener::bind((HOST, 0))?;
    let mut desktop = Desktop::create(root.path(), &proxy).context("Ordinary startup")?;
    desktop.inspect(Status::NotInstalled)?;
    let original = desktop.core.clone();
    desktop
        .refused(desktop.request(true))
        .context("Unapproved activation")?;
    desktop.verify(false, BEFORE, &proxy)?;
    step(ch, "ordinary", "registered")?;
    desktop.inspect(Status::Ready)?;
    ensure!(desktop.core == original);
    let stale = desktop.request(true);
    desktop.select("REJECT")?;
    desktop.select("Echo")?;
    let changed = "State changed; confirm again";
    ensure!(desktop.core == original && desktop.refused(stale)?.contains(changed));
    desktop.verify(false, BEFORE, &proxy)?;
    step(ch, "checked", "enable")?;
    desktop.switch(true, BEFORE, &proxy).context("Enter TUN")?;
    let stale_core = Command::Tun {
        enabled: true,
        snapshot: desktop.state.clone(),
        expected: Box::new(original.clone()),
    };
    ensure!(desktop.refused(stale_core)?.contains(changed));
    let first = desktop.marker()?;
    step(ch, "active", "observed")?;
    for action in [Action::Repair, Action::Uninstall] {
        let reason = desktop.refused(Command::TunService(Some(action)))?;
        ensure!(reason.contains("Turn off TUN before managing the service"));
    }
    desktop.refused(Command::Restart)?;
    let mut settings = desktop.state.network.clone();
    settings.tun_stack = "system".into();
    desktop.refused(Command::Network(Box::new(settings)))?;
    desktop.verify(true, BEFORE, &proxy)?;
    desktop.select("REJECT")?;
    desktop.select("Echo")?;
    desktop.reload(&proxy).context("Active reload")?;
    ensure!(desktop.marker()? == first);
    step(ch, "reloaded", "observed")?;
    desktop.switch(false, AFTER, &proxy).context("Leave TUN")?;
    ensure!(desktop.core.instance != original.instance && desktop.core.mixed == original.mixed);
    step(ch, "restored", "again")?;
    desktop.switch(true, AFTER, &proxy).context("New lease")?;
    ensure!(desktop.marker()?.id != first.id);
    step(ch, "active", "quit")?;
    let (store, state) = desktop.close().context("Quit with active TUN")?;
    let mut reopened = Desktop::open(store, state)?;
    reopened.inspect(Status::Ready)?;
    reopened.verify(false, AFTER, &proxy)?;
    drop(reopened.close()?);
    step(ch, "reopened", "interrupt")?;
    let crash_root = tempfile::Builder::new()
        .prefix(recovery::PREFIX)
        .tempdir()?;
    let mut reopened = recovery::lost_worker(crash_root.path(), ch, &proxy)
        .context("Interrupted Worker recovery")?;
    step(ch, "recovered", "removed")?;
    reopened.inspect(Status::NotInstalled)?;
    reopened.verify(false, BEFORE, &proxy)?;
    reopened.close()?;
    ch.reset(WAIT);
    wire::write(ch, &"done", 2048)
}

#[test]
#[ignore = "installed desktop only; requires a manually selected disposable hosted VM"]
fn installed_desktop() -> Result<()> {
    fixture::desktop_only()?;
    let parent: u32 = std::env::var("JETCLASH_TEST_PARENT")?.parse()?;
    #[cfg(target_os = "macos")]
    let channel = {
        use std::os::fd::AsFd;
        // SAFETY: read-only identity query for this test process.
        ensure!(parent > 1 && unsafe { libc::getppid() } == i32::try_from(parent)?);
        ensure!(
            std::env::current_exe()?
                == Path::new(jetclash_tun::mac_install::APP).join("Contents/MacOS/jetclash")
        );
        std::os::unix::net::UnixStream::from(std::io::stdin().as_fd().try_clone_to_owned()?)
    };
    #[cfg(windows)]
    let channel = {
        use jetclash_tun::windows::{Pipe, identity};
        identity::Desktop::open(std::process::id())?;
        let pipe = std::env::var("JETCLASH_TEST_PIPE")?;
        ensure!(
            pipe.strip_prefix(r"\\.\pipe\JetClash-test-")
                .is_some_and(|s| s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        );
        Pipe::connect(Path::new(&pipe), parent, WAIT)?
    };
    let mut ch = Channel::new(channel, WAIT);
    lifecycle(&mut ch).inspect_err(|error| {
        ch.reset(WAIT);
        let _ = wire::write(&mut ch, &format!("Worker: {error:#}"), 2048);
    })
}
