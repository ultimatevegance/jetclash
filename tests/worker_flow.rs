//! Run with `cargo test --test worker_flow -- --ignored --nocapture`.
//! Each worker owns its own temporary store and stable Mihomo child. The test
//! drives only the public command/event protocol and loopback endpoints.
use anyhow::{Context, Result, bail, ensure};
use jetclash::{
    controller::Controller,
    data::{Mode, Profile, Source, State, Store, now},
    runtime::{
        CoreStatus,
        import::{Import, Input},
        vault::{self, Backup},
    },
    worker::{Client, Command, Event, Shutdown, Watch, Worker},
};
use jetclash_backup::Backups;
use std::{
    collections::HashMap,
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{Ipv4Addr, TcpListener, TcpStream},
    sync::Arc,
    thread,
    time::{Duration, Instant},
};
use tempfile::TempDir;
use uuid::Uuid;

#[path = "worker_flow/dns.rs"]
mod dns;
#[path = "worker_flow/global.rs"]
mod global;
#[path = "worker_flow/impact.rs"]
mod impact;
#[path = "worker_flow/impact_variants.rs"]
mod impact_variants;
#[path = "worker_flow/rapid.rs"]
mod rapid;

const HOST: Ipv4Addr = Ipv4Addr::LOCALHOST;
const LIMIT: Duration = Duration::from_secs(20);
const TOKEN: &str = "synthetic-private-query";
const INVALID: &str = "proxies: []\nrules: ['MATCH,MissingGroup']\n";

fn reopened_state(root: &TempDir) -> Result<State> {
    // Parallel tests spawn supervisors and validators. A concurrent fork can
    // briefly retain a copy of a closed lock fd until exec. Bound this grace
    // period tightly and never retry a decode error or other I/O failure.
    let deadline = Instant::now() + Duration::from_millis(250);
    loop {
        match Store::open(root.path().into()) {
            Ok((_store, state)) => return Ok(state),
            Err(err)
                if matches!(
                    err.downcast_ref::<fs::TryLockError>(),
                    Some(fs::TryLockError::WouldBlock)
                ) && Instant::now() < deadline =>
            {
                thread::sleep(Duration::from_millis(5))
            }
            Err(err) => return Err(err),
        }
    }
}

#[test]
fn jetclash_core_supervisor() -> Result<()> {
    jetclash::watchdog::libtest_entry()
}

fn yaml(group: &str) -> String {
    format!(
        "proxies: []\nproxy-groups:\n  - name: {group}\n    type: select\n    proxies: [DIRECT, REJECT]\nrules: ['MATCH,{group}']\n"
    )
}

// Accept the actual request before making a concurrent change. Holding the
// response here gives deterministic ordering without relying on network speed.
struct Feed(TcpListener);
impl Feed {
    fn bind() -> Result<Self> {
        let listener = TcpListener::bind((HOST, 0))?;
        listener.set_nonblocking(true)?;
        Ok(Self(listener))
    }
    fn url(&self) -> Result<String> {
        Ok(format!(
            "http://{}/feed?token={TOKEN}",
            self.0.local_addr()?
        ))
    }
    fn request(&self) -> Result<TcpStream> {
        let deadline = Instant::now() + LIMIT;
        let mut stream = loop {
            match self.0.accept() {
                Ok((stream, peer)) => {
                    ensure!(peer.ip().is_loopback());
                    break stream;
                }
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < deadline =>
                {
                    thread::sleep(Duration::from_millis(5))
                }
                Err(e) => return Err(e).context("worker did not request loopback subscription"),
            }
        };
        stream.set_nonblocking(false)?;
        stream.set_read_timeout(Some(Duration::from_secs(3)))?;
        stream.set_write_timeout(Some(Duration::from_secs(3)))?;
        let mut headers = BufReader::new((&mut stream).take(16384)).lines();
        let first = headers.next().context("empty HTTP request")??;
        ensure!(first.starts_with(&format!("GET /feed?token={TOKEN} HTTP/")));
        loop {
            if headers.next().context("truncated request")??.is_empty() {
                break;
            }
        }
        Ok(stream)
    }
    fn remote(&self, name: &str) -> Result<Profile> {
        let mut p = Profile::local(name, yaml(name));
        p.updated = now().saturating_sub(120);
        p.source = Some(Source {
            url: self.url()?,
            timeout_secs: 15,
            ..Default::default()
        });
        Ok(p)
    }
}

fn respond(mut stream: TcpStream, status: u16, body: &str, download: u64) -> Result<()> {
    write!(
        stream,
        "HTTP/1.1 {status} Fixture\r\nConnection: close\r\nContent-Type: text/yaml\r\nContent-Length: {}\r\nSubscription-Userinfo: upload=1; download={download}; total=100000\r\nProfile-Update-Interval: 2\r\n\r\n{body}",
        body.len()
    )?;
    Ok(())
}

struct Session {
    // Shut down the control thread before TempDir cleanup, including on panic.
    shutdown: Shutdown,
    root: TempDir,
    client: Client,
    events: async_channel::Receiver<Event>,
    state: Arc<State>,
    core: CoreStatus,
    groups: HashMap<String, String>,
    samples: Vec<u64>,
    memory: Option<u64>,
    group_reads: usize,
    rules: Vec<usize>,
    impacts: HashMap<u64, Arc<jetclash::worker::RuleImpact>>,
    providers: usize,
    progress: Vec<(bool, usize, usize, Vec<String>)>,
    updates: Vec<(Uuid, bool)>,
    refresh_failures: Vec<Uuid>,
    import_retries: Vec<u64>,
    failures: Vec<String>,
    selections: Vec<(String, Option<String>)>,
    published: usize,
    preview: Option<(String, String)>,
    restored: Option<Box<State>>,
    backups: Vec<String>,
    done: HashMap<u64, Result<(), String>>,
}

impl Session {
    fn start(profiles: Vec<Profile>) -> Result<Self> {
        jetclash::watchdog::libtest_entry()?;
        let root = tempfile::tempdir()?;
        let (store, mut s) = Store::open(root.path().into())?;
        s.preferences.start_core = false;
        s.preferences.auto_restart = false;
        s.preferences.auto_check_update = false;
        s.preferences.test_sites.clear();
        s.network.mixed_port = TcpListener::bind((HOST, 0))?.local_addr()?.port();
        s.network.controller_secret = Uuid::new_v4().simple().to_string();
        if !profiles.is_empty() {
            s.active = profiles[0].id;
            s.profiles = profiles;
        }
        store.save(&s)?;
        let state = Arc::new(s);
        let (client, events, shutdown) = Worker::spawn(store, state.clone())?;
        let mut this = Self {
            shutdown,
            root,
            client,
            events,
            state,
            core: CoreStatus::default(),
            groups: HashMap::new(),
            samples: vec![],
            memory: None,
            group_reads: 0,
            rules: vec![],
            impacts: HashMap::new(),
            providers: 0,
            progress: vec![],
            updates: vec![],
            refresh_failures: vec![],
            import_retries: vec![],
            failures: vec![],
            selections: vec![],
            published: 0,
            preview: None,
            restored: None,
            backups: vec![],
            done: HashMap::new(),
        };
        this.run(Command::Start)?;
        ensure!(this.core.running && this.core.controller != 0 && this.core.mixed != 0);
        ensure!(this.core.controller != this.core.mixed);
        let api = this.api();
        assert_eq!(api.version()?, this.core.version);
        assert_eq!(api.config()?.mixed_port, this.core.mixed);
        assert!(!api.config()?.allow_lan);
        eprintln!(
            "Mihomo {} on loopback: mixed {}, controller {}",
            this.core.version, this.core.mixed, this.core.controller
        );
        Ok(this)
    }
    fn api(&self) -> Controller {
        Controller::new(self.core.controller, &self.state.network.controller_secret)
    }
    fn live(&self, group: &str) -> Result<String> {
        self.api()
            .proxies()?
            .into_iter()
            .find(|g| g.name == group)
            .map(|g| g.now)
            .context("missing live group")
    }
    fn until(&mut self, what: &str, ready: impl Fn(&Self) -> bool) -> Result<()> {
        let deadline = Instant::now() + LIMIT;
        while !ready(self) {
            ensure!(
                Instant::now() < deadline,
                "timeout: {what}, {} background errors",
                self.failures.len()
            );
            match self.events.try_recv() {
                Ok(Event::State(state)) => {
                    state.validate()?;
                    self.state = state;
                    self.published += 1;
                }
                Ok(Event::Core(core)) => {
                    assert!(!core.system && !core.tun);
                    assert_eq!(core.running, core.pid.is_some());
                    self.core = core;
                }
                Ok(Event::Groups(groups)) => {
                    if !groups.is_empty() {
                        self.group_reads += 1;
                    }
                    self.groups = groups
                        .iter()
                        .map(|g| (g.name.clone(), g.now.clone()))
                        .collect()
                }
                Ok(Event::Traffic(time, live)) => {
                    self.samples.push(time);
                    self.memory = live.memory;
                }
                Ok(Event::Rules(rows)) => self.rules.push(rows.len()),
                Ok(Event::RuleImpact(ticket, impact)) => {
                    assert!(self.impacts.insert(ticket, impact).is_none());
                }
                Ok(Event::Providers(_)) => self.providers += 1,
                Ok(Event::ProviderProgress {
                    ticket,
                    rules,
                    done,
                    total,
                    failed,
                }) => {
                    assert_ne!(ticket, 0);
                    self.progress.push((rules, done, total, failed));
                }
                Ok(
                    Event::Ip(_)
                    | Event::Sites(_)
                    | Event::Media(_)
                    | Event::Interfaces(_)
                    | Event::Detail(..),
                ) => bail!("unexpected diagnostic result"),
                Ok(Event::Updating(id, active)) => self.updates.push((id, active)),
                Ok(Event::RefreshFailed(id, _)) => self.refresh_failures.push(id),
                Ok(Event::RetryImport(ticket)) => self.import_retries.push(ticket),
                Ok(Event::Selection(group, node)) => self.selections.push((group, node)),
                Ok(Event::Yaml(name, body)) => self.preview = Some((name, body)),
                Ok(Event::Restore(next, _)) => self.restored = Some(next),
                Ok(Event::Backups { cloud, entries }) => {
                    assert!(!cloud);
                    self.backups = entries.into_iter().map(|e| e.name).collect();
                }
                Ok(Event::WebDav {
                    connected,
                    remembered,
                }) => assert!(!connected && !remembered),
                Ok(Event::Error(e)) => {
                    assert!(!e.contains(TOKEN));
                    self.failures.push(e);
                }
                Ok(Event::Logs(logs)) => assert!(logs.iter().all(|r| !r.message.contains(TOKEN))),
                Ok(Event::Done(ticket, result)) => {
                    assert!(result.as_ref().err().is_none_or(|e| !e.contains(TOKEN)));
                    assert!(self.done.insert(ticket, result).is_none());
                }
                Ok(_) => (),
                Err(async_channel::TryRecvError::Closed) => {
                    bail!("worker stopped while waiting for {what}")
                }
                Err(async_channel::TryRecvError::Empty) => thread::sleep(Duration::from_millis(5)),
            }
        }
        Ok(())
    }
    fn finish(&mut self, ticket: u64) -> Result<Result<(), String>> {
        self.until(&format!("ticket {ticket}"), |s| {
            s.done.contains_key(&ticket)
        })?;
        self.done.remove(&ticket).context("missing completion")
    }
    fn run(&mut self, cmd: Command) -> Result<()> {
        let id = self.client.send(cmd)?;
        self.finish(id)?.map_err(anyhow::Error::msg)
    }
    fn rejected(&mut self, cmd: Command) -> Result<()> {
        let before = self.published;
        let id = self.client.send(cmd)?;
        ensure!(
            self.finish(id)?.is_err(),
            "unexpected success on ticket {id}"
        );
        assert_eq!(self.published, before, "rejected command published state");
        Ok(())
    }
    fn backup(&mut self, action: Backup) -> Result<()> {
        self.run(Command::Backup {
            cloud: false,
            action,
        })
    }
    fn reopen(mut self) -> Result<State> {
        let api = self.api();
        self.run(Command::Stop)?;
        ensure!(!self.core.running && api.version().is_err());
        self.shutdown.stop();
        assert!(self.client.send(Command::Refresh).is_err());
        ensure!(!self.root.path().join("runtime/config.yaml").exists());
        let s = reopened_state(&self.root)?;
        ensure!(
            s.encode()? == self.state.encode()?,
            "disk and last published state diverged"
        );
        Ok(s)
    }
}

fn edit(original: &Profile, group: &str) -> Command {
    let mut next = original.clone();
    next.yaml = yaml(group).into();
    Command::Edit {
        previous: Box::new(original.clone()),
        profile: Box::new(next),
    }
}
fn select(group: &str, node: &str) -> Command {
    Command::Select {
        group: group.into(),
        node: Some(node.into()),
    }
}

#[test]
#[ignore = "requires bundled stable Mihomo"]
fn update_and_abort_restore_the_live_core_routing_and_stopped_override() -> Result<()> {
    use jetclash::worker::UpdateLease;

    let mut w = Session::start(vec![Profile::local("Update", yaml("Group"))])?;
    w.until("initial choices", |w| w.groups.contains_key("Group"))?;
    w.run(select("Group", "REJECT"))?;
    w.run(Command::Mode(Mode::Direct))?;
    let active = w.state.active;
    let instance = w.core.instance;
    assert!(!w.state.preferences.start_core);
    let lease = Arc::new(UpdateLease::new());
    w.run(Command::StopForUpdate(Arc::downgrade(&lease)))?;
    assert!(!w.core.running && !w.root.path().join("runtime/config.yaml").exists());
    w.rejected(Command::Start)?;
    w.run(Command::ResumeAfterUpdate(lease))?;
    assert!(w.core.running && w.core.instance != instance);
    assert_eq!(w.live("Group")?, "REJECT");
    assert_eq!(w.api().config()?.mode.to_ascii_lowercase(), "direct");

    for running in [true, false] {
        if !running {
            let mut prefs = w.state.preferences.clone();
            prefs.start_core = true;
            w.run(Command::Preferences(Box::new(prefs)))?;
            w.run(Command::Stop)?;
        }
        let lease = Arc::new(UpdateLease::new());
        w.run(Command::StopForUpdate(Arc::downgrade(&lease)))?;
        let resume = *lease.get().context("No session handed off")?;
        assert!(!resume.tun());
        w.shutdown.stop();
        let (store, state) = Store::open(w.root.path().into())?;
        w.state = Arc::new(state);
        assert_eq!(w.state.active, active);
        assert_eq!(w.state.preferences.start_core, !running);
        (w.client, w.events, w.shutdown) =
            Worker::spawn_with_update(store, w.state.clone(), Some(resume))?;
        // A command submitted at once must run after recovery.
        w.run(Command::Refresh)?;
        assert_eq!(w.core.running, running);
        assert_eq!(w.root.path().join("runtime/config.yaml").exists(), running);
        if running {
            assert_eq!(w.live("Group")?, "REJECT");
            assert_eq!(w.api().config()?.mode.to_ascii_lowercase(), "direct");
        }
        assert!(w.failures.is_empty());
    }
    Ok(())
}

fn accept_proxy(proxy: &TcpListener) -> Result<TcpStream> {
    proxy.set_nonblocking(true)?;
    let deadline = Instant::now() + Duration::from_secs(4);
    let handshake = loop {
        match proxy.accept() {
            Ok((client, _)) => break client,
            Err(err)
                if err.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < deadline =>
            {
                thread::sleep(Duration::from_millis(5));
            }
            Err(err) => return Err(err.into()),
        }
    };
    handshake.set_nonblocking(false)?;
    handshake.set_read_timeout(Some(Duration::from_secs(4)))?;
    handshake.set_write_timeout(Some(Duration::from_secs(4)))?;
    Ok(handshake)
}

fn pending_socks(proxy: &TcpListener, command: u8) -> Result<TcpStream> {
    let mut handshake = accept_proxy(proxy)?;
    let mut greeting = [0; 3];
    handshake.read_exact(&mut greeting)?;
    assert_eq!(greeting, [5, 1, 0]);
    handshake.write_all(&[5, 0])?;
    let mut request = [0; 10];
    handshake.read_exact(&mut request)?;
    assert_eq!(&request[..4], &[5, command, 0, 1]);
    Ok(handshake)
}

#[cfg(target_os = "macos")]
#[path = "support/vless.rs"]
mod vless;

fn late_udp_tracker(pause: bool) -> Result<()> {
    use jetclash::data::{ForwardProtocol, PortForward};
    use std::net::UdpSocket;

    let proxy = TcpListener::bind((HOST, 0))?;
    let target = UdpSocket::bind((HOST, 0))?;
    let local = UdpSocket::bind((HOST, 0))?;
    let sender = UdpSocket::bind((HOST, 0))?;
    let port = proxy.local_addr()?.port();
    let target_port = target.local_addr()?.port();
    // Hold the TLS handshake on macOS, where even an IPv6 SOCKS destination
    // could use an IPv4 UDP relay. Elsewhere hold the UDP ASSOCIATE reply.
    #[cfg(target_os = "macos")]
    let (node, pending, finish) = {
        let fixture = vless::Fixture::new()?;
        (
            fixture.node(port),
            || accept_proxy(&proxy),
            move |stream, expected: &[u8]| fixture.receive(stream, target_port, expected),
        )
    };
    #[cfg(not(target_os = "macos"))]
    let (node, pending, finish) = {
        target.set_read_timeout(Some(Duration::from_secs(4)))?;
        let mut response = vec![5, 0, 0, 1, 127, 0, 0, 1];
        response.extend(target_port.to_be_bytes());
        let finish = move |mut stream: TcpStream, expected: &[u8]| -> Result<TcpStream> {
            stream.write_all(&response)?;
            let mut packet = [0; 64];
            let size = target.recv(&mut packet)?;
            let mut datagram = response.clone();
            datagram[0] = 0;
            datagram.extend(expected);
            assert_eq!(&packet[..size], datagram);
            Ok(stream)
        };
        (
            format!("type: socks5, server: {HOST}, port: {port}, udp: true"),
            || pending_socks(&proxy, 3),
            finish,
        )
    };
    let profile = format!("proxies:\n  - {{name: Delayed, {node}}}\nrules: ['MATCH,REJECT']");
    let mut worker = Session::start(vec![Profile::local("Loopback", profile)])?;
    let mut entry = PortForward {
        enabled: true,
        protocol: ForwardProtocol::Udp,
        local_port: local.local_addr()?.port(),
        target_host: HOST.to_string(),
        target_port,
        proxy: "Delayed".into(),
    };
    drop(local);
    worker.run(Command::Forwards(worker.state.clone(), vec![entry.clone()]))?;
    let before = worker.core.clone();
    sender.send_to(b"already accepted", (HOST, entry.local_port))?;
    let handshake = pending()?;
    // Mihomo has not created a tracker at the time of the first cleanup.
    assert!(worker.api().connections()?.items.is_empty());
    worker.client.send(Command::Watch(Watch::Hidden, false))?;
    let mut keep_alive = None;
    let mut survivors = Vec::new();
    if pause {
        entry.enabled = false;
        worker.run(Command::Forwards(worker.state.clone(), vec![entry.clone()]))?;
        UdpSocket::bind((HOST, entry.local_port))?;
    } else {
        worker.run(Command::Reactivate)?;
        sender.send_to(b"new", (HOST, entry.local_port))?;
        keep_alive = Some(finish(pending()?, b"new")?);
        let active = worker.api().connections()?.items;
        assert_eq!(active.len(), 1);
        survivors.push(active[0].id.clone());
    }
    // Receiving the entire datagram proves the old dial completed. Keep both
    // streams open so only worker cleanup can remove the retired tracker.
    let retired = finish(handshake, b"already accepted")?;
    let api = worker.api();
    let deadline = Instant::now() + Duration::from_secs(4);
    loop {
        let live = api.connections()?.items;
        for id in &survivors {
            assert!(live.iter().any(|row| row.id == *id), "lost new UDP tracker");
        }
        if live.len() == survivors.len() {
            break;
        }
        ensure!(
            Instant::now() < deadline,
            "a late UDP tracker survived reload"
        );
        thread::sleep(Duration::from_millis(25));
    }
    assert_eq!(before, worker.core);
    drop((retired, keep_alive));
    worker.reopen()?;
    Ok(())
}

#[test]
#[ignore = "requires bundled stable Mihomo"]
fn paused_forward_reaps_a_tracker_that_finishes_dialing_after_reload() -> Result<()> {
    late_udp_tracker(true)
}

#[test]
#[ignore = "requires bundled stable Mihomo"]
fn late_forward_cleanup_preserves_a_new_flow_on_the_same_policy_and_port() -> Result<()> {
    late_udp_tracker(false)
}

#[test]
#[ignore = "requires bundled stable Mihomo"]
fn paused_forward_reaps_a_late_half_closed_tcp_connection() -> Result<()> {
    use jetclash::data::{ForwardProtocol, PortForward};
    let proxy = TcpListener::bind((HOST, 0))?;
    let target = TcpListener::bind((HOST, 0))?;
    let local = TcpListener::bind((HOST, 0))?;
    let mut worker = Session::start(vec![Profile::local(
        "Loopback",
        format!(
            "proxies:\n  - {{name: Delayed, type: socks5, server: {HOST}, port: {}}}\nrules: ['MATCH,REJECT']",
            proxy.local_addr()?.port()
        ),
    )])?;
    let mut entry = PortForward {
        enabled: true,
        protocol: ForwardProtocol::Tcp,
        local_port: local.local_addr()?.port(),
        target_host: HOST.to_string(),
        target_port: target.local_addr()?.port(),
        proxy: "Delayed".into(),
    };
    drop(local);
    worker.run(Command::Forwards(worker.state.clone(), vec![entry.clone()]))?;
    let before = worker.core.clone();
    let mut client = TcpStream::connect((HOST, entry.local_port))?;
    client.write_all(b"pending")?;
    client.shutdown(std::net::Shutdown::Write)?;
    let mut handshake = pending_socks(&proxy, 1)?;
    assert!(worker.api().connections()?.items.is_empty());
    entry.enabled = false;
    worker.run(Command::Forwards(worker.state.clone(), vec![entry.clone()]))?;
    let mut response = vec![5, 0, 0, 1, 127, 0, 0, 1];
    response.extend(entry.target_port.to_be_bytes());
    handshake.write_all(&response)?;
    let mut bytes = [0; 7];
    handshake.read_exact(&mut bytes)?;
    assert_eq!(bytes, *b"pending");
    // The remote side keeps its half open, just like an origin that is slow
    // to reply. A local EOF alone does not prove tracker removal.
    let api = worker.api();
    let deadline = Instant::now() + Duration::from_secs(4);
    while !api.connections()?.items.is_empty() {
        ensure!(
            Instant::now() < deadline,
            "a late TCP tracker survived pause"
        );
        thread::sleep(Duration::from_millis(25));
    }
    assert_eq!(worker.core, before);
    worker.reopen()?;
    Ok(())
}

#[test]
#[ignore = "requires bundled stable Mihomo"]
fn visible_inactive_windows_keep_sampling_without_tray_speed() -> Result<()> {
    let mut w = Session::start(vec![Profile::local("Local", yaml("Local"))])?;
    let mut prefs = w.state.preferences.clone();
    prefs.pause_on_blur = true;
    prefs.tray_speed = false;
    prefs.live_interval_ms = 250;
    w.run(Command::Preferences(Box::new(prefs)))?;
    for page in [Watch::Home, Watch::Connections, Watch::Traffic] {
        w.client.send(Command::Watch(page, false))?;
        let before = w.samples.len();
        w.until("three consecutive visible, inactive samples", |s| {
            s.samples.len() >= before + 3
        })?;
    }
    assert!(w.failures.is_empty());
    w.reopen()?;
    Ok(())
}

#[test]
#[ignore = "requires bundled stable Mihomo"]
fn home_memory_fills_later_traffic_and_respects_preferences() -> Result<()> {
    let mut w = Session::start(vec![Profile::local("Local", yaml("Local"))])?;
    let native = w.api().connections()?.memory;
    eprintln!("Native /connections memory: {native:?}");
    w.until("Home memory", |s| s.memory.unwrap_or_default() > 0)?;
    if native.unwrap_or_default() == 0 {
        assert!(w.samples.len() >= 2);
        let mut prefs = w.state.preferences.clone();
        prefs.show_memory = false;
        w.run(Command::Preferences(Box::new(prefs)))?;
        let before = w.samples.len();
        w.until("traffic with memory disabled", |s| s.samples.len() > before)?;
        // Some builds begin reporting native memory after the first stream.
        // Turning the fallback off must still preserve that native data.
        let current = w.api().connections()?.memory;
        eprintln!("Disabled: traffic {:?}, native {current:?}", w.memory);
        assert_eq!(
            w.memory.unwrap_or_default() > 0,
            current.unwrap_or_default() > 0
        );
    }
    assert!(w.failures.is_empty());
    w.reopen()?;
    Ok(())
}

#[test]
#[ignore = "requires bundled stable Mihomo"]
fn connect_chain_commits_exit_and_dialer_together() -> Result<()> {
    let listener = TcpListener::bind((HOST, 0))?;
    let port = listener.local_addr()?.port();
    let document = format!(
        "proxies:
  - {{name: Entry, type: socks5, server: 127.0.0.1, port: {port}}}
  - {{name: Exit, type: socks5, server: 127.0.0.1, port: {port}}}
proxy-groups:
  - {{name: Route, type: select, proxies: [DIRECT, Exit]}}
  - {{name: Other, type: select, proxies: [DIRECT, Entry]}}
rules: ['MATCH,Route']
"
    );
    let mut w = Session::start(vec![
        Profile::local("Chain", document),
        Profile::local("Unused", yaml("Unused")),
    ])?;
    let id = w.state.active;
    let connect = |id, group: &str, hops: &[&str]| Command::ConnectChain {
        id,
        group: group.into(),
        hops: hops.iter().map(|s| s.to_string()).collect(),
    };
    let hops = ["Entry", "Exit"];
    assert_eq!(w.live("Route")?, "DIRECT");
    w.rejected(connect(w.state.profiles[1].id, "Route", &hops))?;
    w.rejected(connect(id, "Other", &hops))?;
    w.rejected(connect(id, "Route", &["Exit", "Exit"]))?;
    w.rejected(connect(id, "Route", &["Missing", "Exit"]))?;
    w.rejected(connect(id, "Route", &[]))?;
    let config = w.root.path().join("runtime/config.yaml");
    let state = w.root.path().join("state.json");
    let held = w.root.path().join("old.json");
    fs::rename(&state, &held)?;
    fs::create_dir(&state)?;
    w.rejected(connect(id, "Route", &hops))?;
    fs::remove_dir(&state)?;
    fs::rename(&held, &state)?;
    assert_eq!(w.live("Route")?, "DIRECT");
    assert!(!fs::read_to_string(&config)?.contains("dialer-proxy"));
    assert!(w.selections.is_empty());
    w.run(connect(id, "Route", &hops))?;
    assert_eq!(w.published, 1);
    assert_eq!(w.live("Route")?, "Exit");
    let runtime: serde_json::Value = serde_saphyr::from_str(&fs::read_to_string(&config)?)?;
    assert_eq!(jetclash_enhance::proxy_chain(&runtime, "Exit")?, hops);
    w.run(Command::Chain(id, Some(vec![])))?;
    assert!(!fs::read_to_string(&config)?.contains("dialer-proxy"));
    w.run(connect(id, "Route", &hops))?;
    let saved = w.reopen()?;
    assert_eq!(saved.active().selected["Route"], "Exit");
    assert_eq!(saved.active().chain.as_ref().unwrap(), &hops);
    Ok(())
}

#[test]
#[ignore = "requires bundled stable Mihomo"]
fn provider_batches_report_retry_names_and_refresh_once() -> Result<()> {
    let mut w = Session::start(vec![])?;
    w.until("home summary", |s| s.providers > 0 && s.group_reads > 0)?;
    assert!(w.rules.is_empty());
    assert_eq!(w.core.fallback.as_deref(), Some("Route"));
    assert!(w.core.rule_count > 0);
    let home = (w.providers, w.group_reads);
    w.client.send(Command::Watch(Watch::Rules, true))?;
    w.until("initial lists", |s| {
        s.providers > home.0 && s.group_reads > home.1 && s.rules.last() == Some(&s.core.rule_count)
    })?;
    // Changing pages, reloading a profile, and finishing an update each read
    // the three lists independently. Drain each round before measuring the next.
    let opened = (w.providers, w.group_reads, w.rules.len());
    let path = w.root.path().join("runtime/local-rules.yaml");
    fs::write(&path, "payload: ['example.invalid']\n")?;
    let mut profile = w.state.active().clone();
    profile.yaml = format!(
        "{}rule-providers:\n  Local: {{type: file, behavior: domain, path: ./local-rules.yaml}}\n",
        yaml("Route")
    )
    .into();
    w.run(Command::Edit {
        previous: Box::new(w.state.active().clone()),
        profile: Box::new(profile),
    })?;
    w.until("provider lists", |s| {
        s.providers > opened.0
            && s.group_reads > opened.1
            && s.rules.len() > opened.2
            && s.rules.last() == Some(&s.core.rule_count)
    })?;
    let before = (w.providers, w.group_reads, w.rules.len());
    let missing = (0..65).map(|i| format!("Missing{i}")).collect::<Vec<_>>();
    let mut names = missing.clone();
    names.extend(["Local".into(), "Local".into()]);
    let ticket = w.client.send(Command::UpdateProviders(names, true))?;
    let summary = w.finish(ticket)?.unwrap_err();
    assert!(summary.contains("65/66"), "{summary}");
    assert!(w.progress.len() <= 33);
    assert_eq!(w.progress.first(), Some(&(true, 0, 66, vec![])));
    assert!(w.progress.windows(2).all(|p| p[0].1 < p[1].1));
    assert_eq!(w.progress.last(), Some(&(true, 66, 66, missing.clone())));
    w.until("final refresh", |s| {
        s.providers > before.0 && s.group_reads > before.1 && s.rules.len() > before.2
    })?;
    assert_eq!(
        (w.providers, w.group_reads, w.rules.len()),
        (before.0 + 1, before.1 + 1, before.2 + 1)
    );
    let failed = w.progress.pop().unwrap().3;
    w.rejected(Command::UpdateProviders(failed, true))?;
    assert_eq!(w.progress.last(), Some(&(true, 65, 65, missing)));
    w.run(Command::UpdateProvider("Local".into(), true))?;
    assert_eq!(w.progress.last(), Some(&(true, 1, 1, vec![])));
    w.rejected(Command::UpdateProvider("Local".into(), false))?;
    assert_eq!(
        w.progress.last(),
        Some(&(false, 1, 1, vec!["Local".into()]))
    );
    w.reopen()?;
    Ok(())
}

#[test]
#[ignore = "requires bundled stable Mihomo"]
fn provider_route_change_cancels_held_request_and_all_remaining_names() -> Result<()> {
    let mut w = Session::start(vec![])?;
    let first = Feed::bind()?;
    let second = Feed::bind()?;
    let mut document = yaml("Route") + "rule-providers:\n";
    for (name, feed) in [("First", &first), ("Second", &second)] {
        fs::write(
            w.root.path().join(format!("runtime/{name}.yaml")),
            "payload: ['example.invalid']\n",
        )?;
        document.push_str(&format!("  {name}: {{type: http, behavior: domain, path: ./{name}.yaml, url: '{}', interval: 86400}}\n",feed.url()?));
    }
    let mut profile = w.state.active().clone();
    profile.yaml = document.into();
    w.run(Command::Edit {
        previous: Box::new(w.state.active().clone()),
        profile: Box::new(profile),
    })?;
    let before = impact::preview(&mut w)?;
    let ticket = w.client.send(Command::UpdateProviders(
        vec!["First".into(), "Second".into()],
        true,
    ))?;
    let held = first.request()?;
    assert!(
        !before.current(&w.state, &w.core),
        "a provider PUT must revoke the preview"
    );
    w.rejected(Command::ApplyImpact(before))?;
    w.rejected(Command::PreviewImpact(
        impact::proposal(&w)?,
        Arc::default(),
    ))?;
    w.rejected(Command::UpdateProvider("First".into(), true))?;
    w.run(Command::Mode(Mode::Global))?;
    assert!(w.finish(ticket)?.unwrap_err().contains("cancelled"));
    // Cancelling a batch does not close the first in-flight controller PUT.
    w.run(Command::Mode(Mode::Rule))?;
    w.rejected(Command::PreviewImpact(
        impact::proposal(&w)?,
        Arc::default(),
    ))?;
    respond(held, 200, "payload: ['after.invalid']\n", 0)?;
    w.samples.clear();
    w.until("samples after cancellation", |s| s.samples.len() >= 2)?;
    assert_eq!(w.progress, [(true, 0, 2, vec![])]);
    assert_eq!(
        second.0.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    assert!(!w.done.contains_key(&ticket));
    impact::preview(&mut w)?;
    w.reopen()?;
    Ok(())
}

#[test]
#[ignore = "requires bundled stable Mihomo"]
fn profile_lifecycle_routing_and_reopen() -> Result<()> {
    let mut w = Session::start(vec![])?;
    let original = w.state.active;
    let path = w.root.path().join("Fixture.yaml");
    fs::write(&path, yaml("Imported"))?;
    let mut import = Import::new(Input::File(path));
    import.activate = false;
    w.run(Command::Import(import))?;
    assert_eq!(w.state.active, original);
    let imported = w.state.profiles[1].id;
    w.run(Command::Activate(imported))?;
    let old = w.state.active().clone();
    w.run(edit(&old, "Edited"))?;
    w.rejected(edit(&old, "Stale"))?;
    w.run(Command::Preview(imported))?;
    let (name, preview) = w.preview.take().context("missing YAML preview")?;
    assert_eq!(name, "Fixture");
    assert!(preview.contains("Edited") && preview.contains("<hidden>"));
    assert!(!preview.contains(&w.state.network.controller_secret));
    w.run(Command::Validate(imported))?;
    w.run(Command::Duplicate(imported))?;
    let copy = w.state.profiles[2].id;
    assert_ne!(copy, imported);
    assert_eq!(w.state.profile(copy)?.yaml, w.state.active().yaml);
    w.run(Command::Move(copy, 0))?;
    assert_eq!(w.state.profiles[0].id, copy);
    w.rejected(Command::Move(copy, 99))?;
    w.run(Command::Delete(original))?;
    w.run(Command::Delete(imported))?;
    assert_eq!(w.state.active, copy);
    w.rejected(Command::Delete(copy))?;
    w.until("live selector", |s| s.groups.contains_key("Edited"))?;
    w.rejected(select("Edited", "Missing"))?;
    w.run(select("Edited", "REJECT"))?;
    assert_eq!(w.live("Edited")?, "REJECT");
    assert_eq!(w.selections, vec![("Edited".into(), Some("REJECT".into()))]);
    for mode in [Mode::Global, Mode::Rule, Mode::Direct] {
        w.run(Command::Mode(mode))?;
        assert_eq!(w.api().mode()?, mode.as_str());
    }
    let reopened = w.reopen()?;
    assert_eq!(reopened.active, copy);
    assert_eq!(reopened.network.mode, Mode::Direct);
    assert_eq!(reopened.active().selected["Edited"], "REJECT");
    Ok(())
}

#[test]
#[ignore = "requires bundled stable Mihomo and real worker schedule"]
fn scheduled_partial_response_preserves_live_and_saved_profile() -> Result<()> {
    let feed = Feed::bind()?;
    let mut before = feed.remote("Before")?;
    let source = before.source.as_mut().unwrap();
    source.interval = 1;
    source.refreshed = Some(before.updated);
    source.usage = Some(jetclash_subscription::Usage {
        download: 17,
        ..Default::default()
    });
    let mut w = Session::start(vec![before.clone()])?;
    w.until("scheduled refresh", |s| {
        s.updates.contains(&(before.id, true))
    })?;
    let published = w.published;
    respond(feed.request()?, 206, &yaml("Partial"), 99)?;
    w.until("refresh completion", |s| {
        s.updates.contains(&(before.id, false))
            && (!s.failures.is_empty() || s.published > published)
    })?;
    assert!(w.state.active() == &before);
    assert_eq!(w.live("Before")?, "DIRECT");
    assert_eq!(w.refresh_failures, [before.id]);
    assert_eq!(w.failures.len(), 1);
    assert!(w.failures[0].contains("206"));
    assert!(w.reopen()?.active() == &before);
    Ok(())
}

#[test]
#[ignore = "requires bundled stable Mihomo and real worker schedule"]
fn scheduled_success_and_failure_are_independent() -> Result<()> {
    let good = Feed::bind()?;
    let bad = Feed::bind()?;
    let idle = Feed::bind()?;
    let mut a = good.remote("Before")?;
    let mut b = bad.remote("Untouched")?;
    let c = idle.remote("Disabled")?;
    a.source.as_mut().unwrap().interval = 1;
    b.source.as_mut().unwrap().interval = 1;
    for p in [&mut a, &mut b] {
        let src = p.source.as_mut().unwrap();
        src.refreshed = Some(p.updated);
        src.usage = Some(jetclash_subscription::Usage {
            download: 17,
            ..Default::default()
        });
        p.updated = now(); // A more recent local edit must not postpone the download.
    }
    let mut w = Session::start(vec![a.clone(), b.clone(), c.clone()])?;
    w.until("scheduled updates", |s| {
        s.updates.contains(&(a.id, true)) && s.updates.contains(&(b.id, true))
    })?;
    respond(good.request()?, 200, &yaml("Scheduled"), 41)?;
    respond(bad.request()?, 503, TOKEN, 99)?;
    w.until("schedule results", |s| {
        s.updates.contains(&(a.id, false))
            && s.updates.contains(&(b.id, false))
            && !s.failures.is_empty()
            && s.published > 0
    })?;
    assert_eq!(w.failures.len(), 1);
    assert!(w.failures[0].contains("503"));
    assert_eq!(w.refresh_failures, [b.id]);
    assert_eq!(w.updates.len(), 4);
    assert_eq!(
        idle.0.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    assert_eq!(w.live("Scheduled")?, "DIRECT");
    let s = w.reopen()?;
    assert!(s.active().last_refresh() > a.last_refresh());
    assert_eq!(s.active().last_refresh(), Some(s.active().updated));
    assert_eq!(s.active().next_refresh(), Some(s.active().updated + 60));
    assert_eq!(&*s.active().yaml, yaml("Scheduled"));
    let source = s.active().source.as_ref().unwrap();
    assert_eq!(source.interval, 1);
    assert_eq!(source.usage.as_ref().unwrap().download, 41);
    assert!(s.profile(b.id)? == &b && s.profile(c.id)? == &c);
    Ok(())
}

#[test]
#[ignore = "requires bundled stable Mihomo"]
fn import_retry_uses_mihomo_once_and_saves_direct_source() -> Result<()> {
    let feed = Feed::bind()?;
    let destination = feed.0.local_addr()?.to_string();
    let mut w = Session::start(vec![])?;
    let mut request = Import::new(Input::Text(feed.url()?));
    request.interval = Some(0);
    request.trusted_redirect_hosts = vec!["cdn.example.com".into()];
    let before = w.published;
    let ticket = w.client.send(Command::Import(request.clone()))?;
    let direct = feed.request()?;
    let api = w.api();
    let via_mihomo = || -> Result<bool> {
        Ok(api
            .connections()?
            .items
            .iter()
            .any(|c| c.destination == destination))
    };
    assert!(!via_mihomo()?);
    respond(direct, 503, TOKEN, 0)?;
    assert!(w.finish(ticket)?.unwrap_err().contains("503"));
    assert_eq!(w.import_retries, [ticket]);
    assert_eq!(w.published, before);

    request.retry_via = Some(w.core.mixed);
    let retry = w.client.send(Command::Import(request.clone()))?;
    let pending = feed.request()?;
    assert!(via_mihomo()?);
    respond(pending, 200, &yaml("Retried"), 42)?;
    w.finish(retry)?.map_err(anyhow::Error::msg)?;
    assert_eq!(w.import_retries, [ticket]);
    assert_eq!(w.live("Retried")?, "DIRECT");
    let saved = w.reopen()?;
    let source = saved.active().source.as_ref().unwrap();
    assert_eq!(source.url, feed.url()?);
    assert!(!source.use_proxy && !source.system_proxy);
    assert_eq!(source.interval, 0);
    assert_eq!(
        source.trusted_redirect_hosts,
        request.trusted_redirect_hosts
    );
    assert_eq!(source.usage.as_ref().unwrap().download, 42);
    Ok(())
}

#[test]
#[ignore = "requires bundled stable Mihomo"]
fn import_retry_offered_for_truncated_direct_transfer_only_with_running_core() -> Result<()> {
    let feed = Feed::bind()?;
    let mut w = Session::start(vec![])?;
    let request = Import::new(Input::Text(feed.url()?));
    let before = w.published;
    for running in [true, false] {
        if !running {
            w.run(Command::Stop)?;
            assert!(!w.core.running);
        }
        let ticket = w.client.send(Command::Import(request.clone()))?;
        write!(
            feed.request()?,
            "HTTP/1.1 200 OK\r\nContent-Length: 4096\r\nConnection: close\r\n\r\n{TOKEN}"
        )?;
        assert!(
            w.finish(ticket)?
                .unwrap_err()
                .contains("cannot read subscription body")
        );
        if running {
            assert_eq!(w.import_retries, [ticket]);
            w.import_retries.clear();
        } else {
            assert!(w.import_retries.is_empty());
        }
        assert_eq!(w.published, before);
    }
    Ok(())
}

#[test]
#[ignore = "requires bundled stable Mihomo"]
fn import_retry_excludes_invalid_profiles_and_unsafe_redirects() -> Result<()> {
    let feed = Feed::bind()?;
    let other = Feed::bind()?;
    let mut w = Session::start(vec![])?;
    let mut request = Import::new(Input::Text(feed.url()?));
    request.timeout_secs = 2;
    let before = w.published;
    for body in ["proxies: [", INVALID] {
        let ticket = w.client.send(Command::Import(request.clone()))?;
        respond(feed.request()?, 200, body, 0)?;
        assert!(w.finish(ticket)?.is_err());
        assert!(w.import_retries.is_empty());
    }
    let ticket = w.client.send(Command::Import(request))?;
    write!(
        feed.request()?,
        "HTTP/1.1 302 Found\r\nLocation: {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        other.url()?
    )?;
    assert!(
        w.finish(ticket)?
            .unwrap_err()
            .contains("unsafe subscription redirect")
    );
    assert_eq!(
        other.0.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    assert!(w.import_retries.is_empty());
    assert_eq!(w.published, before);
    Ok(())
}

#[test]
#[ignore = "requires bundled stable Mihomo"]
fn failed_proxy_and_one_shot_imports_do_not_offer_another_retry() -> Result<()> {
    let feed = Feed::bind()?;
    let mut w = Session::start(vec![])?;
    for fixed_route in [false, true] {
        let mut request = Import::new(Input::Text(feed.url()?));
        request.use_proxy = fixed_route;
        request.retry_via = (!fixed_route).then_some(w.core.mixed);
        let ticket = w.client.send(Command::Import(request))?;
        respond(feed.request()?, 503, TOKEN, 0)?;
        assert!(w.finish(ticket)?.unwrap_err().contains("503"));
        assert!(
            w.import_retries.is_empty(),
            "retry was offered for a proxy failure"
        );
    }
    Ok(())
}

#[test]
#[ignore = "requires bundled stable Mihomo"]
fn import_retry_rejects_duplicate_while_busy() -> Result<()> {
    let feed = Feed::bind()?;
    let mut w = Session::start(vec![])?;
    let mut request = Import::new(Input::Text(feed.url()?));
    request.retry_via = Some(w.core.mixed);
    let ticket = w.client.send(Command::Import(request.clone()))?;
    let pending = feed.request()?;
    request.timeout_secs = 1;
    w.rejected(Command::Import(request))?;
    respond(pending, 200, &yaml("OnlyOnce"), 1)?;
    w.finish(ticket)?.map_err(anyhow::Error::msg)?;
    assert!(
        matches!(feed.0.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock),
        "duplicate retry reached the feed while the first request was pending"
    );
    assert!(w.import_retries.is_empty());
    Ok(())
}

#[test]
#[ignore = "requires bundled stable Mihomo"]
fn subscription_import_refresh_and_concurrent_edit() -> Result<()> {
    let feed = Feed::bind()?;
    let mut w = Session::start(vec![])?;
    let mut import = Import::new(Input::Text(feed.url()?));
    import.interval = Some(0);
    let ticket = w.client.send(Command::Import(import))?;
    respond(feed.request()?, 200, &yaml("Initial"), 1)?;
    w.finish(ticket)?.map_err(anyhow::Error::msg)?;
    let id = w.state.active;
    assert_eq!(w.state.active().source.as_ref().unwrap().interval, 0);
    assert_eq!(
        w.state.active().last_refresh(),
        Some(w.state.active().updated)
    );
    assert_eq!(w.state.active().next_refresh(), None);
    let ticket = w.client.send(Command::Update(Some(id)))?;
    respond(feed.request()?, 200, &yaml("Fresh"), 2)?;
    w.finish(ticket)?.map_err(anyhow::Error::msg)?;
    assert_eq!(w.live("Fresh")?, "DIRECT");
    let fresh = w.state.active().clone();
    assert_eq!(
        fresh.source.as_ref().unwrap().refreshed,
        Some(fresh.updated)
    );
    for body in ["proxies: [", INVALID] {
        let before = w.published;
        let ticket = w.client.send(Command::Update(Some(id)))?;
        respond(feed.request()?, 200, body, 999)?;
        ensure!(w.finish(ticket)?.is_err(), "invalid subscription accepted");
        assert_eq!(before, w.published);
        assert!(w.state.active() == &fresh);
        assert_eq!(w.live("Fresh")?, "DIRECT");
    }
    let ticket = w.client.send(Command::Update(Some(id)))?;
    let pending = feed.request()?;
    w.rejected(Command::Update(Some(id)))?;
    w.run(edit(&fresh, "Manual"))?;
    respond(pending, 200, &yaml("Stale"), 99)?;
    ensure!(w.finish(ticket)?.is_err(), "stale download accepted");
    assert_eq!(w.live("Manual")?, "DIRECT");
    assert_eq!(w.updates, [(id, true), (id, false)].repeat(4));
    assert_eq!(w.refresh_failures, [id, id]); // The superseded request was cancelled.
    let reopened = w.reopen()?;
    assert_eq!(&*reopened.active().yaml, yaml("Manual"));
    assert_eq!(reopened.active().last_refresh(), fresh.last_refresh());
    assert_eq!(
        reopened
            .active()
            .source
            .as_ref()
            .unwrap()
            .usage
            .as_ref()
            .unwrap()
            .download,
        2
    );
    Ok(())
}

#[test]
#[ignore = "requires bundled stable Mihomo"]
fn forwarding_drafts_require_current_consent_and_restore_paused() -> Result<()> {
    use jetclash::data::{ForwardProtocol, PortForward};
    let mut w = Session::start(vec![])?;
    let before = w.state.clone();
    let pid = w.core.pid;
    let target = TcpListener::bind((HOST, 0))?;
    let held = TcpListener::bind((HOST, 0))?;
    let port = held.local_addr()?.port();
    let mut item = PortForward {
        enabled: false,
        protocol: ForwardProtocol::Tcp,
        local_port: port,
        target_host: HOST.to_string(),
        target_port: target.local_addr()?.port(),
        proxy: String::new(),
    };
    w.run(Command::Forwards(before.clone(), vec![item.clone()]))?;
    assert_eq!(w.state.network.forwards, [item.clone()]);
    w.backup(Backup::List)?;
    assert!(w.backups.is_empty(), "a draft should not reload the core");
    item.enabled = true;
    w.rejected(Command::Forwards(w.state.clone(), vec![item.clone()]))?;
    w.backup(Backup::List)?;
    assert!(w.backups.is_empty(), "a preflight failure rotated backups");
    drop(held);
    w.rejected(Command::Forwards(before, vec![item.clone()]))?;
    let mut n = w.state.network.clone();
    n.forwards[0].enabled = true;
    w.rejected(Command::Network(Box::new(n)))?;
    assert!(TcpListener::bind((HOST, port)).is_ok());
    let approved = w.state.clone();
    w.run(Command::Forwards(approved.clone(), vec![item.clone()]))?;
    w.rejected(Command::Forwards(approved, Vec::new()))?;
    w.rejected(Command::Restore(Box::new((*w.state).clone())))?;
    assert_eq!(w.state.network.forwards, [item.clone()]);
    assert!(TcpListener::bind((HOST, port)).is_err());
    w.backup(Backup::Create)?;
    let name = w
        .backups
        .iter()
        .find(|name| !name.contains("auto-"))
        .context("manual backup")?
        .clone();
    w.backup(Backup::Restore(name))?;
    let restored = w.restored.take().context("missing preview")?;
    assert!(!restored.network.forwards[0].enabled);
    w.run(Command::Restore(restored))?;
    assert_eq!(w.core.pid, pid);
    assert!(TcpListener::bind((HOST, port)).is_ok());
    item.enabled = false;
    assert_eq!(w.reopen()?.network.forwards, [item]);
    Ok(())
}

#[test]
#[ignore = "requires bundled stable Mihomo"]
fn forwarding_requests_can_be_revoked_while_the_core_is_unavailable() -> Result<()> {
    use jetclash::data::{ForwardProtocol, PortForward};
    let mut w = Session::start(vec![])?;
    let target = TcpListener::bind((HOST, 0))?;
    let first = TcpListener::bind((HOST, 0))?;
    let second = TcpListener::bind((HOST, 0))?;
    let mut entries = Vec::new();
    for socket in [&first, &second] {
        entries.push(PortForward {
            enabled: true,
            protocol: ForwardProtocol::Tcp,
            local_port: socket.local_addr()?.port(),
            target_host: HOST.to_string(),
            target_port: target.local_addr()?.port(),
            proxy: "DIRECT".into(),
        });
    }
    drop((first, second));
    w.run(Command::Forwards(w.state.clone(), entries.clone()))?;
    w.run(Command::Stop)?;
    let _held = TcpListener::bind((HOST, entries[0].local_port))?;
    entries[1].enabled = false;
    w.run(Command::Forwards(w.state.clone(), entries.clone()))?;
    let updates = w.root.path().join("core-updates");
    fs::create_dir_all(&updates)?;
    fs::write(updates.join("selection.json"), b"invalid")?;
    entries.remove(0);
    w.run(Command::Forwards(w.state.clone(), entries.clone()))?;
    assert!(!w.core.running);
    assert_eq!(w.reopen()?.network.forwards, entries);
    Ok(())
}

#[test]
#[ignore = "requires bundled stable Mihomo"]
fn rejected_changes_preserve_in_flight_refresh() -> Result<()> {
    let feed = Feed::bind()?;
    let mut w = Session::start(vec![feed.remote("Original")?])?;
    let pid = w.core.pid;
    let ticket = w.client.send(Command::Update(Some(w.state.active)))?;
    let pending = feed.request()?;
    let original = w.state.clone();
    let mut invalid = original.active().clone();
    invalid.yaml = INVALID.into();
    w.rejected(Command::Edit {
        previous: Box::new(original.active().clone()),
        profile: Box::new(invalid),
    })?;
    let blocked = w.root.path().join("backups");
    fs::write(&blocked, b"blocked")?;
    w.rejected(edit(original.active(), "Blocked"))?;
    w.rejected(Command::Restore(Box::new((*original).clone())))?;
    fs::remove_file(blocked)?;
    assert_eq!(w.core.pid, pid);
    assert_eq!(w.live("Original")?, "DIRECT");
    respond(pending, 200, &yaml("Fresh"), 2)?;
    w.finish(ticket)?.map_err(anyhow::Error::msg)?;
    assert_eq!(w.live("Fresh")?, "DIRECT");
    Ok(())
}

#[test]
#[ignore = "requires bundled stable Mihomo"]
fn active_edit_backs_up_previous_state_until_disabled() -> Result<()> {
    let mut w = Session::start(vec![])?;
    assert!(w.state.preferences.backup_on_change);
    assert_eq!(w.state.preferences.auto_backup_hours, 0);
    let mut portable = (*w.state).clone();
    portable.network.controller_secret.clear();
    let original = portable.encode()?;
    let mut invalid = w.state.active().clone();
    invalid.yaml = INVALID.into();
    w.rejected(Command::Edit {
        previous: Box::new(w.state.active().clone()),
        profile: Box::new(invalid),
    })?;
    w.backup(Backup::List)?;
    assert!(w.backups.is_empty(), "a rejected profile rotated backups");
    w.run(edit(w.state.active(), "Protected"))?;
    assert_eq!(w.live("Protected")?, "DIRECT");
    w.backup(Backup::List)?;
    assert_eq!(w.backups.len(), 1);
    let snapshots = w.backups.clone();
    let local = vault::local(w.root.path());
    assert!(local.restore(&snapshots[0])? == original);

    let mut prefs = w.state.preferences.clone();
    prefs.backup_on_change = false;
    w.run(Command::Preferences(Box::new(prefs)))?;
    w.run(edit(w.state.active(), "Unprotected"))?;
    assert_eq!(w.live("Unprotected")?, "DIRECT");
    w.backup(Backup::List)?;
    assert_eq!(w.backups, snapshots);
    assert!(local.restore(&snapshots[0])? == original);
    assert!(!w.reopen()?.preferences.backup_on_change);
    Ok(())
}

#[test]
#[ignore = "requires bundled stable Mihomo"]
fn local_restore_requires_confirmation_and_backs_up_previous_state() -> Result<()> {
    let mut w = Session::start(vec![])?;
    // Restore must still force a backup when ordinary edits are unprotected.
    let mut prefs = w.state.preferences.clone();
    prefs.backup_on_change = false;
    w.run(Command::Preferences(Box::new(prefs)))?;
    w.backup(Backup::Create)?;
    let name = w.backups[0].clone();
    let saved = w.state.encode()?;
    w.run(edit(w.state.active(), "Modified"))?;
    let before = w.state.encode()?;
    let mut portable = (*w.state).clone();
    portable.network.controller_secret.clear();
    let archived = portable.encode()?;
    let published = w.published;
    w.backup(Backup::Restore(name))?;
    let mut candidate = w.restored.take().context("missing preview")?;
    assert_eq!(published, w.published);
    assert!(candidate.encode()? == saved && w.state.encode()? == before);
    assert_eq!(w.live("Modified")?, "DIRECT");
    // The controller secret may have changed between preview and approval.
    candidate.network.controller_secret = Uuid::new_v4().simple().to_string();
    w.run(Command::Restore(candidate))?;
    assert_eq!(w.live("Route")?, "DIRECT");
    w.backup(Backup::List)?;
    let local = vault::local(w.root.path());
    assert_eq!(w.backups.len(), 2);
    assert!(
        w.backups
            .iter()
            .any(|name| local.restore(name).is_ok_and(|data| data == archived))
    );
    let broken = local.create(b"not-json")?;
    w.rejected(Command::Backup {
        cloud: false,
        action: Backup::Restore(broken.name),
    })?;
    assert!(w.restored.is_none());
    assert!(w.reopen()?.encode()? == saved);
    Ok(())
}

#[test]
#[ignore = "requires bundled stable Mihomo"]
fn failed_disk_commits_roll_back_live_routing_and_profile() -> Result<()> {
    let mut w = Session::start(vec![])?;
    w.until("initial route", |s| s.groups.contains_key("Route"))?;
    let before = w.state.encode()?;
    let route = w.root.path().join("routing.json");
    // A directory cannot be replaced by the atomic file rename, even as root.
    fs::create_dir(&route)?;
    w.rejected(Command::Mode(Mode::Direct))?;
    assert_eq!(w.api().mode()?, "rule");
    w.api().set_log_level("error")?;
    w.rejected(Command::LogLevel("debug".into()))?;
    assert_eq!(w.api().config()?.log_level, "error");
    w.rejected(select("Route", "REJECT"))?;
    assert_eq!(w.live("Route")?, "DIRECT");
    assert!(w.selections.is_empty());
    fs::remove_dir(&route)?;
    let state = w.root.path().join("state.json");
    let held = w.root.path().join("preserved.json");
    fs::rename(&state, &held)?;
    fs::create_dir(&state)?;
    w.rejected(edit(w.state.active(), "CannotCommit"))?;
    assert_eq!(w.live("Route")?, "DIRECT");
    fs::remove_dir(&state)?;
    fs::rename(&held, &state)?;
    assert!(w.reopen()?.encode()? == before);
    Ok(())
}

#[test]
#[ignore = "requires bundled stable Mihomo"]
fn stale_editor_must_not_erase_a_changed_subscription_source() -> Result<()> {
    let original = Feed::bind()?;
    let replacement = Feed::bind()?;
    let mut profile = original.remote("Route")?;
    profile.source.as_mut().unwrap().trusted_redirect_hosts = vec!["cdn.example.com".into()];
    let mut w = Session::start(vec![profile])?;
    w.run(edit(w.state.active(), "SameSource"))?;
    let stale = w.state.active().clone();
    assert_eq!(
        stale.source.as_ref().unwrap().trusted_redirect_hosts,
        ["cdn.example.com"]
    );
    let mut updated = stale.clone();
    updated.source.as_mut().unwrap().url = replacement.url()?;
    w.run(Command::Edit {
        profile: Box::new(updated),
        previous: Box::new(stale.clone()),
    })?;
    // A second editor opened before the URL change still has matching YAML.
    // It may be rejected or merged, but must not silently revert the source.
    let ticket = w.client.send(edit(&stale, "SecondEditor"))?;
    let _outcome = w.finish(ticket)?;
    let reopened = w.reopen()?;
    assert!(
        reopened
            .active()
            .source
            .as_ref()
            .unwrap()
            .trusted_redirect_hosts
            .is_empty()
    );
    ensure!(
        reopened.active().source.as_ref().unwrap().url == replacement.url()?,
        "stale editor silently restored a superseded subscription URL on disk"
    );
    Ok(())
}

#[test]
#[ignore = "requires bundled stable Mihomo"]
fn same_yaml_refresh_must_survive_an_older_metadata_editor() -> Result<()> {
    let feed = Feed::bind()?;
    let mut w = Session::start(vec![feed.remote("Route")?])?;
    let mut stale = w.state.active().clone();
    let previous = Box::new(stale.clone());
    let ticket = w.client.send(Command::Update(Some(stale.id)))?;
    respond(feed.request()?, 200, &stale.yaml, 726)?;
    w.finish(ticket)?.map_err(anyhow::Error::msg)?;
    let refreshed = w.state.active().clone();
    assert_eq!(refreshed.yaml, stale.yaml);
    assert!(refreshed.updated > stale.updated);
    let usage = |profile: &Profile| profile.source.as_ref()?.usage.as_ref().map(|u| u.download);
    assert_eq!(usage(&refreshed), Some(726));
    stale.description = "Only a description edit".into();
    let ticket = w.client.send(Command::Edit {
        previous,
        profile: Box::new(stale),
    })?;
    w.finish(ticket)?.map_err(anyhow::Error::msg)?;
    let reopened = w.reopen()?;
    assert_eq!(reopened.active().description, "Only a description edit");
    assert_eq!(reopened.active().last_refresh(), refreshed.last_refresh());
    ensure!(
        usage(reopened.active()) == Some(726) && reopened.active().updated >= refreshed.updated,
        "saving an old description erased newer usage or last-refresh time"
    );
    Ok(())
}

#[test]
#[ignore = "requires bundled stable Mihomo"]
fn in_flight_refresh_cannot_overwrite_restored_or_deleted_profiles() -> Result<()> {
    let feed = Feed::bind()?;
    let remote = feed.remote("Original")?;
    let id = remote.id;
    let mut w = Session::start(vec![remote, Profile::local("Local", yaml("Local"))])?;
    w.backup(Backup::Create)?;
    w.backup(Backup::Restore(w.backups[0].clone()))?;
    let candidate = w.restored.take().context("missing preview")?;
    let ticket = w.client.send(Command::Update(Some(id)))?;
    let pending = feed.request()?;
    // Same UUID, URL and YAML, but a newly decoded backup is a new revision.
    w.run(Command::Restore(candidate))?;
    respond(pending, 200, &yaml("Late"), 42)?;
    ensure!(
        w.finish(ticket)?.is_err(),
        "pre-restore refresh was accepted"
    );
    assert_eq!(w.live("Original")?, "DIRECT");
    assert!(w.state.active().source.as_ref().unwrap().usage.is_none());

    let ticket = w.client.send(Command::Update(Some(id)))?;
    let pending = feed.request()?;
    w.run(Command::Delete(id))?;
    respond(pending, 200, &yaml("Resurrected"), 43)?;
    ensure!(w.finish(ticket)?.is_err(), "deleted source was accepted");
    assert_eq!(w.live("Local")?, "DIRECT");
    assert_eq!(w.updates, [(id, true), (id, false)].repeat(2));
    let reopened = w.reopen()?;
    assert_eq!(reopened.profiles.len(), 1);
    assert!(reopened.profile(id).is_err());
    Ok(())
}

#[test]
#[ignore = "requires bundled stable Mihomo"]
fn confirmed_restore_supersedes_a_pending_activating_import() -> Result<()> {
    let feed = Feed::bind()?;
    let mut w = Session::start(vec![])?;
    w.backup(Backup::Create)?;
    w.backup(Backup::Restore(w.backups[0].clone()))?;
    let candidate = w.restored.take().context("missing preview")?;
    let restored = candidate.encode()?;
    w.run(edit(w.state.active(), "Intermediate"))?;
    let mut import = Import::new(Input::Text(feed.url()?));
    import.interval = Some(0);
    import.activate = true;
    let ticket = w.client.send(Command::Import(import))?;
    let pending = feed.request()?;
    // Refusing restore while an import is pending is also safe. If confirmed,
    // no older transfer should subsequently replace the active route.
    let confirmation = w.client.send(Command::Restore(candidate))?;
    let accepted = w.finish(confirmation)?.is_ok();
    if accepted {
        assert_eq!(w.live("Route")?, "DIRECT");
        assert!(w.state.encode()? == restored);
    }
    respond(pending, 200, &yaml("LateImport"), 11)?;
    let _outcome = w.finish(ticket)?;
    let route = w.api().proxies()?.iter().any(|g| g.name == "Route");
    let reopened = w.reopen()?;
    ensure!(
        !accepted || (route && reopened.encode()? == restored),
        "a pre-restore import replaced the confirmed backup and active route"
    );
    Ok(())
}

#[test]
#[ignore = "requires bundled stable Mihomo"]
fn update_all_streams_past_queue_capacity_and_keeps_controller_reads_live() -> Result<()> {
    const COUNT: usize = 57;
    let feed = Feed::bind()?;
    let profiles = (0..COUNT)
        .map(|_| feed.remote("Route"))
        .collect::<Result<Vec<_>>>()?;
    let mut w = Session::start(profiles)?;
    let mut prefs = w.state.preferences.clone();
    prefs.live_interval_ms = 250;
    w.run(Command::Preferences(Box::new(prefs)))?;
    w.until("initial controller lists", |s| {
        s.group_reads > 0 && s.providers > 0 && s.core.rule_count > 0
    })?;
    assert!(w.rules.is_empty());
    let ticket = w.client.send(Command::Update(None))?;
    // Hold all four transfer threads. No fifth request may be launched while
    // these are pending, and controller polling must continue independently.
    let held = (0..4).map(|_| feed.request()).collect::<Result<Vec<_>>>()?;
    w.rejected(Command::Update(None))?;
    let reads = (w.group_reads, w.rules.len(), w.providers);
    w.client.send(Command::Watch(Watch::Rules, true))?;
    w.until("inspect rules under load", |s| s.rules.len() > reads.1)?;
    w.client.send(Command::Watch(Watch::Home, true))?;
    w.samples.clear();
    w.run(Command::Refresh)?;
    // Measure ten intervals so a brief scheduling delay on a busy runner
    // cannot dominate the result. Keep all four downloads blocked throughout.
    w.until("controller reads under load", |s| {
        s.samples.len() >= 11
            && s.group_reads > reads.0
            && s.rules.len() > reads.1
            && s.providers > reads.2
    })?;
    assert_eq!(w.updates.len(), 4);
    assert_eq!(
        feed.0.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    assert!(!w.done.contains_key(&ticket));
    let mut gaps = w
        .samples
        .windows(2)
        .map(|pair| pair[1].saturating_sub(pair[0]))
        .collect::<Vec<_>>();
    gaps.sort_unstable();
    eprintln!("250 ms traffic intervals with four blocked transfers: {gaps:?} ms");
    assert!(
        gaps[gaps.len() / 2] < 375,
        "sampling rounded up to a housekeeping tick"
    );
    for stream in held {
        respond(stream, 200, &yaml("Route"), 17)?;
    }
    for i in 4..COUNT {
        let stream = feed.request()?;
        if i == 11 {
            respond(stream, 503, TOKEN, 0)?;
        } else {
            respond(stream, 200, &yaml("Route"), 17)?;
        }
        // Drain UI events while feeding the next requests.
        w.until("batch progress", |s| {
            s.updates.iter().filter(|(_, busy)| !*busy).count() >= i - 3
        })?;
    }
    ensure!(w.finish(ticket)?.is_err(), "batch ignored a failed item");
    assert_eq!(w.updates.len(), COUNT * 2);
    for p in &w.state.profiles {
        assert_eq!(
            w.updates
                .iter()
                .filter(|(id, _)| *id == p.id)
                .map(|(_, busy)| *busy)
                .collect::<Vec<_>>(),
            [true, false]
        );
    }
    let state = w.reopen()?;
    assert_eq!(
        state
            .profiles
            .iter()
            .filter(|p| p.source.as_ref().unwrap().usage.is_some())
            .count(),
        COUNT - 1
    );
    Ok(())
}

#[test]
#[ignore = "requires bundled stable Mihomo"]
fn route_changes_reject_late_results_and_preserve_catalogue() -> Result<()> {
    let feed = Feed::bind()?;
    let mut w = Session::start(vec![feed.remote("Route")?])?;
    w.until("initial groups", |s| s.groups.contains_key("Route"))?;
    let before = w.state.clone();
    let id = before.active;
    let ticket = w.client.send(Command::Update(Some(id)))?;
    let late = feed.request()?;
    w.rejected(Command::Update(None))?;
    w.run(Command::Mode(Mode::Global))?;
    respond(late, 200, &yaml("Obsolete"), 5)?;
    ensure!(w.finish(ticket)?.is_err());
    assert_eq!(w.api().mode()?, "global");
    // Deliver a form captured before the mode change.
    let mut network = before.network.clone();
    network.unified_delay = !network.unified_delay;
    w.run(Command::Network(Box::new(network)))?;
    assert_eq!(w.api().mode()?, "global");
    w.client.send(Command::Watch(Watch::Rules, true))?;
    w.until("new groups and catalogue", |s| {
        s.groups.contains_key("Route") && s.rules.last().is_some_and(|n| *n > 0) && s.providers > 0
    })?;
    let other = Feed::bind()?;
    let mut import = Import::new(Input::Text(other.url()?));
    import.activate = true;
    import.interval = Some(0);
    let ticket = w.client.send(Command::Import(import))?;
    let late = other.request()?;
    let update = w.client.send(Command::Update(Some(id)))?;
    let failure = feed.request()?;
    let rules = w.rules.len();
    let providers = w.providers;
    w.client.send(Command::Refresh)?;
    w.run(select("Route", "REJECT"))?;
    respond(late, 200, &yaml("Obsolete"), 8)?;
    respond(failure, 503, TOKEN, 0)?;
    ensure!(w.finish(ticket)?.is_err());
    assert!(w.finish(update)?.unwrap_err().contains("Request cancelled"));
    assert!(w.failures.is_empty());
    w.until("catalogue after selection", |s| {
        s.providers > providers
            && s.rules.len() > rules
            && s.groups.get("Route").is_some_and(|n| n == "REJECT")
    })?;
    assert!(!w.rules[rules..].contains(&0));
    assert_eq!(w.live("Route")?, "REJECT");
    let reopened = w.reopen()?;
    assert_eq!(reopened.active, id);
    assert_eq!(reopened.profiles.len(), 1);
    assert_eq!(reopened.network.mode, Mode::Global);
    assert_eq!(reopened.active().selected["Route"], "REJECT");
    Ok(())
}

#[test]
#[ignore = "requires bundled stable Mihomo"]
fn stop_discards_late_download_and_shutdown_does_not_wait_for_http() -> Result<()> {
    let feed = Feed::bind()?;
    let mut w = Session::start(vec![feed.remote("Route")?])?;
    let before = w.state.encode()?;
    let ticket = w.client.send(Command::Update(Some(w.state.active)))?;
    let late = feed.request()?;
    w.run(Command::Stop)?;
    respond(late, 200, &yaml("AfterStop"), 5)?;
    ensure!(w.finish(ticket)?.is_err());
    assert!(!w.core.running);
    assert!(w.state.encode()? == before);
    w.run(Command::Start)?;
    w.client.send(Command::Update(Some(w.state.active)))?;
    let pending = feed.request()?;
    let start = Instant::now();
    w.shutdown.stop();
    assert!(start.elapsed() < Duration::from_secs(5));
    drop(pending);
    let reopened = reopened_state(&w.root)?;
    assert!(reopened.encode()? == before);
    Ok(())
}

#[test]
#[ignore = "only a stale confirmation, with an ordinary core already running"]
fn stale_tun_confirmation_is_rejected_before_any_service_call() -> Result<()> {
    let mut w = Session::start(vec![])?;
    let old = w.state.clone();
    w.run(Command::Mode(Mode::Direct))?;
    for stale in [old, Arc::new((*w.state).clone())] {
        for enabled in [false, true] {
            let ticket = w.client.send(Command::Tun {
                enabled,
                snapshot: stale.clone(),
                expected: Box::new(w.core.clone()),
            })?;
            let reason = w.finish(ticket)?.unwrap_err();
            assert!(reason.contains("State changed"));
            assert_eq!(w.api().mode()?, "direct");
            assert!(!w.core.tun && !w.core.tun_unknown);
        }
    }
    let mut stale = w.core.clone();
    stale.instance = None;
    let ticket = w.client.send(Command::Tun {
        enabled: true,
        snapshot: w.state.clone(),
        expected: Box::new(stale),
    })?;
    assert!(w.finish(ticket)?.unwrap_err().contains("State changed"));
    assert_eq!(w.api().mode()?, "direct");
    w.reopen()?;
    Ok(())
}

#[test]
#[ignore = "requires bundled stable Mihomo"]
fn hidden_worker_pauses_live_samples_and_resumes_on_focus() -> Result<()> {
    let mut w = Session::start(vec![])?;
    let mut prefs = w.state.preferences.clone();
    prefs.live_interval_ms = 250;
    w.run(Command::Preferences(Box::new(prefs)))?;
    w.until("first sample", |s| !s.samples.is_empty())?;
    w.client.send(Command::Watch(Watch::Hidden, false))?;
    // Use a ticket as a barrier because Watch deliberately has no Done.
    w.run(Command::Preview(w.state.active))?;
    let count = w.samples.len();
    thread::sleep(Duration::from_millis(950));
    w.run(Command::Preview(w.state.active))?;
    assert!(
        w.samples.len() <= count + 1,
        "hidden worker continued sampling"
    );
    let count = w.samples.len();
    w.client.send(Command::Watch(Watch::Home, true))?;
    w.until("foreground sample", |s| s.samples.len() > count)?;
    let mut prefs = w.state.preferences.clone();
    prefs.live_interval_ms = 1000;
    w.run(Command::Preferences(Box::new(prefs)))?;
    w.samples.clear();
    w.until("one-second samples", |s| s.samples.len() >= 3)?;
    let elapsed = w.samples[2].saturating_sub(w.samples[0]);
    eprintln!("Two 1000 ms intervals after resuming: {elapsed} ms");
    assert!((1800..2300).contains(&elapsed));
    w.reopen()?;
    Ok(())
}

#[test]
#[ignore = "requires bundled stable Mihomo"]
fn update_all_offline_core_commits_active_last_and_completes_once() -> Result<()> {
    let active = Feed::bind()?;
    let other = Feed::bind()?;
    let mut w = Session::start(vec![active.remote("A")?, other.remote("B")?])?;
    w.run(Command::Stop)?;
    let ticket = w.client.send(Command::Update(None))?;
    respond(other.request()?, 200, &yaml("NewB"), 1)?;
    respond(active.request()?, 200, &yaml("NewA"), 2)?;
    w.finish(ticket)?.map_err(anyhow::Error::msg)?;
    assert_eq!(w.published, 2);
    assert!(!w.core.running);
    w.run(Command::Start)?;
    assert_eq!(w.live("NewA")?, "DIRECT");
    let state = w.reopen()?;
    assert_eq!(&*state.profiles[1].yaml, yaml("NewB"));
    Ok(())
}

#[test]
#[ignore = "requires bundled stable Mihomo"]
fn profile_once_routes_and_atomic_selection_on_loopback() -> Result<()> {
    let direct = Feed::bind()?;
    let proxy = Feed::bind()?;
    let mut a = direct.remote("A")?;
    let mut b = proxy.remote("B")?;
    let (first, second) = (a.id, b.id);
    let source = a.source.as_mut().unwrap();
    source.paused_interval = Some(90);
    source.trusted_redirect_hosts = vec!["cdn.example.com".into()];
    let source = b.source.as_mut().unwrap();
    source.use_proxy = true;
    source.interval = 360;
    let mut w = Session::start(vec![Profile::local("Local", yaml("Local")), a, b])?;
    let initial = w.state.clone();
    let port = w.core.mixed;
    let api = w.api();
    let via_core = |feed: &Feed| -> Result<bool> {
        let target = feed.0.local_addr()?.to_string();
        Ok(api
            .connections()?
            .items
            .iter()
            .any(|c| c.destination == target))
    };
    w.rejected(Command::UpdateMihomo(first, initial.clone(), 0))?;
    assert_eq!(
        direct.0.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    let ticket = w
        .client
        .send(Command::UpdateMihomo(first, initial.clone(), port))?;
    let stream = direct.request()?;
    assert!(via_core(&direct)?);
    respond(stream, 200, &yaml("NewA"), 42)?;
    w.finish(ticket)?.map_err(anyhow::Error::msg)?;
    let ticket = w
        .client
        .send(Command::UpdateDirect(second, w.state.clone()))?;
    let stream = proxy.request()?;
    assert!(!via_core(&proxy)?);
    respond(stream, 200, &yaml("NewB"), 43)?;
    w.finish(ticket)?.map_err(anyhow::Error::msg)?;
    for (id, download) in [(first, 42), (second, 43)] {
        let mut expected = initial.profile(id)?.source.clone().unwrap();
        let actual = w.state.profile(id)?.source.as_ref().unwrap();
        assert_eq!(actual.usage.as_ref().unwrap().download, download);
        expected.usage.clone_from(&actual.usage);
        expected.refreshed = Some(w.state.profile(id)?.updated);
        assert!(actual == &expected);
    }
    let ticket = w.client.send(Command::Update(Some(second)))?;
    let stream = proxy.request()?;
    assert!(via_core(&proxy)?);
    respond(stream, 200, &yaml("NewB"), 44)?;
    w.finish(ticket)?.map_err(anyhow::Error::msg)?;

    let before = w.state.clone();
    let ticket = w
        .client
        .send(Command::UpdateDirect(second, before.clone()))?;
    write!(
        proxy.request()?,
        "HTTP/1.1 302 Found\r\nLocation: {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        direct.url()?
    )?;
    assert!(w.finish(ticket)?.is_err());
    assert!(Arc::ptr_eq(&before, &w.state));
    assert_eq!(
        direct.0.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    let ticket = w
        .client
        .send(Command::UpdateMihomo(first, w.state.clone(), port))?;
    let late = direct.request()?;
    w.run(Command::Mode(Mode::Global))?;
    let _ = respond(late, 200, &yaml("Obsolete"), 99);
    assert!(w.finish(ticket)?.is_err());
    assert_eq!(&*w.state.profile(first)?.yaml, yaml("NewA"));
    let ids = std::collections::HashSet::from([first, second]);
    w.rejected(Command::DeleteSelected(initial.clone(), ids.clone()))?;
    let before = w.published;
    w.run(Command::DeleteSelected(w.state.clone(), ids))?;
    assert_eq!(w.published, before + 1);
    let saved = w.reopen()?;
    assert_eq!(saved.active, initial.active);
    assert_eq!(saved.profiles.len(), 1);
    Ok(())
}
