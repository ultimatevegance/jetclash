//! cargo test --locked --offline -j 3 --test loopback_load -- --ignored --nocapture
//! Real worker and bundled Mihomo; all traffic stays on IPv4 loopback.
use anyhow::{Context, Result, bail, ensure};
use jetclash::{
    data::Store,
    metrics::Metrics,
    runtime::{
        CoreStatus,
        import::{Import, Input},
    },
    worker::{Client, Command, Event, Watch, Worker},
};
use std::{
    collections::HashSet,
    fmt::Write as _,
    fs,
    io::{BufRead, BufReader, ErrorKind, Read, Write},
    net::{Ipv4Addr, TcpListener, TcpStream},
    thread,
    time::{Duration, Instant},
};
use uuid::Uuid;

const HOST: Ipv4Addr = Ipv4Addr::LOCALHOST;
const NODES: usize = 1024;
const RULES: usize = 4096;
const WIDTH: usize = 64;
const WAVES: usize = 9;
const IO_TIMEOUT: Duration = Duration::from_secs(4);

#[test]
fn jetclash_core_supervisor() -> Result<()> {
    jetclash::watchdog::libtest_entry()
}

fn subscription() -> Result<String> {
    let mut yaml = String::from("proxies:\n");
    for i in 0..NODES {
        writeln!(yaml, "  - {{name: node{i}, type: direct}}")?;
    }
    yaml.push_str("proxy-groups:\n  - name: Load\n    type: select\n    proxies:\n");
    for i in 0..NODES {
        writeln!(yaml, "      - node{i}")?;
    }
    yaml.push_str("rules:\n");
    for i in 0..RULES {
        writeln!(yaml, "  - DOMAIN,host{i}.invalid,REJECT")?;
    }
    yaml.push_str("  - IP-CIDR,127.0.0.1/32,Load,no-resolve\n  - MATCH,REJECT\n");
    Ok(yaml)
}

struct Host {
    client: Client,
    events: async_channel::Receiver<Event>,
    core: CoreStatus,
    active: Uuid,
    nodes: usize,
    rules: usize,
    metrics: Metrics,
    times: Vec<u64>,
}

impl Host {
    // Keep consuming every snapshot, even while awaiting a command ticket.
    fn until(&mut self, phase: &str, ready: impl Fn(&Self, Option<u64>) -> bool) -> Result<()> {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            ensure!(
                Instant::now() < deadline,
                "{phase}: timed out (nodes={}, rules={}, live={}, samples={})",
                self.nodes,
                self.rules,
                self.metrics.live().items.len(),
                self.times.len()
            );
            let event = match self.events.try_recv() {
                Ok(event) => event,
                Err(async_channel::TryRecvError::Empty) => {
                    thread::sleep(Duration::from_millis(2));
                    continue;
                }
                Err(e) => return Err(e.into()),
            };
            let mut completed = None;
            match event {
                Event::Core(status) => {
                    ensure!(!status.system && !status.tun && !status.tun_unknown);
                    self.core = status;
                }
                Event::State(s) => self.active = s.active,
                Event::Groups(groups) => {
                    if let Some(group) = groups.iter().find(|g| g.name == "Load") {
                        ensure!(group.now == "node0");
                        self.nodes = group.nodes.len();
                    }
                }
                Event::Rules(rows) => self.rules = rows.len(),
                Event::Traffic(t, live) => {
                    // Immediate polls can share a millisecond with a periodic one.
                    if self.times.last().is_some_and(|last| *last >= t) {
                        continue;
                    }
                    self.times.push(t);
                    self.metrics.observe(t, live);
                }
                Event::Done(ticket, Ok(())) => completed = Some(ticket),
                Event::Error(e) | Event::Done(_, Err(e)) => bail!("{phase}: {e}"),
                _ => {}
            }
            if ready(self, completed) {
                return Ok(());
            }
        }
    }

    fn run(&mut self, phase: &str, command: Command) -> Result<()> {
        let ticket = self.client.send(command)?;
        self.until(phase, |_, completed| completed == Some(ticket))
    }
}

// Each pair stays open across several polls. Establishing pairs in order
// avoids relying on the listen backlog or spawning one thread per socket.
fn tunnel(listener: &TcpListener, mixed: u16) -> Result<(TcpStream, TcpStream)> {
    let target = listener.local_addr()?;
    let mut client = TcpStream::connect_timeout(&(HOST, mixed).into(), IO_TIMEOUT)?;
    client.set_read_timeout(Some(IO_TIMEOUT))?;
    client.set_write_timeout(Some(IO_TIMEOUT))?;
    write!(
        client,
        "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n"
    )?;
    let mut lines = BufReader::new((&client).take(8192)).lines();
    ensure!(
        lines
            .next()
            .context("missing CONNECT response")??
            .contains(" 200 ")
    );
    while !lines
        .next()
        .context("truncated CONNECT response")??
        .is_empty()
    {}
    client.write_all(b"ping")?;
    let deadline = Instant::now() + IO_TIMEOUT;
    let (mut origin, peer) = loop {
        match listener.accept() {
            Ok(pair) => break pair,
            Err(e) if e.kind() == ErrorKind::WouldBlock && Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(1));
            }
            Err(e) => return Err(e).context("waiting for forwarded connection"),
        }
    };
    ensure!(peer.ip().is_loopback());
    origin.set_nonblocking(false)?;
    origin.set_read_timeout(Some(IO_TIMEOUT))?;
    origin.set_write_timeout(Some(IO_TIMEOUT))?;
    let mut ping = [0; 4];
    origin.read_exact(&mut ping)?;
    ensure!(&ping == b"ping");
    Ok((client, origin))
}

#[test]
#[ignore = "offline load acceptance requires engines/mihomo"]
fn subscription_and_connection_churn() -> Result<()> {
    jetclash::watchdog::libtest_entry()?;
    fs::create_dir_all("target/load-test")?;
    let root = tempfile::tempdir_in(fs::canonicalize("target/load-test")?)?;
    let listener = TcpListener::bind((HOST, 0))?;
    listener.set_nonblocking(true)?;
    let target = listener.local_addr()?.to_string();
    let (store, mut state) = Store::open(root.path().into())?;
    state.preferences.start_core = false;
    state.preferences.auto_restart = false;
    state.preferences.auto_check_update = false;
    state.preferences.auto_delay_minutes = 0;
    state.preferences.test_sites.clear();
    state.preferences.live_interval_ms = 250;
    state.network.mixed_port = TcpListener::bind((HOST, 0))?.local_addr()?.port();
    state.network.controller_secret = Uuid::new_v4().simple().to_string();
    state.network.builtins = false;
    state.network.extra_yaml = "find-process-mode: 'off'".into();
    ensure!(!state.network.allow_lan && !state.network.tun && !state.network.dns_enabled);
    store.save(&state)?;
    let initial = state.active;
    let path = root.path().join("Load.yaml");
    let yaml = subscription()?;
    fs::write(&path, &yaml)?;
    let (client, events, mut shutdown) = Worker::spawn(store, state.into())?;
    let mut host = Host {
        client,
        events,
        core: CoreStatus::default(),
        active: initial,
        nodes: 0,
        rules: 0,
        metrics: Metrics::default(),
        times: vec![],
    };
    host.run("start", Command::Start)?;
    let mixed = host.core.mixed;
    let controller = host.core.controller;
    ensure!(host.core.running && mixed != 0 && controller != 0 && mixed != controller);
    let start = Instant::now();
    host.run(
        "import and activate",
        Command::Import(Import::new(Input::File(path))),
    )?;
    let imported = start.elapsed();
    ensure!(host.active != initial && host.core.running && host.core.mixed == mixed);
    ensure!(host.rules == 0 && host.core.rule_count == RULES + 2);
    host.client.send(Command::Watch(Watch::Rules, true))?;
    host.until("lists", |h, _| h.nodes == NODES && h.rules == RULES + 2)?;
    eprintln!(
        "Mihomo {}: {} bytes, import+activate {imported:?}, lists ready {:?} from import ({} nodes, {} rules)",
        host.core.version,
        yaml.len(),
        start.elapsed(),
        host.nodes,
        host.rules
    );
    host.client.send(Command::Watch(Watch::Connections, true))?;
    let start = Instant::now();
    let baseline = host.times.len();
    let mut seen = HashSet::new();
    let mut previous = Vec::new();
    let payload = [42; 4096];
    for wave in 1..=WAVES {
        let mut pairs = (0..WIDTH)
            .map(|_| tunnel(&listener, mixed))
            .collect::<Result<Vec<_>>>()?;
        host.until("full wave", |h, _| h.metrics.live().items.len() == WIDTH)?;
        let mut current = HashSet::new();
        for row in &host.metrics.live().items {
            ensure!(
                row.destination == target && seen.insert(row.id.clone()),
                "unexpected connection"
            );
            current.insert(row.id.clone());
        }
        for _ in 0..3 {
            for (client, origin) in &mut pairs {
                origin.write_all(&payload)?;
                let mut received = [0; 4096];
                client.read_exact(&mut received)?;
                ensure!(received == payload);
            }
            let before = host.times.len();
            host.until("periodic sample", |h, _| h.times.len() > before)?;
            ensure!(host.metrics.live().items.len() == WIDTH);
        }
        ensure!(
            host.metrics.live().items.iter().all(|r| r.download > 0),
            "missing sampled payload in wave {wave}"
        );
        host.run("close all", Command::Close(None))?;
        host.until("drain", |h, _| h.metrics.live().items.is_empty())?;
        for (client, _) in &mut pairs {
            match client.read(&mut [0]) {
                Ok(0) => {}
                Err(e) if e.kind() == ErrorKind::ConnectionReset => {}
                other => bail!("expected tunnel shutdown, got {other:?}"),
            }
        }
        let history = &host.metrics.history;
        ensure!(history.len() == (wave * WIDTH).min(500));
        let retained: Vec<_> = history.iter().map(|r| r.id.clone()).collect();
        ensure!(
            retained[..WIDTH].iter().all(|id| current.remove(id)),
            "missing or duplicated closure in wave {wave}"
        );
        ensure!(
            retained[WIDTH..] == previous[..history.len() - WIDTH],
            "wrong eviction order in wave {wave}"
        );
        previous = retained;
    }
    let samples = &host.times[baseline..];
    let max_gap = samples
        .windows(2)
        .map(|ts| ts[1] - ts[0])
        .max()
        .context("insufficient samples")?;
    eprintln!(
        "{} tunnels, {WIDTH} simultaneous, {} payload bytes, {} samples at 250ms target, max gap {max_gap} ms, history {}, elapsed {:?}",
        seen.len(),
        seen.len() * 3 * payload.len(),
        samples.len(),
        previous.len(),
        start.elapsed()
    );
    host.metrics.clear_history();
    ensure!(host.metrics.history.is_empty());
    host.run("stop", Command::Stop)?;
    ensure!(!host.core.running);
    shutdown.stop();
    ensure!(!root.path().join("runtime/config.yaml").exists());
    for port in [mixed, controller] {
        TcpListener::bind((HOST, port)).with_context(|| format!("port {port} still held"))?;
    }
    let (_store, saved) = Store::open(root.path().into())?;
    ensure!(saved.active == host.active && saved.active().name == "Load");
    Ok(())
}
