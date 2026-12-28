//! JetClash owns the public-facing loopback sockets and every accepted flow.
//! Native Mihomo `tunnels` share a UDP NAT key across policies when an app
//! reuses its socket. A private VLESS stream per flow gives Mihomo a distinct
//! session ID and lets us revoke existing streams on pause or rollback.
//!
//! No host trust changes: each policy has its own ephemeral server identity,
//! trusted only by this client. Never send a target or payload on a failed
//! handshake, fall back to a direct connection, or expose credentials in a
//! profile, preview, log, or backup.
use super::{Endpoints, LOCAL, Network, Plan, config, unused};
use crate::data::PortForward;
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Map, Value, json};
use std::{
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    net::{IpAddr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
use tokio::{
    io::{self, AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpSocket, TcpStream, UdpSocket},
    runtime::Builder,
    sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc, oneshot},
    task::JoinSet,
    time::timeout,
};
use tokio_rustls::{
    TlsConnector,
    client::TlsStream,
    rustls::{ClientConfig, RootCertStore, crypto::aws_lc_rs, pki_types::ServerName},
};
use uuid::Uuid;

const OPEN: &str = msgid!("Could not open the forwarding port.");
const CONNECT: Duration = Duration::from_secs(3);
const UDP_IDLE: Duration = Duration::from_secs(90);
const MAX_FLOWS: usize = 256;
const QUEUED_BYTES: usize = 8 * 1024 * 1024;
const UDP_QUEUE: usize = 64;
// Mihomo's sing VLESS reader closes the stream on a frame larger than its buffer.
const MAX_UDP_PAYLOAD: usize = 16 * 1024;

/// Local admission drops since the previous report, across all UDP ports.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct UdpDrops {
    pub(super) oversized: u64,
    pub(super) saturated: u64,
}

#[derive(Default)]
struct UdpCounters {
    oversized: AtomicU64,
    saturated: AtomicU64,
}

#[derive(Clone, Default)]
pub(super) struct Gateways {
    policies: BTreeMap<String, Arc<Gateway>>,
    dns: Option<u16>,
    // Kept separate from the compiled profile so rollback can give the
    // listeners new identities without rerunning any profile scripts.
    pub(super) yaml: Arc<str>,
}

struct Gateway {
    port: u16,
    name: String,
    user: Uuid,
    connector: TlsConnector,
    config: Value,
    used: AtomicBool,
}

// Only for a specific port selected for the private bridge. An error
// allocating an ephemeral port (bind to zero) must propagate unchanged.
fn source_port_conflict(error: &io::Error) -> bool {
    // Winsock also reports WSAEACCES for excluded or exclusively held ports.
    #[cfg(windows)]
    if error.raw_os_error() == Some(10013) {
        return true;
    }
    error.kind() == io::ErrorKind::AddrInUse
}

// Mihomo's UDP loop detector compares the VLESS TCP peer's port with
// outbound UDP ports. Reject a collision before sending a request. This
// probe is best effort: another flow can open after the UDP bind closes.
fn udp_source(ports: impl IntoIterator<Item = u16>) -> io::Result<TcpSocket> {
    use std::net::UdpSocket as Datagram;

    let mut last = io::ErrorKind::AddrInUse.into();
    for (attempt, port) in ports.into_iter().enumerate() {
        let tcp = TcpSocket::new_v4()?;
        // TCP and UDP have independent ephemeral allocators. Alternate which
        // one picks the number and hold its bind until the other succeeds.
        let paired = if attempt % 2 == 0 {
            match tcp.bind((LOCAL, port).into()) {
                Ok(()) => Datagram::bind(tcp.local_addr()?).map(drop),
                Err(e) if port == 0 => return Err(e),
                Err(e) => Err(e),
            }
        } else {
            match Datagram::bind((LOCAL, port)) {
                Ok(udp) => tcp.bind(udp.local_addr()?),
                Err(e) if port == 0 => return Err(e),
                Err(e) => Err(e),
            }
        };
        match paired {
            Ok(()) => return Ok(tcp),
            Err(e) if source_port_conflict(&e) => last = e,
            Err(e) => return Err(e),
        }
    }
    Err(last)
}

impl Gateway {
    fn new(port: u16, proxy: &str) -> Result<Self> {
        let user = Uuid::new_v4();
        // This name is visible in the controller. Keep it independent of
        // the VLESS credential and unique to this listener's lifetime.
        let name = format!("jetclash-forward-{}", Uuid::new_v4().simple());
        let identity = rcgen::generate_simple_self_signed(vec![LOCAL.to_string()])?;
        let mut roots = RootCertStore::empty();
        roots.add(identity.cert.der().clone())?;
        let client = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let mut config = json!({
            "name": name,
            "type": "vless", "listen": LOCAL.to_string(), "port": port,
            "users": [{"username": "jetclash", "uuid": user}],
            "certificate": identity.cert.pem(),
            "private-key": identity.signing_key.serialize_pem(),
        });
        if !proxy.is_empty() {
            config["proxy"] = proxy.into();
        }
        Ok(Self {
            port,
            name,
            user,
            connector: TlsConnector::from(Arc::new(client)),
            config,
            used: AtomicBool::new(false),
        })
    }

    async fn connect(&self, udp: bool) -> Result<TlsStream<TcpStream>> {
        let addr = (LOCAL, self.port);
        let socket = if udp {
            udp_source([0; 16])?.connect(addr.into()).await?
        } else {
            TcpStream::connect(addr).await?
        };
        socket.set_nodelay(true)?;
        let name = ServerName::IpAddress(IpAddr::V4(LOCAL).into());
        Ok(self.connector.connect(name, socket).await?)
    }
}

impl Gateways {
    #[cfg(any(target_os = "macos", windows))]
    pub(super) fn bind_service(&self, doc: &mut Value) {
        if !self.policies.is_empty() {
            doc["listeners"] =
                Value::Array(self.policies.values().map(|g| g.config.clone()).collect());
        }
    }

    pub(super) fn prepare(
        net: &Network,
        endpoints: &Endpoints,
        map: &Map<String, Value>,
    ) -> Result<Self> {
        if net.active_forwards().next().is_none() {
            return Ok(Self::default());
        }
        Self::new(net, endpoints, config::dns_port(map)?)
    }

    fn new(net: &Network, endpoints: &Endpoints, dns: Option<u16>) -> Result<Self> {
        let mut policies = BTreeMap::<String, Arc<Gateway>>::new();
        let mut reserved = vec![endpoints.controller, endpoints.mixed];
        reserved.extend(dns);
        for entry in net.active_forwards() {
            if policies.contains_key(&entry.proxy) {
                continue;
            }
            // Mihomo binds new names before dropping old listeners. Give
            // every generation a free port, even for an unchanged policy.
            let port = unused(net, &reserved).context(OPEN)?;
            reserved.push(port);
            policies.insert(
                entry.proxy.clone(),
                Arc::new(Gateway::new(port, &entry.proxy)?),
            );
        }
        let listeners: Vec<_> = policies.values().map(|g| &g.config).collect();
        let mut yaml = config::yaml(&json!({"listeners": listeners}))?;
        if !yaml.ends_with('\n') {
            yaml.push('\n');
        }
        Ok(Self {
            policies,
            dns,
            yaml: yaml.into(),
        })
    }

    pub(super) fn used(&self) -> bool {
        self.policies
            .values()
            .any(|g| g.used.load(Ordering::Relaxed))
    }

    pub(super) fn rotate_used(&mut self, net: &Network, endpoints: &Endpoints) -> Result<()> {
        if self.used() {
            *self = Self::new(net, endpoints, self.dns)?;
        }
        Ok(())
    }

    async fn verify(&self) -> Result<()> {
        // A busy port alone is not proof of ownership. Authenticate each
        // private listener without making a request to any user's target.
        let mut checks = JoinSet::new();
        for gateway in self.policies.values() {
            let gateway = gateway.clone();
            checks.spawn(async move { gateway.connect(false).await.map(drop) });
        }
        while let Some(result) = checks.join_next().await {
            result??;
        }
        Ok(())
    }

    pub(super) fn used_inbounds(&self) -> BTreeMap<String, u16> {
        self.policies
            .values()
            .filter(|g| g.used.load(Ordering::Relaxed))
            .map(|g| (g.name.clone(), g.port))
            .collect()
    }
}

// A core dial can finish after the owner has joined the old IO thread and
// confirmed an empty snapshot. Keep only the public inbound identifiers for
// a bounded series of follow-up checks, scoped to this running process.
#[derive(Default)]
pub(super) struct Retired {
    batches: VecDeque<Retirement>,
    next: Option<Instant>,
    pub(super) lifetime: Arc<()>,
}

struct Retirement {
    until: Instant,
    final_attempts: u8,
    inbounds: BTreeMap<String, u16>,
}

impl Retired {
    const WINDOW: Duration = Duration::from_secs(12);
    const MAX_BATCHES: usize = 64;
    const FINAL_ATTEMPTS: u8 = 5;

    pub(super) fn record(&mut self, inbounds: BTreeMap<String, u16>, now: Instant) {
        if inbounds.is_empty() {
            return;
        }
        if self.batches.len() == Self::MAX_BATCHES {
            self.batches.pop_front();
        }
        self.batches.push_back(Retirement {
            until: now + Self::WINDOW,
            final_attempts: 0,
            inbounds,
        });
        self.next.get_or_insert(now + Duration::from_millis(250));
    }

    pub(super) fn due(&mut self, now: Instant) -> Option<BTreeMap<String, u16>> {
        if now < self.next? {
            return None;
        }
        // Expiry requires an acknowledged empty scan. A full queue or failed
        // request consumes one attempt, including after a long app suspension.
        self.batches
            .retain(|b| b.final_attempts < Self::FINAL_ATTEMPTS);
        let mut inbounds = BTreeMap::new();
        for batch in &mut self.batches {
            if now >= batch.until {
                batch.final_attempts += 1;
            }
            inbounds.extend(batch.inbounds.clone());
        }
        self.next = (!self.batches.is_empty()).then_some(now + Duration::from_secs(1));
        (!inbounds.is_empty()).then_some(inbounds)
    }

    pub(super) fn confirmed_empty(&mut self, started: Instant) {
        self.batches.retain(|batch| batch.until > started);
        if self.batches.is_empty() {
            self.next = None;
        }
    }
}

struct Route {
    gateway: Arc<Gateway>,
    request: Vec<u8>,
    udp: bool,
}

impl Route {
    fn new(gateway: Arc<Gateway>, item: &PortForward, udp: bool) -> Result<Self> {
        // VLESS v0, no extensions, one fixed destination per stream. Keep
        // domain resolution inside Mihomo, including for rule-based routes.
        let mut request = vec![0];
        request.extend(gateway.user.as_bytes());
        request.extend([0, if udp { 2 } else { 1 }]);
        request.extend(item.target_port.to_be_bytes());
        let host = item.host()?;
        match host.trim_matches(['[', ']']).parse::<IpAddr>() {
            Ok(IpAddr::V4(ip)) => {
                request.push(1);
                request.extend(ip.octets());
            }
            Ok(IpAddr::V6(ip)) => {
                request.push(3);
                request.extend(ip.octets());
            }
            Err(_) => {
                request.extend([2, u8::try_from(host.len())?]);
                request.extend(host.as_bytes());
            }
        }
        Ok(Self {
            gateway,
            request,
            udp,
        })
    }

    async fn open(&self) -> Result<TlsStream<TcpStream>> {
        timeout(CONNECT, async {
            let mut stream = self.gateway.connect(self.udp).await?;
            // Readiness probes never set this flag. After the thread is joined
            // it tells the owner exactly which listeners could have trackers.
            self.gateway.used.store(true, Ordering::Relaxed);
            stream.write_all(&self.request).await?;
            stream.flush().await?;
            Ok(stream)
        })
        .await?
    }
}

async fn response(reader: &mut (impl io::AsyncRead + Unpin)) -> Result<()> {
    let mut header = [0; 2];
    reader.read_exact(&mut header).await?;
    ensure!(header == [0, 0], "Unexpected local forwarding response");
    Ok(())
}

async fn tcp_stream(route: Arc<Route>, mut local: TcpStream) -> Result<()> {
    let mut bridge = route.open().await?;
    let (mut source, mut reply) = local.split();
    let (mut remote, mut request) = io::split(&mut bridge);
    // The response header arrives with the first reply. Support both
    // client-first and server-first protocols, including TCP half-closes.
    let send = async {
        io::copy(&mut source, &mut request).await?;
        request.shutdown().await?;
        Ok::<_, anyhow::Error>(())
    };
    let receive = async {
        response(&mut remote).await?;
        io::copy(&mut remote, &mut reply).await?;
        reply.shutdown().await?;
        Ok::<_, anyhow::Error>(())
    };
    tokio::try_join!(send, receive)?;
    Ok(())
}

struct Packet {
    bytes: Vec<u8>,
    _budget: OwnedSemaphorePermit,
}

async fn udp_stream(
    route: Arc<Route>,
    socket: Arc<UdpSocket>,
    peer: SocketAddr,
    packets: mpsc::Receiver<Packet>,
) -> Result<()> {
    relay_packets(route.open().await?, packets, &socket, peer).await
}

async fn relay_packets(
    mut bridge: impl io::AsyncRead + io::AsyncWrite + Unpin,
    mut packets: mpsc::Receiver<Packet>,
    socket: &UdpSocket,
    peer: SocketAddr,
) -> Result<()> {
    let (mut remote, mut request) = io::split(&mut bridge);
    let activity = Notify::new();
    let send = async {
        while let Some(packet) = packets.recv().await {
            let size = u16::try_from(packet.bytes.len())?;
            timeout(CONNECT, async {
                request.write_u16(size).await?;
                request.write_all(&packet.bytes).await?;
                request.flush().await
            })
            .await??;
            activity.notify_one();
        }
        Ok(())
    };
    let receive = async {
        response(&mut remote).await?;
        let mut bytes = Vec::new();
        loop {
            let size = remote.read_u16().await?;
            bytes.resize(usize::from(size), 0);
            remote.read_exact(&mut bytes).await?;
            timeout(CONNECT, socket.send_to(&bytes, peer)).await??;
            activity.notify_one();
        }
    };
    // Keep both framed transfers alive while resetting the idle timer. A
    // select that cancels a partial read_u16 or write_all would lose framing.
    let idle = async { while timeout(UDP_IDLE, activity.notified()).await.is_ok() {} };
    tokio::select! {
        result = send => result,
        result = receive => result,
        () = idle => Ok(()),
    }
}

// A reset from a single peer (including Windows UDP ICMP errors) is not
// a failure of the listener. Back off on resource pressure without blocking
// other sockets, and let a permanently invalid listener fail verification.
async fn received<T>(result: io::Result<T>) -> io::Result<Option<T>> {
    use io::ErrorKind;
    let error = match result {
        Ok(value) => return Ok(Some(value)),
        Err(e) => e,
    };
    let delay = match error.kind() {
        ErrorKind::Interrupted
        | ErrorKind::WouldBlock
        | ErrorKind::ConnectionAborted
        | ErrorKind::ConnectionReset
        | ErrorKind::ConnectionRefused
        | ErrorKind::TimedOut
        | ErrorKind::HostUnreachable
        | ErrorKind::NetworkUnreachable
        | ErrorKind::NetworkDown => 5,
        ErrorKind::OutOfMemory => 125,
        #[cfg(unix)]
        _ if matches!(
            error.raw_os_error(),
            Some(libc::EMFILE | libc::ENFILE | libc::ENOBUFS)
        ) =>
        {
            125
        }
        #[cfg(windows)]
        // WSAEMFILE / WSAENOBUFS
        _ if matches!(error.raw_os_error(), Some(10024 | 10055)) => 125,
        _ => return Err(error),
    };
    tokio::time::sleep(Duration::from_millis(delay)).await;
    Ok(None)
}

#[derive(Default)]
pub(super) struct Listeners {
    // Fields drop in declaration order: join the worker before releasing ports.
    pub(super) server: Option<Server>,
    udp: HashMap<u16, std::net::UdpSocket>,
    staged: HashSet<u16>,
}

impl Listeners {
    pub(super) fn stage(&mut self, network: &Network) -> Result<()> {
        let mut desired = HashSet::new();
        let mut added = HashMap::new();
        for (port, transport) in super::forward_sockets(network) {
            if transport != "udp" {
                continue;
            }
            ensure!(desired.insert(port), msgid!("Invalid or duplicate port."));
            if self.udp.contains_key(&port) {
                continue;
            }
            let socket = match std::net::UdpSocket::bind((LOCAL, port)) {
                Ok(socket) => socket,
                Err(e) if e.kind() == io::ErrorKind::AddrInUse => {
                    bail!(msgid!("Port already in use."))
                }
                Err(_) => bail!(OPEN),
            };
            socket
                .set_nonblocking(true)
                .map_err(|_| anyhow::anyhow!(OPEN))?;
            added.insert(port, socket);
        }
        self.server = None;
        self.udp.extend(added);
        self.staged = desired;
        Ok(())
    }

    // A rejected pause, move or deletion must be able to restore the original
    // binding even if another program tries to claim it during persistence.
    pub(super) fn commit(&mut self) {
        self.udp.retain(|port, _| self.staged.contains(port));
    }

    pub(super) fn clone_udp(&self, port: u16) -> Result<std::net::UdpSocket> {
        self.udp
            .get(&port)
            .context(OPEN)?
            .try_clone()
            .map_err(|_| anyhow::anyhow!(OPEN))
    }

    pub(super) fn prepare(&mut self, plan: &Plan) -> Result<()> {
        ensure!(self.server.is_none(), OPEN);
        self.server = Server::prepare(plan, self)?;
        Ok(())
    }

    fn drain_udp(&self) -> Result<()> {
        if self.staged.is_empty() {
            return Ok(());
        }
        let mut bytes = vec![0; 65536];
        for port in &self.staged {
            let socket = self.udp.get(port).context(OPEN)?;
            drain_queue(|| socket.recv_from(&mut bytes).map(drop))?;
        }
        Ok(())
    }
}

// A continuous sender must not stall the control thread or pass an old
// backlog to the next route. Only WouldBlock establishes an empty queue.
fn drain_queue(mut receive: impl FnMut() -> io::Result<()>) -> Result<()> {
    use io::ErrorKind;
    for _ in 0..4096 {
        let Err(error) = receive() else { continue };
        match error.kind() {
            ErrorKind::WouldBlock => return Ok(()),
            ErrorKind::Interrupted | ErrorKind::ConnectionReset | ErrorKind::ConnectionRefused => {}
            _ => bail!(OPEN),
        }
    }
    bail!(OPEN)
}

enum Socket {
    Tcp(TcpListener, Arc<Route>),
    Udp(Arc<UdpSocket>, Arc<Route>),
}

impl Socket {
    async fn prepare(plan: &Plan, listeners: &Listeners) -> Result<Vec<Self>> {
        let mut sockets = Vec::new();
        for item in plan.net.active_forwards() {
            let gateway = plan.gateways.policies.get(&item.proxy).context(OPEN)?;
            for &transport in item.protocol.transports() {
                let addr = (LOCAL, item.local_port);
                let udp = transport == "udp";
                let route = Arc::new(Route::new(gateway.clone(), item, udp)?);
                sockets.push(if udp {
                    let socket = listeners.clone_udp(item.local_port)?;
                    Self::Udp(Arc::new(UdpSocket::from_std(socket)?), route)
                } else {
                    Self::Tcp(TcpListener::bind(addr).await?, route)
                });
            }
        }
        timeout(CONNECT, plan.gateways.verify()).await??;
        // Clones share kernel queues, including attempts under a rejected policy.
        listeners.drain_udp()?;
        Ok(sockets)
    }

    async fn serve(
        self,
        slots: Arc<Semaphore>,
        budget: Arc<Semaphore>,
        drops: Arc<UdpCounters>,
    ) -> Result<()> {
        match self {
            Self::Tcp(listener, route) => loop {
                let Some((client, peer)) = received(listener.accept().await).await? else {
                    continue;
                };
                if !peer.ip().is_loopback() {
                    continue;
                }
                let Ok(slot) = slots.clone().try_acquire_owned() else {
                    continue;
                };
                let route = route.clone();
                tokio::spawn(async move {
                    let _slot = slot;
                    let _ = tcp_stream(route, client).await;
                });
            },
            Self::Udp(socket, route) => {
                let mut clients = HashMap::<SocketAddr, mpsc::Sender<Packet>>::new();
                // Receive whole datagrams, avoiding silent truncation or WSAEMSGSIZE.
                let mut bytes = vec![0; 65536];
                loop {
                    let Some((len, peer)) = received(socket.recv_from(&mut bytes).await).await?
                    else {
                        continue;
                    };
                    if !peer.ip().is_loopback() {
                        continue;
                    }
                    if len > MAX_UDP_PAYLOAD {
                        drops.oversized.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    let Ok(permit) = budget.clone().try_acquire_many_owned(len as u32) else {
                        drops.saturated.fetch_add(1, Ordering::Relaxed);
                        continue;
                    };
                    if clients.get(&peer).is_none_or(mpsc::Sender::is_closed) {
                        clients.retain(|_, tx| !tx.is_closed());
                        let Ok(slot) = slots.clone().try_acquire_owned() else {
                            drops.saturated.fetch_add(1, Ordering::Relaxed);
                            continue;
                        };
                        let (tx, rx) = mpsc::channel(UDP_QUEUE);
                        clients.insert(peer, tx);
                        let (route, socket) = (route.clone(), socket.clone());
                        tokio::spawn(async move {
                            let _slot = slot;
                            let _ = udp_stream(route, socket, peer, rx).await;
                        });
                    }
                    // Reserve before copying: a full queue only drops this packet.
                    let Ok(entry) = clients[&peer].try_reserve() else {
                        drops.saturated.fetch_add(1, Ordering::Relaxed);
                        continue;
                    };
                    entry.send(Packet {
                        bytes: bytes[..len].to_vec(),
                        _budget: permit,
                    });
                }
            }
        }
    }
}

struct Pause {
    ready: std::sync::mpsc::SyncSender<()>,
    resume: oneshot::Receiver<()>,
}

/// One bounded, on-demand IO thread per live core. Prepared sockets stay
/// dormant until the control worker has committed the state on disk.
pub(super) struct Server {
    drops: Arc<UdpCounters>,
    activate: Option<oneshot::Sender<()>>,
    control: Option<mpsc::Sender<Pause>>,
    handle: Option<JoinHandle<()>>,
}

impl Server {
    fn prepare(plan: &Plan, listeners: &Listeners) -> Result<Option<Self>> {
        if plan.gateways.policies.is_empty() {
            return Ok(None);
        }
        let runtime = Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()?;
        let sockets = runtime
            .block_on(Socket::prepare(plan, listeners))
            .map_err(|_| anyhow::anyhow!(OPEN))?;
        let (activate, start) = oneshot::channel();
        let (control, mut commands) = mpsc::channel::<Pause>(1);
        let drops = Arc::new(UdpCounters::default());
        let counters = drops.clone();
        let handle = thread::Builder::new()
            .name("jet-forwards".into())
            .spawn(move || {
                if start.blocking_recv().is_err() {
                    return;
                }
                let slots = Arc::new(Semaphore::new(MAX_FLOWS));
                let budget = Arc::new(Semaphore::new(QUEUED_BYTES));
                let mut listeners = JoinSet::new();
                for socket in sockets {
                    listeners.spawn_on(
                        socket.serve(slots.clone(), budget.clone(), counters.clone()),
                        runtime.handle(),
                    );
                }
                while let Some(pause) = runtime.block_on(async {
                    tokio::select! {
                        cmd = commands.recv() => cmd,
                        _ = listeners.join_next() => None,
                    }
                }) {
                    // Outside block_on a current-thread runtime runs no tasks.
                    // Even established flows and pending TLS opens stay parked
                    // until the serial worker confirms the new route.
                    if pause.ready.send(()).is_err() || pause.resume.blocking_recv().is_err() {
                        break;
                    }
                }
            })?;
        Ok(Some(Self {
            drops,
            activate: Some(activate),
            control: Some(control),
            handle: Some(handle),
        }))
    }

    pub(super) fn take_udp_drops(&self) -> UdpDrops {
        UdpDrops {
            oversized: self.drops.oversized.swap(0, Ordering::Relaxed),
            saturated: self.drops.saturated.swap(0, Ordering::Relaxed),
        }
    }

    pub(super) fn suspend(&mut self) -> Result<()> {
        ensure!(self.activate.is_none(), OPEN);
        let (ready, ack) = std::sync::mpsc::sync_channel(1);
        let (tx, resume) = oneshot::channel();
        self.control
            .as_ref()
            .context(OPEN)?
            .try_send(Pause { ready, resume })
            .map_err(|_| anyhow::anyhow!(OPEN))?;
        self.activate = Some(tx);
        ack.recv_timeout(CONNECT).context(OPEN)
    }

    pub(super) fn activate(&mut self) {
        if let Some(tx) = self.activate.take() {
            let _ = tx.send(());
        }
    }

    pub(super) fn check(&self) -> Result<()> {
        if self.handle.as_ref().is_none_or(JoinHandle::is_finished) {
            bail!(OPEN);
        }
        Ok(())
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.activate.take();
        self.control.take();
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

#[cfg(test)]
#[path = "forwarding/tests.rs"]
mod admission_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::ErrorKind;
    use tokio::time::{Instant, sleep};

    #[tokio::test(start_paused = true)]
    async fn transient_errors_do_not_revoke_other_listeners() -> Result<()> {
        let since = Instant::now();
        for kind in [
            ErrorKind::ConnectionAborted,
            ErrorKind::ConnectionReset,
            ErrorKind::Interrupted,
            ErrorKind::OutOfMemory,
        ] {
            assert!(received::<()>(Err(kind.into())).await?.is_none());
        }
        assert_eq!(received(Ok(42)).await?, Some(42));
        assert!(since.elapsed() >= Duration::from_millis(50));
        let fatal = received::<()>(Err(ErrorKind::InvalidInput.into())).await;
        assert_eq!(fatal.unwrap_err().kind(), ErrorKind::InvalidInput);
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn downstream_packets_keep_the_session_active_until_both_sides_go_idle() -> Result<()> {
        let (bridge, mut core) = io::duplex(64);
        let (client, packets) = mpsc::channel(1);
        let socket = UdpSocket::bind((LOCAL, 0)).await?;
        socket.writable().await?;
        let rx = std::net::UdpSocket::bind((LOCAL, 0))?;
        rx.set_read_timeout(Some(Duration::from_secs(1)))?;
        let peer = rx.local_addr()?;
        let session =
            tokio::spawn(async move { relay_packets(bridge, packets, &socket, peer).await });
        core.write_all(&[0, 0]).await?;
        for n in 0..4 {
            sleep(UDP_IDLE * 2 / 3).await;
            assert!(!session.is_finished(), "active downstream session expired");
            core.write_all(&[0, 1, n]).await?;
            tokio::task::yield_now().await;
            let mut buf = [0; 2];
            assert_eq!(rx.recv(&mut buf)?, 1);
            assert_eq!(buf[0], n);
        }
        timeout(UDP_IDLE + Duration::from_secs(1), session).await???;
        assert!(client.is_closed());
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_udp_write_releases_the_queued_byte_budget() -> Result<()> {
        let budget = Arc::new(Semaphore::new(128));
        let (bridge, _stalled) = io::duplex(4);
        let (client, packets) = mpsc::channel(1);
        assert!(
            client
                .try_send(Packet {
                    bytes: vec![1; 128],
                    _budget: budget.clone().try_acquire_many_owned(128)?,
                })
                .is_ok()
        );
        let socket = UdpSocket::bind((LOCAL, 0)).await?;
        let relay = relay_packets(bridge, packets, &socket, socket.local_addr()?);
        assert!(timeout(CONNECT * 2, relay).await?.is_err());
        assert!(client.is_closed());
        assert_eq!(budget.available_permits(), 128);
        Ok(())
    }
}
