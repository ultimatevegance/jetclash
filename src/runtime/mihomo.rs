//! One owner for the managed Mihomo process and the optional host proxy.
//! All methods run on the serialized control worker, never on GPUI's thread.
use super::{
    config::{self, Endpoints},
    log::{self, Record},
    pac::Pac,
    update::{self, Engine},
};
use crate::{
    controller::Controller,
    data::{Mode, Network, Profile, State, private_dir},
    system_proxy::{SystemProxy, manual_bypass},
    watchdog::Managed,
};
use anyhow::{Context, Result, bail, ensure};
use std::{
    collections::BTreeMap,
    env, fs,
    io::{Seek, Write},
    net::{Ipv4Addr, TcpListener, TcpStream, UdpSocket},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{Arc, mpsc::Receiver},
    thread,
    time::{Duration, Instant},
};
use uuid::Uuid;

mod dns;
mod file;
mod forwarding;
#[cfg(any(target_os = "macos", windows))]
mod providers;
#[cfg(any(target_os = "macos", windows))]
pub(crate) use providers::ProviderTransfers;
mod routing;
#[cfg(any(target_os = "macos", target_os = "linux", windows))]
mod tunnel;

#[cfg(not(any(target_os = "macos", windows)))]
type Process = Managed;

#[cfg(any(target_os = "macos", windows))]
enum Process {
    Local(Managed),
    Service(jetclash_tun::hosted::Access),
}

#[cfg(any(target_os = "macos", windows))]
impl Process {
    fn id(&self) -> u32 {
        match self {
            Self::Local(child) => child.id(),
            Self::Service(access) => access.pid(),
        }
    }

    fn try_wait(&mut self) -> std::io::Result<Option<()>> {
        match self {
            Self::Local(child) => Ok(child.try_wait()?.map(|_| ())),
            Self::Service(access) if access.exited() => Ok(Some(())),
            Self::Service(access) if access.alive() => Ok(None),
            Self::Service(_) => Err(std::io::Error::other("Service core exit unconfirmed")),
        }
    }

    fn stop(&mut self) -> Result<()> {
        match self {
            Self::Local(child) => child.stop(),
            Self::Service(access) => {
                // release_tunnel owns the stop transaction. Dropping controller
                // references cannot stop the process or prove its exit.
                ensure!(access.exited(), "Service core exit unconfirmed");
                Ok(())
            }
        }
    }
}

enum Target {
    Local,
    #[cfg(any(target_os = "macos", target_os = "linux", windows))]
    Tunnel(tunnel::Binding),
}

#[cfg(any(target_os = "macos", target_os = "linux", windows))]
type Lease = tunnel::Lease;
#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
type Lease = std::convert::Infallible;

// Losing the last device handle triggers cleanup, but is not a receipt. Keep
// this distinction through every layer of startup and rollback, including
// failures that also stopped the process or restored the ordinary proxy.
#[derive(Debug)]
enum UnconfirmedTun {
    General,
    #[cfg(target_os = "macos")]
    OriginalDns,
}

impl std::fmt::Display for UnconfirmedTun {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(msgid!(
            "Could not confirm TUN cleanup. Check the core, system proxy, routes and DNS."
        ))
    }
}

fn stop_result(restored: Result<()>, stopped: Result<()>, released: Result<()>) -> Result<()> {
    let process = match (restored, stopped) {
        (Err(proxy), Err(core)) => {
            Err(core.context(format!("System proxy restore failed: {proxy:#}")))
        }
        (Err(error), _) | (_, Err(error)) => Err(error),
        (Ok(()), Ok(())) => Ok(()),
    };
    match (process, released) {
        (result, Ok(())) => result,
        #[cfg(target_os = "macos")]
        (Ok(()), Err(cleanup)) if cleanup.is::<jetclash_tun::hosted::DnsNotRestored>() => {
            Err(cleanup.context(UnconfirmedTun::OriginalDns))
        }
        (Ok(()), Err(cleanup)) => Err(cleanup.context(UnconfirmedTun::General)),
        (Err(other), Err(cleanup)) => Err(cleanup
            .context(format!("{other:#}"))
            .context(UnconfirmedTun::General)),
    }
}

const LOCAL: Ipv4Addr = Ipv4Addr::LOCALHOST;
const PORT_SETTLE: Duration = Duration::from_millis(1500);
const PORT_POLL: Duration = Duration::from_millis(40);
const DNS_UNAVAILABLE: &str =
    msgid!("DNS listener unavailable. Check the address and both TCP and UDP ports.");
const GEO: &[&str] = &["Country.mmdb", "geoip.dat", "geosite.dat"];

/// Resolve the supervisor's launch receipt or the original packaged engine.
/// Neither PATH nor imported configuration can supply an executable.
pub(crate) fn resources(root: &Path) -> Result<(PathBuf, PathBuf)> {
    let (bin, assets) = bundled_resources()?;
    Ok((update::watchdog(root, bin)?, assets))
}

fn bundled_resources() -> Result<(PathBuf, PathBuf)> {
    let exe = env::current_exe()?;
    // macOS may return the path used to launch a symlink. Look up Mihomo
    // and GeoData in the real installation, never beside the alias.
    #[cfg(target_os = "macos")]
    let exe = exe.canonicalize()?;
    let bin = exe.parent().context("Missing application directory")?;
    let name = format!("mihomo{}", env::consts::EXE_SUFFIX);
    #[cfg(target_os = "macos")]
    if bin.ends_with("Contents/MacOS") {
        return Ok((
            bin.join(&name),
            bin.join("../Resources/engines").canonicalize()?,
        ));
    }
    let adjacent = bin.join("engines");
    if adjacent.join(&name).is_file() {
        return Ok((adjacent.join(name), adjacent));
    }
    #[cfg(target_os = "linux")]
    if bin == Path::new("/usr/lib/jetclash") {
        return Ok((bin.join(&name), bin.join("engines")));
    }
    let project = Path::new(env!("CARGO_MANIFEST_DIR"));
    if cfg!(debug_assertions) || cfg!(test) || bin.starts_with(project.join("target")) {
        let assets = project.join("engines");
        return Ok((assets.join(name), assets));
    }
    bail!(msgid!("Bundled Mihomo is missing"))
}

fn stage_data(root: &Path) -> Result<(PathBuf, PathBuf)> {
    let (bin, assets) = bundled_resources()?;
    ensure!(bin.is_file(), msgid!("Run scripts/prepare-engines.py"));
    let dir = root.join("runtime");
    ensure!(!dir.is_symlink(), "Runtime folder must not be a link");
    private_dir(&dir)?;
    for name in GEO {
        let file = dir.join(name);
        ensure!(!file.is_symlink(), "Unexpected GeoData link");
        if !file.is_file() || file.metadata()?.len() == 0 {
            let mut temp = tempfile::NamedTempFile::new_in(&dir)?;
            std::io::copy(
                &mut fs::File::open(assets.join(name))
                    .with_context(|| format!("Missing {name}"))?,
                &mut temp,
            )?;
            temp.persist(&file).map_err(|e| e.error)?;
        }
    }
    Ok((bin, dir.canonicalize()?))
}

/// Validation and launch must see the same managed settings. Mihomo also
/// accepts a complete configuration, controller overrides and hooks via env.
pub(crate) fn engine_process(bin: &Path, dir: &Path, path: &Path) -> Command {
    let mut cmd = Command::new(bin);
    cmd.current_dir(dir);
    // Mihomo appends `/` to data paths, which Windows verbatim paths reject.
    // Simplify only the arguments and only when the paths remain equivalent.
    #[cfg(windows)]
    let (dir, path) = (dunce::simplified(dir), dunce::simplified(path));
    cmd.arg("-d")
        .arg(dir)
        .arg("-f")
        .arg(path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for name in [
        "SKIP_SAFE_PATH_CHECK",
        "SAFE_PATHS",
        "DISABLE_LOOPBACK_DETECTOR",
        "CLASH_HOME_DIR",
        "CLASH_CONFIG_FILE",
        "CLASH_CONFIG_STRING",
        "CLASH_AGE_SECRET_KEY",
        "CLASH_OVERRIDE_EXTERNAL_UI_DIR",
        "CLASH_OVERRIDE_EXTERNAL_CONTROLLER",
        "CLASH_OVERRIDE_EXTERNAL_CONTROLLER_TLS",
        "CLASH_OVERRIDE_EXTERNAL_CONTROLLER_UNIX",
        "CLASH_OVERRIDE_EXTERNAL_CONTROLLER_PIPE",
        "CLASH_OVERRIDE_EXTERNAL_CONTROLLER_ROUTING_MARK",
        "CLASH_OVERRIDE_SECRET",
        "CLASH_POST_UP",
        "CLASH_POST_DOWN",
    ] {
        cmd.env_remove(name);
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::process::CommandExt;
        // SAFETY: only a direct prctl syscall and errno access between fork
        // and exec. Scope this to Mihomo; pkexec must still be able to prompt.
        unsafe {
            cmd.pre_exec(|| {
                if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0 {
                    Ok(())
                } else {
                    Err(std::io::Error::last_os_error())
                }
            });
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x08000000);
    }
    cmd
}

#[cfg(unix)]
fn check_engine_permissions(path: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    super::startup::require_desktop_user()?;
    let metadata = fs::symlink_metadata(path)?;
    ensure!(
        metadata.is_file() && metadata.mode() & 0o6022 == 0,
        "Unsafe managed engine permissions"
    );
    Ok(())
}

fn terminate(child: &mut Child) -> Result<()> {
    if child.try_wait()?.is_some() {
        return Ok(());
    }
    #[cfg(unix)]
    {
        use nix::{
            sys::signal::{Signal, kill},
            unistd::Pid,
        };
        if let Ok(pid) = i32::try_from(child.id()) {
            let _ = kill(Pid::from_raw(pid), Signal::SIGTERM);
        }
        let start = Instant::now();
        while start.elapsed() < Duration::from_millis(1300) {
            if child.try_wait()?.is_some() {
                return Ok(());
            }
            thread::sleep(Duration::from_millis(12));
        }
    }
    if child.try_wait()?.is_none() {
        child.kill()?;
    }
    child.wait()?;
    Ok(())
}

fn available(port: u16, udp: bool) -> bool {
    TcpListener::bind((LOCAL, port)).is_ok() && (!udp || UdpSocket::bind((LOCAL, port)).is_ok())
}

#[derive(Debug, PartialEq, Eq)]
struct PortInUse(u16);

impl std::fmt::Display for PortInUse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Port already in use: {}", self.0)
    }
}

impl std::error::Error for PortInUse {}

fn unused(n: &Network, avoid: &[u16]) -> Result<u16> {
    let free = |port: u16| {
        !avoid.contains(&port)
            && !n.ports().any(|p| p == port)
            && !n.active_forwards().any(|f| f.target_port == port)
    };
    for _ in 0..32 {
        let port = TcpListener::bind((LOCAL, 0))?.local_addr()?.port();
        if free(port) && UdpSocket::bind((LOCAL, port)).is_ok() {
            return Ok(port);
        }
    }
    for _ in 0..32 {
        let port = UdpSocket::bind((LOCAL, 0))?.local_addr()?.port();
        if free(port) && TcpListener::bind((LOCAL, port)).is_ok() {
            return Ok(port);
        }
    }
    bail!(msgid!("No available local port"))
}

// This is only a non-disruptive preflight. Readiness requires actual socket
// ownership and an authenticated stream to the core, without touching targets.
fn forward_sockets(net: &Network) -> impl Iterator<Item = (u16, &'static str)> {
    net.active_forwards().flat_map(|item| {
        item.protocol
            .transports()
            .iter()
            .map(|&transport| (item.local_port, transport))
    })
}

fn bound(port: u16, transport: &str) -> Result<bool> {
    let probe = match transport {
        "tcp" => TcpListener::bind((LOCAL, port)).map(drop),
        "udp" => UdpSocket::bind((LOCAL, port)).map(drop),
        _ => unreachable!("unknown forward transport"),
    };
    match probe {
        Ok(()) => Ok(false),
        Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => Ok(true),
        Err(_) => bail!(msgid!("Could not open the forwarding port.")),
    }
}

fn preflight_forwards(net: &Network, old: Option<&Network>) -> Result<()> {
    for (port, transport) in forward_sockets(net) {
        let held = old.is_some_and(|n| forward_sockets(n).any(|s| s == (port, transport)));
        ensure!(
            held || !bound(port, transport)?,
            msgid!("Port already in use.")
        );
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum Replay {
    Profile,
    Engine,
    Exact,
}

impl Replay {
    fn for_change(approval: Option<&crate::rules::Approval>) -> Self {
        if approval.is_some() {
            Self::Exact
        } else {
            Self::Profile
        }
    }
}

#[derive(Clone)]
struct Plan {
    bin: PathBuf,
    root: PathBuf,
    engine: Engine,
    dir: PathBuf,
    net: Network,
    endpoints: Endpoints,
    dns: Option<dns::Listener>,
    yaml: Arc<str>,
    #[cfg(any(target_os = "macos", windows))]
    hosted: Option<Arc<serde_json::Value>>,
    #[cfg(any(target_os = "macos", windows))]
    feeds: providers::Feeds,
    gateways: forwarding::Gateways,
    rules: crate::rules::RulePlan,
    selected: BTreeMap<String, String>,
    global_default: Option<String>,
    global_visited: bool,
    // A replay needs the exact selector even when nobody has chosen GLOBAL.
    global_snapshot_only: bool,
}

impl Plan {
    fn endpoints(n: &Network, old: Option<&Plan>, dns: Option<u16>) -> Result<Endpoints> {
        let dns = dns.unwrap_or(0);
        let mixed = match old {
            Some(old)
                if n.mixed_port == old.net.mixed_port
                    && !n.ports().skip(1).any(|p| p == old.endpoints.mixed) =>
            {
                old.endpoints.mixed
            }
            None if !available(n.mixed_port, true) => unused(n, &[dns])?,
            _ => n.mixed_port,
        };
        let controller = match n.controller_port {
            Some(user) => user,
            None => match old {
                Some(old)
                    if old.net.controller_port.is_none()
                        && !n.ports().any(|p| p == old.endpoints.controller)
                        && mixed != old.endpoints.controller =>
                {
                    old.endpoints.controller
                }
                _ => unused(n, &[mixed, dns])?,
            },
        };
        let secret = if !n.controller_secret.is_empty() {
            n.controller_secret.clone()
        } else if let Some(old) = old
            .filter(|p| p.endpoints.controller == controller && p.net.controller_secret.is_empty())
        {
            old.endpoints.secret.clone()
        } else {
            Uuid::new_v4().simple().to_string()
        };
        Ok(Endpoints {
            mixed,
            controller,
            secret,
        })
    }

    fn build(
        root: &Path,
        state: &State,
        profile: &Profile,
        old: Option<&Plan>,
        target: Target,
        recovery: Option<Engine>,
        approval: Option<&crate::rules::Approval>,
    ) -> Result<Self> {
        state.validate()?;
        let n = &state.network;
        let authorized = match &target {
            Target::Local => false,
            #[cfg(any(target_os = "macos", target_os = "linux", windows))]
            Target::Tunnel(_) => true,
        };
        ensure!(n.tun == authorized, "Missing TUN authorization");
        if let Some(old) = old {
            // Automatically chosen ports are not part of Network::ports().
            // A new tunnel must not displace an authenticated live endpoint.
            ensure!(
                !n.active_forwards().any(|f| {
                    f.local_port == old.endpoints.mixed || f.local_port == old.endpoints.controller
                }),
                msgid!("Port already in use.")
            );
        }
        let (bin, dir) = stage_data(root)?;
        #[cfg(any(target_os = "macos", target_os = "linux", windows))]
        let tunnel_target = matches!(target, Target::Tunnel(_));
        #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
        let tunnel_target = false;
        let engine = plan_engine(root, old, tunnel_target, recovery)?;
        let bin = engine.resolve(root, bin)?;
        let (mut doc, endpoints) =
            config::compile_with_endpoints(state, profile, |dns| Self::endpoints(n, old, dns))?;
        #[cfg(any(target_os = "macos", target_os = "linux", windows))]
        if let Target::Tunnel(binding) = target {
            ensure!(engine == Engine::Bundled, tunnel::BUNDLED_ONLY);
            binding.apply(&mut doc, n)?;
        }
        if let Some(review) = approval {
            review.check(&doc)?;
        }
        let map = doc.as_object_mut().context("Invalid compiled profile")?;
        let dns = dns::Listener::from_config(map)?;
        map.shift_remove("mode");
        map.shift_remove("log-level");
        let gateways = if profile.id == state.active {
            forwarding::Gateways::prepare(n, &endpoints, map)?
        } else {
            // Inactive profile validation runs the validator only.
            forwarding::Gateways::default()
        };
        let global_default = routing::global_default(&doc);
        let yaml = if cfg!(any(target_os = "macos", windows)) && authorized {
            "".into()
        } else {
            config::yaml(&doc)?.into()
        };
        let rules = crate::rules::RulePlan::prepare(
            &dir,
            &profile.rule_library,
            old.map(|plan| &plan.rules),
            &doc,
        )?;
        #[cfg(any(target_os = "macos", windows))]
        let (hosted, feeds) = if authorized {
            crate::rules::inline_managed(&mut doc, &profile.rule_library)?;
            let feeds = providers::Feeds::prepare(&mut doc, &dir, profile.id, old)?;
            (Some(Arc::new(doc)), feeds)
        } else {
            (None, Default::default())
        };
        Ok(Self {
            bin,
            root: root.to_owned(),
            engine,
            dir,
            net: profile.network_with_dns(n),
            endpoints,
            dns,
            yaml,
            #[cfg(any(target_os = "macos", windows))]
            hosted,
            #[cfg(any(target_os = "macos", windows))]
            feeds,
            gateways,
            rules,
            selected: profile.selected.clone(),
            global_default,
            global_visited: n.mode == Mode::Global,
            global_snapshot_only: false,
        })
    }

    fn check_version(&self) -> Result<()> {
        self.engine.check_version(&self.bin, &self.dir)
    }

    /// Dashboard PATCHes and pins may postdate the last state file. Generate
    /// recovery YAML only from recognized values, never raw controller text.
    fn capture_route(&mut self, api: &Controller) -> Result<()> {
        let config = api.config()?;
        let mode = Mode::parse(&config.mode).context("Unknown routing mode")?;
        let level = config.log_level.to_ascii_lowercase();
        ensure!(
            matches!(
                level.as_str(),
                "silent" | "error" | "warning" | "info" | "debug" | "trace"
            ),
            "Unknown log level"
        );
        let selected = api.selections()?;
        self.global_snapshot_only |= !self.selected.contains_key("GLOBAL");
        self.selected = selected;
        self.global_visited |= mode == Mode::Global;
        self.net.mode = mode;
        self.net.log_level = level;
        Ok(())
    }

    // Copy only the live route. Keep the candidate's listeners, privileges,
    // provider files and controller identity from the validated plan.
    fn inherit_route(&mut self, previous: &Self) {
        self.net.mode = previous.net.mode;
        self.net.log_level.clone_from(&previous.net.log_level);
        self.selected.clone_from(&previous.selected);
        self.global_visited = previous.global_visited;
        self.global_snapshot_only = previous.global_snapshot_only;
    }

    fn verify_route_config(&self, status: &crate::controller::LiveConfig) -> Result<()> {
        ensure!(
            Mode::parse(&status.mode) == Some(self.net.mode),
            msgid!("Mode mismatch")
        );
        ensure!(
            status.log_level.eq_ignore_ascii_case(&self.net.log_level),
            "Mihomo log level mismatch"
        );
        Ok(())
    }

    fn verify_route(&self, api: &Controller) -> Result<()> {
        self.verify_selections(api.selections()?)?;
        self.verify_route_config(&api.config()?)
    }

    fn verify_selections(&self, actual: BTreeMap<String, String>) -> Result<()> {
        ensure!(actual == self.selected, msgid!("Selection mismatch"));
        Ok(())
    }
}

impl Engine {
    fn check_version(&self, bin: &Path, dir: &Path) -> Result<()> {
        #[cfg(unix)]
        check_engine_permissions(bin)?;
        let output = tempfile::NamedTempFile::new_in(dir)?;
        let mut check = engine_process(bin, dir, &dir.join("config.yaml"))
            .arg("-v")
            .stdout(output.reopen()?)
            .stderr(Stdio::null())
            .spawn()?;
        let started = Instant::now();
        loop {
            match check.try_wait() {
                Ok(Some(code)) => {
                    ensure!(code.success(), "Mihomo version check failed");
                    let bytes = crate::data::read_limited(output.path(), 4096)?;
                    return jetclash_updates::verify_banner(
                        std::str::from_utf8(&bytes)?,
                        self.tag(),
                    );
                }
                Ok(None) if started.elapsed() < Duration::from_secs(5) => {
                    thread::sleep(startup_poll_delay(started.elapsed(), 12))
                }
                result => {
                    terminate(&mut check)?;
                    result?;
                    bail!("Mihomo version check timed out")
                }
            }
        }
    }
}

// Probe fast starts promptly, then return to the usual polling interval.
// Slow controller requests already consume the early budget.
fn startup_poll_delay(elapsed: Duration, ceiling_ms: u64) -> Duration {
    let delay = match elapsed.as_millis() {
        0..=7 => 4,
        8..=31 => 8,
        32..=95 => 16,
        _ => ceiling_ms,
    };
    Duration::from_millis(delay.min(ceiling_ms))
}

impl Plan {
    #[cfg(any(target_os = "macos", windows))]
    fn service_document(&self) -> Result<serde_json::Value> {
        let mut doc = self
            .hosted
            .as_deref()
            .context("Missing service configuration")?
            .clone();
        doc["mode"] = self.net.mode.as_str().into();
        doc["log-level"] = self.net.log_level.clone().into();
        self.gateways.bind_service(&mut doc);
        jetclash_tun::hosted::Policy::check(&doc)?;
        Ok(doc)
    }

    fn validate(&self) -> Result<()> {
        self.validate_with(|file| self.write_to(file))
    }

    fn validate_with(&self, write: impl FnOnce(&mut fs::File) -> Result<()>) -> Result<()> {
        #[cfg(unix)]
        check_engine_permissions(&self.bin)?;
        // An unnamed file keeps a killed validator from leaving a readable
        // YAML copy behind. Mihomo reads -f - from stdin without a pipe writer.
        let mut file = tempfile::tempfile_in(&self.dir)?;
        write(&mut file)?;
        file.rewind()?;
        let mut check = engine_process(&self.bin, &self.dir, Path::new("-"))
            .arg("-t")
            .stdin(file)
            .spawn()
            .context(msgid!("Failed to start validator"))?;
        let output = log::pipes(&mut check);
        let started = Instant::now();
        loop {
            match check.try_wait() {
                Ok(Some(code)) if code.success() => return Ok(()),
                Ok(Some(_)) => {
                    let detail = output
                        .iter()
                        .filter(|r| matches!(r.level, log::Level::Error))
                        .map(|r| r.message)
                        .next()
                        .unwrap_or_default();
                    bail!("Invalid configuration. {detail}");
                }
                Ok(None) if started.elapsed() < Duration::from_secs(12) => {
                    thread::sleep(startup_poll_delay(started.elapsed(), 12))
                }
                result => {
                    terminate(&mut check)?;
                    result?;
                    bail!(msgid!("Validation timed out"))
                }
            }
        }
    }

    fn preflight(&self, old: Option<&Plan>) -> Result<()> {
        // Pre-stop checks must leave the old core alone. At launch, allow
        // one shared deadline for all of its sockets to finish closing.
        if old.is_some() {
            return self.probe_ports(old);
        }
        let deadline = Instant::now() + PORT_SETTLE;
        loop {
            let result = self.probe_ports(None);
            let left = deadline.saturating_duration_since(Instant::now());
            if result.is_ok() || left.is_zero() {
                return result;
            }
            thread::sleep(PORT_POLL.min(left));
        }
    }

    fn probe_ports(&self, old: Option<&Plan>) -> Result<()> {
        let held = |p| old.is_some_and(|o| o.ports().any(|a| a == p));
        for port in self.ports() {
            ensure!(
                held(port)
                    || available(
                        port,
                        port == self.endpoints.mixed || Some(port) == self.net.socks_port
                    ),
                PortInUse(port)
            );
        }
        self.preflight_dns(old)?;
        preflight_forwards(&self.net, old.map(|plan| &plan.net))
    }

    fn preflight_dns(&self, old: Option<&Plan>) -> Result<()> {
        if let Some(listener) = self.dns
            && !old
                .and_then(|plan| plan.dns)
                .is_some_and(|d| d.address == listener.address)
        {
            // A non-disruptive check before stopping the previous core.
            let address = listener.address;
            ensure!(
                TcpListener::bind(address).is_ok() && UdpSocket::bind(address).is_ok(),
                DNS_UNAVAILABLE
            );
        }
        Ok(())
    }

    fn ports(&self) -> impl Iterator<Item = u16> {
        let n = &self.net;
        [
            (!(cfg!(any(target_os = "macos", windows)) && n.tun))
                .then_some(self.endpoints.controller),
            Some(self.endpoints.mixed),
            n.socks_port,
            n.http_port,
            n.redir_port,
            n.tproxy_port,
        ]
        .into_iter()
        .flatten()
    }

    fn header(&self) -> String {
        format!(
            "mode: {}\nlog-level: {}\n{}",
            self.net.mode.as_str(),
            self.net.log_level,
            self.gateways.yaml
        )
    }
    fn write_to(&self, file: &mut impl Write) -> Result<()> {
        #[cfg(any(target_os = "macos", windows))]
        if self.hosted.is_some() {
            serde_json::to_writer(file, &self.service_document()?)?;
            return Ok(());
        }
        file.write_all(self.header().as_bytes())?;
        file.write_all(self.yaml.as_bytes())?;
        Ok(())
    }
    fn document(&self) -> String {
        let mut text = self.header();
        text.push_str(&self.yaml);
        text
    }
}

fn plan_engine(
    root: &Path,
    old: Option<&Plan>,
    tunnel_target: bool,
    recovery: Option<Engine>,
) -> Result<Engine> {
    let engine = if tunnel_target {
        // Managed TUN always runs the verified bundled core so users who
        // upgraded the ordinary core can toggle TUN seamlessly without
        // manually rolling back first.
        Engine::Bundled
    } else if let Some(previous) = recovery {
        previous
    } else {
        update::current(root)?
    };
    if let Some(live) = old {
        let crossing_tun = tunnel_target != live.net.tun;
        ensure!(
            engine == live.engine || crossing_tun,
            "Core selection changed outside the control worker"
        );
    }
    Ok(engine)
}

// Compare only what set_proxy publishes. In particular, the actual listener
// may be a fallback port, and controller changes do not affect clients.
fn same_proxy(prev: &Plan, next: &Plan) -> bool {
    let (a, b) = (&prev.net, &next.net);
    prev.endpoints.mixed == next.endpoints.mixed
        && match (a.pac, b.pac) {
            (true, true) => a.pac_script == b.pac_script,
            (false, false) => {
                manual_bypass(&a.bypass, a.use_default_bypass)
                    == manual_bypass(&b.bypass, b.use_default_bypass)
            }
            _ => false,
        }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Control {
    Ready,
    Recheck,
    StopOnly,
}

impl Control {
    fn quarantine(&mut self, tun: &mut Option<bool>) {
        *self = Self::StopOnly;
        *tun = None;
    }
}

struct Live {
    process: Process,
    tunnel: Option<Lease>,
    config_file: Option<file::RuntimeFile>,
    forwards: forwarding::Listeners,
    #[cfg(target_os = "macos")]
    udp_activated: bool,
    retired: forwarding::Retired,
    records: Receiver<Record>,
    api: Controller,
    plan: Plan,
    version: String,
    started_at: Instant,
    instance: Uuid,
    tun: Option<bool>,
    control: Control,
}
impl Drop for Live {
    fn drop(&mut self) {
        let _ = self.release_tunnel();
        self.forwards = Default::default();
        let _ = self.process.stop();
    }
}

impl Live {
    fn target(&self) -> Target {
        #[cfg(any(target_os = "macos", target_os = "linux", windows))]
        if let Some(lease) = &self.tunnel {
            return Target::Tunnel(lease.binding.clone());
        }
        Target::Local
    }

    fn release_tunnel(&mut self) -> Result<()> {
        #[cfg(any(target_os = "macos", target_os = "linux", windows))]
        if let Some(lease) = &mut self.tunnel {
            lease.stop()?;
        }
        Ok(())
    }

    fn tunnel_lost(&self) -> bool {
        #[cfg(any(target_os = "macos", target_os = "linux", windows))]
        if let Some(lease) = &self.tunnel {
            return !lease.healthy();
        }
        false
    }

    fn launch(plan: Plan, tunnel: &mut Option<Lease>) -> Result<Self> {
        ensure!(tunnel.is_some() == plan.net.tun, "Missing live TUN device");
        #[cfg(target_os = "macos")]
        crate::watchdog::ordinary_idle(&plan.dir)?;
        plan.preflight(None)?;
        let mut forwards = forwarding::Listeners::default();
        forwards.stage(&plan.net)?;
        let (process, started_at, config_file, records, api) =
            update::launch(&plan.root, &plan.engine, || {
                #[cfg(any(target_os = "macos", windows))]
                if let Some(lease) = tunnel.as_mut() {
                    let access = lease.launch()?;
                    // The service confirms a new session and PID, not an OS birth time.
                    let started_at = Instant::now();
                    let api = Controller::hosted(access.clone());
                    // The service has no stdout/stderr bridge. Private child
                    // diagnostics must never reach ordinary application logs.
                    return Ok((
                        Process::Service(access),
                        started_at,
                        None,
                        std::sync::mpsc::channel().1,
                        api,
                    ));
                }
                #[cfg(target_os = "macos")]
                let mut config_file = None;
                #[cfg(target_os = "macos")]
                let mut process = crate::watchdog::spawn_with_config(
                    &plan.bin,
                    &plan.dir,
                    file::RuntimeFile::pending(&plan)?,
                    |published| {
                        config_file = Some(file::RuntimeFile::confirmed(&plan, published)?);
                        Ok(())
                    },
                )?;
                #[cfg(not(target_os = "macos"))]
                let config_file = Some(file::RuntimeFile::publish(&plan)?);
                #[cfg(target_os = "linux")]
                let mut process = if let Some(lease) = tunnel.as_mut() {
                    crate::watchdog::spawn_tun(&plan.bin, &plan.dir, lease.take_device()?)?
                } else {
                    crate::watchdog::spawn(&plan.bin, &plan.dir)?
                };
                #[cfg(not(any(target_os = "linux", target_os = "macos")))]
                let mut process = crate::watchdog::spawn(&plan.bin, &plan.dir)?;
                let started_at = Instant::now();
                let records = process.pipes();
                let api = Controller::new(plan.endpoints.controller, &plan.endpoints.secret);
                #[cfg(any(target_os = "macos", windows))]
                let process = Process::Local(process);
                Ok((process, started_at, config_file, records, api))
            })?;
        Ok(Self {
            process,
            tunnel: tunnel.take(),
            config_file,
            forwards,
            #[cfg(target_os = "macos")]
            udp_activated: false,
            retired: Default::default(),
            records,
            api,
            plan,
            version: String::new(),
            started_at,
            instance: Uuid::new_v4(),
            tun: None,
            control: Control::Recheck,
        })
    }
    fn wait_ready(&mut self, previous_route: Option<&Plan>) -> Result<()> {
        #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
        let _ = previous_route;
        let live = self;
        let started = Instant::now();
        loop {
            if live.process.try_wait()?.is_some() {
                let detail = live
                    .records
                    .try_iter()
                    .filter(|r| r.level == log::Level::Error)
                    .map(|r| r.message)
                    .next()
                    .unwrap_or_default();
                bail!("Process exited. {detail}")
            }
            if let Ok(version) = live.api.version() {
                if live.tunnel.is_some() || live.plan.engine != Engine::Bundled {
                    ensure!(
                        version == live.plan.engine.tag(),
                        "Unexpected running Mihomo version"
                    );
                }
                live.version = version;
                if live.verify(&live.plan).is_ok() {
                    live.plan.apply_selections(&live.api)?;
                    live.forwards.prepare(&live.plan)?;
                    #[cfg(any(target_os = "macos", target_os = "linux", windows))]
                    if let Some(lease) = &mut live.tunnel {
                        let selected = live.api.selections()?;
                        if let Some(old) = previous_route {
                            // A route captured from a running controller is
                            // complete, including default selectors and pins.
                            old.verify_selections(selected)?;
                        } else {
                            ensure!(
                                live.plan
                                    .selected
                                    .iter()
                                    .all(|(group, node)| selected.get(group) == Some(node)),
                                msgid!("Selection mismatch")
                            );
                        }
                        ensure!(live.process.try_wait()?.is_none(), "Core stopped");
                        lease.commit(&live.process, &live.api, &live.plan)?;
                        live.verify(&live.plan)?;
                        live.verify_tunnel_for_reload()?;
                    }
                    live.tun = Some(live.plan.net.tun);
                    live.control = Control::Ready;
                    return Ok(());
                }
            }
            if started.elapsed() >= Duration::from_secs(12) {
                live.verify(&live.plan).context(msgid!("Startup failed"))?;
                bail!(msgid!("Controller timeout"));
            }
            thread::sleep(startup_poll_delay(started.elapsed(), 32));
        }
    }
    fn verify(&self, plan: &Plan) -> Result<()> {
        let status = self.api.config()?;
        #[cfg(any(target_os = "macos", windows))]
        plan.feeds.verify(&self.api, plan.hosted.as_deref())?;
        self.verify_config(plan, &status)
    }
    fn verify_config(&self, plan: &Plan, status: &crate::controller::LiveConfig) -> Result<()> {
        ensure!(
            status.mixed_port == plan.endpoints.mixed && status.allow_lan == plan.net.allow_lan,
            msgid!("Listener mismatch")
        );
        plan.verify_route_config(status)?;
        if self.tunnel.is_none() {
            verify_tun(plan.net.tun, status.tun_enabled())?;
        }
        #[cfg(any(target_os = "macos", target_os = "linux", windows))]
        if let Some(lease) = &self.tunnel {
            lease.verify(&self.process, status)?;
        }
        plan.rules.verify(&self.api)?;
        // A service-owned process is checked by the service using its own
        // process handle. The desktop cannot enumerate root-owned sockets.
        if let Some(listener) = plan.dns
            && !(cfg!(any(target_os = "macos", windows)) && self.tunnel.is_some())
        {
            // wait_ready retries asynchronously opened sockets. Unchanged
            // listeners must already be present during a hot reload.
            ensure!(
                dns::owns(self.process.id(), listener.address),
                DNS_UNAVAILABLE
            );
        }
        if let Some(forwards) = &self.forwards.server {
            forwards.check()?;
        }
        for port in [
            Some(plan.endpoints.mixed),
            plan.net.http_port,
            plan.net.socks_port,
        ]
        .into_iter()
        .flatten()
        {
            TcpStream::connect_timeout(&(LOCAL, port).into(), Duration::from_millis(250))
                .with_context(|| format!("Listener not ready: {port}"))?;
        }
        Ok(())
    }
    fn reload(&mut self, plan: Plan) -> Result<()> {
        self.forwards.stage(&plan.net)?;
        self.reload_staged(plan)
    }
    fn reload_staged(&mut self, mut plan: Plan) -> Result<()> {
        #[cfg(any(target_os = "macos", target_os = "linux", windows))]
        if self.tunnel.is_some() {
            ensure!(
                tunnel::same_adapter(&self.plan.net, &plan.net),
                tunnel::STOP_FIRST
            );
            self.verify_tunnel_for_reload()?;
        }
        // Only check for used identities after staging joins the old worker:
        // its first private handshake could finish during the handoff.
        // A rollback plan may contain names still attached to in-flight dials.
        // Never reuse them for new flows on the same core.
        plan.gateways.rotate_used(&plan.net, &plan.endpoints)?;
        let retired = self.plan.gateways.used_inbounds();
        self.retired.record(retired.clone(), Instant::now());
        #[cfg(any(target_os = "macos", windows))]
        let previous = self.plan.feeds.before_reload(&self.api, &plan.feeds)?;
        #[cfg(any(target_os = "macos", windows))]
        if self.tunnel.is_some() {
            self.api.reload_hosted(plan.service_document()?)?;
        } else {
            self.api.reload(&plan.document())?;
        }
        #[cfg(not(any(target_os = "macos", windows)))]
        self.api.reload(&plan.document())?;
        self.api.close_forwarded(&retired)?;
        self.verify_config(&plan, &self.api.config()?)?;
        #[cfg(any(target_os = "macos", windows))]
        plan.feeds
            .verify_after(&self.api, plan.hosted.as_deref(), previous.as_ref())?;
        self.forwards.prepare(&plan)?;
        self.publish_config(&plan)?;
        plan.apply_selections(&self.api)?;
        #[cfg(any(target_os = "macos", target_os = "linux", windows))]
        self.verify_tunnel_for_reload()?;
        self.tun = Some(plan.net.tun);
        self.plan = plan;
        Ok(())
    }

    fn publish_config(&mut self, plan: &Plan) -> Result<()> {
        #[cfg(any(target_os = "macos", windows))]
        if self.tunnel.is_some() {
            ensure!(
                plan.hosted.is_some() && self.config_file.is_none(),
                "Unexpected service configuration"
            );
            return Ok(());
        }
        // On Windows the last handle must close before reusing the name.
        #[cfg(windows)]
        {
            self.config_file = None;
            self.config_file = Some(file::RuntimeFile::publish(plan)?);
        }
        #[cfg(target_os = "macos")]
        {
            let Process::Local(process) = &mut self.process else {
                bail!("Unexpected service core")
            };
            let file = process.publish_config(&plan.dir, file::RuntimeFile::pending(plan)?)?;
            self.config_file = Some(file::RuntimeFile::confirmed(plan, file)?);
        }
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            let next = file::RuntimeFile::publish(plan)?;
            self.process.adopt_config(&next.file)?;
            self.config_file = Some(next);
        }
        Ok(())
    }

    fn activate(&mut self) {
        self.forwards.commit();
        if let Some(forwards) = &mut self.forwards.server {
            #[cfg(target_os = "macos")]
            {
                // Mark the process before the IO thread can accept any packets.
                self.udp_activated |= self
                    .plan
                    .net
                    .active_forwards()
                    .any(|f| f.protocol.transports().contains(&"udp"));
            }
            forwards.activate();
        }
    }
}

fn verify_tun(requested: bool, observed: Option<bool>) -> Result<()> {
    let enabled = observed.context(msgid!("Cannot verify TUN status"))?;
    match (requested, enabled) {
        (true, false) => bail!(msgid!(
            "TUN failed to start. Check permissions and adapter settings."
        )),
        (false, true) => bail!(msgid!("TUN is still active")),
        _ => Ok(()),
    }
}

fn check_tun_permission(enabled: bool) -> Result<()> {
    // An ordinary Start/Apply is not authorization to open a helper session.
    ensure!(!enabled, msgid!("Confirm with the TUN switch."));
    Ok(())
}

// Changes to resolver settings can preserve sockets. The caller checks the
// actual compiled listener separately, including inherited and advanced YAML.
fn can_reload(old: &Network, next: &Network) -> bool {
    if old == next {
        return true;
    }
    // UDP ports pending removal remain bound until persistence. A simultaneous
    // DNS change can claim one of them, so give the core a clean start.
    if (old.dns_enabled != next.dns_enabled || old.dns_yaml != next.dns_yaml)
        && forward_sockets(old).any(|s| s.1 == "udp" && !forward_sockets(next).any(|n| n == s))
    {
        return false;
    }
    let mut allowed = old.clone();
    allowed.tun = next.tun;
    allowed.tun_stack.clone_from(&next.tun_stack);
    allowed.tun_yaml.clone_from(&next.tun_yaml);
    allowed.dns_enabled = next.dns_enabled;
    allowed.dns_yaml.clone_from(&next.dns_yaml);
    allowed.forwards.clone_from(&next.forwards);
    &allowed == next
}

#[derive(Default, Clone, Debug, PartialEq, Eq)]
pub struct CoreStatus {
    pub running: bool,
    /// A process is still owned, but its controller and listener cannot be used.
    pub control_unavailable: bool,
    pub system: bool,
    pub recovery: bool,
    pub tun: bool,
    pub tun_unknown: bool,
    /// Changes for every managed lifetime, even when the OS reuses a PID.
    pub instance: Option<Uuid>,
    pub version: String,
    pub rule_count: usize,
    pub fallback: Option<Arc<str>>,
    /// Reachable group targets in the compiled rules, in overview order.
    /// `None` means the running configuration is unavailable.
    pub rule_targets: Option<Arc<[String]>>,
    pub mixed: u16,
    pub controller: u16,
    /// Monotonic launch confirmation, stable across in-place configuration changes.
    pub started_at: Option<Instant>,
    pub pid: Option<u32>,
}

impl CoreStatus {
    pub fn usable_port(&self) -> Option<u16> {
        (self.running && !self.control_unavailable && self.mixed != 0).then_some(self.mixed)
    }

    /// Shared by the Install button and the control worker. A live, verified
    /// tunnel can be relinquished and resumed by an explicit app update.
    pub fn check_update_handoff(&self) -> Result<()> {
        self.check_system_route()?;
        ensure!(
            !self.tun_unknown && (!self.tun || self.usable_port().is_some()),
            msgid!("Cannot confirm core status")
        );
        Ok(())
    }

    // The OS settings may still point at a listener that lost verification,
    // including after a failed attempt to restore a previous proxy lease.
    pub(crate) fn check_system_route(&self) -> Result<()> {
        ensure!(
            !self.control_unavailable
                && !self.recovery
                && (!self.system || self.usable_port().is_some()),
            msgid!("Cannot confirm core status")
        );
        Ok(())
    }
}

#[cfg(any(target_os = "macos", windows))]
enum Interrupted {
    /// The original desktop died, or the launch response never arrived.
    Detached,
    /// The process exited but the OS or desktop DNS audit failed. Keep the
    /// original observations without continuing to report a running core.
    Exited(Box<Lease>),
}

pub struct Mihomo {
    root: PathBuf,
    proxy: SystemProxy,
    pac: Option<Pac>,
    live: Option<Live>,
    #[cfg(any(target_os = "macos", windows))]
    interrupted: Option<Interrupted>,
}

impl Mihomo {
    pub(crate) fn cleanup_warning(error: &anyhow::Error) -> Option<String> {
        let warning = error.downcast_ref::<UnconfirmedTun>()?;
        Some(match warning {
            UnconfirmedTun::General => warning.to_string(),
            #[cfg(target_os = "macos")]
            UnconfirmedTun::OriginalDns => {
                msgid!("TUN stopped. Once the network is stable, retry TUN cleanup to verify DNS.")
                    .to_owned()
            }
        })
    }

    pub fn new(root: &Path) -> Self {
        Self {
            root: root.to_owned(),
            proxy: SystemProxy::new(root),
            pac: None,
            live: None,
            #[cfg(any(target_os = "macos", windows))]
            interrupted: jetclash_tun::hosted::interrupted(root).then_some(Interrupted::Detached),
        }
    }
    pub fn status(&self) -> CoreStatus {
        let mut status = CoreStatus {
            system: self.proxy.active(),
            recovery: !self.proxy.active() && self.proxy.needs_recovery(),
            ..Default::default()
        };
        #[cfg(any(target_os = "macos", windows))]
        if self.interrupted.is_some() {
            status.tun_unknown = true;
            status.control_unavailable = true;
        }
        if let Some(live) = &self.live {
            status.running = true;
            let lost = live.tunnel_lost();
            status.control_unavailable = live.control != Control::Ready || lost;
            status.instance = Some(live.instance);
            status.tun = live.tun == Some(true) && !lost;
            status.tun_unknown = live.tun.is_none() || lost;
            if !status.control_unavailable {
                status.rule_count = live.plan.rules.count;
                status.fallback.clone_from(&live.plan.rules.fallback);
                status.rule_targets = Some(live.plan.rules.targets.clone());
            }
            status.mixed = live.plan.endpoints.mixed;
            if !(cfg!(any(target_os = "macos", windows)) && live.tunnel.is_some()) {
                status.controller = live.plan.endpoints.controller;
            }
            status.version.clone_from(&live.version);
            status.started_at = Some(live.started_at);
            status.pid = Some(live.process.id());
        }
        status
    }
    pub fn api(&self) -> Result<&Controller> {
        let live = self.live.as_ref().context(msgid!("Start Mihomo first"))?;
        ensure!(
            live.control == Control::Ready && !live.tunnel_lost(),
            msgid!("Cannot confirm core status")
        );
        Ok(&live.api)
    }
    pub(crate) fn observe_tun(&mut self, instance: Uuid, observed: Option<bool>) -> Result<()> {
        if let Some(live) = self.live.as_mut()
            && live.instance == instance
            && live.control == Control::Ready
        {
            // Managed sessions have an independent, authenticated monitor. A
            // delayed background sample cannot attest or revoke a lease.
            if live.tunnel.is_some() {
                return Ok(());
            }
            if observed == Some(true) {
                // A controller mutation cannot confer consent. Quarantine
                // before restoring any OS proxy so a failed restore cannot
                // leave an unexpected adapter running.
                live.control.quarantine(&mut live.tun);
                self.stop()?;
                bail!(msgid!(
                    "Unexpected TUN activation. The local core was stopped."
                ));
            }
            live.tun = observed;
        }
        Ok(())
    }
    /// An ordinary core can have an inconclusive sample on any platform.
    /// Recheck once; if it cannot prove TUN is off, stop the supervised core.
    pub(crate) fn revoke_unmanaged_tun(&mut self) -> Result<()> {
        if let Some(live) = &mut self.live
            && (live.tun != Some(false) || live.control != Control::Ready)
        {
            ensure!(live.tunnel.is_none(), "Use the active TUN lease");
            if live.control == Control::Ready
                && live.api.tunnel_config().is_ok_and(|c| {
                    c.mixed_port == live.plan.endpoints.mixed && c.tun_enabled() == Some(false)
                })
            {
                live.tun = Some(false);
                return Ok(());
            }
            live.control.quarantine(&mut live.tun);
            self.stop()?;
        }
        Ok(())
    }
    pub fn logs(&self) -> Vec<Record> {
        self.live
            .as_ref()
            .map(|l| l.records.try_iter().take(512).collect())
            .unwrap_or_default()
    }
    pub(crate) fn take_forward_drops(&self) -> Option<(u64, u64)> {
        let live = self.live.as_ref()?;
        let drops = live.forwards.server.as_ref()?.take_udp_drops();
        (drops.oversized != 0 || drops.saturated != 0).then_some((drops.oversized, drops.saturated))
    }
    pub(crate) fn retired_scan(
        &mut self,
    ) -> Option<impl FnOnce() -> Result<Vec<String>> + Send + 'static> {
        let live = self.live.as_mut().filter(|l| l.control == Control::Ready)?;
        let inbounds = live.retired.due(Instant::now())?;
        let process = Arc::downgrade(&live.retired.lifetime);
        let api = live.api.clone();
        Some(move || {
            ensure!(process.upgrade().is_some(), "Core stopped");
            api.forwarded(&inbounds, Duration::from_secs(2))
        })
    }
    pub(crate) fn retired_clear(&mut self, instance: Uuid, started: Instant) {
        if let Some(live) = self.live.as_mut().filter(|l| l.instance == instance) {
            live.retired.confirmed_empty(started);
        }
    }
    pub fn preview(&self, state: &State, profile: &Profile) -> Result<String> {
        let endpoints = Endpoints {
            controller: self
                .live
                .as_ref()
                .map(|c| c.plan.endpoints.controller)
                .or(state.network.controller_port)
                .unwrap_or_default(),
            mixed: self
                .live
                .as_ref()
                .map(|c| c.plan.endpoints.mixed)
                .unwrap_or(state.network.mixed_port),
            secret: "<hidden>".into(),
        };
        let effective = self.effective_state(state);
        let doc = config::compile(&effective, profile, &endpoints)?;
        #[cfg(any(target_os = "macos", target_os = "linux", windows))]
        let doc = {
            let mut doc = doc;
            if let Some(lease) = self.live.as_ref().and_then(|live| live.tunnel.as_ref()) {
                lease.binding.apply(&mut doc, &effective.network)?;
            }
            doc
        };
        let mut text = config::yaml(&doc)?;
        if profile.id != state.active {
            return Ok(text);
        }
        // Show the logical local routes. The private stream credentials are
        // generated only when creating a runnable plan, never for previews.
        for item in effective.network.active_forwards() {
            text.push_str(&format!(
                "\n# JetClash {} 127.0.0.1:{} → {} {}\n",
                item.protocol.as_str(),
                item.local_port,
                item.destination()?,
                item.proxy
            ));
        }
        Ok(text)
    }
    // Mirror the active lease for validation and reload only. The next launch
    // still requires a fresh request, even when the helper remains installed.
    fn effective_state<'s>(&self, state: &'s State) -> std::borrow::Cow<'s, State> {
        let mut effective = std::borrow::Cow::Borrowed(state);
        if let Some(live) = self.live.as_ref().filter(|l| l.tunnel.is_some())
            && live.plan.net.tun != state.network.tun
        {
            effective.to_mut().network.tun = live.plan.net.tun;
        }
        effective
    }
    pub fn validate(&self, state: &State, profile: &Profile) -> Result<()> {
        Plan::build(
            &self.root,
            &self.effective_state(state),
            profile,
            self.live.as_ref().map(|l| &l.plan),
            self.live.as_ref().map_or(Target::Local, Live::target),
            None,
            None,
        )?
        .validate()
    }
    pub fn core_update_status(&self) -> Result<update::Status> {
        update::status(&self.root)
    }

    /// Explicit control-worker actions only. Require a running ordinary core
    /// so the candidate can prove readiness without starting a stopped proxy.
    pub fn apply_core_update(&mut self, prepared: update::Prepared) -> Result<()> {
        self.switch_core_when(|root| update::Change::install(root, prepared), || Ok(()))
    }
    pub(crate) fn apply_core_update_when(
        &mut self,
        state: &State,
        prepared: update::Prepared,
        ready: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        if self.live.as_ref().is_some_and(|l| l.tunnel.is_some()) {
            self.check_alive()?;
            let change = update::Change::install(&self.root, prepared)?;
            return self.stage_selection(state, change, ready);
        }
        self.switch_core_when(|root| update::Change::install(root, prepared), ready)
    }
    pub fn rollback_core_update(&mut self, state: &State) -> Result<()> {
        if self.live.as_ref().is_some_and(|l| l.tunnel.is_none()) {
            return self.switch_core(update::Change::rollback);
        }
        if self.live.is_some() {
            self.check_alive()?;
        }
        // Offline recovery or TUN-active rollback validates the target binary
        // and commits selection without disturbing active TUN sessions.
        self.stage_selection(state, update::Change::rollback(&self.root)?, || Ok(()))
    }
    /// Confirmed recovery changes only the selection. The active profile may
    /// itself need repair before the next start, which still validates it.
    pub(crate) fn reset_core_update(
        &mut self,
        _state: &State,
        expected: Option<&update::Status>,
    ) -> Result<()> {
        ensure!(self.live.is_none(), msgid!("Stop the current core first"));
        let mut change = update::Change::reset(&self.root, expected)?;
        let bin = change
            .engine()
            .resolve(&self.root, bundled_resources()?.0)?;
        update::verify_bundle(&bin)?;
        let scratch = tempfile::tempdir_in(&self.root)?;
        change
            .engine()
            .check_version(&bin, &scratch.path().canonicalize()?)?;
        change.commit()
    }
    fn stage_selection(
        &self,
        state: &State,
        mut change: update::Change,
        ready: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let mut ordinary = state.clone();
        ordinary.network.tun = false;
        let plan = Plan::build(
            &self.root,
            &ordinary,
            ordinary.active(),
            None,
            Target::Local,
            Some(change.engine().clone()),
            None,
        )?;
        plan.check_version()?;
        plan.validate()?;
        ready()?;
        change.commit()
    }
    pub(super) fn switch_core(
        &mut self,
        stage: impl FnOnce(&Path) -> Result<update::Change>,
    ) -> Result<()> {
        self.switch_core_when(stage, || Ok(()))
    }
    fn switch_core_when(
        &mut self,
        stage: impl FnOnce(&Path) -> Result<update::Change>,
        ready: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let previous = self
            .live
            .as_ref()
            .context(msgid!("Start Mihomo first"))?
            .plan
            .clone();
        ensure!(
            !self.live.as_ref().is_some_and(|l| l.tunnel.is_some()),
            msgid!("Turn off TUN before switching cores.")
        );
        self.check_alive()?;
        ensure!(
            previous.engine == update::current(&self.root)?,
            "Core selection changed"
        );
        // Both install and rollback may need to respawn the running engine.
        let bundled = bundled_resources()?.0;
        const RECOVERY_FAILED: &str = msgid!("Stop the core first and roll back offline");
        let recovery = previous
            .engine
            .resolve(&self.root, bundled.clone())
            .context(RECOVERY_FAILED)?;
        ensure!(
            recovery == previous.bin && recovery.is_file(),
            RECOVERY_FAILED
        );
        let mut change = stage(&self.root)?;
        let mut next = previous.clone();
        next.engine = change.engine().clone();
        next.bin = next.engine.resolve(&self.root, bundled)?;
        next.check_version()?;
        next.rules.ensure_files()?;
        next.validate()?;
        // The old listener is still intact up to this point. After this
        // boundary an interrupted transition must run its full recovery.
        self.transition(previous, next, true, Replay::Engine, ready, || {
            change.commit()
        })
    }
    pub fn start(&mut self, state: &State) -> Result<()> {
        ensure!(self.live.is_none(), msgid!("Stop the current core first"));
        self.check_lease()?;
        check_tun_permission(state.network.tun)?;
        let plan = Plan::build(
            &self.root,
            state,
            state.active(),
            None,
            Target::Local,
            None,
            None,
        )?;
        plan.validate()?;
        self.launch(plan)?;
        if let Some(live) = &mut self.live {
            live.activate();
        }
        Ok(())
    }
    fn launch(&mut self, plan: Plan) -> Result<()> {
        self.launch_prepared(plan, None, None)
    }
    fn launch_prepared(
        &mut self,
        plan: Plan,
        mut tunnel: Option<Lease>,
        previous_route: Option<&Plan>,
    ) -> Result<()> {
        // Own the runtime before readiness. Neither a failed startup nor a
        // replacement rollback may reuse it until process exit is confirmed.
        #[cfg(any(target_os = "macos", windows))]
        if self.live.is_none() {
            if jetclash_tun::hosted::interrupted(&self.root) {
                self.interrupted.get_or_insert(Interrupted::Detached);
            }
            ensure!(self.interrupted.is_none(), UnconfirmedTun::General);
        }
        let ready = if self.live.is_some() {
            Err(anyhow::anyhow!("Previous core has not stopped"))
        } else {
            Live::launch(plan, &mut tunnel)
        };
        #[cfg(any(target_os = "macos", target_os = "linux", windows))]
        let ready = ready.map_err(|error| match &mut tunnel {
            Some(lease) => lease.abort(error),
            None => error,
        });
        #[cfg(any(target_os = "macos", windows))]
        if let Err(error) = &ready
            && (error.is::<jetclash_tun::hosted::UnknownLaunch>()
                || self.live.is_none() && jetclash_tun::hosted::interrupted(&self.root))
        {
            self.interrupted.get_or_insert(Interrupted::Detached);
        }
        let live = self.live.insert(ready?);
        if let Err(error) = live.wait_ready(previous_route) {
            // A replacement may still need the existing proxy lease for rollback.
            return Err(self.failed_start(error, Process::stop));
        }
        Ok(())
    }
    fn failed_start(
        &mut self,
        error: anyhow::Error,
        stop: impl FnOnce(&mut Process) -> Result<()>,
    ) -> anyhow::Error {
        match self.finish_stop(Ok(()), stop) {
            Ok(()) => error,
            Err(cleanup) if self.live.is_none() => cleanup.context(format!("{error:#}")),
            Err(cleanup) => cleanup.context(format!("Stop the core manually: {error:#}")),
        }
    }
    fn check_lease(&self) -> Result<()> {
        #[cfg(any(target_os = "macos", windows))]
        ensure!(self.interrupted.is_none(), UnconfirmedTun::General);
        ensure!(
            !self.proxy.owns_lease() || self.proxy.active(),
            msgid!("Restore previous proxy settings")
        );
        Ok(())
    }
    fn restore_lease(&mut self) -> Result<()> {
        if self.proxy.owns_lease() {
            self.set_proxy(false)?;
        }
        Ok(())
    }
    /// Read back the route before handing it to the updater. In particular,
    /// an old system-proxy lease is not evidence that the OS still uses it.
    pub(crate) fn update_status(&mut self) -> Result<CoreStatus> {
        self.check_alive()?;
        let status = self.status();
        status.check_update_handoff()?;
        if let Some(live) = &self.live {
            live.verify(&live.plan)?;
        }
        if status.system {
            self.proxy.verify_active()?;
        }
        Ok(status)
    }

    pub fn stop(&mut self) -> Result<()> {
        let restored = self.restore_lease();
        #[cfg(any(target_os = "macos", windows))]
        {
            if let Some(previous) = &mut self.interrupted {
                let cleanup = match previous {
                    Interrupted::Detached => jetclash_tun::hosted::reconcile(&self.root),
                    Interrupted::Exited(lease) => lease.retry_cleanup().and_then(|()| lease.stop()),
                };
                if cleanup.is_ok() {
                    self.interrupted = None;
                }
                return stop_result(restored, Ok(()), cleanup);
            }
            if let Some(live) = &mut self.live
                && live.control == Control::StopOnly
                && let Some(lease) = &mut live.tunnel
                && let Err(error) = lease.retry_cleanup()
            {
                return stop_result(restored, Ok(()), Err(error));
            }
        }
        self.finish_stop(restored, Process::stop)
    }
    // Shutdown and rollback revoke any live session. They cannot acknowledge
    // an earlier ambiguous stop or demand-start a replacement service.
    pub(crate) fn shutdown(&mut self) -> Result<()> {
        let restored = self.restore_lease();
        self.finish_stop(restored, Process::stop)
    }
    fn forget_exited(&mut self, released: &Result<()>) {
        #[cfg(any(target_os = "macos", windows))]
        if released.is_err()
            && let Some(lease) = self.live.as_mut().and_then(|l| l.tunnel.take())
        {
            self.interrupted = Some(Interrupted::Exited(Box::new(lease)));
        }
        #[cfg(not(any(target_os = "macos", windows)))]
        let _ = released;
        self.live = None;
    }
    fn finish_stop(
        &mut self,
        restored: Result<()>,
        stop: impl FnOnce(&mut Process) -> Result<()>,
    ) -> Result<()> {
        let Some(live) = &mut self.live else {
            return restored;
        };
        // A normal stop may wait for a failed OS restore. Once rollback has
        // failed, leaving an uncommitted listener up is never a safe fallback.
        if restored.is_err() && live.control != Control::StopOnly && live.tunnel.is_none() {
            return restored;
        }
        live.control.quarantine(&mut live.tun);
        let released = live.release_tunnel();
        live.forwards = Default::default();
        let stopped = stop(&mut live.process);
        if stopped.is_ok() {
            self.forget_exited(&released);
        }
        stop_result(restored, stopped, released)
    }
    pub fn check_alive(&mut self) -> Result<()> {
        let Some(live) = &mut self.live else {
            return Ok(());
        };
        if live.tunnel_lost() {
            #[cfg(any(target_os = "macos", windows))]
            ensure!(live.control != Control::StopOnly, UnconfirmedTun::General);
            let reason = msgid!("TUN service disconnected.");
            #[cfg(any(target_os = "macos", windows))]
            let reason = live
                .tunnel
                .as_ref()
                .and_then(Lease::interruption)
                .unwrap_or(reason);
            let error = anyhow::anyhow!(reason);
            return match self.shutdown() {
                Ok(()) => Err(error),
                Err(cleanup) => Err(cleanup.context(error)),
            };
        }
        let observed = live.process.try_wait();
        #[cfg(any(target_os = "macos", windows))]
        if let Err(error) = observed {
            // The supervisor may already be gone while the job is still
            // releasing the engine. Keep the runtime and wait handle for Stop.
            if live.control != Control::StopOnly {
                live.control.quarantine(&mut live.tun);
                live.forwards = Default::default();
                self.restore_lease()?;
            }
            return Err(error.into());
        }
        if observed?.is_none() {
            if let Some(server) = &live.forwards.server
                && let Err(error) = server.check()
            {
                return Err(self.recovery_failure(error, anyhow::anyhow!("Forwarding stopped")));
            }
            ensure!(
                live.control != Control::StopOnly,
                msgid!("Stop the current core first")
            );
            return Ok(());
        }
        let released = live.release_tunnel();
        self.forget_exited(&released);
        stop_result(self.restore_lease(), Ok(()), released)?;
        bail!(msgid!("Core stopped unexpectedly"));
    }

    /// Check the replacement before interrupting a healthy core. A failed disk
    /// commit is also a failed transition: restore both the process and proxy.
    pub fn apply(
        &mut self,
        state: &State,
        restart: bool,
        commit: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        self.apply_reviewed(state, restart, None, || Ok(()), commit)
    }

    pub(crate) fn apply_reviewed(
        &mut self,
        state: &State,
        restart: bool,
        approval: Option<&crate::rules::Approval>,
        before_change: impl FnOnce() -> Result<()>,
        commit: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        check_tun_permission(state.network.tun)?;
        if self.live.is_some() {
            self.check_alive()?;
        }
        let old = self.live.as_ref().map(|l| l.plan.clone());
        let effective = self.effective_state(state);
        let next = Plan::build(
            &self.root,
            &effective,
            state.active(),
            old.as_ref(),
            self.live.as_ref().map_or(Target::Local, Live::target),
            None,
            approval,
        )?;
        next.validate()?;
        let Some(prev) = old else {
            // A stopped profile needs syntax and policy validation. Socket
            // availability and OS permissions are checked at actual launch.
            preflight_forwards(&next.net, None)?;
            before_change()?;
            return commit();
        };
        self.transition(
            prev,
            next,
            restart,
            Replay::for_change(approval),
            before_change,
            commit,
        )
    }
    fn transition(
        &mut self,
        mut prev: Plan,
        mut next: Plan,
        restart: bool,
        replay: Replay,
        before_change: impl FnOnce() -> Result<()>,
        commit: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        self.check_lease()?;
        next.preflight(Some(&prev))?;
        // Exact replay inherits mode and log level from the live controller.
        // Compare that effective plan, even if an earlier reload captured a
        // dashboard change which has not reached the saved profile yet.
        let inherit = matches!(replay, Replay::Engine | Replay::Exact);
        if inherit {
            prev.capture_route(self.api()?)?;
            next.inherit_route(&prev);
        }
        // Keep the original lease (including any takeover state) and PAC URL
        // through both attempts. Only a changed target needs a fresh lease.
        let rebind = self.proxy.active() && !same_proxy(&prev, &next);
        // Mihomo caches the address before its two bind goroutines complete.
        // A same-address reload also retains the previous socket routing mark.
        let hot = !restart
            && !rebind
            && prev.dns == next.dns
            && can_reload(&prev.net, &next.net)
            && prev.engine == next.engine;
        // Mihomo can resolve a datagram's policy after the listener is gone,
        // before it has a visible tracker. Even a later reload after a pause
        // must not assign that name to an IPv4 UDP relay. The compiled YAML
        // excludes our ephemeral listeners, so pause and retarget stay hot.
        #[cfg(target_os = "macos")]
        let hot = hot
            && (!self.live.as_ref().is_some_and(|l| l.udp_activated)
                || (prev.yaml == next.yaml && prev.hosted == next.hosted));
        #[cfg(any(target_os = "macos", target_os = "linux", windows))]
        if self.live.as_ref().is_some_and(|l| l.tunnel.is_some()) {
            ensure!(
                hot && tunnel::same_adapter(&prev.net, &next.net),
                tunnel::STOP_FIRST
            );
        }
        if !inherit {
            prev.capture_route(self.api()?)?;
        }
        before_change()?;
        self.install_transition(prev, next, hot, rebind, replay, commit)
    }

    fn install_transition(
        &mut self,
        prev: Plan,
        next: Plan,
        hot: bool,
        rebind: bool,
        replay: Replay,
        commit: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let change = if hot {
            let live = self.live.as_mut().context("Missing live core")?;
            // A failed reservation leaves every live session untouched.
            // No controller change or compensating reload is necessary.
            live.forwards.stage(&next.net)?;
            live.reload_staged(next)
        } else {
            if rebind {
                self.set_proxy(false)?;
            }
            self.replace(next, rebind)
        };
        let result = change.and_then(|()| {
            if matches!(replay, Replay::Exact) {
                prev.verify_route(self.api()?)?;
            }
            commit()
        });
        if let Err(error) = result {
            if let Err(recovery) = prev.rules.ensure_files() {
                return Err(self.recovery_failure(error, recovery));
            }
            let rollback = if hot && let Some(live) = &mut self.live {
                if live.tunnel.is_some() {
                    // A consumed authorization cannot launch another core.
                    live.reload(prev)
                } else {
                    live.reload(prev.clone())
                        .or_else(|_| self.replace(prev, false))
                }
            } else if rebind && self.proxy.owns_lease() {
                self.set_proxy(false)
                    .and_then(|()| self.replace(prev, true))
            } else {
                self.replace(prev, rebind)
            };
            let rollback = rollback.and_then(|()| {
                let live = self.live.as_ref().context("Missing live core")?;
                ensure!(
                    live.api.selections()? == live.plan.selected,
                    msgid!("Selection rollback failed")
                );
                Ok(())
            });
            if let Err(recovery) = rollback {
                return Err(self.recovery_failure(error, recovery));
            }
            if let Some(live) = &mut self.live {
                live.activate();
            }
            return Err(error.context(msgid!("Previous configuration restored")));
        }
        if let Some(live) = &mut self.live {
            live.activate();
        }
        Ok(())
    }
    fn recovery_failure(&mut self, error: anyhow::Error, recovery: anyhow::Error) -> anyhow::Error {
        let failure = format!("Recovery failed: {recovery:#}");
        // An authenticated, responsive listener can still be running rules
        // that were never committed. Revoke control *before* attempting OS
        // restoration. If stop fails, retain ownership solely to retry Stop.
        if let Some(live) = &mut self.live {
            live.control.quarantine(&mut live.tun);
            live.forwards = Default::default();
        }
        let had_proxy = self.proxy.owns_lease();
        let result = self.shutdown();
        if recovery.is::<UnconfirmedTun>()
            || result.as_ref().is_err_and(|e| e.is::<UnconfirmedTun>())
        {
            let detail = result.err().map(|e| format!("; {e:#}")).unwrap_or_default();
            return error
                .context(format!("{failure}{detail}"))
                .context(UnconfirmedTun::General);
        }
        error.context(match result {
            Ok(()) if had_proxy => {
                format!("{failure}; Core stopped; original system proxy restored")
            }
            Ok(()) => format!("{failure}; No running core"),
            Err(e) if self.live.is_none() => {
                format!("{failure}; Core stopped; system proxy restore failed: {e:#}")
            }
            Err(e) => format!("{failure}; Stop the core manually: {e:#}"),
        })
    }
    fn replace(&mut self, plan: Plan, rebind: bool) -> Result<()> {
        // Drop the old runtime file before writing its successor. A failed
        // supervisor wait must not leave a stopped process in status().
        self.finish_stop(Ok(()), Process::stop)?;
        self.launch(plan)?;
        if rebind {
            self.set_proxy(true)?;
        }
        Ok(())
    }
    pub fn set_proxy(&mut self, enabled: bool) -> Result<()> {
        if !enabled {
            let result = self.proxy.disable();
            if !self.proxy.owns_lease() {
                self.pac = None;
            }
            return result;
        }
        self.check_lease()?;
        ensure!(!self.proxy.active(), msgid!("System proxy already enabled"));
        self.check_alive()?;
        let live = self.live.as_ref().context(msgid!("Start Mihomo first"))?;
        live.verify(&live.plan)?;
        let n = &live.plan.net;
        let port = live.plan.endpoints.mixed;
        let pac = n.pac.then(|| Pac::serve(&n.pac_script, port)).transpose()?;
        let bypass = (!n.pac).then(|| manual_bypass(&n.bypass, n.use_default_bypass));
        let result = self.proxy.enable_with(
            port,
            bypass.as_deref(),
            pac.as_ref().map(|p| p.url.as_str()),
        );
        // A failed apply and rollback can still leave the PAC URL published.
        if self.proxy.owns_lease() {
            self.pac = pac;
        }
        result
    }
    pub fn guard(&mut self) -> Result<bool> {
        if self.live.is_none() || !self.proxy.active() {
            return Ok(false);
        }
        self.check_alive()?;
        self.proxy.guard()
    }
    pub fn remember(&mut self, group: String, node: Option<String>) {
        if let Some(live) = &mut self.live {
            live.plan.remember(group, node);
        }
    }
}

impl Drop for Mihomo {
    fn drop(&mut self) {
        // Never clear an interrupted launch implicitly, or issue a fresh
        // service request from a destructor.
        let _ = self.shutdown();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data::atomic_write;

    #[test]
    fn startup_probes_catch_fast_boot_without_sustained_busy_polling() {
        // Simulate immediate failures until the child is ready. No clock,
        // process or listening port is involved.
        for (ceiling, ready, detected) in [(12, 3, 4), (32, 6, 8), (32, 15, 16), (32, 42, 48)] {
            let mut elapsed = Duration::ZERO;
            while elapsed < Duration::from_millis(ready) {
                let delay = startup_poll_delay(elapsed, ceiling);
                assert!(delay >= Duration::from_millis(4));
                assert!(delay <= Duration::from_millis(ceiling));
                elapsed += delay;
            }
            assert_eq!(elapsed, Duration::from_millis(detected));
            assert_eq!(
                startup_poll_delay(Duration::from_millis(100), ceiling),
                Duration::from_millis(ceiling)
            );
        }
    }

    #[cfg(any(target_os = "macos", windows))]
    #[test]
    fn interrupted_launch_fences_all_replacements_even_after_reopening() -> Result<()> {
        let temp = tempfile::tempdir()?;
        // No service request: a malformed receipt fails before constructing
        // the broker. It must never be treated as an idle or absent session.
        let marker = temp.path().join("tun-recovery.json");
        fs::write(&marker, b"invalid")?;
        let state = State::default();
        for _ in 0..2 {
            let mut core = Mihomo::new(temp.path());
            let status = core.status();
            assert!(!status.running && status.control_unavailable && status.tun_unknown);
            assert!(status.usable_port().is_none() && status.check_system_route().is_err());
            assert!(core.start(&state).unwrap_err().is::<UnconfirmedTun>());
            assert!(
                core.set_managed_tun(&state, true)
                    .unwrap_err()
                    .is::<UnconfirmedTun>()
            );
            assert!(
                core.set_managed_tun(&state, false)
                    .unwrap_err()
                    .is::<UnconfirmedTun>()
            );
            assert!(core.stop().unwrap_err().is::<UnconfirmedTun>());
            assert_eq!(status, core.status());
            assert_eq!(fs::read(&marker)?, b"invalid");
            assert!(!temp.path().join("runtime").exists());
        }
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn engine_process_simplifies_windows_paths_only_in_arguments() {
        let bin = Path::new(r"\\?\C:\JetClash\mihomo.exe");
        let dir = Path::new(r"\\?\C:\用户 数据\runtime");
        for (config, expected) in [
            (Path::new("-"), "-"),
            (
                Path::new(r"\\?\C:\用户 数据\runtime\config.yaml"),
                r"C:\用户 数据\runtime\config.yaml",
            ),
        ] {
            let cmd = engine_process(bin, dir, config);
            assert_eq!(cmd.get_program(), bin.as_os_str());
            assert_eq!(cmd.get_current_dir(), Some(dir));
            assert_eq!(
                cmd.get_args().collect::<Vec<_>>(),
                ["-d", r"C:\用户 数据\runtime", "-f", expected]
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn engine_process_preserves_verbatim_only_windows_paths() {
        let dir = r"\\?\C:\JetClash\runtime.";
        let config = r"\\?\C:\JetClash\runtime.\config.yaml";
        let cmd = engine_process(Path::new("mihomo.exe"), Path::new(dir), Path::new(config));
        assert_eq!(
            cmd.get_args().collect::<Vec<_>>(),
            ["-d", dir, "-f", config]
        );
    }

    #[test]
    fn managed_engine_ignores_environment_config_and_hooks() {
        let command = engine_process(Path::new("mihomo"), Path::new("runtime"), Path::new("-"));
        for key in [
            "CLASH_CONFIG_STRING",
            "CLASH_POST_UP",
            "CLASH_POST_DOWN",
            "CLASH_OVERRIDE_SECRET",
            "CLASH_OVERRIDE_EXTERNAL_CONTROLLER_UNIX",
            "CLASH_OVERRIDE_EXTERNAL_CONTROLLER_PIPE",
            "CLASH_OVERRIDE_EXTERNAL_CONTROLLER",
            "CLASH_OVERRIDE_EXTERNAL_CONTROLLER_TLS",
            "SKIP_SAFE_PATH_CHECK",
            "DISABLE_LOOPBACK_DETECTOR",
        ] {
            assert!(
                command
                    .get_envs()
                    .any(|(name, set)| name == key && set.is_none())
            );
        }
    }

    #[test]
    fn unverified_or_stranded_listeners_are_never_proxy_routes() {
        let mut status = CoreStatus::default();
        assert!(status.check_system_route().is_ok()); // an unrelated OS proxy
        status.recovery = true;
        assert!(status.check_system_route().is_err());
        status.recovery = false;
        status.system = true;
        status.mixed = 8888;
        assert!(status.check_system_route().is_err());
        status.running = true;
        assert_eq!(status.usable_port(), Some(8888));
        assert!(status.check_system_route().is_ok());
        status.control_unavailable = true;
        assert_eq!(status.usable_port(), None);
        assert!(status.check_system_route().is_err());
        status.system = false;
        assert!(status.check_system_route().is_err());
    }

    #[test]
    #[ignore = "requires verified local Mihomo; isolated loopback only"]
    fn udp_staging_conflict_preserves_the_first_live_flow() -> Result<()> {
        use crate::data::{ForwardProtocol, PortForward};
        crate::watchdog::libtest_entry()?;
        let root = tempfile::tempdir()?;
        let mut ports = crate::fixture_ports::FixturePorts::default();
        #[cfg(target_os = "macos")]
        let target = ports.udp(std::net::Ipv6Addr::LOCALHOST)?;
        #[cfg(not(target_os = "macos"))]
        let target = ports.udp(LOCAL)?;
        let client = ports.udp(LOCAL)?;
        let timeout = Some(Duration::from_secs(4));
        target.set_read_timeout(timeout)?;
        client.set_read_timeout(timeout)?;
        let mut state = State::default();
        let dest = target.local_addr()?;
        state.network.mixed_port = ports.pair(LOCAL)?.2;
        let (_tcp_guard, reserved, port) = ports.pair(LOCAL)?;
        state.network.forwards.push(PortForward {
            enabled: true,
            protocol: ForwardProtocol::Udp,
            local_port: port,
            target_host: dest.ip().to_string(),
            target_port: dest.port(),
            proxy: "DIRECT".into(),
        });
        let mut core = Mihomo::new(root.path());
        drop(reserved);
        core.start(&state)?;
        let before = core.status();
        let initial = core.live.as_ref().unwrap().plan.gateways.clone();
        assert!(!initial.used());
        let (_other_guard, reserved, other) = ports.pair(LOCAL)?;
        state.network.forwards[0].local_port = other;
        let exchange = |marker: &[u8]| -> Result<_> {
            client.send_to(marker, (LOCAL, port))?;
            let mut bytes = [0; 32];
            let (n, peer) = target.recv_from(&mut bytes)?;
            assert_eq!(&bytes[..n], marker);
            target.send_to(marker, peer)?;
            let (n, source) = client.recv_from(&mut bytes)?;
            assert_eq!(&bytes[..n], marker);
            assert_eq!(source, (LOCAL, port).into());
            Ok(peer)
        };
        let mut held = None;
        let mut first = None;
        drop(reserved);
        let result = core.apply_reviewed(
            &state,
            false,
            None,
            || {
                // Only after preflight does the port become unavailable and
                // the still-running worker admit its first real datagram.
                held = Some(UdpSocket::bind((LOCAL, other))?);
                first = Some(exchange(b"late")?);
                Ok(())
            },
            || panic!("occupied port committed"),
        );
        assert!(held.is_some() && initial.used());
        assert!(format!("{:#}", result.unwrap_err()).contains("Port already in use"));
        assert_eq!(core.status(), before);
        let live = core.live.as_ref().unwrap();
        assert!(live.plan.gateways.used_inbounds() == initial.used_inbounds());
        assert_eq!(Some(exchange(b"same flow")?), first);
        core.stop()
    }

    #[test]
    fn process_and_proxy_results_never_replace_the_tun_cleanup_receipt() {
        for mask in 0..8 {
            let result = |bit, reason: &'static str| {
                if mask & bit != 0 {
                    Err(anyhow::anyhow!(reason))
                } else {
                    Ok(())
                }
            };
            let done = stop_result(
                result(1, "proxy error"),
                result(2, "process error"),
                result(4, "lease error"),
            );
            if mask == 0 {
                done.unwrap();
                continue;
            }
            let error = done.unwrap_err().context("outer operation");
            let message = format!("{error:#}");
            assert_eq!(message.contains("proxy error"), mask & 1 != 0);
            assert_eq!(message.contains("process error"), mask & 2 != 0);
            assert_eq!(message.contains("lease error"), mask & 4 != 0);
            assert_eq!(
                Mihomo::cleanup_warning(&error),
                (mask & 4 != 0).then(|| UnconfirmedTun::General.to_string())
            );
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn only_a_confirmed_stop_with_pending_dns_gets_the_network_retry_hint() {
        use jetclash_tun::hosted::DnsNotRestored;

        for (proxy, core) in [(true, true), (true, false), (false, true), (false, false)] {
            let result = stop_result(
                proxy.then_some(()).context("proxy restore failed"),
                core.then_some(()).context("process exit unconfirmed"),
                Err(DnsNotRestored.into()),
            );
            let error = result.unwrap_err().context("lease lost");
            assert!(error.is::<UnconfirmedTun>());
            assert!(format!("{error:#}").contains(&DnsNotRestored.to_string()));
            let notice = Mihomo::cleanup_warning(&error).unwrap();
            assert_eq!(notice.contains("retry TUN cleanup"), proxy && core);
            assert_eq!(notice.contains("system proxy"), !proxy || !core);
        }
        assert!(Mihomo::cleanup_warning(&DnsNotRestored.into()).is_none());
    }

    #[test]
    #[ignore = "requires verified local Mihomo and GeoData; isolated loopback only"]
    fn quarantined_stop_retries_process_even_if_proxy_restore_fails() -> Result<()> {
        crate::watchdog::libtest_entry()?;
        let temp = tempfile::tempdir()?;
        let mut state = State::default();
        state.network.mixed_port = unused(&state.network, &[])?;
        let mut core = Mihomo::new(&temp.path().canonicalize()?);
        core.start(&state)?;
        let before = core.status();
        let proxy = || Err(anyhow::anyhow!("synthetic proxy failure"));
        assert!(
            core.finish_stop(proxy(), |_| panic!("healthy lease"))
                .is_err()
        );
        assert_eq!(core.status(), before);
        let live = core.live.as_mut().unwrap();
        live.control.quarantine(&mut live.tun);
        let error = core
            .finish_stop(proxy(), |_| bail!("synthetic stop failure"))
            .unwrap_err();
        let reason = format!("{error:#}");
        assert!(reason.contains("synthetic proxy") && reason.contains("synthetic stop"));
        let held = core.status();
        assert!(held.running && held.control_unavailable && held.tun_unknown);
        assert_eq!(held.pid, before.pid);
        assert!(held.usable_port().is_none());
        assert!(core.api().is_err() && core.check_alive().is_err());
        assert!(core.set_mode(Mode::Global).is_err());
        assert!(core.finish_stop(proxy(), Process::stop).is_err());
        assert!(!core.status().running);
        assert!(TcpStream::connect((LOCAL, before.mixed)).is_err());

        // The same ownership rule applies to a process that never became
        // ready, including the replacement used during rollback.
        core.start(&state)?;
        let pid = core.status().pid;
        let live = core.live.as_mut().unwrap();
        live.control = Control::Recheck;
        let plan = live.plan.clone();
        let error = core.failed_start(anyhow::anyhow!("synthetic startup failure"), |_| {
            bail!("synthetic wait timeout")
        });
        let reason = format!("{error:#}");
        assert!(reason.contains("synthetic startup") && reason.contains("synthetic wait"));
        assert!(core.api().is_err() && core.check_alive().is_err());
        assert!(core.start(&state).is_err() && core.launch(plan).is_err());
        assert!(core.status().control_unavailable);
        assert_eq!(core.status().pid, pid);
        core.stop()?;
        assert!(!core.status().running);
        Ok(())
    }

    fn update_record(root: &Path) -> Result<PathBuf> {
        let dir = root.join("core-updates");
        private_dir(&dir)?;
        let file = dir.join("selection.json");
        let [major, minor, patch] = jetclash_updates::version(update::BUNDLED)?;
        let selection = serde_json::json!({
            "current": Engine::Stable {
                slot: 0,
                tag: format!("v{major}.{minor}.{}", patch + 1),
                sha256: jetclash_updates::digest(b"original"),
            },
            "previous": Engine::Bundled,
        });
        atomic_write(&file, &serde_json::to_vec(&selection)?)?;
        Ok(file)
    }

    #[test]
    #[ignore = "requires verified local Mihomo and GeoData"]
    fn core_recovery_preserves_live_process_when_slot_is_lost() -> Result<()> {
        crate::watchdog::libtest_entry()?;
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        let mut state = State::default();
        state.network.mixed_port = unused(&state.network, &[])?;
        let mut core = Mihomo::new(&root);
        core.start(&state)?;
        let pid = core.status().pid.unwrap();
        // Model the running slot without executing a second, unverified binary.
        let file = update_record(&root)?;
        let record = fs::read(&file)?;
        let slot = file.with_file_name(format!("mihomo-0{}", env::consts::EXE_SUFFIX));
        let plan = &mut core.live.as_mut().unwrap().plan;
        plan.engine = update::current(&root)?;
        plan.bin = slot.clone();
        let expected = core.core_update_status()?;
        assert!(core.reset_core_update(&state, Some(&expected)).is_err());
        for damaged in [false, true] {
            if damaged {
                atomic_write(&slot, b"damaged")?;
            }
            let error = core.rollback_core_update(&state).unwrap_err();
            assert!(error.to_string().contains("offline"), "{error:#}");
            assert_eq!(core.status().pid, Some(pid));
            assert_eq!(core.api()?.version()?, update::BUNDLED);
            assert_eq!(fs::read(&file)?, record);
        }
        core.stop()?;
        core.rollback_core_update(&state)?;
        assert_eq!(core.core_update_status()?.current, update::BUNDLED);
        assert!(!core.status().running);
        Ok(())
    }

    #[test]
    #[ignore = "requires verified local Mihomo and GeoData"]
    fn core_recovery_reset_preserves_incompatible_profile() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        let mut core = Mihomo::new(root);
        let mut state = State::default();
        let yaml = "proxies: []\nrules: ['MATCH,missing-group']";
        state.profiles[0].yaml = yaml.into();
        let file = update_record(root)?;
        let expected = core.core_update_status()?;
        assert!(core.rollback_core_update(&state).is_err());
        assert_eq!(core.core_update_status()?, expected);
        core.reset_core_update(&state, Some(&expected))?;
        assert_eq!(core.core_update_status()?.current, update::BUNDLED);
        assert_eq!(state.active().yaml.as_ref(), yaml);
        assert!(!core.status().running);

        // Neither the selection nor the profile needs to be parseable.
        let yaml = "rules: [";
        state.profiles[0].yaml = yaml.into();
        atomic_write(&file, b"{")?;
        assert!(core.reset_core_update(&state, Some(&expected)).is_err());
        assert_eq!(fs::read(&file)?, b"{");
        core.reset_core_update(&state, None)?;
        assert_eq!(core.core_update_status()?.current, update::BUNDLED);
        assert_eq!(core.core_update_status()?.previous, None);
        assert_eq!(state.active().yaml.as_ref(), yaml);
        assert!(!core.status().running);
        assert!(core.validate(&state, state.active()).is_err());
        Ok(())
    }

    pub(super) fn plan() -> Plan {
        Plan {
            bin: PathBuf::new(),
            root: PathBuf::new(),
            engine: Engine::Bundled,
            dir: PathBuf::new(),
            net: Network::default(),
            endpoints: Endpoints {
                mixed: 50001,
                controller: 50002,
                secret: String::new(),
            },
            dns: None,
            yaml: "".into(),
            #[cfg(any(target_os = "macos", windows))]
            hosted: None,
            #[cfg(any(target_os = "macos", windows))]
            feeds: Default::default(),
            gateways: Default::default(),
            rules: Default::default(),
            selected: BTreeMap::new(),
            global_default: None,
            global_visited: false,
            global_snapshot_only: false,
        }
    }

    #[test]
    fn removing_udp_and_reconfiguring_dns_requires_a_clean_bind() {
        use crate::data::{ForwardProtocol, PortForward};
        let mut before = Network::default();
        before.forwards.push(PortForward {
            enabled: true,
            protocol: ForwardProtocol::Both,
            local_port: 18443,
            target_host: "::1".into(),
            target_port: 15555,
            proxy: "DIRECT".into(),
        });
        let mut after = before.clone();
        after.forwards[0].protocol = ForwardProtocol::Tcp;
        assert!(can_reload(&before, &after));
        after.dns_enabled = true;
        after.dns_yaml = "listen: 127.0.0.1:18443".into();
        assert!(!can_reload(&before, &after));
        after.forwards.clear();
        assert!(!can_reload(&before, &after));
        before.forwards[0].protocol = ForwardProtocol::Tcp;
        assert!(can_reload(&before, &after));
    }

    #[test]
    fn tun_changes_retain_listeners_and_require_exact_readback() {
        for expected in [false, true] {
            assert!(verify_tun(expected, Some(expected)).is_ok());
            assert!(verify_tun(expected, Some(!expected)).is_err());
            assert!(verify_tun(expected, None).is_err());
        }
        let before = Network::default();
        let mut after = before.clone();
        after.tun = true;
        after.tun_stack = "gvisor".into();
        after.dns_enabled = true;
        assert!(can_reload(&before, &after));
        after.controller_port = Some(8820);
        assert!(!can_reload(&before, &after));
        after.controller_port = None;
        after.extra_yaml = "listeners: []".into();
        assert!(!can_reload(&before, &after));
        assert!(check_tun_permission(false).is_ok());
        assert!(check_tun_permission(true).is_err());
    }

    #[test]
    fn manual_proxy_follows_actual_port_and_effective_bypass() {
        let mut old = plan();
        old.net.bypass = "*.example".into();
        old.net.use_default_bypass = true;
        let mut next = old.clone();
        next.endpoints.controller += 1;
        next.net.pac_script.clear();
        next.net.bypass = " *.example ".into();
        assert!(same_proxy(&old, &next));
        next.net.use_default_bypass = false;
        assert!(!same_proxy(&old, &next));
        next.net.use_default_bypass = true;
        next.net.bypass = "*.other".into();
        assert!(!same_proxy(&old, &next));
        next.net = old.net.clone();
        next.endpoints.mixed += 1;
        assert!(!same_proxy(&old, &next));
    }

    #[test]
    fn pac_reuse_requires_same_script_mode_and_listener() {
        let mut old = plan();
        old.net.pac = true;
        let mut next = old.clone();
        next.net.bypass = "*.example".into();
        next.net.allow_lan = !old.net.allow_lan;
        assert!(same_proxy(&old, &next));
        next.net.pac = false;
        assert!(!same_proxy(&old, &next));
        next.net.pac = true;
        next.endpoints.mixed += 1;
        assert!(!same_proxy(&old, &next));
        next.endpoints.mixed = old.endpoints.mixed;
        next.net.pac_script.push_str("// changed");
        assert!(!same_proxy(&old, &next));
    }

    #[test]
    fn preflight_waits_for_both_transports_of_an_inherited_listener() -> Result<()> {
        let mut ports = crate::fixture_ports::FixturePorts::default();
        let (tcp, udp, mixed) = ports.pair(LOCAL)?;
        let mut next = plan();
        next.endpoints.mixed = mixed;
        next.endpoints.controller = ports.pair(LOCAL)?.2;
        next.preflight(Some(&next))?;
        assert!(next.probe_ports(None).is_err());
        drop(tcp);
        assert!(next.probe_ports(None).is_err());
        let closing = thread::spawn(move || {
            thread::sleep(Duration::from_millis(85));
            drop(udp);
        });
        next.preflight(None)?;
        closing.join().unwrap();
        assert_eq!(next.endpoints.mixed, mixed);
        Ok(())
    }

    #[test]
    fn persistent_mixed_conflict_uses_a_temporary_cold_endpoint() -> Result<()> {
        let mut ports = crate::fixture_ports::FixturePorts::default();
        let (_tcp, _udp, mixed) = ports.pair(LOCAL)?;
        let mut previous = plan();
        previous.net.mixed_port = mixed;
        previous.endpoints.mixed = mixed;
        previous.endpoints.controller = ports.pair(LOCAL)?.2;
        let mut next = previous.clone();
        next.endpoints = Plan::endpoints(&next.net, Some(&previous), None)?;
        assert_eq!(next.endpoints.mixed, mixed);
        let start = Instant::now();
        let error = next.preflight(None).unwrap_err();
        assert!(start.elapsed() >= PORT_SETTLE);
        assert_eq!(error.downcast_ref::<PortInUse>(), Some(&PortInUse(mixed)));
        let fallback = Plan::endpoints(&next.net, None, None)?;
        assert_ne!(fallback.mixed, mixed);
        assert_eq!(next.net.mixed_port, mixed);
        assert!(available(fallback.mixed, true));
        Ok(())
    }

    #[test]
    fn both_spawns_blocked_leave_no_live_core() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut core = Mihomo::new(dir.path());
        let held = TcpListener::bind((LOCAL, 0))?;
        let mut old = plan();
        old.root = dir.path().into();
        old.dir = dir.path().join("runtime");
        crate::data::private_dir(&old.dir)?;
        // Model the point just after preflight and snapshotting. An inherited
        // port can be taken between stopping the old core and either spawn.
        old.endpoints.controller = held.local_addr()?.port();
        old.preflight(Some(&old))?;
        let error = core
            .install_transition(old.clone(), old, false, false, Replay::Profile, || {
                panic!("committed failed spawn")
            })
            .unwrap_err();
        assert!(error.to_string().contains("No running core"));
        assert!(!core.status().running);
        assert!(core.api().is_err());
        Ok(())
    }

    #[test]
    fn fallback_port_never_overrides_persistent_settings() {
        let dir = tempfile::tempdir().unwrap();
        let mut state = State::default();
        let held = TcpListener::bind((LOCAL, 0)).unwrap();
        let port = held.local_addr().unwrap().port();
        state.network.mixed_port = port;
        let other = unused(&state.network, &[]).unwrap();
        assert_ne!(other, port);
        assert_eq!(state.network.mixed_port, port);
        assert!(dir.path().read_dir().unwrap().next().is_none());
    }
}
