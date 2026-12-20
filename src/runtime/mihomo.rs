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
    data::{Mode, Network, Profile, State, now, private_dir},
    system_proxy::{SystemProxy, manual_bypass},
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
mod routing;
#[cfg(unix)]
mod service;

const LOCAL: Ipv4Addr = Ipv4Addr::LOCALHOST;
const DNS_UNAVAILABLE: &str = "DNS 监听地址不可用，请检查地址和 TCP、UDP 端口。 · DNS listener unavailable. Check the address and both TCP and UDP ports.";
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
    bail!("找不到内核 · Bundled Mihomo is missing")
}

fn stage_data(root: &Path, service: bool) -> Result<(PathBuf, PathBuf)> {
    let (bin, assets) = bundled_resources()?;
    ensure!(
        bin.is_file(),
        "缺少 Mihomo · Run scripts/prepare-engines.py"
    );
    let dir = root.join(if service { "service" } else { "runtime" });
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
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x08000000);
    }
    cmd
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

fn unused(n: &Network, avoid: &[u16]) -> Result<u16> {
    for _ in 0..32 {
        let port = TcpListener::bind((LOCAL, 0))?.local_addr()?.port();
        if !avoid.contains(&port)
            && !n.ports().any(|p| p == port)
            && !n.active_forwards().any(|f| f.target_port == port)
            && UdpSocket::bind((LOCAL, port)).is_ok()
        {
            return Ok(port);
        }
    }
    bail!("没有可用的本地端口 · No available local port")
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
        Err(_) => bail!("无法打开转发端口。 · Could not open the forwarding port."),
    }
}

fn preflight_forwards(net: &Network, old: Option<&Network>) -> Result<()> {
    for (port, transport) in forward_sockets(net) {
        let held = old.is_some_and(|n| forward_sockets(n).any(|s| s == (port, transport)));
        ensure!(
            held || !bound(port, transport)?,
            "端口已被占用。 · Port already in use."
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
    gateways: forwarding::Gateways,
    rules: crate::rules::RulePlan,
    selected: BTreeMap<String, String>,
    global_default: Option<String>,
    global_visited: bool,
    // A replay needs the exact selector even when nobody has chosen GLOBAL.
    global_snapshot_only: bool,
    service: bool,
}

impl Plan {
    fn endpoints(
        n: &Network,
        old: Option<&Plan>,
        service: bool,
        dns: Option<u16>,
    ) -> Result<Endpoints> {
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
        let secret = if !service && !n.controller_secret.is_empty() {
            n.controller_secret.clone()
        } else if let Some(old) = old.filter(|p| {
            p.service == service
                && p.endpoints.controller == controller
                && (service || p.net.controller_secret.is_empty())
        }) {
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
        service: bool,
        recovery: Option<Engine>,
        approval: Option<&crate::rules::Approval>,
    ) -> Result<Self> {
        state.validate()?;
        let n = &state.network;
        ensure!(
            !service || n.active_forwards().next().is_none(),
            "请暂停端口转发后再使用独占服务。 · Pause port forwarding before using the exclusive service."
        );
        if let Some(old) = old {
            // Automatically chosen ports are not part of Network::ports().
            // A new tunnel must not displace an authenticated live endpoint.
            ensure!(
                !n.active_forwards().any(|f| {
                    f.local_port == old.endpoints.mixed || f.local_port == old.endpoints.controller
                }),
                "端口已被占用。 · Port already in use."
            );
        }
        let (bin, dir) = stage_data(root, service)?;
        let engine = if service {
            Engine::Bundled
        } else if let Some(previous) = recovery {
            previous
        } else {
            update::current(root)?
        };
        if let Some(live) = old {
            ensure!(
                engine == live.engine,
                "Core selection changed outside the control worker"
            );
        }
        let bin = engine.resolve(root, bin)?;
        let (mut doc, endpoints) = config::compile_with_endpoints(state, profile, |dns| {
            Self::endpoints(n, old, service, dns)
        })?;
        if let Some(review) = approval {
            review.check(&doc)?;
        }
        let map = doc.as_object_mut().context("Invalid compiled profile")?;
        let dns = dns::Listener::from_config(map)?;
        // The current IPC cannot attest privileged TCP and UDP sockets. Do
        // not infer service readiness from a bind performed as the GUI user.
        ensure!(
            !service || dns.is_none(),
            "使用独占服务前，请移除 DNS 监听地址。 · Remove DNS listen before using the exclusive service."
        );
        map.shift_remove("mode");
        map.shift_remove("log-level");
        let gateways = if profile.id == state.active {
            forwarding::Gateways::prepare(n, &endpoints, map)?
        } else {
            // Inactive profile validation runs the validator only.
            forwarding::Gateways::default()
        };
        let global_default = routing::global_default(&doc);
        let yaml = config::yaml(&doc)?.into();
        let rules = crate::rules::RulePlan::prepare(
            &dir,
            &profile.rule_library,
            old.map(|plan| &plan.rules),
            &doc,
        )?;
        Ok(Self {
            bin,
            root: root.to_owned(),
            engine,
            dir,
            net: profile.network_with_dns(n),
            endpoints,
            dns,
            yaml,
            gateways,
            rules,
            selected: profile.selected.clone(),
            global_default,
            global_visited: n.mode == Mode::Global,
            global_snapshot_only: false,
            service,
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
            "代理模式未生效 · Mode mismatch"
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
        ensure!(
            actual == self.selected,
            "代理节点与变更前不一致 · Selection mismatch"
        );
        Ok(())
    }
}

impl Engine {
    fn check_version(&self, bin: &Path, dir: &Path) -> Result<()> {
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
                    thread::sleep(Duration::from_millis(12))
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

impl Plan {
    fn validate(&self) -> Result<()> {
        // An unnamed file keeps a killed validator from leaving a readable
        // YAML copy behind. Mihomo reads -f - from stdin without a pipe writer.
        let mut file = tempfile::tempfile_in(&self.dir)?;
        self.write_to(&mut file)?;
        file.rewind()?;
        let mut check = engine_process(&self.bin, &self.dir, Path::new("-"))
            .arg("-t")
            .stdin(file)
            .spawn()
            .context("无法运行 Mihomo · Failed to start validator")?;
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
                    bail!("Mihomo 配置校验失败 · Invalid configuration. {detail}");
                }
                Ok(None) if started.elapsed() < Duration::from_secs(12) => {
                    thread::sleep(Duration::from_millis(12))
                }
                result => {
                    terminate(&mut check)?;
                    result?;
                    bail!("Mihomo 配置校验超时 · Validation timed out")
                }
            }
        }
    }

    fn preflight(&self, old: Option<&Plan>) -> Result<()> {
        let held = |p| old.is_some_and(|o| o.ports().any(|a| a == p));
        for port in self.ports() {
            ensure!(
                held(port) || available(port, port == self.endpoints.mixed),
                "端口 {port} 已被占用 · Port already in use"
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
            Some(self.endpoints.controller),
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Health {
    Running,
    #[cfg(unix)]
    Changed,
    Gone,
}

enum Process {
    Child(crate::watchdog::Managed),
    #[cfg(unix)]
    Service(jetclash_service::Session),
}
impl Process {
    // Gone is definitive exit/displacement. A recovering service still owns
    // its generation, but must not receive controller traffic.
    fn health(&mut self) -> Result<Health> {
        match self {
            Self::Child(child) => Ok(if child.try_wait()?.is_none() {
                Health::Running
            } else {
                Health::Gone
            }),
            #[cfg(unix)]
            Self::Service(session) => match session.observe()? {
                jetclash_service::Observation::Running { changed: true } => Ok(Health::Changed),
                jetclash_service::Observation::Running { changed: false } => Ok(Health::Running),
                jetclash_service::Observation::Recovering => bail!("Service core recovering"),
                jetclash_service::Observation::Displaced => Ok(Health::Gone),
            },
        }
    }
    fn stop(&mut self) -> Result<()> {
        match self {
            Self::Child(child) => child.stop(),
            #[cfg(unix)]
            Self::Service(session) => session.stop(),
        }
    }
}

struct Live {
    process: Process,
    config_file: Option<file::RuntimeFile>,
    forwards: forwarding::Listeners,
    #[cfg(target_os = "macos")]
    udp_activated: bool,
    retired: forwarding::Retired,
    records: Receiver<Record>,
    api: Controller,
    plan: Plan,
    version: String,
    since: u64,
    instance: Uuid,
    tun: Option<bool>,
    control: Control,
}
impl Drop for Live {
    fn drop(&mut self) {
        self.forwards = Default::default();
        let _ = self.process.stop();
    }
}

impl Live {
    fn launch(plan: Plan) -> Result<Self> {
        plan.preflight(None)?;
        let mut forwards = forwarding::Listeners::default();
        forwards.stage(&plan.net)?;
        let (process, records, config_file) = if plan.service {
            #[cfg(unix)]
            {
                ensure!(
                    plan.bin == Path::new(jetclash_service::PACKAGED_ENGINE),
                    "服务模式需将正式版安装至指定的系统目录 · Service mode requires a system installation"
                );
                let session = jetclash_service::Session::start_after_confirmation(
                    &plan.bin,
                    &plan.dir,
                    &plan.document(),
                )?;
                (
                    Process::Service(session),
                    std::sync::mpsc::channel().1,
                    None,
                )
            }
            #[cfg(not(unix))]
            bail!("Service mode unavailable")
        } else {
            let file = file::RuntimeFile::publish(&plan)?;
            let mut child = update::launch(&plan.root, &plan.engine, || {
                crate::watchdog::spawn(&plan.bin, &plan.dir)
            })?;
            let records = child.pipes();
            (Process::Child(child), records, Some(file))
        };
        let api = Controller::new(plan.endpoints.controller, &plan.endpoints.secret);
        Ok(Self {
            process,
            config_file,
            forwards,
            #[cfg(target_os = "macos")]
            udp_activated: false,
            retired: Default::default(),
            records,
            api,
            plan,
            version: String::new(),
            since: now(),
            instance: Uuid::new_v4(),
            tun: None,
            control: Control::Recheck,
        })
    }
    fn wait_ready(&mut self) -> Result<()> {
        let live = self;
        let started = Instant::now();
        #[cfg(unix)]
        let mut observed = false;
        loop {
            match live.process.health() {
                Err(_) if live.plan.service && started.elapsed() < Duration::from_secs(12) => {
                    thread::sleep(Duration::from_millis(150));
                    continue;
                }
                Err(error) => return Err(error),
                Ok(Health::Gone) => {
                    let detail = live
                        .records
                        .try_iter()
                        .filter(|r| r.level == log::Level::Error)
                        .map(|r| r.message)
                        .next()
                        .unwrap_or_default();
                    bail!("Mihomo 启动失败 · Process exited. {detail}")
                }
                #[cfg(unix)]
                Ok(health) if live.plan.service => {
                    service::check_start_identity(observed, health)?;
                    observed = true;
                }
                Ok(_) => (),
            }
            if let Ok(version) = live.api.version() {
                if live.plan.engine != Engine::Bundled {
                    ensure!(
                        version == live.plan.engine.tag(),
                        "Unexpected running Mihomo version"
                    );
                }
                live.version = version;
                if live.verify(&live.plan).is_ok() {
                    #[cfg(windows)]
                    if let Some(file) = &mut live.config_file {
                        file.delete_on_close()?;
                    }
                    #[cfg(unix)]
                    if let Process::Service(session) = &live.process {
                        session.confirm_core()?;
                    }
                    live.plan.apply_selections(&live.api)?;
                    #[cfg(unix)]
                    if let Process::Service(session) = &live.process {
                        session.confirm_core()?;
                    }
                    live.forwards.prepare(&live.plan)?;
                    live.tun = Some(live.plan.net.tun);
                    live.control = Control::Ready;
                    return Ok(());
                }
            }
            if started.elapsed() >= Duration::from_secs(12) {
                live.verify(&live.plan)
                    .context("Mihomo 尚未就绪 · Startup failed")?;
                bail!("控制接口启动超时 · Controller timeout");
            }
            thread::sleep(Duration::from_millis(if live.plan.service {
                150
            } else {
                32
            }));
        }
    }
    fn verify(&self, plan: &Plan) -> Result<()> {
        let status = self.api.config()?;
        self.verify_config(plan, &status)
    }
    fn verify_config(&self, plan: &Plan, status: &crate::controller::LiveConfig) -> Result<()> {
        ensure!(
            status.mixed_port == plan.endpoints.mixed && status.allow_lan == plan.net.allow_lan,
            "监听配置未生效 · Listener mismatch"
        );
        plan.verify_route_config(status)?;
        verify_tun(plan.net.tun, status.tun_enabled())?;
        plan.rules.verify(&self.api)?;
        if let Some(listener) = plan.dns {
            // wait_ready retries asynchronously opened sockets. Unchanged
            // listeners must already be present during a hot reload.
            ensure!(
                matches!(&self.process, Process::Child(child) if dns::owns(child.id(), listener.address)),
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
                .with_context(|| format!("端口 {port} 未就绪 · Listener not ready"))?;
        }
        Ok(())
    }
    fn reload(&mut self, plan: Plan) -> Result<()> {
        self.forwards.stage(&plan.net)?;
        self.reload_staged(plan)
    }
    fn reload_staged(&mut self, mut plan: Plan) -> Result<()> {
        // Only check for used identities after staging joins the old worker:
        // its first private handshake could finish during the handoff.
        // A rollback plan may contain names still attached to in-flight dials.
        // Never reuse them for new flows on the same core.
        plan.gateways.rotate_used(&plan.net, &plan.endpoints)?;
        let retired = self.plan.gateways.used_inbounds();
        self.retired.record(retired.clone(), Instant::now());
        self.api.reload(&plan.document())?;
        self.api.close_forwarded(&retired)?;
        self.verify(&plan)?;
        self.forwards.prepare(&plan)?;
        self.publish_config(&plan)?;
        plan.apply_selections(&self.api)?;
        self.tun = Some(plan.net.tun);
        self.plan = plan;
        Ok(())
    }

    fn publish_config(&mut self, plan: &Plan) -> Result<()> {
        // On Windows the last handle must close before reusing the name.
        #[cfg(windows)]
        {
            self.config_file = None;
            let mut next = file::RuntimeFile::publish(plan)?;
            next.delete_on_close()?;
            self.config_file = Some(next);
        }
        #[cfg(unix)]
        {
            let Process::Child(child) = &mut self.process else {
                bail!("Unexpected service reload");
            };
            let next = file::RuntimeFile::publish(plan)?;
            child.adopt_config(&next.file)?;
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
    let enabled = observed.context("无法确认虚拟网卡状态 · Cannot verify TUN status")?;
    match (requested, enabled) {
        (true, false) => bail!(
            "TUN 未启动，请检查系统权限和网卡配置 · TUN failed to start. Check permissions and adapter settings."
        ),
        (false, true) => bail!("虚拟网卡仍在运行 · TUN is still active"),
        _ => Ok(()),
    }
}

fn check_tun_permission(service: bool, enabled: bool) -> Result<()> {
    // Apple's utun control socket is privileged. Fail before touching a
    // working listener. Never offer to elevate the whole desktop app.
    ensure!(
        !enabled || service || !cfg!(target_os = "macos"),
        "macOS 需要受信任的系统服务才能开启 TUN · TUN on macOS requires a trusted system service"
    );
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
    pub service: bool,
    pub version: String,
    pub rule_count: usize,
    pub fallback: Option<Arc<str>>,
    /// Reachable group targets in the compiled rules, in overview order.
    /// `None` means the running configuration is unavailable.
    pub rule_targets: Option<Arc<[String]>>,
    pub mixed: u16,
    pub controller: u16,
    pub since: u64,
    pub pid: Option<u32>,
}

impl CoreStatus {
    pub fn usable_port(&self) -> Option<u16> {
        (self.running && !self.control_unavailable && self.mixed != 0).then_some(self.mixed)
    }

    // The OS settings may still point at a listener that lost verification,
    // including after a failed attempt to restore a previous proxy lease.
    pub(crate) fn check_system_route(&self) -> Result<()> {
        ensure!(
            !self.control_unavailable
                && !self.recovery
                && (!self.system || self.usable_port().is_some()),
            "无法确认内核状态 · Cannot confirm core status"
        );
        Ok(())
    }
}

pub struct Mihomo {
    root: PathBuf,
    proxy: SystemProxy,
    pac: Option<Pac>,
    live: Option<Live>,
}

impl Mihomo {
    pub fn new(root: &Path) -> Self {
        Self {
            root: root.to_owned(),
            proxy: SystemProxy::new(root),
            pac: None,
            live: None,
        }
    }
    pub fn status(&self) -> CoreStatus {
        let mut status = CoreStatus {
            system: self.proxy.active(),
            recovery: !self.proxy.active() && self.proxy.needs_recovery(),
            ..Default::default()
        };
        if let Some(live) = &self.live {
            status.running = true;
            status.control_unavailable = live.control != Control::Ready;
            status.instance = Some(live.instance);
            status.tun = live.tun == Some(true);
            status.tun_unknown = live.tun.is_none();
            status.service = live.plan.service;
            if !status.control_unavailable {
                status.rule_count = live.plan.rules.count;
                status.fallback.clone_from(&live.plan.rules.fallback);
                status.rule_targets = Some(live.plan.rules.targets.clone());
            }
            status.mixed = live.plan.endpoints.mixed;
            status.controller = live.plan.endpoints.controller;
            status.version.clone_from(&live.version);
            status.since = live.since;
            status.pid = match &live.process {
                Process::Child(child) => Some(child.id()),
                #[cfg(unix)]
                Process::Service(_) => None,
            };
        }
        status
    }
    pub fn api(&self) -> Result<&Controller> {
        let live = self
            .live
            .as_ref()
            .context("请先启动内核 · Start Mihomo first")?;
        ensure!(
            live.control == Control::Ready,
            "无法确认内核状态 · Cannot confirm core status"
        );
        Ok(&live.api)
    }
    pub(crate) fn observe_tun(&mut self, instance: Uuid, observed: Option<bool>) {
        if let Some(live) = self.live.as_mut()
            && live.instance == instance
            && live.control == Control::Ready
        {
            live.tun = observed;
            if live.plan.service && observed.is_none() {
                live.control = Control::Recheck;
            }
        }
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
        let mut text = config::yaml(&config::compile(&effective, profile, &endpoints)?)?;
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
    // An exclusive session has its own adapter lifetime. Its permission must
    // never become an automatic ordinary-mode request on the next launch.
    fn effective_state<'s>(&self, state: &'s State) -> std::borrow::Cow<'s, State> {
        let mut effective = std::borrow::Cow::Borrowed(state);
        if let Some(live) = self.live.as_ref().filter(|l| l.plan.service)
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
            self.live.as_ref().is_some_and(|l| l.plan.service),
            None,
            None,
        )?
        .validate()
    }
    pub fn start(&mut self, state: &State) -> Result<()> {
        self.begin(state, false)
    }
    pub fn core_update_status(&self) -> Result<update::Status> {
        update::status(&self.root)
    }

    /// Explicit control-worker actions only. Require a running ordinary core
    /// so the candidate can prove readiness without starting a stopped proxy.
    pub fn apply_core_update(&mut self, prepared: update::Prepared) -> Result<()> {
        self.apply_core_update_when(prepared, || Ok(()))
    }
    pub(crate) fn apply_core_update_when(
        &mut self,
        prepared: update::Prepared,
        ready: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        self.switch_core_when(|root| update::Change::install(root, prepared), ready)
    }
    pub fn rollback_core_update(&mut self, state: &State) -> Result<()> {
        if self.live.is_some() {
            return self.switch_core(update::Change::rollback);
        }
        // A damaged active slot must not prevent explicit offline recovery.
        // Validate the previous core without starting listeners or changing proxy settings.
        self.select_offline(state, update::Change::rollback(&self.root)?)
    }
    /// Confirmed recovery changes only the selection. The active profile may
    /// itself need repair before the next start, which still validates it.
    pub(crate) fn reset_core_update(
        &mut self,
        _state: &State,
        expected: Option<&update::Status>,
    ) -> Result<()> {
        ensure!(
            self.live.is_none(),
            "请先停止正在运行的内核 · Stop the current core first"
        );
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
    fn select_offline(&self, state: &State, mut change: update::Change) -> Result<()> {
        ensure!(
            self.live.is_none(),
            "请先停止正在运行的内核 · Stop the current core first"
        );
        let plan = Plan::build(
            &self.root,
            state,
            state.active(),
            None,
            false,
            Some(change.engine().clone()),
            None,
        )?;
        plan.check_version()?;
        plan.validate()?;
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
            .context("请先启动内核 · Start Mihomo first")?
            .plan
            .clone();
        ensure!(
            !previous.service,
            "请先停止独占服务 · Stop the exclusive service before reconfiguring"
        );
        self.check_alive()?;
        ensure!(
            previous.engine == update::current(&self.root)?,
            "Core selection changed"
        );
        // Both install and rollback may need to respawn the running engine.
        let bundled = bundled_resources()?.0;
        const RECOVERY_FAILED: &str =
            "当前内核无法恢复，请先停止内核再离线回滚 · Stop the core first and roll back offline";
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
    #[cfg(unix)]
    pub fn start_exclusive_after_confirmation(&mut self, state: &State, tun: bool) -> Result<()> {
        let mut session = state.clone();
        session.network.tun = tun;
        self.begin(&session, true)
    }
    fn begin(&mut self, state: &State, service: bool) -> Result<()> {
        ensure!(
            self.live.is_none(),
            "请先停止正在运行的内核 · Stop the current core first"
        );
        self.check_lease()?;
        check_tun_permission(service, state.network.tun)?;
        let plan = Plan::build(&self.root, state, state.active(), None, service, None, None)?;
        plan.validate()?;
        self.launch(plan)?;
        if let Some(live) = &mut self.live {
            live.activate();
        }
        Ok(())
    }
    fn launch(&mut self, plan: Plan) -> Result<()> {
        // Own the runtime before readiness. Neither a failed startup nor a
        // replacement rollback may reuse it until process exit is confirmed.
        ensure!(self.live.is_none(), "Previous core has not stopped");
        let live = self.live.insert(Live::launch(plan)?);
        if let Err(error) = live.wait_ready() {
            #[cfg(unix)]
            if live.plan.service {
                return Err(self.failed_service(error));
            }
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
            Err(cleanup) => error.context(format!(
                "请手动停止内核 · Stop the core manually: {cleanup:#}"
            )),
        }
    }
    fn check_lease(&self) -> Result<()> {
        ensure!(
            !self.proxy.owns_lease() || self.proxy.active(),
            "恢复之前的系统代理设置 · Restore previous proxy settings"
        );
        Ok(())
    }
    fn restore_lease(&mut self) -> Result<()> {
        if self.proxy.owns_lease() {
            self.set_proxy(false)?;
        }
        Ok(())
    }
    pub fn stop(&mut self) -> Result<()> {
        let restored = self.restore_lease();
        self.finish_stop(restored, Process::stop)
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
        if restored.is_err() && live.control != Control::StopOnly {
            return restored;
        }
        live.control.quarantine(&mut live.tun);
        live.forwards = Default::default();
        let stopped = stop(&mut live.process);
        if stopped.is_ok() {
            self.live = None;
        }
        match (restored, stopped) {
            (Err(proxy), Err(core)) => {
                Err(core.context(format!("System proxy restore failed: {proxy:#}")))
            }
            (Err(error), _) | (_, Err(error)) => Err(error),
            (Ok(()), Ok(())) => Ok(()),
        }
    }
    pub fn check_alive(&mut self) -> Result<()> {
        self.check_process(false)
    }

    // Only the worker's service poll may publish a new verified lifetime.
    // A command authorized against an older status must fail instead.
    pub(crate) fn poll_service(&mut self) -> Result<()> {
        self.check_process(true)
    }

    fn check_process(&mut self, _allow_recovery: bool) -> Result<()> {
        let Some(live) = &mut self.live else {
            return Ok(());
        };
        let observed = live.process.health();
        #[cfg(windows)]
        if let Err(error) = observed {
            // The supervisor may already be gone while the job is still
            // releasing the engine. Keep the runtime and wait handle for Stop.
            if live.control != Control::StopOnly {
                live.control.quarantine(&mut live.tun);
                live.forwards = Default::default();
                self.restore_lease()?;
            }
            return Err(error);
        }
        #[cfg(unix)]
        let observed = if live.plan.service {
            live.check_service(observed, _allow_recovery)
        } else {
            observed
        };
        if observed? != Health::Gone {
            if let Some(server) = &live.forwards.server
                && let Err(error) = server.check()
            {
                return Err(
                    error.context(self.recovery_failure(anyhow::anyhow!("Forwarding stopped")))
                );
            }
            ensure!(
                live.control != Control::StopOnly,
                "请先停止正在运行的内核 · Stop the current core first"
            );
            return Ok(());
        }
        self.live = None;
        self.restore_lease()?;
        bail!("Mihomo 意外停止 · Core stopped unexpectedly");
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
        #[cfg(unix)]
        if self.live.as_ref().is_some_and(|l| l.plan.service) {
            ensure!(
                !restart,
                "请先停止独占服务 · Stop the exclusive service before reconfiguring"
            );
            return self.apply_service(
                &self.effective_state(state),
                approval,
                before_change,
                commit,
            );
        }
        check_tun_permission(false, state.network.tun)?;
        if self.live.is_some() {
            self.check_alive()?;
        }
        let old = self.live.as_ref().map(|l| l.plan.clone());
        let next = Plan::build(
            &self.root,
            state,
            state.active(),
            old.as_ref(),
            false,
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
        let hot =
            hot && (!self.live.as_ref().is_some_and(|l| l.udp_activated) || prev.yaml == next.yaml);
        prev.capture_route(self.api()?)?;
        // Only engine and approved rule changes keep the same live route.
        if matches!(replay, Replay::Engine | Replay::Exact) {
            next.inherit_route(&prev);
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
                return Err(error.context(self.recovery_failure(recovery)));
            }
            let rollback = if hot && let Some(live) = &mut self.live {
                live.reload(prev.clone())
                    .or_else(|_| self.replace(prev, false))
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
                    "恢复原代理节点失败 · Selection rollback failed"
                );
                Ok(())
            });
            if let Err(recovery) = rollback {
                return Err(error.context(self.recovery_failure(recovery)));
            }
            if let Some(live) = &mut self.live {
                live.activate();
            }
            return Err(error.context("已保留先前配置 · Previous configuration restored"));
        }
        if let Some(live) = &mut self.live {
            live.activate();
        }
        Ok(())
    }
    fn recovery_failure(&mut self, recovery: anyhow::Error) -> String {
        let failure = format!("恢复先前配置失败 · Recovery failed: {recovery:#}");
        // An authenticated, responsive listener can still be running rules
        // that were never committed. Revoke control *before* attempting OS
        // restoration. If stop fails, retain ownership solely to retry Stop.
        if let Some(live) = &mut self.live {
            live.control.quarantine(&mut live.tun);
            live.forwards = Default::default();
        }
        let had_proxy = self.proxy.owns_lease();
        match self.stop() {
            Ok(()) if had_proxy => format!(
                "{failure}; 内核已停止，系统代理已恢复 · Core stopped; original system proxy restored"
            ),
            Ok(()) => format!("{failure}; 内核已停止 · No running core"),
            Err(e) if self.live.is_none() => format!(
                "{failure}; 内核已停止，系统代理恢复失败 · Core stopped; system proxy restore failed: {e:#}"
            ),
            Err(e) => format!("{failure}; 请手动停止内核 · Stop the core manually: {e:#}"),
        }
    }
    fn replace(&mut self, plan: Plan, rebind: bool) -> Result<()> {
        ensure!(!plan.service, "Cannot restart an exclusive service");
        // Drop the old runtime file before writing its successor. A failed
        // supervisor wait must not leave a stopped process in status().
        if let Some(live) = &mut self.live {
            live.control.quarantine(&mut live.tun);
            live.forwards = Default::default();
            live.process.stop()?;
        }
        self.live = None;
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
        ensure!(
            !self.proxy.active(),
            "系统代理已启用 · System proxy already enabled"
        );
        self.check_alive()?;
        let live = self
            .live
            .as_ref()
            .context("请先启动内核 · Start Mihomo first")?;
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
        let _ = self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data::atomic_write;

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
            gateways: Default::default(),
            rules: Default::default(),
            selected: BTreeMap::new(),
            global_default: None,
            global_visited: false,
            global_snapshot_only: false,
            service: false,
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
        assert!(check_tun_permission(false, false).is_ok());
        assert!(check_tun_permission(true, true).is_ok());
        assert_eq!(
            check_tun_permission(false, true).is_err(),
            cfg!(target_os = "macos")
        );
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
    fn both_spawns_blocked_leave_no_live_core() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut core = Mihomo::new(dir.path());
        let held = TcpListener::bind((LOCAL, 0))?;
        let mut old = plan();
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
