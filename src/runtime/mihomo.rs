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
    data::{Mode, Network, Profile, State, atomic_write, now, private_dir},
    system_proxy::{SystemProxy, manual_bypass},
};
use anyhow::{Context, Result, bail, ensure};
use std::{
    collections::BTreeMap,
    env, fs,
    io::Write,
    net::{Ipv4Addr, TcpListener, TcpStream, UdpSocket},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{Arc, mpsc::Receiver},
    thread,
    time::{Duration, Instant},
};
use uuid::Uuid;

#[cfg(unix)]
mod service;

const LOCAL: Ipv4Addr = Ipv4Addr::LOCALHOST;
const GEO: &[&str] = &["Country.mmdb", "geoip.dat", "geosite.dat"];

/// Resolve the supervisor's launch receipt or the original packaged engine.
/// Neither PATH nor imported configuration can supply an executable.
pub(crate) fn resources(root: &Path) -> Result<(PathBuf, PathBuf)> {
    let (bin, assets) = bundled_resources()?;
    Ok((update::watchdog(root, bin)?, assets))
}

fn bundled_resources() -> Result<(PathBuf, PathBuf)> {
    let exe = env::current_exe()?;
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

fn command(bin: &Path, dir: &Path, path: &Path) -> Command {
    let mut cmd = Command::new(bin);
    cmd.current_dir(dir)
        .arg("-d")
        .arg(dir)
        .arg("-f")
        .arg(path)
        .env_remove("SKIP_SAFE_PATH_CHECK")
        .env_remove("SAFE_PATHS")
        .env_remove("CLASH_HOME_DIR")
        .env_remove("CLASH_CONFIG_FILE")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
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

fn unused(n: &Network, avoid: u16) -> Result<u16> {
    for _ in 0..32 {
        let port = TcpListener::bind((LOCAL, 0))?.local_addr()?.port();
        if port != avoid && !n.ports().any(|p| p == port) && UdpSocket::bind((LOCAL, port)).is_ok()
        {
            return Ok(port);
        }
    }
    bail!("没有可用的本地端口 · No available local port")
}

#[derive(Clone)]
struct Plan {
    bin: PathBuf,
    root: PathBuf,
    engine: Engine,
    dir: PathBuf,
    net: Network,
    endpoints: Endpoints,
    yaml: Arc<str>,
    rules: crate::rules::RulePlan,
    selected: BTreeMap<String, String>,
    service: bool,
}

impl Plan {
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
        let mixed = match old {
            Some(old)
                if n.mixed_port == old.net.mixed_port
                    && !n.ports().skip(1).any(|p| p == old.endpoints.mixed) =>
            {
                old.endpoints.mixed
            }
            None if !available(n.mixed_port, true) => unused(n, 0)?,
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
                _ => unused(n, mixed)?,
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
        let endpoints = Endpoints {
            mixed,
            controller,
            secret,
        };
        let mut doc = config::compile(state, profile, &endpoints)?;
        if let Some(review) = approval {
            review.check(&doc)?;
        }
        let map = doc.as_object_mut().context("Invalid compiled profile")?;
        map.shift_remove("mode");
        map.shift_remove("log-level");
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
            net: n.clone(),
            endpoints,
            yaml,
            rules,
            selected: profile.selected.clone(),
            service,
        })
    }

    fn check_version(&self) -> Result<()> {
        self.engine.check_version(&self.bin, &self.dir)
    }
}

impl Engine {
    fn check_version(&self, bin: &Path, dir: &Path) -> Result<()> {
        let output = tempfile::NamedTempFile::new_in(dir)?;
        let mut check = command(bin, dir, &dir.join("config.yaml"))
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
        let mut file = tempfile::Builder::new()
            .prefix(".check-")
            .suffix(".yaml")
            .tempfile_in(&self.dir)?;
        self.write_to(&mut file)?;
        let mut check = command(&self.bin, &self.dir, file.path())
            .arg("-t")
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

    fn runtime_path(&self) -> PathBuf {
        self.dir.join("config.yaml")
    }
    fn header(&self) -> String {
        format!(
            "mode: {}\nlog-level: {}\n",
            self.net.mode.as_str(),
            self.net.log_level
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
    fn write(&self) -> Result<()> {
        atomic_write(&self.runtime_path(), self.document().as_bytes())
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
        let _ = self.process.stop();
        if !self.plan.service {
            let _ = fs::remove_file(self.plan.runtime_path());
        }
    }
}

impl Live {
    fn launch(plan: Plan) -> Result<Self> {
        plan.preflight(None)?;
        let (process, records) = if plan.service {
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
                (Process::Service(session), std::sync::mpsc::channel().1)
            }
            #[cfg(not(unix))]
            bail!("Service mode unavailable")
        } else {
            plan.write()?;
            let mut child = update::launch(&plan.root, &plan.engine, || {
                crate::watchdog::spawn(&plan.bin, &plan.dir)
            })
            .inspect_err(|_| {
                let _ = fs::remove_file(plan.runtime_path());
            })?;
            let records = child.pipes();
            (Process::Child(child), records)
        };
        let api = Controller::new(plan.endpoints.controller, &plan.endpoints.secret);
        Ok(Self {
            process,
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
                    live.restore_selection(&live.plan);
                    #[cfg(unix)]
                    if let Process::Service(session) = &live.process {
                        session.confirm_core()?;
                    }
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
        ensure!(
            Mode::parse(&status.mode) == Some(plan.net.mode),
            "代理模式未生效 · Mode mismatch"
        );
        ensure!(
            status.log_level.eq_ignore_ascii_case(&plan.net.log_level),
            "Mihomo log level mismatch"
        );
        verify_tun(plan.net.tun, status.tun_enabled())?;
        plan.rules.verify(&self.api)?;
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
    fn restore_selection(&self, plan: &Plan) {
        if plan.selected.is_empty() {
            return;
        }
        if let Ok(groups) = self.api.proxies() {
            for group in groups {
                if let Some(node) = plan.selected.get(&group.name)
                    && group.selectable
                    && (node != &group.now || !group.pinned)
                    && group.nodes.iter().any(|member| member.name == *node)
                {
                    let _ = self.api.select(&group.name, node);
                }
            }
        }
    }
    fn reload(&mut self, plan: Plan) -> Result<()> {
        self.api.reload(&plan.document())?;
        self.verify(&plan)?;
        plan.write()?;
        self.restore_selection(&plan);
        self.tun = Some(plan.net.tun);
        self.plan = plan;
        Ok(())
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

// Mihomo applies DNS and TUN even without `force`. Keep the existing sockets
// and controller when toggling the adapter instead of restarting all clients.
fn can_reload(old: &Network, next: &Network) -> bool {
    if old == next {
        return true;
    }
    let mut allowed = old.clone();
    allowed.tun = next.tun;
    allowed.tun_stack.clone_from(&next.tun_stack);
    allowed.tun_yaml.clone_from(&next.tun_yaml);
    allowed.dns_enabled = next.dns_enabled;
    allowed.dns_yaml.clone_from(&next.dns_yaml);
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
        config::yaml(&config::compile(&effective, profile, &endpoints)?)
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
        ready()?;
        self.transition(previous, next, true, || change.commit())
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
        let mut live = Live::launch(plan)?;
        if let Err(error) = live.wait_ready() {
            #[cfg(unix)]
            if service {
                self.live = Some(live);
                return Err(self.failed_service(error));
            }
            return Err(error);
        }
        self.live = Some(live);
        Ok(())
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
        #[cfg(unix)]
        let observed = if live.plan.service {
            live.check_service(observed, _allow_recovery)
        } else {
            observed
        };
        if observed? != Health::Gone {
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
        self.apply_reviewed(state, restart, None, commit)
    }

    pub(crate) fn apply_reviewed(
        &mut self,
        state: &State,
        restart: bool,
        approval: Option<&crate::rules::Approval>,
        commit: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        #[cfg(unix)]
        if self.live.as_ref().is_some_and(|l| l.plan.service) {
            ensure!(
                !restart,
                "请先停止独占服务 · Stop the exclusive service before reconfiguring"
            );
            return self.apply_service(&self.effective_state(state), approval, commit);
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
        let Some(prev) = old else { return commit() };
        self.transition(prev, next, restart, commit)
    }
    fn transition(
        &mut self,
        prev: Plan,
        next: Plan,
        restart: bool,
        commit: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        self.check_lease()?;
        next.preflight(Some(&prev))?;
        // Keep the original lease (including any takeover state) and PAC URL
        // through both attempts. Only a changed target needs a fresh lease.
        let rebind = self.proxy.active() && !same_proxy(&prev, &next);
        let hot =
            !restart && !rebind && can_reload(&prev.net, &next.net) && prev.engine == next.engine;
        let change = if hot {
            self.live
                .as_mut()
                .context("Missing live core")?
                .reload(next)
        } else {
            if rebind {
                self.set_proxy(false)?;
            }
            self.replace(next, rebind)
        };
        if let Err(error) = change.and_then(|()| commit()) {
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
            if let Err(recovery) = rollback {
                return Err(error.context(self.recovery_failure(recovery)));
            }
            return Err(error.context("已保留先前配置 · Previous configuration restored"));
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
            live.process.stop()?;
        }
        self.live = None;
        let mut live = Live::launch(plan)?;
        live.wait_ready()?;
        self.live = Some(live);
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
    pub fn set_mode(&mut self, mode: Mode) -> Result<()> {
        if let Some(live) = &mut self.live {
            ensure!(
                live.control == Control::Ready,
                "无法确认内核状态 · Cannot confirm core status"
            );
            live.api.set_mode(mode.as_str())?;
            live.plan.net.mode = mode;
        }
        Ok(())
    }
    pub fn set_log_level(&mut self, level: &str) -> Result<()> {
        if let Some(live) = &mut self.live {
            ensure!(
                live.control == Control::Ready,
                "无法确认内核状态 · Cannot confirm core status"
            );
            live.api.set_log_level(level)?;
            live.plan.net.log_level = level.to_owned();
        }
        Ok(())
    }
    pub fn remember(&mut self, group: String, node: Option<String>) {
        if let Some(live) = &mut self.live {
            if let Some(node) = node {
                live.plan.selected.insert(group, node);
            } else {
                live.plan.selected.remove(&group);
            }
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
    #[ignore = "requires verified local Mihomo and GeoData; isolated loopback only"]
    fn quarantined_stop_retries_process_even_if_proxy_restore_fails() -> Result<()> {
        crate::watchdog::libtest_entry()?;
        let temp = tempfile::tempdir()?;
        let mut state = State::default();
        state.network.mixed_port = unused(&state.network, 0)?;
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
        state.network.mixed_port = unused(&state.network, 0)?;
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
            yaml: "".into(),
            rules: Default::default(),
            selected: BTreeMap::new(),
            service: false,
        }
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
        // Transition preflight skips inherited ports; each spawn checks them.
        old.endpoints.controller = held.local_addr()?.port();
        let error = core
            .transition(old.clone(), old, true, || panic!("committed failed spawn"))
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
        let other = unused(&state.network, 0).unwrap();
        assert_ne!(other, port);
        assert_eq!(state.network.mixed_port, port);
        assert!(dir.path().read_dir().unwrap().next().is_none());
    }
}
