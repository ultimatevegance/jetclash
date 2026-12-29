//! Installation and activation are distinct grants. Only this transaction
//! can start a service session (or take a Linux descriptor).
use super::*;
use crate::controller::LiveConfig;
#[cfg(target_os = "linux")]
use crate::watchdog::DEVICE_FD;
use jetclash_tun::Options;
#[cfg(target_os = "linux")]
use jetclash_tun::Session;
#[cfg(any(target_os = "macos", windows))]
use jetclash_tun::hosted::{self, Session};
use serde_json::Value;
#[cfg(target_os = "linux")]
use std::{
    net::Shutdown,
    os::{fd::OwnedFd, unix::net::UnixStream},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::{self, RecvTimeoutError},
    },
};

pub(super) const BUNDLED_ONLY: &str =
    msgid!("Switch to the bundled stable core before enabling TUN.");
pub(super) const STOP_FIRST: &str =
    msgid!("Turn off TUN before changing the adapter or restarting the core.");
const UNVERIFIED: &str = msgid!("Could not verify the TUN device, outbound interface or service.");
const ENDED: &str =
    msgid!("TUN disconnected. Cleanup of temporary network settings was requested.");

pub(super) fn same_adapter(a: &Network, b: &Network) -> bool {
    a.tun
        && b.tun
        && a.tun_stack == b.tun_stack
        && a.tun_yaml == b.tun_yaml
        && a.ipv6 == b.ipv6
        && a.interface == b.interface
}

/// Public metadata only. Cloning this cannot clone or reopen a kernel device.
#[derive(Clone)]
pub(super) struct Binding {
    device: String,
    #[cfg(target_os = "linux")]
    uplink: String,
    #[cfg(any(target_os = "macos", windows))]
    adapter: hosted::Adapter,
    stack: String,
    options: Options,
}

#[cfg(target_os = "linux")]
fn one(value: &Value, text: &str) -> bool {
    value
        .as_array()
        .is_some_and(|items| matches!(items.as_slice(), [item] if item == text))
}

impl Binding {
    pub(super) fn apply(&self, doc: &mut Value, net: &Network) -> Result<()> {
        ensure!(self.stack == net.tun_stack, STOP_FIRST);
        #[cfg(target_os = "linux")]
        let uplink = self.uplink.as_str();
        #[cfg(any(target_os = "macos", windows))]
        let uplink = "";
        config::bind_tun(doc, net, &self.device, uplink, self.options)
    }

    #[cfg(target_os = "linux")]
    fn verify(&self, status: &LiveConfig) -> Result<()> {
        let tun = &status.tun;
        let ipv6 = tun.get("inet6-address");
        let matches_ipv6 = if self.options.ipv6 {
            ipv6.is_some_and(|v| one(v, "fdfe:dcba:9876::1/126"))
        } else {
            ipv6.is_none_or(|v| v.is_null() || v.as_array().is_some_and(Vec::is_empty))
        };
        // Mihomo reports Mixed/System/GVisor and omits the last four
        // false-valued fields. Missing required fields never imply success.
        ensure!(
            status.interface_name.as_ref() == Some(&self.uplink)
                && tun["enable"] == true
                && tun["device"] == self.device
                && tun["file-descriptor"] == DEVICE_FD
                && tun["mtu"] == self.options.mtu
                && tun["stack"]
                    .as_str()
                    .is_some_and(|s| s.eq_ignore_ascii_case(&self.stack))
                && one(&tun["inet4-address"], "198.18.0.1/30")
                && matches_ipv6
                && one(&tun["dns-hijack"], "any:53")
                && tun["dns-mode"] == "disabled"
                && tun["auto-route"] == false
                && tun["auto-detect-interface"] == false
                && ["auto-redirect", "gso", "recvmsgx", "sendmsgx"]
                    .iter()
                    .all(|k| tun.get(*k).is_none_or(|v| v == false)),
            UNVERIFIED
        );
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn verify_child(&self, pid: u32, status: &LiveConfig) -> Result<()> {
        self.verify(status)?;
        #[cfg(target_os = "linux")]
        {
            let info = fs::read_to_string(format!("/proc/{pid}/fdinfo/{DEVICE_FD}"))
                .context(UNVERIFIED)?;
            ensure!(
                info.lines().any(|l| l
                    .strip_prefix("iff:")
                    .is_some_and(|s| s.trim() == self.device)),
                UNVERIFIED
            );
        }
        Ok(())
    }
}

pub(super) struct Lease {
    pub(super) binding: Binding,
    phase: Phase,
}

#[cfg(target_os = "linux")]
enum Phase {
    Prepared(Session),
    Running(Monitor),
    Stopped,
    Unconfirmed,
}

#[cfg(any(target_os = "macos", windows))]
enum Phase {
    Prepared,
    Reserved(Box<hosted::Reservation>),
    Running { session: Session, committed: bool },
    Stopped,
    Unconfirmed,
}

#[cfg(any(target_os = "macos", windows))]
impl Lease {
    fn prepare(net: &Network) -> Result<Self> {
        let mut adapter = config::adapter(net)?;
        adapter.allocate()?;
        let binding = Binding {
            device: adapter.device.clone(),
            stack: net.tun_stack.clone(),
            options: Options {
                ipv6: net.ipv6,
                mtu: adapter.mtu,
            },
            adapter,
        };
        Ok(Self {
            binding,
            phase: Phase::Prepared,
        })
    }

    fn validate_and_reserve(&mut self, plan: &Plan) -> Result<()> {
        ensure!(matches!(self.phase, Phase::Prepared), UNVERIFIED);
        // Materialize the full provider/rule tree once. Reservation checks
        // policy again on the exact document passed to the local validator.
        let document = plan.service_document()?;
        plan.validate_with(|file| {
            serde_json::to_writer(file, &document)?;
            Ok(())
        })?;
        self.phase = Phase::Reserved(Box::new(hosted::Reservation::new(document, &plan.root)?));
        Ok(())
    }

    pub(super) fn launch(&mut self) -> Result<hosted::Access> {
        ensure!(matches!(self.phase, Phase::Reserved(_)), UNVERIFIED);
        let Phase::Reserved(reservation) = std::mem::replace(&mut self.phase, Phase::Stopped)
        else {
            unreachable!()
        };
        let session = reservation.launch().inspect_err(|error| {
            if error.is::<hosted::UnknownLaunch>() {
                self.phase = Phase::Unconfirmed;
            }
        })?;
        let access = session.access();
        self.phase = Phase::Running {
            session,
            committed: false,
        };
        Ok(access)
    }

    pub(super) fn verify(&self, process: &Process, status: &LiveConfig) -> Result<()> {
        let Phase::Running { session, committed } = &self.phase else {
            bail!(ENDED)
        };
        ensure!(
            session.healthy()
                && session.access().pid() == process.id()
                && self
                    .binding
                    .adapter
                    .matches(&status.tun, self.binding.options.ipv6, *committed),
            UNVERIFIED
        );
        Ok(())
    }

    pub(super) fn commit(
        &mut self,
        process: &Process,
        api: &Controller,
        plan: &Plan,
    ) -> Result<()> {
        let status = api.tunnel_config()?;
        plan.verify_route_config(&status)?;
        self.verify(process, &status)?;
        let Phase::Running { session, committed } = &mut self.phase else {
            bail!(ENDED)
        };
        ensure!(!*committed, UNVERIFIED);
        session.commit().context(UNVERIFIED)?;
        *committed = true;
        Ok(())
    }

    pub(super) fn healthy(&self) -> bool {
        matches!(&self.phase, Phase::Running{session,committed:true} if session.healthy())
    }

    pub(super) fn interruption(&self) -> Option<&'static str> {
        match &self.phase {
            Phase::Running { session, .. } => session.interruption(),
            _ => None,
        }
    }

    pub(super) fn retry_cleanup(&mut self) -> Result<()> {
        if let Phase::Running { session, .. } = &mut self.phase {
            session.retry_cleanup()?;
        }
        Ok(())
    }

    pub(super) fn stop(&mut self) -> Result<()> {
        match &mut self.phase {
            Phase::Running { session, .. } => session.stop()?,
            Phase::Unconfirmed => bail!(ENDED),
            Phase::Prepared | Phase::Reserved(_) | Phase::Stopped => {}
        }
        self.phase = Phase::Stopped;
        Ok(())
    }
}

#[cfg(target_os = "linux")]
impl Lease {
    fn prepare(net: &Network) -> Result<Self> {
        let options = config::tun_options(net)?;
        let session = Session::prepare(options).context(msgid!(
            "Check TUN service authorization, the default interface and IPv6 settings."
        ))?;
        let binding = Binding {
            device: session.device().to_owned(),
            uplink: session.uplink().to_owned(),
            stack: net.tun_stack.clone(),
            options,
        };
        Ok(Self {
            binding,
            phase: Phase::Prepared(session),
        })
    }

    pub(super) fn take_device(&mut self) -> Result<OwnedFd> {
        let Phase::Prepared(session) = &mut self.phase else {
            bail!(UNVERIFIED)
        };
        session.take_device()
    }

    pub(super) fn verify(&self, process: &Process, status: &LiveConfig) -> Result<()> {
        self.binding.verify_child(process.id(), status)
    }

    pub(super) fn commit(
        &mut self,
        process: &Process,
        api: &Controller,
        plan: &Plan,
    ) -> Result<()> {
        let pid = process.id();
        let lifetime = process.tunnel_lifetime()?;
        let Phase::Prepared(session) = &mut self.phase else {
            bail!(UNVERIFIED)
        };
        let binding = self.binding.clone();
        let api = api.clone();
        let status = api.tunnel_config()?;
        plan.verify_route_config(&status)?;
        binding.verify_child(pid, &status)?;
        // Keep the session until commit and its first readback both succeed.
        // If either fails, failed_start must still collect the stop receipt.
        session.commit().context(UNVERIFIED)?;
        let Phase::Prepared(mut session) = std::mem::replace(&mut self.phase, Phase::Unconfirmed)
        else {
            unreachable!()
        };
        let monitor = Monitor::start(lifetime, move |stop, connected| {
            monitor_session(stop, connected, &mut session, || {
                binding.verify_child(pid, &api.tunnel_config()?)
            })
        })?;
        self.phase = Phase::Running(monitor);
        Ok(())
    }

    pub(super) fn healthy(&self) -> bool {
        matches!(&self.phase, Phase::Running(m) if m.healthy())
    }

    pub(super) fn stop(&mut self) -> Result<()> {
        match std::mem::replace(&mut self.phase, Phase::Unconfirmed) {
            Phase::Prepared(mut session) => session.stop()?,
            Phase::Running(monitor) => monitor.stop()?,
            Phase::Unconfirmed => bail!(ENDED),
            Phase::Stopped => {}
        }
        self.phase = Phase::Stopped;
        Ok(())
    }
}

impl Lease {
    pub(super) fn abort(&mut self, error: anyhow::Error) -> anyhow::Error {
        match self.stop() {
            Ok(()) => error,
            Err(cleanup) => error
                .context(format!("{cleanup:#}"))
                .context(UnconfirmedTun::General),
        }
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

// The control worker can block on a long reload. A dedicated thread owns the
// helper connection, verifies the same core and renews the lease independently.
// On failure, disconnect the supervisor *before* waiting for OS cleanup.
#[cfg(target_os = "linux")]
struct Monitor {
    stop: mpsc::Sender<()>,
    alive: Arc<AtomicBool>,
    task: thread::JoinHandle<Result<()>>,
}

#[cfg(target_os = "linux")]
struct Connected {
    lifetime: UnixStream,
    alive: Arc<AtomicBool>,
    disarmed: bool,
}

#[cfg(target_os = "linux")]
impl Connected {
    fn revoke(&mut self) {
        self.alive.store(false, Ordering::Release);
        let _ = self.lifetime.shutdown(Shutdown::Both);
        self.disarmed = true;
    }
}

#[cfg(target_os = "linux")]
impl Drop for Connected {
    fn drop(&mut self) {
        if !self.disarmed {
            self.revoke();
        }
    }
}

#[cfg(target_os = "linux")]
impl Monitor {
    fn start(
        lifetime: UnixStream,
        run: impl FnOnce(Receiver<()>, &mut Connected) -> Result<()> + Send + 'static,
    ) -> Result<Self> {
        let (stop, rx) = mpsc::channel();
        let alive = Arc::new(AtomicBool::new(true));
        let mut guard = Connected {
            lifetime,
            alive: alive.clone(),
            disarmed: false,
        };
        let task = thread::Builder::new()
            .name("jetclash-tun".into())
            .spawn(move || run(rx, &mut guard))?;
        Ok(Self { stop, alive, task })
    }

    fn healthy(&self) -> bool {
        self.alive.load(Ordering::Acquire) && !self.task.is_finished()
    }

    fn stop(self) -> Result<()> {
        let _ = self.stop.send(());
        self.task.join().map_err(|_| anyhow::anyhow!(ENDED))?
    }
}

#[cfg(target_os = "linux")]
fn monitor_session(
    stop: Receiver<()>,
    connected: &mut Connected,
    session: &mut Session,
    verify: impl Fn() -> Result<()>,
) -> Result<()> {
    loop {
        match stop.recv_timeout(Duration::from_secs(1)) {
            Ok(()) => {
                session.stop()?;
                connected.disarmed = true;
                return Ok(());
            }
            Err(RecvTimeoutError::Disconnected) => bail!(ENDED),
            Err(RecvTimeoutError::Timeout) => {}
        }
        if session.check().and_then(|()| verify()).is_err() {
            connected.revoke();
            // The disconnected guard reports lease loss. The join result
            // separately reports whether the helper confirmed cleanup.
            return session.stop().context(ENDED);
        }
    }
}

impl Live {
    pub(super) fn verify_tunnel_for_reload(&self) -> Result<()> {
        if let Some(lease) = &self.tunnel {
            ensure!(lease.healthy(), ENDED);
            lease.verify(&self.process, &self.api.tunnel_config()?)?;
        }
        Ok(())
    }
}

// The first stop kept the proxy lease for the handoff. A DNS-only hint is
// no longer sufficient if restoring the lease or stopping the core also failed.
fn switch_failure(error: anyhow::Error, cleanup: anyhow::Error) -> anyhow::Error {
    error
        .context(format!("{cleanup:#}"))
        .context(UnconfirmedTun::General)
}

// Never retry a launch or validation failure just because its message
// mentions this port. Only the pre-spawn bind probe returns PortInUse.
fn can_reassign_mixed(error: &anyhow::Error, network: &Network, mixed: u16) -> bool {
    error.downcast_ref::<PortInUse>() == Some(&PortInUse(mixed))
        && !network.active_forwards().any(|f| f.local_port == mixed)
}

impl Mihomo {
    /// Called only by the confirmed, snapshot-checked TUN command. Neither an
    /// automatic restart nor a profile switch can enter this path.
    pub(crate) fn set_managed_tun(&mut self, state: &State, enabled: bool) -> Result<()> {
        self.change_tun(state, enabled, Lease::prepare)
    }

    fn change_tun(
        &mut self,
        state: &State,
        enabled: bool,
        prepare: impl FnOnce(&Network) -> Result<Lease>,
    ) -> Result<()> {
        let active = self.live.as_ref().is_some_and(|l| l.tunnel.is_some());
        #[cfg(any(target_os = "macos", windows))]
        if !enabled
            && (self.interrupted.is_some()
                || self.live.as_ref().is_some_and(|l| {
                    l.tunnel.is_some() && (l.control == Control::StopOnly || l.tunnel_lost())
                }))
        {
            // An explicit retry can only complete recovery. It must never
            // start ordinary mode while the old session is unaccounted for.
            return self.stop();
        }
        if !enabled && !active {
            return self.revoke_unmanaged_tun();
        }
        if !enabled {
            // Revocation cannot depend on the profile, disk or controller
            // still being usable. If ordinary mode cannot start, stop fully.
            return self.disable_tun(state).map_err(|error| {
                if let Some(live) = &mut self.live {
                    live.control.quarantine(&mut live.tun);
                }
                if let Err(cleanup) = self.shutdown() {
                    if error.is::<UnconfirmedTun>() {
                        return switch_failure(error, cleanup);
                    }
                    return cleanup.context(format!("{error:#}"));
                }
                if error.is::<UnconfirmedTun>() {
                    return error;
                }
                error.context(msgid!("TUN is off. The local core stopped."))
            });
        }

        self.check_lease()?;
        self.check_alive()?;
        if active {
            return Ok(());
        }
        ensure!(!self.status().tun_unknown, UNVERIFIED);
        let mut previous = self.live.as_ref().map(|l| l.plan.clone());
        state.validate()?;
        update::verify_bundle(&bundled_resources()?.0).context(BUNDLED_ONLY)?;
        let mut lease = prepare(&state.network)?;
        let next = self
            .prepare_tun_plan(state, &mut previous, &lease.binding)
            .map_err(|error| lease.abort(error))?;
        #[cfg(any(target_os = "macos", windows))]
        lease.validate_and_reserve(&next)?;
        #[cfg(target_os = "linux")]
        next.validate().map_err(|error| lease.abort(error))?;
        self.activate_prepared(lease, next, previous)
    }

    fn activate_prepared(
        &mut self,
        mut lease: Lease,
        next: Plan,
        previous: Option<Plan>,
    ) -> Result<()> {
        // All fallible preparation above leaves a working proxy untouched.
        // Keep the existing system proxy/PAC lease over the brief restart.
        let change = self
            .finish_stop(Ok(()), Process::stop)
            .map_err(|error| lease.abort(error))
            .and_then(|()| self.launch_prepared(next, Some(lease), previous.as_ref()))
            .and_then(|()| {
                if let Some(old) = &previous {
                    old.verify_route(self.api()?)?;
                }
                Ok(())
            });
        if let Err(error) = change {
            if error.is::<UnconfirmedTun>()
                || self
                    .live
                    .as_ref()
                    .is_some_and(|l| l.tunnel.is_some() && l.control == Control::StopOnly)
            {
                return Err(match self.restore_lease() {
                    Ok(()) => error,
                    Err(proxy) => {
                        switch_failure(error, proxy.context("System proxy restore failed"))
                    }
                });
            }
            let Some(old) = previous else {
                return Err(error);
            };
            let restore = old
                .rules
                .ensure_files()
                .and_then(|()| self.replace(old.clone(), false))
                .and_then(|()| old.verify_route(self.api()?));
            if let Err(recovery) = restore {
                return Err(self.recovery_failure(error, recovery));
            }
            self.live.as_mut().context(UNVERIFIED)?.activate();
            return Err(error.context(msgid!("Local proxy restored.")));
        }
        self.live.as_mut().context(UNVERIFIED)?.activate();
        Ok(())
    }

    fn prepare_tun_plan(
        &self,
        state: &State,
        previous: &mut Option<Plan>,
        binding: &Binding,
    ) -> Result<Plan> {
        let mut session = state.clone();
        session.network.tun = true;
        let mut next = Plan::build(
            &self.root,
            &session,
            session.active(),
            previous.as_ref(),
            Target::Tunnel(binding.clone()),
            None,
            None,
        )?;
        next.preflight(previous.as_ref())?;
        next.check_version()?;
        if let Some(old) = previous {
            ensure!(same_proxy(old, &next), STOP_FIRST);
            old.rules.ensure_files()?;
            old.capture_route(self.api()?)?;
            next.inherit_route(old);
        }
        Ok(next)
    }

    fn disable_tun(&mut self, state: &State) -> Result<()> {
        let mut previous = self.live.as_ref().context(UNVERIFIED)?.plan.clone();
        let mut ordinary = state.clone();
        ordinary.network.tun = false;
        let mut next = Plan::build(
            &self.root,
            &ordinary,
            ordinary.active(),
            Some(&previous),
            Target::Local,
            None,
            None,
        )?;
        ensure!(same_proxy(&previous, &next), STOP_FIRST);
        next.preflight(Some(&previous))?;
        previous.capture_route(self.api()?)?;
        next.inherit_route(&previous);
        next.validate()?;
        self.finish_stop(Ok(()), Process::stop)?;
        self.launch_after_tun(&ordinary, &previous, next)
    }

    fn launch_after_tun(&mut self, ordinary: &State, previous: &Plan, next: Plan) -> Result<()> {
        let mixed = next.endpoints.mixed;
        let mut rebind = false;
        if let Err(error) = self.launch(next) {
            if !can_reassign_mixed(&error, &ordinary.network, mixed) {
                return Err(error);
            }
            // A published manual proxy or PAC must not keep pointing at a
            // port now owned by another process. Rebind only after readback.
            rebind = self.proxy.active();
            self.restore_lease()?;
            let mut fallback = Plan::build(
                &self.root,
                ordinary,
                ordinary.active(),
                None,
                Target::Local,
                None,
                None,
            )?;
            fallback.inherit_route(previous);
            fallback.validate()?;
            self.launch(fallback)?;
        }
        previous.verify_route(self.api()?)?;
        if rebind {
            self.set_proxy(true)?;
        }
        self.live.as_mut().context(UNVERIFIED)?.activate();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(target_os = "linux")]
    use serde_json::json;
    #[cfg(target_os = "linux")]
    use std::io::{Read, Write};

    #[cfg(target_os = "macos")]
    #[test]
    fn failed_proxy_restore_after_dns_failure_requires_general_cleanup() {
        use jetclash_tun::hosted::DnsNotRestored;

        let dns = stop_result(Ok(()), Ok(()), Err(DnsNotRestored.into())).unwrap_err();
        let proxy = anyhow::anyhow!("proxy write denied").context("restore proxy");
        let error = switch_failure(dns, proxy).context("switch TUN");
        assert_eq!(
            Mihomo::cleanup_warning(&error),
            Some(UnconfirmedTun::General.to_string())
        );
        assert!(error.is::<DnsNotRestored>());
        assert!(format!("{error:#}").contains("restore proxy: proxy write denied"));
    }

    #[cfg(target_os = "linux")]
    fn binding(ipv6: bool) -> Binding {
        Binding {
            device: "utun24".into(),
            uplink: "en2".into(),
            stack: Network::default().tun_stack,
            options: Options { ipv6, mtu: 1500 },
        }
    }

    #[cfg(target_os = "linux")]
    fn readback() -> LiveConfig {
        serde_json::from_value(json!({
            "mixed-port": 17891, "mode": "rule", "allow-lan": false, "log-level": "info",
            "interface-name": "en2",
            "tun": {
                "enable": true, "device": "utun24", "stack": Network::default().tun_stack,
                "mtu": 1500, "file-descriptor": 3, "auto-route": false,
                "auto-detect-interface": false, "dns-mode": "disabled",
                "dns-hijack": ["any:53"], "inet4-address": ["198.18.0.1/30"],
                "inet6-address": ["fdfe:dcba:9876::1/126"]
            }
        }))
        .unwrap()
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn no_commit_on_unverified_or_incomplete_controller_readback() {
        let binding = binding(true);
        let mut config = readback();
        binding.verify(&config).unwrap();
        config.interface_name = None;
        assert!(binding.verify(&config).is_err());
        config.interface_name = Some("utun24".into());
        assert!(binding.verify(&config).is_err());
        for key in readback().tun.as_object().unwrap().keys() {
            let mut config = readback();
            config.tun.as_object_mut().unwrap().shift_remove(key);
            assert!(binding.verify(&config).is_err(), "missing {key}");
        }
        for (key, value) in [
            ("file-descriptor", json!(4)),
            ("device", json!("utun25")),
            ("enable", json!(false)),
            ("stack", json!("gVisor")),
            ("mtu", json!(1300)),
            ("dns-mode", json!("native")),
            ("dns-hijack", json!(["any:53", "tcp://any:53"])),
            ("auto-route", json!(true)),
            ("auto-detect-interface", json!(true)),
            ("auto-redirect", json!(true)),
            ("gso", json!(true)),
            ("recvmsgx", json!(true)),
            ("sendmsgx", Value::Null),
            ("inet4-address", json!(["198.18.0.1/16"])),
            ("inet6-address", json!(["fdfe:dcba:9876::1/64"])),
        ] {
            let mut config = readback();
            config.tun[key] = value;
            assert!(binding.verify(&config).is_err(), "{key}");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn ipv4_only_requires_no_ipv6_adapter_address() {
        let mut config = readback();
        let binding = binding(false);
        assert!(binding.verify(&config).is_err());
        config
            .tun
            .as_object_mut()
            .unwrap()
            .shift_remove("inet6-address");
        binding.verify(&config).unwrap();
        for value in [json!([]), Value::Null] {
            config.tun["inet6-address"] = value;
            binding.verify(&config).unwrap();
        }
        config.tun["inet6-address"] = json!("disabled");
        assert!(binding.verify(&config).is_err());
    }

    #[test]
    fn only_unchanged_live_adapters_are_reloadable() {
        let before = Network {
            tun: true,
            ..Default::default()
        };
        let mut next = before.clone();
        next.dns_enabled = !before.dns_enabled;
        assert!(same_adapter(&before, &next));
        for after in [
            Network {
                tun: false,
                ..before.clone()
            },
            Network {
                ipv6: !before.ipv6,
                ..before.clone()
            },
            Network {
                tun_stack: "system".into(),
                ..before.clone()
            },
            Network {
                tun_yaml: "mtu: 1280".into(),
                ..before.clone()
            },
            Network {
                interface: "en3".into(),
                ..before.clone()
            },
        ] {
            assert!(!same_adapter(&before, &after));
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn lease_loss_disconnects_the_supervisor_before_worker_cleanup() -> Result<()> {
        let (owner, mut supervisor) = UnixStream::pair()?;
        supervisor.set_read_timeout(Some(Duration::from_secs(3)))?;
        let monitor = Monitor::start(owner.try_clone()?, |stop, guard| {
            guard.revoke();
            stop.recv_timeout(Duration::from_secs(3))?;
            bail!(ENDED)
        })?;
        assert_eq!(supervisor.read(&mut [0])?, 0);
        assert!(!monitor.healthy());
        assert!(monitor.stop().is_err());
        drop(owner);
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn unexpected_monitor_exit_revokes_and_normal_stop_preserves_control() -> Result<()> {
        for clean in [true, false] {
            let (mut owner, mut supervisor) = UnixStream::pair()?;
            supervisor.set_read_timeout(Some(Duration::from_secs(3)))?;
            let monitor = Monitor::start(owner.try_clone()?, move |stop, guard| {
                stop.recv_timeout(Duration::from_secs(3))?;
                guard.disarmed = clean;
                Ok(())
            })?;
            monitor.stop()?;
            if clean {
                owner.write_all(b"1")?;
                let mut buf = [0];
                supervisor.read_exact(&mut buf)?;
                assert_eq!(&buf, b"1");
            } else {
                assert_eq!(supervisor.read(&mut [0])?, 0);
            }
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn an_unconfirmed_monitor_stop_stays_unconfirmed() -> Result<()> {
        for clean in [true, false] {
            let (socket, _other) = UnixStream::pair()?;
            let monitor = Monitor::start(socket, move |stop, guard| {
                stop.recv_timeout(Duration::from_secs(3))?;
                ensure!(clean, "missing stop receipt");
                guard.disarmed = true;
                Ok(())
            })?;
            let mut lease = Lease {
                binding: binding(true),
                phase: Phase::Running(monitor),
            };
            for _ in 0..2 {
                assert_eq!(lease.stop().is_ok(), clean);
                assert!(!lease.healthy());
                assert!(lease.take_device().is_err());
            }
            let error = lease.abort(anyhow::anyhow!("missing device"));
            assert_eq!(error.is::<UnconfirmedTun>(), !clean);
        }
        Ok(())
    }

    #[test]
    #[ignore = "ordinary low-privilege Mihomo; injected cleanup failures, loopback only"]
    fn missing_cleanup_receipts_survive_process_exit_and_rollback() -> Result<()> {
        crate::watchdog::libtest_entry()?;
        let mut state = State::default();
        state.network.mixed_port = unused(&state.network, &[])?;
        state.profiles[0].yaml = "rules: ['MATCH,REJECT']".into();
        for case in ["start", "disable", "recover", "retry", "lost"] {
            let temp = tempfile::tempdir()?;
            let mut core = Mihomo::new(&temp.path().canonicalize()?);
            core.start(&state)?;
            // No network helper or adapter: only the monitor's stop result
            // is synthetic. The actual child must exit in every case.
            #[cfg(target_os = "linux")]
            let (socket, _other) = UnixStream::pair()?;
            #[cfg(target_os = "linux")]
            let monitor = Monitor::start(socket, |stop, _| {
                stop.recv_timeout(Duration::from_secs(30))?;
                bail!("missing stop receipt")
            })?;
            let live = core.live.as_mut().unwrap();
            #[cfg(target_os = "linux")]
            let lease = Lease {
                binding: binding(true),
                phase: Phase::Running(monitor),
            };
            #[cfg(any(target_os = "macos", windows))]
            let lease = Lease {
                binding: Lease::prepare(&state.network)?.binding.clone(),
                phase: Phase::Unconfirmed,
            };
            live.tunnel = Some(lease);
            let error = match case {
                "start" => core.failed_start(anyhow::anyhow!("startup failure"), Process::stop),
                "disable" => core.set_managed_tun(&state, false).unwrap_err(),
                "recover" => {
                    core.recovery_failure(anyhow::anyhow!("save"), anyhow::anyhow!("undo"))
                }
                "retry" => {
                    let first = core
                        .finish_stop(Ok(()), |_| bail!("synthetic wait failure"))
                        .unwrap_err();
                    assert!(first.is::<UnconfirmedTun>() && core.status().running);
                    core.stop().unwrap_err()
                }
                _ => {
                    live.process.stop()?;
                    core.check_alive().unwrap_err()
                }
            };
            let message = format!("{error:#}");
            assert_eq!(
                Mihomo::cleanup_warning(&error),
                Some(UnconfirmedTun::General.to_string())
            );
            assert!(!message.contains("TUN is off"), "{case}: {message}");
            assert!(
                !message.contains("Stop the core manually"),
                "{case}: {message}"
            );
            assert!(
                !message.contains("system proxy restore failed"),
                "{case}: {message}"
            );
            assert!(!core.status().running);
            assert!(!temp.path().join("runtime/config.yaml").exists());
            #[cfg(any(target_os = "macos", windows))]
            {
                // Even a confirmed process exit and a missing on-disk
                // marker cannot discard the in-memory cleanup requirement.
                let status = core.status();
                assert!(status.tun_unknown && status.control_unavailable);
                assert!(status.pid.is_none() && status.usable_port().is_none());
                assert!(matches!(core.interrupted, Some(Interrupted::Exited(_))));
                core.shutdown()?;
                assert!(core.start(&state).unwrap_err().is::<UnconfirmedTun>());
                assert!(core.stop().unwrap_err().is::<UnconfirmedTun>());
                assert!(
                    core.set_managed_tun(&state, false)
                        .unwrap_err()
                        .is::<UnconfirmedTun>()
                );
                assert_eq!(status, core.status());
            }
        }
        Ok(())
    }

    #[test]
    fn only_an_unpinned_mixed_listener_can_move_after_stop() {
        use crate::data::{ForwardProtocol, PortForward};
        let mut net = Network::default();
        let mixed = net.mixed_port;
        let busy = anyhow::Error::new(PortInUse(mixed));
        assert!(can_reassign_mixed(&busy, &net, mixed));
        assert!(!can_reassign_mixed(&busy, &net, mixed + 1));
        let unrelated = anyhow::Error::msg(busy.to_string());
        assert!(!can_reassign_mixed(&unrelated, &net, mixed));
        net.forwards.push(PortForward {
            enabled: true,
            protocol: ForwardProtocol::Udp,
            local_port: mixed,
            target_host: "example.invalid".into(),
            target_port: 443,
            proxy: "DIRECT".into(),
        });
        assert!(!can_reassign_mixed(&busy, &net, mixed));
        net.forwards[0].enabled = false;
        assert!(can_reassign_mixed(&busy, &net, mixed));
    }

    #[test]
    #[ignore = "verified ordinary Mihomo, simulated handoff and loopback listeners only"]
    fn occupied_mixed_port_after_tun_keeps_a_live_core_and_dashboard_route() -> Result<()> {
        crate::watchdog::libtest_entry()?;
        let temp = tempfile::tempdir()?;
        let mut core = Mihomo::new(&temp.path().canonicalize()?);
        let mut ports = crate::fixture_ports::FixturePorts::default();
        let mut state = State::default();
        let mixed = ports.pair(LOCAL)?.2;
        state.network.mixed_port = mixed;
        state.profiles[0].yaml = "proxy-groups: [{name: Select, type: select, proxies: [DIRECT, REJECT]}]\nrules: ['MATCH,Select']".into();
        core.start(&state)?;
        core.api()?.choose("Select", Some("REJECT"))?;
        core.api()?.set_mode("direct")?;
        let mut previous = core.live.as_ref().unwrap().plan.clone();
        previous.capture_route(core.api()?)?;
        let next = previous.clone();
        core.stop()?;

        // Claim the inherited listener after Stop without opening a real
        // service session, changing the host proxy or requesting a device.
        let _other = UdpSocket::bind((LOCAL, mixed))?;
        core.launch_after_tun(&state, &previous, next)?;
        let status = core.status();
        assert!(status.running && !status.tun && !status.tun_unknown);
        assert_ne!(status.mixed, mixed);
        assert_eq!(state.network.mixed_port, mixed);
        assert_eq!(core.api()?.config()?.mixed_port, status.mixed);
        assert_eq!(core.api()?.mode()?, "direct");
        assert_eq!(core.api()?.selection("Select")?.as_deref(), Some("REJECT"));
        core.stop()
    }

    #[test]
    #[ignore = "verified local Mihomo; injected TUN failures, isolated loopback only"]
    fn failed_tun_preparation_and_handoff_preserve_proxy_and_live_route() -> Result<()> {
        crate::watchdog::libtest_entry()?;
        let temp = tempfile::tempdir()?;
        let mut core = Mihomo::new(&temp.path().canonicalize()?);
        let mut state = State::default();
        state.network.mixed_port = unused(&state.network, &[])?;
        state.profiles[0].yaml = "proxy-groups: [{name: Select, type: select, proxies: [DIRECT, REJECT]}]\nrules: ['MATCH,Select']".into();
        core.start(&state)?;
        let before = core.status();
        core.api()?.set_mode("direct")?;
        let old = core.api()?.selections()?;
        assert!(core.change_tun(&state, true, |_| bail!("denied")).is_err());
        assert_eq!(core.status(), before);
        assert_eq!(core.api()?.mode()?, "direct");
        // A refused reservation must not interrupt the live process.
        #[cfg(any(target_os = "macos", windows))]
        {
            assert!(
                core.change_tun(&state, true, |net| Ok(Lease {
                    binding: Lease::prepare(net)?.binding.clone(),
                    phase: Phase::Stopped
                }))
                .is_err()
            );
            assert_eq!(core.status(), before);
        }
        // Separately simulate a revoked session during the handoff, after
        // preparation succeeded. Only this failure requires a restart.
        #[cfg(target_os = "linux")]
        let binding = binding(state.network.ipv6);
        #[cfg(any(target_os = "macos", windows))]
        let binding = Lease::prepare(&state.network)?.binding.clone();
        let mut previous = core.live.as_ref().map(|live| live.plan.clone());
        let next = core.prepare_tun_plan(&state, &mut previous, &binding)?;
        next.validate()?;
        let lease = Lease {
            binding,
            phase: Phase::Stopped,
        };
        let failure = core.activate_prepared(lease, next, previous).unwrap_err();
        assert!(
            format!("{failure:#}").contains("Local proxy restored"),
            "{failure:#}"
        );
        let after = core.status();
        assert!(after.running && !after.tun && !after.system && !after.tun_unknown);
        assert_ne!(before.instance, after.instance);
        assert_eq!(
            (before.mixed, before.controller),
            (after.mixed, after.controller)
        );
        assert_eq!(core.api()?.mode()?, "direct");
        assert_eq!(core.api()?.selections()?, old);
        assert_eq!(core.api()?.config()?.tun_enabled(), Some(false));
        assert!(!state.network.tun);
        core.stop()?;
        assert!(!temp.path().join("runtime/config.yaml").exists());
        Ok(())
    }

    #[test]
    #[ignore = "ordinary low-privilege Mihomo and synthetic adapter observations; loopback only"]
    fn unknown_and_unapproved_tun_can_always_be_revoked() -> Result<()> {
        crate::watchdog::libtest_entry()?;
        let temp = tempfile::tempdir()?;
        let mut core = Mihomo::new(&temp.path().canonicalize()?);
        let mut state = State::default();
        state.network.mixed_port = unused(&state.network, &[])?;
        state.profiles[0].yaml = "rules: ['MATCH,REJECT']".into();
        core.start(&state)?;
        let original = core.status();
        let first = original.instance.unwrap();
        core.observe_tun(Uuid::new_v4(), Some(true))?;
        assert_eq!(core.status(), original);
        core.observe_tun(first, None)?;
        assert!(core.status().tun_unknown);
        assert!(
            core.change_tun(&state, true, |_| panic!("no lease for unknown state"))
                .is_err()
        );
        // A confirmed ordinary controller may keep serving the original proxy.
        core.change_tun(&state, false, |_| panic!("unexpected prepare"))?;
        assert_eq!(core.status(), original);

        let live = core.live.as_mut().unwrap();
        live.control.quarantine(&mut live.tun);
        assert!(core.status().control_unavailable && core.check_alive().is_err());
        core.set_managed_tun(&state, false)?;
        assert!(!core.status().running);
        core.set_managed_tun(&state, false)?;

        core.start(&state)?;
        let second = core.status().instance.unwrap();
        assert_ne!(first, second);
        core.observe_tun(first, Some(true))?;
        assert!(core.status().running);
        let unexpected = core.observe_tun(second, Some(true)).unwrap_err();
        assert!(unexpected.to_string().contains("Unexpected TUN activation"));
        assert!(!core.status().running && !core.status().system);
        assert!(!temp.path().join("runtime/config.yaml").exists());
        Ok(())
    }

    #[test]
    fn tun_sessions_auto_switch_to_bundled_core_and_restore_upgraded_selection() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        let dir = root.join("core-updates");
        private_dir(&dir)?;
        let [major, minor, patch] = jetclash_updates::version(update::BUNDLED)?;
        let upgraded = Engine::Stable {
            slot: 0,
            tag: format!("v{major}.{minor}.{}", patch + 1),
            sha256: jetclash_updates::digest(b"upgraded-core"),
        };
        let selection = serde_json::json!({
            "current": upgraded,
            "previous": Engine::Bundled,
        });
        crate::data::atomic_write(
            &dir.join("selection.json"),
            &serde_json::to_vec(&selection)?,
        )?;

        // Ordinary mode starts on the user's upgraded core.
        assert_eq!(plan_engine(root, None, false, None)?, upgraded);

        let mut ordinary = super::super::tests::plan();
        ordinary.engine = upgraded.clone();
        ordinary.net.tun = false;

        // Enabling TUN from an upgraded ordinary core transparently selects Bundled.
        assert_eq!(
            plan_engine(root, Some(&ordinary), true, None)?,
            Engine::Bundled
        );
        // Enabling TUN from stopped state also transparently selects Bundled.
        assert_eq!(plan_engine(root, None, true, None)?, Engine::Bundled);

        // Reloading while TUN is active keeps Bundled.
        let mut tun_plan = super::super::tests::plan();
        tun_plan.engine = Engine::Bundled;
        tun_plan.net.tun = true;
        assert_eq!(
            plan_engine(root, Some(&tun_plan), true, None)?,
            Engine::Bundled
        );

        // Turning TUN off transparently restores the user's upgraded core.
        assert_eq!(plan_engine(root, Some(&tun_plan), false, None)?, upgraded);

        // External tampering in ordinary mode (not crossing TUN) is still rejected.
        let mut stale_ordinary = super::super::tests::plan();
        stale_ordinary.engine = Engine::Bundled;
        stale_ordinary.net.tun = false;
        let err = plan_engine(root, Some(&stale_ordinary), false, None).unwrap_err();
        assert!(
            err.to_string()
                .contains("Core selection changed outside the control worker"),
            "{err:#}"
        );
        Ok(())
    }
}
