//! Lightweight mode and group changes use the authenticated controller.
//! Preserve the live choice, which may be newer than the UI's last snapshot.
use super::*;
use crate::controller::{Group, is_selector};
use std::collections::{HashMap, HashSet};

#[cfg(test)]
mod global_tests;

fn selection_parent<'a>(groups: &'a [Group], group: &str, node: &str) -> Option<&'a Group> {
    let ordinary = |name: &str| !matches!(name, "" | "GLOBAL" | "DIRECT");
    let available =
        |g: &Group, name: &str| g.nodes.iter().any(|n| n.name == name && !n.kind.is_empty());
    let child = groups.iter().find(|g| g.name == group)?;
    if !ordinary(group)
        || !ordinary(node)
        || child.hidden
        || !child.selectable
        || !available(child, node)
    {
        return None;
    }
    // Even a later (or hidden) selector may already use this group. Never
    // redirect another route just because it appears first in profile order.
    let mut first = None;
    for g in groups {
        if !ordinary(&g.name) || g.name == group || !is_selector(&g.kind) {
            continue;
        }
        if g.now == group {
            return None;
        }
        if first.is_none()
            && !g.hidden
            && g.selectable
            && !g.now.is_empty()
            && available(g, group)
            && available(g, &g.now)
        {
            first = Some(g);
        }
    }
    let parent = first?;
    // Include automatic and hidden groups in reachability. Their current
    // target is not a guarantee about the next hop after a failover.
    let index: HashMap<_, _> = groups.iter().map(|g| (g.name.as_str(), g)).collect();
    let mut seen = HashSet::new();
    let mut stack = vec![child];
    while let Some(g) = stack.pop() {
        for n in &g.nodes {
            if n.name == parent.name || n.name == group {
                return None;
            }
            if let Some(&next) = index.get(n.name.as_str())
                && seen.insert(next.name.as_str())
            {
                stack.push(next);
            }
        }
    }
    Some(parent)
}

fn set_mode(api: &Controller, mode: Mode) -> Result<()> {
    api.set_mode(mode.as_str())?;
    ensure!(
        Mode::parse(&api.mode()?) == Some(mode),
        "代理模式未生效 · Mode mismatch"
    );
    Ok(())
}

pub(super) fn global_default(doc: &serde_json::Value) -> Option<String> {
    doc.get("proxy-groups")?
        .as_array()?
        .iter()
        .find(|group| group["name"] == "GLOBAL")?
        .get("default-selected")?
        .as_str()
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
}

impl Plan {
    pub(super) fn remember(&mut self, group: String, node: Option<String>) {
        if group == "GLOBAL" {
            self.global_snapshot_only = false;
        }
        if let Some(node) = node {
            self.selected.insert(group, node);
        } else {
            self.selected.remove(&group);
        }
    }

    fn first_global(&self, api: &Controller) -> Result<Option<(String, String)>> {
        if self.global_snapshot_only && !self.global_visited {
            // Consult the live first member without treating a replayed
            // default as a saved pin. Keep all downstream pins for validation.
            let mut saved = self.selected.clone();
            saved.remove("GLOBAL");
            return api.initial_global(&saved, self.global_default.as_deref());
        }
        if self.global_visited
            && !self.selected.contains_key("GLOBAL")
            && self.global_default.is_none()
        {
            return Ok(None);
        }
        api.initial_global(&self.selected, self.global_default.as_deref())
    }

    pub(super) fn apply_selections(&self, api: &Controller) -> Result<()> {
        // Resolve group targets after replaying selectors and automatic pins.
        // Captured routes already contain the actual GLOBAL selector choice.
        api.restore_selections(&self.selected)?;
        if self.net.mode == Mode::Global
            && let Some((previous, target)) =
                api.initial_global(&self.selected, self.global_default.as_deref())?
        {
            check_initial(api, &previous)?;
            api.choose("GLOBAL", Some(&target))?;
        }
        Ok(())
    }
}

fn check_initial(api: &Controller, previous: &str) -> Result<()> {
    ensure!(
        api.selection("GLOBAL")?.as_deref() == Some(previous),
        "请刷新代理组 · Refresh group before switching"
    );
    Ok(())
}

struct ModeChange {
    previous: Mode,
    mode: Mode,
    initial: Option<(String, String)>,
    attempted: std::cell::Cell<bool>,
    patched: std::cell::Cell<bool>,
}

impl ModeChange {
    fn prepare(api: &Controller, plan: &Plan, mode: Mode) -> Result<Self> {
        let previous = Mode::parse(&api.mode()?).context("Unknown routing mode")?;
        // Once this plan has run in GLOBAL, even a return to the first
        // member may be a deliberate dashboard selection.
        let initial = if mode == Mode::Global && previous != mode {
            plan.first_global(api)?
        } else {
            None
        };
        Ok(Self {
            previous,
            mode,
            initial,
            attempted: Default::default(),
            patched: Default::default(),
        })
    }

    fn committed(&self, plan: &mut Plan) {
        plan.net.mode = self.mode;
        plan.global_visited |= self.mode == Mode::Global || self.previous == Mode::Global;
        if let Some((_, target)) = &self.initial {
            // Service recovery must replay the new route, not a stale DIRECT.
            plan.selected.insert("GLOBAL".into(), target.clone());
            plan.global_snapshot_only = true;
        }
    }

    fn apply(&self, api: &Controller) -> Result<()> {
        if let Some((old, target)) = &self.initial {
            check_initial(api, old)?;
            // PUT and PATCH may succeed even if their readbacks fail.
            self.attempted.set(true);
            api.choose("GLOBAL", Some(target))?;
        }
        self.patched.set(true);
        set_mode(api, self.mode)
    }

    fn rollback(&self, api: &Controller) -> Result<()> {
        let mode = if self.patched.get() {
            set_mode(api, self.previous)
        } else {
            Ok(())
        };
        let choice = match &self.initial {
            Some((old, _)) if self.attempted.get() => api.choose("GLOBAL", Some(old)),
            _ => Ok(()),
        };
        mode.and(choice)
            .context("恢复原代理模式失败 · Mode rollback failed")
    }
}

fn set_log_level(api: &Controller, level: &str) -> Result<()> {
    api.set_log_level(level)?;
    ensure!(
        api.config()?.log_level.eq_ignore_ascii_case(level),
        "Mihomo log level mismatch"
    );
    Ok(())
}

impl Mihomo {
    pub fn set_mode(&mut self, mode: Mode) -> Result<()> {
        self.commit_mode(mode, || Ok(()))
    }

    pub(crate) fn commit_mode(
        &mut self,
        mode: Mode,
        save: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        if self.live.is_none() {
            return save();
        }
        self.check_alive()?;
        let plan = &self.live.as_ref().context("Missing live core")?.plan;
        let change = ModeChange::prepare(self.api()?, plan, mode)?;
        self.commit_route(|api| change.apply(api), save, |api| change.rollback(api))?;
        if let Some(live) = &mut self.live {
            change.committed(&mut live.plan);
        }
        Ok(())
    }

    /// Return the old target of the outermost changed group for connection
    /// cleanup, and the parent name only when we actually switched it.
    pub(crate) fn commit_selection(
        &mut self,
        group: &str,
        node: Option<&str>,
        link: bool,
        save: impl FnOnce(Option<&str>) -> Result<()>,
    ) -> Result<(String, Option<String>)> {
        self.check_alive()?;
        let api = self.api()?;
        let parent = if link
            && let Some(node) = node
            && Mode::parse(&api.mode()?) == Some(Mode::Rule)
        {
            selection_parent(&api.proxies()?, group, node).map(|g| (g.name.clone(), g.now.clone()))
        } else {
            None
        };
        let (previous, effective) = api.group_choice(group)?;
        let attempted = std::cell::Cell::new(false);
        self.commit_route(
            |api| {
                api.choose(group, node)?;
                if let Some((name, old)) = &parent {
                    ensure!(
                        api.selection(name)?.as_ref() == Some(old),
                        "请刷新代理组 · Refresh group before switching"
                    );
                    // A failed readback can still follow a successful PUT.
                    attempted.set(true);
                    api.choose(name, Some(group))?;
                }
                Ok(())
            },
            || save(parent.as_ref().map(|(name, _)| name.as_str())),
            |api| {
                let restore_parent = match &parent {
                    Some((name, old)) if attempted.get() => api.choose(name, Some(old)),
                    _ => Ok(()),
                };
                // Try both restores even when the first one fails.
                let restore_child = api.choose(group, previous.as_deref());
                restore_parent
                    .and(restore_child)
                    .context("恢复原代理节点失败 · Selection rollback failed")
            },
        )?;
        self.remember(group.into(), node.map(str::to_owned));
        if let Some((name, old)) = parent {
            self.remember(name.clone(), Some(group.into()));
            return Ok((old, Some(name)));
        }
        Ok((effective, None))
    }

    pub fn set_log_level(&mut self, level: &str) -> Result<()> {
        self.commit_log_level(level, || Ok(()))
    }

    pub(crate) fn commit_log_level(
        &mut self,
        level: &str,
        save: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        if self.live.is_none() {
            return save();
        }
        let normalized = level.to_ascii_lowercase();
        let level = match normalized.as_str() {
            "warn" => "warning",
            "off" => "silent",
            level => level,
        };
        self.check_alive()?;
        let previous = self.api()?.config()?.log_level;
        let apply = |api: &Controller| set_log_level(api, level);
        let rollback = |api: &Controller| set_log_level(api, &previous);
        self.commit_controller(false, apply, save, rollback)?;
        if let Some(live) = &mut self.live {
            live.plan.net.log_level = level.to_owned();
        }
        Ok(())
    }

    fn commit_route(
        &mut self,
        apply: impl FnOnce(&Controller) -> Result<()>,
        save: impl FnOnce() -> Result<()>,
        rollback: impl FnOnce(&Controller) -> Result<()>,
    ) -> Result<()> {
        self.commit_controller(true, apply, save, rollback)
    }

    fn commit_controller(
        &mut self,
        routing: bool,
        apply: impl FnOnce(&Controller) -> Result<()>,
        save: impl FnOnce() -> Result<()>,
        rollback: impl FnOnce(&Controller) -> Result<()>,
    ) -> Result<()> {
        let live = self.live.as_mut().context("Missing live core")?;
        #[cfg(unix)]
        if let Process::Service(session) = &live.process {
            use service::Outcome;
            let outcome = service::change_route(
                || session.confirm_core(),
                || apply(&live.api),
                save,
                || rollback(&live.api),
            );
            return match outcome {
                Outcome::Rejected(error) => {
                    live.control = Control::Recheck;
                    live.tun = None;
                    Err(error)
                }
                Outcome::Restored(error) => Err(error),
                Outcome::Uncertain(error) => Err(self.failed_service(error)),
                Outcome::Committed => {
                    // The disk write is final. If the service changed during
                    // it, publish the saved choice but suspend controller use
                    // until the watchdog verifies and replays that choice.
                    if session.confirm_core().is_err() {
                        live.control = Control::Recheck;
                        live.tun = None;
                    }
                    Ok(())
                }
            };
        }
        if routing
            && let Some(server) = &mut live.forwards.server
            && let Err(error) = server.suspend()
        {
            return Err(error.context(self.recovery_failure(anyhow::anyhow!("Forwarding stopped"))));
        }
        if let Err(error) = apply(&live.api).and_then(|()| save()) {
            let recovery = rollback(&live.api).and_then(|()| {
                if !routing {
                    return Ok(());
                }
                if live.plan.gateways.used() {
                    // Old dials can finish late. Give the restored listeners
                    // fresh identities, preserving the actual dashboard pins.
                    let mut plan = live.plan.clone();
                    plan.capture_route(&live.api)?;
                    live.reload(plan)?;
                    ensure!(
                        live.api.selections()? == live.plan.selected,
                        "恢复原代理节点失败 · Selection rollback failed"
                    );
                } else if live.forwards.server.take().is_some() {
                    // Discard any packets or connection attempts queued during
                    // the rejected switch before the previous route reopens.
                    live.forwards.prepare(&live.plan)?;
                }
                Ok(())
            });
            if let Err(recovery) = recovery {
                return Err(error.context(self.recovery_failure(recovery)));
            }
            live.activate();
            return Err(error);
        }
        live.activate();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data::{ForwardProtocol, PortForward};

    fn selector(name: &str, member: &str) -> Group {
        Group {
            name: name.into(),
            kind: "Selector".into(),
            selectable: true,
            now: "DIRECT".into(),
            nodes: ["DIRECT", member]
                .map(|name| crate::controller::Node {
                    name: name.into(),
                    kind: "known".into(),
                    delay: None,
                })
                .into(),
            ..Group::default()
        }
    }

    #[test]
    fn nested_selection_preserves_existing_routes_and_profile_order() {
        let mut groups = [
            selector("GLOBAL", "Child"),
            selector("Auto", "Child"),
            selector("Hidden", "Child"),
            selector("ReadOnly", "Child"),
            selector("Outer", "First"),
            selector("First", "Child"),
            selector("Second", "Child"),
            selector("Child", "Node"),
        ];
        groups[1].kind = "URLTest".into();
        groups[2].hidden = true;
        groups[3].selectable = false;
        groups[5].kind = "select".into();
        let pick =
            |groups: &[Group]| selection_parent(groups, "Child", "Node").map(|g| g.name.clone());
        assert_eq!(pick(&groups).as_deref(), Some("First"));
        groups[6].now = "Child".into();
        assert_eq!(pick(&groups), None);
        groups[6].now = "DIRECT".into();
        groups[5].nodes[1].kind.clear();
        assert_eq!(pick(&groups).as_deref(), Some("Second"));
        groups[6].now.clear();
        assert_eq!(pick(&groups), None);
    }

    #[test]
    fn nested_selection_rejects_cycles_and_unavailable_members() {
        let mut groups = [
            selector("Parent", "Child"),
            selector("Child", "Node"),
            selector("Node", "Parent"),
        ];
        assert!(selection_parent(&groups, "Child", "Node").is_none());
        groups[2] = selector("Node", "Child");
        assert!(selection_parent(&groups, "Child", "Node").is_none());
        let groups = &mut groups[..2];
        assert!(selection_parent(groups, "Child", "DIRECT").is_none());
        assert!(selection_parent(groups, "Child", "Missing").is_none());
        groups[1].hidden = true;
        assert!(selection_parent(groups, "Child", "Node").is_none());
        groups[1].hidden = false;
        groups[1].selectable = false;
        assert!(selection_parent(groups, "Child", "Node").is_none());
        groups[1].selectable = true;
        groups[1].nodes[1].kind.clear();
        assert!(selection_parent(groups, "Child", "Node").is_none());
    }

    #[test]
    #[ignore = "requires verified local Mihomo; isolated loopback only"]
    fn nested_selection_commits_once_and_restores_dashboard_choices() -> Result<()> {
        crate::watchdog::libtest_entry()?;
        let root = tempfile::tempdir()?;
        let mut state = State::default();
        let mut ports = crate::fixture_ports::FixturePorts::default();
        state.network.mixed_port = ports.pair(LOCAL)?.2;
        state.profiles[0].yaml = "
proxy-groups:
  - {name: Outer, type: select, proxies: [REJECT, Parent]}
  - {name: Parent, type: select, proxies: [REJECT, Child, DIRECT]}
  - {name: Child, type: select, proxies: [REJECT, DIRECT]}
rules: ['MATCH,Outer']"
            .into();
        let mut core = Mihomo::new(root.path());
        core.start(&state)?;
        let api = core.api()?.clone();
        api.choose("Parent", Some("DIRECT"))?;
        api.choose("Child", Some("DIRECT"))?;
        let before = api.selections()?;
        let remembered = core.live.as_ref().unwrap().plan.selected.clone();
        let mut writes = 0;
        let result = core.commit_selection("Child", Some("REJECT"), true, |parent| {
            writes += 1;
            assert_eq!(parent, Some("Parent"));
            assert_eq!(api.selection("Parent")?.as_deref(), Some("Child"));
            assert_eq!(api.selection("Child")?.as_deref(), Some("REJECT"));
            bail!("simulated routing.json write failure")
        });
        assert!(result.is_err());
        assert_eq!(writes, 1);
        assert_eq!(api.selections()?, before);
        assert_eq!(core.live.as_ref().unwrap().plan.selected, remembered);
        for (mode, link) in [
            (Mode::Direct, true),
            (Mode::Global, true),
            (Mode::Rule, false),
        ] {
            set_mode(&api, mode)?;
            let (_, parent) = core.commit_selection("Child", Some("REJECT"), link, |_| Ok(()))?;
            assert_eq!(parent, None);
            assert_eq!(api.selection("Parent")?.as_deref(), Some("DIRECT"));
            api.choose("Child", Some("DIRECT"))?;
        }
        let outcome = core.commit_selection("Child", Some("REJECT"), true, |_| Ok(()))?;
        assert_eq!(outcome, ("DIRECT".into(), Some("Parent".into())));
        assert_eq!(api.selection("Outer")?.as_deref(), Some("REJECT"));
        assert_eq!(api.selection("Parent")?.as_deref(), Some("Child"));
        assert_eq!(core.live.as_ref().unwrap().plan.selected["Parent"], "Child");
        let (_, parent) = core.commit_selection("Child", Some("REJECT"), true, |_| Ok(()))?;
        assert_eq!(parent, None);
        core.stop()
    }

    #[test]
    #[ignore = "requires verified local Mihomo; isolated loopback only"]
    fn forwarding_waits_for_mode_and_selection_commits() -> Result<()> {
        crate::watchdog::libtest_entry()?;
        let root = tempfile::tempdir()?;
        let mut state = State::default();
        state.profiles[0].yaml = "proxy-groups:\n  - {name: Route, type: select, proxies: [REJECT, DIRECT]}\nrules: ['MATCH,Route']".into();
        let mut ports = crate::fixture_ports::FixturePorts::default();
        #[cfg(target_os = "macos")]
        let target = ports.udp(std::net::Ipv6Addr::LOCALHOST)?;
        #[cfg(not(target_os = "macos"))]
        let target = ports.udp(LOCAL)?;
        let client = ports.udp(LOCAL)?;
        let dest = target.local_addr()?;
        state.network.mixed_port = ports.pair(LOCAL)?.2;
        let (_tcp_guard, reserved, port) = ports.pair(LOCAL)?;
        state.network.forwards.push(PortForward {
            enabled: true,
            protocol: ForwardProtocol::Udp,
            local_port: port,
            target_host: dest.ip().to_string(),
            target_port: dest.port(),
            proxy: String::new(),
        });
        let mut core = Mihomo::new(root.path());
        drop(reserved);
        core.start(&state)?;
        let before = core.status();
        // A close/rebind instead of a handoff would fail while this duplicate
        // holds the original socket. Exercise both recovery paths below.
        let held = core.live.as_ref().unwrap().forwards.clone_udp(port)?;
        let mut attempts = 0;
        let mut fail = || -> Result<()> {
            client.send_to(b"private", (LOCAL, port))?;
            target.set_read_timeout(Some(Duration::from_millis(300)))?;
            assert!(
                matches!(target.recv(&mut [0; 32]), Err(e)
                    if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)),
                "forward used a route before it was committed"
            );
            let mut queued = [0; 16];
            let (n, _) = held.peek_from(&mut queued)?;
            assert_eq!(&queued[..n], b"private");
            attempts += 1;
            bail!("simulated routing.json write failure")
        };
        assert!(core.commit_mode(Mode::Direct, &mut fail).is_err());
        assert_eq!(core.api()?.mode()?, "rule");
        assert!(
            core.commit_selection("Route", Some("DIRECT"), false, |_| fail())
                .is_err()
        );
        assert_eq!(attempts, 2);
        assert_eq!(core.status(), before);
        assert_eq!(core.api()?.selection("Route")?.as_deref(), Some("REJECT"));
        // A fresh flow should see the next successful selection.
        assert_eq!(
            core.commit_selection("Route", Some("DIRECT"), false, |_| Ok(()))?
                .0,
            "REJECT"
        );
        let fresh = UdpSocket::bind((LOCAL, 0))?;
        fresh.send_to(b"approved", (LOCAL, port))?;
        target.set_read_timeout(Some(Duration::from_secs(4)))?;
        let mut bytes = [0; 32];
        let n = target.recv(&mut bytes)?;
        assert_eq!(&bytes[..n], b"approved");
        // Exercise rollback after an actual flow, including a dashboard
        // selection made without going through the app's saved state.
        core.api()?.select("GLOBAL", "Route")?;
        let pins = core.api()?.selections()?;
        assert!(
            core.commit_selection("Route", Some("REJECT"), false, |_| bail!("disk full"))
                .is_err()
        );
        assert_eq!(core.status(), before);
        assert_eq!(core.api()?.selections()?, pins);
        drop(held);
        fresh.send_to(b"restored", (LOCAL, port))?;
        let n = target.recv(&mut bytes)?;
        assert_eq!(&bytes[..n], b"restored");
        core.stop()
    }
}
