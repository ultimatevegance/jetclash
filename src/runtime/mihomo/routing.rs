//! Lightweight mode and group changes use the authenticated controller.
//! Preserve the live choice, which may be newer than the UI's last snapshot.
use super::*;

fn set_mode(api: &Controller, mode: Mode) -> Result<()> {
    api.set_mode(mode.as_str())?;
    ensure!(
        Mode::parse(&api.mode()?) == Some(mode),
        "代理模式未生效 · Mode mismatch"
    );
    Ok(())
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
        let previous = Mode::parse(&self.api()?.mode()?).context("Unknown routing mode")?;
        self.commit_route(
            |api| set_mode(api, mode),
            save,
            |api| set_mode(api, previous).context("恢复原代理模式失败 · Mode rollback failed"),
        )?;
        if let Some(live) = &mut self.live {
            live.plan.net.mode = mode;
        }
        Ok(())
    }

    pub(crate) fn commit_selection(
        &mut self,
        group: &str,
        node: Option<&str>,
        save: impl FnOnce() -> Result<()>,
    ) -> Result<String> {
        self.check_alive()?;
        let (previous, effective) = self.api()?.group_choice(group)?;
        self.commit_route(
            |api| api.choose(group, node),
            save,
            |api| {
                api.choose(group, previous.as_deref())
                    .context("恢复原代理节点失败 · Selection rollback failed")
            },
        )?;
        self.remember(group.into(), node.map(str::to_owned));
        Ok(effective)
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
            core.commit_selection("Route", Some("DIRECT"), &mut fail)
                .is_err()
        );
        assert_eq!(attempts, 2);
        assert_eq!(core.status(), before);
        assert_eq!(core.api()?.selection("Route")?.as_deref(), Some("REJECT"));
        // A fresh flow should see the next successful selection.
        assert_eq!(
            core.commit_selection("Route", Some("DIRECT"), || Ok(()))?,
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
            core.commit_selection("Route", Some("REJECT"), || bail!("disk full"))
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
