//! Authority to remove a firewall rule or an unplugged adapter is specific
//! to a session, its original network policy and the verified executable.
use anyhow::{Context, Result, ensure};
use jetclash_tun::hosted::{Adapter, Policy};
use std::path::Path;
use std::time::{Duration, Instant};
use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{DI_NEEDREBOOT, DI_NEEDRESTART};

const INVALID: &str = "Unconfirmed firewall ownership";

/// Values collected from the live device at Commit. Recovery constructs
/// this record again from the OS; it never opens an ID read from disk.
#[derive(Clone, serde::Serialize)]
pub(super) struct Device {
    pub instance: String,
    pub luid: u64,
    pub index: u32,
    pub driver: String,
    pub first: u64,
    pub installed: u64,
    pub arrived: u64,
}

impl Device {
    pub(super) fn record<'a>(
        &'a self,
        dir: &'a Path,
        name: &'a str,
    ) -> Result<(&'a str, &'a str, &'a Self)> {
        let session = dir.file_name().and_then(|s| s.to_str()).context(INVALID)?;
        let (class, slot) = self.driver.split_once('\\').context(INVALID)?;
        ensure!(
            class.eq_ignore_ascii_case("{4d36e972-e325-11ce-bfc1-08002be10318}")
                && slot.len() == 4
                && slot.bytes().all(|c| c.is_ascii_digit())
                && self.first != 0
                && self.installed != 0
                && self.arrived != 0
                && self.luid != 0
                && self.index != 0,
            "Invalid Wintun registration"
        );
        Ok((session, name, self))
    }

    pub(super) fn verify(&self, dir: &Path, name: &str, saved: &[u8], removed: u64) -> Result<()> {
        ensure!(
            removed >= self.arrived && saved == serde_json::to_vec(&self.record(dir, name)?)?,
            "Unconfirmed Wintun ownership"
        );
        Ok(())
    }
}

/// Verify the unplugged device before opening it and again after preparing
/// the exact SetupAPI element. Neither a pending restart nor an unsuccessful
/// flags query can be treated as a completed uninstall. The caller must
/// independently verify OS absence before retiring the session.
pub(super) fn remove_unplugged<T>(
    mut verify: impl FnMut() -> Result<()>,
    open: impl FnOnce() -> Result<(T, u32)>,
    remove: impl FnOnce(T) -> Result<u32>,
) -> Result<()> {
    const RESTART: u32 = DI_NEEDRESTART | DI_NEEDREBOOT;
    verify()?;
    let (target, flags) = open()?;
    ensure!(flags & RESTART == 0, "Pending device restart");
    verify()?;
    ensure!(remove(target)? & RESTART == 0, "Device restart required");
    Ok(())
}

pub(super) fn intent<'a>(
    dir: &'a Path,
    policy: &'a Policy,
    pin: &'a str,
) -> Result<(&'a str, &'a Adapter, bool, &'a str)> {
    let name = dir.file_name().and_then(|s| s.to_str()).context(INVALID)?;
    Ok((name, &policy.adapter, policy.ipv6, pin))
}

pub(super) fn verify(
    dir: &Path,
    policy: &Policy,
    pin: &str,
    pending: &[u8],
    baseline: bool,
    active: bool,
) -> Result<bool> {
    ensure!(
        pending == serde_json::to_vec(&intent(dir, policy, pin)?)?
            && baseline == policy.adapter.strict_route
            && (!active || baseline),
        INVALID
    );
    Ok(system_tcp(policy))
}

pub(super) fn system_tcp(policy: &Policy) -> bool {
    matches!(policy.adapter.stack.as_str(), "mixed" | "system")
}

type Ports = (u16, Option<u16>);

/// The pinned core starts its system TCP forwarders separately from UDP.
/// Require two matching observations of the sockets and firewall state.
/// A private rule is optional, but a conflicting one is always terminal.
#[derive(Default)]
pub(super) struct TcpReady {
    first: Option<(Instant, Ports, bool)>,
}

impl TcpReady {
    pub(super) fn observe(
        &mut self,
        now: Instant,
        ports: Option<Ports>,
        rule: impl FnOnce() -> Result<bool>,
    ) -> Result<bool> {
        let Some(ports) = ports else {
            self.first = None;
            return Ok(false);
        };
        let first = self.first.filter(|(_, prior, _)| *prior == ports);
        if let Some((since, _, _)) = first
            && now.saturating_duration_since(since) < Duration::from_millis(200)
        {
            return Ok(false);
        }
        let present = rule()?;
        self.first = Some((now, ports, present));
        Ok(first.is_some_and(|(_, _, prior)| prior == present))
    }
}

pub(super) fn matches(
    name: &str,
    actual: &str,
    found: bool,
    exact: impl FnOnce() -> Result<bool>,
) -> Result<bool> {
    if !actual.eq_ignore_ascii_case(name) {
        return Ok(false);
    }
    ensure!(!found && actual == name && exact()?, INVALID);
    Ok(true)
}

/// INetFwRules::Remove is name-based. Require an unambiguous enumeration,
/// re-read the rule immediately before removal, then enumerate again.
pub(super) fn examine(
    remove: bool,
    mut lookup: impl FnMut() -> Result<bool>,
    same: impl FnOnce() -> Result<bool>,
    delete: impl FnOnce() -> Result<()>,
) -> Result<()> {
    if lookup()? {
        ensure!(remove && same()?, INVALID);
        delete()?;
        ensure!(!lookup()?, INVALID);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn no_private_rule_is_valid_but_a_new_rule_must_settle() -> Result<()> {
        let start = Instant::now();
        let ports = Some((50001, None));
        for appears in [false, true] {
            let mut ready = TcpReady::default();
            assert!(!ready.observe(start, ports, || Ok(false))?);
            let later = start + Duration::from_millis(250);
            assert_eq!(ready.observe(later, ports, || Ok(appears))?, !appears);
            if appears {
                assert!(ready.observe(later + Duration::from_millis(250), ports, || Ok(true))?);
            }
        }
        Ok(())
    }

    #[test]
    fn tcp_requires_stable_forwarders_and_rejects_conflicting_rules() -> Result<()> {
        let mut ready = TcpReady::default();
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let both = Some((50001, Some(50002)));
        let present = || Ok(true);
        assert!(!ready.observe(at(0), None, || panic!("no forwarder"))?);
        assert!(!ready.observe(at(10), both, || Ok(false))?);
        assert!(!ready.observe(at(300), both, present)?);
        assert!(!ready.observe(at(350), both, present)?);
        assert!(!ready.observe(at(400), None, present)?);
        assert!(!ready.observe(at(550), both, present)?);
        assert!(!ready.observe(at(750), Some((50001, Some(50003))), present)?);
        assert!(!ready.observe(at(950), both, present)?);
        assert!(!ready.observe(at(1150), both, || Ok(false))?);
        assert!(!ready.observe(at(1200), both, || panic!("too soon to rescan"))?);
        assert!(!ready.observe(at(1400), both, present)?);
        assert!(ready.observe(at(1600), both, present)?);
        assert!(
            ready
                .observe(at(1800), both, || anyhow::bail!(INVALID))
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn removal_requires_a_stable_target_and_unambiguous_installer_results() {
        for fault in [
            "unproven",
            "open",
            "pending restart",
            "pending reboot",
            "replaced",
            "uninstall",
            "readback",
            "restart",
            "reboot",
            "success",
        ] {
            let checks = Cell::new(0);
            let opened = Cell::new(false);
            let called = Cell::new(false);
            let result = remove_unplugged(
                || {
                    checks.set(checks.get() + 1);
                    ensure!(fault != "unproven" && !(checks.get() == 2 && fault == "replaced"));
                    Ok(())
                },
                || {
                    assert_eq!(checks.get(), 1);
                    opened.set(true);
                    ensure!(fault != "open");
                    let flags = match fault {
                        "pending restart" => DI_NEEDRESTART,
                        "pending reboot" => DI_NEEDREBOOT,
                        _ => 0,
                    };
                    Ok((17, flags))
                },
                |target| {
                    assert_eq!((target, checks.get()), (17, 2));
                    called.set(true);
                    ensure!(!matches!(fault, "uninstall" | "readback"));
                    Ok(match fault {
                        "restart" => DI_NEEDRESTART,
                        "reboot" => DI_NEEDREBOOT,
                        _ => 0,
                    })
                },
            );
            assert_eq!(opened.get(), fault != "unproven", "{fault}");
            assert_eq!(
                called.get(),
                matches!(
                    fault,
                    "uninstall" | "readback" | "restart" | "reboot" | "success"
                ),
                "{fault}"
            );
            assert_eq!(result.is_ok(), fault == "success", "{fault}");
        }
    }

    #[test]
    fn unplugged_instance_must_have_the_same_installation_and_arrival() -> Result<()> {
        let dir = Path::new("session-8dec940d6fa9479a8f561b825dbbc3b3");
        let name = "JetClash-test";
        let device = Device {
            instance: r"SWD\Wintun\{01020304-0506-0708-090a-0b0c0d0e0f10}".into(),
            luid: 0x35000000000001,
            index: 17,
            driver: r"{4D36E972-E325-11CE-BFC1-08002BE10318}\0013".into(),
            first: 11,
            installed: 12,
            arrived: 13,
        };
        let bytes = serde_json::to_vec(&device.record(dir, name)?)?;
        device.verify(dir, name, &bytes, 14)?;
        assert!(device.verify(dir, name, &bytes, 12).is_err());
        assert!(device.verify(dir, "other", &bytes, 14).is_err());
        assert!(
            device
                .verify(Path::new("session-other"), name, &bytes, 14)
                .is_err()
        );
        for n in 0..bytes.len() {
            assert!(device.verify(dir, name, &bytes[..n], 14).is_err());
        }
        for n in 0..7 {
            let mut other = device.clone();
            match n {
                0 => other.instance.push('2'),
                1 => other.index += 1,
                2 => other.luid += 1,
                3 => other.driver.replace_range(42.., "4"),
                4 => other.first += 1,
                5 => other.installed += 1,
                _ => other.arrived += 1,
            }
            assert!(other.record(dir, name).is_ok());
            assert!(other.verify(dir, name, &bytes, 16).is_err());
        }
        for n in 0..7 {
            let mut bad = device.clone();
            match n {
                0 => bad.driver.replace_range(0..1, "0"),
                1 => bad.index = 0,
                2 => bad.luid = 0,
                3 => bad.driver.push('3'),
                4 => bad.first = 0,
                5 => bad.installed = 0,
                _ => bad.arrived = 0,
            }
            assert!(bad.record(dir, name).is_err());
        }
        Ok(())
    }

    #[test]
    fn cleanup_requires_the_same_directory_engine_adapter_and_stack() -> Result<()> {
        let dir = Path::new("session-8dec940d6fa9479a8f561b825dbbc3b3");
        let pin = "a".repeat(64);
        for stack in ["mixed", "system", "gvisor", "mips"] {
            for strict in [true, false] {
                let adapter = Adapter {
                    device: "JetClash-test".into(),
                    stack: stack.into(),
                    strict_route: strict,
                    dns_mode: "hijack".into(),
                    ..Default::default()
                };
                let p = Policy {
                    adapter,
                    ipv6: true,
                    mixed: 18080,
                    http: None,
                    socks: None,
                    lan: false,
                    dns: None,
                };
                let bytes = serde_json::to_vec(&intent(dir, &p, &pin)?)?;
                let authorized = matches!(stack, "mixed" | "system");
                assert_eq!(verify(dir, &p, &pin, &bytes, strict, false)?, authorized);
                assert_eq!(verify(dir, &p, &pin, &bytes, strict, true).is_ok(), strict);
                assert!(verify(dir, &p, &pin, &bytes, !strict, false).is_err());
                assert!(verify(dir, &p, &pin, &[], strict, false).is_err());
                assert!(verify(dir, &p, &pin, &bytes[..bytes.len() - 1], strict, false).is_err());
                assert!(verify(dir, &p, &"b".repeat(64), &bytes, strict, false).is_err());
                assert!(
                    verify(Path::new("session-other"), &p, &pin, &bytes, strict, false).is_err()
                );
                let mut other = p.clone();
                other.adapter.device.push('2');
                assert!(verify(dir, &other, &pin, &bytes, strict, false).is_err());
                other = p.clone();
                other.ipv6 = false;
                assert!(verify(dir, &other, &pin, &bytes, strict, false).is_err());
                other = p.clone();
                other.adapter.stack = if stack == "mixed" { "system" } else { "mixed" }.into();
                assert!(verify(dir, &other, &pin, &bytes, strict, false).is_err());
            }
        }
        Ok(())
    }

    #[test]
    fn foreign_duplicate_and_changed_rules_are_never_removed() -> Result<()> {
        let name = r"sing-tun (C:\Program Files\JetClash\service-data\session-test\mihomo.exe)";
        assert!(!matches(name, "sing-tun (unrelated)", false, || panic!(
            "unrelated"
        ))?);
        assert!(matches(name, name, false, || Ok(true))?);
        assert!(matches(name, &name.to_ascii_uppercase(), false, || Ok(true)).is_err());
        assert!(matches(name, name, true, || Ok(true)).is_err());
        assert!(matches(name, name, false, || Ok(false)).is_err());
        for case in [
            "absent",
            "preexisting",
            "ambiguous",
            "changed",
            "error",
            "remains",
            "removed",
        ] {
            let deleted = Cell::new(false);
            let result = examine(
                case != "preexisting",
                || {
                    ensure!(case != "ambiguous", INVALID);
                    Ok(case != "absent" && (!deleted.get() || case == "remains"))
                },
                || Ok(case != "changed"),
                || {
                    deleted.set(true);
                    ensure!(case != "error", INVALID);
                    Ok(())
                },
            );
            assert_eq!(
                result.is_ok(),
                matches!(case, "absent" | "removed"),
                "{case}"
            );
            assert_eq!(
                deleted.get(),
                matches!(case, "error" | "remains" | "removed"),
                "{case}"
            );
        }
        Ok(())
    }
}
