//! Authority to remove a single persistent firewall rule is specific to a
//! session, its original network policy and the verified executable.
use anyhow::{Context, Result, ensure};
use jetclash_tun::hosted::{Adapter, Policy};
use std::path::Path;

const INVALID: &str = "Unconfirmed firewall ownership";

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
    // Only these two stacks use the pinned core's system TCP listener.
    Ok(matches!(policy.adapter.stack.as_str(), "mixed" | "system"))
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
