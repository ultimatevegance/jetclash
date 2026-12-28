//! The pinned system stack can install a persistent inbound rule. Its name
//! includes the full path to the single-use executable in our private tree.
//! Never delete by prefix or by application name alone. INetFwRules::Remove
//! takes a name, so even two otherwise identical matches are ambiguous.
use super::{INVALID, ownership};
use ::windows::{
    Win32::{
        NetworkManagement::WindowsFirewall::*,
        System::{
            Com::{
                CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx,
                CoUninitialize, IDispatch,
            },
            Ole::IEnumVARIANT,
            Variant::VARIANT,
        },
    },
    core::{BSTR, Interface},
};
use anyhow::{Context, Result, ensure};
use std::{path::Path, sync::Mutex};

struct Apartment;
impl Drop for Apartment {
    fn drop(&mut self) {
        // SAFETY: constructed after successful initialization on this thread.
        unsafe {
            CoUninitialize();
        }
    }
}

fn exact(rule: &INetFwRule, name: &str, path: &str) -> Result<bool> {
    let any = |s: BSTR| s.is_empty() || s == "*";
    // SAFETY: rule is a live INetFwRule in our current COM apartment. The
    // binding owns and frees every returned BSTR.
    unsafe {
        let extended: INetFwRule3 = rule.cast()?;
        Ok(rule.Name()? == name
            && rule.ApplicationName()? == path
            && rule.Enabled()?.as_bool()
            && !rule.EdgeTraversal()?.as_bool()
            && rule.Direction()? == NET_FW_RULE_DIR_IN
            && rule.Action()? == NET_FW_ACTION_ALLOW
            && rule.Protocol()? == NET_FW_IP_PROTOCOL_TCP.0
            && rule.Profiles()? == NET_FW_PROFILE2_ALL.0
            && rule.Description()?.is_empty()
            && rule.Grouping()?.is_empty()
            && rule.ServiceName()?.is_empty()
            && any(rule.LocalAddresses()?)
            && any(rule.RemoteAddresses()?)
            && any(rule.LocalPorts()?)
            && any(rule.RemotePorts()?)
            && rule
                .InterfaceTypes()?
                .to_string()
                .eq_ignore_ascii_case("all")
            && rule.Interfaces()?.is_empty()
            && extended.EdgeTraversalOptions()? == NET_FW_EDGE_TRAVERSAL_TYPE_DENY.0
            && extended.LocalAppPackageId()?.is_empty()
            && extended.LocalUserOwner()?.is_empty()
            && extended.LocalUserAuthorizedList()?.is_empty()
            && extended.RemoteUserAuthorizedList()?.is_empty()
            && extended.RemoteMachineAuthorizedList()?.is_empty()
            && extended.SecureFlags()? == 0)
    }
}

fn lookup(rules: &INetFwRules, name: &str, path: &str) -> Result<bool> {
    // SAFETY: _NewEnum hands us an owned IUnknown. Convert each returned
    // VT_DISPATCH in this apartment; never retain a reference into a VARIANT.
    unsafe {
        let iter: IEnumVARIANT = rules._NewEnum()?.cast()?;
        let mut found = false;
        for _ in 0..=100_000 {
            let mut fetched = 0;
            let mut value = [VARIANT::default()];
            let result = iter.Next(&mut value, &mut fetched);
            result.ok()?;
            if fetched == 0 {
                ensure!(result.0 == 1, INVALID); // S_FALSE: end of enumeration
                return Ok(found);
            }
            ensure!(fetched == 1 && result.0 == 0, INVALID);
            let rule: INetFwRule = IDispatch::try_from(&value[0])?.cast()?;
            let actual = rule.Name()?;
            found |= ownership::matches(name, &actual.to_string(), found, || {
                exact(&rule, name, path)
            })?;
        }
        anyhow::bail!(INVALID)
    }
}

fn with_rules<T>(
    bin: &Path,
    inspect: impl FnOnce(&INetFwRules, &str, &str, &BSTR) -> Result<T>,
) -> Result<T> {
    // A timed-out read may still be inside COM. Never queue teardown behind
    // it or race a rule removal. Retain the journal for a verified retry.
    static RULES: Mutex<()> = Mutex::new(());
    let _rules = RULES.try_lock().ok().context(INVALID)?;
    let path = bin.to_str().context(INVALID)?;
    let name = format!("sing-tun ({path})");
    // SAFETY: use only the OS in-process firewall policy COM server. All
    // interface pointers are released before the apartment is torn down.
    unsafe {
        CoInitializeEx(None, COINIT_MULTITHREADED).ok()?;
        let _apartment = Apartment;
        let policy: INetFwPolicy2 = CoCreateInstance(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER)?;
        let rules = policy.Rules()?;
        let key = BSTR::from(&name);
        inspect(&rules, &name, path, &key)
    }
}

pub(super) fn present(bin: &Path) -> Result<bool> {
    with_rules(bin, |rules, name, path, key| {
        if !lookup(rules, name, path)? {
            return Ok(false);
        }
        // SAFETY: the rule collection is live in the current apartment.
        ensure!(exact(&unsafe { rules.Item(key)? }, name, path)?, INVALID);
        Ok(true)
    })
}

fn examine(bin: &Path, remove: bool) -> Result<()> {
    // SAFETY: both calls use the same live collection and exact name in this apartment.
    with_rules(bin, |rules, name, path, key| unsafe {
        ownership::examine(
            remove,
            || lookup(rules, name, path),
            || exact(&rules.Item(key)?, name, path),
            || Ok(rules.Remove(key)?),
        )
    })
}

pub(super) fn absent(bin: &Path) -> Result<()> {
    examine(bin, false)
}
pub(super) fn remove_owned(bin: &Path) -> Result<()> {
    examine(bin, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_an_exact_in_memory_system_listener_rule_is_recognized() -> Result<()> {
        let path = r"C:\Program Files\JetClash\service-data\session-test\mihomo.exe";
        let name = format!("sing-tun ({path})");
        // SAFETY: detached COM object only. The test never opens a policy
        // store or calls Add, Remove or any other system mutation API.
        unsafe {
            CoInitializeEx(None, COINIT_MULTITHREADED).ok()?;
            let _apartment = Apartment;
            let rule: INetFwRule = CoCreateInstance(&NetFwRule, None, CLSCTX_INPROC_SERVER)?;
            rule.SetName(&BSTR::from(&name))?;
            rule.SetDescription(&BSTR::new())?;
            rule.SetApplicationName(&BSTR::from(path))?;
            rule.SetProtocol(NET_FW_IP_PROTOCOL_TCP.0)?;
            rule.SetDirection(NET_FW_RULE_DIR_IN)?;
            rule.SetEnabled(true.into())?;
            rule.SetGrouping(&BSTR::new())?;
            rule.SetProfiles(NET_FW_PROFILE2_ALL.0)?;
            rule.SetAction(NET_FW_ACTION_ALLOW)?;
            assert!(exact(&rule, &name, path)?);
            assert!(!exact(&rule, "other", path)?);
            assert!(!exact(&rule, &name, r"C:\other.exe")?);
            rule.SetEnabled(false.into())?;
            assert!(!exact(&rule, &name, path)?);
            rule.SetEnabled(true.into())?;
            rule.SetLocalPorts(&BSTR::from("443"))?;
            assert!(!exact(&rule, &name, path)?);
        }
        Ok(())
    }
}
