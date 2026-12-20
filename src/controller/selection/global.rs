//! Read only routing metadata. In particular, a missing delay is not a
//! failure and must never cause a probe.
use super::*;
use std::collections::HashMap;

#[cfg(test)]
mod tests;

#[derive(Deserialize)]
struct Catalog {
    proxies: BTreeMap<String, Entry>,
}

#[derive(Deserialize)]
struct Entry {
    #[serde(default)]
    name: String,
    #[serde(rename = "type", alias = "kind", default)]
    kind: String,
    #[serde(default)]
    hidden: bool,
    alive: Option<bool>,
    all: Option<Vec<String>>,
    now: Option<String>,
    fixed: Option<String>,
    #[cfg(test)]
    #[serde(skip)]
    membership_checks: std::cell::Cell<usize>,
}

impl Entry {
    fn contains(&self, name: &str) -> bool {
        #[cfg(test)]
        self.membership_checks.set(self.membership_checks.get() + 1);
        !name.is_empty()
            && self
                .all
                .as_ref()
                .is_some_and(|all| all.iter().any(|n| n == name))
    }
}

impl Catalog {
    // Replay skips obsolete pins in unrelated groups. A missing pin on the
    // explicitly requested path, however, could send GLOBAL through DIRECT.
    fn validate_choice(&self, choice: &str, saved: &BTreeMap<String, String>) -> Result<()> {
        let mut name = "GLOBAL";
        let mut pin = Some(choice);
        for _ in 0..64 {
            let Some(group) = self.proxies.get(name) else {
                // A leaf may only exist in a provider's registry.
                ensure!(
                    name != "GLOBAL" && pin.is_none(),
                    "GLOBAL selection unavailable"
                );
                return Ok(());
            };
            if let Some(target) = pin {
                ensure!(
                    (is_selector(&group.kind) || group.fixed.is_some()) && group.contains(target),
                    "GLOBAL selection unavailable"
                );
                name = target;
            } else if is_selector(&group.kind) {
                let now = group.now.as_deref().unwrap_or_default();
                ensure!(group.contains(now), "GLOBAL selection unavailable");
                name = now;
            } else {
                return Ok(());
            }
            pin = saved.get(name).map(String::as_str);
        }
        Err(anyhow!("Invalid GLOBAL selection chain"))
    }

    fn usable<'a>(
        &'a self,
        mut name: &'a str,
        saved: &BTreeMap<String, String>,
        membership: &mut HashMap<&'a str, bool>,
    ) -> bool {
        // Bound work even for cycles or a maliciously deep controller response.
        for _ in 0..64 {
            if matches!(
                name,
                "" | "GLOBAL"
                    | "DIRECT"
                    | "REJECT"
                    | "REJECT-DROP"
                    | "PASS"
                    | "PASS-RULE"
                    | "COMPATIBLE"
            ) {
                return false;
            }
            let Some(entry) = self.proxies.get(name) else {
                return false;
            };
            if entry.hidden || entry.alive == Some(false) {
                return false;
            }
            let kind = entry.kind.to_ascii_lowercase();
            if entry.all.is_none() {
                // Known Mihomo transports only. A missing group payload must
                // never turn a load balancer or a direct alias into a proxy.
                return matches!(
                    kind.as_str(),
                    "shadowsocks"
                        | "shadowsocksr"
                        | "snell"
                        | "socks5"
                        | "http"
                        | "vmess"
                        | "vless"
                        | "trojan"
                        | "hysteria"
                        | "hysteria2"
                        | "wireguard"
                        | "tuic"
                        | "ssh"
                        | "mieru"
                        | "anytls"
                        | "sudoku"
                        | "masque"
                        | "trusttunnel"
                        | "shadowquic"
                        | "openvpn"
                        | "tailscale"
                        | "zerotier"
                        | "easytier"
                        | "gostrelay"
                );
            }
            if !(is_selector(&kind) || matches!(kind.as_str(), "urltest" | "url-test" | "fallback"))
            {
                return false;
            }
            let Some(now) = entry.now.as_deref() else {
                return false;
            };
            let valid = membership.entry(name).or_insert_with(|| {
                entry.contains(now) && saved.get(name).is_none_or(|pin| entry.contains(pin))
            });
            if !*valid {
                return false;
            }
            name = now;
        }
        false
    }

    fn initial(
        &self,
        saved: &BTreeMap<String, String>,
        default: Option<&str>,
    ) -> Result<Option<(String, String)>> {
        if let Some(choice) = saved.get("GLOBAL").map(String::as_str).or(default) {
            self.validate_choice(choice, saved)?;
            return Ok(None);
        }
        let Some(global) = self.proxies.get("GLOBAL") else {
            return Ok(None);
        };
        let Some(all) = &global.all else {
            return Ok(None);
        };
        let Some(current @ ("DIRECT" | "REJECT")) = global.now.as_deref() else {
            return Ok(None);
        };
        // Selector.Now() defaults to the first member. A different built-in
        // may have been explicitly chosen on an external dashboard.
        if global.hidden
            || !is_selector(&global.kind)
            || all.first().map(String::as_str) != Some(current)
        {
            return Ok(None);
        }
        let mut first_proxy = None;
        // Shared descendants have the same members and pins for this pass.
        // Whether a path fits the depth limit still depends on its starting point.
        let mut membership = HashMap::new();
        for name in all {
            if !self.usable(name, saved, &mut membership) {
                continue;
            }
            if self.proxies[name].all.is_some() {
                return Ok(Some((current.into(), name.clone())));
            }
            first_proxy.get_or_insert(name);
        }
        Ok(first_proxy.map(|name| (current.into(), name.clone())))
    }
}

impl Controller {
    pub(crate) fn initial_global(
        &self,
        saved: &BTreeMap<String, String>,
        default: Option<&str>,
    ) -> Result<Option<(String, String)>> {
        let mut catalog = self.get::<Catalog>("/proxies")?;
        if !saved.contains_key("GLOBAL")
            && default.is_none()
            && catalog
                .proxies
                .values()
                .filter_map(|p| p.all.as_ref())
                .flatten()
                .any(|name| !catalog.proxies.contains_key(name))
        {
            #[derive(Deserialize)]
            struct Sources {
                providers: BTreeMap<String, Source>,
            }
            #[derive(Deserialize)]
            struct Source {
                proxies: Option<Vec<Entry>>,
            }
            if let Ok(extra) = self.get::<Sources>(provider_path(false)) {
                for mut entry in extra
                    .providers
                    .into_values()
                    .filter_map(|p| p.proxies)
                    .flatten()
                {
                    if !entry.name.is_empty() && entry.all.is_none() {
                        catalog
                            .proxies
                            .entry(std::mem::take(&mut entry.name))
                            .or_insert(entry);
                    }
                }
            }
        }
        catalog.initial(saved, default)
    }
}
