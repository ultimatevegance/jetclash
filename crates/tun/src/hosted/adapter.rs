//! The editor, the service and controller readback must agree on the same
//! device. Never forward an unrecognized TUN option to a privileged process.
use anyhow::{Context, Result, ensure};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::net::SocketAddr;

const SETTINGS: &str =
    "请检查设备名称、路由、DNS 和 MTU。 · Check the TUN device, routes, DNS and MTU.";
pub const V4: &str = "198.18.0.1/30";
pub const V6: &str = "fdfe:dcba:9876::1/126";
pub const DNS4: &str = "198.18.0.2";
pub const DNS6: &str = "fdfe:dcba:9876::2";

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Adapter {
    pub device: String,
    pub stack: String,
    pub mtu: u16,
    pub auto_route: bool,
    pub strict_route: bool,
    pub auto_detect_interface: bool,
    pub dns_mode: String,
    pub dns_hijack: Vec<String>,
    pub route_exclude_address: Vec<String>,
}

impl Default for Adapter {
    fn default() -> Self {
        Self {
            device: String::new(),
            stack: "mips".into(),
            mtu: 1500,
            auto_route: true,
            strict_route: false,
            auto_detect_interface: true,
            dns_mode: String::new(),
            dns_hijack: vec!["any:53".into()],
            route_exclude_address: Vec::new(),
        }
    }
}

fn valid_device(name: &str) -> bool {
    #[cfg(target_os = "macos")]
    return name.strip_prefix("utun").is_some_and(|n| {
        n.parse::<i16>()
            .is_ok_and(|unit| unit >= 0 && unit.to_string() == n)
    });
    #[cfg(windows)]
    return !name.is_empty()
        && name.len() <= 48
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_-.".contains(&c))
        && !name.ends_with('.');
}

fn valid_hijack(input: &str) -> bool {
    let addr = input
        .strip_prefix("tcp://")
        .or_else(|| input.strip_prefix("udp://"))
        .unwrap_or(input);
    addr.strip_prefix("any:")
        .is_some_and(|p| p.parse::<u16>().is_ok_and(|n| n > 0))
        || (!addr.contains('%') && addr.parse::<SocketAddr>().is_ok_and(|a| a.port() != 0))
}

impl Adapter {
    /// Local settings may be saved with a blank device. Resolve that once per
    /// activation; it must not be reallocated by a refresh or rollback.
    pub fn settings(mut section: Value, stack: &str) -> Result<Self> {
        let map = section.as_object_mut().context(SETTINGS)?;
        map.shift_remove("enable");
        map.insert(
            "stack".into(),
            crate::stack_name(stack).context(SETTINGS)?.into(),
        );
        for key in ["auto-redirect", "gso", "recvmsgx", "sendmsgx"] {
            ensure!(map.shift_remove(key).is_none_or(|v| v == false), SETTINGS);
        }
        let mut adapter: Self = serde_json::from_value(section).ok().context(SETTINGS)?;
        adapter.dns_mode.make_ascii_lowercase();
        if adapter.mtu == 0 {
            adapter.mtu = 1500;
        }
        adapter.validate()?;
        Ok(adapter)
    }

    pub fn allocate(&mut self) -> Result<()> {
        if self.device.is_empty() {
            #[cfg(target_os = "macos")]
            {
                self.device = (1024..4096)
                    .map(|unit| format!("utun{unit}"))
                    .find(|name| {
                        let name = std::ffi::CString::new(name.as_str()).expect("ASCII");
                        // SAFETY: a live, NUL-terminated interface name.
                        unsafe { libc::if_nametoindex(name.as_ptr()) == 0 }
                    })
                    .context(SETTINGS)?;
            }
            #[cfg(windows)]
            {
                self.device = format!("JetClash-{}", uuid::Uuid::new_v4().simple());
            }
        }
        self.validate()
    }

    fn validate(&self) -> Result<()> {
        ensure!(
            (self.device.is_empty() || valid_device(&self.device))
                && crate::stack_name(&self.stack) == Some(self.stack.as_str())
                && (1280..=9000).contains(&self.mtu)
                && (!self.strict_route || self.auto_route)
                && matches!(
                    self.dns_mode.as_str(),
                    "" | "native" | "disabled" | "hijack"
                )
                && self.dns_hijack.len() <= 64
                && self.dns_hijack.iter().all(|s| valid_hijack(s))
                && self.route_exclude_address.len() <= 128
                && self.route_exclude_address.iter().all(|s| {
                    s.parse::<IpNet>()
                        .is_ok_and(|n| n.prefix_len() > 0 && n.trunc().to_string() == *s)
                }),
            SETTINGS
        );
        Ok(())
    }

    pub fn registers_dns(&self) -> bool {
        self.dns_mode != "disabled" && (!self.dns_mode.is_empty() || self.auto_route)
    }

    pub fn render(&self, ipv6: bool) -> Value {
        let mut tun = serde_json::to_value(self).expect("plain TUN fields");
        tun["enable"] = true.into();
        // v1.19.35 enables Darwin recvmsgx by default. Explicit settings keep
        // the startup document, reload and controller readback identical.
        for key in ["auto-redirect", "gso", "recvmsgx", "sendmsgx"] {
            tun[key] = false.into();
        }
        // On Darwin the empty upstream mode leaves system DNS untouched.
        // Request a temporary resolver explicitly for automatic routing.
        if self.dns_mode.is_empty() {
            tun["dns-mode"] = if self.auto_route {
                "hijack"
            } else {
                "disabled"
            }
            .into();
        }
        tun["inet6-address"] = if ipv6 { json!([V6]) } else { json!([]) };
        tun
    }

    pub fn from_rendered(doc: &Value) -> Result<Self> {
        let mut tun = doc["tun"].clone();
        let obj = tun.as_object_mut().context(SETTINGS)?;
        obj.shift_remove("enable");
        obj.shift_remove("inet6-address");
        for key in ["auto-redirect", "gso", "recvmsgx", "sendmsgx"] {
            ensure!(obj.shift_remove(key) == Some(Value::Bool(false)), SETTINGS);
        }
        let adapter: Self = serde_json::from_value(tun).ok().context(SETTINGS)?;
        adapter.validate()?;
        let ipv6 = doc["ipv6"].as_bool().context(SETTINGS)?;
        ensure!(
            !adapter.device.is_empty() && doc["tun"] == adapter.render(ipv6),
            SETTINGS
        );
        Ok(adapter)
    }

    pub fn matches(&self, tun: &Value, ipv6: bool, active: bool) -> bool {
        let expected = self.render(ipv6);
        let same_list = |key: &str| {
            let strings = |value: &Value| {
                let mut items = match value {
                    Value::Null => Vec::new(),
                    Value::Array(a) => a
                        .iter()
                        .map(|s| s.as_str().map(str::to_owned))
                        .collect::<Option<Vec<_>>>()?,
                    _ => return None,
                };
                items.sort_unstable();
                Some(items)
            };
            strings(&tun[key]).is_some_and(|a| Some(a) == strings(&expected[key]))
        };
        tun["enable"] == active
            && tun["device"] == self.device
            && tun["stack"]
                .as_str()
                .is_some_and(|s| s.eq_ignore_ascii_case(&self.stack))
            && tun["mtu"] == self.mtu
            && tun["auto-route"] == self.auto_route
            && tun["auto-detect-interface"] == self.auto_detect_interface
            && tun
                .get("strict-route")
                .map_or(!self.strict_route, |b| b == self.strict_route)
            && tun["dns-mode"] == expected["dns-mode"]
            && tun["inet4-address"] == json!([V4])
            && ["dns-hijack", "route-exclude-address", "inet6-address"]
                .iter()
                .all(|key| same_list(key))
            && tun.get("file-descriptor").is_none_or(|fd| fd == 0)
            && ["auto-redirect", "sendmsgx", "recvmsgx", "gso"]
                .iter()
                .all(|k| tun.get(*k).is_none_or(|v| v == false))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_supported_device_options_survive_round_trip() -> Result<()> {
        for stack in ["mixed", "system", "mips", "gvisor"] {
            let mut adapter = Adapter::settings(
                json!({"mtu":0,"dns-mode":"native","strict-route":true,
                "route-exclude-address":["172.16.0.0/12","fc00::/7"],"dns-hijack":["tcp://any:53","udp://[::1]:53"]}),
                stack,
            )?;
            adapter.allocate()?;
            let mut doc = json!({"ipv6":true, "tun":adapter.render(true)});
            assert_eq!(Adapter::from_rendered(&doc)?, adapter);
            doc["tun"]["file-descriptor"] = 3.into();
            assert!(Adapter::from_rendered(&doc).is_err());
            let mut live = adapter.render(true);
            live["inet4-address"] = json!([V4]);
            live["stack"] = stack.to_uppercase().into();
            live["dns-hijack"].as_array_mut().unwrap().reverse();
            assert!(adapter.matches(&live, true, true));
            assert!(!adapter.matches(&live, true, false));
            live["route-exclude-address"] = Value::Null;
            assert!(!adapter.matches(&live, true, true));
        }
        Ok(())
    }
    #[test]
    fn rejects_ambiguous_or_unsafe_device_input() {
        for section in [
            json!({"device":"../x"}),
            json!({"file-descriptor":3}),
            json!({"mtu":1279}),
            json!({"auto-redirect":true}),
            json!({"auto-route":false,"strict-route":true}),
            json!({"dns-mode":"typo"}),
            json!({"dns-hijack":["tcp://any:0"]}),
            json!({"route-exclude-address":["0.0.0.0/0"]}),
            json!({"sendmsgx":true}),
            json!({"route-exclude-address":["192.0.2.1/24"]}),
            json!({"ENABLE":true}),
        ] {
            assert!(Adapter::settings(section, "mips").is_err());
        }
    }
}
