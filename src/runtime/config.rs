//! Compile user data into one controlled runtime configuration. The input
//! profile cannot grant itself a listener, a controller or a virtual device.
use crate::data::{Network, Profile, State};
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Map, Value, json};
use std::path::{Component, Path};

#[derive(Clone)]
pub struct Endpoints {
    pub mixed: u16,
    pub controller: u16,
    pub secret: String,
}

fn mapping(text: &str, kind: &str) -> Result<Map<String, Value>> {
    // Saphyr's human diagnostic includes the offending source line. Only
    // expose the location: on malformed input it could be a node password.
    let options = serde_saphyr::options! {
        budget:serde_saphyr::budget!{
            max_documents:1,
            max_total_scalar_bytes: 32*1024*1024,
            max_recorded_anchor_bytes:16*1024*1024,
        },
    };
    let config: Value = serde_saphyr::from_str_with_options(text, options).map_err(|_| {
        anyhow::anyhow!("{kind} · YAML 格式错误，请检查缩进和重复键 · Invalid YAML")
    })?;
    match config {
        Value::Object(map) => Ok(map),
        _ => bail!("{kind} · 需要 YAML 映射 · Expected YAML mapping"),
    }
}

type SettingsMap = Map<String, Value>;

/// Local settings accept either a section body or a wrapped YAML document.
/// Keep the wrapper separate so editing a section never activates sibling keys.
pub fn network_section(text: &str, key: &str) -> Result<(SettingsMap, Option<SettingsMap>)> {
    let mut root = if text.trim().is_empty() {
        Map::new()
    } else {
        mapping(text.trim_start_matches('\u{feff}'), key)?
    };
    match root.shift_remove(key) {
        Some(Value::Object(body)) => Ok((body, Some(root))),
        None => Ok((root, None)),
        _ => bail!("网络配置需要 YAML 映射 · Expected a network settings mapping"),
    }
}

pub fn parse(text: &str) -> Result<Value> {
    let mut map = mapping(text.trim_start_matches('\u{feff}'), "Profile")?;
    ensure!(
        map.keys().any(|k| matches!(
            k.to_ascii_lowercase().as_str(),
            "proxies"
                | "proxy-providers"
                | "proxy-groups"
                | "rules"
                | "rule-providers"
                | "mode"
                | "mixed-port"
                | "port"
                | "socks-port"
                | "dns"
                | "listeners"
                | "tun"
        )),
        "未找到 Clash 配置字段 · Not a Clash profile"
    );
    if let Some(proxies) = map.get_mut("proxies").and_then(Value::as_array_mut) {
        for p in proxies {
            // YAML implicitly types unquoted numeric passwords and IDs.
            for key in ["password", "uuid", "username", "private-key", "public-key"] {
                if let Some(v) = p.get_mut(key)
                    && (v.is_number() || v.is_boolean())
                {
                    *v = Value::String(v.to_string());
                }
            }
        }
    }
    Ok(map.into())
}

pub fn compile(state: &State, profile: &Profile, ep: &Endpoints) -> Result<Value> {
    let n = &state.network;
    n.validate()?;
    profile.validate()?;
    let mut config = jetclash_enhance::apply_with_options(
        parse(&profile.yaml)?,
        &profile.name,
        &state.global,
        &profile.enhancement,
        n.builtins,
        n.dns_enabled,
    )?;
    if let Some(hops) = &profile.chain {
        jetclash_enhance::apply_proxy_chain(&mut config, hops)?;
    }
    let map = config.as_object_mut().context("Invalid profile")?;
    // Keep inbound declarations only in the explicitly edited, local advanced
    // settings. The original data remains available when exporting a profile.
    for key in [
        "listeners",
        "inbounds",
        "inbound-providers",
        "tunnels",
        "ss-config",
        "vmess-config",
        "authentication",
        "skip-auth-prefixes",
        "lan-allowed-ips",
        "lan-disallowed-ips",
        "interface-name",
        "routing-mark",
        "iptables",
        "tls",
        "certificate",
        "private-key",
        "users",
        "tuic-server",
        "sniffer-listen",
        "ech-opts",
        "post-up",
        "post-down",
        "pre-up",
        "pre-down",
        "geox-url",
        "geo-auto-update",
    ] {
        map.shift_remove(key);
    }
    if let Some(dns) = map.get_mut("dns").and_then(Value::as_object_mut) {
        dns.shift_remove("listen");
    }
    if !n.extra_yaml.trim().is_empty() {
        let extra = mapping(&n.extra_yaml, "Advanced")?;
        map.extend(extra);
    }
    map.retain(|key, _| {
        !matches!(
            key.to_ascii_lowercase().as_str(),
            "port"
                | "socks-port"
                | "redir-port"
                | "tproxy-port"
                | "mixed-port"
                | "secret"
                | "external-ui"
                | "external-ui-url"
                | "external-ui-name"
                | "external-doh-server"
                | "external-controller"
                | "external-controller-tls"
                | "external-controller-unix"
                | "external-controller-pipe"
                | "external-controller-ipc"
                | "external-controller-cors"
                | "cors-allow-origins"
                | "mcp"
                | "tun"
                | "bind-address"
                | "allow-lan"
                | "external-controller-name"
                | "log-file"
                | "auto-update"
                | "profile"
                | "experimental"
        )
    });
    map.insert("mode".into(), n.mode.as_str().into());
    map.insert("mixed-port".into(), ep.mixed.into());
    map.insert("allow-lan".into(), n.allow_lan.into());
    map.insert(
        "bind-address".into(),
        if n.allow_lan { "0.0.0.0" } else { "127.0.0.1" }.into(),
    );
    map.insert("log-level".into(), n.log_level.clone().into());
    map.insert("ipv6".into(), n.ipv6.into());
    map.insert("unified-delay".into(), n.unified_delay.into());
    map.insert("tcp-concurrent".into(), n.tcp_concurrent.into());
    map.insert(
        "external-controller".into(),
        format!("127.0.0.1:{}", ep.controller).into(),
    );
    map.insert("secret".into(), ep.secret.clone().into());
    map.insert("profile".into(), json!({"store-selected":true}));
    if !n.interface.trim().is_empty() {
        map.insert("interface-name".into(), n.interface.clone().into());
    }
    for (key, port) in [
        ("port", n.http_port),
        ("socks-port", n.socks_port),
        ("redir-port", n.redir_port),
        ("tproxy-port", n.tproxy_port),
    ] {
        if let Some(port) = port {
            map.insert(key.into(), port.into());
        }
    }
    let origins: Vec<_> = n
        .cors
        .split([',', '\n'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if !origins.is_empty() {
        map.insert(
            "external-controller-cors".into(),
            json!({"allow-origins":origins, "allow-private-network":true}),
        );
    }
    if n.dns_enabled {
        let (mut dns, _) = network_section(&n.dns_yaml, "dns")?;
        dns.retain(|k, _| !k.eq_ignore_ascii_case("enable"));
        dns.insert("enable".into(), true.into());
        // An absent override mode follows the effective profile YAML without
        // importing other settings such as upstream servers or listeners.
        if let Some(mode @ ("fake-ip" | "redir-host")) = map
            .get("dns")
            .and_then(|v| v.get("enhanced-mode"))
            .and_then(Value::as_str)
        {
            dns.entry("enhanced-mode").or_insert(mode.into());
        }
        map.insert("dns".into(), Value::Object(dns));
    }
    let mut tun = if n.tun {
        network_section(&n.tun_yaml, "tun")?.0
    } else {
        Map::new()
    };
    tun.retain(|k, _| !k.eq_ignore_ascii_case("enable") && !k.eq_ignore_ascii_case("stack"));
    tun.insert("enable".into(), n.tun.into());
    tun.insert("stack".into(), n.tun_stack.clone().into());
    map.insert("tun".into(), tun.into());
    if n.tun {
        apply_tun_dns(map, n)?;
    }
    check_providers(map)?;
    crate::rules::inject(map, &profile.rule_library)?;
    Ok(config)
}

fn apply_tun_dns(config: &mut Map<String, Value>, n: &Network) -> Result<()> {
    let dns = config
        .entry("dns")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .context("Invalid TUN DNS configuration")?;
    dns.insert("enable".into(), true.into());
    dns.entry("ipv6").or_insert(n.ipv6.into());
    if dns.entry("enhanced-mode").or_insert("fake-ip".into()) == "fake-ip" {
        dns.entry("fake-ip-range").or_insert("198.18.0.1/16".into());
        if n.ipv6 {
            dns.entry("fake-ip-range6")
                .or_insert("fdfe:dcba:9876::1/64".into());
        }
    }
    if dns
        .get("nameserver")
        .is_none_or(|v| v.is_null() || v.as_array().is_some_and(Vec::is_empty))
    {
        dns.insert(
            "nameserver".into(),
            json!([
                "https://dns.alidns.com/dns-query",
                "https://cloudflare-dns.com/dns-query"
            ]),
        );
    }
    Ok(())
}

fn check_providers(config: &Map<String, Value>) -> Result<()> {
    for kind in ["proxy-providers", "rule-providers", "inbound-providers"] {
        let Some(providers) = config.get(kind).and_then(Value::as_object) else {
            continue;
        };
        for entry in providers.values() {
            let Some(path) = entry.get("path").and_then(Value::as_str) else {
                continue;
            };
            let safe = path.replace('\\', "/");
            let file = Path::new(&safe);
            ensure!(
                !safe.contains(':')
                    && !file.is_absolute()
                    && !file.components().any(|part| {
                        part.as_os_str()
                            .to_string_lossy()
                            .trim_end_matches([' ', '.'])
                            .eq_ignore_ascii_case(crate::rules::DIRECTORY)
                    })
                    && file
                        .components()
                        .all(|part| matches!(part, Component::Normal(_) | Component::CurDir))
                    && file
                        .file_name()
                        .and_then(|p| p.to_str())
                        .is_some_and(|name| !matches!(
                            name.to_lowercase().as_str(),
                            "config.yaml"
                                | "cache.db"
                                | "country.mmdb"
                                | "geoip.dat"
                                | "geosite.dat"
                        )),
                "提供器路径不安全 · Invalid provider path"
            );
        }
    }
    Ok(())
}

pub fn yaml(config: &Value) -> Result<String> {
    serde_saphyr::to_string(config)
        .map_err(|_| anyhow::anyhow!("无法生成运行配置 · Could not serialize configuration"))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn compile_test(state: &State) -> Result<Value> {
        compile(
            state,
            state.active(),
            &Endpoints {
                mixed: 8787,
                controller: 12345,
                secret: "test-only".into(),
            },
        )
    }
    #[test]
    fn subscriptions_do_not_control_listeners_or_app_credentials() {
        let mut s = State::default();
        s.profiles[0].yaml = r#"
port: 6543
allow-lan: true
bind-address: '*'
listeners: [{type: http, port: 1111}]
dns: {enable: true, listen: '0.0.0.0:8080'}
tun: {enable: true}
external-controller: ':80'
external-controller-unix: /tmp/unsafe
external-controller-ipc: bad
secret: public
mcp: {enable: true}
rules: ['MATCH,DIRECT']
"#
        .into();
        let result = compile_test(&s).unwrap();
        assert_eq!(result["allow-lan"], false);
        assert_eq!(result["bind-address"], "127.0.0.1");
        assert_eq!(result["mixed-port"], 8787);
        assert_eq!(result["external-controller"], "127.0.0.1:12345");
        assert_eq!(result["secret"], "test-only");
        assert_eq!(result["tun"]["enable"], false);
        assert!(result.get("mcp").is_none());
        assert!(result["dns"]["listen"].is_null());
        for key in [
            "port",
            "listeners",
            "external-controller-unix",
            "external-controller-ipc",
        ] {
            assert!(result.get(key).is_none());
        }
    }
    #[test]
    fn rejects_escaping_providers_and_preserves_original_yaml() {
        let mut s = State::default();
        let bad = "proxy-providers:\n  x: { type: file, path: '../state.json' }";
        s.profiles[0].yaml = bad.into();
        assert!(compile_test(&s).is_err());
        assert_eq!(&*s.profiles[0].yaml, bad);
    }
    #[test]
    fn mihomo_preserves_http_nodes() {
        let mut s = State::default();
        s.profiles[0].yaml =
            "proxies: [{ name: Upstream, type: http, server: localhost, port: 8123 }]".into();
        assert_eq!(compile_test(&s).unwrap()["proxies"][0]["type"], "http");
    }
    #[test]
    fn tun_stack_is_explicit_even_when_upstream_defaults_change() -> Result<()> {
        let mut s = State::default();
        s.network.tun_yaml = "stack: system".into();
        for enabled in [false, true] {
            s.network.tun = enabled;
            for stack in ["mixed", "gvisor", "system"] {
                s.network.tun_stack = stack.into();
                let tun = &compile_test(&s)?["tun"];
                assert_eq!(tun["enable"], enabled);
                assert_eq!(tun["stack"], stack);
            }
        }
        Ok(())
    }
    #[test]
    fn manual_tun_uses_fake_dns_except_explicit_redir_host() {
        let mut s = State::default();
        s.network.tun = true;
        assert_eq!(compile_test(&s).unwrap()["dns"]["enhanced-mode"], "fake-ip");
        s.network.dns_enabled = true;
        s.network.dns_yaml = "enhanced-mode: redir-host".into();
        let dns = &compile_test(&s).unwrap()["dns"];
        assert_eq!(dns["enhanced-mode"], "redir-host");
        assert_eq!(dns["enable"], true);
        assert!(dns["nameserver"][0].is_string());
        assert!(dns.get("fake-ip-range").is_none());
    }

    #[test]
    fn tun_preserves_dns_policy_and_controls_nested_settings() -> Result<()> {
        let mut s = State::default();
        s.network.tun = true;
        s.network.tun_yaml =
            "tun: {enable: false, STACK: system, stack: gvisor, mtu: 1400}\nport: 99".into();
        s.network.dns_enabled = true;
        s.network.dns_yaml = "dns: {enable: false, ipv6: false, enhanced-mode: redir-host, nameserver: [system], nameserver-policy: {'+.lan': [system]}}".into();
        let cfg = compile_test(&s)?;
        assert_eq!(
            cfg["tun"],
            json!({"enable":true, "stack":"mixed", "mtu":1400})
        );
        assert_eq!(cfg["dns"]["enable"], true);
        assert_eq!(cfg["dns"]["ipv6"], false);
        assert_eq!(cfg["dns"]["nameserver"], json!(["system"]));
        assert_eq!(cfg["dns"]["nameserver-policy"]["+.lan"], json!(["system"]));
        s.profiles[0].yaml = "dns: {enhanced-mode: redir-host, listen: '127.0.0.1:5353'}".into();
        s.network.dns_yaml = "ipv6: true".into();
        let cfg = compile_test(&s)?;
        assert_eq!(cfg["dns"]["enhanced-mode"], "redir-host");
        assert!(cfg["dns"].get("listen").is_none());
        s.network.tun = false;
        s.network.dns_enabled = false;
        s.network.tun_yaml = "tun: [".into();
        s.network.dns_yaml = "dns: [".into();
        assert_eq!(compile_test(&s)?["tun"]["enable"], false);
        Ok(())
    }
}
