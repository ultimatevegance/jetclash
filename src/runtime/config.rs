//! Compile user data into one controlled runtime configuration. The input
//! profile cannot grant itself a listener, a controller or a virtual device.
use crate::data::{Network, Profile, State};
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Map, Value, json};
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Component, Path},
};

mod forward_hosts;
#[cfg(any(target_os = "macos", target_os = "linux", windows))]
mod managed;
#[cfg(any(target_os = "macos", windows))]
pub(super) use managed::adapter;
#[cfg(any(target_os = "macos", target_os = "linux", windows))]
pub(super) use managed::bind_tun;
#[cfg(any(target_os = "macos", target_os = "linux", windows))]
pub use managed::tun_options;
#[cfg(any(target_os = "macos", test))]
mod macos_udp;

#[derive(Clone)]
pub struct Endpoints {
    pub mixed: u16,
    pub controller: u16,
    pub secret: String,
}

#[derive(Clone, Copy)]
enum Scalars {
    Mihomo,
    Form,
}

fn mapping(text: &str, kind: &str, scalars: Scalars) -> Result<Map<String, Value>> {
    // Saphyr's human diagnostic includes the offending source line. Only
    // expose the location: on malformed input it could be a node password.
    let options = serde_saphyr::options! {
        strict_booleans: true,
        legacy_octal_numbers: true,
        budget:serde_saphyr::budget!{
            max_documents:1,
            max_total_scalar_bytes: 32*1024*1024,
            max_recorded_anchor_bytes:16*1024*1024,
        },
    };
    let config: Value = match scalars {
        Scalars::Mihomo => jetclash_subscription::decode_profile_yaml(text, options),
        Scalars::Form => serde_saphyr::from_str_with_options(text, options),
    }
    .map_err(|_| anyhow::anyhow!("{kind} · Invalid YAML"))?;
    match config {
        Value::Object(map) => Ok(map),
        _ => bail!("{kind} · Expected YAML mapping"),
    }
}

type SettingsMap = Map<String, Value>;

/// Local settings accept either a section body or a wrapped YAML document.
/// Only `hosts` may accompany a local DNS section at runtime. Preserve all
/// other siblings for round trips without activating them.
pub fn network_section(text: &str, key: &str) -> Result<(SettingsMap, Option<SettingsMap>)> {
    let scalars = if key == "dns" {
        Scalars::Mihomo
    } else {
        Scalars::Form
    };
    section(text, key, scalars)
}

/// The form must distinguish a Boolean or number from a quoted DNS server,
/// filter pattern or country code before allowing the user to edit it.
/// Imported YAML still follows the core's typed string rules at runtime.
pub fn editor_section(text: &str, key: &str) -> Result<(SettingsMap, Option<SettingsMap>)> {
    section(text, key, Scalars::Form)
}

fn section(text: &str, key: &str, scalars: Scalars) -> Result<(SettingsMap, Option<SettingsMap>)> {
    let mut root = if text.trim().is_empty() {
        Map::new()
    } else {
        mapping(text.trim_start_matches('\u{feff}'), key, scalars)?
    };
    match root.shift_remove(key) {
        Some(Value::Object(body)) => Ok((body, Some(root))),
        None if key == "dns" && root.contains_key("hosts") => {
            let mut wrapper = Map::new();
            if let Some(hosts) = root.shift_remove("hosts") {
                wrapper.insert("hosts".into(), hosts);
            }
            Ok((root, Some(wrapper)))
        }
        None => Ok((root, None)),
        _ => bail!(msgid!("Expected a network settings mapping")),
    }
}

pub fn parse(text: &str) -> Result<Value> {
    let map = mapping(
        text.trim_start_matches('\u{feff}'),
        "Profile",
        Scalars::Mihomo,
    )?;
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
        msgid!("Not a Clash profile")
    );
    // Leave untyped proxy maps to Mihomo's protocol-specific decoder. Rust
    // stringification would turn invalid boolean credentials into passwords
    // and use a different spelling for floating-point credentials.
    Ok(map.into())
}

pub fn compile(state: &State, profile: &Profile, ep: &Endpoints) -> Result<Value> {
    compile_with_endpoints(state, profile, |_| Ok(ep.clone())).map(|(doc, _)| doc)
}

fn build_enhanced(state: &State, profile: &Profile) -> Result<(jetclash_enhance::Enhanced, bool)> {
    let n = &state.network;
    n.validate()?;
    profile.validate()?;
    let input = parse(&profile.yaml)?;
    let override_dns = profile.dns_enabled(n) && profile.permits_dns(&input)?;
    let enhanced = jetclash_enhance::apply_with_logs(
        input,
        &profile.name,
        &state.global,
        &profile.enhancement,
        n.builtins,
        override_dns,
    )?;
    Ok((enhanced, override_dns))
}

/// Collect bounded `console.*` diagnostics from global and profile scripts.
pub fn script_logs(
    state: &State,
    profile: &Profile,
) -> Result<Vec<jetclash_enhance::ConsoleEntry>> {
    build_enhanced(state, profile).map(|(enhanced, _)| enhanced.logs)
}

/// Pick automatic ports after merging the effective DNS settings. Run
/// enhancements only once, even if a port from the OS must be discarded.
pub(super) fn compile_with_endpoints(
    state: &State,
    profile: &Profile,
    endpoints: impl FnOnce(Option<u16>) -> Result<Endpoints>,
) -> Result<(Value, Endpoints)> {
    let n = &state.network;
    let (enhanced, override_dns) = build_enhanced(state, profile)?;
    let mut config = enhanced.config;
    if let Some(hops) = &profile.chain {
        jetclash_enhance::apply_proxy_chain(&mut config, hops)?;
    }
    let map = config.as_object_mut().context("Invalid profile")?;
    // Keep only recognized Mihomo profile sections from untrusted subscriptions
    // before merging the user's explicit local `extra_yaml`. This drops
    // untrusted inbound/controller keys as well as harmless third-party client
    // metadata (`clash-for-android`, `cfw-*`, `geo-update-interval`) and
    // leftover YAML anchor carrier keys (`p`, `pr`, etc.) that would otherwise
    // fail the privileged TUN service allowlist. The original profile YAML is
    // untouched for editing and export.
    map.retain(|key, _| {
        matches!(
            key.as_str(),
            "proxies"
                | "proxy-groups"
                | "rules"
                | "sub-rules"
                | "rule-providers"
                | "proxy-providers"
                | "hosts"
                | "dns"
                | "sniffer"
                | "find-process-mode"
                | "global-client-fingerprint"
                | "global-ua"
                | "etag-support"
                | "keep-alive-idle"
                | "keep-alive-interval"
                | "disable-keep-alive"
                | "geodata-mode"
                | "geodata-loader"
                | "geosite-matcher"
                | "inbound-tfo"
                | "inbound-mptcp"
        )
    });
    if let Some(dns) = map.get_mut("dns").and_then(Value::as_object_mut) {
        strip_profile_dns_sockets(dns);
    }
    if !n.extra_yaml.trim().is_empty() {
        let extra = mapping(&n.extra_yaml, "Advanced", Scalars::Mihomo)?;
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
    map.insert("allow-lan".into(), n.allow_lan.into());
    map.insert(
        "bind-address".into(),
        if n.allow_lan { "0.0.0.0" } else { "127.0.0.1" }.into(),
    );
    map.insert("log-level".into(), n.log_level.clone().into());
    map.insert("ipv6".into(), n.ipv6.into());
    map.insert("unified-delay".into(), n.unified_delay.into());
    map.insert("tcp-concurrent".into(), n.tcp_concurrent.into());
    // The core's on-disk cache is keyed only by group name. It would carry
    // pins between profiles and even across a rejected configuration change.
    // JetClash persists choices per profile and reapplies them after loading.
    map.insert("profile".into(), json!({"store-selected":false}));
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
    if override_dns {
        apply_dns_override(map, profile.dns_yaml(n))?;
    }
    let mut tun = if n.tun {
        network_section(&n.tun_yaml, "tun")?.0
    } else {
        Map::new()
    };
    tun.retain(|k, _| {
        !["enable", "stack", "file-descriptor"]
            .iter()
            .any(|key| k.eq_ignore_ascii_case(key))
    });
    tun.insert("enable".into(), n.tun.into());
    tun.insert("stack".into(), n.tun_stack.to_ascii_lowercase().into());
    map.insert("tun".into(), tun.into());
    if n.tun {
        apply_tun_dns(map, n)?;
    }
    let listener = dns_listener(map)?;
    let ep = endpoints(listener.map(|addr| addr.port()))?;
    map.insert("mixed-port".into(), ep.mixed.into());
    map.insert(
        "external-controller".into(),
        format!("127.0.0.1:{}", ep.controller).into(),
    );
    map.insert("secret".into(), ep.secret.clone().into());
    if let Some(address) = listener {
        // The core compares listener strings on reload, whereas the process
        // manager compares addresses. Emit one spelling for each endpoint.
        map.get_mut("dns").context("Missing DNS section")?["listen"] = address.to_string().into();
        ensure!(
            address.ip().is_loopback() || n.allow_lan,
            msgid!("Use a loopback DNS listener while LAN sharing is off.")
        );
        let port = address.port();
        ensure!(
            ep.mixed != port
                && ep.controller != port
                && ![
                    Some(n.mixed_port),
                    n.http_port,
                    n.socks_port,
                    n.redir_port,
                    n.tproxy_port,
                    n.controller_port
                ]
                .contains(&Some(port)),
            msgid!("Invalid or duplicate port.")
        );
        // Another inbound in the same PID could otherwise be mistaken for a
        // DNS socket. Provider ranges cannot be proven disjoint here.
        ensure!(
            map["dns"]["enable"] != true
                || (!has_advanced_inbound(map)
                    && !map.keys().any(|k| k.eq_ignore_ascii_case("tunnels"))),
            msgid!("Remove advanced inbound listeners and tunnels before enabling DNS listen.")
        );
    }
    // An inactive profile can still be imported, edited or refreshed while a
    // forward uses a policy from the current profile. Activation checks again.
    if profile.id == state.active && n.active_forwards().next().is_some() {
        check_forwards(map, n, &ep)?;
    }
    check_providers(map)?;
    crate::rules::inject(map, &profile.rule_library)?;
    Ok((config, ep))
}

fn is_dns_socket_setting(key: &str) -> bool {
    key.eq_ignore_ascii_case("listen") || key.eq_ignore_ascii_case("listen-routing-mark")
}

fn parse_stripped_listen(value: &Value) -> Option<(Option<IpAddr>, u16)> {
    let raw = value.as_str()?.trim();
    if let Some(port) = raw.strip_prefix(':') {
        let port = port.parse::<u16>().ok()?;
        return (port != 0).then_some((None, port));
    }
    let addr = raw.parse::<SocketAddr>().ok()?;
    if addr.port() == 0 {
        return None;
    }
    let ip = (!addr.ip().is_unspecified()).then_some(addr.ip().to_canonical());
    Some((ip, addr.port()))
}

fn references_stripped_listener(entry: &Value, stripped: &[(Option<IpAddr>, u16)]) -> bool {
    let Some(raw) = entry.as_str() else {
        return false;
    };
    let base = raw.trim().split('#').next().unwrap_or_default().trim();
    if base.is_empty() {
        return false;
    }
    let (scheme, rest) = base.split_once("://").unwrap_or(("udp", base));
    let default_port = match scheme.to_ascii_lowercase().as_str() {
        "tls" | "quic" => 853,
        "https" => 443,
        "http" => 80,
        _ => 53,
    };
    let authority = rest.split(['/', '?']).next().unwrap_or_default();
    let (host_ip, is_localhost, port) = if let Ok(addr) = authority.parse::<SocketAddr>() {
        (Some(addr.ip().to_canonical()), false, addr.port())
    } else if let Ok(ip) = authority.parse::<IpAddr>() {
        (Some(ip.to_canonical()), false, default_port)
    } else if let Ok(url) = url::Url::parse(&format!("http://{authority}")) {
        let port = url.port().unwrap_or(default_port);
        match url.host() {
            Some(url::Host::Ipv4(ip)) => (Some(IpAddr::V4(ip)), false, port),
            Some(url::Host::Ipv6(ip)) => (Some(IpAddr::V6(ip).to_canonical()), false, port),
            Some(url::Host::Domain(name))
                if name.trim_end_matches('.').eq_ignore_ascii_case("localhost") =>
            {
                (Some(IpAddr::V4(Ipv4Addr::LOCALHOST)), true, port)
            }
            _ => return false,
        }
    } else {
        return false;
    };
    stripped.iter().any(|(listen_ip, listen_port)| {
        port == *listen_port
            && match listen_ip {
                Some(lip) => host_ip == Some(*lip) || (is_localhost && lip.is_loopback()),
                None => host_ip.is_some_and(|ip| ip.is_loopback()),
            }
    })
}

/// Imported profiles cannot keep their own `dns.listen` socket; also drop any
/// DNS server entries pointing back at that stripped loopback listener so
/// Mihomo does not dial a closed local port when resolving proxy servers.
fn strip_profile_dns_sockets(dns: &mut Map<String, Value>) {
    let stripped: Vec<_> = dns
        .iter()
        .filter(|(key, _)| key.eq_ignore_ascii_case("listen"))
        .filter_map(|(_, value)| parse_stripped_listen(value))
        .collect();
    dns.retain(|key, _| !is_dns_socket_setting(key));
    if stripped.is_empty() {
        return;
    }
    let mut empty_keys = Vec::new();
    for (key, value) in dns.iter_mut() {
        let lower = key.to_ascii_lowercase();
        match lower.as_str() {
            "nameserver"
            | "default-nameserver"
            | "fallback"
            | "proxy-server-nameserver"
            | "direct-nameserver" => match value {
                Value::Array(list) if !list.is_empty() => {
                    list.retain(|item| !references_stripped_listener(item, &stripped));
                    if list.is_empty() {
                        empty_keys.push(key.clone());
                    }
                }
                Value::String(_) if references_stripped_listener(value, &stripped) => {
                    empty_keys.push(key.clone());
                }
                _ => {}
            },
            "nameserver-policy" | "proxy-server-nameserver-policy" => {
                if let Value::Object(policy) = value
                    && !policy.is_empty()
                {
                    policy.retain(|_, target| match target {
                        Value::Array(list) if !list.is_empty() => {
                            list.retain(|item| !references_stripped_listener(item, &stripped));
                            !list.is_empty()
                        }
                        Value::String(_) => !references_stripped_listener(target, &stripped),
                        _ => true,
                    });
                    if policy.is_empty() {
                        empty_keys.push(key.clone());
                    }
                }
            }
            _ => {}
        }
    }
    for key in empty_keys {
        dns.shift_remove(&key);
    }
}

pub(super) fn dns_listener(map: &SettingsMap) -> Result<Option<SocketAddr>> {
    const INVALID: &str =
        msgid!("Set DNS listen to a specific IP:port without wildcards or remove the field.");
    ensure!(
        !map.iter().any(|(key, value)| {
            key != "dns"
                && key.eq_ignore_ascii_case("dns")
                && value
                    .as_object()
                    .is_some_and(|dns| dns.keys().any(|k| k.eq_ignore_ascii_case("listen")))
        }),
        INVALID
    );
    let Some(dns) = map.get("dns").and_then(Value::as_object) else {
        return Ok(None);
    };
    ensure!(
        !dns.keys()
            .any(|key| key != "listen" && key.eq_ignore_ascii_case("listen")),
        INVALID
    );
    let Some(listen) = dns.get("listen") else {
        return Ok(None);
    };
    if listen.is_null() || listen == "" {
        return Ok(None);
    }
    // go-yaml also accepts quoted YAML 1.1 aliases such as "on" and "yes"
    // for typed booleans. Require an unambiguous value before planning ports.
    ensure!(
        dns.get("enable").is_none_or(Value::is_boolean)
            && !dns
                .keys()
                .any(|k| k != "enable" && k.eq_ignore_ascii_case("enable")),
        msgid!("Set dns.enable to true or false when configuring a DNS listener.")
    );
    // Never use ToSocketAddrs on user input: a hostname could cause a DNS
    // request during preview or resolve differently when the core binds it.
    let text = listen.as_str().context(INVALID)?;
    let address = text.parse::<SocketAddr>().ok().context(INVALID)?;
    // Go may bind unspecified literals on both families and maps IPv4-in-IPv6
    // to IPv4. Require one address with identical OS and core semantics.
    ensure!(
        address.port() != 0
            && !text.contains('%')
            && !address.ip().is_unspecified()
            && !address.ip().is_multicast()
            && match address {
                SocketAddr::V4(v4) => !v4.ip().is_broadcast(),
                SocketAddr::V6(v6) => v6.ip().to_ipv4_mapped().is_none(),
            },
        INVALID
    );
    Ok(Some(address))
}

pub(super) fn dns_port(map: &SettingsMap) -> Result<Option<u16>> {
    Ok(dns_listener(map)?.map(|addr| addr.port()))
}

/// An imported advanced document has no separate switch to pause just its
/// listener. Remove that setting on restore, leaving the backup untouched.
pub(crate) fn remove_restored_dns_listener(text: &mut String) -> Result<bool> {
    if text.trim().is_empty() {
        return Ok(false);
    }
    let mut extra = mapping(text, "Advanced", Scalars::Mihomo)?;
    let mut removed = false;
    for (key, section) in &mut extra {
        if key.eq_ignore_ascii_case("dns")
            && let Some(dns) = section.as_object_mut()
        {
            let len = dns.len();
            dns.retain(|key, _| !is_dns_socket_setting(key));
            removed |= len != dns.len();
        }
    }
    if removed {
        *text = yaml(&extra.into())?;
    }
    Ok(removed)
}

fn has_advanced_inbound(map: &SettingsMap) -> bool {
    map.keys().any(|key| {
        matches!(
            key.to_ascii_lowercase().as_str(),
            "listeners"
                | "inbounds"
                | "inbound-providers"
                | "ss-config"
                | "vmess-config"
                | "tuic-server"
        )
    })
}

fn check_forwards(map: &SettingsMap, n: &Network, ep: &Endpoints) -> Result<()> {
    // Local advanced inbounds can expand into ranges and providers. Do not
    // overwrite them, or let one silently win a bind race with the editor.
    ensure!(
        !map.keys().any(|key| key.eq_ignore_ascii_case("tunnels")),
        msgid!("Remove tunnels from advanced YAML before enabling port forwarding.")
    );
    ensure!(
        !has_advanced_inbound(map),
        msgid!("Remove advanced inbound listeners before enabling port forwarding.")
    );
    // Sniffing precedes policy selection in Mihomo. With destination
    // replacement enabled an application could redirect a fixed forward via
    // its HTTP Host or TLS server name, even with an explicit proxy.
    if let Some(sniffer) = map.get("sniffer")
        && sniffer
            .get("enable")
            .is_some_and(|enabled| enabled != false)
    {
        let default = sniffer
            .get("override-destination")
            .is_none_or(|value| value != false);
        let overrides = match sniffer.get("sniff").and_then(Value::as_object) {
            Some(protocols) if !protocols.is_empty() => protocols.values().any(|settings| {
                settings
                    .get("override-destination")
                    .filter(|value| !value.is_null())
                    .map_or(default, |value| value != false)
            }),
            _ => {
                default
                    && sniffer
                        .get("sniffing")
                        .is_some_and(|v| v.as_array().is_none_or(|protocols| !protocols.is_empty()))
            }
        };
        ensure!(
            !overrides,
            msgid!("Disable sniffer override-destination before enabling port forwarding.")
        );
    }
    let occupied = [ep.mixed, ep.controller, dns_port(map)?.unwrap_or(0)];
    if let Some(hosts) = map.get("hosts").and_then(Value::as_object) {
        let index = std::cell::LazyCell::new(|| forward_hosts::Hosts::new(hosts));
        n.check_forward_targets_with_hosts(&occupied, |host| {
            index.as_ref().is_none_or(|hosts| hosts.unsafe_target(host))
        })?;
    } else {
        n.check_forward_targets(&occupied)?;
    }
    for item in n.active_forwards() {
        ensure!(
            !occupied.contains(&item.local_port),
            msgid!("Port already in use.")
        );
        let udp = item.protocol.transports().contains(&"udp");
        let policy = item.proxy.as_str();
        if !matches!(policy, "" | "DIRECT" | "REJECT" | "REJECT-DROP" | "GLOBAL") {
            let named = |key: &str| {
                map.get(key)?
                    .as_array()?
                    .iter()
                    .find(|row| row["name"] == policy)
            };
            if let Some(node) = named("proxies") {
                if udp {
                    check_udp_transport(node)?;
                }
            } else {
                ensure!(
                    named("proxy-groups").is_some(),
                    msgid!("Invalid forwarding proxy name.")
                );
            }
        }
        #[cfg(target_os = "macos")]
        if udp {
            macos_udp::check(map, item)?;
        }
    }
    Ok(())
}

// Bundled Mihomo can open two HTTP/2 streams on the first concurrent VLESS
// read and write. The reply then stays on the request stream. Trojan falls
// back to plain TCP/TLS for both HTTP transports. Never rewrite the node.
fn check_udp_transport(node: &Value) -> Result<()> {
    let uses = |transport: &str| {
        node.as_object().is_some_and(|fields| {
            fields.iter().any(|(key, value)| {
                key.eq_ignore_ascii_case("network")
                    && value
                        .as_str()
                        .is_some_and(|v| v.eq_ignore_ascii_case(transport))
            })
        })
    };
    match node["type"].as_str() {
        Some("vless") if uses("h2") => bail!(msgid!(
            "VLESS over HTTP/2 can lose UDP replies. Choose TCP, WebSocket or gRPC."
        )),
        Some("trojan") if uses("http") || uses("h2") => bail!(msgid!(
            "Trojan does not support HTTP or HTTP/2 here. Choose TCP, WebSocket or gRPC."
        )),
        _ => Ok(()),
    }
}

fn apply_dns_override(config: &mut SettingsMap, text: &str) -> Result<()> {
    let (settings, mut wrapper) = network_section(text, "dns")?;
    if let Some(hosts) = wrapper.as_mut().and_then(|w| w.shift_remove("hosts"))
        && !hosts.is_null()
    {
        ensure!(hosts.is_object(), msgid!("Expected a hosts mapping"));
        config.insert("hosts".into(), hosts);
    }
    let mut dns = match config.shift_remove("dns") {
        Some(Value::Object(dns)) => dns,
        None | Some(Value::Null) => Map::new(),
        _ => bail!(msgid!("Expected a network settings mapping")),
    };
    // Never enable a listener by inheritance. An explicit local listen
    // setting remains subject to normal port validation and conflicts.
    dns.retain(|key, _| !key.eq_ignore_ascii_case("enable") && !is_dns_socket_setting(key));
    for (key, value) in settings {
        if key.eq_ignore_ascii_case("enable")
            || value.is_null()
            || value.as_str().is_some_and(|s| s.trim().is_empty())
        {
            continue;
        }
        // Each key is an override unit. In particular, an ordered policy
        // mapping replaces the previous one; [] and {} explicitly clear it.
        ensure!(
            !key.eq_ignore_ascii_case("hosts"),
            msgid!("Place hosts at the top level alongside dns.")
        );
        dns.insert(key, value);
    }
    // Check dependencies against the effective mapping. The provider may
    // already supply proxy resolvers that were left blank in the editor.
    ensure!(
        dns.get("respect-rules") != Some(&Value::Bool(true))
            || dns
                .get("proxy-server-nameserver")
                .and_then(Value::as_array)
                .is_some_and(|v| !v.is_empty()),
        msgid!("Enter proxy DNS servers when routing DNS by rules.")
    );
    dns.insert("enable".into(), true.into());
    config.insert("dns".into(), dns.into());
    Ok(())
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
            let Some(fields) = entry.as_object() else {
                continue;
            };
            for (_, path) in fields
                .iter()
                .filter(|(key, _)| key.eq_ignore_ascii_case("path"))
            {
                let path = path.as_str().context(msgid!("Invalid provider path"))?;
                if path.is_empty() {
                    continue;
                }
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
                                name.trim_end_matches([' ', '.']).to_lowercase().as_str(),
                                "config.yaml"
                                    | "engine.lock"
                                    | "cache.db"
                                    | "country.mmdb"
                                    | "geoip.dat"
                                    | "geosite.dat"
                            )),
                    msgid!("Invalid provider path")
                );
            }
        }
    }
    Ok(())
}

pub fn yaml(config: &Value) -> Result<String> {
    serde_saphyr::to_string(config)
        .map_err(|_| anyhow::anyhow!(msgid!("Could not serialize configuration")))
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
    fn typed_strings_and_proxy_options_survive_all_compile_paths() -> Result<()> {
        let settings = "global-ua: TRUE\ndns: {fake-ip-filter: [TRUE, 0123, 0007, 1234e2, 0x2f]}\nproxies: [{name: off, type: http, server: 192.0.2.7, port: 8443, username: 0123, password: 1234e2, sni: 0007}]\n";
        for path in ["profile", "global", "local", "advanced"] {
            let mut s = State::default();
            s.profiles[0].yaml = "rules: ['MATCH,REJECT']".into();
            match path {
                "profile" => s.profiles[0].yaml = settings.into(),
                "global" => s.global.merge = settings.into(),
                "local" => s.profiles[0].enhancement.merge = settings.into(),
                "advanced" => s.network.extra_yaml = settings.into(),
                _ => unreachable!(),
            }
            let output = compile_test(&s)?;
            assert_eq!(output["global-ua"], "TRUE", "{path}");
            assert_eq!(
                output["dns"]["fake-ip-filter"],
                json!(["TRUE", "0123", "0007", "1234e2", "0x2f"]),
                "{path}"
            );
            let node = &output["proxies"][0];
            assert_eq!(node["name"], "off");
            assert_eq!(node["username"], 83);
            assert!(node["password"].is_f64());
            assert_eq!(node["sni"], 7);
            assert_eq!(parse(&yaml(&output)?)?, output);
        }
        for body in [
            "fake-ip-filter: [0123, TRUE]",
            "dns: {fake-ip-filter: [0123, TRUE]}",
        ] {
            let (section, _) = network_section(body, "dns")?;
            assert_eq!(section["fake-ip-filter"], json!(["0123", "TRUE"]));
        }
        Ok(())
    }

    #[test]
    fn reality_short_ids_survive_full_profile_compilation() -> Result<()> {
        let mut s = State::default();
        for id in ["1234e123", "0e5", "00123456", "1234567890123456", "12e999"] {
            let raw = format!(
                "proxies:\n  - name: Test\n    type: vless\n    reality-opts:\n      short-id: {id}\nrules: ['MATCH,DIRECT']"
            );
            let imported = jetclash_subscription::normalize(&raw)?;
            assert_eq!(imported, raw);
            s.profiles[0].yaml = imported.into();
            let output: Value = serde_saphyr::from_str(&yaml(&compile_test(&s)?)?)?;
            assert_eq!(output["proxies"][0]["reality-opts"]["short-id"], id);
        }
        Ok(())
    }

    #[test]
    fn local_forwards_never_inherit_a_subscription_inbound_or_override_local_listeners()
    -> Result<()> {
        use crate::data::{ForwardProtocol, PortForward};
        let mut s = State::default();
        s.profiles[0].yaml =
            "tunnels: ['tcp,0.0.0.0:80,untrusted.invalid:80']\nrules: ['MATCH,DIRECT']".into();
        assert!(compile_test(&s)?.get("tunnels").is_none());
        let mut item = PortForward {
            enabled: false,
            protocol: ForwardProtocol::Both,
            local_port: 37123,
            target_host: "2001:db8::2".into(),
            target_port: 8080,
            proxy: "DIRECT".into(),
        };
        s.network.forwards.push(item.clone());
        assert!(compile_test(&s)?.get("tunnels").is_none());
        item.enabled = true;
        s.network.forwards.push(item);
        // Managed sockets belong to JetClash. Native Mihomo tunnels would
        // share a UDP mapping across listeners for the same source port.
        assert!(compile_test(&s)?.get("tunnels").is_none());
        assert_eq!(s.network.forwards[1].destination()?, "[2001:db8::2]:8080");
        s.network.forwards[1].proxy = "unknown".into();
        assert!(compile_test(&s).is_err());
        let item = &mut s.network.forwards[1];
        // A hostname with DNS enabled is a TCP-only direct destination on Darwin.
        item.protocol = if cfg!(target_os = "macos") {
            ForwardProtocol::Tcp
        } else {
            ForwardProtocol::Udp
        };
        item.proxy.clear();
        item.target_host = "service.invalid".into();
        assert!(compile_test(&s).is_ok());
        s.network.extra_yaml = "listeners: [{name: test, type: http, port: 37123}]".into();
        assert!(compile_test(&s).is_err());
        s.network.extra_yaml = "dns: {enable: true, listen: '127.0.0.1:37123'}".into();
        assert!(compile_test(&s).is_err());
        s.network.extra_yaml.clear();
        s.network.dns_enabled = true;
        s.network.dns_yaml = "listen: '127.0.0.1:37123'".into();
        assert!(compile_test(&s).is_err());
        s.network.dns_yaml = "listen: '[::1]:37124'".into();
        assert!(compile_test(&s).is_ok());
        s.network.extra_yaml = "tunnels: ['tcp,127.0.0.1:9999,example.invalid:80']".into();
        assert!(
            compile_test(&s).is_err(),
            "silently overrode advanced tunnels"
        );
        assert!(s.active().yaml.contains("untrusted.invalid"));
        Ok(())
    }

    #[test]
    fn udp_forwarding_checks_the_selected_transport_after_overrides() -> Result<()> {
        use crate::data::{ForwardProtocol, PortForward};
        let mut s = State::default();
        s.network.builtins = false;
        s.profiles[0].yaml =
            "proxies: [{name: Pin, type: vless, network: ws, udp: true}]\nrules: ['MATCH,REJECT']"
                .into();
        s.network.forwards.push(PortForward {
            enabled: true,
            protocol: ForwardProtocol::Udp,
            local_port: 37123,
            target_host: "service.invalid".into(),
            target_port: 443,
            proxy: "Pin".into(),
        });
        compile_test(&s)?;
        for (kind, network, label) in [
            ("vless", "h2", "VLESS"),
            ("trojan", "http", "Trojan"),
            ("trojan", "h2", "Trojan"),
        ] {
            s.network.extra_yaml =
                format!("proxies: [{{name: Pin, type: {kind}, network: {network}, udp: true}}]");
            for protocol in [ForwardProtocol::Udp, ForwardProtocol::Both] {
                s.network.forwards[0].protocol = protocol;
                s.network.forwards[0].enabled = true;
                let message = compile_test(&s).unwrap_err().to_string();
                assert!(message.contains(label) && message.contains("gRPC"));
                assert!(!message.contains("service.invalid"));
                s.network.forwards[0].enabled = false;
                compile_test(&s)?;
            }
            s.network.forwards[0].protocol = ForwardProtocol::Tcp;
            s.network.forwards[0].enabled = true;
            compile_test(&s)?;
        }
        s.network.forwards[0].protocol = ForwardProtocol::Both;
        s.network.extra_yaml = "proxies: [{name: Pin, type: vless, Network: h2, udp: true}]".into();
        assert!(compile_test(&s).unwrap_err().to_string().contains("HTTP/2"));
        for (kind, network) in [
            ("vless", "http"),
            ("vmess", "http"),
            ("vmess", "h2"),
            ("trojan", "ws"),
            ("trojan", "grpc"),
        ] {
            s.network.extra_yaml = format!(
                "proxies: [{{name: Unused, type: vless, network: h2, udp: true}}, {{name: Pin, type: {kind}, network: {network}, udp: true}}]"
            );
            compile_test(&s)?;
        }
        Ok(())
    }

    #[test]
    fn forwarding_checks_effective_hosts_only_on_listener_ports() -> Result<()> {
        use crate::data::{ForwardProtocol, PortForward};
        let mut s = State::default();
        s.profiles[0].yaml =
            "rules: ['MATCH,DIRECT']\nhosts: {api.example.invalid: 127.0.0.2}".into();
        s.network.dns_enabled = true;
        s.network.dns_yaml = "listen: '127.0.0.1:37124'".into();
        let item = PortForward {
            enabled: true,
            protocol: if cfg!(target_os = "macos") {
                ForwardProtocol::Tcp
            } else {
                ForwardProtocol::Both
            },
            local_port: 37122,
            target_host: "Api.Example.Invalid.".into(),
            target_port: 443,
            proxy: String::new(),
        };
        s.network.forwards.push(item.clone());
        s.network.forwards.push(PortForward {
            local_port: 37123,
            ..item
        });
        compile_test(&s)?;
        for port in [8787, 12345, 37122, 37123, 37124] {
            s.network.forwards[0].target_port = port;
            let error = compile_test(&s)
                .expect_err("allowed a local hosts mapping")
                .to_string();
            assert!(error.contains("local JetClash listener"), "{port}: {error}");
            assert!(!error.contains("invalid"));
        }
        for hosts in [
            "'*.EXAMPLE.invalid': [192.0.2.1, '::ffff:127.0.0.3']",
            "'api.*.invalid': '::'",
            "'.invalid': 0.0.0.0",
            "'+.api.example.invalid': '::1'",
            "'+.invalid': 127.0.0.1",
            "'*.example.invalid': '::1', other.example.invalid: 192.0.2.1",
            "'+.api.example.invalid': '::1', api.example.invalid: 192.0.2.1",
            "api.example.invalid: '::1%lo0'",
            "api.example.invalid: [B.invalid.], b.INVALID: c.invalid, c.invalid: '::1'",
            "api.example.invalid: b.invalid, b.invalid: API.example.invalid",
            "api.example.invalid: localhost",
            "API.example.invalid: 127.0.0.1, api.example.invalid: 192.0.2.1",
            "APİ.example.invalid: 127.0.0.1",
            "'*.example.invalid': next.example.invalid",
            "'*.example.invalid': 127.0.0.1, other.api.example.invalid: 192.0.2.1",
        ] {
            s.network.extra_yaml = format!("hosts: {{{hosts}}}");
            assert!(
                compile_test(&s)
                    .unwrap_err()
                    .to_string()
                    .contains("local JetClash listener"),
                "{hosts}"
            );
        }
        for hosts in [
            "'*.invalid': 127.0.0.1, '.api.example.invalid': '::1'",
            "'+.invalid': '::1', api.example.invalid: [192.0.2.1, '2001:db8::1']",
            "'.example.invalid': 127.0.0.1, '*.example.invalid': remote.test",
            "'api.*.invalid': 127.0.0.1, '.example.invalid': 192.0.2.2",
            "api.example.invalid: b.test, b.test: 192.0.2.1",
            "'*.example.invalid': 192.0.2.1, other.api.example.invalid: 127.0.0.1",
        ] {
            s.network.extra_yaml = format!("hosts: {{{hosts}}}");
            compile_test(&s)?;
        }
        Ok(())
    }

    #[test]
    fn forwarding_requires_fixed_destinations_when_sniffing_is_enabled() -> Result<()> {
        use crate::data::{ForwardProtocol, PortForward};
        let mut s = State::default();
        s.network.forwards.push(PortForward {
            enabled: true,
            protocol: ForwardProtocol::Tcp,
            local_port: 37221,
            target_host: "example.invalid".into(),
            target_port: 443,
            proxy: String::new(),
        });
        for sniff in [
            "{enable: true, sniffing: [tls]}",
            "{enable: true, sniff: {HTTP: {ports: [80, 443]}}}",
            "{enable: true, override-destination: false, sniff: {TLS: {override-destination: true}}}",
        ] {
            s.network.extra_yaml = format!("sniffer: {sniff}");
            assert!(
                compile_test(&s).is_err(),
                "allowed target override: {sniff}"
            );
        }
        for sniff in [
            "{enable: false, sniffing: [tls]}",
            "{enable: true, override-destination: false, sniffing: [tls]}",
            "{enable: true, sniff: {TLS: {override-destination: false}}}",
        ] {
            s.network.extra_yaml = format!("sniffer: {sniff}");
            assert!(compile_test(&s).is_ok(), "rejected safe sniffer: {sniff}");
        }
        s.network.forwards[0].enabled = false;
        s.network.extra_yaml = "sniffer: {enable: true, sniffing: [tls]}".into();
        assert!(compile_test(&s).is_ok());
        Ok(())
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
            for stack in [
                "mixed", "gvisor", "system", "mips", "Mixed", "GVisor", "System", "MIPS",
            ] {
                s.network.tun_stack = stack.into();
                let tun = &compile_test(&s)?["tun"];
                assert_eq!(tun["enable"], enabled);
                assert_eq!(tun["stack"], stack.to_ascii_lowercase());
                let restored = State::decode(&s.encode()?)?;
                assert_eq!(restored.network.tun_stack, stack.to_ascii_lowercase());
            }
        }
        for invalid in ["", "unsupported", "mi ps", "system\n"] {
            s.network.tun_stack = invalid.into();
            assert!(s.encode().is_err());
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
    fn dns_listener_requires_an_explicit_safe_address_and_its_own_port() -> Result<()> {
        let mut state = State::default();
        state.network.http_port = Some(38129);
        state.network.dns_enabled = true;
        for address in [
            "127.0.0.1:8787",
            "127.0.0.1:12345",
            "[::1]:38129",
            "127.0.0.1:0",
            "127.0.0.1:65536",
            "private.invalid:50001",
            ":50001",
            "0.0.0.0:50001",
            "[::]:50001",
            "192.0.2.1:50001",
        ] {
            state.network.dns_yaml = format!("listen: '{address}'");
            let error = compile_test(&state).expect_err(address).to_string();
            assert!(!error.contains(address));
        }
        for address in ["127.0.0.1:50001", "[::1]:50001"] {
            state.network.dns_yaml = format!("listen: '{address}'");
            assert_eq!(compile_test(&state)?["dns"]["listen"], address);
        }
        state.network.dns_yaml = "LISTEN: '127.0.0.1:50001'".into();
        assert!(compile_test(&state).is_err());
        state.network.allow_lan = true;
        for address in [
            ":50001",
            "0.0.0.0:50001",
            "[::]:50001",
            "[::ffff:127.0.0.1]:50001",
            "[::1%0]:50001",
            "[fe80::1%2]:50001",
            "224.0.0.1:50001",
            "255.255.255.255:50001",
        ] {
            state.network.dns_yaml = format!("listen: '{address}'");
            assert!(compile_test(&state).is_err(), "{address}");
        }
        state.network.dns_yaml = "listen: '192.0.2.1:50001'".into();
        assert_eq!(compile_test(&state)?["dns"]["listen"], "192.0.2.1:50001");
        state.network.dns_yaml = "listen: '[0:0:0:0:0:0:0:1]:50001'".into();
        assert_eq!(compile_test(&state)?["dns"]["listen"], "[::1]:50001");
        state.network.dns_enabled = false;
        state.network.allow_lan = false;
        state.network.extra_yaml = "dns: {enable: true, listen: '127.0.0.1:38129'}".into();
        assert!(compile_test(&state).is_err());
        Ok(())
    }

    #[test]
    fn advanced_dns_listener_needs_an_unambiguous_owner_and_boolean() -> Result<()> {
        let mut state = State::default();
        let listen = "listen: '127.0.0.1:50123'";
        for field in [
            "enable: yes",
            "enable: on",
            "enable: 'yes'",
            "enable: \"on\"",
            "enable: 'Y'",
            "enable: 'true'",
            "enable: 1",
            "enable: null",
            "Enable: true",
            "enable: false, ENABLE: true",
        ] {
            state.network.extra_yaml = format!("dns: {{{field}, {listen}}}");
            let err = compile_test(&state).unwrap_err().to_string();
            assert!(
                err.contains("dns.enable") && !err.contains("50123"),
                "{field}"
            );
        }
        for section in ["DNS", "Dns"] {
            state.network.extra_yaml = format!("{section}: {{enable: true, {listen}}}");
            assert!(compile_test(&state).is_err());
        }
        for key in ["listeners", "tunnels", "inbound-providers", "tuic-server"] {
            state.network.extra_yaml =
                format!("dns: {{enable: true, {listen}}}\n{key}: [{{port: 50123}}]");
            assert!(compile_test(&state).is_err());
        }
        for enabled in [false, true] {
            state.network.extra_yaml = format!("dns: {{enable: {enabled}, {listen}}}");
            assert_eq!(compile_test(&state)?["dns"]["enable"], enabled);
        }
        Ok(())
    }

    #[test]
    fn advanced_proxy_payload_keeps_numeric_looking_reality_ids() -> Result<()> {
        let mut state = State::default();
        state.network.extra_yaml = "proxy-providers: {Local: {type: inline, payload: [{name: Test, type: vless, reality-opts: {short-id: 0012}}]}}".into();
        let compiled = compile_test(&state)?;
        assert_eq!(
            compiled["proxy-providers"]["Local"]["payload"][0]["reality-opts"]["short-id"],
            "0012"
        );
        Ok(())
    }

    #[test]
    fn dns_override_changes_only_specified_fields_and_never_imports_a_listener() -> Result<()> {
        let mut s = State::default();
        s.profiles[0].yaml = r#"
dns:
  enable: false
  listen: 0.0.0.0:53
  LISTEN: 0.0.0.0:5300
  ipv6: true
  nameserver: [system]
  fallback: [192.0.2.1]
  cache-size: 4096
  enhanced-mode: redir-host
hosts: {old.invalid: 192.0.2.2}
"#
        .into();
        let off = compile_test(&s)?;
        assert!(off["dns"].get("LISTEN").is_none());
        s.network.dns_enabled = true;
        s.network.dns_yaml = r#"
dns: {enable: false, ipv6: false, cache-size: null, fallback: [], enhanced-mode: ''}
hosts: {new.invalid: [192.0.2.3, 192.0.2.4]}
mixed-port: 9999
listeners: [{type: http, port: 9997}]
allow-lan: true
tun: {enable: true}
external-controller: 0.0.0.0:9998
"#
        .into();
        let cfg = compile_test(&s)?;
        assert_eq!(
            cfg["dns"],
            json!({
                "enable":true, "ipv6":false, "nameserver":["system"], "fallback":[],
                "cache-size":4096, "enhanced-mode":"redir-host"
            })
        );
        assert_eq!(
            cfg["hosts"],
            json!({"new.invalid":["192.0.2.3","192.0.2.4"]})
        );
        assert_eq!(cfg["mixed-port"], 8787);
        assert_eq!(cfg["external-controller"], "127.0.0.1:12345");
        assert_eq!(cfg["allow-lan"], false);
        assert_eq!(cfg["tun"]["enable"], false);
        assert!(cfg.get("listeners").is_none());
        for raw in ["hosts: {}\nipv6: false", "dns: {}\nhosts: {}"] {
            s.network.dns_yaml = raw.into();
            let cfg = compile_test(&s)?;
            assert_eq!(cfg["hosts"], json!({}));
            assert!(cfg["dns"].get("hosts").is_none());
        }
        s.network.dns_yaml = "dns: {}\nhosts: ['secret.invalid']".into();
        let err = compile_test(&s).unwrap_err().to_string();
        assert!(!err.contains("secret.invalid"));
        s.network.dns_enabled = false;
        assert_eq!(compile_test(&s)?, off);
        Ok(())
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

    #[test]
    fn script_logs_captures_console_output_without_altering_compiled_config() -> Result<()> {
        let mut s = State::default();
        s.profiles[0].yaml = "rules: ['MATCH,DIRECT']".into();
        s.global.script =
            "function main(config) { console.log('global hello'); return config; }".into();
        s.profiles[0].enhancement.script =
            "function main(config) { console.warn('profile warn'); return config; }".into();
        let logs = script_logs(&s, s.active())?;
        assert_eq!(logs.len(), 2);
        assert_eq!(logs[0].scope, "global");
        assert_eq!(logs[0].level, "log");
        assert_eq!(logs[0].message, "global hello");
        assert_eq!(logs[1].scope, "profile");
        assert_eq!(logs[1].level, "warn");
        assert_eq!(logs[1].message, "profile warn");
        let compiled = compile_test(&s)?;
        let serialized = yaml(&compiled)?;
        assert!(!serialized.contains("global hello"));
        assert!(!serialized.contains("profile warn"));
        assert_eq!(compiled["rules"], json!(["MATCH,DIRECT"]));
        Ok(())
    }

    #[test]
    fn stripping_profile_dns_listen_cleans_dangling_self_references() -> Result<()> {
        let mut s = State::default();
        s.profiles[0].yaml = r#"
dns:
  enable: true
  listen: 127.0.0.1:1053
  nameserver:
    - 119.29.29.29
    - udp://127.0.0.1:1053
  proxy-server-nameserver:
    - udp://127.0.0.1:1053
  nameserver-policy:
    '+.example.com': udp://127.0.0.1:1053
    '+.keep.com': ['udp://127.0.0.1:1053', '223.5.5.5']
rules: ['MATCH,DIRECT']
"#
        .into();
        let cfg = compile_test(&s)?;
        assert!(cfg["dns"].get("listen").is_none());
        assert!(cfg["dns"].get("proxy-server-nameserver").is_none());
        assert_eq!(cfg["dns"]["nameserver"], json!(["119.29.29.29"]));
        assert_eq!(
            cfg["dns"]["nameserver-policy"],
            json!({"+.keep.com": ["223.5.5.5"]})
        );
        Ok(())
    }
}
