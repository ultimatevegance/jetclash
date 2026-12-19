//! Darwin can assign a dual-stack wildcard UDP socket the port of an older
//! IPv4 socket. Replies can then reach that socket without passing through
//! Mihomo or JetClash. Check the *outbound transport* as well as the target:
//! an IPv6 target can still use an IPv4 SOCKS relay. Never change the route.
use super::{SettingsMap, Value};
use crate::data::PortForward;
use anyhow::{Result, ensure};
use std::net::IpAddr;

/// These inline adapters in Mihomo v1.19.35 carry the application's datagrams
/// over a stream. A dialer proxy, plugin or different transport can change that.
/// The core also accepts aliases such as DIALER_PROXY; reject ambiguous keys.
fn stream_proxy(node: &Value) -> bool {
    let Some(fields) = node.as_object() else {
        return false;
    };
    if node["udp"] != true
        || fields.keys().any(|k| {
            !k.is_ascii()
                || k.contains('_')
                || matches!(
                    k.to_ascii_lowercase().as_str(),
                    "dialer-proxy" | "plugin" | "smux"
                )
                || (k.eq_ignore_ascii_case("network") && k != "network")
        })
    {
        return false;
    }
    match node["type"].as_str() {
        Some("vless" | "vmess" | "trojan") => fields
            .get("network")
            .is_none_or(|v| matches!(v.as_str(), Some("tcp" | "ws" | "grpc" | "http" | "h2"))),
        Some("ss") => node["udp-over-tcp"] == true,
        _ => false,
    }
}

pub(super) fn check(map: &SettingsMap, item: &PortForward) -> Result<()> {
    let policy = item.proxy.as_str();
    if matches!(policy, "REJECT" | "REJECT-DROP") {
        return Ok(());
    }
    let nodes = map.get("proxies").and_then(Value::as_array);
    if !matches!(policy, "" | "GLOBAL" | "DIRECT")
        && let Some(node) = nodes.and_then(|nodes| nodes.iter().find(|n| n["name"] == policy))
        && stream_proxy(node)
    {
        return Ok(());
    }

    // The local starter profile contains only built-in policies. A rule,
    // mode or group change must not make a UDP relay reachable later.
    let local_only = nodes.is_none_or(Vec::is_empty)
        && map
            .get("proxy-providers")
            .is_none_or(|v| v.as_object().is_some_and(SettingsMap::is_empty));
    ensure!(
        (policy == "DIRECT" || local_only)
            && item
                .host()?
                .trim_matches(['[', ']'])
                .parse::<IpAddr>()
                .is_ok_and(|ip| ip.to_canonical().is_ipv6()),
        "macOS 上的 UDP 转发需要指定支持的 TCP 传输节点，或使用直连的原生 IPv6 地址。 · On macOS, UDP forwarding requires a supported proxy over TCP or a direct IPv6 address."
    );
    // Both fake-IP and redir-host can map a literal back to a hostname.
    ensure!(
        ["dns", "sniffer"].iter().all(|key| {
            map.get(*key)
                .and_then(|v| v.get("enable"))
                .is_none_or(|enable| enable == false)
        }),
        "macOS 上的直连 UDP 转发要求 Mihomo DNS 和嗅探器均处于关闭状态。 · On macOS, direct UDP forwarding requires Mihomo DNS and sniffing to be off."
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data::ForwardProtocol;
    use serde_json::json;

    fn forward(policy: &str, host: &str) -> PortForward {
        PortForward {
            enabled: true,
            protocol: ForwardProtocol::Udp,
            local_port: 31301,
            target_host: host.into(),
            target_port: 31302,
            proxy: policy.into(),
        }
    }

    #[test]
    fn direct_udp_needs_a_fixed_ipv6_route_throughout_the_session() -> Result<()> {
        let mut map = SettingsMap::new();
        for host in [
            "127.0.0.1",
            "localhost",
            "test.invalid",
            "[::ffff:127.0.0.1]",
        ] {
            assert!(check(&map, &forward("DIRECT", host)).is_err());
            check(&map, &forward("REJECT", host))?;
        }
        for host in ["::1", "[2001:db8::1]"] {
            check(&map, &forward("", host))?;
            check(&map, &forward("DIRECT", host))?;
        }
        let direct = forward("DIRECT", "::1");
        for key in ["dns", "sniffer"] {
            map.insert(key.into(), json!({"enable": true}));
            assert!(check(&map, &direct).is_err());
            map.insert(key.into(), json!({"enable": false}));
            check(&map, &direct)?;
        }
        map.insert("proxy-providers".into(), json!({"remote": {}}));
        check(&map, &direct)?;
        for policy in ["", "GLOBAL", "Route"] {
            assert!(check(&map, &forward(policy, "::1")).is_err());
        }
        Ok(())
    }

    #[test]
    fn only_explicit_stream_pins_can_carry_ipv4_datagrams() -> Result<()> {
        let mut map = SettingsMap::new();
        let pin = forward("Test", "127.0.0.1");
        for kind in ["vless", "vmess", "trojan", "ss"] {
            let mut node = json!({"name": "Test", "type": kind, "udp": true});
            if kind == "ss" {
                node["udp-over-tcp"] = true.into();
            }
            map.insert("proxies".into(), json!([node]));
            check(&map, &pin)?;
            for policy in ["", "GLOBAL", "Route", "DIRECT"] {
                assert!(check(&map, &forward(policy, "127.0.0.1")).is_err());
            }
        }
        for patch in [
            json!({"type": "socks5"}),
            json!({"type": "ss"}),
            json!({"type": "ss", "udp-over-tcp": true, "plugin": "kcptun"}),
            json!({"type": "tuic"}),
            json!({"network": "kcp"}),
            json!({"Network": "mkcp"}),
            json!({"network": "xhttp"}),
            json!({"dialer-proxy": "Chain"}),
            json!({"DIALER_PROXY": "Chain"}),
            json!({"smux": {"enabled": true}}),
            json!({"udp": false}),
        ] {
            let mut node = json!({"name": "Test", "type": "vmess", "udp": true});
            node.as_object_mut()
                .unwrap()
                .extend(patch.as_object().unwrap().clone());
            map.insert("proxies".into(), json!([node]));
            assert!(check(&map, &pin).is_err(), "{patch}");
            assert!(check(&map, &forward("Test", "::1")).is_err(), "{patch}");
        }
        Ok(())
    }
}
