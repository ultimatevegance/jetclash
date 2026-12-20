//! This code runs on both sides of the service boundary. The service only
//! serializes the parsed, validated JSON value; it never loads a client path,
//! accepts a command line, or reparses the user's YAML.
use super::{Adapter, Listeners, listeners::MAX_FORWARDS};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    net::{IpAddr, SocketAddr},
};
use zeroize::Zeroizing;

const CONFIG: &str = "配置含特权内核不支持的设置。请检查高级配置、提供器和入站监听。 · Check advanced settings, providers and listeners before using the service core.";
const PROVIDER: &str = "TUN 仅接受内联节点和内联或 HTTPS 规则集。 · TUN requires inline proxies and inline or HTTPS rule sets.";
const PORT: &str = "TUN 服务只接受 1024 以上的本地端口。 · Use local ports above 1023 for TUN.";

// No keys that name a controller, file, UI, executable, hook, additional
// tunnel, clock updater, trust store, or system network setting outside tun.
const KEYS: &[&str] = &[
    "mixed-port",
    "port",
    "socks-port",
    "allow-lan",
    "bind-address",
    "mode",
    "log-level",
    "ipv6",
    "tcp-concurrent",
    "unified-delay",
    "profile",
    "proxies",
    "proxy-groups",
    "rules",
    "sub-rules",
    "rule-providers",
    "proxy-providers",
    "hosts",
    "dns",
    "tun",
    "sniffer",
    "find-process-mode",
    "global-client-fingerprint",
    "global-ua",
    "etag-support",
    "keep-alive-idle",
    "keep-alive-interval",
    "disable-keep-alive",
    "geodata-mode",
    "geodata-loader",
    "geosite-matcher",
    "listeners",
    "authentication",
    "lan-allowed-ips",
    "lan-disallowed-ips",
    "skip-auth-prefixes",
    "inbound-tfo",
    "inbound-mptcp",
];

fn safe_tree(value: &Value, depth: u8) -> bool {
    if depth > 32 {
        return false;
    }
    match value {
        Value::Array(items) => items.iter().all(|v| safe_tree(v, depth + 1)),
        Value::Object(map) => map
            .iter()
            .all(|(k, v)| k != "<<" && !k.contains('\0') && safe_tree(v, depth + 1)),
        Value::String(s) => !s.contains('\0'),
        _ => true,
    }
}

fn pem(value: &Value, kind: &str) -> bool {
    // rcgen emits CRLF on Windows and LF on Darwin. Limit the input to
    // actual inline blocks, never a path or a path with a PEM-looking suffix.
    // Mihomo still validates the certificate/key pair before listening.
    let Some(text) = value.as_str().filter(|s| s.len() < 64 * 1024) else {
        return false;
    };
    let begin = format!("-----BEGIN {kind}-----");
    if !text.starts_with(&begin) {
        return false;
    }
    let end = format!("-----END {kind}-----");
    let mut lines = text.lines().peekable();
    let mut block = Zeroizing::new(Vec::with_capacity(text.len()));
    let mut decoded = Zeroizing::new(vec![0u8; text.len()]);
    loop {
        if lines.next() != Some(&begin) {
            return false;
        }
        block.clear();
        loop {
            let Some(line) = lines.next() else {
                return false;
            };
            if line == end {
                break;
            }
            if line.is_empty() {
                return false;
            }
            block.extend_from_slice(line.as_bytes());
        }
        if block.is_empty() || STANDARD.decode_slice(&*block, &mut decoded).is_err() {
            return false;
        }
        if lines.peek().is_none() {
            return true;
        }
        if kind != "CERTIFICATE" {
            return false;
        }
    }
}

fn private_key(value: &Value, protocol: Option<&str>) -> bool {
    let Some(key) = value.as_str() else {
        return false;
    };
    match protocol {
        // Mihomo accepts only standard base64 here, never a filename. Its
        // MASQUE parser checks the EC key itself; we bound the DER input.
        Some("wireguard" | "masque") => {
            if key.is_empty() || key.len() > 1024 {
                return false;
            }
            let mut decoded = Zeroizing::new([0u8; 768]);
            let Ok(length) = STANDARD.decode_slice(key, &mut *decoded) else {
                return false;
            };
            if protocol == Some("wireguard") {
                length == 32
            } else {
                length >= 32 && decoded[0] == 0x30
            }
        }
        _ => {
            key.is_empty()
                || pem(value, "PRIVATE KEY")
                || pem(value, "RSA PRIVATE KEY")
                || pem(value, "EC PRIVATE KEY")
                || protocol == Some("ssh") && pem(value, "OPENSSH PRIVATE KEY")
        }
    }
}

fn safe_outbound(value: &Value, protocol: Option<&str>) -> bool {
    match value {
        Value::Array(a) => a.iter().all(|v| safe_outbound(v, None)),
        Value::Object(m) => m.iter().all(|(key, value)| {
            // The core's option decoder folds case and treats '_' as '-'.
            // Only protocol fields are keys here, except user-supplied headers.
            if !key.is_ascii() {
                return false;
            }
            match key.to_ascii_lowercase().replace('_', "-").as_str() {
                "interface-name"
                | "routing-mark"
                | "file-descriptor"
                | "state-dir"
                | "ca"
                | "ca-file"
                | "ca-str"
                | "client-cert"
                | "client-key"
                | "private-key-file"
                | "certificate-file"
                | "auth-key"
                | "config-path"
                | "plugin-path"
                | "ech-key"
                | "client-auth-cert"
                | "override-expr"
                | "path-in-bundle"
                | "use-system-interface"
                | "iproute2-table-index" => false,
                "certificate" => value == "" || pem(value, "CERTIFICATE"),
                "private-key" => private_key(value, protocol),
                "plugin" => matches!(
                    value.as_str(),
                    Some("" | "obfs" | "v2ray-plugin" | "shadow-tls" | "restls" | "gost-plugin")
                ),
                // Nested TLS options must not inherit a top-level exception.
                _ => safe_outbound(value, None),
            }
        }),
        _ => true,
    }
}

fn proxies(value: &Value) -> bool {
    value.as_array().is_some_and(|items| {
        items.iter().all(|proxy| {
            let kind = proxy["type"].as_str();
            matches!(
                kind,
                Some(
                    "ss" | "ssr"
                        | "vmess"
                        | "vless"
                        | "trojan"
                        | "hysteria"
                        | "hysteria2"
                        | "tuic"
                        | "shadowquic"
                        | "gost-relay"
                        | "anytls"
                        | "snell"
                        | "socks5"
                        | "http"
                        | "ssh"
                        | "direct"
                        | "dns"
                        | "reject"
                        | "rematch"
                        | "wireguard"
                        | "mieru"
                        | "sudoku"
                        | "masque"
                        | "trusttunnel"
                )
            ) && safe_outbound(proxy, kind)
        })
    })
}

fn https(value: &Value) -> bool {
    value.as_str().is_some_and(|url| {
        url.starts_with("https://")
            && !url.contains(['\\', '#'])
            && url.parse::<ureq::http::Uri>().is_ok_and(|uri| {
                uri.host().is_some_and(|h| !h.is_empty())
                    && uri.authority().is_some_and(|a| {
                        !a.as_str().contains(['@', '%']) && !a.as_str().ends_with(':')
                    })
            })
    })
}

// Mihomo applies overrides after filtering and before it decodes each proxy.
// Preserve that order, allowing only fields with a fixed destination. In
// particular, an expression can write a key that was absent in the payload.
fn safe_override(value: &Value) -> bool {
    value.as_object().is_some_and(|map| {
        map.iter().all(|(key, v)| match key.as_str() {
            "tfo" | "mptcp" | "udp" | "udp-over-tcp" | "skip-cert-verify" => v.is_boolean(),
            "up" | "down" => v.is_string() || v.is_number(),
            "dialer-proxy" | "ip-version" | "additional-prefix" | "additional-suffix"
            | "name-cert-verify" => v.is_string(),
            "proxy-name" => v.as_array().is_some_and(|a| {
                a.len() <= 64
                    && a.iter().all(|entry| {
                        entry.as_object().is_some_and(|m| m.len() == 2)
                            && entry["pattern"].is_string()
                            && entry["target"].is_string()
                    })
            }),
            _ => false,
        })
    })
}

fn providers(value: &Value, rules: bool) -> bool {
    value.as_object().is_some_and(|map| {
        map.values().all(|provider| {
            let Some(p) = provider.as_object() else {
                return false;
            };
            if rules {
                if !p.keys().all(|k| {
                    matches!(
                        k.as_str(),
                        "type"
                            | "behavior"
                            | "format"
                            | "payload"
                            | "url"
                            | "interval"
                            | "proxy"
                            | "header"
                            | "size-limit"
                    )
                }) {
                    return false;
                }
                match provider["type"].as_str() {
                    Some("inline") => provider["payload"]
                        .as_array()
                        .is_some_and(|a| a.iter().all(Value::is_string)),
                    Some("http") => https(&provider["url"]),
                    _ => false,
                }
            } else {
                // A downloaded proxy provider can add protocol settings after the
                // initial check. Accept only data inspected by this same policy.
                provider["type"] == "inline"
                    && proxies(&provider["payload"])
                    && p.get("override").is_none_or(safe_override)
                    && p.get("dialer-proxy").is_none_or(Value::is_string)
                    && p.keys().all(|k| {
                        matches!(
                            k.as_str(),
                            "type"
                                | "payload"
                                | "filter"
                                | "exclude-filter"
                                | "exclude-type"
                                | "health-check"
                                | "dialer-proxy"
                                | "override"
                        )
                    })
            }
        })
    })
}

fn user_port(value: &Value) -> bool {
    value.as_u64().is_some_and(|n| (1024..=65535).contains(&n))
}

fn private_forward(row: &Value) -> bool {
    let Some(fields) = row.as_object() else {
        return false;
    };
    fields.keys().all(|k| matches!(k.as_str(), "name"|"type"|"listen"|"port"|"users"|"certificate"|"private-key"|"proxy"))
        && row["type"] == "vless" && row["listen"] == "127.0.0.1" && user_port(&row["port"])
        && row["name"].as_str().and_then(|s| s.strip_prefix("jetclash-forward-"))
            .is_some_and(|s| uuid::Uuid::parse_str(s).is_ok_and(|id|
                id.get_version_num()==4 && id.get_variant()==uuid::Variant::RFC4122 && id.simple().to_string()==s))
        && row.get("proxy").is_none_or(|name|name.as_str().is_some_and(|s|!s.is_empty() && !s.chars().any(char::is_control)))
        && pem(&row["certificate"], "CERTIFICATE") && pem(&row["private-key"], "PRIVATE KEY")
        && row["users"].as_array().is_some_and(|users| {
            matches!(users.as_slice(), [u] if u["username"] == "jetclash"
                && u.as_object().is_some_and(|m| m.len() == 2)
                && u["uuid"].as_str().is_some_and(|s| uuid::Uuid::parse_str(s).is_ok_and(|id|
                    id.get_version_num()==4 && id.get_variant()==uuid::Variant::RFC4122 && id.to_string()==s)))
        })
}

/// Network properties that cannot change while this session owns the device.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Policy {
    pub adapter: Adapter,
    pub ipv6: bool,
    pub mixed: u16,
    pub http: Option<u16>,
    pub socks: Option<u16>,
    pub lan: bool,
    pub dns: Option<SocketAddr>,
}

impl Policy {
    /// Check each downloaded list before retaining it for a batch. The
    /// complete document is checked again at the service boundary.
    pub fn check_payload(payload: &Value) -> Result<()> {
        ensure!(
            payload.as_array().is_some_and(|a| !a.is_empty())
                && safe_tree(payload, 0)
                && proxies(payload),
            PROVIDER
        );
        Ok(())
    }

    pub fn check(doc: &Value) -> Result<Self> {
        Self::validate(doc).map(|(policy, _)| policy)
    }

    pub fn validate(doc: &Value) -> Result<(Self, Listeners)> {
        let map = doc.as_object().context(CONFIG)?;
        ensure!(
            map.keys().all(|k| KEYS.contains(&k.as_str())) && safe_tree(doc, 0),
            CONFIG
        );
        let adapter = Adapter::from_rendered(doc)?;
        let ipv6 = doc["ipv6"].as_bool().context(CONFIG)?;
        let lan = doc["allow-lan"].as_bool().context(CONFIG)?;
        ensure!(
            doc["bind-address"] == if lan { "0.0.0.0" } else { "127.0.0.1" }
                && doc["profile"] == json!({"store-selected":false})
                && matches!(doc["mode"].as_str(), Some("direct" | "global" | "rule"))
                && matches!(
                    doc["log-level"].as_str(),
                    Some("silent" | "error" | "warning" | "info" | "debug" | "trace")
                ),
            CONFIG
        );
        let port = |key: &str| -> Result<Option<u16>> {
            map.get(key)
                .map(|v| {
                    ensure!(user_port(v), PORT);
                    Ok(v.as_u64().context(PORT)? as u16)
                })
                .transpose()
        };
        let mixed = port("mixed-port")?.context(PORT)?;
        let http = port("port")?;
        let socks = port("socks-port")?;
        ensure!(
            map.get("proxies").is_none_or(proxies)
                && map
                    .get("proxy-groups")
                    .is_none_or(|v| safe_outbound(v, None)),
            CONFIG
        );
        ensure!(
            map.get("rule-providers").is_none_or(|v| providers(v, true))
                && map
                    .get("proxy-providers")
                    .is_none_or(|v| providers(v, false)),
            PROVIDER
        );
        let mut forwards = Vec::new();
        if let Some(rows) = map.get("listeners") {
            let rows = rows.as_array().context(CONFIG)?;
            ensure!(rows.len() <= MAX_FORWARDS, CONFIG);
            let mut names = BTreeSet::new();
            let mut users = BTreeSet::new();
            for row in rows {
                ensure!(
                    private_forward(row)
                        && names.insert(row["name"].as_str().context(CONFIG)?)
                        && users.insert(row["users"][0]["uuid"].as_str().context(CONFIG)?),
                    CONFIG
                );
                forwards.push(u16::try_from(row["port"].as_u64().context(PORT)?)?);
            }
        }
        let dns = &doc["dns"];
        ensure!(
            dns["enable"] == true
                && dns["fake-ip-range"] == "198.18.0.1/16"
                && if ipv6 {
                    dns["fake-ip-range6"] == "fdfe:dcba:9876::1/64"
                } else {
                    dns.get("fake-ip-range6").is_none() && dns["ipv6"] == false
                },
            CONFIG
        );
        ensure!(
            dns.as_object().is_some_and(|m| m.keys().all(|k| {
                k.is_ascii() && k == &k.to_ascii_lowercase() && k != "listen-routing-mark"
            })),
            CONFIG
        );
        let dns = match dns.get("listen") {
            None | Some(Value::Null) => None,
            Some(v) if v == "" => None,
            Some(v) => {
                let addr = v
                    .as_str()
                    .and_then(|s| s.parse::<SocketAddr>().ok())
                    .context(CONFIG)?;
                ensure!(
                    addr.port() >= 1024
                        && (addr.ip().is_loopback() || lan)
                        && !addr.ip().is_multicast()
                        && !addr.ip().is_unspecified()
                        && !matches!(addr,SocketAddr::V6(v) if v.scope_id()!=0)
                        && !matches!(addr.ip(), IpAddr::V6(ip) if ip.to_ipv4_mapped().is_some()),
                    PORT
                );
                Some(addr)
            }
        };
        let policy = Self {
            adapter,
            ipv6,
            mixed,
            http,
            socks,
            lan,
            dns,
        };
        let listeners = Listeners::new(&policy, forwards.into_iter())
            .context("端口无效或重复。 · Invalid or duplicate port.")?;
        Ok((policy, listeners))
    }

    pub fn matches(&self, status: &Value, active: bool) -> bool {
        status["mixed-port"] == self.mixed
            && status["allow-lan"] == self.lan
            && status["port"] == self.http.unwrap_or(0)
            && status["socks-port"] == self.socks.unwrap_or(0)
            && status["redir-port"] == 0
            && status["tproxy-port"] == 0
            && status["ipv6"] == self.ipv6
            && status["bind-address"] == if self.lan { "0.0.0.0" } else { "127.0.0.1" }
            && self.adapter.matches(&status["tun"], self.ipv6, active)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn document() -> Value {
        let mut adapter = Adapter::default();
        adapter.allocate().unwrap();
        json!({"mixed-port":18080,"mode":"rule","log-level":"info","ipv6":false,
            "allow-lan":false,"bind-address":"127.0.0.1","profile":{"store-selected":false},
            "tun":adapter.render(false),"dns":{"enable":true,"ipv6":false,"fake-ip-range":"198.18.0.1/16"},
            "proxies":[{"name":"test","type":"vless","ws-opts":{"path":"/ws"}}],
            "rules":["MATCH,REJECT"]})
    }

    #[test]
    fn rejects_privileged_side_effects_before_spawning_and_on_reload() {
        let base = document();
        let original = Policy::check(&base).unwrap();
        for (key, value) in [
            ("post-up", json!("hidden")),
            ("ntp", json!({"write-to-system":true})),
            ("external-controller-unix", json!("hidden")),
            ("external-controller", json!("hidden")),
            ("Tun", json!({})),
            ("tls", json!({})),
            ("mixed-port", json!(80)),
            ("geo-auto-update", json!(true)),
            ("profile", json!({"store-selected":true})),
            (
                "rule-providers",
                json!({"a":{"type":"file","path":"hidden"}}),
            ),
            (
                "rule-providers",
                json!({"a":{"type":"http","url":"https://example.invalid","path":"hidden"}}),
            ),
            (
                "proxy-providers",
                json!({"a":{"type":"http","url":"https://example.invalid"}}),
            ),
            ("proxies", json!([{"type":"ssh","PRIVATE-KEY":"hidden"}])),
            ("proxies", json!([{"type":"ssh","Private_Key":"hidden"}])),
            ("proxies", json!([{"type":"http","ECH_KEY":"hidden"}])),
            (
                "proxies",
                json!([{"type":"vless","ws-opts":{"Client_Auth_Cert":"hidden"}}]),
            ),
            (
                "proxies",
                json!([{"type":"http","INTERFACE_NAME":"hidden"}]),
            ),
            (
                "proxies",
                json!([{"type":"ss","plugin_opts":{"ROUTING_MARK":1}}]),
            ),
            (
                "proxy-providers",
                json!({"a":{"type":"inline","payload":[{"type":"ssh","private_key":"hidden"}]}}),
            ),
            (
                "proxies",
                json!([{"type":"ss","plugin-opts":{"certificate":"hidden"}}]),
            ),
            ("proxies", json!([{"type":"unknown"}])),
            ("listeners", json!([{"type":"tun"}])),
            ("hosts", json!({"<<":{}})),
        ] {
            let mut doc = base.clone();
            doc[key] = value;
            let error = Policy::check(&doc).unwrap_err();
            assert!(!format!("{error:#}").contains("hidden"));
        }
        let mut next = base.clone();
        next["rules"] = json!(["MATCH,DIRECT"]);
        assert_eq!(original, Policy::check(&next).unwrap());
        next["tun"]["mtu"] = 1340.into();
        assert_ne!(original, Policy::check(&next).unwrap());
    }

    #[test]
    fn inline_credentials_follow_the_pinned_protocol_and_never_authorize_a_path() -> Result<()> {
        let payload =
            |kind: &str, key: &str| json!([{"type":kind,"name":"test","private-key":key}]);
        let wireguard = STANDARD.encode([1; 32]);
        let der = STANDARD.encode([0x30; 121]);
        let openssh = format!(
            "-----BEGIN {}-----\nYWJj\n-----END {}-----",
            "OPENSSH PRIVATE KEY", "OPENSSH PRIVATE KEY"
        );
        for (kind, key) in [
            ("wireguard", &wireguard),
            ("masque", &der),
            ("ssh", &openssh),
        ] {
            Policy::check_payload(&payload(kind, key))?;
            for other in ["wireguard", "masque", "ssh", "http", "gost-relay"] {
                if other != kind {
                    assert!(Policy::check_payload(&payload(other, key)).is_err());
                }
            }
            for path in [
                "secret.pem",
                "../secret.pem",
                "/etc/key",
                r"C:\key",
                r"\\server\key",
            ] {
                assert!(Policy::check_payload(&payload(kind, path)).is_err());
            }
        }
        for bad in [
            STANDARD.encode([1; 31]),
            STANDARD.encode([1; 33]),
            "=".repeat(44),
        ] {
            assert!(Policy::check_payload(&payload("wireguard", &bad)).is_err());
        }
        for key in [
            STANDARD.encode([0x30; 10]),
            STANDARD.encode([0x30; 1024]),
            "A".repeat(129),
        ] {
            assert!(Policy::check_payload(&payload("masque", &key)).is_err());
        }
        for kind in ["wireguard", "masque"] {
            assert!(
                Policy::check_payload(&json!([{"type":kind, "opts":{"private_key":wireguard}}]))
                    .is_err()
            );
        }
        let cert = "-----BEGIN CERTIFICATE-----\r\nYWJj\r\n-----END CERTIFICATE-----\r\n";
        let key = forward(18081, "\n")["private-key"].clone();
        Policy::check_payload(
            &json!([{"type":"http","certificate":cert.repeat(2),"private-key":key},
            {"type":"ssh","private-key":""},{"type":"gost-relay","certificate":"","private-key":""}]),
        )?;
        for rejected in [
            cert.replace("YWJj", "YR=="),
            cert.replace("YWJj", "A==="),
            format!("dir/{cert}"),
            format!("{cert}file"),
            cert.replace("YWJj", "YWJj\n\nYWJj"),
        ] {
            assert!(
                Policy::check_payload(&json!([{"type":"http","certificate":rejected}])).is_err()
            );
        }
        for kind in ["shadowquic", "gost-relay", "dns", "rematch"] {
            Policy::check_payload(&json!([{"type":kind,"name":"test"}]))?;
            assert!(
                Policy::check_payload(&json!([{"type":kind,"interface_name":"other"}])).is_err()
            );
        }
        Ok(())
    }

    #[test]
    fn overrides_cannot_inject_new_protocol_options_or_paths() -> Result<()> {
        let mut doc = document();
        doc["proxy-providers"] = json!({"feed":{"type":"inline","payload":doc["proxies"],
            "dialer-proxy":"DIRECT","filter":"test","exclude-type":"ssh",
            "override":{"udp":true,"additional-prefix":"region-","down":20,
                "proxy-name":[{"pattern":"^test","target":"node"}]}}});
        doc["rule-providers"] =
            json!({"rules":{"type":"http","url":"https://example.invalid/rules?name=a%2Fb"}});
        Policy::check(&doc)?;
        for key in [
            "override-expr",
            "Override-Expr",
            "interface-name",
            "private-key",
            "routing-mark",
            "type",
        ] {
            let mut edited = doc.clone();
            edited["proxy-providers"]["feed"]["override"][key] = json!(["private"]);
            assert!(Policy::check(&edited).is_err());
        }
        for url in [
            "https://",
            "https:///local",
            "file:///local",
            "https://user@example.invalid",
            "https://a\\b/",
            "https://host/#file",
            "http://example.invalid",
        ] {
            doc["rule-providers"]["rules"]["url"] = url.into();
            assert!(Policy::check(&doc).is_err(), "{url}");
        }
        Ok(())
    }

    fn forward(port: u16, newline: &str) -> Value {
        let block = |kind: &str| {
            format!("-----BEGIN {kind}-----{newline}YWJj{newline}-----END {kind}-----{newline}")
        };
        json!({
            "name":format!("jetclash-forward-{}",uuid::Uuid::new_v4().simple()),
            "type":"vless","listen":"127.0.0.1","port":port,
            "certificate":block("CERTIFICATE"), "private-key":block("PRIVATE KEY"),
            "users":[{"username":"jetclash","uuid":uuid::Uuid::new_v4()}]
        })
    }

    #[test]
    fn listener_plan_checks_every_transport_and_unique_forward_identity() -> Result<()> {
        let mut base = document();
        base["port"] = 18081.into();
        base["socks-port"] = 18082.into();
        base["dns"]["listen"] = "127.0.0.1:18083".into();
        base["listeners"] = json!([forward(18084, "\n"), forward(18085, "\r\n")]);
        let policy = Policy::check(&base)?;
        let mut next = base.clone();
        next["listeners"] = json!([forward(18100, "\r\n")]);
        assert_eq!(Policy::check(&next)?, policy);
        for path in [
            "/port",
            "/socks-port",
            "/listeners/0/port",
            "/listeners/1/port",
        ] {
            let mut doc = base.clone();
            *doc.pointer_mut(path).unwrap() = 18080.into();
            assert!(Policy::check(&doc).is_err(), "{path}");
        }
        for (path, value) in [
            ("/dns/listen", json!("127.0.0.2:18084")),
            ("/dns/listen", json!("[::1%3]:18083")),
            ("/listeners/0/port", json!(18085)),
            ("/listeners/0/listen", json!("0.0.0.0")),
            ("/listeners/0/name", base["listeners"][1]["name"].clone()),
            ("/listeners/0/users", base["listeners"][1]["users"].clone()),
            ("/listeners/0/users/0/uuid", json!(uuid::Uuid::nil())),
            ("/listeners/0/private-key", json!("key.pem")),
            (
                "/listeners/0/certificate",
                json!("-----BEGIN CERTIFICATE-----\n../file\n-----END CERTIFICATE-----\n"),
            ),
        ] {
            let mut doc = base.clone();
            *doc.pointer_mut(path).unwrap() = value;
            assert!(Policy::check(&doc).is_err(), "{path}");
        }
        next["listeners"] = Value::Array(
            (0..=MAX_FORWARDS)
                .map(|n| forward(20000 + n as u16, "\n"))
                .collect(),
        );
        assert!(Policy::check(&next).is_err());
        next["listeners"].as_array_mut().unwrap().pop();
        assert_eq!(Policy::check(&next)?, policy);
        Ok(())
    }

    #[test]
    fn controller_must_report_requested_and_disabled_listeners() -> Result<()> {
        for lan in [false, true] {
            let mut doc = document();
            doc["allow-lan"] = lan.into();
            doc["bind-address"] = if lan { "0.0.0.0" } else { "127.0.0.1" }.into();
            if lan {
                doc["port"] = 18081.into();
                doc["socks-port"] = 18082.into();
            }
            let policy = Policy::check(&doc)?;
            doc["tun"]["inet4-address"] = json!([super::super::V4]);
            for key in ["port", "socks-port", "redir-port", "tproxy-port"] {
                if doc.get(key).is_none() {
                    doc[key] = 0.into();
                }
            }
            assert!(policy.matches(&doc, true));
            for key in [
                "port",
                "mixed-port",
                "socks-port",
                "redir-port",
                "tproxy-port",
                "allow-lan",
                "ipv6",
                "bind-address",
            ] {
                let mut status = doc.clone();
                status.as_object_mut().unwrap().shift_remove(key);
                assert!(!policy.matches(&status, true), "{key}");
                status[key] = 18089.into();
                assert!(!policy.matches(&status, true), "{key}");
            }
        }
        Ok(())
    }
}
