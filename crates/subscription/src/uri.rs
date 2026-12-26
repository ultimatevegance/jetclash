//! Share URI decoding. Query keys are case-sensitive; a missing `=` differs
//! from an absent parameter, and `+` is literal (decodeURIComponent).
use base64::{Engine, engine::general_purpose::STANDARD};
use percent_encoding::percent_decode_str;
use serde_json::{Value as V, json};

mod shadowsocks;
mod vmess;

pub(super) fn decode(s: &str) -> String {
    if s.split('%').skip(1).any(|v| {
        !v.as_bytes()
            .get(..2)
            .is_some_and(|d| d.iter().all(u8::is_ascii_hexdigit))
    }) {
        return s.to_owned();
    }
    percent_decode_str(s)
        .decode_utf8()
        .map(|x| x.into_owned())
        .unwrap_or_else(|_| s.into())
}

pub(super) fn base64_text(s: &str) -> Option<String> {
    let mut b: Vec<_> = s
        .bytes()
        .filter(|c| !c.is_ascii_whitespace())
        .map(|c| match c {
            b'-' => b'+',
            b'_' => b'/',
            _ => c,
        })
        .collect();
    b.resize(b.len().next_multiple_of(4), b'=');
    let out = String::from_utf8(STANDARD.decode(b).ok()?).ok()?;
    if out
        .bytes()
        .any(|b| b.is_ascii_control() && !matches!(b, b'\r' | b'\t' | b'\n'))
    {
        return None;
    }
    Some(out.trim_start_matches('\u{feff}').into())
}

fn unpack(s: &str) -> String {
    base64_text(s).unwrap_or_else(|| s.to_owned())
}
fn split<'a>(s: &'a str, sep: &str) -> (&'a str, &'a str) {
    s.split_once(sep).unwrap_or((s, ""))
}
fn host(s: &str) -> &str {
    s.strip_prefix('[')
        .and_then(|x| x.strip_suffix(']'))
        .unwrap_or(s)
}
fn address(s: &str, default: Option<u16>) -> Option<(&str, u16)> {
    let (server, port) = if s.ends_with(']') || !s.contains(':') {
        (s, default?)
    } else {
        let (server, p) = s.rsplit_once(':')?;
        let p = p.trim();
        if !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        (server, p.parse().ok()?)
    };
    let server = host(server);
    (!server.is_empty()
        && !server.contains(['/', '?', '#', '@'])
        && !server.chars().any(char::is_whitespace)
        && port != 0)
        .then_some((server, port))
}

fn query(s: &str, normalized: bool) -> V {
    let mut out = json!({});
    for part in s.split('&') {
        let (key, val) = part
            .split_once('=')
            .map_or((part, V::Null), |(k, v)| (k, json!(decode(v))));
        let key = key.trim();
        if key.is_empty() {
            continue;
        }
        let key = if normalized {
            key.replace('_', "-")
        } else {
            key.to_owned()
        };
        out[key] = val;
    }
    out
}
fn nonblank(s: &str) -> bool {
    !s.trim().is_empty()
}
fn truth(s: &str) -> bool {
    s == "1" || s.eq_ignore_ascii_case("true")
}
fn flag(q: &V, k: &str) -> Option<bool> {
    let val = q.get(k)?.as_str().unwrap_or_default().trim();
    Some(val.is_empty() || truth(val))
}
fn integer(s: &str) -> Option<i64> {
    let s = s.trim_start();
    let digits = s.strip_prefix(['+', '-']).unwrap_or(s);
    let n = digits.bytes().take_while(u8::is_ascii_digit).count();
    s[..s.len() - digits.len() + n].parse().ok()
}
fn copy(p: &mut V, q: &V, keys: &[&str]) {
    for &k in keys {
        if !q[k].is_null() {
            p[k] = q[k].clone()
        }
    }
}
fn rename(p: &mut V, q: &V, keys: &[(&str, &str)]) {
    for &(k, to) in keys {
        if let Some(s) = q[k].as_str().filter(|v| !v.is_empty()) {
            p[to] = json!(s)
        }
    }
}
fn flags(p: &mut V, q: &V, keys: &[&str]) {
    for &k in keys {
        if let Some(val) = flag(q, k) {
            p[k] = json!(val)
        }
    }
}
fn numbers(p: &mut V, q: &V, keys: &[&str]) {
    for &k in keys {
        if let Some(n) = q[k].as_str().and_then(integer) {
            p[k] = json!(n)
        }
    }
}
fn csv(s: &str) -> V {
    json!(s.split(',').collect::<Vec<_>>())
}

fn cipher(s: &str) -> &str {
    match s {
        "chacha20-poly1305" => "chacha20-ietf-poly1305",
        "none"
        | "auto"
        | "dummy"
        | "aes-128-gcm"
        | "aes-192-gcm"
        | "aes-256-gcm"
        | "lea-128-gcm"
        | "lea-192-gcm"
        | "lea-256-gcm"
        | "aes-128-gcm-siv"
        | "aes-256-gcm-siv"
        | "2022-blake3-aes-128-gcm"
        | "2022-blake3-aes-256-gcm"
        | "aes-128-cfb"
        | "aes-192-cfb"
        | "aes-256-cfb"
        | "aes-128-ctr"
        | "aes-192-ctr"
        | "aes-256-ctr"
        | "chacha20"
        | "chacha20-ietf"
        | "chacha20-ietf-poly1305"
        | "2022-blake3-chacha20-poly1305"
        | "rabbit128-poly1305"
        | "xchacha20-ietf-poly1305"
        | "xchacha20"
        | "aegis-128l"
        | "aegis-256"
        | "aez-384"
        | "deoxys-ii-256-128"
        | "rc4-md5" => s,
        _ => "auto",
    }
}

pub(super) fn parse(line: &str) -> Option<V> {
    let (scheme, rest) = line.split_once("://")?;
    let (kind, label) = match scheme.to_ascii_lowercase().as_str() {
        "ss" => return shadowsocks::ss(rest),
        "ssr" => return shadowsocks::ssr(rest),
        "vmess" => return vmess::parse(rest),
        "http" | "https" => ("http", "HTTP"),
        "socks" | "socks5" => ("socks5", "SOCKS5"),
        "hy" | "hysteria" => ("hysteria", "Hysteria"),
        "hy2" | "hysteria2" => ("hysteria2", "Hysteria2"),
        "anytls" => ("anytls", "AnyTLS"),
        "tuic" => ("tuic", "TUIC"),
        "wireguard" | "wg" => ("wireguard", "WireGuard"),
        "trojan" => ("trojan", "Trojan"),
        "vless" => ("vless", "VLESS"),
        _ => return None,
    };
    let (main, fragment) = split(rest, "#");
    let (prefix, params) = split(main, "?");
    let shadow = kind == "vless" && !prefix.contains('@') && main.contains('?');
    let expanded;
    let prefix = if shadow {
        expanded = base64_text(prefix)?;
        &expanded
    } else {
        prefix
    };
    let (auth, addr) = prefix.split_once('@').unwrap_or(("", prefix));
    if matches!(kind, "vless" | "tuic" | "trojan" | "hysteria2") && !nonblank(auth) {
        return None;
    }
    let (server, port) = address(
        addr.strip_suffix('/').unwrap_or(addr),
        (kind != "vless").then_some(443),
    )?;
    let q = query(params, true);
    let decoded = decode(fragment);
    let name = if nonblank(&decoded) {
        decoded.trim().into()
    } else if kind == "vless"
        && let Some(n) = q["remarks"].as_str().or(q["remark"].as_str())
    {
        n.trim().into()
    } else {
        format!("{label} {server}:{port}")
    };
    let mut p = json!({"type":kind,"name":name,"server":server,"port":port});
    if !matches!(kind, "http" | "socks5" | "wireguard")
        && let Some(s) = q["alpn"].as_str().filter(|s| !s.is_empty())
    {
        if kind == "anytls" {
            let list: Vec<_> = s
                .split(',')
                .map(str::trim)
                .filter(|i| !i.is_empty())
                .collect();
            if !list.is_empty() {
                p["alpn"] = json!(list)
            }
        } else {
            p["alpn"] = csv(s)
        }
    }
    match kind {
        "http" | "socks5" => {
            if nonblank(auth) {
                let auth = decode(auth);
                if let Some((u, pw)) = auth.split_once(':') {
                    p["username"] = json!(u);
                    p["password"] = json!(pw)
                } else {
                    p["username"] = json!(auth)
                }
            }
            flags(&mut p, &q, &["tls", "skip-cert-verify"]);
            if kind == "socks5" {
                flags(&mut p, &q, &["udp"])
            }
            copy(&mut p, &q, &["fingerprint"]);
            if let Some(v) = q.get("ip-version") {
                p["ip-version"] = match v.as_str() {
                    Some("ipv4" | "ipv6" | "ipv4-prefer" | "ipv6-prefer") => v.clone(),
                    _ => json!("dual"),
                };
            }
        }
        "anytls" => {
            p["udp"] = json!(true);
            if nonblank(auth) {
                let auth = decode(auth);
                p["password"] = json!(auth.split_once(':').map_or(auth.as_str(), |(_, v)| v));
            }
            rename(
                &mut p,
                &q,
                &[
                    ("sni", "sni"),
                    ("hpkp", "fingerprint"),
                    ("fingerprint", "fingerprint"),
                    ("fp", "client-fingerprint"),
                    ("client-fingerprint", "client-fingerprint"),
                ],
            );
            if let Some(v) = flag(&q, "skip-cert-verify").or_else(|| flag(&q, "insecure")) {
                p["skip-cert-verify"] = json!(v)
            }
            flags(&mut p, &q, &["udp"]);
            numbers(
                &mut p,
                &q,
                &[
                    "idle-session-check-interval",
                    "idle-session-timeout",
                    "min-idle-session",
                ],
            );
        }
        "tuic" => {
            let (uuid, pw) = auth.split_once(':')?;
            p["uuid"] = json!(uuid);
            p["password"] = json!(decode(pw));
            copy(
                &mut p,
                &q,
                &[
                    "token",
                    "ip",
                    "udp-relay-mode",
                    "congestion-controller",
                    "sni",
                ],
            );
            flags(
                &mut p,
                &q,
                &["disable-sni", "reduce-rtt", "fast-open", "skip-cert-verify"],
            );
            if let Some(v) = flag(&q, "allow-insecure")
                .or_else(|| flag(&q, "allowInsecure"))
                .or_else(|| flag(&q, "insecure"))
            {
                p["skip-cert-verify"] = json!(v)
            }
            numbers(
                &mut p,
                &q,
                &[
                    "heartbeat-interval",
                    "request-timeout",
                    "max-udp-relay-packet-size",
                    "max-open-streams",
                ],
            );
        }
        "hysteria" | "hysteria2" => {
            rename(
                &mut p,
                &q,
                &[("peer", "sni"), ("sni", "sni"), ("mport", "ports")],
            );
            if let Some(v) = flag(&q, "insecure")
                .or_else(|| flag(&q, "allowInsecure"))
                .or_else(|| flag(&q, "allow-insecure"))
                .or_else(|| flag(&q, "skip-cert-verify"))
            {
                p["skip-cert-verify"] = json!(v)
            }
            if kind == "hysteria2" {
                p["password"] = json!(decode(auth));
                if q["obfs"] != "none" {
                    rename(&mut p, &q, &[("obfs", "obfs")])
                }
                rename(
                    &mut p,
                    &q,
                    &[
                        ("pinSHA256", "fingerprint"),
                        ("upmbps", "up"),
                        ("downmbps", "down"),
                    ],
                );
                copy(&mut p, &q, &["obfs-password"]);
                if let Some(v) = flag(&q, "fastopen") {
                    p["tfo"] = json!(v)
                }
            } else {
                p["protocol"] = json!("udp");
                rename(
                    &mut p,
                    &q,
                    &[
                        ("auth", "auth-str"),
                        ("obfsParam", "obfs"),
                        ("upmbps", "up"),
                        ("downmbps", "down"),
                        ("protocol", "protocol"),
                        ("ca", "ca"),
                        ("ca-str", "ca-str"),
                        ("fingerprint", "fingerprint"),
                    ],
                );
                copy(&mut p, &q, &["obfs"]);
                flags(&mut p, &q, &["fast-open", "disable-mtu-discovery"]);
                numbers(&mut p, &q, &["recv-window-conn", "recv-window"]);
            }
        }
        "wireguard" => wireguard(&mut p, &q, auth),
        "trojan" => {
            p["password"] = json!(decode(auth));
            rename(
                &mut p,
                &q,
                &[
                    ("fp", "fingerprint"),
                    ("fingerprint", "fingerprint"),
                    ("peer", "sni"),
                    ("sni", "sni"),
                    ("client-fingerprint", "client-fingerprint"),
                ],
            );
            if let Some(v) = flag(&q, "skip-cert-verify")
                .or_else(|| flag(&q, "allowInsecure"))
                .or_else(|| flag(&q, "allow-insecure"))
                .or_else(|| flag(&q, "insecure"))
            {
                p["skip-cert-verify"] = json!(v)
            }
            if let Some(enc) = q["encryption"].as_str()
                && let [_, method, password] = enc.split(';').collect::<Vec<_>>()[..]
            {
                p["ss-opts"] = json!({"enabled":true,"method":method,"password":password});
            }
            if let Some(net @ ("ws" | "grpc" | "h2" | "tcp")) = q["type"].as_str() {
                p["network"] = json!(net);
                if matches!(net, "ws" | "grpc") {
                    transport(&mut p, &q, net, false)
                }
            }
        }
        "vless" => vless(&mut p, &q, auth, shadow),
        _ => return None,
    }
    Some(p)
}

fn wireguard(p: &mut V, q: &V, auth: &str) {
    if nonblank(auth) {
        p["private-key"] = json!(decode(auth))
    }
    p["udp"] = json!(true);
    flags(p, q, &["udp", "remote-dns-resolve"]);
    numbers(p, q, &["mtu"]);
    rename(
        p,
        q,
        &[
            ("publickey", "public-key"),
            ("public-key", "public-key"),
            ("pre-shared-key", "pre-shared-key"),
        ],
    );
    copy(p, q, &["dialer-proxy"]);
    for key in ["address", "ip"] {
        if let Some(s) = q[key].as_str() {
            for ip in s.split(',').map(|v| host(split(v.trim(), "/").0)) {
                if let Ok(addr) = ip.parse::<std::net::IpAddr>() {
                    p[if addr.is_ipv4() { "ip" } else { "ipv6" }] = json!(ip);
                }
            }
        }
    }
    for key in ["allowed-ips", "dns"] {
        if let Some(s) = q[key].as_str().filter(|s| !s.is_empty()) {
            p[key] = csv(s)
        }
    }
    if let Some(s) = q["reserved"].as_str() {
        let reserved: Vec<_> = s.split(',').filter_map(integer).collect();
        if reserved.len() == 3 {
            p["reserved"] = json!(reserved)
        }
    }
}

fn vless(p: &mut V, q: &V, auth: &str, shadow: bool) {
    let uuid = if shadow {
        auth.split_once(':').map_or(auth, |(_, v)| v)
    } else {
        auth
    };
    p["uuid"] = json!(decode(uuid));
    if let Some(v) = q["encryption"].as_str() {
        p["encryption"] = json!(if v == "none" { "" } else { v })
    }
    let shadow_tls = shadow && q["tls"].as_str().is_some_and(truth);
    if shadow_tls
        || q["security"]
            .as_str()
            .is_some_and(|v| v != "none" && !v.is_empty())
    {
        p["tls"] = json!(true)
    }
    rename(
        p,
        q,
        &[
            ("peer", "servername"),
            ("sni", "servername"),
            ("fp", "client-fingerprint"),
        ],
    );
    if let Some(flow) = q["flow"].as_str()
        && !flow.eq_ignore_ascii_case("none")
        && !flow.starts_with('-')
        && !flow.is_empty()
        && flow.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        p["flow"] = json!(flow)
    }
    if let Some(v) = flag(q, "allowInsecure")
        .or_else(|| flag(q, "allow-insecure"))
        .or_else(|| flag(q, "insecure"))
        .or_else(|| flag(q, "skip-cert-verify"))
    {
        p["skip-cert-verify"] = json!(v)
    }
    if q["security"] == "reality" || shadow_tls && q["security"].is_null() {
        let mut opts = json!({});
        rename(&mut opts, q, &[("pbk", "public-key"), ("sid", "short-id")]);
        if opts != json!({}) {
            p["reality-opts"] = opts
        }
    }
    let net = if q["headerType"] == "http" {
        "http"
    } else {
        match q["type"].as_str() {
            Some("websocket" | "httpupgrade") => "ws",
            Some("sw") if shadow => "ws",
            Some("splithttp") => "xhttp",
            Some(s @ ("ws" | "http" | "grpc" | "h2" | "xhttp")) => s,
            _ => "tcp",
        }
    };
    p["network"] = json!(net);
    transport(p, q, net, q["type"] == "ws" || q["type"] == "httpupgrade");
    if p["tls"] == true && p["servername"].is_null() {
        let fallback = match net {
            "ws" => &p["ws-opts"]["headers"]["Host"],
            "http" => &p["http-opts"]["headers"]["Host"][0],
            "h2" => &p["h2-opts"]["host"],
            _ => return,
        };
        if !fallback.is_null() {
            p["servername"] = fallback.clone()
        }
    }
}

fn transport(p: &mut V, q: &V, net: &str, upgrade: bool) {
    let mut opts = json!({});
    let vless = p["type"] == "vless";
    let host = q["host"]
        .as_str()
        .or_else(|| if vless { q["obfsParam"].as_str() } else { None })
        .filter(|h| nonblank(h));
    let path = q["path"].as_str().filter(|s| nonblank(s));
    match net {
        "grpc" => {
            let service = q["serviceName"]
                .as_str()
                .or_else(|| q["service-name"].as_str())
                .filter(|s| nonblank(s))
                .or(path);
            if let Some(service) = service {
                opts["grpc-service-name"] = json!(service)
            }
        }
        "ws" => {
            if let Some(h) = host {
                let headers = if vless && q["obfsParam"].as_str().is_some_and(nonblank) {
                    serde_json::from_str(h).ok()
                } else {
                    None
                };
                opts["headers"] = headers.unwrap_or_else(|| json!({"Host":h}));
            }
            if let Some(path) = path {
                opts["path"] = json!(path)
            }
            if upgrade {
                opts["v2ray-http-upgrade"] = json!(true);
                opts["v2ray-http-upgrade-fast-open"] = json!(true)
            }
        }
        "http" => {
            if let Some(h) = host {
                opts["headers"] = json!({"Host":[h]})
            }
            if let Some(path) = path {
                opts["path"] = json!([path])
            }
        }
        "h2" | "xhttp" => {
            if let Some(h) = host {
                opts["host"] = json!(h)
            }
            if let Some(path) = path {
                opts["path"] = json!(path)
            }
            if net == "xhttp"
                && let Some(mode) = q["mode"].as_str().filter(|s| nonblank(s))
            {
                opts["mode"] = json!(mode)
            }
        }
        _ => return,
    }
    if opts != json!({}) {
        p[format!("{net}-opts")] = opts
    }
}
