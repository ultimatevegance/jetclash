use super::*;

pub(super) fn ss(rest: &str) -> Option<V> {
    let (main, fragment) = split(rest, "#");
    let (main, params) = split(main, "?");
    let q = query(params, false);
    let main = if main.contains('@') {
        main.into()
    } else {
        unpack(main)
    };
    let (auth, addr) = main.rsplit_once('@')?;
    let (server, port) = address(split(addr, "/").0, None)?;
    let auth = unpack(auth);
    let decoded = decode(fragment);
    let name = if nonblank(&decoded) {
        decoded.trim().into()
    } else {
        format!("SS {server}:{port}")
    };
    let mut p = json!({"type":"ss","server":server,"port":port,"name":name,"cipher":"none"});
    if let Some((method, password)) = auth.split_once(':') {
        p["cipher"] = json!(cipher(method));
        p["password"] = json!(password);
    }
    if let Some(plugin) = q["plugin"].as_str().filter(|s| !s.is_empty()) {
        let mut parts = plugin.split(';');
        let plugin = parts.next()?;
        let mut raw = json!({});
        for part in parts {
            let (key, value) = split(part, "=");
            if !key.is_empty() {
                raw[key] = if value.is_empty() {
                    json!(true)
                } else {
                    json!(value)
                }
            }
        }
        let mut opts = json!({});
        match plugin {
            "simple-obfs" | "obfs-local" => {
                p["plugin"] = json!("obfs");
                if !raw["obfs"].is_null() {
                    opts["mode"] = raw["obfs"].clone()
                }
                rename(&mut opts, &raw, &[("obfs-host", "host")]);
            }
            "v2ray-plugin" => {
                p["plugin"] = json!("v2ray-plugin");
                opts["mode"] = json!("websocket");
                rename(
                    &mut opts,
                    &raw,
                    &[("host", "host"), ("obfs-host", "host"), ("path", "path")],
                );
                copy(&mut opts, &raw, &["tls"]);
            }
            _ => return None,
        }
        p["plugin-opts"] = opts;
    } else if let Some(opts) = q["v2ray-plugin"].as_str().filter(|s| !s.is_empty()) {
        p["plugin"] = json!("v2ray-plugin");
        p["plugin-opts"] = serde_json::from_str(&unpack(opts)).unwrap_or_else(|_| json!({}));
    }
    for (key, out) in [("uot", "udp-over-tcp"), ("tfo", "tfo")] {
        if flag(&q, key) == Some(true) {
            p[out] = json!(true)
        }
    }
    Some(p)
}

pub(super) fn ssr(rest: &str) -> Option<V> {
    let line = unpack(rest);
    let i = line.find(":origin").or_else(|| line.find(":auth_"))?;
    let (server, port) = address(&line[..i], None)?;
    let (main, params) = split(&line[i + 1..], "/?");
    let mut items = main.split(':');
    let protocol = items.next()?;
    let method = cipher(items.next()?);
    let obfs = items.next()?;
    let password = unpack(items.next()?);
    let q = query(params, false);
    let param = |key: &str| {
        q[key]
            .as_str()
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(unpack)
    };
    let name = param("remarks").unwrap_or_else(|| server.into());
    let mut p = json!({"type":"ssr","server":server,"port":port,"name":name.trim(),"protocol":protocol,"cipher":method,"obfs":obfs,"password":password});
    for (key, out) in [
        ("protoparam", "protocol-param"),
        ("obfsparam", "obfs-param"),
    ] {
        if let Some(v) = param(key).filter(|s| nonblank(s)) {
            p[out] = json!(v.replace(char::is_whitespace, ""))
        }
    }
    Some(p)
}
