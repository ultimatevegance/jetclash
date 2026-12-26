use super::*;

fn shadowrocket(raw: &str) -> Option<V> {
    let (prefix, addons) = raw.split_once('?')?;
    let content = unpack(prefix.strip_suffix('/').unwrap_or(prefix));
    let (auth, addr) = content.split_once('@')?;
    let (method, uuid) = auth.split_once(':')?;
    let (server, port) = address(addr, None)?;
    let mut q = query(addons, false);
    for val in q.as_object_mut()?.values_mut() {
        if val.is_null() {
            *val = json!(true)
        } else if let Some(s) = val.as_str()
            && s.contains(',')
        {
            *val = csv(s)
        }
    }
    q["scy"] = json!(method);
    q["id"] = json!(uuid);
    q["port"] = json!(port);
    q["add"] = json!(server);
    Some(q)
}

fn unquote(s: &str) -> Option<&str> {
    s.strip_prefix('"')?.strip_suffix('"')
}

fn quantumult(content: &str) -> Option<V> {
    let parts: Vec<_> = content.split(',').map(str::trim).collect();
    let [first, server, port, method, id, ..] = parts.as_slice() else {
        return None;
    };
    let name = split(first, "=").0.trim();
    let port = port.parse::<u16>().ok().filter(|n| *n > 0)?;
    let mut q = json!({});
    for part in &parts {
        if let Some((k, v)) = part.split_once('=') {
            q[k.trim()] = json!(v.trim())
        }
    }
    let mut p = json!({"type":"vmess","name":name,"port":port,"server":host(server),"cipher":cipher(method),"uuid":unquote(id).unwrap_or_default(),"tls":q["obfs"]=="wss"});
    for (k, out) in [
        ("udp-relay", "udp"),
        ("fast-open", "tfo"),
        ("tls-verification", "skip-cert-verify"),
    ] {
        if let Some(s) = q[k].as_str() {
            p[out] = json!(truth(s) ^ (k == "tls-verification"))
        }
    }
    if let Some(obfs) = q["obfs"].as_str() {
        if !matches!(obfs, "ws" | "wss") {
            return None;
        }
        let path = q["obfs-path"]
            .as_str()
            .and_then(unquote)
            .filter(|s| !s.is_empty())
            .unwrap_or("/");
        let header = q["obfs-header"]
            .as_str()
            .and_then(|s| s.split_once("Host:"))
            .map(|(_, h)| {
                h.trim_start()
                    .split(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '.')
                    .next()
                    .unwrap_or_default()
            })
            .unwrap_or_default();
        p["network"] = json!("ws");
        p["ws-opts"] = json!({"path":path,"headers":{"Host":header}});
    }
    Some(p)
}

fn string(v: &V) -> String {
    v.as_str()
        .map(str::to_owned)
        .unwrap_or_else(|| v.to_string())
}
fn first(v: &V) -> Option<String> {
    let v = if v.is_array() { v.get(0)? } else { v };
    (!v.is_null()).then(|| string(v)).filter(|s| nonblank(s))
}
fn strings(v: &V) -> Vec<String> {
    match v.as_array() {
        Some(a) => a
            .iter()
            .map(|x| string(x).trim().to_owned())
            .filter(|s| !s.is_empty())
            .collect(),
        None => first(v).into_iter().collect(),
    }
}

pub(super) fn parse(raw: &str) -> Option<V> {
    let decoded = unpack(raw);
    if decoded
        .split('=')
        .skip(1)
        .any(|s| s.trim_start().starts_with("vmess"))
    {
        return quantumult(&decoded);
    }
    let q: V = serde_json::from_str(&decoded)
        .ok()
        .or_else(|| shadowrocket(raw))?;
    let server = host(q["add"].as_str()?);
    let port = string(&q["port"])
        .trim()
        .parse::<u16>()
        .ok()
        .filter(|n| *n != 0)?;
    let name = ["ps", "remarks", "remark"]
        .into_iter()
        .find_map(|k| q[k].as_str())
        .map(|s| s.trim().to_owned())
        .unwrap_or_else(|| format!("VMess {server}:{port}"));
    let tls = matches!(q["tls"].as_str(), Some("tls" | "true" | "1"))
        || q["tls"] == true
        || q["tls"] == 1;
    let mut p = json!({"type":"vmess","name":name,"server":server,"port":port,"tls":tls,"cipher":cipher(q["scy"].as_str().unwrap_or("auto"))});
    if let Some(uuid) = q.get("id") {
        p["uuid"] = uuid.clone()
    }
    if !q["verify_cert"].is_null() {
        p["skip-cert-verify"] = json!(!truth(&string(&q["verify_cert"])))
    } else if let Some(val) = ["allowInsecure", "insecure", "skip-cert-verify"]
        .into_iter()
        .find_map(|k| q.get(k).filter(|v| !v.is_null()))
    {
        p["skip-cert-verify"] = json!(val == true || val == 1 || truth(&string(val)))
    }
    rename(&mut p, &q, &[("fp", "client-fingerprint")]);
    let alpn = strings(&q["alpn"]);
    if !alpn.is_empty() {
        let list: Vec<_> = alpn
            .into_iter()
            .flat_map(|s| {
                s.split(',')
                    .map(str::trim)
                    .filter(|i| !i.is_empty())
                    .map(str::to_owned)
                    .collect::<Vec<_>>()
            })
            .collect();
        if !list.is_empty() {
            p["alpn"] = json!(list)
        }
    }
    let aid = if q["aid"].is_null() {
        &q["alterId"]
    } else {
        &q["aid"]
    };
    p["alterId"] = if aid.is_null() {
        json!(0)
    } else {
        json!(integer(&string(aid)))
    };
    if tls {
        rename(&mut p, &q, &[("sni", "servername")])
    }
    let net = if q["net"] == "ws" || q["obfs"] == "websocket" {
        "ws"
    } else if q["net"] == "http" || q["obfs"] == "http" || q["type"] == "http" {
        "http"
    } else {
        match q["net"].as_str() {
            Some("httpupgrade") => "ws",
            Some(v @ ("grpc" | "h2")) => v,
            _ => return Some(p),
        }
    };
    let upgrade = q["net"] == "httpupgrade" && q["obfs"] != "websocket";
    let mut hosts = if q["host"].is_null() {
        q["obfsParam"].clone()
    } else {
        q["host"].clone()
    };
    if let Some(s) = hosts.as_str()
        && let Ok(v) = serde_json::from_str::<V>(s)
        && !v["Host"].is_null()
    {
        hosts = v["Host"].clone()
    }
    let host = first(&hosts);
    let path =
        first(&q["path"]).or_else(|| (net == "grpc").then(|| first(&q["serviceName"])).flatten());
    if net != "http" && host.is_none() && path.is_none() && !upgrade {
        return Some(p);
    }
    p["network"] = json!(net);
    if tls
        && p["servername"].is_null()
        && let Some(h) = &host
    {
        p["servername"] = json!(h)
    }
    if net == "http" {
        let hosts = strings(&hosts);
        let mut paths = strings(&q["path"]);
        if paths.is_empty() {
            paths.push("/".into())
        }
        p["http-opts"] = json!({"path":paths});
        if !hosts.is_empty() {
            p["http-opts"]["headers"] = json!({"Host":hosts})
        }
    } else {
        transport(&mut p, &json!({"host":host,"path":path}), net, upgrade);
    }
    Some(p)
}
