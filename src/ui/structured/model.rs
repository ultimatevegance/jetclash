use super::*;
use jetclash::runtime::config;
use serde_json::{Value, json};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Section {
    Rules,
    Nodes,
    Groups,
}
use Section::*;

pub(super) const SECTIONS: [Section; 3] = [Rules, Nodes, Groups];
type Checked<T> = Result<T, &'static str>;

impl Section {
    fn key(self) -> &'static str {
        match self {
            Rules => "rules",
            Nodes => "proxies",
            Groups => "proxy-groups",
        }
    }

    pub(super) fn title(self) -> &'static str {
        match self {
            Rules => t("规则", "Rules"),
            Nodes => t("节点", "Proxies"),
            Groups => t("分组", "Groups"),
        }
    }

    pub(super) fn keys(self) -> &'static [&'static str] {
        match self {
            Rules => &["type", "payload", "target", "option"],
            Nodes => &[
                "name", "type", "server", "port", "username", "password", "cipher", "uuid",
            ],
            Groups => &["name", "type", "proxies", "use", "url", "interval"],
        }
    }

    pub(super) fn fields(self, item: Option<&Value>) -> Option<Vec<String>> {
        let mut fields = vec![String::new(); self.keys().len()];
        let Some(value) = item else {
            match self {
                Rules => {
                    fields[0] = "DOMAIN-SUFFIX".into();
                    fields[2] = "DIRECT".into();
                }
                Nodes => fields[1] = "socks5".into(),
                Groups => fields[1] = "select".into(),
            }
            return Some(fields);
        };
        if self == Rules {
            let rule = value.as_str()?;
            if rule.len() > 8192 || rule.contains(char::is_control) {
                return None;
            }
            return match rule.split(',').collect::<Vec<_>>().as_slice() {
                ["MATCH", target] => Some(vec![
                    "MATCH".into(),
                    String::new(),
                    target.to_string(),
                    String::new(),
                ]),
                [kind, payload, target, rest @ ..]
                    if simple(kind) && matches!(rest, [] | ["no-resolve"]) =>
                {
                    Some(vec![
                        kind.to_string(),
                        payload.to_string(),
                        target.to_string(),
                        rest.join(","),
                    ])
                }
                _ => None,
            };
        }
        let map = value.as_object()?;
        for (i, &key) in self.keys().iter().enumerate() {
            let Some(v) = map.get(key) else {
                if i <= 1 {
                    return None;
                }
                continue;
            };
            fields[i] = match (key, v) {
                ("proxies" | "use", Value::Array(items)) => {
                    let mut names = Vec::new();
                    for item in items {
                        let name = item.as_str()?;
                        if !clean(name) || name.trim() != name {
                            return None;
                        }
                        names.push(name);
                    }
                    names.join("\n")
                }
                ("proxies" | "use", _) => return None,
                ("port" | "interval" | "username" | "password" | "uuid", Value::Number(n)) => {
                    n.to_string()
                }
                ("username" | "password" | "uuid", Value::Bool(b)) => b.to_string(),
                (_, Value::String(s)) if !s.contains(char::is_control) => s.clone(),
                _ => return None,
            };
            if fields[i].len() > 65536 {
                return None;
            }
        }
        self.supports(&fields[1]).then_some(fields)
    }

    fn supports(self, kind: &str) -> bool {
        match self {
            Nodes => matches!(
                kind,
                "ss" | "ssr"
                    | "socks5"
                    | "http"
                    | "trojan"
                    | "vmess"
                    | "vless"
                    | "hysteria"
                    | "hysteria2"
                    | "tuic"
                    | "wireguard"
                    | "snell"
                    | "anytls"
                    | "mieru"
                    | "ssh"
            ),
            Groups => matches!(
                kind,
                "select" | "url-test" | "fallback" | "load-balance" | "relay"
            ),
            Rules => simple(kind) || kind == "MATCH",
        }
    }
}

fn simple(kind: &str) -> bool {
    matches!(
        kind,
        "DOMAIN"
            | "DOMAIN-SUFFIX"
            | "DOMAIN-KEYWORD"
            | "DOMAIN-WILDCARD"
            | "GEOSITE"
            | "GEOIP"
            | "IP-CIDR"
            | "IP-CIDR6"
            | "IP-ASN"
            | "SRC-IP-CIDR"
            | "SRC-PORT"
            | "DST-PORT"
            | "PROCESS-NAME"
            | "PROCESS-PATH"
            | "NETWORK"
            | "RULE-SET"
    )
}

fn clean(s: &str) -> bool {
    !s.trim().is_empty() && !s.contains(char::is_control)
}

fn valid_port(s: &str) -> bool {
    s.bytes().all(|b| b.is_ascii_digit()) && s.parse::<u16>().is_ok_and(|n| n > 0)
}

fn rule(fields: &[String]) -> Checked<Value> {
    let [kind, payload, target, option] = fields else {
        unreachable!()
    };
    let invalid = t(
        "请检查规则类型、条件、策略和选项。",
        "Check the rule type, condition, policy and option.",
    );
    if fields
        .iter()
        .any(|v| v.contains(',') || v.contains(char::is_control) || v.trim() != v)
        || !clean(target)
        || target.len() + 6 > 8192
    {
        return Err(invalid);
    }
    if kind == "MATCH" && payload.is_empty() && option.is_empty() {
        return Ok(Value::String(format!("MATCH,{target}")));
    }
    if !simple(kind) || !clean(payload) || !matches!(option.as_str(), "" | "no-resolve") {
        return Err(invalid);
    }
    let valid = match kind.as_str() {
        "IP-CIDR" | "IP-CIDR6" | "SRC-IP-CIDR" => {
            payload.split_once('/').is_some_and(|(addr, bits)| {
                let Ok(ip) = addr.parse::<std::net::IpAddr>() else {
                    return false;
                };
                (kind != "IP-CIDR6" || ip.is_ipv6())
                    && bits
                        .parse::<u8>()
                        .is_ok_and(|n| n <= if ip.is_ipv6() { 128 } else { 32 })
            })
        }
        "SRC-PORT" | "DST-PORT" => valid_port(payload),
        "NETWORK" => matches!(payload.as_str(), "TCP" | "UDP" | "tcp" | "udp"),
        "DOMAIN" | "DOMAIN-SUFFIX" => !payload.contains(char::is_whitespace),
        _ => true,
    };
    if !valid
        || (!option.is_empty()
            && !matches!(
                kind.as_str(),
                "GEOIP" | "IP-CIDR" | "IP-CIDR6" | "IP-ASN" | "RULE-SET"
            ))
    {
        return Err(invalid);
    }
    let result = fields[..if option.is_empty() { 3 } else { 4 }].join(",");
    if result.len() > 8192 {
        return Err(invalid);
    }
    Ok(Value::String(result))
}

// Parse with the runtime limits and the same profile scalar rules.
fn raw(yaml: &str) -> Option<Value> {
    let options = serde_saphyr::options! {
        budget:serde_saphyr::budget!{
            max_documents:1,
            max_total_scalar_bytes:32*1024*1024,
            max_recorded_anchor_bytes:16*1024*1024,
        },
    };
    jetclash_subscription::decode_profile_yaml(yaml.trim_start_matches('\u{feff}'), options).ok()
}

pub(super) struct Document(Value);

impl Document {
    pub(super) fn load(yaml: &str) -> Option<Self> {
        config::parse(yaml).ok()?;
        let root = raw(yaml)?;
        for section in SECTIONS {
            if root.as_object()?.iter().any(|(k, v)| {
                k.eq_ignore_ascii_case(section.key()) && (k != section.key() || !v.is_array())
            }) {
                return None;
            }
        }
        Some(Self(root))
    }

    pub(super) fn command(&self, previous: &Profile) -> Option<Command> {
        let mut next = previous.clone();
        // Keep explicit JSON numbers numeric. Re-emitting them as plain YAML
        // would reinterpret a numeric REALITY ID as a string on reload.
        let original = previous.yaml.trim_start_matches('\u{feff}');
        next.yaml = if serde_json::from_str::<serde::de::IgnoredAny>(original).is_ok() {
            serde_json::to_string_pretty(&self.0).ok()?
        } else {
            serde_saphyr::to_string(&self.0).ok()?
        }
        .into();
        next.validate().ok()?;
        if raw(&next.yaml)? != self.0 {
            return None;
        }
        config::parse(&next.yaml).ok()?;
        Some(Command::Edit {
            previous: Box::new(previous.clone()),
            profile: Box::new(next),
        })
    }

    pub(super) fn items(&self, section: Section) -> &[Value] {
        self.0
            .get(section.key())
            .and_then(Value::as_array)
            .map_or(&[], Vec::as_slice)
    }

    fn list(&mut self, section: Section) -> &mut Vec<Value> {
        self.0
            .as_object_mut()
            .unwrap()
            .entry(section.key())
            .or_insert_with(|| json!([]))
            .as_array_mut()
            .unwrap()
    }

    pub(super) fn remove(&mut self, s: Section, i: usize) -> bool {
        if self
            .items(s)
            .get(i)
            .is_none_or(|v| s.fields(Some(v)).is_none())
        {
            return false;
        }
        self.list(s).remove(i);
        true
    }

    pub(super) fn move_to(&mut self, s: Section, i: usize, to: usize) -> bool {
        if i.max(to) >= self.items(s).len() {
            return false;
        }
        self.list(s).swap(i, to);
        true
    }

    pub(super) fn put(
        &mut self,
        s: Section,
        index: Option<usize>,
        fields: &[String],
    ) -> Checked<usize> {
        let invalid = t(
            "无法安全编辑该条目，请使用 YAML。",
            "Use YAML to edit this entry safely.",
        );
        let old = match index {
            Some(i) => Some(self.items(s).get(i).ok_or(invalid)?),
            None => None,
        };
        let initial = s.fields(old).ok_or(invalid)?;
        if fields.len() != initial.len() || fields.iter().any(|f| f.len() > 65536) {
            return Err(invalid);
        }
        let value = if s == Rules {
            rule(fields)?
        } else {
            let name = fields[0].as_str();
            let kind = fields[1].as_str();
            if !clean(name)
                || name.trim() != name
                || name.contains(',')
                || matches!(
                    name,
                    "DIRECT"
                        | "REJECT"
                        | "REJECT-DROP"
                        | "PASS"
                        | "PASS-RULE"
                        | "COMPATIBLE"
                        | "GLOBAL"
                )
                || [Nodes, Groups].into_iter().any(|other| {
                    self.items(other).iter().enumerate().any(|(i, v)| {
                        (other != s || index != Some(i))
                            && v.get("name").and_then(Value::as_str) == Some(name)
                    })
                })
            {
                return Err(t(
                    "名称为空、重复或为保留名称。",
                    "Missing, duplicate or reserved name.",
                ));
            }
            if !s.supports(kind) {
                return Err(t(
                    "类型不受支持，请检查拼写或使用 YAML。",
                    "Unsupported type. Check spelling or use YAML.",
                ));
            }
            let mut value = old.cloned().unwrap_or_else(|| json!({}));
            for (i, &key) in s.keys().iter().enumerate() {
                let v = &fields[i];
                // Never rewrite a field merely because it was displayed.
                if old.is_some() && *v == initial[i] {
                    continue;
                }
                if v.is_empty() {
                    value.as_object_mut().unwrap().remove(key);
                    continue;
                }
                value[key] = match key {
                    "proxies" | "use" => {
                        let mut names = HashSet::new();
                        let members: Vec<_> = v.lines().map(str::trim).collect();
                        if members.iter().any(|&n| {
                            !clean(n) || (key == "proxies" && n == name) || !names.insert(n)
                        }) {
                            return Err(t(
                                "成员不能为空、重复或引用自身。",
                                "Empty, duplicate or self-referencing member.",
                            ));
                        }
                        json!(members)
                    }
                    "port" if valid_port(v) => json!(v.parse::<u16>().unwrap()),
                    "port" => return Err(t("端口范围：1–65535。", "Port must be 1–65535.")),
                    "interval" => json!(
                        v.parse::<u32>()
                            .ok()
                            .filter(|n| *n > 0)
                            .ok_or(t("间隔应为正整数。", "Interval must be positive."))?
                    ),
                    "url"
                        if !url::Url::parse(v).is_ok_and(|u| {
                            matches!(u.scheme(), "http" | "https") && u.has_host()
                        }) =>
                    {
                        return Err(t("请输入 HTTP(S) 地址。", "Enter an HTTP(S) URL."));
                    }
                    _ if v.contains(char::is_control) => return Err(invalid),
                    _ => Value::String(v.clone()),
                };
            }
            if s == Nodes {
                let server = &fields[2];
                if !valid_port(&fields[3])
                    || !clean(server)
                    || server.contains(char::is_whitespace)
                    || (server.parse::<std::net::IpAddr>().is_err()
                        && url::Host::parse(server).is_err())
                {
                    return Err(t("请检查服务器地址和端口。", "Check the server and port."));
                }
                if (matches!(kind, "ss" | "trojan") && fields[5].is_empty())
                    || (kind == "ss" && !clean(&fields[6]))
                    || (matches!(kind, "vmess" | "vless") && !clean(&fields[7]))
                {
                    return Err(t(
                        "请检查密码、加密方式或 UUID。",
                        "Check password, cipher or UUID.",
                    ));
                }
            } else if fields[2].lines().any(|n| n.trim() == name)
                || (fields[2].is_empty()
                    && fields[3].is_empty()
                    && ![
                        "include-all",
                        "include-all-proxies",
                        "include-all-providers",
                    ]
                    .iter()
                    .any(|&k| value[k] == true))
            {
                return Err(t(
                    "请指定成员或提供者，不能引用自身。",
                    "Specify members or providers without referencing this group.",
                ));
            }
            value
        };
        let list = self.list(s);
        let fallback = |v: &Value| v.as_str().is_some_and(|r| r.starts_with("MATCH,"));
        if s == Rules
            && fallback(&value)
            && list
                .iter()
                .enumerate()
                .any(|(i, v)| index != Some(i) && fallback(v))
        {
            return Err(t("已存在 MATCH 规则。", "A MATCH rule already exists."));
        }
        if let Some(i) = index {
            list[i] = value;
            Ok(i)
        } else if s == Rules
            && let Some(i) = list.iter().position(fallback)
        {
            list.insert(i, value);
            Ok(i)
        } else {
            list.push(value);
            Ok(list.len() - 1)
        }
    }
}

#[cfg(test)]
mod reality_tests {
    use super::{Command, Document, Nodes, Profile, Value};

    #[test]
    fn json_numeric_id_survives_structured_port_edit() {
        let json = r#"{"proxies":[{"name":"A","type":"vless","uuid":"test","server":"example.invalid","port":443,"reality-opts":{"short-id":1234}}]}"#;
        let mut doc = Document::load(json).unwrap();
        let mut fields = Nodes.fields(doc.items(Nodes).first()).unwrap();
        fields[3] = "8443".into();
        doc.put(Nodes, Some(0), &fields).unwrap();
        let Command::Edit { profile, .. } = doc.command(&Profile::local("test", json)).unwrap()
        else {
            panic!("expected profile edit")
        };
        let output = Document::load(&profile.yaml).unwrap();
        assert_eq!(output.0["proxies"][0]["port"], 8443);
        assert_eq!(output.0["proxies"][0]["reality-opts"]["short-id"], 1234);
    }

    #[test]
    fn reality_short_id_survives_structured_port_edit() {
        let yaml = "proxies: [{name: A, type: vless, uuid: test, server: example.invalid, port: 443, reality-opts: {short-id: 1234e123}}]";
        let mut doc = Document::load(yaml).unwrap();
        let mut fields = Nodes.fields(doc.items(Nodes).first()).unwrap();
        fields[3] = "8443".into();
        doc.put(Nodes, Some(0), &fields).unwrap();
        let Command::Edit { profile, .. } = doc.command(&Profile::local("test", yaml)).unwrap()
        else {
            panic!("expected profile edit")
        };
        let output: Value = serde_saphyr::from_str(&profile.yaml).unwrap();
        assert_eq!(output["proxies"][0]["port"], 8443);
        assert_eq!(output["proxies"][0]["reality-opts"]["short-id"], "1234e123");
    }
}
