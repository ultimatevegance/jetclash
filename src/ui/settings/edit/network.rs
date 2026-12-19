use super::*;
use anyhow::Result;
use jetclash::runtime::config::{network_section, yaml};
use serde_json::{Map, Value};
use std::net::{IpAddr, SocketAddr};

type Body = Map<String, Value>;

enum Kind {
    Flag(bool),
    Choice(Vec<(Label, Label)>),
    Text(Label),
    Lines(Label),
}

struct Field(Label, Label, Kind);

fn fields(key: Label) -> Vec<Field> {
    use Kind::*;
    let automatic = t("自动", "Automatic");
    if key == "dns" {
        return vec![
            Field(
                "enhanced-mode",
                t("DNS 增强模式", "DNS enhanced mode"),
                Choice(vec![
                    ("fake-ip", t("虚拟 IP (fake-ip)", "Fake IP (fake-ip)")),
                    (
                        "redir-host",
                        t("真实 IP (redir-host)", "Real IP (redir-host)"),
                    ),
                    ("", t("跟随订阅 YAML", "Follow profile YAML")),
                ]),
            ),
            Field(
                "ipv6",
                t("DNS 解析 IPv6", "Resolve IPv6 addresses"),
                Choice(vec![
                    ("", automatic),
                    ("true", t("开启", "On")),
                    ("false", t("关闭", "Off")),
                ]),
            ),
            Field(
                "nameserver",
                t(
                    "上游 DNS（每行一个）",
                    "Upstream DNS servers (one per line)",
                ),
                Lines("https://dns.alidns.com/dns-query"),
            ),
            Field(
                "fake-ip-range",
                t("Fake IP · IPv4 网段", "Fake IP · IPv4 range"),
                Text("198.18.0.1/16"),
            ),
            Field(
                "fake-ip-range6",
                t("Fake IP · IPv6 网段", "Fake IP · IPv6 range"),
                Text("fdfe:dcba:9876::1/64"),
            ),
            Field(
                "use-hosts",
                t("使用配置中的 hosts", "Use profile hosts"),
                Flag(true),
            ),
            Field(
                "use-system-hosts",
                t("使用系统 hosts", "Use system hosts"),
                Flag(true),
            ),
            Field(
                "prefer-h3",
                t("DoH 优先使用 HTTP/3", "Prefer HTTP/3 for DoH"),
                Flag(false),
            ),
            Field(
                "respect-rules",
                t("DNS 请求遵循路由规则", "Route DNS requests by rules"),
                Flag(false),
            ),
            Field(
                "proxy-server-nameserver",
                t(
                    "节点域名解析（遵循规则时必填，每行一个）",
                    "Proxy DNS servers (required for routing by rules, one per line)",
                ),
                Lines("1.1.1.1"),
            ),
        ];
    }
    let mut fields = vec![
        Field(
            "device",
            t("设备名称", "Device name"),
            Text(if cfg!(target_os = "macos") {
                t(
                    "留空自动分配，或填 utun 加数字",
                    "Leave blank or enter utun followed by digits",
                )
            } else {
                automatic
            }),
        ),
        Field("auto-route", t("自动路由", "Automatic routing"), Flag(true)),
        Field("strict-route", t("严格路由", "Strict routing"), Flag(false)),
        Field(
            "auto-detect-interface",
            t("自动选择出口网卡", "Detect outbound interface"),
            Flag(true),
        ),
        Field(
            "mtu",
            t("最大传输单元 (MTU)", "Maximum transmission unit (MTU)"),
            Text(automatic),
        ),
        Field(
            "dns-hijack",
            t(
                "DNS 劫持地址（每行一个，清空取消自定义劫持）",
                "DNS hijack addresses (one per line, clear to remove custom hijacks)",
            ),
            Lines("any:53\ntcp://any:53"),
        ),
        Field(
            "route-exclude-address",
            t(
                "排除网段（每行一个 IPv4 或 IPv6 CIDR）",
                "Excluded routes (one IPv4 or IPv6 CIDR per line)",
            ),
            Lines("192.168.0.0/16\nfc00::/7"),
        ),
    ];
    if cfg!(target_os = "linux") {
        fields.push(Field(
            "auto-redirect",
            t(
                "自动重定向（需开启自动路由）",
                "Auto redirect (requires automatic routing)",
            ),
            Flag(false),
        ));
    }
    fields
}

fn reserved(key: Label, name: &str, fields: &[Field]) -> bool {
    name.eq_ignore_ascii_case(key)
        || name.eq_ignore_ascii_case("enable")
        || (key == "tun" && name.eq_ignore_ascii_case("stack"))
        || fields.iter().any(|f| f.0.eq_ignore_ascii_case(name))
}

impl Field {
    fn initial(&self, body: &Body) -> String {
        let value = body.get(self.0);
        match (&self.2, value) {
            (Kind::Flag(default), _) => value
                .and_then(Value::as_bool)
                .unwrap_or(*default)
                .to_string(),
            (_, None) if self.0 == "dns-hijack" => "any:53".into(),
            (_, None) => String::new(),
            (_, Some(Value::String(s))) => s.clone(),
            (_, Some(Value::Array(items))) => items
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join("\n"),
            (_, Some(other)) => other.to_string(),
        }
    }

    fn add(&self, form: Form, body: &Body) -> Form {
        let text = self.initial(body);
        match &self.2 {
            Kind::Flag(_) => form.flag(self.0, self.1, text == "true"),
            Kind::Choice(options) => form.choice(self.0, self.1, text, options.clone()),
            Kind::Text(hint) => form.field(self.0, self.1, text, hint),
            Kind::Lines(hint) => form.area(self.0, self.1, text, hint),
        }
    }

    fn update(&self, body: &mut Body, text: &str) -> Result<()> {
        if text == self.initial(body) {
            return Ok(());
        }
        let text = text.trim();
        if text.is_empty() && self.0 != "dns-hijack" {
            body.shift_remove(self.0);
            return Ok(());
        }
        let value = match self.2 {
            Kind::Lines(_) => Value::Array(
                text.lines()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(Value::from)
                    .collect(),
            ),
            Kind::Flag(_) => Value::Bool(text == "true"),
            _ if self.0 == "ipv6" => Value::Bool(text == "true"),
            _ if self.0 == "mtu" => Value::from(
                text.parse::<u16>()
                    .map_err(|_| anyhow::anyhow!("{}", mtu_error()))?,
            ),
            _ => Value::from(text),
        };
        body.insert(self.0.into(), value);
        Ok(())
    }
}

struct Editor {
    body: Body,
    wrapper: Option<Body>,
    fields: Vec<Field>,
    extra: String,
}

impl Editor {
    fn load(key: Label, source: &str) -> Result<Self> {
        let (body, wrapper) = network_section(source, key)?;
        let fields = fields(key);
        let mut extra = body.clone();
        extra.retain(|k, _| !reserved(key, k, &fields));
        let extra = if extra.is_empty() {
            String::new()
        } else {
            yaml(&extra.into())?
        };
        let editor = Self {
            body,
            wrapper,
            fields,
            extra,
        };
        editor.validate(key)?;
        Ok(editor)
    }

    fn validate(&self, key: Label) -> Result<()> {
        for Field(id, name, kind) in &self.fields {
            let Some(value) = self.body.get(*id) else {
                continue;
            };
            let valid = match kind {
                Kind::Flag(_) => value.is_boolean(),
                Kind::Choice(_) if *id == "ipv6" => value.is_boolean(),
                Kind::Choice(options) => options.iter().any(|(s, _)| !s.is_empty() && value == *s),
                Kind::Text(_) if *id == "mtu" => value
                    .as_u64()
                    .is_some_and(|v| v == 0 || (576..=65535).contains(&v)),
                Kind::Text(_) => value.is_string(),
                Kind::Lines(_) => value
                    .as_array()
                    .is_some_and(|items| items.iter().all(Value::is_string)),
            };
            ensure!(
                valid,
                "{}: {}",
                name,
                if *id == "mtu" {
                    mtu_error()
                } else {
                    t("字段格式无效", "Invalid field format")
                }
            );
        }
        if key == "dns" {
            validate_dns(&self.body)
        } else {
            validate_tun(&self.body)
        }
    }

    fn finish(mut self, key: Label, source: &str, extra: &str) -> Result<String> {
        if self.extra.trim() != extra.trim() {
            let (other, wrapper) = network_section(extra, key).map_err(|_| {
                anyhow::anyhow!(
                    "{}",
                    t(
                        "请检查高级选项的 YAML 格式。",
                        "Check the advanced YAML syntax."
                    )
                )
            })?;
            ensure!(
                wrapper.is_none() && !other.keys().any(|k| reserved(key, k, &self.fields)),
                "{}",
                t(
                    "高级选项仅接受表单以外的字段，请勿添加外层键或开关。",
                    "Advanced YAML accepts only additional fields. Omit the section key and managed switches."
                )
            );
            self.body.retain(|k, _| reserved(key, k, &self.fields));
            self.body.extend(other);
        }
        self.validate(key)?;
        if self.body == network_section(source, key)?.0 {
            return Ok(source.into());
        }
        let mut body = self.body;
        if let Some(mut wrapper) = self.wrapper {
            wrapper.insert(key.into(), body.into());
            body = wrapper;
        }
        yaml(&body.into())
    }
}

fn section(n: &Network, id: Label) -> (Label, &str) {
    if id == "dns" {
        ("dns", &n.dns_yaml)
    } else {
        ("tun", &n.tun_yaml)
    }
}

pub(super) fn form(n: &Network, id: Label) -> Form {
    let (key, source) = section(n, id);
    let mut form = if key == "dns" {
        Form::new(t("DNS 覆写","DNS override"),Icon::Split)
            .caption(t("关闭覆写时使用订阅 DNS。跟随订阅且未指定增强模式时，开启 TUN 默认使用 fake-ip，关闭 TUN 默认使用 redir-host。", "With override off, profile DNS applies. If the profile has no mode, following it uses fake-ip with TUN and redir-host without TUN."))
            .flag("enabled",t("使用以下配置覆盖订阅 DNS","Override profile DNS"),n.dns_enabled)
    } else {
        Form::new(t("虚拟网卡配置", "TUN configuration"), Icon::Network)
            .caption(t(
                "保存不会开启虚拟网卡。启用 TUN 时会自动开启 DNS 解析。",
                "Saving keeps the current TUN state. TUN enables DNS resolution automatically.",
            ))
            .choice(
                "stack",
                t("协议栈", "Stack"),
                &n.tun_stack,
                vec![
                    ("mixed", "Mixed"),
                    ("gvisor", "gVisor"),
                    ("system", "System"),
                ],
            )
    };
    let Ok(editor) = Editor::load(key, source) else {
        return form.caption(t("原配置无法载入，请修复或清空 YAML，保存后重新打开。开关和协议栈由应用管理。", "Repair or clear the original YAML, save and reopen. The app controls enable and stack."))
            .code("repair", t("修复配置 · YAML", "Repair configuration · YAML"), source, "yaml");
    };
    for field in &editor.fields {
        form = field.add(form, &editor.body);
    }
    form.advanced().code(
        "config",
        t("其他字段 · YAML", "Additional fields · YAML"),
        editor.extra,
        "yaml",
    )
}

pub(super) fn save(n: &mut Network, id: Label, v: &Values) -> Result<()> {
    let (key, source) = section(n, id);
    let result = match Editor::load(key, source) {
        Ok(mut editor) => {
            for field in &editor.fields {
                if matches!(field.2, Kind::Flag(_)) {
                    field.update(
                        &mut editor.body,
                        if v.on(field.0) { "true" } else { "false" },
                    )?;
                } else {
                    field.update(&mut editor.body, v.get(field.0))?;
                }
            }
            editor.finish(key, source, v.get("config"))?
        }
        Err(_) => {
            let repaired = v.get("repair");
            network_section(repaired, key).map_err(|_| {
                anyhow::anyhow!(
                    "{}",
                    t(
                        "请检查 YAML 格式和缩进，配置必须是映射。",
                        "Check YAML syntax and indentation. Settings must be a mapping."
                    )
                )
            })?;
            Editor::load(key, repaired)?;
            repaired.to_owned()
        }
    };
    if key == "dns" {
        n.dns_enabled = v.on("enabled");
        n.dns_yaml = result;
    } else {
        n.tun_stack = v.get("stack").into();
        n.tun_yaml = result;
    }
    Ok(())
}

fn mtu_error() -> Label {
    t(
        "MTU 请留空、填 0 或 576–65535。",
        "Leave MTU blank or enter 0 or 576–65535.",
    )
}

fn cidr(text: &str, fake_v6: Option<bool>) -> bool {
    let Some((address, bits)) = text.split_once('/') else {
        return false;
    };
    let (Ok(address), Ok(bits)) = (address.parse::<IpAddr>(), bits.parse::<u8>()) else {
        return false;
    };
    let width = if address.is_ipv6() { 128 } else { 32 };
    // Mihomo reserves the first four addresses and requires space after them.
    fake_v6.map_or(bits <= width, |v6| {
        v6 == address.is_ipv6() && bits <= width - 3
    })
}

fn entries<'a>(body: &'a Body, key: &str) -> impl Iterator<Item = &'a str> {
    body.get(key)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
}

fn validate_tun(body: &Body) -> Result<()> {
    let device = body
        .get("device")
        .and_then(Value::as_str)
        .unwrap_or_default();
    ensure!(
        !device.contains(char::is_control),
        "{}",
        t(
            "设备名称不能含控制字符。",
            "Device names cannot contain control characters."
        )
    );
    if cfg!(target_os = "macos") && !device.is_empty() {
        ensure!(
            device
                .strip_prefix("utun")
                .is_some_and(|s| s.bytes().all(|b| b.is_ascii_digit()) && s.parse::<i16>().is_ok()),
            "{}",
            t(
                "macOS 设备名请留空或使用 utun 加数字，例如 utun8。",
                "On macOS, leave the device blank or use utun followed by digits, such as utun8."
            )
        );
    }
    if cfg!(target_os = "linux") {
        ensure!(
            body.get("auto-redirect") != Some(&Value::Bool(true))
                || body.get("auto-route") != Some(&Value::Bool(false)),
            "{}",
            t(
                "自动重定向需要开启自动路由。",
                "Auto redirect requires automatic routing."
            )
        );
    }
    for address in entries(body, "dns-hijack") {
        let address = address
            .strip_prefix("tcp://")
            .or_else(|| address.strip_prefix("udp://"))
            .unwrap_or(address);
        let valid = address.strip_prefix("any:").map_or_else(
            || address.parse::<SocketAddr>().is_ok_and(|s| s.port() != 0),
            |s| s.parse::<u16>().is_ok_and(|port| port != 0),
        );
        ensure!(
            valid,
            "{}",
            t(
                "DNS 劫持请使用 any:53、tcp://any:53 或 IP:端口。",
                "For DNS hijack use any:53, tcp://any:53 or IP:port."
            )
        );
    }
    ensure!(
        entries(body, "route-exclude-address").all(|s| cidr(s, None)),
        "{}",
        t(
            "排除网段需要 IPv4 或 IPv6 CIDR。",
            "Excluded routes require IPv4 or IPv6 CIDRs."
        )
    );
    Ok(())
}

fn server(text: &str) -> bool {
    if text == "system" || text.parse::<IpAddr>().is_ok() {
        return true;
    }
    let (scheme, rest) = text.split_once("://").unwrap_or(("udp", text));
    let host = rest.split('#').next().unwrap_or_default();
    if host.contains(char::is_whitespace) || host.contains(char::is_control) {
        return false;
    }
    match scheme {
        "system" => true,
        "rcode" => matches!(
            host,
            "success"
                | "format_error"
                | "server_failure"
                | "name_error"
                | "not_implemented"
                | "refused"
        ),
        "udp" | "tcp" | "tls" | "quic" | "http" | "https" | "dhcp" | "ts" | "tailscale" | "et"
        | "easytier" => {
            !host.starts_with('/')
                && url::Url::parse(&format!("{scheme}://{host}"))
                    .is_ok_and(|u| u.host().is_some() && u.port() != Some(0))
        }
        _ => false,
    }
}

fn validate_dns(body: &Body) -> Result<()> {
    ensure!(
        !body
            .get("nameserver")
            .is_some_and(|v| v.as_array().is_some_and(Vec::is_empty)),
        "{}",
        t(
            "请填写上游 DNS 或删除空的 nameserver 列表。",
            "Enter upstream DNS servers or remove the empty nameserver list."
        )
    );
    for (key, ipv6) in [("fake-ip-range", false), ("fake-ip-range6", true)] {
        if let Some(range) = body.get(key).and_then(Value::as_str) {
            ensure!(
                range.is_empty() || cidr(range, Some(ipv6)),
                "{}",
                t(
                    "请检查 Fake IP 地址族和 CIDR，网段至少需 8 个地址。",
                    "Check the Fake IP address family and CIDR. Each pool needs at least 8 addresses."
                )
            );
        }
    }
    for key in ["nameserver", "proxy-server-nameserver"] {
        ensure!(
            entries(body, key).all(server),
            "{}",
            t(
                "请检查 DNS 服务器地址、协议和端口，每行一个。",
                "Check DNS server addresses, protocols and ports. Enter one per line."
            )
        );
    }
    ensure!(
        body.get("respect-rules") != Some(&Value::Bool(true))
            || entries(body, "proxy-server-nameserver").next().is_some(),
        "{}",
        t(
            "遵循路由规则时请填写节点域名解析服务器。",
            "Enter proxy DNS servers when routing DNS by rules."
        )
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{Editor, Label, Network, Result, network_section};

    fn edit(key: Label, source: &str, changes: &[(&str, &str)]) -> Result<String> {
        let mut editor = Editor::load(key, source)?;
        for field in &editor.fields {
            let initial = field.initial(&editor.body);
            let text = changes
                .iter()
                .find(|(name, _)| *name == field.0)
                .map_or(initial.as_str(), |(_, text)| *text);
            field.update(&mut editor.body, text)?;
        }
        let extra = editor.extra.clone();
        editor.finish(key, source, &extra)
    }

    #[test]
    fn unchanged_preserves_original_text_and_missing_defaults() -> Result<()> {
        let n = Network::default();
        for (key, source) in [
            ("tun", n.tun_yaml.as_str()),
            ("dns", n.dns_yaml.as_str()),
            ("tun", "# custom\nmtu: 0\ninclude-interface: [en0]\n"),
            (
                "dns",
                "dns: {ipv6: false, nameserver-policy: {'+.lan': [system]}}\n",
            ),
            ("dns", ""),
        ] {
            assert_eq!(edit(key, source, &[])?, source);
        }
        Ok(())
    }

    #[test]
    fn tun_edits_keep_unknown_fields_and_wrapper() -> Result<()> {
        let source =
            "note: local\ntun: {enable: true, stack: system, gso: true, dns-hijack: [any:53]}";
        let text = edit(
            "tun",
            source,
            &[
                ("mtu", "1500"),
                ("auto-route", "false"),
                ("dns-hijack", ""),
                ("route-exclude-address", "10.0.0.0/8\nfc00::/7"),
            ],
        )?;
        let (body, wrapper) = network_section(&text, "tun")?;
        assert_eq!(wrapper.unwrap()["note"], "local");
        assert_eq!(body["mtu"], 1500);
        assert_eq!(body["auto-route"], false);
        assert_eq!(body["dns-hijack"], serde_json::json!([]));
        assert_eq!(body["route-exclude-address"][1], "fc00::/7");
        assert_eq!(body["gso"], true);
        assert!(!body.contains_key("strict-route"));
        assert!(Editor::load("tun", &text)?.extra.contains("gso"));
        Ok(())
    }

    #[test]
    fn dns_preserves_explicit_policies_and_can_clear_mode() -> Result<()> {
        let source = "dns: {enhanced-mode: fake-ip, nameserver-policy: {'+.lan': [system]}}";
        let text = edit(
            "dns",
            source,
            &[
                ("enhanced-mode", "redir-host"),
                ("ipv6", "false"),
                (
                    "nameserver",
                    "tls://1.1.1.1:853\nhttps://dns.example/dns-query#Proxy A&h3=true\n2001:db8::1",
                ),
            ],
        )?;
        let (body, _) = network_section(&text, "dns")?;
        assert_eq!(body["enhanced-mode"], "redir-host");
        assert_eq!(body["ipv6"], false);
        assert_eq!(body["nameserver-policy"]["+.lan"][0], "system");
        assert_eq!(body["nameserver"][2], "2001:db8::1");
        let cleared = edit("dns", &text, &[("enhanced-mode", ""), ("ipv6", "")])?;
        let (body, _) = network_section(&cleared, "dns")?;
        assert!(!body.contains_key("enhanced-mode") && !body.contains_key("ipv6"));
        Ok(())
    }

    #[test]
    fn advanced_cannot_override_managed_fields_or_disclose_input() -> Result<()> {
        for (key, extra) in [
            ("tun", "Stack: system"),
            ("tun", "tun: {device: utun9}"),
            ("tun", "mtu: 1200"),
            ("dns", "enable: false"),
            ("dns", "enhanced-mode: redir-host"),
            ("dns", "key: [private"),
        ] {
            let err = Editor::load(key, "")?.finish(key, "", extra).unwrap_err();
            assert!(!format!("{err:#}").contains("private"));
        }
        let text = Editor::load("dns", "ipv6: false")?.finish(
            "dns",
            "ipv6: false",
            "fallback: [system]",
        )?;
        assert_eq!(network_section(&text, "dns")?.0["fallback"][0], "system");
        assert!(Editor::load("tun", "tun: [").is_err());
        assert!(Editor::load("tun", "tun: {}").is_ok());
        Ok(())
    }

    #[test]
    fn compiled_form_honors_switches_and_profile_mode() -> Result<()> {
        use jetclash::{
            data::State,
            runtime::config::{Endpoints, compile},
        };
        let mut state = State::default();
        state.profiles[0].yaml =
            "dns: {enhanced-mode: redir-host, ipv6: true}\nrules: ['MATCH,DIRECT']".into();
        state.network.tun_yaml = edit(
            "tun",
            "tun: {enable: true, stack: system}",
            &[("mtu", "1400")],
        )?;
        state.network.dns_yaml = edit(
            "dns",
            "dns: {enable: false, enhanced-mode: fake-ip}",
            &[
                ("enhanced-mode", ""),
                ("ipv6", "false"),
                ("nameserver", "system"),
            ],
        )?;
        let endpoints = Endpoints {
            mixed: 8787,
            controller: 12345,
            secret: "test-only".into(),
        };
        let off = compile(&state, state.active(), &endpoints)?;
        assert_eq!(off["tun"]["enable"], false);
        assert_eq!(off["dns"]["ipv6"], true);
        state.network.tun = true;
        state.network.dns_enabled = true;
        let on = compile(&state, state.active(), &endpoints)?;
        assert_eq!(on["tun"]["stack"], "mixed");
        assert_eq!(on["tun"]["mtu"], 1400);
        assert_eq!(on["dns"]["enhanced-mode"], "redir-host");
        assert_eq!(on["dns"]["enable"], true);
        assert_eq!(on["dns"]["ipv6"], false);
        assert_eq!(on["dns"]["nameserver"][0], "system");
        Ok(())
    }

    #[test]
    fn invalid_fields_are_rejected_without_echoing_servers() {
        for (key, field, value) in [
            ("tun", "mtu", "65536"),
            ("tun", "mtu", "1"),
            ("tun", "dns-hijack", "any:0"),
            ("tun", "dns-hijack", "tcp://example.com:53"),
            ("tun", "route-exclude-address", "192.168.0.0/33"),
            ("dns", "fake-ip-range", "198.18.0.1/30"),
            ("dns", "fake-ip-range6", "198.18.0.1/16"),
            ("dns", "nameserver", "private://user:private@example.com"),
            ("dns", "respect-rules", "true"),
        ] {
            let err = edit(key, "", &[(field, value)]).unwrap_err();
            assert!(!format!("{err:#}").contains("private"));
        }
        if cfg!(target_os = "macos") {
            assert!(edit("tun", "", &[("device", "en0")]).is_err());
        }
        assert!(
            edit(
                "tun",
                "",
                &[
                    ("device", "utun9"),
                    ("dns-hijack", "tcp://any:53\nudp://[::]:53")
                ]
            )
            .is_ok()
        );
    }
}
