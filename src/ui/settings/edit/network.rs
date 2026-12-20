use super::*;
use anyhow::Result;
use jetclash::runtime::config::{editor_section, network_section, yaml};
use serde_json::{Map, Value};
use std::net::{IpAddr, SocketAddr};

type Body = Map<String, Value>;
const POLICIES: [&str; 2] = ["nameserver-policy", "proxy-server-nameserver-policy"];

enum Kind {
    Flag(bool),
    Inheritable,
    Choice(Vec<(Label, Label)>),
    Text(Label),
    Lines(Label),
    Mapping,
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
                Inheritable,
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
                "default-nameserver",
                t(
                    "引导 DNS（IP 或 system，每行一个）",
                    "Bootstrap DNS (IP or system, one per line)",
                ),
                Lines("1.1.1.1"),
            ),
            Field(
                "fallback",
                t(
                    "备用 DNS（每行一个）",
                    "Fallback DNS servers (one per line)",
                ),
                Lines("tls://1.1.1.1"),
            ),
            Field(
                "direct-nameserver",
                t("直连 DNS（每行一个）", "Direct DNS servers (one per line)"),
                Lines("system"),
            ),
            Field(
                "direct-nameserver-follow-policy",
                t(
                    "直连 DNS 遵循解析策略",
                    "Apply DNS policies to direct connections",
                ),
                Inheritable,
            ),
            Field(
                "fake-ip-filter-mode",
                t("Fake IP 过滤模式", "Fake IP filter mode"),
                Choice(vec![
                    ("", automatic),
                    ("blacklist", t("黑名单", "Blacklist")),
                    ("whitelist", t("白名单", "Whitelist")),
                    ("rule", t("规则", "Rule")),
                ]),
            ),
            Field(
                "fake-ip-filter",
                t(
                    "Fake IP 过滤（每行一个域名或规则，[] 表示空列表）",
                    "Fake IP filter (one domain or rule per line, [] for an empty list)",
                ),
                Lines("+.lan"),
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
                Inheritable,
            ),
            Field(
                "use-system-hosts",
                t("使用系统 hosts", "Use system hosts"),
                Inheritable,
            ),
            Field(
                "prefer-h3",
                t("DoH 优先使用 HTTP/3", "Prefer HTTP/3 for DoH"),
                Inheritable,
            ),
            Field(
                "respect-rules",
                t("DNS 请求遵循路由规则", "Route DNS requests by rules"),
                Inheritable,
            ),
            Field(
                "proxy-server-nameserver",
                t(
                    "节点域名解析（遵循规则时必填，每行一个）",
                    "Proxy DNS servers (required for routing by rules, one per line)",
                ),
                Lines("1.1.1.1"),
            ),
            Field(
                "fallback-filter",
                t(
                    "备用 DNS 过滤条件 · YAML 映射",
                    "Fallback DNS filter · YAML mapping",
                ),
                Mapping,
            ),
            Field(
                "nameserver-policy",
                t(
                    "域名解析策略 · YAML 映射",
                    "DNS server policies · YAML mapping",
                ),
                Mapping,
            ),
            Field(
                "proxy-server-nameserver-policy",
                t(
                    "节点域名解析策略 · YAML 映射",
                    "Proxy DNS server policies · YAML mapping",
                ),
                Mapping,
            ),
            Field(
                "hosts",
                t("顶层 hosts · YAML 映射", "Top-level hosts · YAML mapping"),
                Mapping,
            ),
        ];
    }
    let mut fields = vec![
        Field(
            "mtu",
            t("最大传输单元 (MTU)", "Maximum transmission unit (MTU)"),
            Text(if tun::MANAGED {
                "1500 · 1280–9000"
            } else {
                automatic
            }),
        ),
        Field("auto-route", t("自动路由", "Automatic routing"), Flag(true)),
        Field(
            "dns-mode",
            t("TUN DNS 模式", "TUN DNS mode"),
            Choice(vec![
                ("", automatic),
                ("hijack", t("劫持", "Hijack")),
                ("native", t("原生", "Native")),
                ("disabled", t("禁用", "Disabled")),
            ]),
        ),
        Field(
            "device",
            t("设备名称", "Device name"),
            Text(if cfg!(target_os = "macos") {
                t(
                    "留空自动分配，或填 utun 加数字",
                    "Leave blank or enter utun followed by digits",
                )
            } else if cfg!(windows) {
                t(
                    "留空自动分配，或填 JetClash-1 等名称",
                    "Leave blank or enter a name such as JetClash-1",
                )
            } else {
                automatic
            }),
        ),
        Field(
            "strict-route",
            if cfg!(target_os = "macos") {
                t(
                    "严格路由（仅 Windows 生效）",
                    "Strict routing (Windows only)",
                )
            } else {
                t("严格路由", "Strict routing")
            },
            Flag(false),
        ),
        Field(
            "auto-detect-interface",
            t("自动选择出口网卡", "Detect outbound interface"),
            Flag(true),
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
            (_, Some(value)) if self.0 == "mtu" && value == 0 => String::new(),
            (_, None) => String::new(),
            (Kind::Choice(_), Some(Value::String(s))) => s.to_ascii_lowercase(),
            (Kind::Mapping, Some(value)) => yaml(value).unwrap_or_else(|_| value.to_string()),
            (Kind::Lines(_), Some(Value::Array(items)))
                if items.is_empty() && self.allows_empty_list() =>
            {
                "[]".into()
            }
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
            Kind::Inheritable => form.choice(
                self.0,
                self.1,
                text,
                vec![
                    ("", t("自动（继承）", "Auto (inherit)")),
                    ("true", t("开启", "On")),
                    ("false", t("关闭", "Off")),
                ],
            ),
            Kind::Choice(options) => form.choice(self.0, self.1, text, options.clone()),
            Kind::Text(hint) => form.field(self.0, self.1, text, hint),
            Kind::Lines(hint) => form.area(self.0, self.1, text, hint),
            Kind::Mapping => form.code(self.0, self.1, text, "yaml"),
        }
    }

    fn allows_empty_list(&self) -> bool {
        matches!(
            self.0,
            "nameserver"
                | "fallback"
                | "direct-nameserver"
                | "fake-ip-filter"
                | "proxy-server-nameserver"
        )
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
            Kind::Mapping => {
                let options = serde_saphyr::options! {
                    strict_booleans: true,
                    legacy_octal_numbers: true,
                    budget: serde_saphyr::budget! { max_documents: 1 },
                };
                serde_saphyr::from_str_with_options(text, options).map_err(|_| {
                    anyhow::anyhow!(
                        "{}: {}",
                        self.1,
                        t("请检查 YAML 映射。", "Check the YAML mapping.")
                    )
                })?
            }
            Kind::Lines(_) if text == "[]" && self.allows_empty_list() => Value::Array(vec![]),
            Kind::Lines(_) => Value::Array(
                text.lines()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(Value::from)
                    .collect(),
            ),
            Kind::Flag(_) | Kind::Inheritable => {
                Value::Bool(text.parse::<bool>().map_err(|_| {
                    anyhow::anyhow!("{}: {}", self.1, t("字段格式无效", "Invalid field format"))
                })?)
            }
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
    // Present hosts alongside the other fields only inside the editor.
    fn unpack(key: Label, source: &str) -> Result<(Body, Option<Body>)> {
        let (mut body, mut wrapper) = editor_section(source, key)?;
        if key == "dns" {
            ensure!(
                !body.keys().any(|name| name.eq_ignore_ascii_case("hosts")),
                "{}",
                t(
                    "请将 hosts 放在顶层，与 dns 并列。",
                    "Place hosts at the top level alongside dns."
                )
            );
            if let Some(hosts) = wrapper.as_mut().and_then(|root| root.shift_remove("hosts")) {
                body.insert("hosts".into(), hosts);
            }
        }
        Ok((body, wrapper))
    }

    fn load(key: Label, source: &str) -> Result<Self> {
        let (body, wrapper) = Self::unpack(key, source)?;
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
                Kind::Flag(_) | Kind::Inheritable => value.is_boolean(),
                Kind::Choice(options) => options.iter().any(|(s, _)| {
                    (!s.is_empty() || *id == "dns-mode")
                        && value.as_str().is_some_and(|v| v.eq_ignore_ascii_case(s))
                }),
                Kind::Text(_) if *id == "mtu" => value.as_u64().is_some_and(|v| {
                    v == 0
                        || if tun::MANAGED {
                            (1280..=9000).contains(&v)
                        } else {
                            (576..=65535).contains(&v)
                        }
                }),
                Kind::Text(_) => value.is_string(),
                Kind::Mapping => value.is_object(),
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

    fn update(&mut self, v: &Values) -> Result<()> {
        for field in &self.fields {
            let text = if matches!(field.2, Kind::Flag(_)) {
                if v.on(field.0) { "true" } else { "false" }
            } else {
                v.get(field.0)
            };
            field.update(&mut self.body, text)?;
        }
        Ok(())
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
        let original = Self::unpack(key, source)?.0;
        // Map equality ignores insertion order, but policy order can affect matching.
        fn policy_keys<'a>(body: &'a Body, key: &str) -> impl Iterator<Item = &'a String> {
            body.get(key)
                .and_then(Value::as_object)
                .into_iter()
                .flat_map(Body::keys)
        }
        if self.body == original
            && POLICIES
                .iter()
                .all(|key| policy_keys(&self.body, key).eq(policy_keys(&original, key)))
        {
            return Ok(source.into());
        }
        let mut body = self.body;
        if key == "dns"
            && let Some(hosts) = body.shift_remove("hosts")
        {
            self.wrapper
                .get_or_insert_with(Body::new)
                .insert("hosts".into(), hosts);
        }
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

#[cfg(any(target_os = "macos", target_os = "linux", windows))]
fn reset_label() -> Label {
    t(
        "替换不兼容的旧网卡设置",
        "Replace incompatible adapter settings",
    )
}

#[cfg(any(target_os = "macos", target_os = "linux", windows))]
fn managed_editor(n: &Network) -> (Editor, bool) {
    // The editor and the service validate the same settings. Never expose an
    // unchecked advanced YAML field to the elevated service. If migrating an
    // incompatible document, show the proposed replacement before consent.
    let (mut editor, reset) = if jetclash::runtime::config::tun_options(n).is_ok()
        && let Ok(editor) = Editor::load("tun", &n.tun_yaml)
    {
        (editor, false)
    } else {
        let mut editor =
            Editor::load("tun", &Network::default().tun_yaml).expect("built-in TUN settings");
        if let Ok((original, wrapper)) = network_section(&n.tun_yaml, "tun") {
            editor.wrapper = wrapper;
            if let Some(mtu) = original
                .get("mtu")
                .and_then(Value::as_u64)
                .filter(|v| (1280..=9000).contains(v))
            {
                editor.body.insert("mtu".into(), mtu.into());
            }
        }
        (editor, true)
    };
    if cfg!(target_os = "linux") {
        editor.fields.retain(|field| field.0 == "mtu");
    }
    (editor, reset)
}

#[cfg(any(target_os = "macos", target_os = "linux", windows))]
fn managed_form(mut form: Form, n: &Network) -> Form {
    let (editor, reset) = managed_editor(n);
    form = form.caption(if cfg!(target_os = "linux") {
        t(
            "JetClash 自动分配网卡、选择出口并管理临时路由和 DNS。MTU 默认为 1500。保存不会开启 TUN。",
            "JetClash assigns the adapter, selects the outbound interface and manages temporary routes and DNS. The default MTU is 1500. Saving leaves TUN off.",
        )
    } else {
        t(
            "DNS 设为自动时，仅在自动路由开启时设置系统 DNS。保存不会开启 TUN。",
            "Automatic DNS sets system DNS only when automatic routing is on. Saving leaves TUN off.",
        )
    });
    for field in &editor.fields {
        if field.0 == "device" {
            form = form.advanced();
        }
        form = field.add(form, &editor.body);
        if reset && field.0 == "mtu" {
            form = form.flag("reset-tun", reset_label(), false);
        }
    }
    form
}

#[cfg(any(target_os = "macos", target_os = "linux", windows))]
fn save_managed(n: &mut Network, v: &Values) -> Result<()> {
    let (mut editor, reset) = managed_editor(n);
    ensure!(!reset || v.on("reset-tun"), "{}", reset_label());
    editor.update(v)?;
    if editor.body.get("auto-route") == Some(&Value::Bool(false)) {
        ensure!(
            editor.body.get("strict-route") != Some(&Value::Bool(true)),
            "{}",
            t(
                "严格路由需要开启自动路由。",
                "Strict routing requires automatic routing."
            )
        );
    }
    let mut next = n.clone();
    next.tun_stack = v.get("stack").to_ascii_lowercase();
    let original = if reset { "" } else { &n.tun_yaml };
    let extra = editor.extra.clone();
    next.tun_yaml = editor.finish("tun", original, &extra)?;
    next.validate()?;
    jetclash::runtime::config::tun_options(&next)?;
    *n = next;
    Ok(())
}

pub(super) fn form(n: &Network, id: Label) -> Form {
    let (key, source) = section(n, id);
    let mut form = if key == "dns" {
        Form::new(t("DNS 覆写", "DNS override"), Icon::Split)
            .caption(t(
                "留空继承此订阅的设置。用 [] 清空列表，用 {} 清空映射。开启并保存即同意覆盖提供方的 DNS 解析策略。提供方更改策略时，覆写会暂停。",
                "Blank fields inherit this profile’s settings. Use [] to clear a list or {} to clear a mapping. Saving with the override on confirms you accept overriding the provider’s DNS resolver policies. The override pauses if those policies change.",
            ))
            .flag("enabled", t("仅为此订阅覆写 DNS", "Override DNS for this profile only"), n.dns_enabled)
    } else {
        Form::new(t("虚拟网卡配置", "TUN configuration"), Icon::Network)
            .caption(t(
                "保存不会开启虚拟网卡。启用 TUN 时会自动开启 DNS 解析。",
                "Saving keeps the current TUN state. TUN enables DNS resolution automatically.",
            ))
            .choice(
                "stack",
                t("协议栈", "Stack"),
                n.tun_stack.to_ascii_lowercase(),
                vec![
                    ("mixed", "Mixed"),
                    ("gvisor", "gVisor"),
                    ("system", "System"),
                    ("mips", "MIPS"),
                ],
            )
    };
    #[cfg(any(target_os = "macos", target_os = "linux", windows))]
    if key == "tun" {
        return managed_form(form, n);
    }
    let Ok(editor) = Editor::load(key, source) else {
        return form.caption(t("原配置无法载入，请修复或清空 YAML，保存后重新打开。开关和协议栈由应用管理。", "Repair or clear the original YAML, save and reopen. The app controls enable and stack."))
            .code("repair", t("修复配置 · YAML", "Repair configuration · YAML"), source, "yaml");
    };
    let split = editor
        .fields
        .partition_point(|field| !matches!(field.2, Kind::Mapping));
    let (basic, advanced) = editor.fields.split_at(split);
    for field in basic {
        form = field.add(form, &editor.body);
    }
    form = form.advanced();
    for field in advanced {
        form = field.add(form, &editor.body);
    }
    form.code(
        "config",
        t("其他字段 · YAML", "Additional fields · YAML"),
        editor.extra,
        "yaml",
    )
}

pub(super) fn save(n: &mut Network, id: Label, v: &Values) -> Result<()> {
    let (key, source) = section(n, id);
    #[cfg(any(target_os = "macos", target_os = "linux", windows))]
    if key == "tun" {
        return save_managed(n, v);
    }
    let result = match Editor::load(key, source) {
        Ok(mut editor) => {
            editor.update(v)?;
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
    if tun::MANAGED {
        return t(
            "TUN 的 MTU 请留空、填 0 或 1280–9000。",
            "Leave TUN MTU blank or enter 0 or 1280–9000.",
        );
    }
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
    if matches!(text, "system" | "dhcp://") || text.parse::<IpAddr>().is_ok() {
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

fn bootstrap_server(text: &str) -> bool {
    if !server(text) {
        return false;
    }
    if text == "system" || text.starts_with("system://") {
        return true;
    }
    let address = match text.split_once("://") {
        Some(("udp" | "tcp" | "tls" | "quic" | "http" | "https", rest)) => rest,
        Some(_) => return false,
        None => text,
    };
    let host = address.split(['/', '?', '#']).next().unwrap_or_default();
    host.parse::<IpAddr>().is_ok()
        || host.parse::<SocketAddr>().is_ok()
        || host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .is_some_and(|s| s.parse::<std::net::Ipv6Addr>().is_ok())
}

fn valid_host_target(value: &Value) -> bool {
    let targets = value
        .as_array()
        .map_or(std::slice::from_ref(value), Vec::as_slice);
    !targets.is_empty()
        && targets.iter().all(|item| {
            let Some(text) = item.as_str() else {
                return false;
            };
            if text.is_empty()
                || text.contains(char::is_whitespace)
                || text.contains(char::is_control)
            {
                return false;
            }
            if let Some((ip, zone)) = text.split_once('%') {
                return !zone.is_empty() && ip.parse::<std::net::Ipv6Addr>().is_ok();
            }
            text.parse::<IpAddr>().is_ok() || (targets.len() == 1 && !text.contains([':', '/']))
        })
}

fn validate_dns(body: &Body) -> Result<()> {
    ensure!(
        !body
            .get("default-nameserver")
            .is_some_and(|v| v.as_array().is_some_and(Vec::is_empty))
            && entries(body, "default-nameserver").all(bootstrap_server),
        "{}",
        t(
            "引导 DNS 需使用 IP 地址或 system，留空使用默认值。",
            "Use IP addresses or system for bootstrap DNS, or leave blank for defaults."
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
    for key in [
        "nameserver",
        "proxy-server-nameserver",
        "direct-nameserver",
        "fallback",
    ] {
        ensure!(
            entries(body, key).all(server),
            "{}: {}",
            key,
            t(
                "请检查 DNS 服务器地址、协议和端口，每行一个。",
                "Check DNS server addresses, protocols and ports. Enter one per line."
            )
        );
    }
    for policy in POLICIES
        .iter()
        .filter_map(|key| body.get(*key).and_then(Value::as_object))
    {
        ensure!(
            policy.values().all(|v| match v {
                Value::String(s) => s.is_empty() || server(s),
                Value::Array(items) => items.iter().all(|s| s.as_str().is_some_and(server)),
                _ => false,
            }),
            "{}",
            t(
                "解析策略的值需为 DNS 服务器地址或地址列表。",
                "Each DNS policy needs a server address or a list of addresses."
            )
        );
    }
    if let Some(Value::Object(hosts)) = body.get("hosts") {
        ensure!(
            hosts
                .iter()
                .all(|(name, value)| !name.trim().is_empty() && valid_host_target(value)),
            "{}",
            t(
                "hosts 的值需为 IP 地址、域名或 IP 地址列表。",
                "Each hosts entry needs an IP address, a hostname or a list of IP addresses."
            )
        );
    }
    if let Some(Value::Object(filter)) = body.get("fallback-filter") {
        for (key, value) in filter {
            let valid = match key.as_str() {
                "geoip" => value.is_boolean(),
                "geoip-code" => value.is_string(),
                "domain" | "geosite" | "ipcidr" => value.as_array().is_some_and(|items| {
                    items
                        .iter()
                        .all(|v| v.as_str().is_some_and(|s| key != "ipcidr" || cidr(s, None)))
                }),
                _ => true,
            };
            ensure!(
                valid,
                "fallback-filter.{key}: {}",
                t("字段格式无效", "Invalid field format")
            );
        }
    }
    if body
        .get("fake-ip-filter-mode")
        .and_then(Value::as_str)
        .is_some_and(|mode| mode.eq_ignore_ascii_case("rule"))
    {
        ensure!(
            entries(body, "fake-ip-filter").all(|s| {
                s.rsplit_once(',').is_some_and(|(rule, action)| {
                    !rule.trim().is_empty()
                        && ["fake-ip", "real-ip"]
                            .iter()
                            .any(|s| action.trim().eq_ignore_ascii_case(s))
                })
            }),
            "{}",
            t(
                "规则模式下请填写以 fake-ip 或 real-ip 结尾的规则，或输入 []。",
                "In rule mode, enter rules ending in fake-ip or real-ip, or enter []."
            )
        );
    }
    ensure!(
        body.get("respect-rules") != Some(&Value::Bool(true))
            || !body.contains_key("proxy-server-nameserver")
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

    #[cfg(any(target_os = "macos", target_os = "linux", windows))]
    fn submit(n: &mut Network, changes: &[(&str, &str)]) -> Result<()> {
        let v = super::form(n, "tun-config").test_values(changes);
        super::save(n, "tun-config", &v)
    }

    #[cfg(any(target_os = "macos", target_os = "linux", windows))]
    #[test]
    fn managed_editor_shares_service_limits_and_preserves_the_original_on_failure() -> Result<()> {
        use jetclash::runtime::config::tun_options;
        let mut n = Network {
            tun_yaml: "# keep\nmtu: 0\n".into(),
            ..Network::default()
        };
        submit(&mut n, &[("stack", "system"), ("mtu", "")])?;
        assert_eq!(n.tun_yaml, "# keep\nmtu: 0\n");
        assert!(!n.tun);
        for (input, expected) in [("1280", 1280), ("9000", 9000), ("0", 1500), ("", 1500)] {
            submit(&mut n, &[("stack", "gvisor"), ("mtu", input)])?;
            assert_eq!(tun_options(&n)?.mtu, expected);
        }
        let valid = n.clone();
        for mtu in ["100", "1279", "9001", "65536", "-1", "text"] {
            assert!(submit(&mut n, &[("stack", "mixed"), ("mtu", mtu)]).is_err());
            assert!(n == valid);
        }
        for yaml in ["tun: [", "tun: {file-descriptor: 9, mtu: 1350}\nnote: keep"] {
            n.tun_yaml = yaml.into();
            assert!(submit(&mut n, &[("mtu", "1350")]).is_err());
            assert_eq!(n.tun_yaml, yaml);
            submit(
                &mut n,
                &[("stack", "mixed"), ("mtu", "1350"), ("reset-tun", "true")],
            )?;
            assert!(!n.tun);
            assert_eq!(tun_options(&n)?.mtu, 1350);
            assert!(!n.tun_yaml.contains("file-descriptor"));
            if yaml.contains("note") {
                assert_eq!(
                    network_section(&n.tun_yaml, "tun")?.1.unwrap()["note"],
                    "keep"
                );
            }
        }
        Ok(())
    }

    #[cfg(any(target_os = "macos", windows))]
    #[test]
    fn native_adapter_form_round_trips_both_panels_and_rejects_invalid_changes() -> Result<()> {
        let original = "# comment\nnote: keep\ntun: {mtu: 0, dns-mode: NATIVE, dns-hijack: [], recvmsgx: false}";
        let mut n = Network {
            tun_yaml: original.into(),
            ..Network::default()
        };
        submit(&mut n, &[("stack", "mips")])?;
        assert_eq!(n.tun_yaml, original);
        assert_eq!(n.tun_stack, "mips");
        for mode in ["", "disabled", "native", "hijack"] {
            submit(
                &mut n,
                &[
                    ("device", "utun2048"),
                    ("strict-route", "true"),
                    ("auto-detect-interface", "false"),
                    ("dns-mode", mode),
                    ("dns-hijack", "tcp://any:53\nudp://[::1]:53"),
                    ("route-exclude-address", "192.0.2.0/24\n2001:db8::/32"),
                ],
            )?;
            let (body, wrapper) = network_section(&n.tun_yaml, "tun")?;
            assert_eq!(wrapper.unwrap()["note"], "keep");
            assert_eq!(body["device"], "utun2048");
            assert_eq!(body["strict-route"], true);
            assert_eq!(body["auto-detect-interface"], false);
            assert_eq!(
                body.get("dns-mode")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or(""),
                mode
            );
            assert_eq!(body["dns-hijack"][1], "udp://[::1]:53");
            assert_eq!(body["route-exclude-address"][0], "192.0.2.0/24");
            assert_eq!(body["recvmsgx"], false);
            assert!(!n.tun);
            let before = n.clone();
            submit(&mut n, &[])?;
            assert!(n == before);
        }
        let before = n.clone();
        for (key, value) in [
            ("auto-route", "false"),
            ("device", "../private"),
            ("dns-mode", "private"),
            ("dns-hijack", "tcp://private:0"),
            ("route-exclude-address", "192.0.2.1/24"),
            ("stack", "private"),
        ] {
            let err = submit(&mut n, &[(key, value)]).unwrap_err();
            assert!(!format!("{err:#}").contains("private"));
            assert!(n == before);
        }
        submit(
            &mut n,
            &[
                ("strict-route", "false"),
                ("auto-route", "false"),
                ("dns-hijack", ""),
                ("device", ""),
                ("route-exclude-address", ""),
                ("dns-mode", ""),
            ],
        )?;
        let body = network_section(&n.tun_yaml, "tun")?.0;
        assert_eq!(body["dns-hijack"], serde_json::json!([]));
        assert!(!body.contains_key("device") && !body.contains_key("dns-mode"));
        assert_eq!(body["auto-route"], false);
        assert!(!n.tun);
        Ok(())
    }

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
    fn dns_edits_preserve_omissions_empty_values_and_nested_types() -> Result<()> {
        for source in [
            "dns: {}\n",
            "dns: {nameserver: [], fallback: [], direct-nameserver: [], fake-ip-filter: [], nameserver-policy: {}, fallback-filter: {}}",
            r#"
note: untouched
dns:
  enable: false
  default-nameserver: [system, 'https://192.0.2.1/dns-query']
  direct-nameserver-follow-policy: false
  fake-ip-filter-mode: BLACKLIST
  fake-ip-range: ''
  nameserver-policy:
    '+.lan': system
    'geosite:example': ['tls://[2001:db8::1]:853', system]
    'empty.example': []
    'blank.example': ''
  fallback-filter:
    geoip: false
    geoip-code: ''
    ipcidr: []
    domain: [+.example]
    future: {nested: [1, false, null]}
  proxy-server-nameserver-policy: {example: system}
  unknown: {more: []}
"#,
        ] {
            assert_eq!(edit("dns", source, &[])?, source);
            let (mut expected, wrapper) = network_section(source, "dns")?;
            expected.insert("ipv6".into(), true.into());
            let changed = edit("dns", source, &[("ipv6", "true")])?;
            assert_eq!(network_section(&changed, "dns")?, (expected, wrapper));
        }
        Ok(())
    }

    #[test]
    fn dns_booleans_inherit_and_preserve_explicit_false() -> Result<()> {
        for key in [
            "ipv6",
            "direct-nameserver-follow-policy",
            "use-hosts",
            "use-system-hosts",
            "prefer-h3",
            "respect-rules",
        ] {
            let source = "proxy-server-nameserver: [system]";
            let off = edit("dns", source, &[(key, "false")])?;
            assert_eq!(network_section(&off, "dns")?.0[key], false, "{key}");
            let on = edit("dns", &off, &[(key, "true")])?;
            assert_eq!(network_section(&on, "dns")?.0[key], true);
            let inherited = edit("dns", &on, &[(key, "")])?;
            assert!(!network_section(&inherited, "dns")?.0.contains_key(key));
        }
        Ok(())
    }

    #[test]
    fn dns_hosts_are_root_only_and_preserve_siblings() -> Result<()> {
        for source in [
            "# flat\nfuture: {x: null}\nhosts: {local: localhost}",
            "dns: {future: {x: null}}\nhosts: {local: [localhost], lan: ['fe80::1%en0', '::1']}",
            "note: [keep]\ndns: {future: {x: null}}\nhosts: {local: localhost}",
            "future: {x: null}",
        ] {
            assert_eq!(edit("dns", source, &[])?, source);
            let changed = edit(
                "dns",
                source,
                &[("hosts", "local: [192.0.2.1, '::1']\nalias: local")],
            )?;
            let root: serde_json::Value = serde_saphyr::from_str(&changed)?;
            assert_eq!(root["hosts"]["local"][1], "::1");
            assert_eq!(root["hosts"]["alias"], "local");
            assert!(root["dns"].get("hosts").is_none());
            assert_eq!(root["dns"]["future"], serde_json::json!({"x": null}));
            if source.starts_with("note") {
                assert_eq!(root["note"][0], "keep");
            }
            let empty = edit("dns", &changed, &[("hosts", "{}")])?;
            assert_eq!(
                network_section(&empty, "dns")?.1.unwrap()["hosts"],
                serde_json::json!({})
            );
            let inherited = edit("dns", &empty, &[("hosts", "  ")])?;
            assert!(
                !network_section(&inherited, "dns")?
                    .1
                    .unwrap()
                    .contains_key("hosts")
            );
        }
        Ok(())
    }

    #[test]
    fn dns_policy_reordering_is_an_edit_even_when_values_match() -> Result<()> {
        for key in ["nameserver-policy", "proxy-server-nameserver-policy"] {
            let source = format!("{key}: {{a.example: system, b.example: system}}");
            let result = edit(
                "dns",
                &source,
                &[(key, "b.example: system\na.example: system")],
            )?;
            let (body, _) = network_section(&result, "dns")?;
            let policy = body[key].as_object().unwrap();
            assert_eq!(policy.keys().next().unwrap(), "b.example");
            let empty = edit("dns", &result, &[(key, "{}")])?;
            assert_eq!(
                network_section(&empty, "dns")?.0[key],
                serde_json::json!({})
            );
            let inherited = edit("dns", &empty, &[(key, "")])?;
            assert!(!network_section(&inherited, "dns")?.0.contains_key(key));
        }
        Ok(())
    }

    #[test]
    fn dns_servers_filters_and_mappings_round_trip() -> Result<()> {
        use serde_json::json;
        for (key, text, expected) in [
            (
                "default-nameserver",
                "system\n192.0.2.1:53\ntls://[2001:db8::1]:853\nhttps://192.0.2.2/dns-query",
                json!([
                    "system",
                    "192.0.2.1:53",
                    "tls://[2001:db8::1]:853",
                    "https://192.0.2.2/dns-query"
                ]),
            ),
            (
                "fallback",
                "tls://dns.example\nsystem",
                json!(["tls://dns.example", "system"]),
            ),
            (
                "direct-nameserver",
                "https://dns.example/dns-query#Proxy A",
                json!(["https://dns.example/dns-query#Proxy A"]),
            ),
            ("direct-nameserver-follow-policy", "true", json!(true)),
            ("fake-ip-filter-mode", "blacklist", json!("blacklist")),
            ("fake-ip-filter-mode", "whitelist", json!("whitelist")),
            (
                "fake-ip-filter",
                "+.lan\n*.example",
                json!(["+.lan", "*.example"]),
            ),
            ("fake-ip-filter", "[]", json!([])),
            (
                "nameserver-policy",
                "'+.lan': system\nexample: [192.0.2.1]",
                json!({"+.lan":"system", "example":["192.0.2.1"]}),
            ),
            (
                "fallback-filter",
                "geoip: true\ngeoip-code: CN\nipcidr: [192.0.2.0/24]\ngeosite: []\nfuture: {x: false}",
                json!({"geoip":true,"geoip-code":"CN","ipcidr":["192.0.2.0/24"],"geosite":[],"future":{"x":false}}),
            ),
        ] {
            let result = edit("dns", "", &[(key, text)])?;
            assert_eq!(network_section(&result, "dns")?.0[key], expected, "{key}");
            assert_eq!(edit("dns", &result, &[])?, result);
            assert!(!Editor::load("dns", &result)?.extra.contains(key));
        }
        let rules = edit(
            "dns",
            "",
            &[
                ("enhanced-mode", "fake-ip"),
                ("fake-ip-filter-mode", "rule"),
                ("fake-ip-filter", "DOMAIN-SUFFIX,lan,real-ip\nMATCH,fake-ip"),
            ],
        )?;
        assert_eq!(
            network_section(&rules, "dns")?.0["fake-ip-filter"][1],
            "MATCH,fake-ip"
        );
        let cleared = edit(
            "dns",
            &rules,
            &[("fake-ip-filter-mode", ""), ("fake-ip-filter", "")],
        )?;
        let (body, _) = network_section(&cleared, "dns")?;
        assert!(!body.contains_key("fake-ip-filter-mode") && !body.contains_key("fake-ip-filter"));
        Ok(())
    }

    #[test]
    fn optional_dns_dependencies_may_come_from_the_profile() -> Result<()> {
        let source = "enhanced-mode: fake-ip\nrespect-rules: true\nfake-ip-filter-mode: rule";
        assert_eq!(edit("dns", source, &[])?, source);
        assert!(edit("dns", source, &[("proxy-server-nameserver", "[]")]).is_err());
        Ok(())
    }

    #[test]
    fn local_dns_fields_require_strings_even_when_a_profile_would_coerce_them() -> Result<()> {
        let raw = "dns: {direct-nameserver: [true], fake-ip-filter: [00123], fallback-filter: {geoip-code: 001}}";
        let profile = jetclash::runtime::config::parse(raw)?;
        assert_eq!(profile["dns"]["direct-nameserver"][0], "true");
        assert_eq!(profile["dns"]["fake-ip-filter"][0], "00123");
        assert_eq!(profile["dns"]["fallback-filter"]["geoip-code"], "001");
        assert!(edit("dns", raw, &[]).is_err());
        let quoted = "dns: {direct-nameserver: ['true'], fake-ip-filter: ['00123'], fallback-filter: {geoip-code: '001'}}";
        let changed = edit("dns", quoted, &[("ipv6", "false")])?;
        let (body, _) = network_section(&changed, "dns")?;
        for key in ["direct-nameserver", "fake-ip-filter", "fallback-filter"] {
            assert_eq!(body[key], profile["dns"][key]);
        }
        Ok(())
    }

    #[test]
    fn dns_rejects_invalid_shapes_and_addresses_without_echoing_values() {
        for source in [
            "default-nameserver: []",
            "default-nameserver: [tls://private.example]",
            "default-nameserver: [dhcp://en0]",
            "fallback: system",
            "direct-nameserver: [true]",
            "direct-nameserver-follow-policy: 'false'",
            "fake-ip-filter-mode: rules",
            "fake-ip-filter: [123]",
            "fake-ip-filter-mode: rule\nfake-ip-filter: ['MATCH,private']",
            "fallback-filter: {geoip: 'true'}",
            "fallback-filter: {geoip-code: 1}",
            "fallback-filter: {domain: private}",
            "fallback-filter: {ipcidr: [192.0.2.1/33]}",
            "nameserver-policy: {private: null}",
            "nameserver-policy: {private: [false]}",
            "dns: {hosts: {private: localhost}}",
            "dns: {}\nhosts: [private]",
            "hosts: {private: null}",
            "hosts: null",
            "proxy-server-nameserver-policy: null",
        ] {
            let err = edit("dns", source, &[]).unwrap_err();
            assert!(!format!("{err:#}").contains("private"));
        }
        for (key, value) in [
            ("fallback", "private://dns.example"),
            ("direct-nameserver", "tls://private.example:0"),
            ("nameserver-policy", "private: ["),
            ("nameserver-policy", "private: {x: system}"),
            ("proxy-server-nameserver-policy", "private: [false]"),
            ("proxy-server-nameserver-policy", "private: private://dns"),
            ("hosts", "private: {x: system}"),
            ("hosts", "private: [false]"),
            ("hosts", "private: [alias, 192.0.2.1]"),
            ("hosts", "private: ''"),
            ("hosts", "private: []"),
            ("hosts", "private: ["),
            ("hosts", "null"),
            ("fallback-filter", "[private]"),
            ("fallback-filter", "geoip: true\n---\nprivate: true"),
        ] {
            let err = edit("dns", "", &[(key, value)]).unwrap_err();
            assert!(!format!("{err:#}").contains("private"));
        }
    }

    #[test]
    fn advanced_cannot_override_managed_fields_or_disclose_input() -> Result<()> {
        for (key, extra) in [
            ("tun", "Stack: system"),
            ("tun", "tun: {device: utun9}"),
            ("tun", "mtu: 1200"),
            ("dns", "enable: false"),
            ("dns", "enhanced-mode: redir-host"),
            ("dns", "fallback: [system]"),
            ("dns", "nameserver-policy: {}"),
            ("dns", "proxy-server-nameserver-policy: {}"),
            ("dns", "hosts: {private: localhost}"),
            ("dns", "Hosts: {}"),
            ("dns", "fallback-filter: {}"),
            ("dns", "key: [private"),
        ] {
            let err = Editor::load(key, "")?.finish(key, "", extra).unwrap_err();
            assert!(!format!("{err:#}").contains("private"));
        }
        let text =
            Editor::load("dns", "ipv6: false")?.finish("dns", "ipv6: false", "cache-size: 1024")?;
        assert_eq!(network_section(&text, "dns")?.0["cache-size"], 1024);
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
