//! Pure Verge 2.5.3 conversion. No filesystem access, downloads, script
//! execution, credential lookup, or changes to the currently running core.
use crate::data::{
    Appearance, MAX_PROFILE, Mode, Network, Preferences, Profile, Source, State, web_url,
};
use anyhow::{Result, ensure};
use jetclash_backup::VergeData;
use jetclash_enhance::Enhancement;
use jetclash_subscription::Usage;
use serde_json::{Map, Value};
use std::collections::{BTreeMap, HashMap, HashSet};

mod providers;
pub(crate) use providers::{PausedProviders, Timers};

#[derive(Default)]
struct Report(Vec<String>);

impl Report {
    // Never include parser errors, filenames, user-supplied labels or addresses.
    fn warn(&mut self, message: &'static str) {
        if !self.0.iter().any(|s| s == message) {
            self.0.push(message.into());
        }
    }
}

fn text(v: &Value) -> Option<&str> {
    v.as_str()
        .filter(|s| !s.trim().is_empty() && !s.contains(char::is_control))
}

fn address(v: &Value) -> Option<&str> {
    text(v).filter(|s| {
        s.len() <= 65536 && !s.contains('\\') && s.contains("://") && web_url(s).is_ok()
    })
}

fn mapping(s: &str) -> Option<Map<String, Value>> {
    decode_mapping(s, false)
}

fn decode_mapping(s: &str, proxy_edits: bool) -> Option<Map<String, Value>> {
    let options = serde_saphyr::options! {
        budget: serde_saphyr::budget! {
            max_depth: 64, max_documents: 1, max_nodes: 300_000,
            max_total_scalar_bytes: MAX_PROFILE as usize,
            max_recorded_anchor_bytes: MAX_PROFILE as usize,
        },
    };
    let decode = if proxy_edits {
        jetclash_subscription::decode_proxy_edits_yaml
    } else {
        jetclash_subscription::decode_profile_yaml
    };
    match decode(s.trim_start_matches('\u{feff}'), options).ok()? {
        Value::Object(map) => Some(map),
        _ => None,
    }
}

fn yaml(map: &Map<String, Value>) -> Result<String> {
    serde_saphyr::to_string(map)
        .map_err(|_| anyhow::anyhow!(msgid!("Could not convert profile configuration")))
}

// Remove application-owned fields from both profile and merge documents.
// Outbound node authentication belongs to the subscription and is preserved.
fn clean(map: &mut Map<String, Value>, report: &mut Report, paused: &mut Timers) -> bool {
    let before = map.len();
    map.retain(|key, _| {
        let key = key.to_ascii_lowercase().replace('_', "-");
        !key.starts_with("external-controller")
            && !key.starts_with("webdav-")
            && !matches!(
                key.as_str(),
                "secret"
                    | "authentication"
                    | "users"
                    | "private-key"
                    | "certificate"
                    | "tls"
                    | "listeners"
                    | "inbounds"
                    | "inbound-providers"
                    | "tunnels"
                    | "ss-config"
                    | "vmess-config"
                    | "tuic-server"
                    | "port"
                    | "mixed-port"
                    | "socks-port"
                    | "redir-port"
                    | "tproxy-port"
                    | "allow-lan"
                    | "bind-address"
                    | "tun"
                    | "iptables"
                    | "external-doh-server"
                    | "mcp"
                    | "auto-update"
                    | "geo-auto-update"
                    | "external-ui-url"
            )
    });
    let mut changed = map.len() != before;
    let mut timers = false;
    let mut ordinal = 0;
    for (key, value) in map {
        if key.eq_ignore_ascii_case("dns")
            && let Some(dns) = value.as_object_mut()
        {
            let old = dns.len();
            dns.retain(|k, _| !k.eq_ignore_ascii_case("listen"));
            changed |= old != dns.len();
        }
        if (key.eq_ignore_ascii_case("proxy-providers")
            || key.eq_ignore_ascii_case("rule-providers"))
            && let Some(providers) = value.as_object_mut()
        {
            for provider in providers.values_mut().filter_map(Value::as_object_mut) {
                ordinal += 1;
                let mut seconds = 0;
                let mut health = false;
                if provider
                    .get("type")
                    .and_then(text)
                    .is_some_and(|ty| ty.eq_ignore_ascii_case("http"))
                {
                    report.warn(msgid!("Remote providers were kept. Starting the core manually may download missing data."));
                }
                if let Some(interval) = provider.get_mut("interval")
                    && interval.as_u64() != Some(0)
                {
                    seconds = interval
                        .as_u64()
                        .filter(|n| *n <= providers::MAX_SECONDS)
                        .unwrap_or(0);
                    *interval = 0.into();
                    timers = true;
                }
                if let Some(check) = provider
                    .get_mut("health-check")
                    .and_then(Value::as_object_mut)
                    && check.get("enable").is_some_and(|v| v != false)
                {
                    health = check["enable"] == true;
                    check.insert("enable".into(), false.into());
                    timers = true;
                }
                if seconds != 0 || health {
                    paused.push((ordinal, seconds, health));
                }
            }
        }
    }
    if changed {
        report.warn(msgid!("Removed service authentication, listener, or system takeover fields from profiles or merge files."));
    }
    if timers {
        report.warn(msgid!(
            "Disabled scheduled updates and periodic health checks for providers."
        ));
    }
    changed || timers
}

// JetClash's chain override replaces *every* dialer link. Only promote a
// complete, unambiguous path. A forest, cycle or group reference stays in YAML.
fn chain<'a>(nodes: impl Iterator<Item = &'a Value>, report: &mut Report) -> Option<Vec<String>> {
    let mut names = HashSet::new();
    let mut edges = HashMap::new();
    let mut targets = HashSet::new();
    let mut valid = true;
    let mut linked = false;
    for node in nodes {
        linked |= node.get("dialer-proxy").is_some();
        let Some(name) = text(&node["name"]) else {
            valid = false;
            continue;
        };
        valid &= names.insert(name);
        if let Some(link) = node.get("dialer-proxy") {
            let Some(parent) = text(link) else {
                valid = false;
                continue;
            };
            valid &= edges.insert(parent, name).is_none() && targets.insert(name);
        }
    }
    if !linked {
        return None;
    }
    if valid
        && let Some(&first) = edges
            .keys()
            .find(|n| !targets.contains(**n) && names.contains(**n))
    {
        let mut path = vec![first.to_owned()];
        let mut next = first;
        while let Some(child) = edges.remove(next) {
            path.push(child.to_owned());
            next = child;
        }
        if edges.is_empty() {
            return Some(path);
        }
    }
    report.warn(msgid!("Complex proxy chains were kept in the original profile without converting to a single chain."));
    None
}

// Only project declarative changes. An override runs *after* both scripts and
// merges, so freezing the raw profile's links could erase a later edit.
#[derive(Default)]
struct ProxyEdits {
    timers: Timers,
    dynamic: bool,
    replacement: Option<Value>,
    sequence: Map<String, Value>,
}

impl ProxyEdits {
    fn path(
        &self,
        map: &Map<String, Value>,
        global: &Self,
        report: &mut Report,
    ) -> Option<Vec<String>> {
        if self.dynamic || global.dynamic {
            return None;
        }
        if let Some(nodes) = &self.replacement {
            return chain(nodes.as_array()?.iter(), report);
        }
        // Leave global links in the shared merge. Copying them into every
        // profile would freeze them and multiply a large shared document.
        if global.replacement.is_some() {
            return None;
        }
        let edits = |key: &str| {
            self.sequence
                .get(key)
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
        };
        let deleted: HashSet<_> = edits("delete").filter_map(Value::as_str).collect();
        let original = map
            .iter()
            .rev()
            .find(|(k, _)| k.eq_ignore_ascii_case("proxies"))
            .and_then(|(_, nodes)| nodes.as_array())
            .into_iter()
            .flatten()
            .filter(|node| {
                node["name"]
                    .as_str()
                    .is_none_or(|name| !deleted.contains(name))
            });
        chain(
            edits("prepend").chain(original).chain(edits("append")),
            report,
        )
    }
}

fn identity_script(raw: &str) -> bool {
    let mut code = raw
        .split(['\n', '\r', '\u{2028}', '\u{2029}'])
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with("//"));
    code.next().is_none_or(|first| {
        first == "function main(config, profileName) {" && code.eq(["return config;", "}"])
    })
}

fn source(item: &Value, report: &mut Report) -> Option<Source> {
    let Some(url) = address(&item["url"]) else {
        report.warn(msgid!("Some subscription URLs were missing, unsupported, or contained credentials and were converted to local profiles."));
        return None;
    };
    let opt = &item["option"];
    if !opt.is_null() && !opt.is_object()
        || ["with_proxy", "self_proxy"]
            .iter()
            .any(|key| !opt[*key].is_null() && !opt[*key].is_boolean())
    {
        report.warn(msgid!(
            "Some subscription proxy settings were invalid and were converted to local profiles."
        ));
        return None;
    }
    if opt["danger_accept_invalid_certs"] == true {
        report.warn(msgid!(
            "Certificate verification bypass settings were not carried over."
        ));
    }
    let timeout = opt["timeout_seconds"].as_u64().unwrap_or(20);
    let agent = text(&opt["user_agent"])
        .filter(|s| s.len() <= 512)
        .unwrap_or_default();
    if !(1..=300).contains(&timeout)
        || (!opt["timeout_seconds"].is_null() && !opt["timeout_seconds"].is_u64())
        || (agent.is_empty() && !opt["user_agent"].is_null() && opt["user_agent"] != "")
    {
        report.warn(msgid!(
            "Some subscription timeouts or user-agent strings exceeded limits and were adjusted."
        ));
    }
    let usage = item["extra"].as_object().and_then(|extra| {
        Some(Usage {
            upload: extra.get("upload")?.as_u64()?,
            download: extra.get("download")?.as_u64()?,
            // As in Subscription-Userinfo, zero denotes an unknown limit.
            total: extra.get("total").and_then(Value::as_u64).unwrap_or(0),
            expire: extra
                .get("expire")
                .and_then(Value::as_u64)
                .filter(|v| *v != 0),
        })
    });
    if item["extra"].is_object() && (usage.is_none() || !item["extra"]["total"].is_u64()) {
        report.warn(msgid!(
            "Some subscription traffic metadata was incomplete and left unknown."
        ));
    }
    let paused_interval = opt["update_interval"].as_u64().filter(|n| {
        (1..=525_600).contains(n)
            && (opt["allow_auto_update"].is_null() || opt["allow_auto_update"] == true)
    });
    if paused_interval.is_some() {
        report.warn(msgid!("Remote subscriptions were set to manual updates with their intervals preserved; automatic updates can be re-enabled when editing the profile."));
    } else if opt["allow_auto_update"] != false
        && !opt["update_interval"].is_null()
        && opt["update_interval"] != 0
    {
        report.warn(msgid!(
            "Some subscription update intervals were invalid; automatic updates were left disabled."
        ));
    }
    Some(Source {
        url: url.into(),
        user_agent: agent.into(),
        timeout_secs: timeout.clamp(1, 300),
        use_proxy: opt["self_proxy"] == true,
        system_proxy: opt["self_proxy"] != true && opt["with_proxy"] == true,
        trusted_redirect_hosts: Vec::new(),
        web_page: item["home"]
            .as_str()
            .filter(|s| jetclash_subscription::valid_web_page(s))
            .map(str::to_owned),
        interval: 0,
        paused_interval,
        usage,
        refreshed: Some(item["updated"].as_u64().unwrap_or_default()),
    })
}

struct Catalog<'a> {
    items: HashMap<&'a str, &'a Value>,
    files: &'a BTreeMap<String, String>,
    // The same large file can be referenced by thousands of metadata records.
    remaining: usize,
}

impl Catalog<'_> {
    fn file(&mut self, item: &Value, uid: &str, kind: &str) -> Result<Option<&str>> {
        let suffix = if kind == "script" { "js" } else { "yaml" };
        let fallback = format!("{uid}.{suffix}");
        let name = match &item["file"] {
            Value::Null if !uid.is_empty() => &fallback,
            value => match text(value) {
                Some(name) => name,
                None => return Ok(None),
            },
        };
        if name.contains(['/', '\\', ':', '%'])
            || name.starts_with('.')
            || !(name.ends_with(&format!(".{suffix}"))
                || (suffix == "yaml" && name.ends_with(".yml")))
        {
            return Ok(None);
        }
        let Some(value) = self.files.get(name) else {
            return Ok(None);
        };
        self.remaining = self.remaining.checked_sub(value.len()).ok_or_else(|| {
            anyhow::anyhow!(msgid!("Total referenced configuration size exceeds 64 MiB"))
        })?;
        Ok(Some(value))
    }

    fn enhancement(
        &mut self,
        option: Option<&Value>,
        report: &mut Report,
    ) -> Result<(Enhancement, ProxyEdits)> {
        let mut out = Enhancement::default();
        let mut links = ProxyEdits::default();
        for (kind, default, dest) in [
            ("merge", "Merge", &mut out.merge),
            ("script", "Script", &mut out.script),
            ("rules", "Rules", &mut out.rules),
            ("proxies", "Proxies", &mut out.proxies),
            ("groups", "Groups", &mut out.groups),
        ] {
            let global = matches!(kind, "merge" | "script");
            let explicit = option.and_then(|v| text(&v[kind]));
            if option.is_none() && !global {
                continue;
            }
            let uid = explicit.unwrap_or(default);
            if option.is_some() && global && uid == default {
                continue;
            }
            let item = self.items.get(uid).copied();
            if item.is_some_and(|i| i["type"] != kind) {
                report.warn(msgid!(
                    "Skipped some enhancement references with mismatched types."
                ));
                continue;
            }
            if item.is_none() && option.is_some() && explicit.is_none() {
                continue;
            }
            let Some(raw) = self.file(item.unwrap_or(&Value::Null), uid, kind)? else {
                if explicit.is_some() || item.is_some() {
                    report.warn(msgid!("Skipped some enhancement files that were missing or had mismatched extensions."));
                }
                continue;
            };
            let raw = raw.trim_start_matches('\u{feff}');
            if raw.trim().is_empty() {
                continue;
            }
            if raw.len() > if kind == "script" { 1 << 20 } else { 10 << 20 } {
                report.warn(msgid!(
                    "Skipped some enhancement files that exceeded core processing limits."
                ));
                continue;
            }
            if kind == "script" {
                links.dynamic = !identity_script(raw);
                report.warn(msgid!("Preserved JavaScript enhancement code without executing it during migration. Review scripts before starting the core."));
            } else if raw
                .lines()
                .any(|line| !line.trim().is_empty() && !line.trim_start().starts_with('#'))
            {
                let Some(mut map) = decode_mapping(raw, kind == "proxies") else {
                    report.warn(msgid!(
                        "Skipped some YAML enhancements that could not be parsed."
                    ));
                    continue;
                };
                if kind == "merge" {
                    if clean(&mut map, report, &mut links.timers) {
                        *dest = yaml(&map)?;
                    }
                    links.replacement = map
                        .into_iter()
                        .rev()
                        .find(|(k, _)| k.eq_ignore_ascii_case("proxies"))
                        .map(|(_, v)| v);
                } else {
                    // Verge ignores unrelated keys; JetClash rejects them.
                    let old = map.len();
                    map.retain(|k, _| matches!(k.as_str(), "prepend" | "append" | "delete"));
                    if map.is_empty()
                        || map.iter().any(|(k, v)| {
                            v.as_array().is_none_or(|a| {
                                k == "delete" && a.iter().any(|item| !item.is_string())
                            })
                        })
                    {
                        report.warn(msgid!(
                            "Skipped some rule, proxy, or group enhancements with invalid formats."
                        ));
                        continue;
                    }
                    if map.len() != old {
                        *dest = yaml(&map)?;
                        report.warn(msgid!(
                            "Ignored unsupported fields in sequence enhancements."
                        ));
                    }
                    if kind == "proxies" {
                        links.sequence = map;
                    }
                }
            }
            if dest.is_empty() {
                *dest = raw.into();
            }
        }
        Ok((out, links))
    }
}

fn profiles(data: &VergeData, state: &mut State, report: &mut Report) -> Result<()> {
    ensure!(
        data.profiles["items"].is_null() || data.profiles["items"].is_array(),
        msgid!("Invalid source profile list format")
    );
    let records = data.profiles["items"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    ensure!(records.len() <= 4096, msgid!("Too many profile entries"));
    let mut catalog = Catalog {
        items: HashMap::new(),
        files: &data.files,
        remaining: 64 << 20,
    };
    for item in records {
        if let Some(uid) = text(&item["uid"]) {
            ensure!(
                catalog.items.insert(uid, item).is_none(),
                msgid!("Duplicate source profile identifiers prevented safe enhancement matching")
            );
        }
    }
    let (global, mut global_links) = catalog.enhancement(None, report)?;
    state.global = global;
    state.global_timers = std::mem::take(&mut global_links.timers);
    let global_digest = jetclash_updates::digest(state.global.merge.as_bytes());
    let current = text(&data.profiles["current"]);
    let mut active = None;
    let mut imported = Vec::new();
    for (index, item) in records.iter().enumerate() {
        match item["type"].as_str() {
            Some("local" | "remote") => (),
            Some("merge" | "script" | "rules" | "proxies" | "groups") => continue,
            _ => {
                report.warn(msgid!("Skipped unrecognized profile types."));
                continue;
            }
        }
        let uid = text(&item["uid"]);
        let Some(raw) = catalog.file(item, uid.unwrap_or_default(), "local")? else {
            report.warn(msgid!(
                "Some profile files were missing; no network redownload was attempted."
            ));
            continue;
        };
        let Some(mut map) = (raw.len() <= MAX_PROFILE as usize)
            .then(|| mapping(raw))
            .flatten()
            .filter(|m| !m.is_empty())
        else {
            report.warn(msgid!(
                "Skipped some profiles that were empty, malformed, or exceeded 16 MiB."
            ));
            continue;
        };
        let mut timers = Timers::new();
        let changed = clean(&mut map, report, &mut timers);
        if map.is_empty() {
            report.warn(msgid!(
                "Skipped some profiles that contained only excluded fields."
            ));
            continue;
        }
        let name = text(&item["name"])
            .filter(|s| s.chars().count() <= 160)
            .map(str::to_owned)
            .unwrap_or_else(|| {
                report.warn(msgid!(
                    "Some profile names were missing or invalid and were numbered automatically."
                ));
                format!("Imported profile {}", index + 1)
            });
        let mut profile = Profile::local(name, if changed { yaml(&map)? } else { raw.to_owned() });
        profile.description = item["desc"].as_str().unwrap_or_default().into();
        if let Some(updated) = item["updated"].as_u64() {
            profile.updated = updated;
        }
        if item["type"] == "remote" {
            profile.source = source(item, report);
        }
        if let Some(selected) = item["selected"].as_array() {
            for pair in selected {
                if let (Some(group), Some(node)) = (text(&pair["name"]), text(&pair["now"])) {
                    profile.selected.insert(group.into(), node.into());
                } else {
                    report.warn(msgid!("Skipped some incomplete proxy group selections."));
                }
            }
        }
        let (enhancement, links) = catalog.enhancement(Some(&item["option"]), report)?;
        profile.chain = links.path(&map, &global_links, report);
        profile.enhancement = enhancement;
        if !timers.is_empty() || !links.timers.is_empty() || !state.global_timers.is_empty() {
            profile.paused_providers = Some(PausedProviders::new(
                &profile,
                &global_digest,
                timers,
                links.timers,
            ));
        }
        if uid.is_some() && uid == current {
            active = Some(profile.id);
        }
        imported.push(profile);
    }
    if imported.is_empty() {
        ensure!(
            !records
                .iter()
                .any(|i| matches!(i["type"].as_str(), Some("local" | "remote"))),
            msgid!("No usable local profiles or cached subscriptions found")
        );
        report.warn(msgid!(
            "Source data had no usable profiles; kept the default direct profile."
        ));
    } else {
        state.active = active.unwrap_or_else(|| {
            report.warn(msgid!(
                "Previously active profile was not found; selected the first available profile."
            ));
            imported[0].id
        });
        state.profiles = imported;
    }
    Ok(())
}

fn page(path: &str) -> Option<&str> {
    match path.strip_prefix('/').unwrap_or(path) {
        "" | "home" => Some("home"),
        "profile" | "profiles" => Some("profiles"),
        "unlock" | "tests" => Some("tests"),
        name @ ("proxies" | "rules" | "connections" | "logs" | "settings") => Some(name),
        _ => None,
    }
}

fn layout(v: &Value, p: &mut Preferences, report: &mut Report) {
    p.start_page = text(&v["start_page"])
        .map_or("home", |path| {
            page(path).unwrap_or_else(|| {
                report.warn(msgid!(
                    "Original start page was unavailable and was reset to Overview."
                ));
                "home"
            })
        })
        .into();
    if let Some(order) = v["menu_order"].as_array() {
        for entry in order {
            let Some(id) = text(entry).and_then(page) else {
                report.warn(msgid!("Skipped unsupported sidebar pages."));
                continue;
            };
            // Settings is pinned. The shell appends missing pages in default order.
            if id != "settings" && !p.menu_order.iter().any(|name| name == id) {
                p.menu_order.push(id.into());
            }
        }
    }
    p.notice_position = text(&v["notice_position"])
        .filter(|pos| {
            matches!(
                *pos,
                "top-left" | "top-right" | "bottom-left" | "bottom-right"
            )
        })
        .unwrap_or("top-right")
        .into();
    p.collapsed = v["collapse_navbar"] == true;
    p.show_group_icons = v["enable_group_icon"].as_bool().unwrap_or(true);
    p.close_on_switch = v["auto_close_connection"].as_bool().unwrap_or(true);
    p.hover_delay = if v["enable_hover_jump_navigator"] == false {
        0
    } else {
        v["hover_jump_navigator_delay"]
            .as_u64()
            .unwrap_or(280)
            .min(5000)
    };
    let cards = &v["home_cards"];
    // Visibility is separate from consent to contact a diagnostic endpoint.
    // Missing values keep the private, hidden defaults of a new installation.
    p.home_ip = cards["ip"] == true;
    p.home_sites = cards["test"] == true;
    p.home_system = cards["systeminfo"] == true;
    for (key, id) in [
        ("proxy", "proxy"),
        ("profile", "profiles"),
        ("traffic", "traffic"),
        ("clashinfo", "overview"),
    ] {
        if cards[key].as_bool().or_else(|| cards[id].as_bool()) == Some(false) {
            p.hidden_cards.push(id.into());
        }
    }
}

// Preferences.hotkeys is live: even a disabled Verge binding would register
// immediately after restore. Validate the mapping for the preview only.
fn check_shortcuts(v: &Value, report: &mut Report) {
    let Some(items) = v["hotkeys"].as_array() else {
        return;
    };
    let mut keys = BTreeMap::new();
    for entry in items {
        if let Some((action, chord)) = text(entry).and_then(|s| s.split_once(','))
            && let Some(&(id, _)) = jetclash_desktop::HOTKEYS
                .iter()
                .find(|&&(id, _)| id == action.trim())
            && !chord.trim().is_empty()
            && chord.len() <= 150
        {
            keys.insert(id.to_owned(), chord.trim().to_owned());
        } else {
            report.warn(msgid!(
                "Some original shortcut formats or actions are unsupported."
            ));
        }
    }
    if !keys.is_empty() {
        if jetclash_desktop::bindings(&keys).is_err() {
            report.warn(msgid!("Original shortcuts were invalid or duplicated; reconfigure them in Global shortcuts."));
        } else {
            report.warn(msgid!("Original shortcuts were recognized. Rebind them manually in Global shortcuts to avoid automatic registration."));
        }
    }
}

fn preferences(v: &Value, p: &mut Preferences, report: &mut Report) {
    p.background = false;
    p.silent = false;
    p.start_core = false;
    p.auto_restart = false;
    p.check_app_on_launch = false;
    p.auto_check_update = false;
    p.hotkeys.clear();
    p.auto_delay_minutes = 0;
    p.auto_backup_hours = 0;
    p.backup_on_change = false;
    p.auto_lite_minutes = 0;
    report.warn(msgid!("Launch at login, core autostart, crash restart, silent launch, background mode, global shortcuts, automatic update checks, latency checks, backups, and lightweight mode were left disabled."));
    if text(&v["startup_script"]).is_some() || !v["theme_setting"]["css_injection"].is_null() {
        report.warn(msgid!("Startup scripts and custom CSS were not imported."));
    }
    p.appearance = match v["theme_mode"].as_str() {
        Some("dark") => Appearance::Dark,
        Some("light") => Appearance::Light,
        _ => Appearance::System,
    };
    if let Some(lang) = text(&v["language"]) {
        p.language = if let Some(language) = jetclash_i18n::lookup(lang) {
            language.tag
        } else {
            if !matches!(lang, "system" | "auto") {
                report.warn(msgid!(
                    "Original interface language is unsupported; set to follow system."
                ));
            }
            "system"
        }
        .into();
    }
    let theme = &v["theme_setting"];
    if let Some(color) = text(&theme["primary_color"]) {
        let color = color.strip_prefix('#').unwrap_or(color);
        if color.len() == 6 && color.bytes().all(|b| b.is_ascii_hexdigit()) {
            p.accent = color.into();
            p.custom_accent = true;
        } else {
            report.warn(msgid!(
                "Original accent color was invalid; reset to default."
            ));
        }
    }
    if let Some(font) = text(&theme["font_family"]).filter(|s| s.len() <= 256) {
        p.font = font.into();
    }
    layout(v, p, report);
    check_shortcuts(v, report);
    if let Some(shell @ ("bash" | "cmd" | "powershell" | "fish" | "zsh" | "nushell")) =
        text(&v["env_type"])
    {
        p.env_type = if shell == "zsh" { "bash" } else { shell }.into();
    }
    for (target, key) in [
        (&mut p.show_memory, "enable_memory_usage"),
        (&mut p.show_graph, "traffic_graph"),
        (&mut p.pause_on_blur, "pause_render_traffic_stats_on_blur"),
        (&mut p.tray_speed, "enable_tray_speed"),
        (
            &mut p.tray_inline_outbound_modes,
            "tray_inline_outbound_modes",
        ),
    ] {
        if let Some(flag) = v[key].as_bool() {
            *target = flag;
        }
    }
    match text(&v["tray_event"]) {
        Some(event @ ("main_window" | "tray_menu")) => p.tray_event = event.into(),
        None => p.tray_event = "main_window".into(),
        _ => report.warn(msgid!(
            "Tray click actions that toggle system proxy or TUN were not carried over."
        )),
    }
    p.tray_proxy_groups_display_mode = match v["tray_proxy_groups_display_mode"].as_str() {
        Some("disable" | "hidden") => "hidden",
        Some("inline") => "inline",
        _ => "default",
    }
    .into();
    // Verge's menu_order refers to sidebar pages, not tray commands.
    if let Some(menu) = v["tray_menu"].as_array() {
        for entry in menu {
            if let Some(id) = text(entry)
                && p.tray_menu.len() < 128
                && jetclash_desktop::DEFAULT_TRAY_MENU
                    .contains(&id.strip_prefix("tray_").unwrap_or(id))
            {
                p.tray_menu.push(id.into());
            } else {
                report.warn(msgid!("Skipped some unsupported tray menu items."));
            }
        }
    }
    if let Some(days) = v["auto_log_clean"]
        .as_u64()
        .and_then(|i| [0, 1, 7, 30, 90].get(i as usize))
    {
        p.log_retention = *days;
    }
    let cols = v["proxy_layout_column"]
        .as_u64()
        .filter(|n| *n > 0)
        .unwrap_or(6);
    p.columns = cols.min(6) as u8;
    if cols > 6 {
        report.warn(msgid!("Adjusted proxy layout to a supported column count."));
    }
    let ms = v["default_latency_timeout"]
        .as_u64()
        .filter(|n| *n > 0)
        .unwrap_or(10_000);
    p.timeout_ms = ms.clamp(100, 32767);
    if p.timeout_ms != ms {
        report.warn(msgid!("Adjusted latency timeout to the allowed range."));
    }
    if let Some(url) = address(&v["default_latency_test"]) {
        p.test_url = url.into();
    } else if !v["default_latency_test"].is_null() {
        report.warn(msgid!(
            "Original latency test URL was invalid; reset to default."
        ));
    }
    if let Some(items) = v["test_list"].as_array() {
        use crate::data::TestSite;
        p.test_sites.clear();
        let mut ids = HashSet::new();
        for site in items {
            if let (Some(name), Some(url)) = (text(&site["name"]), address(&site["url"]))
                && name.len() <= 256
                && p.test_sites.len() < TestSite::LIMIT
            {
                let id = text(&site["uid"])
                    .filter(|id| TestSite::valid_id(id) && !ids.contains(*id))
                    .map(str::to_owned)
                    .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
                ids.insert(id.clone());
                p.test_sites.push(TestSite {
                    id,
                    name: name.into(),
                    url: url.into(),
                });
            } else {
                report.warn(msgid!(
                    "Skipped test sites that were invalid or exceeded the count limit."
                ));
            }
        }
    }
    if let Some(items) = v["web_ui_list"].as_array() {
        p.web_dashboards.clear();
        for entry in items {
            if let Some(mut url) = address(entry).and_then(|s| url::Url::parse(s).ok())
                && p.web_dashboards.len() < 64
            {
                if url.query().is_some() || url.fragment().is_some() {
                    url.set_query(None);
                    url.set_fragment(None);
                    report.warn(msgid!("Stripped query parameters and fragments from dashboard URLs to avoid carrying over old controller credentials."));
                }
                p.web_dashboards.push(url.into());
            } else {
                report.warn(msgid!(
                    "Skipped dashboard URLs that were invalid or exceeded the count limit."
                ));
            }
        }
    }
}

fn dns(data: &VergeData, n: &mut Network, report: &mut Report) -> Result<()> {
    let enabled = data.verge["enable_dns_settings"] == true;
    let Some(mut document) = data.dns.as_deref().and_then(mapping).or_else(|| {
        data.clash["dns"]
            .as_object()
            .cloned()
            .filter(|_| data.dns.is_none())
    }) else {
        if enabled || data.dns.is_some() {
            report.warn(msgid!(
                "DNS file was missing or could not be parsed; DNS override was left disabled."
            ));
        }
        return Ok(());
    };
    let hosts = document.remove("hosts").filter(Value::is_object);
    let mut settings = match document.remove("dns") {
        Some(Value::Object(map)) => map,
        None => document,
        _ => {
            report.warn(msgid!(
                "Original DNS configuration was not a mapping; DNS override was left disabled."
            ));
            return Ok(());
        }
    };
    let old = settings.len();
    settings.retain(|key, _| {
        matches!(
            key.as_str(),
            "enable"
                | "ipv6"
                | "ipv6-timeout"
                | "prefer-h3"
                | "use-hosts"
                | "use-system-hosts"
                | "respect-rules"
                | "enhanced-mode"
                | "fake-ip-range"
                | "fake-ip-range6"
                | "fake-ip-filter"
                | "fake-ip-filter-mode"
                | "default-nameserver"
                | "nameserver"
                | "nameserver-policy"
                | "fallback"
                | "fallback-filter"
                | "proxy-server-nameserver"
                | "proxy-server-nameserver-policy"
                | "direct-nameserver"
                | "direct-nameserver-follow-policy"
                | "cache-algorithm"
                | "cache-size"
                | "fake-ip-ttl"
        )
    });
    if old != settings.len() {
        report.warn(msgid!(
            "Excluded DNS listen addresses and unrecognized DNS fields."
        ));
    }
    if settings.is_empty() {
        report.warn(msgid!(
            "No usable DNS settings found; DNS override was left disabled."
        ));
        return Ok(());
    }
    if settings.get("ipv6").and_then(Value::as_bool) == Some(true)
        && settings
            .get("enhanced-mode")
            .and_then(Value::as_str)
            .unwrap_or("fake-ip")
            == "fake-ip"
        && settings.get("fake-ip-range6").and_then(text).is_none()
    {
        settings.insert("fake-ip-range6".into(), "fdfe:dcba:9876::1/64".into());
    }
    n.dns_yaml = if let Some(hosts) = hosts {
        yaml(&Map::from_iter([
            ("dns".into(), settings.into()),
            ("hosts".into(), hosts),
        ]))?
    } else {
        yaml(&settings)?
    };
    n.dns_enabled = enabled && data.dns.is_some();
    if enabled && !n.dns_enabled {
        report.warn(msgid!(
            "Standalone DNS file was missing; preserved base DNS content with override disabled."
        ));
    }
    Ok(())
}

fn network(data: &VergeData, n: &mut Network, report: &mut Report) -> Result<()> {
    let v = &data.verge;
    let c = &data.clash;
    report.warn(msgid!("System proxy, PAC, proxy guard, TUN, LAN access, and extra listening ports were left disabled; controller and WebDAV credentials were not imported."));
    if let Some(mode) = text(&c["mode"]) {
        if let Some(value) = Mode::parse(mode) {
            n.mode = value;
        } else {
            report.warn(msgid!(
                "Original proxy mode was unsupported; switched to Rule mode."
            ));
        }
    }
    if let Some(level) = text(&c["log-level"]) {
        n.log_level = match level.to_ascii_lowercase().as_str() {
            "warn" => "warning",
            s @ ("silent" | "error" | "warning" | "info" | "debug") => s,
            _ => {
                report.warn(msgid!(
                    "Original core log level was unsupported; reset to default."
                ));
                "info"
            }
        }
        .into();
    }
    // Reuse the one existing loopback mixed listener, never add another.
    for value in [&v["verge_mixed_port"], &c["mixed-port"]] {
        if value.is_null() {
            continue;
        }
        if let Some(port) = value.as_u64().filter(|port| (1..=65535).contains(port)) {
            n.mixed_port = port as u16;
            break;
        }
        report.warn(msgid!(
            "Original mixed port was invalid; used a fallback port."
        ));
    }
    n.ipv6 = c["ipv6"].as_bool().unwrap_or(n.ipv6);
    n.unified_delay = c["unified-delay"].as_bool().unwrap_or(n.unified_delay);
    n.tcp_concurrent = c["tcp-concurrent"].as_bool().unwrap_or(n.tcp_concurrent);
    n.builtins = v["enable_builtin_enhanced"].as_bool().unwrap_or(n.builtins);
    if let Some(interface) = text(&c["interface-name"]).filter(|s| s.len() <= 128) {
        n.interface = interface.into();
    }
    n.use_default_bypass = v["use_default_bypass"].as_bool().unwrap_or(true);
    if let Some(bypass) = v["system_proxy_bypass"]
        .as_str()
        .filter(|s| !s.contains('\0'))
    {
        n.bypass = bypass.into();
    }
    if let Some(pac) = v["pac_file_content"]
        .as_str()
        .filter(|s| !s.trim().is_empty())
    {
        if pac.len() < 1 << 20 && pac.contains("FindProxyForURL") {
            n.pac_script = pac.into();
            report.warn(msgid!(
                "Preserved PAC script; review its contents before enabling."
            ));
        } else {
            report.warn(msgid!(
                "Skipped PAC script that was too large or missing FindProxyForURL."
            ));
        }
    }
    n.tun_stack = "gvisor".into();
    if let Some(tun) = c["tun"].as_object() {
        if let Some(stack) = tun.get("stack") {
            if let Some(stack) = stack.as_str().and_then(jetclash_tun::stack_name) {
                n.tun_stack = stack.into();
            } else {
                report.warn(msgid!("Original TUN stack was unsupported and reset to gVisor. Check adapter settings before enabling."));
            }
        }
        let mut safe = tun.clone();
        safe.retain(|k, _| {
            matches!(
                k.as_str(),
                "device"
                    | "dns-mode"
                    | "dns-hijack"
                    | "auto-route"
                    | "auto-redirect"
                    | "auto-detect-interface"
                    | "strict-route"
                    | "mtu"
                    | "gso"
                    | "gso-max-size"
                    | "udp-timeout"
                    | "iproute2-table-index"
                    | "iproute2-rule-index"
                    | "route-address"
                    | "route-exclude-address"
                    | "include-interface"
                    | "exclude-interface"
                    | "include-uid"
                    | "exclude-uid"
                    | "include-uid-range"
                    | "exclude-uid-range"
                    | "endpoint-independent-nat"
                    | "inet4-route-address"
                    | "inet6-route-address"
                    | "inet4-route-exclude-address"
                    | "inet6-route-exclude-address"
                    | "route-address-set"
                    | "route-exclude-address-set"
            )
        });
        if let Some(Value::String(mode)) = safe.get_mut("dns-mode")
            && matches!(
                mode.to_ascii_lowercase().as_str(),
                "disabled" | "native" | "hijack"
            )
        {
            mode.make_ascii_lowercase();
        }
        if !safe.is_empty() {
            n.tun_yaml = yaml(&safe)?;
            #[cfg(any(target_os = "macos", windows))]
            if crate::runtime::config::tun_options(n).is_err() {
                report.warn(msgid!("Preserved incompatible TUN settings. Confirm replacement in TUN settings before enabling."));
            }
        }
    }
    dns(data, n, report)
}

/// Construct a detached candidate. The caller decides whether to commit it.
pub fn convert(data: VergeData) -> Result<(State, Vec<String>)> {
    ensure!(
        data.verge.is_object() && data.clash.is_object() && data.profiles.is_object(),
        msgid!("Invalid source profile metadata format")
    );
    let mut state = State::default();
    let mut report = Report::default();
    preferences(&data.verge, &mut state.preferences, &mut report);
    network(&data, &mut state.network, &mut report)?;
    profiles(&data, &mut state, &mut report)?;
    if state.review_dns() {
        report
            .warn(msgid!("Some profiles include their own DNS policies; DNS override was paused. Switch through each profile and confirm in Network settings."));
    }
    state.encode().map_err(|_| {
        anyhow::anyhow!(msgid!(
            "Converted state exceeded limits or failed validation"
        ))
    })?;
    Ok((state, report.0))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn fixture() -> VergeData {
        let files=[
            ("local.yaml","rules: [MATCH,DIRECT]\n"),
            ("R1.yaml","proxies:\n  - {name: exit, type: direct, dialer-proxy: entry}\n  - {name: entry, type: direct}\n"),
            ("Merge.yaml","find-process-mode: strict\n"),
            ("Script.js","// global fixture"),
            ("m1.yaml","udp: true\n"),("s1.js","// local fixture"),
            ("r1.yaml","prepend: []\n"),("p1.yaml","append: []\n"),("g1.yaml","delete: []\n"),
        ].into_iter().map(|(k,v)|(k.into(),v.into())).collect();
        VergeData{
            profiles:json!({"current":"R1","items":[
                {"uid":"L","name":"第一份","file":"local.yaml","type":"local"},
                {"uid":"m1","type":"merge"},{"uid":"s1","type":"script"},
                {"uid":"r1","type":"rules"},{"uid":"p1","type":"proxies"},{"uid":"g1","type":"groups"},
                {"uid":"R1","name":"第二份","desc":"备注","updated":42,"type":"remote",
                 "url":"https://example.invalid/sub?token=PRIVATE+VALUE",
                 "home":"https://example.invalid/account",
                 "selected":[{"name":"分组","now":"exit"}],
                 "option":{"merge":"m1","script":"s1","proxies":"p1","groups":"g1","rules":"r1",
                     "timeout_seconds":32,"user_agent":"Fixture","self_proxy":true,"with_proxy":true,
                     "allow_auto_update":true,"update_interval":60,"danger_accept_invalid_certs":true},
                 "extra":{"upload":5,"download":6,"total":9007199254740993u64,"expire":0}}
            ]}),
            verge:json!({"verge_mixed_port":8080,"enable_dns_settings":true,"language":"zh-CN",
                "start_page":"/profile","theme_mode":"dark","theme_setting":{"primary_color":"#22CC00"},
                "auto_log_clean":3,"proxy_layout_column":4,"default_latency_timeout":1100,
                "test_list":[
                    {"uid":"z","name":"fixture","url":"https://example.invalid/ping"},
                    {"uid":"z","name":"fixture","url":"https://example.invalid/ping"},
                    {"name":"A","url":"https://a.invalid/"}
                ],
                "web_ui_list":["https://example.invalid/ui/#/setup?secret=HIDDEN"],
                "tray_menu":["tray_dashboard","separator","profiles","exit"],"tray_event":"tray_menu",
                "tray_inline_outbound_modes":true,"tray_proxy_groups_display_mode":"disable"}),
            clash:json!({"mode":"Global","mixed-port":8081,"ipv6":false,"tun":{"enable":true,"stack":"system","mtu":1400}}),
            dns:Some("dns: {enable: true, listen: '0.0.0.0:53', nameserver: [1.1.1.1]}\nhosts: {example.invalid: 127.0.0.1}\n".into()),
            files,
        }
    }

    #[test]
    fn sanitizing_profiles_and_edits_preserves_mihomo_scalars() -> Result<()> {
        let mut data = fixture();
        data.files.insert("R1.yaml".into(),
            "secret: removed\nfind-process-mode: off\nproxies: [{name: NO, type: http, username: 0123, password: '0123'}]\n".into());
        data.files.insert(
            "Merge.yaml".into(),
            "allow-lan: true\nglobal-ua: TRUE\ndns: {fake-ip-filter: [0123, TRUE]}\n".into(),
        );
        data.files.insert(
            "p1.yaml".into(),
            "unrelated: ignored\nappend: [{name: on, type: vless, reality-opts: {short-id: 0007}}]"
                .into(),
        );
        data.dns = Some("fake-ip-filter: [0123, TRUE, off]\nlisten: '127.0.0.1:1234'".into());
        let (state, _) = convert(data)?;
        let profile = state.active();
        let doc = mapping(&profile.yaml).unwrap();
        assert!(!doc.contains_key("secret"));
        assert_eq!(doc["find-process-mode"], "off");
        assert_eq!(doc["proxies"][0]["name"], "NO");
        assert_eq!(doc["proxies"][0]["username"], 83);
        assert_eq!(doc["proxies"][0]["password"], "0123");
        let global = mapping(&state.global.merge).unwrap();
        assert_eq!(global["global-ua"], "TRUE");
        assert_eq!(global["dns"]["fake-ip-filter"], json!(["0123", "TRUE"]));
        let edits = decode_mapping(&profile.enhancement.proxies, true).unwrap();
        assert_eq!(edits["append"][0]["reality-opts"]["short-id"], "0007");
        assert_eq!(edits["append"][0]["name"], "on");
        assert_eq!(
            mapping(&state.network.dns_yaml).unwrap()["fake-ip-filter"],
            json!(["0123", "TRUE", "off"])
        );
        Ok(())
    }

    #[test]
    fn subscription_metadata_does_not_enable_downloads() {
        for (minutes, expected) in [
            (0, None),
            (1, Some(1)),
            (525_600, Some(525_600)),
            (525_601, None),
        ] {
            let item = json!({
                "url": "https://example.invalid/sub",
                "home": "https://user:PRIVATE@example.invalid",
                "option": {"update_interval": minutes}
            });
            let mut report = Report::default();
            let src = source(&item, &mut report).unwrap();
            assert_eq!(src.paused_interval, expected);
            assert_eq!(src.interval, 0);
            assert!(src.web_page.is_none() && !src.use_proxy && !src.system_proxy);
            assert!(!report.0.join("").contains("PRIVATE"));
        }
        let item = json!({
            "url": "https://example.invalid/sub",
            "option": {"self_proxy": "true"}
        });
        assert!(source(&item, &mut Report::default()).is_none());
    }

    #[test]
    fn ordered_profiles_references_and_usage() -> Result<()> {
        let (state, warnings) = convert(fixture())?;
        let state = State::decode(&state.encode()?)?;
        assert_eq!(state.profiles.len(), 2);
        assert_eq!(state.profiles[0].name, "第一份");
        assert_eq!(state.active, state.profiles[1].id);
        let p = state.active();
        assert_eq!(p.description, "备注");
        assert_eq!(p.updated, 42);
        assert_eq!(p.last_refresh(), Some(42));
        assert_eq!(p.next_refresh(), None);
        assert_eq!(state.profiles[0].last_refresh(), None);
        assert_eq!(p.selected["分组"], "exit");
        assert_eq!(p.chain.as_ref().unwrap(), &["entry", "exit"]);
        let s = p.source.as_ref().unwrap();
        assert!(s.url.ends_with("PRIVATE+VALUE"));
        assert_eq!(s.user_agent, "Fixture");
        assert_eq!(s.timeout_secs, 32);
        assert!(s.use_proxy && !s.system_proxy);
        assert_eq!(
            s.web_page.as_deref(),
            Some("https://example.invalid/account")
        );
        assert_eq!(s.paused_interval, Some(60));
        assert_eq!(s.interval, 0);
        let usage = s.usage.as_ref().unwrap();
        assert_eq!(usage.total, 9007199254740993);
        assert_eq!(usage.expire, None);
        assert_eq!(state.global.merge, "find-process-mode: strict\n");
        assert_eq!(state.global.script, "// global fixture");
        assert_eq!(p.enhancement.merge, "udp: true\n");
        assert_eq!(p.enhancement.script, "// local fixture");
        assert_eq!(p.enhancement.rules, "prepend: []\n");
        assert_eq!(p.enhancement.proxies, "append: []\n");
        assert_eq!(p.enhancement.groups, "delete: []\n");
        assert!(!warnings.join("").contains("PRIVATE"));
        Ok(())
    }

    #[test]
    fn missing_remote_time_is_not_the_migration_time() -> Result<()> {
        let mut data = fixture();
        let remote = data.profiles["items"]
            .as_array_mut()
            .unwrap()
            .last_mut()
            .unwrap();
        remote.as_object_mut().unwrap().remove("updated");
        remote["extra"] = json!({"upload":2,"download":3,"expire":99});
        let (state, _) = convert(data)?;
        let state = State::decode(&state.encode()?)?;
        let p = state.active();
        assert!(p.updated > 0);
        assert_eq!(p.last_refresh(), None);
        assert_eq!(p.next_refresh(), None);
        let usage = p.source.as_ref().unwrap().usage.as_ref().unwrap();
        assert_eq!(
            (usage.upload, usage.download, usage.total, usage.expire),
            (2, 3, 0, Some(99))
        );
        Ok(())
    }

    #[test]
    fn network_dns_and_preferences() -> Result<()> {
        let (state, _) = convert(fixture())?;
        let n = &state.network;
        assert_eq!(n.mode, Mode::Global);
        assert_eq!(n.mixed_port, 8080);
        assert!(!n.ipv6 && !n.tun && n.dns_enabled);
        assert_eq!(n.tun_stack, "system");
        assert_eq!(mapping(&n.tun_yaml).unwrap()["mtu"], 1400);
        assert!(!n.dns_yaml.contains("listen"));
        assert!(n.dns_yaml.contains("1.1.1.1"));
        assert!(n.dns_yaml.contains("hosts") && !n.extra_yaml.contains("hosts"));
        let p = &state.preferences;
        assert_eq!(p.appearance, Appearance::Dark);
        assert_eq!(p.accent, "22CC00");
        assert_eq!(p.start_page, "profiles");
        assert_eq!(p.log_retention, 30);
        assert_eq!(p.columns, 4);
        assert_eq!(p.timeout_ms, 1100);
        assert_eq!(p.test_sites.len(), 3);
        assert_eq!(p.test_sites[0].id, "z");
        assert_eq!(p.test_sites[0].url, "https://example.invalid/ping");
        assert_eq!(p.test_sites[1].name, "fixture");
        assert_ne!(p.test_sites[1].id, "z");
        assert_eq!(p.test_sites[2].name, "A");
        assert_eq!(p.web_dashboards, ["https://example.invalid/ui/"]);
        assert_eq!(
            p.tray_menu,
            ["tray_dashboard", "separator", "profiles", "exit"]
        );
        assert_eq!(p.tray_event, "tray_menu");
        assert!(p.tray_inline_outbound_modes);
        assert_eq!(p.tray_proxy_groups_display_mode, "hidden");
        Ok(())
    }

    #[test]
    fn custom_bypass_preserves_the_use_defaults_choice() -> Result<()> {
        for value in [None, Some(true), Some(false)] {
            let mut input = fixture();
            input.verge = json!({"system_proxy_bypass":"*.corp.example"});
            if let Some(value) = value {
                input.verge["use_default_bypass"] = json!(value);
            }
            let (state, _) = convert(input)?;
            let network = State::decode(&state.encode()?)?.network;
            assert_eq!(network.bypass, "*.corp.example");
            assert_eq!(network.use_default_bypass, value.unwrap_or(true));
        }
        Ok(())
    }

    #[test]
    fn migrated_tun_preserves_the_selected_stack_and_dns_without_granting_consent() -> Result<()> {
        for stack in ["MiXeD", "gVisor", "SYSTEM", "MIPS"] {
            for mode in ["", "Native", "HIJACK", "disabled"] {
                let mut input = fixture();
                input.clash["tun"] = json!({
                    "enable": true, "file-descriptor": 47, "stack": stack, "dns-mode": mode,
                    "dns-hijack": [], "auto-route": true, "strict-route": true,
                    "auto-detect-interface": false, "route-exclude-address": ["192.0.2.0/24"]
                });
                let (state, warnings) = convert(input)?;
                let n = State::decode(&state.encode()?)?.network;
                assert!(!n.tun);
                assert_eq!(n.tun_stack, stack.to_ascii_lowercase());
                let body = mapping(&n.tun_yaml).unwrap();
                assert_eq!(body["dns-mode"], mode.to_ascii_lowercase());
                assert_eq!(body["dns-hijack"], json!([]));
                assert_eq!(body["route-exclude-address"], json!(["192.0.2.0/24"]));
                assert_eq!(body["auto-detect-interface"], false);
                assert_eq!(body["strict-route"], true);
                assert!(!body.contains_key("enable") && !body.contains_key("file-descriptor"));
                assert!(
                    !warnings
                        .iter()
                        .any(|s| s.contains("incompatible TUN") || s.contains("TUN stack"))
                );
            }
        }
        let mut input = fixture();
        input.clash["tun"] = json!({"stack":"private-stack", "dns-mode":"private-mode"});
        let (state, warnings) = convert(input)?;
        assert!(!state.network.tun);
        assert_eq!(state.network.tun_stack, "gvisor");
        assert!(warnings.iter().any(|s| s.contains("TUN stack")));
        assert!(!warnings.iter().any(|s| s.contains("private-")));
        #[cfg(any(target_os = "macos", windows))]
        {
            assert!(warnings.iter().any(|s| s.contains("incompatible TUN")));
            assert!(crate::runtime::config::tun_options(&state.network).is_err());
        }
        Ok(())
    }

    #[test]
    fn sparse_verge_defaults_keep_automatic_actions_off() -> Result<()> {
        let mut input = fixture();
        input.verge = json!({"default_latency_timeout":0, "proxy_layout_column":0});
        input.clash = json!({});
        let (state, _) = convert(input)?;
        let p = &state.preferences;
        assert_eq!(p.notice_position, "top-right");
        assert_eq!(p.tray_event, "main_window");
        assert_eq!((p.columns, p.timeout_ms, p.hover_delay), (6, 10_000, 280));
        assert!(p.show_group_icons && p.close_on_switch);
        assert!(!p.auto_restart && !p.auto_check_update && !p.start_core);
        assert!(!p.check_app_on_launch);
        assert!(!state.network.tun);
        assert_eq!(state.network.tun_stack, "gvisor");
        Ok(())
    }

    #[test]
    fn imported_diagnostic_cards_follow_only_explicit_boolean_choices() -> Result<()> {
        for (cards, expected) in [
            (json!({}), (false, false, false)),
            (
                json!({"ip":true, "test":false, "systeminfo":true}),
                (true, false, true),
            ),
            (
                json!({"ip":"true", "test":true, "systeminfo":1}),
                (false, true, false),
            ),
        ] {
            let mut input = fixture();
            input.verge = json!({"home_cards":cards});
            let (state, _) = convert(input)?;
            let p = &state.preferences;
            assert_eq!((p.home_ip, p.home_sites, p.home_system), expected);
            assert!(!p.start_core && !p.auto_check_update && p.auto_delay_minutes == 0);
            assert!(!p.check_app_on_launch);
        }
        Ok(())
    }

    #[test]
    fn route_and_card_ids_match_native_layout() -> Result<()> {
        let mut input = fixture();
        input.verge = json!({
            "start_page":"/unlock","collapse_navbar":true,"env_type":"nushell",
            "menu_order":["/profile","/","/settings","profiles","/unlock","/logs","/no-such-page"],
            "home_cards":{"profile":false,"proxy":false,"clashinfo":false,"traffic":false,"info":false},
            "notice_position":"bottom-left","enable_group_icon":false,"auto_close_connection":false,
            "enable_hover_jump_navigator":false,"hover_jump_navigator_delay":777,
            "tray_menu":["tray_close_all_connections","tray_conf_dir","tray_logs_dir","unknown"],
            "tray_proxy_groups_display_mode":"inline","tray_event":"tun_mode"
        });
        let (state, _) = convert(input)?;
        let p = &state.preferences;
        assert_eq!(p.start_page, "tests");
        assert_eq!(p.menu_order, ["profiles", "home", "tests", "logs"]);
        assert_eq!(p.hidden_cards, ["proxy", "profiles", "traffic", "overview"]);
        assert!(p.collapsed && !p.compact);
        assert!(!p.show_group_icons && !p.close_on_switch);
        assert_eq!(p.hover_delay, 0);
        assert_eq!(p.notice_position, "bottom-left");
        assert_eq!(p.env_type, "nushell");
        assert_eq!(
            p.tray_menu,
            [
                "tray_close_all_connections",
                "tray_conf_dir",
                "tray_logs_dir"
            ]
        );
        assert_eq!(p.tray_proxy_groups_display_mode, "inline");
        assert!(p.tray_event.is_empty());
        Ok(())
    }

    #[test]
    fn hotkeys_are_checked_without_registering_or_echoing_them() -> Result<()> {
        let mut input = fixture();
        input.verge = json!({"enable_global_hotkey":true,
            "hotkeys":["open_or_close_dashboard,Ctrl+PLUS","toggle_tun_mode,Alt+T","PRIVATE,Alt+A"]});
        let (state, notes) = convert(input)?;
        assert!(state.preferences.hotkeys.is_empty());
        let notes = notes.join("");
        assert!(
            notes.contains("shortcuts were recognized")
                && notes.contains("actions are unsupported")
        );
        assert!(!notes.contains("PRIVATE") && !notes.contains("Alt+T"));
        let mut input = fixture();
        input.verge = json!({"enable_global_hotkey":false,
            "hotkeys":["clash_mode_rule,Alt+R","clash_mode_direct,Alt+R"]});
        let (state, notes) = convert(input)?;
        assert!(state.preferences.hotkeys.is_empty());
        assert!(notes.join("").contains("invalid or duplicated"));
        Ok(())
    }

    #[test]
    fn chain_uses_sequence_then_merge_and_never_runs_scripts() -> Result<()> {
        let mut input = fixture();
        input.files.insert("Script.js".into(), "// Define main function (script entry)\n\nfunction main(config, profileName) {\n  return config;\n}\n".into());
        input.files.insert("p1.yaml".into(), "\u{feff}delete: [exit]\nappend: [{name: middle, dialer-proxy: entry}]\nprepend: [{name: last, dialer-proxy: middle}]\nunknown: PRIVATE".into());
        let (state, _) = convert(input)?;
        let p = state.active();
        assert_eq!(p.chain.as_ref().unwrap(), &["entry", "middle", "last"]);
        assert!(!p.enhancement.proxies.contains("PRIVATE"));
        let mut input = fixture();
        input.files.insert(
            "m1.yaml".into(),
            "Proxies: [{name: a}, {name: b, dialer-proxy: a}]".into(),
        );
        let (state, _) = convert(input)?;
        assert_eq!(state.active().chain.as_ref().unwrap(), &["a", "b"]);
        for (file, content) in [
            ("s1.js", "function main() { throw new Error('PRIVATE'); }"),
            ("Merge.yaml", "proxies: []"),
            ("p1.yaml", "append: [{name: other, dialer-proxy: entry}]"),
            ("p1.yaml", "delete: [entry]"),
        ] {
            let mut input = fixture();
            input.files.insert(file.into(), content.into());
            let (state, notes) = convert(input)?;
            assert!(state.active().chain.is_none());
            assert!(state.active().yaml.contains("dialer-proxy"));
            assert!(!notes.join("").contains("PRIVATE"));
        }
        Ok(())
    }

    #[test]
    fn malformed_edits_and_unsafe_file_references_are_isolated() -> Result<()> {
        let mut input = fixture();
        input.files.insert("r1.yaml".into(), "delete: [1]".into());
        input
            .files
            .insert("g1.yaml".into(), "prepend: PRIVATE".into());
        input
            .files
            .insert("../other.yaml".into(), "append: [PRIVATE]".into());
        input.profiles["items"][4]["file"] = json!("../other.yaml");
        input.profiles["items"][6]["option"] = json!({
            "rules":"r1","groups":"g1","proxies":"p1","merge":"s1",
            "with_proxy":true,"timeout_seconds":999,"user_agent":"PRIVATE\r\nHeader",
            "allow_auto_update":false,"update_interval":30
        });
        let (state, notes) = convert(input)?;
        let p = state.active();
        assert!(p.enhancement == Enhancement::default());
        let source = p.source.as_ref().unwrap();
        assert!(!source.use_proxy && source.system_proxy && source.user_agent.is_empty());
        assert_eq!(source.paused_interval, None);
        assert_eq!((source.interval, source.timeout_secs), (0, 300));
        assert!(!notes.join("").contains("PRIVATE"));
        assert!(!notes.join("").contains("manual updates"));
        Ok(())
    }

    #[test]
    fn privileged_settings_and_secrets_excluded() -> Result<()> {
        let mut input = fixture();
        let pac = "function FindProxyForURL(url, host) { return 'PROXY %proxy_host%:%mixed-port%'; }\n// %unknown%\n";
        input.verge = json!({"enable_system_proxy":true,"enable_proxy_guard":true,"enable_tun_mode":true,
            "pac_file_content":pac,
            "enable_external_controller":true,"verge_http_enabled":true,"verge_socks_enabled":true,
            "proxy_auto_config":true,"enable_global_hotkey":true,"hotkeys":["HIDDEN"],"enable_auto_launch":true,
            "enable_silent_start":true,"enable_auto_delay_detection":true,"enable_auto_backup_schedule":true,
            "auto_backup_on_change":true,"startup_script":"HIDDEN","webdav_password":"HIDDEN",
            "menu_order":["profiles"],"tray_event":"system_proxy"});
        input.clash = json!({"secret":"HIDDEN","external-controller":"0.0.0.0:9090","allow-lan":true,"port":9999});
        input.files.insert(
            "local.yaml".into(),
            "authentication: [HIDDEN]\nsecret: HIDDEN\nrules: []\nlisteners: [HIDDEN]".into(),
        );
        input.files.insert(
            "Merge.yaml".into(),
            "SECRET: HIDDEN\ndns: {listen: HIDDEN}".into(),
        );
        input.profiles["items"][6]["url"] = json!("https://user:HIDDEN@example.invalid/");
        let (state, warnings) = convert(input)?;
        assert!(!String::from_utf8(state.encode()?)?.contains("HIDDEN"));
        assert!(!warnings.join("").contains("HIDDEN"));
        assert!(state.active().source.is_none());
        let n = &state.network;
        assert_eq!(n.ports().count(), 1);
        assert!(!n.allow_lan && !n.pac && !n.tun && n.controller_secret.is_empty());
        assert_eq!(n.pac_script, pac);
        assert_eq!(n.guard_seconds, 0);
        let p = &state.preferences;
        assert!(!p.background && !p.start_core && !p.silent && !p.backup_on_change);
        assert!(p.hotkeys.is_empty() && p.tray_menu.is_empty() && p.tray_event.is_empty());
        assert_eq!(
            (
                p.auto_delay_minutes,
                p.auto_backup_hours,
                p.auto_lite_minutes
            ),
            (0, 0, 0)
        );
        Ok(())
    }

    #[test]
    fn unresolved_and_ambiguous_data() -> Result<()> {
        let mut input = fixture();
        input.files.remove("R1.yaml");
        let (state, notes) = convert(input)?;
        assert_eq!(state.active().name, "第一份");
        assert!(
            notes
                .iter()
                .any(|s| s.contains("selected the first available profile"))
        );
        let mut input = fixture();
        input.profiles["items"][1]["uid"] = json!("R1");
        assert!(convert(input).is_err());
        let mut input = fixture();
        let links = "proxies: [{name: A, dialer-proxy: B}, {name: B, dialer-proxy: A}]";
        input.files.insert("R1.yaml".into(), links.into());
        let (state, _) = convert(input)?;
        assert!(state.active().chain.is_none());
        assert_eq!(&*state.active().yaml, links);
        Ok(())
    }

    #[test]
    fn provider_timers_and_credentials_are_separate() -> Result<()> {
        let mut input = fixture();
        input.files.insert(
            "R1.yaml".into(),
            r#"
proxy-providers:
  group:
    type: http
    url: https://example.invalid/list?token=PRIVATE
    interval: 300
    health-check: {enable: true, interval: 45}
rule-providers:
  rules: {type: http, interval: 3600}
proxies:
  - {name: example, type: ss, password: PRIVATE}
"#
            .into(),
        );
        let (state, warnings) = convert(input)?;
        let map = mapping(&state.active().yaml).unwrap();
        assert_eq!(map["proxy-providers"]["group"]["interval"], 0);
        assert_eq!(
            map["proxy-providers"]["group"]["health-check"]["enable"],
            false
        );
        assert_eq!(map["rule-providers"]["rules"]["interval"], 0);
        assert_eq!(map["proxies"][0]["password"], "PRIVATE");
        assert!(!warnings.join("").contains("PRIVATE"));
        let state = State::decode(&state.encode()?)?;
        let mut edit = state.active().clone();
        assert!(edit.has_paused_providers());
        let metadata = serde_json::to_string(&edit.paused_providers)?;
        assert!(!metadata.contains("PRIVATE") && !metadata.contains("group"));
        state.resume_providers(&mut edit)?;
        let resumed = mapping(&edit.yaml).unwrap();
        assert_eq!(resumed["proxy-providers"]["group"]["interval"], 300);
        assert_eq!(
            resumed["proxy-providers"]["group"]["health-check"],
            json!({"enable":true,"interval":45})
        );
        assert_eq!(resumed["rule-providers"]["rules"]["interval"], 3600);
        assert_eq!(edit.source.unwrap().interval, 0);
        assert!(state.active().has_paused_providers());
        Ok(())
    }

    #[test]
    fn provider_resume_is_local_and_respects_merge_precedence() -> Result<()> {
        let mut input = fixture();
        input.files.insert(
            "Merge.yaml".into(),
            r#"
proxy-providers:
  shared: {interval: 30, health-check: {enable: true, interval: 15}}
  disabled: {interval: 40, health-check: {enable: true}}
rule-providers:
  rules: {interval: 50}
"#
            .into(),
        );
        input.files.insert(
            "m1.yaml".into(),
            r#"
proxy-providers:
  shared: {interval: 90, health-check: {lazy: true}}
  disabled: {interval: 0, health-check: {enable: false}}
  local: {interval: -1, health-check: {enable: true}}
rule-providers:
  wrong: {interval: 18446744073709551615}
"#
            .into(),
        );
        let (state, _) = convert(input)?;
        let state = State::decode(&state.encode()?)?;
        let mut edit = state.active().clone();
        let shared = mapping(&state.global.merge).unwrap();
        assert_eq!(shared["proxy-providers"]["shared"]["interval"], 0);
        assert_eq!(
            shared["proxy-providers"]["shared"]["health-check"]["enable"],
            false
        );
        state.resume_providers(&mut edit)?;
        assert!(!edit.has_paused_providers());
        assert!(state.resume_providers(&mut edit).is_err());
        let local = mapping(&edit.enhancement.merge).unwrap();
        assert_eq!(
            local["proxy-providers"]["shared"],
            json!({"interval":90,"health-check":{"lazy":true,"enable":true}})
        );
        assert_eq!(
            local["proxy-providers"]["disabled"],
            json!({"interval":0,"health-check":{"enable":false}})
        );
        assert_eq!(
            local["proxy-providers"]["local"],
            json!({"interval":0,"health-check":{"enable":true}})
        );
        assert_eq!(local["rule-providers"]["rules"]["interval"], 50);
        assert_eq!(local["rule-providers"]["wrong"]["interval"], 0);
        assert!(state.profiles[0].enhancement.merge.is_empty());
        assert!(state.profiles[0].has_paused_providers());
        assert_eq!(mapping(&state.global.merge).unwrap(), shared);
        Ok(())
    }

    #[test]
    fn provider_resume_rejects_replacements_without_partial_edits() -> Result<()> {
        let mut input = fixture();
        input.files.insert(
            "R1.yaml".into(),
            "proxy-providers: {x: {interval: 600}}".into(),
        );
        let (mut state, _) = convert(input)?;
        for change in 0..5 {
            let mut edit = state.active().clone();
            match change {
                0 => edit.source.as_mut().unwrap().url.push_str("/other"),
                1 => edit.yaml = "proxy-providers: {x: {interval: 0, url: other}}".into(),
                2 => edit.enhancement.merge = "proxy-providers: {x: {interval: 10}}".into(),
                3 => edit.id = uuid::Uuid::new_v4(),
                _ => state.global.merge = "proxy-providers: {x: {url: other}}".into(),
            }
            let before = edit.clone();
            assert!(state.resume_providers(&mut edit).is_err());
            assert!(before == edit);
        }
        Ok(())
    }
}
