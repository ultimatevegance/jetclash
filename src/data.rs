//! Single-writer, atomic state. Credentials and imported profiles are kept
//! outside application logs, outside the .app, and out of the core's cwd.
use anyhow::{Context, Result, bail, ensure};
use directories::ProjectDirs;
use jetclash_enhance::Enhancement;
use jetclash_subscription::Usage;
use serde::{Deserialize, Serialize};
use std::{
    cell::Cell,
    collections::{BTreeMap, HashSet},
    env,
    fs::{self, File},
    io::{ErrorKind, Read, Write},
    path::{Path, PathBuf},
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};
use tempfile::NamedTempFile;
use uuid::Uuid;

mod dns;
mod forwarding;
mod sites;
pub use forwarding::{ForwardProtocol, PortForward};
pub use sites::TestSite;

pub const MAX_PROFILE: u64 = 16 * 1024 * 1024;
const MAX_STATE: u64 = 64 * 1024 * 1024;
pub const STARTER: &str = include_str!("../assets/local.yaml");
pub const DEFAULT_TEST: &str = "https://cp.cloudflare.com/generate_204";
pub const DEFAULT_PAC: &str = r#"function FindProxyForURL(url, host) {
  if (isPlainHostName(host) || host === "localhost" || host === "127.0.0.1" || shExpMatch(host, "*.local"))
    return "DIRECT";
  return "PROXY 127.0.0.1:%mixed-port%; SOCKS5 127.0.0.1:%mixed-port%; DIRECT";
}"#;

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[derive(Default, Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    #[default]
    Rule,
    Global,
    Direct,
}

impl Mode {
    pub const ALL: [Self; 3] = [Self::Rule, Self::Global, Self::Direct];
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Rule => "rule",
            Self::Global => "global",
            Self::Direct => "direct",
        }
    }
    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|mode| mode.as_str().eq_ignore_ascii_case(value))
    }
}

#[derive(Default, Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Appearance {
    #[default]
    System,
    Light,
    Dark,
}

/// `Default` also identifies the original, accent-only configuration. An
/// installation without a saved design theme keeps its previous colors.
#[derive(Default, Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DesignTheme {
    #[default]
    Default,
    Sky,
    Lavender,
    Mint,
    Netflix,
    Uber,
    Brutalism,
    Glass,
    Mouve,
}

impl DesignTheme {
    pub const ALL: [Self; 9] = [
        Self::Default,
        Self::Sky,
        Self::Lavender,
        Self::Mint,
        Self::Netflix,
        Self::Uber,
        Self::Brutalism,
        Self::Glass,
        Self::Mouve,
    ];

    /// Store one canonical accent per preset, independent of the current OS
    /// appearance. A user-entered HEX override stays fixed across light/dark.
    pub fn accent(self, dark: bool) -> &'static str {
        match self {
            Self::Default => "0485F7",
            Self::Sky => "7DD3FC",
            Self::Lavender => "C084FC",
            Self::Mint => "86EFAC",
            Self::Netflix => "E50914",
            Self::Uber => {
                if dark {
                    "FAFAFA"
                } else {
                    "000000"
                }
            }
            Self::Brutalism => {
                if dark {
                    "FCFCFC"
                } else {
                    "18181B"
                }
            }
            Self::Glass => {
                if dark {
                    "F8F8F9"
                } else {
                    "2B2E31"
                }
            }
            Self::Mouve => {
                if dark {
                    "AE84F2"
                } else {
                    "8451C9"
                }
            }
        }
    }
}

#[derive(Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Network {
    pub mode: Mode,
    pub log_level: String,
    pub mixed_port: u16,
    pub http_port: Option<u16>,
    pub socks_port: Option<u16>,
    pub redir_port: Option<u16>,
    pub tproxy_port: Option<u16>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub forwards: Vec<PortForward>,
    pub controller_port: Option<u16>,
    pub controller_secret: String,
    pub cors: String,
    pub interface: String,
    pub allow_lan: bool,
    pub ipv6: bool,
    pub unified_delay: bool,
    pub tcp_concurrent: bool,
    pub builtins: bool,
    pub tun: bool,
    pub tun_stack: String,
    pub tun_yaml: String,
    pub dns_enabled: bool,
    pub dns_yaml: String,
    pub extra_yaml: String,
    pub bypass: String,
    pub use_default_bypass: bool,
    pub pac: bool,
    pub pac_script: String,
    pub guard_seconds: u64,
}

impl Default for Network {
    fn default() -> Self {
        Self {
            mode: Mode::Rule, log_level: "info".into(),
            mixed_port: 7897, http_port: None, socks_port: None, redir_port: None, tproxy_port: None,
            forwards: Vec::new(), controller_port: None, controller_secret: String::new(), cors: String::new(),
            interface: String::new(), allow_lan: false, ipv6: true, unified_delay: true,
            tcp_concurrent: true, builtins: true, tun: false, tun_stack: "mixed".into(),
            tun_yaml: "auto-route: true\nstrict-route: false\nauto-detect-interface: true\ndns-hijack:\n  - any:53\n".into(),
            dns_enabled: false,
            dns_yaml: "enable: true\nenhanced-mode: fake-ip\nfake-ip-range: 198.18.0.1/16\nnameserver:\n  - https://dns.alidns.com/dns-query\n  - https://cloudflare-dns.com/dns-query\n".into(),
            extra_yaml: String::new(), bypass: String::new(), use_default_bypass: true, pac: false, pac_script: DEFAULT_PAC.into(), guard_seconds: 0,
        }
    }
}

impl Network {
    pub fn ports(&self) -> impl Iterator<Item = u16> {
        [
            Some(self.mixed_port),
            self.http_port,
            self.socks_port,
            self.redir_port,
            self.tproxy_port,
            self.controller_port,
        ]
        .into_iter()
        .flatten()
        .chain(self.active_forwards().map(|item| item.local_port))
    }

    pub fn validate(&self) -> Result<()> {
        self.validate_forwards()?;
        let mut ports = HashSet::new();
        for p in self.ports() {
            ensure!(
                p > 0 && ports.insert(p),
                msgid!("Invalid or duplicate port.")
            );
        }
        ensure!(
            jetclash_tun::stack_name(&self.tun_stack).is_some(),
            msgid!("Invalid TUN stack")
        );
        ensure!(
            matches!(
                self.log_level.as_str(),
                "silent" | "error" | "warning" | "info" | "debug" | "trace"
            ),
            "Invalid log level"
        );
        ensure!(
            self.controller_secret.is_empty()
                || (self.controller_secret.len() >= 12
                    && self.controller_secret.bytes().all(|c| c.is_ascii_graphic())),
            msgid!("Use at least 12 visible ASCII characters")
        );
        ensure!(
            self.guard_seconds == 0 || (5..=86400).contains(&self.guard_seconds),
            msgid!("Guard interval must be 0 (disabled) or 5–86400 seconds")
        );
        ensure!(
            !self.pac || self.pac_script.contains("FindProxyForURL"),
            msgid!("PAC script is missing FindProxyForURL")
        );
        ensure!(self.pac_script.len() < 1024 * 1024, "PAC exceeds 1 MiB");
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum LogOrder {
    #[default]
    Asc,
    Desc,
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum OverviewChart {
    #[default]
    Line,
    Bars,
}

#[test]
fn overview_chart_defaults_to_lines_and_remembers_bars_independently() {
    let mut prefs: Preferences = serde_json::from_str(r#"{"show_graph":false}"#).unwrap();
    assert_eq!(prefs.overview_chart, OverviewChart::Line);
    prefs.overview_chart = OverviewChart::Bars;
    let json = serde_json::to_value(&prefs).unwrap();
    assert_eq!(json["overview_chart"], "bars");
    let saved: Preferences = serde_json::from_value(json).unwrap();
    assert_eq!(saved.overview_chart, OverviewChart::Bars);
    assert!(!saved.show_graph);
    assert!(serde_json::from_str::<Preferences>(r#"{"overview_chart":"donut"}"#).is_err());
}

#[test]
fn log_view_preferences_default_round_trip_and_reject_unknown_values() {
    let mut prefs: Preferences = serde_json::from_str("{}").unwrap();
    assert!(!prefs.log_paused);
    assert_eq!(prefs.log_filter, None);
    assert_eq!(prefs.log_order, LogOrder::Asc);
    prefs.log_paused = true;
    prefs.log_filter = Some(crate::runtime::log::Level::Warning);
    prefs.log_order = LogOrder::Desc;
    let json = serde_json::to_value(&prefs).unwrap();
    assert_eq!(json["log_filter"], "warning");
    assert_eq!(json["log_order"], "desc");
    assert_eq!(json["log_paused"], true);
    assert!(serde_json::from_value::<Preferences>(json).unwrap() == prefs);
    for invalid in [
        r#"{"log_filter":"private query"}"#,
        r#"{"log_order":"sideways"}"#,
    ] {
        assert!(serde_json::from_str::<Preferences>(invalid).is_err());
    }
}

#[derive(Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Preferences {
    pub appearance: Appearance,
    #[serde(default)]
    pub design_theme: DesignTheme,
    pub vibrant_palette: bool,
    pub language: String,
    #[serde(default = "legacy_accent")]
    pub accent: String,
    /// Distinguishes an explicit HEX value equal to the light preset from
    /// a request to follow the preset across both appearances.
    pub custom_accent: bool,
    pub font: String,
    pub glass: u8,
    pub window_blur: bool,
    pub compact: bool,
    /// A presentation preference only. The stored profile order stays manual.
    #[serde(skip_serializing_if = "enabled_by_default")]
    pub pin_active_subscription: bool,
    pub start_page: String,
    pub background: bool,
    pub silent: bool,
    pub start_core: bool,
    pub close_on_switch: bool,
    pub auto_select_parent: bool,
    pub tray_speed: bool,
    /// A macOS-only control. Other platforms preserve it when importing a backup.
    #[serde(skip_serializing_if = "enabled_by_default")]
    pub show_in_dock: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub tray_mode_label: bool,
    pub tray_style: jetclash_desktop::TrayStyle,
    /// Round-trip the old preference for backups. New icons always share one mode dot.
    pub tray_color: jetclash_desktop::TrayColor,
    pub tray_menu: Vec<String>,
    pub tray_event: String,
    pub tray_inline_outbound_modes: bool,
    pub tray_proxy_groups_display_mode: String,
    pub collapsed: bool,
    pub menu_order: Vec<String>,
    #[serde(default)]
    pub hidden_pages: Vec<String>,
    pub notice_position: String,
    pub show_group_icons: bool,
    pub show_hidden_groups: bool,
    pub hover_delay: u64,
    pub auto_restart: bool,
    pub live_interval_ms: u64,
    pub favorites: Vec<String>,
    pub latency_sort: bool,
    pub show_flags: bool,
    /// App discovery and Mihomo checks have independent defaults.
    pub check_app_on_launch: bool,
    pub auto_check_update: bool,
    pub show_memory: bool,
    pub show_graph: bool,
    pub overview_chart: OverviewChart,
    pub pause_on_blur: bool,
    pub test_url: String,
    pub timeout_ms: u64,
    pub auto_delay_minutes: u64,
    pub columns: u8,
    pub auto_backup_hours: u64,
    pub backup_on_change: bool,
    pub auto_lite_minutes: u64,
    pub env_type: String,
    pub hotkeys_enabled: bool,
    pub hotkeys: BTreeMap<String, String>,
    #[serde(deserialize_with = "sites::deserialize")]
    pub test_sites: Vec<TestSite>,
    pub hidden_cards: Vec<String>,
    pub home_ip: bool,
    pub hide_public_ip: bool,
    pub home_sites: bool,
    pub home_system: bool,
    pub web_dashboards: Vec<String>,
    pub log_retention: u32,
    pub log_max_mib: u32,
    pub log_max_files: u32,
    pub log_app_level: crate::runtime::log::Level,
    pub log_paused: bool,
    pub log_filter: Option<crate::runtime::log::Level>,
    pub log_order: LogOrder,
    pub connection_columns: Vec<String>,
    pub connection_compact: bool,
    pub connection_secondary: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub connection_widths: BTreeMap<String, u16>,
}

fn legacy_accent() -> String {
    "126AEB".into()
}

// Keep the default readable by older builds that reject unknown fields.
fn enabled_by_default(enabled: &bool) -> bool {
    *enabled
}

#[test]
fn active_pin_defaults_on_and_remembers_opt_out() {
    let mut prefs: Preferences = serde_json::from_str("{}").unwrap();
    assert!(prefs.pin_active_subscription);
    assert!(
        serde_json::to_value(&prefs)
            .unwrap()
            .get("pin_active_subscription")
            .is_none()
    );
    prefs.pin_active_subscription = false;
    let saved = serde_json::to_value(prefs).unwrap();
    assert!(
        !serde_json::from_value::<Preferences>(saved)
            .unwrap()
            .pin_active_subscription
    );
}

impl Default for Preferences {
    fn default() -> Self {
        Self {
            appearance: Appearance::default(),
            design_theme: DesignTheme::Mouve,
            vibrant_palette: false,
            language: "system".into(),
            accent: DesignTheme::Mouve.accent(false).into(),
            custom_accent: false,
            font: String::new(),
            glass: 28,
            window_blur: true,
            compact: false,
            pin_active_subscription: true,
            start_page: "home".into(),
            background: true,
            silent: false,
            start_core: true,
            close_on_switch: false,
            auto_select_parent: false,
            tray_speed: false,
            show_in_dock: true,
            tray_mode_label: false,
            tray_style: Default::default(),
            tray_color: Default::default(),
            show_memory: true,
            show_graph: true,
            overview_chart: OverviewChart::default(),
            tray_menu: Vec::new(),
            tray_event: String::new(),
            tray_inline_outbound_modes: false,
            tray_proxy_groups_display_mode: String::new(),
            collapsed: false,
            menu_order: vec![],
            hidden_pages: vec![],
            notice_position: "bottom-right".into(),
            show_group_icons: false,
            show_hidden_groups: false,
            hover_delay: 0,
            auto_restart: true,
            live_interval_ms: 1000,
            favorites: vec![],
            latency_sort: false,
            show_flags: true,
            check_app_on_launch: true,
            auto_check_update: false,
            pause_on_blur: true,
            test_url: DEFAULT_TEST.into(),
            timeout_ms: 5000,
            auto_delay_minutes: 0,
            columns: 3,
            auto_backup_hours: 0,
            backup_on_change: false,
            auto_lite_minutes: 0,
            env_type: if cfg!(windows) { "powershell" } else { "bash" }.into(),
            hotkeys_enabled: true,
            hotkeys: BTreeMap::new(),
            test_sites: [
                ("Apple", "https://www.apple.com/library/test/success.html"),
                ("Baidu", "https://www.baidu.com/"),
                ("Cloudflare", DEFAULT_TEST),
                ("GitHub", "https://github.com/"),
                ("Google", "https://www.gstatic.com/generate_204"),
                ("YouTube", "https://www.youtube.com/generate_204"),
            ]
            .into_iter()
            .map(|(name, url)| TestSite {
                id: format!("default-{name}"),
                name: name.into(),
                url: url.into(),
            })
            .collect(),
            hidden_cards: vec![],
            home_ip: false,
            hide_public_ip: false,
            home_sites: false,
            home_system: false,
            web_dashboards: vec![
                "https://metacubex.github.io/metacubexd/".into(),
                "https://yacd.metacubex.one/".into(),
                "https://board.zash.run.place/".into(),
            ],
            log_retention: 7,
            log_max_mib: 8,
            log_max_files: 14,
            log_app_level: crate::runtime::log::Level::Debug,
            log_paused: false,
            log_filter: None,
            log_order: LogOrder::Asc,
            connection_columns: vec![],
            connection_compact: false,
            connection_secondary: "process".into(),
            connection_widths: BTreeMap::new(),
        }
    }
}

pub fn web_url(s: &str) -> Result<url::Url> {
    let parsed = url::Url::parse(s).ok().filter(|u| {
        matches!(u.scheme(), "http" | "https")
            && u.has_host()
            && u.username().is_empty()
            && u.password().is_none()
    });
    parsed.context(msgid!("Enter a valid HTTP(S) URL"))
}

pub fn validate_test_url(value: &str) -> Result<()> {
    // URL parsers can silently repair missing slashes and strip controls.
    // Reject ambiguous inputs before passing the original string to Mihomo.
    ensure!(
        value.len() <= 4096
            && !value.contains(|c: char| c.is_whitespace() || c.is_control() || c == '\\')
            && value.split_once("://").is_some_and(|(scheme, rest)| {
                (scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https"))
                    && !rest.starts_with('/')
                    && !rest
                        .split(['/', '?', '#'])
                        .next()
                        .unwrap_or("")
                        .contains('@')
            }),
        msgid!("Enter a valid HTTP(S) URL")
    );
    web_url(value)?;
    Ok(())
}

impl Preferences {
    pub fn select_theme(&mut self, theme: DesignTheme) {
        self.design_theme = theme;
        self.accent = theme.accent(false).into();
        self.custom_accent = false;
    }

    pub fn accent_hex(&self, dark: bool) -> &str {
        if !self.custom_accent
            && self
                .accent
                .eq_ignore_ascii_case(self.design_theme.accent(false))
        {
            self.design_theme.accent(dark)
        } else {
            &self.accent
        }
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            (1..=6).contains(&self.columns),
            msgid!("Proxy layout must use 1–6 columns")
        );
        ensure!(
            self.accent.len() == 6 && self.accent.bytes().all(|b| b.is_ascii_hexdigit()),
            msgid!("Invalid color")
        );
        ensure!(self.glass <= 80, msgid!("Transparency must be 0–80"));
        ensure!(
            (250..=10_000).contains(&self.live_interval_ms),
            msgid!("Refresh interval must be 250–10000 ms")
        );
        ensure!(
            self.hover_delay <= 10_000,
            msgid!("Hover delay cannot exceed 10 seconds")
        );
        ensure!(
            self.log_retention <= 365,
            msgid!("Log retention must be 0–365 days")
        );
        ensure!(
            (1..=64).contains(&self.log_max_mib),
            msgid!("Log file size must be 1–64 MiB")
        );
        ensure!(
            (1..=100).contains(&self.log_max_files),
            msgid!("Log file count must be 1–100")
        );
        ensure!(
            self.connection_columns.len() <= 32
                && self.connection_columns.iter().all(|name| name.len() <= 48)
                && self.connection_secondary.len() <= 48,
            "Invalid connection columns"
        );
        ensure!(
            self.connection_widths.len() <= 32
                && self
                    .connection_widths
                    .iter()
                    .all(|(name, &w)| name.len() <= 48 && (60..=800).contains(&w)),
            "Invalid connection column widths"
        );
        ensure!(
            self.hotkeys.len() <= 64 && self.hotkeys.values().all(|s| s.len() <= 150),
            "Invalid shortcut settings"
        );
        ensure!(
            (100..=32_767).contains(&self.timeout_ms),
            msgid!("Latency timeout must be 100–32767 ms")
        );
        ensure!(
            self.auto_backup_hours <= 8760
                && self.auto_delay_minutes <= 43200
                && self.auto_lite_minutes <= 43200,
            msgid!("Invalid schedule interval")
        );
        web_url(&self.test_url)?;
        sites::validate(&self.test_sites)?;
        for address in &self.web_dashboards {
            web_url(address)?;
        }
        Ok(())
    }
}

#[derive(Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Source {
    pub url: String,
    pub user_agent: String,
    pub timeout_secs: u64,
    pub interval: u64,
    /// Imported minutes awaiting explicit reactivation; never used by the scheduler.
    pub paused_interval: Option<u64>,
    /// Legacy JetClash stores use this flag for the running Mihomo listener.
    pub use_proxy: bool,
    pub system_proxy: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub trusted_redirect_hosts: Vec<String>,
    pub web_page: Option<String>,
    pub usage: Option<Usage>,
    /// Older stores used Profile::updated for both edits and downloads.
    /// An explicit zero means that this particular URL has never refreshed.
    pub refreshed: Option<u64>,
}

impl Source {
    pub fn edit_schedule(&mut self, minutes: Option<u64>, resume: bool) -> Result<()> {
        if let Some(paused) = self.paused_interval {
            let minutes = minutes.unwrap_or(paused);
            if resume {
                ensure!(minutes > 0, msgid!("Enter a positive update interval"));
                self.interval = minutes;
                self.paused_interval = None;
            } else {
                self.paused_interval = (minutes > 0).then_some(minutes);
            }
        } else if let Some(minutes) = minutes {
            self.interval = minutes;
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<()> {
        web_url(&self.url)?;
        ensure!(
            !(self.use_proxy && self.system_proxy),
            "Conflicting subscription proxies"
        );
        ensure!(
            self.trusted_redirect_hosts.len() <= 16
                && self
                    .trusted_redirect_hosts
                    .iter()
                    .all(|host| jetclash_subscription::valid_redirect_host(host)),
            msgid!("Enter up to 16 exact hostnames without schemes, ports or wildcards")
        );
        ensure!(
            self.web_page
                .as_deref()
                .is_none_or(jetclash_subscription::valid_web_page),
            "Invalid subscription website"
        );
        ensure!(
            self.user_agent.len() <= 512 && !self.user_agent.contains(['\r', '\n']),
            "Invalid User-Agent"
        );
        ensure!(
            (1..=300).contains(&self.timeout_secs)
                && self.interval <= 525_600
                && self
                    .paused_interval
                    .is_none_or(|n| self.interval == 0 && (1..=525_600).contains(&n)),
            msgid!("Invalid subscription interval or timeout")
        );
        Ok(())
    }
}

#[cfg(test)]
mod source_tests {
    use super::*;

    #[test]
    fn old_proxy_and_blank_schedule_survive_edits() -> Result<()> {
        let mut source: Source = serde_json::from_str(
            r#"{"url":"https://example.invalid","timeout_secs":20,"use_proxy":true,"interval":30}"#,
        )?;
        source.edit_schedule(None, false)?;
        source.validate()?;
        assert!(source.use_proxy && !source.system_proxy);
        assert_eq!(source.interval, 30);
        source.system_proxy = true;
        assert!(source.validate().is_err());
        Ok(())
    }

    #[test]
    fn redirect_permissions_default_to_empty_and_require_exact_hosts() -> Result<()> {
        let mut source: Source =
            serde_json::from_str(r#"{"url":"https://example.com","timeout_secs":20}"#)?;
        assert!(source.trusted_redirect_hosts.is_empty());
        source.trusted_redirect_hosts = vec!["cdn.example.com".into()];
        source.validate()?;
        let saved: Source = serde_json::from_slice(&serde_json::to_vec(&source)?)?;
        assert!(saved == source);
        for invalid in ["*.example.com", "127.0.0.1", "https://cdn.example.com"] {
            source.trusted_redirect_hosts = vec![invalid.into()];
            assert!(source.validate().is_err());
        }
        source.trusted_redirect_hosts = vec!["cdn.example.com".into(); 17];
        assert!(source.validate().is_err());
        Ok(())
    }

    #[test]
    fn paused_schedule_requires_explicit_resume_and_a_valid_interval() -> Result<()> {
        let mut source = Source {
            url: "https://example.invalid".into(),
            timeout_secs: 20,
            paused_interval: Some(30),
            ..Default::default()
        };
        source.edit_schedule(None, false)?;
        assert_eq!(source.paused_interval, Some(30));
        source.edit_schedule(Some(40), false)?;
        assert_eq!(source.interval, 0);
        assert!(source.edit_schedule(Some(0), true).is_err());
        source.edit_schedule(None, true)?;
        assert_eq!(source.interval, 40);
        assert_eq!(source.paused_interval, None);
        source.validate()?;
        source.paused_interval = Some(40);
        assert!(source.validate().is_err());
        source.interval = 0;
        source.paused_interval = Some(525_601);
        assert!(source.validate().is_err());
        source.paused_interval = None;
        source.web_page = Some("https://user:secret@example.invalid".into());
        assert!(source.validate().is_err());
        Ok(())
    }
}

#[derive(Clone, Serialize, Deserialize, PartialEq)]
pub struct Profile {
    pub id: Uuid,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub updated: u64,
    pub yaml: Arc<str>,
    pub source: Option<Source>,
    #[serde(default)]
    pub enhancement: Enhancement,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) paused_providers: Option<crate::migration::PausedProviders>,
    #[serde(default)]
    pub selected: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub group_test_urls: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rule_library: Vec<crate::rules::Binding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) dns_override: Option<dns::Override>,
    #[serde(default)]
    pub chain: Option<Vec<String>>,
}

impl Profile {
    pub fn set_group_test_url(&mut self, group: &str, url: &str) -> Result<()> {
        let url = url.trim();
        if url.is_empty() {
            self.group_test_urls.remove(group);
        } else {
            validate_test_url(url)?;
            ensure!(
                !group.is_empty() && group.len() <= 4096,
                "Invalid proxy group"
            );
            ensure!(
                self.group_test_urls.len() < 1024 || self.group_test_urls.contains_key(group),
                "Too many group test URLs"
            );
            self.group_test_urls
                .insert(group.to_owned(), url.to_owned());
        }
        Ok(())
    }

    pub fn has_paused_providers(&self) -> bool {
        self.paused_providers.is_some()
    }

    pub fn last_refresh(&self) -> Option<u64> {
        let time = self.source.as_ref()?.refreshed.unwrap_or(self.updated);
        (time > 0).then_some(time)
    }

    /// Due time shared by the scheduler and the subscription list. Switching
    /// the URL or editing YAML must not claim a successful download.
    pub fn next_refresh(&self) -> Option<u64> {
        let minutes = self.source.as_ref()?.interval;
        (minutes > 0).then(|| {
            self.last_refresh()
                .unwrap_or(self.updated)
                .saturating_add(minutes.saturating_mul(60))
        })
    }

    pub fn local(name: impl Into<String>, yaml: impl Into<Arc<str>>) -> Self {
        Self {
            id: Uuid::new_v4(),
            name: name.into(),
            description: String::new(),
            updated: now(),
            yaml: yaml.into(),
            source: None,
            enhancement: Enhancement::default(),
            paused_providers: None,
            selected: BTreeMap::new(),
            group_test_urls: BTreeMap::new(),
            rule_library: Vec::new(),
            dns_override: None,
            chain: None,
        }
    }
    pub fn validate(&self) -> Result<()> {
        ensure!(
            !self.name.trim().is_empty()
                && self.name.chars().count() <= 160
                && !self.name.contains(char::is_control),
            msgid!("Invalid profile name")
        );
        ensure!(
            !self.yaml.is_empty() && self.yaml.len() as u64 <= MAX_PROFILE,
            msgid!("Empty or oversized profile")
        );
        if let Some(s) = &self.source {
            s.validate()?;
        }
        crate::rules::validate(&self.rule_library)?;
        ensure!(
            self.group_test_urls.len() <= 1024,
            "Too many group test URLs"
        );
        for (group, url) in &self.group_test_urls {
            ensure!(
                !group.is_empty() && group.len() <= 4096,
                "Invalid proxy group"
            );
            validate_test_url(url)?;
        }
        Ok(())
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct State {
    format: u32,
    #[serde(default, skip_serializing)]
    snapshot: Uuid,
    pub preferences: Preferences,
    pub network: Network,
    pub profiles: Vec<Profile>,
    pub active: Uuid,
    #[serde(default)]
    pub global: Enhancement,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) global_timers: crate::migration::Timers,
}

impl Default for State {
    fn default() -> Self {
        let starter = Profile::local("Local · DIRECT", STARTER);
        Self {
            format: 1,
            snapshot: Uuid::nil(),
            // New installations only. Existing documents use Preferences'
            // original defaults when either field was absent.
            preferences: Preferences {
                backup_on_change: true,
                tray_proxy_groups_display_mode: "inline".into(),
                ..Preferences::default()
            },
            network: Network::default(),
            active: starter.id,
            profiles: vec![starter],
            global: Enhancement::default(),
            global_timers: Vec::new(),
        }
    }
}

impl State {
    pub fn active(&self) -> &Profile {
        // All state updates validate the selected ID before publication.
        self.profiles
            .iter()
            .find(|p| p.id == self.active)
            .expect("validated active profile")
    }
    pub fn profile_mut(&mut self, id: Uuid) -> Result<&mut Profile> {
        self.profiles
            .iter_mut()
            .find(|p| p.id == id)
            .context(msgid!("Profile no longer exists"))
    }
    pub fn profile(&self, id: Uuid) -> Result<&Profile> {
        self.profiles
            .iter()
            .find(|p| p.id == id)
            .context(msgid!("Profile no longer exists"))
    }
    pub fn decode(input: &[u8]) -> Result<Self> {
        ensure!(
            input.len() as u64 <= MAX_STATE,
            "Application state exceeds 64 MiB"
        );
        let mut state: Self = serde_json::from_slice(input)
            .map_err(|e| anyhow::anyhow!("Invalid state file ({}:{})", e.line(), e.column()))?;
        state.network.tun_stack.make_ascii_lowercase();
        state.validate()?;
        state.review_dns();
        Ok(state)
    }
    pub fn validate(&self) -> Result<()> {
        ensure!(self.format == 1, msgid!("Unsupported state version"));
        self.network.validate()?;
        self.preferences.validate()?;
        let mut seen = HashSet::new();
        for p in &self.profiles {
            ensure!(seen.insert(p.id), msgid!("Duplicate profile ID"));
            p.validate()?;
        }
        ensure!(
            seen.contains(&self.active),
            msgid!("Missing active profile")
        );
        Ok(())
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let data = serde_json::to_vec(self)?;
        ensure!(
            data.len() as u64 <= MAX_STATE,
            msgid!("State exceeds 64 MiB")
        );
        Ok(data)
    }
}

pub fn private_dir(path: &Path) -> Result<()> {
    fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

pub fn atomic_write(path: &Path, data: &[u8]) -> Result<()> {
    let parent = path.parent().context("Missing parent directory")?;
    let mut tmp = NamedTempFile::new_in(parent)?;
    tmp.write_all(data)?;
    tmp.as_file().sync_all()?;
    tmp.persist(path).map_err(|e| e.error)?;
    Ok(())
}

pub fn read_limited(path: &Path, max: u64) -> Result<Vec<u8>> {
    let file = File::open(path)?;
    ensure!(file.metadata()?.is_file(), msgid!("Select a regular file"));
    let mut bytes = vec![];
    file.take(max + 1).read_to_end(&mut bytes)?;
    ensure!((bytes.len() as u64) <= max, msgid!("File too large"));
    Ok(bytes)
}

pub struct Store {
    pub root: PathBuf,
    _lock: File,
    snapshot: Cell<Uuid>,
    routing_limit: Cell<u64>,
}

#[derive(Serialize)]
struct Document<'a> {
    snapshot: Uuid,
    #[serde(flatten)]
    state: &'a State,
}

// Count canonical JSON without allocating another copy of the subscriptions.
// The input file may contain whitespace or omit fields with serde defaults.
fn json_size(value: &impl Serialize) -> Result<u64> {
    #[derive(Default)]
    struct Counter(u64);
    impl Write for Counter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0 += bytes.len() as u64;
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut counter = Counter::default();
    serde_json::to_writer(&mut counter, value)?;
    Ok(counter.0)
}

// Mode and selection changes are frequent. Keep them in a small file bound
// to one exact state snapshot, avoiding rewriting multi-MiB subscriptions.
#[derive(Serialize, Deserialize)]
struct Routing<S = BTreeMap<String, String>> {
    snapshot: Uuid,
    active: Uuid,
    mode: Mode,
    level: String,
    selected: S,
}

impl<'a> Document<'a> {
    fn routing(&self) -> Routing<&'a BTreeMap<String, String>> {
        Routing {
            snapshot: self.snapshot,
            active: self.state.active,
            mode: self.state.network.mode,
            level: self.state.network.log_level.clone(),
            selected: &self.state.active().selected,
        }
    }

    // Replacing mode, level and selected changes both compact JSON lengths
    // by exactly the same number of bytes. Document includes the snapshot
    // omitted by State::encode, so fitting it also guarantees a backup fits.
    fn routing_limit(&self, document_size: u64) -> Result<u64> {
        Ok((MAX_STATE + json_size(&self.routing())?).saturating_sub(document_size))
    }
}

impl Store {
    pub fn location() -> Result<PathBuf> {
        if let Some(custom) = env::var_os("JETCLASH_HOME") {
            let path = PathBuf::from(custom);
            ensure!(
                path.is_absolute() && path.parent().is_some(),
                "JETCLASH_HOME must be an absolute application directory"
            );
            return Ok(path);
        }
        let exe = env::current_exe()?;
        if let Some(dir) = exe.parent()
            && dir.join(".portable").is_file()
        {
            return Ok(dir.join("JetClashData"));
        }
        let dirs = ProjectDirs::from("app", "justus", "JetClash")
            .context("Cannot find application data folder")?;
        Ok(dirs.data_local_dir().into())
    }
    pub fn open(root: PathBuf) -> Result<(Self, State)> {
        if !root.exists() {
            private_dir(&root)?;
        }
        let lock = File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(root.join("app.lock"))?;
        lock.try_lock().context(msgid!("Already running"))?;
        let store = Self {
            root,
            _lock: lock,
            snapshot: Cell::new(Uuid::nil()),
            routing_limit: Cell::new(0),
        };
        let file = store.root.join("state.json");
        let state = match read_limited(&file, MAX_STATE) {
            Ok(data) => {
                let mut state = State::decode(&data)?;
                // A saved request from an earlier build is not consent for a
                // new device lease. Only an explicit TUN command can open one.
                state.network.tun = false;
                drop(data);
                store.snapshot.set(state.snapshot);
                let document = Document {
                    snapshot: state.snapshot,
                    state: &state,
                };
                store
                    .routing_limit
                    .set(document.routing_limit(json_size(&document)?)?);
                let path = store.root.join("routing.json");
                if !state.snapshot.is_nil() && path.try_exists()? {
                    let data = read_limited(&path, MAX_STATE)?;
                    let route: Routing = serde_json::from_slice(&data)
                        .map_err(|_| anyhow::anyhow!("Invalid routing.json"))?;
                    // Older versions allowed an overlay that made a full save
                    // impossible. Leave both files untouched and use the base.
                    if route.snapshot == state.snapshot
                        && route.active == state.active
                        && json_size(&route)? <= store.routing_limit.get()
                    {
                        state.network.mode = route.mode;
                        state.network.log_level = route.level;
                        state.profile_mut(state.active)?.selected = route.selected;
                        state.validate()?;
                    }
                }
                state
            }
            Err(e)
                if e.downcast_ref::<std::io::Error>()
                    .is_some_and(|e| e.kind() == ErrorKind::NotFound) =>
            {
                let state = State::default();
                store.save(&state)?;
                state
            }
            Err(e) => bail!(e),
        };
        Ok((store, state))
    }
    pub fn save(&self, state: &State) -> Result<()> {
        state.validate()?;
        ensure!(!state.network.tun, "TUN consent is session-only");
        let snapshot = Uuid::new_v4();
        let document = Document { snapshot, state };
        let data = serde_json::to_vec(&document)?;
        ensure!(data.len() as u64 <= MAX_STATE, "State exceeds 64 MiB");
        let routing_limit = document.routing_limit(data.len() as u64)?;
        atomic_write(&self.root.join("state.json"), &data)?;
        self.snapshot.set(snapshot);
        self.routing_limit.set(routing_limit);
        let _ = fs::remove_file(self.root.join("routing.json"));
        Ok(())
    }
    // Bind one install handoff to the exact saved profile and its routing
    // overlay. Hash the on-disk bytes so new defaults in the next build do
    // not change the identity. No credentials travel to the installer.
    pub(crate) fn update_fingerprint(&self) -> Result<String> {
        let mut identity = String::new();
        for name in ["state.json", "routing.json"] {
            let path = self.root.join(name);
            if name == "routing.json" && !path.try_exists()? {
                break;
            }
            ensure!(path.symlink_metadata()?.is_file(), "Invalid update state");
            identity.push_str(&jetclash_updates::digest(&read_limited(&path, MAX_STATE)?));
        }
        Ok(jetclash_updates::digest(identity.as_bytes()))
    }

    pub fn save_routing(&self, state: &State) -> Result<()> {
        if self.snapshot.get().is_nil() {
            return self.save(state);
        }
        state.network.validate()?;
        let document = Document {
            snapshot: self.snapshot.get(),
            state,
        };
        let data = serde_json::to_vec(&document.routing())?;
        ensure!(
            data.len() as u64 <= self.routing_limit.get(),
            "State exceeds 64 MiB"
        );
        atomic_write(&self.root.join("routing.json"), &data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_checks_default_on_and_keep_both_saved_choices() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let (mut store, mut state) = Store::open(dir.path().into())?;
        assert!(state.preferences.check_app_on_launch);
        assert!(!state.preferences.auto_check_update);
        let legacy: Preferences = serde_json::from_str(r#"{"auto_check_update":true}"#)?;
        assert!(legacy.check_app_on_launch && legacy.auto_check_update);
        for (app, core) in [(false, true), (true, false), (true, true), (false, false)] {
            state.preferences.check_app_on_launch = app;
            state.preferences.auto_check_update = core;
            store.save(&state)?;
            drop(store);
            (store, state) = Store::open(dir.path().into())?;
            assert_eq!(state.preferences.check_app_on_launch, app);
            assert_eq!(state.preferences.auto_check_update, core);
        }
        Ok(())
    }

    #[test]
    fn tray_style_and_color_survive_relaunch() -> Result<()> {
        use jetclash_desktop::{TrayColor, TrayStyle};

        let legacy: Preferences = serde_json::from_str(r#"{"tray_speed":true}"#)?;
        assert!(legacy.tray_speed);
        assert!(legacy.show_in_dock);
        assert!(serde_json::to_value(&legacy)?.get("show_in_dock").is_none());
        assert!(!legacy.tray_mode_label);
        assert_eq!(legacy.tray_style, TrayStyle::FlyCat);
        assert_eq!(legacy.tray_color, TrayColor::default());
        let dir = tempfile::tempdir()?;
        let (store, mut state) = Store::open(dir.path().into())?;
        state.preferences.tray_style = TrayStyle::Paw;
        state.preferences.tray_color = TrayColor::Mono;
        state.preferences.tray_mode_label = true;
        state.preferences.show_in_dock = false;
        store.save(&state)?;
        drop(store);
        let (store, mut restored) = Store::open(dir.path().into())?;
        assert_eq!(restored.preferences.tray_style, TrayStyle::Paw);
        assert_eq!(restored.preferences.tray_color, TrayColor::Mono);
        assert!(restored.preferences.tray_mode_label);
        assert!(!restored.preferences.show_in_dock);
        assert!(
            serde_json::to_value(&restored.preferences)?
                .get("tray_custom")
                .is_none()
        );
        restored.preferences.tray_style = TrayStyle::PaperPlane;
        restored.preferences.tray_color = TrayColor::Status;
        store.save(&restored)?;
        drop(store);
        let (_, last) = Store::open(dir.path().into())?;
        assert_eq!(last.preferences.tray_style, TrayStyle::PaperPlane);
        assert_eq!(last.preferences.tray_color, TrayColor::Status);
        Ok(())
    }

    #[test]
    fn tray_icon_rejects_unknown_settings() {
        for invalid in [
            r#"{"tray_style":"custom"}"#,
            r#"{"tray_color":"custom"}"#,
            r#"{"tray_style":"absent"}"#,
        ] {
            assert!(
                serde_json::from_str::<Preferences>(invalid).is_err(),
                "{invalid}"
            );
        }
    }

    #[test]
    fn opening_a_legacy_store_drops_consent_but_keeps_adapter_preferences() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let (store, mut state) = Store::open(dir.path().into())?;
        state.network.tun_stack = "gvisor".into();
        state.network.tun_yaml = "mtu: 1350".into();
        state.network.tun = true;
        let legacy = serde_json::to_vec(&state)?;
        atomic_write(&dir.path().join("state.json"), &legacy)?;
        drop(store);
        let (store, restored) = Store::open(dir.path().into())?;
        assert!(!restored.network.tun);
        assert_eq!(restored.network.tun_stack, "gvisor");
        assert_eq!(restored.network.tun_yaml, "mtu: 1350");
        assert_eq!(fs::read(dir.path().join("state.json"))?, legacy);
        assert!(store.save(&state).is_err());
        store.save(&restored)?;
        assert!(
            !State::decode(&fs::read(dir.path().join("state.json"))?)?
                .network
                .tun
        );
        Ok(())
    }

    #[test]
    fn tray_groups_expand_only_for_new_installs() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let (store, fresh) = Store::open(dir.path().into())?;
        assert_eq!(fresh.preferences.tray_proxy_groups_display_mode, "inline");
        drop(store);

        let mut saved = serde_json::to_value(fresh)?;
        let key = "tray_proxy_groups_display_mode";
        saved["preferences"].as_object_mut().unwrap().remove(key);
        for choice in [
            None,
            Some("default"),
            Some("inline"),
            Some("hidden"),
            Some(""),
        ] {
            if let Some(value) = choice {
                saved["preferences"][key] = value.into();
            }
            let restored = State::decode(&serde_json::to_vec(&saved)?)?;
            assert_eq!(
                restored.preferences.tray_proxy_groups_display_mode,
                choice.unwrap_or_default()
            );
        }
        Ok(())
    }

    #[test]
    fn change_backup_defaults_on_only_for_new_state() -> Result<()> {
        let fresh = State::default();
        assert!(fresh.preferences.backup_on_change);
        assert_eq!(fresh.preferences.auto_backup_hours, 0);

        let mut saved = serde_json::to_value(fresh)?;
        let prefs = &mut saved["preferences"];
        prefs["auto_backup_hours"] = 24.into();
        prefs.as_object_mut().unwrap().remove("backup_on_change");
        for choice in [None, Some(false), Some(true)] {
            if let Some(enabled) = choice {
                saved["preferences"]["backup_on_change"] = enabled.into();
            }
            let restored = State::decode(&serde_json::to_vec(&saved)?)?;
            assert_eq!(
                restored.preferences.backup_on_change,
                choice.unwrap_or(false)
            );
            assert_eq!(restored.preferences.auto_backup_hours, 24);
        }
        Ok(())
    }

    #[test]
    fn routing_reserves_snapshot_space_and_ignores_oversized_legacy_overlay() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        let (store, mut state) = Store::open(root.into())?;
        state.network.mode = Mode::Global;
        state.network.log_level = "warning".into();
        state.profiles[0]
            .selected
            .insert("组\n".into(), "\"节点\\".into());
        let size = json_size(&Document {
            snapshot: store.snapshot.get(),
            state: &state,
        })?;
        let mut base = state.clone();
        base.profiles[0].description = "x".repeat((MAX_STATE - size) as usize);
        base.network.mode = Mode::Rule;
        base.network.log_level = "info".into();
        base.profiles[0].selected.clear();
        store.save(&base)?;
        state.profiles[0].description = std::mem::take(&mut base.profiles[0].description);
        store.save_routing(&state)?;
        let path = root.join("routing.json");
        let accepted = fs::read(&path)?;
        state.profiles[0]
            .selected
            .get_mut("组\n")
            .unwrap()
            .push('!');
        assert!(store.save_routing(&state).is_err());
        assert_eq!(fs::read(&path)?, accepted);
        drop(state);
        drop(store);

        let (store, state) = Store::open(root.into())?;
        assert_eq!(state.active().selected["组\n"], "\"节点\\");
        assert_eq!(state.network.log_level, "warning");
        assert_eq!(state.network.mode, Mode::Global);
        state.encode()?;
        store.save(&state)?;
        assert_eq!(fs::metadata(root.join("state.json"))?.len(), MAX_STATE);
        let mut route: Routing = serde_json::from_slice(&accepted)?;
        route.snapshot = store.snapshot.get();
        route.selected.insert("extra".into(), "y".repeat(100));
        drop(store);
        drop(state);
        let legacy = serde_json::to_vec(&route)?;
        fs::write(&path, &legacy)?;
        let saved = fs::read(root.join("state.json"))?;
        let (store, state) = Store::open(root.into())?;
        assert_eq!(state.active().selected.len(), 1);
        assert_eq!(fs::read(path)?, legacy);
        assert_eq!(fs::read(root.join("state.json"))?, saved);
        drop(saved);
        state.encode()?;
        store.save(&state)?;
        Ok(())
    }

    #[test]
    fn routing_budget_uses_canonical_state_after_reopen() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        let (store, state) = Store::open(root.into())?;
        let limit = store.routing_limit.get();
        let mut document = serde_json::to_value(Document {
            snapshot: store.snapshot.get(),
            state: &state,
        })?;
        document["profiles"][0]
            .as_object_mut()
            .unwrap()
            .remove("selected");
        drop(store);
        fs::write(
            root.join("state.json"),
            serde_json::to_vec_pretty(&document)?,
        )?;
        let (store, _) = Store::open(root.into())?;
        assert_eq!(store.routing_limit.get(), limit);
        Ok(())
    }

    #[test]
    fn route_changes_survive_reopen_without_rewriting_profiles_or_leaking_into_new_snapshots() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let (store, mut state) = Store::open(root.into()).unwrap();
        let saved = fs::read(root.join("state.json")).unwrap();
        state.network.mode = Mode::Global;
        state.profiles[0]
            .selected
            .insert("Route".into(), "REJECT".into());
        store.save_routing(&state).unwrap();
        assert_eq!(saved, fs::read(root.join("state.json")).unwrap());
        let stale = fs::read(root.join("routing.json")).unwrap();
        drop(store);
        let (store, mut state) = Store::open(root.into()).unwrap();
        assert_eq!(state.network.mode, Mode::Global);
        assert_eq!(state.active().selected["Route"], "REJECT");
        state.network.mode = Mode::Direct;
        store.save(&state).unwrap();
        fs::write(root.join("routing.json"), stale).unwrap();
        drop(store);
        assert_eq!(
            Store::open(root.into()).unwrap().1.network.mode,
            Mode::Direct
        );
    }
    #[test]
    fn invalid_and_concurrent_writes_leave_saved_data_alone() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().to_owned();
        let (store, mut state) = Store::open(root.clone()).unwrap();
        assert!(Store::open(root.clone()).is_err());
        let id = state.active;
        state.active = Uuid::new_v4();
        assert!(store.save(&state).is_err());
        drop(store);
        assert_eq!(Store::open(root.clone()).unwrap().1.active, id);
        fs::write(root.join("state.json"), "not json").unwrap();
        assert!(Store::open(root.clone()).is_err());
        assert_eq!(fs::read(root.join("state.json")).unwrap(), b"not json");
    }
    #[test]
    fn duplicate_ports_fail_and_profiles_share_network_settings() {
        let mut n = Network {
            http_port: Some(7897),
            ..Default::default()
        };
        assert!(n.validate().is_err());
        n.http_port = Some(7890);
        assert!(n.validate().is_ok());
        let mut state = State::default();
        let id = state.active;
        state.network = n;
        let other = Profile::local("Other", STARTER);
        state.active = other.id;
        state.profiles.push(other);
        assert_eq!(state.active().name, "Other");
        assert_eq!(state.network.http_port, Some(7890));
        state.active = id;
        assert_eq!(state.active().name, "Local · DIRECT");
        assert_eq!(state.network.http_port, Some(7890));
    }

    #[test]
    fn network_validate_accepts_trace_and_rejects_unknown_log_levels() {
        for level in ["silent", "error", "warning", "info", "debug", "trace"] {
            let n = Network {
                log_level: level.into(),
                ..Default::default()
            };
            assert!(n.validate().is_ok(), "level: {level}");
        }
        for invalid in ["", "verbose", "warn", "TRACE"] {
            let n = Network {
                log_level: invalid.into(),
                ..Default::default()
            };
            assert!(n.validate().is_err(), "level: {invalid}");
        }
    }

    #[test]
    fn connection_widths_default_omit_roundtrip_and_validate_bounds() {
        let mut prefs: Preferences = serde_json::from_str("{}").unwrap();
        assert!(prefs.connection_widths.is_empty());
        let empty_json = serde_json::to_value(&prefs).unwrap();
        assert!(empty_json.get("connection_widths").is_none());

        prefs.connection_widths.insert("host".into(), 240);
        prefs.connection_widths.insert("chains".into(), 60);
        prefs.connection_widths.insert("rule".into(), 800);
        assert!(prefs.validate().is_ok());
        let json = serde_json::to_value(&prefs).unwrap();
        let restored: Preferences = serde_json::from_value(json).unwrap();
        assert_eq!(restored.connection_widths, prefs.connection_widths);

        for invalid_width in [0, 59, 801] {
            let mut bad = prefs.clone();
            bad.connection_widths.insert("host".into(), invalid_width);
            assert!(bad.validate().is_err(), "width: {invalid_width}");
        }
    }
}
