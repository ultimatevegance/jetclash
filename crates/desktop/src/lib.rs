// SPDX-License-Identifier: GPL-3.0-only
//! JetClash desktop integration. Behavior based on Clash Verge Rev 2.5.3
//! (Clash Verge Rev contributors, GPL-3.0, 85eb3931b9783ece4be2d6a4e0773c7807d61f2c).
//! Own one instance on the main thread with the native event loop running.
//! Poll before updating. This crate consumes the process-wide tray and shortcut
//! receivers; the host executes actions and persists preferences.

use anyhow::{Context, Result, ensure};
use global_hotkey::{GlobalHotKeyEvent, GlobalHotKeyManager, HotKeyState, hotkey::HotKey};
use std::collections::BTreeMap;

mod artwork;
mod tray;
pub use artwork::{TrayColor, TrayStyle};

/// Localize a provider's region code using the app language, independently
/// of the user's system language. The operating system supplies the names.
#[cfg(target_os = "macos")]
pub fn localized_country_name(code: &str, language: &str) -> Option<String> {
    use objc2_foundation::{NSLocale, NSString};
    let locale = NSLocale::localeWithLocaleIdentifier(&NSString::from_str(language));
    locale
        .localizedStringForCountryCode(&NSString::from_str(code))
        .map(|name| name.to_string())
        .filter(|name| !name.is_empty() && name != code)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    Show,
    /// Toggle main-window visibility, unlike the tray's unconditional Show.
    ToggleDashboard,
    Quit,
    Settings,
    About,
    CheckUpdates,
    ToggleSystem,
    ToggleTun,
    ToggleTraySpeed,
    /// An old menu event must never become a request to start a new session.
    RetryTunCleanup,
    ToggleCore,
    Restart,
    RestartApp,
    CopyEnv,
    Mode(String),
    Select(String, String),
    /// Group name and host snapshot generation, never an endpoint.
    TestGroup(String, u64),
    /// A testable proxy submenu remained open. Does not select a node.
    PreviewGroup(String, u64),
    /// Open the searchable proxy list. Empty means all groups.
    MoreProxies(String),
    CloseConnections,
    OpenData,
    OpenLogs,
    Profile(String),
    UpdateProfiles,
    /// Rebuild, validate and apply the active configuration without fetching subscriptions.
    ReactivateProfiles,
    Lightweight,
    ExitLightweight,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LatencyTone {
    Fast,
    Medium,
    Slow,
    Testing,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrayLatency {
    pub measured: bool,
    pub text: String,
    pub tone: LatencyTone,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct State {
    pub tray_style: TrayStyle,
    pub tray_color: TrayColor,
    pub switch_failed: bool,
    pub running: bool,
    /// Stable start time for the current core session, used by the tray clock.
    pub core_started_at: Option<std::time::Instant>,
    /// Localized recovery or uncertainty takes precedence over status and uptime.
    pub core_warning: Option<&'static str>,
    /// A newer stable application release was found by an explicit or opted-in check.
    pub update_available: bool,
    /// A live adapter or uncertain core ownership must be resolved first.
    pub restart_blocked: bool,
    pub lightweight: bool,
    pub system: bool,
    pub tun: bool,
    pub tun_unknown: bool,
    pub mode: String,
    /// Whether menu-bar speed display is enabled in preferences.
    pub tray_speed: bool,
    /// On macOS use a mode caption and a single activity mark on the icon.
    pub tray_mode_label: bool,
    /// Retain a way to reopen the window while the Dock icon is hidden.
    pub dock_hidden: bool,
    /// Empty when no live rates are available.
    pub speed: String,
    pub language: String,
    /// (ID, display name), in menu order.
    pub profiles: Vec<(String, String)>,
    pub active: String,
    /// (group, selected proxy, choices), in menu order.
    pub groups: Vec<(String, String, Vec<String>)>,
    /// Equal indices within a snapshot mean equal test URLs. Keep the
    /// (potentially private) URLs out of native menu state.
    pub group_sources: BTreeMap<String, usize>,
    pub testable_groups: Vec<String>,
    pub test_generation: u64,
    pub test_busy: bool,
    /// Localized latency labels and tones keyed by the original group and node names.
    pub latencies: BTreeMap<String, BTreeMap<String, TrayLatency>>,
    /// Groups whose choices were limited by the host.
    pub truncated_groups: Vec<String>,
    /// Additional groups are available in the main window.
    pub more_groups: bool,
    /// Ordered visible keys from [`DEFAULT_TRAY_MENU`]. Empty restores defaults.
    pub tray_menu: Vec<String>,
    /// tray_menu, main_window, system_proxy, tun_mode or disabled. Empty uses the platform default.
    pub tray_event: String,
    /// Show Rule, Global and Direct at the top level.
    pub tray_inline_outbound_modes: bool,
    /// "inline", "hidden", or "default" (also used for empty/unknown values).
    pub tray_proxy_groups_display_mode: String,
}

pub use tray::{DEFAULT_TRAY_MENU, MenuPreviewRow, tray_key, tray_mode_color};

/// Editable functions in the order used by Clash Verge Rev's hotkey viewer.
/// Each tuple is (settings ID, English msgid). System shortcuts
/// such as macOS Cmd+Q and Cmd+W belong to the focused window.
pub const HOTKEYS: &[(&str, &str)] = &[
    ("open_or_close_dashboard", "Open/Close Dashboard"),
    ("clash_mode_rule", "Rule Mode"),
    ("clash_mode_global", "Global Mode"),
    ("clash_mode_direct", "Direct Mode"),
    ("toggle_system_proxy", "Enable/Disable System Proxy"),
    ("toggle_tun_mode", "Enable/Disable TUN Mode"),
    ("entry_lightweight_mode", "Enter Lightweight Mode"),
    ("reactivate_profiles", "Reactivate Profiles"),
];

/// Translate settings into [`Desktop::set_hotkeys`] input without registering
/// anything. Blank values disable a shortcut. OS-level conflicts can only be
/// detected at registration time.
pub fn bindings(input: &BTreeMap<String, String>) -> Result<Vec<(String, Action)>> {
    let mut output = Vec::new();
    for (id, text) in input {
        let text = text.trim();
        if text.is_empty() {
            continue;
        }
        let action = match id.trim() {
            "open_or_close_dashboard" => Action::ToggleDashboard,
            "clash_mode_rule" => Action::Mode("rule".into()),
            "clash_mode_global" => Action::Mode("global".into()),
            "clash_mode_direct" => Action::Mode("direct".into()),
            "toggle_system_proxy" => Action::ToggleSystem,
            "toggle_tun_mode" => Action::ToggleTun,
            "entry_lightweight_mode" => Action::Lightweight,
            "reactivate_profiles" => Action::ReactivateProfiles,
            _ => anyhow::bail!("Unknown hotkey action: {id}"),
        };
        ensure!(
            !output.iter().any(|(_, prior)| prior == &action),
            "Duplicate hotkey action: {id}"
        );
        // The upstream editor escapes a literal '+' as PLUS. global-hotkey
        // uses physical key names, so interpret it as US Shift+Equal.
        let shortcut = match text.rsplit_once('+') {
            Some((mods, key)) if key.trim().eq_ignore_ascii_case("plus") => {
                if mods
                    .split('+')
                    .any(|m| m.trim().eq_ignore_ascii_case("shift"))
                {
                    format!("{mods}+Equal")
                } else {
                    format!("{mods}+Shift+Equal")
                }
            }
            None if text.eq_ignore_ascii_case("plus") => "Shift+Equal".into(),
            _ => text.to_owned(),
        };
        output.push((shortcut, action));
    }
    parse(&output)?;
    Ok(output)
}

type Bindings = BTreeMap<u32, (HotKey, Action)>;

fn parse(bindings: &[(String, Action)]) -> Result<Bindings> {
    let mut keys = Bindings::new();
    for (text, action) in bindings {
        let key: HotKey = text
            .trim()
            .parse()
            .with_context(|| format!("Invalid shortcut: {text}"))?;
        ensure!(
            keys.insert(key.id(), (key, action.clone())).is_none(),
            "Duplicate shortcut: {text}"
        );
    }
    Ok(keys)
}

// Reserve new shortcuts before releasing old ones. Undo successful operations
// in reverse order on error, including swaps where only some keys changed.
fn replace(
    old: &Bindings,
    new: &Bindings,
    mut apply: impl FnMut(HotKey, bool) -> Result<()>,
) -> Result<()> {
    let changes = new
        .iter()
        .filter(|(id, _)| !old.contains_key(id))
        .map(|(_, (key, _))| (*key, true))
        .chain(
            old.iter()
                .filter(|(id, _)| !new.contains_key(id))
                .map(|(_, (key, _))| (*key, false)),
        );
    let mut done: Vec<(HotKey, bool)> = Vec::new();
    for (key, enable) in changes {
        if let Err(mut err) = apply(key, enable) {
            for (prior, added) in done.into_iter().rev() {
                if let Err(undo) = apply(prior, !added) {
                    err = err.context(format!("Rollback failed for {prior}: {undo}"));
                }
            }
            return Err(err.context(format!("Could not change shortcut {key}")));
        }
        done.push((key, enable));
    }
    Ok(())
}

pub struct Desktop {
    tray: tray::Tray,
    manager: Option<GlobalHotKeyManager>,
    keys: Bindings,
}

impl Desktop {
    /// Supply the default monochrome template on macOS, the color icon elsewhere.
    pub fn new(icon_png: &[u8]) -> Result<Self> {
        Self::start(State::default(), Some(icon_png))
    }

    /// Install the saved artwork before showing the native tray.
    pub fn with_style(style: TrayStyle, color: TrayColor) -> Result<Self> {
        Self::start(
            State {
                tray_style: style,
                tray_color: color,
                ..State::default()
            },
            None,
        )
    }

    fn start(state: State, initial: Option<&[u8]>) -> Result<Self> {
        Ok(Self {
            tray: tray::Tray::new(state, initial)?,
            manager: None,
            keys: Bindings::new(),
        })
    }

    pub fn has_tray(&self) -> bool {
        self.tray.available()
    }

    /// Replace the native icon without disrupting shortcuts or rebuilding the menu.
    pub fn set_icon(&mut self, png: &[u8], template: bool) -> Result<()> {
        self.tray.set_icon(png, template)
    }

    pub fn update(&mut self, state: &State) -> Result<()> {
        self.tray.update(state)
    }

    /// Publish the formatted rate in the menu bar or tray tooltip. An empty
    /// sample leaves placeholders in an enabled macOS rate display.
    pub fn update_speed(&mut self, speed: &str) -> Result<()> {
        self.tray.update_speed(speed)
    }

    pub fn poll(&mut self) -> Vec<Action> {
        self.poll_with_hotkeys(true)
    }

    /// Always drain queued events, including after a failed unregister.
    pub fn poll_with_hotkeys(&mut self, enabled: bool) -> Vec<Action> {
        let mut actions = Vec::new();
        self.tray.poll(&mut actions);
        if self.manager.is_some() {
            for event in GlobalHotKeyEvent::receiver().try_iter() {
                if enabled
                    && event.state() == HotKeyState::Pressed
                    && let Some((_, action)) = self.keys.get(&event.id())
                {
                    actions.push(action.clone());
                }
            }
        }
        actions
    }

    /// Replace all shortcuts, e.g. `CmdOrCtrl+Shift+P`. Pass `&[]` to clear.
    pub fn set_hotkeys(&mut self, bindings: &[(String, Action)]) -> Result<()> {
        let next = parse(bindings)?;
        if self.keys == next {
            return Ok(());
        }
        let manager = match &self.manager {
            Some(manager) => manager,
            None => self.manager.insert(GlobalHotKeyManager::new()?),
        };
        replace(&self.keys, &next, |key, enable| {
            if enable {
                manager.register(key)?
            } else {
                manager.unregister(key)?
            }
            Ok(())
        })?;
        self.keys = next;
        Ok(())
    }
}

fn launcher() -> Result<auto_launch::AutoLaunch> {
    let exe = std::env::current_exe()?;
    Ok(auto_launch::AutoLaunchBuilder::new()
        .set_app_name("JetClash")
        .set_app_path(exe.to_str().context("Non-UTF-8 JetClash path")?)
        .set_windows_enable_mode(auto_launch::WindowsEnableMode::CurrentUser)
        .build()?)
}

/// Registration status (LaunchAgent, XDG desktop entry or HKCU Run).
pub fn autostart_enabled() -> Result<bool> {
    #[cfg(windows)]
    {
        use winreg::{RegKey, enums::HKEY_CURRENT_USER};
        let entry = RegKey::predef(HKEY_CURRENT_USER)
            .open_subkey(RUN)
            .and_then(|key| key.get_raw_value("JetClash"));
        match entry {
            Ok(_) => Ok(launcher()?.is_enabled()?),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e.into()),
        }
    }
    #[cfg(not(windows))]
    Ok(launcher()?.is_enabled()?)
}

#[cfg(windows)]
const RUN: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";

/// Only call on explicit user request. Never called during initialization.
pub fn set_autostart(enabled: bool) -> Result<()> {
    if enabled {
        launcher()?.enable()?;
    } else {
        #[cfg(windows)]
        {
            // auto-launch's disable also touches HKLM, even in CurrentUser mode.
            use winreg::{
                RegKey,
                enums::{HKEY_CURRENT_USER, KEY_SET_VALUE},
            };
            if let Err(e) = RegKey::predef(HKEY_CURRENT_USER)
                .open_subkey_with_flags(RUN, KEY_SET_VALUE)
                .and_then(|key| key.delete_value("JetClash"))
                && e.kind() != std::io::ErrorKind::NotFound
            {
                return Err(e.into());
            }
        }
        #[cfg(not(windows))]
        if autostart_enabled()? {
            launcher()?.disable()?;
        }
    }
    ensure!(
        autostart_enabled()? == enabled,
        "JetClash autostart status did not change"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upstream_hotkey_settings() {
        let expected = [
            Action::ToggleDashboard,
            Action::Mode("rule".into()),
            Action::Mode("global".into()),
            Action::Mode("direct".into()),
            Action::ToggleSystem,
            Action::ToggleTun,
            Action::Lightweight,
            Action::ReactivateProfiles,
        ];
        assert_eq!(HOTKEYS.len(), expected.len());
        for (&(id, en), action) in HOTKEYS.iter().zip(expected) {
            assert!(!en.is_empty());
            let input = BTreeMap::from([(format!(" {id} "), " CMD+OPTION+UP ".into())]);
            assert_eq!(
                bindings(&input).unwrap(),
                [("CMD+OPTION+UP".into(), action)]
            );
        }
        let input = BTreeMap::from([
            ("toggle_system_proxy".into(), "  ".into()),
            ("toggle_tun_mode".into(), String::new()),
            ("clash_mode_rule".into(), "CTRL+PLUS".into()),
        ]);
        assert_eq!(
            bindings(&input).unwrap(),
            [("CTRL+Shift+Equal".into(), Action::Mode("rule".into()))]
        );
        assert!(bindings(&BTreeMap::new()).unwrap().is_empty());
    }

    #[test]
    fn settings_validation_rejects_ambiguous_bindings() {
        for (id, shortcut) in [
            ("unknown", "Alt+A"),
            ("clash_mode_rule", "Ctrl+"),
            ("clash_mode_rule", "CTRL+PLUS"),
            ("clash_mode_rule", "Shift+Control+="),
            (" toggle_tun_mode ", "Alt+B"),
        ] {
            let input = BTreeMap::from([
                ("toggle_tun_mode".into(), "Ctrl+Shift+Equal".into()),
                (id.into(), shortcut.into()),
            ]);
            assert!(bindings(&input).is_err(), "{input:?}");
        }
    }

    #[test]
    fn shortcut_fixtures() {
        for invalid in ["", "Ctrl+", "Shift+A+B", "P+Ctrl", "Ctrl+unknown"] {
            assert!(parse(&[(invalid.into(), Action::Quit)]).is_err());
        }
        assert!(
            parse(&[
                (" Ctrl + P ".into(), Action::Show),
                ("control+KeyP".into(), Action::Quit)
            ])
            .is_err()
        );
        let old = parse(&[("CmdOrCtrl+Shift+P".into(), Action::Show)]).unwrap();
        let new = parse(&[("Shift+CmdOrCtrl+P".into(), Action::Settings)]).unwrap();
        replace(&old, &new, |_, _| panic!("action-only edit")).unwrap();
    }

    #[test]
    fn disabling_all_shortcuts_rolls_back_partial_unregistration() {
        let saved = BTreeMap::from([
            ("toggle_system_proxy".into(), "Alt+A".into()),
            ("toggle_tun_mode".into(), "Alt+B".into()),
        ]);
        let old = parse(&bindings(&saved).unwrap()).unwrap();
        let empty = Bindings::new();
        let mut calls = Vec::new();
        assert!(
            replace(&old, &empty, |key, enable| {
                calls.push((key.id(), enable));
                ensure!(calls.len() != 2, "unregister failed");
                Ok(())
            })
            .is_err()
        );
        let ids: Vec<_> = old.keys().copied().collect();
        assert_eq!(calls, [(ids[0], false), (ids[1], false), (ids[0], true)]);
        replace(&old, &empty, |_, enable| {
            assert!(!enable);
            Ok(())
        })
        .unwrap();
        replace(
            &empty,
            &parse(&bindings(&saved).unwrap()).unwrap(),
            |_, enable| {
                assert!(enable);
                Ok(())
            },
        )
        .unwrap();
    }

    #[test]
    fn simulated_conflict_restores_bindings() {
        let old = parse(&[("Alt+A".into(), Action::ToggleTun)]).unwrap();
        let new = parse(&[
            ("Alt+B".into(), Action::Show),
            ("Alt+C".into(), Action::Quit),
        ])
        .unwrap();
        for failure in 0..3 {
            let mut active = old
                .keys()
                .copied()
                .collect::<std::collections::BTreeSet<_>>();
            let original = active.clone();
            let mut calls = 0;
            let result = replace(&old, &new, |key, enable| {
                calls += 1;
                ensure!(calls != failure + 1, "conflict");
                if enable {
                    assert!(active.insert(key.id()));
                } else {
                    assert!(active.remove(&key.id()));
                }
                Ok(())
            });
            assert!(result.is_err());
            assert_eq!(active, original);
        }
    }
}
