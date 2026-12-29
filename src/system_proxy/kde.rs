//! KDE Plasma 5/6 system proxy via `kreadconfig`/`kwriteconfig` against
//! `kioslaverc` `[Proxy Settings]`. Never invokes a shell and never echoes
//! external command output or PAC URLs into errors or status snapshots.

use super::{
    ProxyStatus,
    desktop::{Config, Mode, State},
};
use anyhow::{Result, bail, ensure};
use std::{
    net::Ipv6Addr,
    path::{Path, PathBuf},
};

const GROUP: &str = "Proxy Settings";
const KEY_PROXY_TYPE: &str = "ProxyType";
const KEY_HTTP: &str = "httpProxy";
const KEY_HTTPS: &str = "httpsProxy";
const KEY_SOCKS: &str = "socksProxy";
const KEY_NO_PROXY: &str = "NoProxyFor";
const KEY_PAC: &str = "Proxy Config Script";
const KEY_REVERSED: &str = "ReversedException";

#[cfg(any(target_os = "linux", all(unix, test)))]
pub(super) struct Preferences;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct RawKdeSettings {
    proxy_type: String,
    http_proxy: String,
    https_proxy: String,
    socks_proxy: String,
    ftp_proxy: String,
    no_proxy_for: String,
    pac_url: String,
    reversed_exception: String,
    auth_mode: String,
}

fn is_kde_env(desktop: &str, dbus_bus: &str) -> bool {
    !dbus_bus.is_empty()
        && desktop
            .split(':')
            .any(|name| name.eq_ignore_ascii_case("kde"))
}

fn is_unix_abs(path: &str) -> bool {
    path.starts_with('/')
}

fn kioslaverc_path(xdg_config_home: Option<&str>, home: Option<&str>) -> Option<PathBuf> {
    if let Some(config) = xdg_config_home.filter(|s| is_unix_abs(s)) {
        return Some(Path::new(config).join("kioslaverc"));
    }
    home.filter(|s| is_unix_abs(s))
        .map(|h| Path::new(h).join(".config").join("kioslaverc"))
}

fn parse_proxy_type(value: &str) -> Mode {
    match value.trim() {
        "" | "0" => Mode::None,
        "1" => Mode::Manual,
        "2" => Mode::Auto,
        _ => Mode::Other,
    }
}

fn parse_bool(value: &str) -> Result<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "" | "false" | "0" => Ok(false),
        "true" | "1" => Ok(true),
        _ => bail!("Invalid KDE Plasma proxy exception setting"),
    }
}

fn has_auth_configured(value: &str) -> bool {
    let trimmed = value.trim();
    !trimmed.is_empty() && trimmed != "0"
}

fn parse_proxy_endpoint(raw: &str, allowed_schemes: &[&str]) -> Option<(String, u16)> {
    if raw.chars().any(char::is_control) {
        return None;
    }
    let trimmed = raw.trim_matches(' ');
    if trimmed.is_empty() || trimmed.len() > 1024 || trimmed.contains(['@', '?', '#', '\\', '%']) {
        return None;
    }
    let (scheme, rest) = trimmed.split_once("://")?;
    if !allowed_schemes
        .iter()
        .any(|allowed| scheme.eq_ignore_ascii_case(allowed))
    {
        return None;
    }
    if rest.contains('/') {
        return None;
    }
    let (host_part, port_part) = if let Some((host, port)) = rest.rsplit_once(' ') {
        (host.trim_end(), port.trim_start())
    } else if let Some((host, port)) = rest.rsplit_once(':') {
        if host.contains(':') && !host.starts_with('[') {
            return None;
        }
        (host, port)
    } else {
        return None;
    };
    if port_part.is_empty() || !port_part.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port: u16 = port_part.parse().ok()?;
    if port == 0 {
        return None;
    }
    let host = if let Some(inner) = host_part
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
    {
        if inner.contains(['[', ']']) {
            return None;
        }
        inner.parse::<Ipv6Addr>().ok()?.to_string()
    } else if host_part.contains(':') {
        host_part.parse::<Ipv6Addr>().ok()?.to_string()
    } else {
        super::display_host(host_part)?
    };
    Some((host, port))
}

fn format_proxy_endpoint(scheme: &str, host: &str, port: u16) -> String {
    if host.is_empty() || port == 0 {
        return String::new();
    }
    if host.contains(':') {
        let bare = host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(host);
        format!("{scheme}://[{bare}]:{port}")
    } else {
        format!("{scheme}://{host}:{port}")
    }
}

fn parse_no_proxy(value: &str) -> Vec<String> {
    value
        .split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

fn raw_to_status(raw: &RawKdeSettings) -> ProxyStatus {
    let mode = parse_proxy_type(&raw.proxy_type);
    let manual = mode == Mode::Manual;
    let pac = mode == Mode::Auto && !raw.pac_url.trim().is_empty();
    let auto_discovery = raw.proxy_type.trim() == "3" || (mode == Mode::Auto && !pac);
    let mut status = ProxyStatus {
        service: "KDE Plasma".into(),
        manual,
        pac,
        auto_discovery,
        endpoints: Vec::new(),
    };
    if manual {
        let entries = [
            ("HTTP", raw.http_proxy.as_str(), &["http"][..]),
            ("HTTPS", raw.https_proxy.as_str(), &["http", "https"][..]),
            (
                "SOCKS",
                raw.socks_proxy.as_str(),
                &["socks", "socks4", "socks5"][..],
            ),
            ("FTP", raw.ftp_proxy.as_str(), &["ftp", "http"][..]),
        ];
        for (label, value, schemes) in entries {
            if value.trim().is_empty() {
                continue;
            }
            let parsed = parse_proxy_endpoint(value, schemes);
            status.endpoint(label, parsed.as_ref().map(|(h, p)| (h.as_str(), *p)));
        }
    }
    status
}

fn raw_to_state(raw: &RawKdeSettings, pac: bool, applying: bool) -> Result<State> {
    let mut mode = parse_proxy_type(&raw.proxy_type);
    let config = if pac {
        Config::Pac {
            url: raw.pac_url.clone(),
        }
    } else {
        if has_auth_configured(&raw.auth_mode) || !raw.ftp_proxy.trim().is_empty() {
            ensure!(
                !applying,
                "KDE Plasma proxy authentication or FTP proxy configured"
            );
            // Don't clear an active PAC before finding out manual is unsafe.
            if matches!(mode, Mode::Manual | Mode::Auto) {
                mode = Mode::Other;
            }
        }
        let entries = [
            (raw.http_proxy.as_str(), &["http"][..]),
            (raw.https_proxy.as_str(), &["http"][..]),
            (raw.socks_proxy.as_str(), &["socks"][..]),
        ];
        let mut servers: [(String, u16); 3] = Default::default();
        for (slot, (value, schemes)) in servers.iter_mut().zip(entries) {
            if value.trim().is_empty() {
                continue;
            }
            match parse_proxy_endpoint(value, schemes) {
                Some(parsed) => *slot = parsed,
                None if matches!(mode, Mode::None | Mode::Auto) => {
                    bail!("Unsupported existing KDE Plasma proxy configuration");
                }
                // An unparseable active endpoint must not look like an empty
                // slot alongside a valid local proxy.
                None => mode = Mode::Other,
            }
        }
        Config::Kde {
            servers,
            bypass: parse_no_proxy(&raw.no_proxy_for),
            reversed: parse_bool(&raw.reversed_exception)?,
        }
    };
    Ok(State { mode, config })
}

fn mode_value(mode: Mode) -> Result<&'static str> {
    match mode {
        Mode::None => Ok("0"),
        Mode::Manual => Ok("1"),
        Mode::Auto => Ok("2"),
        Mode::Other => bail!("Unsupported KDE Plasma proxy mode"),
    }
}

fn write_plan(expected: &State, desired: &State) -> Result<Vec<(&'static str, String)>> {
    let mut updates = Vec::new();
    match (&expected.config, &desired.config) {
        (Config::Pac { url: prev }, Config::Pac { url: next }) => {
            if prev != next {
                updates.push((KEY_PAC, next.clone()));
            }
        }
        (
            Config::Kde {
                servers: prev_servers,
                bypass: prev_bypass,
                reversed: prev_reversed,
            },
            Config::Kde {
                servers: next_servers,
                bypass: next_bypass,
                reversed: next_reversed,
            },
        ) => {
            let mappings = [
                (KEY_HTTP, "http", &prev_servers[0], &next_servers[0]),
                (KEY_HTTPS, "http", &prev_servers[1], &next_servers[1]),
                (KEY_SOCKS, "socks", &prev_servers[2], &next_servers[2]),
            ];
            for (key, scheme, prev, next) in mappings {
                if prev != next {
                    updates.push((key, format_proxy_endpoint(scheme, &next.0, next.1)));
                }
            }
            if prev_bypass != next_bypass {
                updates.push((KEY_NO_PROXY, next_bypass.join(",")));
            }
            if prev_reversed != next_reversed {
                let value = if *next_reversed { "true" } else { "false" };
                updates.push((KEY_REVERSED, value.to_owned()));
            }
        }
        _ => bail!("Invalid KDE Plasma proxy settings"),
    }
    if expected.mode != desired.mode {
        updates.push((KEY_PROXY_TYPE, mode_value(desired.mode)?.to_owned()));
    }
    Ok(updates)
}

fn kwrite_args(file: &str, key: &str, value: &str) -> Result<Vec<String>> {
    ensure!(
        !key.is_empty() && !value.chars().any(char::is_control),
        "Invalid KDE Plasma proxy setting value"
    );
    Ok(vec![
        "--file".into(),
        file.into(),
        "--group".into(),
        GROUP.into(),
        "--key".into(),
        key.into(),
        "--".into(),
        value.into(),
    ])
}

#[cfg(any(target_os = "linux", all(unix, test)))]
mod linux {
    use super::*;
    use crate::system_proxy::desktop::{Backend, Platform};
    use anyhow::Context;
    use std::{
        env, fs,
        os::unix::fs::PermissionsExt,
        process::{Command, Stdio},
    };

    const CONFIG_FILE: &str = "kioslaverc";
    const KEY_FTP: &str = "ftpProxy";
    const KEY_AUTH_MODE: &str = "Authmode";
    const KEY_AUTH_MODE_ALT: &str = "AuthMode";
    const MAX_READ_BYTES: usize = 64 * 1024;
    const STANDARD_DIRS: [&str; 2] = ["/usr/bin", "/bin"];

    struct PlasmaTools {
        major: u8,
        read: PathBuf,
        write: PathBuf,
    }

    fn is_executable_file(path: &Path) -> bool {
        fs::metadata(path)
            .is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
    }

    fn find_tool(name: &str) -> Option<PathBuf> {
        for dir in STANDARD_DIRS {
            let candidate = Path::new(dir).join(name);
            if is_executable_file(&candidate) {
                return Some(candidate);
            }
        }
        let path_var = env::var_os("PATH")?;
        for dir in env::split_paths(&path_var) {
            if !dir.is_absolute() {
                continue;
            }
            let candidate = dir.join(name);
            if is_executable_file(&candidate) {
                return Some(candidate);
            }
        }
        None
    }

    fn detect_tools() -> Option<PlasmaTools> {
        if let (Some(read), Some(write)) = (find_tool("kreadconfig6"), find_tool("kwriteconfig6")) {
            return Some(PlasmaTools {
                major: 6,
                read,
                write,
            });
        }
        if let (Some(read), Some(write)) = (find_tool("kreadconfig5"), find_tool("kwriteconfig5")) {
            return Some(PlasmaTools {
                major: 5,
                read,
                write,
            });
        }
        None
    }

    fn valid_config_path() -> Option<PathBuf> {
        let xdg = env::var("XDG_CONFIG_HOME").ok();
        let home = env::var("HOME").ok();
        kioslaverc_path(xdg.as_deref(), home.as_deref())
    }

    fn configure_env(command: &mut Command) {
        if let Some(xdg) = env::var_os("XDG_CONFIG_HOME")
            && !Path::new(&xdg).is_absolute()
        {
            command.env_remove("XDG_CONFIG_HOME");
        }
    }

    pub(in crate::system_proxy) fn supported() -> bool {
        let desktop = env::var("XDG_CURRENT_DESKTOP").unwrap_or_default();
        let dbus = env::var("DBUS_SESSION_BUS_ADDRESS").unwrap_or_default();
        is_kde_env(&desktop, &dbus) && detect_tools().is_some() && valid_config_path().is_some()
    }

    fn require_tools() -> Result<PlasmaTools> {
        ensure!(
            supported(),
            "KDE Plasma desktop, session bus and kreadconfig/kwriteconfig required"
        );
        detect_tools().context("KDE Plasma configuration tools unavailable")
    }

    fn read_key(tools: &PlasmaTools, key: &str) -> Result<String> {
        let mut command = Command::new(&tools.read);
        configure_env(&mut command);
        let output = command
            .args([
                "--file",
                CONFIG_FILE,
                "--group",
                GROUP,
                "--key",
                key,
                "--default",
                "",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
            .context("Read KDE Plasma proxy setting")?;
        // Never echo external output: values can contain PAC URLs or credentials.
        ensure!(
            output.status.success(),
            "Failed to read KDE Plasma proxy setting"
        );
        ensure!(
            output.stdout.len() <= MAX_READ_BYTES,
            "Oversized KDE Plasma proxy setting"
        );
        let text = String::from_utf8(output.stdout)
            .map_err(|_| anyhow::anyhow!("Invalid KDE Plasma proxy setting encoding"))?;
        Ok(text.trim_end_matches(['\r', '\n']).to_owned())
    }

    fn read_raw(tools: &PlasmaTools) -> Result<RawKdeSettings> {
        let auth_primary = read_key(tools, KEY_AUTH_MODE)?;
        let auth_alt = read_key(tools, KEY_AUTH_MODE_ALT)?;
        let auth_mode = if has_auth_configured(&auth_alt) && !has_auth_configured(&auth_primary) {
            auth_alt
        } else {
            auth_primary
        };
        Ok(RawKdeSettings {
            proxy_type: read_key(tools, KEY_PROXY_TYPE)?,
            http_proxy: read_key(tools, KEY_HTTP)?,
            https_proxy: read_key(tools, KEY_HTTPS)?,
            socks_proxy: read_key(tools, KEY_SOCKS)?,
            ftp_proxy: read_key(tools, KEY_FTP)?,
            no_proxy_for: read_key(tools, KEY_NO_PROXY)?,
            pac_url: read_key(tools, KEY_PAC)?,
            reversed_exception: read_key(tools, KEY_REVERSED)?,
            auth_mode,
        })
    }

    fn write_key(tools: &PlasmaTools, key: &str, value: &str) -> Result<()> {
        let args = kwrite_args(CONFIG_FILE, key, value)?;
        let mut command = Command::new(&tools.write);
        configure_env(&mut command);
        let status = command
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .context("Write KDE Plasma proxy setting")?;
        ensure!(status.success(), "Failed to write KDE Plasma proxy setting");
        Ok(())
    }

    fn notify_reload(tools: &PlasmaTools) -> Result<()> {
        let Some(dbus_send) = find_tool("dbus-send") else {
            if tools.major >= 6 {
                // Plasma 6 KIO observes kioslaverc via KConfigWatcher.
                return Ok(());
            }
            bail!("dbus-send required to reload KDE Plasma 5 proxy settings");
        };
        for signal in [
            "org.kde.KIO.Scheduler.reparseConfiguration",
            "org.kde.KIO.Scheduler.reparseSlaveConfiguration",
        ] {
            let status = Command::new(&dbus_send)
                .args([
                    "--session",
                    "--type=signal",
                    "/KIO/Scheduler",
                    signal,
                    "string:",
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .context("Notify KDE Plasma proxy reload")?;
            ensure!(
                status.success(),
                "Failed to reload KDE Plasma proxy settings"
            );
        }
        Ok(())
    }

    pub(in crate::system_proxy) fn inspect() -> Result<ProxyStatus> {
        let tools = require_tools()?;
        let raw = read_raw(&tools)?;
        let after_type = read_key(&tools, KEY_PROXY_TYPE)?;
        ensure!(
            after_type.trim() == raw.proxy_type.trim(),
            "KDE Plasma proxy changed during inspection"
        );
        Ok(raw_to_status(&raw))
    }

    impl Backend for Preferences {
        fn platform(&self) -> Platform {
            Platform::Kde
        }

        fn read(&self, pac: bool) -> Result<State> {
            let tools = require_tools()?;
            let raw = read_raw(&tools)?;
            raw_to_state(&raw, pac, false)
        }

        fn replace(&self, expected: &State, desired: &State) -> Result<()> {
            if expected == desired {
                return Ok(());
            }
            let tools = require_tools()?;
            let pac = matches!(desired.config, Config::Pac { .. });
            let applying = desired.mode != Mode::None;
            let raw = read_raw(&tools)?;
            let current = raw_to_state(&raw, pac, applying)?;
            ensure!(
                current == *expected,
                "KDE Plasma proxy changed during update"
            );
            let updates = write_plan(expected, desired)?;
            for (key, value) in updates {
                write_key(&tools, key, &value)?;
            }
            notify_reload(&tools)
        }
    }
}

#[cfg(any(target_os = "linux", all(unix, test)))]
pub(super) use linux::{inspect, supported};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_kde_desktop_only_with_session_bus() {
        let cases = [
            ("KDE", "unix:path=/run/user/1000/bus", true),
            ("ubuntu:kde", "unix:path=/tmp/bus", true),
            ("KDE:GNOME", "unix:path=/tmp/bus", true),
            ("GNOME", "unix:path=/tmp/bus", false),
            ("kde-plasma", "unix:path=/tmp/bus", false),
            ("KDE", "", false),
            ("", "unix:path=/tmp/bus", false),
        ];
        for (desktop, bus, expected) in cases {
            assert_eq!(
                is_kde_env(desktop, bus),
                expected,
                "desktop={desktop:?} bus={bus:?}"
            );
        }
    }

    #[test]
    fn resolves_kioslaverc_path_respecting_absolute_xdg_config_home() {
        assert_eq!(
            kioslaverc_path(Some("/custom/cfg"), Some("/home/alice")),
            Some(Path::new("/custom/cfg").join("kioslaverc"))
        );
        assert_eq!(
            kioslaverc_path(Some("relative/cfg"), Some("/home/alice")),
            Some(Path::new("/home/alice").join(".config").join("kioslaverc"))
        );
        assert_eq!(
            kioslaverc_path(None, Some("/home/alice")),
            Some(Path::new("/home/alice").join(".config").join("kioslaverc"))
        );
        assert_eq!(kioslaverc_path(Some("rel"), Some("rel-home")), None);
    }

    #[test]
    fn parses_modern_legacy_and_ipv6_proxy_endpoints() {
        let valid = [
            ("http://127.0.0.1:7897", &["http"][..], ("127.0.0.1", 7897)),
            ("http://127.0.0.1 7897", &["http"][..], ("127.0.0.1", 7897)),
            ("http://[::1]:7897", &["http"][..], ("::1", 7897)),
            ("http://[::1] 7897", &["http"][..], ("::1", 7897)),
            (
                "socks://127.0.0.1:1080",
                &["socks"][..],
                ("127.0.0.1", 1080),
            ),
            (
                "socks://proxy.example 1080",
                &["socks"][..],
                ("proxy.example", 1080),
            ),
        ];
        for (input, schemes, (host, port)) in valid {
            assert_eq!(
                parse_proxy_endpoint(input, schemes),
                Some((host.to_owned(), port)),
                "input={input:?}"
            );
        }

        let invalid = [
            "",
            "http://127.0.0.1:0",
            "http://127.0.0.1:65536",
            "http://127.0.0.1",
            "http://user:secret@127.0.0.1:7897",
            "http://::1:7897",
            "http://[[::1]]:7897",
            "http://127.0.0.1:7897/path",
            "http://127.0.0.1:7897?token=abc",
            "socks5://127.0.0.1:1080",
            "http://127.0.0.1:7897\n",
        ];
        for input in invalid {
            assert_eq!(
                parse_proxy_endpoint(input, &["http", "socks"]),
                None,
                "input={input:?}"
            );
        }

        assert_eq!(
            format_proxy_endpoint("http", "127.0.0.1", 7897),
            "http://127.0.0.1:7897"
        );
        assert_eq!(
            format_proxy_endpoint("socks", "::1", 7897),
            "socks://[::1]:7897"
        );
        assert_eq!(
            format_proxy_endpoint("socks", "[::1]", 7897),
            "socks://[::1]:7897"
        );
        assert_eq!(format_proxy_endpoint("http", "", 0), "");
    }

    #[test]
    fn builds_status_for_manual_pac_discovery_and_redacts_secrets() {
        let manual = RawKdeSettings {
            proxy_type: "1".into(),
            http_proxy: "http://127.0.0.1 7897".into(),
            https_proxy: "http://user:secret@proxy.test:8443".into(),
            socks_proxy: "socks://[::1]:7897".into(),
            ftp_proxy: "ftp://127.0.0.1:2121".into(),
            ..Default::default()
        };
        let status = raw_to_status(&manual);
        assert_eq!(status.service, "KDE Plasma");
        assert!(status.manual && !status.pac && !status.auto_discovery);
        assert_eq!(
            status.endpoints,
            [
                "HTTP 127.0.0.1:7897",
                "HTTPS",
                "SOCKS [::1]:7897",
                "FTP 127.0.0.1:2121",
            ]
        );
        assert!(!format!("{status:?}").contains("secret"));

        let pac = raw_to_status(&RawKdeSettings {
            proxy_type: "2".into(),
            pac_url: "http://127.0.0.1:49001/proxy.pac?token=supersecret".into(),
            ..Default::default()
        });
        assert!(!pac.manual && pac.pac && !pac.auto_discovery);
        assert!(pac.endpoints.is_empty());
        assert!(!format!("{pac:?}").contains("supersecret"));

        let empty_pac = raw_to_status(&RawKdeSettings {
            proxy_type: "2".into(),
            ..Default::default()
        });
        assert!(!empty_pac.pac && empty_pac.auto_discovery);

        let wpad = raw_to_status(&RawKdeSettings {
            proxy_type: "3".into(),
            ..Default::default()
        });
        assert!(!wpad.manual && !wpad.pac && wpad.auto_discovery);
    }

    #[test]
    fn maps_kioslaverc_state_and_refuses_auth_or_ftp_when_applying() {
        let dormant = RawKdeSettings {
            proxy_type: "0".into(),
            http_proxy: "http://old.example 8080".into(),
            no_proxy_for: "localhost, 127.0.0.1, ::1".into(),
            reversed_exception: "true".into(),
            ..Default::default()
        };
        let state = raw_to_state(&dormant, false, true).unwrap();
        assert!(state.mode == Mode::None);
        assert!(matches!(
            &state.config,
            Config::Kde { servers, bypass, reversed }
                if servers[0] == ("old.example".into(), 8080)
                    && servers[1] == (String::new(), 0)
                    && servers[2] == (String::new(), 0)
                    && bypass == &["localhost", "127.0.0.1", "::1"]
                    && *reversed
        ));

        let with_auth = RawKdeSettings {
            auth_mode: "1".into(),
            ..Default::default()
        };
        assert!(raw_to_state(&with_auth, false, true).is_err());
        assert!(raw_to_state(&with_auth, false, false).is_ok());

        let with_ftp = RawKdeSettings {
            ftp_proxy: "ftp://127.0.0.1:21".into(),
            ..Default::default()
        };
        assert!(raw_to_state(&with_ftp, false, true).is_err());
        assert!(raw_to_state(&with_ftp, false, false).is_ok());

        let dormant_creds = RawKdeSettings {
            proxy_type: "0".into(),
            http_proxy: "http://user:pass@proxy.example:8080".into(),
            ..Default::default()
        };
        assert!(raw_to_state(&dormant_creds, false, false).is_err());

        for mut unsafe_setting in [with_auth, with_ftp, dormant_creds] {
            unsafe_setting.proxy_type = "1".into();
            unsafe_setting.socks_proxy = "socks://127.0.0.1:1080".into();
            let active = raw_to_state(&unsafe_setting, false, false).unwrap();
            assert!(active.mode == Mode::Other);
            unsafe_setting.proxy_type = "2".into();
            unsafe_setting.pac_url = "http://localhost:8080/proxy.pac".into();
            if let Ok(manual) = raw_to_state(&unsafe_setting, false, false) {
                assert!(manual.mode == Mode::Other);
            }
            assert!(raw_to_state(&unsafe_setting, true, false).unwrap().mode == Mode::Auto);
        }
    }

    #[test]
    fn write_plan_updates_only_changed_keys_and_sets_proxy_type_last() {
        let before = State {
            mode: Mode::None,
            config: Config::Kde {
                servers: Default::default(),
                bypass: vec!["localhost".into()],
                reversed: true,
            },
        };
        let after = State {
            mode: Mode::Manual,
            config: Config::Kde {
                servers: std::array::from_fn(|_| ("127.0.0.1".into(), 7897)),
                bypass: vec!["localhost".into(), "127.0.0.1".into()],
                reversed: false,
            },
        };
        let plan = write_plan(&before, &after).unwrap();
        assert_eq!(
            plan,
            vec![
                (KEY_HTTP, "http://127.0.0.1:7897".into()),
                (KEY_HTTPS, "http://127.0.0.1:7897".into()),
                (KEY_SOCKS, "socks://127.0.0.1:7897".into()),
                (KEY_NO_PROXY, "localhost,127.0.0.1".into()),
                (KEY_REVERSED, "false".into()),
                (KEY_PROXY_TYPE, "1".into()),
            ]
        );

        let pac_plan = write_plan(
            &State {
                mode: Mode::None,
                config: Config::Pac { url: String::new() },
            },
            &State {
                mode: Mode::Auto,
                config: Config::Pac {
                    url: "http://127.0.0.1:49001/pac".into(),
                },
            },
        )
        .unwrap();
        assert_eq!(
            pac_plan,
            vec![
                (KEY_PAC, "http://127.0.0.1:49001/pac".into()),
                (KEY_PROXY_TYPE, "2".into()),
            ]
        );

        let args = kwrite_args("kioslaverc", KEY_NO_PROXY, "-odd.value").unwrap();
        assert_eq!(
            args,
            [
                "--file",
                "kioslaverc",
                "--group",
                "Proxy Settings",
                "--key",
                "NoProxyFor",
                "--",
                "-odd.value",
            ]
        );
        assert!(kwrite_args("kioslaverc", KEY_HTTP, "bad\nvalue").is_err());
    }
}
