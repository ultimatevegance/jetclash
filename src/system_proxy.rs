//! Opt-in system proxy for JetClash's mixed HTTP/SOCKS listener.
//!
//! On macOS, targets the primary IPv4 service (IPv6 fallback) at enable time.
//! Does not follow network changes. Restoration uses the original service ID.
//! Use a stable, private application data directory shared by all instances.
//! Windows targets WinINet's current-user LAN connection. It leaves WinHTTP
//! and VPN profiles alone and refuses auto-detection or machine-wide policy.
//! GNOME needs a running desktop bus, /usr/bin/python3, PyGObject and the
//! standard desktop schemas. KDE Plasma 5/6 uses `kreadconfig`/`kwriteconfig`
//! and `dbus-send` against `kioslaverc`. Both restore effective values;
//! previously inherited defaults may become explicit. Neither desktop API
//! supports compare-and-swap: settings are checked immediately before writing
//! and again after. All have a global mode switch, so a competing active server
//! relinquishes the whole configuration. Review remaining endpoints manually in
//! that case. Calls are synchronous and macOS may request authorization. Always
//! try `disable` before stopping the listener; Drop cannot report a failed restore.

use anyhow::Result;
use std::{
    borrow::Cow,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    path::Path,
};

struct ProxyLock(std::fs::File);

impl ProxyLock {
    fn acquire(root: &Path) -> Result<Self> {
        use anyhow::Context;
        std::fs::create_dir_all(root)?;
        // Never unlink the lock file: two different inodes could both lock.
        let file = std::fs::File::options()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(root.join("system-proxy.lock"))?;
        file.try_lock()
            .context("System proxy is busy in another instance")?;
        Ok(Self(file))
    }
}

impl Drop for ProxyLock {
    fn drop(&mut self) {
        // A concurrent child launch can briefly hold the same open file
        // description before exec. End ownership with the transaction.
        let _ = self.0.unlock();
    }
}

#[path = "system_proxy/bypass.rs"]
mod bypass;

/// Validate custom manual rules on save or before use, never during state loading.
pub fn validate_bypass(custom: &str) -> anyhow::Result<()> {
    bypass::Rules::current().validate(custom)
}

pub fn validate_manual(custom: &str, include_defaults: bool) -> anyhow::Result<()> {
    // Report positions relative to the editor before checking the OS limits
    // with platform defaults included.
    validate_bypass(custom)?;
    validate_bypass(&manual_bypass(custom, include_defaults))
}

#[cfg(any(windows, target_os = "linux", test))]
#[path = "system_proxy/desktop.rs"]
mod desktop;
#[cfg(any(target_os = "macos", test))]
#[path = "system_proxy/engine.rs"]
mod engine;
#[cfg(target_os = "linux")]
#[path = "system_proxy/gnome.rs"]
mod gnome;
#[cfg(any(target_os = "linux", test))]
#[path = "system_proxy/kde.rs"]
mod kde;
#[cfg(target_os = "macos")]
#[path = "system_proxy/macos.rs"]
mod macos;
#[cfg(windows)]
#[path = "system_proxy/windows.rs"]
mod platform;
#[path = "system_proxy/uwp.rs"]
pub mod uwp;
#[cfg(target_os = "linux")]
mod platform {
    use super::{
        ProxyStatus,
        desktop::{Backend, Platform, State},
        gnome, kde,
    };
    use anyhow::{Result, bail};

    pub(super) enum Preferences {
        Gnome(gnome::Preferences),
        Kde(kde::Preferences),
        Unsupported,
    }

    pub(super) fn preferences() -> Preferences {
        if gnome::supported() {
            Preferences::Gnome(gnome::Preferences)
        } else if kde::supported() {
            Preferences::Kde(kde::Preferences)
        } else {
            Preferences::Unsupported
        }
    }

    pub(super) fn supported() -> bool {
        gnome::supported() || kde::supported()
    }

    pub(super) fn default_bypass() -> &'static str {
        if !gnome::supported() && kde::supported() {
            Platform::Kde.defaults()
        } else {
            Platform::Gnome.defaults()
        }
    }

    pub(super) fn inspect() -> Result<ProxyStatus> {
        if gnome::supported() {
            gnome::inspect()
        } else if kde::supported() {
            kde::inspect()
        } else {
            bail!("System proxy requires a supported desktop environment (GNOME or KDE Plasma)")
        }
    }

    impl Backend for Preferences {
        fn platform(&self) -> Platform {
            match self {
                Self::Gnome(backend) => backend.platform(),
                Self::Kde(backend) => backend.platform(),
                Self::Unsupported => Platform::Gnome,
            }
        }

        fn read(&self, pac: bool) -> Result<State> {
            match self {
                Self::Gnome(backend) => backend.read(pac),
                Self::Kde(backend) => backend.read(pac),
                Self::Unsupported => {
                    bail!(
                        "System proxy requires a supported desktop environment (GNOME or KDE Plasma)"
                    )
                }
            }
        }

        fn replace(&self, expected: &State, desired: &State) -> Result<()> {
            match self {
                Self::Gnome(backend) => backend.replace(expected, desired),
                Self::Kde(backend) => backend.replace(expected, desired),
                Self::Unsupported => {
                    bail!(
                        "System proxy requires a supported desktop environment (GNOME or KDE Plasma)"
                    )
                }
            }
        }
    }
}

/// Keep user input portable. Only the effective manual settings, never the
/// saved custom list, contain defaults for this computer's platform.
pub(crate) fn manual_bypass(custom: &str, include_defaults: bool) -> Cow<'_, str> {
    #[cfg(target_os = "macos")]
    let defaults = engine::DEFAULT_BYPASS;
    #[cfg(windows)]
    let defaults = desktop::Platform::Windows.defaults();
    #[cfg(target_os = "linux")]
    let defaults = platform::default_bypass();
    #[cfg(not(any(target_os = "macos", windows, target_os = "linux")))]
    let defaults = "";
    combine_bypass(custom, include_defaults, defaults)
}

fn combine_bypass<'a>(
    custom: &'a str,
    include_defaults: bool,
    defaults: &'static str,
) -> Cow<'a, str> {
    // Keep invalid controls visible to the validator even at either edge.
    let custom = bypass::trim(custom);
    if custom.is_empty() {
        Cow::Borrowed(defaults)
    } else if include_defaults {
        Cow::Owned(format!("{defaults},{custom}"))
    } else {
        Cow::Borrowed(custom)
    }
}

/// Current OS configuration, independent of any JetClash ownership lease.
/// Endpoint strings contain the protocol and, when safe, a plain host:port.
/// A protocol alone means its address is unavailable or redacted.
#[derive(Clone, Debug, Default)]
pub struct ProxyStatus {
    pub service: String,
    pub manual: bool,
    pub pac: bool,
    pub auto_discovery: bool,
    pub endpoints: Vec<String>,
}

#[cfg(any(target_os = "macos", windows, target_os = "linux", test))]
impl ProxyStatus {
    #[cfg(any(windows, test))]
    fn windows_servers(&mut self, server: &str) {
        // WinINet stores either a single server or a semicolon-separated
        // map. Treat unrecognised keys as private input, never as labels.
        let mapped = server.contains('=');
        for part in server
            .split(';')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .take(16)
        {
            let (name, address) = if mapped {
                let Some((key, value)) = part.split_once('=') else {
                    continue;
                };
                let Some(name) = ["HTTP", "HTTPS", "SOCKS", "FTP"]
                    .into_iter()
                    .find(|name| name.eq_ignore_ascii_case(key.trim()))
                else {
                    continue;
                };
                (name, value.trim())
            } else {
                ("HTTP/HTTPS", part)
            };
            let endpoint = address.rsplit_once(':').and_then(|(host, port)| {
                if !port.bytes().all(|b| b.is_ascii_digit())
                    || (host.contains(':') && !host.starts_with('['))
                {
                    return None;
                }
                Some((host, port.parse().ok()?))
            });
            self.endpoint(name, endpoint);
            if !mapped {
                break;
            }
        }
    }

    fn endpoint(&mut self, protocol: &'static str, address: Option<(&str, u16)>) {
        self.manual = true;
        let text = match address {
            Some((host, port)) if port != 0 => {
                display_host(host).map(|host| format!("{protocol} {host}:{port}"))
            }
            _ => None,
        };
        self.endpoints
            .push(text.unwrap_or_else(|| protocol.to_owned()));
    }
}

fn ipv6_host(host: &str) -> Option<std::net::Ipv6Addr> {
    host.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
        .parse()
        .ok()
}

const PROXY_CONFLICT: &str =
    jetclash_i18n::msgid!("Another proxy is active. JetClash left its settings unchanged.");

/// Check availability without listening, dialing another app or sending a
/// request to a PAC server. Any ambiguous OS error preserves the setting.
fn unused(addr: SocketAddr) -> bool {
    use socket2::{Domain, Protocol, Socket, Type};
    addr.ip().is_loopback()
        && addr.port() != 0
        && Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))
            .and_then(|socket| socket.bind(&addr.into()))
            .is_ok()
}

/// The host verifies its mixed listener and starts its PAC server before
/// enabling. Only those endpoints may already be listening on a fresh lease.
fn takeover(
    port: u16,
    pac: Option<&str>,
    unused: impl Fn(SocketAddr) -> bool + Copy,
) -> impl Fn(SocketAddr) -> bool + Copy {
    let mixed = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let server = pac.and_then(|url| url.strip_prefix("http://")?.split_once('/')?.0.parse().ok());
    move |addr| addr == mixed || Some(addr) == server || unused(addr)
}

/// Classify literal OS settings only. For localhost both possible listeners
/// must be accounted for. A hostname is never resolved during recovery.
fn loopback_endpoint(host: &str, port: u16, allow: impl Fn(SocketAddr) -> bool) -> bool {
    if port == 0 {
        return false;
    }
    if host
        .strip_suffix('.')
        .unwrap_or(host)
        .eq_ignore_ascii_case("localhost")
    {
        return allow((Ipv4Addr::LOCALHOST, port).into())
            && allow((Ipv6Addr::LOCALHOST, port).into());
    }
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        return ip.is_loopback() && allow((ip, port).into());
    }
    ipv6_host(host).is_some_and(|ip| ip.is_loopback() && allow((ip, port).into()))
}

fn loopback_authority(authority: &str, allow: impl Fn(SocketAddr) -> bool) -> bool {
    let Some((host, port)) = authority.rsplit_once(':') else {
        return false;
    };
    // IPv6 needs brackets when the port is part of the same string.
    (!host.contains(':') || host.starts_with('['))
        && port.bytes().all(|b| b.is_ascii_digit())
        && port
            .parse()
            .is_ok_and(|port| loopback_endpoint(host, port, allow))
}

fn loopback_pac(url: &str, allow: impl Fn(SocketAddr) -> bool) -> bool {
    url.len() <= 1024
        && url
            .bytes()
            .all(|b| b.is_ascii_graphic() && !b"\\#".contains(&b))
        && url
            .strip_prefix("http://")
            .and_then(|rest| rest.split_once('/'))
            .is_some_and(|(authority, _)| loopback_authority(authority, allow))
}

// Keep the narrower, numeric-only allowlist for JetClash's own journal targets.
fn valid_pac_target(url: &str) -> bool {
    (url.starts_with("http://127.0.0.1:") || url.starts_with("http://[::1]:"))
        && loopback_pac(url, |_| true)
}

/// Reject the whole value on malformed input. Never strip a scheme, split
/// userinfo, resolve DNS, or echo an untrusted string in an error.
pub(crate) fn display_host(host: &str) -> Option<String> {
    use std::net::Ipv4Addr;
    if host.len() > 254 {
        return None;
    }
    if host.contains(':') {
        return ipv6_host(host).map(|ip| format!("[{ip}]"));
    }
    let name = host.strip_suffix('.').unwrap_or(host);
    if name.len() > 253 || name.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return name.parse::<Ipv4Addr>().ok().map(|ip| ip.to_string());
    }
    name.split('.')
        .all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        .then(|| host.to_owned())
}

pub struct SystemProxy {
    #[cfg(target_os = "macos")]
    inner: engine::Controller<macos::Preferences>,
    #[cfg(any(windows, target_os = "linux"))]
    inner: desktop::Controller<platform::Preferences>,
}

impl SystemProxy {
    /// Read-only, non-interactive snapshot. Does not open the recovery file,
    /// obtain authorization, run a PAC script, or test network connectivity.
    /// Treat errors as unknown status, never as "proxy off". Run off the UI
    /// thread, especially on Linux where inspection starts local helpers.
    pub fn inspect() -> Result<ProxyStatus> {
        #[cfg(target_os = "macos")]
        return macos::inspect();
        #[cfg(any(windows, target_os = "linux"))]
        return platform::inspect();
        #[cfg(not(any(target_os = "macos", windows, target_os = "linux")))]
        anyhow::bail!("Read-only proxy inspection unavailable on this platform")
    }

    /// No filesystem or network settings changes, even after a crash.
    pub fn new(root: &Path) -> Self {
        #[cfg(not(any(target_os = "macos", windows, target_os = "linux")))]
        let _ = root;
        Self {
            #[cfg(target_os = "macos")]
            inner: engine::Controller::new(root, macos::Preferences),
            #[cfg(windows)]
            inner: desktop::Controller::new(root, platform::Preferences),
            #[cfg(target_os = "linux")]
            inner: desktop::Controller::new(root, platform::preferences()),
        }
    }

    /// Backend availability only. On Linux, checks the desktop environment,
    /// session bus, and backend helper binaries; schemas and write access are
    /// checked on use.
    pub fn supported() -> bool {
        #[cfg(any(windows, target_os = "linux"))]
        return platform::supported();
        #[cfg(not(any(windows, target_os = "linux")))]
        cfg!(target_os = "macos")
    }

    /// Whether guarding is still allowed for this lease. Use `inspect()` for OS status.
    pub fn active(&self) -> bool {
        #[cfg(any(target_os = "macos", windows, target_os = "linux"))]
        return self.inner.active();
        #[cfg(not(any(target_os = "macos", windows, target_os = "linux")))]
        false
    }

    /// Shutdown retries only our own failed restores. The worker separately
    /// attempts locked crash recovery on startup and before explicit enable.
    pub(crate) fn owns_lease(&self) -> bool {
        #[cfg(any(target_os = "macos", windows, target_os = "linux"))]
        return self.inner.owns_lease();
        #[cfg(not(any(target_os = "macos", windows, target_os = "linux")))]
        false
    }

    /// An unresolved backup exists (possibly held by another running instance).
    /// `disable` checks the transaction lock before attempting recovery.
    pub fn needs_recovery(&self) -> bool {
        #[cfg(any(target_os = "macos", windows, target_os = "linux"))]
        return self.inner.needs_recovery();
        #[cfg(not(any(target_os = "macos", windows, target_os = "linux")))]
        false
    }

    /// With a loopback HTTP PAC URL, enable PAC only; bypass rules belong in
    /// the script. Otherwise set all three manual proxies to `port`. None or
    /// blank bypass uses platform defaults; nonblank replaces the list.
    /// Comma/semicolon/newline separators; `<local>` on Windows/macOS only.
    /// A fresh enable can replace stale, unauthenticated loopback proxies and
    /// HTTP PACs. Disabling leaves these off. Refuses other active proxies, WPAD,
    /// and pending backups. Windows uses wildcard bypass patterns rather than CIDR.
    /// Disable first to change modes, settings or network. The PAC URL is stored
    /// in system preferences and the private recovery file until restoration.
    pub fn enable_with(
        &mut self,
        port: u16,
        bypass: Option<&str>,
        pac_url: Option<&str>,
    ) -> Result<()> {
        #[cfg(any(target_os = "macos", windows, target_os = "linux"))]
        return self.inner.enable_with(port, bypass, pac_url);
        #[cfg(not(any(target_os = "macos", windows, target_os = "linux")))]
        {
            let _ = (port, bypass, pac_url);
            anyhow::bail!("System proxy control is unavailable on this platform")
        }
    }

    /// Run once only when the user has opted into guarding. Returns true on
    /// repair. A competing active proxy pauses repairs until explicit disable
    /// and re-enable. macOS skips repairs while the primary service differs.
    /// No timer, startup recovery or background monitoring is installed.
    pub fn guard(&mut self) -> Result<bool> {
        #[cfg(any(target_os = "macos", windows, target_os = "linux"))]
        return self.inner.guard();
        #[cfg(not(any(target_os = "macos", windows, target_os = "linux")))]
        Ok(false)
    }

    /// Check the current lease and OS settings without repairing any drift.
    pub(crate) fn verify_active(&mut self) -> Result<()> {
        #[cfg(any(target_os = "macos", windows, target_os = "linux"))]
        self.inner.check_active(false)?;
        Ok(())
    }

    /// Restore only settings still matching our exact values.
    /// Externally changed protocols are left alone and reported. Retry on
    /// storage/OS failure while `needs_recovery()` is true.
    pub fn disable(&mut self) -> Result<()> {
        #[cfg(any(target_os = "macos", windows, target_os = "linux"))]
        return self.inner.disable();
        #[cfg(not(any(target_os = "macos", windows, target_os = "linux")))]
        Ok(())
    }
}

#[cfg(test)]
mod status_tests {
    use super::*;

    #[test]
    fn live_listener_blocks_adoption_without_receiving_any_connection() {
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        assert!(!unused(addr));
        assert!(!loopback_endpoint("localhost", addr.port(), unused));
        assert!(!loopback_pac(&format!("http://{addr}/pac"), unused));
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        let owned = takeover(addr.port(), None, |_| false);
        assert!(owned(addr));
        assert!(!loopback_endpoint("localhost", addr.port(), owned));
        drop(listener);
        assert!(unused(addr));
    }

    #[test]
    fn takeover_requires_literal_loopback_and_an_explicit_nonzero_port() {
        for host in [
            "127.0.0.1",
            "127.1.2.3",
            "LocalHost.",
            "localhost",
            "::1",
            "[::1]",
        ] {
            assert!(loopback_endpoint(host, 7890, |_| true), "{host}");
            assert!(!loopback_endpoint(host, 0, |_| true));
        }
        for host in [
            "localhost..",
            "localhost.example",
            "127.1",
            "127.0.0.1.",
            "0.0.0.0",
            "10.0.0.1",
            "192.168.1.1",
            "user@localhost",
            "[localhost]",
            "[::ffff:127.0.0.1]",
            "[::2]",
            " ::1",
        ] {
            assert!(!loopback_endpoint(host, 7890, |_| true), "{host}");
        }
        for url in [
            "http://127.0.0.1:7897/proxy.pac?token=old",
            "http://LocalHost.:80/",
            "http://[::1]:65535/pac",
        ] {
            assert!(loopback_pac(url, |_| true));
        }
        for url in [
            "https://localhost:8080/proxy.pac",
            "http://localhost/pac",
            "http://localhost:0/pac",
            "http://localhost:65536/pac",
            "http://localhost:+80/pac",
            "http://localhost:80",
            "http://localhost:80@proxy.example:80/pac",
            "http://user@localhost:80/pac",
            "http://localhost:80\\@proxy.example/pac",
            "http://::1:80/pac",
            "http://127.1:80/pac",
            "http://localhost.example:80/pac",
        ] {
            assert!(!loopback_pac(url, |_| true), "{url}");
        }
    }

    #[test]
    fn custom_lists_supplement_defaults_unless_explicitly_disabled() {
        let old: crate::data::Network =
            serde_json::from_str(r#"{"bypass":"*.corp.example"}"#).unwrap();
        assert!(old.use_default_bypass);
        for defaults in [
            engine::DEFAULT_BYPASS,
            desktop::Platform::Gnome.defaults(),
            desktop::Platform::Kde.defaults(),
            desktop::Platform::Windows.defaults(),
        ] {
            let list = combine_bypass(&old.bypass, old.use_default_bypass, defaults);
            assert!(list.starts_with(defaults) && list.ends_with(",*.corp.example"));
            assert_eq!(
                combine_bypass(&old.bypass, false, defaults),
                "*.corp.example"
            );
            assert_eq!(combine_bypass("  ", false, defaults), defaults);
        }
    }

    #[test]
    fn windows_protocols_are_allowlisted_and_userinfo_is_never_displayed() {
        let mut status = ProxyStatus::default();
        status.windows_servers("http=proxy.test:8080; HTTPS=user:secret@host:443;custom=hidden:42;socks=[::1]:1080;ftp=http://private:80");
        assert_eq!(
            status.endpoints,
            ["HTTP proxy.test:8080", "HTTPS", "SOCKS [::1]:1080", "FTP"]
        );
        let mut shared = ProxyStatus::default();
        shared.windows_servers("127.0.0.1:7890");
        assert_eq!(shared.endpoints, ["HTTP/HTTPS 127.0.0.1:7890"]);
    }

    #[test]
    fn ipv6_endpoints_have_one_pair_of_brackets_and_ambiguous_ports_stay_hidden() {
        let mut status = ProxyStatus::default();
        status.endpoint("HTTP", Some(("2001:0db8::1", 80)));
        status.endpoint("HTTPS", Some(("[::ffff:192.0.2.1]", 443)));
        status.windows_servers("http=::1:80;https=[[::1]]:443;socks=[2001:db8::1]:1080");
        assert_eq!(
            status.endpoints,
            [
                "HTTP [2001:db8::1]:80",
                "HTTPS [::ffff:192.0.2.1]:443",
                "HTTP",
                "HTTPS",
                "SOCKS [2001:db8::1]:1080",
            ]
        );
    }

    #[test]
    fn endpoint_display_only_accepts_plain_addresses() {
        let mut status = ProxyStatus::default();
        for (host, port) in [
            ("localhost", 8080),
            ("proxy.example", 443),
            ("127.0.0.1", 7890),
            ("::1", 8888),
            ("[2001:db8::2]", 1080),
        ] {
            status.endpoint("HTTP", Some((host, port)));
        }
        assert_eq!(
            status.endpoints,
            [
                "HTTP localhost:8080",
                "HTTP proxy.example:443",
                "HTTP 127.0.0.1:7890",
                "HTTP [::1]:8888",
                "HTTP [2001:db8::2]:1080"
            ]
        );
        for host in [
            "",
            "bad..host",
            "255.255.255.666",
            "user:secret@host",
            "user@host",
            "http://hidden.test/path",
            "host?token=x",
            "host/path",
            "[::1]@host",
            "user%40host",
            "host:1234",
            "host\n",
            "host\u{202e}abc",
            "a_b",
        ] {
            assert!(display_host(host).is_none());
        }
        let mut hidden = ProxyStatus::default();
        hidden.endpoint("HTTPS", Some(("user:secret@host", 8080)));
        hidden.endpoint("SOCKS", Some(("localhost", 0)));
        assert!(hidden.manual);
        assert_eq!(hidden.endpoints, ["HTTPS", "SOCKS"]);
        assert!(!format!("{hidden:?}").contains("secret"));
    }

    #[cfg(unix)]
    #[test]
    fn kde_backend_visibility_and_platform_identity() {
        use super::desktop::{Backend, Platform};
        assert!(super::kde::Preferences.platform() == Platform::Kde);
        let _ = (
            super::kde::supported as fn() -> bool,
            super::kde::inspect as fn() -> Result<ProxyStatus>,
        );
    }
}
