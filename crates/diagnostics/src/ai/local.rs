//! Measure only the desktop process's own environment. No shell, child
//! processes, configuration files, credential stores or environment dumps.
use super::{ProxyEnv, Route};
use reqwest::Url;
use std::{env, path::Path};

pub(super) fn installed(name: &str) -> bool {
    let mut dirs = env::var_os("PATH")
        .map(|p| env::split_paths(&p).collect::<Vec<_>>())
        .unwrap_or_default();
    if let Some(home) = env::home_dir() {
        for suffix in [".local/bin", ".volta/bin", ".bun/bin", ".npm-global/bin"] {
            dirs.push(home.join(suffix));
        }
    }
    #[cfg(windows)]
    if let Some(roaming) = env::var_os("APPDATA") {
        dirs.push(Path::new(&roaming).join("npm"));
    }
    #[cfg(unix)]
    for path in ["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin"] {
        dirs.push(path.into());
    }
    dirs.iter()
        .any(|dir| dir.is_absolute() && command_in(dir, name))
}

pub(super) fn command_in(dir: &Path, name: &str) -> bool {
    #[cfg(windows)]
    {
        ["exe", "cmd", "bat"]
            .iter()
            .any(|ext| dir.join(name).with_extension(ext).is_file())
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        dir.join(name)
            .metadata()
            .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
    }
}

pub(super) fn inherited(route: Route<'_>) -> ProxyEnv {
    let first = |keys: &[&str]| {
        keys.iter()
            .find_map(|key| env::var(key).ok().filter(|s| !s.trim().is_empty()))
    };
    let value = first(&["https_proxy", "HTTPS_PROXY", "http_proxy", "HTTP_PROXY"]);
    let bypass = first(&["no_proxy", "NO_PROXY"]);
    signal(route, value.as_deref(), bypass.as_deref())
}

pub(super) fn signal(route: Route<'_>, value: Option<&str>, bypass: Option<&str>) -> ProxyEnv {
    let Some(value) = value else {
        return ProxyEnv::Absent;
    };
    let Ok(url) = Url::parse(value) else {
        return ProxyEnv::Invalid;
    };
    if !matches!(url.scheme(), "http" | "https") || !url.has_host() || url.port() == Some(0) {
        return ProxyEnv::Invalid;
    }
    if bypass.is_some_and(|list| list.split([',', ' ', '\t']).any(|entry| entry == "*")) {
        return ProxyEnv::Bypass;
    }
    if let Route::Mihomo(port) = route
        && matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"))
        && url.port_or_known_default() == Some(port)
        && url.scheme() == "http"
    {
        return ProxyEnv::LocalMatch;
    }
    ProxyEnv::Configured
}
