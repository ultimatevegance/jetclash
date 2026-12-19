//! Local read-only diagnostics. The shareable summary never calls the two
//! identifying lookups (hostname and interfaces).
use anyhow::{Result, bail, ensure};
use sysinfo::{MemoryRefreshKind, Networks, System};

#[derive(Clone, Debug)]
pub struct Interface {
    pub name: String,
    pub addresses: Vec<String>,
}

/// Local interface names and plain IPv4/IPv6 addresses in stable order.
pub fn interfaces() -> Result<Vec<Interface>> {
    let networks = Networks::new_with_refreshed_list();
    ensure!(
        !networks.list().is_empty(),
        "Network interfaces unavailable"
    );
    let mut rows = Vec::with_capacity(networks.list().len());
    for (name, network) in &networks {
        let mut addresses: Vec<_> = network
            .ip_networks()
            .iter()
            .map(|ip| ip.addr.to_string())
            .collect();
        addresses.sort_unstable();
        addresses.dedup();
        rows.push(Interface {
            name: name.clone(),
            addresses,
        });
    }
    rows.sort_unstable_by(|a, b| a.name.cmp(&b.name));
    Ok(rows)
}

/// Local hostname, or an empty string when unavailable. No DNS lookup.
pub fn hostname() -> String {
    System::host_name().unwrap_or_default()
}

// Kernel releases can include a custom suffix identifying the build host.
fn version(value: Option<String>) -> String {
    let raw = value.as_deref().unwrap_or_default();
    let numeric = raw.split(['-', '+', ' ']).next().unwrap_or_default();
    if numeric.len() <= 32
        && numeric
            .split('.')
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
    {
        numeric.to_owned()
    } else {
        "unknown".into()
    }
}

#[cfg(unix)]
fn admin() -> Option<bool> {
    Some(rustix::process::geteuid().is_root())
}

#[cfg(windows)]
fn admin() -> Option<bool> {
    use std::ptr::null_mut;
    use windows_sys::Win32::Security::{
        CheckTokenMembership, CreateWellKnownSid, SECURITY_MAX_SID_SIZE,
        WinBuiltinAdministratorsSid,
    };
    let mut size = SECURITY_MAX_SID_SIZE;
    let mut storage = [0u32; (SECURITY_MAX_SID_SIZE as usize).div_ceil(4)];
    let sid = storage.as_mut_ptr().cast();
    let mut member = 0;
    // SAFETY: storage is DWORD-aligned and holds at least `size` bytes. The
    // built-in SID needs no domain. Null token selects the effective token;
    // both output pointers stay valid for the duration of their calls.
    unsafe {
        if CreateWellKnownSid(WinBuiltinAdministratorsSid, null_mut(), sid, &mut size) == 0
            || CheckTokenMembership(null_mut(), sid, &mut member) == 0
        {
            return None;
        }
    }
    Some(member != 0)
}

#[cfg(not(any(unix, windows)))]
fn admin() -> Option<bool> {
    None
}

/// Allowlisted summary. Admin refers to effective root on Unix, enabled
/// Administrators membership on Windows. No process enumeration.
pub fn system_info() -> String {
    let mut system = System::new();
    system.refresh_memory_specifics(MemoryRefreshKind::new().with_ram());
    let memory = match system.total_memory() {
        0 => "unknown".to_owned(),
        bytes => format!("{} MiB", bytes / (1024 * 1024)),
    };
    let build = if cfg!(debug_assertions) {
        "debug"
    } else {
        "release"
    };
    let mut summary = format!(
        "OS: {} {}\nKernel/build: {}\nCPU architecture: {}\nMemory: {memory}\nBuild: {build}",
        std::env::consts::OS,
        version(System::os_version()),
        version(System::kernel_version()),
        System::cpu_arch().unwrap_or_else(|| std::env::consts::ARCH.to_owned()),
    );
    if let Some(admin) = admin() {
        summary.push_str(if admin { "\nAdmin: yes" } else { "\nAdmin: no" });
    }
    summary
}

/// Clash Verge Rev `src-tauri/src/feat/proxy.rs::copy_clash_env` templates,
/// restricted to loopback. Returns text only; no clipboard or shell access.
pub fn env_script(kind: &str, port: u16) -> Result<String> {
    ensure!(port != 0, "Invalid proxy port");
    let http = format!("http://127.0.0.1:{port}");
    Ok(match kind {
        "bash" => format!(
            "export https_proxy={http} http_proxy={http} all_proxy=socks5://127.0.0.1:{port}"
        ),
        "cmd" => format!("set http_proxy={http}\r\nset https_proxy={http}"),
        "powershell" => format!("$env:HTTP_PROXY=\"{http}\"; $env:HTTPS_PROXY=\"{http}\""),
        "nushell" => format!("load-env {{ http_proxy: \"{http}\", https_proxy: \"{http}\" }}"),
        "fish" => format!("set -x http_proxy {http}; set -x https_proxy {http}"),
        _ => bail!("Unsupported shell"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upstream_environment_templates() -> Result<()> {
        for (kind, expected) in [
            (
                "bash",
                "export https_proxy=http://127.0.0.1:9001 http_proxy=http://127.0.0.1:9001 all_proxy=socks5://127.0.0.1:9001",
            ),
            (
                "fish",
                "set -x http_proxy http://127.0.0.1:9001; set -x https_proxy http://127.0.0.1:9001",
            ),
            (
                "nushell",
                r#"load-env { http_proxy: "http://127.0.0.1:9001", https_proxy: "http://127.0.0.1:9001" }"#,
            ),
            (
                "cmd",
                "set http_proxy=http://127.0.0.1:9001\r\nset https_proxy=http://127.0.0.1:9001",
            ),
            (
                "powershell",
                r#"$env:HTTP_PROXY="http://127.0.0.1:9001"; $env:HTTPS_PROXY="http://127.0.0.1:9001""#,
            ),
        ] {
            assert_eq!(env_script(kind, 9001)?, expected);
        }
        assert!(env_script("bash", 0).is_err());
        assert!(env_script("bash; echo", 1).is_err());
        Ok(())
    }

    #[test]
    fn summary_omits_private_suffixes_and_identifying_fields() {
        assert_eq!(version(Some("6.1.2-private".into())), "6.1.2");
        assert_eq!(version(Some("11 (26100)".into())), "11");
        assert_eq!(version(Some("1.2\nprivate".into())), "unknown");
        let summary = system_info();
        let labels: Vec<_> = summary
            .lines()
            .map(|s| s.split(':').next().unwrap())
            .collect();
        assert_eq!(
            labels,
            if admin().is_some() {
                vec![
                    "OS",
                    "Kernel/build",
                    "CPU architecture",
                    "Memory",
                    "Build",
                    "Admin",
                ]
            } else {
                vec!["OS", "Kernel/build", "CPU architecture", "Memory", "Build"]
            }
        );
    }

    #[test]
    fn local_interface_shape() -> Result<()> {
        let rows = interfaces()?;
        assert!(rows.windows(2).all(|pair| pair[0].name < pair[1].name));
        for row in rows {
            assert!(row.addresses.windows(2).all(|pair| pair[0] < pair[1]));
            assert!(
                row.addresses
                    .iter()
                    .all(|ip| ip.parse::<std::net::IpAddr>().is_ok())
            );
        }
        Ok(())
    }
}
