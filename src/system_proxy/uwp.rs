//! Windows UWP loopback exemption utility wrapping `CheckNetIsolation.exe` and
//! `reg.exe`. Never invokes a shell and strictly validates AppContainer SIDs
//! before building arguments or executing system commands.

use anyhow::{Result, ensure};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppContainer {
    pub name: String,
    pub sid: String,
    pub exempted: bool,
}

pub fn supported() -> bool {
    cfg!(windows)
}

/// Validate a Windows AppContainer SID (`S-1-15-2-<u32>...`, 1..=16 components).
pub fn valid_sid(sid: &str) -> bool {
    let Some(rest) = sid.strip_prefix("S-1-15-2-") else {
        return false;
    };
    let parts: Vec<&str> = rest.split('-').collect();
    (1..=16).contains(&parts.len())
        && parts.iter().all(|part| {
            !part.is_empty()
                && (*part == "0" || !part.starts_with('0'))
                && part.bytes().all(|b| b.is_ascii_digit())
                && part.parse::<u32>().is_ok()
        })
}

/// Build the argv passed to `CheckNetIsolation.exe` for enabling or disabling
/// loopback exemption for a single validated AppContainer SID.
pub fn exempt_args(sid: &str, enabled: bool) -> Result<Vec<String>> {
    ensure!(valid_sid(sid), "Invalid Windows AppContainer SID");
    let flag = if enabled { "-a" } else { "-d" };
    Ok(vec![
        "LoopbackExempt".into(),
        flag.into(),
        format!("-p={sid}"),
    ])
}

/// Parse `CheckNetIsolation.exe LoopbackExempt -s` output into `(name, sid)` pairs.
/// Handles localized labels by matching block separators and validated AppContainer SIDs.
pub fn parse_exempt_list(output: &str) -> Vec<(String, String)> {
    let mut entries = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut pending_name: Option<String> = None;

    for raw_line in output.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.contains(']') && line.contains("---") {
            pending_name = None;
            continue;
        }
        let Some((key, value)) = line.split_once([':', '：']) else {
            continue;
        };
        let key = key.trim();
        let value = value.trim();
        if key.eq_ignore_ascii_case("sid") || valid_sid(value) {
            if valid_sid(value) && seen.insert(value.to_owned()) {
                entries.push((pending_name.take().unwrap_or_default(), value.to_owned()));
            } else {
                pending_name = None;
            }
        } else if !value.is_empty()
            && !value.starts_with("S-1-")
            && (key.eq_ignore_ascii_case("name") || pending_name.is_none())
        {
            pending_name = Some(value.to_owned());
        }
    }

    entries
}

#[cfg(any(windows, test))]
fn parse_app_container_mappings(output: &str) -> Vec<(String, String)> {
    struct Entry {
        sid: String,
        display_name: Option<String>,
        moniker: Option<String>,
    }

    fn finish(entry: Option<Entry>, out: &mut Vec<(String, String)>) {
        let Some(entry) = entry else {
            return;
        };
        let name = entry
            .display_name
            .filter(|name| !name.starts_with("@{"))
            .or(entry.moniker)
            .unwrap_or_else(|| entry.sid.clone());
        out.push((name, entry.sid));
    }

    let mut out = Vec::new();
    let mut current: Option<Entry> = None;

    for raw_line in output.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with("HKEY_CURRENT_USER\\") {
            finish(current.take(), &mut out);
            if let Some(sid) = line.rsplit('\\').next()
                && valid_sid(sid)
            {
                current = Some(Entry {
                    sid: sid.to_owned(),
                    display_name: None,
                    moniker: None,
                });
            }
            continue;
        }
        let Some(entry) = current.as_mut() else {
            continue;
        };
        let mut fields = line.splitn(3, "    ");
        let (Some(key), Some(kind), Some(value)) = (fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        if !kind.trim().starts_with("REG_") {
            continue;
        }
        let value = value.trim();
        if value.is_empty() {
            continue;
        }
        match key.trim() {
            "DisplayName" => entry.display_name = Some(value.to_owned()),
            "Moniker" => entry.moniker = Some(value.to_owned()),
            _ => {}
        }
    }
    finish(current, &mut out);
    out
}

#[cfg(any(windows, test))]
fn merge_apps(mappings: Vec<(String, String)>, exempt: Vec<(String, String)>) -> Vec<AppContainer> {
    use std::collections::BTreeMap;

    let mut by_sid: BTreeMap<String, AppContainer> = BTreeMap::new();
    for (name, sid) in mappings {
        if valid_sid(&sid) {
            by_sid.entry(sid.clone()).or_insert(AppContainer {
                name,
                sid,
                exempted: false,
            });
        }
    }
    for (name, sid) in exempt {
        if !valid_sid(&sid) {
            continue;
        }
        by_sid
            .entry(sid.clone())
            .and_modify(|app| app.exempted = true)
            .or_insert(AppContainer {
                name: if name.is_empty() { sid.clone() } else { name },
                sid,
                exempted: true,
            });
    }
    let mut apps: Vec<AppContainer> = by_sid.into_values().collect();
    apps.sort_by(|a, b| {
        a.name
            .to_ascii_lowercase()
            .cmp(&b.name.to_ascii_lowercase())
            .then_with(|| a.sid.cmp(&b.sid))
    });
    apps
}

#[cfg(windows)]
mod platform {
    use super::*;
    use anyhow::{Context, bail};
    use std::{
        env,
        os::windows::process::CommandExt,
        path::{Path, PathBuf},
        process::{Command, Stdio},
    };

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const MAPPINGS_KEY: &str = r"HKCU\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppContainer\Mappings";

    fn system32_tool(name: &str) -> Result<PathBuf> {
        let root = env::var_os("SystemRoot").context("SystemRoot environment variable is unset")?;
        let root_path = Path::new(&root);
        ensure!(
            root_path.is_absolute(),
            "SystemRoot environment variable is not absolute"
        );
        let tool = root_path.join("System32").join(name);
        ensure!(tool.is_file(), "Required Windows tool {name} is missing");
        Ok(tool)
    }

    fn access_denied(exit_code: Option<i32>, stdout: &[u8], stderr: &[u8]) -> bool {
        if exit_code == Some(5) {
            return true;
        }
        let combined = format!(
            "{}\n{}",
            String::from_utf8_lossy(stdout),
            String::from_utf8_lossy(stderr)
        )
        .to_ascii_lowercase();
        combined.contains("access is denied")
            || combined.contains("elevation")
            || combined.contains("administrator")
    }

    pub(super) fn list_apps() -> Result<Vec<AppContainer>> {
        let check_net = system32_tool("CheckNetIsolation.exe")?;
        let exempt_out = Command::new(check_net)
            .args(["LoopbackExempt", "-s"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .context("Run CheckNetIsolation.exe")?;
        ensure!(
            exempt_out.status.success(),
            "Failed to query UWP loopback exemptions"
        );
        let exempt = parse_exempt_list(&String::from_utf8_lossy(&exempt_out.stdout));

        let reg = system32_tool("reg.exe")?;
        let reg_out = Command::new(reg)
            .args(["query", MAPPINGS_KEY, "/s"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .context("Query registered AppContainer packages")?;
        let mappings = if reg_out.status.success() {
            parse_app_container_mappings(&String::from_utf8_lossy(&reg_out.stdout))
        } else {
            Vec::new()
        };

        Ok(merge_apps(mappings, exempt))
    }

    pub(super) fn set_exempt(sid: &str, enabled: bool) -> Result<()> {
        let args = exempt_args(sid, enabled)?;
        let check_net = system32_tool("CheckNetIsolation.exe")?;
        let output = Command::new(check_net)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .context("Run CheckNetIsolation.exe")?;
        if output.status.success() {
            return Ok(());
        }
        if access_denied(output.status.code(), &output.stdout, &output.stderr) {
            bail!("Administrator privileges are required to modify UWP loopback exemptions");
        }
        match output.status.code() {
            Some(code) => bail!("Failed to update UWP loopback exemption (exit code {code})"),
            None => bail!("Failed to update UWP loopback exemption"),
        }
    }
}

pub fn list_apps() -> Result<Vec<AppContainer>> {
    #[cfg(windows)]
    return platform::list_apps();
    #[cfg(not(windows))]
    anyhow::bail!("Windows UWP loopback exemption is unavailable on this platform")
}

pub fn set_exempt(sid: &str, enabled: bool) -> Result<()> {
    #[cfg(windows)]
    return platform::set_exempt(sid, enabled);
    #[cfg(not(windows))]
    {
        let _ = (sid, enabled);
        anyhow::bail!("Windows UWP loopback exemption is unavailable on this platform")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_app_container_sids_strictly() {
        let valid = [
            "S-1-15-2-1",
            "S-1-15-2-0-42",
            "S-1-15-2-1310292540-1029022339-4008023048-2190398717-53961996-4257829345-603366646",
            "S-1-15-2-1-2-3-4-5-6-7-8-9-10-11-12-13-14-15-16",
        ];
        for sid in valid {
            assert!(valid_sid(sid), "expected valid: {sid:?}");
        }

        let invalid = [
            "",
            "S-1-5-18",
            "S-1-15-3-1234",
            "s-1-15-2-1234",
            "S-1-15-2-",
            "S-1-15-2-01",
            "S-1-15-2-1-",
            "S-1-15-2-1--2",
            "S-1-15-2-4294967296",
            "S-1-15-2-1;whoami",
            "S-1-15-2-1 & calc",
            "S-1-15-2-1\n",
            "S-1-15-2-1 ",
            " S-1-15-2-1",
            "S-1-15-2-1-2-3-4-5-6-7-8-9-10-11-12-13-14-15-16-17",
        ];
        for sid in invalid {
            assert!(!valid_sid(sid), "expected invalid: {sid:?}");
        }
    }

    #[test]
    fn builds_exempt_args_and_rejects_invalid_sids() {
        let sid =
            "S-1-15-2-1310292540-1029022339-4008023048-2190398717-53961996-4257829345-603366646";
        assert_eq!(
            exempt_args(sid, true).unwrap(),
            vec!["LoopbackExempt", "-a", &format!("-p={sid}")]
        );
        assert_eq!(
            exempt_args(sid, false).unwrap(),
            vec!["LoopbackExempt", "-d", &format!("-p={sid}")]
        );
        assert!(exempt_args("S-1-5-18", true).is_err());
        assert!(exempt_args("S-1-15-2-1;calc", false).is_err());
    }

    #[test]
    fn parses_english_localized_crlf_and_malformed_exempt_lists() {
        let output = concat!(
            "List Loopback Exempted AppContainers\r\n",
            "\r\n",
            "[1] -----------------------------------------------------------------\r\n",
            "    Name: microsoft.win32webviewhost_cw5n1h2txyewy\r\n",
            "    SID:  S-1-15-2-1310292540-1029022339-4008023048-2190398717-53961996-4257829345-603366646\r\n",
            "\r\n",
            "[2] -----------------------------------------------------------------\r\n",
            "    名称：AppContainer NOT FOUND\r\n",
            "    标识：S-1-15-2-10-20-30\r\n",
            "\r\n",
            "[3] -----------------------------------------------------------------\r\n",
            "    Name: bad.entry\r\n",
            "    SID:  S-1-5-18\r\n",
            "\r\n",
            "[4] -----------------------------------------------------------------\r\n",
            "    Name: duplicate.entry\r\n",
            "    SID:  S-1-15-2-10-20-30\r\n",
        );
        assert_eq!(
            parse_exempt_list(output),
            vec![
                (
                    "microsoft.win32webviewhost_cw5n1h2txyewy".into(),
                    "S-1-15-2-1310292540-1029022339-4008023048-2190398717-53961996-4257829345-603366646".into(),
                ),
                ("AppContainer NOT FOUND".into(), "S-1-15-2-10-20-30".into()),
            ]
        );
    }

    #[test]
    fn parses_and_merges_registry_mappings_with_exempt_entries() {
        let reg_output = concat!(
            "\r\n",
            "HKEY_CURRENT_USER\\Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\CurrentVersion\\AppContainer\\Mappings\\S-1-15-2-100-200\r\n",
            "    DisplayName    REG_SZ    @{Microsoft.WindowsCalculator_1.0?ms-resource://AppName}\r\n",
            "    Moniker    REG_SZ    Microsoft.WindowsCalculator_8wekyb3d8bbwe\r\n",
            "\r\n",
            "HKEY_CURRENT_USER\\Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\CurrentVersion\\AppContainer\\Mappings\\S-1-15-2-300-400\r\n",
            "    DisplayName    REG_SZ    Alpha App\r\n",
            "    Moniker    REG_SZ    Alpha.App_123\r\n",
            "\r\n",
            "HKEY_CURRENT_USER\\Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\CurrentVersion\\AppContainer\\Mappings\\invalid-sid\r\n",
            "    DisplayName    REG_SZ    Ignored\r\n",
        );
        let mappings = parse_app_container_mappings(reg_output);
        assert_eq!(
            mappings,
            vec![
                (
                    "Microsoft.WindowsCalculator_8wekyb3d8bbwe".into(),
                    "S-1-15-2-100-200".into(),
                ),
                ("Alpha App".into(), "S-1-15-2-300-400".into()),
            ]
        );

        let merged = merge_apps(
            mappings,
            vec![
                ("calc-exempt".into(), "S-1-15-2-100-200".into()),
                ("Stale App".into(), "S-1-15-2-999".into()),
            ],
        );
        assert_eq!(
            merged,
            vec![
                AppContainer {
                    name: "Alpha App".into(),
                    sid: "S-1-15-2-300-400".into(),
                    exempted: false,
                },
                AppContainer {
                    name: "Microsoft.WindowsCalculator_8wekyb3d8bbwe".into(),
                    sid: "S-1-15-2-100-200".into(),
                    exempted: true,
                },
                AppContainer {
                    name: "Stale App".into(),
                    sid: "S-1-15-2-999".into(),
                    exempted: true,
                },
            ]
        );
    }
}
