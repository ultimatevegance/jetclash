use anyhow::{Result, ensure};
use std::{
    collections::HashSet,
    net::{IpAddr, Ipv4Addr},
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Rules {
    Mac,
    Windows,
    Gnome,
}

// Spaces and line breaks are formatting. In particular, don't silently
// discard tabs, standalone carriage returns, or Unicode control characters.
pub(super) fn trim(text: &str) -> &str {
    if text.lines().any(|line| line.contains('\r')) {
        return text;
    }
    text.trim_matches([' ', '\r', '\n'])
}

impl Rules {
    pub(super) fn current() -> Self {
        if cfg!(windows) {
            Self::Windows
        } else if cfg!(target_os = "linux") {
            Self::Gnome
        } else {
            Self::Mac
        }
    }

    pub(super) fn validate(self, input: &str) -> Result<()> {
        let input = trim(input);
        if input.is_empty() {
            return Ok(());
        }
        ensure!(input.len() <= 8192, "Proxy bypass exceeds 8192 bytes");
        let mut unique = HashSet::new();
        let mut entries = input
            .lines()
            .flat_map(|line| line.split([',', ';']))
            .map(|s| s.trim_matches(' '))
            .filter(|s| !s.is_empty())
            .peekable();
        ensure!(entries.peek().is_some(), "Empty proxy bypass list");
        for (index, entry) in entries.enumerate() {
            let number = index + 1;
            if entry.eq_ignore_ascii_case("<local>") {
                ensure!(
                    self != Self::Gnome,
                    "Proxy bypass entry {number}: GNOME does not support <local>"
                );
                if self == Self::Mac {
                    continue; // Separate simple-hostname flag on macOS.
                }
            } else if valid_cidr(entry) {
                ensure!(
                    self != Self::Windows,
                    "Proxy bypass entry {number}: use wildcards instead of CIDR on Windows"
                );
            } else {
                ensure!(valid_host(entry), "Invalid proxy bypass entry {number}");
            }
            unique.insert(entry);
            ensure!(
                unique.len() <= 1024,
                "Proxy bypass entry {number}: too many entries"
            );
        }
        Ok(())
    }
}

fn valid_cidr(entry: &str) -> bool {
    let Some((address, prefix)) = entry.split_once('/') else {
        return false;
    };
    let Ok(ip) = address.parse::<IpAddr>() else {
        return false;
    };
    let limit = if ip.is_ipv4() { 32 } else { 128 };
    (prefix == "0" || !prefix.starts_with('0'))
        && prefix.bytes().all(|b| b.is_ascii_digit())
        && prefix.parse::<u8>().is_ok_and(|n| n <= limit)
}

fn valid_host(entry: &str) -> bool {
    if entry.contains(':') {
        return super::ipv6_host(entry).is_some();
    }
    let name = entry.strip_suffix('.').unwrap_or(entry);
    if name.len() > 253 {
        return false;
    }
    if name.bytes().all(|b| matches!(b, b'0'..=b'9' | b'.' | b'*')) {
        // WinINet defaults use abbreviated patterns such as 10.*.
        if !entry.contains('*') {
            return entry.parse::<Ipv4Addr>().is_ok();
        }
        return entry.split('.').count() <= 4
            && entry
                .split('.')
                .all(|s| s == "*" || s == "0" || (!s.starts_with('0') && s.parse::<u8>().is_ok()));
    }
    name.split('.').all(|label| {
        (1..=63).contains(&label.len())
            && !label.starts_with('-')
            && !label.ends_with('-')
            && !label.contains("**")
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'*'))
    })
}

#[cfg(test)]
mod tests {
    use super::Rules::{Gnome, Mac, Windows};
    use crate::system_proxy::{
        combine_bypass, desktop::Platform, engine, manual_bypass, validate_bypass,
    };

    #[test]
    fn defaults_and_custom_patterns_work_on_each_platform() {
        for (rules, defaults) in [
            (Mac, engine::DEFAULT_BYPASS),
            (Windows, Platform::Windows.defaults()),
            (Gnome, Platform::Gnome.defaults()),
        ] {
            rules.validate(defaults).unwrap();
            let custom = " *.corp.test; 10.*;192.168.*.*,,\r\nlocalhost;host-*.test;example.org.\n192.0.2.1;::1;[2001:db8::2];::ffff:192.0.2.1";
            rules
                .validate(&combine_bypass(custom, true, defaults))
                .unwrap();
            assert_eq!(rules.validate("a;<LOCAL>").is_ok(), rules != Gnome);
            for cidr in [
                "0.0.0.0/0",
                "192.0.2.1/32",
                "::/0",
                "2001:db8::/64",
                "::1/128",
            ] {
                assert_eq!(rules.validate(cidr).is_ok(), rules != Windows);
            }
        }
        assert_eq!(
            Gnome.validate("a;<local>").unwrap_err().to_string(),
            "Proxy bypass entry 2: GNOME does not support <local>"
        );
        assert_eq!(
            Windows.validate("a;::/0").unwrap_err().to_string(),
            "Proxy bypass entry 2: use wildcards instead of CIDR on Windows"
        );
    }

    #[test]
    fn invalid_entries_report_only_the_nonempty_position_before_deduplication() {
        for bad in [
            "https://private.test/token",
            "user:secret@host",
            "user%40host",
            "host?token",
            "path/secret",
            "host#token",
            "a\\b",
            "host:443",
            "host name",
            "host=other",
            "a\0b",
            "x\t",
            "\tsecret",
            "a\rb",
            "secret\r",
            "\u{85}secret",
            "a\u{202e}b",
            "a..b",
            ".bad",
            "-bad",
            "bad-",
            "**.test",
            "*..test",
            "<other>",
            "a_b",
            "999.1.2.3",
            "1.2.3",
            "01.2.3.4",
            "1.2.3.4.",
            "300.*",
            "10.*.*.*.*",
            ":::1",
            "[::1",
            "::1]",
            "[::1]:80",
            "[127.0.0.1]",
            "fe80::1%en0",
            "a/24",
            "10.*/8",
            "192.0.2.0/33",
            "::/129",
            "::/-1",
            "::/+2",
            "::/0001",
            "::/1/2",
            "[::1]/64",
            "::/",
            &"x".repeat(64),
            &"abc.".repeat(64),
        ] {
            let input = format!("first, ;\r\nfirst;;{bad}");
            for rules in [Mac, Gnome, Windows] {
                let err = rules.validate(&input).unwrap_err();
                assert_eq!(format!("{err:#}"), "Invalid proxy bypass entry 3");
            }
        }
    }

    #[test]
    fn blank_defaults_and_combining_do_not_hide_controls_or_size_limits() {
        validate_bypass("  \r\n \n").unwrap();
        assert!(validate_bypass(" , ;\n").is_err());
        for raw in ["\t", "a\t", "\ra", "a\r", "a\u{85}"] {
            assert!(validate_bypass(raw).is_err());
            assert!(validate_bypass(&manual_bypass(raw, true)).is_err());
        }
        let full = "a,".repeat(4096);
        validate_bypass(&full).unwrap();
        assert!(validate_bypass(&manual_bypass(&full, true)).is_err());
        let unique = (0..1024)
            .map(|i| format!("h{i}"))
            .collect::<Vec<_>>()
            .join(",");
        validate_bypass(&unique).unwrap();
        assert_eq!(
            validate_bypass(&format!("{unique},another"))
                .unwrap_err()
                .to_string(),
            "Proxy bypass entry 1025: too many entries"
        );
    }
}
