use super::Connection;
use std::{borrow::Cow, fmt::Write, net::IpAddr};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum UsageGroup {
    App,
    Host,
    Chain,
    Protocol,
}

enum Label<'a> {
    Borrowed(&'a str),
    Buffered,
}

impl UsageGroup {
    /// Exact display and filter key. Never fall back to other metadata.
    pub fn label(self, connection: &Connection) -> Option<Cow<'_, str>> {
        let mut scratch = String::new();
        Some(match self.format_label(connection, &mut scratch)? {
            Label::Borrowed(name) => Cow::Borrowed(name),
            Label::Buffered => Cow::Owned(scratch),
        })
    }

    // Keep one formatting buffer for all rows of an interval.
    fn format_label<'a>(self, c: &'a Connection, scratch: &mut String) -> Option<Label<'a>> {
        match self {
            Self::App => basename(&c.process).map(Label::Borrowed),
            Self::Host => host(&c.host, scratch),
            Self::Chain => chain(&c.chains, scratch),
            Self::Protocol => ["TCP", "UDP"]
                .into_iter()
                .find(|p| c.network.eq_ignore_ascii_case(p))
                .map(Label::Borrowed),
        }
    }

    pub(super) fn stable_label<'a>(
        self,
        old: &Connection,
        new: &'a Connection,
        scratch: &'a mut String,
    ) -> Option<&'a str> {
        let unchanged = match self {
            Self::App => old.process == new.process,
            Self::Host => old.host == new.host,
            Self::Chain => old.chains == new.chains,
            Self::Protocol => old.network.eq_ignore_ascii_case(&new.network),
        };
        if !unchanged && self != Self::Host {
            return None;
        }
        let label = match self.format_label(new, scratch)? {
            Label::Borrowed(name) => name,
            Label::Buffered => scratch.as_str(),
        };
        (unchanged || self.label(old)?.as_ref() == label).then_some(label)
    }
}

fn basename(process: &str) -> Option<&str> {
    // Allow a Windows drive prefix, but never extract a path component
    // from a URI, credentials or a query.
    let path = match process.as_bytes() {
        [drive, b':', b'/' | b'\\', ..] if drive.is_ascii_alphabetic() => &process[2..],
        _ => process,
    };
    if path.contains("//")
        || path.contains([':', '?', '#', '@', '='])
        || process.chars().any(unsafe_char)
    {
        return None;
    }
    let name = process.rsplit(['/', '\\']).next()?.trim();
    if name.is_empty()
        || name.len() > 64
        || !name
            .chars()
            .all(|c| c.is_alphanumeric() || " -_().+".contains(c))
    {
        return None;
    }
    if let Some((stem, suffix)) = name.split_once('.')
        && (stem.is_empty()
            || !(suffix.eq_ignore_ascii_case("exe") || suffix.eq_ignore_ascii_case("app")))
    {
        return None;
    }
    Some(name)
}

fn host<'a>(raw: &'a str, scratch: &mut String) -> Option<Label<'a>> {
    let name = raw.strip_suffix('.').unwrap_or(raw);
    if name.is_empty() || name.len() > 253 {
        return None;
    }
    if name.contains(':') || name.bytes().all(|b| b == b'.' || b.is_ascii_digit()) {
        let ip = raw.parse::<IpAddr>().ok()?;
        if ip.is_ipv4() {
            return Some(Label::Borrowed(raw));
        }
        scratch.clear();
        write!(scratch, "{ip}").ok()?;
        return Some(Label::Buffered);
    }
    for part in name.split('.') {
        if part.is_empty()
            || part.len() > 63
            || part.starts_with('-')
            || part.ends_with('-')
            || !part.bytes().all(|b| b == b'-' || b.is_ascii_alphanumeric())
        {
            return None;
        }
    }
    if !name.bytes().any(|b| b.is_ascii_uppercase()) {
        return Some(Label::Borrowed(name));
    }
    scratch.clear();
    scratch.push_str(name);
    scratch.make_ascii_lowercase();
    Some(Label::Buffered)
}

fn unsafe_char(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{061c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}')
}

fn chain<'a>(hops: &'a [String], scratch: &mut String) -> Option<Label<'a>> {
    if hops.is_empty() || hops.len() > 8 {
        return None;
    }
    let mut bytes = (hops.len() - 1) * " → ".len();
    for hop in hops {
        if hop.is_empty()
            || hop.len() > 128
            || hop.trim() != hop
            || hop.contains(['→', '/', '\\', ':', '@', '?', '#', '=', '&', '%'])
            || hop.chars().any(unsafe_char)
        {
            return None;
        }
        bytes += hop.len();
    }
    if bytes > 256 {
        return None;
    }
    if let [only] = hops {
        return Some(Label::Borrowed(only));
    }
    scratch.clear();
    scratch.reserve(bytes);
    for hop in hops.iter().rev() {
        if !scratch.is_empty() {
            scratch.push_str(" → ");
        }
        scratch.push_str(hop);
    }
    Some(Label::Buffered)
}

#[cfg(test)]
mod tests {
    use super::UsageGroup::*;
    use super::*;

    #[test]
    fn filter_keys_use_canonical_addresses_and_full_reverse_routes() {
        let mut c = Connection {
            chains: vec!["🇯🇵 Tokyo".into(), "自动选择".into()],
            process: r"C:\Programs\Agent.exe".into(),
            network: "tCp".into(),
            ..Connection::default()
        };
        assert_eq!(Chain.label(&c).as_deref(), Some("自动选择 → 🇯🇵 Tokyo"));
        assert_eq!(App.label(&c).as_deref(), Some("Agent.exe"));
        assert_eq!(Protocol.label(&c).as_deref(), Some("TCP"));
        for (raw, expected) in [
            ("MiXeD.Example.", "mixed.example"),
            ("192.0.2.1", "192.0.2.1"),
            ("2001:0DB8:0:0::1", "2001:db8::1"),
        ] {
            c.host = raw.into();
            assert_eq!(Host.label(&c).as_deref(), Some(expected), "{raw}");
        }
    }

    #[test]
    fn unsafe_or_missing_labels_never_fall_back_to_private_fields() {
        let mut c = Connection {
            process_path: "/private/Secret".into(),
            destination: "secret.example".into(),
            source: "192.0.2.1".into(),
            rule_payload: "secret".into(),
            network: "quic".into(),
            ..Connection::default()
        };
        for group in [App, Chain, Protocol, Host] {
            assert!(group.label(&c).is_none(), "{group:?}");
        }
        for bad in [
            "https://secret.example/Token",
            "//secret.example/Token",
            "file:/private/Token",
            "user:password@example.org",
            "key?token=secret",
            "name\u{202e}",
            "name\u{2066}",
            "name\n",
            "a → b",
            &"a".repeat(254),
        ] {
            c.host = bad.into();
            c.process = bad.into();
            c.chains = vec!["DIRECT".into(), bad.into()];
            for group in [App, Host, Chain] {
                assert!(group.label(&c).is_none(), "{group:?}: {bad:?}");
            }
        }
        for bad in ["host:443", "-x", "x..y", "999.0.0.1", &"x".repeat(64)] {
            c.host = bad.into();
            assert!(Host.label(&c).is_none(), "{bad:?}");
        }
        for hops in [
            vec!["a".into(), String::new()],
            vec!["x".repeat(128); 2],
            vec!["x".into(); 9],
        ] {
            c.chains = hops;
            assert!(Chain.label(&c).is_none());
        }
    }
}
