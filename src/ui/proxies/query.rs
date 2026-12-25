//! Match the proxy search operators in Verge's `use-filter-sort.ts`.
use super::{Delay, Node};
use regex::Regex;
use std::sync::LazyLock;

static DELAY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i-u)delay([=<>])([0-9]+|timeout|error)").expect("static delay expression")
});

pub(super) enum NodeQuery {
    Type(String),
    Delay(u8, u64, bool),
}

impl NodeQuery {
    pub(super) fn parse(query: &str) -> Option<Self> {
        if query.is_empty() {
            return None;
        }
        if let Some(parts) = DELAY.captures(query) {
            let op = parts[1].as_bytes()[0];
            let (limit, named) = match parts[2].to_ascii_lowercase().as_str() {
                "timeout" => (3000, true),
                "error" => (100_000, true),
                digits => (digits.parse().unwrap_or(u64::MAX), false),
            };
            return Some(Self::Delay(op, limit, named));
        }
        query
            .to_lowercase()
            .split_once("type=")
            .map(|(_, kind)| Self::Type(kind.into()))
    }

    pub(super) fn matches(&self, node: &Node, delay: impl FnOnce() -> Delay) -> bool {
        match self {
            Self::Type(kind) => node.kind.to_lowercase().contains(kind),
            Self::Delay(op, limit, named) => {
                // The query language has fixed sentinels, independent of
                // the user-configured request timeout. Its bounds are inclusive.
                let ms = match delay() {
                    Delay::Testing | Delay::Untested => return false,
                    Delay::Timeout => 3000,
                    Delay::Error => 100_000,
                    Delay::Measured(ms) => ms,
                };
                match op {
                    b'<' => ms <= *limit,
                    b'>' => ms >= *limit,
                    _ if *named && *limit == 3000 => (3000..100_000).contains(&ms),
                    _ if *named => ms >= 100_000,
                    _ => ms == *limit,
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Delay::*;

    #[test]
    fn member_queries_are_case_insensitive_with_inclusive_thresholds() {
        let node = Node {
            kind: "Shadowsocks".into(),
            ..Default::default()
        };
        let matches = |q: &str, d| NodeQuery::parse(q).unwrap().matches(&node, || d);
        assert!(matches("TYPE=sock", Untested));
        assert!(!matches("type=vmess", Measured(5)));
        assert!(NodeQuery::parse("tokyo").is_none());
        assert!(NodeQuery::parse("delay=").is_none());
        assert!(matches("dElAy<100", Measured(100)));
        assert!(!matches("delay<100", Measured(101)));
        assert!(matches("delay>100", Measured(100)));
        assert!(matches("delay=30", Measured(30)));
        assert!(matches("delay=TIMEOUT", Timeout));
        assert!(matches("delay=timeout", Measured(3100)));
        assert!(!matches("delay=timeout", Error));
        assert!(matches("delay=error", Error));
        assert!(!matches("delay=error", Timeout));
        for delay in [Untested, Testing] {
            assert!(!matches("delay>0", delay));
            assert!(!matches("delay<999999", delay));
        }
    }
}
