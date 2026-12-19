//! Presentation rules from Clash Verge Rev 2.5.3's delay, mixed port,
//! parse-traffic and search utilities. See tests/reference.json (GPL-3.0).
use fancy_regex::RegexBuilder;
use serde::Deserialize;
use serde_json::Value;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Delay {
    Measured(u64),
    Timeout,
    Error,
    Testing,
    Untested,
}

impl Delay {
    pub fn classify(value: Option<i64>, timeout: u64) -> Self {
        match value {
            Some(-2) => Self::Testing,
            None | Some(..0) => Self::Untested,
            Some(100_001..) => Self::Error,
            Some(0) => Self::Timeout,
            Some(ms) if ms as u64 >= timeout => Self::Timeout,
            Some(ms) => Self::Measured(ms as u64),
        }
    }
}

pub fn mixed_port(ports: impl IntoIterator<Item = Option<u16>>) -> u16 {
    ports
        .into_iter()
        .flatten()
        .find(|p| *p != 0)
        .unwrap_or(7897)
}

pub fn yaml_port(value: &Value) -> Option<u16> {
    u16::try_from(value.as_u64()?).ok().filter(|&v| v > 0)
}

/// Round a binary unit to three significant digits, keeping the original
/// labels. The scaled values are powers-of-two fractions of a byte count.
pub fn traffic(bytes: u64) -> (String, &'static str) {
    let mut value = bytes as f64;
    let mut unit = "B";
    for next in ["KB", "MB", "GB", "TB", "PB", "EB"] {
        if value < 1024. {
            break;
        }
        value /= 1024.;
        unit = next;
    }
    let digits = if value >= 100. {
        0
    } else if value >= 10. {
        1
    } else {
        2
    };
    let scale = [1., 10., 100.][digits];
    let rounded = (value * scale).round() / scale;
    let digits = if rounded >= 100. {
        0
    } else if rounded >= 10. {
        1
    } else {
        2
    };
    (format!("{rounded:.digits$}"), unit)
}

pub fn bytes(value: u64) -> String {
    let (number, unit) = traffic(value);
    format!("{number} {unit}")
}

#[derive(Default, Clone, Copy, Debug, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Search {
    pub match_case: bool,
    pub match_whole_word: bool,
    pub use_regular_expression: bool,
}

pub enum Matcher {
    All,
    Plain { query: String, case: bool },
    Expression(Box<fancy_regex::Regex>),
    Invalid,
}

impl Search {
    pub fn compile(self, query: &str) -> Matcher {
        if query.is_empty() {
            return Matcher::All;
        }
        if !self.use_regular_expression && !self.match_whole_word {
            return Matcher::Plain {
                query: if self.match_case {
                    query.to_owned()
                } else {
                    query.to_lowercase()
                },
                case: self.match_case,
            };
        }
        if query.len() > 2048 {
            return Matcher::Invalid;
        }
        let pattern = if self.use_regular_expression {
            query.to_owned()
        } else {
            // JS \b uses ASCII word characters even with non-ASCII labels.
            format!(
                r"(?:(?<=[a-zA-Z0-9_])(?![a-zA-Z0-9_])|(?<![a-zA-Z0-9_])(?=[a-zA-Z0-9_])){}(?:(?<=[a-zA-Z0-9_])(?![a-zA-Z0-9_])|(?<![a-zA-Z0-9_])(?=[a-zA-Z0-9_]))",
                regex::escape(query)
            )
        };
        RegexBuilder::new(&pattern)
            .case_insensitive(!self.match_case)
            .backtrack_limit(30_000)
            .delegate_size_limit(1 << 20)
            .build()
            .map_or(Matcher::Invalid, |r| Matcher::Expression(Box::new(r)))
    }
}

impl Matcher {
    pub fn matches(&self, value: &str) -> bool {
        match self {
            Self::All => true,
            Self::Invalid => false,
            Self::Expression(r) => r.is_match(value).unwrap_or(false),
            Self::Plain { query, case: true } => value.contains(query),
            Self::Plain { query, case: false } => value.to_lowercase().contains(query),
        }
    }
}
