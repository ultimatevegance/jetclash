//! A profile keeps its own resolver settings. Older state files have a
//! shared template, but never a blanket approval for provider DNS policies.
use super::{Arc, Deserialize, Network, Profile, Result, Serialize, State};
use crate::runtime::config::parse;
use serde_json::Value;

#[cfg(test)]
mod tests;

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct Override {
    // A disabled or paused legacy override can keep referencing the shared
    // template. Never duplicate a potentially large template across feeds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    yaml: Option<Arc<str>>,
    mode: Mode,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
enum Mode {
    Disabled,
    Enabled { policy: Option<String> },
    Review,
}

fn field<'a>(value: &'a Value, name: &str) -> Option<&'a Value> {
    // Enhancement normalizes root keys in document order; the last wins.
    value
        .as_object()?
        .iter()
        .rev()
        .find_map(|(key, value)| key.eq_ignore_ascii_case(name).then_some(value))
}

impl Profile {
    fn policy(&self, raw: &Value) -> Result<Option<String>> {
        let Some(dns) = field(raw, "dns").and_then(Value::as_object) else {
            return Ok(None);
        };
        // Only the root gets normalized. A differently cased nested key must
        // never mask the policy read by the core, even if the alias is empty.
        let values = [
            "proxy-server-nameserver",
            "proxy-server-nameserver-policy",
            "nameserver-policy",
        ]
        .map(|name| {
            dns.iter()
                .filter(|(key, value)| {
                    key.eq_ignore_ascii_case(name)
                        && match value {
                            Value::Null => false,
                            Value::String(v) => !v.trim().is_empty(),
                            Value::Object(v) => !v.is_empty(),
                            Value::Array(v) => !v.is_empty(),
                            _ => true,
                        }
                })
                .collect::<Vec<_>>()
        });
        if values.iter().all(Vec::is_empty) {
            return Ok(None);
        }
        // Ignore unrelated edits and comments. Preserve mapping insertion
        // order: overlapping nameserver policies can be order sensitive.
        let source = self.source.as_ref().map(|s| &s.url);
        let bytes = serde_json::to_vec(&(self.id, source, values))?;
        Ok(Some(jetclash_updates::digest(&bytes)))
    }

    pub fn dns_enabled(&self, defaults: &Network) -> bool {
        self.dns_override
            .as_ref()
            .map_or(defaults.dns_enabled, |settings| {
                matches!(settings.mode, Mode::Enabled { .. })
            })
    }

    pub fn dns_needs_review(&self) -> bool {
        self.dns_override
            .as_ref()
            .is_some_and(|s| s.mode == Mode::Review)
    }

    pub(crate) fn dns_yaml<'a>(&'a self, defaults: &'a Network) -> &'a str {
        self.dns_override
            .as_ref()
            .and_then(|s| s.yaml.as_deref())
            .unwrap_or(&defaults.dns_yaml)
    }

    pub fn network_with_dns(&self, defaults: &Network) -> Network {
        let mut network = defaults.clone();
        if let Some(settings) = &self.dns_override {
            network.dns_enabled = self.dns_enabled(defaults);
            if let Some(yaml) = &settings.yaml {
                network.dns_yaml = yaml.to_string();
            }
        }
        network
    }

    pub(crate) fn set_dns(&mut self, enabled: bool, yaml: String) -> Result<()> {
        let mode = if enabled {
            Mode::Enabled {
                policy: self.policy(&parse(&self.yaml)?)?,
            }
        } else {
            Mode::Disabled
        };
        self.dns_override = Some(Override {
            yaml: Some(yaml.into()),
            mode,
        });
        Ok(())
    }

    pub(crate) fn use_profile_dns(&mut self) {
        self.dns_override = Some(Override {
            yaml: None,
            mode: Mode::Disabled,
        });
    }

    pub(crate) fn permits_dns(&self, raw: &Value) -> Result<bool> {
        let expected = match self.dns_override.as_ref().map(|s| &s.mode) {
            Some(Mode::Enabled { policy }) => policy.as_deref(),
            Some(Mode::Disabled | Mode::Review) => return Ok(false),
            None => None,
        };
        Ok(self.policy(raw)?.as_deref() == expected)
    }

    /// Run on load, edit and refresh, never from rendering. Once revoked,
    /// going back to an older response cannot reinstate a previous decision.
    pub(crate) fn review_dns(&mut self, defaults: &Network, replaced_source: bool) -> bool {
        if !self.dns_enabled(defaults)
            || (!replaced_source
                && parse(&self.yaml)
                    .and_then(|raw| self.permits_dns(&raw))
                    .unwrap_or(false))
        {
            return false;
        }
        self.pause_dns();
        true
    }

    fn pause_dns(&mut self) {
        let settings = self.dns_override.get_or_insert(Override {
            yaml: None,
            mode: Mode::Review,
        });
        settings.mode = Mode::Review;
    }
}

impl State {
    /// Never start listening on a restored address, including when switching
    /// to an inactive profile later. Retain the editable override for review.
    pub(crate) fn pause_restored_dns_listeners(&mut self) -> Result<bool> {
        use crate::runtime::config::{network_section, remove_restored_dns_listener};
        let mut paused = remove_restored_dns_listener(&mut self.network.extra_yaml)?;
        let has_listener = |source: &str| {
            network_section(source, "dns").is_ok_and(|(dns, _)| {
                dns.iter().any(|(key, value)| {
                    key.eq_ignore_ascii_case("listen") && !value.is_null() && value != ""
                })
            })
        };
        let shared = std::cell::LazyCell::new(|| has_listener(&self.network.dns_yaml));
        for profile in &mut self.profiles {
            if profile.dns_enabled(&self.network)
                && profile
                    .dns_override
                    .as_ref()
                    .and_then(|s| s.yaml.as_deref())
                    .map_or_else(|| *shared, has_listener)
            {
                profile.pause_dns();
                paused = true;
            }
        }
        Ok(paused)
    }

    pub(crate) fn review_dns(&mut self) -> bool {
        let mut paused = false;
        for profile in &mut self.profiles {
            paused |= profile.review_dns(&self.network, false);
        }
        paused
    }
}
