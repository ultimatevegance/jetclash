use super::{Map, Profile, State, Value, mapping, yaml};
use anyhow::{Context, Result, ensure};
use jetclash_updates::digest;
use serde::{Deserialize, Serialize};

// Mihomo converts seconds to a signed nanosecond duration.
pub(super) const MAX_SECONDS: u64 = i64::MAX as u64 / 1_000_000_000;

// One-based provider ordinal in the sanitized document, seconds, health flag.
// The document digest binds the order without storing provider names or URLs.
pub(crate) type Timers = Vec<(usize, u64, bool)>;

#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct PausedProviders {
    target: String,
    profile: Timers,
    merge: Timers,
}

fn target(p: &Profile, global: &str) -> String {
    let url = p.source.as_ref().map_or("", |src| &src.url);
    digest(
        format!(
            "{}:{}:{}:{}:{}",
            p.id,
            digest(url.as_bytes()),
            digest(p.yaml.as_bytes()),
            digest(p.enhancement.merge.as_bytes()),
            global
        )
        .as_bytes(),
    )
}

impl PausedProviders {
    pub(super) fn new(p: &Profile, global: &str, profile: Timers, merge: Timers) -> Self {
        Self {
            target: target(p, global),
            profile,
            merge,
        }
    }
}

type Mapping = Map<String, Value>;
const STALE: &str = "提供器配置已变更 · Provider configuration changed";

fn restore(map: &mut Mapping, timers: &Timers, mut overlay: Option<&mut Mapping>) -> Result<()> {
    let mut pending = timers.iter().peekable();
    let mut ordinal = 0;
    for (key, section) in map {
        if !key.eq_ignore_ascii_case("proxy-providers")
            && !key.eq_ignore_ascii_case("rule-providers")
        {
            continue;
        }
        let Some(providers) = section.as_object_mut() else {
            continue;
        };
        for (name, value) in providers {
            let Some(provider) = value.as_object_mut() else {
                continue;
            };
            ordinal += 1;
            let Some(&(_, seconds, health)) = pending.next_if(|t| t.0 == ordinal) else {
                continue;
            };
            ensure!(seconds <= MAX_SECONDS && (seconds > 0 || health), STALE);
            if seconds > 0 {
                ensure!(provider.get("interval") == Some(&Value::from(0)), STALE);
            }
            if health {
                ensure!(
                    provider.get("health-check").and_then(|c| c.get("enable"))
                        == Some(&Value::Bool(false)),
                    STALE
                );
            }
            if let Some(local) = overlay.as_deref_mut() {
                // Global merge runs before local merge. Project only missing
                // leaves into this profile; explicit local zero/false wins.
                let section = local
                    .keys()
                    .rev()
                    .find(|k| k.eq_ignore_ascii_case(key))
                    .cloned()
                    .unwrap_or_else(|| key.to_ascii_lowercase());
                let Some(entries) = local
                    .entry(section)
                    .or_insert_with(|| Mapping::new().into())
                    .as_object_mut()
                else {
                    continue;
                };
                let Some(entry) = entries
                    .entry(name.clone())
                    .or_insert_with(|| Mapping::new().into())
                    .as_object_mut()
                else {
                    continue;
                };
                if seconds > 0 {
                    entry.entry("interval").or_insert(seconds.into());
                }
                if health
                    && let Some(check) = entry
                        .entry("health-check")
                        .or_insert_with(|| Mapping::new().into())
                        .as_object_mut()
                {
                    check.entry("enable").or_insert(true.into());
                }
            } else {
                if seconds > 0 {
                    provider.insert("interval".into(), seconds.into());
                }
                if health {
                    provider.get_mut("health-check").context(STALE)?["enable"] = true.into();
                }
            }
        }
    }
    ensure!(pending.next().is_none(), STALE);
    Ok(())
}

impl State {
    /// Build a detached Edit candidate. The worker compares the previous
    /// profile (including its migration marker) before validating and applying.
    pub fn resume_providers(&self, profile: &mut Profile) -> Result<()> {
        let plan = profile.paused_providers.as_ref().context(STALE)?;
        let current = self.profile(profile.id)?;
        ensure!(
            std::sync::Arc::ptr_eq(&profile.yaml, &current.yaml)
                && current.paused_providers.as_ref() == Some(plan),
            STALE
        );
        ensure!(
            plan.target == target(profile, &digest(self.global.merge.as_bytes())),
            STALE
        );
        let mut next = profile.clone();
        if !plan.profile.is_empty() {
            let mut map = mapping(&profile.yaml).context(STALE)?;
            restore(&mut map, &plan.profile, None)?;
            next.yaml = yaml(&map)?.into();
        }
        if !plan.merge.is_empty() || !self.global_timers.is_empty() {
            let raw = &profile.enhancement.merge;
            let mut local = if raw
                .lines()
                .all(|s| s.trim().is_empty() || s.trim_start().starts_with('#'))
            {
                Mapping::new()
            } else {
                mapping(raw).context(STALE)?
            };
            restore(&mut local, &plan.merge, None)?;
            if !self.global_timers.is_empty() {
                let mut global = mapping(&self.global.merge).context(STALE)?;
                restore(&mut global, &self.global_timers, Some(&mut local))?;
            }
            next.enhancement.merge = yaml(&local)?;
        }
        next.paused_providers = None;
        next.validate()?;
        *profile = next;
        Ok(())
    }
}
