//! The list, its totals and the issues filter share one set of current readings.
//! History is independent: it may contain older paths and edited targets.
use super::*;
use jetclash::data::TestSite;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Verdict {
    Available,
    RegionOnly,
    Limited,
    Blocked,
    Failed,
}

impl Verdict {
    pub(super) fn media_label(self, p: Palette) -> (&'static str, Rgba) {
        match self {
            Self::Available => (t("Available"), p.green),
            Self::RegionOnly => (t("Region OK"), p.blue),
            Self::Limited => (t("Limited"), p.amber),
            Self::Blocked => (t("Blocked"), p.red),
            Self::Failed => (t("Error"), p.red),
        }
    }

    fn is_issue(self) -> bool {
        matches!(self, Self::Limited | Self::Blocked | Self::Failed)
    }
}

impl Outcome {
    pub(super) fn verdict(&self) -> Verdict {
        match self {
            Self::Ai(_) => unreachable!("AI checks have their own assessment"),
            Self::Media(check) => match check.status.as_str() {
                "ok" if check.detail == "Region check only" => Verdict::RegionOnly,
                "ok" => Verdict::Available,
                "limited" => Verdict::Limited,
                "blocked" => Verdict::Blocked,
                _ => Verdict::Failed,
            },
            Self::Failed(_) | Self::Rejected(_) => Verdict::Failed,
            Self::Address(_) | Self::HiddenAddress | Self::Site(_) => Verdict::Available,
        }
    }

    pub(super) fn is_issue(&self) -> bool {
        match self {
            Self::Ai(row) => matches!(row.level(), checks::Level::Warning | checks::Level::Failed),
            _ => self.verdict().is_issue(),
        }
    }
}

pub(super) struct Target<'a> {
    pub key: &'a str,
    pub name: &'a str,
    pub destination: &'a str,
    pub reading: Option<&'a Reading>,
}

pub(super) struct Results<'a> {
    pub targets: Vec<Target<'a>>,
    pub rejected: Option<&'a Reading>,
}

impl Diagnostics {
    pub(super) fn results<'a>(
        &'a self,
        tab: Tab,
        path: TestPath,
        sites: &'a [TestSite],
    ) -> Results<'a> {
        let readings: HashMap<_, _> = self
            .latest
            .iter()
            .filter(|r| r.path == path && r.kind == Some(tab))
            .map(|r| ((r.key.as_str(), r.site_url.as_deref()), r.as_ref()))
            .collect();
        let targets = match tab {
            Tab::Sites => sites
                .iter()
                .map(|site| Target {
                    key: &site.id,
                    name: &site.name,
                    destination: display_destination(&site.url),
                    reading: readings
                        .get(&(site.id.as_str(), Some(site.url.as_str())))
                        .copied(),
                })
                .collect(),
            Tab::Media => jetclash_diagnostics::media_targets()
                .map(|(key, host)| Target {
                    key,
                    name: service_name(key),
                    destination: host,
                    reading: readings.get(&(key, None)).copied(),
                })
                .collect(),
            Tab::Ai | Tab::History => unreachable!("Only site and media tabs use this list"),
        };
        // An unkeyed rejection means no target was contacted. Never assign
        // this error to every service or treat it as zero measured latency.
        Results {
            targets,
            rejected: readings.get(&("", None)).copied(),
        }
    }
}

#[derive(Default)]
pub(super) struct Summary {
    pub available: usize,
    pub regional: usize,
    pub limited: usize,
    pub blocked: usize,
    pub failed: usize,
    pub untested: usize,
    pub range: Option<(u64, u64)>,
    sum: u128,
}

impl Summary {
    pub(super) fn for_targets(targets: &[Target<'_>]) -> Self {
        let mut stats = Self::default();
        for target in targets {
            let Some(reading) = target.reading else {
                stats.untested += 1;
                continue;
            };
            match reading.result.verdict() {
                Verdict::Available => stats.available += 1,
                Verdict::RegionOnly => stats.regional += 1,
                Verdict::Limited => stats.limited += 1,
                Verdict::Blocked => stats.blocked += 1,
                Verdict::Failed => stats.failed += 1,
            }
            if let Outcome::Site(ms) = reading.result {
                stats.sum += u128::from(ms);
                stats.range = Some(match stats.range {
                    Some((min, max)) => (min.min(ms), max.max(ms)),
                    None => (ms, ms),
                });
            }
        }
        stats
    }

    pub(super) fn issues(&self) -> usize {
        self.limited + self.blocked + self.failed
    }

    pub(super) fn average(&self) -> Option<u128> {
        let count = self.available as u128;
        self.range.map(|_| (self.sum + count / 2) / count)
    }
}

#[cfg(test)]
mod tests {
    use super::{Check, Diagnostic, Diagnostics, Event, Summary, Tab, TestPath, TestSite};

    #[test]
    fn site_summary_matches_path_id_and_url_and_treats_zero_as_measured() {
        let mut d = Diagnostics::default();
        let mut sites = ["a", "b", "c", "d"].map(|key| TestSite {
            id: key.into(),
            name: "Same".into(),
            url: format!("https://example.invalid/{key}?token=private#fragment"),
        });
        let path = TestPath::Auto(Some(7890));
        let batch = Diagnostic::Sites(None, sites.to_vec());
        d.stage(Event::Sites(vec![
            ("a".into(), Ok(0)),
            ("b".into(), Ok(13)),
            ("c".into(), Err("HTTP 504".into())),
            ("d".into(), Ok(900)),
        ]));
        d.finish(1, path, &batch, None);
        d.stage(Event::Sites(vec![("b".into(), Ok(500))]));
        d.finish(2, TestPath::Direct, &batch, None);
        sites[3].url.push_str("-changed");
        let rows = d.results(Tab::Sites, path, &sites);
        assert_eq!(rows.targets[0].destination, "https://example.invalid/a");
        let stats = Summary::for_targets(&rows.targets);
        assert_eq!((stats.available, stats.issues(), stats.untested), (2, 1, 1));
        assert_eq!(stats.range, Some((0, 13)));
        assert_eq!(stats.average(), Some(7));
        let other = d.results(Tab::Sites, TestPath::Auto(Some(7891)), &sites);
        assert_eq!(Summary::for_targets(&other.targets).average(), None);
    }

    #[test]
    fn region_checks_are_not_unlocks_and_unknown_status_is_an_issue() {
        let mut d = Diagnostics::default();
        let path = TestPath::Direct;
        let batch = Diagnostic::Media(None);
        let checks = [
            ("Claude", "ok", "Region check only"),
            ("Netflix", "ok", "Catalog title reachable"),
            ("Disney+", "limited", ""),
            ("Spotify", "blocked", ""),
            ("Gemini", "unknown", ""),
        ];
        d.stage(Event::Media(
            checks
                .into_iter()
                .map(|(name, status, detail)| Check {
                    name: name.into(),
                    status: status.into(),
                    detail: detail.into(),
                    ..Default::default()
                })
                .collect(),
        ));
        d.finish(1, path, &batch, None);
        let results = d.results(Tab::Media, path, &[]);
        let stats = Summary::for_targets(&results.targets);
        assert_eq!((stats.available, stats.regional, stats.issues()), (1, 1, 3));
        assert_eq!(stats.untested, results.targets.len() - checks.len());
        assert!(stats.average().is_none());
        d.finish(2, path, &batch, Some("Test route changed"));
        let rejected = d.results(Tab::Media, path, &[]);
        assert!(rejected.rejected.is_some());
        assert_eq!(Summary::for_targets(&rejected.targets).issues(), 0);
        d.stage(Event::Media(vec![Check {
            name: "Claude".into(),
            status: "ok".into(),
            ..Default::default()
        }]));
        d.finish(3, path, &Diagnostic::Media(Some("Claude".into())), None);
        assert!(
            d.results(Tab::Media, path, &[]).rejected.is_none(),
            "retry should clear the previous batch rejection"
        );
    }
}
