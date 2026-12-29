//! Dashboard summaries from the diagnostic history. Reading these cards never
//! starts a network request. Only the explicit card actions can run a probe.
use super::*;
use jetclash::data::TestSite;

pub(in crate::ui) fn compact_route(path: TestPath) -> String {
    match path {
        TestPath::Auto(Some(port)) => {
            format!("{} · Mihomo 127.0.0.1:{port}", Choice::Auto.label())
        }
        TestPath::Auto(None) => format!("{} · {}", Choice::Auto.label(), Choice::Direct.label()),
        TestPath::Mihomo(Some(port)) => format!("Mihomo 127.0.0.1:{port}"),
        TestPath::Mihomo(None) => t("Start Mihomo first").into(),
        TestPath::Direct => Choice::Direct.label().into(),
        TestPath::System => t("System proxy").into(),
    }
}

// Pack whole site labels before truncating an individual long name. Reserve
// space for an overflow count on the last line. The tooltip retains all rows.
fn site_lines(
    entries: &[String],
    context: &str,
    fits: &dyn Fn(&str) -> bool,
) -> (String, String, usize) {
    if entries.is_empty() {
        return (String::new(), context.into(), 0);
    }
    if entries.len() <= 3 {
        let line = entries.join(" · ");
        if fits(&line) || entries.len() == 1 {
            return (line, context.into(), entries.len());
        }
    }
    let split = (1..=entries.len().div_ceil(2).min(3))
        .rev()
        .find(|&n| fits(&entries[..n].join(" · ")))
        .unwrap_or(1);
    let first = entries[..split].join(" · ");
    let rest = &entries[split..];
    for n in (1..=rest.len().min(3)).rev() {
        let mut line = rest[..n].join(" · ");
        if n < rest.len() {
            line.push_str(&format!(" · +{}", rest.len() - n));
        }
        if fits(&line) || rest.len() == 1 {
            return (first, line, split + n);
        }
    }
    (first, format!("+{}", rest.len()), split)
}

pub(in crate::ui) fn preview_sites(
    sites: &[TestSite],
    path: TestPath,
    fits: &dyn Fn(&str) -> bool,
) -> (String, String, Vec<String>) {
    let names: Vec<_> = sites.iter().map(|s| s.name.clone()).collect();
    let (first, second, _) = site_lines(&names, &compact_route(path), fits);
    let mut lines: Vec<_> = names.chunks(3).map(|names| names.join(" · ")).collect();
    lines.push(route(path));
    (first, second, lines)
}

fn country_flag(code: &str) -> String {
    let bytes = code.trim().as_bytes();
    if bytes.len() != 2 || !bytes.iter().all(u8::is_ascii_alphabetic) {
        return String::new();
    }
    bytes
        .iter()
        .filter_map(|b| char::from_u32(0x1F1E6 + u32::from(b.to_ascii_uppercase() - b'A')))
        .collect()
}

#[derive(Clone, Debug, PartialEq)]
pub(in crate::ui) struct DashboardReading {
    pub value: Option<(String, Rgba)>,
    pub detail_primary: String,
    pub detail_secondary: String,
    pub tooltip_lines: Vec<String>,
}

fn join_non_empty(parts: &[&str]) -> String {
    parts
        .iter()
        .copied()
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" · ")
}

impl Reading {
    // Use the already-redacted result for the status, including accessibility
    // labels. Failures carry a human-readable reason instead of a timestamp.
    fn card_status(&self, result: &Outcome, site: Option<&str>, p: Palette) -> DashboardReading {
        let (status, color) = result.status(p);
        let value = match site {
            Some(name) => format!("{name} · {status}"),
            None => status,
        };
        let mut detail_primary = self.compact_path();
        let mut detail_secondary = self.time.clone();
        let mut tooltip_lines = Vec::new();
        if matches!(result, Outcome::Failed(_) | Outcome::Rejected(_)) {
            let error = result.detail();
            if !error.is_empty() {
                detail_secondary = detail_primary;
                detail_primary = error.clone();
                tooltip_lines.push(error);
            }
        }
        tooltip_lines.push(join_non_empty(&[&self.time, &self.path()]));
        DashboardReading {
            value: Some((value, color)),
            detail_primary,
            detail_secondary,
            tooltip_lines,
        }
    }
}

impl Diagnostics {
    fn dashboard_ip_reading(
        &self,
        path: TestPath,
        hide_public_ip: bool,
        p: Palette,
    ) -> DashboardReading {
        let Some(last) = self
            .latest
            .iter()
            .rev()
            .find(|r| r.path == path && r.kind.is_none())
        else {
            return DashboardReading {
                value: None,
                detail_primary: compact_route(path),
                detail_secondary: String::new(),
                tooltip_lines: vec![route(path)],
            };
        };
        let result = last.result.displayed(hide_public_ip);
        let Outcome::Address(info) = result else {
            return last.card_status(result, None, p);
        };
        let route_compact = last.compact_path();
        let route_full = last.path();
        let flag = country_flag(&info.country_code);
        let value = if flag.is_empty() {
            info.ip.clone()
        } else {
            format!("{flag} {}", info.ip)
        };
        let location = address_location(info);
        let network = address_network(info);
        let (detail_primary, detail_secondary) = match (location.is_empty(), network.is_empty()) {
            (false, false) => (location.clone(), network.clone()),
            (false, true) => (
                location.clone(),
                join_non_empty(&[&route_compact, &last.time]),
            ),
            (true, false) => (route_compact, network.clone()),
            (true, true) => (route_compact, last.time.clone()),
        };
        let mut tooltip_lines = Vec::new();
        if !location.is_empty() {
            tooltip_lines.push(location);
        }
        if !network.is_empty() {
            tooltip_lines.push(network);
        }
        if !info.timezone.is_empty() {
            tooltip_lines.push(info.timezone.clone());
        }
        tooltip_lines.push(join_non_empty(&[&last.time, &route_full]));
        DashboardReading {
            value: Some((value, p.green)),
            detail_primary,
            detail_secondary,
            tooltip_lines,
        }
    }

    fn dashboard_sites_reading(
        &self,
        path: TestPath,
        sites: &[TestSite],
        p: Palette,
        fits: &dyn Fn(&str) -> bool,
    ) -> DashboardReading {
        if sites.is_empty() {
            let empty_title = t("No sites").to_owned();
            let empty_hint = t("Edit the site list to add a URL.").to_owned();
            return DashboardReading {
                value: None,
                detail_primary: empty_title.clone(),
                detail_secondary: empty_hint.clone(),
                tooltip_lines: vec![empty_title, empty_hint],
            };
        }
        // Index by identity and URL. Display in settings order, but retain the
        // timestamp of the last matching event, including across New Year.
        let positions: HashMap<_, _> = sites
            .iter()
            .enumerate()
            .map(|(i, site)| ((site.id.as_str(), site.url.as_str()), i))
            .collect();
        let mut by_site = vec![None; sites.len()];
        let mut latest_time = "";
        let mut rejected = None;
        for reading in self
            .latest
            .iter()
            .filter(|r| r.path == path && r.kind == Some(Tab::Sites))
        {
            if reading.key.is_empty() {
                rejected = Some(reading);
            } else if let Some(url) = reading.site_url.as_deref()
                && let Some(&index) = positions.get(&(reading.key.as_str(), url))
            {
                by_site[index] = Some((&sites[index], reading.as_ref()));
                latest_time = &reading.time;
            }
        }
        let matched: Vec<_> = by_site.into_iter().flatten().collect();
        if matched.is_empty() {
            if let Some(rejected) = rejected {
                return rejected.card_status(&rejected.result, None, p);
            }
            let (detail_primary, detail_secondary, tooltip_lines) =
                preview_sites(sites, path, fits);
            return DashboardReading {
                value: None,
                detail_primary,
                detail_secondary,
                tooltip_lines,
            };
        }
        if let [(site, reading)] = matched.as_slice() {
            let mut status = reading.card_status(&reading.result, Some(&site.name), p);
            if sites.len() > 1 && matches!(reading.result, Outcome::Site(_)) {
                status.detail_secondary = format!("1/{} · {}", sites.len(), reading.time);
            }
            return status;
        }
        let ok_latencies: Vec<u64> = matched
            .iter()
            .filter_map(|(_, reading)| match reading.result {
                Outcome::Site(ms) => Some(ms),
                _ => None,
            })
            .collect();
        let ok = ok_latencies.len();
        let color = if ok == sites.len() {
            p.green
        } else if ok > 0 {
            p.amber
        } else {
            p.red
        };
        let value = if ok > 0 {
            let sum: u128 = ok_latencies.iter().map(|&ms| u128::from(ms)).sum();
            let avg = (sum + (ok as u128 / 2)) / ok as u128;
            format!("{ok}/{} · {} {avg} ms", sites.len(), t("Average"))
        } else {
            format!("0/{} · {}", sites.len(), t("Failed"))
        };
        let entries = |unit: &str, failures_first: bool| {
            let mut rows = matched.clone();
            if failures_first {
                rows.sort_by_key(|(_, r)| matches!(r.result, Outcome::Site(_)));
            }
            rows.into_iter()
                .map(|(site, r)| match r.result {
                    Outcome::Site(ms) => format!("{} {ms}{unit}", site.name),
                    _ => format!("{} ×", site.name),
                })
                .collect::<Vec<_>>()
        };
        let context = if ok == 0 {
            matched
                .iter()
                .map(|(_, r)| r.result.detail())
                .find(|d| !d.is_empty())
                .unwrap_or_else(|| compact_route(path))
        } else {
            compact_route(path)
        };
        let (mut detail_primary, mut detail_secondary, shown) =
            site_lines(&entries(" ms", false), &context, fits);
        if shown < matched.len() && ok > 0 {
            // The summary already supplies the unit. If two compact lines
            // still overflow, put failed sites before successful ones.
            let lines = site_lines(&entries("", false), &context, fits);
            if lines.2 < matched.len() && ok < matched.len() {
                (detail_primary, detail_secondary, _) =
                    site_lines(&entries("", true), &context, fits);
            } else if lines.2 > shown {
                (detail_primary, detail_secondary, _) = lines;
            }
        }
        let tooltip_entries: Vec<String> = matched
            .iter()
            .map(|(site, reading)| match &reading.result {
                Outcome::Site(ms) => format!("{} {ms} ms", site.name),
                Outcome::Failed(_) | Outcome::Rejected(_) => {
                    let err = reading.result.detail();
                    if err.is_empty() {
                        format!("{} · {}", site.name, t("Failed"))
                    } else {
                        format!("{} · {} ({err})", site.name, t("Failed"))
                    }
                }
                other => format!("{} · {}", site.name, other.status(p).0),
            })
            .collect();
        let mut tooltip_lines: Vec<String> = tooltip_entries
            .chunks(2)
            .map(|chunk| chunk.join(" · "))
            .collect();
        tooltip_lines.push(join_non_empty(&[latest_time, &route(path)]));
        DashboardReading {
            value: Some((value, color)),
            detail_primary,
            detail_secondary,
            tooltip_lines,
        }
    }

    fn dashboard_reading(
        &self,
        probe: &Probe,
        path: TestPath,
        sites: &[TestSite],
        hide_public_ip: bool,
        p: Palette,
        fits: &dyn Fn(&str) -> bool,
    ) -> DashboardReading {
        match probe {
            Probe::Ip => self.dashboard_ip_reading(path, hide_public_ip, p),
            Probe::Sites(_) => self.dashboard_sites_reading(path, sites, p, fits),
            _ => DashboardReading {
                value: None,
                detail_primary: compact_route(path),
                detail_secondary: String::new(),
                tooltip_lines: vec![route(path)],
            },
        }
    }
}

impl JetClash {
    pub(in crate::ui) fn dashboard_reading(
        &self,
        probe: &Probe,
        p: Palette,
        fits: &dyn Fn(&str) -> bool,
    ) -> DashboardReading {
        self.diagnostics.dashboard_reading(
            probe,
            self.test_path(),
            &self.state.preferences.test_sites,
            self.display_preferences().hide_public_ip,
            p,
            fits,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::{Diagnostic, Diagnostics, Event, IpInfo, Outcome, Probe, TestPath};

    #[test]
    fn hidden_ip_redacts_card_tooltip_inputs_and_history_without_losing_results() {
        let prefs = super::Preferences::default();
        assert!(!prefs.hide_public_ip);
        let p = super::Palette::new(&prefs, gpui::WindowAppearance::Light);
        let mut state = Diagnostics::default();
        let path = TestPath::System;
        for (ticket, ip) in [(1, "192.0.2.1"), (2, "2001:db8::1")] {
            state.stage(Event::Ip(IpInfo {
                ip: ip.into(),
                country: "Japan".into(),
                country_code: "JP".into(),
                region: "Kanto".into(),
                city: "Tokyo".into(),
                asn: Some(64512),
                asn_organization: "Carrier Corp".into(),
                organization: "Example Org".into(),
                isp: "Example ISP".into(),
                timezone: "Asia/Tokyo".into(),
                provider: "https://provider.invalid/".into(),
                ..Default::default()
            }));
            state.finish(ticket, path, &Diagnostic::Ip, None);
            let hidden = state.dashboard_reading(&Probe::Ip, path, &[], true, p, &|_| true);
            assert_eq!(
                hidden.value.as_ref().unwrap().0,
                super::t("Public IP hidden")
            );
            assert_eq!(hidden.detail_primary, super::compact_route(path));
            assert!(!hidden.detail_secondary.is_empty());
            let all_hidden_text = format!(
                "{}\n{}\n{}\n{}",
                hidden.value.as_ref().unwrap().0,
                hidden.detail_primary,
                hidden.detail_secondary,
                hidden.tooltip_lines.join("\n")
            );
            for secret in [
                ip,
                "🇯🇵",
                "Japan",
                "JP",
                "Kanto",
                "Tokyo",
                "64512",
                "Carrier Corp",
                "Example Org",
                "Example ISP",
                "Asia/Tokyo",
                "provider.invalid",
            ] {
                assert!(
                    !all_hidden_text.contains(secret),
                    "redacted IP card leaked {secret:?}: {all_hidden_text}"
                );
            }
            let visible = state.dashboard_reading(&Probe::Ip, path, &[], false, p, &|_| true);
            assert_eq!(visible.detail_primary, "Kanto · JP · Tokyo");
            assert_eq!(
                visible.detail_secondary,
                "AS64512 · Carrier Corp · Example Org · Example ISP"
            );
            assert!(visible.value.as_ref().unwrap().0.ends_with(ip));
            assert!(
                visible
                    .tooltip_lines
                    .iter()
                    .any(|line| line.contains("Asia/Tokyo"))
            );
        }
        for reading in &state.history {
            let hidden = reading.result.displayed(true);
            assert_eq!(hidden.status(p).0, super::t("Public IP hidden"));
            assert!(hidden.detail().is_empty());
            assert!(reading.result.displayed(false).detail().contains("Tokyo"));
        }
        state.finish(3, path, &Diagnostic::Ip, Some("cancelled"));
        let failure = state.history[0].result.displayed(true);
        assert!(matches!(failure, Outcome::Rejected(_)));
        let failed_card = state.dashboard_reading(&Probe::Ip, path, &[], true, p, &|_| true);
        assert_eq!(failed_card.value, Some((super::t("Failed").into(), p.red)));
        assert!(!failed_card.detail_primary.is_empty());
        assert!(
            failed_card
                .detail_secondary
                .contains(super::t("Route unconfirmed"))
        );
    }

    #[test]
    fn ip_dashboard_reading_falls_back_cleanly_when_location_or_network_missing() {
        let prefs = super::Preferences::default();
        let p = super::Palette::new(&prefs, gpui::WindowAppearance::Light);
        let path = TestPath::Auto(Some(7897));

        let mut loc_only = Diagnostics::default();
        loc_only.stage(Event::Ip(IpInfo {
            ip: "198.51.100.1".into(),
            country: "United States".into(),
            country_code: "US".into(),
            region: "California".into(),
            city: "Los Angeles".into(),
            ..Default::default()
        }));
        loc_only.finish(1, path, &Diagnostic::Ip, None);
        let reading = loc_only.dashboard_reading(&Probe::Ip, path, &[], false, p, &|_| true);
        assert_eq!(reading.detail_primary, "California · US · Los Angeles");
        assert!(reading.detail_secondary.contains("Mihomo 127.0.0.1:7897"));

        let mut net_only = Diagnostics::default();
        net_only.stage(Event::Ip(IpInfo {
            ip: "198.51.100.2".into(),
            asn: Some(13335),
            asn_organization: "Cloudflare, Inc.".into(),
            ..Default::default()
        }));
        net_only.finish(2, path, &Diagnostic::Ip, None);
        let reading = net_only.dashboard_reading(&Probe::Ip, path, &[], false, p, &|_| true);
        assert_eq!(reading.detail_primary, super::compact_route(path));
        assert_eq!(reading.detail_secondary, "AS13335 · Cloudflare, Inc.");

        let mut bare = Diagnostics::default();
        bare.stage(Event::Ip(IpInfo {
            ip: "198.51.100.3".into(),
            ..Default::default()
        }));
        bare.finish(3, path, &Diagnostic::Ip, None);
        let reading = bare.dashboard_reading(&Probe::Ip, path, &[], false, p, &|_| true);
        assert_eq!(reading.detail_primary, super::compact_route(path));
        assert!(!reading.detail_secondary.is_empty());
        assert_ne!(reading.detail_primary, reading.detail_secondary);
    }

    #[test]
    fn sites_dashboard_reading_formats_empty_preview_multi_partial_and_failed_states() {
        let prefs = super::Preferences::default();
        let p = super::Palette::new(&prefs, gpui::WindowAppearance::Light);
        let path = TestPath::Auto(Some(7897));
        let sites: Vec<jetclash::data::TestSite> = [
            ("s1", "Apple"),
            ("s2", "Baidu"),
            ("s3", "Cloudflare"),
            ("s4", "GitHub"),
            ("s5", "Google"),
            ("s6", "YouTube"),
        ]
        .into_iter()
        .map(|(id, name)| jetclash::data::TestSite {
            id: id.into(),
            name: name.into(),
            url: format!("https://{id}.invalid/"),
        })
        .collect();

        // Empty site list
        let empty = Diagnostics::default().dashboard_reading(
            &Probe::Sites(None),
            path,
            &[],
            false,
            p,
            &|_| true,
        );
        assert_eq!(empty.value, None);
        assert_eq!(empty.detail_primary, super::t("No sites"));
        assert_eq!(
            empty.detail_secondary,
            super::t("Edit the site list to add a URL.")
        );

        // Before testing: preview configured site names + concise route
        let idle = Diagnostics::default().dashboard_reading(
            &Probe::Sites(None),
            path,
            &sites,
            false,
            p,
            &|_| true,
        );
        assert_eq!(idle.value, None);
        assert_eq!(idle.detail_primary, "Apple · Baidu · Cloudflare");
        assert_eq!(idle.detail_secondary, "GitHub · Google · YouTube");
        assert!(idle.tooltip_lines.join(" ").contains("127.0.0.1:7897"));
        assert!(idle.tooltip_lines.join(" ").contains("YouTube"));

        // Single site tested
        let mut single = Diagnostics::default();
        let single_diag = Diagnostic::Sites(Some("s5".into()), sites.clone());
        single.stage(Event::Sites(vec![("s5".into(), Ok(82))]));
        single.finish(1, path, &single_diag, None);
        let reading =
            single.dashboard_reading(&Probe::Sites(None), path, &sites, false, p, &|_| true);
        assert_eq!(reading.value, Some(("Google · 82 ms".into(), p.green)));
        assert_eq!(reading.detail_primary, super::compact_route(path));
        assert!(reading.detail_secondary.starts_with("1/6 · "));

        // All 6 sites succeeded (staged out of order — output must follow configured order!)
        let mut all_ok = Diagnostics::default();
        let batch = Diagnostic::Sites(None, sites.clone());
        all_ok.stage(Event::Sites(vec![
            ("s6".into(), Ok(140)),
            ("s5".into(), Ok(80)),
            ("s4".into(), Ok(110)),
            ("s3".into(), Ok(50)),
            ("s2".into(), Ok(30)),
            ("s1".into(), Ok(40)),
        ]));
        all_ok.finish(2, path, &batch, None);
        let reading =
            all_ok.dashboard_reading(&Probe::Sites(None), path, &sites, false, p, &|_| true);
        assert_eq!(reading.value, Some(("6/6 · Average 75 ms".into(), p.green)));
        assert_eq!(
            reading.detail_primary,
            "Apple 40 ms · Baidu 30 ms · Cloudflare 50 ms"
        );
        assert_eq!(
            reading.detail_secondary,
            "GitHub 110 ms · Google 80 ms · YouTube 140 ms"
        );
        // Readings on another path must not leak in
        let other = all_ok.dashboard_reading(
            &Probe::Sites(None),
            TestPath::Direct,
            &sites,
            false,
            p,
            &|_| true,
        );
        assert_eq!(other.value, None);

        // Partial failure (4 ok, 2 failed) -> amber
        let mut partial = Diagnostics::default();
        partial.stage(Event::Sites(vec![
            ("s1".into(), Ok(40)),
            ("s2".into(), Err("timeout".into())),
            ("s3".into(), Ok(60)),
            ("s4".into(), Ok(100)),
            ("s5".into(), Err("connection refused".into())),
            ("s6".into(), Ok(120)),
        ]));
        partial.finish(3, path, &batch, None);
        let reading =
            partial.dashboard_reading(&Probe::Sites(None), path, &sites, false, p, &|_| true);
        assert_eq!(reading.value, Some(("4/6 · Average 80 ms".into(), p.amber)));
        assert_eq!(
            reading.detail_primary,
            "Apple 40 ms · Baidu × · Cloudflare 60 ms"
        );
        assert_eq!(
            reading.detail_secondary,
            "GitHub 100 ms · Google × · YouTube 120 ms"
        );
        let full_tip = reading.tooltip_lines.join("\n");
        assert!(full_tip.contains("Baidu") && full_tip.contains(super::t("Failed")));
        assert!(full_tip.contains("connection refused"));
        let narrow =
            partial.dashboard_reading(&Probe::Sites(None), path, &sites, false, p, &|line| {
                line.chars().count() <= 20
            });
        assert!(
            narrow.detail_primary.contains("Baidu ×") && narrow.detail_primary.contains("Google ×")
        );
        assert!(narrow.detail_secondary.contains('+'));
        assert_eq!(narrow.tooltip_lines, reading.tooltip_lines);

        // Total failure (0 ok) -> red
        let mut all_fail = Diagnostics::default();
        let two_sites = sites[..2].to_vec();
        let two_batch = Diagnostic::Sites(None, two_sites.clone());
        all_fail.stage(Event::Sites(vec![
            ("s1".into(), Err("network unreachable".into())),
            ("s2".into(), Err("timeout".into())),
        ]));
        all_fail.finish(4, path, &two_batch, None);
        let reading =
            all_fail.dashboard_reading(&Probe::Sites(None), path, &two_sites, false, p, &|_| true);
        assert_eq!(
            reading.value,
            Some((format!("0/2 · {}", super::t("Failed")), p.red))
        );
        assert_eq!(reading.detail_primary, "Apple × · Baidu ×");
        assert!(reading.detail_secondary.contains("network unreachable"));

        // > 6 sites -> shows +N overflow and full tooltip
        let mut seven_sites = sites.clone();
        seven_sites.push(jetclash::data::TestSite {
            id: "s7".into(),
            name: "OpenAI".into(),
            url: "https://s7.invalid/".into(),
        });
        let seven_batch = Diagnostic::Sites(None, seven_sites.clone());
        let mut many = Diagnostics::default();
        many.stage(Event::Sites(vec![
            ("s1".into(), Ok(10)),
            ("s2".into(), Ok(20)),
            ("s3".into(), Ok(30)),
            ("s4".into(), Ok(40)),
            ("s5".into(), Ok(50)),
            ("s6".into(), Ok(60)),
            ("s7".into(), Ok(70)),
        ]));
        many.finish(5, path, &seven_batch, None);
        let reading =
            many.dashboard_reading(&Probe::Sites(None), path, &seven_sites, false, p, &|_| true);
        assert_eq!(reading.value, Some(("7/7 · Average 40 ms".into(), p.green)));
        assert_eq!(
            reading.detail_primary,
            "Apple 10 ms · Baidu 20 ms · Cloudflare 30 ms"
        );
        assert_eq!(
            reading.detail_secondary,
            "GitHub 40 ms · Google 50 ms · YouTube 60 ms · +1"
        );
        assert!(reading.tooltip_lines.join("\n").contains("OpenAI 70 ms"));

        // Batch rejection
        let mut rejected = Diagnostics::default();
        rejected.finish(6, path, &batch, Some("proxy unavailable"));
        let reading =
            rejected.dashboard_reading(&Probe::Sites(None), path, &sites, false, p, &|_| true);
        assert_eq!(reading.value, Some((super::t("Failed").into(), p.red)));
        assert!(
            reading
                .detail_secondary
                .contains(super::t("Route unconfirmed"))
        );
    }
}
