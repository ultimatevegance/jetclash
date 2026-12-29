use super::*;
use jetclash::worker::{Diagnostic, Event, TestPath};
use jetclash_diagnostics::{Check, IpInfo, ai as checks};
use std::collections::VecDeque;

const HISTORY_LIMIT: usize = 200;

mod ai;
mod cache;
mod cards;
mod header;
mod list;
mod results;
mod sites;

#[derive(Default)]
pub(super) struct Diagnostics {
    tab: Tab,
    managing_sites: bool,
    issues_only: bool,
    choice: Choice,
    staged: Vec<(String, Outcome)>,
    stale: HashSet<u64>,
    history: VecDeque<Arc<Reading>>,
    latest: Vec<Arc<Reading>>,
    cache: cache::Cache,
    confirming_clear: bool,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Choice {
    #[default]
    Auto,
    Direct,
    System,
    Mihomo,
}

impl Choice {
    fn label(self) -> &'static str {
        match self {
            Self::Auto => t("Auto"),
            Self::Direct => t("Direct"),
            Self::System => t("System"),
            Self::Mihomo => "Mihomo",
        }
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Tab {
    #[default]
    Media,
    Sites,
    History,
    Ai,
}

impl Tab {
    fn label(self) -> &'static str {
        match self {
            Self::Media => t("Media unlock"),
            Self::Sites => t("Sites"),
            Self::Ai => t("AI environment"),
            Self::History => t("History"),
        }
    }
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
enum Outcome {
    Address(IpInfo),
    #[serde(skip)]
    HiddenAddress,
    Media(Check),
    Ai(checks::Finding),
    Site(u64),
    Failed(String),
    Rejected(String),
}

impl Outcome {
    // Redact before formatting any labels, search strings, or dialog contents.
    fn displayed(&self, hide_public_ip: bool) -> &Self {
        if hide_public_ip
            && (matches!(self, Self::Address(_))
                || matches!(self, Self::Ai(finding) if finding.sensitive()))
        {
            &Self::HiddenAddress
        } else {
            self
        }
    }

    fn status(&self, p: Palette) -> (String, Rgba) {
        match self {
            Self::Address(info) => (info.ip.clone(), p.green),
            Self::HiddenAddress => (t("Public IP hidden").into(), p.green),
            Self::Site(ms) => (format!("{ms} ms"), p.green),
            Self::Ai(finding) => ai::status(finding, p),
            Self::Media(check) => {
                let (label, color) = self.verdict().media_label(p);
                if check.region.is_empty() {
                    (label.into(), color)
                } else {
                    (format!("{} · {label}", check.region), color)
                }
            }
            Self::Failed(_) | Self::Rejected(_) => (t("Failed").into(), p.red),
        }
    }

    fn detail(&self) -> String {
        match self {
            Self::Address(ip) => address_detail(ip),
            Self::HiddenAddress => String::new(),
            Self::Media(check) => localized(&check.detail),
            Self::Ai(finding) => ai::detail(finding),
            Self::Failed(error) | Self::Rejected(error) => localized(error),
            Self::Site(_) => t("GET response headers · No redirects").into(),
        }
    }
}

fn country_label(code: &str, fallback: &str) -> String {
    let code = code.trim().to_ascii_uppercase();
    if code.len() != 2
        || !code.bytes().all(|c| c.is_ascii_uppercase())
        || matches!(code.as_str(), "XX" | "ZZ")
    {
        return fallback.into();
    }
    let flag: String = code
        .bytes()
        .filter_map(|c| char::from_u32(0x1F1E6 + u32::from(c - b'A')))
        .collect();
    #[cfg(target_os = "macos")]
    if let Some(name) = jetclash_desktop::localized_country_name(&code, i18n::language()) {
        return format!("{flag} {name}");
    }
    format!("{flag} {fallback}")
}

fn address_location(ip: &IpInfo) -> String {
    let country = ip.country.trim();
    let code = ip.country_code.trim();
    let source = if country.is_empty() { code } else { country };
    // Some providers supply only an alpha-2 country field. Never infer the
    // flag from a city, subdivision, proxy name or a different lookup.
    let label = country_label(if code.is_empty() { country } else { code }, source);
    // IpInfo::region can already contain the provider's country prefix.
    let region = ip.region.trim();
    let subdivision = if region == source {
        ""
    } else {
        region
            .strip_prefix(source)
            .and_then(|rest| rest.strip_prefix(' '))
            .unwrap_or(region)
    };
    let mut parts = vec![label.as_str(), subdivision];
    let city = ip.city.trim();
    if city != region && city != subdivision && city != source {
        parts.push(city);
    }
    parts.retain(|part| !part.is_empty());
    parts.join(" · ")
}

fn address_network(ip: &IpInfo) -> String {
    let number = ip.asn.map(|n| format!("AS{n}")).unwrap_or_default();
    let mut parts = Vec::new();
    for value in [&number, &ip.asn_organization, &ip.organization, &ip.isp] {
        if !value.is_empty() && !parts.contains(&value.as_str()) {
            parts.push(value.as_str());
        }
    }
    parts.join(" · ")
}

fn address_detail(ip: &IpInfo) -> String {
    let mut lines = vec![address_location(ip)];
    match (ip.asn, ip.asn_organization.as_str()) {
        (Some(number), "") => lines.push(format!("AS{number}")),
        (Some(number), name) => lines.push(format!("AS{number} · {name}")),
        (None, "") => {}
        (None, name) => lines.push(format!("AS · {name}")),
    }
    if !ip.organization.is_empty() && ip.organization != ip.asn_organization {
        lines.push(format!("{} · {}", t("Organization"), ip.organization));
    }
    if !ip.isp.is_empty() && ip.isp != ip.organization && ip.isp != ip.asn_organization {
        lines.push(format!("ISP · {}", ip.isp));
    }
    if let Some(latitude) = ip.latitude {
        lines.push(format!("{} · {latitude}°", t("Latitude")));
    }
    if let Some(longitude) = ip.longitude {
        lines.push(format!("{} · {longitude}°", t("Longitude")));
    }
    if !ip.timezone.is_empty() {
        lines.push(format!("{} · {}", t("Time zone"), ip.timezone));
    }
    if !ip.provider.is_empty() {
        lines.push(format!("{} · {}", t("Source"), ip.provider));
    }
    lines.retain(|s| !s.is_empty());
    lines.join("\n")
}

struct Reading {
    key: String,
    name: String,
    kind: Option<Tab>,
    measured_at: u64,
    ai_batch: Option<Uuid>,
    time: String,
    path: TestPath,
    site_url: Option<String>,
    result: Outcome,
}

impl Reading {
    fn path(&self) -> String {
        if matches!(self.result, Outcome::Rejected(_)) {
            return format!("{} · {}", choice(self.path).label(), t("Route unconfirmed"));
        }
        route(self.path)
    }

    fn compact_path(&self) -> String {
        if matches!(self.result, Outcome::Rejected(_)) {
            return format!("{} · {}", choice(self.path).label(), t("Route unconfirmed"));
        }
        cards::compact_route(self.path)
    }
}

fn choice(path: TestPath) -> Choice {
    match path {
        TestPath::Auto(_) => Choice::Auto,
        TestPath::Direct => Choice::Direct,
        TestPath::System => Choice::System,
        TestPath::Mihomo(_) => Choice::Mihomo,
    }
}

pub(super) fn route(path: TestPath) -> String {
    match path {
        TestPath::Auto(port) => {
            let resolved = port.map_or(TestPath::Direct, |p| TestPath::Mihomo(Some(p)));
            format!("{} · {}", Choice::Auto.label(), route(resolved))
        }
        TestPath::Mihomo(Some(port)) => format!("Mihomo · HTTP 127.0.0.1:{port}"),
        TestPath::Mihomo(None) => t("Start Mihomo first").into(),
        TestPath::Direct => t("Direct · System proxy bypassed").into(),
        TestPath::System => t("System proxy · Manual HTTP/HTTPS").into(),
    }
}

fn service_name(name: &str) -> &str {
    match name {
        "Bilibili · Mainland China" => t("Bilibili · Mainland China"),
        "Bilibili · HK, MO, TW" => t("Bilibili · HK, MO, TW"),
        _ => name,
    }
}

// Queries can contain credentials. Keep the original URL for dispatch and
// matching only, even in result dialogs and tooltips.
fn display_destination(url: &str) -> &str {
    url.split(['?', '#']).next().unwrap_or_default()
}

fn service_logo(service: checks::Service, size: f32, p: Palette) -> Svg {
    let (path, color) = match service {
        checks::Service::Claude => (icons::CLAUDE, rgb(0xd97757)),
        checks::Service::ChatGpt => (icons::OPENAI, rgb(if p.dark { 0xffffff } else { 0x000000 })),
    };
    svg()
        .path(path)
        .size(px(size))
        .text_color(color)
        .flex_shrink_0()
}

fn service_glyph(kind: Option<Tab>, name: &str, p: Palette) -> Svg {
    use checks::{Service, Target};
    let generic = |glyph| icon(glyph, 18., p.dim);
    let logo = |service| service_logo(service, 20., p);
    match kind {
        None => generic(Icon::World),
        Some(Tab::Sites) => generic(Icon::Globe),
        Some(Tab::Ai) => match Target::all().find(|t| t.id() == name) {
            Some(Target::Reputation) => generic(Icon::Shield),
            Some(Target::Cli(_) | Target::ProxyEnv) => generic(Icon::Terminal),
            Some(target) => target.service().map_or_else(|| generic(Icon::World), logo),
            None => generic(Icon::Chat),
        },
        _ => match name {
            "Claude" => logo(Service::Claude),
            "ChatGPT iOS" | "ChatGPT Web" => logo(Service::ChatGpt),
            "Gemini" => generic(Icon::Chat),
            "Spotify" => generic(Icon::Music),
            "TikTok" | "YouTube Premium" => generic(Icon::Video),
            _ => generic(Icon::Film),
        },
    }
}

fn flow() -> Div {
    row().when(i18n::rtl(), |s| s.flex_row_reverse().text_right())
}

// Keep the digits, delimiters and Latin units together inside RTL sentences.
fn ltr_token(value: impl Into<String>) -> String {
    let value = value.into();
    if i18n::rtl() {
        format!("\u{2066}{value}\u{2069}")
    } else {
        value
    }
}

fn service_icon(kind: Option<Tab>, name: &str, p: Palette) -> Div {
    center()
        .size(px(32.))
        .flex_shrink_0()
        .rounded(px(p.radius.icon))
        .bg(p.surface_alt)
        .child(service_glyph(kind, name, p))
}

pub(super) fn overlaps(probe: &Probe, test: &Diagnostic) -> bool {
    match (probe, test) {
        (Probe::Ip, Diagnostic::Ip) => true,
        (Probe::Ai(a), Diagnostic::Ai(b)) => a.overlaps(*b),
        (Probe::Media(a), Diagnostic::Media(b)) | (Probe::Sites(a), Diagnostic::Sites(b, _)) => {
            a.is_none() || b.is_none() || a == b
        }
        _ => false,
    }
}

impl Diagnostics {
    pub(super) fn sites_changed(&mut self, probes: &HashMap<u64, Probe>) {
        self.issues_only = false;
        self.latest.retain(|r| r.kind != Some(Tab::Sites));
        self.stale.extend(probes.iter().filter_map(|(&id, probe)| {
            matches!(probe, Probe::Via(_, Diagnostic::Sites(..))).then_some(id)
        }));
    }

    pub(super) fn invalidate(&mut self, probes: &HashMap<u64, Probe>) {
        self.issues_only = false;
        self.latest.clear();
        self.stale.extend(
            probes
                .iter()
                .filter_map(|(&id, probe)| matches!(probe, Probe::Via(..)).then_some(id)),
        );
    }

    // Worker::finish emits the untagged payload immediately followed by Done
    // on the same FIFO. Only the ticket knows which route and site URLs ran.
    pub(super) fn stage(&mut self, event: Event) {
        self.staged = match event {
            Event::Ip(info) => vec![(String::new(), Outcome::Address(info))],
            Event::Ai(rows) => rows
                .into_iter()
                .filter(checks::Finding::valid)
                .map(|row| (row.target.id().into(), Outcome::Ai(row)))
                .collect(),
            Event::Media(rows) => rows
                .into_iter()
                .map(|row| (row.name.clone(), Outcome::Media(row)))
                .collect(),
            Event::Sites(rows) => rows
                .into_iter()
                .map(|(id, result)| (id, site_result(&result)))
                .collect(),
            _ => unreachable!("diagnostic payload only"),
        };
    }

    pub(super) fn finish(
        &mut self,
        ticket: u64,
        path: TestPath,
        test: &Diagnostic,
        error: Option<&str>,
    ) -> bool {
        let stale = self.stale.remove(&ticket);
        let (kind, target) = match test {
            Diagnostic::Ip => (None, ""),
            Diagnostic::Ai(_) => (Some(Tab::Ai), ""),
            Diagnostic::Media(name) => (Some(Tab::Media), name.as_deref().unwrap_or("")),
            Diagnostic::Sites(id, _) => (Some(Tab::Sites), id.as_deref().unwrap_or("")),
        };
        let mut rows = std::mem::take(&mut self.staged);
        if let Diagnostic::Ai(request) = test {
            if stale {
                return false;
            }
            if let Some(error) = error {
                // Keep the error scoped to the requested service or row.
                rows = request
                    .targets()
                    .map(|t| (t.id().into(), Outcome::Rejected(error.into())))
                    .collect();
            } else {
                rows.retain(|(_, result)| matches!(result, Outcome::Ai(row) if request.contains(row.target)));
            }
        } else if let Some(error) = error {
            rows = vec![(target.to_owned(), Outcome::Rejected(error.to_owned()))];
            if !stale && target.is_empty() && kind.is_some() {
                self.latest.retain(|r| r.path != path || r.kind != kind);
            }
        }
        let measured_at = jetclash::data::now();
        // Multiple retests may finish within the same second. Only a single
        // full pass can support a cross-provider exit comparison.
        let ai_batch = matches!(test, Diagnostic::Ai(checks::Request::All)).then(Uuid::new_v4);
        let time = cache::display_time(measured_at);
        let mut changed = false;
        for (key, result) in rows.into_iter().rev() {
            let (name, site_url) = match test {
                Diagnostic::Sites(only, sites) if !key.is_empty() => {
                    let Some(site) = sites.iter().find(|s| s.id == key) else {
                        continue;
                    };
                    if only.as_ref().is_some_and(|id| id != &key) {
                        continue;
                    }
                    (site.name.clone(), Some(site.url.clone()))
                }
                _ => (key.clone(), None),
            };
            let reading = Arc::new(Reading {
                kind,
                key,
                name,
                path,
                site_url,
                result,
                measured_at,
                ai_batch,
                time: time.clone(),
            });
            if !stale {
                // A later individual result also supersedes a route-level
                // batch rejection. Keep the original rejection in history.
                self.latest.retain(|r| {
                    r.path != path || r.kind != kind || (!r.key.is_empty() && r.key != reading.key)
                });
                self.latest.push(reading.clone());
                self.cache.remember(&reading);
                changed = true;
            }
            self.history.push_front(reading);
            self.history.truncate(HISTORY_LIMIT);
        }
        if !stale
            && self.issues_only
            && kind == Some(self.tab)
            && choice(path) == self.choice
            && !self
                .latest
                .iter()
                .any(|r| r.path == path && r.kind == kind && r.result.is_issue())
        {
            self.issues_only = false;
        }
        changed
    }
}

impl JetClash {
    pub(super) fn test_path(&self) -> TestPath {
        let port = self.core.usable_port();
        match self.diagnostics.choice {
            Choice::Auto => TestPath::Auto(port),
            Choice::Direct => TestPath::Direct,
            Choice::System => TestPath::System,
            Choice::Mihomo => TestPath::Mihomo(port),
        }
    }

    pub(super) fn routed_probe(&self, probe: Probe) -> Probe {
        let test = match probe {
            Probe::Ip => Diagnostic::Ip,
            Probe::Ai(request) => Diagnostic::Ai(request),
            Probe::Media(name) => Diagnostic::Media(name),
            Probe::Sites(id) => Diagnostic::Sites(id, self.state.preferences.test_sites.clone()),
            other => return other,
        };
        Probe::Via(self.test_path(), test)
    }

    pub(super) fn tests_page(
        &mut self,
        p: Palette,
        width: f32,
        short: bool,
        cx: &mut Context<Self>,
    ) -> Div {
        if self.diagnostics.managing_sites {
            return self.site_manager(p, cx);
        }
        let tab = self.diagnostics.tab;
        let path = self.test_path();
        let order = [Tab::Media, Tab::Sites, Tab::Ai, Tab::History];
        let mut tabs = motion::track(p, "diagnostics", order.iter().position(|&item| item == tab))
            .when(i18n::rtl(), |s| s.flex_row_reverse())
            .max_w_full()
            .flex_wrap()
            .h_auto()
            .min_h(px(40.));
        for item in order {
            let i = item as usize;
            tabs = tabs.child(
                segment(("test-tab", i), item.label(), item == tab, p).on_click(cx.listener(
                    move |this, _, _, cx| {
                        this.diagnostics.tab = item;
                        this.diagnostics.issues_only = false;
                        this.diagnostics.confirming_clear = false;
                        cx.notify();
                    },
                )),
            );
        }
        let controls = flow().flex_wrap().gap(px(8.)).flex_shrink_0().child(tabs);
        let actions = flow()
            .flex_grow(1.)
            .flex_shrink_0()
            .gap(px(8.))
            .justify_end();
        let (controls, results) = if tab == Tab::History {
            let controls = controls.child(self.clear_controls(actions, p, cx));
            (controls, self.history_list(p, width, short, cx))
        } else if tab == Tab::Ai {
            let actions = self.ai_controls(actions, p, width, cx);
            (controls.child(actions), self.ai_health(p, width, short, cx))
        } else {
            let results = self
                .diagnostics
                .results(tab, path, &self.state.preferences.test_sites);
            let count = results.targets.len();
            let batch = test_probe(tab, None);
            // A batch conflicts with every single test on this path. Individual
            // row spinners use only the single-target overlap check.
            let busy = self.probing(&batch);
            let controls = controls.child(
                actions
                    .when(tab == Tab::Sites && !busy, |s| {
                        s.child(
                            tool("edit-sites", t("Edit sites"), Icon::Edit, p)
                                .on_click(cx.listener(|this, _, w, cx| this.edit_sites(w, cx))),
                        )
                    })
                    .when(count > 0, |s| {
                        if busy {
                            s.child(progress(p))
                        } else {
                            let label = format!("{} ({count})", t("Test all"));
                            s.child(
                                action("test-all", label, Some(Icon::Play), true, p).on_click(
                                    cx.listener(move |this, _, _, cx| {
                                        this.probe(batch.clone(), cx)
                                    }),
                                ),
                            )
                        }
                    }),
            );
            (controls, self.test_list(results, p, width, short, cx))
        };

        col()
            .flex_1()
            .min_h_0()
            .gap(px(if short { 8. } else { 12. }))
            .child(self.test_header(p, width, short, cx))
            .child(controls)
            .child(card(p).flex_1().min_h_0().child(results))
    }
}

fn test_probe(tab: Tab, name: Option<String>) -> Probe {
    match tab {
        Tab::Media => Probe::Media(name),
        Tab::Sites => Probe::Sites(name),
        Tab::History | Tab::Ai => unreachable!("Not a site or media test"),
    }
}

fn site_result(result: &Result<u64, String>) -> Outcome {
    match result {
        Ok(ms) => Outcome::Site(*ms),
        Err(error) => Outcome::Failed(error.clone()),
    }
}

fn progress(p: Palette) -> Div {
    flow()
        .gap(px(6.))
        .h(px(36.))
        .child(icon(Icon::Pulse, 17., p.blue))
        .child(text(t("Testing…"), 14., p.blue))
}

fn no_matches(p: Palette) -> Div {
    empty(
        Icon::Search,
        t("tests::No matches"),
        t("Try another search or clear the search field."),
        p,
    )
}

#[cfg(test)]
mod diagnostic_path_tests {
    use super::{
        Check, Choice, Diagnostic, Diagnostics, Event, HashMap, IpInfo, Outcome, Probe, TestPath,
        overlaps,
    };

    #[test]
    fn location_uses_the_country_code_once_and_deduplicates_the_city() {
        let info = IpInfo {
            country: "Japan".into(),
            country_code: "jp".into(),
            region: "Japan Tokyo".into(),
            city: "Tokyo".into(),
            ..Default::default()
        };
        assert_eq!(super::address_location(&info), "🇯🇵 Japan · Tokyo");
        for (country, code) in [("JP", "JP"), ("JP", ""), ("", "JP")] {
            let label = super::address_location(&IpInfo {
                country: country.into(),
                country_code: code.into(),
                region: "JP Kanto".into(),
                city: "Tokyo".into(),
                ..Default::default()
            });
            #[cfg(target_os = "macos")]
            assert_eq!(label, "🇯🇵 Japan · Kanto · Tokyo");
            #[cfg(not(target_os = "macos"))]
            assert_eq!(label, "🇯🇵 JP · Kanto · Tokyo");
        }
    }

    #[test]
    fn location_never_infers_a_flag_from_an_ip_or_subdivision() {
        let region_only = IpInfo {
            ip: "192.0.2.42".into(),
            region: "CA".into(),
            city: "San Francisco".into(),
            ..Default::default()
        };
        assert_eq!(super::address_location(&region_only), "CA · San Francisco");
        for code in ["", "XX", "ZZ", "A1", "JPN", "日本"] {
            assert_eq!(super::country_label(code, "Unknown"), "Unknown");
        }
    }

    #[test]
    fn address_summary_and_history_keep_distinct_details() {
        let info = IpInfo {
            ip: "2001:db8::1".into(),
            country: "Japan".into(),
            country_code: "JP".into(),
            region: "Japan Kanto".into(),
            city: "Tokyo".into(),
            organization: "Example".into(),
            isp: "Example".into(),
            asn: Some(64512),
            asn_organization: "Carrier".into(),
            timezone: "Asia/Tokyo".into(),
            latitude: Some(0.),
            provider: "https://example.invalid/".into(),
            ..Default::default()
        };
        assert_eq!(super::address_network(&info), "AS64512 · Carrier · Example");
        let detail = Outcome::Address(info).detail();
        for value in [
            "🇯🇵 Japan · Kanto · Tokyo",
            "AS64512 · Carrier",
            "Example",
            "Asia/Tokyo",
            "0°",
            "https://example.invalid/",
        ] {
            assert_eq!(detail.matches(value).count(), 1, "{detail}");
        }
        assert_eq!(detail.matches('°').count(), 1);
        assert!(Outcome::Address(IpInfo::default()).detail().is_empty());
    }

    #[test]
    fn out_of_order_lookups_keep_the_dispatch_path() {
        let mut state = Diagnostics::default();
        let auto = TestPath::Auto(Some(7890));
        state.choice = Choice::System;
        state.stage(Event::Ip(IpInfo {
            ip: "192.0.2.1".into(),
            ..Default::default()
        }));
        state.finish(2, TestPath::System, &Diagnostic::Ip, None);
        state.finish(1, auto, &Diagnostic::Ip, Some("cancelled"));
        assert_eq!(state.latest.len(), 2);
        assert_eq!(state.history[0].path, auto);
        assert_eq!(state.history[1].path, TestPath::System);
        assert!(matches!(state.history[0].result, Outcome::Rejected(_)));
        assert!(matches!(&state.history[1].result, Outcome::Address(ip) if ip.ip == "192.0.2.1"));
    }

    #[test]
    fn same_name_sites_keep_independent_results_and_routes() {
        let mut state = Diagnostics::default();
        let sites = ["z", "a"]
            .map(|id| jetclash::data::TestSite {
                id: id.into(),
                name: "Same".into(),
                url: format!("https://example.invalid/{id}"),
            })
            .to_vec();
        let batch = Diagnostic::Sites(None, sites.clone());
        state.stage(Event::Sites(vec![
            ("z".into(), Ok(13)),
            ("a".into(), Ok(17)),
        ]));
        state.finish(1, TestPath::Direct, &batch, None);
        assert_eq!(state.history[0].key, "z");
        assert_eq!(state.history[1].key, "a");
        let single = Diagnostic::Sites(Some("z".into()), sites);
        assert!(!overlaps(&Probe::Sites(Some("a".into())), &single));
        state.finish(2, TestPath::System, &single, Some("unavailable"));
        state.stage(Event::Sites(vec![("z".into(), Ok(31))]));
        state.finish(3, TestPath::Direct, &single, None);
        assert_eq!(state.latest.len(), 3);
        assert!(
            state
                .latest
                .iter()
                .any(|r| r.key == "a" && matches!(r.result, Outcome::Site(17)))
        );
        assert_eq!(
            state.history[0].site_url.as_deref(),
            Some("https://example.invalid/z")
        );
        assert_eq!(state.history[1].name, "Same");
        assert_eq!(state.history[1].path, TestPath::System);
    }

    #[test]
    fn edited_sites_and_invalidated_routes_only_enter_history() {
        let mut state = Diagnostics::default();
        let sites = Diagnostic::Sites(
            None,
            vec![jetclash::data::TestSite {
                id: "A".into(),
                name: "Old".into(),
                url: "https://old.invalid".into(),
            }],
        );
        let path = TestPath::Direct;
        let probes = HashMap::from([
            (1, Probe::Via(path, sites.clone())),
            (2, Probe::Via(path, Diagnostic::Ip)),
        ]);
        state.sites_changed(&probes);
        state.stage(Event::Sites(vec![("A".into(), Ok(42))]));
        state.finish(1, path, &sites, None);
        assert_eq!(
            state.history[0].site_url.as_deref(),
            Some("https://old.invalid")
        );
        assert_eq!(state.history[0].name, "Old");
        assert!(state.latest.is_empty());
        state.invalidate(&probes);
        state.finish(2, path, &Diagnostic::Ip, Some("cancelled"));
        assert_eq!(state.history.len(), 2);
        assert!(state.latest.is_empty());
    }

    #[test]
    fn failed_batch_clears_only_its_own_path() {
        let mut state = Diagnostics::default();
        let batch = Diagnostic::Media(None);
        assert!(overlaps(&Probe::Media(Some("Claude".into())), &batch));
        for path in [TestPath::Direct, TestPath::System] {
            state.stage(Event::Media(vec![Check {
                name: "Claude".into(),
                ..Default::default()
            }]));
            state.finish(1, path, &batch, None);
        }
        state.finish(2, TestPath::System, &batch, Some("proxy unavailable"));
        assert_eq!(state.history.len(), 3);
        assert!(
            state
                .latest
                .iter()
                .any(|r| r.path == TestPath::Direct && r.name == "Claude")
        );
        assert!(
            !state
                .latest
                .iter()
                .any(|r| r.path == TestPath::System && r.name == "Claude")
        );
    }
}
