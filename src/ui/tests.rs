use super::*;
use jetclash::worker::{Diagnostic, Event, TestPath};
use jetclash_diagnostics::{Check, IpInfo};
use std::collections::VecDeque;

mod sites;

#[derive(Default)]
pub(super) struct Diagnostics {
    tab: Tab,
    managing_sites: bool,
    choice: Choice,
    staged: Vec<(String, Outcome)>,
    stale: HashSet<u64>,
    history: VecDeque<Arc<Reading>>,
    latest: Vec<Arc<Reading>>,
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
}

impl Tab {
    fn label(self) -> &'static str {
        match self {
            Self::Media => t("Media unlock"),
            Self::Sites => t("Sites"),
            Self::History => t("History"),
        }
    }
}

enum Outcome {
    Address(IpInfo),
    HiddenAddress,
    Media(Check),
    Site(u64),
    Failed(String),
    Rejected(String),
}

impl Outcome {
    // Redact before formatting any labels, search strings, or dialog contents.
    fn displayed(&self, hide_public_ip: bool) -> &Self {
        if hide_public_ip && matches!(self, Self::Address(_)) {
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
            Self::Media(check) => {
                let (label, color) = match check.status.as_str() {
                    "ok" if check.detail == "Region check only" => (t("Region OK"), p.green),
                    "ok" => (t("Available"), p.green),
                    "limited" => (t("Limited"), p.amber),
                    "blocked" => (t("Blocked"), p.red),
                    _ => (t("Error"), p.red),
                };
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
            Self::Media(check) => check.detail.clone(),
            Self::Failed(error) | Self::Rejected(error) => localized(error),
            Self::Site(_) => t("GET response headers · No redirects").into(),
        }
    }
}

fn address_location(ip: &IpInfo) -> String {
    let mut parts = vec![ip.region.as_str()];
    if !ip.country_code.is_empty() && ip.country != ip.country_code && !ip.country.is_empty() {
        parts.push(&ip.country_code);
    }
    if !ip.city.is_empty() && ip.city != ip.region {
        parts.push(&ip.city);
    }
    parts.retain(|s| !s.is_empty());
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
}

fn choice(path: TestPath) -> Choice {
    match path {
        TestPath::Auto(_) => Choice::Auto,
        TestPath::Direct => Choice::Direct,
        TestPath::System => Choice::System,
        TestPath::Mihomo(_) => Choice::Mihomo,
    }
}

fn route(path: TestPath) -> String {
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

fn glyph(kind: Option<Tab>, name: &str) -> Icon {
    match kind {
        None => Icon::World,
        Some(Tab::Sites) => Icon::Globe,
        _ => match name {
            "ChatGPT iOS" | "ChatGPT Web" | "Claude" | "Gemini" => Icon::Chat,
            "Spotify" => Icon::Music,
            "TikTok" | "YouTube Premium" => Icon::Video,
            _ => Icon::Film,
        },
    }
}

fn flow() -> Div {
    row().when(i18n::rtl(), |s| s.flex_row_reverse().text_right())
}

fn service_icon(glyph: Icon, p: Palette) -> Div {
    center()
        .size(px(32.))
        .flex_shrink_0()
        .rounded(px(p.radius.icon))
        .bg(p.surface_alt)
        .child(icon(glyph, 18., p.dim))
}

pub(super) fn overlaps(probe: &Probe, test: &Diagnostic) -> bool {
    match (probe, test) {
        (Probe::Ip, Diagnostic::Ip) => true,
        (Probe::Media(a), Diagnostic::Media(b)) | (Probe::Sites(a), Diagnostic::Sites(b, _)) => {
            a.is_none() || b.is_none() || a == b
        }
        _ => false,
    }
}

impl Diagnostics {
    pub(super) fn sites_changed(&mut self, probes: &HashMap<u64, Probe>) {
        self.latest.retain(|r| r.kind != Some(Tab::Sites));
        self.stale.extend(probes.iter().filter_map(|(&id, probe)| {
            matches!(probe, Probe::Via(_, Diagnostic::Sites(..))).then_some(id)
        }));
    }

    pub(super) fn invalidate(&mut self, probes: &HashMap<u64, Probe>) {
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
    ) {
        let stale = self.stale.remove(&ticket);
        let (kind, target) = match test {
            Diagnostic::Ip => (None, ""),
            Diagnostic::Media(name) => (Some(Tab::Media), name.as_deref().unwrap_or("")),
            Diagnostic::Sites(id, _) => (Some(Tab::Sites), id.as_deref().unwrap_or("")),
        };
        let mut rows = std::mem::take(&mut self.staged);
        if let Some(error) = error {
            rows = vec![(target.to_owned(), Outcome::Rejected(error.to_owned()))];
            if !stale && target.is_empty() && kind.is_some() {
                self.latest.retain(|r| r.path != path || r.kind != kind);
            }
        }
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
                time: jiff::Zoned::now().strftime("%m-%d %H:%M:%S").to_string(),
            });
            if !stale {
                self.latest
                    .retain(|r| r.path != path || r.kind != kind || r.key != reading.key);
                self.latest.push(reading.clone());
            }
            self.history.push_front(reading);
            self.history.truncate(200);
        }
    }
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

impl Diagnostics {
    fn dashboard_reading(
        &self,
        probe: &Probe,
        path: TestPath,
        hide_public_ip: bool,
        p: Palette,
    ) -> (String, Option<(String, Rgba)>) {
        let last = self.latest.iter().rev().find(|r| {
            r.path == path
                && match probe {
                    Probe::Ip => r.kind.is_none(),
                    Probe::Sites(_) => r.kind == Some(Tab::Sites),
                    _ => false,
                }
        });
        let Some(last) = last else {
            return (route(path), None);
        };
        let result = last.result.displayed(hide_public_ip);
        if let Outcome::Address(info) = result {
            let flag = country_flag(&info.country_code);
            let value = if flag.is_empty() {
                info.ip.clone()
            } else {
                format!("{flag} {}", info.ip)
            };
            let location = address_location(info);
            let network = address_network(info);
            let detail = match (location.is_empty(), network.is_empty()) {
                (false, false) => format!("{location} · {network}"),
                (false, true) => location,
                (true, false) => network,
                (true, true) => last.path(),
            };
            return (detail, Some((value, p.green)));
        }
        let (mut value, color) = result.status(p);
        if last.kind == Some(Tab::Sites) && !last.name.is_empty() {
            value = format!("{} · {value}", last.name);
        }
        (last.path(), Some((value, color)))
    }
}

impl JetClash {
    pub(super) fn dashboard_reading(
        &self,
        probe: &Probe,
        p: Palette,
    ) -> (String, Option<(String, Rgba)>) {
        self.diagnostics.dashboard_reading(
            probe,
            self.test_path(),
            self.display_preferences().hide_public_ip,
            p,
        )
    }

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
            Probe::Media(name) => Diagnostic::Media(name),
            Probe::Sites(id) => Diagnostic::Sites(id, self.state.preferences.test_sites.clone()),
            other => return other,
        };
        Probe::Via(self.test_path(), test)
    }

    pub(super) fn tests_page(&mut self, p: Palette, width: f32, cx: &mut Context<Self>) -> Div {
        if self.diagnostics.managing_sites {
            return self.site_manager(p, cx);
        }
        let tab = self.diagnostics.tab;
        let path = self.test_path();
        let selected = self.diagnostics.choice;
        let mut choices = motion::track(p, "test-path", Some(selected as usize))
            .when(i18n::rtl(), |s| s.flex_row_reverse())
            .max_w_full()
            .flex_wrap()
            .h_auto()
            .min_h(px(40.));
        for (i, item) in [Choice::Auto, Choice::Direct, Choice::System, Choice::Mihomo]
            .into_iter()
            .enumerate()
        {
            choices = choices.child(
                segment(("path-choice", i), item.label(), selected == item, p).on_click(
                    cx.listener(move |this, _, _, cx| {
                        this.diagnostics.choice = item;
                        cx.notify();
                    }),
                ),
            );
        }
        let route_bar = flow().gap(px(8.)).flex_shrink_0()
            .child(icon(Icon::Branch, 16., p.dim))
            .child(text(t("Next test via"), 14., p.muted).max_w(px(170.)).truncate())
            .child(strong(route(path), 14., p.ink).min_w_0().flex_1().truncate())
            .child(tool("test-route", t("Route details"), Icon::Info, p)
                .on_click(cx.listener(move |this, _, w, cx| {
                    let body = match selected {
                        Choice::Auto => t("Auto uses Mihomo when running and connects directly otherwise."),
                        Choice::Direct => t("Ignores system and environment proxies. VPNs and OS routing can still affect the exit IP."),
                        Choice::System => t("Uses the manual system HTTP/HTTPS proxy, ignoring bypass lists. PAC, auto-discovery and SOCKS-only settings are unsupported. Tests fail if the proxy is unavailable."),
                        Choice::Mihomo => t("Uses only the local Mihomo mixed port. Tests fail if Mihomo is stopped."),
                    };
                    this.show_text(t("Test route").into(), format!("{}\n\n{body}", route(path)), w, cx);
                })));

        let mut tabs = motion::track(p, "diagnostics", Some(tab as usize))
            .when(i18n::rtl(), |s| s.flex_row_reverse())
            .max_w_full()
            .flex_wrap()
            .h_auto()
            .min_h(px(40.));
        for (i, item) in [Tab::Media, Tab::Sites, Tab::History]
            .into_iter()
            .enumerate()
        {
            tabs = tabs.child(
                segment(("test-tab", i), item.label(), item == tab, p).on_click(cx.listener(
                    move |this, _, _, cx| {
                        this.diagnostics.tab = item;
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
            let controls =
                controls.child(actions.when(!self.diagnostics.history.is_empty(), |s| {
                    s.child(
                        link("clear-tests", t("Clear history"), p).on_click(cx.listener(
                            |this, _, _, cx| {
                                this.diagnostics.history.clear();
                                cx.notify();
                            },
                        )),
                    )
                }));
            (controls, self.history_list(p, cx))
        } else {
            let keys = if tab == Tab::Sites {
                self.state
                    .preferences
                    .test_sites
                    .iter()
                    .map(|site| site.id.clone())
                    .collect::<Vec<_>>()
            } else {
                jetclash_diagnostics::services()
            };
            let batch = test_probe(tab, None);
            let busy = self.probing(&batch)
                || keys
                    .iter()
                    .any(|n| self.probing(&test_probe(tab, Some(n.clone()))));
            let controls = controls.child(
                actions
                    .when(tab == Tab::Sites && !busy, |s| {
                        s.child(
                            tool("edit-sites", t("Edit sites"), Icon::Edit, p)
                                .on_click(cx.listener(|this, _, w, cx| this.edit_sites(w, cx))),
                        )
                    })
                    .when(!keys.is_empty(), |s| {
                        if busy {
                            s.child(progress(p))
                        } else {
                            let label = format!("{} ({})", t("Test all"), keys.len());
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
            (controls, self.test_list(tab, keys, p, width, cx))
        };

        col()
            .flex_1()
            .min_h_0()
            .gap(px(12.))
            .child(
                card(p)
                    .flex_shrink_0()
                    .p(px(16.))
                    .gap(px(12.))
                    .child(route_bar)
                    .child(flow().child(choices))
                    .child(divider(p))
                    .child(self.address_row(p, cx)),
            )
            .child(controls)
            .child(card(p).flex_1().min_h_0().child(results))
    }

    fn address_row(&self, p: Palette, cx: &mut Context<Self>) -> Div {
        let busy = self.probing(&Probe::Ip);
        let last = self
            .diagnostics
            .latest
            .iter()
            .find(|r| r.kind.is_none() && r.path == self.test_path())
            .map(Arc::as_ref);
        let hide_ip = self.display_preferences().hide_public_ip;
        let result = last.map(|r| r.result.displayed(hide_ip));
        let hidden = matches!(result, Some(Outcome::HiddenAddress));
        let title = if (hidden || matches!(result, Some(Outcome::Address(_)))) && !busy {
            t("Last public IP")
        } else {
            t("Public IP")
        };
        let mut line = flow()
            .gap(px(6.))
            .min_w_0()
            .child(strong(title, 14., p.dim).max_w(px(172.)).truncate());
        let mut network = String::new();
        let detail = if busy {
            t("Looking up public IP…").into()
        } else if let Some(Outcome::Rejected(error)) = result {
            line = line.child(strong(t("Lookup failed"), 14., p.red).min_w_0().truncate());
            localized(error)
        } else if hidden {
            t("Public IP hidden").into()
        } else if let Some(Outcome::Address(info)) = result {
            let value = info.ip.clone();
            line = line
                .child(headline(value.clone(), p).min_w_0().truncate())
                .child(
                    tool("copy-ip", t("Copy IP"), Icon::Copy, p)
                        .on_click(cx.listener(move |this, _, _, cx| this.copy(value.clone(), cx))),
                );
            network = address_network(info);
            let location = address_location(info);
            let details = [location.as_str(), info.timezone.as_str()]
                .into_iter()
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join(" · ");
            if details.is_empty() && network.is_empty() {
                t("Location unavailable").into()
            } else {
                details
            }
        } else {
            t("Tries up to six HTTPS providers until one succeeds.").into()
        };
        flow()
            .gap(px(12.))
            .child(service_icon(Icon::World, p))
            .child(
                col()
                    .flex_1()
                    .min_w_0()
                    .child(line)
                    .when(!detail.is_empty(), |s| {
                        s.child(text(detail, 12., p.muted).truncate())
                    })
                    .when(!network.is_empty(), |s| {
                        s.child(text(network, 12., p.dim).truncate())
                    }),
            )
            .when(last.is_none() && !busy, |s| {
                let title = t("IP lookup providers");
                s.child(
                    tool("ip-providers", title, Icon::Info, p).on_click(cx.listener(
                        move |this, _, w, cx| {
                            this.show_text(
                                title.into(),
                                jetclash_diagnostics::IP_PROVIDERS.join("\n"),
                                w,
                                cx,
                            )
                        },
                    )),
                )
            })
            .when_some(last.filter(|_| !busy && !hidden), |s, reading| {
                let body = format!(
                    "{}\n{}\n{}\n{}",
                    reading.time,
                    reading.path(),
                    reading.result.status(p).0,
                    reading.result.detail()
                );
                s.child(
                    tool("ip-info", t("Last lookup"), Icon::Info, p).on_click(cx.listener(
                        move |this, _, w, cx| this.show_text(title.into(), body.clone(), w, cx),
                    )),
                )
            })
            .map(|s| {
                if busy {
                    s.child(progress(p))
                } else {
                    s.child(
                        action("test-ip", t("Check IP"), Some(Icon::Locate), false, p)
                            .on_click(cx.listener(|this, _, _, cx| this.probe(Probe::Ip, cx))),
                    )
                }
            })
    }

    fn test_list(
        &self,
        tab: Tab,
        keys: Vec<String>,
        p: Palette,
        width: f32,
        cx: &mut Context<Self>,
    ) -> Div {
        if keys.is_empty() {
            return empty(
                Icon::Globe,
                t("No sites"),
                t("Edit the site list to add a URL."),
                p,
            )
            .child(
                action("add-sites", t("Add sites"), Some(Icon::Plus), false, p)
                    .on_click(cx.listener(|this, _, w, cx| this.edit_sites(w, cx))),
            );
        }
        let matcher = self.matcher(cx);
        let batch = self.probing(&test_probe(tab, None));
        let columns = if tab == Tab::Sites {
            1
        } else if width >= 1260. {
            3
        } else if width >= 840. {
            2
        } else {
            1
        };
        let mut rows = Vec::new();
        for (i, key) in keys.into_iter().enumerate() {
            let probe = test_probe(tab, Some(key.clone()));
            let busy = batch || self.probing(&probe);
            let (title, site_url) = if tab == Tab::Sites {
                let Some(site) = self
                    .state
                    .preferences
                    .test_sites
                    .iter()
                    .find(|s| s.id == key)
                else {
                    continue;
                };
                (site.name.as_str(), Some(&site.url))
            } else {
                (service_name(&key), None)
            };
            let destination = site_url
                .map(|url| url.split(['?', '#']).next().unwrap_or_default())
                .unwrap_or_default();
            let last = self.diagnostics.latest.iter().find(|r| {
                r.kind == Some(tab)
                    && r.key == key
                    && r.path == self.test_path()
                    && r.site_url.as_ref() == site_url
            });
            let result = last.map(|r| &r.result);
            let (label, color) = result
                .map(|v| v.status(p))
                .unwrap_or_else(|| (t("Untested").into(), p.muted));
            let detail = result.map(Outcome::detail).unwrap_or_default();
            if ![title, destination, &label, &detail]
                .iter()
                .any(|v| matcher.matches(v))
                && !(tab == Tab::Media && matcher.matches(&key))
            {
                continue;
            }
            let subtitle = if tab == Tab::Sites
                && !matches!(result, Some(Outcome::Failed(_) | Outcome::Rejected(_)))
            {
                destination
            } else {
                &detail
            };
            let mut item = flow()
                .flex_1()
                .min_w_0()
                .gap(px(12.))
                .px(px(16.))
                .h(px(60.))
                .hover(move |s| s.bg(p.soft))
                .child(service_icon(glyph(Some(tab), title), p))
                .child(
                    col()
                        .flex_1()
                        .min_w_0()
                        .child(strong(title.to_owned(), 14., p.ink).truncate())
                        .when(!subtitle.is_empty(), |s| {
                            s.child(text(subtitle.to_owned(), 12., p.muted).truncate())
                        }),
                );
            if busy {
                item = item.child(progress(p));
            } else {
                if result.is_some() {
                    let heading = title.to_owned();
                    let stamp = last
                        .map(|r| format!("\n{}\n{}", r.time, r.path()))
                        .unwrap_or_default();
                    let address = site_url.map(|url| format!("\n{url}")).unwrap_or_default();
                    let body = format!("{label}\n{detail}{stamp}{address}");
                    item = item.child(
                        p.hit(("test-detail", i), t("Show result"))
                            .when(i18n::rtl(), |s| s.flex_row_reverse())
                            .max_w(px(160.))
                            .gap(px(4.))
                            .h(px(32.))
                            .rounded(px(p.radius.sm))
                            .hover(move |s| s.bg(p.soft))
                            .child(strong(label, 12., color).min_w_0().truncate())
                            .child(icon(Icon::Info, 14., p.muted))
                            .on_click(cx.listener(move |this, _, w, cx| {
                                this.show_text(heading.clone(), body.clone(), w, cx)
                            })),
                    );
                } else {
                    item = item.child(text(label, 12., color));
                }
                item = item.child(
                    tool(
                        ("run-test", i),
                        format!("{} {title}", t("Test")),
                        if result.is_some() {
                            Icon::Refresh
                        } else {
                            Icon::Play
                        },
                        p,
                    )
                    .bg(p.surface_alt)
                    .on_click(cx.listener(move |this, _, _, cx| this.probe(probe.clone(), cx))),
                );
            }
            rows.push(item);
        }
        if rows.is_empty() {
            return no_matches(p);
        }
        let mut list = scroll(("test-list", tab as usize)).gap_0();
        let mut items = rows.into_iter();
        while let Some(first) = items.next() {
            let mut line = flow()
                .flex_shrink_0()
                .border_b_1()
                .border_color(p.line)
                .child(first);
            for _ in 1..columns {
                line = line.child(items.next().unwrap_or_else(|| spacer().px(px(16.))));
            }
            list = list.child(line);
        }
        col().flex_1().min_h_0().child(list)
    }

    fn history_list(&self, p: Palette, cx: &mut Context<Self>) -> Div {
        if self.diagnostics.history.is_empty() {
            return empty(
                Icon::History,
                t("No test history"),
                t("The last 200 results from this session will appear here."),
                p,
            );
        }
        let matcher = self.matcher(cx);
        let mut list = scroll("test-history").gap_0();
        let hide_ip = self.display_preferences().hide_public_ip;
        let mut found = false;
        for (i, reading) in self.diagnostics.history.iter().enumerate() {
            let title = match reading.kind {
                None => t("Public IP"),
                Some(tab) if reading.name.is_empty() => tab.label(),
                Some(Tab::Media) => service_name(&reading.name),
                _ => &reading.name,
            }
            .to_owned();
            let result = reading.result.displayed(hide_ip);
            let (status, color) = result.status(p);
            let detail = result.detail();
            let path = reading.path();
            if ![&title, &status, &detail, &path, &reading.time]
                .iter()
                .any(|s| matcher.matches(s))
            {
                continue;
            }
            found = true;
            let address = reading
                .site_url
                .as_ref()
                .map(|url| format!("\n{url}"))
                .unwrap_or_default();
            let body = format!("{}\n{path}{address}\n\n{status}\n{detail}", reading.time);
            list = list.child(
                p.hit(("history-entry", i), title.clone())
                    .when(i18n::rtl(), |s| s.flex_row_reverse().text_right())
                    .h(px(60.))
                    .flex_shrink_0()
                    .gap(px(12.))
                    .px(px(16.))
                    .border_b_1()
                    .border_color(p.line)
                    .hover(move |s| s.bg(p.soft))
                    .child(service_icon(glyph(reading.kind, &reading.name), p))
                    .child(
                        col()
                            .flex_1()
                            .min_w_0()
                            .child(strong(title.clone(), 14., p.ink).truncate())
                            .child(
                                text(format!("{} · {path}", reading.time), 12., p.muted).truncate(),
                            ),
                    )
                    .child(strong(status, 14., color).max_w(px(230.)).truncate())
                    .child(icon(
                        if i18n::rtl() { Icon::Left } else { Icon::Right },
                        14.,
                        p.muted,
                    ))
                    .on_click(cx.listener(move |this, _, w, cx| {
                        this.show_text(title.clone(), body.clone(), w, cx)
                    })),
            );
        }
        if found {
            col().flex_1().min_h_0().child(list)
        } else {
            no_matches(p)
        }
    }
}

fn test_probe(tab: Tab, name: Option<String>) -> Probe {
    match tab {
        Tab::Media => Probe::Media(name),
        Tab::Sites => Probe::Sites(name),
        Tab::History => unreachable!("History is read-only"),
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
    fn hidden_ip_redacts_card_tooltip_inputs_and_history_without_losing_results() {
        let prefs = super::Preferences::default();
        assert!(!prefs.hide_public_ip);
        let p = super::Palette::new(&prefs, gpui::WindowAppearance::Light);
        let mut state = Diagnostics::default();
        let path = TestPath::System;
        for (ticket, ip) in [(1, "192.0.2.1"), (2, "2001:db8::1")] {
            state.stage(Event::Ip(IpInfo {
                ip: ip.into(),
                country_code: "JP".into(),
                city: "Tokyo".into(),
                isp: "Example ISP".into(),
                ..Default::default()
            }));
            state.finish(ticket, path, &Diagnostic::Ip, None);
            let (detail, status) = state.dashboard_reading(&Probe::Ip, path, true, p);
            assert_eq!(detail, super::route(path));
            assert_eq!(status.unwrap().0, super::t("Public IP hidden"));
            let (detail, status) = state.dashboard_reading(&Probe::Ip, path, false, p);
            assert_eq!(detail, "Tokyo · Example ISP");
            assert!(status.unwrap().0.ends_with(ip));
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
            "Japan Kanto · JP · Tokyo",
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
