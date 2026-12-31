//! The overview reads the same snapshots as the tray, proxy list and inspector.
//! Only an explicit click starts a latency probe.
mod chart;
mod diagnostics;
pub(super) mod members;
#[cfg(test)]
mod route_tests;
mod traffic;

use super::*;
use gpui_kit::{base::TestSupportExt, component::tooltip::Tooltip};
use jetclash::display::{bytes, traffic};
use std::{
    cell::{Cell, RefCell},
    rc::Rc,
    sync::{Arc, Weak},
};

pub(super) struct Dashboard {
    selection: HashMap<Uuid, String>,
    ranking: RefCell<Option<Ranking>>,
    level: Option<members::Level>,
    seconds: u64,
    statistics: traffic::Statistics,
    displayed_uptime: Cell<Option<u64>>,
    bounds: Rc<Cell<Bounds<Pixels>>>,
    cursor: Option<f32>,
}

impl Default for Dashboard {
    fn default() -> Self {
        Self {
            selection: HashMap::new(),
            ranking: RefCell::default(),
            level: None,
            seconds: 60,
            statistics: Default::default(),
            displayed_uptime: Cell::default(),
            bounds: Default::default(),
            cursor: None,
        }
    }
}

struct Ranking {
    groups: Weak<Vec<Group>>,
    targets: Option<Weak<[String]>>,
    indices: Rc<[usize]>,
}

fn rule_indices(groups: &[Group], targets: Option<&[String]>) -> Rc<[usize]> {
    let visible = groups
        .iter()
        .enumerate()
        .filter(|(_, g)| !g.hidden && !g.now.is_empty());
    let Some(targets) = targets else {
        return visible
            .filter(|(_, g)| g.name != "GLOBAL")
            .map(|(i, _)| i)
            .collect();
    };
    if targets.is_empty() {
        return Rc::default();
    }
    // Runtime already ranks distinct policy names. Intersect with the live
    // snapshot in that order; a direct/node-only policy has no group to show.
    let mut by_name: HashMap<_, _> = visible.map(|(i, g)| (g.name.as_str(), i)).collect();
    targets
        .iter()
        .filter_map(|name| by_name.remove(name.as_str()))
        .collect()
}

impl Dashboard {
    pub(super) fn leave_chart(&mut self) {
        self.cursor = None;
        self.statistics.confirming_clear = false;
        self.invalidate_statistics();
    }

    pub(super) fn invalidate_statistics(&mut self) {
        self.statistics.invalidate();
    }

    fn rule_groups<'a>(
        &self,
        groups: &'a Arc<Vec<Group>>,
        targets: Option<&Arc<[String]>>,
    ) -> impl ExactSizeIterator<Item = &'a Group> + Clone + use<'a> {
        // Weak keys prevent address reuse and are detached by Arc::make_mut.
        // Share just the indices so menu iterators never hold a RefCell borrow.
        let mut cache = self.ranking.borrow_mut();
        let indices = if let Some(rank) = cache.as_ref()
            && rank.groups.ptr_eq(&Arc::downgrade(groups))
            && match (&rank.targets, targets) {
                (None, None) => true,
                (Some(old), Some(new)) => old.ptr_eq(&Arc::downgrade(new)),
                _ => false,
            } {
            rank.indices.clone()
        } else {
            let indices = rule_indices(groups, targets.map(Arc::as_ref));
            *cache = Some(Ranking {
                groups: Arc::downgrade(groups),
                targets: targets.map(Arc::downgrade),
                indices: indices.clone(),
            });
            indices
        };
        (0..indices.len()).map(move |i| &groups[indices[i]])
    }

    pub(super) fn retain_profiles(&mut self, ids: impl Iterator<Item = Uuid>) {
        if self.selection.is_empty() && self.level.is_none() {
            return;
        }
        let live: HashSet<_> = ids.collect();
        self.selection.retain(|id, _| live.contains(id));
        if self
            .level
            .as_ref()
            .is_some_and(|l| !live.contains(&l.profile))
        {
            self.level = None;
        }
    }

    fn route<'a>(
        &self,
        profile: Uuid,
        mode: Mode,
        groups: &'a Arc<Vec<Group>>,
        fallback: Option<&str>,
        targets: Option<&Arc<[String]>>,
    ) -> (Option<&'a Group>, bool) {
        match mode {
            Mode::Direct => return (None, false),
            Mode::Global => {
                return (
                    groups
                        .iter()
                        .find(|g| !g.hidden && !g.now.is_empty() && g.name == "GLOBAL"),
                    false,
                );
            }
            Mode::Rule => {}
        }
        let mut candidates = self.rule_groups(groups, targets);
        let find = |name: &str| candidates.clone().find(|g| g.name == name);
        let mut current = self.selection.get(&profile).and_then(|name| find(name));
        if current.is_none() && targets.is_none() {
            current = fallback
                .and_then(find)
                .or_else(|| candidates.clone().find(|g| g.selectable));
        }
        let multiple = candidates.len() > 1;
        (current.or_else(|| candidates.next()), multiple)
    }
}

pub(super) fn core_warning(core: &CoreStatus) -> Option<&'static str> {
    if core.recovery {
        Some(t("Proxy recovery needed"))
    } else if tun::unknown(core) {
        Some(tun::unknown_label())
    } else if core.control_unavailable {
        Some(t("Cannot confirm core status"))
    } else {
        None
    }
}

fn uptime(core: &CoreStatus, now: Instant) -> Option<u64> {
    if !core.running || core_warning(core).is_some() {
        return None;
    }
    Some(now.checked_duration_since(core.started_at?)?.as_secs())
}

fn clock(s: u64) -> String {
    format!("{:02}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60)
}

fn value(n: u64) -> String {
    if n == 0 { "0 B".into() } else { bytes(n) }
}

fn speed(n: u64) -> (String, String) {
    let (number, unit) = traffic(n);
    (
        if n == 0 { "0".into() } else { number },
        format!("{unit}/s"),
    )
}

fn tun_scope(core: &CoreStatus) -> Option<(&'static str, &'static str)> {
    if tun::unknown(core) {
        return Some((tun::unknown_label(), tun::unknown_hint(core)));
    }
    tun::active(core).then(|| {
        (
            if core.system {
                t("System proxy set by JetClash")
            } else {
                t("TUN mode")
            },
            t("Core reports TUN enabled. Routing is unverified."),
        )
    })
}

impl JetClash {
    // Process health and traffic capture are independent. In particular, on a
    // fresh install a running core has not changed the user's routing.
    fn network_scope(core: &CoreStatus, pac: bool) -> (&'static str, &'static str) {
        if core.recovery {
            return (
                t("Proxy recovery needed"),
                t("Restore the original proxy settings after the last exit."),
            );
        }
        if (tun::unknown(core) || core.usable_port().is_some())
            && let Some(scope) = tun_scope(core)
        {
            return scope;
        }
        if !core.running {
            return (
                t("Local proxy offline"),
                t("Start the core to use your local proxy."),
            );
        }
        if core.usable_port().is_none() {
            return (
                t("Cannot confirm core status"),
                t("Stop the current core first"),
            );
        }
        // The lease records our last write. Other apps or a network change
        // can alter the effective OS settings without releasing the lease.
        if core.system {
            (
                if pac {
                    t("PAC set by JetClash")
                } else {
                    t("System proxy set by JetClash")
                },
                t("Check the current system proxy in Settings → Network."),
            )
        } else {
            (
                t("Local proxy ready"),
                t("Copy the address below to set up HTTP or SOCKS5 in your app."),
            )
        }
    }

    fn overview_heading(&self, p: Palette, short: bool, charts: bool, cx: &Context<Self>) -> Div {
        let (title, detail) = Self::network_scope(&self.core, self.state.network.pac);
        let mut line = row()
            .gap(px(12.))
            .flex_shrink_0()
            .when(i18n::rtl(), |s| s.flex_row_reverse())
            .child(
                col()
                    .flex_1()
                    .min_w_0()
                    .gap(px(4.))
                    .when(i18n::rtl(), |s| s.items_end().text_right())
                    .child(headline(title, p).truncate())
                    .when(!short, |s| s.child(text(detail, 14., p.muted).truncate())),
            );
        if charts {
            line = line.child(self.overview_chart_controls(p, cx));
        }
        line = line.child(
            tool(
                "overview-layout",
                t("Overview and sidebar layout"),
                Icon::Home,
                p,
            )
            .on_click(cx.listener(|app, _, w, cx| app.setting("layout", w, cx))),
        );
        if self.core.recovery {
            line = line.child(
                action(
                    "proxy-recovery",
                    t("Restore settings"),
                    Some(Icon::History),
                    true,
                    p,
                )
                .on_click(cx.listener(|app, _, w, cx| app.setting("recover", w, cx))),
            );
        } else {
            line = line.child(
                action(
                    "new-profile",
                    t("Import profile"),
                    Some(Icon::Plus),
                    false,
                    p,
                )
                .on_click(cx.listener(|app, _, w, cx| app.import_dialog(None, w, cx))),
            );
        }
        line
    }

    pub(super) fn route(&self) -> Option<&Group> {
        self.home_route().0
    }

    fn home_route(&self) -> (Option<&Group>, bool) {
        if self.core.usable_port().is_none() {
            return (None, false);
        }
        self.home.route(
            self.state.active,
            self.state.network.mode,
            &self.groups,
            self.core.fallback.as_deref(),
            self.core.rule_targets.as_ref(),
        )
    }

    pub(super) fn home_groups(&self) -> impl Iterator<Item = &Group> {
        (self.core.usable_port().is_some() && self.state.network.mode == Mode::Rule)
            .then(|| {
                self.home
                    .rule_groups(&self.groups, self.core.rule_targets.as_ref())
            })
            .into_iter()
            .flatten()
    }

    pub(super) fn show_home_group(&mut self, profile: Uuid, name: &str) {
        if profile == self.state.active && self.home_groups().any(|g| g.name == name) {
            self.home.level = None;
            self.home.selection.insert(profile, name.to_owned());
        }
    }

    pub(super) fn dashboard(
        &self,
        p: Palette,
        width: f32,
        height: f32,
        short: bool,
        w: &Window,
        cx: &Context<Self>,
    ) -> Div {
        let prefs = self.display_preferences();
        let visible = |id| !prefs.hidden_cards.iter().any(|value| value == id);
        let show_proxy = visible("proxy");
        let show_profile = visible("profiles");
        let show_graph = prefs.show_graph && visible("traffic");
        let diagnostics = [prefs.home_ip, prefs.home_sites, prefs.home_system];
        let extra = diagnostics.contains(&true);
        let short = short || (extra && height < 820.);
        let gap = 12.;
        let control_width = ((width - 2. * gap) / 3.).clamp(244., 416.);
        let mut body = col().flex_1().min_h_0().gap(px(gap)).child(
            self.overview_heading(p, short, visible("overview") || show_graph, cx)
                .when(!short, |s| s.mb(px(4.))),
        );
        if visible("overview") {
            body =
                body.child(
                    self.summary(p, width, short, cx)
                        .h(px(if short { 96. } else { 136. })),
                );
        }
        if show_graph {
            let plot_width = width - control_width - gap;
            body = body.child(
                row()
                    .flex_1()
                    .min_h_0()
                    .gap(px(gap))
                    .when(i18n::rtl(), |s| s.flex_row_reverse())
                    .child(self.rate_chart(plot_width, short, p, cx, None))
                    .child(
                        self.controls(p, short, false, cx)
                            .w(px(control_width))
                            .h_full(),
                    ),
            );
        } else {
            body = body.child(self.controls(p, short, true, cx));
        }
        if show_proxy || show_profile {
            body = body.child(
                row()
                    .gap(px(gap))
                    .h(px(if short {
                        72.
                    } else {
                        (height * 0.124).clamp(84., 108.)
                    }))
                    .flex_shrink_0()
                    .when(i18n::rtl(), |s| s.flex_row_reverse())
                    .when(show_proxy, |s| s.child(self.proxy_tile(p, short, cx)))
                    .when(show_profile, |s| s.child(self.profile_tile(p, short, cx))),
            );
        }
        if extra {
            body = body.child(
                self.diagnostic_cards(diagnostics, width, short, p, w, cx)
                    .h(px(if short { 92. } else { 108. })),
            );
            // Keep all controls usable even at the 820 × 560 minimum size.
            if height < 656. && show_graph && visible("overview") && (show_proxy || show_profile) {
                return col().flex_1().min_h_0().child(
                    col()
                        .id("overview-scroll")
                        .size_full()
                        .overflow_y_scroll()
                        .child(body.min_h(px(556.)).flex_shrink_0()),
                );
            }
        }
        body
    }

    fn summary(&self, p: Palette, width: f32, short: bool, cx: &Context<Self>) -> Div {
        use chart::Signal;
        let live = self.metrics.live();
        let small = width < 740.;
        let samples: Rc<[_]> = self.metrics.series(60, 60).into();
        let observed = self.core.running && !samples.is_empty();
        let metric = |glyph,
                      label: &'static str,
                      signal: Signal,
                      (number, unit): (String, String),
                      detail: String| {
            let color = signal.color(p);
            let inset = if short || small { 12. } else { 16. };
            col()
                .size_full()
                .justify_between()
                .min_w_0()
                .relative()
                .p(px(inset))
                .when(observed && samples.len() > 1, |s| {
                    s.child(
                        chart::sparkline(
                            samples.clone(),
                            signal,
                            color,
                            short,
                            self.display_preferences().overview_chart,
                        )
                        .when(small, |d| d.w(relative(0.36))),
                    )
                })
                .child(
                    row()
                        .gap(px(8.))
                        .when(i18n::rtl(), |r| r.flex_row_reverse())
                        .child(icon_plate(glyph, color, p).when(short, |s| s.size(px(24.))))
                        .child(
                            text(label, 14., p.muted)
                                .font_weight(FontWeight::MEDIUM)
                                .min_w_0()
                                .truncate(),
                        ),
                )
                .child(
                    col()
                        .gap(px(if short { 0. } else { 4. }))
                        .when(i18n::rtl(), |s| s.items_end())
                        .child(
                            row()
                                .gap(px(5.))
                                .items_baseline()
                                .child(
                                    strong(
                                        if observed { number } else { "—".into() },
                                        if short { 20. } else { 24. },
                                        if observed && !matches!(signal, Signal::Connections) {
                                            color
                                        } else {
                                            p.ink
                                        },
                                    )
                                    .whitespace_nowrap(),
                                )
                                .when(observed && !unit.is_empty(), |s| {
                                    s.child(text(unit, 14., p.dim).whitespace_nowrap())
                                }),
                        )
                        .when(observed, |s| {
                            s.child(
                                text(detail, 12., p.muted)
                                    .max_w(relative(if small { 0.67 } else { 0.53 }))
                                    .truncate(),
                            )
                        }),
                )
        };
        let surface = || card(p).h_full().flex_1();
        let total = |n| format!("{} {}", t("Total"), value(n));
        let details = live
            .memory
            .filter(|n| *n > 0 && self.display_preferences().show_memory)
            .map(|n| format!("{} {}", t("Memory"), value(n)))
            .unwrap_or_else(|| format!("{} {}", t("Closed"), self.metrics.history.len()));
        row()
            .flex_shrink_0()
            .gap(px(12.))
            .when(i18n::rtl(), |r| r.flex_row_reverse())
            .child(surface().child(metric(
                Icon::ArrowDown,
                t("Download speed"),
                Signal::Download,
                speed(self.metrics.down),
                total(live.download),
            )))
            .child(surface().child(metric(
                Icon::ArrowUp,
                t("Upload speed"),
                Signal::Upload,
                speed(self.metrics.up),
                total(live.upload),
            )))
            .child(
                surface().child(
                    p.hit("live-count", t("View connections"))
                        .size_full()
                        .rounded(px(p.radius.card))
                        .hover(move |s| s.bg(p.hover))
                        .child(metric(
                            Icon::Pulse,
                            t("Active connections"),
                            Signal::Connections,
                            (live.items.len().to_string(), String::new()),
                            details,
                        ))
                        .on_click(
                            cx.listener(|app, _, w, cx| app.navigate(Watch::Connections, w, cx)),
                        ),
                ),
            )
    }

    fn controls(&self, p: Palette, short: bool, horizontal: bool, cx: &Context<Self>) -> Div {
        let core = &self.core;
        let net = &self.state.network;
        let busy = !self.pending.is_empty();
        let toggle = |id: &'static str,
                      label: &'static str,
                      glyph,
                      on: bool,
                      detail: String,
                      hint: &'static str| {
            p.hit(id, label)
                .role(Role::Switch)
                .aria_toggled(on.into())
                .tooltip(move |w, cx| Tooltip::new(hint).build(w, cx))
                .gap(px(8.))
                .px(px(4.))
                .rounded(px(p.radius.row))
                .min_w_0()
                .when(i18n::rtl(), |s| s.flex_row_reverse())
                .when(horizontal, |s| s.h(px(62.)).flex_1())
                .when(!horizontal, |s| {
                    s.w_full().flex_1().min_h(px(45.)).max_h(px(88.))
                })
                .when(busy, |s| s.opacity(0.6).tab_stop(false).cursor_default())
                .when(!busy, |s| s.hover(move |s| s.bg(p.soft)))
                .child(
                    icon_plate(glyph, if on { p.blue } else { p.ink }, p)
                        .when(short || horizontal, |s| s.size(px(26.))),
                )
                .child(
                    col()
                        .min_w_0()
                        .flex_1()
                        .gap(px(2.))
                        .when(i18n::rtl(), |s| s.items_end())
                        .child(
                            text(label, 14., p.ink)
                                .font_weight(FontWeight::MEDIUM)
                                .truncate(),
                        )
                        .when(!short || horizontal, |s| {
                            s.child(text(detail, 12., p.muted).truncate())
                        }),
                )
                .child(switch(on, p))
        };
        let proxy = if core.recovery {
            p.hit("system-proxy", t("Restore settings"))
                .min_h(px(46.))
                .when(!horizontal, |s| s.w_full().max_h(px(56.)))
                .when(horizontal, |s| s.h(px(62.)))
                .flex_1()
                .min_w_0()
                .px(px(10.))
                .rounded(px(p.radius.row))
                .gap(px(9.))
                .when(i18n::rtl(), |s| s.flex_row_reverse())
                .bg(p.amber.alpha(0.10))
                .border_1()
                .border_color(p.amber.alpha(0.24))
                .child(
                    center()
                        .size(px(if short || horizontal { 26. } else { 30. }))
                        .flex_shrink_0()
                        .rounded(px(p.radius.icon))
                        .bg(p.amber.alpha(0.16))
                        .child(icon(Icon::Warning, 16., p.amber)),
                )
                .child(
                    col()
                        .min_w_0()
                        .flex_1()
                        .gap(px(1.))
                        .when(i18n::rtl(), |s| s.items_end())
                        .child(
                            strong(t("Restore system proxy"), 13., p.ink)
                                .truncate()
                                .when(i18n::rtl(), |s| s.text_right()),
                        )
                        .when(!short || horizontal, |s| {
                            s.child(
                                text(t("Proxy recovery needed"), 11., p.amber)
                                    .truncate()
                                    .when(i18n::rtl(), |s| s.text_right()),
                            )
                        }),
                )
                .child(chevron(p))
                .when(busy, |s| s.opacity(0.6).tab_stop(false).cursor_default())
                .when(!busy, |s| {
                    s.hover(move |s| s.bg(p.amber.alpha(0.17)).border_color(p.amber.alpha(0.38)))
                        .on_click(cx.listener(|app, _, w, cx| app.setting("recover", w, cx)))
                })
        } else {
            toggle(
                "system-proxy",
                t("System proxy"),
                Icon::Globe,
                core.system,
                if net.pac {
                    "PAC".into()
                } else {
                    t("Manual").into()
                },
                t("Applies to apps that use the system proxy."),
            )
            .when(!busy, |s| {
                s.on_click(cx.listener(|app, _, w, cx| app.setting("system", w, cx)))
            })
        };
        let tun = if tun::unknown(core) {
            let hint = self.tun_hint();
            p.hit("retry-tun", tun::retry_label())
                .min_h(px(45.))
                .when(!horizontal, |s| s.max_h(px(56.)))
                .flex_1()
                .min_w_0()
                .px(px(8.))
                .rounded(px(p.radius.row))
                .gap(px(7.))
                .when(i18n::rtl(), |s| s.flex_row_reverse())
                .bg(p.amber.alpha(0.11))
                .tooltip(move |w, cx| Tooltip::new(hint).build(w, cx))
                .child(icon(Icon::Warning, 18., p.amber))
                .child(
                    strong(tun::retry_label(), 13., p.ink)
                        .min_w_0()
                        .flex_1()
                        .line_height(px(17.))
                        .whitespace_normal()
                        .when(i18n::rtl(), |s| s.text_right()),
                )
                .child(chevron(p))
                .when(busy, |s| s.opacity(0.6).tab_stop(false).cursor_default())
                .when(!busy, |s| {
                    s.hover(move |s| s.bg(p.amber.alpha(0.18)))
                        .on_click(cx.listener(|app, _, w, cx| app.retry_tun_cleanup(w, cx)))
                })
        } else {
            toggle(
                "toggle-tun",
                self.tun_service
                    .switching_label()
                    .unwrap_or_else(|| t("TUN mode")),
                if self.tun_service.busy() {
                    Icon::Clock
                } else {
                    Icon::Shield
                },
                tun::active(core),
                if self.tun_service.busy() && self.tun_service.switching_label().is_none() {
                    t("Working").into()
                } else if !tun::MANAGED {
                    t("Unavailable").into()
                } else {
                    net.tun_stack.to_uppercase()
                },
                self.tun_hint(),
            )
            .when(!busy, |s| {
                s.on_click(cx.listener(|app, _, w, cx| app.toggle_tun(w, cx)))
            })
        };
        let modes = col()
            .min_w_0()
            .gap(px(8.))
            .px(px(4.))
            .when(horizontal, |s| s.flex_1())
            .when(!short && !horizontal, |s| {
                s.child(
                    text(t("Proxy mode"), 14., p.muted)
                        .font_weight(FontWeight::MEDIUM)
                        .when(i18n::rtl(), |s| s.text_right()),
                )
            })
            .child(self.mode_switch(p, cx));
        let title = row()
            .gap(px(8.))
            .px(px(4.))
            .flex_shrink_0()
            .when(i18n::rtl(), |s| s.flex_row_reverse())
            .child(headline(t("Proxy controls"), p).min_w_0().truncate())
            .child(spacer())
            .child(
                tool("network-settings", t("Network"), Icon::Settings, p)
                    .on_click(cx.listener(|app, _, w, cx| app.network_settings(w, cx))),
            );
        let frame = card(p)
            .px(px(if short { 8. } else { 12. }))
            .pt(px(if short { 8. } else { 12. }))
            .pb(px(if short { 12. } else { 16. }))
            .child(title);
        if horizontal {
            return frame.child(
                row()
                    .when(i18n::rtl(), |s| s.flex_row_reverse())
                    .gap(px(12.))
                    .child(proxy)
                    .child(tun)
                    .child(modes),
            );
        }
        frame
            .justify_between()
            .child(proxy)
            .child(divider(p))
            .child(tun)
            .child(divider(p).mb(px(if short { 9. } else { 12. })))
            .child(modes)
    }

    fn proxy_tile(&self, p: Palette, short: bool, cx: &Context<Self>) -> Div {
        let (current, choose_group) = self.home_route();
        let chain = current
            .map(|g| members::path(g, &self.groups))
            .unwrap_or_default();
        let nested = chain.len() > 1;
        if nested && let Some(browser) = self.member_browser(&chain, short, p, cx) {
            return browser;
        }
        let displayed = chain.last().copied();
        let name = if !self.core.running && tun::unknown(&self.core) {
            t("Unavailable")
        } else if !self.core.running {
            t("Core stopped")
        } else if self.state.network.mode == Mode::Direct {
            t("Direct mode")
        } else {
            displayed
                .map(|g| {
                    if members::pool(&g.kind) {
                        g.kind.as_str()
                    } else {
                        g.now.as_str()
                    }
                })
                .unwrap_or(t("Follow rules"))
        };
        let caption = if let Some(g) = current {
            format!("{}  ·  {}", t("Current proxy"), g.name)
        } else if self.state.network.mode == Mode::Rule {
            t("Proxy groups").to_string()
        } else {
            t("Current proxy").to_string()
        };
        let switch = if current.is_some_and(|g| g.selectable && !g.nodes.is_empty()) {
            t("Switch proxy")
        } else {
            t("Proxies")
        };
        let mut body = row()
            .size_full()
            .when(i18n::rtl(), |s| s.flex_row_reverse());
        if let Some(g) = current.filter(|_| choose_group || nested) {
            let choose = t("Choose proxy group");
            let hint = format!("{choose} · {}", g.name);
            let title = if nested {
                chain
                    .iter()
                    .map(|g| g.name.as_str())
                    .collect::<Vec<_>>()
                    .join(if i18n::rtl() { " ‹ " } else { " › " })
            } else {
                g.name.clone()
            };
            let inner_radius = (p.radius.card - 8.).max(p.radius.row);
            body =
                body.px(px(10.))
                    .py(px(if short { 4. } else { 6. }))
                    .gap(px(6.))
                    .when(choose_group, |s| {
                        s.child(
                            tool("quick-groups", hint, Icon::List, p)
                                .on_click(cx.listener(|app, _, w, cx| app.quick_groups(w, cx))),
                        )
                    })
                    .child(
                        p.hit("quick-switch", switch)
                            .flex_1()
                            .min_w_0()
                            .h_full()
                            .px(px(10.))
                            .gap(px(6.))
                            .rounded(px(inner_radius))
                            .when(i18n::rtl(), |s| s.flex_row_reverse())
                            .hover(move |s| s.bg(p.soft))
                            .when(nested, |s| {
                                let detail = format!("{} · {title}: {name}", t("Current member"));
                                s.tooltip(move |w, cx| Tooltip::new(detail.clone()).build(w, cx))
                            })
                            .child(tile_text(title, name, short, p))
                            .child(chevron(p))
                            .on_click(cx.listener(|app, _, w, cx| app.quick(w, cx))),
                    )
                    .when(nested, |s| {
                        let level = members::Level::new(self, &chain);
                        s.child(
                            tool("quick-members", t("View nested groups"), Icon::Network, p)
                                .on_click(cx.listener(move |app, _, _, cx| {
                                    if level.live(app).is_some() {
                                        app.home.level = Some(level.clone());
                                        cx.notify();
                                    }
                                })),
                        )
                    });
        } else {
            body = body.child(
                tile("quick-switch", switch, Icon::World, short, p)
                    .flex_1()
                    .min_w_0()
                    .child(tile_text(caption, name, short, p))
                    .child(chevron(p))
                    .on_click(cx.listener(|app, _, w, cx| app.quick(w, cx))),
            );
        }
        if let Some(g) = displayed.filter(|g| !members::pool(&g.kind))
            && let Some(node) = g
                .nodes
                .iter()
                .find(|n| n.name == g.now && !n.kind.is_empty())
        {
            let (label, color) = latency(self.delay_for(g, node), p);
            let marker = self.delay_marker(g, node);
            let detail = self.delay_detail(
                g,
                node,
                format!("{} · {label}", t("Test current proxy latency")),
            );
            let reading = text(label, 12., color).min_w_0().truncate();
            if self.testing {
                body = body.child(
                    row()
                        .id("current-proxy-reading")
                        .test_support()
                        .role(Role::Status)
                        .aria_label(detail.clone())
                        .tooltip(move |w, cx| Tooltip::new(detail.clone()).build(w, cx))
                        .when(i18n::rtl(), |s| s.flex_row_reverse())
                        .max_w(px(92.))
                        .h(px(32.))
                        .px(px(8.))
                        .gap(px(4.))
                        .when_some(marker, |s, glyph| s.child(icon(glyph, 15., p.blue)))
                        .child(reading),
                );
            } else {
                let target = jetclash::worker::DelayTarget::new(&self.state, g);
                let profile = self.state.active;
                let group = g.name.clone();
                let proxy = node.name.clone();
                body = body.child(
                    p.hit("current-proxy-delay", detail.clone())
                        .tooltip(move |w, cx| Tooltip::new(detail.clone()).build(w, cx))
                        .when(i18n::rtl(), |s| s.flex_row_reverse())
                        .max_w(px(92.))
                        .h(px(32.))
                        .px(px(8.))
                        .gap(px(4.))
                        .rounded(px(p.radius.pill))
                        .hover(move |s| s.bg(p.soft))
                        .child(icon(marker.unwrap_or(Icon::Bolt), 15., p.blue))
                        .child(reading)
                        .on_click(cx.listener(move |app, _, _, cx| {
                            if !app.testing
                                && app.state.active == profile
                                && app.route().is_some_and(|root| {
                                    members::path(root, &app.groups)
                                        .last()
                                        .is_some_and(|g| g.name == group && g.now == proxy)
                                })
                            {
                                app.send(Command::Delay(target.clone(), vec![proxy.clone()]), cx);
                            }
                        })),
                );
            }
        }
        card(p).flex_1().h_full().child(body)
    }

    fn profile_tile(&self, p: Palette, short: bool, cx: &Context<Self>) -> Div {
        let profile = self.state.active();
        let remote = profile.source.as_ref();
        let quota = remote
            .and_then(|s| s.usage.as_ref())
            .filter(|u| u.total > 0);
        let caption = match quota {
            Some(usage) => format!(
                "{}  ·  {} / {}",
                t("current::Profile"),
                value(usage.download.saturating_add(usage.upload)),
                value(usage.total)
            ),
            None if remote.is_some() => t("current::Profile").into(),
            None => t("Active profile").into(),
        };
        let id = profile.id;
        let busy = self.refresh_busy(id) || self.refreshing_all();
        let failed = self.refresh_failed.contains_key(&id);
        let inner_radius = (p.radius.card - 8.).max(p.radius.row);
        let action = tile(
            "current-profile",
            t("Manage profile"),
            Icon::Profiles,
            short,
            p,
        )
        .flex_1()
        .min_w_0()
        .when(remote.is_some(), |s| {
            s.px(px(if short { 8. } else { 10. }))
                .rounded(px(inner_radius))
        })
        .child(
            tile_text(caption, &profiles::display_name(profile), short, p).when_some(
                quota,
                |s, usage| {
                    s.child(usage_bar(
                        usage.upload.saturating_add(usage.download),
                        usage.total,
                        p,
                    ))
                },
            ),
        )
        .when(remote.is_none(), |s| {
            s.child(badge(t("Local"), p.dim, p)).child(chevron(p))
        })
        .on_click(cx.listener(|app, _, w, cx| app.navigate(Watch::Profiles, w, cx)));
        card(p)
            .flex_1()
            .h_full()
            .flex_row()
            .items_center()
            .when(remote.is_some(), |s| {
                s.px(px(6.)).py(px(if short { 4. } else { 6. })).gap(px(4.))
            })
            .when(i18n::rtl(), |s| s.flex_row_reverse())
            .child(action)
            .when(remote.is_some(), |s| {
                let label = if busy {
                    t("Refreshing…")
                } else if failed {
                    t("Retry")
                } else {
                    t("Refresh")
                };
                s.child(
                    tool(
                        "refresh-current",
                        label,
                        if busy { Icon::Clock } else { Icon::Refresh },
                        p,
                    )
                    .when(i18n::rtl(), |s| s.ml(px(4.)))
                    .when(!i18n::rtl(), |s| s.mr(px(4.)))
                    .when(busy, |s| s.opacity(0.6).tab_stop(false).cursor_default())
                    .when(failed, |s| s.bg(p.red.alpha(0.12)))
                    .when(!busy, |s| {
                        s.on_click(
                            cx.listener(move |app, _, _, cx| app.refresh_profiles(Some(id), cx)),
                        )
                    }),
                )
            })
    }

    fn advance_statistics(&mut self) -> bool {
        self.home.statistics.advance(
            &mut self.metrics,
            jetclash::data::now().saturating_mul(1000),
        )
    }

    // Advance retention even while hidden or stopped. Redraw a visible
    // traffic window when its time range changes without a new observation.
    pub(super) fn refresh_clocks(&mut self, w: &Window, cx: &mut Context<Self>) {
        let shifted = self.advance_statistics();
        let profile_tick = if self.page == Watch::Profiles {
            let minute = jetclash::data::now() / 60;
            std::mem::replace(&mut self.profiles_minute, minute) != minute
        } else {
            false
        };
        if !self.suspended
            && w.is_visible()
            && (profile_tick
                || (self.page == Watch::Traffic && shifted)
                || (self.home.displayed_uptime.get().is_some()
                    && self.home.displayed_uptime.get() != uptime(&self.core, Instant::now())))
        {
            cx.notify();
        }
    }

    pub(super) fn status_bar(
        &self,
        p: Palette,
        width: f32,
        short: bool,
        cx: &Context<Self>,
    ) -> Div {
        let core = &self.core;
        let running = core.running;
        let elapsed = uptime(core, Instant::now());
        self.home.displayed_uptime.set(elapsed);
        let cleanup = tun::unknown(core);
        let busy = !self.pending.is_empty();
        let warning = core_warning(core);
        let label = warning.unwrap_or_else(|| {
            if running {
                t("Core running")
            } else {
                t("Core stopped")
            }
        });
        let color = if warning.is_some() {
            p.amber
        } else if running {
            p.green
        } else {
            p.muted
        };
        let power = if running {
            t("Stop core")
        } else {
            t("Start core")
        };
        let mut strip = row()
            .h(px(if short { 38. } else { 46. }))
            .flex_shrink_0()
            .gap(px(9.))
            .when(i18n::rtl(), |s| s.flex_row_reverse())
            .child(
                p.hit("core-details", t("view::System information"))
                    .when(i18n::rtl(), |s| s.flex_row_reverse())
                    .gap(px(7.))
                    .rounded(px(p.radius.row))
                    .h(px(28.))
                    .min_w_0()
                    .hover(move |s| s.bg(p.soft))
                    .child(dot(color, 7.))
                    .child(text(label, 12., p.dim).truncate())
                    .when_some(elapsed, |s, seconds| {
                        let value = clock(seconds);
                        let width = px(value.len() as f32 * 7.5);
                        let font = if cfg!(target_os = "macos") {
                            "Menlo"
                        } else if cfg!(windows) {
                            "Consolas"
                        } else {
                            "DejaVu Sans Mono"
                        };
                        s.child(
                            row()
                                .flex_shrink_0()
                                .gap(px(4.))
                                .when(i18n::rtl(), |s| s.flex_row_reverse())
                                .child(icon(Icon::Clock, 15., p.muted))
                                .child(
                                    text(value, 12., p.dim)
                                        .font_family(font)
                                        .w(width)
                                        .whitespace_nowrap(),
                                ),
                        )
                    })
                    .when(running && width > 820., |s| {
                        s.child(
                            text(format!("Mihomo {}", core.version), 12., p.muted)
                                .whitespace_nowrap(),
                        )
                    })
                    .on_click(cx.listener(|app, _, _, cx| app.probe(Probe::System, cx))),
            );
        if cleanup && !running {
            return strip.child(spacer()).child(
                action(
                    "core-recover",
                    tun::retry_label(),
                    Some(Icon::Refresh),
                    true,
                    p,
                )
                .h(px(30.))
                .when(busy, |s| s.opacity(0.6).tab_stop(false).cursor_default())
                .when(!busy, |s| {
                    s.on_click(cx.listener(|app, _, w, cx| app.retry_tun_cleanup(w, cx)))
                }),
            );
        }
        strip = strip.child(
            tool(
                "toggle-core",
                power,
                if busy { Icon::Clock } else { Icon::Power },
                p,
            )
            .size(px(28.))
            .when(!busy, |s| {
                s.on_click(cx.listener(|app, _, w, cx| app.setting("run", w, cx)))
            }),
        );
        let status_pill = |id: &'static str,
                           text_label: &'static str,
                           hint: &'static str,
                           dot_color: Rgba,
                           fg: Rgba,
                           bg: Rgba| {
            p.hit(id, hint)
                .tooltip(move |w, cx| Tooltip::new(hint).build(w, cx))
                .when(i18n::rtl(), |s| s.flex_row_reverse())
                .h(px(24.))
                .px(px(9.))
                .gap(px(6.))
                .flex_shrink_0()
                .rounded(px(p.radius.pill))
                .bg(bg)
                .child(dot(dot_color, 6.))
                .child(
                    text(text_label, 11.5, fg)
                        .font_weight(FontWeight::MEDIUM)
                        .whitespace_nowrap(),
                )
        };
        if running && core.usable_port().is_some() {
            let show_inactive = width > 660.;
            let sys_on = core.system;
            let sys_label = if self.state.network.pac {
                "PAC"
            } else {
                t("System proxy")
            };
            let tun_on = tun::active(core);
            let tun_bad = tun::unknown(core);
            let show_sys = core.recovery || sys_on || show_inactive;
            let switching = self.tun_service.switching_label();
            let show_tun =
                switching.is_some() || tun_on || tun_bad || (tun::MANAGED && show_inactive);
            if show_sys || show_tun {
                strip = strip.child(div().h(px(13.)).w(px(1.)).flex_shrink_0().bg(p.line));
            }
            if core.recovery {
                strip = strip.child(
                    status_pill(
                        "status-sysproxy",
                        t("Restore system proxy"),
                        t("Proxy recovery needed"),
                        p.amber,
                        p.amber,
                        p.amber.alpha(0.14),
                    )
                    .when(busy, |s| s.opacity(0.6).tab_stop(false).cursor_default())
                    .when(!busy, |s| {
                        s.hover(move |s| s.bg(p.amber.alpha(0.22)))
                            .on_click(cx.listener(|app, _, w, cx| app.setting("recover", w, cx)))
                    }),
                );
            } else if show_sys {
                strip = strip.child(
                    status_pill(
                        "status-sysproxy",
                        sys_label,
                        t("System proxy"),
                        if sys_on { p.green } else { p.muted },
                        if sys_on { p.green } else { p.muted },
                        if sys_on { p.green.alpha(0.14) } else { p.soft },
                    )
                    .when(busy, |s| s.opacity(0.6).tab_stop(false).cursor_default())
                    .when(!busy, |s| {
                        s.hover(move |s| s.bg(if sys_on { p.green.alpha(0.22) } else { p.hover }))
                            .on_click(cx.listener(|app, _, w, cx| app.setting("system", w, cx)))
                    }),
                );
            }
            if let Some(label) = switching {
                strip = strip.child(
                    status_pill(
                        "status-tun",
                        "TUN …",
                        label,
                        p.blue,
                        p.blue,
                        p.blue.alpha(0.12),
                    )
                    .tab_stop(false)
                    .cursor_default(),
                );
            } else if tun_bad {
                strip = strip.child(
                    status_pill(
                        "status-tun",
                        "TUN ?",
                        tun::retry_label(),
                        p.amber,
                        p.amber,
                        p.amber.alpha(0.14),
                    )
                    .when(busy, |s| s.opacity(0.6).tab_stop(false).cursor_default())
                    .when(!busy, |s| {
                        s.hover(move |s| s.bg(p.amber.alpha(0.22)))
                            .on_click(cx.listener(|app, _, w, cx| app.retry_tun_cleanup(w, cx)))
                    }),
                );
            } else if show_tun {
                strip = strip.child(
                    status_pill(
                        "status-tun",
                        "TUN",
                        t("TUN mode"),
                        if tun_on { p.green } else { p.muted },
                        if tun_on { p.green } else { p.muted },
                        if tun_on { p.green.alpha(0.14) } else { p.soft },
                    )
                    .when(busy, |s| s.opacity(0.6).tab_stop(false).cursor_default())
                    .when(!busy, |s| {
                        s.hover(move |s| s.bg(if tun_on { p.green.alpha(0.22) } else { p.hover }))
                            .on_click(cx.listener(|app, _, w, cx| app.toggle_tun(w, cx)))
                    }),
                );
            }
        }
        strip = strip.child(spacer());
        if !running {
            return strip.child(
                action("start-core", power, Some(Icon::Play), true, p)
                    .h(px(30.))
                    .when(!busy, |s| {
                        s.on_click(cx.listener(|app, _, w, cx| {
                            if !app.core.running {
                                app.setting("run", w, cx);
                            }
                        }))
                    }),
            );
        }
        let Some(port) = core.usable_port() else {
            return strip;
        };
        let address = format!("127.0.0.1:{port}");
        // Keep both routing pills and the copy action usable at minimum width.
        let compact = elapsed.is_some()
            && width <= 700.
            && (width > 660. || (core.system && (tun::active(core) || self.tun_service.busy())));
        let hint = if compact {
            format!("{} · {address}", t("Copy local proxy address"))
        } else {
            t("Copy local proxy address").to_owned()
        };
        strip
            .child(
                p.hit("copy-port", t("Copy local proxy address"))
                    .tooltip(move |w, cx| Tooltip::new(hint.clone()).build(w, cx))
                    .h(px(28.))
                    .rounded(px(p.radius.row))
                    .gap(px(6.))
                    .px(px(4.))
                    .hover(move |s| s.bg(p.soft))
                    .when(!compact, |s| {
                        s.child(icon(Icon::Server, 15., p.muted))
                            .child(text(address.clone(), 12., p.dim).whitespace_nowrap())
                    })
                    .child(icon(Icon::Copy, 14., p.muted))
                    .on_click(cx.listener(move |app, _, _, cx| app.copy(address.clone(), cx))),
            )
            .child(
                tool("env", t("Copy shell command"), Icon::Terminal, p)
                    .size(px(28.))
                    .on_click(cx.listener(|app, _, _, cx| app.copy_env(cx))),
            )
    }
}

fn tile(id: &'static str, label: &'static str, glyph: Icon, short: bool, p: Palette) -> Button {
    p.hit(id, label)
        .size_full()
        .px(px(if short { 12. } else { 16. }))
        .gap(px(12.))
        .rounded(px(p.radius.card))
        .when(i18n::rtl(), |s| s.flex_row_reverse())
        .hover(move |s| s.bg(p.soft))
        .child(icon_plate(
            glyph,
            if glyph == Icon::Profiles {
                p.ink
            } else {
                p.blue
            },
            p,
        ))
}

fn tile_text(caption: String, name: &str, short: bool, p: Palette) -> Div {
    col()
        .gap(px(if short { 2. } else { 4. }))
        .min_w_0()
        .flex_1()
        .when(i18n::rtl(), |s| s.items_end())
        .child(text(caption, 12., p.muted).truncate())
        .child(strong(name.to_owned(), 16., p.ink).truncate())
}

fn chevron(p: Palette) -> Svg {
    icon(
        if i18n::rtl() { Icon::Left } else { Icon::Right },
        14.,
        p.muted,
    )
}

#[cfg(test)]
mod uptime_tests {
    use super::{CoreStatus, Duration, Instant, clock, uptime};

    #[test]
    fn clock_pads_fields_and_keeps_total_hours() {
        for (seconds, expected) in [
            (0, "00:00:00"),
            (489, "00:08:09"),
            (3599, "00:59:59"),
            (3600, "01:00:00"),
            (86400, "24:00:00"),
            (360001, "100:00:01"),
        ] {
            assert_eq!(clock(seconds), expected);
        }
    }

    #[test]
    fn uptime_tracks_the_launch_across_refresh_and_restart() {
        let start = Instant::now();
        let core = CoreStatus {
            running: true,
            started_at: Some(start),
            ..Default::default()
        };
        assert_eq!(uptime(&core, start), Some(0));
        let later = start + Duration::from_millis(489_999);
        let mut refreshed = core.clone();
        refreshed.rule_count = 42;
        assert_eq!(uptime(&refreshed, later), Some(489));
        refreshed.started_at = Some(later);
        assert_eq!(uptime(&refreshed, later), Some(0));
        assert_eq!(uptime(&refreshed, start), None);
    }

    #[test]
    fn only_confirmed_running_status_shows_uptime() {
        let now = Instant::now();
        let mut core = CoreStatus {
            running: true,
            ..Default::default()
        };
        assert_eq!(uptime(&core, now), None);
        core.started_at = Some(now);
        for status in [
            CoreStatus {
                running: false,
                ..core.clone()
            },
            CoreStatus {
                recovery: true,
                ..core.clone()
            },
            CoreStatus {
                control_unavailable: true,
                ..core.clone()
            },
            CoreStatus {
                tun_unknown: true,
                ..core
            },
        ] {
            assert_eq!(uptime(&status, now), None);
        }
    }
}

#[cfg(test)]
mod tun_tests {
    use super::{CoreStatus, JetClash, tun_scope};

    #[test]
    fn overview_distinguishes_local_access_from_proxy_configuration() {
        let mut core = CoreStatus::default();
        let title = |core: &CoreStatus, pac| JetClash::network_scope(core, pac).0;
        assert_eq!(title(&core, false), "Local proxy offline");
        core.running = true;
        assert_eq!(title(&core, false), "Cannot confirm core status");
        core.mixed = 4321;
        for pac in [false, true] {
            assert_eq!(title(&core, pac), "Local proxy ready");
            assert!(JetClash::network_scope(&core, pac).1.contains("SOCKS5"));
        }
        core.system = true;
        assert_eq!(title(&core, false), "System proxy set by JetClash");
        assert_eq!(title(&core, true), "PAC set by JetClash");
        core.control_unavailable = true;
        assert_eq!(title(&core, true), "Cannot confirm core status");
        core.recovery = true;
        assert_eq!(title(&core, false), "Proxy recovery needed");
    }

    #[test]
    fn tun_presentation_dashboard_limits_routing_claims() {
        for system in [false, true] {
            let mut core = CoreStatus {
                running: true,
                system,
                ..Default::default()
            };
            assert_eq!(tun_scope(&core), None);
            core.tun = true;
            let (title, detail) = tun_scope(&core).unwrap();
            assert_eq!(
                title,
                if system {
                    "System proxy set by JetClash"
                } else {
                    "TUN mode"
                }
            );
            assert_eq!(detail, "Core reports TUN enabled. Routing is unverified.");
            core.tun_unknown = true;
            for enabled in [false, true] {
                core.tun = enabled;
                for running in [true, false] {
                    core.running = running;
                    let (title, detail) = tun_scope(&core).unwrap();
                    assert_eq!(title, "TUN status unknown");
                    assert!(detail.contains(if running {
                        "turning TUN off"
                    } else {
                        "Retry cleanup before starting"
                    }));
                    assert_eq!(JetClash::network_scope(&core, false), (title, detail));
                }
            }
        }
    }
}
