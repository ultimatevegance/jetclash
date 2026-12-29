use super::*;
use gpui_kit::base::motion::transition;
use gpui_kit::component::tooltip::Tooltip;
use jetclash::data::DesignTheme;

const EXPANDED_MIN: f32 = 172.;
const MAC_CONTROLS: f32 = 88.;

// AppKit places the traffic lights on the left even when the sidebar is on the right.
fn sidebar_has_window_controls() -> bool {
    cfg!(target_os = "macos") && !i18n::rtl()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum NoticeKind {
    Success,
    Info,
    Error,
}

impl NoticeKind {
    pub(super) fn duration(self) -> Duration {
        Duration::from_secs(match self {
            Self::Success => 3,
            Self::Info => 6,
            Self::Error => 9,
        })
    }
}

pub(super) struct Notice {
    pub value: String,
    pub kind: NoticeKind,
    pub opened: Option<Instant>,
    #[cfg(all(debug_assertions, feature = "ui-driver"))]
    pub copied: Option<String>,
}

/// Return to an inspection without applying its filters to another page.
/// Search terms can contain private hosts and paths; keep them out of State.
#[derive(Default)]
pub(super) struct PageSearches(HashMap<Watch, (String, Search)>);

impl PageSearches {
    fn switch(&mut self, from: Watch, to: Watch, current: (String, Search)) -> (String, Search) {
        if matches!(
            from,
            Watch::Connections | Watch::Traffic | Watch::Rules | Watch::Logs
        ) {
            self.0.insert(from, current);
        }
        self.0.remove(&to).unwrap_or_default()
    }
}

#[cfg(test)]
mod search_tests {
    use super::{PageSearches, Search, Watch};

    #[test]
    fn inspect_pages_recover_only_their_own_query_and_flags() {
        use Watch::*;
        let mut history = PageSearches::default();
        let pages = [Connections, Rules, Logs, Traffic];
        for (i, from) in pages.iter().copied().enumerate() {
            let options = Search {
                match_case: i == 0,
                match_whole_word: i == 1,
                use_regular_expression: i == 2,
            };
            let to = pages.get(i + 1).copied().unwrap_or(Settings);
            let (query, next) = history.switch(from, to, (format!("query {i} "), options));
            assert!(query.is_empty());
            assert!(!next.match_case && !next.match_whole_word && !next.use_regular_expression);
        }
        for (i, to) in pages.into_iter().enumerate() {
            let (value, options) =
                history.switch(Settings, to, ("ignored".into(), Search::default()));
            assert_eq!(value, format!("query {i} "));
            assert_eq!(options.match_case, i == 0);
            assert_eq!(options.match_whole_word, i == 1);
            assert_eq!(options.use_regular_expression, i == 2);
        }
        assert!(history.0.is_empty());
    }
}

actions!(
    jetclash,
    [
        Quit,
        AddProfile,
        Find,
        ShowSettings,
        ShowAbout,
        CheckUpdates,
        Submit,
        CloseWindow,
        QuickSwitch,
        ToggleSidebar,
        Reload
    ]
);

pub(super) const PAGES: [Watch; 9] = [
    Watch::Home,
    Watch::Proxies,
    Watch::Profiles,
    Watch::Connections,
    Watch::Traffic,
    Watch::Rules,
    Watch::Logs,
    Watch::Tests,
    Watch::Settings,
];
pub(super) fn info(page: Watch) -> (&'static str, &'static str, Icon) {
    match page {
        Watch::Home => ("home", t("Overview"), Icon::Home),
        Watch::Proxies => ("proxies", t("Proxies"), Icon::Proxies),
        Watch::Profiles => ("profiles", t("Profiles"), Icon::Profiles),
        Watch::Connections => ("connections", t("Connections"), Icon::Connections),
        Watch::Traffic => ("traffic", t("Traffic statistics"), Icon::Trend),
        Watch::Rules => ("rules", t("Rules"), Icon::Rules),
        Watch::Logs => ("logs", t("Logs"), Icon::Log),
        Watch::Tests => ("tests", t("Diagnostics"), Icon::Tests),
        Watch::Settings => ("settings", t("Settings"), Icon::Settings),
        Watch::Hidden => ("hidden", "", Icon::Moon),
    }
}
pub(super) fn page(name: &str) -> Option<Watch> {
    PAGES.into_iter().find(|p| info(*p).0 == name)
}
fn order(p: &Preferences) -> Vec<Watch> {
    let mut pages = Vec::with_capacity(PAGES.len() - 1);
    for page in p.menu_order.iter().filter_map(|n| page(n)).chain(PAGES) {
        if page != Watch::Settings
            && !p.hidden_pages.iter().any(|id| id == info(page).0)
            && !pages.contains(&page)
        {
            pages.push(page);
        }
    }
    pages
}
pub fn install(prefs: &Preferences, cx: &mut App) {
    i18n::activate(&prefs.language, cx);
    focus::bind_modal_tabs(cx);
    let key = |mac, other| {
        if cfg!(target_os = "macos") {
            mac
        } else {
            other
        }
    };
    cx.bind_keys([
        KeyBinding::new(key("cmd-q", "ctrl-q"), Quit, None),
        KeyBinding::new(key("cmd-n", "ctrl-n"), AddProfile, None),
        KeyBinding::new(key("cmd-f", "ctrl-f"), Find, None),
        KeyBinding::new(key("cmd-k", "ctrl-k"), QuickSwitch, None),
        KeyBinding::new(key("cmd-b", "ctrl-b"), ToggleSidebar, None),
        KeyBinding::new(key("cmd-,", "ctrl-,"), ShowSettings, None),
        KeyBinding::new(key("cmd-w", "ctrl-w"), CloseWindow, None),
        KeyBinding::new(key("cmd-enter", "ctrl-enter"), Submit, None),
        KeyBinding::new(key("cmd-r", "ctrl-r"), Reload, None),
    ]);
    cx.on_action(|_: &Quit, cx| cx.quit());
    menus(cx);
    theme::apply(Palette::new(prefs, cx.window_appearance()), cx);
}
pub(super) fn menus(cx: &mut App) {
    cx.set_menus([
        Menu::new("JetClash").items([
            MenuItem::action(t("About JetClash"), ShowAbout),
            MenuItem::action(t("Check for Updates"), CheckUpdates),
            MenuItem::Separator,
            MenuItem::action(t("Settings…"), ShowSettings),
            MenuItem::Separator,
            MenuItem::action(t("Quit JetClash"), Quit),
        ]),
        Menu::new(t("File")).items([
            MenuItem::action(t("Import Profile…"), AddProfile),
            MenuItem::action(t("Switch Proxy…"), QuickSwitch),
            MenuItem::action(t("Toggle sidebar"), ToggleSidebar),
            MenuItem::action(t("Refresh"), Reload),
            MenuItem::Separator,
            MenuItem::action(t("Close Window"), CloseWindow),
        ]),
        Menu::new(t("Edit")).items([
            MenuItem::action(t("Undo"), input::Undo),
            MenuItem::action(t("Redo"), input::Redo),
            MenuItem::Separator,
            MenuItem::action(t("Cut"), input::Cut),
            MenuItem::action(t("Copy"), input::Copy),
            MenuItem::action(t("Paste"), input::Paste),
            MenuItem::action(t("Select All"), input::SelectAll),
            MenuItem::action(t("Find"), Find),
        ]),
    ]);
}

impl JetClash {
    pub(super) fn navigate(&mut self, page: Watch, w: &mut Window, cx: &mut Context<Self>) {
        if self.modal() {
            return;
        }
        self.profile_menu = None;
        if page != self.page {
            self.tun_service.dismiss_followup();
            let current = self
                .inspect
                .leave_traffic_filter()
                .or_else(|| self.inspect.before_impact_search())
                .unwrap_or_else(|| {
                    (
                        self.search.read(cx).value().to_string(),
                        self.search_options,
                    )
                });
            let (query, options) = self.page_searches.switch(self.page, page, current);
            if self.page == Watch::Rules {
                self.inspect.leave_library();
                self.inspect.release_rules();
                self.rules = Arc::default();
            } else if self.page == Watch::Connections {
                self.inspect.leave_connection_rule();
            }
            self.home.leave_chart();
            self.page = page;
            self.search_options = options;
            self.search.update(cx, |s, cx| s.set_value(query, w, cx));
        }
        self.focus.focus(w, cx);
        self.watch(w);
        cx.notify();
    }
    fn toggle_sidebar(&mut self, cx: &mut Context<Self>) {
        if !self.modal() {
            self.prefs(cx, |p| p.collapsed = !p.collapsed);
        }
    }
    fn nav_button(&self, page: Watch, small: bool, p: Palette, cx: &Context<Self>) -> Button {
        let (key, label, glyph) = info(page);
        let selected = self.page == page;
        let fg = if selected { p.nav.foreground } else { p.dim };
        let label_color = if selected { p.nav.foreground } else { p.ink };
        let badge = if selected {
            p.nav.badge
        } else {
            p.ink.alpha(0.06)
        };
        let count = match page {
            Watch::Profiles => self.state.profiles.len(),
            Watch::Rules => self.core.rule_count,
            Watch::Proxies => proxies::page_group_count(
                &self.groups,
                self.state.network.mode,
                self.display_preferences().show_hidden_groups,
            ),
            _ => 0,
        };
        p.hit(key, label)
            .aria_selected(selected)
            .h(px(36.))
            .px(px(8.))
            .gap(px(12.))
            .rounded(px(p.radius.pill))
            .flex_shrink_0()
            .when(i18n::rtl(), |s| s.flex_row_reverse())
            .when(small, |s| {
                s.justify_center()
                    .px_0()
                    .tooltip(move |w, cx| Tooltip::new(label).build(w, cx))
            })
            .when(selected && page == Watch::Settings, |s| {
                s.bg(p.nav.background)
            })
            .when(!selected, |s| s.hover(move |s| s.bg(p.hover)))
            .child(icon(glyph, 20., fg))
            .when(!small, |s| {
                s.child(
                    text(label, 14., label_color)
                        .min_w_0()
                        .truncate()
                        .font_weight(if selected {
                            FontWeight::MEDIUM
                        } else {
                            FontWeight::NORMAL
                        }),
                )
                .when(count > 0, |s| {
                    s.child(spacer()).child(
                        center()
                            .min_w(px(20.))
                            .h(px(20.))
                            .px(px(5.))
                            .rounded(px(p.radius.pill))
                            .bg(badge)
                            .flex_shrink_0()
                            .child(
                                text(
                                    if count >= 10_000 {
                                        format!("{}k", count / 1000)
                                    } else {
                                        count.to_string()
                                    },
                                    12.,
                                    fg,
                                )
                                .font_weight(FontWeight::MEDIUM),
                            ),
                    )
                })
            })
            .on_click(cx.listener(move |app, _, w, cx| app.navigate(page, w, cx)))
    }
    fn sidebar(&self, width: f32, short: bool, p: Palette, cx: &Context<Self>) -> Div {
        let small = width < EXPANDED_MIN;
        let prefs = self.display_preferences();
        let pages = order(prefs);
        // A section label occupies the fourth position in the measured stack.
        let selected = pages
            .iter()
            .position(|page| *page == self.page)
            .map(|i| i + usize::from(i >= 3));
        let mut nav = motion::navigation(p, selected).gap(px(2.));
        for (i, page) in pages.into_iter().enumerate() {
            if i == 3 {
                nav = if small || !prefs.menu_order.is_empty() || !prefs.hidden_pages.is_empty() {
                    nav.child(divider(p).my(px(if short { 6. } else { 12. })))
                } else {
                    nav.child(
                        text(
                            t("Monitoring"),
                            12.,
                            if p.base.a < 1. { p.dim } else { p.muted },
                        )
                        .font_weight(FontWeight::MEDIUM)
                        .mx(px(8.))
                        .mt(px(if short { 10. } else { 16. }))
                        .mb(px(8.))
                        .when(i18n::rtl(), |s| s.text_right()),
                    )
                };
            }
            nav = nav.child(self.nav_button(page, small, p, cx));
        }
        let menu = col()
            .flex_shrink_0()
            .pb(px(if short { 8. } else { 12. }))
            .gap(px(if short { 8. } else { 12. }))
            .child(divider(p))
            .child(
                col()
                    .gap(px(2.))
                    .child(self.nav_button(Watch::Settings, small, p, cx))
                    .child(self.version_button(small, width < 200., p, cx)),
            );
        let native_buttons = sidebar_has_window_controls();
        let tools = row()
            .h(px(52.))
            .mb(px(8.))
            .flex_shrink_0()
            .when(small, |s| s.justify_center())
            .when(i18n::rtl(), |s| s.flex_row_reverse())
            .when(!native_buttons, |s| s.child(self.sidebar_toggle(p, cx)))
            .when(native_buttons && !small, |s| s.pr(px(36.)))
            .when(!small || native_buttons, |s| {
                s.child(drag_bar().flex_1().h_full())
            })
            .when(!small, |s| {
                s.child(
                    tool("find-proxy", t("Find proxies"), Icon::Search, p)
                        .on_click(cx.listener(|app, _, w, cx| app.quick(w, cx))),
                )
            });
        col()
            .h_full()
            .w(px(width))
            .bg(p.sidebar)
            .flex_shrink_0()
            .px(px(12.))
            .overflow_hidden()
            .when(i18n::rtl(), |s| s.border_l_1())
            .when(!i18n::rtl(), |s| s.border_r_1())
            .border_color(p.line)
            .child(tools)
            .child(scroll("navigation").child(nav))
            .child(menu)
    }
    pub(super) fn mode_switch(&self, p: Palette, cx: &Context<Self>) -> Div {
        let spread = self.page == Watch::Home;
        let mut modes = motion::track(p, "mode", Some(self.state.network.mode as usize))
            .when(i18n::rtl(), |s| s.flex_row_reverse());
        for mode in Mode::ALL {
            modes = modes.child(
                segment(
                    mode.as_str(),
                    mode_name(mode),
                    self.state.network.mode == mode,
                    p,
                )
                .when(spread, |s| s.flex_1().min_w_0().px(px(4.)))
                .on_click(cx.listener(move |app, _, _, cx| {
                    if app.state.network.mode != mode {
                        app.send(Command::Mode(mode), cx);
                    }
                })),
            );
        }
        modes
    }
    fn search_field(&self, width: f32, p: Palette, cx: &Context<Self>) -> Stateful<Div> {
        let query = self.query(cx);
        let invalid = !query.is_empty() && matches!(self.matcher(cx), Matcher::Invalid);
        let fg = if invalid { p.red } else { p.muted };
        row()
            .id("page-search")
            .gap(px(6.))
            .pl(px(13.))
            .pr(px(6.))
            .w(px((width * 0.39).clamp(216., 368.)))
            .h(px(36.))
            .rounded(px(p.radius.field))
            .bg(p.soft)
            .border_1()
            .border_color(if invalid {
                p.red
            } else {
                transparent_black().into()
            })
            .in_focus(move |s| s.border_color(if invalid { p.red } else { p.blue }))
            .when(i18n::rtl(), |s| s.flex_row_reverse())
            .child(icon(Icon::Search, 15., fg))
            .child(
                div().flex_1().min_w_0().child(
                    Input::new(&self.search)
                        .aria_label(t("Search"))
                        .appearance(false)
                        .text_size(px(14.)),
                ),
            )
            .when(!query.is_empty(), |s| {
                s.child(
                    tool("clear-query", t("Clear search"), Icon::X, p)
                        .size(px(24.))
                        .on_click(cx.listener(|app, _, w, cx| {
                            // The clear button leaves the focus tree as soon as
                            // the query is empty. Keep keyboard navigation live.
                            app.search.update(cx, |s, cx| {
                                s.set_value("", w, cx);
                                s.focus(w, cx);
                            })
                        })),
                )
            })
            .when(
                self.page != Watch::Settings
                    && (!query.is_empty()
                        || self.search_options.match_case
                        || self.search_options.match_whole_word
                        || self.search_options.use_regular_expression),
                |s| {
                    s.children(
                        [
                            ("Aa", self.search_options.match_case, t("Match case")),
                            ("ab", self.search_options.match_whole_word, t("Whole word")),
                            (
                                ".*",
                                self.search_options.use_regular_expression,
                                t("Regular expression"),
                            ),
                        ]
                        .into_iter()
                        .enumerate()
                        .map(|(i, (name, active, label))| {
                            p.hit(("matcher", i), label)
                                .tooltip(move |w, cx| Tooltip::new(label).build(w, cx))
                                .aria_toggled(active.into())
                                .rounded(px(p.radius.sm))
                                .size(px(24.))
                                .justify_center()
                                .when(active, |s| s.bg(p.tint))
                                .hover(move |s| s.bg(p.hover))
                                .child(
                                    strong(name, 12., if active { p.blue } else { fg })
                                        .when(i == 1, |s| s.underline()),
                                )
                                .on_click(cx.listener(move |app, _, _, cx| {
                                    let state = match i {
                                        0 => &mut app.search_options.match_case,
                                        1 => &mut app.search_options.match_whole_word,
                                        _ => &mut app.search_options.use_regular_expression,
                                    };
                                    *state = !*state;
                                    app.revision = app.revision.wrapping_add(1);
                                    cx.notify();
                                }))
                        }),
                    )
                },
            )
            .when(
                query.is_empty()
                    && (self.page == Watch::Settings
                        || !(self.search_options.match_case
                            || self.search_options.match_whole_word
                            || self.search_options.use_regular_expression)),
                |s| s.child(shortcut("F", p)),
            )
    }
    fn sidebar_toggle(&self, p: Palette, cx: &Context<Self>) -> Button {
        let label = if self.display_preferences().collapsed {
            t("Expand sidebar")
        } else {
            t("Collapse sidebar")
        };
        tool("collapse", label, Icon::Collapse, p)
            .on_click(cx.listener(|app, _, _, cx| app.toggle_sidebar(cx)))
    }
    fn header(&self, p: Palette, width: f32, pad: f32, side: f32, cx: &Context<Self>) -> Div {
        let page = self.page;
        row()
            .relative()
            .h(px(49.))
            .border_b_1()
            .border_color(p.line)
            .when(p.design == DesignTheme::Glass, |s| {
                s.bg(p.panel.alpha(if p.dark { 0.38 } else { 0.46 }))
            })
            .flex_shrink_0()
            .gap(px(12.))
            .px(px(pad))
            .when(i18n::rtl(), |s| s.flex_row_reverse())
            .when(cfg!(target_os = "macos") && i18n::rtl(), |s| {
                s.pl(px(MAC_CONTROLS))
            })
            .when(sidebar_has_window_controls(), |s| {
                // Follow the divider until reaching the traffic lights, then
                // stay put as the divider glides underneath the button.
                let left = (-45_f32).max(MAC_CONTROLS + 8. - side);
                s.pl(px(pad.max(left + 44.))).child(
                    div()
                        .absolute()
                        .left(px(left))
                        .top(px(10.))
                        .occlude()
                        .child(self.sidebar_toggle(p, cx)),
                )
            })
            .child(
                drag_bar()
                    .flex()
                    .items_center()
                    .h_full()
                    .flex_1()
                    .min_w_0()
                    .when(i18n::rtl(), |s| s.justify_end())
                    .child(
                        text(info(page).1, 14., p.ink)
                            .font_weight(FontWeight::MEDIUM)
                            .truncate(),
                    ),
            )
            .when(page == Watch::Home && side < EXPANDED_MIN, |s| {
                s.child(
                    p.hit("quick-search", t("Find proxies"))
                        .gap(px(10.))
                        .h(px(36.))
                        .w(px((width * 0.3).clamp(185., 250.)))
                        .rounded(px(p.radius.field))
                        .pl(px(14.))
                        .pr(px(10.))
                        .bg(p.soft)
                        .hover(move |s| s.bg(p.hover))
                        .when(i18n::rtl(), |s| s.flex_row_reverse())
                        .child(icon(Icon::Search, 16., p.muted))
                        .child(text(t("Find proxies"), 14., p.muted).truncate())
                        .child(spacer())
                        .child(shortcut("K", p))
                        .on_click(cx.listener(|app, _, w, cx| app.quick(w, cx))),
                )
            })
            .when(page != Watch::Home, |s| {
                s.child(self.search_field(width, p, cx))
            })
            .when(page == Watch::Profiles, |s| {
                s.child(
                    action(
                        "new-profile",
                        t("Import profile"),
                        Some(Icon::Plus),
                        true,
                        p,
                    )
                    .on_click(cx.listener(|app, _, w, cx| app.import_dialog(None, w, cx))),
                )
            })
            .when(
                matches!(
                    page,
                    Watch::Connections | Watch::Rules | Watch::Proxies | Watch::Logs
                ),
                |s| {
                    s.child(
                        tool("refresh", t("Refresh"), Icon::Refresh, p)
                            .bg(p.soft)
                            .on_click(cx.listener(|app, _, _, cx| app.send(Command::Refresh, cx))),
                    )
                },
            )
    }
    fn toast(
        &mut self,
        side: f32,
        p: Palette,
        w: &mut Window,
        cx: &mut Context<Self>,
    ) -> Option<Div> {
        let opened = self.notice.as_ref().and_then(|n| n.opened);
        let Some(animation) = motion::Toast::sample(opened.is_some(), p, w, cx) else {
            self.notice = None;
            return None;
        };
        let notice = self.notice.as_ref()?;
        let message = text(notice.value.clone(), 14., p.ink)
            .min_w_0()
            .whitespace_normal();
        #[cfg(all(debug_assertions, feature = "ui-driver"))]
        let message = {
            use gpui_kit::base::TestSupportExt;
            match &notice.copied {
                Some(value) => message
                    .id("driver-clipboard")
                    .test_support()
                    .role(Role::Group)
                    .aria_label(value.clone())
                    .into_any_element(),
                None => message
                    .id("driver-notice")
                    .test_support()
                    .role(Role::Group)
                    .aria_label(notice.value.clone())
                    .into_any_element(),
            }
        };
        let (glyph, color) = match notice.kind {
            NoticeKind::Success => (Icon::CheckCircle, p.green),
            NoticeKind::Info => (Icon::Info, p.blue),
            NoticeKind::Error => (Icon::Warning, p.red),
        };
        let anchor = self
            .notice_anchor(side, animation.offset)
            .opacity(animation.alpha);
        Some(
            anchor.child(
                notice_card(p)
                    .child(icon(glyph, 18., color))
                    .child(message)
                    .when(opened.is_some(), |s| {
                        s.child(
                            tool("dismiss", t("Dismiss"), Icon::X, p).on_click(cx.listener(
                                move |app, _, w, cx| {
                                    cx.stop_propagation();
                                    if let Some(n) = &mut app.notice
                                        && n.opened == opened
                                    {
                                        n.opened = None;
                                        app.dismiss_switch(opened);
                                        if !app.modal() {
                                            app.focus.focus(w, cx);
                                        }
                                        cx.notify();
                                    }
                                },
                            )),
                        )
                    })
                    .when(opened.is_none(), |s| {
                        s.child(center().size(px(32.)).child(icon(Icon::X, 18., p.dim)))
                    }),
            ),
        )
    }
    fn notice_anchor(&self, side: f32, offset: f32) -> Div {
        let pos = &self.display_preferences().notice_position;
        let anchor = div().absolute();
        let anchor = if pos.starts_with("top") {
            anchor.top(px(61. - offset))
        } else {
            anchor.bottom(px(50. - offset))
        };
        // Keep the navigation rail operable even during collapse and in RTL.
        let (left, right) = if i18n::rtl() { (0., side) } else { (side, 0.) };
        if pos.ends_with("left") {
            anchor.left(px(left + 25.))
        } else if pos.ends_with("center") {
            anchor
                .left(px(left))
                .right(px(right))
                .flex()
                .justify_center()
        } else {
            anchor.right(px(right + 26.))
        }
    }
}

pub(super) fn notice_card(p: Palette) -> Div {
    row()
        .occlude()
        .when(i18n::rtl(), |s| s.flex_row_reverse())
        .bg(p.panel)
        .border_1()
        .border_color(p.edge)
        .shadow(overlay_shadows(p))
        .rounded(px(p.radius.card))
        .max_w(px(525.))
        .gap(px(12.))
        .px(px(16.))
        .py(px(10.))
}

fn shortcut(key: &'static str, p: Palette) -> Div {
    text(
        format!(
            "{} {key}",
            if cfg!(target_os = "macos") {
                "⌘"
            } else {
                "Ctrl"
            }
        ),
        11.5,
        p.muted,
    )
    .font_weight(FontWeight::MEDIUM)
    .flex_shrink_0()
    .whitespace_nowrap()
    .px(px(6.))
    .py(px(1.))
    .rounded(px(p.radius.sm))
    .border_1()
    .border_color(p.line)
}

impl Render for JetClash {
    fn render(&mut self, w: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let (width, height) = (
            f32::from(w.viewport_size().width),
            f32::from(w.viewport_size().height),
        );
        let prefs = self.display_preferences();
        let p = Palette::with_glass(prefs, w.appearance(), self.window_glass());
        let short = height < 676. || prefs.compact;
        let folded = transition(
            "sidebar",
            f32::from(prefs.collapsed),
            motion::glide(p, 250),
            w,
            cx,
        );
        let expanded = (width * 0.4 - 176.).clamp(EXPANDED_MIN, 240.);
        let compact = if sidebar_has_window_controls() {
            MAC_CONTROLS
        } else {
            64.
        };
        let side = (expanded + (compact - expanded) * folded).round();
        let pad = if width < 1030. || short { 16. } else { 24. };
        let area = width - side - pad * 2.;
        let font = prefs.font.clone();
        let body = match self.page {
            Watch::Home | Watch::Hidden => self.dashboard(p, area, height, short, w, cx),
            Watch::Profiles => self.profiles_page(p, area, cx),
            Watch::Proxies => self.proxies_page(p, area, cx),
            Watch::Connections => self.connections_page(p, area, cx),
            Watch::Traffic => self.traffic_page(p, area, short, w, cx),
            Watch::Rules => self.rules_page(p, area, cx),
            Watch::Logs => self.logs_page(p, area, cx),
            Watch::Tests => self.tests_page(p, area, short, cx),
            Watch::Settings => self.settings_page(p, area, cx),
        };
        let dialog = if self.dialog.is_some() {
            Some(self.dialog_overlay(p, width, height, w, cx))
        } else if self.chain_editor.is_some() {
            Some(self.chain_overlay(p, width, height, cx))
        } else if self.share.is_some() {
            Some(self.share_overlay(p, width, height, cx))
        } else if self.structured_editor.is_some() {
            Some(self.structured_overlay(p, width, height, cx))
        } else if self.uwp.is_some() {
            Some(self.uwp_overlay(p, width, height, cx))
        } else {
            None
        };
        let overlay = self.modal_layer.render(dialog, p, w, cx);
        let toast = self.toast(side, p, w, cx).or_else(|| {
            self.transfer_notice(p, cx)
                .map(|notice| self.notice_anchor(side, 0.).child(notice))
        });
        row()
            .when(i18n::rtl(), |s| s.flex_row_reverse())
            .track_focus(&self.focus)
            .relative()
            .size_full()
            .overflow_hidden()
            .bg(p.base)
            .when(p.design == DesignTheme::Glass, |s| {
                s.child(theme::glass_tint(p))
            })
            .text_color(p.ink)
            .text_size(px(14.))
            .when(!font.is_empty(), |s| s.font_family(font))
            .on_action(cx.listener(|app, _: &AddProfile, w, cx| {
                if !app.modal() {
                    app.import_dialog(None, w, cx)
                }
            }))
            .on_action(
                cx.listener(|app, _: &ShowSettings, w, cx| app.navigate(Watch::Settings, w, cx)),
            )
            .on_action(cx.listener(|app, _: &ShowAbout, w, cx| {
                if !app.modal() {
                    app.about(w, cx)
                }
            }))
            .on_action(cx.listener(|app, _: &CheckUpdates, w, cx| app.check_app_updates(w, cx)))
            .on_action(cx.listener(|app, _: &QuickSwitch, w, cx| {
                if !app.modal() {
                    app.quick(w, cx)
                }
            }))
            .on_action(cx.listener(|app, _: &ToggleSidebar, _, cx| app.toggle_sidebar(cx)))
            .on_action(cx.listener(|app, _: &Submit, w, cx| app.submit_dialog(false, w, cx)))
            .on_action(cx.listener(|app, _: &CloseWindow, w, cx| {
                if app.should_close(w, cx) {
                    w.remove_window();
                }
            }))
            .on_action(cx.listener(|app, _: &Reload, _, cx| {
                if !app.modal() {
                    if app.page == Watch::Profiles {
                        app.refresh_profiles(None, cx);
                    } else {
                        app.send(Command::Refresh, cx);
                    }
                }
            }))
            .on_action(cx.listener(|app, _: &Find, w, cx| {
                if app.modal() {
                    return;
                }
                if app.page == Watch::Home {
                    app.quick(w, cx);
                } else {
                    app.search.update(cx, |s, cx| s.focus(w, cx));
                }
            }))
            .capture_key_down(cx.listener(|app, e: &KeyDownEvent, w, cx| {
                // GPUI still calls the first capture listener after a keystroke
                // interceptor consumed the event (including recorder Escape).
                if w.default_prevented() {
                    return;
                }
                let key = &e.keystroke;
                #[cfg(all(debug_assertions, feature = "ui-driver"))]
                if driven() && app.drive_desktop(key, w, cx) {
                    cx.stop_propagation();
                    return;
                }
                if app.quick_key(&key.key, w, cx) || app.policy_key(&key.key, w, cx) {
                    cx.stop_propagation();
                    return;
                }
                if key.key == "escape" {
                    if app.dialog.is_some() {
                        app.close_dialog(w, cx);
                    } else if app.chain_editor.is_some() {
                        app.close_chain(w, cx);
                    } else if app.share.is_some() {
                        app.close_share(w, cx);
                    } else if app.structured_editor.is_some() {
                        app.close_structured(w, cx);
                    } else if app.uwp.is_some() {
                        app.close_uwp(w, cx);
                    } else if app.profile_menu.take().is_some() {
                        cx.notify();
                    } else if (app.page == Watch::Rules && app.back_rule_view(w, cx))
                        || (app.page == Watch::Connections
                            && app.inspect.back_from_connection_rule())
                    {
                        app.focus.focus(w, cx);
                        cx.notify();
                    } else {
                        app.search.update(cx, |s, cx| s.set_value("", w, cx));
                        app.focus.focus(w, cx);
                    }
                    cx.stop_propagation();
                } else if (key.modifiers.platform || key.modifiers.control)
                    && !app.modal()
                    && let Ok(i @ 1..=8) = key.key.parse::<usize>()
                {
                    app.navigate(PAGES[i - 1], w, cx);
                    cx.stop_propagation();
                }
            }))
            .on_drop(cx.listener(|app, paths: &ExternalPaths, _, _| {
                app.queued
                    .extend(paths.paths().iter().take(32).cloned().map(Request::File));
            }))
            .child(self.sidebar(side, short, p, cx))
            .child(
                col()
                    .flex_1()
                    .min_w_0()
                    .h_full()
                    .bg(p.main)
                    .child(self.header(p, area, pad, side, cx))
                    .child(
                        col()
                            .flex_1()
                            .min_h_0()
                            .px(px(pad))
                            .pt(px(if short { 12. } else { 16. }))
                            .child(body)
                            .child(self.status_bar(p, area, short, cx)),
                    ),
            )
            .children(overlay.map(|layer| layer.key_context("JetClashModal")))
            .children(toast)
    }
}

struct StartupError {
    root: PathBuf,
    message: String,
}
impl Render for StartupError {
    fn render(&mut self, w: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        let p = Palette::new(&Preferences::default(), w.appearance());
        let root = self.root.clone();
        col()
            .size_full()
            .bg(p.panel)
            .p(px(25.))
            .gap(px(14.))
            .child(row().gap(px(12.)).child(art(Art::Mark, 38.)).child(strong(
                t("JetClash couldn’t start"),
                19.,
                p.ink,
            )))
            .child(text(self.message.clone(), 14., p.dim))
            .child(text(
                t("Your configuration has been preserved. Check permissions and available space."),
                13.,
                p.muted,
            ))
            .child(spacer())
            .child(
                row()
                    .justify_end()
                    .gap(px(12.))
                    .child(
                        action("locate", t("Show data folder"), None, false, p)
                            .on_click(move |_, _, cx| cx.reveal_path(&root)),
                    )
                    .child(action("quit", t("Quit"), None, true, p).on_click(|_, _, cx| cx.quit())),
            )
    }
}
pub fn problem(
    root: PathBuf,
    err: anyhow::Error,
    startup: crate::window_startup::Startup,
    cx: &mut App,
) {
    install(&Preferences::default(), cx);
    let size = size(px(520.), px(275.));
    let opts = WindowOptions {
        window_bounds: Some(WindowBounds::Windowed(Bounds::centered(None, size, cx))),
        window_min_size: Some(size),
        ..Default::default()
    };
    let opening = gpui_kit::open_window(opts, cx, move |_, cx| {
        cx.new(|_| StartupError {
            root,
            message: localized(&err.to_string()),
        })
    });
    startup.watch(opening, cx);
    if !driven() {
        cx.activate(true);
    }
}
