use super::*;
use gpui_kit::{base::TestSupportExt, component::tooltip::Tooltip};
use jetclash::{
    controller::Group,
    data::Mode,
    display::{Delay, Matcher},
    worker::DelayTarget,
};
use std::collections::HashSet;

mod hover;
mod query;
mod readings;
use query::NodeQuery;
pub(super) use readings::{DelayStore, source_changed};

#[derive(Clone, Copy)]
pub(super) struct Reading {
    pub delay: Delay,
    // Only a completed test in this process has a monotonic freshness clock.
    pub at: Option<Instant>,
    pub tested: Option<u64>,
    testing: bool,
}

#[cfg(test)]
impl From<Delay> for Reading {
    fn from(delay: Delay) -> Self {
        Self {
            delay,
            at: Some(Instant::now()),
            tested: None,
            testing: delay == Delay::Testing,
        }
    }
}

pub(super) type DelayCache = HashMap<Arc<str>, HashMap<String, Reading>>;

pub(super) fn lookup_delay(cache: &DelayCache, state: &State, group: &Group, node: &Node) -> Delay {
    if node.kind.is_empty() {
        return Delay::Untested;
    }
    if let Some(reading) = cache
        .get(group.name.as_str())
        .and_then(|rows| rows.get(&node.name))
    {
        if reading.delay == Delay::Testing {
            let previous = history(state, group, node);
            if previous != Delay::Untested {
                return previous;
            }
        }
        return reading.delay;
    }
    history(state, group, node)
}

pub(super) fn history(state: &State, group: &Group, node: &Node) -> Delay {
    // The controller already excludes shared nodes from generic history.
    // Even a unique node's history cannot attest to a custom endpoint.
    if group.test_url.is_some()
        || state.active().group_test_urls.contains_key(&group.name)
        || state.preferences.test_url != jetclash::data::DEFAULT_TEST
    {
        return Delay::Untested;
    }
    Delay::classify(
        node.delay.and_then(|value| value.try_into().ok()),
        state.preferences.timeout_ms,
    )
}

fn timed_out_nodes<'a>(
    cache: &'a DelayCache,
    state: &'a State,
    group: &'a Group,
    visible: &'a [usize],
) -> impl Iterator<Item = &'a str> {
    let mut seen = HashSet::new();
    // This list powers only the explicit "Retest timed-out nodes" button.
    // A restored timeout is actionable without triggering a background retry.
    visible.iter().filter_map(move |&i| {
        let node = &group.nodes[i];
        let name = node.name.as_str();
        (!name.is_empty()
            && lookup_delay(cache, state, group, node) == Delay::Timeout
            && seen.insert(name))
        .then_some(name)
    })
}

// In direct mode the group page previews GLOBAL, but no selection takes
// effect until the user leaves direct mode. The tray keeps the rule groups.
pub(super) fn in_mode(name: &str, mode: Mode, tray: bool) -> bool {
    (name == "GLOBAL") == (mode == Mode::Global || (mode == Mode::Direct && !tray))
}

pub(super) fn page_group_count(groups: &[Group], mode: Mode, show_hidden: bool) -> usize {
    // Avoid allocating a vector of every group on every dashboard repaint.
    if mode == Mode::Rule {
        let count = groups
            .iter()
            .filter(|g| (!g.hidden || show_hidden) && g.name != "GLOBAL")
            .count();
        if count != 0 {
            return count;
        }
    }
    page_groups(groups, mode, show_hidden).len()
}

// Resolve navigation from the snapshot before applying search, favorites or
// type filters. A Rule fallback only exposes GLOBAL for editing.
pub(super) fn page_groups(groups: &[Group], mode: Mode, show_hidden: bool) -> Vec<usize> {
    let visible = |g: &Group| !g.hidden || show_hidden;
    if mode == Mode::Rule {
        let normal: Vec<_> = groups
            .iter()
            .enumerate()
            .filter(|(_, g)| visible(g) && g.name != "GLOBAL")
            .map(|(i, _)| i)
            .collect();
        if !normal.is_empty() {
            return normal;
        }
    }
    let Some(root) = groups.iter().position(|g| g.name == "GLOBAL" && visible(g)) else {
        return Vec::new();
    };
    let mut path = vec![root];
    if mode != Mode::Global {
        return path;
    }

    // Only a single-choice group can identify the next hop. Removing each
    // visited name bounds the walk by the number of groups, even in cycles.
    let mut remaining: HashMap<_, _> = groups
        .iter()
        .enumerate()
        .filter(|(_, g)| visible(g) && g.name != "GLOBAL")
        .map(|(i, g)| (g.name.as_str(), i))
        .collect();
    let mut parent = &groups[root];
    while manual(parent)
        || ["urltest", "url-test", "fallback"]
            .iter()
            .any(|kind| parent.kind.eq_ignore_ascii_case(kind))
    {
        let name = parent.now.as_str();
        if matches!(
            name,
            "" | "DIRECT" | "REJECT" | "REJECT-DROP" | "PASS" | "PASS-RULE" | "COMPATIBLE"
        ) {
            break;
        }
        let Some(child) = remaining.remove(name) else {
            break;
        };
        if !parent.nodes.iter().any(|node| {
            node.name == name && !node.kind.is_empty() && node.kind == groups[child].kind
        }) {
            break;
        }
        path.push(child);
        parent = &groups[child];
    }
    path
}

fn proxy_row() -> Div {
    row().when(i18n::rtl(), |s| s.flex_row_reverse())
}

fn proxy_segments(p: Palette, id: &'static str, index: usize) -> Div {
    motion::track(p, id, Some(index)).when(i18n::rtl(), |s| s.flex_row_reverse())
}

const SPLIT_WIDTH: f32 = 810.;

fn split_view(width: f32, hidden: bool, collapsed: bool) -> bool {
    width >= SPLIT_WIDTH && !hidden && !collapsed
}

#[derive(Default)]
pub(super) struct Proxies {
    pub(super) group: String,
    providers: bool,
    options: bool,
    collapsed: bool,
    hide_rail: bool,
    split_mode: bool,
    expanded: HashSet<String>,
    initialized: bool,
    favorites: bool,
    filter: Filter,
    name_sort: bool,
    index: Option<Index>,
    order: Option<Order>,
    scroll: UniformListScrollHandle,
    last_mode: Option<Mode>,
    last_group: String,
}

#[derive(Clone, Copy, Default, PartialEq)]
enum Filter {
    #[default]
    All,
    Manual,
    Auto,
}

fn manual(g: &Group) -> bool {
    g.kind.eq_ignore_ascii_case("selector") || g.kind.eq_ignore_ascii_case("select")
}

fn can_select(g: &Group, n: usize) -> bool {
    let node = &g.nodes[n];
    g.selectable && !node.kind.is_empty() && (g.now != node.name || (!manual(g) && !g.pinned))
}

// Keep the controller's original names for identity, routing and measurement.
fn label(name: &str, flags: bool) -> String {
    if flags {
        return name.to_owned();
    }
    let mut value = name.to_owned();
    value.retain(|c| !('\u{1f1e6}'..='\u{1f1ff}').contains(&c));
    if value.trim().is_empty() {
        name.into()
    } else {
        value.trim().into()
    }
}

#[derive(Default, PartialEq)]
struct Filters {
    mode: Mode,
    query: String,
    options: [bool; 3],
    hidden: bool,
    kind: Filter,
    favorites: Option<Vec<String>>,
}

// Search can touch the entire subscription. Invalidate on a new controller
// snapshot or filter change, never on individual latency events.
struct Index {
    groups: Arc<Vec<Group>>,
    filters: Filters,
    visible: Arc<Vec<usize>>,
    members: Vec<Option<Vec<usize>>>,
    by_delay: bool,
}

impl Index {
    fn new(
        groups: Arc<Vec<Group>>,
        filters: Filters,
        matcher: Matcher,
        delay: impl Fn(&Group, &Node) -> Delay,
    ) -> Self {
        let query = NodeQuery::parse(&filters.query);
        let stars = filters
            .favorites
            .as_ref()
            .map(|v| v.iter().collect::<HashSet<_>>());
        let mut visible = Vec::new();
        let mut members = vec![None; groups.len()];
        for i in page_groups(&groups, filters.mode, filters.hidden) {
            let group = &groups[i];
            if (filters.kind == Filter::Manual && !manual(group))
                || (filters.kind == Filter::Auto && manual(group))
            {
                continue;
            }
            let all = query.is_none() && matcher.matches(&group.name);
            if !all || stars.is_some() {
                let matches: Vec<_> = group
                    .nodes
                    .iter()
                    .enumerate()
                    .filter(|(_, node)| {
                        stars.as_ref().is_none_or(|s| s.contains(&node.name))
                            && match &query {
                                Some(query) => query.matches(node, || delay(group, node)),
                                None => {
                                    all || matcher.matches(&node.name)
                                        || matcher.matches(&node.kind)
                                }
                            }
                    })
                    .map(|(index, _)| index)
                    .collect();
                if matches.is_empty() {
                    continue;
                }
                members[i] = Some(matches);
            }
            visible.push(i);
        }
        Self {
            groups,
            filters,
            visible: Arc::new(visible),
            members,
            by_delay: matches!(query, Some(NodeQuery::Delay(..))),
        }
    }

    fn active(&self, name: &str) -> Option<usize> {
        self.visible
            .iter()
            .copied()
            .find(|&i| self.groups[i].name == name)
            .or_else(|| self.visible.first().copied())
    }
}

struct Order {
    group: usize,
    latency: bool,
    name: bool,
    testing: bool,
    nodes: Arc<Vec<usize>>,
}

fn sortable(delay: Delay) -> Delay {
    match delay {
        Delay::Measured(_) => delay,
        _ => Delay::Untested,
    }
}

impl Proxies {
    pub(super) fn measurements_finished(&mut self) {
        // Recompute a latency filter once at the end of a batch, keeping
        // targets in place while individual measurements arrive.
        if self.index.as_ref().is_some_and(|index| index.by_delay) {
            self.index = None;
        }
        self.order = None;
    }

    fn hover_enabled(&self, delay: u64) -> bool {
        delay != 0 && !self.providers && !self.collapsed && !self.hide_rail
    }

    fn open(&mut self, name: &str) {
        self.group = name.to_owned();
        self.last_group.clone_from(&self.group);
        self.collapsed = false;
        self.expanded.insert(name.to_owned());
        self.initialized = true;
        self.scroll = UniformListScrollHandle::default();
    }
}

impl JetClash {
    pub(super) fn clear_delay_results(&mut self) -> bool {
        self.delays.clear();
        self.proxies.measurements_finished();
        self.delay_store.clear(&self.root)
    }

    fn node_reading(&self, group: &Group, node: &Node) -> Option<&Reading> {
        self.delays
            .get(group.name.as_str())
            .and_then(|r| r.get(&node.name))
    }

    pub(super) fn delay_marker(&self, group: &Group, node: &Node) -> Option<Icon> {
        let reading = self.node_reading(group, node)?;
        if reading.testing {
            Some(Icon::Pulse)
        } else if reading.at.is_none() && reading.tested.is_some() {
            Some(Icon::History)
        } else {
            None
        }
    }

    pub(super) fn delay_detail(&self, group: &Group, node: &Node, mut detail: String) -> String {
        if let Some(reading) = self.node_reading(group, node) {
            if let Some(at) = reading.tested {
                let time = jetclash::runtime::log::timestamp(at, "%Y-%m-%d %H:%M:%S");
                detail.push_str(&format!(" · {} {time}", t("Last test")));
            }
            if reading.testing && reading.delay != Delay::Testing {
                detail.push_str(" · ");
                detail.push_str(t("Testing…"));
            }
        }
        detail
    }

    fn hover_ready(&self) -> bool {
        self.page == Watch::Proxies
            && !self.modal()
            && !self.suspended
            && self.core.running
            && self.pending.is_empty()
            && self.pref_pending.is_none()
            && self.updating.is_empty()
            && !self.updating_providers(false)
            && self
                .proxies
                .hover_enabled(self.state.preferences.hover_delay)
    }

    fn proxy_filters(&self, cx: &App) -> Filters {
        let prefs = &self.state.preferences;
        let search = self.search_options;
        Filters {
            mode: self.state.network.mode,
            query: self.query(cx),
            options: [
                search.match_case,
                search.match_whole_word,
                search.use_regular_expression,
            ],
            hidden: prefs.show_hidden_groups,
            kind: self.proxies.filter,
            favorites: self.proxies.favorites.then(|| prefs.favorites.clone()),
        }
    }

    pub(super) fn proxies_page(&mut self, p: Palette, width: f32, cx: &mut Context<Self>) -> Div {
        // A group supplied by the dashboard should open its grid even if the
        // previous visit ended on the providers tab or with a filter active.
        if self.proxies.group != self.proxies.last_group {
            self.proxies.providers = false;
            self.proxies.collapsed = false;
            self.proxies.filter = Filter::All;
            self.proxies.favorites = false;
            if !self.proxies.group.is_empty() {
                self.proxies.expanded.insert(self.proxies.group.clone());
                self.proxies.initialized = true;
            }
        }
        let has_proxy_providers = self.providers.iter().any(|v| {
            !v.rules
                && !v.kind.eq_ignore_ascii_case("Compatible")
                && !v.kind.eq_ignore_ascii_case("Inline")
        });
        if !has_proxy_providers && self.proxies.providers {
            self.proxies.providers = false;
        }
        let mut page = col().flex_1().min_h_0().min_w_0().gap(px(12.));
        let providers = self.proxies.providers;
        let options = self.proxies.options;
        let wide = width >= SPLIT_WIDTH;
        let split_mode = self.proxies.split_mode;
        let collapsed = self.proxies.collapsed;
        let rail = split_mode && split_view(width, self.proxies.hide_rail, collapsed);
        let rail_width = (width * 0.235).clamp(244., 278.);
        let mut bar = proxy_row()
            .flex_shrink_0()
            .flex_wrap()
            .gap(px(8.))
            .child(self.mode_switch(p, cx))
            .child(spacer());
        if self.testing {
            let stop = t("Stop");
            let cancel = if wide {
                action("proxy-cancel", stop, Some(Icon::Stop), true, p)
                    .when(i18n::rtl(), |s| s.flex_row_reverse())
            } else {
                tool("proxy-cancel", stop, Icon::Stop, p).bg(p.tint)
            };
            bar = bar.child(
                cancel.on_click(cx.listener(|app, _, _, cx| app.send(Command::CancelDelay, cx))),
            );
        }
        if !providers && !split_mode && self.core.running {
            let latency_sort = self.state.preferences.latency_sort;
            let name_sort = !latency_sort && self.proxies.name_sort;
            let mut sorts = proxy_segments(
                p,
                "proxy-top-sort",
                if latency_sort { 2 } else { name_sort as usize },
            );
            for (k, (title, on)) in [
                (t("Default"), !latency_sort && !name_sort),
                (t("Name"), name_sort),
                (t("Latency"), latency_sort),
            ]
            .into_iter()
            .enumerate()
            {
                sorts = sorts.child(
                    segment(("proxy-top-sort", k), title, on, p)
                        .px(px(8.))
                        .on_click(cx.listener(move |app, _, _, cx| {
                            app.proxies.name_sort = k == 1;
                            if latency_sort != (k == 2) {
                                app.prefs(cx, |v| v.latency_sort = k == 2);
                            }
                            cx.notify();
                        })),
                );
            }
            bar = bar
                .child(sorts)
                .child(self.proxy_stars("proxy-top-stars", p, cx));
        }
        if has_proxy_providers {
            bar = bar.child(
                proxy_segments(p, "proxy-view", providers as usize)
                    .child(
                        segment("proxy-groups", t("Groups"), !providers, p).on_click(cx.listener(
                            |app, _, _, cx| {
                                app.proxies.providers = false;
                                if app.proxies.split_mode {
                                    app.proxies.collapsed = true;
                                }
                                cx.notify();
                            },
                        )),
                    )
                    .child(
                        segment("proxy-providers", t("Providers"), providers, p).on_click(
                            cx.listener(|app, _, _, cx| {
                                app.proxies.providers = true;
                                app.proxies.options = false;
                                cx.notify();
                            }),
                        ),
                    ),
            );
        }
        if !providers {
            bar = bar.child(
                tool("proxy-options", t("View options"), Icon::Settings, p)
                    .when(options, |s| s.bg(p.tint))
                    .on_click(cx.listener(move |app, _, _, cx| {
                        app.proxies.options = !options;
                        cx.notify();
                    })),
            );
        }
        page = page.child(bar);
        if !self.core.running {
            let cleanup = tun::unknown(&self.core);
            let (glyph, title, detail, id, label) = if cleanup {
                (
                    Icon::Warning,
                    tun::unknown_label(),
                    self.tun_hint(),
                    "proxy-recover",
                    tun::retry_label(),
                )
            } else {
                (
                    Icon::Power,
                    t("Core is offline"),
                    t("Start the core to browse groups and test latency."),
                    "proxy-start",
                    t("Start core"),
                )
            };
            return page.child(
                card(p)
                    .flex_1()
                    .child(empty(glyph, title, detail, p))
                    .child(
                        center().pb(px(24.)).child(
                            action(
                                id,
                                label,
                                Some(if cleanup { Icon::Refresh } else { Icon::Power }),
                                true,
                                p,
                            )
                            .when(i18n::rtl(), |s| s.flex_row_reverse())
                            .on_click(cx.listener(
                                move |app, _, w, cx| {
                                    if cleanup {
                                        app.retry_tun_cleanup(w, cx);
                                    } else if !app.core.running {
                                        app.setting("run", w, cx);
                                    }
                                },
                            )),
                        ),
                    ),
            );
        }
        if providers {
            return page.child(self.proxy_providers(p, cx));
        }
        if options {
            page = page.child(self.proxy_options(p, cx));
        }
        let prefs = &self.state.preferences;
        let mode = self.state.network.mode;
        if mode == Mode::Direct {
            page = page.child(
                card(p).flex_shrink_0().px(px(14.)).py(px(10.)).child(
                    proxy_row()
                        .gap(px(8.))
                        .child(icon(Icon::Info, 16., p.blue))
                        .child(text(t("Direct mode bypasses proxy groups."), 13., p.dim)),
                ),
            );
        }
        let preselected = self.proxies.group != self.proxies.last_group;
        if preselected {
            self.proxies.scroll = UniformListScrollHandle::default();
            self.proxies.last_group.clone_from(&self.proxies.group);
        } else if self.proxies.last_mode.is_some_and(|m| m != mode) {
            self.proxies.group.clear();
            self.proxies.last_group.clear();
            self.proxies.filter = Filter::All;
            self.proxies.expanded.clear();
            self.proxies.initialized = false;
            self.proxies.scroll = UniformListScrollHandle::default();
        }
        self.proxies.last_mode = Some(mode);
        let filters = self.proxy_filters(cx);
        if self
            .proxies
            .index
            .as_ref()
            .is_none_or(|i| i.filters != filters || !Arc::ptr_eq(&i.groups, &self.groups))
        {
            if self
                .proxies
                .index
                .as_ref()
                .is_some_and(|i| !Arc::ptr_eq(&i.groups, &self.groups))
            {
                let live: HashSet<_> = self.groups.iter().map(|g| g.name.as_str()).collect();
                self.proxies
                    .expanded
                    .retain(|name| live.contains(name.as_str()));
                if self.proxies.expanded.is_empty() {
                    self.proxies.initialized = false;
                }
            }
            if self
                .proxies
                .index
                .as_ref()
                .is_some_and(|i| i.filters != filters)
            {
                self.proxies.scroll = UniformListScrollHandle::default();
            }
            self.proxies.index = Some(Index::new(
                self.groups.clone(),
                filters,
                self.matcher(cx),
                |g, node| self.delay_for(g, node),
            ));
            self.proxies.order = None;
        }
        if !split_mode {
            return self.proxies_accordion(page, width, p, cx);
        }
        let index = self.proxies.index.as_ref().unwrap();
        let current = index.active(&self.proxies.group);
        let mut body = proxy_row()
            .items_stretch()
            .gap(px(12.))
            .flex_1()
            .min_h_0()
            .min_w_0();
        if current.is_none() || collapsed || rail {
            let only = collapsed || current.is_none();
            let list = self
                .proxy_groups(current, rail, p, cx)
                .when(only, |s| s.flex_1())
                .when(!only, |s| s.w(px(rail_width)).flex_shrink_0());
            body = body.child(list);
            if only {
                return page.child(body);
            }
        }
        let i = current.unwrap();
        let group = &self.groups[i];
        let by_latency = prefs.latency_sort;
        let by_name = !by_latency && self.proxies.name_sort;
        if self.proxies.order.as_ref().is_none_or(|o| {
            o.group != i
                || o.latency != by_latency
                || o.name != by_name
                || (by_latency && o.testing != self.testing)
        }) {
            let mut nodes = index.members[i]
                .clone()
                .unwrap_or_else(|| (0..group.nodes.len()).collect());
            // Freeze ordering while measurements arrive to avoid moving click targets.
            if by_latency {
                nodes.sort_by_cached_key(|&n| sortable(self.delay_for(group, &group.nodes[n])));
            } else if by_name {
                nodes.sort_by_cached_key(|&n| group.nodes[n].name.to_lowercase());
            }
            self.proxies.order = Some(Order {
                group: i,
                latency: by_latency,
                name: by_name,
                testing: self.testing,
                nodes: Arc::new(nodes),
            });
        }
        let nodes = self.proxies.order.as_ref().unwrap().nodes.clone();
        let available = if rail {
            width - rail_width - 12.
        } else {
            width
        };
        let columns = usize::from(prefs.columns.clamp(1, 6))
            .min((available / 205.) as usize)
            .max(1);
        let mut grid = col()
            .flex_1()
            .min_w_0()
            .min_h_0()
            .gap(px(10.))
            .child(self.proxy_header(i, nodes.clone(), wide, rail, p, cx));
        if nodes.is_empty() {
            return page.child(body.child(grid.child(empty(
                Icon::Server,
                t("No nodes"),
                t("Check for provider updates."),
                p,
            ))));
        }
        let view = cx.entity();
        let groups = self.groups.clone();
        let compact = prefs.compact;
        let height = if compact { 74. } else { 90. };
        let list = uniform_list(
            "proxy-grid",
            nodes.len().div_ceil(columns),
            move |range, _, cx| {
                view.update(cx, |app, cx| {
                    let group = &groups[i];
                    range
                        .map(|r| {
                            let mut line =
                                proxy_row().gap(px(10.)).w_full().h(px(height)).pb(px(10.));
                            for c in 0..columns {
                                line = match nodes.get(r * columns + c) {
                                    Some(&n) => line.child(app.proxy_node(group, i, n, p, cx)),
                                    None => line.child(spacer()),
                                };
                            }
                            line
                        })
                        .collect()
                })
            },
        )
        .track_scroll(&self.proxies.scroll)
        .flex_1()
        .min_h_0();
        grid = grid.child(list);
        page.child(body.child(grid))
    }

    fn proxy_options(&self, p: Palette, cx: &Context<Self>) -> Div {
        let prefs = self.display_preferences();
        let mut choices = proxy_segments(
            p,
            "proxy-columns",
            usize::from(prefs.columns.saturating_sub(1)),
        );
        for n in 1u8..=6 {
            choices = choices.child(
                segment(
                    ("proxy-columns", usize::from(n)),
                    n.to_string(),
                    prefs.columns == n,
                    p,
                )
                .px(px(8.))
                .on_click(cx.listener(move |app, _, _, cx| app.prefs(cx, |v| v.columns = n))),
            );
        }
        let mut bar = proxy_row()
            .flex_wrap()
            .bg(p.card)
            .rounded(px(p.radius.card))
            .p(px(8.))
            .gap(px(5.))
            .flex_shrink_0()
            .child(
                proxy_row()
                    .gap(px(6.))
                    .child(text(t("Columns"), 12., p.dim))
                    .child(choices),
            )
            .child(spacer());
        for (i, (title, on)) in [
            (t("Flags"), prefs.show_flags),
            (t("Icons"), prefs.show_group_icons),
            (t("Hidden groups"), prefs.show_hidden_groups),
            (t("Switch parent"), prefs.auto_select_parent),
            (t("groups::Toggle sidebar"), self.proxies.split_mode),
        ]
        .into_iter()
        .enumerate()
        {
            bar = bar.child(
                p.hit(("proxy-pref", i), title)
                    .aria_selected(on)
                    .when(i == 3, |s| {
                        s.tooltip(|w, cx| {
                            Tooltip::new(t("In Rule mode, choosing a node switches the first visible manual parent to this group if no manual parent already selects it."))
                            .build(w, cx)
                        })
                    })
                    .when(i18n::rtl(), |s| s.flex_row_reverse())
                    .flex_shrink_0()
                    .px(px(8.))
                    .gap(px(5.))
                    .h(px(32.))
                    .rounded(px(p.radius.pill))
                    .bg(if on { p.tint } else { p.soft })
                    .hover(move |s| s.bg(p.hover))
                    .child(icon(
                        if on { Icon::CheckCircle } else { Icon::Circle },
                        15.,
                        if on { p.blue } else { p.muted },
                    ))
                    .child(text(title, 12., if on { p.blue } else { p.dim }).whitespace_nowrap())
                    .on_click(cx.listener(move |app, _, _, cx| match i {
                        0 => app.prefs(cx, |v| v.show_flags = !on),
                        1 => app.prefs(cx, |v| v.show_group_icons = !on),
                        2 => app.prefs(cx, |v| v.show_hidden_groups = !on),
                        3 => app.prefs(cx, |v| v.auto_select_parent = !on),
                        _ => {
                            app.proxies.split_mode = !on;
                            app.proxies.collapsed = false;
                            cx.notify();
                        }
                    })),
            );
        }
        bar
    }

    fn proxy_groups(
        &self,
        current: Option<usize>,
        rail: bool,
        p: Palette,
        cx: &Context<Self>,
    ) -> Div {
        let index = self.proxies.index.as_ref().unwrap();
        let mut filters = proxy_segments(p, "proxy-filter", self.proxies.filter as usize)
            .flex_shrink(1.)
            .min_w_0();
        for (i, (kind, title)) in [
            (Filter::All, t("All")),
            (Filter::Manual, t("Manual")),
            (Filter::Auto, t("Auto")),
        ]
        .into_iter()
        .enumerate()
        {
            filters = filters.child(
                segment(("proxy-filter", i), title, self.proxies.filter == kind, p)
                    .px(px(6.))
                    .min_w_0()
                    .overflow_hidden()
                    .tooltip(move |w, cx| Tooltip::new(title).build(w, cx))
                    .on_click(cx.listener(move |app, _, _, cx| {
                        app.proxies.filter = kind;
                        cx.notify();
                    })),
            );
        }
        let mut panel = card(p).relative().min_h_0().p(px(9.)).gap(px(8.)).child(
            proxy_row()
                .gap(px(3.))
                .child(filters)
                .child(spacer())
                .child(self.proxy_stars("proxy-rail-stars", p, cx)),
        );
        if current.is_none() {
            return panel.child(empty(
                Icon::Search,
                t("No matching groups"),
                if self.groups.is_empty() {
                    t("Refresh or check the active profile.")
                } else {
                    t("Check search, favorites and hidden groups.")
                },
                p,
            ));
        }
        let visible = index.visible.clone();
        let groups = self.groups.clone();
        let prefs = &self.state.preferences;
        let flags = prefs.show_flags;
        let icons = prefs.show_group_icons;
        let hover = current
            .filter(|_| rail && self.hover_ready())
            .map(|active| {
                let rows = hover::Rows::default();
                let listener = rows.clone().listener(
                    cx.weak_entity(),
                    visible.clone(),
                    active,
                    self.state.clone(),
                );
                (rows, listener)
            });
        let rows = hover.as_ref().map(|(rows, _)| rows.clone());
        let view = cx.entity();
        panel = panel.child(
            uniform_list("proxy-rail", visible.len(), move |range, _, cx| {
                view.update(cx, |_, cx| {
                    range
                        .map(|pos| {
                            let i = visible[pos];
                            let g = &groups[i];
                            let selected = current == Some(i);
                            let name = g.name.clone();
                            let detail = format!("{} · {}", label(&g.name, flags), g.kind);
                            let color = if selected { p.blue } else { p.dim };
                            col().h(px(63.)).pb(px(4.)).child(
                                p.hit(("proxy-group", i), name.clone())
                                    .relative()
                                    .aria_selected(selected)
                                    .when(i18n::rtl(), |s| s.flex_row_reverse())
                                    .when_some(rows.as_ref(), |s, rows| s.child(rows.marker(i)))
                                    .size_full()
                                    .rounded(px(p.radius.row))
                                    .px(px(10.))
                                    .gap(px(8.))
                                    .when(selected, |s| s.bg(p.tint))
                                    .when(!selected, |s| s.hover(move |s| s.bg(p.soft)))
                                    .when(icons, |s| {
                                        s.child(icon(
                                            if manual(g) { Icon::Branch } else { Icon::Gauge },
                                            19.,
                                            color,
                                        ))
                                    })
                                    .child(
                                        col()
                                            .when(i18n::rtl(), |s| s.text_right())
                                            .min_w_0()
                                            .flex_1()
                                            .gap(px(2.))
                                            .child(
                                                strong(label(&name, flags), 13.5, color).truncate(),
                                            )
                                            .child(
                                                text(
                                                    if g.now.is_empty() {
                                                        g.kind.clone()
                                                    } else {
                                                        label(&g.now, flags)
                                                    },
                                                    12.,
                                                    p.muted,
                                                )
                                                .truncate(),
                                            ),
                                    )
                                    .when(g.hidden, |s| s.child(icon(Icon::EyeOff, 14., p.muted)))
                                    .child(text(g.nodes.len().to_string(), 12., color))
                                    .tooltip(move |w, cx| Tooltip::new(detail.clone()).build(w, cx))
                                    .on_click(cx.listener(move |app, _, _, cx| {
                                        app.proxies.open(&name);
                                        cx.notify();
                                    })),
                            )
                        })
                        .collect()
                })
            })
            .flex_1()
            .min_h_0(),
        );
        panel.when_some(hover, |s, (_, listener)| s.child(listener))
    }

    fn proxy_stars(&self, id: &'static str, p: Palette, cx: &Context<Self>) -> Button {
        let on = self.proxies.favorites;
        p.hit(id, t("Favorites only"))
            .size(px(32.))
            .flex_shrink_0()
            .justify_center()
            .rounded(px(p.radius.pill))
            .when(on, |s| s.bg(p.tint))
            .hover(move |s| s.bg(p.hover))
            .child(icon(
                if on { Icon::Favorite } else { Icon::Star },
                17.,
                if on { p.blue } else { p.dim },
            ))
            .on_click(cx.listener(move |app, _, _, cx| {
                app.proxies.favorites = !on;
                cx.notify();
            }))
    }

    fn proxy_header(
        &self,
        i: usize,
        nodes: Arc<Vec<usize>>,
        wide: bool,
        rail: bool,
        p: Palette,
        cx: &Context<Self>,
    ) -> Div {
        let g = &self.groups[i];
        let prefs = &self.state.preferences;
        let pin = g.selectable && !manual(g);
        let group = g.name.clone();
        let count = if nodes.len() == g.nodes.len() {
            nodes.len().to_string()
        } else {
            format!("{}/{}", nodes.len(), g.nodes.len())
        };
        let mut header = proxy_row()
            .gap(px(8.))
            .when(wide, |s| {
                s.child(
                    tool(
                        "proxy-sidebar",
                        t("groups::Toggle sidebar"),
                        Icon::Collapse,
                        p,
                    )
                    .on_click(cx.listener(move |app, _, _, cx| {
                        app.proxies.hide_rail = rail;
                        cx.notify();
                    })),
                )
            })
            .child(
                p.hit("proxy-collapse", t("Collapse nodes"))
                    .when(i18n::rtl(), |s| s.flex_row_reverse())
                    .min_w_0()
                    .flex_1()
                    .gap(px(6.))
                    .rounded(px(p.radius.row))
                    .hover(move |s| s.bg(p.soft))
                    .child(
                        headline(label(&group, prefs.show_flags), p)
                            .min_w_0()
                            .truncate(),
                    )
                    .child(text(count, 12., p.muted).flex_shrink_0())
                    .child(icon(Icon::Down, 14., p.muted))
                    .on_click(cx.listener(|app, _, _, cx| {
                        app.proxies.collapsed = true;
                        cx.notify();
                    })),
            );
        if pin && g.pinned {
            let resume = t("Resume auto");
            let button = if resume.chars().count() > 12 {
                tool("proxy-auto", resume, Icon::Gauge, p).bg(p.tint)
            } else {
                link("proxy-auto", resume, p)
            };
            header = header.child(button.on_click(cx.listener(move |app, _, _, cx| {
                app.send(
                    Command::Select {
                        group: group.clone(),
                        node: None,
                    },
                    cx,
                )
            })));
        }
        let target = DelayTarget::new(&self.state, g);
        let edit = target.clone();
        let title = t("Group test URL");
        let custom = self.state.active().group_test_urls.get(&g.name).cloned();
        let group_name = g.name.clone();
        header = header.child(
            tool("proxy-test-url", title, Icon::Link, p)
                .when(custom.is_some(), |s| s.bg(p.tint))
                .on_click(cx.listener(move |app, _, w, cx| {
                    let target = edit.clone();
                    let form = dialog::Form::new(title, Icon::Link)
                        .caption(group_name.clone())
                        .field(
                            "url",
                            t("Test URL"),
                            custom.as_deref().unwrap_or(""),
                            t("Leave blank for group or default URL"),
                        );
                    app.form(form, w, cx, move |_, values| {
                        let url = values.get("url").trim();
                        if !url.is_empty() {
                            jetclash::data::validate_test_url(url)?;
                        }
                        Ok(Command::GroupTestUrl(target.clone(), url.into()))
                    });
                })),
        );
        if !self.testing && !nodes.is_empty() {
            let groups = self.groups.clone();
            if timed_out_nodes(&self.delays, &self.state, g, &nodes)
                .next()
                .is_some()
            {
                let visible = nodes.clone();
                let snapshot = groups.clone();
                let retry = target.clone();
                header = header.child(
                    tool(
                        "proxy-retest-timeouts",
                        t("Retest timed-out nodes"),
                        Icon::Refresh,
                        p,
                    )
                    .on_click(cx.listener(move |app, _, _, cx| {
                        if app.testing
                            || !Arc::ptr_eq(&snapshot, &app.groups)
                            || app.proxies.order.as_ref().is_none_or(|order| {
                                order.group != i || !Arc::ptr_eq(&order.nodes, &visible)
                            })
                        {
                            return;
                        }
                        let names: Vec<_> =
                            timed_out_nodes(&app.delays, &app.state, &snapshot[i], &visible)
                                .map(str::to_owned)
                                .collect();
                        if !names.is_empty() {
                            app.send(Command::Delay(retry.clone(), names), cx);
                        }
                    })),
                );
            }
            header = header.child(
                action(
                    "proxy-test",
                    if nodes.len() == g.nodes.len() {
                        t("delay::Test all")
                    } else {
                        t("Test filtered")
                    },
                    Some(Icon::Bolt),
                    true,
                    p,
                )
                .when(i18n::rtl(), |s| s.flex_row_reverse())
                .on_click(cx.listener(move |app, _, _, cx| {
                    let names = nodes
                        .iter()
                        .map(|&n| &groups[i].nodes[n])
                        .filter(|n| !n.kind.is_empty())
                        .map(|n| n.name.clone())
                        .collect();
                    app.send(Command::Delay(target.clone(), names), cx);
                })),
            );
        }
        let latency = prefs.latency_sort;
        let name = !latency && self.proxies.name_sort;
        let mut sorts = proxy_segments(p, "proxy-sort", if latency { 2 } else { name as usize })
            .flex_shrink(1.)
            .min_w_0();
        for (k, (title, on)) in [
            (t("Default"), !latency && !name),
            (t("Name"), name),
            (t("Latency"), latency),
        ]
        .into_iter()
        .enumerate()
        {
            sorts = sorts.child(
                segment(("proxy-sort", k), title, on, p)
                    .px(px(8.))
                    .min_w_0()
                    .overflow_hidden()
                    .tooltip(move |w, cx| Tooltip::new(title).build(w, cx))
                    .on_click(cx.listener(move |app, _, _, cx| {
                        app.proxies.name_sort = k == 1;
                        if latency != (k == 2) {
                            app.prefs(cx, |v| v.latency_sort = k == 2);
                        }
                        cx.notify();
                    })),
            );
        }
        let policy = if !g.selectable {
            t("Auto · read only")
        } else if pin && g.pinned {
            t("Pinned")
        } else if pin {
            t("Auto · click to pin")
        } else {
            t("Manual")
        };
        let current = if g.now.is_empty() {
            "—".into()
        } else {
            label(&g.now, prefs.show_flags)
        };
        card(p)
            .flex_shrink_0()
            .p(px(12.))
            .gap(px(8.))
            .child(header)
            .child(
                proxy_row()
                    .gap(px(7.))
                    .child(
                        proxy_row()
                            .gap(px(7.))
                            .flex_1()
                            .min_w_0()
                            .child(
                                badge(policy, p.blue, p)
                                    .max_w(relative(0.72))
                                    .overflow_hidden()
                                    .id("proxy-policy")
                                    .tooltip(move |w, cx| Tooltip::new(policy).build(w, cx)),
                            )
                            .child(
                                text(current.clone(), 12.5, p.dim)
                                    .min_w_0()
                                    .truncate()
                                    .id("proxy-current")
                                    .tooltip(move |w, cx| {
                                        Tooltip::new(current.clone()).build(w, cx)
                                    }),
                            ),
                    )
                    .when(!rail, |s| {
                        s.child(self.proxy_stars("proxy-grid-stars", p, cx))
                    })
                    .child(sorts),
            )
    }

    fn proxies_accordion(
        &mut self,
        page: Div,
        width: f32,
        p: Palette,
        cx: &mut Context<Self>,
    ) -> Div {
        let visible = self.proxies.index.as_ref().unwrap().visible.clone();
        if !self.proxies.initialized
            && self.proxies.expanded.is_empty()
            && let Some(&first) = visible.first()
        {
            self.proxies
                .expanded
                .insert(self.groups[first].name.clone());
            self.proxies.initialized = true;
        }
        if visible.is_empty() {
            return page.child(card(p).flex_1().child(empty(
                Icon::Search,
                t("No matching groups"),
                if self.groups.is_empty() {
                    t("Refresh or check the active profile.")
                } else {
                    t("Check search, favorites and hidden groups.")
                },
                p,
            )));
        }
        let prefs = &self.state.preferences;
        let columns = usize::from(prefs.columns.clamp(1, 6))
            .min(((width - 36.).max(220.) / 210.) as usize)
            .max(1);
        let auto_expand_search = !self
            .proxies
            .index
            .as_ref()
            .unwrap()
            .filters
            .query
            .is_empty()
            || self.proxies.favorites;
        let mut list = div()
            .id("proxy-accordion")
            .overflow_y_scroll()
            .flex_1()
            .min_h_0()
            .min_w_0()
            .flex()
            .flex_col()
            .gap(px(10.))
            .pb(px(12.));
        for &gi in visible.iter() {
            let expanded =
                auto_expand_search || self.proxies.expanded.contains(&self.groups[gi].name);
            list = list.child(self.proxy_group_card(gi, expanded, columns, p, cx));
        }
        page.child(list)
    }

    fn proxy_group_card(
        &self,
        gi: usize,
        expanded: bool,
        columns: usize,
        p: Palette,
        cx: &Context<Self>,
    ) -> Div {
        let g = &self.groups[gi];
        let prefs = &self.state.preferences;
        let flags = prefs.show_flags;
        let index = self.proxies.index.as_ref().unwrap();
        let mut nodes = index.members[gi]
            .clone()
            .unwrap_or_else(|| (0..g.nodes.len()).collect());
        let by_latency = prefs.latency_sort;
        let by_name = !by_latency && self.proxies.name_sort;
        if by_latency && !self.testing {
            nodes.sort_by_cached_key(|&n| sortable(self.delay_for(g, &g.nodes[n])));
        } else if by_name {
            nodes.sort_by_cached_key(|&n| g.nodes[n].name.to_lowercase());
        }
        let pin = g.selectable && !manual(g);
        let group_name = g.name.clone();
        let toggle_name = group_name.clone();
        let count = if nodes.len() == g.nodes.len() {
            nodes.len().to_string()
        } else {
            format!("{}/{}", nodes.len(), g.nodes.len())
        };
        let active_node = g.nodes.iter().find(|n| n.name == g.now);
        let active_delay = active_node.map(|n| latency(self.delay_for(g, n), p));
        let active_label = if g.now.is_empty() {
            "—".into()
        } else {
            label(&g.now, flags)
        };
        let chevron = if expanded {
            Icon::Down
        } else if i18n::rtl() {
            Icon::Left
        } else {
            Icon::Right
        };
        let mut header_left = p
            .hit(("proxy-acc-toggle", gi), group_name.clone())
            .when(i18n::rtl(), |s| s.flex_row_reverse())
            .flex_1()
            .min_w_0()
            .h(px(40.))
            .px(px(6.))
            .gap(px(9.))
            .rounded(px(p.radius.row))
            .hover(move |s| s.bg(p.soft))
            .child(icon(chevron, 14., if expanded { p.blue } else { p.muted }))
            .when(prefs.show_group_icons, |s| {
                s.child(icon(
                    if manual(g) { Icon::Branch } else { Icon::Gauge },
                    17.,
                    if expanded { p.blue } else { p.dim },
                ))
            })
            .child(
                strong(label(&group_name, flags), 14.5, p.ink)
                    .min_w_0()
                    .truncate(),
            )
            .child(badge(
                if pin && g.pinned {
                    t("Pinned")
                } else if manual(g) {
                    t("Manual")
                } else {
                    t("Auto")
                },
                if expanded { p.blue } else { p.dim },
                p,
            ))
            .child(text(count, 12., p.muted).flex_shrink_0())
            .when(g.hidden, |s| s.child(icon(Icon::EyeOff, 14., p.muted)))
            .child(spacer())
            .child(
                proxy_row()
                    .flex_shrink_1()
                    .min_w_0()
                    .max_w(px(280.))
                    .gap(px(6.))
                    .px(px(9.))
                    .py(px(3.))
                    .rounded(px(p.radius.pill))
                    .bg(p.soft)
                    .child(text(active_label.clone(), 12.5, p.ink).min_w_0().truncate())
                    .when_some(active_delay, |s, (ms, fg)| {
                        s.child(text(ms, 11.5, fg).flex_shrink_0())
                    }),
            )
            .on_click(cx.listener(move |app, _, _, cx| {
                if !app.proxies.expanded.remove(&toggle_name) {
                    app.proxies.expanded.insert(toggle_name.clone());
                }
                app.proxies.initialized = true;
                cx.notify();
            }));
        let detail = active_node
            .map(|n| self.delay_detail(g, n, active_label.clone()))
            .unwrap_or(active_label);
        header_left = header_left.tooltip(move |w, cx| Tooltip::new(detail.clone()).build(w, cx));
        let mut actions = proxy_row().gap(px(6.)).flex_shrink_0();
        if pin && g.pinned {
            let resume_group = group_name.clone();
            actions = actions.child(link(("proxy-acc-auto", gi), t("Resume auto"), p).on_click(
                cx.listener(move |app, _, _, cx| {
                    app.send(
                        Command::Select {
                            group: resume_group.clone(),
                            node: None,
                        },
                        cx,
                    )
                }),
            ));
        }
        let target = DelayTarget::new(&self.state, g);
        let edit = target.clone();
        let title = t("Group test URL");
        let custom = self.state.active().group_test_urls.get(&g.name).cloned();
        let url_group = group_name.clone();
        actions = actions.child(
            tool(("proxy-acc-url", gi), title, Icon::Link, p)
                .when(custom.is_some(), |s| s.bg(p.tint))
                .on_click(cx.listener(move |app, _, w, cx| {
                    let target = edit.clone();
                    let form = dialog::Form::new(title, Icon::Link)
                        .caption(url_group.clone())
                        .field(
                            "url",
                            t("Test URL"),
                            custom.as_deref().unwrap_or(""),
                            t("Leave blank for group or default URL"),
                        );
                    app.form(form, w, cx, move |_, values| {
                        let url = values.get("url").trim();
                        if !url.is_empty() {
                            jetclash::data::validate_test_url(url)?;
                        }
                        Ok(Command::GroupTestUrl(target.clone(), url.into()))
                    });
                })),
        );
        if !self.testing && !nodes.is_empty() {
            let timed_out: Vec<String> = timed_out_nodes(&self.delays, &self.state, g, &nodes)
                .map(str::to_owned)
                .collect();
            if !timed_out.is_empty() {
                let retry = target.clone();
                actions = actions.child(
                    tool(
                        ("proxy-acc-retest", gi),
                        t("Retest timed-out nodes"),
                        Icon::Refresh,
                        p,
                    )
                    .on_click(cx.listener(move |app, _, _, cx| {
                        app.send(Command::Delay(retry.clone(), timed_out.clone()), cx);
                    })),
                );
            }
            let testable: Vec<String> = nodes
                .iter()
                .map(|&n| &g.nodes[n])
                .filter(|n| !n.kind.is_empty())
                .map(|n| n.name.clone())
                .collect();
            if !testable.is_empty() {
                let test_target = target.clone();
                if expanded {
                    actions = actions.child(
                        action(
                            ("proxy-acc-test", gi),
                            if nodes.len() == g.nodes.len() {
                                t("delay::Test all")
                            } else {
                                t("Test filtered")
                            },
                            Some(Icon::Bolt),
                            true,
                            p,
                        )
                        .when(i18n::rtl(), |s| s.flex_row_reverse())
                        .on_click(cx.listener(move |app, _, _, cx| {
                            app.send(Command::Delay(test_target.clone(), testable.clone()), cx);
                        })),
                    );
                } else {
                    actions = actions.child(
                        tool(("proxy-acc-test", gi), t("delay::Test all"), Icon::Bolt, p).on_click(
                            cx.listener(move |app, _, _, cx| {
                                app.send(Command::Delay(test_target.clone(), testable.clone()), cx);
                            }),
                        ),
                    );
                }
            }
        }
        let header = proxy_row()
            .px(px(10.))
            .py(px(8.))
            .gap(px(8.))
            .child(header_left)
            .child(actions);
        let mut container = card(p)
            .flex_shrink_0()
            .border_1()
            .border_color(if expanded { p.blue.alpha(0.32) } else { p.line })
            .child(header);
        if !expanded {
            return container;
        }
        let compact = prefs.compact;
        let row_h = if compact { 68. } else { 78. };
        let mut body = col()
            .border_t_1()
            .border_color(p.line)
            .p(px(12.))
            .gap(px(9.));
        if nodes.is_empty() {
            body = body.child(empty(
                Icon::Server,
                t("No nodes"),
                t("Check for provider updates."),
                p,
            ));
        } else {
            for chunk in nodes.chunks(columns) {
                let mut line = proxy_row().gap(px(9.)).w_full().h(px(row_h));
                for c in 0..columns {
                    line = match chunk.get(c) {
                        Some(&n) => line.child(self.proxy_node(g, gi, n, p, cx)),
                        None => line.child(spacer()),
                    };
                }
                body = body.child(line);
            }
        }
        container = container.child(body);
        container
    }

    fn proxy_node(&self, g: &Group, gi: usize, n: usize, p: Palette, cx: &Context<Self>) -> Div {
        let key = gi * 100_000 + n;
        let node = &g.nodes[n];
        let selected = g.now == node.name;
        let prefs = &self.state.preferences;
        let color = if selected { p.blue } else { p.ink };
        let name = node.name.clone();
        let star = prefs.favorites.contains(&name);
        let available = !node.kind.is_empty();
        let pick = can_select(g, n);
        let caption = col()
            .when(i18n::rtl(), |s| s.text_right())
            .gap(px(5.))
            .min_w_0()
            .flex_1()
            .child(strong(label(&name, prefs.show_flags), 13.5, color).truncate())
            .child(
                proxy_row()
                    .gap(px(6.))
                    .when(selected, |s| {
                        s.child(icon(
                            if g.pinned && !manual(g) {
                                Icon::Pin
                            } else {
                                Icon::CheckCircle
                            },
                            14.,
                            p.blue,
                        ))
                    })
                    .child(
                        text(
                            if available {
                                node.kind.clone()
                            } else {
                                t("Unavailable").into()
                            },
                            11.5,
                            p.muted,
                        )
                        .truncate(),
                    ),
            );
        let mut tile = proxy_row()
            .h_full()
            .flex_1()
            .min_w_0()
            .overflow_hidden()
            .rounded(px(p.radius.card))
            .border_1()
            .border_color(if selected { p.blue.alpha(0.6) } else { p.line })
            .bg(if selected { p.tint } else { p.base })
            .when(i18n::rtl(), |s| s.pl(px(6.)))
            .when(!i18n::rtl(), |s| s.pr(px(6.)));
        if pick {
            let group = g.name.clone();
            let value = name.clone();
            let detail = label(&name, prefs.show_flags);
            tile = tile
                .hover(move |s| s.border_color(p.blue.alpha(0.45)))
                .child(
                    p.hit(("proxy-choose", key), name.clone())
                        .flex_1()
                        .min_w_0()
                        .h_full()
                        .when(i18n::rtl(), |s| s.pr(px(12.)))
                        .when(!i18n::rtl(), |s| s.pl(px(12.)))
                        .rounded(px(p.radius.row))
                        .child(caption)
                        .tooltip(move |w, cx| Tooltip::new(detail.clone()).build(w, cx))
                        .on_click(cx.listener(move |app, _, _, cx| {
                            app.send(
                                Command::Select {
                                    group: group.clone(),
                                    node: Some(value.clone()),
                                },
                                cx,
                            );
                        })),
                );
        } else {
            let detail = label(&name, prefs.show_flags);
            tile = tile.child(
                caption
                    .when(i18n::rtl(), |s| s.pr(px(12.)))
                    .when(!i18n::rtl(), |s| s.pl(px(12.)))
                    .id(("proxy-readonly", key))
                    .tooltip(move |w, cx| Tooltip::new(detail.clone()).build(w, cx)),
            );
        }
        let value = name.clone();
        let favorite = p
            .hit(
                ("proxy-star", key),
                if star {
                    t("Remove favorite")
                } else {
                    t("Favorite")
                },
            )
            .size(px(26.))
            .justify_center()
            .rounded(px(p.radius.pill))
            .hover(move |s| s.bg(p.hover))
            .child(icon(
                if star { Icon::Favorite } else { Icon::Star },
                15.,
                if star { p.blue } else { p.muted },
            ))
            .on_click(cx.listener(move |app, _, _, cx| {
                app.prefs(cx, |v| {
                    if star {
                        v.favorites.retain(|s| s != &value);
                    } else if !v.favorites.contains(&value) {
                        v.favorites.push(value.clone());
                    }
                })
            }));
        let (ms, fg) = latency(self.delay_for(g, node), p);
        let marker = self.delay_marker(g, node);
        let detail = self.delay_detail(g, node, format!("{} · {ms}", t("Test latency")));
        let mut tools = col()
            .items_end()
            .when(i18n::rtl(), |s| s.items_start())
            .flex_shrink_0()
            .max_w(relative(0.48))
            .child(favorite);
        if self.testing || !available {
            tools = tools.child(
                proxy_row()
                    .id(("proxy-delay-reading", key))
                    .test_support()
                    .role(Role::Status)
                    .aria_label(detail.clone())
                    .tooltip(move |w, cx| Tooltip::new(detail.clone()).build(w, cx))
                    .max_w_full()
                    .h(px(26.))
                    .px(px(6.))
                    .gap(px(3.))
                    .when_some(marker, |s, glyph| s.child(icon(glyph, 13., p.blue)))
                    .child(text(ms, 12., fg).min_w_0().truncate()),
            );
        } else {
            let target = DelayTarget::new(&self.state, g);
            tools = tools.child(
                p.hit(("proxy-delay", key), detail.clone())
                    .tooltip(move |w, cx| Tooltip::new(detail.clone()).build(w, cx))
                    .when(i18n::rtl(), |s| s.flex_row_reverse())
                    .max_w_full()
                    .gap(px(3.))
                    .h(px(26.))
                    .px(px(6.))
                    .rounded(px(p.radius.pill))
                    .hover(move |s| s.bg(p.hover))
                    .child(icon(marker.unwrap_or(Icon::Bolt), 13., fg))
                    .child(text(ms, 12., fg).min_w_0().truncate())
                    .on_click(cx.listener(move |app, _, _, cx| {
                        app.send(Command::Delay(target.clone(), vec![name.clone()]), cx)
                    })),
            );
        }
        tile.child(tools)
    }

    fn proxy_providers(&self, p: Palette, cx: &Context<Self>) -> Div {
        let matcher = self.matcher(cx);
        let providers = self.providers.clone();
        let rows: Vec<_> = providers
            .iter()
            .enumerate()
            .filter(|(_, v)| {
                !v.rules
                    && !v.kind.eq_ignore_ascii_case("Compatible")
                    && !v.kind.eq_ignore_ascii_case("Inline")
                    && matcher.matches(&v.name)
            })
            .map(|(i, _)| i)
            .collect();
        let body = card(p).flex_1().min_h_0().p(px(12.));
        if rows.is_empty() {
            return body.child(empty(
                Icon::Cloud,
                t("No providers found"),
                t("Check the current profile and search."),
                p,
            ));
        }
        let view = cx.entity();
        let bar = proxy_row().justify_end().child(
            self.provider_buttons(false, rows.iter().copied(), p, cx)
                .when(i18n::rtl(), |s| s.flex_row_reverse()),
        );
        body.child(bar).child(
            uniform_list("proxy-providers-list", rows.len(), move |range, _, cx| {
                view.update(cx, |app, cx| {
                    range
                        .map(|pos| {
                            let i = rows[pos];
                            let v = &providers[i];
                            let name = v.name.clone();
                            let name_for_hc = name.clone();
                            let can_act = !app.updating_providers(false);
                            proxy_row()
                                .w_full()
                                .h(px(68.))
                                .gap(px(12.))
                                .px(px(10.))
                                .border_b_1()
                                .border_color(p.line)
                                .child(icon(Icon::Cloud, 22., p.blue))
                                .child(
                                    col()
                                        .when(i18n::rtl(), |s| s.text_right())
                                        .min_w_0()
                                        .flex_1()
                                        .child(strong(name.clone(), 14., p.ink).truncate())
                                        .child(
                                            text(
                                                format!(
                                                    "{}  ·  {} {}   {}",
                                                    v.kind,
                                                    v.count,
                                                    t("nodes"),
                                                    v.updated
                                                ),
                                                12.,
                                                p.muted,
                                            )
                                            .truncate(),
                                        ),
                                )
                                .when(can_act, |s| {
                                    s.child(
                                        proxy_row()
                                            .gap(px(6.))
                                            .flex_shrink_0()
                                            .child(
                                                tool(
                                                    ("proxy-healthcheck", i),
                                                    t("Health check"),
                                                    Icon::Pulse,
                                                    p,
                                                )
                                                .on_click(cx.listener(move |app, _, _, cx| {
                                                    app.send(
                                                        Command::HealthcheckProvider(
                                                            name_for_hc.clone(),
                                                        ),
                                                        cx,
                                                    )
                                                })),
                                            )
                                            .when(providers::updateable(v), |s| {
                                                s.child(
                                                    action(
                                                        ("proxy-update", i),
                                                        t("Update"),
                                                        Some(Icon::Refresh),
                                                        false,
                                                        p,
                                                    )
                                                    .when(i18n::rtl(), |s| s.flex_row_reverse())
                                                    .on_click(cx.listener(move |app, _, _, cx| {
                                                        app.update_providers(
                                                            vec![name.clone()],
                                                            false,
                                                            cx,
                                                        )
                                                    })),
                                                )
                                            }),
                                    )
                                })
                        })
                        .collect()
                })
            })
            .flex_1()
            .min_h_0(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Arc, Delay, DelayCache, DelayStore, Filter, Filters, Group, Index, Matcher, State,
        can_select, label, lookup_delay, sortable, timed_out_nodes,
    };
    use jetclash::{controller::Node, display::Search};

    fn group(name: &str, kind: &str) -> Group {
        Group {
            name: name.into(),
            kind: kind.into(),
            now: "🇯🇵 Tokyo".into(),
            selectable: true,
            nodes: ["🇯🇵 Tokyo", "Seattle"]
                .map(|name| Node {
                    name: name.into(),
                    kind: "VMess".into(),
                    delay: None,
                })
                .into(),
            ..Group::default()
        }
    }

    #[test]
    fn restart_and_retest_keep_the_last_completion_but_never_restore_freshness() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let mut state = State::default();
        state.preferences.test_url = "https://probe.invalid/token".into();
        let profile = state.profile_mut(state.active).unwrap();
        profile.name = "private profile".into();
        profile.yaml = "password: private-secret".into();
        profile.source = Some(jetclash::data::Source {
            url: "https://source.invalid/credential".into(),
            ..Default::default()
        });
        let groups = [
            group("Private group", "Selector"),
            group("Other", "Selector"),
        ];
        let g = &groups[0];
        let node = &g.nodes[1];
        let event = |delay| (g.name.as_str().into(), node.name.clone(), delay);
        let mut store = DelayStore::load(root);
        let mut cache = DelayCache::new();
        store.bind(&state, &groups, &mut cache);
        store.observe(&mut cache, vec![event(Delay::Testing)], true);
        assert_eq!(lookup_delay(&cache, &state, g, node), Delay::Testing);
        store.observe(&mut cache, vec![event(Delay::Measured(55))], true);
        assert!(store.finish(&mut cache, root));
        let path = root.join("latency-v1.json");
        let saved = std::fs::read_to_string(&path).unwrap();
        for secret in [
            "private",
            "Private",
            "credential",
            "https",
            "token",
            "Seattle",
            "Testing",
        ] {
            assert!(!saved.contains(secret), "stored {secret}");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(path.metadata().unwrap().permissions().mode() & 0o077, 0);
        }

        let mut previous = Delay::Measured(55);
        for result in [
            Delay::Untested,
            Delay::Timeout,
            Delay::Error,
            Delay::Measured(3),
        ] {
            let mut store = DelayStore::load(root);
            cache.clear();
            store.bind(&state, &groups, &mut cache);
            let r = cache["Private group"]["Seattle"];
            assert!(r.tested.is_some() && r.at.is_none());
            assert_eq!(r.delay, previous);
            assert_eq!(
                lookup_delay(&cache, &state, &groups[1], node),
                Delay::Untested
            );
            assert_eq!(
                timed_out_nodes(&cache, &state, g, &[1]).next().is_some(),
                previous == Delay::Timeout
            );
            store.observe(&mut cache, vec![event(Delay::Testing)], true);
            assert_eq!(lookup_delay(&cache, &state, g, node), previous);
            assert!(cache["Private group"]["Seattle"].testing);
            store.observe(&mut cache, vec![event(result)], true);
            if result != Delay::Untested {
                previous = result;
                assert!(cache["Private group"]["Seattle"].at.is_some());
            }
            assert_eq!(lookup_delay(&cache, &state, g, node), previous);
            assert!(store.finish(&mut cache, root));
            assert!(!cache["Private group"]["Seattle"].testing);
        }
        let mut store = DelayStore::load(root);
        cache.clear();
        store.bind(&state, &groups, &mut cache);
        assert_eq!(lookup_delay(&cache, &state, g, node), Delay::Measured(3));
        // A replacement core with identical groups restores the last result,
        // but an outstanding reply belongs to the previous instance.
        store.observe(&mut cache, vec![event(Delay::Testing)], true);
        cache.clear();
        store.restore(&state, &groups, &mut cache);
        assert!(!super::desktop::retain_route_delays(
            &mut cache, &groups, &groups
        ));
        store.observe(&mut cache, vec![event(Delay::Error)], true);
        assert_eq!(lookup_delay(&cache, &state, g, node), Delay::Measured(3));
        assert!(cache["Private group"]["Seattle"].at.is_none());
        assert!(store.clear(root) && store.clear(root));
        assert!(!path.exists());
        cache.clear();
        store.bind(&state, &groups, &mut cache);
        assert!(cache.is_empty());
    }

    #[test]
    fn saved_delays_follow_effective_url_timeout_profile_and_document() {
        let mut state = State::default();
        let mut group = group("Selector", "Selector");
        group.test_url = Some("https://probe.invalid".into());
        let mut store = DelayStore::default();
        let mut cache = DelayCache::new();
        store.bind(&state, std::slice::from_ref(&group), &mut cache);
        store.observe(
            &mut cache,
            vec![("Selector".into(), "Seattle".into(), Delay::Error)],
            false,
        );
        let mut restored = |state: &State, group: &Group| {
            cache.clear();
            store.bind(state, std::slice::from_ref(group), &mut cache);
            !cache.is_empty()
        };
        state.preferences.test_url = "https://ignored.invalid".into();
        assert!(restored(&state, &group));
        let mut changed = state.clone();
        changed.preferences.timeout_ms += 1;
        assert!(!restored(&changed, &group));
        let mut changed = state.clone();
        changed
            .profile_mut(changed.active)
            .unwrap()
            .set_group_test_url("Selector", "https://custom.invalid")
            .unwrap();
        assert!(!restored(&changed, &group));
        let mut changed = state.clone();
        changed.profile_mut(changed.active).unwrap().yaml = "different".into();
        assert!(!restored(&changed, &group));
        let mut changed = state.clone();
        changed.profile_mut(changed.active).unwrap().source = Some(Default::default());
        assert!(!restored(&changed, &group));
        let mut changed = state.clone();
        let new_id = uuid::Uuid::new_v4();
        changed.profile_mut(changed.active).unwrap().id = new_id;
        changed.active = new_id;
        assert!(!restored(&changed, &group));
        group.nodes[1].kind = "Other".into();
        assert!(!restored(&state, &group));
    }

    #[test]
    fn nested_delays_restore_only_for_the_selected_exit_and_cycles_do_not_loop() {
        let state = State::default();
        let mut groups = ["Root", "Middle", "Exit"].map(|name| group(name, "Selector"));
        for (i, child) in [(0, "Middle"), (1, "Exit")] {
            groups[i].now = child.into();
            groups[i].nodes[0].name = child.into();
        }
        let mut store = DelayStore::default();
        let mut cache = DelayCache::new();
        store.bind(&state, &groups, &mut cache);
        store.observe(
            &mut cache,
            vec![
                ("Root".into(), "Middle".into(), Delay::Measured(8)),
                ("Middle".into(), "Exit".into(), Delay::Timeout),
                ("Exit".into(), "Seattle".into(), Delay::Error),
            ],
            false,
        );
        let mut switched = groups.clone();
        switched[2].now = "Seattle".into();
        assert!(super::desktop::retain_route_delays(
            &mut cache, &groups, &switched
        ));
        store.bind_groups(&state, &switched, &mut cache);
        assert_eq!(cache.len(), 1);
        assert_eq!(cache["Exit"]["Seattle"].delay, Delay::Error);
        store.bind_groups(&state, &groups, &mut cache);
        assert_eq!(cache["Root"]["Middle"].delay, Delay::Measured(8));
        assert_eq!(cache["Middle"]["Exit"].delay, Delay::Timeout);
        groups[2].now = "Middle".into();
        groups[2].nodes[0].name = "Middle".into();
        cache.clear();
        store.bind(&state, &groups, &mut cache);
        store.observe(
            &mut cache,
            vec![("Root".into(), "Middle".into(), Delay::Timeout)],
            false,
        );
        cache.clear();
        store.bind(&state, &groups, &mut cache);
        assert!(!cache.contains_key("Root"));
    }

    #[test]
    fn active_group_respects_visibility_and_explicit_choice() {
        let mut hidden = group("Private", "Selector");
        hidden.hidden = true;
        let groups = Arc::new(vec![
            hidden,
            group("Route", "Selector"),
            group("GLOBAL", "Selector"),
        ]);
        let untested = |_: &Group, _: &Node| Delay::Untested;
        let i = Index::new(groups.clone(), Filters::default(), Matcher::All, untested);
        assert_eq!(i.active("Private"), Some(1));
        assert_eq!(&*i.visible, &[1]);
        for mode in [super::Mode::Global, super::Mode::Direct] {
            let i = Index::new(
                groups.clone(),
                Filters {
                    mode,
                    ..Default::default()
                },
                Matcher::All,
                untested,
            );
            assert_eq!(&*i.visible, &[2]);
            assert_eq!(i.active("Route"), Some(2));
        }
        for mode in super::Mode::ALL {
            assert_eq!(
                super::in_mode("GLOBAL", mode, true),
                mode == super::Mode::Global
            );
            assert_eq!(
                super::in_mode("Route", mode, true),
                mode != super::Mode::Global
            );
        }
        let i = Index::new(
            groups,
            Filters {
                hidden: true,
                ..Default::default()
            },
            Matcher::All,
            untested,
        );
        assert_eq!(i.active("Private"), Some(0));
    }

    #[test]
    fn global_navigation_follows_only_active_members_and_keeps_browsed_group() {
        let mut root = group("GLOBAL", "Selector");
        let mut route = group("Route", "Selector");
        let mut auto = group("Auto", "URLTest");
        for (parent, child, kind) in [
            (&mut root, "Route", "Selector"),
            (&mut route, "Auto", "URLTest"),
            (&mut auto, "Route", "Selector"),
        ] {
            parent.now = child.into();
            parent.nodes[0].name = child.into();
            parent.nodes[0].kind = kind.into();
        }
        let mut groups = vec![auto, group("Other", "Selector"), route, root];
        let index = |groups: &[Group], kind| {
            Index::new(
                Arc::new(groups.to_vec()),
                Filters {
                    mode: super::Mode::Global,
                    kind,
                    ..Default::default()
                },
                Matcher::All,
                |_, _| Delay::Untested,
            )
        };
        let i = index(&groups, Filter::All);
        assert_eq!(*i.visible, [3, 2, 0]);
        assert_eq!(i.active("Other"), Some(3));
        assert_eq!(i.active("Route"), Some(2));
        assert_eq!(*index(&groups, Filter::Auto).visible, [0]);
        groups[2].hidden = true;
        assert_eq!(*index(&groups, Filter::All).visible, [3]);
        groups[2].hidden = false;
        groups[3].now = "Other".into();
        assert_eq!(*index(&groups, Filter::All).visible, [3]);
        groups[3].now = "Route".into();
        groups[3].nodes[0].kind.clear();
        assert_eq!(*index(&groups, Filter::All).visible, [3]);
        groups[3].nodes[0].kind = "Selector".into();
        groups[2].kind = "LoadBalance".into();
        groups[3].nodes[0].kind = "LoadBalance".into();
        assert_eq!(*index(&groups, Filter::All).visible, [3, 2]);
        groups.pop();
        assert!(index(&groups, Filter::All).visible.is_empty());
    }

    #[test]
    fn rule_global_fallback_depends_on_visibility_before_search() {
        let mut groups = vec![group("GLOBAL", "Selector")];
        let index = |groups: &[Group], hidden, query: &str| {
            Index::new(
                Arc::new(groups.to_vec()),
                Filters {
                    hidden,
                    query: query.into(),
                    ..Default::default()
                },
                Search::default().compile(query),
                |_, _| Delay::Untested,
            )
        };
        assert_eq!(*index(&groups, false, "").visible, [0]);
        groups.push(group("Private", "Selector"));
        groups[1].hidden = true;
        assert_eq!(*index(&groups, false, "").visible, [0]);
        assert_eq!(*index(&groups, true, "").visible, [1]);
        assert!(index(&groups, true, "GLOBAL").visible.is_empty());
        groups[0].hidden = true;
        assert!(index(&groups, false, "").visible.is_empty());
    }

    #[test]
    fn only_a_persistent_split_view_allows_hover_navigation() {
        assert!(!super::split_view(610., false, false));
        assert!(!super::split_view(809., false, false));
        assert!(super::split_view(810., false, false));
        assert!(!super::split_view(1080., true, false));
        assert!(!super::split_view(1080., false, true));
        let mut proxies = super::Proxies::default();
        assert!(!proxies.hover_enabled(0));
        assert!(proxies.hover_enabled(280));
        proxies.providers = true;
        assert!(!proxies.hover_enabled(280));
    }

    #[test]
    fn opening_a_group_preserves_filters_and_uses_the_original_name() {
        let mut proxies = super::Proxies {
            filter: Filter::Manual,
            favorites: true,
            collapsed: true,
            ..Default::default()
        };
        proxies.open("🇯🇵 Tokyo");
        assert_eq!(proxies.group, "🇯🇵 Tokyo");
        assert_eq!(proxies.last_group, proxies.group);
        assert!(!proxies.collapsed);
        assert!(proxies.favorites && proxies.filter == Filter::Manual);
    }

    #[test]
    fn filter_intersects_group_type_search_and_favorites_by_original_name() {
        let groups = Arc::new(vec![
            group("Route", "Selector"),
            group("Fastest", "URLTest"),
        ]);
        let filters = Filters {
            kind: Filter::Auto,
            query: "tokyo".into(),
            favorites: Some(vec!["🇯🇵 Tokyo".into()]),
            ..Default::default()
        };
        let matcher = Search::default().compile(&filters.query);
        let i = Index::new(groups, filters, matcher, |_, _| Delay::Untested);
        assert_eq!(*i.visible, vec![1]);
        assert_eq!(i.members[1], Some(vec![0]));
        assert_eq!(label(&i.groups[1].nodes[0].name, false), "Tokyo");
    }

    #[test]
    fn retry_only_includes_distinct_visible_timeouts_in_this_group() {
        let state = super::State::default();
        let mut g = group("Route", "Selector");
        g.test_url = Some("https://route.test/".into());
        let mut cache = super::DelayCache::new();
        cache
            .entry("Other".into())
            .or_default()
            .insert("Seattle".into(), Delay::Timeout.into());
        let rows = cache.entry("Route".into()).or_default();
        rows.insert(g.nodes[0].name.clone(), Delay::Timeout.into());
        g.nodes.push(g.nodes[0].clone());
        for (name, delay) in [
            ("fast", Delay::Measured(20)),
            ("error", Delay::Error),
            ("busy", Delay::Testing),
            ("missing", Delay::Timeout),
            ("", Delay::Timeout),
            ("hidden", Delay::Timeout),
        ] {
            rows.insert(name.into(), delay.into());
            g.nodes.push(Node {
                name: name.into(),
                kind: if name == "missing" { "" } else { "VMess" }.into(),
                delay: None,
            });
        }
        let visible: Vec<_> = (0..g.nodes.len() - 1).collect();
        assert_eq!(
            super::timed_out_nodes(&cache, &state, &g, &visible).collect::<Vec<_>>(),
            ["🇯🇵 Tokyo"]
        );
    }

    #[test]
    fn retry_respects_timeout_and_discards_history_for_custom_urls() {
        let mut state = super::State::default();
        let mut g = group("Route", "Selector");
        let cache = super::DelayCache::new();
        state.preferences.timeout_ms = 2500;
        g.nodes[0].delay = Some(2499);
        g.nodes[1].delay = Some(2500);
        assert_eq!(
            super::timed_out_nodes(&cache, &state, &g, &[0, 1]).collect::<Vec<_>>(),
            ["Seattle"]
        );
        state
            .profile_mut(state.active)
            .unwrap()
            .set_group_test_url("Route", "https://override.test/")
            .unwrap();
        assert!(
            super::timed_out_nodes(&cache, &state, &g, &[0, 1])
                .next()
                .is_none()
        );
    }

    #[test]
    fn latency_query_uses_group_cache_before_generic_history() {
        let mut state = super::State::default();
        let mut a = group("A", "Selector");
        a.test_url = Some("https://a.test/".into());
        let mut b = group("B", "Selector");
        b.nodes[1].delay = Some(10);
        state
            .profile_mut(state.active)
            .unwrap()
            .set_group_test_url("B", "https://b.test/")
            .unwrap();
        let mut cache = super::DelayCache::new();
        cache
            .entry("A".into())
            .or_default()
            .insert("Seattle".into(), Delay::Measured(30).into());
        assert_eq!(
            super::lookup_delay(&cache, &state, &b, &b.nodes[1]),
            Delay::Untested
        );
        cache
            .entry("B".into())
            .or_default()
            .insert("Seattle".into(), Delay::Measured(250).into());
        let groups = Arc::new(vec![a, b]);
        let filters = Filters {
            query: "delay<50".into(),
            ..Default::default()
        };
        let index = Index::new(groups, filters, Matcher::All, |g, n| {
            super::lookup_delay(&cache, &state, g, n)
        });
        assert_eq!(&*index.visible, &[0]);
        assert_eq!(index.members[0], Some(vec![1]));
    }

    #[test]
    fn latency_filter_checks_every_member_even_for_a_matching_group() {
        let groups = Arc::new(vec![
            group("delay<100", "Selector"),
            group("Second", "Selector"),
        ]);
        let filters = Filters {
            query: "delay<100".into(),
            ..Default::default()
        };
        let matcher = Search::default().compile(&filters.query);
        let i = Index::new(groups, filters, matcher, |g, n| {
            if g.name == "Second" {
                Delay::Untested
            } else if n.name == "Seattle" {
                Delay::Measured(100)
            } else {
                Delay::Timeout
            }
        });
        assert_eq!(i.members[0], Some(vec![1]));
        assert_eq!(&*i.visible, &[0]);
        let mut proxies = super::Proxies {
            index: Some(i),
            ..Default::default()
        };
        proxies.measurements_finished();
        assert!(proxies.index.is_none());
    }

    #[test]
    fn pin_current_auto_node_but_never_reselect_or_override_read_only() {
        let mut g = group("Route", "Selector");
        assert!(!can_select(&g, 0));
        assert!(can_select(&g, 1));
        g.kind = "URLTest".into();
        assert!(can_select(&g, 0));
        g.pinned = true;
        assert!(!can_select(&g, 0));
        g.nodes[1].kind.clear();
        assert!(!can_select(&g, 1));
        g.selectable = false;
        g.pinned = false;
        assert!(!can_select(&g, 0));
    }

    #[test]
    fn sort_measured_first_and_preserve_unmeasured_order() {
        use Delay::*;
        let mut values = [Untested, Measured(210), Error, Timeout, Measured(27)];
        values.sort_by_key(|&v| sortable(v));
        assert_eq!(
            values,
            [Measured(27), Measured(210), Untested, Error, Timeout]
        );
    }
}
