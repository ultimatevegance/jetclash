//! Inspect controller snapshots. Keep row indices, not a second copy of the live data.
use super::*;
use jetclash::{
    controller::{Connection, RuleTable, RuleView},
    data::LogOrder,
    display::{Matcher, bytes},
    metrics::UsageGroup,
    runtime::log::{Level, Record, timestamp},
};
use std::{collections::VecDeque, sync::Weak};
mod columns;
mod connection_rule;
mod library;
mod overview;
use columns::{Column, Layout};

#[derive(Default)]
pub(super) struct Inspector {
    history: bool,
    traffic: Option<TrafficFilter>,
    paused_connections: Option<PausedConnections>,
    protocol: &'static str,
    sort: Column,
    sort_open: bool,
    ascending: bool,
    starts: std::collections::HashMap<String, Option<jiff::Timestamp>>,
    editor: Option<columns::Editor>,
    resize: Option<columns::ColumnResize>,
    horizontal: ScrollHandle,
    detail: Option<(FocusHandle, Detail)>,
    connection_rule: Option<connection_rule::Picker>,
    overview: Option<overview::Overview>,
    overview_button: Option<FocusHandle>,
    providers: bool,
    match_rule_meta: bool,
    library: library::Library,
    rule_source: Weak<RuleTable>,
    rule_search: Option<Task<()>>,
    log_view: Option<(Option<Level>, bool)>,
    configure: bool,
    index: Index,
}

// Drilling into a label is a temporary exact filter, independent of the
// user's normal connection search, protocol, sort and paused snapshot.
struct TrafficFilter {
    group: UsageGroup,
    name: String,
    counts: [usize; 2],
    search: (String, Search),
    history: bool,
    paused: Option<PausedConnections>,
    editor: Option<columns::Editor>,
    protocol: &'static str,
    sort: Column,
    ascending: bool,
}

impl TrafficFilter {
    fn matches(&self, c: &Connection) -> bool {
        self.group.label(c).as_deref() == Some(self.name.as_str())
    }

    fn counts(&self, active: &[Connection], closed: &[Connection]) -> [usize; 2] {
        [active, closed].map(|rows| rows.iter().filter(|c| self.matches(c)).count())
    }
}

struct PausedConnections {
    instance: Option<Uuid>,
    items: Vec<Connection>,
    speeds: HashMap<String, (u64, u64)>,
}

struct Detail {
    connection: Connection,
    speed: Option<(u64, u64)>,
    selected: u32,
}

impl Detail {
    fn fields(&self) -> impl Iterator<Item = (usize, (&'static str, String))> {
        let c = &self.connection;
        let host = c.host_endpoint();
        let destination = if c.destination == host {
            String::new()
        } else {
            c.destination.clone()
        };
        let fields = [
            (t("Host"), host),
            (t("Destination"), destination),
            (
                t("Destination port"),
                c.destination_port
                    .map(|port| port.to_string())
                    .unwrap_or_default(),
            ),
            (t("Source"), c.source.clone()),
            (t("Connection type"), c.kind.clone()),
            (t("Protocol"), c.network.to_ascii_uppercase()),
            (t("Chain"), chain(c)),
            (t("Rule"), c.rule.clone()),
            (t("Rule payload"), c.rule_payload.clone()),
            (t("Process"), c.process.clone()),
            (t("Process path"), c.process_path.clone()),
            (t("Started"), c.start.clone()),
            (t("column::Sent"), format!("{} B", c.upload)),
            (t("column::Received"), format!("{} B", c.download)),
            ("ID", c.id.clone()),
            (
                t("Upload rate"),
                self.speed.map(|v| rate(v.0)).unwrap_or_default(),
            ),
            (
                t("Download rate"),
                self.speed.map(|v| rate(v.1)).unwrap_or_default(),
            ),
        ];
        fields
            .into_iter()
            .enumerate()
            .filter(|(_, (_, value))| !value.trim().is_empty())
    }

    fn visible_mask(&self) -> u32 {
        self.fields().fold(0, |mask, (i, _)| mask | (1 << i))
    }

    fn copy_text(&self) -> String {
        self.fields()
            .filter(|(i, _)| self.selected == 0 || self.selected & (1 << i) != 0)
            .map(|(_, (k, v))| format!("{k}: {v}"))
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn render(&self, focus: &FocusHandle, p: Palette, cx: &Context<JetClash>) -> Div {
        let selected = self.selected.count_ones();
        let copy = if selected == 0 {
            t("Copy all").to_owned()
        } else {
            format!("{} ({selected})", t("Copy selected"))
        };
        let bar = toolbar()
            .child(
                action(
                    "back-connections",
                    t("Back"),
                    Some(if i18n::rtl() { Icon::Right } else { Icon::Left }),
                    false,
                    p,
                )
                .track_focus(focus)
                .on_click(cx.listener(|app, _, w, cx| app.back_to_connections(w, cx))),
            )
            .child(
                headline(
                    if self.speed.is_some() {
                        t("Connection snapshot")
                    } else {
                        t("Closed connection")
                    },
                    p,
                )
                .min_w_0()
                .flex_1()
                .truncate()
                .when(i18n::rtl(), |s| s.text_right()),
            )
            .child(
                action(
                    "connection-rule",
                    connection_rule::label(),
                    Some(Icon::Rules),
                    false,
                    p,
                )
                .on_click(cx.listener(|app, _, w, cx| app.pick_connection_rule(w, cx))),
            )
            .when(selected > 0, |s| {
                s.child(link("clear-fields", t("Deselect"), p).on_click(cx.listener(
                    |app, _, _, cx| {
                        if let Some((_, detail)) = &mut app.inspect.detail {
                            detail.selected = 0;
                            cx.notify();
                        }
                    },
                )))
            })
            .child(
                action("copy-fields", copy, Some(Icon::Copy), true, p).on_click(cx.listener(
                    |app, _, _, cx| {
                        if let Some((_, detail)) = &app.inspect.detail {
                            app.copy(detail.copy_text(), cx);
                        }
                    },
                )),
            );
        let fields = scroll("connection-fields")
            .gap_0()
            .children(self.fields().map(|(i, (label, value))| {
                let marked = self.selected & (1 << i) != 0;
                line(p, 42.)
                    .h_auto()
                    .min_h(px(42.))
                    .py(px(5.))
                    .flex_shrink_0()
                    .when(marked, |s| s.bg(p.selection))
                    .child(
                        p.hit(
                            ("field", i),
                            format!(
                                "{} · {label}",
                                if marked {
                                    t("Deselect")
                                } else {
                                    t("Select field")
                                }
                            ),
                        )
                        .gap(px(10.))
                        .when(i18n::rtl(), |s| s.flex_row_reverse().text_right())
                        .min_w_0()
                        .flex_1()
                        .child(
                            center()
                                .size(px(18.))
                                .flex_shrink_0()
                                .rounded(px(p.radius.sm))
                                .border_1()
                                .border_color(if marked { p.primary } else { p.muted })
                                .when(marked, |s| {
                                    s.bg(p.primary).child(icon(Icon::Check, 14., p.on_primary))
                                }),
                        )
                        .child(text(label, 12., p.dim).w(px(136.)).flex_shrink_0())
                        .child(
                            text(value.clone(), 14., p.ink)
                                .flex_1()
                                .min_w_0()
                                .overflow_hidden(),
                        )
                        .on_click(cx.listener(move |app, _, _, cx| {
                            if let Some((_, d)) = &mut app.inspect.detail {
                                d.selected ^= 1 << i;
                                cx.notify();
                            }
                        })),
                    )
                    .child(
                        tool(
                            ("copy-field", i),
                            format!("{} · {label}", t("Copy")),
                            Icon::Copy,
                            p,
                        )
                        .on_click(cx.listener(move |app, _, _, cx| app.copy(value.clone(), cx))),
                    )
            }));
        surface()
            .capture_key_down(cx.listener(|app, e: &KeyDownEvent, w, cx| {
                let key = &e.keystroke;
                let command = key.modifiers.platform || key.modifiers.control;
                let Some((_, detail)) = &mut app.inspect.detail else {
                    return;
                };
                match key.key.as_str() {
                    "backspace" if key.modifiers == Modifiers::default() => {
                        app.back_to_connections(w, cx)
                    }
                    "c" if command && !key.modifiers.shift && !key.modifiers.alt => {
                        let text = detail.copy_text();
                        app.copy(text, cx);
                    }
                    "a" if command && !key.modifiers.alt => {
                        detail.selected = if key.modifiers.shift {
                            0
                        } else {
                            detail.visible_mask()
                        };
                        cx.notify();
                    }
                    _ => return,
                }
                cx.stop_propagation();
            }))
            .child(bar)
            .child(sheet(p).child(fields))
    }
}

impl JetClash {
    fn back_to_connections(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        self.inspect.connection_rule = None;
        self.inspect.detail = None;
        self.focus.focus(w, cx);
        cx.notify();
    }
}

#[derive(Default)]
struct Index {
    key: Option<(Watch, String, [bool; 3])>,
    revision: Option<u64>,
    rows: Rows,
    scroll: UniformListScrollHandle,
}

#[derive(Default, Clone)]
struct Rows {
    len: usize,
    // None is the identity mapping, even for millions of ordered rules.
    indices: Option<Arc<Vec<usize>>>,
}

impl Rows {
    fn all(len: usize) -> Self {
        Self { len, indices: None }
    }
    fn filtered(indices: Vec<usize>) -> Self {
        Self {
            len: indices.len(),
            indices: Some(Arc::new(indices)),
        }
    }
    fn at(&self, i: usize) -> usize {
        self.indices.as_ref().map_or(i, |v| v[i])
    }
}

fn dash(value: &str) -> &str {
    if value.is_empty() { "—" } else { value }
}

fn local_time(value: &str, fmt: &str) -> String {
    value
        .parse::<jiff::Timestamp>()
        .ok()
        .and_then(|v| u64::try_from(v.as_second()).ok())
        .map(|v| timestamp(v, fmt))
        .unwrap_or_else(|| dash(value).to_owned())
}

fn chain(c: &Connection) -> String {
    let mut result = String::new();
    for hop in c.chains.iter().rev().filter(|hop| !hop.is_empty()) {
        if !result.is_empty() {
            result.push_str(" → ");
        }
        result.push_str(hop);
    }
    result
}

fn connection_matches(c: &Connection, matcher: &Matcher) -> bool {
    let matches = |value: &str| {
        if value.is_empty() {
            return false;
        }
        if let Matcher::Plain { query, case: false } = matcher
            && value.is_ascii()
            && query.is_ascii()
        {
            return query.is_empty()
                || value
                    .as_bytes()
                    .windows(query.len())
                    .any(|part| part.eq_ignore_ascii_case(query.as_bytes()));
        }
        matcher.matches(value)
    };
    [
        &c.host,
        &c.process,
        &c.destination,
        &c.source,
        &c.rule,
        &c.network,
        &c.id,
        &c.process_path,
        &c.rule_payload,
        &c.kind,
    ]
    .into_iter()
    .chain(&c.chains)
    .any(|value| matches(value))
        || (c.destination_port.is_some()
            && !c.host.is_empty()
            && !matches!(matcher, Matcher::Plain { query, .. } if !query.contains(':'))
            && matches(&c.host_endpoint()))
}

fn connection_rows(
    metrics: &jetclash::metrics::Metrics,
    state: &mut Inspector,
    matcher: &Matcher,
) -> Rows {
    let paused = (!state.history)
        .then_some(state.paused_connections.as_ref())
        .flatten();
    let rows = if state.history {
        metrics.history.as_slice()
    } else if let Some(paused) = paused {
        paused.items.as_slice()
    } else {
        metrics.live().items.as_slice()
    };
    if matches!(matcher, Matcher::Invalid) {
        return Rows::default();
    }
    let mut indices: Vec<_> = if state.traffic.is_none()
        && state.protocol.is_empty()
        && matches!(matcher, Matcher::All)
    {
        (0..rows.len()).collect()
    } else {
        rows.iter()
            .enumerate()
            .filter(|(_, c)| {
                (state.protocol.is_empty() || c.network.eq_ignore_ascii_case(state.protocol))
                    && state
                        .traffic
                        .as_ref()
                        .is_none_or(|filter| filter.matches(c))
                    && (matches!(matcher, Matcher::All) || connection_matches(c, matcher))
            })
            .map(|(i, _)| i)
            .collect()
    };
    let order = |ordering: std::cmp::Ordering| {
        if state.ascending {
            ordering
        } else {
            ordering.reverse()
        }
    };
    // Live snapshots can arrive in a different order each poll. Break ties by ID
    // while preserving newest-closed order for equivalent historical rows.
    let tie = |i: usize| {
        if state.history {
            ""
        } else {
            rows[i].id.as_str()
        }
    };
    let compare = |a: usize, b: usize, ordering| order(ordering).then_with(|| tie(a).cmp(tie(b)));
    match state.sort {
        Column::Start => {
            // Large traffic snapshots usually repeat most of the previous timestamps.
            // Bound the cache by snapshot size; only timestamps are retained.
            let cache = &mut state.starts;
            if cache.len() > rows.len().saturating_mul(2) || rows.len() < 1024 {
                *cache = Default::default();
            }
            indices.sort_by_cached_key(|&i| {
                let start = &rows[i].start;
                let time = if rows.len() < 1024 {
                    start.parse().ok()
                } else if let Some(time) = cache.get(start) {
                    *time
                } else {
                    let parsed = start.parse().ok();
                    cache.insert(start.clone(), parsed);
                    parsed
                };
                let key = time.map_or(i128::MAX, |v| {
                    if state.ascending {
                        v.as_nanosecond()
                    } else {
                        -v.as_nanosecond()
                    }
                });
                (key, tie(i))
            })
        }
        Column::Upload | Column::Download => indices.sort_by_cached_key(|&i| {
            let (up, down) = match paused {
                Some(paused) => paused.speeds.get(&rows[i].id).copied().unwrap_or((0, 0)),
                None => metrics.speed(&rows[i].id),
            };
            let speed = if state.sort == Column::Upload {
                up
            } else {
                down
            };
            (if state.ascending { speed } else { !speed }, tie(i))
        }),
        Column::Sent => {
            indices.sort_by(|&a, &b| compare(a, b, rows[a].upload.cmp(&rows[b].upload)))
        }
        Column::Received => {
            indices.sort_by(|&a, &b| compare(a, b, rows[a].download.cmp(&rows[b].download)))
        }
        Column::Route => indices.sort_by(|&a, &b| {
            compare(
                a,
                b,
                rows[a].chains.iter().rev().cmp(rows[b].chains.iter().rev()),
            )
        }),
        field => indices.sort_by(|&a, &b| {
            let (left, right) = (&rows[a], &rows[b]);
            let ordering = field
                .value(left)
                .cmp(field.value(right))
                .then_with(|| match field {
                    Column::Rule => left.rule_payload.cmp(&right.rule_payload),
                    Column::Protocol => left.kind.cmp(&right.kind),
                    Column::Host => left.destination_port.cmp(&right.destination_port),
                    _ => std::cmp::Ordering::Equal,
                });
            compare(a, b, ordering)
        }),
    }
    Rows::filtered(indices)
}

fn surface() -> Div {
    col().flex_1().min_h_0().min_w_0().gap(px(12.))
}
fn flow() -> Div {
    row().when(i18n::rtl(), |s| s.flex_row_reverse())
}
fn toolbar() -> Div {
    flow().flex_shrink_0().flex_wrap().gap(px(8.))
}
fn choices(p: Palette, id: &'static str, selected: Option<usize>) -> Div {
    motion::track(p, id, selected)
        .when(i18n::rtl(), |s| s.flex_row_reverse())
        .max_w_full()
        .h_auto()
        .min_h(px(40.))
        .flex_wrap()
}
fn sheet(p: Palette) -> Div {
    card(p).flex_1().min_h_0().overflow_hidden()
}
fn line(p: Palette, h: f32) -> Div {
    flow()
        .w_full()
        .h(px(h))
        .px(px(16.))
        .gap(px(6.))
        .border_b_1()
        .border_color(p.line)
        .hover(move |s| s.bg(p.soft))
}
fn cell(value: impl Into<SharedString>, w: f32, p: Palette) -> Div {
    text(value, 12., p.dim)
        .truncate()
        .w(px(w))
        .flex_shrink_0()
        .when(i18n::rtl(), |s| s.text_right())
}
fn title(value: impl Into<SharedString>, p: Palette) -> Div {
    strong(value, 14., p.ink)
        .truncate()
        .min_w_0()
        .when(i18n::rtl(), |s| s.text_right())
}
fn count(n: usize, total: usize, p: Palette) -> Div {
    badge(
        if n == total {
            n.to_string()
        } else {
            format!("{n} / {total}")
        },
        p.blue,
        p,
    )
}

fn rule_text(rule: RuleView<'_>) -> String {
    if rule.payload.is_empty() {
        format!("{},{}", rule.kind, rule.target)
    } else {
        format!("{},{},{}", rule.kind, rule.payload, rule.target)
    }
}

impl Inspector {
    fn focus_traffic(
        &mut self,
        metrics: &Metrics,
        group: UsageGroup,
        name: String,
        search: (String, Search),
    ) {
        let mut filter = TrafficFilter {
            group,
            name,
            counts: [0; 2],
            search,
            history: self.history,
            paused: self.paused_connections.take(),
            editor: self.editor.take(),
            protocol: std::mem::take(&mut self.protocol),
            sort: self.sort,
            ascending: self.ascending,
        };
        filter.counts = filter.counts(&metrics.live().items, &metrics.history);
        self.history = filter.counts[0] == 0 && filter.counts[1] != 0;
        self.traffic = Some(filter);
        self.detail = None;
        self.overview = None;
        self.resize = None;
        self.sort = Column::Start;
        self.sort_open = false;
        self.ascending = false;
        self.index.key = None;
    }

    pub(super) fn leave_traffic_filter(&mut self) -> Option<(String, Search)> {
        let filter = self.traffic.take()?;
        self.history = filter.history;
        self.paused_connections = filter.paused;
        self.protocol = filter.protocol;
        self.sort = filter.sort;
        self.ascending = filter.ascending;
        self.detail = None;
        self.editor = filter.editor;
        self.resize = None;
        self.sort_open = false;
        self.index.key = None;
        Some(filter.search)
    }

    fn sync_paused_connections(&mut self, running: bool, instance: Option<Uuid>) -> bool {
        if self
            .paused_connections
            .as_ref()
            .is_some_and(|paused| !running || paused.instance != instance)
        {
            self.paused_connections = None;
            return true;
        }
        false
    }

    pub(super) fn connection_slice<'a>(
        &'a self,
        metrics: &'a jetclash::metrics::Metrics,
        history: bool,
    ) -> &'a [Connection] {
        if history {
            &metrics.history
        } else if let Some(paused) = &self.paused_connections {
            &paused.items
        } else {
            &metrics.live().items
        }
    }

    pub(super) fn connection_speed(
        &self,
        metrics: &jetclash::metrics::Metrics,
        id: &str,
    ) -> (u64, u64) {
        if let Some(paused) = &self.paused_connections {
            paused.speeds.get(id).copied().unwrap_or((0, 0))
        } else {
            metrics.speed(id)
        }
    }

    pub(super) fn release_rules(&mut self) {
        self.rule_search = None;
        self.rule_source = Weak::new();
        self.index = Index::default();
    }

    pub(super) fn receive_logs(
        &mut self,
        logs: &mut VecDeque<Record>,
        records: Vec<Record>,
        paused: bool,
    ) -> bool {
        if paused || records.is_empty() {
            return false;
        }
        for record in records {
            logs.push_front(record);
        }
        logs.truncate(5000);
        // Invalidate even when another page is active and the deque is full.
        self.log_view = None;
        true
    }
}

fn log_rows(
    records: &VecDeque<Record>,
    level: Option<Level>,
    oldest: bool,
    matcher: &Matcher,
) -> Rows {
    if level.is_none() && !oldest && matches!(matcher, Matcher::All) {
        return Rows::all(records.len());
    }
    // Adjacent log entries usually share a second. A text-only query can
    // skip time formatting altogether; regexes still see the complete date.
    let search_time = match matcher {
        Matcher::Invalid | Matcher::All => false,
        Matcher::Plain { query, .. } => query
            .bytes()
            .all(|b| b.is_ascii_digit() || b"-: ".contains(&b)),
        Matcher::Expression(_) => true,
    };
    let mut last_time = None;
    let mut rows: Vec<_> = records
        .iter()
        .enumerate()
        .filter(|(_, r)| {
            if level.is_some_and(|v| v != r.level) {
                return false;
            }
            if matcher.matches(&r.message)
                || matcher.matches(r.level.key())
                || matcher.matches(level_name(r.level))
            {
                return true;
            }
            if !search_time {
                return false;
            }
            if let Some((second, found)) = last_time
                && second == r.time
            {
                return found;
            }
            let found = matcher.matches(&timestamp(r.time, "%Y-%m-%d %H:%M:%S"));
            last_time = Some((r.time, found));
            found
        })
        .map(|(i, _)| i)
        .collect();
    if oldest {
        rows.reverse();
    }
    Rows::filtered(rows)
}

fn level_name(level: Level) -> &'static str {
    match level {
        Level::Debug => t("Debug"),
        Level::Info => t("Info"),
        Level::Warning => t("Warning"),
        Level::Error => t("Error"),
    }
}

fn build_diagnostics_bytes(
    root: &std::path::Path,
    summary: String,
    view_logs: String,
) -> std::io::Result<Vec<u8>> {
    const MAX_DISK_LOG_BYTES: usize = 16 * 1024 * 1024;
    let mut entries = Vec::new();
    entries.push(("summary.txt".to_owned(), summary.into_bytes()));
    if !view_logs.is_empty() {
        entries.push(("current-view.log".to_owned(), view_logs.into_bytes()));
    }
    entries.extend(jetclash::runtime::log::collect_recent_logs(
        root,
        MAX_DISK_LOG_BYTES,
    ));
    jetclash_backup::encode_bundle(&entries).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, "diagnostics encode failed")
    })
}

fn build_and_write_diagnostics(
    root: &std::path::Path,
    summary: String,
    view_logs: String,
    path: &std::path::Path,
) -> std::io::Result<()> {
    use std::io::Write;
    let bytes = build_diagnostics_bytes(root, summary, view_logs)?;
    let parent = path.parent().ok_or(std::io::ErrorKind::InvalidInput)?;
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(&bytes)?;
    file.persist_noclobber(path).map_err(|e| e.error)?;
    Ok(())
}

impl JetClash {
    fn log_text(&self) -> String {
        use std::fmt::Write;
        let rows = &self.inspect.index.rows;
        let records = &self.logs;
        let mut text = String::new();
        for i in 0..rows.len {
            if let Some(r) = records.get(rows.at(i)) {
                let _ = writeln!(
                    text,
                    "{} [{:?}] {}",
                    timestamp(r.time, "%Y-%m-%d %H:%M:%S %z"),
                    r.level,
                    r.message
                );
            }
        }
        text
    }

    fn all_log_text(&self) -> String {
        use std::fmt::Write;
        let mut text = String::new();
        for r in &self.logs {
            let _ = writeln!(
                text,
                "{} [{:?}] {}",
                timestamp(r.time, "%Y-%m-%d %H:%M:%S %z"),
                r.level,
                r.message
            );
        }
        text
    }

    fn diagnostics_summary(&self) -> String {
        use std::fmt::Write;
        let net = &self.state.network;
        let pref = &self.state.preferences;
        let active_kind = if self.state.active().source.is_some() {
            "subscription"
        } else {
            "local"
        };
        let core_selected = self
            .core_version
            .as_ref()
            .map_or("unavailable", |s| s.current.as_str());
        let tun_state = if tun::unknown(&self.core) {
            "unknown"
        } else if tun::active(&self.core) {
            "active"
        } else {
            "inactive"
        };
        let tun_service = self
            .tun_service
            .status
            .map_or_else(|| "unchecked".to_owned(), |s| format!("{s:?}"));
        let mut out = String::new();
        let _ = writeln!(out, "JetClash Diagnostics Report");
        let _ = writeln!(
            out,
            "Generated: {}",
            timestamp(jetclash::data::now(), "%Y-%m-%d %H:%M:%S %z")
        );
        let _ = writeln!(out, "App version: v{}", env!("CARGO_PKG_VERSION"));
        let _ = writeln!(
            out,
            "Platform: {} {}",
            std::env::consts::OS,
            std::env::consts::ARCH
        );
        let _ = writeln!(out, "Core running: {}", self.core.running);
        let _ = writeln!(
            out,
            "Core version: running={} selected={} bundled={}",
            if self.core.version.is_empty() {
                "none"
            } else {
                self.core.version.as_str()
            },
            core_selected,
            update::BUNDLED
        );
        let _ = writeln!(
            out,
            "Controller available: {}",
            self.core.running && !self.core.control_unavailable
        );
        let _ = writeln!(
            out,
            "Local proxy active: {}",
            self.core.usable_port().is_some()
        );
        let _ = writeln!(out, "Proxy mode: {:?}", net.mode);
        let _ = writeln!(out, "Allow LAN: {}", net.allow_lan);
        let _ = writeln!(
            out,
            "System proxy: active={} pac={} recovery_needed={}",
            self.core.system, net.pac, self.core.recovery
        );
        let _ = writeln!(
            out,
            "TUN: state={} stack={} service={}",
            tun_state, net.tun_stack, tun_service
        );
        let _ = writeln!(
            out,
            "Profiles: count={} active_kind={}",
            self.state.profiles.len(),
            active_kind
        );
        let _ = writeln!(
            out,
            "Log policy: retention_days={} max_mib={} max_files={} app_level={} core_level={}",
            pref.log_retention,
            pref.log_max_mib,
            pref.log_max_files,
            pref.log_app_level.key(),
            net.log_level
        );
        let _ = writeln!(out, "In-memory log entries: {}", self.logs.len());
        out
    }

    pub(super) fn export_diagnostics(&self, cx: &mut Context<Self>) {
        let directory = directories::UserDirs::new()
            .map(|dirs| dirs.download_dir().unwrap_or(dirs.home_dir()).to_owned())
            .unwrap_or_default();
        let suggested = format!(
            "JetClash-diagnostics-{}.zip",
            timestamp(jetclash::data::now(), "%Y%m%d-%H%M%S")
        );
        let path = cx.prompt_for_new_path(&directory, Some(&suggested));
        let summary = self.diagnostics_summary();
        let view_logs = self.all_log_text();
        let root = self.root.clone();
        cx.spawn(async move |view, cx| {
            let result = match path.await {
                Ok(Ok(None)) => return,
                Ok(Ok(Some(path))) => {
                    cx.background_executor()
                        .spawn(async move {
                            build_and_write_diagnostics(&root, summary, view_logs, &path)
                        })
                        .await
                }
                _ => Err(std::io::ErrorKind::Other.into()),
            };
            let _ = view.update(cx, |app, cx| {
                let message = match &result {
                    Ok(()) => t("Diagnostics exported"),
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                        t("File exists. Choose a new name.")
                    }
                    Err(_) => t("Export failed. Check folder permissions."),
                };
                app.notify(message.into(), result.is_err(), cx);
            });
        })
        .detach();
    }

    fn save_log_view(&self, cx: &mut Context<Self>) {
        let directory = directories::UserDirs::new()
            .map(|dirs| dirs.download_dir().unwrap_or(dirs.home_dir()).to_owned())
            .unwrap_or_default();
        let suggested = format!(
            "JetClash-{}.log",
            timestamp(jetclash::data::now(), "%Y%m%d-%H%M%S")
        );
        let path = cx.prompt_for_new_path(&directory, Some(&suggested));
        // Freeze exactly what the user filtered before the native dialog opens.
        let contents = self.log_text();
        cx.spawn(async move |view, cx| {
            let result = match path.await {
                Ok(Ok(None)) => return,
                Ok(Ok(Some(path))) => {
                    cx.background_executor()
                        .spawn(async move {
                            use std::io::Write;
                            let mut file = tempfile::NamedTempFile::new_in(
                                path.parent().ok_or(std::io::ErrorKind::InvalidInput)?,
                            )?;
                            file.write_all(contents.as_bytes())?;
                            file.persist_noclobber(path)?;
                            Ok::<_, std::io::Error>(())
                        })
                        .await
                }
                _ => Err(std::io::ErrorKind::Other.into()),
            };
            let _ = view.update(cx, |app, cx| {
                let message = match &result {
                    Ok(()) => t("Logs exported"),
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                        t("File exists. Choose a new name.")
                    }
                    Err(_) => t("Export failed. Check folder permissions."),
                };
                app.notify(message.into(), result.is_err(), cx);
            });
        })
        .detach();
    }

    pub(super) fn logs_page(&mut self, p: Palette, width: f32, cx: &mut Context<Self>) -> Div {
        let prefs = self.display_preferences();
        let paused = prefs.log_paused;
        let oldest = prefs.log_order == LogOrder::Asc;
        let filter = prefs.log_filter;
        if self.needs_index(0, cx) || self.inspect.log_view != Some((filter, oldest)) {
            self.inspect.log_view = Some((filter, oldest));
            self.inspect.index.rows = log_rows(&self.logs, filter, oldest, &self.matcher(cx));
            if oldest && self.inspect.index.rows.len > 0 {
                self.inspect
                    .index
                    .scroll
                    .scroll_to_item_strict(self.inspect.index.rows.len - 1, ScrollStrategy::Bottom);
            }
        }
        let n = self.inspect.index.rows.len;
        let total = self.logs.len();
        // Keep the message column aligned for all rows without measuring each record.
        let level_width = [Level::Debug, Level::Info, Level::Warning, Level::Error]
            .into_iter()
            .map(|level| level_name(level).chars().count())
            .max()
            .map_or(80., |len| (len as f32 * 8. + 20.).clamp(80., 152.));
        let bar = toolbar()
            .child(
                action(
                    "pause-logs",
                    if paused { t("Resume") } else { t("Pause") },
                    Some(if paused { Icon::Play } else { Icon::Pause }),
                    paused,
                    p,
                )
                .on_click(cx.listener(move |app, _, _, cx| {
                    app.prefs(cx, |prefs| prefs.log_paused = !paused);
                    cx.notify();
                })),
            )
            .child(
                link(
                    "log-order",
                    if oldest {
                        t("Oldest first")
                    } else {
                        t("Newest first")
                    },
                    p,
                )
                .child(icon(Icon::Sort, 14., p.blue))
                .on_click(cx.listener(move |app, _, _, cx| {
                    app.prefs(cx, |prefs| {
                        prefs.log_order = if oldest {
                            LogOrder::Desc
                        } else {
                            LogOrder::Asc
                        };
                    });
                    app.reindex(cx);
                })),
            )
            .child(spacer())
            .when(n > 0, |s| {
                s.child(
                    tool("copy-logs", t("Copy filtered logs"), Icon::Copy, p)
                        .on_click(cx.listener(|app, _, _, cx| app.copy(app.log_text(), cx))),
                )
                .child(
                    action("export-logs", t("Export"), Some(Icon::Export), false, p)
                        .on_click(cx.listener(|app, _, _, cx| app.save_log_view(cx))),
                )
            })
            .child(if width > 820. {
                action(
                    "export-diagnostics",
                    t("Export diagnostics"),
                    Some(Icon::Archive),
                    false,
                    p,
                )
                .on_click(cx.listener(|app, _, _, cx| app.export_diagnostics(cx)))
            } else {
                tool(
                    "export-diagnostics",
                    t("Export diagnostics"),
                    Icon::Archive,
                    p,
                )
                .on_click(cx.listener(|app, _, _, cx| app.export_diagnostics(cx)))
            })
            .when(total > 0, |s| {
                s.child(
                    tool("clear-logs", t("Clear log view"), Icon::Trash, p).on_click(cx.listener(
                        |app, _, _, cx| {
                            app.logs.clear();
                            app.reindex(cx);
                        },
                    )),
                )
            })
            .child(
                tool("open-logs-folder", t("Show log folder"), Icon::Folder, p)
                    .on_click(cx.listener(|app, _, w, cx| app.setting("log-folder", w, cx))),
            )
            .child(
                tool("log-settings", t("Core log level"), Icon::Gear, p)
                    .when(self.inspect.configure, |s| s.bg(p.surface_alt))
                    .on_click(cx.listener(|app, _, _, cx| {
                        app.inspect.configure = !app.inspect.configure;
                        cx.notify();
                    })),
            );
        let levels = [
            None,
            Some(Level::Debug),
            Some(Level::Info),
            Some(Level::Warning),
            Some(Level::Error),
        ];
        let filters = toolbar()
            .px(px(16.))
            .py(px(8.))
            .child(
                choices(
                    p,
                    "log-filter",
                    levels.iter().position(|level| *level == filter),
                )
                .children(levels.into_iter().enumerate().map(|(i, level)| {
                    segment(
                        ("log-filter", i),
                        level.map_or(t("All"), level_name),
                        filter == level,
                        p,
                    )
                    .on_click(cx.listener(move |app, _, _, cx| {
                        app.prefs(cx, |prefs| prefs.log_filter = level);
                        app.reindex(cx);
                    }))
                })),
            )
            .child(spacer())
            .when(paused && width >= 670., |s| {
                s.child(text(t("Paused"), 12., p.dim))
            })
            .child(count(n, total, p));
        let core_levels = [
            ("trace", t("Trace")),
            ("debug", level_name(Level::Debug)),
            ("info", level_name(Level::Info)),
            ("warning", level_name(Level::Warning)),
            ("error", level_name(Level::Error)),
            ("silent", t("Silent")),
        ];
        surface()
            .child(bar)
            .when(self.inspect.configure, |s| {
                s.child(
                    toolbar()
                        .child(text(t("Core log level"), 12., p.dim))
                        .child(
                            choices(
                                p,
                                "core-level",
                                core_levels
                                    .iter()
                                    .position(|(key, _)| *key == self.state.network.log_level),
                            )
                            .children(
                                core_levels
                                    .into_iter()
                                    .enumerate()
                                    .map(|(i, (key, label))| {
                                        segment(
                                            ("core-level", i),
                                            label,
                                            self.state.network.log_level == key,
                                            p,
                                        )
                                        .on_click(
                                            cx.listener(move |app, _, _, cx| {
                                                app.send(Command::LogLevel(key.to_owned()), cx)
                                            }),
                                        )
                                    }),
                            ),
                        ),
                )
            })
            .child(
                sheet(p)
                    .child(filters)
                    .child(divider(p))
                    .when(n == 0, |s| {
                        s.child(self.inspect_empty(
                            Icon::Log,
                            if paused {
                                t("Logs paused")
                            } else {
                                t("No logs to show")
                            },
                            if paused {
                                t("Resume to see new entries.")
                            } else if filter.is_some() {
                                t("Select All to see other levels.")
                            } else {
                                t("The latest 5,000 entries appear here.")
                            },
                            p,
                            cx,
                        ))
                    })
                    .when(n > 0, |s| {
                        s.child(self.inspect_list("log-list", p, cx, move |app, i, cx| {
                            let Some(r) = app.logs.get(i) else {
                                return div();
                            };
                            let color = match r.level {
                                Level::Debug => p.muted,
                                Level::Info => p.blue,
                                Level::Warning => p.amber,
                                Level::Error => p.red,
                            };
                            let body = r.formatted();
                            let copy = body.clone();
                            let time = timestamp(
                                r.time,
                                if width >= 860. {
                                    "%m-%d %H:%M:%S"
                                } else {
                                    "%H:%M:%S"
                                },
                            );
                            line(p, 40.)
                                .child(
                                    p.hit(
                                        (
                                            "log",
                                            if r.message.is_empty() {
                                                i
                                            } else {
                                                r.message.as_ptr() as usize
                                            },
                                        ),
                                        body.clone(),
                                    )
                                    .flex_1()
                                    .min_w_0()
                                    .when(i18n::rtl(), |s| s.flex_row_reverse().text_right())
                                    .gap(px(8.))
                                    .h_full()
                                    .child(
                                        cell(time, if width >= 860. { 104. } else { 62. }, p)
                                            .text_color(p.muted),
                                    )
                                    .child(
                                        flow()
                                            .w(px(level_width))
                                            .flex_shrink_0()
                                            .overflow_hidden()
                                            .child(badge(level_name(r.level), color, p)),
                                    )
                                    .child(
                                        text(r.message.clone(), 14., p.ink)
                                            .flex_1()
                                            .min_w_0()
                                            .truncate(),
                                    )
                                    .on_click(cx.listener(
                                        move |app, _, w, cx| {
                                            app.show_text(
                                                t("Log entry").into(),
                                                body.clone(),
                                                w,
                                                cx,
                                            )
                                        },
                                    )),
                                )
                                .child(
                                    tool(
                                        (
                                            "copy-log",
                                            if r.message.is_empty() {
                                                i
                                            } else {
                                                r.message.as_ptr() as usize
                                            },
                                        ),
                                        t("Copy log entry"),
                                        Icon::Copy,
                                        p,
                                    )
                                    .on_click(
                                        cx.listener(move |app, _, _, cx| {
                                            app.copy(copy.clone(), cx)
                                        }),
                                    ),
                                )
                        }))
                    }),
            )
    }
}

#[cfg(test)]
fn matching_rules(rules: &RuleTable, matcher: &Matcher) -> Rows {
    matching_rules_with_meta(rules, matcher, false)
}

fn matching_rules_with_meta(rules: &RuleTable, matcher: &Matcher, include_meta: bool) -> Rows {
    // Verge 2.5.3 pages/rules.tsx searches payload text by default.
    // Users can opt into matching rule type and target policy as well.
    if matches!(matcher, Matcher::Invalid) {
        return Rows::default();
    }
    Rows::filtered(
        rules
            .iter()
            .enumerate()
            .filter(|(_, r)| {
                matcher.matches(r.payload)
                    || (include_meta && (matcher.matches(r.kind) || matcher.matches(r.target)))
            })
            .map(|(i, _)| i)
            .collect(),
    )
}

impl JetClash {
    fn rule_tabs(&self, p: Palette, cx: &Context<Self>) -> Div {
        let selected = if self.inspect.library.open {
            2
        } else {
            usize::from(self.inspect.providers)
        };
        choices(p, "rule-tab", Some(selected)).children(
            [
                t("routing::Rules"),
                t("rules::Providers"),
                t("Rule library"),
            ]
            .into_iter()
            .enumerate()
            .map(|(i, label)| {
                segment(("rule-tab", i), label, i == selected, p).on_click(cx.listener(
                    move |app, _, _, cx| {
                        app.inspect.leave_library();
                        app.inspect.library.open = i == 2;
                        app.inspect.providers = i == 1;
                        app.inspect.rule_search = None;
                        app.reindex(cx);
                    },
                ))
            }),
        )
    }

    pub(super) fn rules_page(&mut self, p: Palette, width: f32, cx: &mut Context<Self>) -> Div {
        if self.inspect.library.open {
            return self.library_page(p, width, cx);
        }
        let providers = self.inspect.providers;
        let match_meta = self.inspect.match_rule_meta;
        // Traffic and log events must not trigger a full rule scan.
        let source = Arc::downgrade(&self.rules);
        let changed = !source.ptr_eq(&self.inspect.rule_source);
        if self.needs_index(if providers { self.revision } else { 0 }, cx) || changed {
            self.inspect.rule_search = None;
            self.inspect.rule_source = source;
            let options = self.search_options;
            let query = self.search.read(cx).value().to_string();
            self.inspect.index.rows = if providers {
                let matcher = options.compile(query.trim());
                Rows::filtered(
                    self.providers
                        .iter()
                        .enumerate()
                        .filter(|(_, v)| {
                            v.rules && (matcher.matches(&v.name) || matcher.matches(&v.kind))
                        })
                        .map(|(i, _)| i)
                        .collect(),
                )
            } else if query.is_empty() {
                Rows::all(self.rules.len())
            } else if options.use_regular_expression
                || options.match_whole_word
                || self.rules.len() >= 10_000
            {
                // Dropping the foreground task on a new query cancels delivery of stale results.
                let rules = self.rules.clone();
                self.inspect.rule_search = Some(cx.spawn(async move |view, cx| {
                    let rows = cx
                        .background_executor()
                        .spawn(async move {
                            matching_rules_with_meta(&rules, &options.compile(&query), match_meta)
                        })
                        .await;
                    let _ = view.update(cx, |app, cx| {
                        app.inspect.rule_search = None;
                        app.inspect.index.rows = rows;
                        cx.notify();
                    });
                }));
                Rows::default()
            } else {
                matching_rules_with_meta(&self.rules, &options.compile(&query), match_meta)
            };
        }
        let n = self.inspect.index.rows.len;
        let total = if providers {
            self.providers.iter().filter(|v| v.rules).count()
        } else {
            self.rules.len()
        };
        let bar = toolbar()
            .child(self.rule_tabs(p, cx))
            .child(count(n, total, p))
            .when(!providers, |s| {
                s.child(
                    p.hit("rule-match-meta", t("Type & policy"))
                        .aria_selected(match_meta)
                        .when(i18n::rtl(), |s| s.flex_row_reverse())
                        .flex_shrink_0()
                        .h(px(30.))
                        .px(px(10.))
                        .gap(px(5.))
                        .rounded(px(p.radius.pill))
                        .bg(if match_meta { p.tint } else { p.soft })
                        .hover(move |s| s.bg(p.hover))
                        .child(icon(
                            if match_meta {
                                Icon::CheckCircle
                            } else {
                                Icon::Circle
                            },
                            14.,
                            if match_meta { p.blue } else { p.muted },
                        ))
                        .child(
                            text(
                                t("Type & policy"),
                                12.,
                                if match_meta { p.blue } else { p.dim },
                            )
                            .whitespace_nowrap(),
                        )
                        .on_click(cx.listener(|app, _, _, cx| {
                            app.inspect.match_rule_meta = !app.inspect.match_rule_meta;
                            app.reindex(cx);
                        })),
                )
            })
            .child(spacer())
            .when(!providers && width > 750., |s| {
                s.child(
                    text(t("The first matching rule wins"), 12., p.muted)
                        .min_w_0()
                        .truncate(),
                )
            })
            .when(providers && self.core.running, |s| {
                let rows = &self.inspect.index.rows;
                s.child(self.provider_buttons(true, (0..rows.len).map(|i| rows.at(i)), p, cx))
            });
        let kind_width = if width < 700. { 112. } else { 154. };
        let target_width = (width * 0.23).clamp(118., 320.);
        let heading = flow()
            .gap(px(10.))
            .px(px(16.))
            .h(px(36.))
            .rounded_t(px((p.radius.card - 1.).max(0.)))
            .bg(p.surface_alt)
            .border_b_1()
            .border_color(p.line)
            .flex_shrink_0()
            .child(cell("#", 54., p))
            .child(cell(t("Type"), kind_width, p))
            .child(
                text(t("Match"), 12., p.dim)
                    .flex_1()
                    .min_w_0()
                    .truncate()
                    .when(i18n::rtl(), |s| s.text_right()),
            )
            .child(cell(t("Policy"), target_width, p))
            .child(div().w(px(28.)).flex_shrink_0());
        surface().child(bar).child(
            sheet(p)
                .when(self.inspect.rule_search.is_some(), |s| {
                    s.child(
                        center()
                            .flex_1()
                            .gap(px(8.))
                            .child(icon(Icon::Search, 17., p.blue))
                            .child(text(t("Filtering rules…"), 14., p.dim)),
                    )
                })
                .when(n == 0 && self.inspect.rule_search.is_none(), |s| {
                    s.child(self.inspect_empty(
                        Icon::Rules,
                        if providers {
                            t("No rule providers")
                        } else {
                            t("No rules")
                        },
                        t("Check the active profile and refresh."),
                        p,
                        cx,
                    ))
                })
                .when(n > 0 && !providers, |s| s.child(heading))
                .when(n > 0, |s| {
                    s.child(self.inspect_list(
                        if providers {
                            "rule-providers"
                        } else {
                            "routing-rules"
                        },
                        p,
                        cx,
                        move |app, i, cx| {
                            if providers {
                                let Some(v) = app.providers.get(i) else {
                                    return div();
                                };
                                let name = v.name.clone();
                                let managed = app
                                    .state
                                    .active()
                                    .rule_library
                                    .iter()
                                    .find(|row| row.enabled && row.snapshot.provider() == name)
                                    .map(|row| row.source());
                                let updated = local_time(&v.updated, "%Y-%m-%d %H:%M:%S");
                                let body = format!(
                                    "{}\n{} · {}\n{}: {}",
                                    name,
                                    v.kind,
                                    v.count,
                                    t("Updated"),
                                    updated
                                );
                                return line(p, 60.)
                                    .gap(px(12.))
                                    .child(
                                        center()
                                            .size(px(32.))
                                            .flex_shrink_0()
                                            .rounded(px(p.radius.icon))
                                            .bg(p.surface_alt)
                                            .child(icon(Icon::Database, 18., p.dim)),
                                    )
                                    .child(
                                        p.hit(format!("provider-details-{name}"), name.clone())
                                            .when(i18n::rtl(), |s| {
                                                s.flex_row_reverse().text_right()
                                            })
                                            .gap(px(12.))
                                            .flex_1()
                                            .min_w_0()
                                            .h_full()
                                            .child(
                                                col()
                                                    .min_w_0()
                                                    .flex_1()
                                                    .child(title(name.clone(), p))
                                                    .child(
                                                        text(
                                                            format!(
                                                                "{} · {}",
                                                                dash(&v.kind),
                                                                updated
                                                            ),
                                                            12.,
                                                            p.muted,
                                                        )
                                                        .truncate(),
                                                    ),
                                            )
                                            .child(badge(
                                                format!("{} {}", v.count, t("rules")),
                                                p.blue,
                                                p,
                                            ))
                                            .on_click(cx.listener(move |app, _, w, cx| {
                                                app.show_text(
                                                    t("Rule provider").into(),
                                                    body.clone(),
                                                    w,
                                                    cx,
                                                )
                                            })),
                                    )
                                    .when_some(managed, |s, source| {
                                        s.child(
                                            tool(
                                                format!("manage-{}", source.id),
                                                t("Rule library"),
                                                Icon::Edit,
                                                p,
                                            )
                                            .on_click(
                                                cx.listener(move |app, _, w, cx| {
                                                    app.open_rule_source(source, w, cx);
                                                }),
                                            ),
                                        )
                                    })
                                    .when(
                                        app.core.running
                                            && managed.is_none()
                                            && providers::updateable(v)
                                            && !app.updating_providers(true),
                                        |s| {
                                            s.child(
                                                action(
                                                    format!("update-provider-{name}"),
                                                    t("Update"),
                                                    Some(Icon::Refresh),
                                                    false,
                                                    p,
                                                )
                                                .on_click(cx.listener(move |app, _, _, cx| {
                                                    app.update_providers(
                                                        vec![name.clone()],
                                                        true,
                                                        cx,
                                                    )
                                                })),
                                            )
                                        },
                                    );
                            }
                            let Some(r) = app.rules.get(i) else {
                                return div();
                            };
                            let body = rule_text(r);
                            let copy = body.clone();
                            line(p, 42.)
                                .child(
                                    p.hit(("rule", i), body.clone())
                                        .when(i18n::rtl(), |s| s.flex_row_reverse())
                                        .flex_1()
                                        .min_w_0()
                                        .h_full()
                                        .gap(px(10.))
                                        .child(
                                            cell((i + 1).to_string(), 54., p).text_color(p.muted),
                                        )
                                        .child(
                                            cell(r.kind.to_owned(), kind_width, p)
                                                .text_color(p.blue),
                                        )
                                        .child(title(dash(r.payload).to_owned(), p).flex_1())
                                        .child(cell(r.target.to_owned(), target_width, p))
                                        .on_click(cx.listener(move |app, _, w, cx| {
                                            app.show_text(
                                                format!("{} #{}", t("Rule"), i + 1),
                                                body.clone(),
                                                w,
                                                cx,
                                            )
                                        })),
                                )
                                .child(
                                    tool(("copy-rule", i), t("Copy rule"), Icon::Copy, p).on_click(
                                        cx.listener(move |app, _, _, cx| {
                                            app.copy(copy.clone(), cx)
                                        }),
                                    ),
                                )
                        },
                    ))
                }),
        )
    }
}

impl JetClash {
    fn reindex(&mut self, cx: &mut Context<Self>) {
        self.inspect.index.key = None;
        cx.notify();
    }

    fn needs_index(&mut self, revision: u64, cx: &App) -> bool {
        let s = self.search_options;
        let key = (
            self.page,
            if self.page == Watch::Rules && !self.inspect.providers {
                self.search.read(cx).value().to_string()
            } else {
                self.query(cx)
            },
            [s.match_case, s.match_whole_word, s.use_regular_expression],
        );
        let index = &mut self.inspect.index;
        let reset = index.key.as_ref() != Some(&key);
        if reset {
            self.inspect.rule_search = None;
            index.key = Some(key);
            index.scroll = UniformListScrollHandle::new();
        }
        let changed = index.revision.replace(revision) != Some(revision);
        reset || changed
    }

    fn inspect_list(
        &self,
        id: &'static str,
        p: Palette,
        cx: &Context<Self>,
        render: impl Fn(&Self, usize, &Context<Self>) -> Div + 'static,
    ) -> UniformList {
        let rows = self.inspect.index.rows.clone();
        let view = cx.entity();
        uniform_list(id, rows.len, move |range, _, cx| {
            view.update(cx, |app, cx| {
                range.map(|i| render(app, rows.at(i), cx)).collect()
            })
        })
        .track_scroll(&self.inspect.index.scroll)
        .flex_1()
        .min_h_0()
        .text_color(p.ink)
    }

    fn inspect_empty(
        &self,
        glyph: Icon,
        label: &'static str,
        detail: &'static str,
        p: Palette,
        cx: &App,
    ) -> Div {
        if matches!(self.matcher(cx), Matcher::Invalid) {
            empty(
                Icon::Warning,
                t("Invalid regular expression"),
                t("Check the search pattern."),
                p,
            )
        } else if !self.query(cx).is_empty() {
            empty(
                Icon::Search,
                t("No matches"),
                t("Try a different search or filter."),
                p,
            )
        } else if !self.core.running
            && glyph != Icon::Log
            && !(glyph == Icon::Connections && self.inspect.history)
        {
            if tun::unknown(&self.core) {
                return empty(Icon::Warning, tun::unknown_label(), self.tun_hint(), p);
            }
            empty(
                glyph,
                t("inspect::Core stopped"),
                t("Start the core from Overview to see data."),
                p,
            )
        } else {
            empty(glyph, label, detail, p)
        }
    }

    pub(super) fn view_traffic_connections(
        &mut self,
        group: UsageGroup,
        name: String,
        w: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.page != Watch::Traffic || self.modal() {
            return;
        }
        self.navigate(Watch::Connections, w, cx);
        let search = (
            self.search.read(cx).value().to_string(),
            self.search_options,
        );
        self.inspect
            .focus_traffic(&self.metrics, group, name, search);
        self.search_options = Search::default();
        self.search.update(cx, |s, cx| s.set_value("", w, cx));
        self.reindex(cx);
    }

    fn toggle_pause_connections(&mut self, cx: &mut Context<Self>) {
        if self.inspect.paused_connections.take().is_none() && self.core.running {
            let live = &self.metrics.live().items;
            let speeds = live
                .iter()
                .map(|c| (c.id.clone(), self.metrics.speed(&c.id)))
                .collect();
            self.inspect.paused_connections = Some(PausedConnections {
                instance: self.core.instance,
                items: live.clone(),
                speeds,
            });
        }
        self.reindex(cx);
    }

    pub(super) fn connections_page(
        &mut self,
        p: Palette,
        width: f32,
        cx: &mut Context<Self>,
    ) -> Div {
        if let Some(overview) = &self.inspect.overview {
            return overview.render(p, cx);
        }
        if let Some((focus, detail)) = &self.inspect.detail {
            if let Some(picker) = &self.inspect.connection_rule {
                return picker.render(focus, p, cx);
            }
            return detail.render(focus, p, cx);
        }
        if let Some(editor) = &self.inspect.editor {
            return editor.render(width, p, cx);
        }
        if self
            .inspect
            .sync_paused_connections(self.core.running, self.core.instance)
        {
            self.inspect.index.key = None;
        }
        let conn_paused = self.inspect.paused_connections.is_some();
        // Pausing freezes the active rows only. A drill-down's closed
        // counter still depends on newly closed connections.
        let revision = if conn_paused && !self.inspect.history && self.inspect.traffic.is_none() {
            0
        } else {
            self.revision
        };
        if self.needs_index(revision, cx) {
            if let Some(filter) = &mut self.inspect.traffic {
                let active = self
                    .inspect
                    .paused_connections
                    .as_ref()
                    .map_or(&self.metrics.live().items, |paused| &paused.items);
                filter.counts = filter.counts(active, &self.metrics.history);
            }
            let matcher = self.matcher(cx);
            self.inspect.index.rows = connection_rows(&self.metrics, &mut self.inspect, &matcher);
        }
        let entry = self
            .inspect
            .overview_button
            .get_or_insert_with(|| cx.focus_handle());
        let overview = action(
            "connection-overview",
            t("Connection overview"),
            Some(Icon::Trend),
            false,
            p,
        )
        .track_focus(entry)
        .on_click(cx.listener(|app, _, w, cx| app.open_connection_overview(w, cx)));
        let state = &self.inspect;
        let history = state.history;
        let compact = self.connection_prefs().connection_compact;
        let layout = Layout::new_with_resize(self.connection_prefs(), width, history, state.resize);
        let [active, closed] = state.traffic.as_ref().map_or_else(
            || {
                [
                    state.connection_slice(&self.metrics, false).len(),
                    self.metrics.history.len(),
                ]
            },
            |filter| filter.counts,
        );
        let total = if history { closed } else { active };
        let n = state.index.rows.len;
        let tabs = choices(p, "connections", Some(history as usize)).children(
            [(false, t("Active"), active), (true, t("Closed"), closed)]
                .into_iter()
                .map(|(tab, label, num)| {
                    segment(
                        ("connection-tab", tab as usize),
                        format!("{label}  {num}"),
                        history == tab,
                        p,
                    )
                    .on_click(cx.listener(move |app, _, _, cx| {
                        app.inspect.history = tab;
                        if tab && app.inspect.sort.speed() {
                            app.inspect.sort = Column::Start;
                            app.inspect.ascending = false;
                        }
                        app.reindex(cx);
                    }))
                }),
        );
        let controls = flow().gap(px(8.)).flex_shrink_0()
            .when(state.traffic.is_none(), |s| s.child(tool("connection-columns",t("Customize columns"),Icon::Settings,p)
                .on_click(cx.listener(move|app,_,_,cx|{
                    app.inspect.editor = Some(columns::Editor::new(app.connection_prefs(),width));
                    cx.notify();
                })))
            .child(tool("connection-density",if compact{t("Detailed rows")}else{t("Compact rows")},
                if compact {Icon::List}else{Icon::Split},p).on_click(cx.listener(|app,_,_,cx|{
                    app.prefs(cx,|prefs|prefs.connection_compact = !prefs.connection_compact);
                }))))
            .when(state.traffic.is_none() && (total>0 || (history && self.metrics.has_usage())),|s|if history{
                s.child(action("clear-history",t("Clear history"),Some(Icon::Trash),false,p)
                    .on_click(cx.listener(|app,_,_,cx|{
                        app.metrics.clear_history();
                        app.home.invalidate_statistics();
                        app.reindex(cx);
                    })))
            }else{
                s.child(action("close-connections",t("Close all"),Some(Icon::Stop),false,p)
                    .on_click(cx.listener(|app,_,w,cx|app.confirm(t("Close all connections?").into(),
                        t("This includes connections hidden by filters and may interrupt transfers.").into(),
                        Command::Close(None),w,cx))))
            });
        let bar = toolbar()
            .child(tabs)
            .child(spacer())
            .when(
                state.traffic.is_none() && width >= 970. && !history && self.core.running,
                |s| {
                    s.child(
                        flow()
                            .gap(px(6.))
                            .flex_shrink_0()
                            .child(dot(p.green, 6.))
                            .child(icon(Icon::ArrowUp, 14., p.traffic.upload))
                            .child(text(rate(self.metrics.up), 12., p.dim))
                            .child(icon(Icon::ArrowDown, 14., p.traffic.download))
                            .child(text(rate(self.metrics.down), 12., p.dim)),
                    )
                },
            )
            .when(!history && (self.core.running || conn_paused), |s| {
                s.child(
                    action(
                        "pause-connections",
                        if conn_paused { t("Resume") } else { t("Pause") },
                        Some(if conn_paused { Icon::Play } else { Icon::Pause }),
                        conn_paused,
                        p,
                    )
                    .on_click(cx.listener(|app, _, _, cx| app.toggle_pause_connections(cx))),
                )
            })
            .when(!history && state.traffic.is_none(), |s| s.child(overview))
            .child(controls);
        let filters = toolbar()
            .px(px(16.))
            .py(px(8.))
            .child(
                choices(
                    p,
                    "protocol",
                    ["", "tcp", "udp"]
                        .iter()
                        .position(|value| *value == state.protocol),
                )
                .children(["", "tcp", "udp"].into_iter().enumerate().map(
                    |(i, proto)| {
                        segment(
                            ("protocol", i),
                            if i == 0 {
                                t("All").to_owned()
                            } else {
                                proto.to_uppercase()
                            },
                            state.protocol == proto,
                            p,
                        )
                        .px(px(7.))
                        .on_click(cx.listener(move |app, _, _, cx| {
                            app.inspect.protocol = proto;
                            app.reindex(cx);
                        }))
                    },
                )),
            )
            .when(n != total, |s| s.child(count(n, total, p)))
            .child(spacer())
            .when(conn_paused && !history && width >= 670., |s| {
                s.child(text(t("Paused"), 12., p.dim))
            })
            .child(layout.controls(state, p, cx));
        columns::bind_resize(surface(), cx)
            .when_some(state.traffic.as_ref(), |s, filter| {
                s.child(
                    row()
                        .flex_shrink_0()
                        .gap(px(10.))
                        .when(i18n::rtl(), |s| s.flex_row_reverse())
                        .child(
                            action(
                                "traffic-back",
                                t("Traffic statistics"),
                                Some(if i18n::rtl() { Icon::Right } else { Icon::Left }),
                                false,
                                p,
                            )
                            .on_click(
                                cx.listener(|app, _, w, cx| app.navigate(Watch::Traffic, w, cx)),
                            ),
                        )
                        .child(strong(filter.name.clone(), 14., p.ink).min_w_0().truncate())
                        .child(spacer())
                        .child(tool("traffic-reset", t("Clear"), Icon::X, p).on_click(
                            cx.listener(|app, _, w, cx| {
                                if let Some((query, options)) = app.inspect.leave_traffic_filter() {
                                    app.search_options = options;
                                    app.search.update(cx, |s, cx| s.set_value(query, w, cx));
                                    app.reindex(cx);
                                }
                            }),
                        )),
                )
            })
            .child(bar)
            .child(
                sheet(p)
                    .child(filters)
                    .when(state.sort_open, |s| {
                        s.child(layout.sort_choices(state, p, cx))
                    })
                    .child(divider(p))
                    .when(n == 0, |s| {
                        s.child(self.inspect_empty(
                            Icon::Connections,
                            if history {
                                t("No closed connections")
                            } else {
                                t("No active connections")
                            },
                            if !state.protocol.is_empty() {
                                t("Select All to include other protocols.")
                            } else if history {
                                t("The last 500 closed connections appear here.")
                            } else {
                                t("Requests routed through the core appear here.")
                            },
                            p,
                            cx,
                        ))
                    })
                    .when(n > 0, |s| s.child(layout.table(self, p, cx))),
            )
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Connection, Detail, Inspector, Level, Matcher, Record, RuleTable, RuleView,
        connection_rows, log_rows, rule_text,
    };
    use jetclash::{display::Search, metrics::Metrics};

    #[test]
    fn traffic_drilldown_matches_one_canonical_field_and_restores_filters() {
        use jetclash::metrics::UsageGroup;
        let mut m = Metrics::default();
        m.history = ["CDN.Example.", "other.example", "sub.cdn.example"]
            .map(|host| Connection {
                host: host.into(),
                process: "cdn.example".into(),
                network: "tcp".into(),
                ..Default::default()
            })
            .into();
        let mut state = Inspector {
            protocol: "udp",
            editor: Some(super::columns::Editor::new(&Default::default(), 900.)),
            ..Default::default()
        };
        state.focus_traffic(
            &m,
            UsageGroup::Host,
            "cdn.example".into(),
            (
                "original.*".into(),
                Search {
                    use_regular_expression: true,
                    ..Default::default()
                },
            ),
        );
        assert!(state.history);
        assert!(state.editor.is_none());
        let rows = connection_rows(&m, &mut state, &Matcher::All);
        assert_eq!((rows.len, rows.at(0)), (1, 0));
        assert_eq!(
            connection_rows(&m, &mut state, &Search::default().compile("missing")).len,
            0
        );
        let (query, options) = state.leave_traffic_filter().unwrap();
        assert!(options.use_regular_expression);
        assert_eq!(query, "original.*");
        assert!(!state.history);
        assert_eq!(state.protocol, "udp");
        assert!(state.editor.is_some());
        assert!(state.traffic.is_none());
    }

    #[test]
    fn connection_filter_and_start_order_keep_original_indices() {
        let mut m = Metrics::default();
        m.history = [
            ("tcp", ""),
            ("tcp", "2024-01-01T03:05:00+08:00"),
            ("udp", "2025-01-01T00:00:00Z"),
            ("tcp", "2023-12-31T23:00:00Z"),
        ]
        .into_iter()
        .map(|(network, start)| Connection {
            network: network.into(),
            start: start.into(),
            chains: vec!["Via Tokyo".into()],
            ..Default::default()
        })
        .collect();
        let mut state = Inspector {
            history: true,
            protocol: "tcp",
            ..Default::default()
        };
        let matcher = Search::default().compile("tokyo");
        let rows = connection_rows(&m, &mut state, &matcher);
        assert_eq!((rows.len, rows.at(0), rows.at(1), rows.at(2)), (3, 3, 1, 0));
        state.ascending = true;
        let rows = connection_rows(&m, &mut state, &matcher);
        assert_eq!((rows.at(0), rows.at(1), rows.at(2)), (1, 3, 0));
    }

    #[test]
    fn sort_rates_totals_and_chain_in_display_order() {
        use super::Column;
        let mut m = Metrics::default();
        let snapshot = |first, second| jetclash::controller::Connections {
            items: [("a", first, "z", "a"), ("b", second, "a", "z")]
                .into_iter()
                .map(|(id, upload, node, group)| Connection {
                    id: id.into(),
                    upload,
                    chains: vec![node.into(), group.into()],
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        };
        m.observe(1000, snapshot(10_000, 1));
        m.observe(2000, snapshot(10_001, 50));
        let mut state = Inspector::default();
        for (field, ascending, first) in [
            (Column::Sent, false, 0),
            (Column::Upload, false, 1),
            (Column::Route, true, 0),
        ] {
            state.sort = field;
            state.ascending = ascending;
            let rows = connection_rows(&m, &mut state, &Matcher::All);
            assert_eq!(rows.at(0), first);
        }
    }

    #[test]
    fn equivalent_live_values_stay_in_place_when_snapshots_reorder() {
        let mut m = Metrics::default();
        let mut state = Inspector::default();
        let mut tick = 0;
        for field in [
            super::Column::Host,
            super::Column::Start,
            super::Column::Download,
        ] {
            state.sort = field;
            for ids in [["a", "b"], ["b", "a"]] {
                let items = ids.map(|id| Connection {
                    id: id.into(),
                    ..Default::default()
                });
                tick += 1;
                m.observe(
                    tick,
                    jetclash::controller::Connections {
                        items: items.into(),
                        ..Default::default()
                    },
                );
                let rows = connection_rows(&m, &mut state, &Matcher::All);
                assert_eq!(m.live().items[rows.at(0)].id, "a");
            }
        }
    }

    #[test]
    fn large_snapshots_reuse_timestamps_and_handle_changed_connections() {
        let mut m = Metrics::default();
        let mut live = jetclash::controller::Connections {
            items: (0..20_000)
                .map(|i| Connection {
                    id: i.to_string(),
                    start: format!("2026-01-01T00:00:00.{i:05}Z"),
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        };
        m.observe(1, live.clone());
        let mut state = Inspector::default();
        let rows = connection_rows(&m, &mut state, &Matcher::All);
        assert_eq!(rows.at(0), 19_999);
        live.items[99].start = "2026-01-01T00:01:00Z".into();
        m.observe(2, live);
        let rows = connection_rows(&m, &mut state, &Matcher::All);
        assert_eq!((rows.at(0), rows.at(1)), (99, 19_999));
        assert_eq!(state.starts.len(), 20_001);
    }

    #[test]
    fn connection_metadata_remains_searchable_after_close() {
        let mut metrics = Metrics::default();
        metrics.observe(
            1000,
            jetclash::controller::Connections {
                items: vec![Connection {
                    id: "a".into(),
                    process_path: "/synthetic/工具".into(),
                    kind: "Mixed".into(),
                    rule_payload: "domain.invalid".into(),
                    network: "tcp".into(),
                    host: "example.invalid".into(),
                    destination: "192.0.2.1:443".into(),
                    destination_port: Some(443),
                    ..Default::default()
                }],
                ..Default::default()
            },
        );
        for history in [false, true] {
            if history {
                metrics.observe(2000, Default::default());
            }
            let mut state = Inspector {
                history,
                protocol: "tcp",
                ..Default::default()
            };
            for query in [
                "synthetic/工具",
                "MIXED",
                "DOMAIN.invalid",
                "example.invalid:443",
            ] {
                let matcher = Search::default().compile(query);
                assert_eq!(
                    connection_rows(&metrics, &mut state, &matcher).len,
                    1,
                    "{query}"
                );
            }
            state.protocol = "udp";
            assert_eq!(
                connection_rows(&metrics, &mut state, &Search::default().compile("mixed")).len,
                0
            );
        }
    }

    #[test]
    fn connection_detail_omits_absent_values_and_keeps_selection_stable() {
        let mut detail = Detail {
            connection: Connection {
                process_path: "/synthetic/path".into(),
                kind: "Mixed".into(),
                rule_payload: "domain.invalid".into(),
                destination_port: Some(443),
                ..Default::default()
            },
            speed: None,
            selected: 0,
        };
        let text = detail.copy_text();
        assert_eq!(text.lines().count(), 6);
        assert_eq!(text.matches("/synthetic/path").count(), 1);
        assert!(!text.contains('—'));
        detail.speed = Some((128, 512));
        let mask = detail.visible_mask();
        assert_eq!(mask.count_ones(), 8);
        detail.selected = 1 << 16;
        assert_eq!(detail.copy_text().lines().count(), 1);
        assert!(!detail.copy_text().contains("/synthetic/path"));
        detail.selected = 1 << 10;
        assert!(detail.copy_text().ends_with("/synthetic/path"));
    }

    #[test]
    fn copied_selection_excludes_unselected_connection_data() {
        let detail = Detail {
            connection: Connection {
                host: "example.org".into(),
                process: "hidden".into(),
                chains: vec!["node".into(), "group".into()],
                ..Default::default()
            },
            speed: None,
            selected: 1 | (1 << 6),
        };
        let text = detail.copy_text();
        assert!(text.contains("example.org"));
        assert!(text.contains("group → node"));
        assert!(!text.contains("hidden"));
        assert_eq!(text.lines().count(), 2);
    }

    #[test]
    fn log_view_pause_keeps_rows_in_place_and_clear_stays_empty() {
        let mut inspect = Inspector::default();
        let mut logs = std::collections::VecDeque::new();
        let batch = |text| vec![Record::new(Level::Info, text)];
        assert!(inspect.receive_logs(&mut logs, batch("visible"), false));
        let address = logs[0].message.as_ptr();
        inspect.log_view = Some((None, true));
        assert!(!inspect.receive_logs(&mut logs, batch("queued"), true));
        assert_eq!(logs.len(), 1);
        assert_eq!(logs[0].message.as_ptr(), address);
        assert_eq!(inspect.log_view, Some((None, true)));
        logs.clear();
        assert!(!inspect.receive_logs(&mut logs, batch("late"), true));
        assert!(logs.is_empty());
        assert!(inspect.receive_logs(&mut logs, batch("resumed"), false));
        assert_eq!(logs.len(), 1);
        assert_eq!(logs[0].message, "resumed");
        assert_eq!(inspect.log_view, None);
    }

    #[test]
    fn log_level_and_search_follow_display_order() {
        let logs = [
            (Level::Error, "DNS"),
            (Level::Warning, "DNS"),
            (Level::Error, "HTTP"),
            (Level::Error, "dns"),
        ]
        .into_iter()
        .map(|(level, m)| Record {
            level,
            time: 0,
            message: m.into(),
        })
        .collect();
        let rows = log_rows(
            &logs,
            Some(Level::Error),
            true,
            &Search::default().compile("dns"),
        );
        assert_eq!((rows.len, rows.at(0), rows.at(1)), (2, 3, 0));
        let by_level = log_rows(&logs, None, false, &Search::default().compile("WARNING"));
        assert_eq!((by_level.len, by_level.at(0)), (1, 1));
        let time = super::timestamp(0, "%H:%M:%S");
        let by_time = log_rows(
            &logs,
            Some(Level::Error),
            false,
            &Search::default().compile(&time),
        );
        assert_eq!(by_time.len, 3);
        assert!(
            log_rows(&logs, None, false, &Matcher::All)
                .indices
                .is_none()
        );
    }

    #[test]
    fn matched_rules_preserve_controller_priority_and_line_numbers() {
        let rules: RuleTable = serde_json::from_str(
            r#"[
            {"type":"Domain","payload":"alpha","proxy":"DIRECT"},
            {"type":"Domain","payload":"beta","proxy":"DIRECT"},
            {"type":"Domain","payload":"ALPHA","proxy":"DIRECT"}
        ]"#,
        )
        .unwrap();
        let rows = super::matching_rules(&rules, &Search::default().compile("alpha"));
        assert_eq!((rows.len, rows.at(0), rows.at(1)), (2, 0, 2));
    }

    #[test]
    fn matched_rules_search_only_literal_payloads_including_unknown_types() {
        let rules: RuleTable = serde_json::from_str(
            r#"[
            {"type":"DomainSuffix","payload":"example.org","proxy":"DIRECT"},
            {"type":"FutureType","payload":"direct route","proxy":"Proxy"},
            {"type":"Match","proxy":"DIRECT"}
        ]"#,
        )
        .unwrap();
        let find = |query| super::matching_rules(&rules, &Search::default().compile(query));
        assert_eq!(find("DomainSuffix").len, 0);
        assert_eq!(find("sub.example.org").len, 0);
        assert_eq!(find(" direct ").len, 0);
        let rows = find("DIRECT");
        assert_eq!((rows.len, rows.at(0)), (1, 1));
        let regex = Search {
            use_regular_expression: true,
            ..Default::default()
        };
        let empty = super::matching_rules(&rules, &regex.compile("^$"));
        assert_eq!((empty.len, empty.at(0)), (1, 2));
        assert_eq!(super::matching_rules(&rules, &regex.compile("[")).len, 0);
    }

    #[test]
    fn fallback_rule_has_no_empty_payload_in_copy() {
        let rule = RuleView {
            kind: "Match",
            target: "DIRECT",
            ..Default::default()
        };
        assert_eq!(rule_text(rule), "Match,DIRECT");
    }

    #[test]
    fn paused_connections_freeze_rows_and_speeds_and_clear_on_stop_or_restart() {
        let mut metrics = Metrics::default();
        let make = |host: &str, upload| jetclash::controller::Connections {
            items: vec![Connection {
                id: "c1".into(),
                host: host.into(),
                upload,
                ..Default::default()
            }],
            ..Default::default()
        };
        metrics.observe(1000, make("first.invalid", 100));
        metrics.observe(2000, make("first.invalid", 600));
        let instance = Some(uuid::Uuid::new_v4());
        let frozen = super::PausedConnections {
            instance,
            items: metrics.live().items.clone(),
            speeds: metrics
                .live()
                .items
                .iter()
                .map(|c| (c.id.clone(), metrics.speed(&c.id)))
                .collect(),
        };
        let mut state = Inspector {
            paused_connections: Some(frozen),
            ..Default::default()
        };
        metrics.observe(3000, make("second.invalid", 2600));
        assert_eq!(
            state.connection_slice(&metrics, false)[0].host,
            "first.invalid"
        );
        assert_eq!(state.connection_speed(&metrics, "c1"), (500, 0));
        assert!(!state.sync_paused_connections(true, instance));
        assert!(state.sync_paused_connections(true, Some(uuid::Uuid::new_v4())));
        assert!(state.paused_connections.is_none());
        assert_eq!(
            state.connection_slice(&metrics, false)[0].host,
            "second.invalid"
        );
        assert_eq!(state.connection_speed(&metrics, "c1"), (2000, 0));

        state.paused_connections = Some(super::PausedConnections {
            instance,
            items: vec![],
            speeds: Default::default(),
        });
        assert!(state.sync_paused_connections(false, instance));
        assert!(state.paused_connections.is_none());
    }

    #[test]
    fn matched_rules_with_meta_matches_type_and_policy_while_default_stays_payload_only() {
        let rules: RuleTable = serde_json::from_str(
            r#"[
            {"type":"DomainSuffix","payload":"example.org","proxy":"DIRECT"},
            {"type":"ProcessName","payload":"curl","proxy":"ProxyGroup"},
            {"type":"Match","proxy":"REJECT"}
        ]"#,
        )
        .unwrap();
        let search = Search::default();
        assert_eq!(
            super::matching_rules_with_meta(&rules, &search.compile("DomainSuffix"), false).len,
            0
        );
        let by_kind =
            super::matching_rules_with_meta(&rules, &search.compile("domainsuffix"), true);
        assert_eq!((by_kind.len, by_kind.at(0)), (1, 0));
        let by_target =
            super::matching_rules_with_meta(&rules, &search.compile("proxygroup"), true);
        assert_eq!((by_target.len, by_target.at(0)), (1, 1));
        let regex = Search {
            use_regular_expression: true,
            ..Default::default()
        };
        let by_regex = super::matching_rules_with_meta(&rules, &regex.compile("^REJECT$"), true);
        assert_eq!((by_regex.len, by_regex.at(0)), (1, 2));
        assert_eq!(
            super::matching_rules_with_meta(&rules, &regex.compile("["), true).len,
            0
        );
    }

    #[test]
    fn diagnostics_bundle_writes_zip_with_summary_and_logs() {
        let dir = tempfile::tempdir().unwrap();
        let mut journal = jetclash::runtime::log::Journal::new(dir.path());
        let prefs = jetclash::data::Preferences::default();
        let rows = [jetclash::runtime::log::Record::new(
            jetclash::runtime::log::Level::Info,
            "diagnostics probe line",
        )];
        journal.write(&rows, &prefs).unwrap();

        let out = dir.path().join("JetClash-diagnostics.zip");
        super::build_and_write_diagnostics(
            dir.path(),
            "JetClash Diagnostics Report\n".into(),
            "12:00:00 [Info] live line\n".into(),
            &out,
        )
        .unwrap();
        let data = std::fs::read(&out).unwrap();
        assert!(data.starts_with(b"PK\x03\x04"));
        // Refuses to clobber an existing archive.
        let err =
            super::build_and_write_diagnostics(dir.path(), "again".into(), String::new(), &out)
                .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
    }
}
