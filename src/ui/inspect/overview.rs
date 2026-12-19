//! One active snapshot, independent of subsequent polls and table filters.
use super::*;
use gpui_kit::component::tooltip::Tooltip;
use std::{cmp::Reverse, fmt::Write, hash::Hash};

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Dimension {
    #[default]
    App,
    Host,
    Rule,
    Chain,
}

impl Dimension {
    const ALL: [Self; 4] = [Self::App, Self::Host, Self::Rule, Self::Chain];

    fn label(self) -> &'static str {
        match self {
            Self::App => t("应用", "App"),
            Self::Host => t("目标主机", "Destination host"),
            Self::Rule => t("规则", "Rule"),
            Self::Chain => t("代理链", "Chain"),
        }
    }
}

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
struct Totals {
    count: usize,
    up: u64,
    down: u64,
}

impl Totals {
    fn add(&mut self, up: u64, down: u64) {
        self.count += 1;
        self.up = self.up.saturating_add(up);
        self.down = self.down.saturating_add(down);
    }
}

// Only copy grouping keys and counters across the GPUI/background boundary.
// A missing process name is unknown; a path is not an application name.
struct Sample {
    app: String,
    host: String,
    rule: (String, String),
    chain: Vec<String>,
    protocol: usize,
    up: u64,
    down: u64,
}

impl From<&Connection> for Sample {
    fn from(c: &Connection) -> Self {
        Self {
            app: c.process.clone(),
            host: c.host.clone(),
            rule: (c.rule.clone(), c.rule_payload.clone()),
            chain: c.chains.clone(),
            protocol: bucket(&PROTOCOLS, &c.network),
            up: c.upload,
            down: c.download,
        }
    }
}

const PROTOCOLS: [&str; 3] = ["TCP", "UDP", "Other"];
const RULES: [&str; 15] = [
    "Domain",
    "DomainSuffix",
    "DomainKeyword",
    "DomainRegex",
    "GeoIP",
    "GeoSite",
    "IPCIDR",
    "SrcIPCIDR",
    "SrcPort",
    "DstPort",
    "ProcessName",
    "ProcessPath",
    "RuleSet",
    "Match",
    "Other",
];

fn bucket(names: &[&str], raw: &str) -> usize {
    names
        .iter()
        .position(|s| raw.eq_ignore_ascii_case(s))
        .unwrap_or(names.len() - 1)
}

#[derive(Default)]
struct Counts {
    total: Totals,
    protocols: [usize; PROTOCOLS.len()],
    rules: [usize; RULES.len()],
}

impl Counts {
    // No user- or core-provided text can enter this formatter. IDs are just
    // ranks in the currently displayed grouping, never hashes or stored IDs.
    fn report(&self, groups: impl Iterator<Item = Totals>) -> String {
        let mut out = String::from("Active connections\n");
        let Totals { count, up, down } = self.total;
        writeln!(out, "Count: {count}\nSent B: {up}\nReceived B: {down}").unwrap();
        for (name, count) in PROTOCOLS.iter().zip(self.protocols) {
            if count != 0 {
                writeln!(out, "Protocol {name}: {count}").unwrap();
            }
        }
        for (name, count) in RULES.iter().zip(self.rules) {
            if count != 0 {
                writeln!(out, "Rule {name}: {count}").unwrap();
            }
        }
        out.push_str("Group\tCount\tSent B\tReceived B\n");
        for (i, Totals { count, up, down }) in groups.enumerate() {
            writeln!(out, "{}\t{count}\t{up}\t{down}", i + 1).unwrap();
        }
        out
    }
}

struct Group {
    label: String,
    totals: Totals,
}

// Retain first-seen order for ties, independent of hash iteration and names.
fn add<K: Eq + Hash>(map: &mut HashMap<K, (usize, Totals)>, key: K, up: u64, down: u64) {
    let rank = map.len();
    map.entry(key)
        .or_insert_with(|| (rank, Totals::default()))
        .1
        .add(up, down);
}

fn ranked<K>(map: HashMap<K, (usize, Totals)>, label: impl Fn(K) -> String) -> Vec<Group> {
    let mut rows: Vec<_> = map.into_iter().collect();
    rows.sort_unstable_by_key(|(_, (rank, totals))| {
        (
            Reverse(totals.count),
            Reverse(totals.down),
            Reverse(totals.up),
            *rank,
        )
    });
    rows.into_iter()
        .map(|(key, (_, totals))| Group {
            label: label(key),
            totals,
        })
        .collect()
}

struct Snapshot {
    counts: Counts,
    groups: [Vec<Group>; 4],
}

impl Snapshot {
    fn build(rows: Vec<Sample>) -> Self {
        let mut counts = Counts::default();
        let mut apps = HashMap::new();
        let mut hosts = HashMap::new();
        let mut rules = HashMap::new();
        let mut chains = HashMap::new();
        for row in rows {
            let (up, down) = (row.up, row.down);
            counts.total.add(up, down);
            counts.protocols[row.protocol] += 1;
            counts.rules[bucket(&RULES, &row.rule.0)] += 1;
            add(&mut apps, row.app, up, down);
            add(&mut hosts, row.host, up, down);
            add(&mut rules, row.rule, up, down);
            add(&mut chains, row.chain, up, down);
        }
        Self {
            counts,
            groups: [
                ranked(apps, std::convert::identity),
                ranked(hosts, std::convert::identity),
                ranked(rules, |(kind, payload)| {
                    match (kind.is_empty(), payload.is_empty()) {
                        (_, true) => kind,
                        (true, _) => payload,
                        _ => format!("{kind} ({payload})"),
                    }
                }),
                ranked(chains, |mut hops| {
                    hops.reverse();
                    hops.join(" → ")
                }),
            ],
        }
    }

    fn report(&self, dimension: Dimension) -> String {
        self.counts
            .report(self.groups[dimension as usize].iter().map(|g| g.totals))
    }
}

pub(super) struct Overview {
    focus: FocusHandle,
    dimension: Dimension,
    snapshot: Option<Arc<Snapshot>>,
    task: Option<Task<()>>,
}

impl JetClash {
    pub(super) fn open_connection_overview(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        let rows = self.metrics.live().items.iter().map(Sample::from).collect();
        let focus = cx.focus_handle();
        focus.focus(w, cx);
        let task = cx.spawn(async move |view, cx| {
            let snapshot = cx
                .background_executor()
                .spawn(async move { Snapshot::build(rows) })
                .await;
            let _ = view.update(cx, |app, cx| {
                if let Some(page) = &mut app.inspect.overview {
                    page.snapshot = Some(Arc::new(snapshot));
                    page.task = None;
                    cx.notify();
                }
            });
        });
        self.inspect.overview = Some(Overview {
            focus,
            dimension: Dimension::default(),
            snapshot: None,
            task: Some(task),
        });
        cx.notify();
    }

    fn close_connection_overview(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        // Dropping the foreground task cancels delivery when Back wins the race.
        self.inspect.overview = None;
        if let Some(entry) = &self.inspect.overview_button {
            entry.focus(w, cx);
        }
        cx.notify();
    }
}

impl Overview {
    pub(super) fn render(&self, p: Palette, cx: &Context<JetClash>) -> Div {
        let bar = toolbar()
            .child(
                action(
                    "back-connection-overview",
                    t("返回", "Back"),
                    Some(if i18n::rtl() { Icon::Right } else { Icon::Left }),
                    false,
                    p,
                )
                .track_focus(&self.focus)
                .on_click(cx.listener(|app, _, w, cx| app.close_connection_overview(w, cx))),
            )
            .child(
                headline(t("连接概况", "Connection overview"), p)
                    .min_w_0()
                    .flex_1()
                    .truncate()
                    .when(i18n::rtl(), |s| s.text_right()),
            )
            .when(self.snapshot.is_some(), |s| {
                s.child(
                    action(
                        "copy-redacted-report",
                        t("复制脱敏报告", "Copy redacted report"),
                        Some(Icon::Copy),
                        true,
                        p,
                    )
                    .on_click(cx.listener(|app, _, _, cx| {
                        if let Some(page) = &app.inspect.overview
                            && let Some(snapshot) = &page.snapshot
                        {
                            app.copy(snapshot.report(page.dimension), cx);
                        }
                    })),
                )
            });
        let page = surface()
            .capture_key_down(cx.listener(|app, e: &KeyDownEvent, w, cx| {
                if e.keystroke.key == "backspace" && e.keystroke.modifiers == Modifiers::default() {
                    app.close_connection_overview(w, cx);
                    cx.stop_propagation();
                }
            }))
            .child(bar)
            .child(text(t("仅统计打开时的全部活动连接，并非所有请求。短连接可能缺失。",
                "Snapshot of all active connections when opened. It does not cover every request and may miss short connections."), 12., p.dim)
                .when(i18n::rtl(), |s| s.text_right()));
        let Some(snapshot) = &self.snapshot else {
            return page.child(text(t("正在统计…", "Calculating…"), 14., p.dim));
        };
        let total = snapshot.counts.total;
        let stats = toolbar()
            .child(badge(
                format!("{}  {}", t("活动连接", "Active connections"), total.count),
                p.blue,
                p,
            ))
            .child(icon(Icon::ArrowUp, 14., p.blue))
            .child(strong(bytes(total.up), 14., p.ink))
            .child(icon(Icon::ArrowDown, 14., p.blue))
            .child(strong(bytes(total.down), 14., p.ink));
        let tabs = choices(p, "overview-grouping", Some(self.dimension as usize)).children(
            Dimension::ALL.map(|dim| {
                segment(
                    ("overview-group", dim as usize),
                    dim.label(),
                    self.dimension == dim,
                    p,
                )
                .on_click(cx.listener(move |app, _, _, cx| {
                    if let Some(page) = &mut app.inspect.overview {
                        page.dimension = dim;
                        cx.notify();
                    }
                }))
            }),
        );
        let groups = &snapshot.groups[self.dimension as usize];
        let head = line(p, 36.)
            .flex_shrink_0()
            .bg(p.surface_alt)
            .child(cell("#", 48., p))
            .child(
                strong(self.dimension.label(), 12., p.dim)
                    .flex_1()
                    .min_w_0()
                    .truncate()
                    .when(i18n::rtl(), |s| s.text_right()),
            )
            .children(
                [
                    t("连接数", "Count"),
                    t("已上传", "Sent"),
                    t("已下载", "Received"),
                ]
                .map(|label| cell(label, 86., p).text_right()),
            );
        let dim = self.dimension;
        let snapshot = Arc::clone(snapshot);
        let list = uniform_list(
            ("overview-rows", dim as usize),
            groups.len(),
            move |range, _, _| {
                let rows = &snapshot.groups[dim as usize];
                range.map(|i| group_row(i, &rows[i], p)).collect()
            },
        )
        .flex_1()
        .min_h_0();
        page.child(stats).child(tabs).child(
            sheet(p)
                .child(head)
                .when(total.count == 0, |s| {
                    s.child(text(t("暂无活动连接", "No active connections"), 14., p.dim).p(px(16.)))
                })
                .child(list),
        )
    }
}

fn group_row(i: usize, group: &Group, p: Palette) -> Div {
    let label: SharedString = if group.label.is_empty() {
        t("未知", "Unknown").into()
    } else {
        group.label.clone().into()
    };
    line(p, 40.)
        .child(cell((i + 1).to_string(), 48., p))
        .child(
            text(label.clone(), 14., p.ink)
                .id(("overview-label", i))
                .flex_1()
                .min_w_0()
                .truncate()
                .when(i18n::rtl(), |s| s.text_right())
                .tooltip(move |w, cx| Tooltip::new(label.clone()).build(w, cx)),
        )
        .children(
            [
                group.totals.count.to_string(),
                bytes(group.totals.up),
                bytes(group.totals.down),
            ]
            .map(|value| cell(value, 86., p).text_right()),
        )
}

#[cfg(test)]
mod tests {
    use super::{Connection, Dimension, Sample, Snapshot, Totals};

    fn synthetic() -> Connection {
        Connection {
            id: "sensitive-identifier".into(),
            host: "customer.example.invalid".into(),
            source: "192.0.2.1:1234".into(),
            destination: "192.0.2.2:443".into(),
            process: "TraceMe".into(),
            process_path: "/synthetic/alice/TraceMe".into(),
            network: "tCp".into(),
            kind: "custom-inbound".into(),
            rule: "DomainSuffix".into(),
            rule_payload: "private.invalid\nGroup\t123".into(),
            chains: vec!["private-node".into(), "private-group".into()],
            start: "2026-01-01T00:00:00Z".into(),
            upload: 7,
            download: 19,
            ..Default::default()
        }
    }

    #[test]
    fn report_is_exactly_allowlisted_even_for_injected_names() {
        let mut second = synthetic();
        second.network = "UDP\nsecret".into();
        second.rule = "RuleSet(private)".into();
        second.process.clear();
        second.host = "2001:db8::1".into();
        second.chains.clear();
        let snapshot = Snapshot::build(vec![Sample::from(&synthetic()), Sample::from(&second)]);
        let expected = "Active connections\nCount: 2\nSent B: 14\nReceived B: 38\n\
            Protocol TCP: 1\nProtocol Other: 1\nRule DomainSuffix: 1\nRule Other: 1\n\
            Group\tCount\tSent B\tReceived B\n1\t1\t7\t19\n2\t1\t7\t19\n";
        for dim in Dimension::ALL {
            assert_eq!(snapshot.report(dim), expected);
        }
        assert!(snapshot.groups[Dimension::App as usize][1].label.is_empty());
    }

    #[test]
    fn snapshot_groups_by_full_rule_and_chain_and_preserves_opening_totals() {
        let mut live = synthetic();
        let first = Sample::from(&live);
        live.rule_payload = "different.invalid".into();
        live.chains[0] = "second-node".into();
        live.upload = 11;
        let snapshot = Snapshot::build(vec![first, Sample::from(&live), Sample::from(&live)]);
        drop(live);
        let total = Totals {
            count: 3,
            up: 29,
            down: 57,
        };
        assert_eq!(snapshot.counts.total, total);
        for dim in [Dimension::App, Dimension::Host] {
            let groups = &snapshot.groups[dim as usize];
            assert_eq!(groups.len(), 1);
            assert_eq!(groups[0].totals, total);
            assert!(snapshot.report(dim).ends_with("1\t3\t29\t57\n"));
        }
        for dim in [Dimension::Rule, Dimension::Chain] {
            assert!(
                snapshot
                    .report(dim)
                    .ends_with("1\t2\t22\t38\n2\t1\t7\t19\n")
            );
        }
        assert_eq!(
            snapshot.groups[Dimension::Chain as usize][0].label,
            "private-group → second-node"
        );
    }

    #[test]
    fn empty_and_large_snapshots_keep_totals_and_report_ranks_local() {
        let empty = Snapshot::build(vec![]);
        assert!(empty.groups.iter().all(Vec::is_empty));
        assert_eq!(empty.counts.total, Totals::default());
        let mut live = synthetic();
        let rows = (0..20_000)
            .map(|i| {
                live.host = format!("{i}.invalid");
                Sample::from(&live)
            })
            .collect();
        let snapshot = Snapshot::build(rows);
        assert_eq!(snapshot.groups[Dimension::Host as usize].len(), 20_000);
        assert!(
            snapshot
                .report(Dimension::Host)
                .ends_with("20000\t1\t7\t19\n")
        );
        assert!(
            snapshot
                .report(Dimension::App)
                .ends_with("1\t20000\t140000\t380000\n")
        );
    }
}
