use super::{Connection, Connections, DAY_MS, HashMap, UsageGroup, VecDeque, rate};
use std::cmp::Reverse;

const SHORT_MS: u64 = 300_000;
// A little headroom for jitter at the fastest supported 250 ms cadence.
const MAX_SHORT: usize = 1_500;
const LABEL_LIMIT: usize = 32;
const CANDIDATES: usize = LABEL_LIMIT * 2;
const DISPLAY_LIMIT: usize = 10;
const MAX_BINS: usize = 120;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UsageBin {
    pub start_ms: u64,
    pub end_ms: u64,
    pub upload: u64,
    pub download: u64,
    /// Zero indicates missing data. Whole intervals may cross the right edge.
    pub observed_ms: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UsageOrder {
    Total,
    Download,
    Upload,
}

impl UsageOrder {
    fn rank<'a>(self, &(name, (up, down)): &(&'a str, (u64, u64))) -> (Reverse<u128>, &'a str) {
        let bytes = match self {
            Self::Total => traffic(up, down),
            Self::Download => u128::from(down),
            Self::Upload => u128::from(up),
        };
        (Reverse(bytes), name)
    }
}

const GROUPS: [UsageGroup; 4] = [
    UsageGroup::App,
    UsageGroup::Host,
    UsageGroup::Chain,
    UsageGroup::Protocol,
];
type Groups = [Candidates; GROUPS.len()];

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Usage {
    pub upload: u64,
    pub download: u64,
    pub peak_up: u64,
    pub peak_down: u64,
    pub max_connections: u64,
    pub observed_ms: u64,
    /// Attributed labels for the requested group. The remainder is unassigned.
    pub apps: Vec<AppUsage>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppUsage {
    pub name: String,
    pub upload: u64,
    pub download: u64,
}

#[derive(Default)]
pub(super) struct UsageHistory {
    // Poll order and expiry are independent: a queued poll can be older
    // than a GUI tick and still measure a valid interval.
    latest: Option<u64>,
    wall_ms: u64,
    short: VecDeque<Bucket>,
    day: VecDeque<Bucket>,
}

struct Bucket {
    totals: Reading,
    groups: Groups,
    // Only minute buckets need finer detail at the rolling left edge.
    seconds: Vec<Reading>,
}

// No label allocations in the ~86,400 second-level records.
#[derive(Default)]
struct Reading {
    start: u64,
    upload: u64,
    download: u64,
    peak_up: u64,
    peak_down: u64,
    max_connections: u64,
    observed_ms: u64,
}

impl Reading {
    fn merge(&mut self, other: &Self) {
        self.upload = self.upload.saturating_add(other.upload);
        self.download = self.download.saturating_add(other.download);
        self.observed_ms += other.observed_ms;
        self.peak_up = self.peak_up.max(other.peak_up);
        self.peak_down = self.peak_down.max(other.peak_down);
        self.max_connections = self.max_connections.max(other.max_connections);
    }
}

pub(super) struct Interval {
    totals: Reading,
    groups: Groups,
    scratch: String,
    reported_up: u128,
    reported_down: u128,
}

impl Interval {
    // Called once per surviving ID, using the same last-row match as speed().
    pub(super) fn attribute(&mut self, old: &Connection, new: &Connection) {
        if new.id.is_empty() || old.start != new.start {
            return;
        }
        let (Some(up), Some(down)) = (
            new.upload.checked_sub(old.upload),
            new.download.checked_sub(old.download),
        ) else {
            return;
        };
        if up == 0 && down == 0 {
            return;
        }
        self.reported_up += u128::from(up);
        self.reported_down += u128::from(down);
        for group in GROUPS {
            if let Some(name) = group.stable_label(old, new, &mut self.scratch) {
                self.groups[group as usize].add(name, up, down);
            }
        }
    }
}

impl UsageHistory {
    pub(super) fn clear(&mut self) {
        *self = Self {
            wall_ms: self.wall_ms,
            ..Self::default()
        };
    }

    fn reference_ms(&self) -> u64 {
        self.latest.map_or(0, |last| last.max(self.wall_ms))
    }

    pub(super) fn advance(&mut self, now_ms: u64) -> bool {
        let previous = self.reference_ms();
        self.wall_ms = self.wall_ms.max(now_ms);
        if self.reference_ms() <= previous {
            return false;
        }
        self.expire();
        true
    }

    fn expire(&mut self) {
        let now = self.reference_ms();
        while self
            .short
            .front()
            .is_some_and(|b| now - b.totals.start > SHORT_MS)
        {
            self.short.pop_front();
        }
        while self
            .day
            .front()
            .is_some_and(|b| b.seconds.last().is_none_or(|s| now - s.start > DAY_MS))
        {
            self.day.pop_front();
        }
        if let Some(first) = self.day.front_mut()
            && now - first.totals.start > DAY_MS
        {
            // Never retain names past the day boundary.
            first.groups = Groups::default();
        }
    }

    pub(super) fn begin(
        &mut self,
        now: u64,
        elapsed: u64,
        old: &Connections,
        new: &Connections,
    ) -> Option<Interval> {
        if self.latest.is_some_and(|last| now <= last) {
            self.clear();
        }
        let previous = self.latest.replace(now);
        self.expire();
        let start = now - elapsed;
        if previous.is_none() || elapsed == 0 || self.reference_ms() - start > DAY_MS {
            return None;
        }
        // A rollback in either global counter invalidates the entire interval.
        let upload = new.upload.checked_sub(old.upload)?;
        let download = new.download.checked_sub(old.download)?;
        Some(Interval {
            totals: Reading {
                start,
                upload,
                download,
                peak_up: rate(upload, 0, elapsed),
                peak_down: rate(download, 0, elapsed),
                observed_ms: elapsed,
                max_connections: 0,
            },
            groups: Groups::default(),
            scratch: String::new(),
            reported_up: 0,
            reported_down: 0,
        })
    }

    pub(super) fn record(&mut self, mut interval: Interval, connections: u64) {
        let totals = &mut interval.totals;
        totals.max_connections = connections;
        // Inconsistent row counters cannot be apportioned reliably. Drop only
        // the conflicting direction, independent of hash map traversal order.
        for app in interval.groups.iter_mut().flat_map(|g| &mut g.entries) {
            if interval.reported_up > u128::from(totals.upload) {
                app.upload = 0;
            }
            if interval.reported_down > u128::from(totals.download) {
                app.download = 0;
            }
        }
        let start = totals.start;
        if self
            .day
            .back()
            .is_none_or(|b| start / 60_000 != b.totals.start / 60_000)
        {
            if let Some(previous) = self.day.back_mut() {
                for group in &mut previous.groups {
                    group.compact();
                }
            }
            self.day.push_back(Bucket {
                totals: Reading {
                    start,
                    ..Reading::default()
                },
                groups: Groups::default(),
                seconds: Vec::new(),
            });
        }
        let now = self.reference_ms();
        let minute = self.day.back_mut().unwrap();
        if minute
            .seconds
            .last()
            .is_none_or(|s| s.start / 1000 != start / 1000)
        {
            minute.seconds.push(Reading {
                start,
                ..Reading::default()
            });
        }
        minute.seconds.last_mut().unwrap().merge(totals);
        minute.totals.merge(totals);
        // A queued reading can extend a partially expired minute. Its
        // seconds still count, but that minute must stay free of labels.
        if now - minute.totals.start > DAY_MS {
            return;
        }
        for (target, source) in minute.groups.iter_mut().zip(&mut interval.groups) {
            for row in &source.entries {
                target.add(&row.name, row.upload, row.download);
            }
            source.compact();
        }
        if now - start > SHORT_MS {
            return;
        }
        self.short.push_back(Bucket {
            totals: interval.totals,
            groups: interval.groups,
            seconds: Vec::new(),
        });
        if self.short.len() > MAX_SHORT {
            self.short.pop_front();
        }
    }

    pub(super) fn has_usage(&self) -> bool {
        !self.day.is_empty()
    }

    fn window(&self, seconds: u64) -> (u64, &VecDeque<Bucket>) {
        let range = seconds.saturating_mul(1000).min(DAY_MS);
        let start = self.reference_ms().saturating_sub(range);
        let queue = if range <= SHORT_MS {
            &self.short
        } else {
            &self.day
        };
        (start, queue)
    }

    pub(super) fn bins(&self, seconds: u64, count: usize) -> Vec<UsageBin> {
        let (start, queue) = self.window(seconds);
        let span = self.reference_ms() - start;
        let count = count.min(MAX_BINS).min(span as usize) as u64;
        if count == 0 {
            return Vec::new();
        }
        // Rounding edges up pairs with rounding the index down. Both products
        // are bounded by DAY_MS * MAX_BINS, even near the end of the clock.
        let edge = |i: u64| start + (span * i).div_ceil(count);
        let index = |time: u64| ((time - start) * count / span) as usize;
        let mut bins: Vec<_> = (0..count)
            .map(|i| UsageBin {
                start_ms: edge(i),
                end_ms: edge(i + 1),
                ..UsageBin::default()
            })
            .collect();
        // Match the saturated summary even across multiple counter lifetimes.
        let (mut up_left, mut down_left) = (u64::MAX, u64::MAX);
        let mut add = |reading: &Reading| {
            let bin = &mut bins[index(reading.start)];
            let up = reading.upload.min(up_left);
            let down = reading.download.min(down_left);
            bin.upload += up;
            bin.download += down;
            bin.observed_ms += reading.observed_ms;
            up_left -= up;
            down_left -= down;
        };
        for bucket in queue.iter().rev() {
            let first = bucket.totals.start;
            let last = bucket.seconds.last().map_or(first, |s| s.start);
            if last < start {
                break;
            }
            if first >= start && index(first) == index(last) {
                add(&bucket.totals);
            } else {
                // Only minutes crossing a bin or window edge need finer data.
                for second in bucket.seconds.iter().rev().take_while(|s| s.start >= start) {
                    add(second);
                }
            }
        }
        bins
    }

    pub(super) fn summary(
        &self,
        seconds: u64,
        group: UsageGroup,
        order: UsageOrder,
        matches: impl Fn(&str) -> bool,
    ) -> Usage {
        let (start, queue) = self.window(seconds);
        let mut totals = Reading::default();
        let mut apps = HashMap::<&str, (u64, u64)>::new();
        for bucket in queue.iter().rev() {
            if bucket.totals.start < start {
                // Do not prorate byte deltas, peaks, or app shares over a
                // partially observed minute. Only include measured groups.
                for second in bucket.seconds.iter().rev().take_while(|s| s.start >= start) {
                    totals.merge(second);
                }
                break;
            }
            totals.merge(&bucket.totals);
            for app in &bucket.groups[group as usize].entries {
                let (up, down) = apps.entry(&app.name).or_default();
                *up = up.saturating_add(app.upload);
                *down = down.saturating_add(app.download);
            }
        }
        let mut result = Usage {
            upload: totals.upload,
            download: totals.download,
            peak_up: totals.peak_up,
            peak_down: totals.peak_down,
            max_connections: totals.max_connections,
            observed_ms: totals.observed_ms,
            apps: Vec::new(),
        };
        let mut ranked: Vec<_> = apps.into_iter().filter(|(name, _)| matches(name)).collect();
        let rank = |entry: &_| order.rank(entry);
        if ranked.len() > DISPLAY_LIMIT {
            ranked.select_nth_unstable_by_key(DISPLAY_LIMIT, rank);
            ranked.truncate(DISPLAY_LIMIT);
        }
        ranked.sort_unstable_by_key(rank);
        // A sum across restarts can exceed u64 even with valid intervals.
        let (mut up_left, mut down_left) = (result.upload, result.download);
        for (name, (up, down)) in ranked {
            let upload = up.min(up_left);
            let download = down.min(down_left);
            up_left -= upload;
            down_left -= download;
            if upload != 0 || download != 0 {
                result.apps.push(AppUsage {
                    name: name.into(),
                    upload,
                    download,
                });
            }
        }
        result
    }
}

fn traffic(up: u64, down: u64) -> u128 {
    u128::from(up) + u128::from(down)
}

#[derive(Default)]
struct Candidates {
    entries: Vec<AppUsage>,
    // Space-Saving replacement weights are only used to select victims.
    // They never contribute to attributed bytes or final ranking.
    weights: Vec<u128>,
}

impl Candidates {
    fn compact(&mut self) {
        self.weights = Vec::new();
        self.entries.retain(|a| a.upload != 0 || a.download != 0);
        if self.entries.len() > LABEL_LIMIT {
            self.entries.select_nth_unstable_by(LABEL_LIMIT, |a, b| {
                traffic(b.upload, b.download)
                    .cmp(&traffic(a.upload, a.download))
                    .then_with(|| a.name.cmp(&b.name))
            });
            self.entries.truncate(LABEL_LIMIT);
        }
        if self.entries.capacity() > LABEL_LIMIT {
            self.entries.shrink_to_fit();
        }
    }

    fn add(&mut self, name: &str, upload: u64, download: u64) {
        if upload == 0 && download == 0 {
            return;
        }
        if let Some(app) = self.entries.iter_mut().find(|a| a.name == name) {
            app.upload = app.upload.saturating_add(upload);
            app.download = app.download.saturating_add(download);
            return;
        }
        // Give new names room to accumulate across polls before pruning.
        // Always admit new candidates; evicted bytes remain unassigned.
        if self.entries.len() == CANDIDATES {
            self.weights.resize(CANDIDATES, 0);
            let (index, smallest) = self
                .entries
                .iter()
                .enumerate()
                .min_by_key(|&(i, a)| {
                    (
                        self.weights[i].saturating_add(traffic(a.upload, a.download)),
                        Reverse(&a.name),
                    )
                })
                .unwrap();
            self.weights[index] =
                self.weights[index].saturating_add(traffic(smallest.upload, smallest.download));
            let victim = &mut self.entries[index];
            name.clone_into(&mut victim.name);
            victim.upload = upload;
            victim.download = download;
            return;
        }
        self.entries.push(AppUsage {
            name: name.into(),
            upload,
            download,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metrics::Metrics;

    fn snapshot(upload: u64, download: u64, rows: &[(&str, &str, u64, u64)]) -> Connections {
        Connections {
            upload,
            download,
            items: rows
                .iter()
                .map(|&(id, process, upload, download)| Connection {
                    id: id.into(),
                    process: process.into(),
                    process_path: "/private/secret".into(),
                    host: "private.invalid".into(),
                    upload,
                    download,
                    ..Connection::default()
                })
                .collect(),
            ..Connections::default()
        }
    }

    #[test]
    fn independent_labels_survive_without_process_and_expire_together() {
        use UsageGroup::*;
        let mut m = Metrics::default();
        let row = |n, host: &str, node: &str, network: &str| {
            let mut live = snapshot(n, n * 2, &[("a", "", n, n * 2)]);
            let c = &mut live.items[0];
            c.host = host.into();
            c.chains = vec![node.into(), "Via Tokyo".into(), "Auto".into()];
            c.network = network.into();
            live
        };
        m.observe(0, row(0, "Example.COM.", "One", "udp"));
        m.observe(1000, row(1, "example.com", "One", "UDP"));
        m.observe(2000, row(3, "example.com", "Two", "TCP"));
        m.observe(3000, row(6, "other.example", "Two", "tcp"));
        m.stop();
        for seconds in [300, 3600] {
            let base = m.usage(seconds);
            assert!(base.apps.is_empty());
            for (group, name, bytes) in [
                (Host, "example.com", 3),
                (Chain, "Auto → Via Tokyo → Two", 3),
                (Protocol, "TCP", 3),
            ] {
                let mut u = m.usage_by(seconds, group, UsageOrder::Total);
                let rows = std::mem::take(&mut u.apps);
                assert_eq!(u, base);
                assert_eq!(rows.len(), if group == Host { 1 } else { 2 }, "{group:?}");
                assert_eq!(rows[0].name, name);
                assert_eq!((rows[0].upload, rows[0].download), (bytes, 2 * bytes));
            }
        }
        m.observe(DAY_MS + 1000, Connections::default());
        for group in GROUPS {
            let u = m.usage_by(86400, group, UsageOrder::Total);
            assert_eq!(u.upload, 5);
            assert!(u.apps.is_empty());
        }
    }

    #[test]
    fn order_selects_from_all_retained_rows_before_truncation() {
        let mut m = Metrics::default();
        for t in 0..=1 {
            let mut live = snapshot(2000 * t, 2000 * t, &[]);
            for i in 0..12 {
                let (up, down) = match i {
                    10 => (150, 0),
                    11 => (0, 150),
                    _ => (100, 100),
                };
                live.items.push(Connection {
                    id: i.to_string(),
                    host: format!("h{i}.example"),
                    upload: t * up,
                    download: t * down,
                    ..Connection::default()
                });
            }
            m.observe(1000 * t, live);
        }
        for (order, first) in [
            (UsageOrder::Total, "h0.example"),
            (UsageOrder::Download, "h11.example"),
            (UsageOrder::Upload, "h10.example"),
        ] {
            let u = m.usage_by(300, UsageGroup::Host, order);
            assert_eq!((u.upload, u.download), (2000, 2000));
            assert_eq!(u.apps.len(), 10);
            assert_eq!(u.apps[0].name, first, "{order:?}");
        }
        let mut found = m.usage_matching(300, UsageGroup::Host, UsageOrder::Total, |name| {
            name == "h11.example"
        });
        assert_eq!(
            std::mem::take(&mut found.apps),
            [AppUsage {
                name: "h11.example".into(),
                upload: 0,
                download: 150,
            }]
        );
        assert_eq!(found, m.usage(300));
    }

    #[test]
    fn unlabeled_rows_can_invalidate_one_direction_for_every_group() {
        let mut m = Metrics::default();
        for n in 0..=1 {
            let mut live = snapshot(n, n, &[("a", "App", n, n), ("b", "", n, 0)]);
            live.items[0].chains.push("DIRECT".into());
            live.items[0].network = "tcp".into();
            live.items[1].host.clear();
            m.observe(1000 * n, live);
        }
        for group in GROUPS {
            let u = m.usage_by(3600, group, UsageOrder::Total);
            assert_eq!(u.apps.len(), 1, "{group:?}");
            assert_eq!((u.apps[0].upload, u.apps[0].download), (0, 1));
        }
        m.clear_history();
        for group in GROUPS {
            assert_eq!(m.usage_by(300, group, UsageOrder::Total), Usage::default());
        }
    }

    #[test]
    fn crowded_hosts_do_not_displace_shared_routes_or_inflate_retained_rows() {
        let mut m = Metrics::default();
        for t in 0..=1 {
            let mut live = snapshot(100 * t, 0, &[]);
            live.items = (0..100)
                .map(|i| Connection {
                    id: i.to_string(),
                    host: format!("h{i}.example"),
                    chains: vec!["DIRECT".into()],
                    upload: t,
                    ..Connection::default()
                })
                .collect();
            m.observe(1000 * t, live);
        }
        let routes = m.usage_by(300, UsageGroup::Chain, UsageOrder::Total);
        assert_eq!(routes.apps[0].upload, 100);
        let hosts = m.usage_by(300, UsageGroup::Host, UsageOrder::Total);
        assert_eq!(hosts.apps.len(), 10);
        assert!(hosts.apps.iter().all(|row| row.upload == 1));
        let count = std::cell::Cell::new(0);
        m.usage_matching(300, UsageGroup::Host, UsageOrder::Total, |_| {
            count.set(count.get() + 1);
            true
        });
        assert_eq!(count.get(), 32);
    }

    #[test]
    fn restarted_ids_and_overflowing_reports_cannot_create_shares() {
        let mut m = Metrics::default();
        for t in 0..=1 {
            let bytes = u64::MAX * t;
            let mut live = snapshot(
                bytes,
                2 * t,
                &[("a", "A", bytes, t), ("b", "B", t, t), ("c", "C", t, t)],
            );
            live.items[2].start = t.to_string();
            m.observe(1000 * t, live);
        }
        let hosts = m.usage_by(300, UsageGroup::Host, UsageOrder::Total);
        assert_eq!(hosts.upload, u64::MAX);
        assert_eq!((hosts.apps[0].upload, hosts.apps[0].download), (0, 2));
    }

    #[test]
    fn unequal_intervals_preserve_bytes_and_time_including_idle() {
        let mut m = Metrics::default();
        let base = 1 << 60;
        m.observe(0, snapshot(base, 500, &[]));
        assert_eq!(m.usage(300), Usage::default());
        m.observe(
            300,
            snapshot(base + 1, 530, &[("a", "A", 1, 1), ("b", "B", 2, 2)]),
        );
        m.observe(300, snapshot(0, 0, &[]));
        m.observe(100, snapshot(0, 0, &[]));
        m.observe(1500, snapshot(base + 13, 530, &[]));
        m.observe(2000, snapshot(base + 13, 530, &[]));
        assert_eq!(
            m.usage(300),
            Usage {
                upload: 13,
                download: 30,
                peak_up: 10,
                peak_down: 100,
                observed_ms: 2000,
                max_connections: 2,
                apps: vec![]
            }
        );
    }

    #[test]
    fn resets_stops_and_hidden_gaps_only_establish_baselines() {
        let mut m = Metrics::default();
        for (t, up, down) in [
            (0, 10, 10),
            (500, 13, 15),
            (1000, 1, 100),
            (31000, 500, 900),
        ] {
            m.observe(t, snapshot(up, down, &[]));
        }
        m.stop();
        m.observe(32000, snapshot(5000, 9000, &[]));
        m.observe(32500, snapshot(5001, 9002, &[]));
        let u = m.usage(3600);
        assert_eq!(
            (u.upload, u.download, u.observed_ms, u.peak_down),
            (4, 7, 1000, 10)
        );
        m.stop();
        m.observe(0, snapshot(50, 60, &[]));
        assert_eq!(m.usage(86400), Usage::default());
    }

    #[test]
    fn slow_refresh_counts_valid_intervals_but_never_bills_a_suspended_window() {
        for cadence in [5_000, 10_000] {
            let mut m = Metrics::default();
            for (t, bytes) in [(0, 0), (cadence + 100, 500), (cadence * 5, 5_000)] {
                m.observe_with_interval(t, snapshot(bytes, 0, &[]), cadence);
            }
            let measured = m.usage(300);
            assert_eq!(measured.upload, 500, "cadence: {cadence}");
            assert_eq!(measured.observed_ms, cadence + 100);
        }
    }

    #[test]
    fn duplicate_ids_use_last_row_and_only_safe_stable_names_survive() {
        let mut m = Metrics::default();
        let rows = |n| {
            snapshot(
                100 * n,
                100 * n,
                &[
                    ("a", "Ignored", 200 * n, 200 * n),
                    ("a", "/private/Browser", 3 * n, n),
                    ("b", r"C:\Users\private\Browser", 4 * n, n),
                    ("c", "", n, n),
                    ("d", "192.0.2.1", n, n),
                    ("e", "private.invalid", n, n),
                    ("f", "bad\nname", n, n),
                    ("g", "Agent.exe", n, 10 * n),
                ],
            )
        };
        m.observe(0, rows(1));
        m.observe(250, rows(2));
        let u = m.usage(300);
        assert_eq!(u.max_connections, 7);
        assert_eq!(
            u.apps,
            [
                AppUsage {
                    name: "Agent.exe".into(),
                    upload: 1,
                    download: 10
                },
                AppUsage {
                    name: "Browser".into(),
                    upload: 7,
                    download: 2
                },
            ]
        );
        m.clear_history();
        assert_eq!(m.usage(300), Usage::default());
        m.observe(500, rows(3));
        assert_eq!(m.usage(300), Usage::default());
        assert_eq!(m.up, 400);
        assert_eq!(m.series(300, 10).len(), 3);
        m.observe(750, rows(4));
        assert_eq!(m.usage(300).apps, u.apps);
        m.clear_usage();
        assert_eq!(m.usage(86400), Usage::default());
    }

    #[test]
    fn inconsistent_rows_leave_excess_direction_unassigned() {
        let mut m = Metrics::default();
        m.observe(0, snapshot(1, 1, &[("a", "A", 0, 0), ("b", "B", 5, 5)]));
        m.observe(
            500,
            snapshot(
                3,
                10,
                &[("b", "B", 1, 6), ("a", "A", 3, 4), ("new", "C", 2, 2)],
            ),
        );
        assert_eq!(
            m.usage(300).apps,
            [AppUsage {
                name: "A".into(),
                upload: 0,
                download: 4
            }]
        );
    }

    #[test]
    fn crowded_buckets_keep_largest_apps_without_reassigning_bytes() {
        let mut m = Metrics::default();
        for t in 0..=2 {
            let mut live = snapshot(1000 * t, 0, &[]);
            live.items = (1..=40)
                .map(|n| Connection {
                    id: n.to_string(),
                    process: format!("App {n}"),
                    upload: n * t,
                    ..Connection::default()
                })
                .collect();
            m.observe(t * 250, live);
        }
        let u = m.usage(3600);
        assert_eq!(u.upload, 2000);
        assert_eq!(u.apps.len(), 10);
        assert_eq!(u.apps[0].name, "App 40");
        assert_eq!(u.apps[9].name, "App 31");
        assert_eq!(u.apps.iter().map(|a| a.upload).sum::<u64>(), 710);
    }

    #[test]
    fn stopped_windows_advance_without_observations_or_clock_reversal() {
        let mut m = Metrics::default();
        assert!(!m.advance_usage(500));
        assert!(m.usage_bins(300, 30).is_empty());
        for t in 0..=2 {
            m.observe(t * 1000, snapshot(t, 2 * t, &[("a", "Browser", t, 2 * t)]));
        }
        m.stop();
        assert!(!m.advance_usage(2000));
        assert!(m.advance_usage(SHORT_MS));
        assert_eq!(m.usage(300).upload, 2);
        assert!(m.advance_usage(SHORT_MS + 1));
        assert!(!m.advance_usage(SHORT_MS + 1));
        assert!(!m.advance_usage(0));
        assert_eq!(m.usage(300).observed_ms, 1000);
        let bins = m.usage_bins(300, 30);
        assert_eq!(bins[0].upload, 1);
        assert_eq!(bins[29].end_ms, SHORT_MS + 1);
        assert_eq!(bins[29].observed_ms, 0);
        assert!(m.advance_usage(DAY_MS));
        assert_eq!(m.usage(86400).apps[0].upload, 2);
        assert!(m.advance_usage(DAY_MS + 1));
        assert_eq!(m.usage(86400).upload, 1);
        assert!(m.usage(86400).apps.is_empty());
        assert!(m.advance_usage(DAY_MS + 1001));
        assert!(!m.has_usage());
        assert!(m.usage.day.is_empty() && m.usage.short.is_empty());
        assert_eq!(m.history.len(), 1);
        assert_eq!(m.series(300, 30).len(), 3);
    }

    #[test]
    fn queued_polls_keep_their_sampling_baseline_without_reviving_expired_labels() {
        let mut m = Metrics::default();
        let row = |n| snapshot(n, n, &[("a", "Agent", n, n)]);
        m.observe(0, row(0));
        m.observe(1000, row(1));
        assert!(m.advance_usage(3500));
        m.observe(2000, row(3));
        m.observe(1000, row(500));
        assert_eq!(m.up, 2);
        assert_eq!(m.usage(300).upload, 3);
        assert_eq!(m.usage_bins(300, 1)[0].end_ms, 3500);
        assert!(m.advance_usage(DAY_MS + 500));
        m.observe(3000, row(7));
        assert_eq!(m.usage(86400).upload, 6);
        assert!(m.usage.short.is_empty());
        assert!(m.usage.day[0].groups.iter().all(|g| g.entries.is_empty()));
        assert!(m.advance_usage(DAY_MS + 10_000));
        m.observe(4000, row(10));
        assert!(!m.has_usage());
        m.observe(DAY_MS + 11_000, row(100));
        assert!(!m.has_usage());
        m.observe(DAY_MS + 12_000, row(105));
        assert_eq!(m.usage(300).apps[0].upload, 5);
        assert_eq!(m.usage(86400).observed_ms, 1000);
    }

    #[test]
    fn expiry_before_baseline_and_clear_still_reject_stale_intervals() {
        let mut m = Metrics::default();
        assert!(!m.advance_usage(u64::MAX));
        for start in [0, 3000] {
            m.observe(start, snapshot(1, 1, &[]));
            m.observe(start + 1000, snapshot(2, 2, &[]));
            assert!(!m.has_usage());
            assert_eq!(m.usage_bins(u64::MAX, 1)[0].end_ms, u64::MAX);
            m.clear_usage();
        }
        m.observe(u64::MAX - 1000, snapshot(3, 3, &[]));
        m.observe(u64::MAX, snapshot(4, 4, &[]));
        assert_eq!(m.usage(1).upload, 1);
        assert!(!m.advance_usage(0));
    }

    #[test]
    fn bins_distinguish_idle_reset_and_gap_without_spreading_bytes() {
        let mut m = Metrics::default();
        assert!(m.usage_bins(300, 30).is_empty());
        for (t, up, down) in [
            (0, 1, 1),
            (1500, 8, 4),
            (2000, 8, 4),
            (3000, 1, 200),
            (6000, 99, 500),
            (7000, 100, 504),
        ] {
            m.observe(t, snapshot(up, down, &[]));
        }
        assert!(m.usage_bins(0, 1).is_empty());
        assert!(m.usage_bins(1, 0).is_empty());
        assert_eq!(m.usage_bins(u64::MAX, usize::MAX).len(), 120);
        let bins = m.usage_bins(300, 7);
        assert_eq!(bins.len(), 7);
        for (i, bin) in bins.iter().enumerate() {
            assert_eq!(bin.start_ms, i as u64 * 1000);
            assert_eq!(bin.end_ms, bin.start_ms + 1000);
        }
        let values: Vec<_> = bins
            .iter()
            .map(|b| (b.upload, b.download, b.observed_ms))
            .collect();
        assert_eq!(
            values,
            [
                (7, 3, 1500),
                (0, 0, 500),
                (0, 0, 0),
                (0, 0, 0),
                (0, 0, 0),
                (0, 0, 0),
                (1, 4, 1000)
            ]
        );
        m.clear_usage();
        assert!(m.usage_bins(300, 30).is_empty());
    }

    #[test]
    fn bin_boundaries_round_consistently_even_near_clock_limit() {
        let mut m = Metrics::default();
        let start = u64::MAX - 1000;
        for t in [0, 333, 334, 666, 667, 1000] {
            m.observe(start + t, snapshot(t, 0, &[]));
        }
        let bins = m.usage_bins(1, 3);
        assert_eq!(bins[0].start_ms, start);
        assert_eq!(bins[2].end_ms, u64::MAX);
        assert_eq!(
            bins.iter().map(|b| b.upload).collect::<Vec<_>>(),
            [334, 333, 333]
        );
    }

    #[test]
    fn rolling_ranges_keep_the_unexpired_part_of_the_oldest_minute() {
        let mut m = Metrics::default();
        for t in 0..=86520 {
            m.observe(
                t * 1000,
                snapshot(t + if t >= 120 { 100 } else { 0 }, t * 2, &[]),
            );
        }
        for seconds in [300, 3600, 21600, 86400] {
            let u = m.usage(seconds);
            assert_eq!(
                (u.upload, u.download, u.observed_ms),
                (seconds, seconds * 2, seconds * 1000)
            );
        }
        m.observe(86521000, snapshot(86621, 173042, &[]));
        for (seconds, count) in [(300, 30), (3600, 30), (21600, 24), (86400, 24)] {
            let u = m.usage(seconds);
            assert_eq!(
                (u.upload, u.download, u.observed_ms),
                (seconds, seconds * 2, seconds * 1000)
            );
            let bins = m.usage_bins(seconds, count);
            assert_eq!(bins.len(), count);
            assert_eq!(bins.iter().map(|b| b.upload).sum::<u64>(), u.upload);
            assert_eq!(bins.iter().map(|b| b.download).sum::<u64>(), u.download);
            assert_eq!(
                bins.iter().map(|b| b.observed_ms).sum::<u64>(),
                u.observed_ms
            );
            for bin in bins {
                assert_eq!(bin.upload, seconds / count as u64);
                assert_eq!(bin.download, 2 * bin.upload);
                assert_eq!(bin.observed_ms, bin.end_ms - bin.start_ms);
            }
        }
        assert_eq!(m.usage(u64::MAX).peak_up, 1);
        m.observe(2 * DAY_MS + 121000, Connections::default());
        assert_eq!(m.usage(86400), Usage::default());
    }

    #[test]
    fn quarter_second_boundaries_expire_only_the_oldest_interval() {
        let mut m = Metrics::default();
        for i in 0..=1204 {
            let bytes = i + if i > 0 { 500 } else { 0 };
            m.observe_with_interval(
                123 + i * 250,
                snapshot(bytes, 0, &[("a", "App", bytes, 0)]),
                250,
            );
            if i > 1200 {
                let u = m.usage(300);
                assert_eq!((u.observed_ms, u.upload, u.peak_up), (300_000, 1200, 4));
                assert_eq!(u.apps[0].upload, 1200);
            }
        }
    }

    #[test]
    fn long_pause_keeps_measured_history_and_starts_a_new_rate_baseline() {
        for cadence in [250, 1000, 5000, 10000] {
            let mut m = Metrics::default();
            let row = |n| snapshot(n, 2 * n, &[("a", "App", n, 2 * n)]);
            for i in 0..=7 {
                m.observe_with_interval(i * cadence, row(i), cadence);
            }
            let resume = 7 * cadence + 60_000;
            m.observe_with_interval(resume, row(90000), cadence);
            assert_eq!((m.live().upload, m.live().download), (90000, 180000));
            assert_eq!((m.up, m.down, m.speed("a")), (0, 0, (0, 0)));
            let series = m.series(86400, 100);
            assert_eq!(series.len(), 9);
            assert_eq!(series[7].timestamp_ms, 7 * cadence);
            assert_eq!(series[8].timestamp_ms, resume);
            assert!(series[..8].iter().all(|s| s.segment_start_ms == 0));
            assert_eq!(series[8].segment_start_ms, resume);
            assert_eq!(m.traffic.pending.len(), 1);
            assert_eq!(m.traffic.averages.len(), 1);
            m.observe_with_interval(resume + cadence, row(90000 + cadence), cadence);
            assert_eq!(m.speed("a"), (1000, 2000));
            assert_eq!(m.usage(300).observed_ms, 8 * cadence);
        }
    }

    #[test]
    fn isolated_global_reset_suppresses_that_direction_even_for_increasing_rows() {
        let mut m = Metrics::default();
        m.observe(0, snapshot(500, 500, &[("a", "A", 0, 0)]));
        assert!(!m.has_usage());
        m.observe(250, snapshot(100, 505, &[("a", "A", 90, 5)]));
        assert_eq!(m.speed("a"), (0, 20));
        assert_eq!((m.up, m.down), (0, 20));
        assert!(!m.has_usage());
        m.observe(500, snapshot(103, 510, &[("a", "A", 93, 10)]));
        assert_eq!(m.speed("a"), (12, 20));
        assert!(m.has_usage());
        m.clear_usage();
        assert!(!m.has_usage());
    }

    #[test]
    fn repeated_small_transfers_can_overtake_a_full_bucket() {
        let mut m = Metrics::default();
        for i in 0..=4_u64 {
            let bytes = i.saturating_sub(1) * 90;
            let mut live = snapshot(
                if i == 0 { 0 } else { 3200 + bytes },
                0,
                &[("late", "Late", bytes, 0)],
            );
            live.items.extend((0..32).map(|n| Connection {
                id: n.to_string(),
                process: format!("App {n}"),
                upload: if i == 0 { 0 } else { 100 },
                ..Connection::default()
            }));
            m.observe(i * 250, live);
        }
        for seconds in [300, 3600] {
            let u = m.usage(seconds);
            assert_eq!((u.apps[0].name.as_str(), u.apps[0].upload), ("Late", 270));
            assert_eq!(
                u.upload - u.apps.iter().map(|a| a.upload).sum::<u64>(),
                2300
            );
        }
    }
}
