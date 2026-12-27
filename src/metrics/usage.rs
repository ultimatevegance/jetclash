use super::{Connection, Connections, DAY_MS, HashMap, VecDeque, rate};
use std::cmp::Reverse;

const SHORT_MS: u64 = 300_000;
// A little headroom for jitter at the fastest supported 250 ms cadence.
const MAX_SHORT: usize = 1_500;
const APP_LIMIT: usize = 32;
const CANDIDATES: usize = APP_LIMIT * 2;
const DISPLAY_LIMIT: usize = 10;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Usage {
    pub upload: u64,
    pub download: u64,
    pub peak_up: u64,
    pub peak_down: u64,
    pub max_connections: u64,
    pub observed_ms: u64,
    /// Only attributed traffic. The remainder in each direction is unassigned.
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
    latest: Option<u64>,
    short: VecDeque<Bucket>,
    day: VecDeque<Bucket>,
}

struct Bucket {
    totals: Reading,
    apps: Candidates,
    // Only minute buckets need finer detail at the rolling left edge.
    seconds: Vec<Reading>,
}

// No app allocations in the ~86,400 second-level records.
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
    apps: Candidates,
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
        if old.process == new.process
            && let Some(name) = basename(&new.process)
        {
            self.apps.add(name, up, down);
        }
    }
}

fn basename(process: &str) -> Option<&str> {
    let name = process.rsplit(['/', '\\']).next()?.trim();
    if name.is_empty()
        || name.len() > 64
        || !name
            .chars()
            .all(|c| c.is_alphanumeric() || " -_().+".contains(c))
    {
        return None;
    }
    // Reject address-like labels; only allow a conventional executable suffix.
    if let Some((stem, suffix)) = name.split_once('.')
        && (stem.is_empty()
            || !(suffix.eq_ignore_ascii_case("exe") || suffix.eq_ignore_ascii_case("app")))
    {
        return None;
    }
    Some(name)
}

impl UsageHistory {
    pub(super) fn begin(
        &mut self,
        now: u64,
        elapsed: u64,
        old: &Connections,
        new: &Connections,
    ) -> Option<Interval> {
        if self.latest.is_some_and(|last| now <= last) {
            *self = Self::default();
        }
        let previous = self.latest.replace(now);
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
            first.apps.entries.clear();
        }
        if previous.is_none() || elapsed == 0 {
            return None;
        }
        // A rollback in either global counter invalidates the entire interval.
        let upload = new.upload.checked_sub(old.upload)?;
        let download = new.download.checked_sub(old.download)?;
        Some(Interval {
            totals: Reading {
                start: now - elapsed,
                upload,
                download,
                peak_up: rate(upload, 0, elapsed),
                peak_down: rate(download, 0, elapsed),
                observed_ms: elapsed,
                max_connections: 0,
            },
            apps: Candidates::default(),
            reported_up: 0,
            reported_down: 0,
        })
    }

    pub(super) fn record(&mut self, mut interval: Interval, connections: u64) {
        let totals = &mut interval.totals;
        totals.max_connections = connections;
        // Inconsistent row counters cannot be apportioned reliably. Drop only
        // the conflicting direction, independent of hash map traversal order.
        for app in &mut interval.apps.entries {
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
                previous.apps.compact();
            }
            self.day.push_back(Bucket {
                totals: Reading {
                    start,
                    ..Reading::default()
                },
                apps: Candidates::default(),
                seconds: Vec::new(),
            });
        }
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
        for app in &interval.apps.entries {
            minute.apps.add(&app.name, app.upload, app.download);
        }
        interval.apps.compact();
        self.short.push_back(Bucket {
            totals: interval.totals,
            apps: interval.apps,
            seconds: Vec::new(),
        });
        if self.short.len() > MAX_SHORT {
            self.short.pop_front();
        }
    }

    pub(super) fn has_usage(&self) -> bool {
        !self.day.is_empty()
    }

    pub(super) fn summary(&self, seconds: u64) -> Usage {
        let range = seconds.saturating_mul(1000).min(DAY_MS);
        let now = self.latest.unwrap_or_default();
        let queue = if range <= SHORT_MS {
            &self.short
        } else {
            &self.day
        };
        let mut totals = Reading::default();
        let mut apps = HashMap::<&str, (u64, u64)>::new();
        for bucket in queue.iter().rev() {
            if now - bucket.totals.start > range {
                // Do not prorate byte deltas, peaks, or app shares over a
                // partially observed minute. Only include measured groups.
                for second in bucket
                    .seconds
                    .iter()
                    .rev()
                    .take_while(|s| now - s.start <= range)
                {
                    totals.merge(second);
                }
                break;
            }
            totals.merge(&bucket.totals);
            for app in &bucket.apps.entries {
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
        let mut ranked: Vec<_> = apps.into_iter().collect();
        fn rank<'a>(&(name, (up, down)): &(&'a str, (u64, u64))) -> (Reverse<u128>, &'a str) {
            (Reverse(traffic(up, down)), name)
        }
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
        if self.entries.len() > APP_LIMIT {
            self.entries.select_nth_unstable_by(APP_LIMIT, |a, b| {
                traffic(b.upload, b.download)
                    .cmp(&traffic(a.upload, a.download))
                    .then_with(|| a.name.cmp(&b.name))
            });
            self.entries.truncate(APP_LIMIT);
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
                        self.weights[i] + traffic(a.upload, a.download),
                        Reverse(&a.name),
                    )
                })
                .unwrap();
            self.weights[index] += traffic(smallest.upload, smallest.download);
            self.entries[index] = AppUsage {
                name: name.into(),
                upload,
                download,
            };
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
        for seconds in [300, 3600, 21600, 86400] {
            let u = m.usage(seconds);
            assert_eq!(
                (u.upload, u.download, u.observed_ms),
                (seconds, seconds * 2, seconds * 1000)
            );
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
