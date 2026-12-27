//! Connection snapshots and traffic series for the native host.
use crate::controller::{Connection, Connections};
use std::collections::{HashMap, VecDeque};

mod labels;
mod usage;
pub use labels::UsageGroup;
pub use usage::{AppUsage, Usage, UsageBin, UsageOrder};
use usage::{Interval, UsageHistory};

const HISTORY_LIMIT: usize = 500;
const RAW_MS: u64 = 10 * 60 * 1000;
const DAY_MS: u64 = 24 * 60 * 60 * 1000;
const BATCH: usize = 5;
// Bound memory even if a caller sends observations faster than the host's
// 250 ms display cadence. At normal rates the time cutoffs apply first.
const MAX_RAW: usize = RAW_MS as usize / 250;
const MAX_AVERAGES: usize = DAY_MS as usize / 250 / BATCH;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Sample {
    pub timestamp_ms: u64,
    /// First reading in this continuous run, retained even when downsampled.
    pub segment_start_ms: u64,
    pub up: u64,
    pub down: u64,
    /// Count at this observation, independent of the retained closed history.
    pub connections: u64,
}

#[derive(Default)]
pub struct Metrics {
    live: Connections,
    /// Newest closures first, including the last observed byte totals.
    pub history: Vec<Connection>,
    pub up: u64,
    pub down: u64,
    previous_ms: Option<u64>,
    active: HashMap<String, Active>,
    traffic: Traffic,
    usage: UsageHistory,
}

struct Active {
    index: usize,
    speed: (u64, u64),
}

impl Metrics {
    /// The order of this snapshot is also used by the per-connection speed index.
    pub fn live(&self) -> &Connections {
        &self.live
    }

    /// Accept snapshots in timestamp order. A late or duplicate delivery
    /// cannot overwrite the baseline or produce a zero-length interval.
    pub fn observe(&mut self, timestamp_ms: u64, live: Connections) {
        self.observe_with_interval(timestamp_ms, live, 1000);
    }

    /// Allow slower configured refresh rates without treating a suspended
    /// window's first snapshot as a continuous measurement.
    pub fn observe_with_interval(&mut self, timestamp_ms: u64, live: Connections, cadence_ms: u64) {
        if self.previous_ms.is_some_and(|last| timestamp_ms <= last) {
            return;
        }
        // Inactive visible windows can poll at 1 Hz. Beyond twice the expected
        // cadence the snapshot is a baseline, never a rate across a suspension.
        let max_interval = cadence_ms.clamp(1_000, 10_000) * 2;
        let gap = self
            .traffic
            .raw
            .back()
            .is_some_and(|last| timestamp_ms.saturating_sub(last.timestamp_ms) > max_interval);
        let reset_up = live.upload < self.live.upload;
        let reset_down = live.download < self.live.download;
        let segment_start_ms = match self.traffic.raw.back() {
            Some(last) if self.previous_ms.is_some() && !gap && !reset_up && !reset_down => {
                last.segment_start_ms
            }
            _ => {
                // Don't average across a missing interval or discard the
                // measurements that still belong to the selected window.
                self.traffic.pending.clear();
                timestamp_ms
            }
        };
        // Preserve the unaffected live direction on an isolated rollback.
        let elapsed = if gap {
            0
        } else {
            self.previous_ms.map_or(0, |last| timestamp_ms - last)
        };
        self.up = rate(live.upload, self.live.upload, elapsed);
        self.down = rate(live.download, self.live.download, elapsed);
        self.previous_ms = Some(timestamp_ms);
        let mut interval = self.usage.begin(timestamp_ms, elapsed, &self.live, &live);
        let previous_count = self.active.len();
        let up_ms = if reset_up { 0 } else { elapsed };
        let down_ms = if reset_down { 0 } else { elapsed };
        self.replace_live(live, up_ms, down_ms, interval.as_mut());
        if let Some(interval) = interval {
            self.usage
                .record(interval, previous_count.max(self.active.len()) as u64);
        }
        self.traffic.push(Sample {
            timestamp_ms,
            segment_start_ms,
            up: self.up,
            down: self.down,
            connections: self.live.items.len() as u64,
        });
    }

    fn replace_live(
        &mut self,
        live: Connections,
        up_ms: u64,
        down_ms: u64,
        mut interval: Option<&mut Interval>,
    ) {
        if self.live.items.is_empty() && live.items.is_empty() {
            self.live = live;
            return;
        }

        // Match by ID before moving any indices. A snapshot can arrive in a
        // completely different order even if all connections are still open.
        // For repeated IDs the last row supplies the counters on both sides.
        let repeated_ids = self.active.len() != self.live.items.len();
        let mut next = vec![None; self.live.items.len()];
        let mut added = Vec::with_capacity(live.items.len().saturating_sub(self.active.len()));
        for (index, row) in live.items.iter().enumerate() {
            if let Some(entry) = self.active.get(&row.id) {
                next[entry.index] = Some(index);
            } else {
                added.push(index);
            }
        }

        // Reuse surviving keys and make room for new ones before inserting.
        if added.len() == live.items.len() {
            self.active.clear();
            if self.live.items.len() >= HISTORY_LIMIT {
                self.history.clear();
            }
        } else {
            self.active.retain(|_, entry| {
                let Some(index) = next[entry.index] else {
                    return false;
                };
                let old = &self.live.items[entry.index];
                let new = &live.items[index];
                if let Some(interval) = &mut interval {
                    interval.attribute(old, new);
                }
                entry.index = index;
                entry.speed = (
                    rate(new.upload, old.upload, up_ms),
                    rate(new.download, old.download, down_ms),
                );
                true
            });
        }
        self.active.extend(added.into_iter().map(|index| {
            (
                live.items[index].id.clone(),
                Active {
                    index,
                    speed: (0, 0),
                },
            )
        }));

        // Preserve the previous snapshot's reverse order within each batch.
        let old_len = self.history.len();
        for (old, index) in self.live.items.drain(..).zip(next).rev() {
            if index.is_none()
                && self.history.len() - old_len < HISTORY_LIMIT
                && (!repeated_ids || !self.active.contains_key(&old.id))
            {
                self.history.push(old);
            }
        }
        if self.history.len() > old_len {
            self.history.rotate_left(old_len);
            self.history.truncate(HISTORY_LIMIT);
        }
        self.live = live;
    }

    /// Close the previous core's active rows, retaining the chart and recent
    /// closures. The next snapshot establishes a fresh zero-speed baseline.
    pub fn stop(&mut self) {
        self.replace_live(Connections::default(), 0, 0, None);
        self.previous_ms = None;
        self.up = 0;
        self.down = 0;
        self.traffic.pending.clear();
    }

    /// Forget closed connections and usage, preserving live rows and the graph.
    pub fn clear_history(&mut self) {
        self.history.clear();
        self.clear_usage();
    }

    /// Forget all usage including attribution labels. The next poll sets a new baseline.
    pub fn clear_usage(&mut self) {
        self.usage.clear();
    }

    /// Advance the usage window without sampling. Use Unix milliseconds, as
    /// for `observe`. Returns true when an established window moves forward.
    pub fn advance_usage(&mut self, now_ms: u64) -> bool {
        self.usage.advance(now_ms)
    }

    /// Observed traffic ending at the later of the latest snapshot and the
    /// usage clock, up to 24 hours.
    /// Includes whole intervals for up to 5 min, then whole groups of intervals
    /// starting in the same second. An incomplete oldest minute in longer
    /// ranges contributes global totals only. Mean B/s = bytes * 1000 / observed_ms.
    pub fn usage(&self, seconds: u64) -> Usage {
        self.usage_by(seconds, UsageGroup::App, UsageOrder::Total)
    }

    /// Oldest first, up to 120 equal-width bins (rounded to milliseconds).
    /// The window ends at the same time as `usage` and cannot begin before zero.
    /// Whole measurements belong to the bin containing their start; as in
    /// `usage`, ranges over five minutes use groups starting in the same second.
    pub fn usage_bins(&self, seconds: u64, count: usize) -> Vec<UsageBin> {
        self.usage.bins(seconds, count)
    }

    /// The same measured totals with up to ten retained labels in `Usage::apps`.
    /// Missing, conflicting and omitted shares remain in the global totals.
    pub fn usage_by(&self, seconds: u64, group: UsageGroup, order: UsageOrder) -> Usage {
        self.usage_matching(seconds, group, order, |_| true)
    }

    /// Search distinct retained labels before ranking. Totals cover all traffic.
    pub fn usage_matching(
        &self,
        seconds: u64,
        group: UsageGroup,
        order: UsageOrder,
        matches: impl Fn(&str) -> bool,
    ) -> Usage {
        self.usage.summary(seconds, group, order, matches)
    }

    /// Whether the last day contains any measured time, including idle time.
    pub fn has_usage(&self) -> bool {
        self.usage.has_usage()
    }

    /// Upload and download in bytes per second for an active connection.
    pub fn speed(&self, id: &str) -> (u64, u64) {
        self.active.get(id).map_or((0, 0), |entry| entry.speed)
    }

    /// Chronological samples in `(latest - seconds, latest]`, capped at
    /// `width` points. A one-pixel chart shows the latest reading.
    pub fn series(&self, seconds: u64, width: usize) -> Vec<Sample> {
        self.traffic.series(seconds.saturating_mul(1000), width)
    }

    /// Slide the rate window forward past the latest reading without adding
    /// samples. A lagging clock is clamped to the latest snapshot.
    pub fn series_at(&self, now_ms: u64, seconds: u64, width: usize) -> Vec<Sample> {
        let Some(latest) = self.traffic.raw.back() else {
            return Vec::new();
        };
        let age = now_ms.saturating_sub(latest.timestamp_ms);
        let range = seconds.saturating_mul(1000).min(DAY_MS);
        self.traffic.series(range.saturating_sub(age), width)
    }
}

fn rate(new: u64, old: u64, elapsed_ms: u64) -> u64 {
    if elapsed_ms == 0 {
        return 0;
    }
    let per_second = u128::from(new.saturating_sub(old)) * 1000 / u128::from(elapsed_ms);
    u64::try_from(per_second).unwrap_or(u64::MAX)
}

#[derive(Default)]
struct Traffic {
    raw: VecDeque<Sample>,
    averages: VecDeque<Sample>,
    pending: Vec<Sample>,
}

impl Traffic {
    fn push(&mut self, point: Sample) {
        let now = point.timestamp_ms;
        if self.raw.back().is_some_and(|last| last.timestamp_ms >= now) {
            // After stop(), a new core may use a new clock origin.
            *self = Self::default();
        }
        self.raw.push_back(point);
        self.pending.push(point);
        if self.pending.len() == BATCH {
            let mean = |field: fn(&Sample) -> u64| {
                let sum: u128 = self.pending.iter().map(|s| u128::from(field(s))).sum();
                (sum / BATCH as u128) as u64
            };
            self.averages.push_back(Sample {
                timestamp_ms: mean(|s| s.timestamp_ms),
                segment_start_ms: point.segment_start_ms,
                up: mean(|s| s.up),
                down: mean(|s| s.down),
                connections: mean(|s| s.connections),
            });
            self.pending.clear();
        }

        for (queue, age, limit) in [
            (&mut self.raw, RAW_MS, MAX_RAW),
            (&mut self.averages, DAY_MS, MAX_AVERAGES),
        ] {
            while queue.len() > limit || queue.front().is_some_and(|s| now - s.timestamp_ms >= age)
            {
                queue.pop_front();
            }
        }
    }

    fn series(&self, range_ms: u64, width: usize) -> Vec<Sample> {
        let Some(&latest) = self.raw.back() else {
            return Vec::new();
        };
        if width == 0 || range_ms == 0 {
            return Vec::new();
        }
        if width == 1 {
            return vec![latest];
        }
        let now = latest.timestamp_ms;
        let range_ms = range_ms.min(DAY_MS);
        let expired = |s: &Sample| now - s.timestamp_ms >= range_ms;
        let raw_start = self.raw.partition_point(expired);
        let (start, end) = if range_ms > RAW_MS {
            (
                self.averages.partition_point(expired),
                self.averages
                    .partition_point(|s| now - s.timestamp_ms >= RAW_MS),
            )
        } else {
            (0, 0)
        };
        let count = end - start + self.raw.len() - raw_start;
        if count <= width {
            return self
                .averages
                .range(start..end)
                .chain(self.raw.range(raw_start..))
                .copied()
                .collect();
        }

        // Sample uniformly in time, not by index: old points represent five
        // readings each. Binary searches avoid scanning a full day per frame.
        let first = if start < end {
            self.averages[start]
        } else {
            self.raw[raw_start]
        };
        let span = u128::from(now - first.timestamp_ms);
        let mut result = Vec::with_capacity(width);
        result.push(first);
        for i in 1..width {
            let target = first.timestamp_ms + (span * i as u128 / (width - 1) as u128) as u64;
            let before = |s: &Sample| s.timestamp_ms < target;
            let sample = if start < end && target <= self.averages[end - 1].timestamp_ms {
                self.averages[self.averages.partition_point(before)]
            } else {
                self.raw[self.raw.partition_point(before)]
            };
            if result.last() != Some(&sample) {
                result.push(sample);
            }
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot(upload: u64, download: u64, ids: &[&str]) -> Connections {
        Connections {
            upload,
            download,
            items: ids
                .iter()
                .map(|&id| Connection {
                    id: id.into(),
                    upload,
                    download,
                    ..Connection::default()
                })
                .collect(),
            ..Connections::default()
        }
    }

    #[test]
    fn rate_window_moves_without_changing_samples_or_adding_a_tail() {
        let mut m = Metrics::default();
        assert!(m.series_at(0, 30, 1).is_empty());
        for i in 0..=610 {
            m.observe(i * 1000, snapshot(i, i, &[]));
        }
        let original = m.series(3600, 1000);
        assert_eq!(m.series_at(0, 3600, 1000), original);
        assert_eq!(m.series_at(620_000, 30, 100).len(), 20);
        assert_eq!(m.series_at(620_000, 30, 1)[0].timestamp_ms, 610_000);
        assert!(m.series_at(640_000, 30, 1).is_empty());
        assert!(m.series_at(u64::MAX, u64::MAX, 100).is_empty());
        assert_eq!(m.series(3600, 1000), original);
    }

    #[test]
    fn rates_use_elapsed_time_and_full_precision_counters() {
        let mut m = Metrics::default();
        let base = (1 << 60) + 1;
        m.observe(0, snapshot(base, 500, &["a", "b"]));
        assert_eq!((m.up, m.down), (0, 0));
        m.observe(500, snapshot(base + 3, 700, &["b", "new", "a"]));
        assert_eq!(m.live.upload, base + 3);
        assert_eq!((m.up, m.down), (6, 400));
        assert_eq!(m.speed("a"), (6, 400));
        assert_eq!(m.speed("new"), (0, 0));
        m.observe(2000, snapshot(4, 1000, &["a"]));
        assert_eq!(m.speed("a"), (0, 200));
        assert_eq!((m.up, m.down), (0, 200));
        m.observe(2001, snapshot(u64::MAX, 0, &["a"]));
        assert_eq!((m.up, m.down), (u64::MAX, 0));
        assert_eq!(rate(u64::MAX, 0, 1000), u64::MAX);
    }

    #[test]
    fn reordered_rows_keep_their_own_rates_and_reopened_ids_start_fresh() {
        let rows = |data: &[(&str, u64, u64)]| Connections {
            items: data
                .iter()
                .map(|&(id, upload, download)| Connection {
                    id: id.into(),
                    upload,
                    download,
                    ..Default::default()
                })
                .collect(),
            ..Connections::default()
        };
        let mut m = Metrics::default();
        m.observe(0, rows(&[("a", 3, 7), ("b", 9, 4), ("c", 5, 1)]));
        m.observe(500, rows(&[("c", 10, 8), ("d", 14, 2), ("a", 4, 11)]));
        assert_eq!(m.speed("a"), (2, 8));
        assert_eq!(m.speed("c"), (10, 14));
        assert_eq!(m.speed("d"), (0, 0));
        assert_eq!(m.history[0].id, "b");
        m.observe(1500, rows(&[("d", 20, 3), ("b", 100, 110)]));
        assert_eq!(m.speed("d"), (6, 1));
        for id in ["a", "b", "c"] {
            assert_eq!(m.speed(id), (0, 0), "stale rate for {id}");
        }
        assert_eq!(
            m.history
                .iter()
                .map(|r| (r.id.as_str(), r.download))
                .collect::<Vec<_>>(),
            [("a", 11), ("c", 8), ("b", 4)]
        );
    }

    #[test]
    fn repeated_id_in_a_snapshot_cannot_close_an_active_connection() {
        let mut m = Metrics::default();
        let mut before = snapshot(1, 2, &["a", "b", "a"]);
        before.items[0].upload = 100;
        m.observe(0, before);
        let mut after = snapshot(4, 7, &["a", "a"]);
        after.items[0].download = 200;
        m.observe(1000, after);
        assert_eq!(m.speed("a"), (3, 5));
        assert_eq!(m.history.len(), 1);
        assert_eq!(m.history[0].id, "b");
    }

    #[test]
    fn history_tracks_disappearance_and_stop_without_restart_spikes() {
        let mut m = Metrics::default();
        m.observe(1000, snapshot(7, 8, &["a", "b", "c"]));
        m.observe(2000, snapshot(17, 28, &["b"]));
        assert_eq!(m.history[0].id, "c");
        assert_eq!(m.history[1].id, "a");
        assert_eq!(m.history[1].upload, 7);
        assert_eq!(m.speed("b"), (10, 20));
        m.stop();
        m.stop();
        assert!(m.live.items.is_empty());
        assert_eq!((m.live.upload, m.live.download, m.up, m.down), (0, 0, 0, 0));
        assert_eq!(m.speed("b"), (0, 0));
        assert_eq!(m.history.len(), 3);
        assert_eq!(
            m.series(30, 100)
                .iter()
                .map(|s| s.connections)
                .collect::<Vec<_>>(),
            [3, 1]
        );
        assert_eq!(m.history[0].id, "b");
        m.observe(3000, snapshot(9999, 10000, &["b"]));
        assert_eq!((m.up, m.down), (0, 0));
        assert_eq!(m.speed("b"), (0, 0));
        m.clear_history();
        assert!(m.history.is_empty());
        assert_eq!(m.live.items.len(), 1);
        assert_eq!(m.series(30, 100).len(), 3);
        assert_eq!(m.series(30, 1)[0].connections, 1);
    }

    #[test]
    fn large_closure_batches_keep_last_500_in_reverse_order() {
        let mut m = Metrics::default();
        let batch = |start| Connections {
            items: (start..start + 600)
                .map(|n: usize| Connection {
                    id: n.to_string(),
                    ..Connection::default()
                })
                .collect(),
            ..Connections::default()
        };
        m.observe(1, batch(0));
        m.observe(2, snapshot(0, 0, &["a"]));
        assert_eq!(m.history.len(), 500);
        assert_eq!(m.history[0].id, "599");
        assert_eq!(m.history[499].id, "100");
        m.observe(3, Connections::default());
        assert_eq!(m.history[0].id, "a");
        assert_eq!(m.history[499].id, "101");
        m.observe(4, batch(600));
        m.observe(5, snapshot(12, 18, &["other"]));
        assert_eq!(m.history.len(), 500);
        assert_eq!(m.history[0].id, "1199");
        assert_eq!(m.history[499].id, "700");
    }

    #[test]
    fn raw_and_average_boundaries_match_sampler() {
        let mut m = Metrics::default();
        for i in 0..=602 {
            m.observe(i * 1000, snapshot(i * (i + 1) / 2, i * 10, &[]));
        }
        let raw = m.series(600, usize::MAX);
        assert_eq!(raw.len(), 600);
        assert_eq!(raw[0].timestamp_ms, 3000);
        let long = m.series(1800, usize::MAX);
        assert_eq!(
            long[0],
            Sample {
                timestamp_ms: 2000,
                segment_start_ms: 0,
                up: 2,
                down: 8,
                connections: 0,
            }
        );
        assert_eq!(&long[1..], raw);
        assert_eq!(m.series(30, 100).len(), 30);
        assert!(m.series(30, 0).is_empty());
        assert!(m.series(0, 1).is_empty());
        assert_eq!(m.series(30, 1), [raw[599]]);
    }

    #[test]
    fn downsampling_keeps_breaks_after_pauses_restarts_and_counter_resets() {
        let mut m = Metrics::default();
        for start in [0, 80_000, 90_000, 100_000] {
            if start == 90_000 {
                m.stop();
            }
            for i in 0..10 {
                m.observe(start + i * 1000, snapshot(i, i, &[]));
            }
        }
        let first = m.series(86400, 100);
        assert_eq!(first.len(), 40);
        for (run, start) in first.chunks(10).zip([0, 80_000, 90_000, 100_000]) {
            assert!(run.iter().all(|s| s.segment_start_ms == start));
        }
        // Check a sparse plot where the first reading after a break is skipped.
        let reduced = m.series(86400, 5);
        assert_eq!(reduced.last().unwrap().segment_start_ms, 100_000);
        assert_eq!(reduced.first().unwrap().segment_start_ms, 0);
        m.observe(720_000, snapshot(12, 12, &[]));
        let means = m.series(86400, 100);
        assert_eq!(means.len(), 9);
        assert_eq!(means[1].segment_start_ms, 0);
        assert_eq!(means[2].segment_start_ms, 80_000);
        assert_eq!(means[7].segment_start_ms, 100_000);
        assert_eq!(means[8].segment_start_ms, 720_000);
    }

    #[test]
    fn full_day_chart_is_bounded_and_keeps_endpoints() {
        let mut m = Metrics::default();
        for i in 0..=87_000 {
            m.observe(i * 1000, snapshot(i, i * 2, &[]));
        }
        let all = m.series(u64::MAX, usize::MAX);
        assert_eq!(all[0].timestamp_ms, 602_000);
        assert_eq!(all.len(), 85_800 / 5 + 600);
        for seconds in [30, 60, 300, 1800, 3600, 86400] {
            let points = m.series(seconds, 21);
            assert!(points.len() <= 21);
            assert_eq!(points.last(), all.last());
            assert!(
                points
                    .windows(2)
                    .all(|p| p[0].timestamp_ms < p[1].timestamp_ms)
            );
        }
        assert_eq!(m.series(86400, 2), [all[0], *all.last().unwrap()]);
    }

    #[test]
    fn late_samples_cannot_corrupt_baseline_and_new_core_can_reset_clock() {
        let mut m = Metrics::default();
        m.observe(1000, snapshot(1, 2, &[]));
        for t in [900, 1000] {
            m.observe(t, snapshot(9000, 9000, &[]));
        }
        m.observe(2000, snapshot(11, 22, &["previous"]));
        assert_eq!((m.up, m.down), (10, 20));
        m.stop();
        m.observe(0, snapshot(23, 25, &[]));
        assert_eq!(
            m.series(30, 10),
            [Sample {
                timestamp_ms: 0,
                segment_start_ms: 0,
                up: 0,
                down: 0,
                connections: 0,
            }]
        );
    }
}
