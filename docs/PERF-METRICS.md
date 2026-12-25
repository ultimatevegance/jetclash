# Traffic and connection microbenchmarks

On the machine below, updating **1,000 active connections** took a median **132 µs in Rust and 235 µs in Node** with stable IDs, or **140 µs and 266 µs** when 10% of the IDs changed and the list was reordered. These measurements cover prepared data. They do not establish an improvement in frame times, perceived responsiveness, CPU usage, energy, memory footprint, crash rate, or overall application performance.

## Reproduce

Use Node 24+, `rustc` supporting edition 2024, and Git with `--no-lazy-fetch`. Run from the JetClash repository root. The second checkout must already contain Clash Verge Rev commit `85eb3931b9783ece4be2d6a4e0773c7807d61f2c` (2.5.3).

```sh
upstream=/absolute/path/to/clash-verge-rev
node scripts/perf-metrics.mjs "$upstream"
```

Defaults: 31 measured trials, 7 warmups, and one initial correctness pass. For a quieter repeat, finish builds and indexing first, use the same power mode and machine, close unrelated workloads, wait for temperature and load to settle, and run sequentially:

```sh
out=$(mktemp -d)
for n in 1 2 3; do
  node scripts/perf-metrics.mjs "$upstream" 31 7 --json > "$out/run$n.json" || exit 1
done
echo "$out"
```

JSON includes runtime versions, load averages, checks, and every trial mean in µs/op. Node may print a TypeScript transformation warning on stderr. To pool runs, concatenate each `samples` array across files, sort numerically, and take the 1-based ranks `ceil(0.50 × N)` and `ceil(0.95 × N)`. For more tail samples, increase the trial count, e.g. `101 15`.

The runner reads Git objects directly, ignoring uncommitted upstream edits. It imports the entire `src/utils/traffic-sampler.ts` and extracts the unchanged reducer and helpers from `src/hooks/use-connection-data.ts`, excluding imports, React, and WebSocket setup. Node's `stripTypeScriptTypes` transforms the syntax. The runner checks the sampling defaults against `src/services/traffic-monitor-worker.ts`. It also compares the public fields of `Connection` and `Connections` in the standalone driver with `src/controller.rs` before timing. `rustc --edition=2024 -O` builds `scripts/perf-metrics.rs` in a temporary directory and imports the working tree's `src/metrics.rs`. No Cargo build, package install, UI, core, network request, actual connection, or profile is involved.

## Recorded results

2026-12-19 UTC, Apple M3 Pro, 12 logical CPUs, 36 GiB, macOS 27.2.1 arm64; Rust 1.100.0 (`0ef1bc386`), Node 24.21.0 / V8 13.6.233.17-node.53. JetClash `src/metrics.rs` Git blob `8b3d98e7919b81255528a82061f7246b9a099014` (`git hash-object src/metrics.rs`). Three consecutive runs, 7 warmups each, **93 measured trials** pooled. Lower is faster.

| Operation | Rust p50 / p95 (µs) | Node p50 / p95 (µs) | Rust run medians (µs) | Node run medians (µs) |
| --- | ---: | ---: | ---: | ---: |
| `append` — one observation | 0.0104 / 0.0117 | 0.0291 / 0.1168 | 0.0103–0.0105 | 0.0283–0.0426 |
| `raw60` — 60 raw points | 0.0609 / 0.0679 | 0.573 / 0.891 | 0.0601–0.0620 | 0.568–0.593 |
| `mixed3600` — 1,200 points | 0.498 / 0.639 | 64.05 / 71.26 | 0.496–0.500 | 62.61–67.27 |
| `stable` — 1,000 rows, same IDs | 131.52 / 158.00 | 234.95 / 263.24 | 131.50–131.94 | 233.06–235.95 |
| `churn` — 100 replacements | 137.92 / 159.95 | 246.64 / 278.75 | 137.69–138.36 | 245.39–250.88 |
| `reordered` — 100 replacements, changing order | 139.79 / 158.69 | 266.41 / 298.73 | 139.12–140.31 | 265.92–267.01 |
| `replace` — 1,000 replacements | 151.21 / 166.67 | 174.31 / 204.45 | 150.59–151.26 | 174.08–174.65 |

**Interpret p95 as a percentile of batch means.** Each observation in the distribution is elapsed batch time divided by operations in the batch. Individual stalls may be much longer. The two processes stay alive through warmups and trials. They run sequentially, alternating which goes first; cases within each process use fixed order. Rust uses `Instant`, Node uses `hrtime.bigint()`. Process startup, compilation, IPC, input generation, and output checks are outside measured regions. No trimming, explicit GC, CPU pinning, or thermal control. The machine was shared; one-minute load at the start and end of each run ranged from 1.99 to 2.39. Node append trial means ranged from 0.0238 to 0.2124 µs and stable updates from 227.86 to 308.53 µs. The data cannot attribute outliers to scheduling, GC, or other builds.

## What was matched

- **Traffic:** Each trial starts empty. Feed 7,201 one-second observations for `i = 0…7200`. Rates are `5 × (i mod 131)` up and `5 × (i mod 463)` down. Multiples of five keep five-point averages integral. Node receives ready rates and preformatted raw labels; `Date.now` follows the synthetic timestamp during the sampler calls. Rust observes cumulative `u64` totals with empty connection lists and computes rates. Both keep 10 minutes raw and average every five observations. Upstream retains averages for 60 minutes, Rust for 24 hours. Only common windows are compared; eviction and allocation work during append differs.
- **Queries:** Read an unchanged, populated sampler 4,096 times for the last minute, and 128 times for the last hour. Both return all 60 or 1,200 numeric points in order with no width reduction. Consume a varying result element per call. The TypeScript minute query slices references; Rust copies numeric samples. The hour contains 600 averages and 600 raw points. TypeScript creates labels for the averages and sorts the combined array. Rust returns ordered numeric data without formatting. Treat this as an API cost comparison; the hour result cannot quantify an algorithm-only speedup or the cost of drawing the chart.
- **Connections:** Seed one 1,000-row snapshot, then process 20 prepared snapshots per trial. Consecutive IDs start at `0`, `100 × tick` or `1,000 × tick`. The reordered case permutes the 1,000 slots using `(i × (10 × tick + 1) + 137 × tick) mod 1000`. Rows contain UUID-shaped IDs, process paths, a destination port, a rule payload and a one-hop chain. Counters change every second, so upstream's snapshot deltas and Rust's elapsed-time rates agree for surviving IDs. Aggregate inputs sum the active counters and can decrease when rows disappear. All turnover cases exercise the 500-row closed-history limit. Node normalizes nested metadata and chains and stores speeds on rows. Rust receives flattened owned fields, reuses surviving ID keys, computes aggregate rates and appends a chart sample as part of `observe`. Subsequent per-row speed lookups are outside the timed merge.
- **Ownership:** Rust releases replaced owned strings and arrays during updates. Node drops references to consumed snapshots and V8 decides when to reclaim memory. GC may run inside or between measured batches. Input preparation excludes JSON parsing, controller conversion, transport, polling/throttling and worker messaging. Synthetic JavaScript strings may share storage or defer flattening. Neither process runs the original app's full data path.
- **Correctness gate:** The runner checks counts and numeric fingerprints before accepting measurements. It compares final rates plus aggregate input totals, both full ordered query results (timestamp/up/down), and a rotating query checksum. The verification pass checks aggregate counters, active IDs, per-row byte counters and speeds, and closed IDs and counters after every update, reversing upstream's oldest-first history. Timed runs check final states outside timing. The observed ordered 32-bit fingerprints were `1230986036` (minute), `1319000166` (hour), `2773602536` (stable), `1906554250` (churn), `2090192680` (reordered) and `939820483` (replace). These regression checks exclude labels, metadata and timing edge cases.

## Bottlenecks and next experiments

The following are **unpaired diagnostics** from the same trials. Their times overlap with work in the primary measurements; subtracting them would give misleading estimates.

| Diagnostic | p50 / p95 (µs) | Interpretation |
| --- | ---: | --- |
| Rust `drop` | 88.88 / 93.00 | Releasing 1,000 prepared rows alone is substantial relative to a stable update. |
| Rust `width360` | 3.85 / 4.56 | Selecting up to 360 points from the hour costs more than copying all 1,200. |
| Node `labels600` | 44.44 / 50.42 | Formatting 600 compressed-point timestamps via upstream `formatTrafficName` is expensive even without sorting or drawing. |

1. **Measure decoding and allocation together.** Connection rows own many short strings. Try reducing repeated metadata allocations at the decoding boundary. Retest all four workloads with JSON parsing included. Rust retains some replaced rows in history, which can defer destruction during turnover.
2. **Cache chart output between observations.** Key by observation generation, time range and pixel width. For moderate ranges, compare a forward cursor against the current per-target binary searches; keep the search strategy for sparse queries over very long histories if it wins. Verify first/last samples and gaps. The measured cost is a few microseconds, so check real redraw frequency before prioritizing it.
3. **Format visible tick labels only.** Keep numeric samples until layout selects ticks or a tooltip needs a time. Measure text shaping, paint, scheduling and input-to-frame latency separately before drawing UX conclusions. For stability, run a separate sustained churn and core-restart test with memory and stall tracking.
