# Traffic and connection microbenchmarks

On the machine below, updating **1,000 active connections** took a median **170 µs in Rust and 258 µs in Node** with stable IDs, or **161 µs and 273 µs** with 10% turnover. These are costs for processing prepared data. They do not establish an improvement in frame times, perceived responsiveness, CPU usage, energy, memory footprint, crash rate, or overall application performance.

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

The runner reads Git objects directly, ignoring uncommitted upstream edits. It imports the entire `src/utils/traffic-sampler.ts` and extracts the unchanged reducer and helpers from `src/hooks/use-connection-data.ts`, excluding imports, React, and WebSocket setup. Node's `stripTypeScriptTypes` transforms the syntax. The runner checks the sampling defaults against `src/services/traffic-monitor-worker.ts`. `rustc --edition=2024 -O` builds `scripts/perf-metrics.rs` in a temporary directory and imports the working tree's `src/metrics.rs`. The standalone `Connection` and `Connections` mirror the controller's owned fields; keep these definitions synchronized when the controller changes. No Cargo build, package install, UI, core, network request, actual connection, or profile is involved.

## Recorded results

2026-12-19, Apple M3 Pro, 12 logical CPUs, 36 GiB, macOS 27.2.1 arm64; Rust 1.100.0 (`0ef1bc386`), Node 24.21.0 / V8 13.6.233.17-node.53. JetClash `src/metrics.rs` Git blob `43f236cfe3b09b65243e850e7e808989cd69f10a` (`git hash-object src/metrics.rs`). Three consecutive runs, 7 warmups each, **93 measured trials** pooled. Lower is faster.

| Operation | Rust p50 / p95 (µs) | Node p50 / p95 (µs) | Rust run medians (µs) | Node run medians (µs) |
| --- | ---: | ---: | ---: | ---: |
| `append` — one observation | 0.0131 / 0.0152 | 0.0327 / 0.1465 | 0.0130–0.0132 | 0.0322–0.0335 |
| `raw60` — 60 raw points | 0.0697 / 0.0760 | 0.641 / 0.849 | 0.0693–0.0707 | 0.638–0.643 |
| `mixed3600` — 1,200 points | 0.613 / 0.721 | 68.85 / 76.75 | 0.608–0.617 | 67.52–71.19 |
| `stable` — 1,000 rows, same IDs | 169.82 / 175.22 | 258.31 / 302.04 | 168.26–169.93 | 257.88–260.28 |
| `churn` — 1,000 rows, 100 replacements | 161.03 / 171.31 | 273.21 / 303.11 | 159.16–162.12 | 272.72–274.85 |

**Interpret p95 as a percentile of batch means.** Each observation in the distribution is elapsed batch time divided by operations in the batch. Individual stalls may be much longer. The two processes stay alive through warmups and trials. They run sequentially, alternating which goes first; cases within each process use fixed order. Rust uses `Instant`, Node uses `hrtime.bigint()`. Process startup, compilation, IPC, input generation, and output checks are outside measured regions. No trimming, explicit GC, CPU pinning, or thermal control. The machine was shared; one-minute load was 6.39–6.51 during these runs. Node append trial means ranged from 0.0257 to 0.2306 µs and stable updates from 245.54 to 363.08 µs. The data cannot attribute outliers to scheduling, GC, or other builds.

## What was matched

- **Traffic:** Each trial starts empty. Feed 7,201 one-second observations for `i = 0…7200`. Rates are `5 × (i mod 131)` up and `5 × (i mod 463)` down. Multiples of five keep five-point averages integral. Node receives ready rates and preformatted raw labels; `Date.now` follows the synthetic timestamp during the sampler calls. Rust observes cumulative `u64` totals with empty connection lists and computes rates. Both keep 10 minutes raw and average every five observations. Upstream retains averages for 60 minutes, Rust for 24 hours. Only common windows are compared; eviction and allocation work during append differs.
- **Queries:** Read an unchanged, populated sampler 4,096 times for the last minute, and 128 times for the last hour. Both return all 60 or 1,200 numeric points in order with no width reduction. Consume a varying result element per call. The TypeScript minute query slices references; Rust copies numeric samples. The hour contains 600 averages and 600 raw points. TypeScript creates labels for the averages and sorts the combined array. Rust returns ordered numeric data without formatting. Treat this as an API cost comparison; the hour result cannot quantify an algorithm-only speedup or the cost of drawing the chart.
- **Connections:** Seed one 1,000-row snapshot, then process 20 prepared snapshots per trial. Consecutive IDs start at `0` or `100 × tick`, with UUID-shaped strings, synthetic metadata and a one-hop chain. The byte counts change every second, so upstream's snapshot deltas and Rust's elapsed-time rates agree. Aggregate inputs are sums of active row counters, a synthetic fixture rather than persistent core totals. The churn case exercises the 500-row closed-history limit. Each implementation consumes the same logical rows using its own representation. Node normalizes nested metadata and chains and stores speeds on rows. Rust receives flattened owned fields, rebuilds a speed index, computes aggregate rates and appends a chart sample as part of `observe`. Subsequent per-row speed lookups are outside the timed merge.
- **Ownership:** Rust releases replaced owned strings and arrays during updates. Node drops references to consumed snapshots and V8 decides when to reclaim memory. GC may run inside or between measured batches. Input preparation excludes JSON parsing, controller conversion, transport, polling/throttling and worker messaging. Synthetic JavaScript strings may share storage or defer flattening. Neither process runs the original app's full data path.
- **Correctness gate:** The runner checks counts and numeric fingerprints before accepting measurements. It compares final rates plus aggregate input totals, both full ordered query results (timestamp/up/down), and a rotating query checksum. The verification pass checks aggregate counters, active IDs, per-row byte counters and speeds, and closed IDs and counters after every update, reversing upstream's oldest-first history. Timed runs check final states outside timing. The observed ordered 32-bit fingerprints were `1230986036` (minute), `1319000166` (hour), `2773602536` (stable), `1906554250` (churn). Fingerprints are regression checks, not exhaustive equivalence tests; they exclude labels, metadata and timing edge cases.

## Bottlenecks and next experiments

The following are **unpaired diagnostics** from the same trials. Their times overlap with work in the primary measurements; subtracting them would give misleading estimates.

| Diagnostic | p50 / p95 (µs) | Interpretation |
| --- | ---: | --- |
| Rust `drop` | 77.64 / 83.30 | Releasing 1,000 prepared rows alone is substantial relative to a stable update. |
| Rust `width360` | 4.34 / 4.67 | Selecting up to 360 points from the hour costs more than copying all 1,200. |
| Node `labels600` | 48.91 / 53.21 | Formatting 600 compressed-point timestamps via upstream `formatTrafficName` is expensive even without sorting or drawing. |

1. **Prioritize connection allocation profiling.** `Metrics::replace_live` clears its map and clones every active ID each tick; connection rows also own many short strings. Measure allocations per update. Try reusing ID keys and reducing repeated metadata allocations at the decoding boundary. Retest both turnover rates plus a parse-inclusive benchmark; preserve closure order and reset behavior. Rust retains some replaced rows in history, which can defer destruction in the churn case.
2. **Cache chart output between observations.** Key by observation generation, time range and pixel width. For moderate ranges, compare a forward cursor against the current per-target binary searches; keep the search strategy for sparse queries over very long histories if it wins. Verify first/last samples and gaps. The measured cost is a few microseconds, so check real redraw frequency before prioritizing it.
3. **Format visible tick labels only.** Keep numeric samples until layout selects ticks or a tooltip needs a time. Measure text shaping, paint, scheduling and input-to-frame latency separately before drawing UX conclusions. For stability, run a separate sustained churn and core-restart test with memory and stall tracking.
