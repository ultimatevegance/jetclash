// Node 24+, rustc (edition 2024), Git. No package installation or app startup.
import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { once } from "node:events";
import { createInterface } from "node:readline";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { stripTypeScriptTypes } from "node:module";
import { arch, cpus, loadavg, platform, release, tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const [checkout, runs = "31", warm = "7", output] = process.argv.slice(2);
const trials = Number(runs), warmups = Number(warm);
if (!checkout || !Number.isSafeInteger(trials) || trials < 20 ||
    !Number.isSafeInteger(warmups) || warmups < 3 || (output && output !== "--json")) {
  throw new Error("Usage: node scripts/perf-metrics.mjs /path/to/clash-verge-rev [trials>=20] [warmups>=3] [--json]");
}
assert(Number(process.versions.node.split(".")[0]) >= 24, "Node 24+ required");
process.env.TZ = "UTC";
const pin = "85eb3931b9783ece4be2d6a4e0773c7807d61f2c";
const exec = (cmd, args) => execFileSync(cmd, args, { encoding: "utf8" }).trim();
const driver = fileURLToPath(new URL("./perf-metrics.rs", import.meta.url));
// The standalone driver omits HTTP and serde. Fail before timing if its row
// layout differs from the application's current public fields.
function fields(file, name) {
  const text = readFileSync(file, "utf8");
  const body = text.match(new RegExp(`pub struct ${name} \\{([^}]*)\\}`))?.[1];
  assert(body, `Missing ${name} definition`);
  return [...body.matchAll(/^\s*pub\s+(\w+)\s*:\s*(.+),\s*$/gm)]
    .map(([, field, type]) => `${field}: ${type}`);
}
for (const name of ["Connection", "Connections"]) {
  const actual = fields(new URL("../src/controller.rs", import.meta.url), name);
  assert(actual.length > 0);
  assert.deepEqual(fields(driver, name), actual, `${name} benchmark fields differ from src/controller.rs`);
}
const source = path => exec("git", [
  "--no-replace-objects", "--no-lazy-fetch", "-C", resolve(checkout), "show", `${pin}:src/${path}`,
]);
const hook = source("hooks/use-connection-data.ts");
const begin = hook.indexOf("const MAX_CLOSED_CONNS_NUM");
const end = hook.indexOf("const mergeConnectionSummary");
assert(begin >= 0 && end > begin, "Missing upstream reducer");
// Remove React/Tauri imports and socket code, leaving the actual reducer and
// its helpers intact. Node transforms only TypeScript syntax (no bundler).
const ts = `${source("utils/traffic-sampler.ts")}\n${hook.slice(begin, end)}\nexport { mergeConnectionSnapshot }`;
const js = stripTypeScriptTypes(ts, { mode: "transform" });
const { TrafficDataSampler, formatTrafficName, mergeConnectionSnapshot } = await import(
  `data:text/javascript;base64,${Buffer.from(js).toString("base64")}`
);
const worker = source("services/traffic-monitor-worker.ts");
const config = { rawDataMinutes: 10, compressedDataMinutes: 60, compressionRatio: 5 };
for (const [key, value] of Object.entries(config)) assert(worker.includes(`${key}: ${value},`));

const ticks = 7200, rows = 1000, updates = 20;
const clock = process.hrtime.bigint;
const mix = (h, n) => (Math.imul(h, 16777619) ^ n) >>> 0;
const entry = (ns, count, fingerprint) => ({
  us: Number(ns) / count / 1000, count, fingerprint: String(fingerprint),
});

function traffic(results) {
  const inputs = Array.from({ length: ticks + 1 }, (_, i) => ({
    timestamp: 1000 * i, up: i % 131 * 5, down: i % 463 * 5, name: formatTrafficName(1000 * i),
  }));
  const total = inputs.reduce((s, p) => s + p.up + p.down, 0);
  const sampler = new TrafficDataSampler(config);
  let now = 0;
  const wallClock = Date.now;
  Date.now = () => now;
  try {
    const start = clock();
    for (const point of inputs) {
      now = point.timestamp;
      sampler.addDataPoint(point);
    }
    const elapsed = clock() - start;
    const last = sampler.getDataForTimeRange(1).at(-1);
    results.append = entry(elapsed, inputs.length, total + last.up + last.down);
    for (const [name, minutes, repeats] of [["raw60", 1, 4096], ["mixed3600", 60, 128]]) {
      let sum = 0;
      const start = clock();
      for (let i = 0; i < repeats; i++) {
        const points = sampler.getDataForTimeRange(minutes);
        const p = points[i % points.length];
        sum += p.timestamp + p.up + p.down;
      }
      const elapsed = clock() - start;
      const points = sampler.getDataForTimeRange(minutes);
      let hash = 0;
      for (const p of points) {
        hash = mix(mix(mix(hash, p.timestamp), p.up), p.down);
      }
      results[name] = entry(elapsed, repeats, `${sum}:${points.length}:${hash}`);
    }
  } finally {
    Date.now = wallClock;
  }
}

function snapshot(t, churn, reorder) {
  const payload = { uploadTotal: 0, downloadTotal: 0, connections: [] };
  for (let i = 0; i < rows; i++) {
    // Each stride is coprime to 1,000. Change both stride and offset each tick.
    const slot = reorder ? (i * (t * 10 + 1) + t * 137) % rows : i;
    const id = t * churn + slot;
    const upload = (id % 97 + 1) * (100 + t);
    const download = (id % 163 + 1) * (300 + t);
    payload.uploadTotal += upload;
    payload.downloadTotal += download;
    payload.connections.push({
      id: `00000000-0000-4000-8000-${String(id).padStart(12, "0")}`,
      metadata: {
        host: `node-${id}.invalid`, network: "tcp", type: "HTTP", sourceIP: "127.0.0.1",
        sourcePort: String(10000 + id), destinationIP: "192.0.2.1",
        destinationPort: "443", process: "synthetic", processPath: "/demo/synthetic",
      },
      upload, download, rule: "DomainSuffix", rulePayload: "invalid",
      chains: ["DIRECT"], start: "2026-01-01T00:00:00Z",
    });
  }
  return payload;
}

function fingerprint(state, h) {
  const { activeConnections: active, closedConnections: closed } = state;
  for (const n of [state.uploadTotal, state.downloadTotal, active.length, closed.length]) h = mix(h, n);
  for (const row of [...active, ...closed.toReversed()]) {
    h = mix(mix(mix(h, Number(row.id.slice(24))), row.upload), row.download);
  }
  for (const row of active) h = mix(mix(h, row.curUpload), row.curDownload);
  return h;
}

function connections(churn, verify, reorder = false) {
  let state = mergeConnectionSnapshot(snapshot(0, churn, reorder));
  const inputs = Array.from({ length: updates }, (_, i) => snapshot(i + 1, churn, reorder));
  let hash = 0;
  const start = clock();
  for (let i = 0; i < updates; i++) {
    state = mergeConnectionSnapshot(inputs[i], state);
    inputs[i] = undefined; // allow GC of consumed snapshots
    if (verify) hash = fingerprint(state, hash);
  }
  const elapsed = clock() - start;
  return entry(elapsed, updates, verify ? hash : fingerprint(state, hash));
}

function upstream(verify) {
  const result = {};
  traffic(result);
  result.stable = connections(0, verify);
  result.churn = connections(100, verify);
  result.reordered = connections(100, verify, true);
  result.replace = connections(rows, verify);
  // Diagnostic only: isolate the 600 compressed labels in a one-hour query.
  const start = clock();
  let sum = 0;
  for (let i = 0; i < 128; i++) {
    for (let j = 0; j < 600; j++) sum += formatTrafficName(3602000 + j * 5000).charCodeAt(7);
  }
  result.labels600 = entry(clock() - start, 128, sum);
  return result;
}

async function native(child, lines, verify) {
  child.stdin.write(verify ? "verify\n" : "time\n");
  const result = {};
  while (true) {
    const { value, done } = await lines.next();
    assert(!done, "Rust driver exited during a trial");
    if (value === "done") return result;
    const [name, ns, count, hash] = value.split(" ");
    result[name] = entry(ns, Number(count), hash);
  }
}

const diagnostics = new Set(["width360", "drop", "labels600"]);
function summarize(values) {
  const sorted = values.toSorted((a, b) => a - b);
  const quantile = q => sorted[Math.ceil(sorted.length * q) - 1];
  return { min: sorted[0], p50: quantile(0.50), p95: quantile(0.95), max: sorted.at(-1) };
}

const dir = mkdtempSync(join(tmpdir(), "jetclash-metrics-"));
let child;
try {
  const binary = join(dir, platform() === "win32" ? "metrics.exe" : "metrics");
  exec("rustc", ["--edition=2024", "-O", driver, "-o", binary]);
  const env = {
    pin, node: process.version, v8: process.versions.v8, rustc: exec("rustc", ["-V"]),
    system: `${platform()} ${release()} ${arch()}`, cpu: cpus()[0]?.model,
    trials, warmups, startLoad: loadavg(), started: new Date().toISOString(),
  };
  const samples = {};
  const checks = {};
  child = spawn(binary, [], { stdio: ["pipe", "pipe", "inherit"] });
  const lines = createInterface({ input: child.stdout })[Symbol.asyncIterator]();
  // First run is a correctness pass, checking every connection update. After
  // warmup only the terminal state is hashed, outside the elapsed interval.
  for (let i = -warmups - 1; i < trials; i++) {
    const verify = i === -warmups - 1;
    let rust, node;
    if (i % 2 === 0) {
      rust = await native(child, lines, verify);
      node = upstream(verify);
    } else {
      node = upstream(verify);
      rust = await native(child, lines, verify);
    }
    for (const [name, item] of Object.entries(node)) {
      if (diagnostics.has(name)) continue;
      assert.equal(rust[name].count, item.count, `${name}: operation count`);
      assert.equal(rust[name].fingerprint, item.fingerprint, `${name}: output mismatch in trial ${i}`);
      if (verify) checks[name] = item.fingerprint;
    }
    if (i < 0) continue;
    for (const [engine, results] of Object.entries({ rust, node })) {
      for (const [name, item] of Object.entries(results)) {
        assert(Number.isFinite(item.us) && item.us > 0);
        (samples[`${name}/${engine}`] ??= []).push(item.us);
      }
    }
  }
  env.endLoad = loadavg();
  const summary = Object.fromEntries(Object.entries(samples).map(([k, v]) => [k, summarize(v)]));
  if (output === "--json") {
    console.log(JSON.stringify({ env, checks, unit: "us/operation", summary, samples }, null, 2));
  } else {
    console.log(env);
    console.log("Paired numeric checks passed:", checks);
    console.log("Microseconds per operation; quantiles of trial means. Unpaired diagnostics:", [...diagnostics]);
    console.table(Object.fromEntries(Object.entries(summary).map(([name, stats]) =>
      [name, Object.fromEntries(Object.entries(stats).map(([key, value]) => [key, value.toFixed(4)]))])));
  }
} finally {
  if (child?.exitCode === null && child.signalCode === null) {
    const closed = once(child, "close");
    child.stdin.end();
    await closed;
  }
  rmSync(dir, { recursive: true, force: true });
}
