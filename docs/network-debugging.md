# Network debugging in JetClash

**Status: Proposed.** JetClash ships connection snapshots. HAR import, request-level diagnostics, and the debugging workspace described below are future work.

## Product decision

Offer an optional developer workspace inside JetClash. Run its debugging engine in a separate, on-demand process. Limit sessions to applications the developer owns or has explicit permission to debug.

Developers often need to answer two related questions: “Which rule and proxy chain did this connection use?” and “Which API request was slow or failed?” A shared workspace lets them compare routing evidence with application diagnostics while keeping each source identifiable.

A standalone product would duplicate installation, updates, and support. Two applications managing network settings could also compete over system proxies, PAC configuration, or TUN routes. Keep the engine interface independent of the UI so it can support a standalone application later. Revisit that choice if developers regularly need the workspace without JetClash, organizations require separate deployment or data controls, or demand supports an independent release and support cycle.

## What the data can establish

| Record | Availability | Evidence |
| --- | --- | --- |
| Connection snapshot | Shipped | Active connection ID, endpoints, process when available, matched rule, proxy chain, byte counts, and start time. |
| HTTP transaction | Proposed | One request and its outcome, such as method, status, and available timing phases, from a sanitized HTTP Archive (HAR) or an authorized application's diagnostic events. |
| Debug session | Proposed | User-approved scope, time window, data source, and retention limits for a set of observations. |

The [Rust controller](../src/controller.rs) models Mihomo's active connections. The [background worker](../src/worker/background.rs) polls for snapshots. A short connection can open and close between polls. A single connection can carry many requests, including concurrent requests over HTTP/2. Connection lifetime and byte totals therefore cannot establish individual request timings, status codes, or a complete request history.

Keep transactions and connections separate. Allow multiple transactions per connection and leave uncertain matches unlinked. For example, a developer could compare two sanitized HAR files after a release without having any corresponding live connection snapshots.

## Consent, privacy, and reliability

- Keep debugging off by default. Require explicit session start, show the approved application or project and data source, and provide visible stop and clear controls.
- Accept only sanitized inputs and retain the minimum fields needed for analysis. Treat hosts, addresses, and process paths as sensitive. Keep sessions in memory by default, exclude them from telemetry and crash reports, and require preview and confirmation for redacted exports.
- Keep system proxy, PAC, and TUN ownership with JetClash's existing network controls. The debugging process must leave network settings and system trust unchanged.
- Use restricted local communication and grant the engine no proxy-control credentials. Bound queues and memory, report dropped events, and keep forwarding independent of the debugging process.

## Delivery and validation

1. **Connection diagnostics.** Improve routing explanations using existing snapshots. Verify with synthetic fixtures that missing process information and polling gaps remain visible as unknowns.
2. **Offline workspace.** Add the on-demand process, sanitized HAR import, request timelines, and session comparison. Test malformed and oversized fixtures, export redaction, session clearing, and engine failure. Verify that network settings stay unchanged and the engine exits when idle.
3. **Authorized application events.** Add opt-in request diagnostics from developer-controlled applications. Test concurrent requests, ambiguous matches, consent withdrawal, and bounded memory under load. Compare forwarding latency and resource use with debugging off and on before release.

## Official references

- [Mihomo API: connections](https://wiki.metacubex.one/api/#connections) — active connection snapshots and available fields.
- [Charles overview](https://www.charlesproxy.com/overview/) and [features](https://www.charlesproxy.com/overview/features/) — request-level debugging and network simulation.
- [Surge product overview](https://nssurge.com/) and [manual](https://manual.nssurge.com/) — routing, network settings, and HTTP diagnostics.
