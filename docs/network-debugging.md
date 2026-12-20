# Network debugging in JetClash

Use **Connections** to inspect a route or create a local rule. Use **Rules → Rule library** to [compare connections before and after a list change](rule-library.md#compare-connections-before-and-after-a-change). HAR import, request-level diagnostics, and the debugging workspace below are proposed.

## Create or edit a rule from a connection

1. Check the active profile in **Profiles**. In **Connections**, open a row and select **Create or edit rule**. A snapshot supplies match values only. It carries no subscription ID and may predate a profile switch. The edit goes to the **active profile's enhancements**.
2. Under **Match**, choose a condition. For example, `DOMAIN,api.example.org` covers just that host. `DOMAIN-SUFFIX,api.example.org` also covers its subdomains. JetClash uses the sniffed host when available and never guesses a parent domain. Other choices depend on the reported destination address (`/32` or `/128`), process name, or process path.
3. Under **Policy**, select a visible group, `DIRECT`, or `REJECT`. Review the profile name, section, position, and proposed line. For example, `DOMAIN,api.example.org,DIRECT` sends matching connections directly if this rule wins. Use **Back** while choosing or cancel the confirmation to leave the rules unchanged.
4. Check **Confirm changes to active profile enhancements** and select **Save**. If the profile changed, reopen the editor and review again. In **Rule** mode, open a new connection and check its rule, payload, and chain.

JetClash updates the first local rule with the same condition, searching `prepend` before `append`. It keeps the position and any `no-resolve` option. Otherwise it inserts a rule at the start of `prepend`. The original subscription and library files stay intact. An `append` rule can follow a catch-all; merges, scripts, and library rules can also affect priority.

Check the scope before saving. Aliases can point to the same service, unrelated hosts can share an IP, and different applications can share a process name. A process path can include a username and becomes part of the saved override. If JetClash cannot safely edit the YAML, review the enhancements manually. A shared YAML alias, for example, can affect several rules.

## How snapshots are compared

Each comparison read authenticates to Mihomo's local controller with JetClash's bearer token. Before and after reading active connections, JetClash checks the mixed port, **Rule** mode, managed provider names and counts, and the positions and policies of managed rules. These separate requests cannot detect every change made by another dashboard. The comparison keeps evidence in memory for the open view. It performs no DNS lookups, probes, or traffic replay. **Media unlock** runs separate active tests.

Several connections can count as one target. JetClash groups them by destination, port, transport, source address, inbound, and process information. IP lists also require the recorded destination IP. A proxy's remote address cannot fill that gap. If a new connection could belong to several baseline targets, including an incomplete one, the result is **Unknown** for each. A route comparison also needs one provider entry per hop. Inline proxies can have an empty provider name.

A new tracker must have an ID absent from the baseline and a start time after apply and no later than the check. Mihomo can choose a rule before it starts tracking a connection. A tracker that still names a retired version of the list is uncertain. Short connections can disappear between reads, and groups can switch proxies automatically. A changed route alone cannot establish cause, reachability, or the outcome of an HTTP request.

## Proposed debugging workspace

Offer an optional developer workspace inside JetClash. Run its debugging engine in a separate, on-demand process. Limit sessions to applications the developer owns or has explicit permission to debug.

Developers often need to answer two related questions: “Which rule and proxy chain did this connection use?” and “Which API request was slow or failed?” A shared workspace lets them compare routing evidence with application diagnostics while keeping each source identifiable.

A standalone product would duplicate installation, updates, and support. Two applications managing network settings could also compete over system proxies, PAC configuration, or TUN routes. Keep the engine interface independent of the UI so it can support a standalone application later. Revisit that choice if developers regularly need the workspace without JetClash, organizations require separate deployment or data controls, or demand supports an independent release and support cycle.

## What the data can establish

| Record | Availability | Evidence |
| --- | --- | --- |
| Connection snapshot | Connections | Active connection ID, endpoints, process when available, matched rule, proxy chain, byte counts, and start time. |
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
