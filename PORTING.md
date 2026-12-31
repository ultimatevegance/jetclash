# JetClash implementation and verification

JetClash is a Rust desktop application with a native GPUI interface and a stable Mihomo core. Use the [acceptance contract](PARITY-CONTRACT.md) to record results for a specific build and platform.

**Local macOS ARM64 checks:** real bundled Mihomo startup, reload and rollback on dynamically selected loopback ports; rule-library application and recovery with local data; native UI checks with synthetic inputs. These runs left system networking and service registration unchanged. See [isolated VM results](packaging/TUN.md) for privileged operations and routing.

**Other native runners:** Check the [CI run for the build](https://github.com/ultimatevegance/jetclash/actions/workflows/ci.yml). A passing native job covers compilation, the platform's Rust tests and local Mihomo integration. Manual packaging runs and tag builds also unpack and verify the application and run its installation check. Desktop behavior and system-wide integration need a separate session on each OS.

These results apply to the recorded runs. A connection comparison or a passing fixture alone does not establish release readiness.

## Feature boundaries

### Core and profiles

The ordinary runtime supervises Mihomo, stages GeoData and the effective configuration, and uses an authenticated controller. It supports rule, global and direct modes, group selection, delay checks, provider refresh, DNS cache flushing and log-level changes. The loopback tests check forwarding through the mixed listener, controller authentication, port conflicts, rejected configurations, failed commits and shutdown. They cannot establish reachability through a remote proxy.

The validator reads its configuration from an anonymous file on stdin. The ordinary core reads `runtime/config.yaml` containing runtime credentials. Treat the data directory as private. On macOS the desktop passes an unlinked file over the authenticated supervisor socket. Under the engine lock the supervisor publishes the file and pins its identity before replying, including on reload. On Linux the supervisor checks the desktop's publication receipt. Unix cleanup after owner exit requires the original directory, an exclusive application lock and the unchanged file. Windows opens the temporary file with deletion on last handle close before writing credentials. The `mihomo` privacy tests cover normal shutdown and abrupt owner exit. The macOS cases also interrupt publication and check immediate restart separately.

On Windows, the desktop assigns the supervisor to a private kill-on-close job before permitting launch. The supervisor creates Mihomo suspended and reports the child's process ID over the inherited pipe. The desktop checks job membership on an open process handle, keeps that handle for shutdown, and acknowledges the launch. Only then does the supervisor resume the child. A job can include additional processes, so its size and member order cannot identify the engine. The Windows tests exercise a third process in the same job and interrupted acknowledgements.

Import local YAML, pasted text, supported node URI lists or a remote subscription. Supported examples include Shadowsocks, VMess, VLESS, Trojan, Hysteria 2 and TUIC. The import parser accepts `jetclash://`, `clash://install-config` and `clash-verge://` links with a valid subscription URL. OS registration and delivery require separate testing. Parsing a node does not establish that its server or transport works.

In supported proxy lists, the YAML parser preserves numeric-looking REALITY `reality-opts.short-id` values as text, including leading zeros and hex strings such as `12e345`. Quote IDs when writing YAML. Parsing preserves the identifier; a live handshake requires separate verification.

Profiles support preview, validation, activation, editing, duplication, ordering, deletion and manual or scheduled refresh. Downloads can use a direct route, the system proxy or Mihomo. An explicit one-time retry through Mihomo preserves the saved route. Worker tests cover delayed responses, concurrent edits, deletion, restore and route changes during refresh.

DNS overrides belong to individual profiles. Saving an enabled override approves the current provider settings for `nameserver-policy`, `proxy-server-nameserver` and `proxy-server-nameserver-policy`. Replacing the source or changing those policies pauses the override. Reverting the change cannot restore approval. Review and save again with the override enabled.

In Global mode, follow `GLOBAL` into nested groups and check the selected members against the live controller. In Rule mode, **Switch parent** optionally selects the child group in the first visible manual parent when choosing a node, provided no manual parent already selects that group.

Enhancements apply the global merge and JavaScript first, then the profile merge and JavaScript. Merges replace arrays. Separate sequence edits modify rules, proxies and groups; dialer chains link hops. The transform protects runtime controls such as the controller secret, listener ports and TUN. Script tests cover memory limits, interruption and access to host facilities. Validate the resulting configuration with Mihomo before relying on it.

### Local port forwarding

JetClash owns the loopback sockets and passes each flow to Mihomo. See [port forwarding](docs/port-forwarding.md) for policy selection and incompatible settings. The `mihomo` tests below cover TCP/UDP rollback, socket release and reuse of a UDP client socket across policies. The `worker_flow` tests cover paused drafts and restore. Run the native UI driver below with `--extended` to exercise the editor and a local echo server. Record results per platform in CI or a separate native run. External routing needs a separate live check.

For hot reloads, the live core reserves new UDP ports before stopping the previous forwarding thread. It retains removed ports until the change commits. Each new thread uses duplicates of the retained sockets, which share receive queues. Preparation drains each active queue to `WouldBlock` after verifying the private listeners. It fails after 4,096 attempts per port or on an unexpected socket error. This boundary covers queued packets; it cannot identify when an in-flight packet was sent. TCP listeners close and rebind to discard queued handshakes. A full core replacement releases both kinds of sockets.

For UDP forwards pinned to individual nodes, check the [transport restrictions](docs/port-forwarding.md#choosing-a-udp-proxy) after enhancements and advanced YAML. With the bundled Mihomo core, a VLESS UDP session over HTTP/2 can open separate streams on first read and write. The reply on the request stream can be lost. Trojan handles `http` and `h2` as ordinary TCP/TLS. Test both directions, stream identity and the selected transport again before relaxing these checks. The native suite exercises rejected profile changes with an existing listener.

On macOS, a dual-stack UDP outbound can share an existing IPv4 port and misdeliver replies. The effective configuration must satisfy the [macOS UDP restrictions](docs/port-forwarding.md#udp-on-macos) before activation. The `mihomo` suite checks direct IPv6 and a pinned local VLESS/TLS node with out-of-order replies, multiple senders and an IPv4 destination that detects accidental direct traffic. `udp_interop` runs a second loopback core for VLESS, VMess and Trojan over TCP/TLS and Shadowsocks with UDP over TCP. It checks both controllers and keeps a UDP socket on the relay port to detect unintended datagrams. Other transports such as WebSocket and gRPC need separate interoperability checks. Review the outbound adapters again when changing Mihomo versions.

Mihomo's loop detector compares a local TCP bridge's source port with UDP ports in use. Before opening a UDP session JetClash checks up to 16 candidate ports for conflicts, releasing the probe socket immediately. Another socket can still open between the check and the dial. JetClash leaves loop detection enabled and never resends the application's datagram.

On macOS each running core records whether a UDP forward has ever been activated. After activation, changes to the compiled profile require a fresh process because a delayed datagram can resolve its policy before a tracker exists. Removing a forward does not clear that history. Listener-only changes can still hot reload with the same underlying profile.

For delayed connections the worker tests hold a local SOCKS handshake or, for UDP on macOS, a VLESS TLS handshake until after pause or reload. Cleanup matches the private listener name, protocol, loopback address and port before deleting a specific connection UUID. The worker retains at most 64 retired batches per process, limits a scan to 64 MiB and 4,096 matches, and retries through a final empty scan. Explicit user preferences for closing connections on a route change apply separately.

### Rule library

The catalog contains **22 sources** for domains, CIDRs and processes. JetClash ships the index. Manually download a list, review the preview, choose a policy and placement, then confirm. A policy can be `DIRECT`, `REJECT` or an existing group. Enabled entries retain their order at the start of the rules or immediately before the first `MATCH` or `FINAL` (at the end if neither exists).

Validated snapshots stay with the profile across subscription refresh and offline backup. JetClash generates local file providers without rewriting the source YAML. The real-core fixture checks provider counts, rollback after a simulated write failure and removal. It uses synthetic entries and makes no claim about the current availability or contents of all 22 public sources.

The [rule library comparison](docs/rule-library.md#compare-connections-before-and-after-a-change) reads active connections through the authenticated controller in Rule mode. It checks baseline targets against the old and proposed lists locally. After apply, reconnect and check new connections against the original snapshot. Record what Mihomo reports separately from list membership: an earlier rule can win. The comparison never replays traffic. Undo requires the open comparison and unchanged routing context.

### Connections and diagnostics

[Create or edit a rule from a connection](docs/network-debugging.md#create-or-edit-a-rule-from-a-connection) uses the row for match values and the active profile for the edit. Review the profile even if the row predates a switch. The editor updates the first matching local condition or prepends a new rule. Connections, Rules and Logs retain separate queries and search options in memory across page changes.

The connection table shows sampled active connections, including available process and endpoint information, matched rules, chains and byte counters. Individual connections or all connections can be closed. **Connection overview** freezes the full active snapshot when opened, independently of table filters. It groups by app, destination host, rule or chain. The copied report contains totals, fixed protocol and rule categories, and numbered group counts and bytes. Group names, addresses, rule payloads and chain labels stay out of the report. The on-screen details can still be sensitive.

Short connections can fall between polls. HTTP request history, per-request status and timing, HAR import and traffic interception are outside this release. Local system information, public IP lookup and media availability checks are separate diagnostics. Live external responses and media access remain unverified.

### Updates and backups

Configuration preflight runs before the pre-change backup. A failed preflight leaves retention untouched; a later runtime failure can leave a valid snapshot. A retry can reuse the latest automatic archive only after a byte-for-byte match. Manual and scheduled backups still create separate archives.

Manual, scheduled, pre-change and WebDAV snapshots clear `network.controller_secret`. Restore and migration keep the current computer's value and check it again at confirmation. Import and export preserve the original archived state. Older backups, profile text, proxy credentials and subscription URLs may contain secrets. The local state file retains any controller credential configured by the user.

In v1.0.6, new installations and missing launch preferences default to checking for stable JetClash releases. Existing values survive. Clash Verge migration disables the check. Test both switches separately and confirm that Mihomo checks stay off by default. **NEW** signals an available release. Choose **Download update** to start a transfer. Check progress, cancellation and the in-app notification after choosing **Download in background**. The updater verifies the [Ed25519 signature and release inventory](packaging/README.md#app-update-signature), native ZIP digest and contents. On Windows, confirm **Show in folder** reveals the saved ZIP without stopping the core or replacing any files.

For supported macOS and Linux packages, only **Install and restart** commits replacement. Verify that pending work, unknown ownership and failed cleanup prevent the handoff. Check that the new process or verified rollback inherits the previous running or stopped state, profile, mode, manual selections and system proxy. The update request travels over private pipes and is bound to the saved state and routing overlay. A changed snapshot must never trigger proxy or TUN activation. Older installers supply only the startup challenge and can still require TUN to be off.

For an active macOS TUN session, verify the original installer against the existing grant. A ready service resumes without prompting. If the new build requires repair, show the existing repair confirmation once. Check both successful authorization and cancellation. Reject stale replies. A missing grant must not authorize TUN or prevent the desktop from opening. Exercise real OS changes only in a disposable environment.

Upgrade from v1.0.3 manually once. Test replacement as a standard user with application data outside the package. Verify that profiles and preferences survive restart and that protected packages, DEB installations and `.portable` layouts require manual installation. Preserve ownership, permissions and portable data. After manually replacing a local macOS build, check the TUN service and authorize a repair if needed.

Ordinary core updates use stable native assets, verify the expected digest, and support switching, rollback and recovery to the bundled core. Offline tests cover selection and rejection paths. A live release download and installation require separate evidence.

Local backups support manual and automatic creation, retention and confirmed restore with a backup of the previous state. Legacy 2.5.3 directory and ZIP imports convert supported profiles and preferences with warnings; conversion itself runs no scripts or downloads. Review skipped settings and paused schedules before activation. Treat archives as sensitive. WebDAV tests use a local server and credential unit tests use a mock. Real WebDAV servers and OS credential stores remain unverified.

## Desktop and system integration

The desktop code handles tray actions, global shortcuts, autostart, single-instance forwarding and deep links. The native UI driver exercises GPUI controls and restart persistence. Tray hosts, login sessions, shortcut conflicts, native window controls and OS URL handlers need their own checks.

On each tray host, switch modes, profiles and nodes and check the menu summaries and current selections. On macOS, open a manual group with the mouse and keyboard. Verify that readings refresh in place, that reopening within 30 seconds reuses fresh results and that **Test latency** forces a refresh. Check native highlighting, checkmarks and width before and after readings arrive. Toggle speed display and check that changing rates leave the menu bar width stable. Try FlyCat, Jet, Paper plane, Paw, Rocket and Cat on light and dark backgrounds. Check that exactly one icon is selected, each uses the same mode colors and the selection survives a restart.

In Overview, check that the runtime clock resets on core restart and the **Public IP** eye button keeps its setting across app restarts. Start with the default lines, switch to bars, and resize the window while all four charts are updating. Downloads and uploads in Live traffic should share a column above and below zero. Check the hover time, gaps after a pause and the saved Overview choice after switching charts in Traffic statistics and restarting.

| Platform | Implemented interfaces | Acceptance boundary |
| --- | --- | --- |
| macOS (Apple Silicon and Intel) | SystemConfiguration proxy and PAC settings, Keychain. On macOS 13+, a protected LaunchDaemon, authenticated XPC and a `utun` device. The optional notarized build uses `SMAppService` registration. | macOS 15 ARM64 VMs exercised the local daemon, XPC, routing, DNS and recovery. Check the packaged app with Gatekeeper, the administrator sheet, background permission revocation, upgrades and a physical uplink. Live proxy/PAC changes and Keychain also need verification. |
| Windows x64 | WinINet LAN proxy and PAC settings, current-user autostart and Windows credential storage. TUN uses UAC, a demand-start LocalSystem service, a local named pipe and Wintun. WinHTTP is outside the adapter. | Server 2025 x64 VMs exercised a restricted client, SCM, Wintun, DNS, strict-route filters, firewall cleanup and recovery. Check the final app on a Windows desktop with UAC, a separate administrator, upgrades and a physical uplink. A saved setting cannot authorize a virtual adapter. |
| Linux x86_64 | GNOME proxy and PAC settings through system Python and GIO, Secret Service, StatusNotifierItem tray. TUN needs a protected system package, systemd, polkit, resolved and Linux 6.5+. | Isolated Ubuntu x86-64 guests exercised administrator approval and denial, the native GPUI window, tray and shortcut, dual-stack routing, DNS and failure recovery. Check GPU driver compatibility and the target desktop separately. The portable ZIP cannot authorize TUN. |

Proxy restoration logic tracks the settings JetClash changed. Test ownership, external changes and crash recovery on a disposable system before accepting takeover. A loopback PAC response alone cannot establish that the desktop uses it.

The desktop and ordinary Mihomo run as the current standard user. The ordinary controller bearer token, proxy listener access and system service authorization are separate. On macOS and Windows, the [JetClash service](crates/tun/src/service/main.rs) starts the bundled Mihomo under its own system account. It validates the effective JSON document, including node credentials, and stages it in a private session directory. It accepts neither a caller-selected executable nor a profile path. The private controller uses a Unix socket or a LocalSystem-only named pipe. The desktop can perform a limited set of controller operations through the service.

The default macOS package uses ad-hoc signatures with Hardened Runtime. The user's trust decision starts with the source of the download. Administrator approval installs a separate root-owned helper, engine and databases. The grant records the requesting user's UID and the approved desktop and helper code hashes. Both XPC peers check the pinned identity. A changed desktop or service requires an explicit repair. `SMAppService.statusForLegacyURL` checks the background permission for the local job. An ordinary Cargo build cannot install it. The Developer ID distribution uses a different service name and has no fallback to local authorization.

Managing the service in Settings leaves TUN off. When the user explicitly requests TUN, a successful install or repair can continue that request. The service checks for conflicts before switching. The replacement starts with TUN disabled. JetClash verifies the controller, listeners and route selections before committing the session, then compares the resulting network state with the requested adapter policy. A lease binds the session to the desktop. Turn TUN off before changing adapters, an ordinary restart or switching core versions. The explicit app update flow above handles a healthy TUN session itself. Linux uses a separate helper that hands a device descriptor to a standard-user core.

On macOS and Windows a missing cleanup receipt blocks startup, automatic retries and service maintenance across launches. **Retry TUN cleanup** requires confirmation against the current settings and core status. The service checks for a surviving child and pending work; a session that could have committed also requires a network audit. A service status of **Ready** does not clear the record. Recovery leaves the core stopped until the user starts it again. Keep the record if verification fails.

The [hosted VM runs and release checklist](packaging/TUN.md) separate service upgrades, adapter and resolver tests, the desktop Worker handoff and default routing. Only `takeover` replaces the VM's default routes and requires a separate opt-in. Set `service_candidate` to exercise the exact service, core and databases from a successful assembly with a dedicated test client. Tests use synthetic destinations, loopback responders and existing runner privileges. They do not exercise the administrator dialog or send application traffic to an external proxy.

The `installed` test verifies two packaged versions on Apple Silicon Macs, Intel Macs and Windows x64, including same-path upgrade, repair and removal. The [native window check](packaging/README.md#native-window-and-single-instance-behavior) exercises single-instance forwarding, ordinary proxy traffic and crash cleanup on an Apple Silicon Mac with Metal or a private Windows desktop. `candidate` uses the original assembled files for the VM checks and records the manifest hash. These tests keep TUN off.

For managed macOS and Windows sessions, the desktop reads file and HTTPS proxy providers from the user cache or an inline fallback. An empty cache without a fallback requires an initial refresh in ordinary mode. Later HTTPS requests use the running mixed listener, same-origin redirects and restricted headers. The desktop validates a complete batch of inline nodes, reloads once and verifies group choices before publishing downloaded caches. File changes are detected by modification time. Limits: 64 dynamic providers, 8 MiB per input and a 32 MiB aggregate budget. Encrypted sources, named download proxies, external key files and expression-based overrides are unsupported in this mode. Approved rule-library snapshots are inlined; separate HTTPS rule providers can use the core’s private cache.

The Linux network tests used synthetic destinations on a closed virtual link. The GUI tests used X11 and a GNOME authentication agent. In-process software rendering with anonymous executable mappings prevented activation; the same session could still revoke access. A separate renderer using Mesa Venus allowed the full workflow to run. These tests do not establish general hardware, desktop or distribution support.

## Reproduce offline

Run from the project root in a disposable environment with outbound access blocked and loopback enabled. Use Rust 1.100 or a compatible newer toolchain, the platform build dependencies and a populated Cargo cache including pinned dependencies. `--offline` restricts Cargo's dependency access only. Use a clean build directory and no personal profiles or credentials. Stop if dependencies or assets are missing.

### 1. Fixtures without a running core

```sh
cargo test --locked --offline --test parity --test core_updates
cargo test --locked --offline --lib rules::tests::
cargo test --locked --offline --bin jetclash overview::tests::
```

These select recorded display and ordering cases, core selection safeguards, rule validation and snapshot report tests. Leave ignored tests disabled here. Check that every filter actually ran tests.

### 2. Real core on loopback

Pre-stage the verified native `mihomo` executable (`mihomo.exe` on Windows), `Country.mmdb`, `geoip.dat` and `geosite.dat` in `engines/` using `scripts/prepare-engines.py` to reproduce the recorded baseline. Run the following targets individually:

```sh
cargo test --locked --offline --test mihomo -- --ignored --test-threads=1
cargo test --locked --offline --lib rules::tests::library_real_core_preserves_last_known_good_rules_on_failure -- --ignored --exact
cargo test --locked --offline --test worker_flow -- --ignored --test-threads=1
```

These tests launch real child processes with temporary state. Local listeners and synthetic profiles exercise forwarding, reload, rule recovery, subscription responses and restore. The worker's stale TUN confirmation case must fail before any service call. These commands do not authorize system proxy changes, TUN or service installation. Avoid a blanket `--ignored` run: other targets include public network checks.

### 3. Native UI with synthetic data

Use a graphical session, Python 3 and the same local engine assets. The driver expects the default debug output directory.

```sh
cargo build --locked --offline --features ui-driver
python3 scripts/verify-ui.py --lang en
python3 scripts/verify-ui.py --lang zh-CN --narrow --extended
python3 scripts/verify-rule-impact.py --lang en
python3 scripts/verify-tun-ui.py --all
```

The extended UI run checks IP flags and privacy using a reserved address in a debug-only fixture. Six local HTTP endpoints exercise complete and partial site results through the bundled core. No public IP provider or public test site is contacted.

`verify-rule-impact.py` uses a disposable core and synthetic lists to compare real loopback connections before and after apply. It checks that unauthenticated controller reads fail. This check covers neither proxy listener access nor privileged service authorization.

On macOS, `verify-tun-ui.py --all` covers 13 languages using in-memory service replies. Update cases cover repair, cancellation, a ready service and a missing service. The interrupted-session case starts a real Worker with a malformed recovery record in a temporary store. It checks the recovery prompts, cancellation, hidden-window handling and the absence of startup and maintenance actions. The driver cannot register a daemon, authorize an account or create a device.

On macOS, `python3 scripts/verify-update-launch.py` exercises the real startup path after a debug build. It confines IP traffic to loopback and counts release-host connections through a disposable Mihomo proxy. The local fixture stops at the TLS handshake. Run it separately from the UI driver, which skips startup requests.

`verify-ui.py` starts the native debug application with a temporary `JETCLASH_HOME`, local subscription and echo servers, and simulated update checks. A disposable socket reserves a random loopback port for the first launch to test conflict handling. The driver reopens the app to check saved preferences. Screenshots remain in `target/ui/en/` after temporary state is removed. Add `--narrow` or `--themes` for extra coverage. `--extended` exercises the offline rule preview, profile selection, quick switching, dashboard cards, settings dialogs and connection overview. The captured surface excludes the desktop compositor and native titlebar controls.

On macOS, `python3 scripts/verify-lite.py --seconds 15` compares the same debug process with 20,000 synthetic domain rules before, during and after an in-process simulation of hidden lightweight mode. It checks that the first and last rules and the active group return. CPU and RSS measurements exclude Mihomo and depend on the allocator and other system activity.

### 4. Connection load and processing time

```sh
cargo test --locked --offline --release --test loopback_load -- --ignored --exact subscription_and_connection_churn --nocapture --test-threads=1
```

This runs the release-mode worker with 1,024 synthetic nodes, 4,098 rules and nine waves of 64 local connections. It checks the 500-row closed history, listener shutdown and saved profile. The [connection microbenchmarks](docs/PERF-METRICS.md) time the in-memory processing separately. Neither workload measures desktop frame latency or system-wide routing throughput.

## Licensing

JetClash is distributed under [GPL-3.0-only](LICENSE). Preserve existing contributor attributions, copyright notices and license terms in source and distributions. Mihomo, GeoData and third-party rule lists retain their respective licenses. The catalog identifies MetaCubeX, Loyalsoldier, HaGeZi and gaoyifan and links to the publishers' terms. Review those terms before redistributing downloaded data.
