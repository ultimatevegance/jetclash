# <img src="docs/jetclash.png" width="40" alt=""> JetClash

English · [简体中文](README.zh-CN.md) · [Website](https://ultimatevegance.github.io/jetclash/) · [Releases](https://github.com/ultimatevegance/jetclash/releases/latest)

JetClash is a native desktop proxy client built with Rust, GPUI, and a bundled stable [Mihomo](https://github.com/MetaCubeX/mihomo) core. Manage subscriptions and profiles, switch proxies in collapsible group cards, preview rule-list impact before updating, and inspect live routes and diagnostics.

![JetClash Overview on macOS in dark mode, with live download and upload charts, proxy controls and the active profile](docs/overview-en.png)

## Downloads

Download JetClash for **macOS (Apple Silicon)**, **Windows x64**, and **Linux x86_64 (DEB & ZIP)** from [GitHub Releases](https://github.com/ultimatevegance/jetclash/releases/latest) or the [official website](https://ultimatevegance.github.io/jetclash/). For an Intel Mac, choose the separate [Intel DMG or ZIP](https://github.com/ultimatevegance/jetclash/releases/tag/v1.0.7-intel). Intel Macs, Windows and Linux require an `x86-64-v2` CPU.

Verify the source and compare the package SHA-256 with `SHA256SUMS.txt` from the same release page. Starting with [v1.0.4](docs/releases/v1.0.4.md), releases include a separate [Ed25519 signature](packaging/README.md#app-update-signature) (`SHA256SUMS.txt.sig`).

**Upgrading from v1.0.3?** Install the new version manually once. Back up your data, turn off TUN and quit JetClash before replacing the package. Continue to update protected installations, DEB packages and `.portable` setups manually. Use the system package manager for DEB upgrades. Keep `.portable` and `JetClashData` together and preserve both. Never relax directory permissions or run the desktop as administrator to update.

### In-app updates

Click the JetClash logo at the bottom of the sidebar to check for a stable release. A red **NEW** appears next to the version when one is available. Choose **Download update** to see progress, cancel, or continue in the background. Checking alone never downloads or installs a package or runs network diagnostics.

**[JetClash v1.0.7](docs/releases/v1.0.7.md)** includes [Mihomo v1.19.36](https://github.com/MetaCubeX/mihomo/releases/tag/v1.19.36). In regular proxy mode, JetClash keeps any newer stable core you have selected. The TUN service on macOS and Windows uses the bundled core.

New installations and existing configurations without a saved preference check for stable JetClash releases in the background by default. Saved choices are preserved. Migration from Clash Verge leaves the check off. If v1.0.5 saved the previous default of off, enable **Settings → General → Check for JetClash updates on launch**. Mihomo checks have their own switch.

JetClash verifies the signed manifest, package digest and ZIP contents. On Windows, choose **Show in folder** to locate the ZIP in Downloads, then quit JetClash and install it manually. Supported macOS and Linux installations offer **Install and restart**. If JetClash directs you to the release page, follow the manual steps above.

**For in-app updates started in v1.0.6 or later**, finish pending tasks and choose **Install and restart**. You can leave a healthy TUN session on. Connections may pause briefly. JetClash keeps your profile, mode and manual node selections and restores the previous core, system proxy and TUN states. If an active TUN session needs service repair, JetClash asks once. Approve the repair to resume TUN or cancel to leave it off. Ordinary launches still leave TUN off. An update started in v1.0.4 or v1.0.5 can still require you to turn off TUN first.

Developers can also [build from source](#build-from-source) with the pinned stable Mihomo core and GeoData. Keep TUN off in unsigned development builds.

## First connection

1. In **Profiles**, import a trusted subscription URL, node URI list, or local Mihomo YAML file and select the profile.
2. In **Overview**, choose **Start core** if Mihomo is stopped. Open **Proxies** and select a node in any manual group.
3. Click the `127.0.0.1:port` address at the bottom of **Overview** to copy your HTTP/SOCKS5 proxy endpoint, or enable **System proxy** on supported desktops.
4. Open a site, then inspect **Connections** for the matched rule and proxy chain. To verify current OS settings, open **Settings → Network → Inspect system proxy**.

| Profiles | Proxies | Connections |
| --- | --- | --- |
| ![Profile management](site/assets/shots/profiles-light-en.webp) | ![Proxy groups](site/assets/shots/proxies-dark-en.webp) | ![Active connections](site/assets/shots/connections-light-en.webp) |

Screenshots show the native app with synthetic data.

**Refresh subscriptions** — The active remote subscription is pinned by default. Turn pinning off in the list’s **…** menu to return to your manual order. After a search, the toolbar refreshes only matching subscriptions. You can retry just the failed items or choose a route for a single retry.

**Share a subscription by QR code** — In **Profiles**, click **…** on a remote subscription, then choose **Share subscription → Show QR code** in the bottom panel. The code is generated locally and contains the entire subscription URL. Only show it to people you trust. Local YAML profiles and individual proxy nodes have no sharing action.

### Routing, UI, and diagnostics

- **Proxies:** Browse groups in collapsible accordion cards or split view, sort by default/name/latency, favorite nodes, filter by search, and run concurrent delay tests with automatic single retry on transient timeout. In Rule mode, **Switch parent** can also align the manual parent group when selecting a node.
- **Profiles & Enhancements:** Track subscription quota with color-coded usage bars (`< 60%` green, `60%–85%` amber, `>= 85%` red), schedule automatic refreshes, and layer global or per-profile YAML merges, JavaScript transforms, rule/proxy sequence edits, and dialer chains without modifying original YAML.
- **[DNS overrides](docs/dns.md):** In **Settings → Network → DNS override**, customize DNS per profile. Leave fields blank to inherit settings. If the subscription source or provider resolver policies change, review the paused override and save with the switch on to re-approve it.
- **[Rule library](docs/rule-library.md):** Download and preview 22 curated lists from MetaCubeX, Loyalsoldier, HaGeZi, and gaoyifan. Choose a policy and position, then confirm. Updates are manual and the original YAML stays untouched.
- **Compare connections:** In Rule mode, select **Compare connections** before applying a rule list. Keep the view open, reconnect to the target, then select **Check new connections** to compare matched rules and proxy chains side by side.
- **[Connections](docs/network-debugging.md):** Inspect active flows, freeze anonymous summaries, or create/edit a local rule for the **active profile** directly from a row. Connections, Rules, and Logs each preserve their own search filters across page switches.
- **Overview cards** — Use the layout button in **Overview** to show **Public IP**, **Sites** or **System information**. The IP card shows the country flag beside the location, followed by the network and ASN. Sites shows the success count, average latency and individual readings. Hover for the full results. System information includes the active route, core and listening port. Open **Diagnostics** for more tests.
- **Overview privacy and uptime** — The clock shows how long the current core has been running. The eye button hides the IP, location and network details across Overview, Diagnostics and history. JetClash remembers this choice across restarts.
- **Diagnostics** — Media unlock distinguishes service access from region-only checks. Sites shows the reachable count, average and range over successful measurements. Select **Issues only** to see restrictions and failures. Click a result for its route and time.
- **[AI environment](docs/releases/v1.0.5.md)** — Open **Diagnostics → AI environment**. Choose a test route and run all checks, a single service or one row. Compare Claude and ChatGPT across the web, sign-in and anonymous API endpoints. Click a reading to see the destination, time and troubleshooting guidance. The API can return 401 over a working connection. JetClash does not sign in, supply keys or test model access.
- **IP health score** — A fuller ring means lower network risk. JetClash subtracts the [IPQuery risk score](https://ipquery.io/glossary/risk-score) from 100. A risk score of 0 gives a health score of 100. A dash (—) means no score is available. Click the ring to see the original score and flags for hosting, VPN, proxy, Tor and mobile networks. The score cannot predict account restrictions. [GeoJS](https://www.geojs.io/docs/general/) reports regions over IPv4 and IPv6. Split routes can produce different exits. **Copy redacted report** keeps the health score, flags and response timings while omitting addresses, locations, network owners and node names.
- **Last test** — JetClash restores the last completed IP, AI service, media, site and proxy node results for matching configurations and targets. A retest keeps the previous reading visible until the new result arrives. A clock beside a delay or an asterisk in the tray marks a restored value. Hover over the reading in Overview or Proxies for the time. Restoring results neither starts a probe nor suppresses scheduled checks.
- **Local storage** — `diagnostics-v1.json` and `latency-v1.json` live in the app data directory, outside configuration backups. The eye button controls visibility. The public IP, location and network details remain in plain text on this device. History shows up to 200 entries and restores only the latest results on restart. To delete saved diagnostics and node delays together, choose **Diagnostics → History → Clear test results** and confirm.
- **Overview charts:** Use the line and bar buttons at the top of Overview to switch all four charts. Lines are the default. In the live traffic bar chart, downloads extend above the center line and uploads below it. Hover over a column to see both rates at the same time. JetClash saves this choice separately from Traffic statistics.
- **Traffic statistics:** Choose 5 minutes, 1 hour, 6 hours or 24 hours. Follow transfer rates on a line chart, hover over a bar to inspect one interval, or compare shares in the ring chart. Group traffic by app, destination, proxy chain or protocol. Search the breakdown, sort by total, download or upload, and select a result to see related connections. Percentages refer to all observed bytes in the selected range, even during a search. Short connections, missing labels and entries outside the top ten can contribute to **Other or unidentified**.
- **Sampling and privacy:** Charts keep updating while the window is visible, even when another app has focus. Averages use only observed intervals. Usage and labels, including destination hosts, stay in memory for up to 24 hours. Clear them from Traffic statistics, clear connection history or quit the app.
- **Menu bar and tray** — New installs show mode, profile and proxy groups in the main menu. Upgrades keep your layout. Find additional commands under **More actions**.
  - **macOS** — Native checkmarks indicate System Proxy, TUN, the menu bar speed display and the selected node. The main menu lists each group’s selection and latency. Leave a manual group open briefly to test visible nodes. JetClash reuses readings from the same test URL for 30 seconds. Choose **Test latency** for a fresh test. Neither action switches nodes. Hover over **Show JetClash** to see core status and uptime.
  - **Windows and Linux:** Native checkmarks show which options are on. Enable the speed display to see the current rates in the tray tooltip on supported desktops.
- **Tray icon** — In **Settings → Desktop**, choose FlyCat (the default), Jet, Paper plane, Paw, Rocket or Cat. The dot is blue for Rule, purple for Global and green for Direct. A solid dot means System proxy or TUN is on. A ring means only the core is running. An orange dash means the core has stopped, and a red exclamation mark signals a problem. On macOS, the mode name is off by default. You can show the name and transfer rates independently.
  - On macOS, **Show JetClash in the Dock** is on by default. When you turn it off, **Show JetClash** remains available in the menu bar even if you removed it from your custom menu.
- **Localization & Themes:** 13 interface languages (including full Arabic/Persian RTL support) and 9 built-in color themes with light, dark, and system appearance modes.
- **About & Updates:** Click the JetClash logo at the bottom of the sidebar to inspect app and core versions, view release notes, or check for app and core updates.

### Local access and system privileges

- **[Port forwarding](docs/port-forwarding.md):** In **Settings → Network → Port forwarding**, add TCP or UDP forwards to a fixed host and port. New and restored entries start paused. Review the target before enabling: any local process can use the listener on `127.0.0.1`. Check [UDP transport compatibility](docs/port-forwarding.md#choosing-a-udp-proxy) when pinning a node. [UDP on macOS](docs/port-forwarding.md#udp-on-macos) requires a supported proxy over TCP or a direct native IPv6 address.
- **Backups:** Local and WebDAV archives omit the local controller secret; restoring keeps the current computer’s secret. Keep archives private as they still contain subscription links, proxy credentials, and original YAML.
- **Access:** The controller secret authenticates Mihomo API calls. It does not restrict access to the proxy listener or local forwards.
- **System Proxy and TUN** — Run JetClash as a standard user. At startup JetClash checks for an interrupted system proxy session. When you enable **System proxy**, it can replace stale, unauthenticated loopback entries without a trip to OS settings. It preserves other active proxies.
  - On macOS and Windows, approve service installation or repair when prompted. Once ready, enable TUN from **Overview**, the tray or a shortcut. During a session the service runs the bundled Mihomo core with system privileges. Stopping the core ends the session.
  - On macOS a verified TUN session can wait up to 90 seconds for the upstream DNS resolver to return after a brief outage, network change or wake. If the tunnel, routes or DNS cannot be verified, JetClash ends the session.
  - **Settings → Network → JetClash TUN service → Check** provides setup, repair, and removal actions. Authorization stays in place until revoked, and restarting the core leaves TUN off until requested.
  - JetClash shows when TUN is switching. Existing connections may pause briefly while the system changes routes and DNS.
  - **TUN status unknown:** Choose **Retry TUN cleanup** in Overview or the tray to verify cleanup before resuming ordinary proxy mode.
  - **Profiles:** Use trusted profiles. For file or HTTPS proxy providers, refresh the cache in ordinary proxy mode first. JetClash validates nodes and strips harmless third-party client metadata before handing the compiled document to the service.
  - **macOS 13+** Place the app at `/Applications/JetClash.app`. Default builds are locally (ad-hoc) signed without Apple notarization. Verify the download source and `SHA256SUMS.txt`, confirm first launch in **Privacy & Security**, approve service installation separately, and allow background operation in **Login Items** if prompted. After a manual replacement, choose **Check** and, if needed, **Repair service** to authorize the new build.
  - **Windows x64:** The [Setup installer](packaging/README.md#windows-setup) places JetClash in `%ProgramFiles%\JetClash`. For the v1.0.7 ZIP, copy the full verified package to this protected directory manually. Start JetClash as a regular user. Approve TUN separately through UAC and uninstall the service before removing the app.
  - **Linux x86_64:** Install `JetClash-v<version>-linux-amd64.deb` for `systemd` + `polkit` TUN support (the portable ZIP supports ordinary proxy mode).
  - **Validation:** See [platform implementation notes](PORTING.md#desktop-and-system-integration) and the [TUN validation checklist](packaging/TUN.md).

## Build from source

Use Rust 1.100+, Python 3.11+, and the [native dependencies](.github/workflows/ci.yml) for the target OS and CPU. Run the commands from the repository root.

**macOS (Apple Silicon or Intel)** — Use native arm64 or x86_64 Python and Rust with Xcode’s Metal tools. Packaging uses the checked-in JetClash icon. Before testing or building, run `python3 scripts/ci-native.py mac-headers` to fetch dependencies and link the GPUI shader headers in Cargo’s cache.

**All platforms** (on Windows, use `py -3` for `python3`):

```sh
python3 scripts/prepare-engines.py
python3 scripts/prepare-engines.py --verify
cargo test --locked --all-features
python3 scripts/package-jetclash.py
python3 scripts/verify-package.py
```

Preparation downloads pinned files. Packaging writes to `dist/`. On macOS, run `python3 scripts/package-dmg.py` after verification to create a DMG. See [engine preparation](engines/README.md) and [packaging](packaging/README.md).

Check restoration, retesting and clearing in temporary profiles. The public IP, AI and media checks use offline fixtures. Site and proxy delays use loopback servers.

```sh
cargo build --locked --features ui-driver
python3 scripts/verify-ui.py --diagnostics-only --lang en
python3 scripts/verify-ui.py --ai-only --lang en
python3 scripts/verify-latency.py
```

## License and data

JetClash is licensed under [GPL-3.0-only](LICENSE). See [third-party notices](packaging/NOTICES.md) for Mihomo sources and redistribution terms.

- **GeoIP:** [IP Geolocation by DB-IP](https://db-ip.com), Country Lite ([CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)). [v2fly/geoip 202612050636](https://github.com/v2fly/geoip/releases/tag/202612050636) added PRIVATE and TEST ranges. JetClash converts `geoip.dat` to `Country.mmdb`. Both distributed files are under [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/).
- **GeoSite:** Unmodified `geosite.dat` from [MetaCubeX/meta-rules-dat, 2026-12-19](https://github.com/MetaCubeX/meta-rules-dat/tree/3fb74e1cd36cfcd3aa11a01ba60a6533899a20c8). The generator uses GPLv3; individual data sources may carry additional terms.
