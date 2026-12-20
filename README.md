# <img src="docs/jetclash.png" width="40" alt=""> JetClash

English · [简体中文](README.zh-CN.md) · [Website](https://ultimatevegance.github.io/jetclash/)

JetClash is a standalone desktop proxy client built with Rust and GPUI. Manage Mihomo profiles and switch proxies. Before updating a rule set, see which active destinations enter or leave the list. Afterward, check which rule and proxy chain new connections use.

![JetClash Overview on macOS in dark mode, with live download and upload charts, proxy controls and the active profile](docs/overview-en.png)

## Release status

**Downloads are paused.** We withdrew the previous build because TUN setup was incomplete. Isolated macOS and Windows Server tests now cover service upgrades, routing, DNS and crash recovery. The packaged app still needs interactive approval, cancellation, upgrade and network recovery checks on both desktop platforms.

Developers can [build from source](#build-from-source) with stable [Mihomo v1.19.35](https://github.com/MetaCubeX/mihomo/releases/tag/v1.19.35). Keep TUN off in development builds.

## First connection

1. In **Profiles**, import a trusted subscription URL or local Mihomo YAML file and select the profile.
2. In **Overview**, choose **Start core** if Mihomo is stopped. Open **Proxies** and select a node in a manual group.
3. Click the `127.0.0.1:port` address at the bottom of **Overview** and use it as your app’s HTTP or SOCKS5 proxy. The port can change at startup. Alternatively, on supported desktops, enable **System proxy** for apps that follow system settings.
4. Open a site in that app, then check **Connections** for the matched rule and proxy chain. To see the current OS settings, select **Settings → Network → Inspect system proxy**.

| Profiles | Proxies | Connections |
| --- | --- | --- |
| ![Profile management](site/assets/shots/profiles-light-en.webp) | ![Proxy groups](site/assets/shots/proxies-dark-en.webp) | ![Active connections](site/assets/shots/connections-light-en.webp) |

Screenshots show the native app with synthetic data.

### Routing and diagnostics

- **Proxies:** Choose a member of `GLOBAL` or follow nested groups. In Rule mode, **Switch parent** can also select the child group in a manual parent when you choose a node.
- **[DNS overrides](docs/dns.md):** In **Settings → Network → DNS override**, edit the active profile. Leave fields blank to inherit settings. If the subscription source or provider’s resolver policies change, review the paused override and save it with the switch on to approve it again.
- **[Rule library](docs/rule-library.md):** Download and preview one of 22 lists from MetaCubeX, Loyalsoldier, HaGeZi and gaoyifan. Choose a policy and position, then confirm. Updates are manual. The original YAML stays unchanged.
- **Compare connections:** In Rule mode, select **Compare connections** before applying a list. Keep the view open, reconnect to the same destination, then select **Check new connections**. List membership alone cannot tell you which rule won.
- **[Connections](docs/network-debugging.md):** Inspect snapshots and anonymous summaries, or create or edit a local rule for the **active profile** from a row. Sampling can miss short connections. One connection can carry multiple requests. HAR import and request-level debugging are proposals.
- **Search:** Connections, Rules and Logs each retain their own search in memory as you switch pages.
- **Overview:** In **Settings → Appearance → Overview and sidebar layout**, enable Public IP, Sites or System information. These cards start hidden. Showing them makes no network requests. Select a card to run a check or review the route in Diagnostics.
- **About and updates:** Select the JetClash logo at the bottom of the sidebar to see the app and core versions, read release notes or check for updates.

### Local access and system privileges

- **[Port forwarding](docs/port-forwarding.md):** In **Settings → Network → Port forwarding**, add a TCP or UDP forward to a fixed host and port. New and restored entries start paused. Review the target before enabling: any local process can use the listener on `127.0.0.1`. Check [UDP transport compatibility](docs/port-forwarding.md#choosing-a-udp-proxy) when selecting a node. [UDP on macOS](docs/port-forwarding.md#udp-on-macos) requires a supported proxy over TCP or a direct native IPv6 address.
- **Backups:** New local and WebDAV archives omit the app’s controller secret. Restoring keeps the current computer’s secret. Keep archives private: they still contain subscription links, proxy credentials and original YAML.
- **Access:** The controller secret authenticates Mihomo API calls. It does not restrict access to the proxy listener or local forwards.
- **TUN (pending desktop acceptance):** Run JetClash as a standard user. Approve installation of the JetClash service, then confirm routing separately from **Overview**, the tray or a shortcut. During a TUN session on macOS and Windows, the service runs the bundled Mihomo with system privileges. The adapter, routes and DNS can affect other users of the computer.
  - **Settings → Network → JetClash TUN service → Check** shows available setup, repair or removal actions. Stopping the core ends the session. Authorization stays in place until revoked. Starting the core again leaves TUN off.
  - **TUN status unknown:** Choose **Retry TUN cleanup** in Overview or the tray. A ready service alone cannot confirm cleanup. After recovery, choose **Start core** to resume ordinary proxy mode. If the warning persists, keep the app and recovery record in place and check the system proxy, routes and DNS before updating or removing JetClash.
  - **Profiles:** Use trusted profiles. For a file or HTTPS proxy provider, refresh the cache in ordinary proxy mode first. JetClash checks the nodes before handing them to the service. Encrypted providers and providers with a separate download proxy need ordinary mode.
  - **macOS 13+:** Place the app at `/Applications/JetClash.app`. The default build is locally signed without Apple notarization. Check the download source and checksum before confirming the first launch in **Privacy & Security**. Approve service installation separately and allow background operation in **Login Items** if prompted. After replacing the app, use **Repair service** to authorize the new build.
  - **Windows x64:** Copy the full verified package into a protected `%ProgramFiles%\JetClash` folder. Approve the service through UAC. Uninstall the service before removing the app.
  - **Validation:** See [what the virtual machines tested](PORTING.md#desktop-and-system-integration) and the [release checklist](packaging/TUN.md).

## Build from source

Use Rust 1.100+, Python 3.11+, and the [native dependencies](.github/workflows/ci.yml) for the target OS and CPU. Run the commands from the repository root.

**macOS only:** Use native Python and Rust with Xcode’s Metal tools. Packaging uses the checked-in JetClash icon. Before testing or building, run `python3 scripts/ci-native.py mac-headers` to fetch dependencies and link the GPUI shader headers in Cargo’s cache.

**All platforms** (on Windows, use `py -3` for `python3`):

```sh
python3 scripts/prepare-engines.py
python3 scripts/prepare-engines.py --verify
cargo test --locked --all-features
python3 scripts/package-jetclash.py
python3 scripts/verify-package.py
```

Preparation downloads pinned files. Packaging writes to `dist/`. On macOS, run `python3 scripts/package-dmg.py` after verification to create a DMG. See [engine preparation](engines/README.md) and [packaging](packaging/README.md).

## License and data

JetClash is licensed under [GPL-3.0-only](LICENSE). See [third-party notices](packaging/NOTICES.md) for Mihomo sources and redistribution terms.

- **GeoIP:** [IP Geolocation by DB-IP](https://db-ip.com), Country Lite ([CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)). [v2fly/geoip 202612050636](https://github.com/v2fly/geoip/releases/tag/202612050636) added PRIVATE and TEST ranges. JetClash converts `geoip.dat` to `Country.mmdb`. Both distributed files are under [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/).
- **GeoSite:** Unmodified `geosite.dat` from [MetaCubeX/meta-rules-dat, 2026-12-19](https://github.com/MetaCubeX/meta-rules-dat/tree/3fb74e1cd36cfcd3aa11a01ba60a6533899a20c8). The generator uses GPLv3; individual data sources may carry additional terms.
