# <img src="docs/jetclash.png" width="40" alt=""> JetClash

English · [简体中文](README.zh-CN.md) · [Website](https://ultimatevegance.github.io/jetclash/) · [Release notes](docs/releases/v0.0.1.md)

JetClash is a standalone desktop proxy client built with Rust and GPUI. Manage Mihomo profiles and switch proxies. Before updating a rule set, see which active destinations enter or leave the list. Afterward, check which rule and proxy chain new connections use.

![JetClash Overview on macOS in dark mode, with live download and upload charts, proxy controls and the active profile](docs/overview-en.png)

## Download and install

Choose one package from [JetClash v0.0.1](https://github.com/ultimatevegance/jetclash/releases/tag/v0.0.1). Each includes stable [Mihomo v1.19.35](https://github.com/MetaCubeX/mihomo/releases/tag/v1.19.35). All x86_64 packages require a CPU that supports **x86-64-v2**.

| Platform | Release assets |
| --- | --- |
| macOS · Apple Silicon | `JetClash-macos-arm64.dmg` or `JetClash-macos-arm64.zip` |
| macOS · Intel | `JetClash-macos-x86_64.dmg` or `JetClash-macos-x86_64.zip` |
| Windows · x86_64 | `JetClash-windows-x86_64.zip` |
| Linux · x86_64 | `JetClash-linux-x86_64.zip` |

**Verify before opening.** Download `SHA256SUMS.txt` from the same release. Run the command for your platform in the download directory, substituting the exact filename. Stop if the SHA-256 digest differs from the matching entry.

```sh
# macOS
shasum -a 256 JetClash-macos-arm64.dmg
# Windows PowerShell
Get-FileHash .\JetClash-windows-x86_64.zip -Algorithm SHA256
# Linux
sha256sum JetClash-linux-x86_64.zip
```

- **macOS:** Open the DMG or extract the ZIP, then drag `JetClash.app` to Applications. Both native builds are ad-hoc signed and lack Apple notarization. If Gatekeeper blocks the app, leave security protections in place.
- **Windows:** JetClash requires the Microsoft Visual C++ v14 Redistributable (x64). If it’s missing or outdated, [install the latest x64 version from Microsoft](https://learn.microsoft.com/en-us/cpp/windows/latest-supported-vc-redist). Extract the entire ZIP and run `jetclash.exe` inside the extracted folder.
- **Linux:** The ZIP requires glibc 2.38 or later (check with `getconf GNU_LIBC_VERSION`). On Ubuntu, the XCB and XKB runtime packages include `libxcb1`, `libxkbcommon0` and `libxkbcommon-x11-0`. Extract the entire ZIP with executable permissions intact and run `./jetclash` inside the extracted folder.
  - System proxy integration requires GNOME or GNOME Classic, the desktop D-Bus session, writable dconf proxy settings and `/usr/bin/python3` with PyGObject and GIO. On other desktops, use the local address below.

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
- **Service and TUN:** Use the local core with TUN off. The macOS local core cannot enable TUN. TUN requires system privileges. Actual routing and DNS behavior remain unverified on all platforms.
  - JetClash does not install, repair or remove privileged services. No service distribution has been validated for JetClash. Exclusive sessions on macOS and Linux are experimental and unverified. Even a failed start can stop another app’s core and clear its system proxy.
  - Windows supports manual service protocol checks only. On macOS and Linux the check first verifies the [protected core installation](crates/service/README.md#packaging). A compatible reply does not establish that the service can start a trusted core or route traffic.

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

JetClash is licensed under [GPL-3.0-only](LICENSE). The release includes `JetClash-engine-sources.tar.gz` for Mihomo. See [third-party notices](packaging/NOTICES.md) for source and redistribution terms.

- **GeoIP:** [IP Geolocation by DB-IP](https://db-ip.com), Country Lite ([CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)). [v2fly/geoip 202612050636](https://github.com/v2fly/geoip/releases/tag/202612050636) added PRIVATE and TEST ranges. JetClash converts `geoip.dat` to `Country.mmdb`. Both distributed files are under [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/).
- **GeoSite:** Unmodified `geosite.dat` from [MetaCubeX/meta-rules-dat, 2026-12-19](https://github.com/MetaCubeX/meta-rules-dat/tree/3fb74e1cd36cfcd3aa11a01ba60a6533899a20c8). The generator uses GPLv3; individual data sources may carry additional terms.
