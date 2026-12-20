# <img src="docs/jetclash.png" width="40" alt=""> JetClash

[English](README.md) · 简体中文 · [官网](https://ultimatevegance.github.io/jetclash/) · [发布说明（英文）](docs/releases/v0.0.1.md)

JetClash 是用 Rust 和 GPUI 开发的独立桌面代理客户端。你可以管理 Mihomo 配置、切换代理节点。更新规则集前，先看当前连接的哪些目标会被加入或移出名单；更新后，再用新连接核对命中的规则和经过的代理链。

![JetClash 的 macOS 深色概览窗口，展示实时下载与上传曲线、代理控制和当前订阅](docs/overview-zh.png)

## 下载与安装

从 [JetClash v0.0.1 发布页](https://github.com/ultimatevegance/jetclash/releases/tag/v0.0.1) 选择一个适合本机的安装包。各平台均内置稳定版 [Mihomo v1.19.35](https://github.com/MetaCubeX/mihomo/releases/tag/v1.19.35)。所有 x86_64 版本均要求处理器支持 **x86-64-v2**。

| 平台 | 发布文件 |
| --- | --- |
| macOS · Apple Silicon | `JetClash-macos-arm64.dmg` 或 `JetClash-macos-arm64.zip` |
| macOS · Intel | `JetClash-macos-x86_64.dmg` 或 `JetClash-macos-x86_64.zip` |
| Windows · x86_64 | `JetClash-windows-x86_64.zip` |
| Linux · x86_64 | `JetClash-linux-x86_64.zip` |

**打开前请先校验。** 从同一发布页下载 `SHA256SUMS.txt`。在下载目录中运行对应平台的命令，将示例文件名替换为实际文件名。将输出的 SHA-256 值与清单中同名文件的记录比对，若不一致，请停止安装。

```sh
# macOS
shasum -a 256 JetClash-macos-arm64.dmg
# Windows PowerShell
Get-FileHash .\JetClash-windows-x86_64.zip -Algorithm SHA256
# Linux
sha256sum JetClash-linux-x86_64.zip
```

- **macOS：** 打开 DMG 或解压 ZIP，将 `JetClash.app` 拖入“应用程序”。两个架构均为原生构建，采用临时签名（ad-hoc），未经 Apple 公证。若 Gatekeeper 阻止打开，请保留系统安全保护，不要绕过检查。
- **Windows：** JetClash 需要 Microsoft Visual C++ v14 可再发行程序包（x64）。若未安装或版本过旧，请[从微软官网下载并安装最新的 x64 版本](https://learn.microsoft.com/zh-cn/cpp/windows/latest-supported-vc-redist)。完整解压 ZIP，在解压后的文件夹中运行 `jetclash.exe`。
- **Linux：** ZIP 版需要 glibc 2.38 或更高版本（可运行 `getconf GNU_LIBC_VERSION` 查看版本）。在 Ubuntu 上，所需的 XCB 和 XKB 运行库包括 `libxcb1`、`libxkbcommon0` 和 `libxkbcommon-x11-0`。完整解压 ZIP 并保留可执行权限，在解压后的目录中运行 `./jetclash`。
  - 系统代理功能需要 GNOME 或 GNOME Classic 桌面、D-Bus 会话总线、可写的 dconf 代理设置，以及支持 PyGObject 和 GIO 的 `/usr/bin/python3`。其他桌面请按下方步骤手动设置本地代理。

## 首次连接

1. 在 **订阅管理** 中导入可信的订阅地址或本地 Mihomo YAML 文件，选中要使用的配置。
2. 如果 Mihomo 尚未运行，在 **概览** 中点击 **启动内核**。打开 **代理节点**，在可手动选择的代理组中选一个节点。
3. 点击 **概览** 底部的 `127.0.0.1:端口` 复制地址，在应用中将它设为 HTTP 或 SOCKS5 代理。每次启动时端口可能变化。如果桌面和应用都支持系统代理，也可以直接开启 **系统代理**。
4. 用该应用访问网站，再到 **连接** 页面查看命中的规则和代理链。要核对操作系统的当前设置，请前往 **设置 → 网络与代理 → 检查系统代理状态**。

| 订阅管理 | 代理节点 | 连接 |
| --- | --- | --- |
| ![管理配置](site/assets/shots/profiles-light-zh.webp) | ![选择代理组与节点](site/assets/shots/proxies-dark-zh.webp) | ![查看活动连接](site/assets/shots/connections-light-zh.webp) |

截图来自原生应用，使用合成数据。

### 路由与诊断

- **代理节点：** 可选择 `GLOBAL` 的成员，也可逐级查看嵌套代理组。在规则模式下，开启「联动父组」后，选择节点时还可让手动父组切换到该节点所在的子组。
- **[DNS 覆写](docs/dns.md)：** 在「设置 → 网络 → DNS 覆写」中编辑当前配置，留空的字段沿用原有设置。订阅来源或提供方的解析策略变更后，覆写会暂停。请核对变更，重新启用覆写并保存以确认。
- **[规则库](docs/rule-library.md)：** 可手动下载并预览来自 MetaCubeX、Loyalsoldier、HaGeZi 和 gaoyifan 的 22 份规则集。选择策略和插入位置，确认后应用。后续需手动更新，原始 YAML 保持不变。
- **对比连接：** 在规则模式下，应用规则集前先对比当前连接。保持对比页面打开，向同一目标建立新连接，再检查新连接。目标出现在列表中，并不代表实际命中了这条规则。
- **[连接](docs/network-debugging.md)：** 可查看连接快照和匿名汇总，也可从连接详情为**当前启用的配置**新建或编辑本地规则。采样可能遗漏短连接，一条连接也可能承载多个请求。HAR 导入和请求级调试仍处于方案阶段。
- **搜索：** 切换页面时，连接、规则和日志各自的搜索条件会保留在内存中。
- **概览：** 在「设置 → 外观 → 概览卡片与侧栏顺序」中可开启公网 IP、站点延迟和系统信息卡片。三张卡片默认隐藏，显示时不会自动联网。点击卡片后才会执行检测或进入网络检测页确认路径。
- **关于与更新：** 点击侧栏底部的 JetClash 图标，即可查看应用和内核版本、阅读更新说明或检查更新。

### 本地访问与系统权限

- **[端口转发](docs/port-forwarding.md)：** 在「设置 → 网络与代理 → 端口转发」中添加 TCP 或 UDP 转发，指定固定的目标主机和端口。新增和恢复的条目默认暂停。启用前请核对目标：仅监听 `127.0.0.1`，本机任何进程都能使用。选择节点时请检查 [UDP 传输兼容性](docs/port-forwarding.md#choosing-a-udp-proxy)。[macOS 上的 UDP 转发](docs/port-forwarding.md#udp-on-macos)需要指定支持的 TCP 传输节点，或直连原生 IPv6 地址。
- **备份：** 新建的本地和 WebDAV 备份会排除应用的控制器密钥，恢复时保留本机现有密钥。备份仍包含订阅链接、节点凭据和原始 YAML，请妥善保管。
- **访问控制：** 控制器密钥用于验证 Mihomo API 请求，不能限制对代理端口或本地转发端口的访问。
- **服务与 TUN：** 建议使用本地内核并关闭 TUN。macOS 本地内核无法启用 TUN。启用 TUN 需要系统权限。各平台均未验证 TUN 的实际流量路由和 DNS 行为。
  - JetClash 不提供特权服务的安装、修复或卸载功能，尚未验证任何服务发行包。macOS 和 Linux 上的独占会话为实验性功能，尚未验证。即使启动失败，也可能停止其他应用的内核并清除其系统代理。
  - Windows 仅支持手动检查服务协议。macOS 和 Linux 会先检查[受保护的内核安装](crates/service/README.md#packaging)。协议兼容并不能证明服务能启动可信内核或接管流量。

## 从源码构建

请在目标系统和架构上准备 Rust 1.100+、Python 3.11+ 和[原生构建依赖](.github/workflows/ci.yml)。以下命令均在仓库根目录运行。

**仅 macOS：** 使用与本机架构一致的 Python 和 Rust，并准备 Xcode 的 Metal 工具。打包直接使用仓库中的 JetClash 图标。测试或构建前，先运行 `python3 scripts/ci-native.py mac-headers`，获取依赖并在 Cargo 缓存中为 GPUI 着色器头文件创建符号链接。

**所有平台**（Windows 可将 `python3` 替换为 `py -3`）：

```sh
python3 scripts/prepare-engines.py
python3 scripts/prepare-engines.py --verify
cargo test --locked --all-features
python3 scripts/package-jetclash.py
python3 scripts/verify-package.py
```

准备脚本会下载指定版本的文件。打包结果写入 `dist/`。在 macOS 上，校验后运行 `python3 scripts/package-dmg.py` 即可生成 DMG。详见[内核准备](engines/README.md)和[打包说明](packaging/README.md)。

## 许可与数据来源

JetClash 采用 [GPL-3.0-only](LICENSE) 许可。发布页提供 Mihomo 源码包 `JetClash-engine-sources.tar.gz`。源码获取方式和再分发条款见[第三方声明](packaging/NOTICES.md)。

- **GeoIP：** [IP Geolocation by DB-IP](https://db-ip.com)，Country Lite（[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)）。[v2fly/geoip 202612050636](https://github.com/v2fly/geoip/releases/tag/202612050636) 添加了 PRIVATE 和 TEST 地址段。JetClash 将 `geoip.dat` 转换为 `Country.mmdb`。随包分发的两个文件均采用 [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) 许可。
- **GeoSite：** `geosite.dat` 原样取自 [MetaCubeX/meta-rules-dat，2026-12-19](https://github.com/MetaCubeX/meta-rules-dat/tree/3fb74e1cd36cfcd3aa11a01ba60a6533899a20c8)。生成器采用 GPLv3 许可，各数据源可能另有条款。
