# <img src="docs/jetclash.png" width="40" alt=""> JetClash

[English](README.md) · 简体中文 · [官网](https://ultimatevegance.github.io/jetclash/zh-CN/) · [发布下载](https://github.com/ultimatevegance/jetclash/releases/latest)

JetClash 是基于 Rust、GPUI 和内置稳定版 [Mihomo](https://github.com/MetaCubeX/mihomo) 核心打造的原生桌面代理客户端。轻松管理订阅配置、在可折叠策略组卡片中切换节点，在更新规则集前预览连接影响，并在更新后核对实际命中的规则与代理链。

![JetClash 的 macOS 深色概览窗口，展示实时下载与上传曲线、代理控制和当前订阅](docs/overview-zh.png)

## 下载与安装

前往 [GitHub Releases](https://github.com/ultimatevegance/jetclash/releases/latest) 或 [官方网站](https://ultimatevegance.github.io/jetclash/zh-CN/) 下载 **macOS（Apple Silicon）**、**Windows x64** 与 **Linux x86_64（DEB / ZIP）** 正式安装包。Intel Mac 请单独下载 [Intel 版 DMG 或 ZIP](https://github.com/ultimatevegance/jetclash/releases/tag/v1.0.7-intel)。Intel Mac、Windows 和 Linux 版需要支持 `x86-64-v2` 的处理器。

请核对下载来源，并将安装包的 SHA-256 与同一发布页的 `SHA256SUMS.txt` 比对。从 [v1.0.4](docs/releases/v1.0.4.md) 起，正式版另附 [Ed25519 签名](packaging/README.md#app-update-signature)文件 `SHA256SUMS.txt.sig`。

**从 v1.0.3 升级？** 请先手动安装一次新版。替换前请备份数据、关闭 TUN 并退出 JetClash。受保护目录中的安装、DEB 系统包和 `.portable` 模式仍需手动更新。DEB 请通过系统包管理器升级；便携模式请一并保留 `.portable` 和 `JetClashData`。请勿为更新而放宽目录权限或以管理员身份运行桌面应用。

### 应用内更新

点击侧栏底部的 JetClash 图标可手动检查稳定版。发现新版本时，版本号旁会显示红色 **NEW**。点击「下载更新」后可查看进度、取消下载或转到后台下载。检查本身不会下载或安装更新，也不会运行网络诊断。

**[JetClash v1.0.7](docs/releases/v1.0.7.md)** 内置 [Mihomo v1.19.36](https://github.com/MetaCubeX/mihomo/releases/tag/v1.19.36)。普通代理模式下，已安装的更高版本内核会保留。macOS 和 Windows 的 TUN 服务使用内置内核。

新安装和没有这项设置的旧配置默认在启动时后台检查 JetClash 稳定版，已保存的开关值保持不变。从 Clash Verge 迁移时默认关闭。v1.0.5 可能已保存了默认的关闭状态，可到「设置 → 通用 → 启动时检查 JetClash 更新」手动开启。Mihomo 更新开关独立生效。

JetClash 会验证清单签名、安装包摘要和 ZIP 内容。Windows 用户可点击「在文件夹中显示」，在「下载」中找到 ZIP，退出 JetClash 后手动安装。支持应用内安装的 macOS 和 Linux 版本会提供「安装并重启」。如应用提示前往发布页，请按上述步骤手动升级。

**从 v1.0.6 或更高版本发起应用内更新时**，完成待处理的任务后即可点击「安装并重启」，无需先手动关闭正常运行的 TUN。切换期间网络可能短暂中断。重启后会沿用原配置、代理模式和手选节点，按更新前的状态恢复内核、系统代理及 TUN。若原来开启的 TUN 需要修复，系统会提示一次。确认修复并授权后会继续开启 TUN，取消则保持关闭。普通启动不会自动开启 TUN。若从 v1.0.4 或 v1.0.5 升级，旧版仍可能要求先关闭 TUN。

开发者也可以直接 [从源码构建](#从源码构建)（未签名的开发构建请保持 TUN 关闭）。

## 首次连接

1. 在 **订阅管理** 中导入可信的订阅地址、节点 URI 列表或本地 Mihomo YAML 文件，选中要使用的配置。
2. 如果 Mihomo 尚未运行，在 **概览** 中点击 **启动内核**。打开 **代理节点**，在手动策略组中选择节点。
3. 点击 **概览** 底部的 `127.0.0.1:端口` 复制 HTTP/SOCKS5 本地代理地址，或在支持的桌面环境中直接开启 **系统代理**。
4. 访问网站后，在 **连接** 页面查看命中的规则与完整代理链。如需核对系统代理状态，可前往 **设置 → 网络与代理 → 检查系统代理状态**。

| 订阅管理 | 代理节点 | 连接 |
| --- | --- | --- |
| ![管理配置](site/assets/shots/profiles-light-zh.webp) | ![选择代理组与节点](site/assets/shots/proxies-dark-zh.webp) | ![查看活动连接](site/assets/shots/connections-light-zh.webp) |

截图来自原生应用，使用合成数据。

**订阅刷新**　当前使用的远程订阅默认置顶，可在列表的「…」中关闭。置顶保留原有手动排序。搜索后，工具栏只刷新匹配的远程订阅。部分刷新失败时，可以只重试失败的项，也可以为单次重试选择连接方式。

**分享订阅二维码**　在「订阅管理」中，点远程订阅卡片右上角的「…」，再点窗口底部的「分享订阅 → 显示二维码」。二维码在本机生成，包含完整的订阅地址。请只向可信的人展示。本地 YAML 配置和单个代理节点没有此入口。

### 路由、界面与诊断

- **代理节点：** 支持可折叠策略组卡片与分栏视图，支持按默认/名称/延迟排序、收藏常用节点、搜索过滤以及并发测速（超时自动单次重试，减少抖动误判）。在规则模式下，开启「联动父组」后，选择子节点时还可同步切换手动父组。
- **订阅管理与增强：** 订阅流量进度与余量按三档颜色区分（`< 60%` 绿、`60%–85%` 琥珀、`>= 85%` 红），支持定时自动更新，以及全局与单配置级别的 YAML 合并、JavaScript 脚本、规则/节点序列编辑和链式代理，且不改动原始 YAML。
- **[DNS 覆写](docs/dns.md)：** 在「设置 → 网络与代理 → DNS 覆写」中按配置单独编辑 DNS，留空即沿用原设置。当订阅来源或解析策略发生变更时，覆写会自动暂停，核对后重新保存即可确认。
- **[规则库](docs/rule-library.md)：** 内置来自 MetaCubeX、Loyalsoldier、HaGeZi 和 gaoyifan 的 22 份精选规则集，可手动下载、预览、选择策略与插入位置后应用，原始 YAML 保持不变。
- **对比连接：** 在规则模式下，应用规则集前点击「对比当前连接」，保持页面打开并重建目标连接后即可查看新旧命中规则与代理链差异，并支持一键撤销。
- **[连接](docs/network-debugging.md)：** 实时查看活动连接、导出匿名汇总报告，或直接从任意连接行为**当前配置**新建/编辑本地规则。连接、规则和日志的搜索条件在切换页面时独立保留。
- **概览与网络检测**　点击概览顶部的布局按钮，可显示「公网 IP」「站点延迟」和「系统信息」。公网 IP 在位置旁显示国旗，下方显示 ASN 和运营商。站点卡片列出成功数、平均延迟和各站读数，悬停可查看完整结果。系统卡片显示内核、端口和当前路由。更多检测项目见「网络检测」。
- **概览隐私与计时**　时钟显示本次内核运行时长。点击「公网 IP」卡片上的眼睛图标，可同时隐藏概览、网络检测和检测历史中的地址、国旗、位置和运营商。重启后仍保留选择。
- **网络检测**　「媒体解锁」区分实际可用和仅地区符合。「站点延迟」显示可达数、平均值和范围，失败的站点不计入延迟统计。选择「仅看异常」可集中查看受限、不可用或失败的项目，点击读数可查看测试路径和时间。
- **[AI 环境检测](docs/releases/v1.0.5.md)**　进入「网络检测 → AI 环境检测」，选好路径后点击「一键检测」。也可以单独检测 Claude、ChatGPT 或某一行。点击结果可查看目标、时间和排查建议。匿名 API 请求收到 401 说明接口有响应。JetClash 不登录账号、不发送 API 密钥，也不验证模型权限。
- **出口 IP 健康分**　圆环越满，健康分越高，表示网络风险越低。JetClash 用 100 减去 [IPQuery](https://ipquery.io/glossary/risk-score) 的原始风险分。风险分为 0 时显示 100 分，缺少评分时显示「—」。点击圆环可查看原始风险分，以及机房、VPN、代理、Tor 和移动网络标记。分数无法预测账号是否会受限。[GeoJS](https://www.geojs.io/docs/general/) 分别查询 IPv4 和 IPv6 地区。分流可能导致不同网站看到不同的出口。「复制脱敏报告」保留健康分、标记和响应耗时，省略地址、地区、运营商和节点名。
- **上次测试**　重新打开应用后，公网 IP、AI 服务、媒体、站点和代理节点会显示对应配置与测试目标上次完成的结果。重测期间保留旧值，完成后再更新。时钟图标和菜单栏读数后的星号表示恢复的延迟。悬停在概览或节点的读数上可查看时间。恢复结果不会触发测试或替代自动测速。
- **本地记录**　应用数据目录中的 `diagnostics-v1.json` 和 `latency-v1.json` 与配置备份分开。隐藏开关控制界面显示，公网 IP、位置和运营商仍以明文保存在本机。历史记录最多显示 200 条，重启时只恢复每项最近的结果。要一并删除已保存的诊断和节点读数，请进入「网络检测 → 历史记录 → 清除测试结果」并确认。
- **概览图表：** 默认显示曲线。点击概览顶部的图表按钮，可同时切换下载、上传、活动连接三个小图和实时流量大图。实时流量柱状图以中线为零点，蓝色下载向上、橙色上传向下。悬停在任一列可查看同一时刻的上下行速率。重启后保留选择，流量统计页可单独设置。
- **流量统计：** 可选最近 5 分钟、1 小时、6 小时或 24 小时。用折线图看速率变化，悬停在柱状图上查看分时用量，用环形图比较流量占比。明细可按应用、目标、代理链或协议分组，支持搜索和按总量、下载或上传排序。点击条目可查看相关连接。搜索时，占比仍以所选时段的全部实测流量为准。短连接、缺少标签的流量和前十名以外的条目可能计入「其他或未识别」。
- **采样与隐私：** 窗口可见时，即使焦点切到其他应用，图表也会继续刷新。平均速率只按实际采样时长计算。用量和目标域名等标签仅保存在内存中，最长保留 24 小时。可在流量统计页单独清空统计，清除连接历史或退出应用也会清空统计。
- **菜单栏与托盘**　全新安装默认在主菜单列出代理模式、配置和代理组。升级保留原有布局。其他命令收在「更多操作」中。
  - **macOS**　系统代理、TUN、网速显示和已选节点均使用系统对勾。主菜单分列显示代理组、当前选择和延迟。展开手动策略组并短暂停留，JetClash 会自动测试可见节点，同一测速地址的读数可复用 30 秒。点击「测试延迟」可立即重测。两种测速方式都不会切换节点。悬停在「显示 JetClash」上可查看内核状态和运行时长。
  - **Windows 和 Linux：** 原生菜单用对勾标明已开启的选项。开启网速显示后，可在支持托盘提示的桌面环境中悬停查看上下行速率。
- **托盘图标**　在「设置 → 托盘与快捷键」中任选一款图标，默认使用飞耳，还可选择喷气机、折纸飞机、猫爪、火箭或猫咪。蓝点表示规则，紫点表示全局，绿点表示直连。实心表示已开启系统代理或 TUN，空心表示仅内核运行。橙色横线表示内核已停止，红色感叹号表示状态异常。macOS 菜单栏默认隐藏模式名称，可单独开启名称或网速。
  - macOS 默认在 Dock 中显示 JetClash。关闭此选项后，即使自定义菜单里隐藏了「显示窗口」，也可以在菜单栏中选择「显示 JetClash」唤回窗口。
- **多语言与主题：** 内置 13 种界面语言（含完整阿拉伯语/波斯语 RTL 排版）和 9 套精选配色主题，支持浅色、深色与跟随系统外观。
- **关于与更新：** 点击侧栏底部的 JetClash 图标即可查看应用与内核版本、阅读更新日志并检查应用与内核更新。

### 本地访问与系统权限

- **[端口转发](docs/port-forwarding.md)：** 在「设置 → 网络与代理 → 端口转发」中添加 TCP 或 UDP 转发至指定主机和端口。新增和恢复的条目默认暂停。启用前请核对目标：仅监听 `127.0.0.1`，本机任意进程均可访问。固定节点转发时请确认 [UDP 传输兼容性](docs/port-forwarding.md#choosing-a-udp-proxy)；[macOS 上的 UDP 转发](docs/port-forwarding.md#udp-on-macos) 需要支持的 TCP 传输节点或直连原生 IPv6 地址。
- **备份：** 本地和 WebDAV 备份均会自动剔除控制器密钥，恢复时保留本机现有密钥。备份文件仍包含订阅链接、节点凭据和原始 YAML，请妥善保管。
- **访问控制：** 控制器密钥用于验证 Mihomo API 请求，不会限制本机对代理端口或转发端口的访问。
- **系统代理与 TUN**　以普通用户身份运行 JetClash。启动时会尝试恢复上次异常中断的系统代理设置。开启「系统代理」时，可自动接管已失效且无认证的本机回环代理，保留其他程序正在使用的代理设置。
  - macOS 和 Windows 首次启用或修复服务时可能需要管理员批准。服务就绪后，可从概览、托盘或快捷键直接启停 TUN。服务会以系统权限运行内置 Mihomo 内核，停止内核即结束接管。
  - macOS 短暂断网、切换网络或睡眠唤醒时，已核验的 TUN 会话可等待上游 DNS 恢复，最长 90 秒。若无法核实隧道、路由或 DNS，JetClash 会结束本次接管。
  - 在「设置 → 网络与代理 → JetClash TUN 服务」点击「检查」，可按需安装、修复或卸载服务。服务授权长期有效直至主动撤销，重启内核时 TUN 默认保持关闭。
  - 开关 TUN 时，界面会显示切换进度。系统调整路由和 DNS 时，已有连接仍可能短暂停顿。
  - **TUN 状态未知：** 在概览或托盘中选择「重试清理 TUN」，确认恢复后再启动内核回到普通代理模式。
  - **配置兼容：** 仅使用可信配置。文件或 HTTPS 代理集请先在普通代理模式下刷新缓存；编译 TUN 配置时会自动过滤无害的第三方客户端元数据字段并校验节点。
  - **macOS 13 及以上**　将应用移至 `/Applications/JetClash.app`。默认安装包采用本地签名（未经过 Apple 公证），首次打开前请核对来源和 `SHA256SUMS.txt`，在「隐私与安全性」中放行。安装服务时按提示授权并在「登录项」允许后台运行。手动替换应用后，可先点击「检查」，再按需通过「修复服务」为新版本重新授权。
  - **Windows x64**　[EXE 安装器](packaging/README.md#windows-setup)会将程序放入受保护的 `%ProgramFiles%\JetClash` 目录。v1.0.7 正式版仅提供 ZIP，需手动将校验后的完整内容复制到该目录。以普通用户身份启动，从「设置 → 网络」单独授权 TUN 服务。卸载应用前请先卸载该服务。
  - **Linux x86_64：** 使用 `JetClash-v<version>-linux-amd64.deb` 系统包可获得基于 `systemd` + `polkit` 的 TUN 支持（便携 ZIP 版支持普通代理模式）。
  - **验证范围：** 详见[平台实现与验收说明](PORTING.md#desktop-and-system-integration)及[TUN 验收清单](packaging/TUN.md)。

## 从源码构建

请在目标系统和架构上准备 Rust 1.100+、Python 3.11+ 和[原生构建依赖](.github/workflows/ci.yml)。以下命令均在仓库根目录运行。

**macOS（Apple Silicon 或 Intel）**　使用对应架构的原生 arm64 或 x86_64 版 Python 和 Rust，并准备 Xcode 的 Metal 工具。打包直接使用仓库中的 JetClash 图标。测试或构建前，先运行 `python3 scripts/ci-native.py mac-headers`，获取依赖并在 Cargo 缓存中为 GPUI 着色器头文件创建符号链接。

**所有平台**（Windows 可将 `python3` 替换为 `py -3`）：

```sh
python3 scripts/prepare-engines.py
python3 scripts/prepare-engines.py --verify
cargo test --locked --all-features
python3 scripts/package-jetclash.py
python3 scripts/verify-package.py
```

准备脚本会下载锁定校验的文件。打包结果写入 `dist/`。在 macOS 上，校验后运行 `python3 scripts/package-dmg.py` 即可生成 DMG。详见[内核准备](engines/README.md)和[打包说明](packaging/README.md)。

用临时配置验证检测记录的恢复、重测和清除。公网 IP、AI 和媒体结果使用离线示例，站点和节点测速使用本机回环地址。

```sh
cargo build --locked --features ui-driver
python3 scripts/verify-ui.py --diagnostics-only --lang zh-CN
python3 scripts/verify-ui.py --ai-only --lang zh-CN
python3 scripts/verify-latency.py
```

## 许可与数据来源

JetClash 采用 [GPL-3.0-only](LICENSE) 许可。Mihomo 源码获取方式和再分发条款见[第三方声明](packaging/NOTICES.md)。

- **GeoIP：** [IP Geolocation by DB-IP](https://db-ip.com)，Country Lite（[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)）。[v2fly/geoip 202612050636](https://github.com/v2fly/geoip/releases/tag/202612050636) 添加了 PRIVATE 和 TEST 地址段。JetClash 将 `geoip.dat` 转换为 `Country.mmdb`。随包分发的两个文件均采用 [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) 许可。
- **GeoSite：** `geosite.dat` 原样取自 [MetaCubeX/meta-rules-dat，2026-12-19](https://github.com/MetaCubeX/meta-rules-dat/tree/3fb74e1cd36cfcd3aa11a01ba60a6533899a20c8)。生成器采用 GPLv3 许可，各数据源可能另有条款。
