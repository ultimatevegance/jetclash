# <img src="docs/jetclash.png" width="40" alt=""> JetClash

[English](README.md) · 简体中文 · [官网](https://ultimatevegance.github.io/jetclash/)

JetClash 是用 Rust 和 GPUI 开发的独立桌面代理客户端。你可以管理 Mihomo 配置、切换代理节点。更新规则集前，先看当前连接的哪些目标会被加入或移出名单；更新后，再用新连接核对命中的规则和经过的代理链。

![JetClash 的 macOS 深色概览窗口，展示实时下载与上传曲线、代理控制和当前订阅](docs/overview-zh.png)

## 发布状态

**已暂停下载。** 由于 TUN 启用流程尚不完整，上一版已撤下。macOS 和 Windows Server 隔离测试已覆盖服务升级、路由、DNS 和异常恢复。发布前还需在两平台桌面系统上用最终安装包验证交互授权、取消、升级和网络恢复。

开发者可以使用稳定版 [Mihomo v1.19.35](https://github.com/MetaCubeX/mihomo/releases/tag/v1.19.35) [从源码构建](#从源码构建)。请在开发版中保持 TUN 关闭。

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
- **TUN（待桌面验收）：** 请以普通用户身份运行 JetClash。先由管理员授权安装 JetClash 服务，再从概览、托盘或快捷键单独确认接管流量。macOS 和 Windows 开启 TUN 后，服务会以系统权限运行内置 Mihomo。虚拟网卡、路由和 DNS 变更可能影响本机其他用户。
  - 在「设置 → 网络与代理 → JetClash TUN 服务」点击「检查」，按当前状态安装、修复或卸载。停止内核会结束本次接管，服务授权保留至主动撤销。下次启动内核时 TUN 仍然关闭。
  - **TUN 状态未知：** 在概览或托盘选择「重试清理 TUN」。即使服务已就绪，也需要确认上次会话已清理。恢复后请单独点击「启动内核」回到普通代理模式。若警告仍在，请保留应用和恢复记录，先检查系统代理、路由和 DNS，暂缓升级或卸载。
  - **配置：** 只使用可信配置。文件或 HTTPS 代理集请先在普通代理模式下刷新缓存。JetClash 会先检查节点，再交给服务。加密代理集或指定了独立下载代理的代理集请使用普通模式。
  - **macOS 13 及以上：** 将应用放在 `/Applications/JetClash.app`。默认包采用本地签名，未经 Apple 公证。若首次打开被拦截，请先核对来源和校验和，再到「隐私与安全性」中确认打开。安装服务需要单独授权；如系统提示，请在「登录项」中允许后台运行。更换应用后，请通过「修复服务」授权新版本。
  - **Windows x64：** 将完整且已校验的安装包内容复制到受保护的 `%ProgramFiles%\JetClash`，通过 UAC 授权服务。删除应用前请先卸载服务。
  - **验证范围：** 查看[隔离测试记录与桌面验收清单](packaging/TUN.md)。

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

JetClash 采用 [GPL-3.0-only](LICENSE) 许可。Mihomo 源码获取方式和再分发条款见[第三方声明](packaging/NOTICES.md)。

- **GeoIP：** [IP Geolocation by DB-IP](https://db-ip.com)，Country Lite（[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)）。[v2fly/geoip 202612050636](https://github.com/v2fly/geoip/releases/tag/202612050636) 添加了 PRIVATE 和 TEST 地址段。JetClash 将 `geoip.dat` 转换为 `Country.mmdb`。随包分发的两个文件均采用 [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) 许可。
- **GeoSite：** `geosite.dat` 原样取自 [MetaCubeX/meta-rules-dat，2026-12-19](https://github.com/MetaCubeX/meta-rules-dat/tree/3fb74e1cd36cfcd3aa11a01ba60a6533899a20c8)。生成器采用 GPLv3 许可，各数据源可能另有条款。
