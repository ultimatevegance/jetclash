# JetClash TUN 打包与验收

本页供维护者在受控环境中构建候选包。下面的命令和检查项不代表已有发行包或通过了实机验收。发布时使用经过复核的新版本、提交和标签，禁止复用已撤销的标签或二进制文件。

## 构建输入与信任边界

- 从同一份受信源码、锁文件及经过校验的引擎快照构建。使用 Python 3.11+，先运行 `python3 scripts/prepare-engines.py --verify`。构建、静态验证和分发签名分开进行；普通 CI 不接触发布凭据。
- `python3 -m unittest discover -s packaging` 使用合成包和模拟的系统调用测试拒绝路径。通过测试不能证明操作系统授权、流量接管或异常恢复有效。
- 只在隔离的签名环境使用发行身份。对最终分发字节计算摘要，从可信渠道核对来源和预期值。与安装包一起下载的校验和只能帮助核对文件完整性。Linux 应通过签名的 APT 仓库元数据或可独立验证的签名清单绑定 `.deb` 摘要。
- 候选产物共七个文件，包括五个带版本号的应用下载包、`JetClash-engine-sources.tar.gz` 和 `SHA256SUMS.txt`。正式发布时另附第八个文件 `SHA256SUMS.txt.sig`。用独立可信的公钥按[签名格式](README.md#app-update-signature)验证 Ed25519 签名，再按清单核对六个文件。更新签名不能代替系统授权或交互验收。
- macOS 和 Windows 上可由原普通用户执行桌面程序的 [`--tun-service-status`](README.md#check-tun-service-status-without-opening-the-window)，在窗口无法打开时检查服务。它与设置中的「检查」使用同一探测逻辑，不读取配置、不申请授权、不开启 TUN。macOS 可能唤醒已批准的后台服务。`ready` 仅表示服务就绪，仍须单独核对网络和清理回执。

## macOS

v1.0.7 为 Apple Silicon 和 Intel Mac 分别打包。请在对应的原生 arm64 或 x86_64 环境中构建，使用含 macOS 13+ SDK 的 Xcode。Intel 版需要支持 x86-64-v2 的处理器。

### 默认分发：本地签名

v1.0.4 使用本地签名，未经过 Apple 公证。升级后在「设置 → 网络与代理 → JetClash TUN 服务」点击「检查」，再选择「修复服务」并重新授权。无需购买证书。以下命令构建并检查正式优化配置，`--debug` 仅用于本地开发：

```sh
python3 scripts/package-jetclash.py
python3 scripts/verify-package.py --release
python3 scripts/smoke-package.py
python3 scripts/package-dmg.py
```

打包脚本先校验上游 Mihomo，再依次为核心、服务、应用添加 ad-hoc 签名和 Hardened Runtime。服务和桌面都绑定核心签名前后的 SHA-256；桌面还绑定最终服务文件的 SHA-256。`--release` 离线检查本地签名、嵌套代码、标识、权限和摘要。应用没有 Apple 公证，本地签名无法证明发布者身份。仅由打包脚本在编译时选择本地安装方式；普通 Cargo 构建不启用它。

1. 在可还原的 macOS 13+ 测试系统上核对下载来源和 SHA-256。将完整应用放在 `/Applications/JetClash.app`。若首次打开被拦截，只在确认来源可信后使用「系统设置 → 隐私与安全性」中该应用的「仍要打开」。保持 Gatekeeper 开启。
2. 用普通账户打开「设置 → 网络与代理 → JetClash TUN 服务」，选择「检查」和「安装服务」。先取消系统认证，确认没有注册服务；再批准安装。系统提示时，在「登录项」中允许后台运行，返回应用后重新检查。安装结束时确认 TUN 仍关闭。
3. 管理员批准后，安装器从受保护的临时副本运行。`/Library/PrivilegedHelperTools/app.justus.JetClash.tun.local` 存放由 root 控制的独立服务、核心、数据库和 `authorization.json`。记录绑定原用户 UID、桌面与服务的 CDHash 和服务 SHA-256。核验 `/Library/LaunchDaemons/app.justus.JetClash.tun.local.plist` 与内置清单一致，服务按需启动，客户端和服务相互验证 XPC 身份。应用和服务均不保存管理员密码。
4. 关闭 TUN、退出应用，替换同路径应用。新版应要求「修复服务」并重新授权；拒绝时旧授权不能用于新程序。验证其他账户、错误摘要、额外写权限、过期请求和维护竞争均被拒绝。测试修复中断后能否恢复，检查服务目录、清单、后台状态与实际响应。撤销后台授权后确认接管结束，安装器不得自行恢复权限。
5. 单独确认开启 TUN，按下文两平台共用清单检查。服务会话只使用 `/private/var/db/jetclash` 下的私有副本。关闭并确认清理后再卸载服务，最后删除应用。核对系统任务、授权、服务目录和私有会话目录均已移除。

### 可选分发：Developer ID 与公证

此路径使用另一套独立的服务身份。签名或公证失败即停止，不会改为本地授权。使用受信环境提供的完整 `Developer ID Application: 名称 (十位团队标识)` 作为 `DEVELOPER_ID`。预检：

```sh
python3 scripts/package-jetclash.py --developer-id "$DEVELOPER_ID"
python3 scripts/verify-package.py --developer-id "$DEVELOPER_ID"
```

先核对并签名 Mihomo，将签名前后的两个 SHA-256 同时编入 `jetclash-service` 和桌面程序，签名 `jetclash-service`，最后签应用。禁止递归重签。签名预检核对团队、时间戳、Hardened Runtime、权限、启动清单和两个程序的核心绑定。此时还没有完成公证验收。

在 macOS 14+ 隔离签名机上，使用已配置的 `notarytool` 钥匙串配置运行以下命令。它会重新构建，向 Apple 提交签名后的 ZIP 和 DMG。普通构建和 `--verify-only` 不提交公证请求。不要把证书、密钥、口令或包含凭据的配置放进源码目录。

```sh
python3 -I scripts/package-macos-release.py --developer-id "$DEVELOPER_ID" \
  --keychain-profile "$NOTARY_PROFILE"
```

收到 Apple 的 `Accepted` 回执后，脚本为 `JetClash.app` 附票，重新生成 ZIP，核对票据、应用和解压副本。随后将该应用放入 DMG，签名镜像、独立提交公证、附票，并通过 `spctl` 检查。只读挂载最终镜像，将其中的应用与 ZIP 比对，复制到临时目录后再次验证和冒烟测试。全部通过才替换 `dist/` 下的应用、ZIP 和 DMG。超时后先在签名环境检查提交状态，不能仅凭上传成功分发。

分别在对应架构的 Mac 上复核三份最终产物及其摘要。

```sh
python3 -I scripts/package-macos-release.py --developer-id "$DEVELOPER_ID" --verify-only
```

若只需静态检查应用和 ZIP，使用 `python3 scripts/verify-package.py --release --developer-id "$DEVELOPER_ID" --arch arm64`。Intel 版使用 `--arch x86_64`。验收要求应用目录与 ZIP 一致，使用 `stapler validate` 检查已附加票据。验证器从受信源码编译一个临时检查工具，复用 `crates/tun/native/macos/wire.h` 的 `correctJob`、`hardened` 和 `validates`。Security.framework 以 `kSecCSNoNetworkAccess` 检查 `notarized`、Apple 证书链、团队、应用及 daemon 各自标识，严格检查所有架构和应用嵌套代码。静态检查工具不运行候选应用或 daemon。请在隔离、断网、无历史票据缓存的验收机上复核，避免缓存掩盖问题。

实机验收须另在可还原的测试系统进行：将最终副本放入 `/Applications`，测试首次明确授权、拒绝和撤销、系统设置审批、升级后的双方重新验证、异常退出及网络恢复。静态检查不验证运行中对端的身份、用户会话或系统授权状态。

### Developer ID 版本的升级、修复与卸载

`SMAppService` 注册的 LaunchDaemon 使用包内程序和清单。升级涉及 daemon 或清单时，先关闭 TUN、退出旧客户端，再将通过验证的新应用放到**原路径**。打开新版的“设置 → 网络与代理”，检查服务；若旧服务仍在运行，选择“修复服务”，完成系统批准后再次检查。修复只重新注册服务。开启 TUN 仍须用户单独确认。

普通通道 `app.justus.JetClash.tun` 双向限定同包对端的 Developer ID 身份和 CDHash。旧 daemon 不能为新版提供设备或续租。显式修复和卸载使用独立的 `app.justus.JetClash.tun.maintenance` 通道；该通道只接受 `Maintain`。daemon 从原安装位置离线验证当前应用及嵌套代码，并将连接限定到该应用的 CDHash。应用仅信任本包 daemon 和下述经复核的历史 daemon。

**维护历史身份：** 首次发布前 `crates/tun/native/macos/management.h` 的 `previousHelpers()` 为空。每次增加兼容版本前：

1. 从受信归档取得该版本最终分发包，核对来源和签名清单里的 SHA-256，确认 arm64 包通过该版本的签名、公证和离线校验。确认旧版已实现维护通道、会话隔离及失联清理。
2. 在隔离验收机上从验证后的最终副本读取 daemon 的 `CDHash=`，例如 `codesign --display --verbose=4 --arch arm64 /Applications/JetClash.app/Contents/MacOS/jetclash-service`。记录架构、版本、包摘要、团队、标识和对应的 40 位小写十六进制 CDHash。它与文件 SHA-256 用途不同。
3. 通过源码评审逐个加入 `previousHelpers()`，最多保留 16 项；失去信任的版本立即移除。禁止从下载响应、可写文件、运行中的旧服务或未公证的临时包自动学习身份。常规通道不引入任何历史例外。

仅空闲且没有待清理资源的 daemon 可以签发维护锁。锁绑定当前连接，最长 20 秒；连接断开立即释放。发起注销前要求系统状态不变、回执完整、剩余时间超过 10 秒。等待异步注销最多 8 秒，回执缺失、失败或超时均不可继续注册。此时先重新检查系统实际状态；如已注销，重新走安装授权。等待批准或同意已撤销的注册可由用户明确卸载。若历史身份未被认可，在原位置用仍受信的原版先完成卸载，再更换应用。不能确认原版本可信时停止操作，保留现场。

**签名环境验收记录：**

- 在 Apple Silicon 和 Intel Mac 上分别检查同版本修复、经复核版本的同路径升级、不同安装位置、错误团队或摘要、旧版缺少维护通道。失败时确认没有发起网络操作或替换现有注册。
- 用两个真实客户端验证活动会话阻止维护，维护期间第二次维护和新建网卡均被拒绝；断开持锁客户端、超时和注销中断后，重查服务状态并确认没有延迟注册。
- 在隔离网络中分别核对接管前、接管中、关闭后和异常退出后的普通与 scoped DNS、IPv4/IPv6 路由、utun 状态和出口。隧道 DNS 必须优先于普通默认解析器，更具体的私有域和接口专用解析器应保留。只记录合成目标和验收结论。
- 分别测试清醒时断网、睡眠唤醒和切换 Wi-Fi。若上游默认解析器暂时消失，且唯一的单播解析器仍是已核验的隧道 DNS，允许等待最多 90 秒。每次心跳都要复核隧道、路由和 DNS，用户仍可立即停止。同一中断期间再次睡眠不能延长时限。原网络恢复或 DHCP 提供新的有效上游后，应继续原会话，关闭时应保留新网络的 DNS。
- 分别测试超过时限、隧道 DNS 缺失、竞争默认解析器、优先级异常和授权撤销。无法核验时应结束会话。启动与提交仍要求完整 DNS 验证。断网时停止接管也必须确认隧道 DNS 已移除。无法确认清理时应保留恢复记录，待网络稳定后可点「重试清理 TUN」。不得覆盖其他应用或系统设置的 DNS。

`NATIVE_TARGET=aarch64-apple-darwin python3 scripts/ci-native.py tun-native` 只运行合成检查及单进程匿名 XPC 测试。测试签名只约束临时端点，不会注册系统服务，不能替代上述签名环境验收。

## Windows x64

使用原生 x64 MSVC 工具链、Windows SDK 的 x64 `fxc.exe`、LLVM 和 NASM。以 `GPUI_FXC_PATH` 指向编译器，在干净的原生构建目录中运行以下命令：

```powershell
py -3.12 scripts/prepare-engines.py --verify
py -3.12 scripts/package-jetclash.py
py -3.12 scripts/verify-package.py
py -3.12 scripts/smoke-package.py
```

先构建 `jetclash-service.exe`，再把该文件的最终 SHA-256 编入 `jetclash.exe`。服务若要签名，必须在计算此摘要之前完成。验包时核对三个 PE 文件的架构、内置服务和核心摘要，以及 GeoData、许可和 ZIP 内容。跨平台调试链接的空着色器不能用于验收。普通冒烟测试只在临时目录运行回环代理，不调用 UAC、SCM 或 Wintun。

`scripts/ci-native.py service-core` 在 Windows 上检查暂停创建、继承锁和 Job Object；在一次性 GitHub 托管运行器上额外只读检查 SetupAPI、IP Helper、WFP 和防火墙，并启动禁用 TUN 的固定核心，使用随机回环端口和独立管道验证重载。此测试使用运行器已有的管理员身份，发行包内的控制器仍只允许 LocalSystem。测试不会注册服务或修改系统策略。

在可还原的 Windows 测试机上，用管理员账户将**完整目录内容**复制到 `%ProgramFiles%\JetClash`。检查目录和文件的所有者与 ACL，普通用户仅有读取和执行权限。保留 `engines` 的相对位置。不要将用户可写的目录直接移动到此处并保留原权限。用原交互账户在本机控制台以普通权限启动客户端。

1. 在「设置 → 网络」中检查服务。先取消 UAC，确认未安装；再批准安装，检查 `JetClashTun` 为按需启动的 LocalSystem 独立进程，授权绑定发起请求的普通用户。使用另一管理员凭据批准时仍要验证这一点。确认服务安装后没有启动 TUN。
2. 分别验证普通目录、可写安装、错误服务摘要、同名外部服务、其他账户和断开的交互会话均被拒绝。不能覆盖外部服务。确认控制管道仅在本机可用，未授权账户无法使用。私有核心管道只允许 LocalSystem。
3. 先测试同名设备、冲突地址和端口。另测已改网卡别名但保留同一 Wintun 设备名、设备名仅大小写不同、同一实例 GUID、已禁用但仍在场的设备。拒绝时原代理、所选节点、其他网卡和路由应保留。单独确认开启后，核验 Wintun 设备属性、实例 GUID、网卡别名、MTU、地址、双栈路由和接口 Metric、实际 DNS 解析器。手工路由、DNS 注册和数据包劫持要分开验证。
4. 在自动路由下切换严格路由，验证动态 WFP 过滤器及其撤销。测试 `mixed`、`system`、`gvisor` 和 `mips`；确认只清理属于本次会话私有目录的防火墙规则。无关规则必须原样保留。核验核心随 Job Object 关闭，活动会话阻止修复或卸载。
   在 `mixed` 和 `system` 模式下，确认服务在报告启用成功前，已两次核实本次内核在每个启用的隧道地址上的 TCP 监听端口及其入站规则状态。允许系统策略下没有专用规则；如有同名规则，必须唯一且与本次会话完全匹配。双栈缺少任一监听、规则冲突或状态持续不稳定时必须停止并验证清理。仍需分别测试 UDP 和 TCP 的实际 DNS 响应、规则重载与应用流量。
5. 关闭 TUN，在原版仍可运行时卸载服务，退出后再更换目录，随后重新授权。另测原路径文件已更新时的服务修复、旧摘要和清理未确认的拒绝路径。确认服务、私有目录及相关网络资源清理后再删除程序目录。不要手动删除恢复记录来解除阻止。

## 一次性虚拟机验收

在 **Native CI and release** 工作流中手动选择范围。`scripts/ci-service.py` 仅接受本仓库 `main` 或 `feat/authorized-tun` 的指定提交，以及 GitHub 托管的全新虚拟机。测试拒绝已有安装，不使用个人配置、签名凭据或发布权限。当前服务测试使用 macOS 15 arm64 和 Windows Server 2025 x64。下表列出历史验收记录，每行链接对应独立提交，均未上传产物。

| 范围与运行记录 | 验证内容 |
| --- | --- |
| [`service` · `386f084`](https://github.com/ultimatevegance/jetclash/actions/runs/50680958172) | 同一提交的两代构建在原路径升级；拒绝旧授权、重新授权、运行中撤销、忙碌时拒绝维护、中断后修复、卸载。核心启动时关闭 TUN。macOS 验证目录锁和卸载回滚；Windows 验证短时占用后正常停止、持续占用后仅可显式重试。 |
| [`adapter` · `949ef12`](https://github.com/ultimatevegance/jetclash/actions/runs/50664056273) | 四种协议栈、五组真实网卡设置，含手动路由及严格双栈；验证 TCP/UDP 字节、代理链、域名规则、进程名和路径规则、重载与回滚。Windows 另测 Wintun 恢复记录被占用、缺失或不匹配。 |
| [`resolver` · `e46386d`](https://github.com/ultimatevegance/jetclash/actions/runs/50659717164) | 使用每次新建的 `.jetclash.test` 域名验证系统解析器，覆盖 IPv4 自动模式、严格双栈 `hijack` 和 IPv4 `native`。本组与 `adapter` 均终止提交前后的客户端、活动核心和服务，核验清理。 |
| [`desktop` · `599a09c`](https://github.com/ultimatevegance/jetclash/actions/runs/50682863324) | 普通权限的桌面 Worker 使用真实命令和事件，验证同端口交接、节点选择、规则重载、关闭、退出和重开。强制终止 Worker 后两次重开均阻止新会话和维护。设置快照或内核状态过期时拒绝清理；用当前快照重试成功后保持停止，再单独启动普通代理。 |
| [`takeover` · `bd5c5a8`](https://github.com/ultimatevegance/jetclash/actions/runs/50667739686) | 无排除项的 `mixed` 双栈，分别启用普通与严格路由。检查系统 DNS、目标地址的出口选择、回环 TCP/UDP 代理链及停止后的原出口。 |
| [`installed` · `df00a55`](https://github.com/ultimatevegance/jetclash/actions/runs/50674961015) | 两代优化版 ZIP，每台虚拟机运行 18 次包内普通用户桌面程序。完成初装、原路径升级、旧授权拒绝、修复、卸载、重装和再次卸载。两次网络基线和安装文件比对均通过。macOS 另验升级包的 DMG。 |

`adapter`、`resolver` 和 `desktop` 只接管合成网段 `198.18.0.0/16`，双栈另含 `fdfe:dcba:9876::/64`。只有 `resolver` 和 `takeover` 注册系统 DNS。只有 `takeover` 可以替换虚拟机默认路由，必须同时选择 `vm_default_route=true`；其他范围必须保持关闭。每次默认路由接管另设 25 秒超时。测试流量由本机回环 SOCKS5 应答，其他目标默认拒绝。选路检查对文档地址执行 UDP `connect`，不向它们发送数据。结束时对照代理、DNS、接口、默认路由及 Windows 相关防火墙规则的基线；日志只记录结果。

前五个范围使用发行配置的服务和独立测试客户端。macOS 复用安装脚本并检查双向 XPC；Windows 使用 SCM、LocalSystem 和降为中等完整性的客户端。

复验指定候选包时，在上述五个范围中填写 `service_candidate`：`<运行ID>:<产物ID>:<清单SHA-256>`。须先在同一提交上成功完成下文的 `candidate`。虚拟机核验原运行、产物和整份清单，将本机架构 ZIP 内的服务、Mihomo 和三个数据库按原字节复制到独立的测试目录，使用专用测试客户端。macOS 仅为该测试应用签名，不重新签署服务和核心。`service` 只重建升级前的对照服务。复核日志中的 ZIP、服务和核心摘要，以及卸载后 `PASS: tested bundled service, core and databases from SHA256SUMS.txt` 的清单摘要。

留空时仍为开发测试，重新构建服务。指定来源后如校验失败则停止，禁止回退到重建。该参数不授予默认路由许可，不能用于 `installed`、`window` 或 `candidate`。这些服务测试没有操作正式桌面的管理员认证提示。

### 安装包与窗口

`installed` 使用同一提交的两份优化版 ZIP，首份使用优化级别 2，第二份使用默认发行配置。安装目录外的测试程序绑定桌面和服务摘要，使用运行器已有的管理员权限执行维护。普通用户运行包内的 `--tun-service-status` 和 `--verify-install`。下表仅列出当前支持平台的 SHA-256，供复核 `df00a554bd1944ed5c449acc923d84660abf1ca9` 的升级测试，不能用来校验其他构建。

| 平台 | 升级 ZIP SHA-256 | 升级 DMG SHA-256 |
| --- | --- | --- |
| Apple Silicon | `c27edba5b7d10a6b7e79dcd023313ee6ba6a70282c681c98baf83f47c231ff58` | `7ba7c9357dde775f2f27fc2ccfef610c430ffb3c6ead7011381785f039736a97` |
| Windows x64 | `efab948c5c733bba225a7b08c32df01212a8b5725c277e6ffdc185105bd2c783` | 无 |

[原生窗口测试](README.md#native-window-and-single-instance-behavior)使用优化版 GPUI、合成配置及随机回环端口。逐项检查隐藏时的流量、二次启动唤回原窗口、强制退出后的锁和监听释放、重新启动替换过期记录、正常退出保存窗口尺寸并清理文件。

Windows 的 `window` 范围仅在新建的 Server 2025 x64 虚拟机内运行。先用非交互窗口站验证首窗口被拒绝时的退出码 `25`、尺寸保留及资源清理。GPUI 要求窗口站具备 `WSF_VISIBLE`，正常启动测试因此在虚拟机已有的 `WinSta0` 上新建独立桌面，核实它不接收输入。两次测试均使用中等完整性的普通用户令牌，不修改窗口站权限或切换输入桌面。

macOS 须在支持 Metal 的 Apple Silicon Mac 本机控制台运行，使用普通用户、临时解压目录和 `sandbox-exec`，禁止外部网络、写入真实配置和执行安装脚本。

以下是 `eb73cada8d8d52ba2ab4d6fb812fd3a0779bc77c` 的独立窗口测试结果。两份 ZIP 均通过五项窗口行为和网络基线检查，摘要仅对应当次测试构建。

| 环境 | ZIP SHA-256 | 附加检查 |
| --- | --- | --- |
| [Windows Server 2025 x64](https://github.com/ultimatevegance/jetclash/actions/runs/50688328209) | `252aeefac5aa4178b075efe9efd99c1a33eb70c79d5c55f6e861bc3d5540f4a3` | 16 个嵌入着色器、无图形会话时拒绝启动及清理、安装文件完整性 |
| Apple Silicon 本机 | `e976eaeae0ff5d670d70e686205b89c9a43aa012e378d1b17066018172509b08` | 本地签名、DMG 与 ZIP 核对、从原始 ZIP 按摘要重新提取 |

`candidate` 要求八个任务全部通过，包括 `checks`、三个平台的 `native`、`assemble` 和三项虚拟机验收。合并后的 CI 产物保留七天。macOS 和 Windows 各用一台新虚拟机，以原始 ZIP 作为 `installed` 的升级包。另一台 Windows 虚拟机用同一份 Windows ZIP 执行 `window`。只重新构建升级前的对照包。核对产物 ID、提交、`SHA256SUMS.txt` 本身和六个文件的 SHA-256。每台虚拟机都须在验收前后通过整份清单检查。macOS 另将原始 DMG 只读挂载并与 ZIP 比对。手动运行没有发布权限。

在对应提交上用 [`scripts/review-candidate.py`](README.md#release-hold-maintainers) 获取候选包，校验运行记录、原始归档和所有文件。默认本地签名发布要求附注标签绑定首次完整成功的运行 ID、产物 ID 和清单摘要，标签、候选包和 `main` 须对应同一提交。标签流程在只读任务中取回原文件并复核，不重新打包应用。人工审批后、草稿上传结束后各复查一次提交、标签和候选来源。产物过期或重新执行过该次运行时，停止发布，须另发起一次完整验收。

`installed`、`window` 和 `candidate` 均不开启 TUN。窗口测试只观察窗口状态，不检查画面内容。真实管理员认证、后台许可撤销、实际桌面环境和物理网络出口仍须按最终包摘要单独验收。

## 两平台共用验收

- 普通启动只检查状态。服务就绪时从概览或托盘启用 TUN，应仅提交一次请求。由启用操作发起安装或修复时，确认一次后按系统要求授权，服务就绪且原配置仍有效时继续启用。在服务管理页单独安装或修复后，TUN 保持关闭。测试取消、窗口隐藏、配置切换和状态未知时不会误启用。

- 仅使用合成配置、可还原的测试系统和封闭测试链路。安装前记录网卡、路由、DNS、系统代理、PAC 以及防火墙的基线。分别验证 IPv4 和双栈、TCP/UDP、代理链、规则、Fake IP、物理出口和 DNS 实际采用情况。测试开启和关闭自动路由，DNS 的自动模式在两种情况下分别选择 `hijack` 和 `disabled`。
- 服务以系统权限运行固定的内置 Mihomo。客户端传递校验后的 JSON，包含连接所需的节点凭据。核验受保护的临时目录，检查磁盘配置的 TUN 始终关闭，停止后无凭据残留。对代理集执行首次缓存、手动和定时刷新、选择丢失、失败回滚及重开检查。
- 分别在启动、准备完成、提交中、接管后及重载时终止桌面、核心或服务。测试授权撤销、租约断开、睡眠唤醒、网络环境变化及重启。对照基线检查清理，外部更改必须保留。
- 丢失停止回执时，重开桌面应显示「TUN 状态未知」并阻止启动、重启及服务维护。在概览、设置或托盘选择「重试清理 TUN」。取消后记录必须保留；检查服务即使返回「已就绪」也不能清除记录。确认时若设置或会话已变，须拒绝本次请求。清理成功后仍须单独点击「启动内核」。清理失败时保留现场，禁止删除 `tun-recovery.json`、批量移除虚拟网卡或覆盖外部网络设置。
- 每次记录候选提交、最终包 SHA-256、系统与架构、实际操作及结果。禁止保存真实订阅、原始配置或私有网络日志。`scripts/ci-native.py service-core` 的隔离测试不覆盖真实系统接管。

## Linux amd64

便携 ZIP 不安装系统单元或授权工具，无法用于 TUN 提权。Debian 系统包单独构建，需原生 Linux amd64、Rust 工具链、binutils 和默认 Cargo 输出路径：

```sh
python3 scripts/package-deb.py
python3 scripts/package-deb.py --verify
deb="dist/$(python3 scripts/package-deb.py --print-name)"
dpkg-deb --info "$deb"
dpkg-deb --contents "$deb"
```

`--verify` 使用同一构建环境中的受信 release 二进制、资源、维护脚本和源码重建规范编码，逐字节核验候选包，不解包执行。保留对应构建产物及压缩工具环境。它不能独立为陌生二进制背书。

- 包管理器维护 `/usr/lib/jetclash` 下的应用、核心、资源、daemon 和授权工具，以及 `/usr/share/applications/app.justus.JetClash.desktop` 和 hicolor SVG 图标。启动器只调用普通客户端。系统单元在 `/usr/lib/systemd/system`；初装 `/etc/jetclash-tund` 为空。
- **TUN 要求系统已启用并正在使用 systemd-resolved 解析 DNS**。包只将其列为 `Suggests`，不代为启用、切换 DNS 或改写 `/etc/resolv.conf`。另需 Linux 6.5+、systemd、polkit 桌面认证代理、iproute2 和可用的 `/dev/net/tun`。具体限制见 [Linux 后端约定](../crates/tun/native/linux/README.md)。
- 初装仅启用并启动 `jetclash-tund.path`。用户在应用中明确授权后，监视器依据授权记录触发 `.service`。维护脚本不直接启动 daemon，不写授权记录。
- 升级前校验文件归属、权限、摘要和单元来源，先停监视器，再停服务，保留已核验的启用链接和授权。若旧 `prerm` 失败，新 `prerm failed-upgrade` 返回失败，要求 dpkg 回滚；旧 `postinst abort-upgrade` 按旧版摘要和实际单元重新检查，仅恢复原先已启用的监视器。遇到文件、链接、覆盖配置或单元冲突时停止，保留现场。不要强制覆盖或手动启动服务绕过检查。
- 卸包时停止监视器，撤销经验证的本包授权，再停本包服务并移除对应启用链接。陌生授权目录内容会阻止操作。

在隔离的 Linux 虚拟机内另验首次安装无授权、无 resolved 时普通客户端可用、授权取消、用户隔离、升级中断与回滚、单元冲突、卸载及重启。用合成网络检查 DNS、路由和接口在停止、超时和异常退出后恢复，确认其他服务和文件未受影响。不要在维护者主机或真实用户网络执行这些试验。
