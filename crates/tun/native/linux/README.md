# JetClash Linux TUN 系统包约定

目标环境：采用 asm-generic socket ABI 的 Linux（优先验证 x86_64，内核 ≥ 6.5，使用 `SO_PEERPIDFD`）、systemd 系统实例、polkit 和桌面认证代理、iproute2、已在使用的 systemd-resolved、可用的 `/dev/net/tun`。仅支持单一物理以太网或 Wi-Fi 默认出口、标准策略规则；双栈要求两个默认出口一致。系统必须已经通过 resolved 解析 DNS。程序不会启用或重新配置其他服务，不修改 `/etc/resolv.conf`。

只支持 systemd-resolved 的完整本机 stub。`/etc/resolv.conf` 必须是 root 所有的链接，最终指向 `/run/systemd/resolve/stub-resolv.conf` 或 `/usr/lib/systemd/resolv.conf`，唯一 nameserver 为 `127.0.0.53`。守护进程用受保护的 `/usr/bin/systemctl show` 读取 MainPID，核对 `/usr/lib/systemd/systemd-resolved` 身份及 `/proc` 中归该进程所有的 UDP/TCP 53 监听。状态检查、准备、提交和运行时复核都不发送 DNS 探测包。若无法读取相应进程和 socket 信息，或单个 socket 表达到 16 MiB，检查会拒绝接管。应用自带的独立解析器不在此检查范围。

## 打包与授权

由可信发行渠道提供签名的系统包。文件及其所有上级目录须 root 所有、组和其他人不可写、无可替换的符号链接。禁止从下载目录、便携包或用户目录直接提升任何程序的权限。便携包可继续提供无 TUN 功能，返回 `Relocate` 时引导用户使用系统包并重新启动受保护的应用。

| 包中路径 | 模式 | 来源 |
|---|---|---|
| `/usr/lib/jetclash/jetclash` | 0755 | 正式客户端，关闭调试驱动、外部插件和任意 IPC 转发 |
| `/usr/lib/jetclash/jetclash-tund` | 0755 | `jetclash-tun` 的同名 bin，无参数 |
| `/usr/lib/jetclash/jetclash-tun-authorize` | 0755 | 本目录 `authorize.rs`，以 `rustc --edition=2024 -O authorize.rs -o jetclash-tun-authorize` 单独构建 |
| `/usr/lib/systemd/system/jetclash-tund.service` | 0644 | 同名文件 |
| `/usr/lib/systemd/system/jetclash-tund.path` | 0644 | 同名文件 |
| `/etc/jetclash-tund` | 0755 | 包创建的空目录 |

另将受信 Mihomo v1.19.35 安装为普通可执行文件；应用负责验证并启动，守护进程不接收其路径。上述程序均不得设置 setuid、文件 capabilities 或用户可写的加载路径。`/usr/bin/pkexec`、`/usr/bin/resolvectl` 和 `/usr/sbin/ip` 或 `/usr/bin/ip` 须为系统提供的受保护实际文件。

包管理器仅启用并启动 `jetclash-tund.path`。不要直接启用 `.service`。在安装、修复、删除前检查包所有权清单、文件类型与摘要、实际单元 FragmentPath、别名、覆盖文件和 drop-in；有冲突则拒绝，禁止覆盖同名第三方文件或控制其单元。更新前停止本包会话，先停本包路径监视器再停本包服务；升级后再启用监视器。卸包时先撤销授权，仅删除通过所有权检查的本包文件，非空目录保留。勿用强制覆盖、通配删除或全局网络清理脚本。

`manage()` 仅在用户明确选择后使用固定的 `/usr/bin/pkexec --disable-internal-agent /usr/lib/jetclash/jetclash-tun-authorize install|repair|uninstall`。使用系统默认管理认证，禁止配置免认证的通用 pkexec 策略。管理员只为发起请求的 `PKEXEC_UID` 授权，限定唯一的本地普通账户（UID 1000–60000），不能传目标 UID。授权记录 `/etc/jetclash-tund/authorized` 是 root:root 0644 单链接文件，内容 `jetclash-tund-v1:<十进制 UID>\n`，不含密钥。写入锁定专用目录，用独占临时文件和原子 rename；遇到陌生文件、不同用户或残留 `.new` 时拒绝替换。

- 安装建立授权，`.path` 拉起服务。后续开关 TUN 无需再提权。删除账户或复用 UID **之前**必须撤销授权。
- 修复只重建缺失或已验证归本账户的授权记录。缺少包文件、损坏的授权、被屏蔽/限流的单元或不安全的权限由系统包管理流程处理。
- 卸载撤销本账户授权，守护进程发现记录消失时清理并退出；包的监视器保留至卸包。应用应先 `stop()`，再撤销。授权工具成功退出后，客户端最多等待约 40 秒确认 socket 消失（服务停止预算 35 秒，另留轮询及目录清理时间）。`OpenSettings` 不支持。
- `Incompatible` 表示客户端已验证系统包及本账户授权，但当前桌面进程或解析器环境不满足服务要求。仅提供经管理员确认的撤销，不自动重试授权或放宽进程校验。`pkexec` 必须由发行版安装为 setuid root，使用现有桌面认证代理。

## 信任边界

`/run/jetclash-tund` 由 systemd 创建。控制 socket 允许本机连接，授权在服务端完成；该目录只有 root 可替换条目。客户端核对目录、socket 类型及服务端 root 凭据。服务端核对授权 UID、`SO_PEERCRED`、存活的对端 pidfd、每包 `SCM_CREDENTIALS`、真实可执行文件路径和设备号/inode、UID 集合、初始命名空间、TracerPid 及可执行映射。拒绝代理进程转发、额外 fd、截断帧、用户库、匿名可执行代码和 JIT。因此沙箱、软件渲染 JIT、非 `/usr` 动态库、不同挂载命名空间或限制 `/proc` 的发行版可能不兼容。先在目标发行版验证，不要删除检查以绕过失败。

`CAP_NET_ADMIN` 用于网络设置，`CAP_SYS_PTRACE` 和 `CAP_DAC_READ_SEARCH` 用于跨 UID 核对 `/proc`；单元限制文件写入、设备和系统调用，包括禁止实际 ptrace 和 process_vm 操作。对端检查无法证明一个已被攻陷的同 UID 应用内部仍然可信。部署时应限制调试/注入（如发行版 LSM 策略），避免用户控制的代码加载、远程自动化和向外转交控制通道。TUN fd 本身可读写系统流量，必须仅移交给被验证的核心。授权涉及整机路由，不能视作按用户隔离的 VPN。

## 客户端生命周期

1. 在后台线程执行 `Session::prepare(Options { ipv6, mtu })`，MTU 为 1280–9000。仅申请非持久 `jctun%d`，`IFF_TUN_EXCL|IFF_TUN|IFF_NO_PI`，非阻塞，无 GSO。设备地址 `198.18.0.1/30`，双栈另加 `fdfe:dcba:9876::1/126`。`noprefixroute` 避免准备阶段接管对应网段。尚无分割默认路由或 DNS 改动。
2. 从 `device()`、`uplink()` 获取真实名称，`take_device()` 只调用一次。接收的 `SCM_RIGHTS` fd 带 `FD_CLOEXEC`；仅在启动特定普通用户核心的子进程文件动作中映射到固定 fd（如 3，同号时也要确保对本次 exec 可继承）。关闭多余副本，不要把控制 socket 传给核心。用宿主监督机制保证应用退出时核心随之退出，并检测核心异常死亡。
3. 固定 Mihomo 配置：顶层 `interface-name` 为返回的物理出口；`tun.enable: true`、`device` 为实际 TUN、`file-descriptor: 3`、`stack` 为 `mixed`、`system` 或 `gvisor`，MTU 一致、`auto-route/auto-redirect/auto-detect-interface/gso: false`、`dns-mode: disabled`、`dns-hijack: [any:53]`。启用内置 DNS，`fake-ip-range: 198.18.0.1/16`，双栈时 `fake-ip-range6: fdfe:dcba:9876::1/64`。使用明确的物理出口上游和引导解析，禁止系统 DNS 递归、订阅覆盖出口、会绕过绑定的出站和任意配置重载。IPv4 模式遇到 IPv6 默认路由或非本地 IPv6 地址时拒绝接管；更具体的原有路由和 DNS 域仍优先。
4. 核实新核心的受认证控制面、TUN 接管、出口绑定能力与配置后，**45 秒内**调用 `commit()`。只用 `ip route add` 在 main 表添加两条 IPv4 `/1`（双栈再加两条 IPv6 `/1`），metric 42761。FIB 查询验证普通流量走 TUN、指定物理接口的流量走原出口。这不能替代对真实 Mihomo 出站 `SO_BINDTODEVICE` 的验证。随后只在自有 ifindex 上向 resolved 设置 `198.18.0.2` 及 `~.`，要求该接口由 JetClash 独占。
5. 提交后应用每 1 秒调用 `check()` 续租，8 秒未续租则失效。守护进程同时等待 listener、活动通道和 pidfd，最多保留 8 个等待首包的连接，空闲约 1 秒即关闭。约每 5 秒核对物理接口、地址、路由及 DNS，发生变化时撤销会话，不自动迁移。同步复核耗时不计入提交后的续租窗口；准备阶段仍为 45 秒。准备、提交各给外部工具合计 15 秒，周期复核给 5 秒，清理独立计时。`check()` 返回的是最近一次后台核验后的租约状态。任何失败都要关闭核心和 fd；变更 TUN 参数须重建完整会话，不能复用已关闭的 Go fd。
6. 主动 `stop()` 后停止核心并关闭全部副本；重复停止安全。断连、租约到期、授权撤销、SIGTERM 和失败路径均尝试 revert 自有接口 DNS、逆序精确删除已添加路由并关闭接口。最后一个设备 fd 关闭才会销毁非持久设备。SIGKILL、掉电或工具超时无法保证执行析构；应用检测到失联必须终止该核心，不能依赖新守护进程按名称猜测并删除旧接口。

IPC 仅为 `/run/jetclash-tund/control` 上的 `SOCK_SEQPACKET`，每帧 36 字节，尾部 `JC1`。请求首字节：状态 1、准备 2、提交 3、检查 4、停止 5。仅准备允许第 1 字节为布尔值，第 2–3 字节为大端 MTU（从零计数），其余数据区为零。响应码 10 成功、11 忙、12 拒绝、13 失败。准备成功携带一个 fd 和两个 16 字节 NUL 填充的接口名；其他成功回执在第 1 字节回显操作码，其余数据区为零。非成功响应的数据区必须全零。仅已提交的会话可以续租。

每个连接最多一个会话，单机最多一个活动会话。外部工具使用最小环境和固定参数，单次 2 秒；客户端发送超时 2 秒，等待状态及续租回执 6 秒、准备 20 秒、提交 22 秒、停止 17 秒。失联会触发撤销，只有收到有效停止回执才能确认清理。不得开放原始 IPC 中继。

## 验收（仅在隔离的 Linux 客体内）

使用快照、虚拟网卡、隔离测试网关、合成 DNS 与测试节点。禁止宿主桥接真实订阅、操作宿主代理或复用第三方 VPN。以下步骤均在客体执行：

1. 运行 `cargo test --offline -p jetclash-tun`（独立 crate 可用 `--manifest-path crates/tun/Cargo.toml` 代替 `-p`），并用 `systemd-analyze verify` 检查已安装的两个单元。记录接口、路由、规则、resolved 每链路状态及 resolv.conf 内容/链接。
2. 验证未授权、认证取消、授权一次、重启后免重复授权；拒绝另一个账户、同 UID 测试程序、冒名副本、注入库、转交 socket、无效帧和第二个会话。正向测试必须通过系统安装的真实客户端调用上述 Rust API，无测试后门。
3. 分别验证单栈和双栈、MTU 边界、准备后未接管、核心继承正确 fd、提交后 TCP/UDP/DNS 与物理出口抓包无回环。核对 `ip -4/-6 route show table main`、`ip route get` 及 `resolvectl status`，确认原默认路由及其他连接 DNS 不变。
4. 在客体制造已有 `/1`、已占用地址、策略路由、双默认出口、已有 `~.`、提交时 resolved 拒绝、核心初始化失败等情况。验证拒绝或回滚，原有对象逐项保持。测试断网、换网、停止续租、崩溃、SIGTERM、守护进程被强杀及核心被强杀；比较恢复后的基线，确认所有 fd 关闭，最后验证修复、撤销和卸包。
5. 验证两种受支持的 stub 链接；切换到直连上游配置、禁用本机监听或在准备后切换解析器时，应在接管前拒绝。运行中失去 stub 应清理。使用不兼容的桌面渲染环境确认已授权用户仍可撤销。核对 systemd 沙箱中 MainPID、监听 inode、进程映射及真实客户端续租，确认空闲连接不延迟活动请求。
