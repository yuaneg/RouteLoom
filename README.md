<div align="center">
  <img src="assets/RouteLoom.png" alt="RouteLoom 两条交织的线路" width="128">
  <h1>RouteLoom · 免费开源的 OpenVPN 客户端</h1>
  <p>导入 OpenVPN 配置，在 Mac 菜单栏或 Windows 系统托盘管理多条 VPN 线路。</p>
  <p><a href="https://github.com/yuaneg/RouteLoom/releases/latest/download/RouteLoom-macOS-universal.dmg">下载 macOS 版</a> · <a href="https://github.com/yuaneg/RouteLoom/releases/latest/download/RouteLoom-Windows-x64-Setup.exe">下载 Windows 版</a> · <a href="https://github.com/yuaneg/RouteLoom/releases/latest">发行说明与校验文件</a></p>
</div>

RouteLoom 是免费开源的 OpenVPN 客户端，支持多线路并发、TOTP 动态验证码、智能 DNS 和断线重连。两端都内置 OpenVPN，请自备可信的 `.ovpn` 或 `.conf` 文件和登录凭据。

| 系统 | 安装包 | 安装与使用 |
| --- | --- | --- |
| macOS 13 及以上，Intel 或 Apple Silicon | [通用 DMG](https://github.com/yuaneg/RouteLoom/releases/latest/download/RouteLoom-macOS-universal.dmg) · [SHA-256](https://github.com/yuaneg/RouteLoom/releases/latest/download/dmg-SHA256SUMS.txt) | [安装到应用程序并授权网络助手](#安装与导入) |
| Windows 11 x64，Intel 或 AMD | [安装程序](https://github.com/yuaneg/RouteLoom/releases/latest/download/RouteLoom-Windows-x64-Setup.exe) · [SHA-256](https://github.com/yuaneg/RouteLoom/releases/latest/download/RouteLoom-Windows-x64-Setup.sha256) | [安装、导入与排障](windows/README.md) |

**Windows 用户**请先断开 VPN 并从托盘退出 RouteLoom。无需卸载其他 OpenVPN。安装程序会复用兼容的交互服务，必要时创建独立服务。安装器和客户端尚未签名。macOS 版采用 ad-hoc 签名，未经 Apple 公证。

[Windows 客户端](windows/) 使用 WinUI 3、C++/WinRT 和 C++20，[macOS 客户端](macos/) 使用 Swift 和 Rust。两端独立构建，共用版本号和发布流程，分别管理网络权限、驱动和凭据。

RouteLoom is an open-source OpenVPN client for macOS 13+ and Windows 11 x64. Both packages include OpenVPN and support concurrent connections, TOTP and split DNS.

以下菜单栏、钥匙串和网络助手说明适用于 macOS。Windows 的对应操作见 [Windows 指南](windows/README.md)。

## 用 RouteLoom 连接 OpenVPN

- **导入即可连接**。应用已内置 OpenVPN，无需安装 Homebrew 或 Docker。请自备 VPN 配置和登录凭据，RouteLoom 不提供 VPN 服务。
- **自动生成 TOTP 动态验证码**。支持单独使用动态码，也支持「固定密码 + 动态码」。掉线重连时，如果当前验证码已用过，客户端会等到下一轮再提交。
- **检测隧道健康并自动重连**。空闲时仍会检查 OpenVPN 心跳和隧道网关。确认失联后只重拨受影响的线路，也可以单独监测常用内网服务。[检测和重连条件](#health)
- **多 VPN 智能解析默认开启**。优先匹配 VPN 业务路由，包括 VPN 指定的公网 IP。外网跟随系统 DNS 出口，支持代理 TUN 和 Fake-IP，不依赖特定客户端。[解析规则与专用域名](docs/routing.md#smart-dns)
- **同时访问多个内网**。开发和测试 VPN 可以一起连。RouteLoom 按目标 IPv4 网段分流，未匹配的流量继续走原来的网络。

## 智能 DNS 如何动态维护路由表？

**连上另一个代理后，内网域名还能解析，网页却打不开？** 代理开启 TUN 模式后，可能把发往内网的流量引到了自己的虚拟网卡。RouteLoom 默认开启智能 DNS，在解析域名时检查返回的 IPv4 地址实际会走哪条线路。

以开发 VPN 下发的 `10.80.0.0/16` 为例，访问 `git.corp.example` 时，智能 DNS 可根据域名规则或解析结果选择 DNS 服务器，得到 `10.80.5.20`。接下来会发生什么，取决于 macOS 路由表。

| 当前情况 | RouteLoom 的处理 |
| --- | --- |
| 目标 IP 已走开发 VPN | 沿用现有路由 |
| 其他应用的 TUN 用更具体的网段抢走真实业务流量 | 尝试添加 `10.80.5.20/32`，只把这个 IP 指回开发 VPN |
| 地址来自外部隧道 DNS，且属于该接口探测到的 Fake-IP 范围 | 保留代理的 DNS 回答，跳过该虚拟地址的 VPN 主机路由修复 |
| 域名换了 IP，新地址在所有已授权网段之外 | 保留系统选路，不为它添加 VPN 路由 |

浏览器拿到 IP 后，macOS 仍按路由表选择出口。修复只针对已授权的业务网段，不覆盖已有的单 IP 路由，也不抢占其他 RouteLoom 线路。每条隧道同时最多保留 128 条 DNS 修复路由。如果补过的路由被外部工具移除，下次解析时可以再次修复。[查看分流规则和排查示例](docs/routing.md#smart-dns)

## 安装与导入

> **v2.0 独立安装** 🔐 首次打开时线路列表为空。不会读取或迁移 1.x 的配置、钥匙串、授权和路由记录。请重新导入原始配置并授权。旧版遗留的公网单主机规则不再生效。

1. 准备运行 macOS 13 或更高版本的 Intel 或 Apple Silicon Mac。首次启用网络助手仍需管理员授权。
2. 从 [Releases](https://github.com/yuaneg/RouteLoom/releases/latest) 下载 **RouteLoom-macOS-universal.dmg**，两种芯片共用同一个安装包。双击打开磁盘镜像，将左侧的 RouteLoom 拖到右侧的「应用程序」文件夹。复制完成后推出镜像，从「应用程序」启动。发布包使用 ad-hoc 签名，未经 Apple 公证，macOS 可能阻止启动。也可审阅源码后自行构建。
3. 首次打开应用时，按 macOS 提示安装网络助手。每个 Mac 用户首次启用时需管理员确认一次。取消后仍能管理线路，下次连接会再次提示。请只导入可信来源的配置。
4. 在菜单栏选择“导入线路”。只选一个可信的 `.ovpn` 或 `.conf` 文件。证书和密钥可以内嵌，也可以使用相对路径或绝对路径。外部文件导入时必须可读，单个最大 4 MiB，拒绝符号链接。
5. 根据配置选择证书、静态密码或 TOTP，点击“导入并连接”。支持加密私钥、PKCS#12 和静态挑战 SCRV1。

如需校验 DMG，将同一版本的 `dmg-SHA256SUMS.txt` 放入下载目录，在该目录执行 `shasum -a 256 -c dmg-SHA256SUMS.txt`。也可以下载 ZIP 版，使用 `SHA256SUMS.txt` 校验。

### 如何设置 OpenVPN 的 TOTP 双因素认证？

选择 TOTP，填写用户名和 **Base32 密钥**。这里需要的是生成验证码的密钥，不能直接填写手机上显示的六位验证码。密钥保存在本机钥匙串，客户端默认每 30 秒生成一个六位验证码。

请遵守组织的 MFA 政策。将固定密码和 TOTP 密钥放在同一设备上会降低因素隔离性。

**高级设置默认折叠。** 只有私钥或 PKCS#12 文件加密时才需要填写解锁密码。选择 TOTP 后，如果服务器要求「固定密码 + 验证码」，展开高级设置填写固定密码。仅用动态码时留空。

### 管理线路

点击菜单栏图标可单独开关线路或全部断开。关闭窗口后仍会运行。修改账号时，先断开对应线路，再点击开关旁的铅笔图标。仅编辑页可删除线路，确认删除后会清理应用保存的副本和对应凭据，保留原始文件。

**网络助手一直提示授权失败怎么办？** 在菜单栏的「设置 → 网络助手管理」选择「重新授权并修复」。确认后会断开当前应用的线路，重新注册并启动共享服务，再核对授权和助手响应。修复可能影响同一台 Mac 上的其他用户，保留已有用户授权、线路配置和钥匙串。若系统不再弹出授权框，点击「手动修复指引」查看检查步骤。线路卡片上的「授权失败怎么办？」也能打开指引。请逐行查看，勿整页粘贴到终端。此入口适用于包含助手修复功能的源码构建。

## 🌐 智能 DNS 与网络诊断

**升级到 v2.0.27 后，所有线路下次连接时自动使用多 VPN 智能解析和 Fake-IP 探测。** 旧版手动关闭的线路也会启用。普通域名可能发给参与解析的 VPN，请只连接可信线路。

在「编辑线路 → 高级设置」中按用途填写下列项目。

| 需求 | 操作 |
| --- | --- |
| 公司域名只允许指定 VPN 解析 | 在「仅本线路解析」填写 `corp.example`，包括子域名。确认目标线路在线 |
| 浏览器访问内网站点时跳过系统代理 | 打开「自动绕过系统代理」，按需填写「额外域名」。留空使用 `*.300.cn` |
| 检查内网服务的 TCP 端口 | 在「内网服务检测」填写如 `10.80.5.20:443`。只检测能否建立连接 |

「自动绕过系统代理」是这里唯一的开关。关闭它不影响 DNS 或路由保护。

**两条 VPN 都只下发全局 DNS，先连接哪一条？** 假设开发线负责 `10.80.0.0/16`，测试线负责 `10.90.0.0/16`，两条都下发了 DNS 服务器和 `DNSMODE full`。没有专用域名规则时，转发器会比较各条线路和主网络的 IPv4 答案。下面先以没有其他 TUN 的情况为例。

| 本机 DNS | 开发线 DNS | 测试线 DNS | 采用的结果 |
| --- | --- | --- | --- |
| 公网地址 | 域名不存在 | `10.90.2.8` | 测试线的地址，匹配 `10.90.0.0/16` |
| 域名不存在 | `10.80.1.6` | 超时 | 开发线的地址 |
| 公网地址 | 其他公网地址 | 其他公网地址 | 没有地址匹配 VPN 路由时，优先采用本机答案 |

**公司的 Git 域名解析出公网 IP，能走 VPN 吗？** 能。只要该地址命中 VPN 下发并生效的单主机路由，RouteLoom 就优先选择命中它的答案。地址看起来像公网 IP，也可以属于公司线路。

**代理和 VPN 应该先开哪个？** 两种顺序都支持自动重新评估。v2.0.28 起，RouteLoom 读取系统公布的 DNS 和路由表，不扫描代理进程或本机端口。普通 IPv4 查询优先选择命中 VPN 业务路由的真实地址。系统 DNS 经其他 TUN 时，其余地址优先使用该路径返回的回答。代理 TUN 最终使用哪个节点或是否直连，由代理自己的规则决定。

**VPN 只下发路由，代理又返回 Fake-IP，怎么办？** macOS 和 Windows 的智能 DNS 在比较普通域名的 IPv4 答案时，会保留系统 DNS 出口，并通过主网络接口直查可用的物理网卡 DNS。两条路径即便使用同一个 DNS 地址，也可能收到不同答案。图中以两条 VPN 为例，实际参与查询的线路取决于 DNS 配置。

![系统 DNS 和物理网卡直连 DNS 并行查询，真实 IP 命中业务路由时优先走 VPN](assets/dns-routing.png)

例如，VPN 只下发了 `203.0.113.42/32`，代理返回 `198.18.0.33`，物理网卡直查返回 `203.0.113.42`。智能 DNS 会选择命中该路由的真实地址。如果没有答案命中业务路由，就保留代理的有效回答。只有公司 DNS 能解析的域名仍需要可用的公司 DNS。

**切换网络后需要重连吗？** 通常不需要。v2.0.29 起，网络助手监听 macOS 网卡、DNS 和路由变化，合并重复通知后重新选路。代理只在内部切换 Fake-IP 模式时，普通 DNS 回答也能触发后台复核。环境稳定时约每 5 分钟兜底检查一次。只有私有回环监听、缺少系统可见的 DNS 路径或真实业务网段和虚拟池重叠时，仍可能需要配置代理的域名例外。详见[触发条件和排查步骤](docs/recovery.md#dns-events)。

**哪些 DNS 能看到域名？** 未指定归属的域名可能同时发给主网络、VPN 和其他已识别的虚拟网卡 DNS。物理网卡直查可能绕过代理和加密 DNS。对敏感域名，在对应线路的「仅本线路解析」中填写 `corp.example`，其子域名也生效。该线路在线且共享转发器正常时，查询失败也不会转给其他线路或本机。代理例外列表和专用 DNS 域名分别设置。

**Fake-IP 保护如何工作？** 发现可用的外部隧道 DNS 后，后台会查询随机的 `.invalid` 域名，并按需用几个公开网站交叉验证。匹配的虚拟地址不参与 VPN 路由学习。v2.0.30 起，如果让出冲突地址后会走返回答案的外部隧道，RouteLoom 会拆分或撤回自己的 VPN 路由，包括 VPN 明确下发的单个 /32。代理退出后重新规划。[探测范围与限制](docs/routing.md#fake-ip)

**菜单栏 → 网络诊断…** 输入域名或 IPv4 地址，可对比线路分配的网段与 macOS 当前实际出口。诊断使用系统解析器，最多显示 8 个 IPv4 地址，不访问目标网站。显示的匹配 DNS 配置不能证明实际使用了哪台服务器。

## 🟢 菜单栏连接状态

至少一条线路已连接时，菜单栏图标变绿。没有线路连通时，图标恢复系统默认颜色，包括所有线路都在拨号或等待重连的情况。

「导入线路」移到了「我的线路」右侧。窗口高度随线路数量调整，卡片把连接状态、网卡、路由数和时长放在同一行。打开菜单栏即可先看到每条线路的状态，再选择单独开关或批量操作。

点击开关旁的铅笔即可编辑线路。连接期间点击会提示先断开，当前连接保持不变。删除入口只在编辑页显示，操作前会再次确认。

## 🧭 系统代理例外

打开「线路开关旁的铅笔图标 → 高级设置」。开启「自动绕过系统代理」时，**新建线路或将「额外域名」留空，默认使用 `*.300.cn`**。填写其他域名会替换该默认值。要同时保留两者，可填写 `*.300.cn, corp.example`。生效路由和符合条件的下发域名仍会自动加入例外。实际出口由 IP 路由决定。[匹配规则](docs/routing.md#proxy-bypass)

- 🔄 **检查更新**　点击菜单栏图标 →「检查更新…」，对比当前版本和 GitHub 最新正式版。只在点击时联网，不自动安装。[检查方式与验包](docs/engine.md)
- 🛤️ **业务路由修复**　切换 TUN 后，[路由管理器](macos/src/manager.rs)约每秒为所有在线线路统一检查一次路由。助手补回缺失规则，遇到网段冲突时尝试细分。同一单机地址无法细分时，卡片显示「部分路由冲突」。[查看示例](docs/routing.md#route-guard)
- 🌐 **跟随系统选路**　OpenVPN 服务器连接由 macOS 选择出口，各条线路的业务地址继续使用独立的 utun。

从「线路开关旁的铅笔图标 → 高级设置」可关闭默认开启的「自动绕过系统代理」。开启时，系统代理例外可能影响同一网络服务上的其他应用。仅对可信 VPN 开启。升级时请先退出旧版，替换应用后按提示更新网络助手。

## 🧭 工作原理

**访问域名时，先查地址，再选出口。** 假设开发线下发了 DNS 服务器 `10.80.1.53`、域名 `corp.example` 和路由 `10.80.0.0/16`。浏览器使用系统解析、直接联网时，访问代码仓库的过程如下。

```mermaid
flowchart TD
    app["浏览器访问 git.corp.example"] --> resolver["macOS 将查询交给 RouteLoom 本地转发器"]
    resolver --> match["匹配最长域名后缀 corp.example"]
    match --> dns["向 10.80.1.53 查询，走开发 VPN"]
    dns --> answer["得到网站地址 10.80.5.20"]
    answer --> route{"macOS 查询网站 IP 的路由"}
    route -->|"只有开发线的 /16"| dev["开发 VPN"]
    route -->|"测试线另有更具体的 10.80.5.0/24"| test["测试 VPN"]
```

**查域名和访问网站可以走不同的 VPN。** RouteLoom 为 macOS 配置临时解析器和 IPv4 路由。转发器根据域名选择上游 DNS，macOS 根据返回的 IP 选路。直接访问 IP 时跳过域名查询。应用自带的加密 DNS 或代理可能改变这个过程。

### 🔎 智能 DNS 如何选择上游？

| 连接时收到的配置 | 实际行为 |
| --- | --- |
| 线路没有可用的 IPv4 DNS | 该线路只参与 IP 分流，不提供 DNS 上游 |
| 只有 DNS 地址，没有专用域名、下发域名或 full | 不使用该线路的 DNS 地址，不额外添加 DNS 路由 |
| DNS 地址和匹配域名 | 匹配该域名及其子域的查询使用 VPN DNS。多条线路匹配时，最具体的后缀优先 |
| 有可用的 `DNSMODE full` 线路 | 未匹配专用域名和下发后缀时，并行比较参与线路和外部 DNS 的 IPv4 答案，优先匹配最长的 VPN 路由前缀 |

主网络 DNS 不可用时，可继续使用有效的 VPN 或虚拟网卡 DNS。详见[多线路选择与缓存规则](docs/routing.md#smart-dns)。

全局 DNS 不会把所有网站流量改走 VPN。**卡片显示「已连接」只说明隧道已建立。** 如果域名能解析但打不开，先检查返回地址的出口，再查 VPN 服务器的出口。[查看命令和 TUN 排查示例](docs/routing.md)

### 🔧 连接和断开时做了什么？

1. **🔑 各自拨号。** 每条线路有独立的 Rust 进程和 OpenVPN 进程。前者准备凭据，后者与服务器完成认证和加密通信。一条线路等新验证码时，另一条可以继续工作。
2. **🗺️ 读取服务端下发的路由。** OpenVPN 收到 `PUSH_REPLY` 后，Rust 提取隧道地址、网关、目标网段和 DNS 选项。应用关闭 OpenVPN 自行修改网络的功能，先排除本地直连网段，再处理线路之间的重叠。
3. **🚦 让流量各走各的。** 网络助手校验授权，创建 macOS 的虚拟网络接口 `utun`，添加分流规则并按需注册临时 DNS。Rust 在接口和 OpenVPN 之间转发数据。TUN 传递 IP 包，TAP 则额外处理以太网帧和网关地址解析。
4. **🔌 收好临时路由。** 主动断开时，客户端停止重试并释放对应接口，系统清理关联路由和该线路的临时解析器。重连时重新读取服务器下发的配置。

想读代码？从[拨号流程](macos/src/main.rs)、[路由计算](macos/src/routes.rs)、[网络助手](macos/src/desktop.rs)和[数据转发](macos/src/bridge.rs)开始。

### 📚 想知道 Mac 上发生了什么？

- [虚拟网卡是怎么创建的？](docs/tunnel.md) 从一个浏览器请求看懂 utun、TUN 和 TAP。
- [两条 VPN 撞上同一个网段怎么办？](docs/routing.md) 看分流、DNS 和路由排查实例。
- [点了断开，网络怎么恢复？](docs/recovery.md) 区分主动断开、休眠、自动重连和卸载。
- [为什么不用装 Homebrew 了？](docs/engine.md) 了解内置引擎、源码和验包方法。

## 🧩 两条线路都说“这个地址归我”，听谁的？

假设开发环境下发 `10.80.0.0/16`，测试环境下发更具体的 `10.80.5.0/24`，家中局域网是 `192.168.1.0/24`。连上两条线路后，浏览器和终端都会使用系统路由。

| 目的地址 | 出口 | 原因 |
|---|---|---|
| `10.80.5.20` | 测试环境 | 更具体的网段优先 |
| `10.80.8.20` | 开发环境 | 命中较宽的网段 |
| `192.168.1.10` | 本地网络 | 直连网段优先 |
| 没有匹配 VPN 路由的公网网站 | 原有出口 | 忽略 VPN 推送的默认路由 |

相同前缀按保存顺序决定优先级。应用会为已保存线路保留最近一次成功应用的网段记录，避免更宽的线路在另一条离线时接管其地址。失败的连接不会发布新记录。在线客户端约每秒检查一次缓存、线路列表和本地直连网段，只有分配结果改变才重建接口。切换期间可能短暂不可达。

## ⚖️ 和其他客户端怎么选

| 客户端 | 更适合的场景 |
|---|---|
| **RouteLoom** | 多个内网长期并用，想按服务端下发的私有 IPv4 网段自动避让，并在重拨时自动换用新 TOTP。无需给每条线路填写探测地址。 |
| [Viscosity](https://www.sparklabs.com/viscosity/) | 同样能同时连接多个 VPN，还提供分域 DNS、脚本和更细的路由配置，适合需要这些功能或同时使用 Windows 的团队。 |
| [OpenVPN Connect](https://openvpn.net/connect-docs/macos-faq/) | 适合按需切换配置。官方 macOS FAQ 说明一次只能激活一条连接。需要同时访问两个环境时，RouteLoom 可以省去来回切换。 |
| [Tunnelblick](https://tunnelblick.net/cPreferences.html) | 支持并发连接、DNS/WINS 和网络监控。需要手动调整这些选项时可优先考虑。RouteLoom 统一采用本地优先和按前缀分流的策略。 |

RouteLoom 不提供全局 VPN、IPv6 分流或断网保护。断开后 macOS 按剩余路由转发流量。

<a id="health"></a>

## 🔄 隧道健康检测与自动重连

**默认开启，无需填写检测地址。** RouteLoom 会检查 OpenVPN 是否响应、是否收到经过认证的数据，以及隧道网关能否回复。即使没打开内网网页，也能从服务端心跳确认线路仍然可用。

| 线路状态 | 含义 |
| --- | --- |
| 🟢 已连接 | 线路已建立，有可用路由。具体内网服务仍可能单独故障。 |
| 🟡 检测中 | 正在确认隧道响应，或刚从休眠唤醒。连接会保留。 |
| 🟠 网络异常 / 无可用路由 | 查看卡片上的原因，区分路由冲突、DNS 故障、内网服务不可达等情况。 |
| 🔵 等待重连 | 线路已中断，应用将按提示重试。 |

**正常空闲不会单独触发重拨。** 同一条隧道的网关至少回复过两次，随后连续三次检测超时，且至少 30 秒没有收到 VPN 回包，客户端才会根据网关检测重拨。如果网关一直不响应 ping，又没有服务端心跳，客户端会显示「检测中」并保留连接。配置文件和服务端明确设置的心跳超时仍然生效。

**可选的内网服务检测**。断开线路，点击铅笔 →「高级设置」→「内网服务检测」，填写本线路内一个稳定服务的私有 IPv4 和端口，例如 `10.0.0.8:443`。每约 10 秒尝试一次 TCP 连接，连续失败三次提示异常，恢复后自动清除。检测仅使用本线路的网卡和生效路由，不发送应用数据。单个服务故障不会触发重拨。

转发停止后，客户端会先释放旧接口和控制连接，助手随之撤回该线路的 DNS 与代理例外，再由客户端尝试重连。**重连期间没有断网保护**，系统可能使用剩余路由和 DNS，请按需暂停内网访问。

假设验证码每 30 秒更新一次。上次登录用了 09:00:00 这一轮的验证码，09:00:08 网络突然断开。即使 09:00:12 网络已经恢复，动态线路也会等到 09:00:30 生成新码。此时看到“等待新验证码”，说明客户端正在避免重复提交。

- **切换其他代理的 TUN 后**，如果 OpenVPN 服务器的出口从一张 utun 切换到其他接口，连续约 1.5 秒保持新出口且没有收到隧道数据，客户端会提前重拨。这个时间只用于确认变化，恢复还需等待握手和认证。
- 其他传输失败或已建立的隧道意外退出时，按 3～60 秒退避重试。唤醒通知会立即发起复检或加速等待中的重试。手动断开、明确的认证或配置错误会停止重试。
- 同一线路记录上次使用的 TOTP 周期，跨进程避免重复提交，临近过期时等待新周期。请遵守组织的 MFA 政策。将固定密码和 TOTP 密钥放在同一设备上会降低因素隔离性。

详见[网络恢复和排查](docs/recovery.md)、[健康检测](macos/src/health.rs)、[出口检测](macos/src/transport.rs)和[重连策略](macos/src/reconnect.rs)。

## 🛡️ 一次授权，日常连接免打扰

首次打开应用时由 macOS 授权安装网络助手。**RouteLoom 不保存管理员密码。** 首次使用 2.x 需要独立授权。系统授权与 VPN 账号登录相互独立，服务端要求的密码、验证码或钥匙串提示仍可能出现。

| 操作 | 需要 Mac 管理员确认吗？ |
|---|---|
| 首次安装、首次启用当前系统账号、升级旧版助手 | 需要 |
| 导入线路、增加私有网段、更换私有网关 | 已授权后无需确认 |
| 断网重拨、唤醒后恢复 | 已授权后无需确认 |
| 网络助手二进制发生变化、助手已卸载 | 需要重新确认 |

### 凭据和权限

- 新导入的密码和 TOTP 密钥使用 macOS 钥匙串。导入的配置、证书和私钥副本保存在用户应用数据目录。数据目录为 `~/Library/Application Support/RouteLoom`。请保护好该目录，不要将其上传到仓库。
- 网络助手以 root 运行，核对已授权的 macOS 用户和调用进程的代码哈希。当前版本采用 ad-hoc 签名，助手与应用内 Rust 引擎必须匹配。升级后请使用同一版本。
- 从 v2.0.4 起，RouteLoom 要求隧道地址和网关为私有 IPv4，接受私网和服务器下发的公网单主机路由（/32）。助手拒绝默认路由、公网网段和本地网络冲突。共享同一 IP 的网站会同时受影响，请只连接可信服务器。
- 这项授权适用于当前用户通过该版本客户端导入的所有可信线路。管理员可检查 `/Library/PrivilegedHelperTools/org.routeloom.app.users` 中的用户编号。
- 退出应用后，运行仓库中的 `卸载网络助手.command` 可移除助手和授权记录。卸载不会删除用户配置。

<a id="cleanup"></a>

## ⚙️ 设置与卸载

从 v1.2.0 起，点击 Mac 顶部的 RouteLoom 图标，打开 **设置**。

| 想做什么 | 去哪里 | 会保留什么 |
|---|---|---|
| 换密码、查看凭据来源或清除某条线路的凭据 | 🔑 凭据管理 | 线路和证书副本。请先断开这条线路。外部账号文件不会被改写。 |
| 撤销系统授权，暂时不用 VPN | 🛡️ 网络助手管理 → 移除助手 | 线路和钥匙串。再次连接或重新安装助手时需要管理员确认。 |
| 连同数据一起删除，或保留部分数据后卸载 | 🗑️ 卸载 RouteLoom… | 自己勾选。确认后断开线路，按所选范围清理，将当前应用移到废纸篓。 |

**只把 App 拖进废纸篓，系统助手和钥匙串条目仍可能留在电脑上。** 想从头开始，请先备份无法重新获取的 TOTP 密钥和证书，再选择卸载并保留所有清理选项的勾选。清理用户数据不可撤销，移除助手会影响这台 Mac 上所有使用 RouteLoom 的用户。请先退出其他用户正在运行的客户端。

如果只删除凭据，请在重新连接前编辑线路，重新填写所需的密码、TOTP 和私钥密码。如果只删线路却保留钥匙串，重新导入时不会自动匹配旧凭据。

### 🔍 手动检查残留

以下命令适用于 **v2.0.2 起**的独立安装。`org.routeloom.app` 是所有 Mac 通用的应用标识，也是钥匙串服务名，不用替换成你的用户名。`$HOME` 指当前账号的个人目录。系统网络助手 `org.routeloom.app.network` 由本机用户共用。

以下命令只读，不输出密码或密钥。在「终端」执行。服务或文件不存在时显示找不到属于正常现象。

```sh
launchctl print system/org.routeloom.app.network 2>/dev/null | grep 'state ='
for f in \
  /Library/LaunchDaemons/org.routeloom.app.network.plist \
  /Library/PrivilegedHelperTools/org.routeloom.app.network \
  /Library/PrivilegedHelperTools/org.routeloom.app.users \
  /var/run/org.routeloom.app.sock \
  "$HOME/Library/Application Support/RouteLoom" \
  "$HOME/Library/Preferences/org.routeloom.app.plist" \
  "$HOME/Library/Caches/org.routeloom.app" \
  "$HOME/Library/Saved Application State/org.routeloom.app.savedState"
do
  if [ -e "$f" ] || [ -L "$f" ]; then printf '仍存在  %s\n' "$f"; fi
done
security find-generic-password -s org.routeloom.app >/dev/null && echo '钥匙串仍有匹配项'
```

- `.users` 是获准使用助手的本机用户编号，`.sock` 是运行时通信接口。检查助手时同时核对服务和文件。
- 用户数据目录为 `RouteLoom`，其中有 `profiles.json`、按 UUID 命名的导入副本、`Pushed` 路由缓存和 `Counters` 验证码周期记录。不要把这个目录或其中的私钥发到 Issue。
- 钥匙串命令只检查第一条匹配记录。遇到权限错误时请到「钥匙串访问」核实，不能据此判断已清空。

### 🧹 App 已删除，怎样手动清理？

1. **退出所有客户端。** 从菜单栏断开并退出 RouteLoom。关闭窗口仍会在后台运行。若只想撤销授权，做完第 2 步即可。
2. **移除系统助手与授权。** 在可信的完整源码目录中检查 `macos/desktop/uninstall.sh` 后运行 `./卸载网络助手.command`，输入 `REMOVE` 确认。没有源码时，可在终端使用下面的等效命令。只执行其中一种方式。若管理员认证失败或服务仍在运行，先解决错误再继续。

```sh
sudo /bin/sh <<'END_ROUTELOOM'
set -eu
name=org.routeloom.app.network
if /bin/launchctl print "system/$name" >/dev/null 2>&1; then
  /bin/launchctl bootout "system/$name"
fi
if /bin/launchctl print "system/$name" >/dev/null 2>&1; then
  echo '助手仍在运行，停止清理'
  exit 1
fi
tool="/Library/PrivilegedHelperTools/$name"
if [ -x "$tool" ] && /usr/bin/grep -aq -- '--clear-proxy-leases' "$tool"; then
    "$tool" --clear-proxy-leases
fi
/bin/rm -f /Library/LaunchDaemons/org.routeloom.app.network.plist \
  /Library/PrivilegedHelperTools/org.routeloom.app.network \
  /Library/PrivilegedHelperTools/org.routeloom.app.users \
  /var/run/org.routeloom.app.sock
END_ROUTELOOM
```

3. **删除钥匙串条目。** 用 Spotlight 打开「钥匙串访问」，搜索 `org.routeloom.app`。检查每条记录的服务名，仅删除服务名完全匹配且确认属于本应用的通用密码条目。再次搜索，确认不再有匹配记录。
4. **移除本机用户数据。** 在访达按 `⌘⇧G`，逐一进入上方检查命令列出的用户目录。检查并备份后，把 `~/Library/Application Support/RouteLoom` 及列出的应用缓存和保存状态移到废纸篓。有自行存放的文件请先移出。执行 `defaults delete org.routeloom.app` 清除偏好设置。其他 Mac 账号的个人数据需在对应账号下单独清理。
5. **复查。** 移除仍保留的 RouteLoom.app，重新执行上面的只读检查。确认服务未加载、文件没有残留、钥匙串无匹配项，再决定是否清空废纸篓。重新安装后应再次请求系统授权。

外部原始配置、独立的账号文件、共享的 TOTP 文件、备份和 Homebrew 安装的 OpenVPN 不在自动清理范围内。只有确定其他程序不再使用时才考虑单独处理。删除本机密钥不会撤销服务器上的证书或 MFA 注册。

## 从源码构建

Windows 构建使用 Visual Studio 2022、Windows SDK 和 NuGet，在 PowerShell 中运行 `.\windows\build.ps1`，详见 [Windows 构建依赖](windows/README.md#从源码构建)。以下命令用于 macOS。

### 自定义应用名称

在 `macos/` 中修改 [config.json](macos/config.json)，例如把 `appName` 改为 `星河 VPN`。无需填写 `.app` 后缀。运行 `./build-app.sh && ./build-dmg.sh` 后会生成 `星河 VPN.app`，窗口、菜单、访达、安装画面和发布标题都会使用新名称。改名需要重新构建，已有安装不会自动改名。

| 配置项 | 默认值 | 用途 |
| --- | --- | --- |
| `appName` | `RouteLoom` | 界面、应用包名和安装画面 |
| `bundleId` | `org.routeloom.app` | 应用标识、偏好设置、钥匙串服务、助手授权文件和通信套接字 |
| `executableName` | `routeloom` | 应用内连接程序，也是安装网络助手时复制的文件 |
| `uiExecutableName` | `RouteLoomUI` | Swift 界面进程的文件名 |
| `helperName` | `org.routeloom.app.network` | 系统网络助手文件名、launchd 服务名和 plist 文件名 |
| `dataFolder` | `RouteLoom` | 用户 Library/Application Support 下保存线路、证书和路由缓存的独立目录 |

只想换显示名称时，只改 `appName` 即可。其他字段独立生效。修改 `bundleId` 或 `dataFolder` 不会自动迁移原有钥匙串凭据或线路。若更换服务标识，请先用旧版移除旧助手，再用新版授权安装。并存的应用应分别使用独立的应用名、Bundle ID、助手名和数据目录。请勿使用其他程序的标识或数据目录。同名但不同 Bundle ID 的旧构建需要先移出项目目录。

安装与卸载脚本由构建过程生成。上文手动清理示例使用默认配置，改名后优先使用相应应用内的「网络助手管理」。更新地址及 DMG、ZIP 下载文件名保持不变。

### 构建步骤

安装 Xcode 命令行工具和当前稳定版 Rust。首次构建会下载并校验 OpenVPN、OpenSSL、LZO 和 LZ4 源码，编译需要几分钟。开发者可执行 `./build-engine.sh` 强制重建引擎。通用版会分别编译 Intel 和 Apple Silicon 的应用界面、网络助手和 OpenVPN 引擎，再用 `lipo` 合并。

```sh
git clone https://github.com/yuaneg/RouteLoom.git
cd RouteLoom/macos
rustup target add aarch64-apple-darwin x86_64-apple-darwin
cargo test --locked
./build-app.sh  # 指定本地版本时可改用 RELEASE_VERSION=2.0.34 ./build-app.sh
open "$(python3 packaging/app_name.py).app"
```

制作安装镜像需要 Python 3 和 venv。构建应用后运行 `./build-dmg.sh`，脚本会在临时虚拟环境中安装 dmgbuild，退出时清理该环境。

### 双平台发布

两个平台默认读取仓库根目录的 [VERSION](VERSION)。更新该文件和 macOS Cargo 包版本，确认提交后推送与版本一致的标签，例如 `v2.0.34`。标签不匹配时会停止发布。

[发布工作流](.github/workflows/release.yml) 在推送版本标签后按顺序执行。

1. [Windows](.github/workflows/windows.yml) 构建 x64 安装程序，验证客户端和安装包版本，在两种 OpenVPN 环境下完成安装测试。校验 SHA-256 后立即公开 Release 和 Windows 附件。
2. [macOS](.github/workflows/macos.yml) 随后从同一提交构建通用版。校验应用版本和 SHA-256 后，将 DMG、ZIP、引擎源码及校验文件追加到同一个 Release，更新说明。期间可在[发行列表](https://github.com/yuaneg/RouteLoom/releases)下载新版 Windows 包。两端附件齐全后才将新版本设为 Latest，保持两端默认下载地址可用。

向 `main` 推送、提交面向 `main` 的拉取请求或手动运行构建时只产生测试包。也可单独运行 Windows 或 macOS 工作流。若 macOS 失败，Windows 包仍可下载。在原标签运行页面选择「Re-run failed jobs」继续。需要补发时，可在 [Publish verified release](https://github.com/yuaneg/RouteLoom/actions/workflows/publish.yml) 选择 `main`、已有标签及 `windows`、`macos` 或 `both`。补发只接受同一仓库、同一提交且版本匹配的成功 `main` 推送构建，保留已发布的附件。

<a id="tests"></a>

## 🧪 测过哪些场景？

v2.0.30 的自动测试覆盖自定义公网地址池与 VPN 单条 /32 冲突、网络通知过滤、被动探测限频、代理先开、后开和退出时的模拟选路、随机不存在域名、固定地址误判、私网地址池重叠、接口隔离、保护失效和旧线路设置升级。在 `macos/` 中运行 `cargo test --locked` 可复现 Rust 测试。[验证方法](docs/设计与审查.md#fake-tests)列出了真实代理环境仍需核对的情况。

[设计与权限边界](docs/设计与审查.md) · [历史兼容性测试](docs/OpenVPN兼容性测试.md) · [历史多线路测试](docs/多线路恢复与扩展测试.md)

以下为历史版本测试记录。

本地使用 OpenVPN 2.7.8 客户端和 2.4、2.5、2.6、2.7 系列服务端测试过 TAP/TUN、TCP/UDP、双线同时掉线、下发地址变化、TOTP 去重及 100 次连接与断开。休眠测试通过暂停进程、使服务端会话失效和模拟唤醒通知完成。CI 不连接真实 VPN。未覆盖长时间合盖、热点切换、长期连续运行或所有配置组合。

---

<div align="center">
  <h2>🤖 用来献祭伟大的 ai 大人</h2>
  <img src="assets/wechat-pay.jpg" width="250" alt="微信收款码">
</div>

## 开源许可

RouteLoom 自有代码采用 [MIT 许可证](LICENSE)。内置的 OpenVPN 引擎及第三方依赖沿用各自的许可证，详见应用包内的 `Contents/Resources/Licenses`。
