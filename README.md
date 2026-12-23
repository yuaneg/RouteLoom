<div align="center">
  <img src="assets/RouteLoom.png" alt="RouteLoom 两条交织的线路" width="128">
  <h1>RouteLoom</h1>
  <p>一台 Mac，多个内网。写代码走开发线，跑测试走测试线，听歌还走家里的 Wi-Fi。</p>
  <p><a href="https://github.com/yuaneg/RouteLoom/releases/latest">📦 下载 macOS 版</a> · <a href="https://github.com/yuaneg/RouteLoom/actions/workflows/release.yml">🛠️ 构建记录</a> · <a href="#从源码构建">从源码构建</a></p>
</div>

RouteLoom 是一个常驻 macOS 菜单栏的 OpenVPN 客户端。SwiftUI 管理线路和凭据，Rust 负责调度 OpenVPN、处理隧道和计算 IPv4 路由。没有预置账号，无需 Docker。

## 🧭 工作原理

你在终端拉代码，在浏览器看测试日志，耳机里还放着歌。三个请求几乎同时发出，Mac 怎么知道该往哪儿走？

```mermaid
flowchart LR
    apps["终端 · 浏览器 · 音乐播放器"] --> route{"macOS 路由表"}
    route -->|"10.80.8.20"| dev["开发 VPN"] --> git["代码仓库"]
    route -->|"10.80.5.20"| test["测试 VPN"] --> logs["日志平台"]
    route -->|"普通公网地址"| wifi["原有网络"] --> music["音乐服务"]
```

**连接时，RouteLoom 先把路分好。** 之后每个请求由 macOS 根据目的 IP 选路，浏览器和终端都能用。上图假设应用直接联网，浏览器代理可能改变实际出口。

1. **🔑 各自拨号。** 每条线路有独立的 Rust 进程和 OpenVPN 进程。前者准备凭据，后者与服务器完成认证和加密通信。一条线路等新验证码时，另一条可以继续工作。
2. **🗺️ 读取服务端下发的路由。** OpenVPN 收到 `PUSH_REPLY` 后，Rust 提取隧道地址、网关和目标网段。应用关闭 OpenVPN 自行修改网络的功能，先排除本地直连网段，再处理线路之间的重叠。
3. **🚦 让流量各走各的。** 网络助手校验授权，创建 macOS 的虚拟网络接口 `utun` 并添加分流规则。Rust 在接口和 OpenVPN 之间转发数据。TUN 传递 IP 包，TAP 则额外处理以太网帧和网关地址解析。
4. **🔌 收好临时路由。** 主动断开时，客户端停止重试并释放对应接口，系统随之清理关联路由。下次连接还可以复用已批准的规则。

想读代码？从[拨号流程](src/main.rs)、[路由计算](src/routes.rs)、[网络助手](src/desktop.rs)和[数据转发](src/bridge.rs)开始。

## 🧩 两条线路都说“这个地址归我”，听谁的？

假设开发环境下发 `10.80.0.0/16`，测试环境下发更具体的 `10.80.5.0/24`，家中局域网是 `192.168.1.0/24`。连上两条线路后，浏览器和终端都会使用系统路由。

| 目的地址 | 出口 | 原因 |
|---|---|---|
| `10.80.5.20` | 测试环境 | 更具体的网段优先 |
| `10.80.8.20` | 开发环境 | 命中较宽的网段 |
| `192.168.1.10` | 本地网络 | 直连网段优先 |
| 普通公网网站 | 原默认出口 | 忽略 VPN 推送的默认路由 |

相同前缀按保存顺序决定优先级。应用会为已保存线路保留最近一次下发的网段，避免更宽的线路在另一条离线时接管其地址。另一条线路更新范围后，在线客户端约每秒检查一次缓存变化，必要时重建接口。切换期间可能短暂不可达。

## ⚖️ 和其他客户端怎么选

| 客户端 | 更适合的场景 |
|---|---|
| **RouteLoom** | 多个内网长期并用，想按服务端下发的私有 IPv4 网段自动避让，并在重拨时自动换用新 TOTP。无需给每条线路填写探测地址。 |
| [Viscosity](https://www.sparklabs.com/viscosity/) | 同样能同时连接多个 VPN，还提供分域 DNS、脚本和更细的路由配置，适合需要这些功能或同时使用 Windows 的团队。 |
| [OpenVPN Connect](https://openvpn.net/connect-docs/macos-faq/) | 适合按需切换配置。官方 macOS FAQ 说明一次只能激活一条连接。需要同时访问两个环境时，RouteLoom 可以省去来回切换。 |
| [Tunnelblick](https://tunnelblick.net/cPreferences.html) | 支持并发连接、DNS/WINS 和网络监控。需要手动调整这些选项时可优先考虑。RouteLoom 统一采用本地优先和按前缀分流的策略。 |

RouteLoom 不改系统 DNS，不会自动解析只能由公司 DNS 查询的域名。需要分域 DNS、全局 VPN、IPv6 分流或断网保护时，请选符合这些要求的客户端。断开后 macOS 按剩余路由转发流量。

## 安装与导入

1. 准备 Apple Silicon Mac 和 macOS 14 或更高版本。使用 [Homebrew](https://brew.sh/) 安装运行依赖，执行 `brew install openvpn`。应用会启动 `/opt/homebrew/sbin/openvpn`。
2. 从 [Releases](https://github.com/yuaneg/RouteLoom/releases/latest) 下载 ZIP 和 SHA256SUMS.txt，在下载目录执行 `shasum -a 256 -c SHA256SUMS.txt`。解压后将 RouteLoom.app 放入“应用程序”。发布包使用 ad-hoc 签名，未经 Apple 公证，macOS 可能阻止启动。也可审阅源码后自行构建。
3. 打开应用，在菜单栏选择“导入线路”。只选一个可信的 `.ovpn` 或 `.conf` 文件。证书和密钥可以内嵌，也可以使用相对路径或绝对路径。外部文件导入时必须可读，单个最大 4 MiB，拒绝符号链接。
4. 根据配置选择证书、静态密码或 TOTP，点击“导入并连接”。TOTP 使用 Base32 密钥，默认每 30 秒生成六位验证码。需要“固定密码 + 验证码”时填写固定密码。支持加密私钥、PKCS#12 和静态挑战 SCRV1。
5. 首次安装网络助手或新增分流授权时，macOS 会请求管理员密码。弹窗只显示用途和规则数量。已有授权可复用。只向可信的 VPN 服务端授权。

点击菜单栏图标可单独开关线路或全部断开。关闭窗口后仍会运行。修改账号时，先断开对应线路，再进入“管理线路 → 编辑”。删除线路会清理应用保存的副本和对应凭据，保留原始文件。

## 🔄 掉线后，谁来重新拨号？

假设验证码每 30 秒更新一次。上次登录用了 09:00:00 这一轮的验证码，09:00:08 网络突然断开。即使 09:00:12 网络已经恢复，动态线路也会等到 09:00:30 生成新码。此时看到“等待新验证码”，说明客户端正在避免重复提交。

- 传输失败或已建立的隧道意外退出时，按 3～60 秒退避重试。唤醒通知会加速等待中的重试，静默失联依赖 OpenVPN 心跳。手动断开、明确的认证或配置错误会停止重试。
- 同一线路记录上次使用的 TOTP 周期，跨进程避免重复提交，临近过期时等待新周期。请遵守组织的 MFA 政策。将固定密码和 TOTP 密钥放在同一设备上会降低因素隔离性。

详见[重连策略](src/reconnect.rs)。

## 🛡️ 为什么有时还要输 Mac 管理员密码？

**管理员密码用于授权网络助手，VPN 密码用于登录服务器。** 目前首次安装助手和新增分流授权时需要系统确认。同一用户、接口地址段、网关和目标规则已获批准时，日常连接、断线重拨都能复用授权。服务器换了网关或新增网段时，可能再次弹窗。

### 凭据和权限

- 新导入的密码和 TOTP 密钥使用 macOS 钥匙串。导入的配置、证书和私钥副本保存在用户应用数据目录。为兼容旧版，目录名仍为 `~/Library/Application Support/DualVPN`。请保护好该目录，不要将其上传到仓库。
- 网络助手以 root 身份运行，按用户、接口地址段、网关和目标校验授权。默认采用服务端下发的私有 IPv4 路由。公网单主机仅在已有明确授权且当次下发时生效。查看授权记录可读取 `/Library/PrivilegedHelperTools/local.yuaneg.dualvpn.routes`。
- 退出应用后，运行仓库中的 `卸载网络助手.command` 可移除助手和授权记录。卸载不会删除用户配置。旧版 DualVPN 与 RouteLoom 共用配置和助手，请勿同时启动。

## 从源码构建

安装 Xcode 命令行工具和当前稳定版 Rust，在 Apple Silicon Mac 上执行：

```sh
git clone https://github.com/yuaneg/RouteLoom.git
cd RouteLoom
cargo test --locked
./build-app.sh
open RouteLoom.app
```

向 main 推送或提交 Pull Request 时，GitHub Actions 运行单元测试、构建并校验应用。维护者推送形如 `v1.0.0` 的新版本标签时，工作流自动上传 ZIP 和 SHA-256 清单到 GitHub Releases。

## 🧪 测过哪些场景？

本地使用 OpenVPN 2.7.8 客户端和 2.4、2.5、2.6、2.7 系列服务端测试过 TAP/TUN、TCP/UDP、双线同时掉线、下发地址变化、TOTP 去重及 100 次连接与断开。休眠测试通过暂停进程、使服务端会话失效和模拟唤醒通知完成。CI 不连接真实 VPN。未覆盖长时间合盖、热点切换、长期连续运行或所有配置组合。

---

<div align="center">
  <h2>🤖 用来献祭伟大的 ai 大人</h2>
  <img src="assets/wechat-pay.jpg" width="250" alt="微信收款码">
</div>
