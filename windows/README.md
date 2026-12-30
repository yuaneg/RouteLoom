# RouteLoom · Windows 11 x64

适用于 Intel 和 AMD 的 Windows 11 x64。先断开正在使用的 VPN，并从托盘退出 RouteLoom。运行 [RouteLoom-Windows-x64-Setup.exe](https://github.com/yuaneg/RouteLoom/releases/latest/download/RouteLoom-Windows-x64-Setup.exe)，按提示授权安装网络组件。旧版安装中断后可直接重试，无需查明旧版本、卸载原有 OpenVPN、删除服务或清理注册表。首次安装可选择本地磁盘上的客户端目录。网络服务和路由助手保留在 Program Files 下。修复时沿用原目录，更改位置请先卸载。日常使用从桌面或开始菜单启动，无需以管理员身份运行客户端。

## 下载校验

从[最新发行版](https://github.com/yuaneg/RouteLoom/releases/latest)下载安装程序和[同名校验文件](https://github.com/yuaneg/RouteLoom/releases/latest/download/RouteLoom-Windows-x64-Setup.sha256)，在下载目录打开 PowerShell。以下命令返回 `True` 表示安装包与校验文件相符。

```powershell
$file = 'RouteLoom-Windows-x64-Setup.exe'
$expected = (Get-Content 'RouteLoom-Windows-x64-Setup.sha256' -Raw).Split(' ')[0]
(Get-FileHash $file -Algorithm SHA256).Hash -eq $expected
```

如需使用自动提权的路由修复助手，请使用默认安装目录。当前助手会核对客户端是否位于 `Program Files\RouteLoom`，自定义客户端路径会导致该项校验失败。

## 已有其他 OpenVPN 时

- 首次安装会检查系统的 `OpenVPNServiceInteractive`。当服务正在运行、引擎为 2.7 或以上的 2.x 版本且交互管道可用时，直接复用该服务。
- 对于旧版、已停止的服务、仅安装 OpenVPN Connect 或没有社区版的电脑，使用安装包中的 2.7.10 x64 引擎，注册独立的 `OpenVPNServiceInteractive-RouteLoom`。重装时沿用已有的专用服务。安装器不会运行 OpenVPN MSI，也不会启停、升级或卸载其他 OpenVPN 服务。
- 安装器检查 DCO 与 TAP 网卡，按需补充缺少的驱动和设备。至少一种网卡可用才能完成安装。部分旧配置或 `dev tap` 需要 TAP。安装期间网络设置可能短暂变化。
- 如果以后卸载了被复用的 OpenVPN，或服务不再可用，可退出 RouteLoom 后重新运行安装器。若安装失败，查看对话框中的出错步骤和错误码，或在资源管理器地址栏输入 `%TEMP%\RouteLoom-Setup.log`。网卡错误还可查看 `%WINDIR%\INF\setupapi.dev.log`。排查时只需提供最后一次安装的相关错误行，请勿附上配置、密码、证书或 TOTP 密钥。

从开始菜单打开 RouteLoom。关闭窗口后可单击通知区域图标重新打开，右键查看线路、重连、诊断、设置和退出选项。退出会先断开本应用管理的线路并等待网络组件清理完成。

## 连接

1. 点击「导入线路」，选择可信来源的 UTF-8 格式 .ovpn 或 .conf。也可以粘贴完整路径并回车读取，支持资源管理器复制的带引号路径。支持内嵌证书、同目录或子目录的证书和密钥（含 .p12 与 .pfx）。仅复制配置和引用的证书，不读取凭据文件，也不执行外部脚本。配置副本可能含私钥，保存在当前用户的本地应用数据目录。
2. 选择客户端证书、静态密码或 TOTP。TOTP 填入 Base32 密钥，固定密码填在「高级设置 → 验证码前的固定密码」。勾选保存时使用 Windows DPAPI 保护登录凭据。未勾选时退出后需要重新输入。编辑已有线路时，凭据留空保留原值。更换账号、配置或认证方式时，需要重新填写登录凭据。
3. 点击「导入并连接」，或保存后使用卡片开关。可在托盘单独重连。需要并发时，每条线路都要有空闲的匹配网卡。匹配网卡用尽时，可按提示授权创建网卡并重试。也可以在「设置 → 网络助手管理」选择「添加专用 TAP 网卡」或「添加 DCO 网卡」。配置为 `dev tap` 的线路使用 TAP。
4. 若服务拒绝启动，可点击卡片上的「授权失败怎么办？」或打开「设置 → 网络助手管理」。这里显示客户端实际选择的服务和运行状态，支持重新检查。请检查当前用户是否有使用个人配置的权限（本机管理员或 OpenVPN Administrators 组）。安装器不会更改组成员。组权限更改后需重新登录。
5. 断开线路后可在编辑面板选择新的配置文件。更换文件会清空登录凭据和私钥密码，重新核对后再保存。重新选择原文件不会清空正在输入的凭据。修改配置时，客户端先写入新副本，再通过[注册表事务](https://learn.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-regcreatekeytransactedw)一起保存路径、设置和凭据。提交失败时保留原配置。按 Esc 取消编辑，原配置保持不变。可在「设置 → 凭据管理」查看凭据类型并清除指定线路的登录凭据，保留导入的配置和证书。

首页和托盘只把状态为「已连接」的线路计入连接数。「检测中」「网络异常」「无可用路由」保留隧道和连接计时。「等待重连」保留开关，关闭可以停止重试。「正在断开」期间禁止重复开关和编辑。遇到二次验证时，应用会逐条弹出带线路名称的验证窗口，保留当前编辑草稿和待填写队列。回车提交，按 Esc 或留空提交会停止该条线路。验证码不会保存。

## 显示与缩放

窗口会跟随所在显示器的缩放比例调整，并避开任务栏。可以在 Windows「设置 → 辅助功能 → 文本大小」中单独放大文字。线路名最多 50 个字符。使用 [Windows ICU](https://learn.microsoft.com/en-us/windows/win32/intl/international-components-for-unicode--icu-) 按完整字符计数，粘贴时保留原文，保存时检查长度和重名。卡片上显示不全时，悬停可查看全名。窗口较窄时，网络数据和操作按钮会分行显示。窗口高度不足时，可以滚动整个页面访问底部操作。

## 网络行为

- `dev tap` 线路优先使用名称为 `RouteLoom TAP 1`、`RouteLoom TAP 2` 等的专用 TAP-Windows 网卡。存在专用网卡时，各线路独占一块，重连时保留分配，全部占用时提示新增，不占用其他代理的 TAP。没有专用网卡时沿用 OpenVPN 原有选择方式。安装器不重命名现有网卡。导入文件不能指定 `dev-node`。

- 点击「全部连接」时，已具备凭据的线路直接启动，其他线路按列表顺序逐条填写。点击「保存并连接」继续下一条，「取消」结束后续填写，已启动的线路保持运行。在填写期间从托盘选择「全部断开」，保留当前草稿，取消待连接队列，回车只保存。静态密码验证失败后再次打开开关，会提示重新输入。需要私钥密码时会展开高级设置，保留账号密码或 TOTP。含 `static-challenge` 的配置需要 `auth-user-pass`。私钥密码在高级设置里填写，导入时请移除 `askpass` 后的文件路径。
- TOTP 在每个 30 秒周期的最后 5 秒等待新验证码。重连时同时检查本次会话和该线路保存的周期记录，不重复使用上次的验证码。只记录周期编号。
- 客户端通过本机回环管理通道一次发送用户名和密码两条指令，程序校验交互服务身份、引擎 PID 和管理连接归属。界面显示解析、握手、取配置和设路由等阶段，隐藏原始管理消息。
- 开启自动重连时，每次启动引擎只尝试一次，设置 `resolv-retry 5` 和 `connect-timeout 10`。网络故障按 3、6、12、24、48、60 秒退避，保持 60 秒上限。多个 `remote` 按协议筛选，网络重试轮换服务器，路由调整和网卡补充沿用原服务器。认证、证书或本机授权失败后停止重试。显式心跳参数和服务端推送优先，默认发送 `ping 10`，不设单纯因静默触发的接收超时。
- 每 10 秒检查引擎响应。网关至少成功应答两次后，连续三次超时且至少 30 秒没有回包才认定隧道失联。网关从未应答时，单纯静默只显示「检测中」。可选的内网 TCP 检测须匹配本线路路由和网卡，首次就绪时立即发起，之后每 10 秒检测一次，超时 3 秒。网关与内网服务并行检测，服务连续三次失败只提示异常。唤醒或切换网卡后丢弃旧结果，立即重新检测。
- 客户端同时观察 VPN 服务器的外层出口。原出口为隧道、替代出口持续稳定 1.5 秒且期间没有收到回包时，开启自动重连的线路立即重试。出口暂时缺失 10 秒会提示异常，缺失持续 30 秒且同样长时间无回包才判定失联。
- 兼容的配置默认启用多线路 DNS。客户端在 `127.0.0.1:53` 接受 UDP 和 TCP 查询，由 OpenVPN 交互服务管理 Windows 域名解析规则（NRPT）。在「高级设置 → 仅本线路解析」填写域名，支持中英文逗号和空格分隔，最多 16 项。可单独指定 IPv4 DNS。未填写地址时从服务器推送或配置读取。专用域名及子域名只发往对应线路，超时返回失败。智能 DNS 模式下，专用服务器缺失或没有匹配路由时，保留隧道并提示「智能 DNS 不可用」，不会在转发器内改用其他解析来源。用户指定的规则优先于服务器下发的后缀。
- 普通域名的 A 查询会并行比较系统 DNS 出口、主网卡直连 DNS 和请求全局解析（`DNSMODE full`）的可用 VPN。即使代理 TUN 和主网卡使用相同的 DNS 地址，也会按本机地址和接口索引分别查询。主网卡直查可能绕过代理和加密 DNS，敏感域名请配置「高级设置 → 仅本线路解析」。
- 即使 VPN 只下发路由，主网卡返回的真实 IP 也可凭最长匹配的业务前缀胜出。没有匹配时保留代理的有效响应，包括 Fake-IP、域名不存在和空回答。代理超时或服务失败时复用主网卡的 A 回答，不将本次回退记为偏好。其他记录类型仅在需要回退时再查询主网卡。[查看解析示意图](../assets/dns-routing.png)
- IPv4 答复先比较业务网段的前缀长度和归属，再比较外部接口实际选路。比较多个来源时，每个来源的服务器平分 1.4 秒的等待时间。一次查询中所有外部来源均未响应只计一次失败，连续三次失败触发出口复查。单次应答最多提交 16 个去重后的业务地址供路由检查。最多记录 1024 个域名的优先来源，时长不超过原始 TTL 或 300 秒。超时后的临时公网结果不会被记住。
- 每五秒检查出口变化，按出口分别观察可疑应答，触发提前探测。通常每五分钟向该出口发送两个随机的 `.invalid` 查询。仅在疑似 Fake-IP 时，才向同一解析器查询 `www.baidu.com`、`www.qq.com`、`www.jd.com` 以确认地址池。证据不足时用 `www.wikipedia.org` 和 `www.github.com` 替换第一、第二个公共域名样本，重新独立验证，不合并两轮的零散证据。仅当同一外部接口仍拥有匹配路由时才排除重叠部分，保留隧道地址、网关、VPN DNS 和其他接口的同级或更具体路由。
- 如果本地端口被占用、无法取得上游 DNS，或配置指定特殊 DNS 传输、过滤或防火墙规则，使用 OpenVPN 原生 DNS。此模式下指定专用域名但未填写地址时，首次学习 DNS 后可能重连一次。切换备用服务器后会重新获取 DNS。企业组策略及其他 DNS 软件可能影响 NRPT，请在目标网络确认解析结果。
- 多线路共享 IPv4 业务网段时，更具体的前缀优先，相同前缀按保存的线路列表顺序分配。旧版未记录顺序的线路沿用原显示顺序。业务路由排除直连局域网、VPN 服务端地址、本线路隧道地址和网关。合并被大网段覆盖的子网后，若有效规则仍超过 128 条，停止该次连接并提示。DNS 和代理绕过使用当前有效路由，使用原生 DNS 的线路只参与业务地址归属判断。
- 多条线路拥有相同 `/32` 时，若系统路由表中两条记录都存在，并且实际出口已是优先线路的精确主机路由，备用线路保持连接。若无法确认交接，受影响的线路交给 OpenVPN 重新配置，期间可能短暂重连。Windows 使用 OpenVPN 管理的 TAP 或 DCO，不直接处理应用数据包，也不会强制关闭其他进程的 TCP 连接。已有长连接可能要由应用重新建立。
- 新导入或替换的配置默认使用服务器下发的路由和 DNS，跳过文件中的 `route`、`dhcp-option` 和 `register-dns`。已有配置副本不变。Windows 配置显式指定 `route-nopull` 或 `block-outside-dns` 时保留这些本地规则。默认忽略 `redirect-gateway` 和 `redirect-private`。OpenVPN 负责路由安装和退出清理。客户端监听 IPv4 路由、接口和地址变化，合并 100 毫秒内的连续事件，每 30 秒补查一次。订阅不完整时回退到每秒检查。开启「自动修复内网路由」后，发现缺失业务路由时每次手动连接最多尝试两次补充重连。
- 当其他虚拟网卡的路由与已有 VPN 私网路由冲突时，首次修复可能请求管理员授权运行 `RouteLoomRoutes.exe`。该助手只在现有 VPN 私网路由内临时细分网段，或为 DNS 返回的业务地址补充单主机路由。最多维护 128 条，租期 30 秒，每 10 秒复核，断开后清理。它不注册常驻系统服务，不覆盖已有单主机路由、直连局域网或其他 OpenVPN 的路由，也不删除 OpenVPN 本身创建的路由。取消授权仍可连接。
- 自动代理绕过管理当前用户的 WinINet 例外，合并多线路的域名和 IPv4 网段。仅在开启系统代理时添加，每 4 秒复核。写入失败时显示「代理例外待重试」，不影响其他操作。「仅本线路解析」只限制 DNS 查询。需要绕过代理时请填写代理例外域名，或使用服务器下发的有效域名。不能直接用整字节通配符表示的网段会按边界拆分，例如 `/20` 拆为 16 个 `/24`，不扩大范围。自定义域名为空时使用 `*.300.cn`，填写其他域名后替换默认值。`corp.example` 匹配域名本身和子域名，`*.corp.example` 仅匹配子域名。专用域名和代理域名需填写完整域名，不能填写顶级域名、IP 地址或网址。仅移除本客户端追加的条目。程序意外退出后下次启动尝试恢复。PAC 和独立代理程序可能不采用系统例外。
- 首页或托盘的「网络诊断」可查看各线路的有效网段和 DNS。输入域名或 IPv4 地址并按回车。支持带下划线的内部主机名，查询时保留域名末尾的点。最多对照 8 个 IPv4 地址的最长匹配前缀与系统实际出口。域名会触发系统 DNS 查询，不主动连接目标业务端口，不保存查询历史。

## 卸载与清理

「设置 → 卸载 RouteLoom」默认保留个人数据。可选择清理当前账户的凭据、TOTP 周期记录或全部导入副本。删除副本会一起清除对应的凭据和周期记录，不影响外部原件。确认后先断开线路，15 秒内仍有线路在运行就放弃清理。所选数据在打开 Windows 设置前删除，取消后续卸载无法恢复。请提前备份。

在 Windows 的「已安装的应用」中完成卸载。系统卸载器移除应用和 RouteLoom 专用服务及其注册表项，保留原有 OpenVPN、共享网卡及驱动。

## 从源码构建

在 Windows 11 x64 安装 Visual Studio 2022（MSVC v143）或 2026（MSVC v145），选择 Windows SDK 和 C++ 桌面开发组件。另需 NuGet CLI、支持对应版本 Visual Studio 的 CMake、Python 3、7-Zip 和 NSIS 3。确认 nuget、cmake、python 和 7z 已加入 PATH，在 PowerShell 中从仓库根目录运行下列命令。

```powershell
.\windows\build.ps1
```

构建脚本校验官方 MSI 的 SHA-256 和签名，提取引擎与驱动，再验证可执行文件和驱动目录签名。生成 `target/RouteLoom-Windows-x64-Setup.exe` 和同名的 `.sha256` 文件。RouteLoom 客户端和安装包本身未使用发行签名。

[Windows 工作流](../.github/workflows/windows.yml) 分别用 OpenVPN 2.6.23 和 2.7.10 在一次性 Windows 环境执行 `windows/tests/installer.ps1`，覆盖全新安装、复用现有服务、引擎握手、重复安装及卸载。脚本会安装系统服务、驱动和作为对照的社区版 MSI，只适合干净的测试虚拟机。其调用的 `windows/tests/loopback.py` 需要 PATH 中的 openssl 命令行，用一次性测试证书和本地 OpenVPN 服务端验证完整的 TLS 连接和断开流程。

## 维护与策略测试

两端独立构建。对照时使用当前分支的 [macOS 目录](../macos/)，下表 macOS 一列的路径均相对于该目录。Windows 的服务、驱动、凭据存储和 DNS 兼容规则保留平台实现。

| 行为 | Windows | macOS |
| --- | --- | --- |
| 开关、编辑、授权和凭据 | [App](desktop/App.cpp)、[Profiles](desktop/Profiles.h)、[Editor](desktop/Editor.h)、[Settings](desktop/Settings.h) | `desktop/App.swift`、`Editor.swift`、`Settings.swift` |
| 配置导入、凭据校验和保留 | [importer](service/importer.cpp)、[credentials](service/credentials.cpp)、[profile](service/profile.cpp) | `desktop/Importer.swift`、`desktop/App.swift`、`desktop/Cleanup.swift` |
| 检查更新 | [version](service/version.h)、[Updates](desktop/Updates.h) | `desktop/Updates.swift` |
| 线路状态与诊断 | [line_state](service/line_state.h)、[diagnosis](network/diagnosis.h)、[NetworkStatus](desktop/NetworkStatus.h) | `desktop/NetworkStatus.swift` |
| 自动重连、服务器轮换 | [reconnect](service/reconnect.cpp)、[session](service/session.cpp) | `core/src/reconnect.rs`、`src/reconnect.rs`、`src/main.rs` |
| 路由事件、优先级、交接 | [route_events](network/route_events.h)、[manager](network/manager.cpp)、[monitor](network/monitor.cpp) | `src/route_events.rs`、`src/manager.rs`、`src/routes.rs` |
| 外层出口与隧道健康 | [transport](network/transport.h)、[health](network/health.h)、[探测](network/health.cpp) | `src/transport.rs`、`src/health.rs` |
| DNS 和系统代理 | [dns_line](network/dns_line.cpp)、[forward](network/forward/)、[proxy](network/proxy.cpp) | `src/dns.rs`、`src/forward.rs`、`src/proxy.rs` |

在仓库根目录运行以下命令。需要 CMake 3.22 以上和支持 C++20 的编译器。策略和布局测试无需安装 OpenVPN、网卡驱动或 Windows SDK。Windows 正式构建也会运行这些测试。

```sh
cmake -S windows -B target/windows-policy -DCMAKE_BUILD_TYPE=Release
cmake --build target/windows-policy --config Release --target policy_tests layout_tests
ctest --test-dir target/windows-policy -C Release -R '^(policy|layout)$' --output-on-failure
```

[policy.cpp](tests/policy.cpp) 覆盖配置导入、凭据保留、过期验证码、诊断输入、版本号、四条线路逆序接入、整个 /16 的地址归属、主机路由交接、DNS 解析范围、唤醒与健康状态。服务器轮换测试覆盖默认协议、协议筛选、心跳配置、随机起点和重试次序的 600 种组合。[multi.cpp](tests/multi.cpp) 用模拟应答测试多 DNS 选择、Fake-IP 和直连回退。Windows 上的 [client.cpp](tests/client.cpp) 另测系统凭据、保存中断回滚、TOTP 重试、DNS 编号校验与超时、回环套接字和管理通道。WinUI 的 `--smoke-test` 检查页面切换、配置路径粘贴、验证失败后的填写字段、验证码清理和批量连接流程。它还会检查长线路名、窄屏下的流量显示和操作栏滚动切换。

[layout.cpp](tests/layout.cpp) 验证 1080p、1440p、4K、5K、8K 和竖屏在 100% 到 400% 显示缩放下的窗口尺寸，也覆盖跨屏移动、手动调整和 100% 到 225% 文本大小时的换行条件。[窗口管理](desktop/Windowing.h) 使用物理像素处理 [DPI 变化](https://learn.microsoft.com/en-us/windows/win32/hidpi/wm-dpichanged)。[界面控件](desktop/Controls.h) 使用 WinUI 逻辑尺寸，按 [Windows 排版指南](https://learn.microsoft.com/en-us/windows/apps/design/signature-experiences/typography) 选择字体，并跟随系统的[文本大小](https://learn.microsoft.com/en-us/windows/apps/develop/input/text-scaling)设置。

## 实机检查

| 操作 | 预期结果 |
| --- | --- |
| 在 100% 的副屏与 200% 的 4K 主屏之间往返移动窗口，再拔掉副屏 | 窗口尺寸无累计变化，标题栏和托盘图标清晰，窗口回到可用区域 |
| 将文本大小调到 225%，缩窄窗口，展开高级设置并触发校验错误 | 提示可完整阅读，滚动可访问全部输入框、取消、保存及连接操作 |
| 用中英文混合的长线路名切换浅色、深色和对比度主题 | 悬停能看到全名，开关和编辑始终可用，状态、计时、流量清晰可辨 |
| 粘贴带引号、含空格的路径并回车，再更换文件后取消 | 识别认证方式，更换文件时清空原凭据输入，取消后原线路不变 |
| 批量连接时在凭据页输入内容，从托盘全部断开，再按回车 | 保留当前草稿，保存后没有线路重新启动，也不再弹出下一条凭据页 |
| 在填写第二条线路时让第一条请求二次验证 | 弹窗标明第一条线路的名称，验证或取消后，第二条的草稿和后续队列仍保留 |
| 分别让静态密码和私钥密码验证失败 | 停止自动重试，重新打开开关时只要求重填失败的字段 |
| 在凭据管理中清除凭据 | 保留配置与证书，卡片提示重新填写，证书线路仍可使用证书 |
| 让两台服务器下发不同的专用 DNS，再触发故障切换 | 路由调整使用原服务器，切换服务器后不复用上一次下发的 DNS |

建议用测试账号分别验证证书、密码、TOTP 与静态挑战。检查两条线路并发、断网恢复、错误密码停止重试、托盘退出清理。用 `Get-DnsClientNrptPolicy -Effective`、`Get-NetRoute -AddressFamily IPv4` 和 `Resolve-DnsName` 对比连接前后状态，确认未改变原有代理例外或其他 VPN 的路由。回环连接测试使用 `dev null`，实际网卡、路由和企业域名策略需要在 Windows 11 上单独验收。

### 本机双网卡分流测试

在没有活动 VPN 的测试机上运行。需要已安装的交互服务、OpenSSL 和已编译的 Release 测试程序。默认测试使用两条本机 TLS 线路，其中一条触发用户名和密码管理提示，使用虚构凭据，不创建网卡路由。

`--adapter` 使用两块默认名称的空闲 DCO 网卡。`--tap` 使用两块空闲的 RouteLoom 专用 TAP。两个选项均只连接本机临时 TLS 服务端，使用 `10.255.251.0/30`、`10.255.252.0/30`、`10.255.253.120/30` 及 `10.255.253.124/32`。若这些目的地已有专门路由，应跳过测试。验证先启动的备用线路向主线路让出相同前缀、更具体路由优先、主线路断开后的接管及最终清理。TAP 测试采用链路直连路由，回环服务端没有可响应 ARP 的二层网关，不模拟真实业务访问。

```powershell
python windows/tests/loopback.py --engine target/windows-dist/engine/bin/openvpn.exe --tests target/windows-build/Release/client_tests.exe --adapter
python windows/tests/loopback.py --engine target/windows-dist/engine/bin/openvpn.exe --tests target/windows-build/Release/client_tests.exe --tap
```

## 源码结构

- [desktop](desktop/) 包含 WinUI 3 应用、线路编辑器和更新检查。C++/WinRT 直接创建 XAML 控件。构建脚本从 NuGet 恢复 [固定版本的依赖](desktop/packages.config)，将 Windows App SDK 运行时随客户端安装。
- [service](service/) 管理线路配置、凭据、认证、OpenVPN 交互服务和会话。每条线路由独立的工作线程管理。界面读取状态快照，避免在窗口线程等待引擎。
- [network](network/) 使用 Winsock 和 IP Helper API 处理 DNS、接口、路由与连通性检测。
- [packaging](packaging/) 包含 NSIS 安装器、驱动配置工具和路由助手。Windows 构建不依赖 macOS 源码。

## 组件

- [Windows App SDK](https://github.com/microsoft/WindowsAppSDK) 和 [C++/WinRT](https://github.com/microsoft/cppwinrt) 提供原生界面与系统接口。
- [OpenVPN 社区版 2.7.10](https://build.openvpn.net/downloads/releases/) 使用官方签名的 Windows 组件，协议文件位于 engine 目录。[交互服务多实例说明](https://github.com/OpenVPN/openvpn/blob/master/doc/interactive-service-notes.rst#multiple-interactive-service-instances)。
