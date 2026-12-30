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

从开始菜单打开 RouteLoom。关闭窗口后可单击通知区域图标重新打开，右键查看线路、诊断、设置和退出选项。退出会断开本应用管理的线路。

## 连接

1. 点击「导入线路」，选择可信来源的 UTF-8 格式 .ovpn 或 .conf。支持内嵌证书、同目录或子目录的证书和密钥（含 .p12 与 .pfx）。仅复制配置和引用的证书，不读取凭据文件，也不执行外部脚本。配置副本可能含私钥，保存在当前用户的本地应用数据目录。
2. 选择客户端证书、静态密码或 TOTP。TOTP 填入 Base32 密钥，固定密码填在「固定密码前缀」。勾选保存时使用 Windows DPAPI 保护登录凭据。未勾选时退出后需要重新输入。
3. 点击「保存并连接」，或保存后使用卡片开关。可在托盘单独重连。需要并发时，每条线路都要有空闲的匹配网卡。匹配网卡用尽时，可按提示授权创建网卡并重试。也可以在「设置 → 添加并发线路网卡」中可授权创建额外的 DCO 网卡。
4. 若服务拒绝启动，请检查错误提示对应的服务是否运行，以及当前用户是否有使用个人配置的权限（本机管理员或 OpenVPN Administrators 组）。安装器不会更改用户组成员。组权限更改后需重新登录。
5. 断开线路后可在编辑面板选择新的配置文件。更换文件会清空登录凭据和私钥密码，重新核对后再保存。取消编辑会保留原配置。可在「设置 → 凭据管理」单独清除保存的密码和密钥。

## 网络行为

- 登录信息只通过本机回环管理通道发送。程序校验交互服务身份、引擎 PID 和管理连接归属。网络中断后按 3 至 60 秒退避重试，认证或证书错误会停止重试。每 10 秒检查隧道状态。如果私网网关曾响应至少两次，之后连续三次超时且至少 30 秒没有 VPN 回包，客户端会判断隧道失联。可选的内网 TCP 服务检查连续失败三次只提示异常。
- 兼容的配置默认启用多线路 DNS。客户端在 `127.0.0.1:53` 接受 UDP 和 TCP 查询，由 OpenVPN 交互服务管理 Windows 域名解析规则（NRPT）。在「专用域名」填写域名及可选的 IPv4 DNS。未填写地址时从服务器推送或配置读取。专用域名及子域名只发往对应线路，超时返回失败。用户指定的规则优先于服务器下发的后缀。
- 普通域名的 A 查询会并行比较系统 DNS 出口、主网卡直连 DNS 和请求全局解析（`DNSMODE full`）的可用 VPN。即使代理 TUN 和主网卡使用相同的 DNS 地址，也会按本机地址和接口索引分别查询。主网卡直查可能绕过代理和加密 DNS，敏感域名请配置「专用域名」。
- 即使 VPN 只下发路由，主网卡返回的真实 IP 也可凭最长匹配的业务前缀胜出。没有匹配时保留代理的有效响应，包括 Fake-IP、域名不存在和空回答。代理超时或服务失败时复用主网卡的 A 回答，不将本次回退记为偏好。其他记录类型仅在需要回退时再查询主网卡。[查看解析示意图](../assets/dns-routing.png)
- 每五秒检查出口变化，按出口分别观察可疑应答，触发提前探测。通常每五分钟向该出口发送两个随机的 `.invalid` 查询。仅在疑似 Fake-IP 时，才向同一解析器查询 `www.baidu.com`、`www.qq.com`、`www.jd.com` 以确认地址池。检测到的虚拟地址池会跳过自动路由修复。
- 如果本地端口被占用、无法取得上游 DNS，或配置指定特殊 DNS 传输、过滤或防火墙规则，使用 OpenVPN 原生 DNS。此模式下指定专用域名但未填写地址时，首次学习 DNS 后可能重连一次。企业组策略及其他 DNS 软件可能影响 NRPT，请在目标网络确认解析结果。
- 多线路共享 IPv4 业务网段时，更具体的前缀优先，相同前缀按连接发起顺序分配。分配时排除直连局域网和 VPN 服务端地址。线路退出后重新计算归属。需要改变 OpenVPN 安装的路由时，受影响线路会短暂重连。
- 默认忽略 `redirect-gateway` 和 `redirect-private`。OpenVPN 负责配置路由和退出清理。开启「自动修复内网路由」时每两秒检查 IPv4 路由。发现缺失的业务路由时每次手动连接最多尝试两次重连。原始配置中的显式路由仍由 OpenVPN 处理。
- 当其他虚拟网卡的路由与已有 VPN 私网路由冲突时，首次修复可能请求管理员授权运行 `RouteLoomRoutes.exe`。该助手只在现有 VPN 私网路由内临时细分网段，或为 DNS 返回的业务地址补充单主机路由。最多维护 128 条，租期 30 秒，每 10 秒复核，断开后清理。它不注册常驻系统服务，不覆盖已有单主机路由、直连局域网或其他 OpenVPN 的路由，也不删除 OpenVPN 本身创建的路由。取消授权仍可连接。
- 自动代理绕过管理当前用户的 WinINet 例外，合并多线路的域名和能按整字节表达的 IPv4 网段。自定义域名为空时使用 `*.300.cn`。仅移除本客户端追加的条目。程序意外退出后下次启动尝试恢复。PAC 和独立代理程序可能不采用系统例外。
- 托盘「网络诊断」可对域名或 IPv4 地址查看匹配的业务网段和实际出口，最多显示 8 个地址。域名会触发 DNS 查询，不主动连接目标业务端口。

## 卸载与清理

断开并删除不再使用的线路可移除对应的配置副本和凭据。退出客户端后从 Windows 已安装的应用中卸载。卸载器只移除应用文件和 RouteLoom 专用服务及其注册表项，保留个人配置、原有 OpenVPN 和共享的网卡及驱动。

## 从源码构建

在 Windows 11 x64 安装 Visual Studio 2022（MSVC v143、Windows SDK、C++ 桌面开发）、NuGet CLI、CMake、Python 3、7-Zip 和 NSIS 3。确认 nuget、cmake、python 和 7z 已加入 PATH，在 PowerShell 中从仓库根目录运行下列命令。

```powershell
.\windows\build.ps1
```

构建脚本校验官方 MSI 的 SHA-256 和签名，提取引擎与驱动，再验证可执行文件和驱动目录签名。生成 `target/RouteLoom-Windows-x64-Setup.exe` 和同名的 `.sha256` 文件。RouteLoom 客户端和安装包本身未使用发行签名。

[Windows 工作流](../.github/workflows/windows.yml) 分别用 OpenVPN 2.6.23 和 2.7.10 在一次性 Windows 环境执行 `windows/tests/installer.ps1`，覆盖全新安装、复用现有服务、引擎握手、重复安装及卸载。脚本会安装系统服务、驱动和作为对照的社区版 MSI，只适合干净的测试虚拟机。其调用的 `windows/tests/loopback.py` 需要 PATH 中的 openssl 命令行，用一次性测试证书和本地 OpenVPN 服务端验证完整的 TLS 连接和断开流程。

## 实机检查

建议用测试账号分别验证证书、密码、TOTP 与静态挑战。检查两条线路并发、断网恢复、错误密码停止重试、托盘退出清理。用 `Get-DnsClientNrptPolicy -Effective`、`Get-NetRoute -AddressFamily IPv4` 和 `Resolve-DnsName` 对比连接前后状态，确认未改变原有代理例外或其他 VPN 的路由。回环连接测试使用 `dev null`，实际网卡、路由和企业域名策略需要在 Windows 11 上单独验收。

## 源码结构

- [desktop](desktop/) 包含 WinUI 3 应用、线路编辑器和更新检查。C++/WinRT 直接创建 XAML 控件。构建脚本从 NuGet 恢复 [固定版本的依赖](desktop/packages.config)，将 Windows App SDK 运行时随客户端安装。
- [service](service/) 管理线路配置、凭据、认证、OpenVPN 交互服务和会话。每条线路由独立的工作线程管理。界面读取状态快照，避免在窗口线程等待引擎。
- [network](network/) 使用 Winsock 和 IP Helper API 处理 DNS、接口、路由与连通性检测。
- [packaging](packaging/) 包含 NSIS 安装器、驱动配置工具和路由助手。Windows 构建不依赖 macOS 源码。

## 组件

- [Windows App SDK](https://github.com/microsoft/WindowsAppSDK) 和 [C++/WinRT](https://github.com/microsoft/cppwinrt) 提供原生界面与系统接口。
- [OpenVPN 社区版 2.7.10](https://build.openvpn.net/downloads/releases/) 使用官方签名的 Windows 组件，协议文件位于 engine 目录。[交互服务多实例说明](https://github.com/OpenVPN/openvpn/blob/master/doc/interactive-service-notes.rst#multiple-interactive-service-instances)。
