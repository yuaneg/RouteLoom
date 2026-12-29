# RouteLoom 兼容性、分流和恢复测试

[返回测试说明](../README.md#tests) · [设计与审查](设计与审查.md)

> 以下记录来自 macOS。Windows 的服务、驱动、并发和断线恢复请按 [Windows 实机检查](../windows/README.md#实机检查)单独验证。

> 历史测试记录，业务地址为示例地址，线路名和响应标记已做通用化处理。仅描述当时的测试结果，不代表新版已逐项复测。关于当前版本的 DNS 与路由保护，请参阅 [Fake-IP 验证清单](设计与审查.md#fake-tests)。

## 实际双线与第三条测试线路

正式版同时连接线路 A和线路 B。对照系统路由表与两条线路的下发缓存，按地址集核对。线路 A 8 条覆盖 132,098 个地址，线路 B 38 条覆盖 227,584 个地址。两边遗漏和额外接管均为零。增加本机 Docker 测试线路时再次核对，结果一致。

- 线路 A走 Git 和更具体的 10.80.21.0/24、10.80.23.0/24。Git 跟随重定向返回 HTTP 200。
- 线路 B走 10.80.0.233:8080，返回 HTTP 200 和 内部系统 标题。10.80.49.212 收到 3/3 个 ICMP 响应。
- 局域网和公网抽查走 en0。HTTP 测试使用 curl 直连，未经过浏览器代理。
- 四条模拟线路逐地址遍历 /16，验证本地优先、最长前缀、同前缀按保存顺序。实际分流会参考已保存线路的历史下发缓存，断开的更具体线路也可能保留优先权，避免另一条宽网段线路代收。此处记录首轮版本。后续版本已增加缓存变更后在线重算，见[扩展测试](多线路恢复与扩展测试.md)。

## 休眠和断线

静态认证强制结束测试 OpenVPN 子进程，TOTP 认证停止再启动测试服务端，两组均重新通过 HTTP 测试。动态线路 03:10:05 断开，03:10:30 重新接通。单元测试覆盖同周期等待、临近过期等待、重复码跳过。重试时关闭控制管道后，进程退出且测试路由移除。

另一次测试未发送 wake，服务端离线时 03:25:21、03:25:24 连续触发重试，03:25:30 恢复并通过 HTTP 检查，见 outage.log。

同时暂停 Rust 与 OpenVPN 进程 65 秒，期间重启服务端，恢复进程并发送 wake 后再次收到正确响应。这模拟会话过期，未覆盖整机长时间合盖、Wi-Fi 漫游或系统终止整个应用。唤醒仅加速正在等待的重试，静默失联仍需 OpenVPN 检测。未测试休眠后服务端要求交互式二次认证的情况。

## 导入和连接

macOS OpenVPN 2.7.8 对接本机 Docker OpenVPN 2.6.23。隔离版窗口使用独立的配置目录和钥匙串条目。通过系统文件选择器分别单选 Inline.ovpn 和 Relative.ovpn，填写测试账号，点击「导入并连接」。两次均显示已连接，并从隧道地址访问 10.231.90.10 得到 HTTP 200 和 [测试响应正确]。随后断开删除两条临时线路。

下表通过 Swift 导入器和正式包 Rust 客户端测试。导入后移开原目录，验证副本可独立工作。PASS 表示路由、隧道来源地址、响应内容和断线路由清理均通过。PASS-NO-ROUTE 表示认证成功且未接管测试地址。PASS-REJECTED 表示错误密码或服务端名称不匹配时拒绝连接。覆盖的 PKCS#12 样本无密码。旧压缩参数仅用于兼容性验证。

|编号|设备|传输|附件布局|控制通道附加保护|数据加密|认证|变体|结果|
|---|---|---|---|---|---|---|---|---|
|1|tap|tcp|inline|none|AES-256-CBC|static|lzo|PASS|
|2|tap|tcp|sibling|none|AES-256-CBC|static|lzo|PASS|
|3|tap|udp|nested|auth|AES-256-GCM|static|normal|PASS|
|4|tap|udp|spaces|crypt|AES-128-GCM|totp|normal|PASS|
|5|tun|tcp|inline|none|AES-256-GCM|static|normal|PASS|
|6|tun|udp|sibling|auth|AES-128-GCM|static|normal|PASS|
|7|tun|udp|nested|crypt|CHACHA20-POLY1305|static|normal|PASS|
|8|tun|tcp|spaces|auth|AES-256-GCM|totp|crlf|PASS|
|9|tun|udp|parent|none|AES-256-GCM|cert|normal|PASS|
|10|tap|tcp|absolute|crypt|AES-256-GCM|cert|normal|PASS|
|11|tun|tcp|mixed|crypt|AES-256-GCM|static|tls12|PASS|
|12|tun|udp|inline|auth|AES-128-GCM|cert|normal|PASS|
|13|tap|tcp|dot|auth|AES-128-GCM|static|crlf|PASS|
|14|tun|tcp|p12|crypt|AES-256-GCM|cert|normal|PASS|
|15|tun|udp|inline|crypt|AES-256-GCM|totp|net30|PASS|
|16|tap|udp|inline|none|AES-256-GCM|cert|mtu|PASS|
|17|tun|tcp|nested|none|AES-128-GCM|static|tls13|PASS|
|18|tun|udp|escaped|crypt|AES-256-GCM|static|normal|PASS|
|19|tap|tcp|inline|none|AES-256-GCM|static|legacy-negotiated|PASS|
|20|tap|tcp|sibling|none|AES-256-GCM|static|legacy-negotiated|PASS|
|21|tap|udp|nested|crypt|AES-256-GCM|cert|normal|PASS|
|22|tun|tcp|spaces|none|AES-128-CBC|static|cbc128|PASS|
|23|tun|udp|inline|none|AES-128-GCM|static|userpass|PASS|
|24|tun|tcp|inline|crypt|AES-256-GCM|cert|no-route|PASS-NO-ROUTE|
|25|tap|udp|sibling|auth|AES-256-GCM|static|auth256|PASS|
|26|tun|tcp|mixed|auth|AES-128-GCM|static|multi|PASS|
|27|tun|udp|nested|none|AES-256-GCM|static|wrong-pass|PASS-REJECTED|
|28|tun|tcp|inline|none|AES-256-GCM|static|wrong-name|PASS-REJECTED|
|29|tun|udp|nested|crypt-v2|AES-256-GCM|static|normal|PASS|
|30|tap|tcp|inline|crypt-v2|AES-128-GCM|static|normal|PASS|
|31|tap|udp|unicode|auth|AES-128-GCM|static|crlf|PASS|
|32|tun|tcp|parent|crypt|AES-256-GCM|cert|tls12|PASS|

## 非法输入

- missing REJECTED 找不到或无法读取 ca · absent.crt，请检查相对于配置文件的路径
- brokenQuote REJECTED 文件引用中的引号或转义不完整
- wrongType REJECTED 不是支持的证书或密钥格式：key · fake.key
- symlink REJECTED 请使用真实文件，不能引用符号链接：ca · link.crt
- empty REJECTED 附件必须是 4 MB 以内的普通文件：ca · empty.crt
- block REJECTED 需要完整的 dev tap 或 dev tun 及 remote 配置
- mismatch REJECTED 证书区块格式错误
- script REJECTED 不支持或不安全的配置项：up
- plugin REJECTED 不支持或不安全的配置项：plugin
- config REJECTED 不支持或不安全的配置项：config
- duplicate REJECTED 重复的文件引用：ca
- nul REJECTED 无效配置

临时测试目录和当时的网络助手授权已清理。
