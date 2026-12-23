# 🧵 从浏览器到虚拟网卡

[返回首页](../README.md) · [下一篇：路由怎么选](routing.md)

打开内网站点时，浏览器照常建立连接。macOS 查路由表，把匹配的 IPv4 包交到一个名字类似 `utun7` 的接口。这个数字由系统分配，重连后可能改变。

## 谁创建它？

1. 每条线路有自己的 Rust 进程。它启动应用内的 OpenVPN，用 `--dev-node /dev/fd/0` 对接本地数据通道。OpenVPN 负责认证、加解密和与服务器通信。
2. `--ifconfig-noexec` 和 `--route-noexec` 阻止 OpenVPN 直接执行网卡配置与路由命令。Rust 根据服务器下发的信息计算目标范围。没有可用路由且无需启用 VPN DNS 时，线路可以显示已连接，但不会创建转发接口。若网关本身提供可用的 VPN DNS，即使没有其他目标路由也会创建接口。
3. 系统网络助手检查请求者和目标范围，通过 `PF_SYSTEM` 套接字连接 `com.apple.net.utun_control`，再用 `UTUN_OPT_IFNAME` 取回实际接口名。
4. 助手用 `ifconfig` 设置本端 IPv4、对端、单主机掩码和 MTU 1400，再把目标路由绑定到接口。助手通过 Unix 套接字的 `SCM_RIGHTS` 把打开的接口描述符交给 Rust 进程。桌面端始终保留控制连接，供网络助手监控业务路由、维护临时 DNS 和代理例外。详见[自动 DNS 和路由](routing.md)。

## 配置写的是 TAP，为什么看到 utun？

macOS 这一端始终传递 IP 包。配置为 TUN 时，Rust 处理 utun 的四字节地址族头。配置为 TAP 时，Rust 还会解析网关的 MAC 地址、应答 ARP，并在 OpenVPN 一侧加上或去掉以太网帧头。当前只转发匹配的 IPv4 流量，不能当成完整的二层网桥使用。

想跟代码走一遍，可以依次看 [启动参数](../src/main.rs)、[助手校验](../src/helper.rs)、[描述符传递](../src/desktop.rs) 和 [utun、configure、bridge](../src/bridge.rs)。

## 浏览器为什么可能跳过这张网卡？

启用系统代理后，浏览器先连本地代理端口，由代理另建到网站的连接。代理自行指定出口时，路由表中存在目标的 utun 规则也可能访问失败。参见[自动发现和代理例外](routing.md#proxy-bypass)。OpenVPN 服务器本身采用[系统选路](engine.md)，与业务接口分别检查。
