# 🚦 域名怎么解析，流量从哪条 VPN 出去？

[虚拟网卡](tunnel.md) · [返回首页](../README.md) · [断开与重连](recovery.md)

本文对应 RouteLoom 2.0.9。示例使用假设的地址和域名，客户端没有内置公司域名或固定的网卡编号。

## 打开一个网址，涉及哪三个地址？

假设开发线 A 的 OpenVPN 服务器下发以下选项。这里将 `PUSH_REPLY` 中的配置项分行展示。

```text
dhcp-option DNS 10.80.1.53
dhcp-option DOMAIN corp.example
route 10.80.0.0 255.255.0.0
```

| 地址 | 谁使用它 | 怎么决定出口 |
| --- | --- | --- |
| DNS 服务器 `10.80.1.53` | macOS 解析器查询 `git.corp.example` | 匹配开发线的 `10.80.0.0/16` |
| 网站 `10.80.5.20` | 浏览器向解析得到的 IP 发起 HTTPS 连接 | 如果测试线 B 有 `10.80.5.0/24`，这个更具体的网段优先 |
| OpenVPN 服务器的实际 IP | OpenVPN 传输加密后的隧道数据 | 按系统到该服务器的路由转发，可能经过 Wi-Fi，也可能经过 Mihomo TUN |

**域名后缀决定向谁查询，返回的 IP 决定网站走哪条路。** RouteLoom 不会把一次 DNS 答案自动变成网站路由。网站换 IP 后，只有新 IP 仍被有效路由覆盖，才会走对应 VPN。多个网站共用一个 IP 时，直接连接该 IP 的流量会匹配同一条路由。

## 连接时，谁决定使用哪台 DNS？

1. **读取服务器下发项。** [导入器](../desktop/Importer.swift)会跳过本地配置中的 `dhcp-option`。连接时 [Rust 客户端](../src/main.rs) 从 OpenVPN 日志里的 `PUSH_REPLY` 提取选项。连接卡片不显示 DNS 状态，可用 `scutil --dns` 查看系统当前的解析器。没有新增解析器也可能是缺少匹配域名或路由冲突。
2. **选择解析范围。** [DNS 解析代码](../src/dns.rs)支持 `dhcp-option DNS`、`DOMAIN`、`DOMAIN-SEARCH`、`ADAPTER_DOMAIN_SUFFIX`，也读取 `dns server … address`、`resolve-domains` 和 `dns search-domains`。每条线路最多保留 3 个符合条件的 IPv4 地址和 16 个域名。域名用于后缀匹配，不会自动为短主机名补全后缀。每条线路将地址和域名分别合并，不保留同一线路内不同 DNS 服务器各自的域名映射。
3. **检查 DNS 服务器的出口。** 只有选中的 DNS 地址才可能补加单主机路由。已有合规路由覆盖时复用它，隧道对端作为 DNS 时直接经隧道访问。排除局域网和线路冲突后，仅保留本线路能覆盖的地址。全部冲突时不注册解析器。
4. **临时写入 macOS。** [网络助手](../src/desktop.rs)通过 [SystemConfiguration](../src/dns_store.c) 为每条线路单独注册解析器。Wi-Fi 设置页可能只显示原有配置，用 `scutil --dns` 查看生效情况。断开时释放该线路的会话，重连时按新配置重新计算。

| 选项组合 | 自动 DNS 的结果 |
| --- | --- |
| 没有可用 IPv4 DNS，即使指定了 `full` | 不新增解析器 |
| 默认或 `dhcp-option DNSMODE split`，有 DNS 和匹配域名 | 注册分域解析器，例中匹配 `corp.example` 及其子域 |
| 默认或 `split`，有 DNS 但没有匹配域名 | 沿用系统设置，不额外添加 DNS 路由 |
| `dhcp-option DNSMODE full` 且有可用 DNS | 注册默认解析器，普通网站的域名也可能交给该 VPN 解析，默认 IP 路由保持原样 |

若多条线路注册了相同域名或多个默认解析器，由 macOS 选择。下文的线路排序只用于分配 IP 路由。请只连接可信服务器。

## 两条线路的网段重叠时怎么选？

假设 A 下发 `10.80.0.0/16`，B 下发 `10.80.5.0/24`，而办公室 Wi-Fi 直连 `10.80.5.128/25`。

| 目的 IP | 两条都在线 | B 断开后 |
| --- | --- | --- |
| 10.80.8.20 | A | A |
| 10.80.5.20 | B | A 仍避开它，是否可达取决于其他系统路由 |
| 10.80.5.200 | 办公室 Wi-Fi | 办公室 Wi-Fi |

## 为什么断开 B 后，A 没有接管？

RouteLoom 从每条线路的候选 IPv4 路由范围里扣掉本地直连网络、隧道端点和优先级更高的线路范围。网段越具体，优先级越高。范围完全相同时，保存顺序靠前的线路优先。扣除后，一个大网段可能拆成多条小路由。

每条线路最近一次通过地址范围筛选的候选路由（包括按需补充的 DNS 主机路由）保存在 `~/Library/Application Support/RouteLoom/Pushed`。只要 B 仍在列表中，A 就会参考这份记录。B 再次上线并更新范围，或用户删除 B 后，在线线路约每秒检查一次变化，计划改变才重建接口。**这份缓存不会拦截流量**。没有匹配的 VPN 路由时，系统仍可使用其他出口。

从 v2.0.4 起，RouteLoom 接受服务器明确下发的公网 IPv4 单主机路由（/32），仍排除默认路由、公网网段及特殊地址。多个域名共用同一 IP 时，访问它们都会走该线路。请只连接可信服务器。

## 域名打不开，怎么逐步定位？

把命令中的示例替换成自己的地址。以下命令只读取状态。建议在正常访问和故障发生时各记录一次。

```sh
# 1. 查当前解析器，关注 domain、nameserver 和 order
scutil --dns

# 2. 确认 DNS 服务器本身走哪张网卡
route -n get 10.80.1.53

# 3. 查看系统返回给应用的地址，可能命中缓存
dscacheutil -q host -a name git.corp.example

# 4. 用上一步实际返回的 IPv4 查出口，多条地址分别查
route -n get 10.80.5.20

# 5. 查看 OpenVPN 对端。取箭头右侧的 IP，去掉端口
lsof -nP -a -c openvpn -i
# 示例用文档保留地址，实际检查时替换为上一步的对端 IP
route -n get 192.0.2.10
```

- **系统能解析，但没有 VPN DNS。** 原有 DNS 能返回正确 IP 时，只要路由覆盖该 IP 就能经 VPN 访问。无需仅为此强制全局 DNS。
- **系统查不到地址。** 检查匹配后缀和 DNS 的路由。可用 `dig @10.80.1.53 git.corp.example A` 单独测试指定服务器。这个命令跳过系统的解析器选择，不能证明浏览器使用了它。
- **系统返回真实 IP，但网站打不开。** 将第 4 步的 `interface` 与线路卡片对照，再检查代理、业务端口和服务端权限。浏览器自带安全 DNS 的结果可能与系统不同。
- **切换 TUN 后多个网站一起超时。** 对照第 5 步。即使第 4 步仍指向正确的 VPN，外层 OpenVPN 连接也可能已经失效。详见[快速重连的条件与限制](recovery.md)。

## 和 Mihomo TUN 一起用

Mihomo 的 [DNS 劫持与自动路由](https://wiki.metacubex.one/config/inbound/tun/) 可能改变查询出口。[Fake-IP](https://wiki.metacubex.one/config/dns/) 可能让应用拿到虚拟地址（例如 `198.18.x.x`），此时应用发出的连接不会直接命中真实网站 IP 的 VPN 路由。确认存在这类冲突后，再考虑调整 Mihomo。

若使用 Mihomo 默认 blacklist 模式，可将以下条目合并到已有列表中，替换为真实域名和 DNS 地址。已有 whitelist 或 rule 模式要按对应语法调整。排除 Fake-IP 本身不保证使用公司 DNS，若 Mihomo 仍接管查询，还需让对应域名查询企业 DNS。使用浏览器安全 DNS 时也应核对其解析结果。

```yaml
dns:
  fake-ip-filter:
    - "+.corp.example"
  nameserver-policy:
    "+.corp.example": "10.80.1.53"
tun:
  route-exclude-address:
    - 10.80.1.53/32
```

断开 VPN 后企业 DNS 可能不可达。RouteLoom 不会编辑 Mihomo 配置。

相关实现见[路由分配](../src/routes.rs)、[数据转发](../src/bridge.rs)和[服务器出口监测](../src/transport.rs)。
