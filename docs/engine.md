# 📦 一个应用包里装了什么？

[返回首页](../README.md) · [下载应用](https://github.com/yuaneg/RouteLoom/releases/latest)

## Windows 11 x64

[Windows 安装包](../windows/README.md)包含 WinUI 3 客户端、应用本地的 Windows App SDK 运行时、OpenVPN 2.7.10 x64 及 DCO 和 TAP 驱动。客户端安装位置可选。网络组件保留在 `Program Files\RouteLoom` 下。兼容的现有服务可直接复用，旧版或已停止的服务保留原状。卸载会保留共享驱动和用户配置。

## macOS 13 及以上

Intel 和 Apple Silicon Mac 均可打开 **RouteLoom-macOS-universal.dmg**，将 RouteLoom 拖到右侧的「应用程序」。ZIP 版包含相同的应用，二选一即可。把整个应用放入“应用程序”，不要单独拖出可执行文件。网络助手仍需要 macOS 管理员授权。

下表使用[默认构建配置](../macos/config.json)。自定义版本请按 `uiExecutableName` 和 `executableName` 核对可执行文件。智能 DNS、Fake-IP 探测和路由管理由 Rust 网络助手执行，升级后请按提示更新助手。

| 包内位置 | 用途 |
| --- | --- |
| Contents/MacOS/RouteLoomUI | 菜单栏和线路管理 |
| Contents/MacOS/routeloom | Rust 调度程序，按自身位置查找同目录的引擎 |
| Contents/MacOS/openvpn | OpenVPN 2.7.8，静态链接 OpenSSL 4.0.3、LZO 2.10 和 LZ4 1.10.0 |
| Contents/Resources/Licenses | 引擎及依赖的许可文件 |

应用不从 PATH 查找 OpenVPN，也不回退到 Homebrew。引擎缺失时请重新安装完整应用。更新 Homebrew 不会更新内置版本，获取引擎修复请更新 RouteLoom。此构建未启用 PKCS#11 硬件令牌、外部插件和 DCO。

系统助手默认标识为 `org.routeloom.app.network`，自定义版本使用 `helperName`。完整检查方式见 [设置与卸载](../README.md#cleanup)。

## OpenVPN 服务器连接从哪里出去？

2.0.12 起，内置引擎恢复使用上游 OpenVPN 的 macOS 套接字行为。客户端不再指定物理接口，也不强制指定某张 utun。macOS 根据目标地址选路，代理 TUN 打开时可能经过它，关闭时可能直接经过 Wi-Fi。显式配置 HTTP 或 SOCKS 代理时，应检查到代理服务器的路由。

浏览器到公司网站的连接和 OpenVPN 到 VPN 服务器的连接各自选路。请分别检查两个目标的出口，详见[分流与代理例外](routing.md)。

## 在本机验包

```sh
app=/Applications/RouteLoom.app
codesign --verify --deep --strict "$app"
env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin "$app/Contents/MacOS/openvpn" --version
otool -L "$app/Contents/MacOS/openvpn"
```

最后一条命令列出的依赖应全部来自 macOS 系统目录。临时清空环境只影响这一条命令，不会修改终端配置。

## 复现引擎构建

可在 Release 附件或发布说明中的链接获取引擎源码。相同引擎版本可能共用一份源码包和对应的校验文件。`RouteLoom-engine-sources.tar.gz` 供开发者使用。当前构建使用上游引擎源码，无需网卡绑定补丁。在空目录解压后执行 `bash build-engine.sh`。脚本校验四个源码包的 SHA-256，使用本地缓存编译，输出到 `target/engine`。需要 Apple Silicon Mac 和 Xcode 命令行工具。完整应用还需要 Rust 的 aarch64-apple-darwin 和 x86_64-apple-darwin 两个目标。

查看 [引擎构建脚本](../macos/build-engine.sh)、[打包脚本](../macos/build-app.sh) 和 [依赖检查](../macos/tests/bundle-test.sh)。

## 检查新版本

在菜单栏点击「检查更新…」。应用通过临时 URLSession 向 [GitHub Latest](https://github.com/yuaneg/RouteLoom/releases/latest) 发送 HEAD 请求，读取重定向后的正式标签，按主、次、补丁版本比较。无法确认时会提示检查失败。打开发布页后可下载 DMG，退出旧应用再替换。升级助手可能需要一次管理员授权。

开发者可在 `macos/` 中执行 `swiftc -parse-as-library desktop/Updates.swift tests/UpdateTests.swift -o target/update-tests`，然后执行 `target/update-tests --live` 核对线上版本。省略 `--live` 只测试本地解析。
