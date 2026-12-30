#pragma once
#include "Controls.h"
#include "service/engine.h"

inline Button settingsButton(const wchar_t *icon, const string &title, Action action) {
    auto option = button(title, std::move(action));
    option.HorizontalAlignment(HorizontalAlignment::Stretch);
    option.HorizontalContentAlignment(HorizontalAlignment::Stretch);
    option.Padding({18, 14, 18, 14});
    option.CornerRadius({9, 9, 9, 9});
    option.Content(row(withIcon(glyph(icon, 18), label(title), 14), glyph(L"\uE76C", 12)));
    Automation::AutomationProperties::SetName(option, wide(title));
    return option;
}

// Use the same service selection as the engine, without opening its pipe,
// requesting elevation or touching another installation's service.
inline StackPanel servicePanel(Action refresh) {
    auto info = OpenVpn::inspectService();
    auto section = stack(10);
    string name = info.endpoint ? text(info.endpoint->service) : "Windows 服务管理器";
    string state;
    switch (info.state) {
    case OpenVpn::ServiceState::running: state = "交互服务正在运行"; break;
    case OpenVpn::ServiceState::stopped: state = "交互服务未运行"; break;
    case OpenVpn::ServiceState::missing: state = "未检测到 OpenVPN 交互服务"; break;
    case OpenVpn::ServiceState::unavailable: state = "暂时无法检查服务，代码 " + to_string(info.error); break;
    }
    section.Children().Append(row(label(state, TextRole::section), button("重新检查", refresh), 288));
    auto service = label(name, TextRole::metric);
    service.IsTextSelectionEnabled(true);
    section.Children().Append(service);
    section.Children().Append(button("管理 Windows 服务", [] {
        wchar_t system[MAX_PATH]{};
        auto length = GetSystemDirectoryW(system, MAX_PATH);
        ::require(length && length < MAX_PATH, "无法定位 Windows 系统目录");
        openLink((fs::path(system) / L"services.msc").c_str());
    }));
    auto guide =
        label("1. 确认上方服务正在运行。服务缺失时，请从托盘退出后重新运行安装程序。\n"
              "2. 如提示拒绝启动，请联系管理员检查 OpenVPN Administrators 组权限。修改后需重新登录。\n"
              "3. 并发时每条线路需要一块匹配的空闲网卡。仅在不足时添加。",
              TextRole::secondary);
    guide.IsTextSelectionEnabled(true);
    section.Children().Append(guide);
    return section;
}

struct CleanupChoice {
    bool profiles = false, credentials = false, counters = false;
    string confirmation() const {
        string result = "断开全部线路并退出 RouteLoom？随后请在 Windows 的“已安装的应用”中完成卸载。";
        if (!profiles && !credentials && !counters)
            return result + "\n\n保留个人线路、凭据及 TOTP 周期记录。";
        result += "\n\n以下内容会在打开系统设置前永久删除，即使取消卸载也不会恢复。请先备份。";
        if (profiles)
            result += "\n• 线路配置、证书和私钥副本、对应凭据及周期记录";
        else {
            if (credentials)
                result += "\n• 本账户保存的密码、TOTP 密钥和私钥密码";
            if (counters)
                result += "\n• 本账户的 TOTP 周期记录";
        }
        return result;
    }
};

inline StackPanel adapterPanel() {
    auto section = stack(10);
    section.Children().Append(label("并发线路网卡", TextRole::section));
    section.Children().Append(
        label("配置中含 dev tap 时选择 TAP。使用 DCO 的 dev tun 线路请选择 DCO。", TextRole::secondary));
    auto tap = button("添加专用 TAP 网卡…", [] {
        if (confirm("创建一块 RouteLoom 专用 TAP 网卡？启用专用网卡后，每条并发 TAP 线路都需要一块。"))
            ::require(addAdapter(true), "无法启动网卡工具");
    });
    auto dco = button("添加 DCO 网卡…", [] {
        if (confirm("仅当并发连接时 DCO 网卡不足才需要添加。是否创建一块 DCO 网卡？"))
            ::require(addAdapter(false), "无法启动网卡工具");
    });
    section.Children().Append(row(tap, dco, 328));
    return section;
}

inline StackPanel cleanupPanel(std::function<void(CleanupChoice)> proceed) {
    auto section = stack(12);
    section.Children().Append(
        label("可选择同时清理的内容。只处理当前 Windows 账户，保留外部原件和其他 OpenVPN 的服务。"));
    auto option = [&](const string &title) {
        CheckBox box;
        styleControl(box);
        box.Content(label(title));
        Automation::AutomationProperties::SetName(box, wide(title));
        section.Children().Append(box);
        return box;
    };
    auto profiles = option("线路配置、证书和私钥副本（包含对应凭据和周期记录）");
    auto credentials = option("保存的密码、TOTP 密钥和私钥密码");
    auto counters = option("TOTP 周期记录");
    profiles.Click([credentials, counters](auto &&sender, auto &&) {
        auto all = sender.template as<CheckBox>().IsChecked().Value();
        credentials.IsEnabled(!all);
        counters.IsEnabled(!all);
    });
    section.Children().Append(
        label("不勾选会保留个人数据。系统卸载器负责移除应用和 RouteLoom 专用服务。", TextRole::secondary));
    section.Children().Append(button("继续…", [proceed, profiles, credentials, counters] {
        CleanupChoice choice{profiles.IsChecked().Value(), credentials.IsChecked().Value(),
                             counters.IsChecked().Value()};
        proceed(choice);
    }));
    return section;
}
