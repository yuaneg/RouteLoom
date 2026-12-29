#pragma once
#include "Controls.h"
inline fs::path chooseProfile() {
    wchar_t path[32768]{};
    OPENFILENAMEW dialog{sizeof dialog};
    dialog.hwndOwner = panel;
    dialog.lpstrFile = path;
    dialog.nMaxFile = 32768;
    dialog.lpstrFilter = L"OpenVPN 配置 (*.ovpn;*.conf)\0*.ovpn;*.conf\0\0";
    dialog.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR | OFN_DONTADDTORECENT;
    return GetOpenFileNameW(&dialog) ? fs::path(path) : fs::path();
}
struct Editor {
    StackPanel form = stack(14);
    TextBox name, user, dns, domains, probe, bypassDomains;
    PasswordBox login, seed, key;
    ComboBox method;
    ToggleSwitch bypass, automatic, repair, remember;
    TextBlock source;
    Profile p;
    string replacement;
    void field(TextBox box, string title, string value, string placeholder = "") {
        box.Header(box_value(hstring(wide(title))));
        box.Text(wide(value));
        box.PlaceholderText(wide(placeholder));
        form.Children().Append(box);
    }
    void secret(PasswordBox box, string title, string value) {
        box.Header(box_value(hstring(wide(title))));
        box.Password(wide(value));
        form.Children().Append(box);
    }
    void option(ToggleSwitch toggle, string title, bool checked) {
        toggle.IsOn(checked);
        toggle.OnContent(nullptr);
        toggle.OffContent(nullptr);
        form.Children().Append(row(label(title), toggle));
    }
    void select(const fs::path &path) {
        Profile draft = p;
        draft.file = path;
        auto config = draft.config(true);
        replacement = std::move(config);
        login.Password(L"");
        seed.Password(L"");
        key.Password(L"");
        user.Text(L"");
        remember.IsOn(false);
        source.Text(path.filename().wstring());
        if (name.Text().empty())
            name.Text(path.stem().wstring());
        method.SelectedIndex(has(replacement, "auth-user-pass") || has(replacement, "static-challenge") ? 0
                                                                                                        : 2);
    }
    explicit Editor(Profile item) : p(std::move(item)) {
        source.Text(p.file.filename().wstring());
        source.TextTrimming(TextTrimming::CharacterEllipsis);
        field(name, "线路名称", p.name);
        method.Header(box_value(L"认证方式"));
        method.HorizontalAlignment(HorizontalAlignment::Stretch);
        for (auto mode : {L"账号和密码", L"动态口令 TOTP", L"仅证书"})
            method.Items().Append(box_value(hstring(mode)));
        form.Children().Append(method);
        field(user, "用户名", p.user);
        secret(login, "密码", p.password);
        secret(seed, "TOTP 密钥（Base32）", p.seed);
        secret(key, "私钥密码（可选）", p.keyPassword);
        method.SelectionChanged([u = user, l = login, s = seed](auto &&sender, auto &&) {
            int index = sender.template as<ComboBox>().SelectedIndex();
            u.Visibility(index == 2 ? Visibility::Collapsed : Visibility::Visible);
            l.Visibility(u.Visibility());
            s.Visibility(index == 1 ? Visibility::Visible : Visibility::Collapsed);
            l.Header(box_value(hstring(index == 1 ? L"固定密码前缀（可选）" : L"密码")));
        });
        method.SelectedIndex(p.certOnly ? 2 : p.dynamic ? 1 : 0);
        option(remember, "在此 Windows 账户中保存凭据", p.remember);
        form.Children().Append(label("高级设置", 18, true));
        field(dns, "分流 DNS 服务器", p.dns, "留空使用 VPN 下发的 DNS");
        field(domains, "专用域名", p.domains, "corp.example.com, internal.example.com");
        field(probe, "内网服务检测", p.probe, "10.0.0.1:443");
        option(automatic, "网络恢复后自动重连", p.automatic);
        option(repair, "自动修复内网路由", p.repair);
        option(bypass, "代理绕过内网", p.bypass);
        field(bypassDomains, "额外绕过域名", p.bypassDomains, "*.300.cn");
    }
    Profile save() {
        Profile result = p;
        result.name = trim(text(name.Text()));
        require(!result.name.empty(), "请填写线路名称");
        result.dynamic = method.SelectedIndex() == 1;
        result.certOnly = method.SelectedIndex() == 2;
        result.user = result.certOnly ? "" : trim(text(user.Text()));
        result.password = result.certOnly ? "" : text(login.Password());
        result.seed = result.dynamic ? trim(text(seed.Password())) : "";
        std::erase(result.seed, ' ');
        result.keyPassword = text(key.Password());
        result.remember = remember.IsOn();
        result.dns = trim(text(dns.Text()));
        result.domains = trim(text(domains.Text()));
        result.probe = trim(text(probe.Text()));
        result.bypass = bypass.IsOn();
        result.automatic = automatic.IsOn();
        result.repair = repair.IsOn();
        result.bypassDomains = trim(text(bypassDomains.Text()));
        require(!result.certOnly ||
                    (!has(replacement, "auth-user-pass") && !has(replacement, "static-challenge")),
                "该配置需要账号登录");
        result.save(replacement);
        return result;
    }
};
