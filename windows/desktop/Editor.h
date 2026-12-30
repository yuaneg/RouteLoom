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
    StackPanel form = stack(10), advanced = stack(10);
    Expander more;
    TextBox name, user, dns, domains, probe, bypassDomains;
    PasswordBox login, seed, key, prefix;
    ComboBox method;
    ToggleSwitch bypass, automatic, repair, remember;
    TextBlock source;
    Profile p;
    string replacement;
    void field(TextBox box, string title, string value, string placeholder = "", bool extra = false) {
        box.Header(box_value(hstring(wide(title))));
        box.Text(wide(value));
        box.PlaceholderText(wide(placeholder));
        (extra ? advanced : form).Children().Append(box);
    }
    void secret(PasswordBox box, string title, bool saved, bool extra = false) {
        box.Header(box_value(hstring(wide(title))));
        if (saved)
            box.PlaceholderText(L"留空保留原值");
        (extra ? advanced : form).Children().Append(box);
    }
    void option(ToggleSwitch toggle, string title, bool checked, bool extra = true) {
        toggle.IsOn(checked);
        toggle.OnContent(nullptr);
        toggle.OffContent(nullptr);
        toggle.MinWidth(46);
        (extra ? advanced : form).Children().Append(row(label(title), toggle));
    }
    void select(const fs::path &path) {
        Profile draft = p;
        draft.file = path;
        auto config = draft.config(true);
        replacement = std::move(config);
        for (auto box : {login, seed, key, prefix}) {
            box.Password(L"");
            box.PlaceholderText(L"");
        }
        user.Text(L"");
        remember.IsOn(false);
        source.Text(path.filename().wstring());
        if (name.Text().empty())
            name.Text(path.stem().wstring());
        method.SelectedIndex(has(replacement, "auth-user-pass") || has(replacement, "static-challenge") ? 0
                                                                                                        : 2);
    }
    explicit Editor(Profile item) : p(std::move(item)) {
        source.Text(p.file.empty() ? L"选择 .ovpn 或 .conf 配置文件" : p.file.filename().wstring());
        source.TextTrimming(TextTrimming::CharacterEllipsis);
        field(name, "线路名称", p.name);
        name.MaxLength(std::max<int32_t>(50, int32_t(name.Text().size())));
        form.Children().Append(label("登录凭据", 15, true));
        field(user, "用户名", p.user);
        method.Header(box_value(L"认证方式"));
        method.HorizontalAlignment(HorizontalAlignment::Stretch);
        for (auto mode : {L"静态密码", L"动态验证码 TOTP", L"仅使用客户端证书"})
            method.Items().Append(box_value(hstring(mode)));
        form.Children().Append(method);
        secret(login, "密码", !p.dynamic && !p.password.empty());
        secret(seed, "Base32 密钥（非六位验证码）", !p.seed.empty());
        method.SelectionChanged([u = user, l = login, s = seed, fixed = prefix](auto &&sender, auto &&) {
            int index = sender.template as<ComboBox>().SelectedIndex();
            for (auto box : {l, s, fixed})
                box.Password(L"");
            u.Visibility(index == 2 ? Visibility::Collapsed : Visibility::Visible);
            l.Visibility(index == 0 ? Visibility::Visible : Visibility::Collapsed);
            s.Visibility(index == 1 ? Visibility::Visible : Visibility::Collapsed);
            fixed.Visibility(s.Visibility());
        });
        method.SelectedIndex(p.certOnly ? 2 : p.dynamic ? 1 : 0);
        if (!p.file.empty())
            form.Children().Append(label("更换账号、配置文件或认证方式后，请重新填写登录凭据。", 12));
        option(remember, "在此 Windows 账户中保存凭据", p.remember, false);
        more.Header(box_value(L"高级设置"));
        more.HorizontalAlignment(HorizontalAlignment::Stretch);
        more.HorizontalContentAlignment(HorizontalAlignment::Stretch);
        option(bypass, "自动绕过系统代理", p.bypass);
        field(bypassDomains, "额外域名（可选）", p.bypassDomains, "corp.example, *.team.example", true);
        auto bypassHint = label("留空使用 *.300.cn。填写后替换默认值，完整域名同时匹配子域名。", 12);
        advanced.Children().Append(bypassHint);
        bypassDomains.Visibility(p.bypass ? Visibility::Visible : Visibility::Collapsed);
        bypassHint.Visibility(bypassDomains.Visibility());
        bypass.Toggled([box = bypassDomains, bypassHint](auto &&sender, auto &&) {
            box.Visibility(sender.template as<ToggleSwitch>().IsOn() ? Visibility::Visible : Visibility::Collapsed);
            bypassHint.Visibility(box.Visibility());
        });
        field(domains, "仅本线路解析（含子域名）", p.domains, "corp.example.com, internal.example.com", true);
        field(dns, "分流 DNS 服务器（可选）", p.dns, "留空使用 VPN 下发的 DNS", true);
        field(probe, "内网服务检测（可选）", p.probe, "10.0.0.1:443", true);
        advanced.Children().Append(label("每 10 秒通过本线路检测一次，连续失败只提示异常。", 12));
        secret(key, "私钥或 PKCS#12 密码（可选）", !p.keyPassword.empty(), true);
        secret(prefix, "验证码前的固定密码（可选）", p.dynamic && !p.password.empty(), true);
        option(automatic, "网络恢复后自动重连", p.automatic);
        option(repair, "自动修复内网路由", p.repair);
        more.Content(advanced);
        more.SizeChanged([](auto &&sender, auto &&args) {
            auto expander = sender.template as<Expander>();
            if (expander.IsExpanded() && args.PreviousSize().Height < 80 && args.NewSize().Height >= 80) {
                BringIntoViewOptions options;
                options.VerticalAlignmentRatio(0);
                options.AnimationDesired(true);
                expander.StartBringIntoView(options);
            }
        });
        form.Children().Append(more);
    }
    Profile save() {
        Profile result = p;
        require(!result.file.empty() || !replacement.empty(), "请选择 OpenVPN 配置文件");
        result.name = trim(text(name.Text()));
        require(!result.name.empty(), "请填写线路名称");
        result.dynamic = method.SelectedIndex() == 1;
        result.certOnly = method.SelectedIndex() == 2;
        result.user = result.certOnly ? "" : trim(text(user.Text()));
        result.password = text(result.dynamic ? prefix.Password() : login.Password());
        result.seed = result.dynamic ? trim(text(seed.Password())) : "";
        std::erase(result.seed, ' ');
        result.keyPassword = text(key.Password());
        result.retainCredentials(p, !replacement.empty());
        result.remember = remember.IsOn();
        result.dns = trim(text(dns.Text()));
        result.domains = join(domainsOf(text(domains.Text())), ',');
        result.probe = trim(text(probe.Text()));
        result.bypass = bypass.IsOn();
        result.automatic = automatic.IsOn();
        result.repair = repair.IsOn();
        result.bypassDomains = trim(text(bypassDomains.Text()));
        if (result.bypass)
            result.bypassDomains = join(proxyDomainsOf(result.bypassDomains), ',');
        if (result.certOnly) {
            auto config = replacement.empty() ? p.config(true) : replacement;
            require(!has(config, "auth-user-pass") && !has(config, "static-challenge"), "该配置需要账号登录");
        }
        result.save(replacement);
        return result;
    }
};
