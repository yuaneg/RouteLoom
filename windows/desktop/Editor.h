#pragma once
#include "service/importer.h"
#include "Controls.h"
#include "network/health.h"
#include <icu.h>

// Swift counts extended grapheme clusters and compares names by canonical
// equivalence. WinUI's MaxLength counts UTF-16 units and truncates on paste.
inline std::u16string nameUnits(std::string_view name) {
    auto value = wide(name);
    return {value.begin(), value.end()};
}
inline bool validProfileName(std::string_view name) {
    if (name.empty())
        return false;
    auto units = nameUnits(name);
    UErrorCode status = U_ZERO_ERROR;
    std::unique_ptr<UBreakIterator, decltype(&ubrk_close)> iterator(
        ubrk_open(UBRK_CHARACTER, "", units.data(), int32_t(units.size()), &status), ubrk_close);
    require(U_SUCCESS(status) && iterator, "无法检查线路名称");
    for (int n = 0; n < 50; ++n)
        if (ubrk_next(iterator.get()) == UBRK_DONE)
            return true;
    return ubrk_next(iterator.get()) == UBRK_DONE;
}
inline bool sameProfileName(std::string_view first, std::string_view second) {
    auto a = nameUnits(first), b = nameUnits(second);
    UErrorCode status = U_ZERO_ERROR;
    auto result = unorm_compare(a.data(), int32_t(a.size()), b.data(), int32_t(b.size()), 0, &status);
    require(U_SUCCESS(status), "无法比较线路名称");
    return result == 0;
}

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
    TextBox source, name, user, dns, domains, probe, bypassDomains;
    PasswordBox login, seed, key, prefix;
    ComboBox method;
    ToggleSwitch bypass, automatic, repair, remember;
    TextBlock error = label("", TextRole::error);
    void showError(const string &message) {
        error.Text(wide(message));
        error.Visibility(message.empty() ? Visibility::Collapsed : Visibility::Visible);
        if (!message.empty() && error.IsLoaded())
            error.StartBringIntoView();
    }
    Profile p;
    fs::path selected;
    string replacement;
    Cause originalFailure;
    bool keyRequired = false;
    void field(TextBox box, string title, string value, string placeholder = "", bool extra = false) {
        styleControl(box);
        box.Header(label(title));
        Automation::AutomationProperties::SetName(box, wide(title));
        box.Text(wide(value));
        box.PlaceholderText(wide(placeholder));
        if (!placeholder.empty())
            ToolTipService::SetToolTip(box, box_value(box.PlaceholderText()));
        (extra ? advanced : form).Children().Append(box);
    }
    void secret(PasswordBox box, string title, bool extra = false) {
        styleControl(box);
        box.Header(label(title));
        Automation::AutomationProperties::SetName(box, wide(title));
        (extra ? advanced : form).Children().Append(box);
    }
    void option(ToggleSwitch toggle, string title, bool checked, bool extra = true) {
        Automation::AutomationProperties::SetName(toggle, wide(title));
        toggle.IsOn(checked);
        toggle.OnContent(nullptr);
        toggle.OffContent(nullptr);
        toggle.MinWidth(46);
        (extra ? advanced : form).Children().Append(row(label(title), toggle));
    }
    void clearLoginInputs() {
        for (auto box : {login, seed, key, prefix}) {
            box.Password(L"");
            box.PlaceholderText(L"");
        }
        user.Text(L"");
        login.Header(label("密码"));
        Automation::AutomationProperties::SetHelpText(login, L"");
        remember.IsOn(false);
        keyRequired = false;
    }
    void restoreLogin() {
        method.SelectedIndex(p.certOnly ? 2 : p.dynamic ? 1 : 0);
        user.Text(wide(p.user));
        remember.IsOn(p.remember);
        keyRequired = originalFailure == Cause::privateKey;
        if (!p.password.empty())
            (p.dynamic ? prefix : login).PlaceholderText(L"留空保留原值");
        if (p.dynamic && !p.seed.empty())
            seed.PlaceholderText(L"留空保留原值");
        if (!p.keyPassword.empty())
            key.PlaceholderText(L"留空保留原值");
        if (originalFailure == Cause::auth && !p.dynamic) {
            // PasswordBox placeholders do not wrap at large text sizes.
            login.Header(label("密码 · 上次验证失败，请重新输入", TextRole::error));
            Automation::AutomationProperties::SetHelpText(login, L"上次验证失败，请重新输入密码");
        }
        if (keyRequired) {
            more.IsExpanded(true);
            key.PlaceholderText(L"请重新输入私钥密码");
            showError("请填写私钥或 PKCS#12 密码");
        }
    }
    void restoreSource() {
        selected = p.file;
        replacement.clear();
        clearLoginInputs();
        showError("");
        restoreLogin();
    }
    fs::path sourcePath() const {
        auto raw = trimField(text(source.Text()));
        // Explorer's "Copy as path" includes double quotes.
        if (raw.size() >= 2 && raw.front() == '"' && raw.back() == '"')
            raw = raw.substr(1, raw.size() - 2);
        return fs::path(wide(raw));
    }
    void sourceChanged() {
        auto path = sourcePath();
        if (path == selected)
            return;
        if (!p.file.empty() && path == p.file) {
            restoreSource();
        } else if (!selected.empty()) {
            // Never submit inputs meant for a previous file to a new server.
            selected.clear();
            replacement.clear();
            clearLoginInputs();
            showError("");
        }
    }
    void select(const fs::path &path, bool typed = false) {
        if (!p.file.empty() && path == p.file) {
            if (selected != path)
                restoreSource();
            source.Text(path.wstring());
            return;
        }
        auto extension = lower(text(path.extension().wstring()));
        require(path.is_absolute() && (extension == ".ovpn" || extension == ".conf"),
                "请选择 .ovpn 或 .conf 文件，或输入完整路径");
        Profile draft;
        draft.file = path;
        auto config = draft.config(true);
        if (!typed)
            clearLoginInputs();
        showError("");
        selected = path;
        replacement = std::move(config);
        keyRequired = false;
        source.Text(path.wstring());
        if (name.Text().empty())
            name.Text(path.stem().wstring());
        // A pasted path may be submitted with freshly entered credentials.
        if (!typed || (user.Text().empty() && login.Password().empty() && seed.Password().empty()))
            method.SelectedIndex(requiresAccount(replacement) ? 0 : 2);
    }
    void readSource() {
        sourceChanged();
        auto path = sourcePath();
        require(!path.empty(), "请选择 OpenVPN 配置文件");
        if (path != selected)
            select(path, true);
    }
    explicit Editor(Profile item, Cause failure = Cause::unknown)
        : p(std::move(item)), originalFailure(failure) {
        if (failure == Cause::privateKey)
            p.keyPassword.clear();
        if (failure == Cause::auth && !p.dynamic)
            p.password.clear();
        styleControl(source);
        styleControl(method);
        styleControl(more);
        Automation::AutomationProperties::SetName(source, L"配置文件路径");
        error.IsTextSelectionEnabled(true);
        showError("");
        selected = p.file;
        source.Text(selected.wstring());
        source.PlaceholderText(L"配置文件路径（.ovpn / .conf）");
        source.MaxLength(32767);
        field(name, "线路名称", p.name);
        auto separator = divider();
        separator.Margin({0, 6, 0, 4});
        form.Children().Append(separator);
        form.Children().Append(label("登录凭据", TextRole::section));
        field(user, "用户名", p.user);
        method.Header(box_value(L"认证方式"));
        method.HorizontalAlignment(HorizontalAlignment::Stretch);
        for (auto mode : {L"静态密码", L"动态验证码 TOTP", L"仅使用客户端证书"})
            method.Items().Append(box_value(hstring(mode)));
        form.Children().Append(method);
        secret(login, "密码");
        secret(seed, "Base32 密钥（非六位验证码）");
        auto certHint = label("只使用客户端证书，无需用户名和密码。", TextRole::secondary);
        form.Children().Append(certHint);
        method.SelectionChanged(
            [u = user, l = login, s = seed, fixed = prefix, certHint](auto &&sender, auto &&) {
                int index = sender.template as<ComboBox>().SelectedIndex();
                for (auto box : {l, s, fixed})
                    box.Password(L"");
                certHint.Visibility(index == 2 ? Visibility::Visible : Visibility::Collapsed);
                u.Visibility(index == 2 ? Visibility::Collapsed : Visibility::Visible);
                l.Visibility(index == 0 ? Visibility::Visible : Visibility::Collapsed);
                s.Visibility(index == 1 ? Visibility::Visible : Visibility::Collapsed);
                fixed.Visibility(s.Visibility());
            });
        if (!p.file.empty())
            form.Children().Append(
                label("更换账号、配置文件或认证方式后，请重新填写登录凭据。", TextRole::secondary));
        option(remember, "在此 Windows 账户中保存凭据", p.remember, false);
        form.Children().Append(
            label("勾选后使用 Windows 加密保存。未勾选时，退出后需重新填写。", TextRole::secondary));
        more.Header(label("高级设置", TextRole::strong));
        Automation::AutomationProperties::SetName(more, L"高级设置");
        more.HorizontalAlignment(HorizontalAlignment::Stretch);
        more.HorizontalContentAlignment(HorizontalAlignment::Stretch);
        option(bypass, "自动绕过系统代理", p.bypass);
        field(bypassDomains, "额外域名（可选）", p.bypassDomains, "corp.example, *.team.example", true);
        auto bypassHint =
            label("留空使用 *.300.cn。填写后替换默认值，完整域名同时匹配子域名。", TextRole::secondary);
        advanced.Children().Append(bypassHint);
        bypassDomains.Visibility(p.bypass ? Visibility::Visible : Visibility::Collapsed);
        bypassHint.Visibility(bypassDomains.Visibility());
        bypass.Toggled([box = bypassDomains, bypassHint](auto &&sender, auto &&) {
            box.Visibility(sender.template as<ToggleSwitch>().IsOn() ? Visibility::Visible
                                                                     : Visibility::Collapsed);
            bypassHint.Visibility(box.Visibility());
        });
        field(domains, "仅本线路解析（含子域名）", p.domains, "corp.example.com, internal.example.com", true);
        advanced.Children().Append(
            label("包含子域名，多个域名用逗号分隔。线路在线时生效。", TextRole::secondary));
        field(probe, "内网服务检测（可选）", p.probe, "10.0.0.1:443", true);
        advanced.Children().Append(
            label("每 10 秒通过本线路检测一次，连续失败只提示异常。", TextRole::secondary));
        secret(key, "私钥或 PKCS#12 密码（可选）", true);
        secret(prefix, "验证码前的固定密码（可选）", true);
        advanced.Children().Append(divider());
        advanced.Children().Append(label("Windows 选项", TextRole::strong));
        field(dns, "分流 DNS 服务器（可选）", p.dns, "留空使用 VPN 下发的 DNS", true);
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
        restoreLogin();
        if (keyRequired) {
            key.Loaded([](auto &&sender, auto &&) {
                auto box = sender.template as<PasswordBox>();
                box.Focus(FocusState::Programmatic);
                box.StartBringIntoView();
            });
        }
    }
    Profile save() {
        Profile result = p;
        require(!result.file.empty() || !replacement.empty(), "请选择 OpenVPN 配置文件");
        result.name = trimField(text(name.Text()));
        require(validProfileName(result.name), "请输入线路名称（最多 50 个字符）");
        result.dynamic = method.SelectedIndex() == 1;
        result.certOnly = method.SelectedIndex() == 2;
        result.user = result.certOnly ? "" : trimField(text(user.Text()));
        result.password = text(result.dynamic ? prefix.Password() : login.Password());
        result.seed = result.dynamic ? text(seed.Password()) : "";
        result.keyPassword = text(key.Password());
        require(!keyRequired || !result.keyPassword.empty(), "请填写私钥或 PKCS#12 密码");
        result.retainCredentials(p, !replacement.empty());
        result.remember = remember.IsOn();
        result.dns = trimField(text(dns.Text()));
        result.domains = join(domainsOf(text(domains.Text())), ',');
        result.probe = HealthTarget::parse(text(probe.Text())).format();
        result.bypass = bypass.IsOn();
        result.automatic = automatic.IsOn();
        result.repair = repair.IsOn();
        result.bypassDomains = trim(text(bypassDomains.Text()));
        if (result.bypass)
            result.bypassDomains = join(proxyDomainsOf(result.bypassDomains), ',');
        if (result.certOnly) {
            auto config = replacement.empty() ? p.config(true) : replacement;
            require(!requiresAccount(config), "该配置需要账号登录");
        }
        result.save(replacement);
        return result;
    }
};
