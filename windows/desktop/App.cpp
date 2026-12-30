#include "Profiles.h"
#include "Editor.h"
#include <future>
#include "Updates.h"
#include "NetworkStatus.h"
#include "Settings.h"
#include "Windowing.h"
#include "network/proxy.h"

static constexpr UINT trayId = WM_APP + 42, showId = WM_APP + 43;
static constexpr wchar_t homepage[] = L"https://github.com/yuaneg/RouteLoom/releases/latest";
static void show() {
    ShowWindow(panel, SW_RESTORE);
    SetForegroundWindow(panel);
}
struct App : ApplicationT<App, IXamlMetadataProvider> {
    XamlTypeInfo::XamlControlsXamlMetaDataProvider metadata;
    IXamlType GetXamlType(Windows::UI::Xaml::Interop::TypeName const &name) {
        return metadata.GetXamlType(name);
    }
    IXamlType GetXamlType(hstring const &name) { return metadata.GetXamlType(name); }
    com_array<XmlnsDefinition> GetXmlnsDefinitions() { return metadata.GetXmlnsDefinitions(); }
    DnsRelay relay;
    Window window{nullptr};
    vector<Line> lines;
    vector<std::shared_ptr<ProfileCard>> cards;
    StackPanel body{nullptr};
    ScrollViewer scroll{nullptr};
    TextBlock count{nullptr};
    Button all{nullptr};
    bool allDesired = false;
    DispatcherTimer timer{nullptr};
    NOTIFYICONDATAW tray{sizeof tray};
    bool smoke = false, quitting = false, closing = false, trayAdded = false, refreshing = false;
    SystemProxy proxy;
    ProxySchedule proxySchedule;
    std::future<void> proxyWork;
    bool loadFailed = false;
    std::future<vector<Destination>> lookup;
    Button lookupButton{nullptr};
    string lookupHost;
    TextBlock output{nullptr};
    Line editing;
    TextBlock loginTitle{nullptr};
    Button connectAfterSave{nullptr};
    vector<Line> pendingLogins;
    std::optional<VerificationPrompt> verification;
    bool drafting = false;
    uint64_t pageId = 0, lookupPage = 0;
    DesktopLayout::WindowSizing sizing;
    DesktopLayout::WindowIcons icons;
    void fitPanel(int height) { sizing.page(panel, height); }
    void registerTray() {
        icons.updateTray(tray);
        trayAdded = (trayAdded && Shell_NotifyIconW(NIM_MODIFY, &tray)) || Shell_NotifyIconW(NIM_ADD, &tray);
    }
    void loadProfiles() {
        loadFailed = true;
        attempt([this] {
            vector<Line> loaded;
            for (auto &p : Profile::load())
                loaded.push_back(std::make_shared<Session>(std::move(p), &relay));
            lines = std::move(loaded);
            loadFailed = false;
        });
    }
    // Each page attaches its visual tree once. WinUI controls cannot have
    // both the Window and a layout Grid as their parent.
    void preparePage() {
        ++pageId;
        drafting = false;
        cards.clear();
        editing = nullptr;
        loginTitle = nullptr;
        connectAfterSave = nullptr;
        output = nullptr;
        lookupButton = nullptr;
        count = nullptr;
        all = nullptr;
        scroll = ScrollViewer();
        themed(scroll,
               [](const ScrollViewer &s) { s.Background(themeBrush(L"SolidBackgroundFillColorBaseBrush")); });
        body = stack(15);
        body.Padding({24, 18, 24, 24});
        scroll.Content(body);
        scroll.HorizontalScrollBarVisibility(ScrollBarVisibility::Disabled);
    }
    void page(string title, Action back) {
        preparePage();
        body.Children().Append(row(label(title, TextRole::title), button("返回", back)));
        fitPanel(560);
        window.Content(scroll);
    }
    bool needsLogin(const Line &line) const { return line->profile.needsLogin(line->snapshot().failure); }
    void nextLogin() {
        while (!pendingLogins.empty()) {
            auto line = pendingLogins.front();
            pendingLogins.erase(pendingLogins.begin());
            if (!line->snapshot().active() && needsLogin(line)) {
                if (!smoke)
                    show();
                edit(line, true);
                return;
            }
        }
    }
    void toggle(Line line, bool on) {
        const auto state = line->snapshot();
        if (state.stopping() || state.desired() == on)
            return;
        if (on) {
            if (line == editing || (drafting && needsLogin(line))) {
                notify("请先保存或取消当前编辑");
                return;
            }
            if (needsLogin(line)) {
                show();
                edit(line, true);
                return;
            }
            line->start();
        } else
            line->stop();
    }
    void changeAll(bool on) {
        pendingLogins.clear();
        if (!on && connectAfterSave) {
            // Keep the draft, but cancel the outstanding connection request.
            // Enter must now save without restarting the stopped batch.
            connectAfterSave.Visibility(Visibility::Collapsed);
            connectAfterSave = nullptr;
            setText(loginTitle, "编辑线路");
            loginTitle = nullptr;
        }
        for (auto &line : lines)
            if (!line->snapshot().stopping() && line->snapshot().desired() != on) {
                if (on && needsLogin(line)) {
                    pendingLogins.push_back(line);
                    continue;
                }
                toggle(line, on);
            }
        if (on)
            nextLogin();
    }
    void edit(Line line = {}, bool connecting = false) {
        if (loadFailed)
            return;
        if (drafting) {
            show();
            return;
        }
        if (line && line->snapshot().active()) {
            notify("请关闭「" + line->profile.name + "」右侧的开关，待线路断开后再编辑。");
            return;
        }
        Profile p;
        if (line) {
            p = line->profile;
        } else {
            p.id = randomId();
            p.position = lines.empty() ? 1 : lines.back()->profile.position + 1;
        }
        auto editor = std::make_shared<Editor>(std::move(p), line && connecting ? line->snapshot().failure
                                                                                : Cause::unknown);
        preparePage();
        drafting = true;
        fitPanel(690);
        editing = line;
        body.Spacing(10);
        body.Padding({24, 4, 24, 12});
        body.Children().Append(label("线路配置", TextRole::section));
        auto draft = std::weak_ptr<Editor>(editor);
        editor->source.TextChanged([draft](auto &&, auto &&) {
            if (auto current = draft.lock())
                current->sourceChanged();
        });
        inputKeys(editor->source, [draft] {
            if (auto current = draft.lock()) {
                try {
                    current->readSource();
                    current->name.Focus(FocusState::Programmatic);
                } catch (const std::exception &e) {
                    current->showError(e.what());
                }
            }
        });
        body.Children().Append(row(editor->source,
                                   button("选择文件…",
                                          [editor] {
                                              auto path = chooseProfile();
                                              if (!path.empty()) {
                                                  try {
                                                      editor->select(path);
                                                  } catch (const std::exception &e) {
                                                      editor->showError(e.what());
                                                  }
                                              }
                                          }),
                                   270));
        body.Children().Append(editor->form);
        auto controls = stack(8, true);
        auto save = [this, editor, line, page = pageId](bool connect) {
            if (verification || page != pageId)
                return;
            Profile saved;
            try {
                ::require(!line || !line->snapshot().active(), "请先断开连接");
                editor->readSource();
                auto name = trimField(text(editor->name.Text()));
                for (auto &other : lines)
                    ::require(other == line || !sameProfileName(other->profile.name, name), "线路名称已存在");
                saved = editor->save();
            } catch (const std::exception &e) {
                editor->showError(e.what());
                return;
            }
            auto item = line;
            if (item)
                item->replaceProfile(saved);
            else {
                item = std::make_shared<Session>(saved, &relay);
                lines.push_back(item);
            }
            home();
            if (connect) {
                toggle(item, true);
                nextLogin();
            } else
                pendingLogins.clear();
        };
        auto cancel = [this, page = pageId] {
            if (verification || page != pageId)
                return;
            pendingLogins.clear();
            home();
        };
        controls.Children().Append(button("取消", cancel));
        controls.Children().Append(button("保存", [save] { save(false); }, line && !connecting));
        auto submit = [this, save, importing = !line] { save(importing || connectAfterSave != nullptr); };
        if (!line || connecting) {
            auto start = button(line ? "保存并连接" : "导入并连接", submit, true);
            if (connecting)
                connectAfterSave = start;
            controls.Children().Append(start);
        }
        auto left = stack(5, true);
        if (line) {
            auto remove = button("删除线路", [this, line] {
                if (!line->snapshot().active() &&
                    confirm("删除「" + line->profile.name +
                            "」的导入副本及保存凭据？原始配置和其他线路将保留。")) {
                    auto cleaned = line->profile.remove();
                    std::erase(lines, line);
                    pendingLogins.clear();
                    home();
                    if (!cleaned)
                        notify("线路已移除，未能删除导入副本。请检查文件占用和权限。");
                }
            });
            remove.Content(label("删除线路", TextRole::error));
            left.Children().Append(remove);
        }
        // Keep actions accessible even with the advanced panel expanded.
        auto title = line ? "编辑线路" : "导入 OpenVPN 线路";
        auto header = label(connecting && !pendingLogins.empty()
                                ? "连接线路  ·  还有 " + to_string(pendingLogins.size()) + " 条待填写"
                                : string(title),
                            TextRole::title);
        if (connecting)
            loginTitle = header;
        header.Margin({24, 16, 24, 12});
        auto footer = stack(6);
        footer.Children().Append(editor->error);
        footer.Children().Append(actionRow(left, controls, line ? 350 : 0));
        footer.Margin({24, 12, 24, 16});
        auto layout = fixedPanel(header, scroll, footer);
        inputKeys(layout, submit, cancel);
        window.Content(layout);
    }
    void append(Line line) {
        auto c = std::make_shared<ProfileCard>();
        cards.push_back(c);
        c->session = line;
        auto info = stack(3);
        auto &p = line->profile;
        c->name.Text(wide(p.name));
        singleLine(c->name);
        info.Children().Append(c->name);
        auto auth = label(p.certOnly  ? "客户端证书"
                          : p.dynamic ? "动态验证码 · TOTP"
                                      : "静态密码",
                          TextRole::secondary);
        info.Children().Append(auth);
        auto icon = profileIcon(p.certOnly ? L"\uE73E" : p.dynamic ? L"\uE823" : L"\uE72E", p.dynamic);
        auto identity = withIcon(icon, info);
        auto actions = stack(12, true);
        actions.VerticalAlignment(VerticalAlignment::Center);
        c->edit = button("编辑", [this, line] { edit(line); });
        c->edit.Content(glyph(L"\uE70F"));
        c->edit.Padding({9, 9, 9, 9});
        c->edit.CornerRadius({18, 18, 18, 18});
        c->help = button("授权失败怎么办？", [this] { networkPage(true); });
        Automation::AutomationProperties::SetName(c->edit, wide("编辑线路 " + p.name));
        Automation::AutomationProperties::SetName(c->toggle, wide(p.name));
        ToolTipService::SetToolTip(c->name, box_value(c->name.Text()));
        c->toggle.OnContent(nullptr);
        c->toggle.OffContent(nullptr);
        c->toggle.MinWidth(46);
        c->toggle.Toggled([this, weak = std::weak_ptr<ProfileCard>(c)](auto &&, auto &&) {
            if (auto item = weak.lock(); item && !item->updating)
                attempt([&] { toggle(item->session, item->toggle.IsOn()); });
        });
        actions.Children().Append(c->edit);
        actions.Children().Append(c->toggle);
        auto inner = stack(10);
        inner.Children().Append(row(identity, actions, 222));
        inner.Children().Append(divider());
        c->indicator.Width(8);
        c->indicator.Height(8);
        c->indicator.CornerRadius({4, 4, 4, 4});
        c->indicator.VerticalAlignment(VerticalAlignment::Center);
        auto state = withIcon(c->indicator, c->status, 9);
        auto trailing = stack(6);
        trailing.Children().Append(c->help);
        trailing.Children().Append(c->stats);
        inner.Children().Append(row(state, trailing, 255));
        c->detail.IsTextSelectionEnabled(true);
        inner.Children().Append(c->detail);
        c->network.IsTextSelectionEnabled(true);
        c->transfer.IsTextSelectionEnabled(true);
        inner.Children().Append(c->metrics);
        c->refresh(line->snapshot());
        body.Children().Append(card(inner));
    }
    void home() {
        preparePage();
        fitPanel(lines.size() <= 1 ? 430 : lines.size() == 2 ? 590 : 700);
        auto brand = stack(2);
        auto title = label("RouteLoom", TextRole::brand);
        singleLine(title);
        brand.Children().Append(title);
        count = label("", TextRole::metric);
        brand.Children().Append(count);
        all = button("全部连接", [this] { changeAll(!allDesired); }, true);
        auto heading = withIcon(productIcon(), brand, 14);
        all.Visibility(lines.empty() ? Visibility::Collapsed : Visibility::Visible);
        auto header = stack(16);
        header.Children().Append(row(heading, all, 316));
        if (!lines.empty())
            header.Children().Append(
                row(label("我的线路", TextRole::section), importButton([this] { edit(); }), 180));
        body.Spacing(14);
        body.Padding({24, 0, 24, 0});
        if (loadFailed) {
            body.Children().Append(label("无法读取线路列表，请先重试。", TextRole::error));
            body.Children().Append(button("重试", [this] {
                loadProfiles();
                home();
            }));
        } else if (lines.empty()) {
            auto empty = stack(12);
            empty.Padding({8, 30, 8, 30});
            empty.HorizontalAlignment(HorizontalAlignment::Center);
            auto globe = profileIcon(L"\uE774");
            globe.HorizontalAlignment(HorizontalAlignment::Center);
            empty.Children().Append(globe);
            auto prompt = label("导入 OpenVPN 配置，添加第一条线路", TextRole::section);
            prompt.TextAlignment(TextAlignment::Center);
            empty.Children().Append(prompt);
            auto start = importButton([this] { edit(); }, true);
            start.HorizontalAlignment(HorizontalAlignment::Center);
            empty.Children().Append(start);
            body.Children().Append(card(empty));
        }
        for (auto &line : lines)
            append(line);
        auto footer = stack(10, true);
        footer.Children().Append(button("网络诊断", [this] { diagnose(); }));
        footer.Children().Append(button("设置", [this] { settingsPage(); }));
        auto bottom = row(footer, button("退出", [this] { quit(); }), 195);
        wrapButtons(bottom, footer);
        bottom.Margin({24, 14, 24, 16});
        header.Padding({24, 16, 24, 12});
        window.Content(fixedPanel(header, scroll, bottom));
        // During bulk login home() may immediately be followed by edit().
        // Only the dispatcher tick may open a dialog on the final page.
        refreshLines(false);
    }
    bool allOn() {
        return !lines.empty() &&
               std::all_of(lines.begin(), lines.end(), [](auto &s) { return s->snapshot().desired(); });
    }
    void diagnose() {
        page("网络诊断", [this] { home(); });
        body.Children().Append(
            label("使用系统 DNS 检查最多 8 个 IPv4 地址的实际出口。不连接目标网站，不保存历史。",
                  TextRole::secondary));
        TextBox host;
        styleControl(host);
        host.PlaceholderText(L"git.corp.example 或 10.80.5.20");
        output = label("");
        Documents::Typography::SetNumeralAlignment(output, FontNumeralAlignment::Tabular);
        auto check = [this, weak = make_weak(host)] {
            auto host = weak.get();
            if (!host || lookup.valid())
                return;
            auto target = diagnosisHost(text(host.Text()));
            lookupPage = pageId;
            lookupHost = target;
            lookup = std::async(std::launch::async, lookupDestinations, target);
            output.Text(L"正在查询…");
            lookupButton.IsEnabled(false);
        };
        inputKeys(host, check, [this] { home(); });
        host.Loaded(
            [](auto &&sender, auto &&) { sender.template as<TextBox>().Focus(FocusState::Programmatic); });
        lookupButton = button("检查出口", check, true);
        lookupButton.IsEnabled(!lookup.valid());
        body.Children().Append(row(host, lookupButton, 265));
        output.IsTextSelectionEnabled(true);
        body.Children().Append(output);
        for (auto &line : lines) {
            auto s = line->snapshot();
            if (!s.established())
                continue;
            body.Children().Append(networkSummary(line->profile.name, s));
        }
    }
    void credentialsPage() {
        page("凭据管理", [this] { settingsPage(); });
        body.Children().Append(label(
            "仅显示凭据类型。编辑或清除前请先断开对应线路。配置文件和证书副本会保留。", TextRole::secondary));
        if (lines.empty())
            body.Children().Append(label("尚未导入线路。"));
        for (auto &l : lines) {
            auto buttons = stack(6, true);
            buttons.Children().Append(button("编辑", [this, l] { edit(l); }));
            auto clear = button("清除凭据…", [this, l] {
                ::require(!l->snapshot().active(), "请先断开连接");
                if (!confirm("清除「" + l->profile.name +
                             "」的密码、TOTP 密钥和私钥密码？请先备份 TOTP 密钥，清除后需重新填写。"))
                    return;
                ::require(!l->snapshot().active(), "请先断开连接");
                auto updated = l->profile;
                updated.clearCredentials();
                l->replaceProfile(std::move(updated), "凭据已清除，请在编辑中重新填写");
                credentialsPage();
            });
            clear.IsEnabled(l->profile.hasCredentials());
            buttons.Children().Append(clear);
            auto summary = stack(4);
            summary.Children().Append(label(l->profile.name, TextRole::section));
            summary.Children().Append(label(l->profile.storageSummary(), TextRole::secondary));
            body.Children().Append(card(actionRow(summary, buttons, 364)));
        }
    }
    void networkPage(bool fromHome = false) {
        page("网络助手管理", [this, fromHome] {
            if (fromHome)
                home();
            else
                settingsPage();
        });
        body.Children().Append(card(servicePanel([this, fromHome] { networkPage(fromHome); })));
        body.Children().Append(adapterPanel());
    }
    std::optional<CleanupChoice> cleaning;
    uint64_t cleanupDeadline = 0;
    void uninstallPage() {
        page("卸载 RouteLoom", [this] { settingsPage(); });
        body.Children().Append(cleanupPanel([this](CleanupChoice choice) {
            if (smoke || !confirm(choice.confirmation()))
                return;
            cleaning = choice;
            cleanupDeadline = GetTickCount64() + 15000;
            disconnectAll();
        }));
    }
    bool anyActive() const {
        return std::any_of(lines.begin(), lines.end(), [](auto &l) { return l->snapshot().active(); });
    }
    void disconnectAll() {
        pendingLogins.clear();
        for (auto &line : lines)
            line->stop();
        preparePage();
        body.Children().Append(label("正在断开线路，等待网络组件停止…"));
        window.Content(scroll);
    }
    void finishCleanup() {
        if (anyActive()) {
            if (GetTickCount64() >= cleanupDeadline) {
                cleaning.reset();
                home();
                notify("仍有线路未停止，未执行清理，请稍后重试。");
            }
            return;
        }
        auto choice = *cleaning;
        try {
            clearBypass();
            if (choice.profiles) {
                while (!lines.empty()) {
                    auto cleaned = lines.back()->profile.remove();
                    lines.pop_back();
                    ::require(cleaned, "未能删除导入副本，请检查文件占用和权限");
                }
            } else {
                for (auto &line : lines) {
                    if (choice.credentials)
                        line->profile.clearCredentials();
                    if (choice.counters)
                        eraseKey(line->profile.key(), L"counter");
                }
            }
            openLink(L"ms-settings:appsfeatures");
        } catch (...) {
            cleaning.reset();
            home();
            notify("操作未完成。已经清理的内容不会恢复。");
            throw;
        }
        cleaning.reset();
        quit();
    }
    void settingsPage() {
        page("设置", [this] { home(); });
        auto about = stack(3);
        about.Children().Append(label("RouteLoom", TextRole::section));
        about.Children().Append(label("版本 " + string(ROUTELOOM_VERSION), TextRole::metric));
        body.Children().Append(
            card(row(withIcon(productIcon(), about), button("检查更新", [this] { updates(); }), 310)));
        body.Children().Append(settingsButton(L"\uE72E", "凭据管理", [this] { credentialsPage(); }));
        body.Children().Append(settingsButton(L"\uE774", "网络助手管理", [this] { networkPage(); }));
        body.Children().Append(settingsButton(L"\uE74D", "卸载 RouteLoom…", [this] { uninstallPage(); }));
    }
    std::future<string> versionQuery;
    void updates() {
        if (!versionQuery.valid())
            versionQuery = std::async(std::launch::async, latestVersion);
    }
    void tick() {
        if (refreshing || quitting)
            return;
        refreshing = true;
        struct RefreshGuard {
            bool &value;
            ~RefreshGuard() { value = false; }
        } guard{refreshing};
        if (closing) {
            if (!anyActive())
                finishQuit();
            return;
        }
        if (cleaning) {
            finishCleanup();
            return;
        }
        refreshLines(true);
        if (!verification)
            finishQueries();
    }
    void verify(const vector<Snapshot> &states) {
        if (verification) {
            try {
                if (verification->finished())
                    verification.reset();
            } catch (...) {
                verification->line->respond(verification->id, {});
                verification.reset();
                throw;
            }
            return;
        }
        for (size_t i = 0; i < states.size(); ++i) {
            const auto &s = states[i];
            if (s.phase != Phase::challenge)
                continue;
            if (!IsWindowVisible(panel) || IsIconic(panel))
                show();
            auto root = window.Content().XamlRoot();
            if (!root)
                return;
            try {
                verification.emplace(lines[i], s.challengeId).open(root);
            } catch (...) {
                verification.reset();
                lines[i]->respond(s.challengeId, {});
                throw;
            }
            return;
        }
    }
    // Serialize WinINet updates off the dispatcher. One failed write should
    // never interrupt the timer, hide a challenge or block profile loading.
    void syncBypass(const Strings &rules) {
        auto now = GetTickCount64();
        if (proxyWork.valid()) {
            if (proxyWork.wait_for(0s) != std::future_status::ready)
                return;
            try {
                proxyWork.get();
                proxySchedule.complete(now, true);
            } catch (...) {
                proxySchedule.complete(now, false);
            }
        }
        if (!proxySchedule.due(rules, now))
            return;
        proxySchedule.requested = rules;
        try {
            proxyWork = std::async(std::launch::async, [store = &proxy, rules] { store->apply(rules); });
        } catch (...) {
            proxySchedule.complete(now, false);
        }
    }
    void clearBypass() {
        if (proxyWork.valid())
            proxyWork.wait();
        proxyWork = {};
        proxySchedule = {};
        proxy.apply({});
    }
    void refreshLines(bool checkVerification) {
        // All views use the same set of snapshots for this refresh.
        vector<Snapshot> states;
        states.reserve(lines.size());
        int n = 0;
        bool desired = !lines.empty();
        Strings rules;
        for (auto &line : lines) {
            const auto &s = states.emplace_back(line->snapshot());
            n += s.connected();
            desired &= s.desired();
            rules.insert(rules.end(), s.rules.begin(), s.rules.end());
        }
        if (checkVerification)
            verify(states);
        if (!smoke)
            syncBypass(rules);
        for (size_t i = 0; i < cards.size(); ++i) {
            if (proxySchedule.failed && !states[i].rules.empty())
                states[i].note("代理例外待重试");
            cards[i]->refresh(states[i]);
        }
        if (trayAdded) {
            auto tip = wide("RouteLoom · 已连接 " + to_string(n) + " / " + to_string(lines.size()));
            if (tip != tray.szTip) {
                wcscpy_s(tray.szTip, tip.c_str());
                Shell_NotifyIconW(NIM_MODIFY, &tray);
            }
        }
        if (count) {
            setText(count, lines.empty()
                               ? "OpenVPN"
                               : "已连接 " + to_string(n) + " / " + to_string(lines.size()) + " 条线路");
            allDesired = desired;
            hstring caption = allDesired ? L"全部断开" : L"全部连接";
            auto title = all.Content().as<TextBlock>();
            if (title.Text() != caption) {
                title.Text(caption);
                Automation::AutomationProperties::SetName(all, caption);
            }
        }
    }
    void finishQueries() {
        if (versionQuery.valid() && versionQuery.wait_for(0s) == std::future_status::ready) {
            auto latest = versionQuery.get();
            string report = "当前版本 v" + string(ROUTELOOM_VERSION);
            if (latest.empty())
                report = "暂时无法检查更新\n" + report + "。请检查网络，或直接查看 GitHub 发布页。";
            else
                report = (versionParts(latest) > versionParts(ROUTELOOM_VERSION) ? "发现新版本 v" + latest
                                                                                 : "暂无新版本") +
                         "\n" + report + " · GitHub 最新正式版 v" + latest;
            if (confirm(report + "\n\n是否查看发布页？")) {
                auto url = latest.empty() ? wstring(homepage) : wide(string(releasePrefix) + latest);
                openLink(url.c_str());
            }
        }
        if (lookup.valid() && lookup.wait_for(0s) == std::future_status::ready) {
            if (lookupButton)
                lookupButton.IsEnabled(true);
            auto destinations = lookup.get();
            if (output && pageId == lookupPage) {
                vector<LineNetwork> current;
                for (auto &line : lines) {
                    auto state = line->snapshot();
                    if (state.established())
                        current.push_back({line->profile.name, state.network});
                }
                output.Text(wide(diagnosisReport(lookupHost, destinations, current)));
            }
        }
    }
    void menu() {
        if (cleaning || closing || quitting)
            return;
        if (verification) {
            show();
            return;
        }
        HMENU h = CreatePopupMenu();
        HMENU current = h;
        vector<Action> actions;
        auto item = [&](wstring title, Action a, bool checked = false, bool enabled = true) {
            actions.push_back(a);
            // Win32 treats a single ampersand as a keyboard mnemonic.
            for (size_t i = 0; (i = title.find(L'&', i)) != wstring::npos; i += 2)
                title.insert(i, 1, L'&');
            AppendMenuW(current, MF_STRING | (checked ? MF_CHECKED : 0) | (enabled ? 0 : MF_GRAYED),
                        actions.size(), title.c_str());
        };
        if (!lines.empty())
            AppendMenuW(h, MF_STRING | MF_GRAYED, 0, L"我的线路");
        for (auto &l : lines) {
            auto s = l->snapshot();
            item(
                wide(l->profile.name + "   ·   " + phaseLabel(s.phase)),
                [this, l, on = !s.desired()] { toggle(l, on); }, s.desired(), !s.stopping() && editing != l);
            if (s.desired())
                item(wide("重连 " + l->profile.name), [l] { l->reconnect(); });
        }
        if (!lines.empty()) {
            AppendMenuW(h, MF_SEPARATOR, 0, nullptr);
            item(L"全部连接", [this] { changeAll(true); }, false, !drafting && !allOn());
            item(
                L"全部断开", [this] { changeAll(false); }, false,
                connectAfterSave ||
                    std::any_of(lines.begin(), lines.end(), [](auto &l) { return l->snapshot().desired(); }));
            AppendMenuW(h, MF_SEPARATOR, 0, nullptr);
        }
        item(L"打开 RouteLoom", [] { show(); });
        item(
            lookup.valid() ? L"正在诊断…" : L"网络诊断…",
            [this] {
                show();
                diagnose();
            },
            false, !drafting && !lookup.valid());
        item(
            L"导入线路…",
            [this] {
                show();
                edit();
            },
            false, !drafting && !loadFailed);
        current = CreatePopupMenu();
        item(L"凭据管理", [this] {
            show();
            credentialsPage();
        });
        item(L"网络助手管理", [this] {
            show();
            networkPage();
        });
        AppendMenuW(current, MF_SEPARATOR, 0, nullptr);
        item(L"卸载 RouteLoom…", [this] {
            show();
            uninstallPage();
        });
        AppendMenuW(h, MF_POPUP | (drafting ? MF_GRAYED : 0), reinterpret_cast<UINT_PTR>(current), L"设置");
        current = h;
        item(
            versionQuery.valid() ? L"正在检查更新…" : L"检查更新…", [this] { updates(); }, false,
            !versionQuery.valid());
        AppendMenuW(h, MF_SEPARATOR, 0, nullptr);
        item(L"退出 RouteLoom", [this] { quit(); });
        POINT p;
        GetCursorPos(&p);
        SetForegroundWindow(panel);
        auto id = TrackPopupMenu(h, TPM_RETURNCMD | TPM_RIGHTBUTTON, p.x, p.y, 0, panel, nullptr);
        DestroyMenu(h);
        if (id > 0 && size_t(id) <= actions.size() && !closing && !cleaning && !quitting && !verification)
            actions[id - 1]();
    }
    void quit() {
        if (closing || cleaning || quitting)
            return;
        if (anyActive()) {
            // The dispatcher must keep pumping while workers release their
            // adapters, DNS listeners and OpenVPN management connections.
            closing = true;
            disconnectAll();
            if (!IsWindowVisible(panel))
                show();
            return;
        }
        finishQuit();
    }
    void finishQuit() {
        quitting = true;
        timer.Stop();
        for (auto &line : lines)
            line->shutdown();
        cards.clear();
        lines.clear();
        if (!smoke) {
            Shell_NotifyIconW(NIM_DELETE, &tray);
            attempt([this] { clearBypass(); });
        }
        window.Close();
    }
    static LRESULT CALLBACK procedure(HWND hwnd, UINT msg, WPARAM w, LPARAM l, UINT_PTR, DWORD_PTR ref) {
        auto app = reinterpret_cast<App *>(ref);
        if (msg == WM_GETMINMAXINFO) {
            auto result = DefSubclassProc(hwnd, msg, w, l);
            DesktopLayout::WindowSizing::minimum(hwnd, *reinterpret_cast<MINMAXINFO *>(l));
            return result;
        }
        if (msg == WM_DPICHANGED && l) {
            const RECT suggested = *reinterpret_cast<const RECT *>(l);
            // Let WinUI update the XAML rasterization scale and native frame first.
            auto result = DefSubclassProc(hwnd, msg, w, l);
            auto dpi = LOWORD(w);
            app->sizing.changed(hwnd, suggested, dpi);
            if (!app->smoke)
                app->icons.update(hwnd, dpi);
            return result;
        }
        if (msg == WM_DISPLAYCHANGE || (msg == WM_SETTINGCHANGE && w == SPI_SETWORKAREA)) {
            auto result = DefSubclassProc(hwnd, msg, w, l);
            RECT bounds{};
            if (GetWindowRect(hwnd, &bounds))
                app->sizing.changed(hwnd, bounds, GetDpiForWindow(hwnd));
            if (app->trayAdded)
                app->registerTray();
            return result;
        }
        if (msg == WM_EXITSIZEMOVE)
            app->sizing.endMove(hwnd);
        if (msg == WM_CLOSE && app->verification && !app->quitting) {
            app->verification->dismiss();
            return 0;
        }
        if (msg == WM_CLOSE && !app->quitting && !app->trayAdded && !app->smoke) {
            app->quit();
            return 0;
        }
        if (msg == WM_CLOSE && !app->quitting && app->trayAdded) {
            ShowWindow(hwnd, SW_HIDE);
            return 0;
        }
        if (msg == WM_POWERBROADCAST && w == PBT_APMRESUMEAUTOMATIC) {
            app->relay.events.notify();
            for (const auto &line : app->lines)
                line->wake();
            return TRUE;
        }
        if (msg == showId) {
            show();
            return 0;
        }
        if (msg == trayId) {
            if (l == WM_LBUTTONUP)
                show();
            if (l == WM_RBUTTONUP)
                attempt([&] { app->menu(); });
            return 0;
        }
        if (msg == RegisterWindowMessageW(L"TaskbarCreated") && !app->smoke && app->tray.hWnd)
            app->registerTray();
        return DefSubclassProc(hwnd, msg, w, l);
    }
    // Exercise both WinUI arrangements without changing the desktop's DPI or accessibility settings.
    void smokeLayout(const ProfileCard &card) {
        auto root = window.Content().as<ScrollViewer>();
        arrangePanel(root, 100);
        ::require(root.VerticalScrollMode() == ScrollMode::Enabled &&
                      scroll.VerticalScrollMode() == ScrollMode::Disabled,
                  "窗口高度不足时应切换到整页滚动");
        arrangePanel(root, 2000);
        ::require(root.VerticalScrollMode() == ScrollMode::Disabled &&
                      scroll.VerticalScrollMode() == ScrollMode::Enabled,
                  "恢复窗口高度时应重新固定操作栏");
        auto alignment = card.transfer.HorizontalAlignment();
        arrangeRow(card.metrics, true, alignment);
        ::require(Grid::GetRow(card.transfer) == 1 && Grid::GetColumnSpan(card.network) == 2,
                  "窄屏下流量应独占下一行");
        arrangeRow(card.metrics, false, alignment);
        ::require(Grid::GetRow(card.transfer) == 0 && Grid::GetColumn(card.transfer) == 1 &&
                      Grid::GetColumnSpan(card.network) == 1,
                  "拉宽窗口后应恢复并排显示");
    }
    void OnLaunched(LaunchActivatedEventArgs const &) {
        Resources().MergedDictionaries().Append(XamlControlsResources());
        Resources().Insert(box_value(L"ContentControlThemeFontFamily"), uiFont());
        smoke = std::wstring_view(GetCommandLineW()).ends_with(L"--smoke-test");
        window = Window();
        window.Title(L"RouteLoom");
        check_hresult(window.as<IWindowNative>()->get_WindowHandle(&panel));
        SetWindowSubclass(panel, procedure, 1, reinterpret_cast<DWORD_PTR>(this));
        timer = DispatcherTimer();
        timer.Interval(500ms);
        timer.Tick([this](auto &&, auto &&) { attempt([this] { tick(); }); });
        if (!smoke) {
            tray.hWnd = panel;
            tray.uID = 1;
            tray.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
            tray.uCallbackMessage = trayId;
            icons.update(panel, GetDpiForWindow(panel));
            wcscpy_s(tray.szTip, L"RouteLoom");
            registerTray();
            loadProfiles();
        }
        home();
        window.Activate();
        if (smoke) {
            Profile p;
            p.name = "研发中心 · Core Services · 华东生产环境与内部网络专用测试线路";
            p.id = randomId();
            lines.push_back(std::make_shared<Session>(p, &relay));
            home();
            {
                auto longName = string(48, 'a') + "e\u0301\U0001F469\u200D\U0001F4BB";
                ::require(validProfileName(longName) && !validProfileName(longName + "字") &&
                              sameProfileName("caf\u00e9", "cafe\u0301") && !sameProfileName("VPN", "vpn"),
                          "线路名应按完整字符计数，等价的 Unicode 拼写视为同名");
                auto card = cards.front();
                ::require(card->name.IsTextScaleFactorEnabled() && card->name.Text() == wide(p.name) &&
                              card->name.TextTrimming() == TextTrimming::CharacterEllipsis &&
                              ToolTipService::GetToolTip(card->name),
                          "长线路名应随系统文字缩放，并保留全名提示");
                Snapshot sample;
                sample.phase = Phase::challenge;
                card->refresh(sample);
                ::require(card->toggle.IsOn(), "等待验证码时应保留开关");
                VerificationPrompt prompt(lines.front(), 1);
                auto title = prompt.dialog.Content().as<StackPanel>().Children().GetAt(0).as<TextBlock>();
                ::require(title.Text() == wide(p.name) && title.TextWrapping() == TextWrapping::Wrap,
                          "二次验证时应显示可换行的完整线路名");
                prompt.code.Password(L"123456");
                ::require(prompt.take(true) == "123456" && prompt.code.Password().empty(),
                          "提交后应清空验证码");
                prompt.code.Password(L"789012");
                ::require(prompt.take(false).empty() && prompt.code.Password().empty(),
                          "取消后不应提交验证码");
                sample.phase = Phase::checking;
                sample.started = GetTickCount64();
                sample.address = "10.42.100.131";
                sample.received = 1572864;
                card->refresh(sample);
                smokeLayout(*card);
                ::require(card->toggle.IsOn() && card->stats.Visibility() == Visibility::Visible,
                          "隧道验证期间应保留开关和计时，清空验证码");
                ::require(card->metrics.Visibility() == Visibility::Visible &&
                              text(card->network.Text()).find(sample.address) != string::npos &&
                              text(card->transfer.Text()).find("1.5 MB") != string::npos &&
                              Documents::Typography::GetNumeralAlignment(card->stats) ==
                                  FontNumeralAlignment::Tabular,
                          "连接信息应保留地址、流量和等宽数字计时");
                sample.phase = Phase::stopping;
                card->refresh(sample);
                ::require(!card->toggle.IsEnabled() && !card->toggle.IsOn() && !card->edit.IsEnabled(),
                          "正在断开时应禁用操作");
                ::require(card->metrics.Visibility() == Visibility::Collapsed, "断开时应隐藏网络读数");
                sample.phase = Phase::error;
                sample.failure = Cause::helper;
                card->refresh(sample);
                ::require(card->toggle.IsEnabled() && card->help.Visibility() == Visibility::Visible &&
                              !drafting && !lines.front()->snapshot().active(),
                          "界面刷新不应启动连接");
                auto credentials = p;
                credentials.file = LR"(C:\VPN\old.conf)";
                credentials.user = "account-name";
                credentials.remember = true;
                credentials.password = "account";
                credentials.keyPassword = "key";
                Editor privateRetry(credentials, Cause::privateKey);
                ::require(privateRetry.more.IsExpanded() && privateRetry.p.keyPassword.empty() &&
                              privateRetry.p.password == credentials.password,
                          "私钥验证失败应保留登录密码并展开私钥输入框");
                Editor loginRetry(credentials, Cause::auth);
                ::require(loginRetry.login.Header().as<TextBlock>().TextWrapping() == TextWrapping::Wrap &&
                              !Automation::AutomationProperties::GetHelpText(loginRetry.login).empty(),
                          "验证失败提示应可换行并供屏幕阅读器读取");
                ::require(loginRetry.p.password.empty() &&
                              loginRetry.p.keyPassword == credentials.keyPassword,
                          "账号验证失败不应清空私钥密码");
                loginRetry.login.Password(L"typed");
                loginRetry.select(credentials.file);
                ::require(loginRetry.replacement.empty() && loginRetry.login.Password() == L"typed",
                          "重新选择原配置不应清空正在输入的凭据");
                loginRetry.remember.IsOn(true);
                loginRetry.source.Text(LR"("C:\VPN\my network.ovpn")");
                loginRetry.sourceChanged();
                ::require(loginRetry.sourcePath() == fs::path(LR"(C:\VPN\my network.ovpn)") &&
                              loginRetry.selected.empty() && loginRetry.login.Password().empty() &&
                              Automation::AutomationProperties::GetHelpText(loginRetry.login).empty() &&
                              !loginRetry.remember.IsOn(),
                          "粘贴新配置路径时应清空原凭据，保留路径中的空格");
                loginRetry.source.Text(credentials.file.wstring());
                loginRetry.readSource();
                ::require(loginRetry.replacement.empty() && loginRetry.remember.IsOn() &&
                              loginRetry.user.Text() == wide(credentials.user) &&
                              !Automation::AutomationProperties::GetHelpText(loginRetry.login).empty() &&
                              loginRetry.login.Password().empty() && loginRetry.p.password.empty(),
                          "恢复原路径时保留账号和失败提示，不复用被拒绝的密码");
            }
            edit();
            home();
            edit(lines.front());
            home();
            Profile second;
            second.id = randomId();
            second.name = "备用测试线路";
            lines.push_back(std::make_shared<Session>(second, &relay));
            changeAll(true);
            ::require(drafting && editing == lines.front() && pendingLogins.size() == 1, "批量连接顺序异常");
            auto primary = connectAfterSave;
            changeAll(false);
            ::require(drafting && editing == lines.front() && pendingLogins.empty() && !connectAfterSave &&
                          primary.Visibility() == Visibility::Collapsed,
                      "全部断开应取消待连接任务，保留正在编辑的线路");
            home();
            changeAll(true);
            home();
            nextLogin();
            ::require(drafting && editing == lines.back() && pendingLogins.empty(), "下一条凭据提示异常");
            home();
            ::require(!lines.front()->snapshot().active() && !lines.back()->snapshot().active(),
                      "空凭据触发连接");
            settingsPage();
            credentialsPage();
            networkPage();
            uninstallPage();
            diagnose();
            quit();
        } else
            timer.Start();
    }
};
int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR args, int) {
    init_apartment(apartment_type::single_threaded);
    WSADATA data{};
    if (WSAStartup(MAKEWORD(2, 2), &data))
        return 1;
    auto guard = CreateMutexW(nullptr, FALSE, L"Local\\RouteLoom.Desktop");
    if (GetLastError() == ERROR_ALREADY_EXISTS && std::wstring_view(args) != L"--smoke-test") {
        if (auto h = FindWindowW(nullptr, L"RouteLoom"))
            PostMessageW(h, showId, 0, 0);
        return 0;
    }
    Application::Start([](auto &&) { make<App>(); });
    CloseHandle(guard);
    return 0;
}
