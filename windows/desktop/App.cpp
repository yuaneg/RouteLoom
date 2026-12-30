#include "Profiles.h"
#include "Editor.h"
#include <future>
#include "Updates.h"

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
    DispatcherTimer timer{nullptr};
    NOTIFYICONDATAW tray{sizeof tray};
    bool smoke = false, quitting = false, trayAdded = false, refreshing = false;
    Strings lastRules;
    std::future<string> lookup;
    TextBlock output{nullptr};
    Line editing;
    vector<Line> pendingLogins;
    bool drafting = false;
    uint64_t pageId = 0, lookupPage = 0;
    int automaticHeight = 0;
    void fitPanel(int height) {
        if (IsZoomed(panel) || IsIconic(panel))
            return;
        RECT bounds{};
        MONITORINFO monitor{sizeof monitor};
        if (!GetWindowRect(panel, &bounds) ||
            !GetMonitorInfoW(MonitorFromWindow(panel, MONITOR_DEFAULTTONEAREST), &monitor))
            return;
        int dpi = GetDpiForWindow(panel);
        // Respect manual resizing. Only resize windows still at our last preset.
        if (automaticHeight && std::abs(MulDiv(bounds.bottom - bounds.top, 96, dpi) - automaticHeight) > 2)
            return;
        auto work = monitor.rcWork;
        int pixels = std::min<int>(MulDiv(height, dpi, 96), work.bottom - work.top);
        int y = std::clamp<LONG>(bounds.top, work.top, work.bottom - pixels);
        int width = automaticHeight ? bounds.right - bounds.left : MulDiv(555, dpi, 96);
        if (SetWindowPos(panel, nullptr, bounds.left, y, width, pixels, SWP_NOZORDER | SWP_NOACTIVATE))
            automaticHeight = MulDiv(pixels, 96, dpi);
    }
    void page(string title, Action back = {}) {
        ++pageId;
        drafting = false;
        cards.clear();
        editing = nullptr;
        output = nullptr;
        count = nullptr;
        scroll = ScrollViewer();
        body = stack(15);
        body.Padding({24, 18, 24, 24});
        if (back)
            body.Children().Append(row(label(title, 23, true), button("返回", back)));
        if (back)
            fitPanel(560);
        scroll.Content(body);
        scroll.HorizontalScrollBarVisibility(ScrollBarVisibility::Disabled);
        window.Content(scroll);
    }
    bool needsLogin(const Line &line) const {
        const auto &p = line->profile;
        return !p.certOnly && (p.user.empty() || (p.password.empty() && p.seed.empty()) ||
                               (!p.dynamic && line->snapshot().rejected));
    }
    void nextLogin() {
        while (!pendingLogins.empty()) {
            auto line = pendingLogins.front();
            pendingLogins.erase(pendingLogins.begin());
            if (!line->snapshot().active && needsLogin(line)) {
                if (!smoke)
                    show();
                edit(line, true);
                return;
            }
        }
    }
    void toggle(Line line, bool on) {
        if (line->snapshot().stopping)
            return;
        if (on) {
            if (line == editing) {
                notify("请先保存或取消当前编辑");
                return;
            }
            if (needsLogin(line)) {
                show();
                if (!drafting)
                    edit(line, true);
                return;
            }
            line->start();
        } else
            line->stop();
    }
    void changeAll(bool on) {
        pendingLogins.clear();
        for (auto &line : lines)
            if (line->snapshot().active != on) {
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
        if (drafting) {
            show();
            return;
        }
        if (line && line->snapshot().active) {
            notify("请先断开这条线路");
            return;
        }
        Profile p;
        if (line) {
            p = line->profile;
            if (connecting && line->snapshot().rejected && !p.dynamic)
                p.password.clear();
        } else {
            p.id = randomId();
            p.position = lines.empty() ? 1 : lines.back()->profile.position + 1;
        }
        auto editor = std::make_shared<Editor>(p);
        page("");
        drafting = true;
        fitPanel(690);
        editing = line;
        body.Spacing(10);
        body.Padding({24, 4, 24, 12});
        body.Children().Append(label("线路配置", 15, true));
        body.Children().Append(row(editor->source, button("选择文件…", [editor] {
                                       auto path = chooseProfile();
                                       if (!path.empty())
                                           editor->select(path);
                                   })));
        body.Children().Append(editor->form);
        if (line && connecting && line->snapshot().rejected)
            editor->login.PlaceholderText(L"上次验证失败，请重新输入密码");
        auto controls = stack(8, true);
        auto save = [this, editor, line](bool connect) {
            ::require(!line || !line->snapshot().active, "请先断开连接");
            auto name = trim(text(editor->name.Text()));
            for (auto &other : lines)
                ::require(other == line || other->profile.name != name, "线路名称已存在");
            auto saved = editor->save();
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
        controls.Children().Append(button("取消", [this] {
            pendingLogins.clear();
            home();
        }));
        controls.Children().Append(button("保存", [save] { save(false); }, line && !connecting));
        if (!line || connecting)
            controls.Children().Append(button(line ? "保存并连接" : "导入并连接", [save] { save(true); }, true));
        auto left = stack(5, true);
        if (line)
            left.Children().Append(button("删除线路", [this, line] {
                if (!line->snapshot().active &&
                    confirm("删除「" + line->profile.name + "」的导入副本及保存凭据？原始配置和其他线路将保留。")) {
                    line->profile.remove();
                    std::erase(lines, line);
                    pendingLogins.clear();
                    home();
                }
            }));
        // Keep actions accessible even with the advanced panel expanded.
        Grid layout;
        auto title = line ? "编辑线路" : "导入 OpenVPN 线路";
        auto header = label(connecting && !pendingLogins.empty()
                                ? "连接线路  ·  还有 " + to_string(pendingLogins.size()) + " 条待填写"
                                : string(title), 22, true);
        header.Margin({24, 16, 24, 12});
        auto footer = row(left, controls);
        footer.Margin({24, 12, 24, 16});
        for (int i = 0; i < 3; ++i) {
            RowDefinition def;
            def.Height({1, i == 1 ? GridUnitType::Star : GridUnitType::Auto});
            layout.RowDefinitions().Append(def);
        }
        window.Content(nullptr);
        Grid::SetRow(scroll, 1);
        Grid::SetRow(footer, 2);
        layout.Children().Append(header);
        layout.Children().Append(scroll);
        layout.Children().Append(footer);
        window.Content(layout);
    }
    void append(Line line) {
        auto c = std::make_shared<ProfileCard>();
        cards.push_back(c);
        c->session = line;
        auto info = stack(5);
        auto &p = line->profile;
        auto name = label(p.name, 17, true);
        name.MaxLines(1);
        name.TextTrimming(TextTrimming::CharacterEllipsis);
        info.Children().Append(name);
        auto auth = label(p.certOnly ? "客户端证书" : p.dynamic ? "动态验证码 · TOTP" : "静态密码", 13);
        auth.Opacity(.68);
        info.Children().Append(auth);
        c->stats.Opacity(.7);
        auto identity = stack(12, true);
        identity.Children().Append(profileIcon(p.certOnly  ? L"\uE73E"
                                               : p.dynamic ? L"\uE823"
                                                           : L"\uE72E",
                                               p.dynamic));
        identity.Children().Append(info);
        info.MaxWidth(188);
        auto actions = stack(7, true);
        c->edit = button("编辑", [this, line] { edit(line); });
        c->retry = button("重连", [line] { line->reconnect(); });
        c->toggle.OnContent(nullptr);
        c->toggle.OffContent(nullptr);
        c->toggle.MinWidth(46);
        c->toggle.Toggled([this, weak = std::weak_ptr<ProfileCard>(c)](auto &&, auto &&) {
            if (auto item = weak.lock(); item && !item->updating)
                attempt([&] { toggle(item->session, item->toggle.IsOn()); });
        });
        for (auto b : {c->edit, c->retry})
            actions.Children().Append(b);
        actions.Children().Append(c->toggle);
        auto inner = stack(8);
        inner.Children().Append(row(identity, actions));
        c->indicator.Width(8);
        c->indicator.Height(8);
        c->indicator.CornerRadius({4, 4, 4, 4});
        c->indicator.VerticalAlignment(VerticalAlignment::Center);
        auto state = stack(8, true);
        state.Children().Append(c->indicator);
        state.Children().Append(c->status);
        c->status.MaxWidth(370);
        inner.Children().Append(state);
        inner.Children().Append(c->stats);
        c->code.PlaceholderText(L"二次验证码");
        c->code.Width(175);
        c->challenge.Children().Append(c->code);
        c->challenge.Children().Append(button(
            "验证",
            [box = c->code, line] {
                line->respond(text(box.Password()));
                box.Password(L"");
            },
            true));
        c->challenge.Children().Append(button("取消", [line] { line->stop(); }));
        inner.Children().Append(c->challenge);
        c->refresh(line->snapshot());
        body.Children().Append(card(inner));
    }
    void home() {
        page("");
        fitPanel(lines.empty() ? 405 : lines.size() == 1 ? 370 : lines.size() == 2 ? 490 : 590);
        auto brand = stack(3);
        brand.Children().Append(label("RouteLoom", 26, true));
        count = label("", 13);
        count.Opacity(.68);
        brand.Children().Append(count);
        all = button("全部连接", [this] { changeAll(!allOn()); }, true);
        auto heading = stack(13, true);
        heading.Children().Append(productIcon());
        heading.Children().Append(brand);
        all.Visibility(lines.empty() ? Visibility::Collapsed : Visibility::Visible);
        body.Children().Append(row(heading, all));
        if (!lines.empty())
            body.Children().Append(
                row(label("我的线路", 16, true), button("＋  导入线路", [this] { edit(); })));
        if (lines.empty()) {
            auto empty = stack(12);
            empty.Padding({8, 30, 8, 30});
            empty.HorizontalAlignment(HorizontalAlignment::Center);
            empty.Children().Append(profileIcon(L"\uE774"));
            empty.Children().Append(label("导入 OpenVPN 配置，添加第一条线路", 15));
            auto start = button("导入线路", [this] { edit(); }, true);
            start.HorizontalAlignment(HorizontalAlignment::Center);
            empty.Children().Append(start);
            body.Children().Append(card(empty));
        }
        for (auto &line : lines)
            append(line);
        auto footer = stack(10, true);
        footer.Children().Append(button("网络诊断", [this] { diagnose(); }));
        footer.Children().Append(button("设置", [this] { settingsPage(); }));
        body.Children().Append(row(footer, button("退出", [this] { quit(); })));
        tick();
    }
    bool allOn() {
        return !lines.empty() &&
               std::all_of(lines.begin(), lines.end(), [](auto &s) { return s->snapshot().active; });
    }
    void diagnose() {
        page("网络诊断", [this] { home(); });
        body.Children().Append(label("使用系统 DNS 检查最多 8 个 IPv4 地址的实际出口，不连接目标网站。", 13));
        TextBox host;
        host.PlaceholderText(L"域名或 IPv4 地址");
        output = label("");
        body.Children().Append(
            row(host, button(
                          "检查出口",
                          [this, host] {
                              if (lookup.valid())
                                  return;
                              auto target = lower(trim(text(host.Text())));
                              if (target.ends_with('.'))
                                  target.pop_back();
                              ::require(validDomain(target), "请输入有效域名或 IPv4 地址");
                              lookupPage = pageId;
                              auto owner = relay.owner(target);
                              struct RouteInfo {
                                  string id, name;
                                  int index;
                              };
                              vector<RouteInfo> current;
                              for (auto &line : lines) {
                                  auto state = line->snapshot();
                                  current.push_back({line->profile.id, line->profile.name,
                                                     state.online ? state.network.index : 0});
                              }
                              output.Text(L"正在查询…");
                              lookup = std::async(std::launch::async, [target, owner, current] {
                                  addrinfo hints{}, *addresses = nullptr;
                                  hints.ai_family = AF_INET;
                                  hints.ai_socktype = SOCK_STREAM;
                                  if (getaddrinfo(target.c_str(), nullptr, &hints, &addresses))
                                      return string("无法解析域名，请检查 DNS 和线路状态");
                                  string report = "匹配的 DNS 配置    系统自动选择";
                                  for (auto &line : current)
                                      if (line.id == owner)
                                          report = "匹配的 DNS 配置    " + line.name;
                                  std::set<Ip> seen;
                                  for (auto p = addresses; p && seen.size() < 8; p = p->ai_next) {
                                      auto ip = ntohl(((sockaddr_in *)p->ai_addr)->sin_addr.s_addr);
                                      if (!seen.insert(ip).second)
                                          continue;
                                      auto index = bestInterface(ip);
                                      string via = index ? "系统接口 " + to_string(index) : "无可用路由";
                                      for (auto &line : current) {

                                          if (index && line.index == index)
                                              via = line.name;
                                      }
                                      report += "\n" + ipText(ip) + "    →    " + via;
                                  }
                                  freeaddrinfo(addresses);
                                  return report + "\n\n代理或应用内置 DNS 可能使用其他出口。";
                              });
                          },
                          true)));
        output.IsTextSelectionEnabled(true);
        body.Children().Append(output);
        for (auto &line : lines) {
            auto s = line->snapshot();
            string detail = line->profile.name + "    " + s.status + "    " + s.address;
            for (auto ip : s.network.servers)
                detail += "\nDNS    " + ipText(ip);
            for (auto prefix : s.network.routes)
                detail += "\n" + ipText(prefix.base) + "/" + to_string(prefix.length);
            body.Children().Append(card(label(detail)));
        }
    }
    void credentialsPage() {
        page("凭据管理", [this] { settingsPage(); });
        if (lines.empty())
            body.Children().Append(label("尚未导入线路。"));
        for (auto &l : lines) {
            auto buttons = stack(6, true);
            buttons.Children().Append(button("编辑", [this, l] { edit(l); }));
            buttons.Children().Append(button("清除凭据", [this, l] {
                ::require(!l->snapshot().active, "请先断开连接");
                if (!confirm("清除此线路保存的密码、TOTP 密钥和私钥密码？"))
                    return;
                auto &p = l->profile;
                eraseKey(p.key(), L"vault");
                p.password.clear();
                p.seed.clear();
                p.keyPassword.clear();
                p.remember = false;
                credentialsPage();
            }));
            body.Children().Append(
                card(row(label(l->profile.name + (l->profile.remember ? " · 已保存" : "")), buttons)));
        }
    }
    void networkPage() {
        page("网络助手管理", [this] { settingsPage(); });
        body.Children().Append(label("OpenVPN 交互服务负责建立连接。每条并发线路需要一块空闲的匹配网卡。"));
        body.Children().Append(button("管理 Windows 服务", [] { openLink(L"services.msc"); }));
        body.Children().Append(label("并发线路网卡", 15, true));
        body.Children().Append(label("配置中含 dev tap 时选择 TAP。使用 DCO 的 dev tun 线路请选择 DCO。", 13));
        auto adapters = stack(10, true);
        adapters.Children().Append(button("添加专用 TAP 网卡…", [] {
            if (confirm("创建一块 RouteLoom 专用 TAP 网卡？启用专用网卡后，每条并发 TAP 线路都需要一块。"))
                ::require(addAdapter(true), "无法启动网卡工具");
        }));
        adapters.Children().Append(button("添加 DCO 网卡…", [] {
            if (confirm("仅当并发连接时 DCO 网卡不足才需要添加。是否创建一块 DCO 网卡？"))
                ::require(addAdapter(false), "无法启动网卡工具");
        }));
        body.Children().Append(adapters);
    }
    void settingsPage() {
        page("设置", [this] { home(); });
        body.Children().Append(button("凭据管理", [this] { credentialsPage(); }));
        body.Children().Append(button("网络助手管理", [this] { networkPage(); }));
        body.Children().Append(label("RouteLoom  " + string(ROUTELOOM_VERSION), 17, true));
        body.Children().Append(button("检查更新", [this] { updates(); }));
        body.Children().Append(button("卸载 RouteLoom", [] { openLink(L"ms-settings:appsfeatures"); }));
    }
    std::future<string> versionQuery;
    void updates() {
        if (!versionQuery.valid())
            versionQuery = std::async(std::launch::async, latestVersion);
    }
    void tick() {
        if (refreshing)
            return;
        refreshing = true;
        try {
            int n = 0;
            Strings rules;
            for (auto &line : lines) {
                auto s = line->snapshot();
                n += s.online;
                rules.insert(rules.end(), s.rules.begin(), s.rules.end());
                if (s.challenge && !IsWindowVisible(panel))
                    show();
            }
            if (!count && !drafting &&
                std::any_of(lines.begin(), lines.end(), [](auto &l) { return l->snapshot().challenge; }))
                home();
            if (!smoke && lastRules != rules) {
                applyBypass(rules);
                lastRules = rules;
            }
            for (auto &c : cards)
                c->refresh(c->session->snapshot());
            if (trayAdded) {
                auto tip = wide("RouteLoom · 已连接 " + to_string(n) + " / " + to_string(lines.size()));
                if (tip != tray.szTip) {
                    wcscpy_s(tray.szTip, tip.c_str());
                    Shell_NotifyIconW(NIM_MODIFY, &tray);
                }
            }
            if (count) {
                count.Text(wide(lines.empty() ? "OpenVPN"
                                              : "已连接 " + to_string(n) + " / " + to_string(lines.size()) +
                                                    " 条线路"));
                all.Content(box_value(hstring(allOn() ? L"全部断开" : L"全部连接")));
            }
            if (versionQuery.valid() && versionQuery.wait_for(0s) == std::future_status::ready) {
                auto latest = versionQuery.get();
                if (latest.empty())
                    notify("暂时无法检查更新");
                else if (versionParts(latest) > versionParts(ROUTELOOM_VERSION)) {
                    if (confirm("发现新版本 " + latest + "，打开发布页？"))
                        openLink(homepage);
                } else
                    notify("当前版本 " + string(ROUTELOOM_VERSION));
            }
            if (lookup.valid() && lookup.wait_for(0s) == std::future_status::ready) {
                auto report = lookup.get();
                if (output && pageId == lookupPage)
                    output.Text(wide(report));
            }
        } catch (...) {
            refreshing = false;
            throw;
        }
        refreshing = false;
    }
    void menu() {
        HMENU h = CreatePopupMenu();
        HMENU current = h;
        vector<Action> actions;
        auto item = [&](wstring title, Action a, bool checked = false, bool enabled = true) {
            actions.push_back(a);
            AppendMenuW(current, MF_STRING | (checked ? MF_CHECKED : 0) | (enabled ? 0 : MF_GRAYED),
                        actions.size(), title.c_str());
        };
        if (!lines.empty())
            AppendMenuW(h, MF_STRING | MF_GRAYED, 0, L"我的线路");
        for (auto &l : lines) {
            auto s = l->snapshot();
            item(
                wide(l->profile.name + "    " + s.status), [this, l] { toggle(l, !l->snapshot().active); },
                s.active && !s.stopping, !s.stopping && editing != l);
            if (s.active && !s.stopping)
                item(wide("重连 " + l->profile.name), [l] { l->reconnect(); });
        }
        if (!lines.empty()) {
            AppendMenuW(h, MF_SEPARATOR, 0, nullptr);
            item(L"全部连接", [this] { changeAll(true); }, false, !drafting && !allOn());
            item(L"全部断开", [this] { changeAll(false); }, false,
                 std::any_of(lines.begin(), lines.end(), [](auto &l) { return l->snapshot().active; }));
            AppendMenuW(h, MF_SEPARATOR, 0, nullptr);
        }
        item(L"打开 RouteLoom", [] { show(); });
        item(lookup.valid() ? L"正在诊断…" : L"网络诊断…", [this] {
            show();
            diagnose();
        }, false, !drafting && !lookup.valid());
        item(L"导入线路…", [this] {
            show();
            edit();
        }, false, !drafting);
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
        item(L"卸载 RouteLoom…", [] { openLink(L"ms-settings:appsfeatures"); });
        AppendMenuW(h, MF_POPUP | (drafting ? MF_GRAYED : 0), reinterpret_cast<UINT_PTR>(current), L"设置");
        current = h;
        item(versionQuery.valid() ? L"正在检查更新…" : L"检查更新…",
             [this] { updates(); }, false, !versionQuery.valid());
        AppendMenuW(h, MF_SEPARATOR, 0, nullptr);
        item(L"退出 RouteLoom", [this] { quit(); });
        POINT p;
        GetCursorPos(&p);
        SetForegroundWindow(panel);
        auto id = TrackPopupMenu(h, TPM_RETURNCMD | TPM_RIGHTBUTTON, p.x, p.y, 0, panel, nullptr);
        DestroyMenu(h);
        if (id > 0 && size_t(id) <= actions.size())
            actions[id - 1]();
    }
    void quit() {
        quitting = true;
        timer.Stop();
        for (auto &l : lines)
            l->stop();
        for (auto &line : lines)
            line->shutdown();
        cards.clear();
        lines.clear();
        if (!smoke) {
            Shell_NotifyIconW(NIM_DELETE, &tray);
            attempt([] { applyBypass({}); });
        }
        window.Close();
    }
    static LRESULT CALLBACK procedure(HWND hwnd, UINT msg, WPARAM w, LPARAM l, UINT_PTR, DWORD_PTR ref) {
        auto app = reinterpret_cast<App *>(ref);
        if (msg == WM_GETMINMAXINFO) {
            auto result = DefSubclassProc(hwnd, msg, w, l);
            auto limits = reinterpret_cast<MINMAXINFO *>(l);
            limits->ptMinTrackSize = {MulDiv(500, GetDpiForWindow(hwnd), 96),
                                      MulDiv(350, GetDpiForWindow(hwnd), 96)};
            return result;
        }
        if (msg == WM_CLOSE && !app->quitting && !app->trayAdded && !app->smoke) {
            app->quit();
            return 0;
        }
        if (msg == WM_CLOSE && !app->quitting && app->trayAdded) {
            ShowWindow(hwnd, SW_HIDE);
            return 0;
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
        if (msg == RegisterWindowMessageW(L"TaskbarCreated") && !app->smoke)
            app->trayAdded = Shell_NotifyIconW(NIM_ADD, &app->tray);
        return DefSubclassProc(hwnd, msg, w, l);
    }
    void OnLaunched(LaunchActivatedEventArgs const &) {
        Resources().MergedDictionaries().Append(XamlControlsResources());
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
            tray.hIcon = LoadIconW(GetModuleHandleW(nullptr), MAKEINTRESOURCEW(1));
            wcscpy_s(tray.szTip, L"RouteLoom");
            trayAdded = Shell_NotifyIconW(NIM_ADD, &tray);
            SendMessageW(panel, WM_SETICON, ICON_BIG, (LPARAM)tray.hIcon);
            attempt([this] {
                applyBypass({});
                for (auto &p : Profile::load())
                    lines.push_back(std::make_shared<Session>(p, &relay));
            });
        }
        home();
        window.Activate();
        if (smoke) {
            Profile p;
            p.name = "测试线路";
            p.id = randomId();
            lines.push_back(std::make_shared<Session>(p, &relay));
            home();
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
            home();
            nextLogin();
            ::require(drafting && editing == lines.back() && pendingLogins.empty(), "下一条凭据提示异常");
            home();
            ::require(!lines.front()->snapshot().active && !lines.back()->snapshot().active, "空凭据触发连接");
            settingsPage();
            credentialsPage();
            networkPage();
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
