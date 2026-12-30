#pragma once
#include "service/session.h"
#include <commctrl.h>
#include <commdlg.h>
#include <shellapi.h>
// The Win32 macro collides with the WinUI animation clock projection.
#ifdef GetCurrentTime
#undef GetCurrentTime
#endif
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.UI.h>
#include <winrt/Windows.UI.Text.h>
#include <winrt/Microsoft.UI.Text.h>
#include <winrt/Microsoft.UI.Xaml.h>
#include <winrt/Microsoft.UI.Xaml.Controls.h>
#include <winrt/Microsoft.UI.Xaml.Controls.Primitives.h>
#include <winrt/Microsoft.UI.Xaml.Media.h>
#include <winrt/Microsoft.UI.Xaml.Markup.h>
#include <winrt/Microsoft.UI.Xaml.XamlTypeInfo.h>
#include <microsoft.ui.xaml.window.h>
using namespace winrt;
using namespace Microsoft::UI::Xaml;
using namespace Microsoft::UI::Xaml::Controls;
using namespace Microsoft::UI::Xaml::Markup;
using Microsoft::UI::Xaml::Media::SolidColorBrush;
using Action = std::function<void()>;
using Line = std::shared_ptr<Session>;
inline HWND panel = nullptr;
inline void notify(string message) {
    MessageBoxW(panel, wide(message).c_str(), L"RouteLoom", MB_ICONINFORMATION);
}
inline bool confirm(string message) {
    return MessageBoxW(panel, wide(message).c_str(), L"RouteLoom",
                       MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2) == IDYES;
}
inline void attempt(Action action) {
    try {
        action();
    } catch (const hresult_error &e) {
        notify(text(e.message()));
    } catch (std::exception const &e) {
        notify(e.what());
    }
}
inline void openLink(const wchar_t *link) { ShellExecuteW(panel, L"open", link, nullptr, nullptr, SW_SHOW); }
inline StackPanel stack(double spacing = 10, bool horizontal = false) {
    StackPanel s;
    s.Spacing(spacing);
    if (horizontal)
        s.Orientation(Orientation::Horizontal);
    return s;
}
inline TextBlock label(string value, double size = 14, bool bold = false) {
    TextBlock t;
    t.Text(wide(value));
    t.FontSize(size);
    t.TextWrapping(TextWrapping::Wrap);
    if (bold)
        t.FontWeight(Microsoft::UI::Text::FontWeights::SemiBold());
    t.VerticalAlignment(VerticalAlignment::Center);
    return t;
}
inline Button button(string caption, Action action, bool accent = false) {
    Button b;
    b.Content(box_value(hstring(wide(caption))));
    b.VerticalAlignment(VerticalAlignment::Center);
    if (accent) {
        auto resource = Application::Current().Resources().TryLookup(box_value(L"AccentButtonStyle"));
        if (resource)
            b.Style(resource.as<Style>());
    }
    b.Click([action](auto &&, auto &&) { attempt(action); });
    return b;
}
inline Grid row(FrameworkElement left, FrameworkElement right) {
    Grid g;
    g.ColumnSpacing(12);
    ColumnDefinition a, b;
    a.Width({1, GridUnitType::Star});
    b.Width({1, GridUnitType::Auto});
    g.ColumnDefinitions().Append(a);
    g.ColumnDefinitions().Append(b);
    Grid::SetColumn(right, 1);
    g.Children().Append(left);
    g.Children().Append(right);
    return g;
}
inline Border card(UIElement item) {
    Border b;
    b.CornerRadius({14, 14, 14, 14});
    b.Padding({18, 15, 18, 15});
    b.BorderThickness({1, 1, 1, 1});
    auto theme = [b](auto &&, auto &&) {
        bool dark = b.ActualTheme() == ElementTheme::Dark;
        b.Background(SolidColorBrush(dark ? Windows::UI::Color{255, 44, 44, 46}
                                          : Windows::UI::Color{245, 255, 255, 255}));
        b.BorderBrush(SolidColorBrush(Windows::UI::Color{40, 128, 128, 128}));
    };
    theme(b, b);
    b.ActualThemeChanged([weak = make_weak(b)](auto &&, auto &&) {
        if (auto current = weak.get()) {
            auto color = current.ActualTheme() == ElementTheme::Dark ? Windows::UI::Color{255, 44, 44, 46}
                                                                     : Windows::UI::Color{245, 255, 255, 255};
            current.Background(SolidColorBrush(color));
        }
    });
    b.Child(item);
    return b;
}
inline string traffic(uint64_t n) {
    auto kb = n / 1024;
    return kb >= 1024 ? to_string(kb / 1024) + "." + to_string((kb % 1024) * 10 / 1024) + " MB"
                      : to_string(kb) + " KB";
}
inline string elapsed(uint64_t start) {
    auto n = (GetTickCount64() - start) / 1000;
    auto digits = [](auto x) { return (x < 10 ? "0" : "") + to_string(x); };
    return digits(n / 3600) + ":" + digits(n / 60 % 60) + ":" + digits(n % 60);
}
