#pragma once
#include "service/session.h"
#include "Layout.h"
#include <commctrl.h>
#include <commdlg.h>
#include <unknwn.h>
#include <shellapi.h>
// The Win32 macro collides with the WinUI animation clock projection.
#ifdef GetCurrentTime
#undef GetCurrentTime
#endif
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.System.h>
#include <winrt/Windows.UI.h>
#include <winrt/Windows.UI.Text.h>
#include <winrt/Windows.UI.ViewManagement.h>
#include <winrt/Microsoft.UI.Text.h>
#include <winrt/Microsoft.UI.Xaml.h>
#include <winrt/Microsoft.UI.Xaml.Controls.h>
#include <winrt/Microsoft.UI.Xaml.Controls.Primitives.h>
#include <winrt/Microsoft.UI.Xaml.Input.h>
#include <winrt/Microsoft.UI.Xaml.Documents.h>
#include <winrt/Microsoft.UI.Xaml.Automation.h>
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
inline void openLink(const wchar_t *link) {
    auto result = ShellExecuteW(panel, L"open", link, nullptr, nullptr, SW_SHOW);
    ::require(reinterpret_cast<INT_PTR>(result) > 32, "无法打开指定页面或系统工具");
}
inline void inputKeys(const UIElement &container, Action submit, Action cancel = {}) {
    container.KeyDown([submit, cancel](auto &&, const Input::KeyRoutedEventArgs &args) {
        using Windows::System::VirtualKey;
        if (args.Handled())
            return;
        auto source = args.OriginalSource();
        if (args.Key() == VirtualKey::Escape && cancel) {
            args.Handled(true);
            attempt(cancel);
        } else if (args.Key() == VirtualKey::Enter && submit &&
                   (source.try_as<TextBox>() || source.try_as<PasswordBox>())) {
            args.Handled(true);
            attempt(submit);
        }
    });
}
inline StackPanel stack(double spacing = 10, bool horizontal = false) {
    StackPanel s;
    s.Spacing(spacing);
    if (horizontal)
        s.Orientation(Orientation::Horizontal);
    return s;
}
// Font sizes are DIPs. WinUI applies display DPI and accessibility text
// scaling independently, including when the window moves between displays.
enum class TextRole { body, brand, title, section, strong, secondary, metric, error };

inline Media::FontFamily uiFont() {
    return Media::FontFamily(L"Segoe UI Variable, Segoe UI, Microsoft YaHei UI, Microsoft YaHei");
}
inline void styleControl(const Control &control) {
    control.FontFamily(uiFont());
    control.FontSize(14);
    control.IsTextScaleFactorEnabled(true);
}

inline Media::Brush themeBrush(const wchar_t *key) {
    auto value = Application::Current().Resources().TryLookup(box_value(hstring(key)));
    return value ? value.try_as<Media::Brush>() : nullptr;
}
template <typename Element, typename Apply> inline void themed(const Element &element, Apply apply) {
    apply(element);
    element.ActualThemeChanged([apply](auto &&sender, auto &&) { apply(sender.template as<Element>()); });
}

inline TextBlock label(const string &value, TextRole role = TextRole::body) {
    TextBlock t;
    t.Text(wide(value));
    t.FontFamily(uiFont());
    t.Language(L"zh-CN");
    t.IsTextScaleFactorEnabled(true);
    t.TextWrapping(TextWrapping::Wrap);
    t.VerticalAlignment(VerticalAlignment::Center);
    switch (role) {
    case TextRole::brand: t.FontSize(28); break;
    case TextRole::title: t.FontSize(22); break;
    case TextRole::section: t.FontSize(16); break;
    case TextRole::secondary:
    case TextRole::metric: t.FontSize(13); break;
    default: t.FontSize(14); break;
    }
    if (role == TextRole::brand || role == TextRole::title || role == TextRole::section ||
        role == TextRole::strong)
        t.FontWeight(Microsoft::UI::Text::FontWeights::SemiBold());
    if (role == TextRole::metric)
        Documents::Typography::SetNumeralAlignment(t, FontNumeralAlignment::Tabular);
    if (role == TextRole::secondary || role == TextRole::metric || role == TextRole::error)
        themed(t, [role](const TextBlock &text) {
            if (auto color = themeBrush(role == TextRole::error ? L"SystemFillColorCriticalBrush"
                                                                : L"TextFillColorSecondaryBrush"))
                text.Foreground(color);
        });
    return t;
}
inline void singleLine(const TextBlock &t) {
    t.TextWrapping(TextWrapping::NoWrap);
    t.MaxLines(1);
    t.TextTrimming(TextTrimming::CharacterEllipsis);
}
inline void setText(const TextBlock &t, const string &value) {
    auto updated = wide(value);
    if (t.Text() != updated)
        t.Text(updated);
}

inline Button button(string caption, Action action, bool accent = false) {
    Button b;
    styleControl(b);
    auto title = label(caption);
    title.TextAlignment(TextAlignment::Center);
    b.Content(title);
    Automation::AutomationProperties::SetName(b, title.Text());
    b.VerticalAlignment(VerticalAlignment::Center);
    if (accent) {
        auto resource = Application::Current().Resources().TryLookup(box_value(L"AccentButtonStyle"));
        if (resource)
            b.Style(resource.as<Style>());
    }
    b.Click([action](auto &&, auto &&) { attempt(action); });
    return b;
}
inline double textScale() {
    try {
        static const Windows::UI::ViewManagement::UISettings settings;
        return settings.TextScaleFactor();
    } catch (const hresult_error &) {
        return 1.;
    }
}

// Keep visual glyphs on the system icon face, independent of the UI font.
inline FontIcon glyph(const wchar_t *symbol, double size = 16) {
    FontIcon icon;
    icon.FontFamily(Media::FontFamily(L"Segoe Fluent Icons, Segoe MDL2 Assets"));
    icon.Glyph(symbol);
    icon.FontSize(size);
    icon.IsTextScaleFactorEnabled(false);
    return icon;
}
inline Button importButton(Action action, bool accent = false) {
    auto result = button("导入线路", std::move(action), accent);
    auto content = stack(7, true);
    content.Children().Append(glyph(L"\uE710", 14));
    content.Children().Append(label("导入线路"));
    result.Content(content);
    Automation::AutomationProperties::SetName(result, L"导入线路");
    return result;
}
// A finite star column lets the text reflow or ellipsize before it pushes
// the actions outside the viewport. Stack only the rows that need it.
inline Grid columns(FrameworkElement left, FrameworkElement right, bool leading, double spacing) {
    Grid g;
    g.ColumnSpacing(spacing);
    ColumnDefinition a, b;
    a.Width({1, leading ? GridUnitType::Auto : GridUnitType::Star});
    b.Width({1, leading ? GridUnitType::Star : GridUnitType::Auto});
    g.ColumnDefinitions().Append(a);
    g.ColumnDefinitions().Append(b);
    Grid::SetColumn(right, 1);
    g.Children().Append(left);
    g.Children().Append(right);
    return g;
}
inline Grid withIcon(FrameworkElement icon, FrameworkElement text, double spacing = 12) {
    return columns(icon, text, true, spacing);
}
// An Auto column can request more than the parent allocated for this row.
inline double availableWidth(const Grid &grid) {
    auto slot = Primitives::LayoutInformation::GetLayoutSlot(grid);
    auto margin = grid.Margin();
    double available = slot.Width - margin.Left - margin.Right;
    return available > 0 ? std::min(grid.ActualWidth(), available) : grid.ActualWidth();
}
inline void arrangeRow(const Grid &grid, bool stack, HorizontalAlignment alignment) {
    auto left = grid.Children().GetAt(0).as<FrameworkElement>();
    auto right = grid.Children().GetAt(1).as<FrameworkElement>();
    if (Grid::GetRow(right) == int(stack))
        return;
    Grid::SetColumnSpan(left, stack ? 2 : 1);
    Grid::SetColumn(right, stack ? 0 : 1);
    Grid::SetColumnSpan(right, stack ? 2 : 1);
    Grid::SetRow(right, stack ? 1 : 0);
    grid.RowSpacing(stack ? 8 : 0);
    right.HorizontalAlignment(stack ? HorizontalAlignment::Right : alignment);
}
inline Grid row(FrameworkElement left, FrameworkElement right, double wrapAt = 0) {
    auto grid = columns(left, right, false, 12);
    if (wrapAt > 0) {
        for (int i = 0; i < 2; ++i) {
            RowDefinition def;
            def.Height({1, GridUnitType::Auto});
            grid.RowDefinitions().Append(def);
        }
        auto reflow = [weak = make_weak(grid), wrapAt,
                       alignment = right.HorizontalAlignment()](const auto &, const SizeChangedEventArgs &) {
            if (auto g = weak.get()) {
                auto item = g.Children().GetAt(1).as<FrameworkElement>();
                bool stack = item.Visibility() == Visibility::Visible && item.ActualWidth() > 0 &&
                             DesktopLayout::stacked(availableWidth(g), wrapAt, textScale());
                arrangeRow(g, stack, alignment);
            }
        };
        grid.SizeChanged(reflow);
        right.SizeChanged(reflow);
    }
    return grid;
}
// An action group can still exceed the entire row on portrait displays.
// Use the measured button widths, which already include padding and scaling.
inline void wrapButtons(const Grid &grid, const StackPanel &buttons) {
    for (auto item : buttons.Children())
        item.as<Button>().HorizontalAlignment(HorizontalAlignment::Stretch);
    auto reflow = [weak = make_weak(grid), items = make_weak(buttons)](const auto &,
                                                                       const SizeChangedEventArgs &) {
        auto g = weak.get();
        auto group = items.get();
        if (g && group) {
            auto width = availableWidth(g);
            double needed = 0;
            for (auto item : group.Children()) {
                if (needed > 0)
                    needed += group.Spacing();
                needed += item.DesiredSize().Width;
            }
            auto orientation = width > 0 && needed > width ? Orientation::Vertical : Orientation::Horizontal;
            if (group.Orientation() != orientation)
                group.Orientation(orientation);
        }
    };
    grid.SizeChanged(reflow);
    buttons.SizeChanged(reflow);
}
inline Grid actionRow(FrameworkElement left, StackPanel buttons, double wrapAt) {
    auto grid = row(left, buttons, wrapAt);
    if (!wrapAt)
        grid.ColumnSpacing(0);
    wrapButtons(grid, buttons);
    return grid;
}

inline Border divider() {
    Border line;
    line.Height(1);
    themed(line, [](const Border &b) { b.Background(themeBrush(L"DividerStrokeColorDefaultBrush")); });
    return line;
}
inline Border card(UIElement item) {
    Border b;
    b.CornerRadius({12, 12, 12, 12});
    b.Padding({18, 16, 18, 16});
    b.BorderThickness({1, 1, 1, 1});
    themed(b, [](const Border &panel) {
        panel.Background(themeBrush(L"CardBackgroundFillColorDefaultBrush"));
        panel.BorderBrush(themeBrush(L"CardStrokeColorDefaultBrush"));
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

// Usually only the body scrolls. If text or short work areas leave too
// little room for it, let the whole page scroll, with just one active viewer.
inline void arrangePanel(const ScrollViewer &page, double viewport) {
    auto layout = page.Content().as<Grid>();
    auto height = [&](int index) {
        auto element = layout.Children().GetAt(index).as<FrameworkElement>();
        auto margin = element.Margin();
        return element.ActualHeight() + margin.Top + margin.Bottom;
    };
    bool compact = DesktopLayout::scrollWholePage(viewport, height(0), height(2));
    if ((page.VerticalScrollBarVisibility() == ScrollBarVisibility::Auto) == compact)
        return;
    auto body = layout.Children().GetAt(1).as<ScrollViewer>();
    auto scrolling = [](const ScrollViewer &viewer, bool enabled) {
        viewer.VerticalScrollMode(enabled ? ScrollMode::Enabled : ScrollMode::Disabled);
        viewer.VerticalScrollBarVisibility(enabled ? ScrollBarVisibility::Auto
                                                   : ScrollBarVisibility::Disabled);
    };
    scrolling(body, !compact);
    layout.RowDefinitions().GetAt(1).Height({1, compact ? GridUnitType::Auto : GridUnitType::Star});
    scrolling(page, compact);
}
inline ScrollViewer fixedPanel(FrameworkElement header, ScrollViewer content, FrameworkElement footer) {
    Grid layout;
    themed(layout, [](const Grid &g) { g.Background(themeBrush(L"SolidBackgroundFillColorBaseBrush")); });
    for (int i = 0; i < 3; ++i) {
        RowDefinition def;
        def.Height({1, i == 1 ? GridUnitType::Star : GridUnitType::Auto});
        layout.RowDefinitions().Append(def);
    }
    Grid::SetRow(content, 1);
    Grid::SetRow(footer, 2);
    layout.Children().Append(header);
    layout.Children().Append(content);
    layout.Children().Append(footer);
    ScrollViewer page;
    page.HorizontalContentAlignment(HorizontalAlignment::Stretch);
    page.VerticalContentAlignment(VerticalAlignment::Stretch);
    page.HorizontalScrollBarVisibility(ScrollBarVisibility::Disabled);
    page.VerticalScrollMode(ScrollMode::Disabled);
    page.VerticalScrollBarVisibility(ScrollBarVisibility::Disabled);
    page.Content(layout);
    auto reflow = [weak = make_weak(page)](const auto &, const SizeChangedEventArgs &) {
        if (auto viewer = weak.get())
            arrangePanel(viewer, viewer.ActualHeight());
    };
    page.SizeChanged(reflow);
    header.SizeChanged(reflow);
    footer.SizeChanged(reflow);
    return page;
}
