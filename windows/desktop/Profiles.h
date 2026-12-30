#pragma once
#include "Controls.h"
#include <winrt/Microsoft.UI.Xaml.Media.Imaging.h>

inline Border profileIcon(const wchar_t *glyph, bool teal = false) {
    FontIcon symbol;
    symbol.Glyph(glyph);
    symbol.FontSize(22);
    symbol.Foreground(SolidColorBrush(teal ? Windows::UI::Color{255, 13, 160, 149}
                                           : Windows::UI::Color{255, 47, 132, 231}));
    Border tile;
    tile.Width(46);
    tile.Height(46);
    tile.CornerRadius({13, 13, 13, 13});
    tile.Background(
        SolidColorBrush(teal ? Windows::UI::Color{27, 13, 160, 149} : Windows::UI::Color{27, 47, 132, 231}));
    tile.Child(symbol);
    tile.VerticalAlignment(VerticalAlignment::Center);
    return tile;
}
inline FrameworkElement productIcon() {
    try {
        wchar_t path[32768]{};
        GetModuleFileNameW(nullptr, path, 32768);
        auto imagePath = fs::path(path).parent_path() / L"RouteLoom.png";
        if (fs::exists(imagePath)) {
            auto uri = Windows::Foundation::Uri(L"file:///" + imagePath.generic_wstring());
            Image icon;
            icon.Width(54);
            icon.Height(54);
            icon.Source(Media::Imaging::BitmapImage(uri));
            return icon;
        }
    } catch (const hresult_error &) {
    }
    return profileIcon(L"\uE774");
}
struct ProfileCard {
    Line session;
    TextBlock status = label("", 13), stats = label("", 12);
    ToggleSwitch toggle;
    Border indicator;
    PasswordBox code;
    StackPanel challenge = stack(8, true);
    Button edit{nullptr}, retry{nullptr};
    bool updating = false;
    void refresh(const Snapshot &state) {
        updating = true;
        toggle.IsOn(state.active && !state.stopping);
        toggle.IsEnabled(!state.stopping);
        retry.Visibility(state.active && !state.stopping ? Visibility::Visible : Visibility::Collapsed);
        edit.IsEnabled(!state.active);
        indicator.Background(SolidColorBrush(state.online   ? Windows::UI::Color{255, 19, 173, 118}
                                             : state.active ? Windows::UI::Color{255, 236, 154, 33}
                                                            : Windows::UI::Color{255, 140, 148, 165}));
        status.Text(wide(state.status + (state.online ? "   ·   " + state.address : "")));
        stats.Visibility(state.online ? Visibility::Visible : Visibility::Collapsed);
        if (state.online)
            stats.Text(wide(elapsed(state.started) + "      ↓ " + traffic(state.received) + "      ↑ " +
                            traffic(state.sent) + (state.smart ? "      智能 DNS" : "")));
        challenge.Visibility(state.challenge ? Visibility::Visible : Visibility::Collapsed);
        updating = false;
    }
};
