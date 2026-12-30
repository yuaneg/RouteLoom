#pragma once
#include "Controls.h"
#include <winrt/Microsoft.UI.Xaml.Media.Imaging.h>

inline Border profileIcon(const wchar_t *symbol, bool teal = false) {
    Border tile;
    tile.Width(46);
    tile.Height(46);
    tile.CornerRadius({12, 12, 12, 12});
    tile.VerticalAlignment(VerticalAlignment::Center);
    tile.Child(glyph(symbol, 22));
    themed(tile, [teal](const Border &b) {
        bool dark = b.ActualTheme() == ElementTheme::Dark;
        using Color = Windows::UI::Color;
        auto ink = teal ? (dark ? Color{255, 88, 214, 191} : Color{255, 0, 120, 107})
                        : (dark ? Color{255, 117, 192, 255} : Color{255, 0, 103, 192});
        b.Child().as<FontIcon>().Foreground(SolidColorBrush(ink));
        ink.A = dark ? 36 : 23;
        b.Background(SolidColorBrush(ink));
    });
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
    TextBlock name = label("", TextRole::section), status = label("", TextRole::strong),
              stats = label("", TextRole::metric), detail = label("", TextRole::secondary),
              network = label("", TextRole::secondary), transfer = label("", TextRole::metric);
    Grid metrics = row(network, transfer, 432);
    ToggleSwitch toggle;
    Border indicator;
    Button edit{nullptr}, help{nullptr};
    bool updating = false;
    std::optional<Phase> shown;

    void refresh(const Snapshot &state) {
        updating = true;
        toggle.IsOn(state.desired());
        updating = false;
        toggle.IsEnabled(!state.stopping());
        edit.IsEnabled(!state.stopping());
        help.Visibility(state.failure == Cause::helper ? Visibility::Visible : Visibility::Collapsed);
        if (shown != state.phase) {
            ToolTipService::SetToolTip(
                edit, box_value(hstring(state.active() ? L"请先断开线路再编辑" : L"编辑线路")));
            auto tint = Windows::UI::Color{255, 140, 148, 165};
            if (state.connected())
                tint = {255, 19, 173, 118};
            else if (state.phase == Phase::retry)
                tint = {255, 47, 132, 231};
            else if (state.phase == Phase::checking)
                tint = {255, 220, 179, 19};
            else if (state.desired())
                tint = {255, 236, 136, 33};
            indicator.Background(SolidColorBrush(tint));
            status.Text(wide(phaseLabel(state.phase)));
            shown = state.phase;
        }
        auto visible = state.established() ? Visibility::Visible : Visibility::Collapsed;
        stats.Visibility(visible);
        metrics.Visibility(visible);
        if (state.established()) {
            setText(stats, elapsed(state.started));
            string connection = state.network.index ? "接口 " + to_string(state.network.index) + " · " : "";
            connection += to_string(state.network.routes.size()) + " 条路由";
            if (!state.address.empty())
                connection += " · " + state.address;
            if (state.smart)
                connection += " · 智能 DNS";
            setText(network, connection);
            setText(transfer, "↓ " + traffic(state.received) + "   ↑ " + traffic(state.sent));
        }
        setText(detail, state.details);
        detail.Visibility(state.details.empty() ? Visibility::Collapsed : Visibility::Visible);
    }
};

// One dialog at a time, independent of the current page. Another line may
// require a code while the user is editing a draft or filling bulk logins.
struct VerificationPrompt {
    Line line;
    uint64_t id;
    ContentDialog dialog;
    PasswordBox code;
    Windows::Foundation::IAsyncOperation<ContentDialogResult> operation{nullptr};

    VerificationPrompt(Line session, uint64_t challenge) : line(std::move(session)), id(challenge) {
        styleControl(code);
        dialog.Title(label("二次验证", TextRole::title));
        Automation::AutomationProperties::SetName(dialog, wide(line->profile.name + " · 二次验证"));
        auto form = stack(10);
        // The dialog title template limits text to two lines. Keep the full
        // profile name in the wrapping content, including at 225% text size.
        form.Children().Append(label(line->profile.name, TextRole::section));
        form.Children().Append(label("请输入本次登录的验证码。验证码不会保存。"));
        code.PlaceholderText(L"二次验证码");
        Automation::AutomationProperties::SetName(code, wide(line->profile.name + " · 二次验证码"));
        form.Children().Append(code);
        dialog.Content(form);
        dialog.PrimaryButtonText(L"验证");
        dialog.CloseButtonText(L"取消");
        dialog.DefaultButton(ContentDialogButton::Primary);
        dialog.Opened([input = code](auto &&, auto &&) { input.Focus(FocusState::Programmatic); });
    }
    void open(const XamlRoot &root) {
        dialog.XamlRoot(root);
        operation = dialog.ShowAsync();
    }
    void dismiss() {
        code.Password(L"");
        dialog.Hide();
    }
    string take(bool accepted) {
        auto value = accepted ? text(code.Password()) : string{};
        code.Password(L"");
        return value;
    }
    bool finished() {
        using Windows::Foundation::AsyncStatus;
        auto status = operation.Status();
        if (status == AsyncStatus::Started) {
            if (!line->snapshot().awaiting(id))
                dismiss();
            return false;
        }
        if (status == AsyncStatus::Error)
            throw hresult_error(operation.ErrorCode());
        bool accepted =
            status == AsyncStatus::Completed && operation.GetResults() == ContentDialogResult::Primary;
        line->respond(id, take(accepted));
        return true;
    }
};
