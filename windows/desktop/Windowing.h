#pragma once
#include "Controls.h"
#include "Layout.h"

namespace DesktopLayout {
inline Frame asFrame(const RECT &bounds) {
    return {int(bounds.left), int(bounds.top), int(bounds.right - bounds.left),
            int(bounds.bottom - bounds.top)};
}

inline std::optional<Frame> workArea(const RECT &bounds) {
    MONITORINFO monitor{sizeof monitor};
    if (GetMonitorInfoW(MonitorFromRect(&bounds, MONITOR_DEFAULTTONEAREST), &monitor) &&
        monitor.rcWork.right > monitor.rcWork.left && monitor.rcWork.bottom > monitor.rcWork.top)
        return asFrame(monitor.rcWork);
    return {};
}

inline void place(HWND hwnd, Frame frame) {
    RECT current{};
    if (!GetWindowRect(hwnd, &current) || asFrame(current) != frame)
        SetWindowPos(hwnd, nullptr, frame.x, frame.y, frame.width, frame.height,
                     SWP_NOZORDER | SWP_NOACTIVATE);
}

struct WindowSizing {
    PanelSize size;
    void page(HWND hwnd, int height) {
        RECT bounds{};
        if (IsZoomed(hwnd) || IsIconic(hwnd) || !GetWindowRect(hwnd, &bounds)) {
            size.pageHeight = height;
            return;
        }
        if (auto work = workArea(bounds))
            place(hwnd, size.page(asFrame(bounds), *work, GetDpiForWindow(hwnd), height));
    }
    void changed(HWND hwnd, const RECT &suggested, unsigned dpi) {
        if (IsZoomed(hwnd) || IsIconic(hwnd))
            return;
        if (auto work = workArea(suggested))
            place(hwnd, size.adjust(asFrame(suggested), *work, dpi));
    }
    void endMove(HWND hwnd) {
        RECT actual{};
        if (!IsZoomed(hwnd) && !IsIconic(hwnd) && GetWindowRect(hwnd, &actual))
            size.resized(asFrame(actual));
    }
    static void minimum(HWND hwnd, MINMAXINFO &limits) {
        auto dpi = GetDpiForWindow(hwnd);
        limits.ptMinTrackSize = {pixels(500, dpi), pixels(350, dpi)};
        RECT bounds{};
        if (GetWindowRect(hwnd, &bounds))
            if (auto work = workArea(bounds)) {
                limits.ptMinTrackSize.x = std::min<LONG>(limits.ptMinTrackSize.x, work->width);
                limits.ptMinTrackSize.y = std::min<LONG>(limits.ptMinTrackSize.y, work->height);
            }
    }
};

// Scale from the original 256 px artwork on every monitor change, never
// from the previous monitor's small caption icon. Only free icons we own.
struct WindowIcons {
    HICON largeIcon = nullptr, smallIcon = nullptr, notificationIcon = nullptr;
    WindowIcons() = default;
    WindowIcons(const WindowIcons &) = delete;
    WindowIcons &operator=(const WindowIcons &) = delete;
    ~WindowIcons() {
        if (largeIcon)
            DestroyIcon(largeIcon);
        if (smallIcon)
            DestroyIcon(smallIcon);
        if (notificationIcon)
            DestroyIcon(notificationIcon);
    }
    void update(HWND hwnd, unsigned dpi) {
        auto set = [hwnd, dpi](int metric, WPARAM kind, HICON &current) {
            HICON icon = nullptr;
            auto side = GetSystemMetricsForDpi(metric, dpi);
            if (side > 0 && SUCCEEDED(LoadIconWithScaleDown(GetModuleHandleW(nullptr), MAKEINTRESOURCEW(1),
                                                            side, side, &icon))) {
                SendMessageW(hwnd, WM_SETICON, kind, reinterpret_cast<LPARAM>(icon));
                if (current)
                    DestroyIcon(current);
                current = icon;
            }
        };
        set(SM_CXICON, ICON_BIG, largeIcon);
        set(SM_CXSMICON, ICON_SMALL, smallIcon);
    }
    void updateTray(NOTIFYICONDATAW &tray) {
        // The notificationIcon area can stay on a different display from the window.
        HICON icon = nullptr;
        if (SUCCEEDED(LoadIconMetric(GetModuleHandleW(nullptr), MAKEINTRESOURCEW(1), LIM_SMALL, &icon))) {
            if (notificationIcon)
                DestroyIcon(notificationIcon);
            notificationIcon = icon;
        }
        tray.hIcon = notificationIcon ? notificationIcon : LoadIconW(GetModuleHandleW(nullptr), MAKEINTRESOURCEW(1));
    }
};
} // namespace DesktopLayout
