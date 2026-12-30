#pragma once
#include <algorithm>
#include <cmath>

// WinUI measures content in DIPs. Only the outer HWND and its icons use
// physical pixels. A monitor's work area can start at negative coordinates.
namespace DesktopLayout {
struct Frame {
    int x, y, width, height;
    bool operator==(const Frame &) const = default;
};

constexpr int pixels(int dips, unsigned dpi) { return (dips * int(dpi ? dpi : 96) + 48) / 96; }
constexpr Frame fit(Frame frame, Frame area) {
    frame.width = std::clamp(frame.width, 1, area.width);
    frame.height = std::clamp(frame.height, 1, area.height);
    frame.x = std::clamp(frame.x, area.x, area.x + area.width - frame.width);
    frame.y = std::clamp(frame.y, area.y, area.y + area.height - frame.height);
    return frame;
}

struct PanelSize {
    int pageHeight = 0;
    Frame last{};
    bool autoWidth = true, autoHeight = true;

    void resized(Frame actual) {
        // A user can widen the panel without giving up page-specific heights.
        if (last.width && std::abs(actual.width - last.width) > 2)
            autoWidth = false;
        if (last.height && std::abs(actual.height - last.height) > 2)
            autoHeight = false;
    }
    Frame page(Frame current, Frame area, unsigned dpi, int height) {
        resized(current);
        pageHeight = height;
        return adjust(current, area, dpi);
    }
    Frame adjust(Frame suggested, Frame area, unsigned dpi) {
        // Windows already scaled the suggested rectangle for manual sizes.
        // Restore automatic sizes if the previous monitor clipped them.
        if (autoWidth && pageHeight)
            suggested.width = pixels(560, dpi);
        if (autoHeight && pageHeight)
            suggested.height = pixels(pageHeight, dpi);
        last = fit(suggested, area);
        return last;
    }
};

constexpr bool stacked(double available, double required, double textScale) {
    return available > 0 && available < required * std::max(1., textScale);
}

// Leave space for at least a label and an input at the largest text size.
// These are measured XAML sizes, including the user's text scaling.
constexpr bool scrollWholePage(double viewport, double header, double footer) {
    return viewport > 0 && viewport < header + footer + 120;
}
} // namespace DesktopLayout
