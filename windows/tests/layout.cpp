#include "desktop/Layout.h"
#include <iostream>
#include <stdexcept>

namespace {
using namespace DesktopLayout;
void check(bool condition, const char *message) {
    if (!condition)
        throw std::runtime_error(message);
}

void monitors() {
    check(pixels(560, 0) == 560 && pixels(560, 137) == 799 && pixels(690, 137) == 985,
          "fallback DPI or fractional pixel rounding");
    constexpr Frame screens[] = {{0, 0, 1920, 1080},       {-2560, 0, 2560, 1440}, {0, -2160, 3840, 2160},
                                 {1920, -720, 5120, 2880}, {0, 1080, 7680, 4320},  {-1080, -840, 1080, 1920}};
    int cases = 0;
    for (auto screen : screens)
        for (int percent : {100, 125, 150, 175, 200, 225, 250, 300, 350, 400}) {
            const unsigned dpi = 96 * percent / 100;
            Frame area = screen;
            area.height -= 48 * percent / 100; // Exclude the taskbar.
            PanelSize panel;
            Frame window{screen.x + screen.width - 30, screen.y + screen.height - 20, 800, 600};
            for (int height : {430, 590, 700, 690, 560}) {
                window = panel.page(window, area, dpi, height);
                check(window.width == std::min(area.width, 560 * percent / 100) &&
                          window.height == std::min(area.height, (height * percent + 50) / 100),
                      "initial window or page switch scaled twice");
                check(window.x >= area.x && window.y >= area.y &&
                          window.x + window.width <= area.x + area.width &&
                          window.y + window.height <= area.y + area.height,
                      "window escaped the monitor work area");
                check(panel.adjust(window, area, dpi) == window, "repeated DPI event moved the window");
                ++cases;
            }
        }
    std::cout << cases << " monitor, DPI and page combinations passed\n";
}

void movingAndResizing() {
    constexpr Frame desktop{0, 0, 1920, 1032}, portrait{-1080, -840, 1080, 1810};
    PanelSize panel;
    Frame normal = panel.page({120, 80, 900, 800}, desktop, 96, 690);
    for (int i = 0; i < 10; ++i) {
        auto clipped = panel.adjust({-900, -40, 1680, 2070}, portrait, 288);
        check(clipped == portrait, "small high-DPI work area should cap both dimensions");
        panel.resized(clipped);
        check(panel.adjust({120, 80, 360, 603}, desktop, 96) == normal,
              "automatic dimensions did not recover after changing monitors");
    }
    normal.width = 740;
    normal = panel.page(normal, desktop, 96, 430);
    check(normal.width == 740 && normal.height == 430, "widening disabled automatic page height");
    normal.height = 620;
    panel.resized(normal);
    check(panel.page(normal, desktop, 96, 690) == normal, "page switch undid manual sizing");
    constexpr Frame large{0, -2160, 3840, 2064}, suggested{260, -2040, 1480, 1240};
    check(panel.adjust(suggested, large, 192) == suggested, "rescaled the OS-provided manual dimensions");
    check(panel.adjust(normal, desktop, 96) == normal, "manual dimensions drifted");
    check(fit({-2700, -1800, 560, 430}, {64, 32, 1856, 1048}) == Frame{64, 32, 560, 430},
          "unplugged monitor or top/left taskbar");
}

void typography() {
    for (double scale : {1., 1.25, 1.5, 2., 2.25}) {
        for (int required : {180, 195, 222, 255, 265, 270, 288, 310, 316, 328, 350, 364, 432}) {
            double width = required * scale;
            check(!stacked(width, required, scale) && stacked(width - 0.5, required, scale),
                  "incorrect wrap threshold for scaled text");
        }
    }
    check(!stacked(0, 350, 2.25) && !stacked(460, 432, 1.) && stacked(460, 432, 1.25),
          "reflow on initial measure or text-size change");
    check(!scrollWholePage(0, 170, 60) && !scrollWholePage(350, 170, 60) && scrollWholePage(349, 170, 60) &&
              scrollWholePage(390, 250, 150) && !scrollWholePage(650, 250, 150),
          "scrolling did not follow available height or wrapped footer");
}
} // namespace
int main() {
    try {
        monitors();
        movingAndResizing();
        typography();
    } catch (const std::exception &error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
