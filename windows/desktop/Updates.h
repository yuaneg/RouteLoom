#pragma once
#include "service/platform.h"
#include "service/version.h"
#include <winhttp.h>

inline string latestVersion() {
    struct InternetHandle {
        HINTERNET value;
        ~InternetHandle() {
            if (value)
                WinHttpCloseHandle(value);
        }
    };
    InternetHandle session{
        WinHttpOpen(L"RouteLoom", WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, nullptr, nullptr, 0)};
    if (!session.value)
        return {};
    WinHttpSetTimeouts(session.value, 4000, 4000, 4000, 6000);
    InternetHandle host{WinHttpConnect(session.value, L"github.com", INTERNET_DEFAULT_HTTPS_PORT, 0)};
    if (!host.value)
        return {};
    InternetHandle request{WinHttpOpenRequest(host.value, L"HEAD", L"/yuaneg/RouteLoom/releases/latest",
                                              nullptr, nullptr, nullptr, WINHTTP_FLAG_SECURE)};
    DWORD flags = WINHTTP_DISABLE_REDIRECTS | WINHTTP_DISABLE_COOKIES;
    if (!request.value ||
        !WinHttpSetOption(request.value, WINHTTP_OPTION_DISABLE_FEATURE, &flags, sizeof flags) ||
        !WinHttpSendRequest(request.value, nullptr, 0, nullptr, 0, 0, 0) ||
        !WinHttpReceiveResponse(request.value, nullptr))
        return {};
    wchar_t location[1024]{};
    DWORD size = sizeof location;
    if (!WinHttpQueryHeaders(request.value, WINHTTP_QUERY_LOCATION, nullptr, location, &size, nullptr))
        return {};
    try {
        return updateTag(text(location));
    } catch (const std::exception &) {
        return {};
    }
}
