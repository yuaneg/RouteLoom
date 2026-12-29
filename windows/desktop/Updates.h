#pragma once
#include "service/platform.h"
#include <winhttp.h>

inline std::array<unsigned, 3> versionParts(const string &version) {
    require(!version.ends_with('.'), "版本格式无效");
    auto parts = split(version, '.');
    std::array<unsigned, 3> result{};
    require(parts.size() == 3, "版本格式无效");
    for (size_t i = 0; i < 3; ++i) {
        auto &part = parts[i];
        auto end = part.data() + part.size();
        auto parsed = std::from_chars(part.data(), end, result[i]);
        require(parsed.ec == std::errc{} && parsed.ptr == end, "版本格式无效");
    }
    return result;
}
inline string updateTag(const string &redirect) {
    constexpr std::string_view base = "https://github.com/yuaneg/RouteLoom/releases/tag/v";
    require(redirect.starts_with(base), "发布地址无效");
    auto version = redirect.substr(base.size());
    versionParts(version);
    return version;
}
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
