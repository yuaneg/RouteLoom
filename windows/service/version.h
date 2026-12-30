#pragma once
#include "common.h"
#include <array>

inline std::array<int64_t, 3> versionParts(const string &version) {
    require(!version.ends_with('.'), "版本格式无效");
    auto parts = split(version, '.');
    std::array<int64_t, 3> result{};
    require(parts.size() == 3, "版本格式无效");
    for (size_t i = 0; i < 3; ++i) {
        auto &part = parts[i];
        require(!part.empty() && (part.size() == 1 || part.front() != '0') &&
                    part.find_first_not_of("0123456789") == string::npos,
                "版本格式无效");
        auto end = part.data() + part.size();
        auto parsed = std::from_chars(part.data(), end, result[i]);
        require(parsed.ec == std::errc{} && parsed.ptr == end, "版本格式无效");
    }
    return result;
}
inline constexpr std::string_view releasePrefix = "https://github.com/yuaneg/RouteLoom/releases/tag/v";
inline string updateTag(const string &redirect) {
    require(redirect.starts_with(releasePrefix), "发布地址无效");
    auto version = redirect.substr(releasePrefix.size());
    versionParts(version);
    return version;
}
