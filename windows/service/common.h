#pragma once
#include <algorithm>
#include <atomic>
#include <bit>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

using std::string, std::wstring, std::vector, std::to_string;
using Ip = uint32_t;
using Strings = vector<string>;
using namespace std::chrono_literals;
inline void require(bool ok, const string &message) {
    if (!ok)
        throw std::runtime_error(message);
}
inline string trim(string s) {
    auto i = s.find_first_not_of(" \r\n\t");
    return i == string::npos ? "" : s.substr(i, s.find_last_not_of(" \r\n\t") - i + 1);
}
// Equivalent to Foundation's .whitespacesAndNewlines at the edges of a
// user-entered field. Preserve spaces inside account names and file paths.
inline string trimField(std::string_view value) {
    constexpr std::string_view spaces[] = {
        " ",      "\t",     "\r",     "\n",     "\v",     "\f",     "\u0085", "\u00a0", "\u1680",
        "\u2000", "\u2001", "\u2002", "\u2003", "\u2004", "\u2005", "\u2006", "\u2007", "\u2008",
        "\u2009", "\u200a", "\u200b", "\u2028", "\u2029", "\u202f", "\u205f", "\u3000"};
    size_t before;
    do {
        before = value.size();
        for (auto space : spaces) {
            while (value.starts_with(space))
                value.remove_prefix(space.size());
            while (value.ends_with(space))
                value.remove_suffix(space.size());
        }
    } while (value.size() != before);
    return string(value);
}
inline string lower(string s) {
    for (auto &c : s)
        if (c >= 'A' && c <= 'Z')
            c += 32;
    return s;
}
inline Strings split(const string &s, char sep = ' ') {
    Strings r;
    std::istringstream stream(s);
    string v;
    while (std::getline(stream, v, sep))
        if (!v.empty() || sep != ' ')
            r.push_back(v);
    return r;
}
inline string at(const Strings &v, size_t i) { return i < v.size() ? v[i] : ""; }
inline bool has(const string &s, const string &part) { return s.find(part) != string::npos; }
inline bool singleLine(std::string_view value) {
    return value.find_first_of("\r\n\v\f\0", 0, 5) == string::npos && value.find("\u0085") == string::npos &&
           value.find("\u2028") == string::npos && value.find("\u2029") == string::npos;
}
inline string join(const Strings &list, char sep) {
    string r;
    for (auto &s : list) {
        if (!r.empty())
            r += sep;
        r += s;
    }
    return r;
}
// Accept exactly four decimal octets. No legacy octal, shortened forms,
// signed values or trailing text are valid route or DNS addresses.
inline Ip ipv4(std::string_view value) {
    Ip address = 0;
    for (int i = 0; i < 4; ++i) {
        auto dot = value.find('.');
        if ((dot == string::npos) != (i == 3))
            return 0;
        auto part = value.substr(0, dot);
        if (part.empty() || part.size() > 3 || (part.size() > 1 && part.front() == '0'))
            return 0;
        unsigned octet = 0;
        auto end = part.data() + part.size();
        auto result = std::from_chars(part.data(), end, octet);
        if (result.ec != std::errc{} || result.ptr != end || octet > 255)
            return 0;
        address = (address << 8) | octet;
        if (i != 3)
            value.remove_prefix(dot + 1);
    }
    return address;
}
inline string ipText(Ip ip) {
    return to_string(ip >> 24) + "." + to_string((ip >> 16) & 255) + "." + to_string((ip >> 8) & 255) + "." +
           to_string(ip & 255);
}
