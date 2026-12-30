#pragma once
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <algorithm>
#include <array>
#include <atomic>
#include <bit>
#include <charconv>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <regex>
#include <set>
#include <sstream>
#include <thread>
#include <utility>
#include <vector>

namespace fs = std::filesystem;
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
inline string join(const Strings &list, char sep) {
    string r;
    for (auto &s : list) {
        if (!r.empty())
            r += sep;
        r += s;
    }
    return r;
}
inline wstring wide(std::string_view s) {
    if (s.empty())
        return {};
    int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s.data(), int(s.size()), nullptr, 0);
    require(n > 0, "需要 UTF-8 编码");
    wstring v(n, 0);
    MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s.data(), int(s.size()), v.data(), n);
    return v;
}
inline string text(std::wstring_view s) {
    if (s.empty())
        return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, s.data(), int(s.size()), nullptr, 0, nullptr, nullptr);
    string v(n, 0);
    WideCharToMultiByte(CP_UTF8, 0, s.data(), int(s.size()), v.data(), n, nullptr, nullptr);
    return v;
}
inline Ip ipv4(const string &s) {
    in_addr a{};
    return InetPtonA(AF_INET, s.c_str(), &a) == 1 ? ntohl(a.s_addr) : 0;
}
inline string ipText(Ip ip) {
    in_addr a{};
    a.s_addr = htonl(ip);
    char out[32]{};
    InetNtopA(AF_INET, &a, out, sizeof out);
    return out;
}
inline sockaddr_in endpoint(Ip addr, unsigned short port) {
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    a.sin_addr.s_addr = htonl(addr);
    return a;
}
struct Socket {
    SOCKET fd = INVALID_SOCKET;
    explicit Socket(SOCKET s) : fd(s) {}
    Socket(const Socket &) = delete;
    Socket(Socket &&o) noexcept : fd(std::exchange(o.fd, INVALID_SOCKET)) {}
    ~Socket() {
        if (fd != INVALID_SOCKET)
            closesocket(fd);
    }
    operator SOCKET() const { return fd; }
    void timeout(int ms) {
        for (auto flag : {SO_RCVTIMEO, SO_SNDTIMEO})
            setsockopt(fd, SOL_SOCKET, flag, (char *)&ms, sizeof ms);
    }
};
inline bool ready(SOCKET s, int ms, bool writing = false) {
    WSAPOLLFD p{s, short(writing ? POLLWRNORM : POLLRDNORM), 0};
    return WSAPoll(&p, 1, ms) > 0;
}
inline bool dial(SOCKET s, sockaddr_in addr, int ms) {
    u_long mode = 1;
    ioctlsocket(s, FIONBIO, &mode);
    bool ok = connect(s, (sockaddr *)&addr, sizeof addr) == 0;
    if (!ok && WSAGetLastError() == WSAEWOULDBLOCK && ready(s, ms, true)) {
        int err = 1, n = sizeof err;
        ok = !getsockopt(s, SOL_SOCKET, SO_ERROR, (char *)&err, &n) && !err;
    }
    mode = 0;
    ioctlsocket(s, FIONBIO, &mode);
    return ok;
}
inline bool sendAll(SOCKET s, std::string_view bytes) {
    while (!bytes.empty()) {
        int n = send(s, bytes.data(), int(bytes.size()), 0);
        if (n <= 0)
            return false;
        bytes.remove_prefix(n);
    }
    return true;
}
struct Launch {
    DWORD pid;
    string error;
};
Launch startEngine(fs::path path, unsigned short port, string token);
bool ownsConnection(DWORD pid, unsigned short source, unsigned short destination);
string protect(const string &, bool);
string randomId();
string base64(const string &);
string readKey(const wstring &, const wstring &, string fallback = {});
void writeKey(const wstring &, const wstring &, const string &, DWORD type = REG_SZ);
void eraseKey(const wstring &, const wstring &);
void applyBypass(Strings);
bool addAdapter(bool tap);
inline const wstring settings = L"Software\\RouteLoom\\RouteLoom";

bool provisionAdapter(bool tap);
// A named TAP stays assigned to a single session across route adjustments.
// No adapter name is taken from imported profiles or management log text.
class TapLease {
    unsigned slot = 0;
  public:
    TapLease() = default;
    TapLease(const TapLease &) = delete;
    ~TapLease();
    static unsigned number(std::string_view alias);
    std::optional<string> acquire(const std::map<unsigned, bool> &adapters);
    std::optional<string> acquire();
};
