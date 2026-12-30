#pragma once
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include "common.h"
#include <array>
#include <filesystem>
#include <fstream>
#include <regex>
#include <thread>

namespace fs = std::filesystem;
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
// The fields of a profile and the pair of proxy values are each one
// logical update. Leaving scope before commit preserves the previous data.
class SettingsTransaction {
    HANDLE transaction;

  public:
    class Values {
        HKEY handle;

      public:
        explicit Values(HKEY h) : handle(h) {}
        Values(const Values &) = delete;
        Values &operator=(const Values &) = delete;
        ~Values() { RegCloseKey(handle); }
        std::optional<string> read(const wstring &, DWORD types = RRF_RT_REG_SZ) const;
        void write(const wstring &, const string &, DWORD type = REG_SZ) const;
        void erase(const wstring &) const;
    };
    SettingsTransaction();
    SettingsTransaction(const SettingsTransaction &) = delete;
    SettingsTransaction &operator=(const SettingsTransaction &) = delete;
    ~SettingsTransaction() { CloseHandle(transaction); }
    Values open(const wstring &path) const;
    void commit() const;
};
void writeKey(const wstring &, const wstring &, const string &, DWORD type = REG_SZ);
void eraseKey(const wstring &, const wstring &);
class SystemProxy {
    bool refreshPending = false;

  public:
    void apply(const Strings &rules);
};
bool addAdapter(bool tap);
inline const wstring settings = L"Software\\RouteLoom\\RouteLoom";

bool provisionAdapter(bool tap, std::stop_token stop);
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
