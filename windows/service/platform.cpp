#include "platform.h"
#include <shellapi.h>
#include "engine.h"
#include <bcrypt.h>
#include <wininet.h>
#include <shlobj.h>

#include <winsock2.h>
#include <windows.h>
#include <iphlpapi.h>
#include <wincrypt.h>
#include <winsvc.h>

struct Handle {
    HANDLE value;
    ~Handle() {
        if (value && value != INVALID_HANDLE_VALUE)
            CloseHandle(value);
    }
};

string protect(const string &input, bool encrypt) {
    if (input.empty())
        return {};
    DATA_BLOB in{DWORD(input.size()), reinterpret_cast<BYTE *>(const_cast<char *>(input.data()))}, out{};
    const DWORD flags = CRYPTPROTECT_UI_FORBIDDEN;
    BOOL ok = encrypt ? CryptProtectData(&in, L"RouteLoom", nullptr, nullptr, nullptr, flags, &out)
                      : CryptUnprotectData(&in, nullptr, nullptr, nullptr, nullptr, flags, &out);
    if (!ok)
        return {};
    string bytes(reinterpret_cast<char *>(out.pbData), out.cbData);
    SecureZeroMemory(out.pbData, out.cbData);
    LocalFree(out.pbData);
    return bytes;
}

static bool serviceOwnsPipe(HANDLE pipe, const OpenVpn::Endpoint &endpoint) {
    ULONG pid = 0;
    if (!GetNamedPipeServerProcessId(pipe, &pid))
        return false;
    auto scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm)
        return false;
    auto svc = OpenServiceW(scm, endpoint.service, SERVICE_QUERY_STATUS);
    CloseServiceHandle(scm);
    if (!svc)
        return false;
    SERVICE_STATUS_PROCESS state{};
    DWORD bytes = 0;
    bool trusted = QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, reinterpret_cast<BYTE *>(&state),
                                        sizeof(state), &bytes) &&
                   state.dwCurrentState == SERVICE_RUNNING && state.dwProcessId == pid;
    CloseServiceHandle(svc);
    return trusted;
}

static DWORD transfer(HANDLE pipe, void *buffer, DWORD size, bool writing) {
    Handle event{CreateEventW(nullptr, TRUE, FALSE, nullptr)};
    if (!event.value)
        return 0;
    OVERLAPPED operation{};
    operation.hEvent = event.value;
    DWORD count = 0;
    BOOL ok = writing ? WriteFile(pipe, buffer, size, &count, &operation)
                      : ReadFile(pipe, buffer, size, &count, &operation);
    if (ok)
        return count;
    if (GetLastError() != ERROR_IO_PENDING)
        return 0;
    if (WaitForSingleObject(event.value, 8000) != WAIT_OBJECT_0) {
        CancelIoEx(pipe, &operation);
        GetOverlappedResult(pipe, &operation, &count, TRUE);
        return 0;
    }
    return GetOverlappedResult(pipe, &operation, &count, FALSE) ? count : 0;
}

Launch startEngine(fs::path path, unsigned short port, string token) {
    // Prefer our isolated instance. Never hand credentials to an unauthenticated
    // pipe or silently switch engines if the selected service fails.
    auto scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm)
        return {0, "无法访问 Windows 服务管理器"};
    auto owned = OpenServiceW(scm, OpenVpn::local.service, SERVICE_QUERY_STATUS);
    auto error = owned ? ERROR_SUCCESS : GetLastError();
    if (owned)
        CloseServiceHandle(owned);
    CloseServiceHandle(scm);
    if (error != ERROR_SUCCESS && error != ERROR_SERVICE_DOES_NOT_EXIST)
        return {0, "无法检查专用服务 " + to_string(error)};
    const auto &endpoint = error == ERROR_SUCCESS ? OpenVpn::local : OpenVpn::system;
    Handle pipe{INVALID_HANDLE_VALUE};
    for (int i = 0; i < 20; ++i) {
        pipe.value = CreateFileW(endpoint.pipe, GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                                 FILE_FLAG_OVERLAPPED, nullptr);
        if (pipe.value != INVALID_HANDLE_VALUE)
            break;
        error = GetLastError();
        if (error != ERROR_PIPE_BUSY && error != ERROR_FILE_NOT_FOUND)
            break;
        Sleep(150);
    }
    if (pipe.value == INVALID_HANDLE_VALUE)
        return {0, "无法连接 " + text(endpoint.service) + "，请检查服务或重新安装，代码 " + to_string(error)};
    DWORD mode = PIPE_READMODE_MESSAGE;
    if (!serviceOwnsPipe(pipe.value, endpoint))
        return {0, "OpenVPN 服务身份校验失败"};
    if (!SetNamedPipeHandleState(pipe.value, &mode, nullptr, nullptr))
        return {0, "无法设置 OpenVPN 管道的消息模式"};
    wstring args = L"--config \"" + path.filename().wstring() + L"\" --management 127.0.0.1 " +
                   std::to_wstring(port) +
                   L" stdin --management-client --management-hold --management-query-passwords";
    wstring message =
        path.parent_path().wstring() + wchar_t(0) + args + wchar_t(0) + wide(token) + L'\n' + wchar_t(0);
    const auto bytes = DWORD(message.size() * sizeof(wchar_t));
    bool ok = bytes <= 4096 && transfer(pipe.value, message.data(), bytes, true) == bytes;
    SecureZeroMemory(message.data(), bytes);
    if (!ok)
        return {0, "向 OpenVPN 服务发送启动请求失败"};
    wchar_t reply[4096]{};
    DWORD received = transfer(pipe.value, reply, sizeof(reply), false);
    auto fields = split(text(std::wstring_view(reply, received / 2)), '\n');
    if (fields.size() >= 3 && fields[0] == "0x00000000") {
        auto pid = strtoul(fields[1].c_str(), nullptr, 16);
        if (pid)
            return {pid, {}};
    }
    return {0, "服务拒绝启动，请检查 OpenVPN Administrators 组和配置。错误码 " + at(fields, 0).substr(0, 10)};
}

bool ownsConnection(DWORD pid, unsigned short source, unsigned short destination) {
    DWORD bytes = 0;
    GetExtendedTcpTable(nullptr, &bytes, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
    if (!bytes)
        return false;
    string data(bytes, 0);
    auto table = reinterpret_cast<MIB_TCPTABLE_OWNER_PID *>(data.data());
    if (GetExtendedTcpTable(table, &bytes, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0))
        return false;
    for (DWORD i = 0; i < table->dwNumEntries; ++i) {
        const auto &row = table->table[i];
        if (row.dwOwningPid == pid && row.dwLocalAddr == htonl(INADDR_LOOPBACK) &&
            row.dwRemoteAddr == row.dwLocalAddr && ntohs(USHORT(row.dwLocalPort)) == source &&
            ntohs(USHORT(row.dwRemotePort)) == destination && row.dwState == MIB_TCP_STATE_ESTAB)
            return true;
    }
    return false;
}
string randomId() {
    unsigned char b[16];
    require(BCryptGenRandom(nullptr, b, sizeof b, BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0, "随机数不可用");
    string id;
    for (auto c : b) {
        id += "0123456789abcdef"[c >> 4];
        id += "0123456789abcdef"[c & 15];
    }
    return id;
}
string base64(const string &b) {
    DWORD n = 0;
    auto encode = [&](char *out) {
        return CryptBinaryToStringA((const BYTE *)b.data(), DWORD(b.size()),
                                    CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, out, &n);
    };
    require(encode(nullptr), "编码失败");
    string s(n, 0);
    require(encode(s.data()), "编码失败");
    s.resize(n);
    return s;
}
string readKey(const wstring &path, const wstring &key, string fallback) {
    DWORD size = 0, type = 0;
    auto get = [&](void *dest) {
        return RegGetValueW(HKEY_CURRENT_USER, path.c_str(), key.c_str(), RRF_RT_ANY, &type, dest, &size);
    };
    if (get(nullptr) || size > 1024 * 1024)
        return fallback;
    string raw(size, 0);
    if (get(raw.data()))
        return fallback;
    if (type == REG_DWORD && size == 4) {
        DWORD n;
        memcpy(&n, raw.data(), 4);
        return to_string(n);
    }
    if (type == REG_BINARY)
        return raw;
    if (type != REG_SZ && type != REG_MULTI_SZ)
        return fallback;
    wstring s((wchar_t *)raw.data(), size / 2);
    while (!s.empty() && !s.back())
        s.pop_back();
    std::replace(s.begin(), s.end(), L'\0', L';');
    return text(s);
}
void writeKey(const wstring &path, const wstring &key, const string &v, DWORD type) {
    HKEY h = nullptr;
    auto s = type == REG_SZ ? wide(v) : wstring();
    require(
        !RegCreateKeyExW(HKEY_CURRENT_USER, path.c_str(), 0, nullptr, 0, KEY_SET_VALUE, nullptr, &h, nullptr),
        "无法创建设置");
    auto err = type == REG_SZ
                   ? RegSetValueExW(h, key.c_str(), 0, type, (BYTE *)s.c_str(), DWORD((s.size() + 1) * 2))
                   : RegSetValueExW(h, key.c_str(), 0, type, (BYTE *)v.data(), DWORD(v.size()));
    RegCloseKey(h);
    require(!err, "无法写入设置");
}
void eraseKey(const wstring &path, const wstring &key) {
    auto e = RegDeleteKeyValueW(HKEY_CURRENT_USER, path.c_str(), key.c_str());
    require(e == 0 || e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND, "无法删除设置");
}
void applyBypass(Strings desired) {
    const wstring internet = LR"(Software\Microsoft\Windows\CurrentVersion\Internet Settings)",
                  journal = settings + L"\\proxy";
    const auto old = readKey(internet, L"ProxyOverride", "\x01");
    auto existing = old == "\x01" ? Strings() : split(old, ';');
    auto added = readKey(journal, L"added");
    for (auto &s : split(added, ';')) {
        auto it = std::find(existing.begin(), existing.end(), s);
        if (it != existing.end())
            existing.erase(it);
    }
    Strings owned;
    for (auto &v : desired)
        if (!v.empty() &&
            std::none_of(existing.begin(), existing.end(), [&](auto &e) { return lower(e) == lower(v); })) {
            existing.push_back(v);
            owned.push_back(v);
        }
    if (added.empty() && owned.empty())
        return;
    if (added.empty())
        writeKey(journal, L"existed", old == "\x01" ? "false" : "true");
    writeKey(journal, L"added", join(owned, ';'));
    if (existing.empty() && readKey(journal, L"existed") == "false")
        eraseKey(internet, L"ProxyOverride");
    else
        writeKey(internet, L"ProxyOverride", join(existing, ';'));
    InternetSetOptionW(nullptr, INTERNET_OPTION_SETTINGS_CHANGED, nullptr, 0);
    InternetSetOptionW(nullptr, INTERNET_OPTION_REFRESH, nullptr, 0);
}
bool addAdapter() {
    PWSTR root = nullptr;
    if (FAILED(SHGetKnownFolderPath(FOLDERID_ProgramFiles, 0, nullptr, &root)))
        return false;
    auto path = wstring(root) + OpenVpn::engineDir + L"\\bin\\tapctl.exe";
    CoTaskMemFree(root);
    return fs::exists(path) &&
           reinterpret_cast<INT_PTR>(ShellExecuteW(nullptr, L"runas", path.c_str(), L"create --hwid ovpn-dco",
                                                   nullptr, SW_SHOWNORMAL)) > 32;
}
