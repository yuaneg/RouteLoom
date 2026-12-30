#include "platform.h"
#include "network/proxy.h"
#include <shellapi.h>
#include "engine.h"
#include <bcrypt.h>
#include <ktmw32.h>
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

OpenVpn::ServiceInfo OpenVpn::inspectService() {
    auto scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm)
        return {nullptr, ServiceState::unavailable, GetLastError()};
    // Only a missing dedicated service permits selecting the system service.
    // Opening the settings page must not open the management pipe.
    const Endpoint *selected = &local;
    auto service = OpenServiceW(scm, selected->service, SERVICE_QUERY_STATUS);
    if (!service && GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST) {
        selected = &OpenVpn::system;
        service = OpenServiceW(scm, selected->service, SERVICE_QUERY_STATUS);
    }
    auto error = service ? ERROR_SUCCESS : GetLastError();
    CloseServiceHandle(scm);
    if (!service)
        return {selected,
                error == ERROR_SERVICE_DOES_NOT_EXIST ? ServiceState::missing : ServiceState::unavailable,
                error};
    SERVICE_STATUS_PROCESS state{};
    DWORD bytes = 0;
    bool ok = QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO, reinterpret_cast<BYTE *>(&state),
                                   sizeof state, &bytes);
    error = ok ? ERROR_SUCCESS : GetLastError();
    CloseServiceHandle(service);
    if (!ok)
        return {selected, ServiceState::unavailable, error};
    return {selected, state.dwCurrentState == SERVICE_RUNNING ? ServiceState::running : ServiceState::stopped,
            0};
}

Launch startEngine(fs::path path, unsigned short port, string token) {
    const auto service = OpenVpn::inspectService();
    if (service.state == OpenVpn::ServiceState::missing)
        return {0, "未安装 OpenVPN 交互服务，请重新运行安装程序"};
    if (service.state == OpenVpn::ServiceState::unavailable)
        return {0, "无法检查 OpenVPN 交互服务，代码 " + to_string(service.error)};
    const auto &endpoint = *service.endpoint;
    DWORD error = ERROR_SUCCESS;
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
static std::optional<string> readValue(HKEY root, const wchar_t *path, const wstring &key,
                                       DWORD types = RRF_RT_ANY) {
    DWORD size = 0, type = 0;
    auto get = [&](void *dest) { return RegGetValueW(root, path, key.c_str(), types, &type, dest, &size); };
    auto status = get(nullptr);
    if (status == ERROR_FILE_NOT_FOUND || status == ERROR_PATH_NOT_FOUND)
        return {};
    require(status == ERROR_SUCCESS && size <= 1024 * 1024, "无法读取设置或数据过大");
    string raw(size, 0);
    require(get(raw.data()) == ERROR_SUCCESS && size <= raw.size(), "读取设置时数据已变化");
    raw.resize(size);
    if (type == REG_DWORD && size == 4) {
        DWORD n;
        memcpy(&n, raw.data(), 4);
        return to_string(n);
    }
    if (type == REG_BINARY)
        return raw;
    require((type == REG_SZ || type == REG_MULTI_SZ) && size % sizeof(wchar_t) == 0, "设置类型无效");
    wstring s(size / sizeof(wchar_t), 0);
    memcpy(s.data(), raw.data(), size);
    while (!s.empty() && !s.back())
        s.pop_back();
    std::replace(s.begin(), s.end(), L'\0', L';');
    return text(s);
}
string readKey(const wstring &path, const wstring &key, string fallback) {
    return readValue(HKEY_CURRENT_USER, path.c_str(), key).value_or(std::move(fallback));
}
SettingsTransaction::SettingsTransaction()
    : transaction(CreateTransaction(nullptr, nullptr, 0, 0, 0, 0, nullptr)) {
    require(transaction != INVALID_HANDLE_VALUE, "无法开始保存设置");
}
SettingsTransaction::Values SettingsTransaction::open(const wstring &path) const {
    HKEY h = nullptr;
    require(RegCreateKeyTransactedW(HKEY_CURRENT_USER, path.c_str(), 0, nullptr, 0,
                                    KEY_QUERY_VALUE | KEY_SET_VALUE, nullptr, &h, nullptr, transaction,
                                    nullptr) == ERROR_SUCCESS,
            "无法打开设置");
    return Values(h);
}
void SettingsTransaction::commit() const {
    require(CommitTransaction(transaction) != FALSE, "保存设置失败，已保留原有设置");
}
std::optional<string> SettingsTransaction::Values::read(const wstring &key, DWORD types) const {
    return readValue(handle, nullptr, key, types);
}
void SettingsTransaction::Values::write(const wstring &key, const string &v, DWORD type) const {
    auto s = type == REG_SZ ? wide(v) : wstring();
    auto err =
        type == REG_SZ
            ? RegSetValueExW(handle, key.c_str(), 0, type, (BYTE *)s.c_str(), DWORD((s.size() + 1) * 2))
            : RegSetValueExW(handle, key.c_str(), 0, type, (BYTE *)v.data(), DWORD(v.size()));
    require(!err, "无法写入设置");
}
void SettingsTransaction::Values::erase(const wstring &key) const {
    auto e = RegDeleteValueW(handle, key.c_str());
    require(e == ERROR_SUCCESS || e == ERROR_FILE_NOT_FOUND, "无法删除设置");
}
void writeKey(const wstring &path, const wstring &key, const string &v, DWORD type) {
    SettingsTransaction update;
    update.open(path).write(key, v, type);
    update.commit();
}
void eraseKey(const wstring &path, const wstring &key) {
    auto e = RegDeleteKeyValueW(HKEY_CURRENT_USER, path.c_str(), key.c_str());
    require(e == 0 || e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND, "无法删除设置");
}
static bool proxyEnabled() {
    // WinINet's per-connection flags cover manual, PAC and auto-detect modes.
    INTERNET_PER_CONN_OPTIONW option{};
    INTERNET_PER_CONN_OPTION_LISTW list{};
    list.dwSize = sizeof list;
    list.dwOptionCount = 1;
    list.pOptions = &option;
    for (DWORD type : {INTERNET_PER_CONN_FLAGS_UI, INTERNET_PER_CONN_FLAGS}) {
        option.dwOption = type;
        DWORD size = sizeof list;
        if (InternetQueryOptionW(nullptr, INTERNET_OPTION_PER_CONNECTION_OPTION, &list, &size))
            return option.Value.dwValue &
                   (PROXY_TYPE_PROXY | PROXY_TYPE_AUTO_PROXY_URL | PROXY_TYPE_AUTO_DETECT);
    }
    throw std::runtime_error("无法读取系统代理模式");
}
void SystemProxy::apply(const Strings &rules) {
    const wstring internet = LR"(Software\Microsoft\Windows\CurrentVersion\Internet Settings)",
                  journal = settings + L"\\proxy";
    bool enabled = !rules.empty() && proxyEnabled();
    if (enabled || !readKey(journal, L"added").empty()) {
        SettingsTransaction update;
        auto system = update.open(internet);
        auto record = update.open(journal);
        ProxyOverrides before{system.read(L"ProxyOverride"), record.read(L"added").value_or(""),
                              record.read(L"existed") == "true"};
        auto after = before.reconcile(rules, enabled);
        if (before != after) {
            // Keep the value and its ownership journal in the same commit.
            // A failed update must not record unrelated user entries as ours.
            if (after.value != before.value) {
                if (after.value) {
                    require(wide(*after.value).size() < 512 * 1024, "代理例外过多，已保留原有设置");
                    system.write(L"ProxyOverride", *after.value);
                } else
                    system.erase(L"ProxyOverride");
            }
            if (after.added.empty()) {
                record.erase(L"added");
                record.erase(L"existed");
            } else {
                record.write(L"added", after.added);
                record.write(L"existed", after.existed ? "true" : "false");
            }
            update.commit();
            refreshPending |= after.value != before.value;
        }
    }
    if (refreshPending) {
        require(InternetSetOptionW(nullptr, INTERNET_OPTION_SETTINGS_CHANGED, nullptr, 0) &&
                    InternetSetOptionW(nullptr, INTERNET_OPTION_REFRESH, nullptr, 0),
                "系统代理设置待刷新");
        refreshPending = false;
    }
}
