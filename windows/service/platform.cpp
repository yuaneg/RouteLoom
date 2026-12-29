#include "platform.h"
#include "engine.h"
#include "profile.h"
#ifdef Q_OS_WIN
#include <winsock2.h>
#include <windows.h>
#include <iphlpapi.h>
#include <wincrypt.h>
#include <winsvc.h>

struct Handle {
    HANDLE value;
    ~Handle() { if (value && value != INVALID_HANDLE_VALUE) CloseHandle(value); }
};

QByteArray protect(const QByteArray &input, bool encrypt) {
    if (input.isEmpty()) return {};
    DATA_BLOB in{DWORD(input.size()), reinterpret_cast<BYTE *>(const_cast<char *>(input.data()))}, out{};
    const DWORD flags = CRYPTPROTECT_UI_FORBIDDEN;
    BOOL ok = encrypt ? CryptProtectData(&in, L"RouteLoom", nullptr, nullptr, nullptr, flags, &out)
                      : CryptUnprotectData(&in, nullptr, nullptr, nullptr, nullptr, flags, &out);
    if (!ok) return {};
    QByteArray bytes(reinterpret_cast<char *>(out.pbData), out.cbData);
    SecureZeroMemory(out.pbData, out.cbData);
    LocalFree(out.pbData);
    return bytes;
}

static bool serviceOwnsPipe(HANDLE pipe, const OpenVpn::Endpoint &endpoint) {
    ULONG pid = 0;
    if (!GetNamedPipeServerProcessId(pipe, &pid)) return false;
    auto scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return false;
    auto svc = OpenServiceW(scm, endpoint.service, SERVICE_QUERY_STATUS);
    CloseServiceHandle(scm);
    if (!svc) return false;
    SERVICE_STATUS_PROCESS state{};
    DWORD bytes = 0;
    bool trusted = QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, reinterpret_cast<BYTE *>(&state),
                                        sizeof(state), &bytes) && state.dwCurrentState == SERVICE_RUNNING && state.dwProcessId == pid;
    CloseServiceHandle(svc);
    return trusted;
}

static DWORD transfer(HANDLE pipe, void *buffer, DWORD size, bool writing) {
    Handle event{CreateEventW(nullptr, TRUE, FALSE, nullptr)};
    if (!event.value) return 0;
    OVERLAPPED operation{};
    operation.hEvent = event.value;
    DWORD count = 0;
    BOOL ok = writing ? WriteFile(pipe, buffer, size, &count, &operation)
                      : ReadFile(pipe, buffer, size, &count, &operation);
    if (ok) return count;
    if (GetLastError() != ERROR_IO_PENDING) return 0;
    if (WaitForSingleObject(event.value, 8000) != WAIT_OBJECT_0) {
        CancelIoEx(pipe, &operation);
        GetOverlappedResult(pipe, &operation, &count, TRUE);
        return 0;
    }
    return GetOverlappedResult(pipe, &operation, &count, FALSE) ? count : 0;
}

Launch startEngine(QString path, quint16 port, QByteArray token) {
    // Prefer our isolated instance. Never hand credentials to an unauthenticated
    // pipe or silently switch engines if the selected service fails.
    auto scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return {0, "无法访问 Windows 服务管理器"};
    auto owned = OpenServiceW(scm, OpenVpn::local.service, SERVICE_QUERY_STATUS);
    auto error = owned ? ERROR_SUCCESS : GetLastError();
    if (owned) CloseServiceHandle(owned);
    CloseServiceHandle(scm);
    if (error != ERROR_SUCCESS && error != ERROR_SERVICE_DOES_NOT_EXIST)
        return {0, QString("无法检查专用服务（代码 %1）").arg(error)};
    const auto &endpoint = error == ERROR_SUCCESS ? OpenVpn::local : OpenVpn::system;
    Handle pipe{INVALID_HANDLE_VALUE};
    for (int i = 0; i < 20; ++i) {
        pipe.value = CreateFileW(endpoint.pipe, GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                                  FILE_FLAG_OVERLAPPED, nullptr);
        if (pipe.value != INVALID_HANDLE_VALUE) break;
        error = GetLastError();
        if (error != ERROR_PIPE_BUSY && error != ERROR_FILE_NOT_FOUND) break;
        Sleep(150);
    }
    if (pipe.value == INVALID_HANDLE_VALUE)
        return {0, QString("无法连接 %1（代码 %2），请检查服务或重新运行安装程序")
                       .arg(QString::fromWCharArray(endpoint.service)).arg(error)};
    DWORD mode = PIPE_READMODE_MESSAGE;
    if (!serviceOwnsPipe(pipe.value, endpoint)) return {0, "OpenVPN 服务身份校验失败"};
    if (!SetNamedPipeHandleState(pipe.value, &mode, nullptr, nullptr))
        return {0, "无法设置 OpenVPN 管道的消息模式"};
    QFileInfo config(path);
    QString args = QString("--config \"%1\" --management 127.0.0.1 %2 stdin "
                           "--management-client --management-hold --management-query-passwords")
                       .arg(config.fileName()).arg(port);
    QString message = QDir::toNativeSeparators(config.absolutePath()) + QChar(0)
                    + args + QChar(0) + QString::fromLatin1(token) + '\n' + QChar(0);
    const auto bytes = DWORD(message.size() * sizeof(wchar_t));
    bool ok = bytes <= 4096 && transfer(pipe.value, message.data(), bytes, true) == bytes;
    message.fill(QChar(0));
    if (!ok) return {0, "向 OpenVPN 服务发送启动请求失败"};
    wchar_t reply[4096]{};
    DWORD received = transfer(pipe.value, reply, sizeof(reply), false);
    auto fields = QString::fromWCharArray(reply, received / 2).split('\n');
    if (fields.size() >= 3 && fields[0] == "0x00000000" && fields[1].toUInt(nullptr, 16))
        return {fields[1].toUInt(nullptr, 16), {}};
    return {0, "服务拒绝启动，请检查 OpenVPN Administrators 组和配置。错误码 " + fields.value(0).left(10)};
}

bool ownsConnection(quint32 pid, quint16 source, quint16 destination) {
    DWORD bytes = 0;
    GetExtendedTcpTable(nullptr, &bytes, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
    if (!bytes) return false;
    QByteArray data(bytes, 0);
    auto table = reinterpret_cast<MIB_TCPTABLE_OWNER_PID *>(data.data());
    if (GetExtendedTcpTable(table, &bytes, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0)) return false;
    for (DWORD i = 0; i < table->dwNumEntries; ++i) {
        const auto &row = table->table[i];
        if (row.dwOwningPid == pid && row.dwLocalAddr == htonl(INADDR_LOOPBACK)
            && row.dwRemoteAddr == row.dwLocalAddr && ntohs(USHORT(row.dwLocalPort)) == source
            && ntohs(USHORT(row.dwRemotePort)) == destination && row.dwState == MIB_TCP_STATE_ESTAB)
            return true;
    }
    return false;
}
#else
QByteArray protect(const QByteArray &, bool) { return {}; }
Launch startEngine(QString, quint16, QByteArray) { return {0, "需要 Windows 11"}; }
bool ownsConnection(quint32, quint16, quint16) { return false; }
#endif

#ifdef Q_OS_WIN
#include <wininet.h>
#endif

void applyBypass(QStringList desired) {
#ifdef Q_OS_WIN
    QSettings internet("HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings",
                       QSettings::NativeFormat);
    QSettings journal;
    const auto key = QStringLiteral("ProxyOverride");
    const auto old = internet.value(key).toString();
    QStringList values = old.split(';', Qt::SkipEmptyParts);
    const QStringList added = journal.value("proxy/added").toStringList();
    for (const auto &domain : added) values.removeOne(domain);
    QStringList owned;
    for (auto d : desired) {
        d = d.trimmed();
        if (!d.isEmpty() && !values.contains(d, Qt::CaseInsensitive)) {
            values.append(d);
            owned.append(d);
        }
    }
    if (owned == added && old == values.join(';')) return;
    if (added.isEmpty() && owned.isEmpty()) return;
    if (added.isEmpty()) journal.setValue("proxy/existed", internet.contains(key));
    journal.setValue("proxy/added", owned);
    journal.sync();
    if (journal.status() != QSettings::NoError) return;
    if (values.isEmpty() && !journal.value("proxy/existed").toBool()) internet.remove(key);
    else internet.setValue(key, values.join(';'));
    internet.sync();
    InternetSetOptionW(nullptr, INTERNET_OPTION_SETTINGS_CHANGED, nullptr, 0);
    InternetSetOptionW(nullptr, INTERNET_OPTION_REFRESH, nullptr, 0);
#else
    Q_UNUSED(desired);
#endif
}

#ifdef Q_OS_WIN
#include <shellapi.h>
#include <shlobj.h>
#endif
bool addAdapter() {
#ifdef Q_OS_WIN
    PWSTR root = nullptr;
    if (FAILED(SHGetKnownFolderPath(FOLDERID_ProgramFiles, 0, nullptr, &root))) return false;
    auto path = QString::fromWCharArray(root) + QString::fromWCharArray(OpenVpn::engineDir) + "\\bin\\tapctl.exe";
    CoTaskMemFree(root);
    if (!QFileInfo::exists(path)) return false;
    auto result = ShellExecuteW(nullptr, L"runas", path.toStdWString().c_str(),
                                L"create --hwid ovpn-dco", nullptr, SW_SHOWNORMAL);
    return reinterpret_cast<INT_PTR>(result) > 32;
#else
    return false;
#endif
}
