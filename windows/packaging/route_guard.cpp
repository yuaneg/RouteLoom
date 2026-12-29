// Short-lived, elevated companion for the signed-in user's RouteLoom client.
// No profile parsing, DNS, filesystem commands, registry edits or persistent routes.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <shlobj.h>
#include <shellapi.h>
#include <algorithm>
#include <string>
#include <vector>
#include "../network/lease.h"

using RouteLease::Request;
constexpr DWORD seconds = 30;
constexpr DWORD metric = 43;

struct Handle {
    HANDLE value;
    ~Handle() { if (value && value != INVALID_HANDLE_VALUE) CloseHandle(value); }
};

struct Entry {
    Request request;
    MIB_IPFORWARD_ROW2 route{};
    bool matches(const MIB_IPFORWARD_ROW2 &row) const {
        return row.InterfaceLuid.Value == route.InterfaceLuid.Value
            && row.DestinationPrefix.PrefixLength == request.prefix
            && row.DestinationPrefix.Prefix.Ipv4.sin_addr.s_addr == htonl(request.target)
            && row.NextHop.Ipv4.sin_addr.s_addr == route.NextHop.Ipv4.sin_addr.s_addr
            && row.Protocol == MIB_IPPROTO_NETMGMT && row.Metric == metric
            && row.ValidLifetime <= seconds;
    }
    void release() const {
        auto check = route;
        if (GetIpForwardEntry2(&check) == NO_ERROR && matches(check)) DeleteIpForwardEntry2(&check);
    }
};

static bool openvpn(const MIB_IF_ROW2 &row) {
    return wcsstr(row.Description, L"OpenVPN Data Channel Offload") ||
           wcsstr(row.Description, L"TAP-Windows Adapter");
}

// Obtain the gateway and interface from a live OpenVPN network route. Never
// accept a user-provided gateway or use a DNS answer as an authorization.
static DWORD apply(Entry &entry, bool renew) {
    auto &r = entry.request;
    if (!r.allowed()) return ERROR_INVALID_PARAMETER;
    MIB_IF_ROW2 iface{};
    iface.InterfaceIndex = r.index;
    if (GetIfEntry2(&iface) != NO_ERROR || iface.OperStatus != IfOperStatusUp || !openvpn(iface))
        return ERROR_NOT_CONNECTED;
    MIB_UNICASTIPADDRESS_ROW ip{};
    ip.InterfaceLuid = iface.InterfaceLuid;
    ip.Address.Ipv4.sin_family = AF_INET;
    ip.Address.Ipv4.sin_addr.s_addr = htonl(r.local);
    if (GetUnicastIpAddressEntry(&ip) != NO_ERROR || ip.DadState != IpDadStatePreferred)
        return ERROR_NOT_CONNECTED;
    MIB_IPFORWARD_TABLE2 *table = nullptr;
    DWORD error = GetIpForwardTable2(AF_INET, &table);
    if (error) return error;
    bool grant = false, needed = false, blocked = false, ours = false;
    SOCKADDR_INET gateway{};
    for (ULONG i = 0; i < table->NumEntries; ++i) {
        auto &row = table->Table[i];
        const auto len = row.DestinationPrefix.PrefixLength;
        if (!len || len > 32) continue;
        auto base = ntohl(row.DestinationPrefix.Prefix.Ipv4.sin_addr.s_addr);
        if ((base ^ r.target) >> (32 - std::min<unsigned>(len, r.prefix))) continue;
        if (row.InterfaceLuid.Value == iface.InterfaceLuid.Value) {
            if (len == r.bits && base == r.network && row.Protocol == MIB_IPPROTO_NETMGMT) {
                grant = true;
                gateway = row.NextHop;
            }
            if (len == r.prefix) {
                if (renew && entry.matches(row)) ours = true;
                else blocked = true;
            }
            continue;
        }
        // Preserve existing host routes, physical on-link networks and routes
        // belonging to another OpenVPN connection.
        if (len >= r.prefix) { blocked = true; break; }
        MIB_IF_ROW2 other{};
        other.InterfaceLuid = row.InterfaceLuid;
        if (GetIfEntry2(&other) != NO_ERROR || openvpn(other)
            || (other.InterfaceAndOperStatusFlags.HardwareInterface && !row.NextHop.Ipv4.sin_addr.s_addr)) {
            blocked = true;
            break;
        }
        if (len >= r.bits) needed = true;
    }
    FreeMibTable(table);
    if (!grant || blocked || !needed) return ERROR_NOT_FOUND;
    auto &row = entry.route;
    if (renew) {
        if (!ours || row.NextHop.Ipv4.sin_addr.s_addr != gateway.Ipv4.sin_addr.s_addr)
            return ERROR_NOT_FOUND;
    } else {
        InitializeIpForwardEntry(&row);
        row.InterfaceLuid = iface.InterfaceLuid;
        row.DestinationPrefix.Prefix.Ipv4.sin_family = AF_INET;
        row.DestinationPrefix.Prefix.Ipv4.sin_addr.s_addr = htonl(r.target);
        row.DestinationPrefix.PrefixLength = static_cast<UINT8>(r.prefix);
        row.SitePrefixLength = 0;
        row.NextHop = gateway;
        row.Metric = metric;
        row.Protocol = static_cast<NL_ROUTE_PROTOCOL>(MIB_IPPROTO_NETMGMT);
    }
    row.ValidLifetime = row.PreferredLifetime = seconds;
    return renew ? SetIpForwardEntry2(&row) : CreateIpForwardEntry2(&row);
}

static int serve(HANDLE pipe, HANDLE client) {
    std::vector<Entry> entries;
    auto next = GetTickCount64() + 10000;
    while (WaitForSingleObject(client, 0) == WAIT_TIMEOUT) {
        if (GetTickCount64() >= next) {
            entries.erase(std::remove_if(entries.begin(), entries.end(), [](Entry &e) {
                if (!apply(e, true)) return false;
                e.release();
                return true;
            }), entries.end());
            next = GetTickCount64() + 10000;
        }
        Request r{};
        DWORD available = 0;
        if (!PeekNamedPipe(pipe, nullptr, 0, nullptr, &available, nullptr)) break;
        if (available < sizeof(r)) { Sleep(40); continue; }
        DWORD count = 0;
        if (!ReadFile(pipe, &r, sizeof(r), &count, nullptr) || count != sizeof(r)) break;
        auto same = [&](const Entry &e) { return r.index == e.request.index && r.local == e.request.local; };
        if (!r.prefix) {
            entries.erase(std::remove_if(entries.begin(), entries.end(), [&](const Entry &e) {
                if (!same(e)) return false;
                e.release();
                return true;
            }), entries.end());
            continue;
        }
        RouteLease::Reply reply{r.index, r.local, 0};
        auto found = std::find_if(entries.begin(), entries.end(), [&](const Entry &e) {
            return same(e) && e.request.target == r.target && e.request.prefix == r.prefix;
        });
        if (found != entries.end()) {
            reply.error = apply(*found, true);
            if (reply.error) {
                found->release();
                entries.erase(found);
                found = entries.end();
            }
        }
        if (found == entries.end()) {
            if (entries.size() >= 1024 || std::count_if(entries.begin(), entries.end(), same) >= 128)
                reply.error = ERROR_TOO_MANY_CMDS;
            else {
                Entry e{r};
                reply.error = apply(e, false);
                if (!reply.error) entries.push_back(e);
            }
        }
        if (!WriteFile(pipe, &reply, sizeof(reply), &count, nullptr) || count != sizeof(reply)) break;
    }
    for (const auto &e : entries) e.release();
    return 0;
}

int wmain(int argc, wchar_t **argv) {
    if (argc != 2 || wcslen(argv[1]) != 32 || wcsspn(argv[1], L"0123456789abcdef") != 32)
        return ERROR_INVALID_PARAMETER;
    auto name = std::wstring(L"\\\\.\\pipe\\") + RouteLease::pipePrefix + argv[1];
    // Do not lend the caller our elevated identity.
    Handle pipe{CreateFileW(name.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                            SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS, nullptr)};
    if (pipe.value == INVALID_HANDLE_VALUE) return ERROR_PIPE_NOT_CONNECTED;
    ULONG pid = 0;
    if (!GetNamedPipeServerProcessId(pipe.value, &pid)) return ERROR_ACCESS_DENIED;
    Handle client{OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, pid)};
    wchar_t actual[MAX_PATH]{};
    DWORD length = MAX_PATH;
    if (!client.value || !QueryFullProcessImageNameW(client.value, 0, actual, &length))
        return ERROR_ACCESS_DENIED;
    PWSTR root = nullptr;
    if (FAILED(SHGetKnownFolderPath(FOLDERID_ProgramFiles, 0, nullptr, &root))) return ERROR_ACCESS_DENIED;
    auto expected = std::wstring(root) + L"\\RouteLoom\\RouteLoom.exe";
    CoTaskMemFree(root);
    if (_wcsicmp(expected.c_str(), actual)) return ERROR_ACCESS_DENIED;
    return serve(pipe.value, client.value);
}
