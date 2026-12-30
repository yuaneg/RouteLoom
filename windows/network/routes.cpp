#include "service/platform.h"
#include "routes.h"

#include <winsock2.h>
#include <windows.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <icmpapi.h>

ExitPath bestPath(Ip ip) {
    SOCKADDR_INET dest{}, source{};
    dest.Ipv4 = endpoint(ip, 0);
    MIB_IPFORWARD_ROW2 row{};
    if (GetBestRoute2(nullptr, 0, nullptr, &dest, 0, &row, &source))
        return {};
    return {int(row.InterfaceIndex), row.DestinationPrefix.PrefixLength};
}
int bestInterface(Ip ip) { return bestPath(ip).index; }

static bool isTunnel(const MIB_IF_ROW2 &row, const string &description) {
    return !row.InterfaceAndOperStatusFlags.HardwareInterface &&
           (row.Type == IF_TYPE_TUNNEL || row.Type == IF_TYPE_PPP || has(description, "tun") ||
            has(description, "openvpn") || has(description, "ovpn") || has(description, "tap-windows"));
}

bool tunnelInterface(int index) {
    MIB_IF_ROW2 row{};
    row.InterfaceIndex = index;
    return index > 0 && GetIfEntry2(&row) == NO_ERROR &&
           isTunnel(row, lower(text(row.Description) + " " + text(row.Alias)));
}

int localInterface(const Ip &address) {
    if (!address)
        return 0;
    MIB_UNICASTIPADDRESS_TABLE *table = nullptr;
    if (GetUnicastIpAddressTable(AF_INET, &table))
        return 0;
    int index = 0;
    for (ULONG i = 0; i < table->NumEntries; i++)
        // A disconnected TAP can retain a deprecated DHCP lease for months.
        // Never resolve a new tunnel to that stale copy of the same address.
        if (table->Table[i].DadState == IpDadStatePreferred &&
            ntohl(table->Table[i].Address.Ipv4.sin_addr.s_addr) == address)
            index = table->Table[i].InterfaceIndex;
    FreeMibTable(table);
    return index;
}

vector<SystemRoute> routeTable(const Ip &local) {
    vector<SystemRoute> result;

    int index = localInterface(local);
    std::set<int> live, vpn, virtualLinks;
    MIB_IF_TABLE2 *adapters = nullptr;
    if (GetIfTable2(&adapters))
        return {};
    for (ULONG i = 0; i < adapters->NumEntries; i++) {
        auto &row = adapters->Table[i];
        if (row.OperStatus != IfOperStatusUp)
            continue;
        live.insert(row.InterfaceIndex);
        auto d = lower(text(row.Description) + " " + text(row.Alias));
        if (has(d, "openvpn") || has(d, "ovpn") || has(d, "tap-windows"))
            vpn.insert(row.InterfaceIndex);
        if (isTunnel(row, d))
            virtualLinks.insert(row.InterfaceIndex);
    }
    FreeMibTable(adapters);
    if (!index)
        return {};
    PMIB_IPFORWARD_TABLE2 table = nullptr;
    if (GetIpForwardTable2(AF_INET, &table) != NO_ERROR)
        return {};
    for (ULONG i = 0; i < table->NumEntries; ++i) {
        const auto &entry = table->Table[i];
        if (!live.contains(entry.InterfaceIndex))
            continue;
        const auto &d = entry.DestinationPrefix;
        // Keep default routes for Fake-IP ownership checks. Prefix::contains
        // intentionally ignores /0 for regular grant and repair decisions.
        result.push_back(SystemRoute{{ntohl(d.Prefix.Ipv4.sin_addr.s_addr), d.PrefixLength},
                                     int(entry.InterfaceIndex) == index,
                                     entry.NextHop.Ipv4.sin_addr.s_addr == 0 &&
                                         !virtualLinks.contains(int(entry.InterfaceIndex)),
                                     vpn.contains(int(entry.InterfaceIndex)), int(entry.InterfaceIndex)});
    }
    FreeMibTable(table);

    return result;
}

int gatewayEcho(Ip local, Ip gateway, int index) {

    if (!index || !privateAddress(gateway) || gateway == local || bestInterface(gateway) != index ||
        localInterface(Ip(local)) != index)
        return -1;
    HANDLE handle = IcmpCreateFile();
    if (handle == INVALID_HANDLE_VALUE)
        return -1;
    char payload[] = "RouteLoom";
    alignas(ICMP_ECHO_REPLY) char output[sizeof(ICMP_ECHO_REPLY) + sizeof(payload) + 16]{};
    DWORD count = IcmpSendEcho2Ex(handle, nullptr, nullptr, nullptr, htonl(local), htonl(gateway), payload,
                                  sizeof(payload), nullptr, output, sizeof(output), 2000);
    auto code = GetLastError();
    IcmpCloseHandle(handle);
    if (!count)
        return code == IP_REQ_TIMED_OUT ? 0 : -1;
    auto reply = reinterpret_cast<const ICMP_ECHO_REPLY *>(output);
    return reply->Address == htonl(gateway) && reply->Status == IP_SUCCESS ? 1 : -1;
}
