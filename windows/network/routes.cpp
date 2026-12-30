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

string Prefix::directive() const {
    return "route " + ipText(base) + " " + ipText(0xffffffffu << (32 - length)) + " vpn_gateway\n";
}
// Never override an on-link LAN, another managed tunnel, the transport peer
// or a /32. The optional route guard can only refine a live, granted route.
vector<Prefix> repairs(const vector<Prefix> &grants, const vector<SystemRoute> &table, Ip peer) {
    vector<Prefix> result;
    if (table.empty())
        return result;
    auto add = [&](Prefix p) {
        if (p.contains(peer) || result.size() >= 128)
            return;
        for (const auto &r : table) {
            auto q = r.prefix;
            if (r.own && q.length == p.length && q.base == p.base)
                return;
            if (!r.own && (r.local || r.otherVpn || q.length == 32) &&
                (q.contains(p.base) || p.contains(q.base)))
                return;
        }
        for (auto q : result)
            if (q.length == p.length && q.base == p.base)
                return;
        result.push_back(p);
    };
    for (auto grant : grants) {
        add(grant);
        for (const auto &r : table) {
            auto q = r.prefix;
            if (r.own || r.local || r.otherVpn || q.length < grant.length || q.length >= 32 ||
                !grant.contains(q.base))
                continue;
            add({q.base, q.length + 1});
            add({q.base | (1u << (31 - q.length)), q.length + 1});
        }
    }
    return result;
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
        if (!row.InterfaceAndOperStatusFlags.HardwareInterface &&
            (row.Type == IF_TYPE_TUNNEL || row.Type == IF_TYPE_PPP || has(d, "tun")))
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

bool privateAddress(Ip ip) { return ip >> 24 == 10 || ip >> 20 == 0xac1 || ip >> 16 == 0xc0a8; }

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
                                  sizeof(payload), nullptr, output, sizeof(output), 1500);
    auto code = GetLastError();
    IcmpCloseHandle(handle);
    if (!count)
        return code == IP_REQ_TIMED_OUT ? 0 : -1;
    auto reply = reinterpret_cast<const ICMP_ECHO_REPLY *>(output);
    return reply->Address == htonl(gateway) && reply->Status == IP_SUCCESS ? 1 : -1;
}
std::optional<Prefix> parseRoute(const string &option) {
    auto parts = split(option);
    if (at(parts, 0) != "route" || at(parts, 3) == "net_gateway")
        return {};
    Ip mask = parts.size() < 3 ? UINT32_MAX : ipv4(parts[2]);
    int bits = std::countl_one(mask);
    if (!bits || mask != (UINT32_MAX << (32 - bits)))
        return {};
    Ip base = ipv4(at(parts, 1)) & mask;
    if ((bits >= 8 && base >> 24 == 10) || (bits >= 12 && base >> 20 == 0xac1) ||
        (bits >= 16 && base >> 16 == 0xc0a8))
        return Prefix{base, bits};
    auto a = base >> 24, b = base >> 16, c = base >> 8;
    if (bits != 32 || !a || a == 127 || a >= 224 || base >> 22 == 0x191 || b == 0xa9fe || c == 0xc00000 ||
        c == 0xc00002 || c == 0xc05863 || base >> 17 == 0x6309 || c == 0xc63364 || c == 0xcb0071)
        return {};
    return Prefix{base, 32};
}
