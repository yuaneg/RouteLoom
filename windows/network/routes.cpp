#include "routes.h"
#ifdef Q_OS_WIN
#include <winsock2.h>
#include <windows.h>
#include <ws2tcpip.h>
#include <netioapi.h>
#include <iphlpapi.h>
#include <icmpapi.h>
#endif

int bestInterface(quint32 ip) {
#ifdef Q_OS_WIN
    DWORD index = 0;
    if (GetBestInterface(htonl(ip), &index) == NO_ERROR) return int(index);
#else
    Q_UNUSED(ip);
#endif
    return 0;
}

int localInterface(const QHostAddress &address) {
    for (const auto &adapter : QNetworkInterface::allInterfaces())
        for (const auto &entry : adapter.addressEntries())
            if (entry.ip() == address) return adapter.index();
    return 0;
}

QByteArray Prefix::directive() const {
    return "route " + QHostAddress(base).toString().toLatin1() + " " +
           QHostAddress(0xffffffffu << (32-length)).toString().toLatin1() + " vpn_gateway\n";
}

// Never override an on-link LAN, another managed tunnel, the transport peer
// or a /32. The optional route guard can only refine a live, granted route.
QList<Prefix> repairs(const QList<Prefix> &grants, const QList<SystemRoute> &table, quint32 peer) {
    QList<Prefix> result;
    if (table.isEmpty()) return result;
    auto add = [&](Prefix p) {
        if (p.contains(peer) || result.size() >= 128) return;
        for (const auto &r : table) {
            auto q = r.prefix;
            if (r.own && q.length == p.length && q.base == p.base) return;
            if (!r.own && (r.local || r.otherVpn || q.length == 32)
                && (q.contains(p.base) || p.contains(q.base))) return;
        }
        for (auto q : result) if (q.length == p.length && q.base == p.base) return;
        result.append(p);
    };
    for (auto grant : grants) {
        add(grant);
        for (const auto &r : table) {
            auto q = r.prefix;
            if (r.own || r.local || r.otherVpn || q.length < grant.length || q.length >= 32
                || !grant.contains(q.base)) continue;
            add({q.base, q.length+1});
            add({q.base | (1u << (31-q.length)), q.length+1});
        }
    }
    return result;
}

QList<SystemRoute> routeTable(const QHostAddress &local) {
    QList<SystemRoute> result;
#ifdef Q_OS_WIN
    int index = 0;
    QSet<int> vpn, virtualLinks;
    for (const auto &adapter : QNetworkInterface::allInterfaces()) {
        for (const auto &entry : adapter.addressEntries())
            if (entry.ip() == local) index = adapter.index();
        MIB_IF_ROW2 row{};
        row.InterfaceIndex = adapter.index();
        if (GetIfEntry2(&row) == NO_ERROR) {
            auto description = QString::fromWCharArray(row.Description);
            if (description.contains("OpenVPN") || description.startsWith("TAP-Windows"))
                vpn.insert(adapter.index());
            if (!row.InterfaceAndOperStatusFlags.HardwareInterface &&
                (row.Type == IF_TYPE_TUNNEL || row.Type == IF_TYPE_PPP
                    || description.contains("tun",Qt::CaseInsensitive))) virtualLinks.insert(adapter.index());
        }
        if (adapter.humanReadableName().contains("OpenVPN", Qt::CaseInsensitive)
            || adapter.humanReadableName().contains("ovpn", Qt::CaseInsensitive))
            vpn.insert(adapter.index());
    }
    if (!index) return {};
    PMIB_IPFORWARD_TABLE2 table = nullptr;
    if (GetIpForwardTable2(AF_INET, &table) != NO_ERROR) return {};
    for (ULONG i = 0; i < table->NumEntries; ++i) {
        const auto &entry = table->Table[i];
        const auto &d = entry.DestinationPrefix;
        if (!d.PrefixLength) continue;
        result.append(SystemRoute{{ntohl(d.Prefix.Ipv4.sin_addr.s_addr), d.PrefixLength},
                      int(entry.InterfaceIndex) == index,
                      entry.NextHop.Ipv4.sin_addr.s_addr == 0 && !virtualLinks.contains(int(entry.InterfaceIndex)),
                      vpn.contains(int(entry.InterfaceIndex))});
    }
    FreeMibTable(table);
#else
    Q_UNUSED(local);
#endif
    return result;
}

bool privateAddress(quint32 ip) {
    return ip >> 24 == 10 || ip >> 20 == 0xac1 || ip >> 16 == 0xc0a8;
}

int gatewayEcho(quint32 local, quint32 gateway, int index) {
#ifdef Q_OS_WIN
    if (!index || !privateAddress(gateway) || gateway == local || bestInterface(gateway) != index
        || localInterface(QHostAddress(local)) != index) return -1;
    HANDLE handle = IcmpCreateFile();
    if (handle == INVALID_HANDLE_VALUE) return -1;
    char payload[] = "RouteLoom";
    alignas(ICMP_ECHO_REPLY) char output[sizeof(ICMP_ECHO_REPLY) + sizeof(payload) + 16]{};
    DWORD count = IcmpSendEcho2Ex(handle, nullptr, nullptr, nullptr, htonl(local), htonl(gateway),
                    payload, sizeof(payload), nullptr, output, sizeof(output), 1500);
    auto code = GetLastError();
    IcmpCloseHandle(handle);
    if (!count) return code == IP_REQ_TIMED_OUT ? 0 : -1;
    auto reply = reinterpret_cast<const ICMP_ECHO_REPLY *>(output);
    return reply->Address == htonl(gateway) && reply->Status == IP_SUCCESS ? 1 : -1;
#else
    Q_UNUSED(local);
    Q_UNUSED(gateway);
    Q_UNUSED(index);
    return -1;
#endif
}
