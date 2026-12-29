#include "dns.h"
#include "service/profile.h"
#ifdef Q_OS_WIN
#include <winsock2.h>
#include <windows.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <netioapi.h>
#endif

bool validDnsDomain(const QString &domain) {
    static const QRegularExpression pattern(
        R"(^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$)");
    return domain.size() <= 253 && pattern.match(domain).hasMatch();
}

QStringList dnsDomains(const QString &value) {
    auto entries = value.toLower().split(QRegularExpression("[,\\s]+"), Qt::SkipEmptyParts);
    for (auto &entry : entries) if (entry.endsWith('.')) entry.chop(1);
    entries.removeDuplicates();
    return entries;
}

void DnsLine::observe(QByteArray option) {
    auto words = option.simplified().split(' ');
    auto kind = words.value(1);
    int first = 2;
    if (words.value(0) == "dns") {
        if (kind == "server") {
            kind = words.value(3);
            first = 4;
        } else if (kind != "search-domains") return;
    } else if (words.value(0) != "dhcp-option") return;
    if (kind == "DNSMODE") {
        full = words.value(2).toLower() == "full";
        return;
    }
    for (int i = first; i < words.size(); ++i) {
        if (kind == "DNS" || kind == "address") {
            quint32 ip;
            if (servers.size() >= 3 || route_prefix("route " + words[i], &ip) != 32) continue;
            if (!servers.contains(QHostAddress(ip))) servers << QHostAddress(ip);
        } else if (kind == "DOMAIN" || kind == "DOMAIN-SEARCH" || kind == "ADAPTER_DOMAIN_SUFFIX"
                   || kind == "resolve-domains" || kind == "search-domains") {
            for (const auto &suffix : dnsDomains(QString::fromLatin1(words[i]))) {
                if (validDnsDomain(suffix) && !domains.contains(suffix) && domains.size() < 16)
                    domains << suffix;
            }
        }
    }
}

int DnsLine::scope(const QString &name) const {
    int best = 0;
    auto match = [&](const QStringList &suffixes, int priority) {
        for (const auto &suffix : suffixes)
            if (name == suffix || name.endsWith("." + suffix))
                best = qMax(best, priority + int(suffix.size()));
    };
    // Explicit user rules outrank even longer server-provided suffixes.
    match(only, 256);
    match(domains, 0);
    return best;
}

Prefix fakeCandidate(quint32 ip, quint32 second) {
    if (!ip || !second || ip == second) return {};
    quint32 accepted = 0;
    bool benchmark = (ip & 0xfffe0000u) == 0xc6120000u;
    if (!benchmark && route_prefix("route " + QHostAddress(ip).toString().toLatin1(), &accepted) != 32)
        return {};
    Prefix pool = benchmark ? Prefix{0xc6120000u, 15} : Prefix{ip & 0xffffff00u, 24};
    return pool.contains(second) ? pool : Prefix{};
}

Prefix fakePool(const QList<quint32> &answers) {
    if (answers.size() < 4) return {};
    auto pool = fakeCandidate(answers[0], answers[1]);
    if (!pool.length) return {};
    QSet<quint32> distinct;
    for (auto address : answers) if (address && pool.contains(address)) distinct.insert(address);
    return distinct.size() >= 4 ? pool : Prefix{};
}

// Only use DNS servers advertised on up interfaces. Never send a query to
// the loopback relay itself or pick the VPN's own virtual adapter as primary.
DnsSources systemResolvers() {
    DnsSources sources;
#ifdef Q_OS_WIN
    ULONG size = 16384;
    QByteArray bytes;
    ULONG rc = ERROR_BUFFER_OVERFLOW;
    const ULONG flags = GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
    for (int attempt = 0; attempt < 3 && rc == ERROR_BUFFER_OVERFLOW && size < 4000000; ++attempt) {
        bytes.resize(size);
        rc = GetAdaptersAddresses(AF_INET, flags, nullptr,
              reinterpret_cast<IP_ADAPTER_ADDRESSES *>(bytes.data()), &size);
    }
    if (rc != NO_ERROR) return {};
    ULONG primaryMetric = ULONG_MAX, tunnelMetric = ULONG_MAX;
    DnsLine primary, tunnel;
    for (auto item = reinterpret_cast<IP_ADAPTER_ADDRESSES *>(bytes.data()); item; item = item->Next) {
        if (item->OperStatus != IfOperStatusUp || !item->IfIndex || item->IfType == IF_TYPE_SOFTWARE_LOOPBACK)
            continue;
        auto description = QString::fromWCharArray(item->Description).toLower();
        if (description.contains("openvpn") || description.contains("ovpn-dco") ||
            description.startsWith("tap-windows")) continue;
        MIB_IF_ROW2 row{};
        row.InterfaceIndex = item->IfIndex;
        bool physical = GetIfEntry2(&row) == NO_ERROR && row.InterfaceAndOperStatusFlags.HardwareInterface;
        DnsLine source;
        source.tunnel = item->IfType == IF_TYPE_TUNNEL || item->IfType == IF_TYPE_PPP ||
            (!physical && (!item->FirstGatewayAddress || description.contains("tun")));
        source.index = int(item->IfIndex);
        source.id = "system:" + QString::number(source.index);
        auto ipv4 = [](const SOCKET_ADDRESS &s) {
            return s.lpSockaddr && s.lpSockaddr->sa_family == AF_INET
                ? ntohl(reinterpret_cast<sockaddr_in *>(s.lpSockaddr)->sin_addr.s_addr) : 0ul;
        };
        for (auto p = item->FirstUnicastAddress; p; p = p->Next) {
            auto ip = ipv4(p->Address);
            if (ip && (ip >> 24) != 127 && p->DadState == IpDadStatePreferred) {
                source.local = QHostAddress(quint32(ip));
                break;
            }
        }
        if (source.local.isNull()) continue;
        for (auto dns = item->FirstDnsServerAddress; dns && source.servers.size() < 3; dns = dns->Next) {
            auto ip = ipv4(dns->Address);
            if (ip && (ip >> 24) != 127 && (ip >> 24) < 224) source.servers << QHostAddress(quint32(ip));
        }
        if (source.servers.isEmpty()) continue;
        auto &metric = source.tunnel ? tunnelMetric : primaryMetric;
        if (item->Ipv4Metric >= metric) continue;
        if (!source.tunnel && !item->FirstGatewayAddress) continue;
        if (source.tunnel) {
            // A split-only virtual adapter is not a general DNS exit.
            if (bestInterface(0x01010101) != source.index && bestInterface(0xd0000001) != source.index)
                continue;
        }
        metric = item->Ipv4Metric;
        (source.tunnel ? tunnel : primary) = source;
    }
    if (!tunnel.servers.isEmpty()) sources << tunnel;
    if (!primary.servers.isEmpty()) sources << primary;
#endif
    return sources;
}
