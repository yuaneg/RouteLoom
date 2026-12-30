#include "dns.h"
#include "service/profile.h"

#include <winsock2.h>
#include <windows.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <netioapi.h>

// Only use DNS servers advertised on up interfaces. Never send a query to
// the loopback relay itself or pick the VPN's own virtual adapter as primary.
DnsSources systemResolvers() {
    DnsSources sources;

    ULONG size = 16384;
    string bytes;
    ULONG rc = ERROR_BUFFER_OVERFLOW;
    const ULONG flags = GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
    for (int attempt = 0; attempt < 3 && rc == ERROR_BUFFER_OVERFLOW && size < 4000000; ++attempt) {
        bytes.resize(size);
        rc = GetAdaptersAddresses(AF_INET, flags, nullptr,
                                  reinterpret_cast<IP_ADAPTER_ADDRESSES *>(bytes.data()), &size);
    }
    if (rc != NO_ERROR)
        return {};
    ULONG primaryMetric = ULONG_MAX, tunnelMetric = ULONG_MAX;
    DnsLine primary, tunnel;
    for (auto item = reinterpret_cast<IP_ADAPTER_ADDRESSES *>(bytes.data()); item; item = item->Next) {
        if (item->OperStatus != IfOperStatusUp || !item->IfIndex || item->IfType == IF_TYPE_SOFTWARE_LOOPBACK)
            continue;
        auto description = lower(text(item->Description));
        if (has(description, "openvpn") || has(description, "ovpn-dco") ||
            description.starts_with("tap-windows"))
            continue;
        MIB_IF_ROW2 row{};
        row.InterfaceIndex = item->IfIndex;
        bool physical = GetIfEntry2(&row) == NO_ERROR && row.InterfaceAndOperStatusFlags.HardwareInterface;
        DnsLine source;
        source.tunnel = item->IfType == IF_TYPE_TUNNEL || item->IfType == IF_TYPE_PPP ||
                        (!physical && (!item->FirstGatewayAddress || has(description, "tun")));
        source.index = int(item->IfIndex);
        source.id = "system:" + to_string(source.index);
        auto ipv4 = [](const SOCKET_ADDRESS &s) {
            return s.lpSockaddr && s.lpSockaddr->sa_family == AF_INET
                       ? ntohl(reinterpret_cast<sockaddr_in *>(s.lpSockaddr)->sin_addr.s_addr)
                       : 0ul;
        };
        for (auto p = item->FirstUnicastAddress; p; p = p->Next) {
            auto ip = ipv4(p->Address);
            if (ip && (ip >> 24) != 127 && p->DadState == IpDadStatePreferred) {
                source.local = ip;
                break;
            }
        }
        if (source.local == 0)
            continue;
        for (auto dns = item->FirstDnsServerAddress; dns && source.servers.size() < 3; dns = dns->Next) {
            auto ip = ipv4(dns->Address);
            if (ip && (ip >> 24) != 127 && (ip >> 24) < 224)
                source.servers.push_back(ip);
        }
        if (source.tunnel) {
            if (sources.size() < 8)
                sources.push_back(source);
            if (!source.servers.empty() && item->Ipv4Metric < tunnelMetric &&
                bestInterface(source.servers.front()) == source.index) {
                tunnelMetric = item->Ipv4Metric;
                tunnel = source;
            }
        } else if (!source.servers.empty() && item->FirstGatewayAddress && item->Ipv4Metric < primaryMetric) {
            primaryMetric = item->Ipv4Metric;
            primary = source;
        }
    }
    // Follow the actual system DNS route, not a public IP that might
    // have its own unrelated /32. A tunnel without DNS can carry it too.
    if (!primary.servers.empty()) {
        auto server = primary.servers.front();
        auto index = bestInterface(server);
        tunnel = {};
        auto found = std::find_if(sources.begin(), sources.end(), [&](auto &s) { return s.index == index; });
        if (found != sources.end()) {
            tunnel = *found;
            if (tunnel.servers.empty())
                tunnel.servers.push_back(server);
            tunnel.egress = true;
        }
    } else if (tunnel.index)
        tunnel.egress = true;
    std::erase_if(sources, [&](auto &s) { return s.servers.empty() || s.index == tunnel.index; });
    if (!primary.servers.empty())
        sources.insert(sources.begin(), primary);
    if (tunnel.egress)
        sources.insert(sources.begin(), tunnel);

    return sources;
}
void DnsLine::extendRoutes(Ip gateway) {
    if (!full && only.empty() && domains.empty())
        return;
    for (Ip server : servers) {
        if (server == local || server == gateway ||
            std::any_of(routes.begin(), routes.end(), [&](auto r) { return r.contains(server); }))
            continue;
        if (auto host = parseRoute("route " + ipText(server)); host && routes.size() < 128)
            routes.push_back(*host);
    }
}
DnsLine DnsLine::reachable(const vector<Prefix> &effective, Ip gateway) const {
    auto line = *this;
    line.routes = effective;
    std::erase_if(line.servers, [&](Ip ip) {
        return ip != gateway && std::none_of(effective.begin(), effective.end(),
                                             [&](Prefix r) { return r.contains(ip); });
    });
    // Retain user pins even without a usable upstream: never leak their requests.
    if (line.servers.empty()) {
        line.domains.clear();
        line.full = false;
    }
    return line;
}
void DnsLine::observe(string option) {
    auto v = split(option);
    auto kind = at(v, 1);
    size_t first = 2;
    if (at(v, 0) == "dns") {
        if (kind == "server") {
            kind = at(v, 3);
            first = 4;
        } else if (kind != "search-domains")
            return;
    } else if (at(v, 0) != "dhcp-option")
        return;
    if (kind == "DNSMODE") {
        full = lower(at(v, 2)) == "full";
        return;
    }
    for (size_t i = first; i < v.size(); i++) {
        if (kind == "DNS" || kind == "address") {
            auto r = parseRoute("route " + v[i]);
            if (r && r->length == 32 && servers.size() < 3 &&
                std::find(servers.begin(), servers.end(), r->base) == servers.end())
                servers.push_back(r->base);
        } else if (kind == "DOMAIN" || kind == "DOMAIN-SEARCH" || kind == "ADAPTER_DOMAIN_SUFFIX" ||
                   kind == "resolve-domains" || kind == "search-domains") {
            // A pushed search suffix can be a single label. Only user-entered
            // rules and automatic proxy exceptions require a full domain.
            auto d = lower(v[i]);
            while (d.ends_with('.'))
                d.pop_back();
            if (domains.size() < 16 && validDomain(d) &&
                std::find(domains.begin(), domains.end(), d) == domains.end())
                domains.push_back(std::move(d));
        }
    }
}
int DnsLine::scope(const string &name) const {
    int score = 0;
    auto check = [&](auto &list, int priority) {
        for (auto &d : list)
            if (name == d || name.ends_with("." + d))
                score = std::max(score, priority + int(d.size()));
    };
    check(only, 256);
    check(domains, 0);
    return score;
}
