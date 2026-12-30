#include "dns.h"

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
