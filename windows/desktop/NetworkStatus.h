#pragma once
#include "Controls.h"
#include "network/diagnosis.h"

// Resolve on demand only. No traffic to the destination, no query history.
inline vector<Destination> lookupDestinations(const string &host) {
    addrinfo hints{}, *addresses = nullptr;
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host.c_str(), nullptr, &hints, &addresses))
        return {};
    std::unique_ptr<addrinfo, decltype(&freeaddrinfo)> guard(addresses, freeaddrinfo);
    vector<Destination> result;
    std::set<Ip> seen;
    for (auto p = addresses; p && result.size() < 8; p = p->ai_next) {
        if (p->ai_family != AF_INET || p->ai_addrlen < sizeof(sockaddr_in))
            continue;
        auto ip = ntohl(reinterpret_cast<sockaddr_in *>(p->ai_addr)->sin_addr.s_addr);
        if (seen.insert(ip).second)
            result.push_back({ip, bestInterface(ip)});
    }
    return result;
}

inline Expander networkSummary(const string &name, const Snapshot &s) {
    Expander info;
    styleControl(info);
    auto header = stack(3);
    header.Children().Append(label(name, TextRole::strong));
    header.Children().Append(
        label(string(phaseLabel(s.phase)) + " · " + to_string(s.network.routes.size()) + " 条路由",
              TextRole::metric));
    info.Header(header);
    Automation::AutomationProperties::SetName(info, wide(name));
    info.HorizontalAlignment(HorizontalAlignment::Stretch);
    info.HorizontalContentAlignment(HorizontalAlignment::Stretch);
    string detail = interfaceName(s.network.index) + " · " + s.address;
    for (auto ip : s.network.servers)
        detail += "\nDNS    " + ipText(ip);
    for (auto prefix : s.network.routes)
        detail += "\n" + prefixText(prefix);
    auto textBlock = label(detail, TextRole::metric);
    textBlock.IsTextSelectionEnabled(true);
    info.Content(textBlock);
    return info;
}
