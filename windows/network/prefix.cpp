#include "routes.h"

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

bool privateAddress(Ip ip) {
    return ip >> 24 == 10 || ip >> 20 == 0xac1 || ip >> 16 == 0xc0a8;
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

string routeFilter(const string &option) {
    if (!parseRoute(option) || !option.starts_with("route ") || option.size() > 180 ||
        option.find_first_not_of("0123456789. _abcdefghijklmnopqrstuvwxyz") != string::npos)
        return {};
    return "pull-filter ignore \"" + option + "\"\n";
}
