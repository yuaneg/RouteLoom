#pragma once
#include "service/common.h"

inline constexpr size_t maxRoutes = 128;
struct RouteLimitError : std::runtime_error {
    RouteLimitError() : std::runtime_error("分流规则超过 128 条") {}
};

struct Prefix {
    Ip base;
    int length;
    bool operator==(const Prefix &o) const { return base == o.base && length == o.length; }
    bool contains(Ip ip) const {
        return length > 0 && length <= 32 && (ip >> (32 - length)) == (base >> (32 - length));
    }
    string directive() const;
};
inline std::optional<Prefix> longestMatch(const vector<Prefix> &routes, Ip ip) {
    std::optional<Prefix> best;
    for (auto r : routes)
        if (r.contains(ip) && (!best || r.length > best->length))
            best = r;
    return best;
}
inline bool ownsRange(const vector<Prefix> &routes, Prefix target) {
    return std::any_of(routes.begin(), routes.end(),
                       [&](Prefix r) { return r.length <= target.length && r.contains(target.base); });
}
struct SystemRoute {
    Prefix prefix;
    bool own, local, otherVpn;
    int index = 0;
};
struct ExitPath {
    int index = 0;
    int length = 0;
};
ExitPath bestPath(Ip ip);
vector<Prefix> repairs(const vector<Prefix> &grants, const vector<SystemRoute> &table, Ip peer);
vector<SystemRoute> routeTable(const Ip &local);
int bestInterface(Ip ip);
bool tunnelInterface(int index);
int localInterface(const Ip &address);

bool privateAddress(Ip ip);
// -1 if the interface or probe is unavailable, 0 on timeout, 1 on reply.
int gatewayEcho(Ip local, Ip gateway, int index);

std::optional<Prefix> parseRoute(const string &);
// Only suppress routes replaced by the coordinator. Keep unrelated pushes.
string routeFilter(const string &option);
