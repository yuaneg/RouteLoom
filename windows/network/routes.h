#pragma once
#include "service/platform.h"

struct Prefix {
    Ip base;
    int length;
    bool operator==(const Prefix &o) const { return base == o.base && length == o.length; }
    bool contains(Ip ip) const { return length > 0 && (ip >> (32 - length)) == (base >> (32 - length)); }
    string directive() const;
};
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
int localInterface(const Ip &address);

bool privateAddress(Ip ip);
// -1 if the interface or probe is unavailable, 0 on timeout, 1 on reply.
int gatewayEcho(Ip local, Ip gateway, int index);

struct GatewayHealth {
    int replies = 0, missed = 0;
    int64_t lastReply = 0;
    uint64_t authenticated = 0;
    void alive(int64_t now) {
        missed = 0;
        lastReply = now;
    }
    void observe(int reply, int64_t now) {
        if (reply > 0) {
            replies = std::min(2, replies + 1);
            alive(now);
        } else if (!reply)
            missed = std::min(3, missed + 1);
    }
    bool lost(int64_t now) const { return replies >= 2 && missed >= 3 && now - lastReply >= 30000; }
};

std::optional<Prefix> parseRoute(const string &);
