#pragma once
#include "routes.h"

Strings domainsOf(string);
Strings proxyDomainsOf(string);
bool validDomain(const string &);
bool validSuffix(const string &);

enum class DnsState { native, ready, pending, fallback, failed };

struct DnsLine {
    string id;
    uint64_t order = 0;
    bool egress = false;
    Ip local = 0;
    int index = 0;
    unsigned short port = 53;
    vector<Ip> servers;
    Strings only, domains;
    vector<Prefix> routes;
    bool full = false, tunnel = false;
    Prefix synthetic{};
    bool missingPinnedResolver() const { return !only.empty() && servers.empty(); }
    DnsState relayState(bool baseAvailable) const {
        if (!index)
            return DnsState::pending;
        if (missingPinnedResolver() || (servers.empty() && !baseAvailable))
            return DnsState::failed;
        return DnsState::ready;
    }
    DnsLine pending() const;
    void addRoute(Prefix route);
    void extendRoutes(Ip gateway);
    DnsLine reachable(const vector<Prefix> &, Ip gateway) const;
    void observe(string);
    int scope(const string &) const;
};
using DnsSources = vector<DnsLine>;
std::pair<int, string> routeOwner(const std::map<string, DnsLine> &, Ip);
string selectOwner(const std::map<string, DnsLine> &, const string &name);
