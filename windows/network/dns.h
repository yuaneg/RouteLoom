#pragma once
#include "manager.h"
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
    void observe(string);
    int scope(const string &) const;
};
using DnsSources = vector<DnsLine>;
DnsSources systemResolvers();
struct Packet {
    string name;
    unsigned kind = 0, ttl = 300;
    bool positive = false, truncated = false;
    vector<Ip> ips;
};
Packet inspect(const string &bytes, const string &request = {});
class DnsRelay {
    std::mutex lock, lifecycle;
    void shutdownRelay();
    std::map<string, DnsLine> lines;
    DnsSources base;
    std::function<DnsSources()> discover;
    std::map<string, std::pair<string, uint64_t>> preferences;
    std::map<string, std::set<Ip>> targets;
    uint64_t revision = 0, retryExit = 0, probeDue = 0;
    unsigned exitFailures = 0;
    std::map<int, std::pair<Ip, uint64_t>> hints;
    Socket udp{INVALID_SOCKET}, tcp{INVALID_SOCKET};
    vector<std::jthread> workers;
    void serve(std::stop_token, bool);
    string resolve(const string &, bool);
    void refresh(std::stop_token);

  public:
    RouteManager manager;
    ~DnsRelay();
    explicit DnsRelay(std::function<DnsSources()> sources = systemResolvers) : discover(std::move(sources)) {}
    bool join(DnsLine, unsigned short requested = 53);
    unsigned short port() const;
    void leave(const string &);
    void update(DnsLine);
    vector<Prefix> pools();
    vector<Ip> take(const string &);
    string owner(const string &);
};
