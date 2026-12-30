#pragma once
#include "manager.h"
#include "forward/fake.h"
#include <future>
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
    void extendRoutes(Ip gateway);
    DnsLine reachable(const vector<Prefix> &, Ip gateway) const;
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
class PendingDns {
    struct Flight {
        string wire;
        std::shared_future<string> answer;
    };
    using Key = std::tuple<uint64_t, string, unsigned, bool>;
    std::mutex mutex;
    std::map<Key, Flight> pending;
  public:
    string lookup(uint64_t revision, const Packet &, bool stream, const string &query,
                  uint64_t deadline, std::function<string()> exchange);
};
class DnsRelay {
    std::mutex lock, lifecycle;
    void shutdownRelay();
    std::map<string, DnsLine> lines;
    DnsSources base;
    std::function<DnsSources()> discover;
    std::map<string, std::pair<string, uint64_t>> preferences;
    PendingDns pending;
    std::map<string, std::set<Ip>> targets;
    uint64_t revision = 0, probeDue = 0;
    std::map<int, PassiveProbe> hints;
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
    vector<SyntheticPool> pools();
    vector<Ip> take(const string &);
    string owner(const string &);
};
