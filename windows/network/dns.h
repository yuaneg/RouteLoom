#pragma once
#include "service/platform.h"
#include "route_events.h"
#include "forward/fake.h"
#include <future>
#include "forward/multi.h"
DnsSources systemResolvers();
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
    std::map<string, DnsLine> lines, nativeRoutes;
    DnsSources base;
    ResolverHealth external;
    std::function<DnsSources()> discover;
    DnsPreferences preferences;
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
    RouteEvents events{manager};
    ~DnsRelay();
    explicit DnsRelay(std::function<DnsSources()> sources = systemResolvers) : discover(std::move(sources)) {}
    bool join(DnsLine, unsigned short requested = 53);
    bool hasBase() {
        std::lock_guard g(lock);
        return !base.empty() && !external.degraded();
    }
    unsigned short port() const;
    void leave(const string &);
    void update(DnsLine);
    void publishRoutes(const DnsLine &);
    vector<SyntheticPool> pools();
    vector<Ip> take(const string &);
    string owner(const string &);
};
