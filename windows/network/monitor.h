#pragma once
#include "dns.h"
#include "guard.h"
#include "transport.h"

// One instance per OpenVPN connection. Keep the original server grants,
// the routes installed by OpenVPN, and the current effective plan separate.
class RouteMonitor {
    DnsRelay *relay;
    bool smart, repair;
    RouteSchedule schedule;
    RouteGuard guard;
    DnsLine candidate;
    Ip gateway = 0, peer = 0;
    vector<Prefix> installed, leased;
    uint64_t missingSince = 0, repairAfter = 0;
    bool published = false;
    void publish(vector<Prefix> plan, bool ready = true);
    void revoke();

  public:
    RouteMonitor(DnsRelay *relay, bool smart, bool repair)
        : relay(relay), smart(smart), repair(repair), schedule(relay && relay->events.subscribed()) {}
    DnsLine effective;
    uint64_t revision = 0;
    bool conflict = false, switched = false;
    TransportWatch transport;
    std::optional<vector<Prefix>> replacement;
    vector<Prefix> missing;
    void start(DnsLine line, Ip via, Ip server, const std::optional<vector<Prefix>> &configured,
               uint64_t now);
    void poll(uint64_t now, uint64_t lastReply);
    int timeout(uint64_t now) const { return schedule.timeout(now); }
    void wake(uint64_t now) {
        transport.pending = 0;
        transport.missing.reset();
        missingSince = 0;
        schedule.notify(now);
    }
    bool waitingForAdapter() const { return candidate.local && !effective.index; }
};
