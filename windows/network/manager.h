#pragma once
#include "routes.h"

// One plan per active session. Keep original grants separate from the
// fragments actually installed so a retiring line can return its range.
struct Claim {
    uint64_t order;
    vector<Prefix> grants;
    int index = 0;
    Ip local = 0, gateway = 0;
    bool operator==(const Claim &) const = default;
};
using Claims = std::map<string, Claim>;
struct SyntheticPool {
    Prefix network;
    int index;
};
vector<Prefix> verifiedExclusions(const vector<SyntheticPool> &, const vector<SystemRoute> &,
                                  const vector<Prefix> &, const vector<Ip> &, int own);
struct RoutePlan {
    vector<Prefix> effective, install;
    // Existing equal host routes can coexist if Windows already routes via
    // the preferred live adapter. They never count as this line's grants.
    std::map<Ip, int> standby;
    bool needsRestart(const vector<Prefix> &installed, const vector<SystemRoute> &table,
                      const std::function<ExitPath(Ip)> &lookup) const;
};
vector<Prefix> allocateRoutes(const Claims &, const string &, const vector<Prefix> &blocked,
                              bool install = false);
class RouteManager {
    std::mutex mutex;
    Claims active;
    std::atomic<uint64_t> generation{0};

  public:
    void changed() { generation.fetch_add(1, std::memory_order_relaxed); }
    uint64_t revision() const { return generation.load(std::memory_order_relaxed); }
    void publish(const string &, Claim);
    void release(const string &);
    RoutePlan plan(const string &, const vector<Prefix> &blocked, const Claim *candidate = nullptr);
};
