#pragma once
#include "routes.h"

// One plan per active session. Keep original grants separate from the
// fragments actually installed so a retiring line can return its range.
struct Claim {
    uint64_t order;
    vector<Prefix> grants;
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
};
vector<Prefix> allocateRoutes(const Claims &, const string &, const vector<Prefix> &blocked,
                              bool install = false);
class RouteManager {
    std::mutex mutex;
    Claims active;

  public:
    void publish(const string &, Claim);
    void release(const string &);
    RoutePlan plan(const string &, const vector<Prefix> &blocked);
};

// Only suppress routes replaced by the coordinator. Keep unrelated pushes.
string routeFilter(const string &option);
