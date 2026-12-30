#pragma once
#include "manager.h"

// One schedule per session. A change is only a hint to re-read the table.
// Keep the first deadline during a burst so continuous notifications cannot
// starve reconciliation. Times are in monotonic milliseconds.
class RouteSchedule {
    uint64_t next = 0, seen = 0;
    const uint64_t interval;

  public:
    explicit RouteSchedule(bool subscribed) : interval(subscribed ? 30000 : 1000) {}
    void notify(uint64_t now) { next = std::min(next, now + 100); }
    void retry(uint64_t now, uint64_t delay = 2000) { next = std::min(next, now + delay); }
    bool due(uint64_t now, uint64_t revision) {
        if (seen != revision) {
            seen = revision;
            notify(now);
        }
        if (now < next)
            return false;
        next = now + interval;
        return true;
    }
    int timeout(uint64_t now) const { return next > now ? int(std::min<uint64_t>(next - now, 100)) : 0; }
};

// The callbacks only bump a counter. No locks, system queries or work on
// the UI thread. Cancellation happens before the manager is destroyed.
class RouteEvents {
    RouteManager &manager;
    std::atomic<uint64_t> networkGeneration{0};
    void *routes = nullptr, *interfaces = nullptr, *addresses = nullptr;

  public:
    explicit RouteEvents(RouteManager &);
    RouteEvents(const RouteEvents &) = delete;
    RouteEvents &operator=(const RouteEvents &) = delete;
    ~RouteEvents();
    bool subscribed() const { return routes && interfaces && addresses; }
    void notify() {
        networkGeneration.fetch_add(1, std::memory_order_relaxed);
        manager.changed();
    }
    // DNS answers can wake route reconciliation. They must not themselves
    // trigger a new system resolver scan.
    uint64_t revision() const { return networkGeneration.load(std::memory_order_relaxed); }
};
