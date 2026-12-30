#pragma once
#include "dns_line.h"

Strings bypassRules(bool enabled, const string &domains, const Strings &pushed, const vector<Prefix> &routes);

// Preserve both user entries and the difference between an absent value and
// an explicitly empty one. The journal records only entries added by us.
struct ProxyOverrides {
    std::optional<string> value;
    string added;
    bool existed = false;
    bool operator==(const ProxyOverrides &) const = default;
    ProxyOverrides reconcile(const Strings &wanted, bool enabled) const;
};

struct ProxySchedule {
    Strings requested;
    uint64_t next = 0;
    bool initialized = false, failed = false;

    bool due(const Strings &rules, uint64_t now) const {
        return !initialized || rules != requested || (now >= next && (failed || !rules.empty()));
    }
    void complete(uint64_t now, bool success) {
        initialized = true;
        failed = !success;
        next = now + 4000;
    }
};
