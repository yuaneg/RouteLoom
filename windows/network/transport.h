#pragma once
#include "service/common.h"

// Watch the VPN server's outer path only. A changed system default alone
// does not prove that an existing OpenVPN transport is unusable.
struct TransportWatch {
    int current = 0, pending = 0;
    bool tunnel = false;
    uint64_t since = 0;
    std::optional<uint64_t> missing;

    uint64_t confirmationDue() const { return since + 1500; }

    bool observe(int next, bool nextTunnel, uint64_t now, uint64_t lastReply) {
        if (!next) {
            pending = 0;
            if (!missing)
                missing = now;
            return false;
        }
        missing.reset();
        if (!current || next == current) {
            current = next;
            tunnel = nextTunnel;
            pending = 0;
            return false;
        }
        if (pending != next) {
            pending = next;
            since = now;
            return false;
        }
        if (now < confirmationDue())
            return false;
        bool lost = tunnel && lastReply <= since;
        current = next;
        tunnel = nextTunnel;
        pending = 0;
        return lost;
    }
    bool unavailable(uint64_t now) const { return missing && now - *missing >= 10000; }
    bool lost(uint64_t now, uint64_t lastReply) const {
        return missing && now - *missing >= 30000 && now - lastReply >= 30000;
    }
};
