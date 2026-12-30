#pragma once
#include "common.h"

enum class Cause { unknown, network, pathChanged, auth, privateKey, config, helper };
Cause classify(const string &);
string connectionStage(const string &);

inline bool shouldRetry(Cause cause, bool established) {
    return cause == Cause::network || cause == Cause::pathChanged || (cause == Cause::unknown && established);
}

struct RetryPlan {
    int backoff = 3;
    size_t endpoint = 0;
    // Native split DNS may require a second connection to the same server.
    // An address from its PUSH_REPLY is valid for that endpoint only.
    string learnedDns;
    int advance(Cause cause, bool established, bool requested) {
        if (established)
            backoff = 3;
        // An adapter provisioning or a route adjustment must use the same
        // server. Only an actual transport failure advances to the next one.
        if (requested)
            return 1;
        learnedDns.clear();
        ++endpoint;
        if (cause == Cause::pathChanged)
            return 0;
        int delay = backoff;
        backoff = std::min(60, 2 * backoff);
        return delay;
    }
};

// Let the session worker rotate remotes and request fresh credentials after
// a single OpenVPN attempt. These options follow the profile, as on macOS.
inline constexpr auto supervisedOptions =
    "resolv-retry 5\nconnect-retry-max 1\nconnect-timeout 10\nremap-usr1 SIGTERM\n";

// Keep NAT state alive, without expiring a quiet tunnel based on silence
// alone. The profile and subsequent server pushes take precedence.
inline string heartbeatDefaults(bool ping, bool timer) {
    string result;
    if (!ping)
        result += "ping 10\n";
    if (!timer)
        result += "ping-restart 0\n";
    return result;
}
string selectRemote(const string &config, size_t attempt, size_t randomOffset);
