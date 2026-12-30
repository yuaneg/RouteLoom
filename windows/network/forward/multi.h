#pragma once
#include "../dns_line.h"

struct Packet {
    string name;
    unsigned kind = 0, ttl = 300;
    bool positive = false, truncated = false;
    vector<Ip> ips;
};
struct Answer {
    string raw;
    Packet packet;
};
struct Decision {
    Answer answer;
    string source;
    bool reused = false, forget = false, learn = false;
    bool failedExit = false;
    // No observation for a private lookup or a reused VPN-only source.
    std::optional<bool> externalReply;
    vector<std::pair<int, Ip>> samples;
};
class DnsPreferences {
    struct Entry {
        string source;
        uint64_t expiry;
    };
    std::map<string, Entry> hosts;

  public:
    void clear() { hosts.clear(); }
    string get(const string &host, uint64_t now);
    void update(const string &host, const string &preferred, const Decision &, uint64_t now);
};
struct ResolverHealth {
    unsigned failures = 0;
    bool degraded() const { return failures >= 3; }
    void record(std::optional<bool> reply) {
        if (reply.has_value())
            failures = *reply ? 0 : std::min(3u, failures + 1);
    }
};
vector<std::pair<Ip, string>> routeTargets(const std::map<string, DnsLine> &, const Packet &, Prefix skip);
// Match the per-source comparison budget on macOS. A scoped request
// doesn't fan out, so it may try each of its line's servers for the full limit.
inline constexpr uint64_t dnsLimitMs = 1400;
inline uint64_t resolverTimeout(size_t servers, bool compare) {
    return compare && servers ? std::max<uint64_t>(1, dnsLimitMs / servers) : dnsLimitMs;
}
using Exchange = std::function<Answer(const DnsLine &)>;
using PathLookup = std::function<ExitPath(Ip)>;
Decision chooseAnswer(const std::map<string, DnsLine> &lines, DnsSources choices, const string &preferred,
                      bool restricted, unsigned kind, Exchange ask, PathLookup path = {});
