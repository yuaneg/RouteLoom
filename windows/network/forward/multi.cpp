#include "multi.h"
#include <future>
Decision chooseAnswer(const std::map<string, DnsLine> &lines, DnsSources choices, const string &preferred,
                      bool restricted, unsigned kind, Exchange ask) {
    Decision result;
    bool proxy = !restricted && !choices.empty() && choices.front().egress;
    auto deadline = GetTickCount64() + 1500;
    using Rank = std::tuple<int, bool, int, bool, bool, bool, uint64_t>;
    Rank best{};
    auto consider = [&](const DnsLine &source, Answer answer, bool cached) {
        if (answer.raw.empty()) {
            if (proxy && source.egress)
                result.failedExit = true;
            return false;
        }
        bool vpn = lines.contains(source.id);
        if (!vpn && source.tunnel && !answer.packet.ips.empty())
            result.samples.emplace_back(source.index, answer.packet.ips.front());
        int length = 0, external = 0;
        bool own = false, synthetic = false;
        for (auto ip : answer.packet.ips) {
            if (source.synthetic.contains(ip)) {
                synthetic = true;
                continue;
            }
            if (!vpn && source.tunnel && source.index && bestInterface(ip) == source.index)
                external = 1;
            for (auto &[id, line] : lines)
                for (auto r : line.routes)
                    if (r.contains(ip) && (r.length > length || (r.length == length && source.id == id))) {
                        own = source.id == id;
                        length = r.length;
                    }
        }
        if (proxy && vpn && !length && kind == 1)
            return false;
        if (cached && kind == 1 && (!answer.packet.positive || !own))
            return false;
        // Without a VPN route the direct A response is a fallback, even
        // below a valid proxy NXDOMAIN or NODATA. Never learn that fallback.
        const bool fallback = proxy && kind == 1 && !vpn && !source.egress && !length;
        Rank rank{fallback ? -1 : length, own, external, answer.packet.positive, synthetic, !vpn,
                  UINT64_MAX - source.order};
        if (result.answer.raw.empty() || rank > best) {
            best = rank;
            result.source = source.id;
            result.answer = std::move(answer);
            result.reused = cached;
            result.learn = kind == 1 && !cached && !fallback && result.answer.packet.positive &&
                           result.answer.packet.ttl;
        }
        return true;
    };
    std::optional<DnsLine> deferred;
    if (proxy)
        std::erase_if(choices, [&](const DnsLine &line) {
            if (line.egress || lines.contains(line.id))
                return false;
            // Bind both paths for A even if their DNS server IPs match.
            if (!line.tunnel) {
                if (kind == 1)
                    return false;
                deferred = line;
            }
            return true;
        });
    auto prior =
        std::find_if(choices.begin(), choices.end(), [&](auto &line) { return line.id == preferred; });
    if (!restricted && prior != choices.end() && (kind != 1 || lines.contains(preferred))) {
        if (consider(*prior, ask(*prior, GetTickCount64() + 450), true))
            return result;
        choices.erase(prior);
    }
    if (kind != 1 && !restricted && !choices.empty())
        choices.resize(result.failedExit ? 0 : 1);
    vector<std::future<Answer>> pending;
    for (auto &source : choices)
        pending.push_back(std::async(std::launch::async, ask, source, proxy ? deadline - 400 : deadline));
    for (size_t i = 0; i < pending.size(); ++i)
        consider(choices[i], pending[i].get(), false);
    if (result.failedExit && result.answer.raw.empty() && deferred)
        consider(*deferred, ask(*deferred, deadline), false);
    return result;
}
