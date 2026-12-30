#include "multi.h"
#include <future>
#include <semaphore>

std::pair<int, string> routeOwner(const std::map<string, DnsLine> &lines, Ip ip) {
    int length = 0;
    uint64_t order = UINT64_MAX;
    string owner;
    for (auto &[id, line] : lines)
        for (auto net : line.routes)
            if (net.contains(ip) && (net.length > length || (net.length == length && line.order < order))) {
                length = net.length;
                order = line.order;
                owner = id;
            }
    return {length, owner};
}

Decision chooseAnswer(const std::map<string, DnsLine> &lines, DnsSources choices, const string &preferred,
                      bool restricted, unsigned kind, Exchange ask, PathLookup path) {
    Decision result;
    if (choices.empty())
        return result;
    if (restricted) {
        result.source = choices.front().id;
        result.answer = ask(choices.front(), GetTickCount64() + 1500);
        return result;
    }
    const bool proxy = choices.front().egress;
    const bool external = std::any_of(choices.begin(), choices.end(), [](auto &s) { return s.tunnel; });
    const auto deadline = GetTickCount64() + 1500;
    const auto upstreamDeadline = proxy ? deadline - 400 : deadline;
    bool complete = true, reusable = false;
    // Prefer a routed answer, then the owning VPN, then a valid external
    // path. Compare path specificity only after resolving VPN ownership.
    using Rank = std::tuple<int, bool, bool, bool, bool, int, bool, int, uint64_t>;
    Rank best{};
    std::map<Ip, ExitPath> paths;
    auto consider = [&](const DnsLine &source, Answer answer, bool first) {
        if (answer.raw.empty()) {
            complete = false;
            if (source.egress)
                result.failedExit = true;
            return false;
        }
        bool vpn = lines.contains(source.id);
        auto &packet = answer.packet;
        if (!vpn && source.tunnel && kind == 1 && packet.positive && !packet.ips.empty())
            result.samples.emplace_back(source.index, packet.ips.front());
        int length = 0, exitLength = -1;
        bool own = false, synthetic = false;
        for (auto ip : packet.ips) {
            bool fake = !vpn && source.tunnel && source.synthetic.contains(ip);
            if (!fake) {
                auto [bits, owner] = routeOwner(lines, ip);
                if (bits) {
                    if (bits > length || (bits == length && source.id == owner)) {
                        length = bits;
                        own = source.id == owner;
                    }
                    continue;
                }
            }
            if (vpn)
                continue;
            if (!paths.contains(ip))
                paths[ip] = path(ip);
            auto via = paths.at(ip);
            if (via.index == source.index || (!via.index && !source.tunnel)) {
                if (fake)
                    synthetic = true;
                else
                    exitLength = std::max(exitLength, via.length);
            }
        }
        // Without a VPN route the direct A response is a fallback, even
        // below a valid proxy NXDOMAIN or NODATA. Never learn that fallback.
        const bool fallback = proxy && kind == 1 && !vpn && !source.egress && !length;
        bool canReuse = !fallback && packet.positive && (own || (!vpn && !length && exitLength >= 0));
        if (first && ((kind == 1 && canReuse) ||
                      (kind != 1 && (source.id == preferred || packet.positive || source.egress)))) {
            result.answer = std::move(answer);
            result.source = source.id;
            result.reused = source.id == preferred;
            return true;
        }
        if (proxy && vpn && !length)
            return false;
        Rank rank{fallback ? -1 : length, own, packet.truncated, packet.positive, synthetic, exitLength,
                  !vpn, source.tunnel ? 0 : 1, UINT64_MAX - (vpn ? source.order : uint64_t(source.index))};
        if (result.answer.raw.empty() || rank > best) {
            best = rank;
            result.source = source.id;
            result.answer = std::move(answer);
            reusable = canReuse;
        }
        return false;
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
    auto prior = std::find_if(choices.begin(), choices.end(), [&](auto &s) { return s.id == preferred; });
    if (kind != 1 && prior == choices.end())
        prior = choices.begin();
    if (prior != choices.end() && (kind != 1 || !external || lines.contains(prior->id))) {
        auto until = std::min<uint64_t>(upstreamDeadline, GetTickCount64() + 450);
        if (consider(*prior, ask(*prior, until), true))
            return result;
        choices.erase(prior);
    }
    // Bound parallel upstream requests across all clients, separately from
    // the relay's request workers. Keep one lookup on the caller's thread.
    static std::counting_semaphore<64> slots(64);
    vector<std::pair<size_t, std::future<Answer>>> pending;
    pending.reserve(choices.size());
    for (size_t i = 1; i < choices.size(); ++i) {
        if (!slots.try_acquire()) {
            complete = false;
            continue;
        }
        try {
            pending.emplace_back(i, std::async(std::launch::async, [&, i] {
                struct Release { ~Release() { slots.release(); } } release;
                return ask(choices[i], upstreamDeadline);
            }));
        } catch (...) {
            slots.release();
            complete = false;
        }
    }
    if (!choices.empty())
        consider(choices.front(), ask(choices.front(), upstreamDeadline), false);
    for (auto &[i, reply] : pending)
        consider(choices[i], reply.get(), false);
    if (result.failedExit && result.answer.raw.empty() && deferred) {
        result.source = deferred->id;
        result.answer = ask(*deferred, deadline);
        return result;
    }
    result.learn = kind == 1 && reusable && (complete || std::get<1>(best)) && result.answer.packet.ttl;
    return result;
}
