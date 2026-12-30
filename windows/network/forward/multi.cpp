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
        if (answer.raw.empty())
            return false;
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
        Rank rank{length, own, external, answer.packet.positive, synthetic, !vpn, UINT64_MAX - source.order};
        if (result.answer.raw.empty() || rank > best) {
            best = rank;
            result.source = source.id;
            result.answer = std::move(answer);
            result.reused = cached;
        }
        return true;
    };
    DnsSources fallback;
    if (proxy)
        std::erase_if(choices, [&](auto &line) {
            if (line.egress || lines.contains(line.id))
                return false;
            fallback.push_back(line);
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
        choices.resize(1);
    vector<std::future<Answer>> pending;
    for (auto &source : choices)
        pending.push_back(std::async(std::launch::async, ask, source, proxy ? deadline - 400 : deadline));
    for (size_t i = 0; i < pending.size(); ++i) {
        auto answer = pending[i].get();
        if (proxy && choices[i].egress && answer.raw.empty())
            result.failedExit = true;
        consider(choices[i], std::move(answer), false);
    }
    if (result.failedExit && result.answer.raw.empty() && !fallback.empty()) {
        // A scoped query never enters this path. Retry the real exit on the next request.
        consider(fallback.front(), ask(fallback.front(), deadline), false);
    }
    return result;
}
