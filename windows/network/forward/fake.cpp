#include "fake.h"
bool PassiveProbe::observe(Ip ip, Prefix known, uint64_t now) {
    if (now < next || known.contains(ip))
        return false;
    bool trigger = ip >> 17 == 0x6309;
    if (!trigger) {
        if (!parseRoute("route " + ipText(ip)))
            return false;
        if (sample && sample != ip && now - sampled < 15000) {
            bool sameSubnet = (ip >> 8) == (sample >> 8) &&
                        (privateAddress(ip) || std::max(ip, sample) - std::min(ip, sample) <= 4);
            trigger = sameSubnet || (known.length && !privateAddress(ip) && !privateAddress(sample));
        }
        sample = ip;
        sampled = now;
    }
    if (trigger) {
        sample = 0;
        next = now + 30000;
    }
    return trigger;
}
Prefix confirmPool(const string &nonce, const std::function<Ip(string)> &query) {
    auto a = query(nonce + "a.invalid");
    if (!a)
        return {};
    auto b = query(nonce + "b.invalid");
    if (!b || b == a)
        return {};
    Prefix pool{};
    if ((a >> 17) == 0x6309)
        pool = {0xc6120000, 15};
    else if (parseRoute("route " + ipText(a)))
        pool = {a & 0xffffff00u, 24};
    if (!pool.contains(b))
        return {};
    auto enough = [&](Ip x, Ip y, Ip z) {
        std::set<Ip> ips{a, b};
        for (auto ip : {x, y, z})
            if (pool.contains(ip))
                ips.insert(ip);
        return ips.size() >= 4;
    };
    auto first = query("www.baidu.com");
    auto second = query("www.qq.com");
    auto third = query("www.jd.com");
    if (enough(first, second, third))
        return pool;
    // As on macOS, replace the first two public samples on the fallback
    // pass. Mixing all seven replies could misidentify a noisy resolver.
    first = query("www.wikipedia.org");
    second = query("www.github.com");
    return enough(first, second, third) ? pool : Prefix{};
}
