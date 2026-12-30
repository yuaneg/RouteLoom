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
Prefix confirmPool(const std::function<Ip(string)> &query) {
    auto a = query(randomId() + ".invalid");
    if (!a)
        return {};
    auto b = query(randomId() + ".invalid");
    if (!b || b == a)
        return {};
    Prefix pool{};
    if ((a >> 17) == 0x6309)
        pool = {0xc6120000, 15};
    else if (parseRoute("route " + ipText(a)))
        pool = {a & 0xffffff00u, 24};
    if (!pool.contains(b))
        return {};
    std::set<Ip> ips{a, b};
    for (auto domain : {"www.baidu.com", "www.qq.com", "www.jd.com"}) {
        auto ip = query(domain);
        if (pool.contains(ip))
            ips.insert(ip);
        if (ips.size() >= 4)
            return pool;
    }
    return {};
}
