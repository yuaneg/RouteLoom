#include "manager.h"
namespace {
void subtract(Prefix grant, Prefix cut, vector<Prefix> &out) {
    if (cut.length <= grant.length && cut.contains(grant.base))
        return;
    if (!grant.contains(cut.base)) {
        out.push_back(grant);
        return;
    }
    while (grant.length < cut.length) {
        auto bit = Ip(1) << (31 - grant.length);
        ++grant.length;
        out.push_back({grant.base | ((cut.base & bit) ^ bit), grant.length});
        grant.base |= cut.base & bit;
    }
}
} // namespace
// Predict the route after withdrawing only this connection's lease. A DNS
// observation alone never authorizes withdrawing a real business route.
vector<Prefix> verifiedExclusions(const vector<SyntheticPool> &pools, const vector<SystemRoute> &table,
                                  const vector<Prefix> &grants, const vector<Ip> &reserved, int own) {
    vector<Prefix> out;
    if (!own)
        return out;
    for (auto [pool, iface] : pools) {
        if (!iface || iface == own || !pool.length)
            continue;
        for (auto grant : grants) {
            auto overlap = grant.length > pool.length ? grant : pool;
            if (!grant.contains(overlap.base) || !pool.contains(overlap.base))
                continue;
            int best = -1;
            for (const auto &row : table) {
                auto p = row.prefix;
                if (row.index == iface && p.length <= overlap.length &&
                    (!p.length || p.contains(overlap.base)))
                    best = std::max(best, p.length);
            }
            if (best < 0)
                continue;
            vector<Prefix> fragments{overlap};
            auto keep = [&](Prefix cut) {
                vector<Prefix> next;
                for (auto p : fragments)
                    subtract(p, cut, next);
                fragments.swap(next);
            };
            for (auto ip : reserved)
                if (ip && overlap.contains(ip))
                    keep({ip, 32});
            for (const auto &row : table) {
                if (row.own || row.index == own || row.index == iface || row.prefix.length < best)
                    continue;
                if (!row.prefix.length) {
                    fragments.clear();
                    break;
                }
                if (row.prefix.contains(overlap.base) || overlap.contains(row.prefix.base))
                    keep(row.prefix);
                if (fragments.empty() || fragments.size() > 128)
                    break;
            }
            if (fragments.size() <= 128)
                out.insert(out.end(), fragments.begin(), fragments.end());
        }
    }
    std::sort(out.begin(), out.end(), [](Prefix a, Prefix b) {
        return std::tie(a.base, a.length) < std::tie(b.base, b.length);
    });
    out.erase(std::unique(out.begin(), out.end()), out.end());
    return out;
}
vector<Prefix> allocateRoutes(const Claims &claims, const string &id, const vector<Prefix> &blocked,
                              bool install) {
    vector<Prefix> result;
    if (!claims.contains(id))
        return result;
    auto &own = claims.at(id);
    for (auto grant : own.grants) {
        vector<Prefix> fragments{grant};
        auto exclude = [&](Prefix cut) {
            vector<Prefix> next;
            for (auto p : fragments)
                subtract(p, cut, next);
            require(next.size() <= 128, "分流规则超过 128 条");
            fragments.swap(next);
        };
        for (auto cut : blocked)
            exclude(cut);
        for (auto &[key, other] : claims)
            if (key != id)
                for (auto r : other.grants)
                    if ((r.length > grant.length &&
                         (!install || std::any_of(fragments.begin(), fragments.end(),
                                                  [&](Prefix f) {
                                                      return f.length >= r.length && r.contains(f.base);
                                                  }))) ||
                        (r.length == grant.length &&
                         std::tie(other.order, key) < std::tie(own.order, id)))
                        exclude(r);
        for (auto r : fragments)
            if (std::find(result.begin(), result.end(), r) == result.end())
                result.push_back(r);
        require(result.size() <= 128, "分流规则超过 128 条");
    }
    return result;
}
void RouteManager::publish(const string &id, Claim c) {
    std::lock_guard g(mutex);
    active[id] = std::move(c);
}
void RouteManager::release(const string &id) {
    std::lock_guard g(mutex);
    active.erase(id);
}
RoutePlan RouteManager::plan(const string &id, const vector<Prefix> &blocked) {
    std::lock_guard g(mutex);
    // Windows already gives a nested prefix priority. Changing another
    // session's narrower routes must not reconnect the broad tunnel.
    return {allocateRoutes(active, id, blocked), allocateRoutes(active, id, blocked, true)};
}
string routeFilter(const string &option) {
    if (!parseRoute(option) || !option.starts_with("route ") || option.size() > 180 ||
        option.find_first_not_of("0123456789. _abcdefghijklmnopqrstuvwxyz") != string::npos)
        return {};
    return "pull-filter ignore \"" + option + "\"\n";
}
