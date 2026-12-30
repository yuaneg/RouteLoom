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
                        (r.length == grant.length && other.order < own.order))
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
