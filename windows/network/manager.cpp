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
static vector<Prefix> partitionRoutes(const Claims &claims, const string &id, const vector<Prefix> &blocked,
                                      bool native) {
    vector<Prefix> result;
    const auto &own = claims.at(id);
    auto byPrefix = [](Prefix a, Prefix b) {
        return std::tie(a.length, a.base) < std::tie(b.length, b.base);
    };
    for (auto grant : own.grants) {
        vector<Prefix> cuts = blocked, nested;
        for (const auto &[key, other] : claims) {
            if (key == id)
                continue;
            auto earlier = std::tie(other.order, key) < std::tie(own.order, id);
            for (auto r : other.grants) {
                if (r.length < grant.length || !grant.contains(r.base) ||
                    (r.length == grant.length && !earlier))
                    continue;
                if (native && r.length > grant.length)
                    nested.push_back(r);
                else
                    cuts.push_back(r);
            }
        }
        // Broad exclusions first: many rival hosts can fall inside a single
        // LAN. The limit applies to the final plan, not intermediate splits.
        std::sort(cuts.begin(), cuts.end(), byPrefix);
        vector<Prefix> fragments{grant};
        for (auto cut : cuts) {
            if (fragments.empty())
                break;
            if (!grant.contains(cut.base) && !cut.contains(grant.base))
                continue;
            vector<Prefix> next;
            for (auto p : fragments)
                subtract(p, cut, next);
            fragments.swap(next);
        }
        for (auto r : fragments) {
            // Windows already prefers a nested route. Withhold only fragments
            // whose new mask could tie or shadow that route after a LAN split.
            if (native &&
                (ownsRange(nested, r) || std::find(result.begin(), result.end(), r) != result.end()))
                continue;
            result.push_back(r);
            // If the native representation is too large, install the exact
            // partition instead. It can collapse redundant nested grants.
            if (native && result.size() > maxRoutes)
                return partitionRoutes(claims, id, blocked, false);
        }
    }
    if (native)
        return result;
    std::sort(result.begin(), result.end(), byPrefix);
    vector<Prefix> unique;
    for (auto r : result) {
        if (!ownsRange(unique, r))
            unique.push_back(r);
        if (unique.size() > maxRoutes)
            throw RouteLimitError();
    }
    return unique;
}
vector<Prefix> allocateRoutes(const Claims &claims, const string &id, const vector<Prefix> &blocked,
                              bool install) {
    if (!claims.contains(id))
        return {};
    if (install)
        return partitionRoutes(claims, id, blocked, true);
    // Reserve the tunnel endpoints for the native adapter, even when
    // they sit inside a pushed business subnet.
    const auto &own = claims.at(id);
    auto skip = blocked;
    for (auto host : {own.local, own.gateway})
        if (host)
            skip.push_back({host, 32});
    return partitionRoutes(claims, id, skip, false);
}
void RouteManager::publish(const string &id, Claim c) {
    std::lock_guard g(mutex);
    if (auto it = active.find(id); it != active.end() && it->second == c)
        return;
    active[id] = std::move(c);
    changed();
}
void RouteManager::release(const string &id) {
    std::lock_guard g(mutex);
    if (active.erase(id))
        changed();
}
static RoutePlan planFor(const Claims &active, const string &id, const vector<Prefix> &blocked) {
    // The effective table is shared by DNS, health checks, proxy and UI.
    // The install table can be smaller because Windows prefers nested routes.
    RoutePlan plan{allocateRoutes(active, id, blocked), allocateRoutes(active, id, blocked, true), {}};
    if (!active.contains(id))
        return plan;
    const auto &own = active.at(id);
    for (auto host : own.grants) {
        if (host.length != 32 || longestMatch(blocked, host.base) || longestMatch(plan.effective, host.base))
            continue;
        auto winner = active.find(id);
        for (auto it = active.begin(); it != active.end(); ++it) {
            const auto &rival = it->second;
            if (std::tie(rival.order, it->first) < std::tie(winner->second.order, winner->first) &&
                std::find(rival.grants.begin(), rival.grants.end(), host) != rival.grants.end())
                winner = it;
        }
        if (winner->first != id && winner->second.index && winner->second.index != own.index)
            plan.standby.emplace(host.base, winner->second.index);
    }
    return plan;
}

RoutePlan RouteManager::plan(const string &id, const vector<Prefix> &blocked, const Claim *candidate) {
    Claims snapshot;
    {
        std::lock_guard g(mutex);
        snapshot = active;
    }
    // Checking a new connection may itself require a second OpenVPN pass.
    // Keep it out of peers' plans until it can accept the selected routes.
    if (candidate)
        snapshot[id] = *candidate;
    return planFor(snapshot, id, blocked);
}

bool RoutePlan::needsRestart(const vector<Prefix> &installed, const vector<SystemRoute> &table,
                             const std::function<ExitPath(Ip)> &lookup) const {
    // Never withdraw unrelated routes, and never treat an external /32 as
    // evidence that the other managed VPN has taken over this host.
    for (auto p : install)
        if (std::find(installed.begin(), installed.end(), p) == installed.end())
            return true;
    for (auto p : installed) {
        if (std::find(install.begin(), install.end(), p) != install.end())
            continue;
        if (p.length != 32 || !standby.contains(p.base))
            return true;
        int winner = standby.at(p.base);
        bool ownRoute = false, preferredRoute = false;
        for (const auto &row : table) {
            if (row.prefix != p)
                continue;
            ownRoute |= row.own;
            preferredRoute |= !row.own && row.index == winner;
        }
        if (!ownRoute || !preferredRoute)
            return true;
        auto path = lookup(p.base);
        if (path.index != winner || path.length != 32)
            return true;
    }
    return false;
}
