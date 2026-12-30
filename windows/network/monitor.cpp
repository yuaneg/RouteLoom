#include "monitor.h"

void RouteMonitor::publish(vector<Prefix> plan, bool ready) {
    if (published && (ready ? candidate.index : 0) == effective.index && effective.routes == plan)
        return;
    if (!ready)
        effective = candidate.pending();
    else
        effective = smart ? candidate.reachable(plan, gateway) : candidate;
    effective.routes = std::move(plan);
    if (relay) {
        if (smart)
            relay->update(effective);
        else
            relay->publishRoutes(effective);
    }
    ++revision;
    published = true;
}

void RouteMonitor::revoke() {
    if (!leased.empty()) {
        guard.drop(candidate.index, candidate.local);
        leased.clear();
    }
}

void RouteMonitor::start(DnsLine line, Ip via, Ip server, const std::optional<vector<Prefix>> &configured,
                         uint64_t now) {
    candidate = std::move(line);
    gateway = via;
    peer = server;
    installed = configured.value_or(candidate.routes);
    if (smart)
        candidate.extendRoutes(gateway);
    // Adapter setup and DAD may lag CONNECTED. Do not interpret that
    // transient state as a route conflict or publish unverified ownership.
    repairAfter = now + 2000;
    poll(now, now);
}

void RouteMonitor::poll(uint64_t now, uint64_t lastReply) {
    if (!schedule.due(now, relay ? relay->manager.revision() : 0))
        return;
    missing.clear();
    if (!candidate.local) {
        // dev null has no IPv4 adapter.
        publish({}, false);
        return;
    }
    if (peer) {
        auto via = bestInterface(peer);
        switched = transport.observe(via, via == transport.current ? transport.tunnel : tunnelInterface(via),
                                     now, lastReply);
        if (switched)
            return;
        if (transport.pending)
            schedule.retry(now, transport.confirmationDue() - now);
        if (transport.missing)
            schedule.retry(now);
    }
    auto index = localInterface(candidate.local);
    if (candidate.index != index) {
        revoke();
        candidate.index = index;
        repairAfter = now + 2000;
    }
    if (!index) {
        if (!missingSince)
            missingSince = now;
        require(now - missingSince < 30000, "虚拟网卡持续不可用");
        if (relay)
            relay->manager.release(candidate.id);
        publish({}, false);
        schedule.retry(now);
        return;
    }
    missingSince = 0;
    auto table = routeTable(candidate.local);
    if (table.empty()) {
        if (!published || effective.index != index) {
            if (relay)
                relay->manager.release(candidate.id);
            publish({}, false);
        }
        schedule.retry(now);
        return;
    }
    auto grants = candidate.routes;
    if (relay) {
        vector<Prefix> blocked;
        for (const auto &e : table)
            if (e.prefix.length && !e.own && e.local && !e.otherVpn)
                blocked.push_back(e.prefix);
        if (peer)
            blocked.push_back({peer, 32});
        if (smart) {
            auto reserved = candidate.servers;
            reserved.insert(reserved.end(), {candidate.local, gateway, peer});
            auto cuts = verifiedExclusions(relay->pools(), table, candidate.routes, reserved, index);
            blocked.insert(blocked.end(), cuts.begin(), cuts.end());
        }
        Claim claim{candidate.order, candidate.routes, index, candidate.local, gateway};
        auto selected = relay->manager.plan(candidate.id, blocked, &claim);
        if (std::any_of(leased.begin(), leased.end(),
                        [&](Prefix r) { return !ownsRange(selected.effective, r); }))
            revoke();
        if (selected.needsRestart(installed, table, bestPath)) {
            replacement = std::move(selected.install);
            return;
        }
        relay->manager.publish(candidate.id, std::move(claim));
        grants = std::move(selected.install);
        publish(std::move(selected.effective));
    } else {
        publish(installed);
    }
    if (now < repairAfter) {
        schedule.retry(now);
        return;
    }
    // A /32 cannot be split. Report only a verified wrong exit, not
    // the mere presence of a working standby route on another adapter.
    conflict = std::any_of(table.begin(), table.end(), [&](const SystemRoute &row) {
        return !row.own && !row.local && row.prefix.length == 32 && ownsRange(effective.routes, row.prefix) &&
               bestInterface(row.prefix.base) != index;
    });
    if (!repair)
        return;
    auto requests = repairs(grants, table, peer);
    if (relay)
        for (auto ip : relay->take(candidate.id))
            if (bestInterface(ip) != index)
                requests.push_back({ip, 32});
    for (auto r : requests) {
        if (!ownsRange(effective.routes, r))
            continue;
        if (guard.refine(r, grants, table, candidate.local, peer, index)) {
            if (std::find(leased.begin(), leased.end(), r) == leased.end())
                leased.push_back(r);
            continue;
        }
        conflict = true;
        if (std::find(candidate.routes.begin(), candidate.routes.end(), r) != candidate.routes.end())
            missing.push_back(r);
    }
}
