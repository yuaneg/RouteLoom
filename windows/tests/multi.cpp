#include "network/forward/multi.h"
namespace {
void testPartition() {
    Prefix broad{ipv4("10.77.0.0"), 16}, child{ipv4("10.77.21.0"), 24},
        narrow{ipv4("10.77.21.128"), 25}, lan{ipv4("10.77.21.192"), 26};
    RouteManager manager;
    // Connect in reverse order, including a lexical ID tie-break trap.
    manager.publish("a", {4, {child}});
    manager.publish("b", {3, {narrow}});
    manager.publish("z", {2, {child}});
    manager.publish("c", {1, {broad}});
    vector<RoutePlan> plans;
    for (auto id : {"c", "z", "b", "a"})
        plans.push_back(manager.plan(id, {lan}));
    for (Ip ip = broad.base; ip < broad.base + 65536; ++ip) {
        int expected = lan.contains(ip) ? -1 : narrow.contains(ip) ? 2 : child.contains(ip) ? 1 : 0;
        int effective = -1, installed = -1, length = 0;
        for (int i = 0; i < 4; ++i) {
            for (auto r : plans[i].effective)
                if (r.contains(ip)) {
                    require(effective == -1, "duplicate ownership");
                    effective = i;
                }
            for (auto r : plans[i].install)
                if (r.contains(ip) && r.length >= length) {
                    require(r.length != length, "ambiguous route metric");
                    length = r.length;
                    installed = i;
                }
        }
        require(effective == expected && installed == expected, "every IPv4 address has the intended owner");
    }
    manager.release("z");
    require(!manager.plan("a", {lan}).effective.empty(), "failover to saved backup");
    manager.publish("z", {2, {child}});
    require(manager.plan("a", {lan}).effective.empty(), "restored saved priority after reconnect");
}

void testExclusions() {
    Prefix grant{ipv4("10.0.0.0"), 8}, pool{ipv4("10.42.0.0"), 24};
    vector<SyntheticPool> pools{{pool, 7}};
    vector<SystemRoute> table{{grant, true, false, true, 12}, {{0, 0}, false, false, false, 1}};
    auto cuts = [&] {
        return verifiedExclusions(pools, table, {grant}, {pool.base + 1, pool.base + 2}, 12);
    };
    require(cuts().empty(), "absent tunnel cannot withdraw VPN routes");
    table.push_back({{0, 0}, false, false, false, 7});
    require(cuts().empty(), "competing default not evidence");
    table.push_back({{ipv4("10.42.0.0"), 16}, false, false, false, 7});
    table.push_back({{pool.base + 128, 25}, false, true, false, 4});
    auto blocked = cuts();
    auto plan = allocateRoutes({{"vpn", {1, {grant}}}}, "vpn", blocked);
    for (Ip offset = 0; offset < 256; ++offset) {
        bool protectedIp = offset == 1 || offset == 2 || offset >= 128;
        require(std::any_of(plan.begin(), plan.end(), [&](Prefix r) {
            return r.contains(pool.base + offset);
        }) == protectedIp, "preserve DNS, gateway, and rival ranges");
    }
    table.push_back({{ipv4("10.42.0.0"), 16}, false, false, false, 5});
    require(cuts().empty(), "equal path blocks exclusion");
    table.pop_back();
    pools.front().index = 12;
    require(cuts().empty(), "ignore own interface");
    Prefix host{ipv4("8.8.8.8"), 32};
    table.push_back({{ipv4("8.8.8.0"), 24}, false, false, false, 7});
    require(verifiedExclusions({{{ipv4("8.8.8.0"), 24}, 7}}, table, {host}, {}, 12) ==
                vector<Prefix>{host}, "public host inside a confirmed custom pool");
    int queries = 0;
    auto detected = confirmPool([&](string name) -> Ip {
        if (name.ends_with(".invalid") || name == "www.wikipedia.org" || name == "www.github.com")
            return pool.base + ++queries;
        return ipv4("8.8.8.8");
    });
    require(detected == pool, "confirm via alternate domains when domestic names bypass proxy");
    queries = 0;
    auto mixed = confirmPool([&](string name) -> Ip {
        if (name.ends_with(".invalid") || name == "www.baidu.com" || name == "www.github.com")
            return pool.base + ++queries;
        return 0;
    });
    require(!mixed.length, "do not combine incomplete passes into synthetic pool evidence");
}
} // namespace

void testMulti() {
    testPartition();
    testExclusions();
    PassiveProbe hint;
    require(!hint.observe(ipv4("10.40.0.1"), {}, 1000) && hint.observe(ipv4("10.40.0.2"), {}, 2000),
            "passive hints");
    require(!hint.observe(ipv4("198.18.0.3"), {}, 3000) && hint.observe(ipv4("198.18.0.3"), {}, 32000),
            "passive cooldown");
    int sample = 0;
    auto pool = confirmPool([&](string) { return ipv4("198.18.1.1") + sample++; });
    require(pool.length == 15 && sample == 5, "benchmark pool");
    require(!confirmPool([](string) { return ipv4("10.0.0.4"); }).length, "fixed reply is not a pool");
    auto broad = *parseRoute("route 10.0.0.0 255.0.0.0"), child = *parseRoute("route 10.20.0.0 255.255.0.0");
    require(routeFilter("route 10.0.0.0 255.0.0.0") == "pull-filter ignore \"route 10.0.0.0 255.0.0.0\"\n" &&
                routeFilter("route 10.0.0.0 255.0.0.0 net_gateway").empty() &&
                routeFilter("route 8.8.0.0 255.255.0.0").empty() &&
                routeFilter("route 10.0.0.0 255.0.0.0 vpn_gateway\"").empty(),
            "selective pushed route filters");
    RouteManager manager;
    manager.publish("z", {1, {broad}});
    manager.publish("a", {2, {broad, child}});
    auto covers = [](const vector<Prefix> &routes, Ip ip) {
        return std::any_of(routes.begin(), routes.end(), [&](auto r) { return r.contains(ip); });
    };
    auto lan = *parseRoute("route 10.30.1.0 255.255.255.0");
    auto z = manager.plan("z", {lan}).effective, a = manager.plan("a", {lan}).effective;
    require(covers(z, ipv4("10.40.0.1")) && !covers(z, lan.base) && !covers(z, child.base) &&
                a == vector<Prefix>{child},
            "shared route ownership");
    require(manager.plan("z", {}).install == vector<Prefix>{broad}, "keep broad session alive");
    auto nearby = *parseRoute("route 10.21.0.0 255.255.0.0");
    require(!covers(manager.plan("z", {nearby}).install, child.base), "LAN split cannot shadow another VPN");
    manager.release("z");
    require(covers(manager.plan("a", {}).effective, lan.base), "route handoff");
    DnsLine first, second, local;
    first.id = "z";
    first.routes = {broad};
    first.order = 1;
    second.id = "a";
    second.routes = {child};
    second.order = 2;
    local.id = "system";
    std::map<string, DnsLine> lines{{"z", first}, {"a", second}};
    auto reply = [](string address) {
        Packet p;
        p.positive = true;
        p.ips = {ipv4(address)};
        return Answer{"ok", p};
    };
    std::atomic<int> calls = 0;
    auto ask = [&](auto &line, uint64_t until) {
        ++calls;
        return reply(line.id == "a" ? "10.20.1.1" : line.id == "z" ? "10.1.1.1" : "8.8.8.8");
    };
    auto result = chooseAnswer(lines, {local, first, second}, "", false, 1, ask);
    require(result.source == "a" && calls == 3, "most specific DNS owner");
    calls = 0;
    result = chooseAnswer(lines, {local, first, second}, "a", false, 1, ask);
    require(result.reused && calls == 1, "private DNS preference");
    auto changed = [&](auto &l, uint64_t until) { return l.id == "a" ? reply("8.8.8.8") : ask(l, until); };
    result = chooseAnswer(lines, {local, first, second}, "a", false, 1, changed);
    require(!result.reused && result.source == "z", "preference relearning");
    result = chooseAnswer(lines, {first}, "", true, 1, [](auto &, auto) { return Answer{}; });
    require(result.answer.raw.empty(), "restricted lookup failed closed");
    local.egress = true;
    local.tunnel = true;
    local.synthetic = broad;
    result =
        chooseAnswer(lines, {local, second}, "", false, 1, [&](auto &, auto) { return reply("10.20.1.1"); });
    require(result.source == "a", "synthetic pool isolation");
    result = chooseAnswer(lines, {local, first}, "", false, 1,
                          [&](auto &l, auto) { return l.egress ? Answer{} : reply("8.8.8.8"); });
    require(result.failedExit && result.answer.raw.empty(), "proxy outage");
    DnsLine native;
    native.id = "native";
    calls = 0;
    auto fail = [&](auto &l, auto) {
        ++calls;
        return l.egress ? Answer{} : reply("1.1.1.1");
    };
    result = chooseAnswer(lines, {local, native}, "", false, 1, fail);
    require(calls == 2 && result.source == "native" && result.failedExit && !result.learn,
            "reuse the parallel native answer without learning a proxy outage");
    calls = 0;
    result = chooseAnswer(lines, {local, native}, "native", false, 1, ask);
    require(calls == 2 && result.source == "system", "compare both paths again after proxy recovery");
    calls = 0;
    result = chooseAnswer(lines, {local, native}, "", false, 1, [&](auto &line, auto) {
        ++calls;
        return line.egress ? Answer{"NXDOMAIN", {}} : reply("1.1.1.1");
    });
    require(calls == 2 && result.source == "system", "authoritative negative response");
    DnsLine split;
    split.tunnel = true;
    split.id = "split";
    calls = 0;
    result = chooseAnswer(lines, {local, split, native, first}, "", false, 1, [&](auto &line, auto) {
        ++calls;
        return reply(line.id == native.id ? "10.20.1.1" : "10.1.1.1");
    });
    require(calls == 3 && result.source == "native", "longer VPN route wins, excluding unrelated tunnels");
    calls = 0;
    result = chooseAnswer(lines, {local, native}, "", false, 28, ask);
    require(calls == 1 && result.source == "system", "non-A queries stay on a working proxy");
    calls = 0;
    result = chooseAnswer(lines, {local, native}, "", false, 28, fail);
    require(calls == 2 && result.source == "native", "non-A queries defer direct DNS until proxy failure");
    calls = 0;
    result = chooseAnswer(lines, {local, native}, "system", false, 28, fail);
    require(calls == 2 && result.source == "native", "preferred proxy failure still allows non-A fallback");

    DnsLine vpn;
    vpn.id = "vpn";
    vpn.servers = {ipv4("10.1.2.3"), ipv4("10.22.0.1"), ipv4("10.50.5.6")};
    vpn.routes = {{ipv4("10.1.0.0"), 16}};
    vpn.extendRoutes(vpn.servers[1]);
    require(vpn.routes.size() == 1, "unselected DNS must not add routes");
    vpn.only = {"corp.example"};
    vpn.extendRoutes(vpn.servers[1]);
    require(vpn.routes.size() == 2 && vpn.routes.back() == Prefix{vpn.servers[2], 32},
            "only uncovered server needs a DNS route");
    auto partial = vpn.reachable({}, vpn.servers[1]);
    require(partial.servers == vector<Ip>{vpn.servers[1]}, "gateway DNS stays reachable");
    auto lost = vpn.reachable({}, 0);
    require(lost.servers.empty() && lost.scope("git.corp.example"), "pin retained when route lost");

    native.index = 4;
    DnsLine tunnel;
    tunnel.tunnel = true;
    tunnel.index = 9;
    tunnel.id = "tun9";
    auto paths = [](Ip ip) -> ExitPath {
        return ip == ipv4("8.8.8.8") ? ExitPath{4, 0} : ExitPath{9, 24};
    };
    auto peers = [&](auto &l, auto) {
        ++calls;
        return reply(l.index == 4 ? "8.8.8.8" : "1.1.1.1");
    };
    result = chooseAnswer({}, {native, tunnel}, "native", false, 1, peers, paths);
    require(result.source == "tun9" && !result.reused, "route specificity across non-VPN interfaces");
    calls = 0;
    result = chooseAnswer(lines, {native, first}, "native", false, 1, ask, paths);
    require(result.reused && calls == 1, "reuse native answer while exit still matches");
    result = chooseAnswer(lines, {native, first}, "", false, 1, [&](auto &l, auto) {
        return l.id == "z" ? Answer{} : reply("8.8.8.8");
    }, paths);
    require(!result.learn && result.source == "native", "incomplete comparison cannot pin public answer");
    result = chooseAnswer(lines, {native, first}, "", false, 1, [&](auto &l, auto) {
        return l.id == "z" ? reply("10.1.2.3") : Answer{};
    }, paths);
    require(result.learn && result.source == "z", "routed answers can be learned during outage");
    result = chooseAnswer(lines, {first}, "", false, 1, [&](auto &, auto) {
        auto a = reply("10.1.2.3");
        a.packet.ttl = 0;
        return a;
    }, paths);
    require(!result.learn, "zero TTL never learned");
    result = chooseAnswer(lines, {native, first}, "", false, 28, [&](auto &l, auto) {
        return l.id == "native" ? Answer{"NXDOMAIN", {}} : reply("10.1.2.3");
    }, paths);
    require(result.source == "z", "non-A fallback after native negative answer");
    auto rival = first;
    rival.id = "a";
    rival.order = 2;
    require(routeOwner({{"a", rival}, {"z", first}}, ipv4("10.1.1.1")).second == "z",
            "DNS route tie follows registration, not lexical order");
}
