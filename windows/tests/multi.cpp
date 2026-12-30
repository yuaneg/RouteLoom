#include "network/manager.h"
#include "network/forward/fake.h"
#include "network/forward/multi.h"
namespace {
void testPreferences() {
    DnsPreferences prefs;
    const string host = "service.example";
    Decision learned;
    learned.learn = true;
    learned.source = "native";
    learned.answer.packet.ttl = 20;
    prefs.update(host, {}, learned, 100);
    Decision comparison;
    prefs.update(host, "native", comparison, 10000);
    require(prefs.get(host, 20099) == "native" && prefs.get(host, 20100).empty(),
            "parallel comparison neither discards the previous source nor extends its TTL");
    learned.answer.packet.ttl = 600;
    prefs.update(host, {}, learned, 21000);
    require(prefs.get(host, 320999) == "native" && prefs.get(host, 321000).empty(),
            "a resolver preference expires after at most five minutes");
    learned.answer.packet.ttl = 0;
    prefs.update(host, {}, learned, 322000);
    require(prefs.get(host, 322000).empty(), "do not retain a zero TTL");
    learned.answer.packet.ttl = 30;
    for (int i = 0; i < 1025; ++i)
        prefs.update(to_string(i), {}, learned, 323000);
    require(prefs.get("0", 323001).empty() && prefs.get("1", 323001) == "native",
            "the preference map holds at most 1024 names");
    comparison.forget = true;
    prefs.update("1", "previous", comparison, 323002);
    require(prefs.get("1", 323002) == "native", "an old lookup cannot discard a new preference");
    prefs.update("1", "native", comparison, 323003);
    require(prefs.get("1", 323003).empty(), "forget a failed preferred resolver");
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
    auto detected = confirmPool("fixture", [&](string name) -> Ip {
        if (name.ends_with(".invalid") || name == "www.wikipedia.org" || name == "www.github.com")
            return pool.base + ++queries;
        return ipv4("8.8.8.8");
    });
    require(detected == pool, "confirm via alternate domains when domestic names bypass proxy");
    queries = 0;
    auto mixed = confirmPool("fixture", [&](string name) -> Ip {
        if (name.ends_with(".invalid") || name == "www.baidu.com" || name == "www.github.com")
            return pool.base + ++queries;
        return 0;
    });
    require(!mixed.length, "do not combine incomplete passes into synthetic pool evidence");
}
} // namespace

void testMulti() {
    testPreferences();
    require(resolverTimeout(1, true) == 1400 && resolverTimeout(2, true) == 700 &&
                resolverTimeout(3, true) == 466 && resolverTimeout(3, false) == 1400,
            "share the comparison budget while preserving the full timeout for scoped DNS");
    testExclusions();
    PassiveProbe hint;
    require(!hint.observe(ipv4("10.40.0.1"), {}, 1000) && hint.observe(ipv4("10.40.0.2"), {}, 2000),
            "passive hints");
    require(!hint.observe(ipv4("198.18.0.3"), {}, 3000) && hint.observe(ipv4("198.18.0.3"), {}, 32000),
            "passive cooldown");
    int sample = 0;
    auto pool = confirmPool("fixture", [&](string) { return ipv4("198.18.1.1") + sample++; });
    require(pool.length == 15 && sample == 5, "benchmark pool");
    require(!confirmPool("fixture", [](string) { return ipv4("10.0.0.4"); }).length,
            "fixed reply is not a pool");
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
    auto ask = [&](auto &line) {
        ++calls;
        return reply(line.id == "a" ? "10.20.1.1" : line.id == "z" ? "10.1.1.1" : "8.8.8.8");
    };
    auto result = chooseAnswer(lines, {local, first, second}, "", false, 1, ask);
    require(result.source == "a" && calls == 3, "most specific DNS owner");
    calls = 0;
    result = chooseAnswer(lines, {local, first, second}, "a", false, 1, ask);
    require(result.reused && calls == 1, "private DNS preference");
    auto changed = [&](auto &l) { return l.id == "a" ? reply("8.8.8.8") : ask(l); };
    result = chooseAnswer(lines, {local, first, second}, "a", false, 1, changed);
    require(!result.reused && result.forget && result.source == "z", "preference relearning");
    result = chooseAnswer(lines, {first}, "", true, 1, [](auto &) { return Answer{}; });
    require(result.answer.raw.empty() && !result.externalReply.has_value(),
            "restricted lookup cannot affect external resolver health");
    Packet many;
    for (Ip ip = ipv4("10.20.1.25"); ip > ipv4("10.20.1.0"); --ip) {
        many.ips.push_back(ip);
        many.ips.push_back(ip);
    }
    auto requests = routeTargets(lines, many, {ipv4("10.20.1.0"), 30});
    require(requests.size() == 16 && requests.front().first == ipv4("10.20.1.4") &&
                requests.back().first == ipv4("10.20.1.19") && requests.back().second == "a",
            "deduplicate and skip synthetic addresses before limiting repairs to 16 per response");
    local.egress = true;
    local.tunnel = true;
    local.synthetic = broad;
    result = chooseAnswer(lines, {local, second}, "", false, 1, [&](auto &) { return reply("10.20.1.1"); });
    require(result.source == "a", "synthetic pool isolation");
    result = chooseAnswer(lines, {local, first}, "", false, 1,
                          [&](auto &l) { return l.egress ? Answer{} : reply("8.8.8.8"); });
    require(result.failedExit && result.answer.raw.empty() && result.externalReply == false, "proxy outage");
    ResolverHealth health;
    health.record(result.externalReply);
    health.record(result.externalReply);
    health.record({});
    require(!health.degraded(), "two incomplete lookups do not disable external DNS");
    health.record(result.externalReply);
    require(health.degraded(), "three external DNS failures");
    DnsLine native;
    native.id = "native";
    calls = 0;
    auto fail = [&](auto &l) {
        ++calls;
        return l.egress ? Answer{} : reply("1.1.1.1");
    };
    result = chooseAnswer(lines, {local, native}, "", false, 1, fail);
    health.record(result.externalReply);
    require(!health.degraded(), "a working physical fallback restores external DNS");
    require(calls == 2 && result.source == "native" && result.failedExit && !result.learn,
            "reuse the parallel native answer without learning a proxy outage");
    calls = 0;
    result = chooseAnswer(lines, {local, native}, "native", false, 1, ask);
    require(calls == 2 && result.source == "system", "compare both paths again after proxy recovery");
    calls = 0;
    result = chooseAnswer(lines, {local, native}, "", false, 1, [&](auto &line) {
        ++calls;
        return line.egress ? Answer{"NXDOMAIN", {}} : reply("1.1.1.1");
    });
    require(calls == 2 && result.source == "system", "authoritative negative response");
    DnsLine split;
    split.tunnel = true;
    split.id = "split";
    calls = 0;
    result = chooseAnswer(lines, {local, split, native, first}, "", false, 1, [&](auto &line) {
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
    auto peers = [&](auto &l) {
        ++calls;
        return reply(l.index == 4 ? "8.8.8.8" : "1.1.1.1");
    };
    result = chooseAnswer({}, {native, tunnel}, "native", false, 1, peers, paths);
    require(result.source == "tun9" && !result.reused && !result.forget,
            "route specificity across non-VPN interfaces");
    calls = 0;
    result = chooseAnswer(lines, {native, first}, "native", false, 1, ask, paths);
    require(result.reused && calls == 1, "reuse native answer while exit still matches");
    result = chooseAnswer(
        lines, {native, first}, "", false, 1,
        [&](auto &l) { return l.id == "z" ? Answer{} : reply("8.8.8.8"); }, paths);
    require(!result.learn && result.source == "native", "incomplete comparison cannot pin public answer");
    result = chooseAnswer(
        lines, {native, first}, "", false, 1,
        [&](auto &l) { return l.id == "z" ? reply("10.1.2.3") : Answer{}; }, paths);
    require(result.learn && result.source == "z", "routed answers can be learned during outage");
    result = chooseAnswer(
        lines, {first}, "", false, 1,
        [&](auto &) {
            auto a = reply("10.1.2.3");
            a.packet.ttl = 0;
            return a;
        },
        paths);
    require(!result.learn, "zero TTL never learned");
    result = chooseAnswer(
        lines, {native, first}, "", false, 28,
        [&](auto &l) { return l.id == "native" ? Answer{"NXDOMAIN", {}} : reply("10.1.2.3"); }, paths);
    require(result.source == "z", "non-A fallback after native negative answer");
    auto rival = first;
    rival.id = "a";
    rival.order = 2;
    require(routeOwner({{"a", rival}, {"z", first}}, ipv4("10.1.1.1")).second == "z",
            "DNS route tie follows saved priority");
}
