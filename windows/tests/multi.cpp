#include "network/forward/multi.h"
void testMulti() {
    PassiveProbe hint;
    require(!hint.observe(ipv4("10.40.0.1"), {}, 1000) && hint.observe(ipv4("10.40.0.2"), {}, 2000),
            "passive hints");
    require(!hint.observe(ipv4("198.18.0.3"), {}, 3000) && hint.observe(ipv4("198.18.0.3"), {}, 32000),
            "passive cooldown");
    int sample = 0;
    auto pool = confirmPool([&](string) { return ipv4("198.18.1.1") + sample++; });
    require(pool.length == 15 && sample == 4, "benchmark pool");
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
}
