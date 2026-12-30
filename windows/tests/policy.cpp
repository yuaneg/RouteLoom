// Deterministic policy tests. No VPN drivers, credentials, network or UI.
#include "service/importer.h"
#include "service/profile.h"
#include "network/route_events.h"
#include "service/reconnect.h"
#include "service/version.h"
#include "network/diagnosis.h"
#include "network/transport.h"
#include "network/health.h"
#include "network/proxy.h"
#include <iostream>

void testMulti();

namespace {
template <class F> void reject(F test) {
    try {
        test();
    } catch (const std::runtime_error &) {
        return;
    }
    throw std::runtime_error("invalid input accepted");
}
void interaction() {
    require(trimField("　\u00a0 账号　A \u200b") == "账号　A" && trimField(" \n　\u00a0").empty(),
            "trim field edges without changing internal Unicode spaces");
    const LineStatus challenge{Phase::challenge, {}, 7};
    require(challenge.awaiting(7) && !challenge.awaiting(6) && !challenge.awaiting(0) &&
                !LineStatus{Phase::stopping, {}, 7}.awaiting(7) &&
                !LineStatus{Phase::challenge, {}, 8}.awaiting(7),
            "reject stale challenge submissions and cancellations");
    require(HealthTarget::parse("　10.42.0.1:000080　").format() == "10.42.0.1:80" &&
                HealthTarget::parse("  ").format().empty(),
            "normalize private service input");
    for (auto invalid : {"10.1.2.3:", "10.1.2.3:0", "10.1.2.3:65536", "10.1.2.3:1:", "010.1.2.3:80",
                         "172.32.0.1:80", "127.0.0.1:80", "8.8.8.8:53", "127.1:80"})
        reject([&] { HealthTarget::parse(invalid); });
    require(diagnosisHost(" _Git._tcp.Corp.Example. ") == "_Git._tcp.Corp.Example.",
            "preserve an absolute DNS query");
    for (auto invalid : {"", "git.example:443", "https://corp.example", "bad name", "a/b"})
        reject([&] { diagnosisHost(invalid); });
    reject([] { diagnosisHost(string(255, 'a')); });
    for (auto tag : {"2.01.1", "2.1.003", "2.3.", "-1.1.1", "2.1-beta", "2.1.3.4", "2.1.3/github"})
        reject([&] { updateTag(string(releasePrefix) + tag); });
    require(updateTag(string(releasePrefix) + "2.0.34") == "2.0.34", "canonical release");
}
void domainsAndProxy() {
    for (auto ip : {"1.2.3.4", "10.42.0.1", "255.255.255.255"})
        require(ipText(ipv4(ip)) == ip, "decimal IPv4 round trip");
    for (auto ip : {"1.2.3", "1.2.3.4.5", "10.01.1.1", "10.0..1", "10.256.0.1", "10.0.0.-1", "10.0.0.1x"})
        require(!ipv4(ip), "reject ambiguous IPv4");
    DnsLine a, b;
    a.only = domainsOf("Corp.Example., corp.example");
    b.observe("dhcp-option DOMAIN-SEARCH sub.corp.example");
    b.observe("dns server 1 address 10.0.5.4 127.0.0.1");
    require(a.only.size() == 1 && a.scope("a.sub.corp.example") > b.scope("a.sub.corp.example") &&
                !a.scope("badcorp.example"),
            "split DNS");
    require(b.servers == vector<Ip>{ipv4("10.0.5.4")}, "resolver validation");
    reject([] { domainsOf("a..com"); });
    require(domainsOf("Corp.Example， other.example.\tcorp.example") ==
                Strings{"corp.example", "other.example"},
            "domain separators");
    require(domainsOf("a.example　b.example\u00a0c.example") ==
                Strings{"a.example", "b.example", "c.example"},
            "pasted domains with ideographic and non-breaking spaces");
    require(proxyDomainsOf("*.Corp.Example.， *.corp.example backup.example") ==
                Strings{"*.corp.example", "backup.example"},
            "proxy normalization");
    reject([] { domainsOf("*.corp.example"); });
    for (auto value : {"com", "127.0.0.1", "corp.42", "corp.example:443", "https://corp.example"}) {
        reject([&] { domainsOf(value); });
        reject([&] { proxyDomainsOf(value); });
    }
    reject([] { proxyDomainsOf("*.com"); });
    DnsLine proxy;
    proxy.observe("dhcp-option DOMAIN-SEARCH LOCAL Corp.Example.");
    require(proxy.scope("host.local") > 0, "retain pushed single-label DNS search suffix");
    string domains = "corp.example, *.alternate.example";
    proxy.only = {"dns-only.example"};
    require(bypassRules(true, domains, proxy.domains, proxy.routes) ==
                Strings{"*.alternate.example", "*.corp.example", "corp.example"},
            "bare domains add subdomains, wildcard excludes apex, no single-label proxy override");
    domains.clear();
    require(bypassRules(true, domains, {}, {}) == Strings{"*.300.cn"}, "default proxy bypass");
    DnsLine subnet;
    subnet.routes = {{ipv4("10.42.16.0"), 20}, {ipv4("10.42.64.192"), 26}, {ipv4("10.42.64.200"), 32}};
    auto rules = bypassRules(true, domains, subnet.domains, subnet.routes);
    auto matches = [&](string s) { return std::find(rules.begin(), rules.end(), s) != rules.end(); };
    require(rules.size() == 1 + 16 + 64 && matches("10.42.16.*") && matches("10.42.31.*") &&
                !matches("10.42.32.*") && !matches("10.42.15.*") && matches("10.42.64.192") &&
                matches("10.42.64.255") && !matches("10.42.64.191") && !matches("10.42.64.*"),
            "non-octet proxy bypass has exact CIDR boundaries and no duplicate host");
    require(bypassRules(false, domains, proxy.domains, proxy.routes).empty(), "proxy bypass disabled");
}

void proxyUpdates() {
    ProxySchedule schedule;
    require(schedule.due({}, 100), "clean abandoned exceptions on startup");
    schedule.complete(100, true);
    require(!schedule.due({}, 8000), "idle without a lease");
    Strings desired{"corp.example", "*.corp.example", "corp.example"};
    require(schedule.due(desired, 8000), "a new lease is immediate");
    schedule.requested = desired;
    schedule.complete(8000, true);
    require(!schedule.due(desired, 11999) && schedule.due(desired, 12000) && schedule.due({}, 8001),
            "recheck active system proxy every four seconds, release immediately");
    schedule.requested.clear();
    schedule.complete(12000, false);
    require(!schedule.due({}, 15999) && schedule.due({}, 16000), "retry even after the last lease closes");

    ProxyOverrides empty;
    auto added = empty.reconcile(desired, true);
    require(added.value == "corp.example;*.corp.example" && added.reconcile(desired, true) == added &&
                added.reconcile({}, false) == empty,
            "idempotent lease and restoration of an absent setting");
    ProxyOverrides blank{string{}, {}, false};
    require(blank.reconcile(desired, true).reconcile({}, true) == blank,
            "preserve an explicitly empty value");
    ProxyOverrides user{"CORP.EXAMPLE;<local>;;manual;", {}, false};
    require(user.reconcile(desired, false) == user, "do not enable a bypass when system proxy is off");
    auto live = user.reconcile(desired, true);
    require(live.added == "*.corp.example" && live.reconcile({}, true) == user,
            "never claim existing exceptions, including case variants and empty fields");
    auto next = live.reconcile({"*.corp.example", "another.example"}, true);
    require(next.added == "*.corp.example;another.example" && next.reconcile(desired, false) == user,
            "overlapping lines release only the remaining shared override");
    live.value = "manual;*.corp.example;new;*.corp.example";
    require(live.reconcile({}, true).value == "manual;*.corp.example;new",
            "drop the appended occurrence and preserve intervening user edits");
    live.value = "other";
    require(live.reconcile(desired, true).value == "other;corp.example;*.corp.example",
            "reconcile after a third party replaces the exception list");
}

void credentials() {
    require(!parseCounter({}) && parseCounter("0") == 0 && parseCounter("12345") == 12345,
            "missing counters differ from an already used first window");
    for (auto invalid : {"", "1x", "-2", " 5", "18446744073709551615", "18446744073709551616"})
        reject([&] { parseCounter(invalid); });
    require(freshWindow(24, {}) && !freshWindow(25, {}) && !freshWindow(59, {}) && !freshWindow(31, 1) &&
                !freshWindow(1, 2) && freshWindow(60, 1),
            "wait through the final five seconds, retries and clock rollback");
    require(singleLine(" 01234 ") && !singleLine(string("0\0x", 3)), "manual challenge preserves spaces");
    Profile login;
    login.user = "alice";
    login.password = "prefix";
    require(!login.needsLogin() && login.needsLogin(Cause::auth), "retry rejected password");
    login.dynamic = true;
    require(login.needsLogin(), "password prefix cannot substitute for TOTP seed");
    login.seed = "JBSWY3DPEHPK3PXP";
    require(!login.needsLogin() && !has(login.storageSummary(), login.seed) &&
                !has(login.storageSummary(), login.password),
            "never display saved secrets");
    require(login.needsLogin(Cause::privateKey) && !login.needsLogin(Cause::auth),
            "private key failure must not discard a TOTP seed or prefix");
    Profile old, next;
    old.user = next.user = "alice";
    old.password = "saved";
    old.keyPassword = "key";
    next.retainCredentials(old, false);
    require(next.password == "saved" && next.keyPassword == "key", "editor retains blank credentials");
    next.password.clear();
    next.user = "bob";
    reject([&] { next.retainCredentials(old, false); });
    next.user = old.user;
    reject([&] { next.retainCredentials(old, true); });
    next.dynamic = true;
    reject([&] { next.retainCredentials(old, false); });
    next.seed = "JBSWY3DPEHPK3PXP";
    next.retainCredentials(old, false);
    require(next.password.empty(), "static password must not become a TOTP prefix");
    auto replacement = next;
    replacement.seed = "jbsw Y3DP EHPK 3PXP";
    replacement.retainCredentials(next, false);
    require(replacement.seed == next.seed, "allow literal spaces in a pasted seed");
    for (auto invalid : {"     ", "JBSWY3DPEHPK3PXP\n", "\tJBSWY3DPEHPK3PXP", "ABCDEFG", "ABCDEFGH=AA"}) {
        replacement.seed = invalid;
        reject([&] { replacement.retainCredentials(next, false); });
    }

    Profile cert;
    cert.certOnly = true;
    require(!cert.needsLogin() && cert.needsLogin(Cause::privateKey) && !cert.hasCredentials() &&
                cert.storageSummary() == "客户端证书",
            "certificate-only login and key password retry");
    Profile limits;
    limits.user = limits.password = string(512, 'a');
    limits.keyPassword = string(240, 'b');
    limits.validateCredentials();
    limits.password += "b";
    reject([&] { limits.validateCredentials(); });
    limits.dynamic = true;
    limits.seed = string(512, 'A');
    limits.password = string(241, 'a');
    reject([&] { limits.validateCredentials(); });
    limits.password.pop_back();
    limits.validateCredentials();
    limits.keyPassword += 'a';
    reject([&] { limits.validateCredentials(); });
    for (auto line : {"a\nb", "\v", "\xC2\x85", "\xE2\x80\xA8", "\xE2\x80\xA9"}) {
        require(!singleLine(line), "reject multiline verification codes");
        limits.keyPassword = line;
        reject([&] { limits.validateCredentials(); });
    }
}
void importer() {
    const string base = "client\ndev tun\nremote vpn.example\n";
    auto parsed =
        parseConfig(base + "http-proxy 'proxy.example' 00080 # proxy\nsocks-proxy 10.0.0.1 65535\n");
    require(parsed.content == base + "http-proxy proxy.example 80\nsocks-proxy 10.0.0.1 65535\n",
            "normalize proxy host and port");
    for (auto line :
         {"http-proxy a 0", "http-proxy b 65536", "http-proxy c 80 user.txt", "socks-proxy x -1",
          "http-proxy \"a b\" 1", "http-proxy host 8080x", "static-challenge OTP 0", "remote # missing",
          "dev-node outside", "up run.cmd", "<ca>\nunknown block", "ca secret.pem"})
        reject([&] { parseConfig(base + line); });
    const auto challenge = base + "auth-user-pass user.txt\nstatic-challenge \"One time code\" 0 # prompt\n";
    parsed = parseConfig(challenge);
    require(parsed.login && !has(parsed.content, "user.txt") && has(parsed.content, "static-challenge"),
            "static challenge requires an account and discards the credential file");
    reject([&] { parseConfig(challenge + "static-challenge OTP 1"); });
    for (auto line : {"static-challenge OTP 2", "static-challenge \"unfinished 0", "static-challenge 0"})
        reject([&] { parseConfig(base + "auth-user-pass\n" + line); });
    auto attach = [](const string &key, const string &) { return "<" + key + ">\nPEM\n</" + key + ">\n"; };
    require(has(parseConfig(base + "ca ca.pem", attach).content, "<ca>\nPEM\n</ca>"),
            "expand a validated attachment");
    reject([&] { parseConfig(base + "ca a\nca b\n", attach); });
    auto options = base + "keepalive 10 60\ncipher AES-128-CBC\ndhcp-option DNS 10.0.0.1\n";
    parsed = parseConfig(options, {}, ConfigUse::customDns);
    require(parsed.ping && parsed.timer && parsed.cipher == "AES-128-CBC" &&
                !has(parsed.content, "dhcp-option") &&
                has(parseConfig(options, {}, ConfigUse::connect).content, "dhcp-option"),
            "explicit DNS override leaves heartbeat and cipher settings intact");
    auto local = base + "route 10.0.0.0 255.0.0.0\ndhcp-option DNS 10.0.0.1\nregister-dns\n";
    require(parseConfig(local).content == base &&
                parseConfig(local, {}, ConfigUse::connect).content == local &&
                parseConfig(local + "route-nopull\n").content == local + "route-nopull\n" &&
                parseConfig(local + "block-outside-dns\n").content == local + "block-outside-dns\n",
            "use pushed policy on import, preserve explicit Windows restrictions and existing profiles");
    reject([&] { parseConfig(base + "askpass file.txt"); });
    const auto verbose = base + "verb 6\nmute 10\nauth-retry interact\n";
    require(parseConfig(verbose).content == verbose &&
                parseConfig(verbose, {}, ConfigUse::connect).content == base,
            "session controls runtime verbosity and authentication retries");
    ConfigDirectives reader;
    require(reader.read("<ca>").empty() && reader.read("route 10.0.0.0 255.0.0.0").empty() &&
                reader.read("dhcp-option DNS 10.0.0.1").empty() && reader.read("</ca>").empty() &&
                reader.read("\troute\t10.0.0.1") == "route 10.0.0.1",
            "ignore inline material while inspecting routing and DNS");
}
// Expected server order and heartbeat additions from macos/src/reconnect.rs.
// Cover both default protocols, fixed and randomized starts, and a full wrap.
void serverMatrix() {
    struct Protocol {
        string proto, force, order;
    };
    const Protocol protocols[] = {
        {"tcp", "tcp", "ac"}, {"tcp", "udp", "bd"}, {"tcp", "tcp-client", "c"}, {"tcp", "udp4", "d"},
        {"tcp", "", "abcd"},  {"udp", "tcp", "c"},  {"udp", "udp", "abd"},      {"udp", "tcp-client", "c"},
        {"udp", "udp4", "d"}, {"udp", "", "abcd"},
    };
    const std::pair<string, string> timers[] = {
        {"", "ping 10\nping-restart 0\n"}, {"keepalive 15 90\n", ""},
        {"ping 20\n", "ping-restart 0\n"}, {"ping-restart 10\n", "ping 10\n"},
        {"ping-exit 120\n", "ping 10\n"},  {"ping 1\nping-restart 0\n", ""},
    };
    const Strings remotes = {"remote a 1\n", "remote b 2 udp\n", "remote c 3 tcp-client\n",
                             "remote d 4 udp4\n"};
    const string embedded = "<cert>\nping 99\nremote e 5\n</cert>\n";
    for (const auto &[proto, force, order] : protocols) {
        string header = "client\ndev tun\nproto " + proto + "\n";
        string base = header;
        for (const auto &remote : remotes)
            base += remote;
        base += embedded;
        if (!force.empty())
            base += "proto-force " + force + "\n";
        for (const auto &[timer, defaults] : timers) {
            for (bool random : {false, true}) {
                auto config = parseConfig(base + timer + (random ? "remote-random\n" : ""));
                auto text = config.content + heartbeatDefaults(config.ping, config.timer);
                for (size_t n = 0; n < 5; ++n) {
                    constexpr size_t offset = 17;
                    auto expected = order[(n + (random ? offset : 0)) % order.size()];
                    require(selectRemote(text, n, offset) ==
                                header + remotes[expected - 'a'] + embedded + timer + defaults,
                            "unexpected server or heartbeat for " + proto + "/" + force + " attempt " +
                                to_string(n));
                }
            }
        }
    }
}
void reconnect() {
    require(!requiresAccount("# auth-user-pass\nremote static-challenge.example\n"
                             "<cert>\nauth-user-pass\n</cert>\n; static-challenge OTP 0\n") &&
                requiresAccount("client\n  auth-user-pass\t\n") &&
                requiresAccount("static-challenge \"OTP\" 0\n"),
            "recognize only active login directives");
    require(classify("AUTH_FAILED") == Cause::auth && classify("VERIFY ERROR") == Cause::config &&
                classify(">PASSWORD:Verification Failed: 'Private Key'") == Cause::privateKey &&
                classify(">PASSWORD:Verification Failed: 'Auth'") == Cause::auth &&
                !shouldRetry(Cause::privateKey, true) &&
                classify("AUTH_FAILED,Data channel cipher negotiation failed (no shared cipher)") ==
                    Cause::config &&
                classify("Connection reset") == Cause::network,
            "retry classification");
    require(connectionStage(">STATE:1,GET_CONFIG,,,,") == "正在获取线路配置" &&
                connectionStage(">STATE:2,ADD_ROUTES,,,,") == "正在设置分流路由" &&
                connectionStage(">LOG:3,N,RESOLVE: Cannot resolve host address: private.invalid")
                        .find("private") == string::npos &&
                connectionStage(">PASSWORD:Need 'Auth' username/password").empty() &&
                connectionStage(">STATE:4,UNTRUSTED,more text").empty(),
            "display only recognized connection stages");
    const string config = "proto tcp\nremote a 1\nremote b 2 udp\nremote c 3 tcp-client\nproto-force tcp\n"
                          "static-challenge \"Code\" 0\n<cert>\nremote cert\n\n</cert>\n";
    auto first = selectRemote(config, 0, 1);
    require(has(first, "remote a 1") && !has(first, "remote b 2") && !has(first, "remote c 3") &&
                has(first, "static-challenge") && has(first, "<cert>\nremote cert\n\n</cert>"),
            "choose compatible endpoint without changing challenge or certificate");
    require(has(selectRemote(config, 1, 0), "remote c 3") && first == selectRemote(config, 2, 0) &&
                has(selectRemote(config + "remote-random\n", 0, 1), "remote c 3"),
            "rotate eligible endpoints");
    reject([] { selectRemote("remote vpn 1234 udp\nproto-force tcp\n", 0, 0); });
    require(heartbeatDefaults(false, false) == "ping 10\nping-restart 0\n" &&
                heartbeatDefaults(true, true).empty() && heartbeatDefaults(false, true) == "ping 10\n" &&
                heartbeatDefaults(true, false) == "ping-restart 0\n",
            "preserve explicit heartbeat timers");
    RetryPlan plan;
    for (auto n : {3, 6, 12, 24, 48, 60, 60})
        require(plan.advance(Cause::network, false, false) == n, "capped retry delay");
    require(plan.advance(Cause::network, true, false) == 3, "reset retry delay after success");
    auto previous = plan.endpoint;
    plan.learnedDns = "10.0.0.1";
    require(plan.advance(Cause::unknown, true, true) == 1 && plan.endpoint == previous &&
                plan.learnedDns == "10.0.0.1",
            "route adjustment uses the same endpoint and DNS");
    require(shouldRetry(Cause::pathChanged, true) && plan.advance(Cause::pathChanged, true, false) == 0 &&
                plan.endpoint == previous + 1 && plan.learnedDns.empty(),
            "transport switch rotates servers and forgets the old server's DNS");
}
void schedule() {
    RouteSchedule events(true);
    require(events.due(10, 1) && !events.due(30009, 1) && events.due(30010, 1), "30 second safety check");
    require(!events.due(31000, 2) && !events.due(31070, 3) && events.due(31100, 4),
            "coalesce for 100 ms without starvation");
    events.retry(31100);
    require(!events.due(33099, 4) && events.due(33100, 4), "retry missing interface");
    RouteSchedule fallback(false);
    require(fallback.due(0, 0) && !fallback.due(999, 0) && fallback.due(1000, 0), "subscription fallback");
}
void transfer() {
    RouteManager manager;
    const Prefix shared{0x0a01010a, 32}, child{0x0a0101ff, 32};
    const vector<Prefix> installed{shared, child};
    manager.publish("a", {2, installed, 5});
    auto revision = manager.revision();
    manager.publish("a", {2, installed, 5});
    require(manager.revision() == revision, "no event loop on unchanged claims");
    Claim candidate{1, {shared}, 7};
    require(manager.plan("z", {}, &candidate).effective == vector<Prefix>{shared} &&
                manager.plan("a", {}).effective == installed && manager.revision() == revision,
            "a provisional line must not cause a live peer to reconnect");
    manager.publish("z", candidate);
    require(manager.revision() != revision, "new live line wakes peers");
    auto plan = manager.plan("a", {});
    require(plan.effective == vector<Prefix>{child} && plan.install == plan.effective, "saved order wins");
    auto path = [](Ip) { return ExitPath{7, 32}; };
    vector<SystemRoute> table{{shared, true, false, true, 5}, {shared, false, false, true, 7}};
    require(!plan.needsRestart(installed, table, path), "working backup stays connected");
    require(plan.needsRestart(installed, table, [](Ip) { return ExitPath{5, 32}; }), "wrong exit");
    require(plan.needsRestart(installed, table, [](Ip) { return ExitPath{7, 24}; }), "not exact");
    require(manager.plan("a", {shared}).needsRestart(installed, table, path), "LAN exclusion wins");
    require(plan.needsRestart(installed, {table.back()}, path), "no missing backup");
    table.pop_back();
    require(plan.needsRestart(installed, table, path), "no unverified standby");
    manager.release("z");
    auto handback = manager.plan("a", {});
    require(handback.effective == installed && !handback.needsRestart(installed, table, path),
            "disconnected peer releases its host");
    require(handback.needsRestart({child}, table, path), "restore missing host");
    manager.release("a");
    require(manager.plan("a", {}).effective.empty(), "no inactive claim");
}
void partition() {
    // Same reversed four-line fixture as macOS multiple_vpns_partition_every_address.
    const Prefix broad{0x0a4d0000, 16}, child{0x0a4d1500, 24}, narrow{0x0a4d1580, 25}, lan{0x0a4d15c0, 26};
    RouteManager manager;
    manager.publish("a", {4, {child}});
    manager.publish("b", {3, {narrow}});
    manager.publish("z", {2, {child}});
    manager.publish("c", {1, {broad}});
    vector<RoutePlan> plans;
    for (auto id : {"c", "z", "b", "a"})
        plans.push_back(manager.plan(id, {lan}));
    for (Ip ip = broad.base; ip < broad.base + 65536; ++ip) {
        int expected = lan.contains(ip) ? -1 : narrow.contains(ip) ? 2 : child.contains(ip) ? 1 : 0;
        int found = -1, installed = -1, bits = 0;
        for (int i = 0; i < 4; ++i) {
            if (longestMatch(plans[i].effective, ip)) {
                require(found < 0, "duplicate route ownership");
                found = i;
            }
            if (auto match = longestMatch(plans[i].install, ip); match && match->length >= bits) {
                require(match->length != bits, "ambiguous OS winner");
                bits = match->length;
                installed = i;
            }
        }
        require(expected == found && installed == found, "LAN, more-specific and order partition");
    }
    require(!ownsRange(plans[0].effective, broad) && ownsRange(plans[0].effective, {broad.base, 32}),
            "temporary repair must not span a new owner's grant");
    manager.release("z");
    require(!manager.plan("a", {lan}).effective.empty(), "failover to saved backup");
    manager.publish("z", {2, {child}});
    require(manager.plan("a", {lan}).effective.empty(), "restored saved priority after reconnect");

    Ip local = broad.base + 2, gateway = broad.base + 1;
    RouteManager endpoints;
    const vector<Prefix> pushed{child, narrow, broad, {gateway, 32}, {local, 32}};
    endpoints.publish("own", {1, pushed, 3, local, gateway});
    auto plan = endpoints.plan("own", {});
    require(plan.install == pushed && !plan.needsRestart(pushed, {}, {}),
            "tunnel endpoints keep their native adapter routes");
    require(plan.effective.size() == 16 && !longestMatch(plan.effective, local) &&
                !longestMatch(plan.effective, gateway) && ownsRange(plan.effective, child),
            "business ranges exclude endpoints and collapse nested grants");
    for (Ip ip = broad.base; ip < broad.base + 65536; ++ip)
        require(std::count_if(plan.effective.begin(), plan.effective.end(),
                              [&](Prefix r) { return r.contains(ip); }) == (ip != local && ip != gateway),
                "each business address belongs to exactly one fragment");
    endpoints.publish("own", {1, {broad, child}, 3});
    require(endpoints.plan("own", {}).effective == vector<Prefix>{broad},
            "reconnect can move tunnel endpoints outside the pushed range");

    const Prefix entire{0x0a000000, 8}, direct{0x0a000000, 12};
    Claims many{{"own", {1, {entire}}}, {"other", {2, {}}}};
    for (Ip n = 0; n < 20; ++n)
        many.at("other").grants.push_back({entire.base + n * 47047, 32});
    require(allocateRoutes(many, "own", {direct}).size() == 4 &&
                allocateRoutes(many, "own", {entire}).empty(),
            "rival hosts under an excluded LAN cannot exhaust the final route budget");
    reject([&] { allocateRoutes(many, "own", {}); });
    DnsLine limit;
    for (Ip n = 0; n < maxRoutes; ++n)
        limit.addRoute({entire.base + n, 32});
    limit.addRoute(limit.routes.front());
    require(limit.routes.size() == maxRoutes, "an exact duplicate does not consume a slot");
    limit.full = true;
    limit.servers = {entire.base + 256};
    limit.extendRoutes(0);
    require(limit.routes.size() == maxRoutes + 1, "never silently truncate a DNS extension");
    reject([&] { allocateRoutes({{"own", {1, limit.routes}}}, "own", {}); });
    limit.addRoute(entire);
    endpoints.publish("own", {1, limit.routes});
    auto compact = endpoints.plan("own", {});
    require(compact.effective == vector<Prefix>{entire} && compact.install == compact.effective,
            "check the final route limit after collapsing covered hosts, even when the parent came last");
}
void dns() {
    DnsLine scoped;
    for (auto invalid :
         {"dhcp-option DNSMODE full extra", "dns server 1 DNS 10.0.0.1", "dhcp-option address 10.0.0.1",
          "dns server 1 DOMAIN corp.example", "dhcp-option resolve-domains corp.example"})
        scoped.observe(invalid);
    require(!scoped.full && scoped.domains.empty() && scoped.servers.empty(),
            "reject malformed modes and option names from the wrong DNS syntax");
    scoped.observe("dhcp-option\tDNS\t10.0.0.1");
    scoped.routes = {{ipv4("10.0.0.0"), 8}};
    require(scoped.servers.size() == 1 && scoped.reachable(scoped.routes, 0).servers.empty(),
            "reachable DNS without a scope is not an active resolver");
    scoped.observe("dhcp-option DNSMODE FULL");
    scoped.observe("dhcp-option DNSMODE");
    require(scoped.reachable(scoped.routes, 0).full, "malformed mode does not cancel an explicit mode");
    scoped.observe("dhcp-option DNSMODE auto");
    scoped.observe("dns search-domains\tCorp.Example.");
    require(!scoped.full && scoped.scope("git.corp.example") &&
                scoped.reachable(scoped.routes, 0).servers == scoped.servers,
            "automatic mode selects only named domains");
    DnsLine first, second;
    first.id = "z";
    first.order = 1;
    first.only = {"corp.example"};
    first.routes = {{0x0a000000, 8}};
    second = first;
    second.id = "a";
    second.order = 2;
    second.domains = {"team.corp.example"};
    std::map<string, DnsLine> lines{{second.id, second}, {first.id, first}};
    require(selectOwner(lines, "git.team.corp.example") == first.id, "manual pin and saved priority");
    require(selectOwner(lines, "badcorp.example").empty(), "suffix boundary");
    require(routeOwner(lines, 0x0a123456).second == first.id, "same priority for DNS and routes");
    lines["a"].routes.push_back({0x0a120000, 16});
    require(routeOwner(lines, 0x0a123456).second == second.id, "more specific route");
    first.servers = {0x0a000001};
    first.full = true;
    first.index = 7;
    auto starting = first.pending();
    require(starting.id == first.id && starting.order == first.order && starting.routes.empty() &&
                starting.servers.empty() && !starting.full && starting.scope("git.corp.example"),
            "do not publish unverified ownership during connection");
    auto hidden = first.reachable({}, 0);
    require(!hidden.full && hidden.servers.empty() && hidden.scope("git.corp.example"),
            "unreachable pinned domain stays private");
    require(starting.relayState(true) == DnsState::pending && hidden.relayState(true) == DnsState::failed &&
                first.relayState(false) == DnsState::ready,
            "a missing pinned server cannot be replaced by a system resolver");
    hidden.only.clear();
    require(hidden.relayState(true) == DnsState::ready && hidden.relayState(false) == DnsState::failed,
            "recover when the default resolver returns");
    LineHealth h;
    h.begin(100);
    auto failed = h.evaluate(100, true, DnsState::failed);
    require(failed.phase == Phase::degraded && failed.desired() && failed.established() &&
                failed.details == "智能 DNS 不可用" && h.evaluate(100, true, DnsState::fallback).connected(),
            "preserve an established tunnel during DNS outages or native fallback");
    h.conflict = true;
    auto combined = h.evaluate(100, false, DnsState::failed);
    require(combined.phase == Phase::noRoutes &&
                combined.details == "无匹配路由 · 部分路由冲突 · 智能 DNS 不可用",
            "show all warnings without losing the primary state");
    h.wake(100);
    require(h.evaluate(101, true, DnsState::failed).phase == Phase::checking,
            "DNS failure cannot hide wake validation");
}
void transport() {
    // Mirrors the macOS transport_switch_policy trace. Only a stable switch
    // away from an unresponsive tunnel should reconnect the VPN.
    TransportWatch path;
    require(!path.observe(7, true, 0, 0), "initial VPN path");
    require(!path.observe(2, false, 100, 0) && !path.observe(7, true, 500, 0) && !path.pending,
            "transient change");
    require(!path.observe(2, false, 1000, 0) && !path.observe(2, false, 2499, 0) &&
                path.observe(2, false, 2500, 0) && !path.observe(2, false, 4000, 0),
            "stable change");
    require(!path.observe(7, true, 5000, 0) && !path.observe(7, true, 7000, 0), "physical path changed");
    require(!path.observe(2, false, 8000, 0) && !path.observe(2, false, 10000, 9000), "still receiving");
    require(!path.observe(0, false, 12000, 9000) && !path.observe(0, false, 13000, 9000) &&
                !path.unavailable(21999) && path.unavailable(22000),
            "missing path grace");
    require(!path.lost(41999, 9000) && !path.lost(42000, 20000) && path.lost(42000, 9000),
            "persistent missing path and no reply");
    require(!path.observe(2, false, 42001, 9000) && !path.unavailable(42001), "path recovery");
}
void diagnosis() {
    DnsLine line;
    line.index = 7;
    line.servers = {0x0a000001};
    line.only = {"corp.example"};
    line.routes = {{0x0a000000, 8}, {0x0a010102, 32}};
    auto report = diagnosisReport("git.corp.example", {{0x0a010102, 7}, {0x0a000008, 3}}, {{"办公", line}});
    require(has(report, "办公 · 10.1.1.2 → 接口 7 · 出口匹配") &&
                has(report, "办公 · 10.0.0.0/8 → 接口 7 · 出口不符") && has(report, "办公 · 10.0.0.1"),
            "actual vs intended route and resolver");
    report = diagnosisReport("badcorp.example", {{0xc0000201, 0}}, {{"办公", line}});
    require(has(report, "未找到路由") && has(report, "没有匹配的业务路由") && !has(report, "10.0.0.1"),
            "no route or suffix");
    require(has(diagnosisReport("unavailable", {}, {}), "没有返回 IPv4"), "no addresses");
}
void health() {
    HealthSchedule schedule;
    LineHealth initial;
    initial.begin(500);
    require(schedule.statsDue(500) && schedule.serviceDue(500) && schedule.echoDue(initial, 500),
            "first probes start when the binding is ready");
    require(!schedule.statsDue(10499) && !schedule.serviceDue(10499) && !schedule.echoDue(initial, 10499) &&
                schedule.statsDue(10500) && schedule.serviceDue(10500) && schedule.echoDue(initial, 10500),
            "independent ten second health intervals");
    require(!initial.stalled(40000), "absence of a first statistics sample is not a stalled stream");
    initial.gateway.missed = 3;
    require(schedule.echoDue(initial, 20500) && !schedule.echoDue(initial, 30500) &&
                schedule.serviceDue(30500) && schedule.echoDue(initial, 80500),
            "unsupported gateway backs off independently of service checks");
    initial.wake(81000);
    schedule = {};
    require(schedule.echoDue(initial, 81000) && schedule.statsDue(81000) && schedule.serviceDue(81000) &&
                !initial.stalled(120000),
            "wake schedules immediate probes without inventing statistics");
    initial.missingTransport = true;
    initial.failures = 3;
    require(initial.evaluate(82000, true).details == "内网服务连续检测失败",
            "service degradation takes priority over an unavailable path");
    initial.outside = true;
    require(initial.evaluate(82000, true).details == "检测地址不在本线路路由内" &&
                initial.evaluate(82000, false).phase == Phase::noRoutes,
            "scope and no-routes status take priority");
    initial.begin(83000);
    require(initial.evaluate(83000, true).connected() && !initial.failures && !initial.outside &&
                !initial.waking && !initial.missingTransport,
            "new binding must not inherit old health failures");
    LineHealth traffic;
    traffic.begin(0);
    traffic.stats(1, 100);
    traffic.counters(5, 1, 100);
    for (int i = 1; i <= 7; ++i)
        traffic.counters(5, 1 + i, i * 5000);
    require(traffic.evaluate(35000, true).phase == Phase::degraded && !traffic.stalled(35000),
            "one way traffic does not prove an engine outage");
    traffic.counters(12, 9, 40000);
    require(traffic.evaluate(40000, true).connected() && !traffic.shouldEcho(40000), "reply clears warning");
    traffic.wake(50000);
    traffic.stats(4000, 51000);
    traffic.counters(350, 800, 51000);
    require(traffic.evaluate(51000, true).phase == Phase::checking && traffic.shouldEcho(51000),
            "first post-wake totals are baselines");
    traffic.stats(4100, 52000);
    require(traffic.evaluate(52000, true).connected(), "new authenticated reply after wake");
    require(traffic.evaluate(72000, true).phase == Phase::checking && !traffic.stalled(81999) &&
                traffic.stalled(82000),
            "unresponsive engine must also have stopped receiving");
    traffic.alive(82000);
    require(!traffic.stalled(82000), "independent evidence of life");
    LineHealth h;
    h.waitingForAdapter = true;
    require(h.evaluate(50, false).phase == Phase::checking, "adapter is still starting");
    h.waitingForAdapter = false;
    h.alive(100);
    require(h.evaluate(100, true).connected(), "online");
    require(h.evaluate(100, false).phase == Phase::noRoutes, "no routes");
    for (int i = 1; i <= 8640; ++i) {
        h.gateway.observe(0, i * 10000);
        require(!h.gateway.lost(i * 10000), "silent gateway should not disconnect");
    }
    require(h.evaluate(86400000, true).phase == Phase::checking, "quiet tunnel stays up");
    h.gateway.observe(1, 86400100);
    h.gateway.observe(1, 86410100);
    h.gateway.observe(0, 86420100);
    h.gateway.observe(0, 86430100);
    require(h.evaluate(86430100, true).phase == Phase::checking, "verify learned gateway");
    h.gateway.observe(0, 86440100);
    require(h.gateway.lost(86440100), "confirmed outage");
    h.wake(90000000);
    require(!h.gateway.lost(90000000) && h.evaluate(90000000, true).phase == Phase::checking, "wake grace");
    h.alive(90000100);
    for (int i = 1; i <= 3; ++i)
        h.service(false, 90000100 + i * 10000);
    auto degraded = h.evaluate(90030100, true);
    require(degraded.phase == Phase::degraded && degraded.established() && degraded.desired() &&
                !degraded.connected() && !h.gateway.lost(90030100),
            "service failure only degrades");
    h.service(true, 90040100);
    h.conflict = true;
    require(h.evaluate(90040100, true).phase == Phase::degraded, "probe success cannot clear route conflict");
    h.conflict = false;
    require(h.evaluate(90040100, true).connected(), "recovered");
    require(shouldRetry(Cause::network, false) && shouldRetry(Cause::unknown, true) &&
                !shouldRetry(Cause::unknown, false) && !shouldRetry(Cause::auth, true) &&
                !shouldRetry(Cause::helper, true) && !shouldRetry(Cause::config, true),
            "retry policy");
    require(!LineStatus{Phase::stopping, {}}.desired() && !LineStatus{Phase::error, {}}.active() &&
                LineStatus{Phase::retry, {}}.desired(),
            "switch state");
}
} // namespace
int main() try {
    testMulti();
    interaction();
    credentials();
    importer();
    serverMatrix();
    domainsAndProxy();
    proxyUpdates();
    reconnect();
    schedule();
    transfer();
    partition();
    dns();
    transport();
    diagnosis();
    health();
    std::cout << "Import, authentication, reconnect, route scheduling, handoff, 65536 addresses, DNS, "
                 "transport, diagnosis, health "
                 "and switch state passed\n";
} catch (const std::exception &e) {
    std::cerr << e.what() << '\n';
    return 1;
}
