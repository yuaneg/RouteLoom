#include "service/session.h"
#include "network/health.h"
#include "network/lease.h"
#include "desktop/Updates.h"
#include <winrt/base.h>
#include <iostream>
namespace {
template <class F> void reject(F f) {
    try {
        f();
    } catch (std::exception const &) {
        return;
    }
    throw std::runtime_error("Rejected input was accepted");
}
void testRelay(const string &request, const string &response) {
    // Use only private test sockets. A truncated UDP reply must be retried
    // over TCP, preserving the request and the original answer.
    auto addr = endpoint(INADDR_LOOPBACK, 0);
    Socket listener(INVALID_SOCKET), upstream(INVALID_SOCKET);
    int len = sizeof addr;
    // Windows can reserve long disjoint ranges for TCP and UDP. Avoid
    // retrying sequential OS-assigned ports in the same excluded range.
    for (int attempt = 0; attempt < 32; ++attempt) {
        Socket candidate(socket(AF_INET, SOCK_STREAM, 0));
        Socket datagram(socket(AF_INET, SOCK_DGRAM, 0));
        addr.sin_port = htons(static_cast<unsigned short>(20000 + std::hash<string>{}(randomId()) % 28000));
        if (!bind(datagram, (sockaddr *)&addr, len) && !bind(candidate, (sockaddr *)&addr, len)) {
            require(!listen(candidate, 1), "DNS TCP fixture");
            listener.fd = std::exchange(candidate.fd, INVALID_SOCKET);
            upstream.fd = std::exchange(datagram.fd, INVALID_SOCKET);
            break;
        }
        auto error = WSAGetLastError();
        require(error == WSAEADDRINUSE || error == WSAEACCES, "DNS fixture bind failed");
    }
    require(listener.fd != INVALID_SOCKET, "no free TCP/UDP fixture port");
    auto frame = [](const string &b) { return string{char(b.size() >> 8), char(b.size())} + b; };
    DnsLine source;
    source.local = INADDR_LOOPBACK;
    source.servers = {INADDR_LOOPBACK};
    source.port = ntohs(addr.sin_port);
    source.id = "test";
    DnsRelay relay([source] { return DnsSources{source}; });
    DnsLine line = source;
    line.id = "vpn";
    line.only = {"example.com"};
    line.routes = {{ipv4("10.0.0.0"), 8}};
    require(relay.join(line, 0) && relay.owner("www.example.com") == "vpn", "DNS relay startup");
    auto clientAddress = endpoint(INADDR_LOOPBACK, relay.port());
    Socket client(socket(AF_INET, SOCK_DGRAM, 0));
    client.timeout(4000);
    upstream.timeout(4000);
    require(dial(client, clientAddress, 1000) && sendAll(client, request), "DNS query");
    sockaddr_in peer{};
    char raw[1024];
    auto n = recvfrom(upstream, raw, sizeof raw, 0, (sockaddr *)&peer, &len);
    require(n == int(request.size()) && string(raw + 2, n - 2) == request.substr(2), "DNS upstream");
    auto truncated = string(raw, n);
    truncated[2] = char(0x83);
    require(sendto(upstream, truncated.data(), int(truncated.size()), 0, (sockaddr *)&peer, len) > 0,
            "DNS truncation");
    auto answer = [&] {
        require(ready(listener, 3000), "DNS TCP fallback");
        Socket c(accept(listener, nullptr, nullptr));
        c.timeout(2000);
        auto expected = frame(request);
        int count = recv(c, raw, int(expected.size()), MSG_WAITALL);
        require(count == int(expected.size()) && string(raw, 2) == expected.substr(0, 2) &&
                    string(raw + 4, count - 4) == expected.substr(4),
                "DNS TCP question");
        auto reply = response;
        reply.replace(0, 2, raw + 2, 2);
        require(sendAll(c, frame(reply)), "DNS TCP upstream");
    };
    answer();
    n = recv(client, raw, sizeof raw, 0);
    require(n > 0 && string(raw, n) == response, "UDP DNS answer");
    require(relay.take("vpn") == vector<Ip>{ipv4("10.0.0.1")},
            "Only authorized CNAME addresses produce leases");
    Socket tcp(socket(AF_INET, SOCK_STREAM, 0));
    tcp.timeout(4000);
    require(dial(tcp, clientAddress, 1000) && sendAll(tcp, frame(request)), "DNS TCP query");
    answer();
    auto expected = frame(response);
    n = recv(tcp, raw, int(expected.size()), MSG_WAITALL);
    require(n > 0 && string(raw, n) == expected, "DNS TCP reply");
    shutdown(tcp, SD_BOTH);
    relay.leave("vpn");
    require(relay.owner("www.example.com").empty(), "DNS teardown");
}

// Exercise the relay end to end on private sockets. Server counters tell us
// which DNS providers actually received a name, independently of the result.
struct LocalResolver {
    DnsLine line;
    Socket sock{socket(AF_INET, SOCK_DGRAM, 0)};
    std::atomic<int> count = 0;
    std::atomic<Ip> answer;
    std::atomic<int> rcode = 0;
    std::atomic<bool> wrongId = false;
    std::atomic<int> skip = 0;
    std::jthread thread;
    LocalResolver(string id, Ip ip) : answer(ip) {
        auto addr = endpoint(INADDR_LOOPBACK, 0);
        int len = sizeof addr;
        require(!bind(sock, (sockaddr *)&addr, len) && !getsockname(sock, (sockaddr *)&addr, &len),
                "local DNS responder bind");
        line.local = INADDR_LOOPBACK;
        line.servers = {INADDR_LOOPBACK};
        line.port = ntohs(addr.sin_port);
        line.id = id;
        thread = std::jthread([this](std::stop_token stop) {
            while (!stop.stop_requested()) {
                if (!ready(sock, 40))
                    continue;
                char raw[512];
                sockaddr_in client{};
                int len = sizeof client;
                int n = recvfrom(sock, raw, sizeof raw, 0, (sockaddr *)&client, &len);
                if (n < 12 || ntohl(client.sin_addr.s_addr) != INADDR_LOOPBACK)
                    continue;
                string bytes(raw, n);
                const bool probe = has(bytes, "\7invalid");
                if (!probe) {
                    if (++count <= skip)
                        continue;
                    if (wrongId)
                        bytes[0] ^= 1;
                }
                int code = probe ? 3 : rcode.load();
                bytes[2] = char(0x81);
                bytes[3] = char(0x80 | code);
                if (auto ip = htonl(answer.load()); !code && ip) {
                    bytes[7] = 1;
                    bytes.append("\xc0\x0c\0\1\0\1\0\0\0\074\0\4", 12);
                    bytes.append(reinterpret_cast<const char *>(&ip), sizeof ip);
                }
                sendto(sock, bytes.data(), int(bytes.size()), 0, (sockaddr *)&client, len);
            }
        });
    }
};

void testResolverChanges() {
    std::atomic<unsigned> scans = 0;
    DnsLine source;
    source.id = "local";
    source.local = INADDR_LOOPBACK;
    source.servers = {INADDR_LOOPBACK};
    DnsRelay relay([&] {
        ++scans;
        return DnsSources{source};
    });
    DnsLine vpn;
    vpn.id = "vpn";
    require(relay.join(vpn, 0), "join resolver notification fixture");
    auto waitForScan = [&](unsigned minimum) {
        for (int i = 0; i < 40 && scans < minimum; ++i)
            Sleep(50);
        require(scans >= minimum, "network change must refresh DNS before the five-second fallback");
    };
    waitForScan(2); // Initial join and first worker pass.
    auto before = scans.load();
    relay.events.notify();
    waitForScan(before + 1);
    relay.leave(vpn.id);
}
void testDirectDns(const string &request) {
    const auto host = ipv4("203.0.113.42"), other = host + 1, fake = ipv4("198.18.0.33");
    LocalResolver direct("physical", host), proxy("system", fake);
    proxy.line.egress = proxy.line.tunnel = true;
    DnsLine vpn;
    vpn.id = "business";
    vpn.routes = {{host, 32}}; // Route only: there is no VPN resolver.
    DnsRelay relay([&] { return DnsSources{proxy.line, direct.line}; });
    require(relay.join(vpn, 0), "direct DNS relay");
    Socket client(socket(AF_INET, SOCK_DGRAM, 0));
    client.timeout(3000);
    require(dial(client, endpoint(INADDR_LOOPBACK, relay.port()), 1000), "direct DNS client");
    auto ask = [&](vector<Ip> ips, int code, int hits) {
        require(sendAll(client, request), "direct DNS query");
        char data[512];
        int n = recv(client, data, sizeof data, 0);
        require(n > 12 && (data[3] & 15) == code && inspect(string(data, n), request).ips == ips,
                "direct DNS answer or response code");
        require(direct.count == hits && proxy.count == hits, "each eligible path queried once");
    };
    ask({host}, 0, 1);
    require(relay.take(vpn.id) == vector<Ip>{host}, "direct /32 answer belongs to the VPN");
    direct.answer = other;
    ask({fake}, 0, 2);
    proxy.answer = 0;
    ask({}, 0, 3); // NODATA
    proxy.rcode = 3;
    ask({}, 3, 4); // NXDOMAIN
    proxy.rcode = 2;
    ask({other}, 0, 5); // SERVFAIL
    proxy.rcode = 0;
    proxy.answer = fake;
    ask({fake}, 0, 6);
    DnsLine routeOnly;
    routeOnly.id = "native-vpn";
    routeOnly.routes = {{other, 32}};
    routeOnly.full = true;
    routeOnly.servers = {INADDR_LOOPBACK};
    routeOnly.only = {"example.com"};
    relay.publishRoutes(routeOnly);
    require(relay.owner("www.example.com").empty(), "native DNS cannot claim a relay suffix");
    ask({other}, 0, 7);
    require(relay.take(routeOnly.id) == vector<Ip>{other}, "native route selects a direct answer");
    relay.leave(routeOnly.id);
    ask({fake}, 0, 8);
    vpn.only = {"example.com"};
    relay.update(vpn);
    ask({}, 2, 8); // A pinned question never reaches either external resolver.
    relay.leave(vpn.id);
}
void testDnsDeadlines(const string &request) {
    LocalResolver native("direct", ipv4("8.8.8.8"));
    native.line.servers.assign(3, INADDR_LOOPBACK);
    native.skip = 2;
    DnsRelay relay([&] { return DnsSources{native.line}; });
    DnsLine vpn;
    vpn.id = "private";
    require(relay.join(vpn, 0), "DNS deadline relay");
    Socket client(socket(AF_INET, SOCK_DGRAM, 0));
    client.timeout(3000);
    require(dial(client, endpoint(INADDR_LOOPBACK, relay.port()), 1000), "DNS deadline client");
    auto ask = [&] {
        require(sendAll(client, request), "DNS deadline query");
        char bytes[512];
        auto n = recv(client, bytes, sizeof bytes, 0);
        require(n > 12, "DNS deadline response");
        auto raw = string(bytes, n);
        return std::pair{raw[3] & 15, inspect(raw, request).ips};
    };
    require(ask() == std::pair{0, vector<Ip>{native.answer.load()}} && native.count == 3,
            "each server has a chance after two timeouts");
    native.wrongId = true;
    require(ask() == std::pair{2, vector<Ip>{}} && native.count == 6,
            "discard mismatched upstream IDs and restore the original client ID");
    require(relay.hasBase() && ask().first == 2 && relay.hasBase() && ask().first == 2 && !relay.hasBase(),
            "count consecutive failures by question, not by server");
    native.wrongId = false;
    native.rcode = 3;
    require(ask().first == 3 && relay.hasBase(), "a valid negative DNS answer restores resolver health");
    relay.leave(vpn.id);
}

void testSmartRelay(const string &request) {
    auto publicIp = ipv4("8.8.8.8"), privateIp = ipv4("10.1.2.3");
    LocalResolver native("native", publicIp), vpn("vpn", privateIp), rival("rival", ipv4("10.1.2.99"));
    vpn.line.full = true;
    vpn.line.order = 1;
    vpn.line.routes = {{ipv4("10.0.0.0"), 8}};
    DnsRelay relay([&] { return DnsSources{native.line}; });
    require(relay.join(vpn.line, 0), "smart relay startup");
    Socket client(socket(AF_INET, SOCK_DGRAM, 0));
    client.timeout(3000);
    require(dial(client, endpoint(INADDR_LOOPBACK, relay.port()), 1000), "smart DNS client");
    auto ask = [&] {
        require(sendAll(client, request), "smart query");
        char data[512];
        int n = recv(client, data, sizeof data, 0);
        require(n > 12, "smart DNS response");
        return inspect(string(data, n), request).ips;
    };
    require(ask() == vector<Ip>{privateIp} && native.count == 1 && vpn.count == 1,
            "compare primary and full VPN");
    require(ask() == vector<Ip>{privateIp} && native.count == 1 && vpn.count == 2,
            "reuse only the resolver, not its answer");
    vpn.answer = ipv4("9.9.9.9");
    require(ask() == vector<Ip>{publicIp} && native.count == 2 && vpn.count == 3,
            "relearn after private network answer changes");
    vpn.answer = privateIp;
    rival.line.domains = {"www.example.com"};
    rival.line.order = 2;
    require(relay.join(rival.line, 0), "second relay registration");
    require(ask() == vector<Ip>{rival.answer.load()} && rival.count == 1 && native.count == 2 &&
                vpn.count == 3,
            "server suffix is private");
    vpn.line.only = {"example.com"};
    relay.update(vpn.line);
    require(ask() == vector<Ip>{privateIp} && vpn.count == 4 && rival.count == 1 && native.count == 2,
            "manual domain pin beats longer server suffix");
    auto offline = vpn.line;
    offline.servers.clear();
    relay.update(offline);
    require(ask().empty() && vpn.count == 4 && rival.count == 1 && native.count == 2,
            "unreachable pin must never fan out");
    relay.leave("vpn");
    require(ask() == vector<Ip>{rival.answer.load()} && rival.count == 2 && native.count == 2,
            "remaining resolver takes over on disconnect");
    relay.leave("rival");
}

void testDns() {
    testResolverChanges();
    using namespace std::string_literals;
    auto request = "\x12\x34\x01\0\0\1\0\0\0\0\0\0\3www\7example\3com\0\0\1\0\1"s;
    auto q = inspect(request);
    require(q.name == "www.example.com" && q.kind == 1, "question");
    auto response = request;
    response[2] = char(0x81);
    response[3] = char(0x80);
    response[7] = 3;
    response += "\xc0\014\0\5\0\1\0\0\0\074\0\6\3vpn\xc0\020"s;
    response += "\3vpn\xc0\020\0\1\0\1\0\0\0\074\0\4\012\0\0\1"s;
    response += "\3bad\xc0\020\0\1\0\1\0\0\0\074\0\4\012\0\0\2"s;
    testRelay(request, response);
    testDnsDeadlines(request);
    testDirectDns(request);
    testSmartRelay(request);
    auto packet = inspect(response, request);
    require(packet.positive && packet.ips == vector<Ip>{ipv4("10.0.0.1")} && packet.ttl == 60,
            "CNAME ownership");
    auto different = request;
    different[0]++;
    reject([&] { inspect(response, different); });
    different = request;
    different[13] = 'x';
    reject([&] { inspect(response, different); });
    reject([&] { inspect(response.substr(0, response.size() - 1), request); });
    auto cycle = request;
    cycle[12] = char(0xc0);
    cycle[13] = 12;
    reject([&] { inspect(cycle); });
    PendingDns pending;
    std::promise<void> started, release;
    auto done = release.get_future();
    auto leader = std::async(std::launch::async, [&] {
        return pending.lookup(1, q, false, request, GetTickCount64() + 1500, [&] {
            started.set_value();
            done.wait_for(2s);
            return response;
        });
    });
    started.get_future().wait();
    std::atomic<int> duplicates = 0;
    auto other = request;
    other[0]++;
    auto duplicate = [&] {
        ++duplicates;
        return response;
    };
    auto mismatch = other;
    mismatch[2] ^= 1;
    require(pending.lookup(1, q, false, mismatch, GetTickCount64() + 200, duplicate).empty(),
            "different flags not shared");
    auto unblock = std::async(std::launch::async, [&] {
        Sleep(100);
        release.set_value();
    });
    auto shared = pending.lookup(1, q, false, other, GetTickCount64() + 1500, duplicate);
    require(!duplicates && leader.get() == response && shared[0] == other[0] &&
                shared.substr(1) == response.substr(1),
            "concurrent query IDs");
    pending.lookup(1, q, false, request, GetTickCount64() + 1500, duplicate);
    require(duplicates == 1, "completed response must not be replayed");
}
void testNetwork() {
    Profile login;
    login.probe = "10.0.0.1:443";
    login.validate();
    for (auto invalid : {"10.0.0.1:443:", "10.0.0.1:0", "10.0.0.1:65536", "203.0.113.1:443"}) {
        login.probe = invalid;
        reject([&] { login.validate(); });
    }
    GatewayHealth health;
    health.observe(1, 1000);
    health.observe(1, 2000);
    for (int n = 0; n < 3; n++)
        health.observe(0, 12000 + n * 10000);
    require(health.lost(32000), "gateway outage");
    health.alive(33000);
    require(!health.lost(33000), "gateway recovery");
    Prefix grant{ipv4("10.20.0.0"), 16};
    SystemRoute own{grant, true, false, false};
    SystemRoute overlap{{grant.base, 24}, false, true, false};
    require(repairs({grant}, {own, overlap}, 0).empty(), "LAN precedence");
    overlap.local = false;
    overlap.otherVpn = true;
    require(repairs({grant}, {own, overlap}, 0).empty(), "VPN precedence");
    overlap.otherVpn = false;
    require(repairs({grant}, {own, overlap}, 0).size() == 2, "split conflict");
    require(!parseRoute("route 100.64.0.1") && !parseRoute("route 198.18.1.2"), "reserved networks");
    RouteLease::Request lease{1, ipv4("10.1.1.1"), ipv4("1.2.3.4"), grant.base, 16, grant.base, 24};
    require(lease.allowed(), "valid route lease");
    lease.target = ipv4("1.2.3.4");
    require(!lease.allowed(), "invalid lease");
}
void testUpdates() {
    require(versionParts(updateTag("https://github.com/yuaneg/RouteLoom/releases/tag/v2.0.30")) >
                versionParts("2.0.9"),
            "numeric version");
    reject([] { updateTag("https://github.com/other/RouteLoom/releases/tag/v2.0.31"); });
    reject([] { updateTag("https://github.com/yuaneg/RouteLoom/releases/tag/v2.0.31-rc"); });
}
} // namespace
int main(int argc, char **argv) try {
    winrt::init_apartment();
    WSADATA data;
    require(!WSAStartup(MAKEWORD(2, 2), &data), "Winsock");
    if (argc == 2 && string(argv[1]) == "adapterSplit" && getenv("ROUTELOOM_TEST_ADAPTER")) {
        // Opt-in only: two localhost TLS servers, two existing matching adapters.
        // Keep the user's system DNS unchanged. Never let OpenVPN pick a third-party TAP.
        const bool tap = string(getenv("ROUTELOOM_TEST_ADAPTER")) == "tap";
        if (tap) {
            TapLease a, b;
            auto first = a.acquire(), second = b.acquire();
            require(first && second && !first->empty() && !second->empty() && first != second,
                    "two idle dedicated RouteLoom TAP adapters required");
        }
        const auto target = ipv4("10.255.253.124"), outside = ipv4("1.1.1.1");
        const auto child = ipv4("10.255.253.121"), sibling = ipv4("10.255.253.122");
        auto before = bestPath(target), internet = bestPath(outside);
        for (auto ip : {target, child, sibling, ipv4("10.255.251.2"), ipv4("10.255.252.2")})
            require(before.index && bestPath(ip).index == before.index && bestPath(ip).length == 0 &&
                        internet.index,
                    "fixture subnet already in use");
        DnsRelay relay([] { return DnsSources{}; });
        struct Fixture {
            Profile p;
            std::unique_ptr<Session> client;
            Fixture(int order, DnsRelay &relay, bool tap) {
                p.id = randomId();
                p.position = order;
                p.file = fs::absolute(order == 1 ? "client.ovpn" : "second/client.ovpn");
                p.certOnly = true;
                p.automatic = p.repair = p.bypass = false;
                auto config = p.config(true);
                require(has(config, "\nremote 127.0.0.1 ") &&
                            has(config, tap ? "windows-driver tap-windows6" : "windows-driver ovpn-dco"),
                        "local adapter test configuration required");
                p.file.clear();
                p.save(config);
                client = std::make_unique<Session>(p, &relay);
                client->prepare = [order, tap](string &raw) {
                    auto log = "adapter" + to_string(order) + ".log";
                    if (tap)
                        require(has(raw, "\ndev-node \"RouteLoom TAP "), "dedicated TAP required");
                    else
                        raw += "dev-node \"OpenVPN Data Channel Offload" + string(order == 2 ? " #2" : "") +
                               "\"\n";
                    raw += "log-append \"" + (fs::current_path() / log).generic_string() + "\"\n";
                };
            }
            ~Fixture() {
                client->shutdown();
                try {
                    p.remove();
                } catch (...) {
                }
            }
        } first(1, relay, tap), backup(2, relay, tap);
        auto waitFor = [&](auto predicate, string message) {
            for (int i = 0; i < 300; ++i) {
                if (predicate())
                    return;
                Sleep(100);
            }
            auto summary = [](Fixture &f) {
                auto state = f.client->snapshot();
                return state.summary() + " interface " + to_string(state.network.index) + ", routes " +
                       to_string(state.network.routes.size());
            };
            string paths;
            for (auto ip : {target, child, sibling, outside}) {
                auto path = bestPath(ip);
                paths += " " + ipText(ip) + " -> " + to_string(path.index) + "/" + to_string(path.length);
            }
            throw std::runtime_error(message + ": " + summary(first) + " / " + summary(backup) + paths);
        };
        auto unchanged = [&] {
            auto path = bestPath(outside);
            return path.index == internet.index && path.length == internet.length;
        };
        auto uses = [](Fixture &f, Ip ip, int bits) {
            auto s = f.client->snapshot();
            auto path = bestPath(ip);
            return s.established() && s.network.index && path.index == s.network.index && path.length == bits;
        };
        backup.client->start();
        waitFor([&] { return uses(backup, target, 32) && uses(backup, child, 32); }, "backup startup");
        first.client->start();
        auto partitioned = [&] {
            return uses(first, target, 32) && uses(first, sibling, 30) && uses(backup, child, 32) &&
                   backup.client->snapshot().network.routes.size() == 1 && unchanged();
        };
        waitFor(partitioned, "reverse order, shared host and more-specific route");
        Sleep(3000);
        require(partitioned(), "unstable route ownership");
        std::cout << (tap ? "TAP" : "DCO") << " adapters " << first.client->snapshot().network.index
                  << " and " << backup.client->snapshot().network.index << ", external interface "
                  << internet.index << ", reverse start /32 priority and /30 split passed" << std::endl;
        first.client->shutdown();
        waitFor(
            [&] {
                return uses(backup, target, 32) && uses(backup, child, 32) &&
                       bestInterface(sibling) == before.index && unchanged();
            },
            "backup handoff");
        backup.client->shutdown();
        waitFor(
            [&] {
                for (auto ip : {target, child, sibling, ipv4("10.255.251.2"), ipv4("10.255.252.2")})
                    if (bestInterface(ip) != before.index || bestPath(ip).length != before.length)
                        return false;
                return unchanged();
            },
            "route cleanup");
        std::cout << "Live adapter handoff, external path and route cleanup passed\n";
        return 0;
    }
    if (argc == 2 && string(argv[1]) == "installedService" && getenv("ROUTELOOM_TEST_INSTALLED")) {
        Management m;
        string pin = "01";
        for (int i = 1; i < 32; i++)
            pin += ":01";
        m.open("client\ndev null\nauth-user-pass\ndns server -128 address 127.0.0.1\nremote 127.0.0.1 "
               "1\npeer-fingerprint " +
                   pin + "\n",
               {});
        m.command("signal SIGTERM");
        for (int i = 0; i < 100; i++) {
            if (ready(m.channel, 100)) {
                char b[4096];
                if (recv(m.channel, b, sizeof b, 0) <= 0)
                    return 0;
            }
        }
        throw std::runtime_error("Engine exit timeout");
    }
    if (argc == 2 && string(argv[1]) == "loopbackTls" && getenv("ROUTELOOM_TEST_LOOPBACK")) {
        Profile p;
        p.id = randomId();
        p.file = fs::absolute("client.ovpn");
        p.certOnly = true;
        p.automatic = p.repair = false;
        auto config = p.config(true);
        p.file.clear();
        p.save(config);
        Profile other = p;
        other.id = randomId();
        other.file = fs::absolute("second/client.ovpn");
        auto secondConfig = other.config(true);
        other.file.clear();
        other.save(secondConfig);
        // Exercise the real Windows management password prompt on one of
        // the two pinned loopback tunnels. Never save the fixture password.
        other.certOnly = false;
        other.user = "local-test";
        other.password = "test-only@mock.invalid";
        Session s(p), second(other);
        s.prepare = [](string &raw) {
            require(has(raw, "\nremote 127.0.0.1 "), "fixture");
            raw.replace(raw.find("dev tun\n"), 8, "dev null\nifconfig-noexec\nroute-noexec\n");
        };
        second.prepare = s.prepare;
        s.start();
        second.start();
        for (int i = 0; i < 300 && s.snapshot().active() && second.snapshot().active(); i++) {
            if (s.snapshot().established() && second.snapshot().established())
                break;
            Sleep(100);
        }
        auto firstState = s.snapshot(), secondState = second.snapshot();
        s.shutdown();
        Sleep(800);
        auto survivor = second.snapshot();
        second.shutdown();
        p.remove();
        other.remove();
        require(firstState.established(), firstState.summary());
        require(secondState.established(), "management login failed: " + secondState.summary());
        require(survivor.established() && survivor.started == secondState.started,
                "second session interrupted");
        require(!s.snapshot().active() && !second.snapshot().active(), "session shutdown");
        std::cout << "Two simultaneous TLS sessions and independent disconnect passed\n";
        return 0;
    }
    require(argc == 1, "Unknown test");
    testDns();
    testNetwork();
    testUpdates();
    {
        require(TapLease::number("RouteLoom TAP 2") == 2 && !TapLease::number("cfw-tap") &&
                    !TapLease::number("RouteLoom TAP 01") && !TapLease::number("RouteLoom TAP 2\"\nup cmd"),
                "strict dedicated TAP names");
        const std::map<unsigned, bool> taps{{1, true}, {2, false}, {3, true}};
        TapLease first, other;
        require(first.acquire({}) == "" && first.acquire(taps) == "dev-node \"RouteLoom TAP 1\"\n",
                "default TAP and dedicated selection");
        {
            TapLease second;
            require(second.acquire(taps) == "dev-node \"RouteLoom TAP 3\"\n" &&
                        first.acquire({{1, false}}) == "dev-node \"RouteLoom TAP 1\"\n" &&
                        !other.acquire(taps),
                    "TAP isolation during parallel connections and reconnects");
        }
        require(other.acquire(taps) == "dev-node \"RouteLoom TAP 3\"\n", "release TAP on disconnect");
    }
    require(otp("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 1) == "287082", "TOTP");
    require(protect(protect("test", true), false) == "test", "DPAPI");
    require(!parseRoute("route 127.0.0.1") && !parseRoute("route 10.0.0.0 255.0.255.0") &&
                !parseRoute("route 10.1.0.0 255.255.0.0 net_gateway"),
            "route guard");
    require(parseRoute("route 10.13.2.1 255.255.0.0")->base == ipv4("10.13.0.0"), "route");
    Profile p;
    p.id = randomId();
    p.name = "test";
    p.password = "sample";
    p.remember = true;
    p.certOnly = true;
    auto raw = p.config(true, "client\ndev tun\nremote vpn.example.com\nredirect-gateway def1\n");
    require(!has(raw, "redirect-gateway"), "default route");
    reject([&] { p.config(true, raw + "static-challenge OTP 0\n"); });
    reject([&] { p.config(true, raw + "http-proxy proxy.example 65536\n"); });
    auto withLogin = p.config(true, raw + "auth-user-pass user.txt\nstatic-challenge \"One time code\" 0\n");
    require(!has(withLogin, "user.txt") && has(withLogin, "static-challenge"), "import sanitized challenge");
    bool denied = false;
    try {
        p.config(true, raw + "up run.exe\n");
    } catch (...) {
        denied = true;
    }
    require(denied, "profile script");
    denied = false;
    try {
        p.config(true, raw + "dev-node external\n");
    } catch (...) {
        denied = true;
    }
    require(denied, "untrusted profiles cannot select network adapters");
    p.save(raw);
    {
        Profile dynamic = p;
        dynamic.dynamic = true;
        dynamic.certOnly = false;
        dynamic.seed = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        std::optional<uint64_t> attempt, relaunched;
        require(dynamic.reserveCode(31, attempt) == "287082" && attempt == 1 &&
                    readKey(p.key(), L"counter") == "1" && !dynamic.reserveCode(32, relaunched),
                "reserve a window only once across application restarts");
        eraseKey(p.key(), L"counter");
        require(!dynamic.reserveCode(33, attempt) && !dynamic.reserveCode(59, attempt) &&
                    dynamic.reserveCode(60, attempt).has_value() && attempt == 2,
                "a session retains its own last window until a new code is available");
        writeKey(p.key(), L"counter", "3x");
        reject([&] { dynamic.reserveCode(90, attempt); });
        require(attempt == 2 && readKey(p.key(), L"counter") == "3x",
                "malformed saved counters cannot advance a session");
        const DWORD legacyStep = 3;
        writeKey(p.key(), L"counter", string(reinterpret_cast<const char *>(&legacyStep), sizeof legacyStep),
                 REG_DWORD);
        require(!dynamic.reserveCode(90, attempt) && dynamic.reserveCode(120, attempt).has_value() &&
                    readKey(p.key(), L"counter") == "4",
                "read legacy numeric counters and migrate on successful reservation");
        eraseKey(p.key(), L"counter");
    }
    require(has(p.config(), supervisedOptions), "supervisor owns the automatic retry budget");
    p.automatic = false;
    require(!has(p.config(), supervisedOptions), "keep manual connection options");
    p.automatic = true;
    auto loaded = Profile::load();
    require(std::any_of(loaded.begin(), loaded.end(),
                        [&](auto &item) {
                            return item.id == p.id && item.password == p.password &&
                                   has(item.config(), "auth-nocache");
                        }),
            "vault");
    auto encrypted = readKey(p.key(), L"vault");
    reject([&] {
        SettingsTransaction update;
        auto values = update.open(p.key());
        values.write(L"name", "incomplete");
        values.erase(L"vault");
        values.write(L"file", string(1, char(0xff))); // invalid UTF-8 after two staged changes
        update.commit();
    });
    require(readKey(p.key(), L"name") == p.name && readKey(p.key(), L"vault") == encrypted &&
                readKey(p.key(), L"file") == text(p.file.wstring()),
            "an interrupted save must preserve the entire previous profile");
    string legacy;
    for (char byte : "@ByteArray(" + encrypted + ")") {
        legacy.push_back(byte);
        legacy.push_back(0);
    }
    writeKey(p.key(), L"vault", legacy, REG_BINARY);
    loaded = Profile::load();
    require(std::any_of(loaded.begin(), loaded.end(),
                        [&](const auto &item) { return item.id == p.id && item.password == p.password; }),
            "Qt UTF-16 binary vault");
    auto original = p.file;
    writeKey(p.key(), L"vault", protect(R"(["test",false,""])", true), REG_BINARY);
    loaded = Profile::load();
    auto broken =
        std::find_if(loaded.begin(), loaded.end(), [&](const auto &item) { return item.id == p.id; });
    require(broken != loaded.end() && broken->vaultUnavailable && broken->hasCredentials() &&
                broken->password.empty() && has(broken->storageSummary(), "无法读取"),
            "unreadable vault can be cleared without exposing partially decoded values");
    p = *broken;
    p.clearCredentials();
    require(!p.hasCredentials() && p.storageSummary() == "客户端证书" && p.needsLogin(Cause::privateKey) &&
                !p.needsLogin() && readKey(p.key(), L"vault").empty() && fs::is_regular_file(original) &&
                has(p.config(), "auth-nocache"),
            "credential cleanup preserves configuration");
    p.remove();
    return 0;
} catch (std::exception const &e) {
    std::cerr << e.what() << std::endl;
    return 1;
}
