#include "service/session.h"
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
    Socket listener(socket(AF_INET, SOCK_STREAM, 0)), upstream(socket(AF_INET, SOCK_DGRAM, 0));
    int len = sizeof addr;
    require(!bind(listener, (sockaddr *)&addr, len) && !getsockname(listener, (sockaddr *)&addr, &len) &&
                !listen(listener, 1) && !bind(upstream, (sockaddr *)&addr, len),
            "DNS fixture");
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
    require(n > 0 && string(raw, n) == request, "DNS upstream");
    auto truncated = request;
    truncated[2] = char(0x83);
    require(sendto(upstream, truncated.data(), int(truncated.size()), 0, (sockaddr *)&peer, len) > 0,
            "DNS truncation");
    auto answer = [&] {
        require(ready(listener, 3000), "DNS TCP fallback");
        Socket c(accept(listener, nullptr, nullptr));
        c.timeout(2000);
        auto expected = frame(request);
        int count = recv(c, raw, int(expected.size()), MSG_WAITALL);
        require(count > 0 && string(raw, count) == expected && sendAll(c, frame(response)),
                "DNS TCP upstream");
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
                if (!probe)
                    ++count;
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
    vpn.only = {"example.com"};
    relay.update(vpn);
    ask({}, 2, 6); // A pinned question never reaches either external resolver.
    relay.leave(vpn.id);
}

void testDns() {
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
    testDirectDns(request);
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
    DnsLine a, b;
    a.only = domainsOf("Corp.Example., corp.example");
    b.observe("dhcp-option DOMAIN-SEARCH sub.corp.example");
    b.observe("dns server 1 address 10.0.5.4 127.0.0.1");
    require(a.only.size() == 1 && a.scope("a.sub.corp.example") > b.scope("a.sub.corp.example") &&
                !a.scope("badcorp.example"),
            "split DNS");
    require(b.servers == vector<Ip>{ipv4("10.0.5.4")}, "resolver validation");
    reject([] { domainsOf("a..com"); });
}
void testNetwork() {
    require(classify("AUTH_FAILED") == Cause::auth && classify("VERIFY ERROR") == Cause::config &&
                classify("Connection reset") == Cause::network,
            "retry classification");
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
void testMulti();
int main(int argc, char **argv) try {
    winrt::init_apartment();
    WSADATA data;
    require(!WSAStartup(MAKEWORD(2, 2), &data), "Winsock");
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
        Session s(p), second(other);
        s.prepare = [](string &raw) {
            require(has(raw, "\nremote 127.0.0.1 "), "fixture");
            raw.replace(raw.find("dev tun\n"), 8, "dev null\nifconfig-noexec\nroute-noexec\n");
        };
        second.prepare = s.prepare;
        s.start();
        second.start();
        for (int i = 0; i < 300 && s.snapshot().active && second.snapshot().active; i++) {
            if (s.snapshot().online && second.snapshot().online)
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
        require(firstState.online, firstState.status);
        require(secondState.online && survivor.online && survivor.started == secondState.started,
                "second session interrupted");
        require(!s.snapshot().active && !second.snapshot().active, "session shutdown");
        std::cout << "Two simultaneous TLS sessions and independent disconnect passed\n";
        return 0;
    }
    require(argc == 1, "Unknown test");
    testDns();
    testNetwork();
    testMulti();
    testUpdates();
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
    bool denied = false;
    try {
        p.config(true, raw + "up run.exe\n");
    } catch (...) {
        denied = true;
    }
    require(denied, "profile script");
    p.save(raw);
    auto loaded = Profile::load();
    require(std::any_of(loaded.begin(), loaded.end(),
                        [&](auto &item) {
                            return item.id == p.id && item.password == p.password &&
                                   has(item.config(), "auth-nocache");
                        }),
            "vault");
    p.remove();
    return 0;
} catch (std::exception const &e) {
    std::cerr << e.what() << std::endl;
    return 1;
}
