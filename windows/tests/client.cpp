#include "service/session.h"
#include <winrt/base.h>
#include <iostream>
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
        Session s(p);
        s.prepare = [](string &raw) {
            require(has(raw, "\nremote 127.0.0.1 "), "fixture");
            raw.replace(raw.find("dev tun\n"), 8, "dev null\nifconfig-noexec\nroute-noexec\n");
        };
        s.start();
        for (int i = 0; i < 250 && s.snapshot().active && !s.snapshot().online; i++)
            Sleep(100);
        auto result = s.snapshot();
        s.stop();
        for (int i = 0; i < 50 && s.snapshot().active; i++)
            Sleep(100);
        p.remove();
        require(result.online && !s.snapshot().active, result.status);
        std::cout << "Loopback TLS connected and disconnected\n";
        return 0;
    }
    require(argc == 1, "Unknown test");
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
