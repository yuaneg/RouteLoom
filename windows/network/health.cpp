#include "service/platform.h"
#include "health.h"

HealthProbes::HealthProbes(const string &probe) {
    auto endpoint = HealthTarget::parse(probe);
    target = endpoint.address;
    port = endpoint.port;
}

void HealthProbes::rebind(LineHealth &health, const DnsLine &network, Ip via, uint64_t now) {
    reset();
    gateway = via;
    health.begin(now);
    health.outside = target && !longestMatch(network.routes, target);
}

bool HealthProbes::poll(LineHealth &health, const DnsLine &network, uint64_t now) {
    if (echo.valid() && echo.wait_for(0s) == std::future_status::ready) {
        auto [id, reply] = echo.get();
        if (id == generation) {
            health.gateway.observe(reply, now);
            if (reply > 0)
                health.alive(now);
        }
    }
    if (service.valid() && service.wait_for(0s) == std::future_status::ready) {
        auto [id, ok] = service.get();
        if (id == generation)
            health.service(ok, now);
    }
    auto stats = schedule.statsDue(now);
    // Old work may finish after rebind or wake. Do not spend the new plan's
    // first probe interval while waiting for a discarded result.
    auto index = network.index;
    auto local = network.local;
    if (!index)
        return stats;
    if (!echo.valid() && gateway && schedule.echoDue(health, now))
        echo = std::async(std::launch::async, [index, local, via = gateway, id = generation] {
            return std::pair{id, gatewayEcho(local, via, index)};
        });
    if (!service.valid() && target && !health.outside && schedule.serviceDue(now))
        service = std::async(std::launch::async, [index, local, ip = target, port = port, id = generation] {
            // Both the selected route and the source address must still be ours.
            bool ok = false;
            if (bestInterface(ip) == index && localInterface(local) == index) {
                Socket s(socket(AF_INET, SOCK_STREAM, 0));
                auto addr = endpoint(local, 0);
                auto iface = htonl(index);
                ok = !setsockopt(s, IPPROTO_IP, IP_UNICAST_IF, (char *)&iface, sizeof iface) &&
                     !bind(s, (sockaddr *)&addr, sizeof addr) && dial(s, endpoint(ip, port), 3000);
            }
            return std::pair{id, ok};
        });
    return stats;
}
