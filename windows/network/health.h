#pragma once
#include "dns_line.h"
#include "service/line_state.h"
#include <future>

struct HealthTarget {
    Ip address = 0;
    uint16_t port = 0;

    static HealthTarget parse(const string &value) {
        auto input = trimField(value);
        if (input.empty())
            return {};
        auto colon = input.find(':');
        const string hint = "请填写内网 IPv4 和端口，如 10.0.0.8:443";
        require(colon != string::npos, hint);
        HealthTarget result;
        result.address = ipv4(std::string_view(input).substr(0, colon));
        auto end = input.data() + input.size();
        auto number = std::from_chars(input.data() + colon + 1, end, result.port);
        require(number.ec == std::errc{} && number.ptr == end && result.port, hint);
        require(privateAddress(result.address), "健康检测仅支持私有 IPv4 地址");
        return result;
    }
    string format() const { return address ? ipText(address) + ":" + to_string(port) : ""; }
};

// A silent gateway is not evidence of an outage. First learn whether it
// answers, then require both repeated timeouts and a lack of VPN traffic.
struct GatewayHealth {
    int replies = 0, missed = 0;
    uint64_t lastReply = 0;
    void alive(uint64_t now) {
        missed = 0;
        lastReply = now;
    }
    void observe(int reply, uint64_t now) {
        if (reply > 0) {
            replies = std::min(2, replies + 1);
            alive(now);
        } else if (!reply)
            missed = std::min(3, missed + 1);
        else
            missed = 0;
    }
    bool lost(uint64_t now) const { return replies >= 2 && missed >= 3 && now - lastReply >= 30000; }
};

struct LineHealth {
    GatewayHealth gateway;
    // Management samples are cumulative. Reset baselines on resume so a
    // delayed sample from before sleep cannot validate the new connection.
    std::optional<uint64_t> authenticated, received, sent, lastStats, unanswered, lastTx;
    unsigned failures = 0;
    bool waking = false, conflict = false, outside = false;
    bool waitingForAdapter = false, missingTransport = false;
    void alive(uint64_t now) {
        gateway.alive(now);
        waking = false;
    }
    void begin(uint64_t now) {
        // Like a new macOS route plan, a new binding has no evidence yet.
        *this = {};
        gateway.alive(now);
    }
    void counters(uint64_t rx, uint64_t tx, uint64_t now) {
        lastStats = now;
        if (sent && tx > *sent) {
            if (!lastTx || now - *lastTx >= 10000)
                unanswered.reset();
            if (!unanswered)
                unanswered = now;
            lastTx = now;
        }
        if (received && rx > *received) {
            alive(now);
            unanswered.reset();
        }
        received = rx;
        sent = tx;
    }
    void stats(uint64_t bytes, uint64_t now) {
        lastStats = now;
        if (authenticated && bytes > *authenticated)
            alive(now);
        authenticated = bytes;
    }
    bool stalled(uint64_t now) const {
        return lastStats && now - *lastStats >= 30000 && now - gateway.lastReply >= 30000;
    }
    bool shouldEcho(uint64_t now) const {
        return waking || gateway.replies == 1 || !lastStats || now - gateway.lastReply >= 10000;
    }
    void wake(uint64_t now) {
        gateway.alive(now);
        authenticated.reset();
        received.reset();
        sent.reset();
        lastTx.reset();
        unanswered.reset();
        if (lastStats)
            lastStats = now;
        failures = 0;
        waitingForAdapter = missingTransport = false;
        waking = true;
    }
    void service(bool ok, uint64_t now) {
        failures = ok ? 0 : std::min(3u, failures + 1);
        if (ok)
            alive(now);
    }
    LineStatus tunnelState(uint64_t now, bool hasRoutes) const {
        if (waitingForAdapter)
            return {Phase::checking, "正在确认虚拟网卡"};
        if (!hasRoutes)
            return {Phase::noRoutes, "无匹配路由"};
        if (outside)
            return {Phase::degraded, "检测地址不在本线路路由内"};
        if (failures >= 3)
            return {Phase::degraded, "内网服务连续检测失败"};
        if (missingTransport)
            return {Phase::degraded, "VPN 服务器出口不可用"};
        if (waking && now - gateway.lastReply < 30000)
            return {Phase::checking, "唤醒后正在验证隧道"};
        if ((lastStats && now - *lastStats >= 20000 && now - gateway.lastReply >= 10000) ||
            (gateway.replies >= 2 && gateway.missed >= 2))
            return {Phase::checking, "正在确认隧道响应"};
        if (unanswered && lastTx && now - *unanswered >= 30000 && now - *lastTx < 10000)
            return {Phase::degraded, "内网流量持续无回包"};
        if (now - gateway.lastReply >= 30000)
            return {Phase::checking, "暂无回包，保留连接"};
        return {Phase::online, {}};
    }
    LineStatus evaluate(uint64_t now, bool hasRoutes, DnsState dns = DnsState::native) const {
        auto status = tunnelState(now, hasRoutes);
        if (status.connected() && (conflict || dns == DnsState::failed))
            status.phase = Phase::degraded;
        if (conflict)
            status.note("部分路由冲突");
        if (dns == DnsState::pending)
            status.note("DNS 配置中");
        if (dns == DnsState::fallback)
            status.note("DNS 已回退");
        if (dns == DnsState::failed)
            status.note("智能 DNS 不可用");
        return status;
    }
};

struct HealthSchedule {
    static constexpr uint64_t interval = 10000;
    uint64_t nextStats = 0, nextService = 0, nextEcho = 0;

    bool statsDue(uint64_t now) {
        if (now < nextStats)
            return false;
        nextStats = now + interval;
        return true;
    }
    bool serviceDue(uint64_t now) {
        if (now < nextService)
            return false;
        nextService = now + interval;
        return true;
    }
    bool echoDue(const LineHealth &health, uint64_t now) {
        if (now < nextEcho || !health.shouldEcho(now))
            return false;
        const auto &g = health.gateway;
        nextEcho = now + (g.replies < 2 && g.missed >= 3 ? 6 : 1) * interval;
        return true;
    }
};

// At most one check of each type per session. A slow ICMP response cannot
// delay a service check, and a route change or wake invalidates both.
class HealthProbes {
    std::future<std::pair<uint64_t, int>> echo;
    std::future<std::pair<uint64_t, bool>> service;
    uint64_t generation = 0;
    HealthSchedule schedule;
    Ip gateway = 0, target = 0;
    unsigned short port = 0;

  public:
    explicit HealthProbes(const string &probe);
    void reset() {
        ++generation;
        schedule = {};
    }
    void rebind(LineHealth &, const DnsLine &, Ip via, uint64_t now);
    bool poll(LineHealth &, const DnsLine &, uint64_t now);
};
