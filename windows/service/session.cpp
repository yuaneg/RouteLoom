#include "service/importer.h"
#include "session.h"
#include "network/monitor.h"
#include "network/health.h"
#include "network/proxy.h"
Management::~Management() {
    if (channel.fd != INVALID_SOCKET)
        sendAll(channel, "signal SIGTERM\n");
    if (!runtime.empty())
        DeleteFileW(runtime.c_str());
}
void Management::command(string line) { require(sendAll(channel, line + "\n"), "管理连接中断"); }
void Management::open(const string &config, std::stop_token stop) {
    auto address = endpoint(INADDR_LOOPBACK, 0);
    int n = sizeof address;
    require(!bind(server, (sockaddr *)&address, n) && !listen(server, 4) &&
                !getsockname(server, (sockaddr *)&address, &n),
            "无法监听本地管理端口");
    auto token = randomId() + randomId();
    runtime = storage() / ("session-" + randomId() + ".ovpn");
    storeFile(runtime, config);
    auto launch = startEngine(runtime, ntohs(address.sin_port), token);
    require(launch.pid != 0, launch.error);
    auto until = GetTickCount64() + 15000;
    while (GetTickCount64() < until && !stop.stop_requested()) {
        if (!ready(server, 100))
            continue;
        sockaddr_in peer{};
        int bytes = sizeof peer;
        Socket candidate(accept(server, (sockaddr *)&peer, &bytes));
        if (candidate.fd == INVALID_SOCKET ||
            !ownsConnection(launch.pid, ntohs(peer.sin_port), ntohs(address.sin_port)))
            continue;
        channel.fd = std::exchange(candidate.fd, INVALID_SOCKET);
        channel.timeout(1000);
        command(token);
        while (GetTickCount64() < until && !stop.stop_requested()) {
            if (!ready(channel, 100))
                continue;
            char b[4096];
            int size = recv(channel, b, sizeof b, 0);
            if (size <= 0)
                break;
            input.append(b, size);
            require(input.size() <= 131072 && !has(input, "ERROR:"), "管理通道认证失败");
            if (has(input, "SUCCESS: password is correct")) {
                DeleteFileW(runtime.c_str());
                return;
            }
        }
        break;
    }
    throw std::runtime_error("引擎管理通道连接超时");
}
void Session::status(Phase phase, string details) {
    std::lock_guard g(lock);
    if (!state.stopping())
        static_cast<LineStatus &>(state) = {phase, std::move(details)};
}
void Session::start() {
    if (snapshot().active())
        return;
    if (worker.joinable())
        worker.join();
    {
        std::lock_guard g(lock);
        state = {};
        state.phase = Phase::dial;
        answer.reset();
    }
    restart = false;
    waking = false;
    try {
        worker = std::jthread([this, p = profile](std::stop_token token) { run(p, token); });
    } catch (...) {
        status(Phase::error, "无法创建连接任务");
        throw;
    }
}
// Owned by a single worker for one switch-on cycle. An automatic retry
// keeps its TAP lease, endpoint order and repair budget without leaking
// them into the next user-initiated connection.
struct Session::Run {
    RetryPlan retry;
    std::optional<uint64_t> previousCodeWindow;
    TapLease tap;
    Cause cause = Cause::unknown;
    uint64_t order = 0;
    bool established = false, adjusting = false, adapterTried = false;
    int attempts = 0;
    string extra, replacementFilters;
    std::optional<vector<Prefix>> installed;
};

void Session::run(Profile p, std::stop_token stop) {
    Run cycle;
    cycle.order = p.position ? p.position : ++nextOrder;
    Snapshot finalState;
    while (!stop.stop_requested()) {
        cycle.adjusting = false;
        cycle.established = false;
        cycle.cause = Cause::unknown;
        string error;
        try {
            connectOnce(p, stop, cycle);
        } catch (const RouteLimitError &e) {
            // Reconnecting to the same oversized plan cannot repair it.
            cycle.cause = Cause::config;
            error = e.what();
        } catch (std::exception const &e) {
            error = e.what();
        } catch (...) {
            error = "系统调用失败";
            cycle.cause = Cause::config;
        }
        if (relay) {
            relay->manager.release(p.id);
            relay->leave(p.id);
        }
        if (!cycle.adjusting) {
            cycle.installed.reset();
            cycle.extra.clear();
        }
        if (stop.stop_requested())
            break;
        bool requested = restart.exchange(false);
        auto cause = cycle.cause;
        if (!requested && (!p.automatic || !shouldRetry(cause, cycle.established))) {
            finalState.phase = Phase::error;
            finalState.details = error.empty() ? "连接已停止，请检查配置或重新连接" : error;
            finalState.failure = cause;
            break;
        }
        {
            std::lock_guard g(lock);
            if (state.stopping())
                break;
            state = {};
            state.phase = Phase::retry;
            answer.reset();
        }
        int delay = cycle.retry.advance(cause, cycle.established, requested);
        for (int seconds = delay; seconds && !stop.stop_requested() && !restart && !waking; --seconds) {
            status(Phase::retry,
                   (requested ? "正在重新连接" : error) + "，" + to_string(seconds) + " 秒后重试");
            for (int i = 0; i < 10 && !stop.stop_requested() && !restart && !waking; i++)
                Sleep(100);
        }
        restart = false;
        waking = false;
    }
    std::lock_guard g(lock);
    state = stop.stop_requested() ? Snapshot{} : std::move(finalState);
    answer.reset();
}
void Session::connectOnce(Profile p, std::stop_token stop, Run &cycle) {
    auto &cause = cycle.cause;
    status(Phase::dial, "正在启动引擎");
    cause = Cause::config;
    if (!cycle.retry.learnedDns.empty())
        p.dns = cycle.retry.learnedDns;
    auto data = p.config();
    if (p.automatic)
        data = selectRemote(data, cycle.retry.endpoint, GetCurrentProcessId());
    DnsLine dns;
    dns.id = p.id;
    dns.order = cycle.order;
    dns.only = domainsOf(p.domains);
    Ip gateway = 0, peer = 0;
    string pushedRoutes;
    bool noPull = false, compatible = true, needsTap = false;
    vector<std::pair<string, bool>> filters;
    auto observe = [&](string option, bool pushed) {
        if (pushed) {
            if (noPull)
                return;
            for (auto &[prefix, accept] : filters)
                if (option.starts_with(prefix)) {
                    if (!accept)
                        return;
                    break;
                }
        }
        std::replace(option.begin(), option.end(), '\t', ' ');
        auto words = split(option);
        if (!pushed && at(words, 0) == "dev")
            needsTap = at(words, 1) == "tap";
        if (at(words, 0) == "route-nopull")
            noPull = true;
        if (!pushed && at(words, 0) == "pull-filter") {
            static const std::regex syntax(
                R"rx(^pull-filter\s+(accept|ignore|reject)\s+(?:"([^"\\]*)"|'([^'\\]*)'|([^\s"'\\]+))(?:\s+[#;].*)?$)rx");
            std::smatch m;
            if (option.size() > 2048 || !std::regex_match(option, m, syntax) || filters.size() >= 128) {
                compatible = false;
                noPull = true;
            } else
                filters.emplace_back(m[2].str() + m[3].str() + m[4].str(), m[1] == "accept");
            if (p.dns.empty() && (has(option, "dns") || has(option, "dhcp-option")))
                compatible = false;
        }
        if (option.starts_with("block-outside-dns") || option.starts_with("dns server -128 ") ||
            (option.starts_with("dns ") && (has(option, " transport ") || has(option, " dnssec "))))
            compatible = false;
        if (auto route = parseRoute(option))
            dns.addRoute(*route);
        if (pushed && at(words, 0) == "route" && pushedRoutes.size() < 16384) {
            auto filter = routeFilter(option);
            if (!filter.empty() && !has(pushedRoutes, filter))
                pushedRoutes += filter;
        }
        if (at(words, 0) == "route-gateway")
            gateway = ipv4(at(words, 1));
        if (!pushed || p.dns.empty())
            dns.observe(option);
    };
    ConfigDirectives options;
    for (const auto &raw : split(data, '\n'))
        if (auto option = options.read(raw); !option.empty())
            observe(std::move(option), false);
    if (needsTap) {
        auto choice = cycle.tap.acquire();
        if (!choice && !cycle.adapterTried && !stop.stop_requested()) {
            cycle.adapterTried = true;
            status(Phase::authorization, "正在等待添加并发网卡授权");
            if (provisionAdapter(true, stop))
                choice = cycle.tap.acquire();
        }
        if (!choice)
            cause = Cause::helper;
        require(choice.has_value(), "专用 TAP 网卡不足，请断开其他线路或添加网卡");
        data += *choice;
    }
    if (stop.stop_requested() || restart)
        return;
    bool smart = compatible && relay && relay->join(dns.pending());
    if (smart)
        data += "dns server -128 address 127.0.0.1\n";
    if (cycle.installed) {
        // OpenVPN still owns installation and cleanup. Do not edit another
        // tunnel's table or grant the elevated helper new permissions.
        string filtered = cycle.replacementFilters;
        ConfigDirectives original;
        for (const auto &option : split(data, '\n'))
            if (!parseRoute(original.read(option)))
                filtered += option + "\n";
        for (auto r : *cycle.installed)
            filtered += r.directive();
        data = std::move(filtered);
    } else
        data += cycle.extra;
    if (prepare)
        prepare(data);
    HealthProbes probes(p.probe);
    Management m;
    if (stop.stop_requested() || restart)
        return;
    cause = Cause::helper;
    m.open(data, stop);
    cause = Cause::unknown;
    m.command("state on\nlog on all\nbytecount 5\nhold release");
    status(Phase::dial);
    RouteMonitor routes(relay, smart, p.repair);
    LineHealth health;
    bool online = false;
    uint64_t deadline = GetTickCount64() + 120000, revision = 0;
    auto authorize = [&](bool challenge) {
        string code;
        if (p.dynamic) {
            cause = Cause::config;
            for (;;) {
                if (stop.stop_requested() || restart)
                    return;
                auto now = std::time(nullptr);
                require(now >= 0, "验证码时间异常");
                if (auto fresh = p.reserveCode(uint64_t(now), cycle.previousCodeWindow)) {
                    code = std::move(*fresh);
                    break;
                }
                status(Phase::otp);
                Sleep(250);
            }
            cause = Cause::unknown;
        } else if (challenge) {
            {
                std::lock_guard g(lock);
                if (stop.stop_requested() || restart || state.stopping())
                    return;
                static_cast<LineStatus &>(state) = {Phase::challenge, {}, ++challengeSerial};
            }
            while (!stop.stop_requested() && !restart) {
                {
                    std::lock_guard g(lock);
                    if (answer) {
                        code = std::move(*answer);
                        answer.reset();
                        break;
                    }
                }
                Sleep(100);
            }
            if (stop.stop_requested() || restart)
                return;
            cause = Cause::auth;
            require(!code.empty() && code.size() <= 128 && singleLine(code), "验证码已取消或格式错误");
            cause = Cause::unknown;
        }
        if (stop.stop_requested() || restart)
            return;
        string password = challenge ? "SCRV1:" + base64(p.password) + ":" + base64(code) : p.password + code;
        // On Windows two back-to-back management writes can leave OpenVPN
        // waiting indefinitely after accepting only the username. Queue both
        // complete lines together, as we do for the initial management setup.
        m.command("username \"Auth\" " + quoteField(p.user) + "\npassword \"Auth\" " + quoteField(password));
        deadline = GetTickCount64() + 120000;
        status(Phase::dial, "正在准备身份验证");
    };
    while (!stop.stop_requested() && !restart) {
        auto now = GetTickCount64();
        if (waking.exchange(false) && online) {
            health.wake(now);
            probes.reset();
            routes.wake(now);
        }
        if (!online && now > deadline) {
            cause = Cause::network;
            throw std::runtime_error("连接超时（" + snapshot().summary() + "）");
        }
        if (ready(m.channel, online ? routes.timeout(now) : 120)) {
            char b[8192];
            int n = recv(m.channel, b, sizeof b, 0);
            require(n > 0, "引擎已退出");
            m.input.append(b, n);
        }
        now = GetTickCount64();
        require(m.input.size() < 131072, "管理消息过长");
        while (!stop.stop_requested() && !restart && has(m.input, "\n")) {
            auto end = m.input.find('\n');
            auto line = trim(m.input.substr(0, end));
            m.input.erase(0, end + 1);
            auto kind = classify(line);
            if (!online) {
                if (auto label = connectionStage(line); !label.empty())
                    status(has(line, ",GET_CONFIG,") || has(line, ",ASSIGN_IP,") ||
                                   has(line, ",ADD_ROUTES,") || has(line, "PUSH_REPLY,")
                               ? Phase::authenticated
                               : Phase::dial,
                           std::move(label));
                if (line.starts_with("ERROR:")) {
                    cause = Cause::config;
                    throw std::runtime_error("本机引擎未接受管理指令，请检查引擎版本和认证方式");
                }
            }
            if (kind != Cause::unknown)
                cause = kind;
            require(kind != Cause::privateKey, "私钥密码验证失败，请重新填写");
            require(kind != Cause::auth, "身份验证失败，请检查凭据");
            if (kind == Cause::config) {
                if (has(line, "cipher negotiation failed") || has(line, "no shared cipher"))
                    throw std::runtime_error("与服务器协商数据加密方式失败，请检查线路配置");
                throw std::runtime_error("配置或证书验证失败");
            }
            if (has(line, "All ovpn-dco adapters") || has(line, "All TAP-Windows") ||
                has(line, "There are no available TAP-Windows")) {
                cause = Cause::config;
                if (!cycle.adapterTried && !stop.stop_requested()) {
                    cycle.adapterTried = true;
                    bool tap = has(line, "TAP-Windows");
                    status(Phase::authorization, "正在等待添加并发网卡授权");
                    if (provisionAdapter(tap, stop)) {
                        restart = true;
                        return;
                    }
                }
                cause = Cause::helper;
                throw std::runtime_error("虚拟网卡不足，请检查驱动或添加并发网卡");
            }
            if (line.starts_with(">PASSWORD:Need 'Auth'"))
                authorize(has(line, " SC:"));
            else if (line.starts_with(">PASSWORD:Need 'Private Key'")) {
                if (p.keyPassword.empty()) {
                    cause = Cause::privateKey;
                    throw std::runtime_error("需要私钥密码");
                }
                m.command("password \"Private Key\" " + quoteField(p.keyPassword));
            } else if (line.starts_with(">PASSWORD:Need")) {
                cause = Cause::auth;
                throw std::runtime_error("不支持的身份验证方式");
            }
            if (auto pos = line.find("PUSH_REPLY,"); pos != string::npos) {
                auto push = line.substr(pos + 11);
                if (push.ends_with('\''))
                    push.pop_back();
                for (auto &option : split(push, ','))
                    observe(option, true);
                if (!smart && p.dns.empty() && !dns.only.empty() && !dns.servers.empty()) {
                    cycle.retry.learnedDns = ipText(dns.servers[0]);
                    restart = true;
                    return;
                }
            }
            if (line.starts_with(">STATE:")) {
                auto v = split(line, ',');
                if (at(v, 1) == "CONNECTED" && at(v, 2) == "SUCCESS") {
                    // The relay keeps pinned suffixes private even without an
                    // upstream. Native split DNS needs a server to install them.
                    if (!smart && dns.missingPinnedResolver()) {
                        cause = Cause::config;
                        throw std::runtime_error("未获取专用 DNS，请填写服务器地址");
                    }
                    online = cycle.established = true;
                    cause = Cause::unknown;
                    dns.local = ipv4(at(v, 3));
                    peer = ipv4(at(v, 4));
                    routes.start(dns, gateway, peer, cycle.installed, now);
                    std::lock_guard g(lock);
                    if (state.stopping())
                        return;
                    state.phase = Phase::authenticated;
                    state.details.clear();
                    state.started = now;
                    state.address = at(v, 3);
                } else if (at(v, 1) == "RECONNECTING") {
                    cause = Cause::network;
                    throw std::runtime_error("隧道中断");
                } else if (at(v, 1) == "EXITING")
                    throw std::runtime_error("连接结束");
            }
            if (online && line.starts_with(">BYTECOUNT:")) {
                auto v = split(line.substr(11), ',');
                auto rx = strtoull(at(v, 0).c_str(), nullptr, 10);
                auto tx = strtoull(at(v, 1).c_str(), nullptr, 10);
                health.counters(rx, tx, now);
                std::lock_guard g(lock);
                state.received = rx;
                state.sent = tx;
            }
            if (online && line.starts_with("Auth read bytes,"))
                health.stats(strtoull(line.c_str() + 16, nullptr, 10), now);
            require(!line.starts_with(">FATAL:"), "引擎启动失败，请检查配置和驱动");
        }
        if (!online || stop.stop_requested() || restart)
            continue;
        routes.poll(now, health.gateway.lastReply);
        if (routes.switched) {
            cause = Cause::pathChanged;
            throw std::runtime_error("VPN 服务器出口已切换");
        }
        if (routes.replacement) {
            cycle.replacementFilters = pushedRoutes;
            cycle.installed = std::move(routes.replacement);
            cycle.extra.clear();
            cycle.adjusting = true;
            restart = true;
            status(Phase::authenticated, "正在重新分配多线路路由");
            return;
        }
        if (!cycle.installed && cycle.attempts < 2 && !routes.missing.empty()) {
            for (auto r : routes.missing) {
                auto rule = r.directive();
                if (!has(cycle.extra, rule) &&
                    std::count(cycle.extra.begin(), cycle.extra.end(), '\n') < 128) {
                    cycle.extra += rule;
                    restart = true;
                }
            }
            if (restart) {
                cycle.adjusting = true;
                ++cycle.attempts;
                return;
            }
        }
        const auto &network = routes.effective;
        bool changed = revision != routes.revision;
        if (changed) {
            revision = routes.revision;
            probes.rebind(health, network, gateway, now);
        }
        health.conflict = routes.conflict;
        health.waitingForAdapter = routes.waitingForAdapter();
        health.missingTransport = routes.transport.unavailable(now);
        if (probes.poll(health, network, now))
            m.command("status");
        // Poll completed checks first. A fresh reply can still prevent a
        // false disconnect exactly at the end of the grace period.
        const bool lostPath = routes.transport.lost(now, health.gateway.lastReply);
        if (health.stalled(now) || lostPath || health.gateway.lost(now)) {
            cause = Cause::network;
            throw std::runtime_error(health.stalled(now) ? "OpenVPN 进程持续无响应"
                                     : lostPath          ? "VPN 服务器出口持续不可用"
                                                         : "隧道网关连续超时且未收到 VPN 回包");
        }
        auto dnsState = smart                 ? network.relayState(relay->hasBase())
                        : compatible && relay ? DnsState::fallback
                                              : DnsState::native;
        auto current = health.evaluate(now, !network.routes.empty(), dnsState);
        std::lock_guard g(lock);
        if (!state.stopping()) {
            static_cast<LineStatus &>(state) = std::move(current);
            state.smart = dnsState == DnsState::ready;
            if (changed) {
                state.network = network;
                bool bound = network.index && (!network.routes.empty() || !network.servers.empty());
                state.rules = bypassRules(p.bypass && bound, p.bypassDomains,
                                          p.dns.empty() ? dns.domains : Strings{}, network.routes);
            }
        }
    }
}
