#include "session.h"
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
Cause classify(const string &line) {
    if (has(line, "AUTH_FAILED") || has(line, "auth-failure") ||
        line.starts_with(">PASSWORD:Verification Failed"))
        return Cause::auth;
    for (auto e : {
             "VERIFY ERROR",
             "VERIFY X509NAME ERROR",
             "VERIFY KU ERROR",
             "VERIFY EKU ERROR",
             "Data channel cipher negotiation failed",
             "certificate verify failed",
             "Options error",
             "Cannot load",
             "AUTH: Received control message: AUTH_PENDING_FAILED",
             "TLS Error: TLS handshake failed due to certificate",
         })
        if (has(line, e))
            return Cause::config;
    for (auto e : {
             "Connection reset",
             "Cannot assign requested address",
             "Can't assign requested address",
             "Network dropped connection",
             "TCP: connect to",
             "Connection refused",
             "Connection timed out",
             "Network is unreachable",
             "No route to host",
             "Network is down",
             "RESOLVE: Cannot resolve host address",
             "Inactivity timeout (--ping-restart)",
             "TLS Error: TLS key negotiation failed to occur within",
             "[soft,ping-restart]",
             "[soft,connection-reset]",
             "[soft,connection_timeout]",
             "[soft,connection-failed]",
             "[soft,network-unreachable]",
             "Broken pipe",
             "Operation timed out",
             "Host is down",
         })
        if (has(line, e))
            return Cause::network;
    return Cause::unknown;
}
void Session::status(string message) {
    std::lock_guard g(lock);
    state.status = message;
}
void Session::start() {
    if (snapshot().active)
        return;
    if (worker.joinable())
        worker.join();
    {
        std::lock_guard g(lock);
        state = {};
        state.active = true;
        state.status = "正在连接";
        answer.reset();
    }
    order = ++nextOrder;
    restart = false;
    worker = std::jthread([this, p = profile](std::stop_token token) { run(p, token); });
}
void Session::run(Profile p, std::stop_token stop) {
    installed.reset();
    adapterTried = false;
    int delay = 3, attempts = 0;
    bool established = false;
    string extra, learned;
    while (!stop.stop_requested()) {
        adjusting = false;
        Cause cause = Cause::unknown;
        string error;
        try {
            connectOnce(p, stop, cause, established, extra, attempts, learned);
        } catch (std::exception const &e) {
            error = e.what();
        } catch (...) {
            error = "系统调用失败";
            cause = Cause::config;
        }
        if (relay) {
            relay->leave(p.id);
            if (!adjusting) {
                relay->manager.release(p.id);
                installed.reset();
                extra.clear();
            }
        }
        {
            std::lock_guard g(lock);
            if (state.online)
                delay = 3;
            state = {};
            state.active = true;
            state.status = error;
            answer.reset();
        }
        if (stop.stop_requested())
            break;
        bool retry = restart.exchange(false);
        if (!retry && (cause == Cause::auth || cause == Cause::config || !p.automatic ||
                       (!established && cause != Cause::network)))
            break;
        auto seconds = retry ? 1 : delay;
        status((retry ? "正在重新连接" : error) + "，" + to_string(seconds) + " 秒后重试");
        for (int i = 0; i < 10 * seconds && !stop.stop_requested() && !restart; i++)
            Sleep(100);
        restart = false;
        if (!retry)
            delay = std::min(60, delay * 2);
    }
    std::lock_guard g(lock);
    if (relay)
        relay->manager.release(p.id);
    state.active = false;
    if (stop.stop_requested())
        state.status = "已断开";
}
static Strings bypassRules(const Profile &p, const DnsLine &dns) {
    if (!p.bypass)
        return {};
    Strings rules = p.bypassDomains.empty() ? Strings{"*.300.cn"} : split(p.bypassDomains, ',');
    for (auto &s : rules)
        s = trim(s);
    for (auto &list : {dns.only, dns.domains})
        for (auto &d : list) {
            rules.push_back(d);
            rules.push_back("*." + d);
        }
    for (auto prefix : dns.routes)
        if (!(prefix.length % 8)) {
            auto parts = split(ipText(prefix.base), '.');
            for (int i = prefix.length / 8; i < 4; i++)
                parts[i] = "*";
            rules.push_back(join(parts, '.'));
        }
    return rules;
}
void Session::connectOnce(Profile p, std::stop_token stop, Cause &cause, bool &established, string &extra,
                          int &attempts, string &learned) {
    status("正在启动引擎");
    cause = Cause::config;
    if (!learned.empty())
        p.dns = learned;
    auto data = p.config();
    DnsLine dns;
    dns.id = p.id;
    dns.order = order;
    dns.only = domainsOf(p.domains);
    Ip gateway = 0, peer = 0;
    string pushedRoutes;
    vector<Prefix> publishedPlan, previousPools;
    bool noPull = false, compatible = true;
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
        if (auto r = parseRoute(option);
            r && dns.routes.size() < 128 &&
            std::find(dns.routes.begin(), dns.routes.end(), *r) == dns.routes.end()) {
            dns.routes.push_back(*r);
        }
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
    for (auto &line : split(data, '\n'))
        observe(line, false);
    bool smart = compatible && relay && relay->join(dns);
    if (smart)
        data += "dns server -128 address 127.0.0.1\n";
    if (installed) {
        // OpenVPN still owns installation and cleanup. Do not edit another
        // tunnel's table or grant the elevated helper new permissions.
        string filtered = replacementFilters;
        for (auto &option : split(data, '\n')) {
            auto clean = option;
            std::replace(clean.begin(), clean.end(), '\t', ' ');
            if (!parseRoute(clean))
                filtered += option + "\n";
        }
        for (auto r : *installed)
            filtered += r.directive();
        data = std::move(filtered);
    } else
        data += extra;
    if (prepare)
        prepare(data);
    Management m;
    m.open(data, stop);
    cause = Cause::unknown;
    m.command("state on\nlog on all\nbytecount 5\nhold release");
    status("正在连接");
    RouteGuard guard;
    GatewayHealth health;
    bool online = false;
    int failures = 0;
    uint64_t deadline = GetTickCount64() + 120000, check = 0, monitor = 0;
    auto authorize = [&](bool challenge) {
        string code;
        if (!p.seed.empty()) {
            auto prev = std::strtoll(readKey(p.key(), L"counter", "-1").c_str(), nullptr, 10);
            for (;;) {
                if (stop.stop_requested() || restart)
                    return;
                auto now = std::time(nullptr), step = now / 30;
                code = otp(p.seed, step);
                if (now % 30 < 25 && step > prev && (prev < 0 || otp(p.seed, prev) != code)) {
                    writeKey(p.key(), L"counter", to_string(step));
                    break;
                }
                status("等待下一轮动态口令");
                Sleep(250);
            }
        } else if (challenge) {
            status("等待二次验证码");
            while (!stop.stop_requested() && !restart) {
                {
                    std::lock_guard g(lock);
                    state.challenge = true;
                    if (answer) {
                        code = *answer;
                        answer.reset();
                        state.challenge = false;
                        break;
                    }
                }
                Sleep(100);
            }
            cause = Cause::auth;
            require(!code.empty() && code.size() <= 128 && code.find_first_of("\r\n\0", 0, 3) == string::npos,
                    "验证码已取消或格式错误");
            cause = Cause::unknown;
        }
        string password = challenge ? "SCRV1:" + base64(p.password) + ":" + base64(code) : p.password + code;
        m.command("username \"Auth\" " + quoteField(p.user));
        m.command("password \"Auth\" " + quoteField(password));
        deadline = GetTickCount64() + 120000;
        status("正在验证");
    };
    while (!stop.stop_requested() && !restart) {
        auto now = GetTickCount64();
        if (now > deadline) {
            cause = Cause::network;
            throw std::runtime_error("连接超时");
        }
        if (ready(m.channel, 120)) {
            char b[8192];
            int n = recv(m.channel, b, sizeof b, 0);
            require(n > 0, "引擎已退出");
            m.input.append(b, n);
        }
        require(m.input.size() < 131072, "管理消息过长");
        while (has(m.input, "\n")) {
            auto end = m.input.find('\n');
            auto line = trim(m.input.substr(0, end));
            m.input.erase(0, end + 1);
            auto kind = classify(line);
            if (kind != Cause::unknown)
                cause = kind;
            require(kind != Cause::auth, "身份验证失败，请检查凭据");
            require(kind != Cause::config, "配置或证书验证失败");
            if (has(line, "All ovpn-dco adapters") || has(line, "All TAP-Windows") ||
                has(line, "There are no available TAP-Windows")) {
                cause = Cause::config;
                if (!adapterTried && !stop.stop_requested()) {
                    adapterTried = true;
                    bool tap = has(line, "TAP-Windows");
                    status("正在等待添加并发网卡授权");
                    if (provisionAdapter(tap)) {
                        restart = true;
                        return;
                    }
                }
                throw std::runtime_error("虚拟网卡不足，请检查驱动或添加并发网卡");
            }
            if (line.starts_with(">PASSWORD:Need 'Auth'"))
                authorize(has(line, " SC:"));
            else if (line.starts_with(">PASSWORD:Need 'Private Key'")) {
                if (p.keyPassword.empty()) {
                    cause = Cause::auth;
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
                    learned = ipText(dns.servers[0]);
                    restart = true;
                    return;
                }
            }
            if (line.starts_with(">STATE:")) {
                auto v = split(line, ',');
                if (at(v, 1) == "CONNECTED" && at(v, 2) == "SUCCESS") {
                    if (!dns.only.empty() && dns.servers.empty()) {
                        cause = Cause::config;
                        throw std::runtime_error("未获取专用 DNS，请填写服务器地址");
                    }
                    online = established = true;
                    cause = Cause::unknown;
                    deadline = now + 45000;
                    monitor = now + 2000;
                    check = now + 10000;
                    dns.local = ipv4(at(v, 3));
                    peer = ipv4(at(v, 4));
                    dns.index = localInterface(dns.local);
                    publishedPlan = dns.routes;
                    if (relay)
                        relay->manager.publish(p.id, {order, dns.routes});
                    if (smart)
                        relay->update(dns);
                    std::lock_guard g(lock);
                    state.status = "已连接";
                    state.online = true;
                    state.smart = smart;
                    state.started = now;
                    state.address = at(v, 3);
                    state.network = dns;
                    state.rules = bypassRules(p, dns);
                } else if (at(v, 1) == "RECONNECTING") {
                    cause = Cause::network;
                    throw std::runtime_error("隧道中断");
                } else if (at(v, 1) == "EXITING")
                    throw std::runtime_error("连接结束");
            }
            if (online && line.starts_with(">BYTECOUNT:")) {
                auto v = split(line.substr(11), ',');
                auto rx = strtoull(at(v, 0).c_str(), nullptr, 10);
                std::lock_guard g(lock);
                if (rx > state.received)
                    health.alive(now);
                state.received = rx;
                state.sent = strtoull(at(v, 1).c_str(), nullptr, 10);
                deadline = now + 45000;
            }
            if (online && line.starts_with("Auth read bytes,")) {
                auto n = strtoull(line.c_str() + 16, nullptr, 10);
                if (n > health.authenticated)
                    health.alive(now);
                health.authenticated = n;
            }
            require(!line.starts_with(">FATAL:"), "引擎启动失败，请检查配置和驱动");
        }
        if (!online)
            continue;
        if (now >= check) {
            check = now + 10000;
            m.command("status");
            if (gateway && dns.index) {
                health.observe(gatewayEcho(dns.local, gateway, dns.index), now);
                require(!health.lost(now), "网关持续超时");
            }
            if (!p.probe.empty()) {
                auto v = split(p.probe, ':');
                auto ip = ipv4(v[0]);
                Socket s(socket(AF_INET, SOCK_STREAM, 0));
                auto addr = endpoint(dns.local, 0);
                bool ok = dns.index && bestInterface(ip) == dns.index &&
                          !bind(s, (sockaddr *)&addr, sizeof addr) &&
                          dial(s, endpoint(ip, std::stoi(v[1])), 2000);
                failures = ok ? 0 : failures + 1;
                if (failures >= 3)
                    status("已连接，内网服务检测异常");
                else if (ok && has(snapshot().status, "服务检测"))
                    status("已连接");
            }
        }
        if (now >= monitor && dns.local) {
            if (!dns.index) {
                dns.index = localInterface(dns.local);
                if (dns.index && smart)
                    relay->update(dns);
            }
            if (!dns.index) {
                monitor = now + 2000;
                continue;
            }
            monitor = now + 2000;
            auto table = routeTable(dns.local);
            auto grants = dns.routes;
            if (relay && !table.empty()) {
                vector<Prefix> blocked;
                for (auto &e : table)
                    if (!e.own && e.local && !e.otherVpn)
                        blocked.push_back(e.prefix);
                if (peer)
                    blocked.push_back({peer, 32});
                auto selected = relay->manager.plan(p.id, blocked);
                if (selected.install != (installed ? *installed : grants)) {
                    replacementFilters = pushedRoutes;
                    installed = std::move(selected.install);
                    extra.clear();
                    adjusting = true;
                    restart = true;
                    status("正在重新分配多线路路由");
                    return;
                }
                grants = std::move(selected.install);
                if (publishedPlan != selected.effective) {
                    publishedPlan = selected.effective;
                    auto effective = dns;
                    effective.routes = publishedPlan;
                    if (smart)
                        relay->update(effective);
                    std::lock_guard g(lock);
                    state.network = effective;
                    state.rules = bypassRules(p, effective);
                }
            }
            if (!p.repair)
                continue;
            auto plan = repairs(grants, table, peer);
            auto pools = smart ? relay->pools() : vector<Prefix>{};
            if (previousPools != pools) {
                guard.drop(dns.index, dns.local);
                previousPools = pools;
            }
            if (smart)
                for (auto ip : relay->take(p.id))
                    if (bestInterface(ip) != dns.index)
                        plan.push_back({ip, 32});
            bool unresolved = false;
            for (auto r : plan) {
                if (std::any_of(pools.begin(), pools.end(),
                                [&](auto pool) { return pool.contains(r.base) || r.contains(pool.base); }))
                    continue;
                if (guard.refine(r, grants, table, dns.local, peer, dns.index))
                    continue;
                unresolved = true;
                auto rule = r.directive();
                if (!installed && attempts < 2 && !has(extra, rule) &&
                    std::count(extra.begin(), extra.end(), '\n') < 128 &&
                    std::find(dns.routes.begin(), dns.routes.end(), r) != dns.routes.end()) {
                    extra += rule;
                    restart = true;
                }
            }
            if (restart) {
                adjusting = true;
                ++attempts;
            }
            if (unresolved)
                status("已连接，部分路由冲突");
        }
    }
}
