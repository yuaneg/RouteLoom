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
    // Servers may prefix a cipher negotiation error with AUTH_FAILED.
    if (has(line, "Data channel cipher negotiation failed") || has(line, "no shared cipher"))
        return Cause::config;
    if (has(line, "AUTH_FAILED") || has(line, "auth-failure") ||
        line.starts_with(">PASSWORD:Verification Failed"))
        return Cause::auth;
    for (auto e : {
             "VERIFY ERROR",
             "VERIFY X509NAME ERROR",
             "VERIFY KU ERROR",
             "VERIFY EKU ERROR",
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
// Render only known states. Never forward raw management messages, which
// may contain credentials, private domains or server-supplied text, to XAML.
string connectionStage(const string &line) {
    if (line.starts_with(">STATE:")) {
        auto stage = at(split(line, ','), 1);
        if (stage == "RESOLVE") return "正在解析 VPN 服务器域名";
        if (stage == "TCP_CONNECT") return "正在连接 VPN 服务器";
        if (stage == "WAIT") return "正在等待 VPN 服务器响应";
        if (stage == "AUTH") return "正在验证服务器与登录凭据";
        if (stage == "GET_CONFIG") return "正在获取线路配置";
        if (stage == "ASSIGN_IP") return "正在配置虚拟网卡";
        if (stage == "ADD_ROUTES") return "正在设置分流路由";
    }
    if (line.starts_with(">LOG:")) {
        if (has(line, "RESOLVE: Cannot resolve host address")) return "VPN 服务器域名解析失败，正在重试";
        if (has(line, "Connection refused")) return "服务器拒绝连接，正在重试";
        if (has(line, "Connection timed out")) return "服务器连接超时，正在重试";
        if (has(line, "TCP connection established")) return "已连接服务器，正在建立安全通道";
        if (has(line, "Peer Connection Initiated")) return "已通过握手，正在获取线路配置";
        if (has(line, "PUSH_REPLY,")) return "已收到配置，正在设置虚拟网卡";
        if (has(line, "SIGUSR1[soft,")) return "连接中断，正在重试";
    }
    return {};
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
    TapLease tap;
    while (!stop.stop_requested()) {
        adjusting = false;
        Cause cause = Cause::unknown;
        string error;
        try {
            connectOnce(p, stop, cause, established, extra, attempts, learned, tap);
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
            state.rejected = cause == Cause::auth;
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
    state.stopping = false;
    if (stop.stop_requested())
        state.status = "已断开";
}
Strings bypassRules(const Profile &p, const DnsLine &dns) {
    if (!p.bypass)
        return {};
    auto custom = proxyDomainsOf(p.bypassDomains);
    if (custom.empty())
        custom.push_back("*.300.cn");
    std::set<string> rules;
    auto add = [&](const string &domain) {
        if (domain.starts_with("*.")) {
            if (validSuffix(domain.substr(2)))
                rules.insert(domain);
        } else if (validSuffix(domain)) {
            rules.insert(domain);
            rules.insert("*." + domain);
        }
    };
    for (const auto &domain : custom)
        add(domain);
    for (const auto &domain : dns.domains)
        add(domain);
    for (const auto &domain : dns.only)
        add(domain);
    // WinINet accepts octet wildcards rather than CIDR. Split a /20 into
    // sixteen /24s, for example, without including any adjacent network.
    for (auto prefix : dns.routes) {
        if (prefix.length < 1 || prefix.length > 32)
            continue;
        int width = (prefix.length + 7) / 8 * 8;
        unsigned count = 1u << (width - prefix.length);
        for (unsigned n = 0; n < count; ++n) {
            auto parts = split(ipText(prefix.base | (n << (32 - width))), '.');
            for (int i = width / 8; i < 4; i++)
                parts[i] = "*";
            rules.insert(join(parts, '.'));
        }
    }
    return {rules.begin(), rules.end()};
}
void Session::connectOnce(Profile p, std::stop_token stop, Cause &cause, bool &established, string &extra,
                          int &attempts, string &learned, TapLease &tap) {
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
    vector<Prefix> publishedPlan, originalRoutes;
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
    if (needsTap) {
        auto choice = tap.acquire();
        if (!choice && !adapterTried && !stop.stop_requested()) {
            adapterTried = true;
            status("正在等待添加并发网卡授权");
            if (provisionAdapter(true))
                choice = tap.acquire();
        }
        require(choice.has_value(), "专用 TAP 网卡不足，请断开其他线路或添加网卡");
        data += *choice;
    }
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
        // On Windows two back-to-back management writes can leave OpenVPN
        // waiting indefinitely after accepting only the username. Queue both
        // complete lines together, as we do for the initial management setup.
        m.command("username \"Auth\" " + quoteField(p.user) + "\npassword \"Auth\" " + quoteField(password));
        deadline = GetTickCount64() + 120000;
        status("正在准备身份验证");
    };
    while (!stop.stop_requested() && !restart) {
        auto now = GetTickCount64();
        if (now > deadline) {
            cause = Cause::network;
            throw std::runtime_error(online ? "隧道响应超时" : "连接超时（" + snapshot().status + "）");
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
            if (!online) {
                if (auto label = connectionStage(line); !label.empty())
                    status(std::move(label));
                if (line.starts_with("ERROR:")) {
                    cause = Cause::config;
                    throw std::runtime_error("本机引擎未接受管理指令，请检查引擎版本和认证方式");
                }
            }
            if (kind != Cause::unknown)
                cause = kind;
            require(kind != Cause::auth, "身份验证失败，请检查凭据");
            if (kind == Cause::config) {
                if (has(line, "cipher negotiation failed") || has(line, "no shared cipher"))
                    throw std::runtime_error("与服务器协商数据加密方式失败，请检查线路配置");
                throw std::runtime_error("配置或证书验证失败");
            }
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
                    originalRoutes = dns.routes;
                    if (smart)
                        dns.extendRoutes(gateway);
                    publishedPlan = installed.value_or(originalRoutes);
                    if (relay)
                        relay->manager.publish(p.id, {p.position ? p.position : order, dns.routes});
                    auto current = smart ? dns.reachable(publishedPlan, gateway) : dns;
                    current.routes = publishedPlan;
                    if (smart)
                        relay->update(current);
                    std::lock_guard g(lock);
                    state.status = "已连接";
                    state.online = true;
                    state.smart = smart;
                    state.started = now;
                    state.address = at(v, 3);
                    state.network = current;
                    state.rules = bypassRules(p, current);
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
                if (dns.index) {
                    if (smart)
                        relay->update(dns.reachable(publishedPlan, gateway));
                    std::lock_guard g(lock);
                    state.network.index = dns.index;
                }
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
                    if (e.prefix.length && !e.own && e.local && !e.otherVpn)
                        blocked.push_back(e.prefix);
                if (peer)
                    blocked.push_back({peer, 32});
                if (smart) {
                    auto reserved = dns.servers;
                    reserved.insert(reserved.end(), {dns.local, gateway, peer});
                    auto cuts = verifiedExclusions(relay->pools(), table, dns.routes, reserved, dns.index);
                    blocked.insert(blocked.end(), cuts.begin(), cuts.end());
                }
                auto selected = relay->manager.plan(p.id, blocked);
                if (selected.install != (installed ? *installed : originalRoutes)) {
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
                    auto effective = smart ? dns.reachable(publishedPlan, gateway) : dns;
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
            if (smart)
                for (auto ip : relay->take(p.id))
                    if (bestInterface(ip) != dns.index)
                        plan.push_back({ip, 32});
            bool unresolved = false;
            for (auto r : plan) {
                if (std::none_of(publishedPlan.begin(), publishedPlan.end(), [&](Prefix grant) {
                        return grant.length <= r.length && grant.contains(r.base);
                    }))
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
