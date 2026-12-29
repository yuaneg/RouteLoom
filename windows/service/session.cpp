#include "session.h"
#include <QtConcurrent>

Session::Session(QObject *parent, Engine engine) : QObject(parent), engine(std::move(engine)) {
    // clear() and the authenticated handshake remove the file explicitly.
    runtime.setAutoRemove(false);
    for (auto *timer : {&deadline, &retry, &otpWait, &probeTimer}) timer->setSingleShot(true);
    connect(&listener, &QTcpServer::newConnection, this, &Session::accept);
    connect(&retry, &QTimer::timeout, this, &Session::launch);
    connect(&deadline, &QTimer::timeout, this, [this] { lost("引擎响应超时"); });
    connect(&otpWait, &QTimer::timeout, this, &Session::authorize);
    connect(&poll, &QTimer::timeout, this, &Session::check);
    connect(&monitor, &QTimer::timeout, this, &Session::checkRoutes);
    connect(&probeTimer, &QTimer::timeout, this, [this] { probeDone(false); });
    connect(&probe, &QTcpSocket::connected, this, [this] { probeDone(true); });
    connect(&probe, &QTcpSocket::errorOccurred, this, [this] { probeDone(false); });
}

Session::~Session() { clear(); }

void Session::setStatus(QString message) {
    status = std::move(message);
    emit changed();
}

void Session::clear() {
    ++generation;
    if (engine.guard) engine.guard->drop(dns.index, dns.local.toIPv4Address());
    if (forwarding && engine.resolver) engine.resolver->leave(dns.id);
    forwarding = false;
    dns = {};
    for (auto *timer : {&deadline, &retry, &otpWait, &poll, &probeTimer, &monitor}) timer->stop();
    checking = false;
    probe.abort();
    if (socket) {
        socket->disconnect(this);
        if (ready) { socket->write("signal SIGTERM\n"); socket->flush(); }
        socket->disconnectFromHost();
        socket->deleteLater();
        socket = nullptr;
    }
    while (listener.hasPendingConnections()) listener.nextPendingConnection()->deleteLater();
    listener.close();
    if (!runtime.fileName().isEmpty()) runtime.remove();
    token.fill(0);
    pid = 0;
    online = ready = pending = false;
    health = {};
    gateway = 0;
    failures = 0;
    address.clear();
    peer.clear();
    grants.clear();
    filters.clear();
    noPull = false;
    excluded.clear();
}

void Session::start() {
    if (wanted) return;
    wanted = true;
    delay = 3;
    repairAttempts = 0;
    established = false;
    extra.clear();
    learnedDns.clear();
    launch();
}

void Session::stop(QString message) {
    wanted = false;
    clear();
    setStatus(message);
}

void Session::reconnect() {
    clear();
    wanted = true;
    setStatus("正在重新连接");
    retry.start(1500);
}

void Session::lost(QString message) {
    if (!wanted) return;
    if (cause == 1) return stop("身份验证失败，请检查账号、密码和验证码");
    if (cause == 2) return stop("配置或证书验证失败");
    if (!profile.automatic || (!established && cause != 3)) return stop(message);
    clear();
    setStatus(message + QString("，%1 秒后重试").arg(delay));
    retry.start(delay * 1000);
    delay = qMin(delay * 2, 60);
}

QStringList Session::proxyRules() const {
    if (!online || !profile.bypass) return {};
    auto rules = profile.bypassDomains.isEmpty() ? QStringList{"*.300.cn"} : profile.bypassDomains.split(',');
    for (const auto &domain : dns.only + dns.domains)
        rules << domain << "*." + domain;
    for (auto grant : grants) {
        // WinINet accepts wildcard IPv4 strings, not CIDR prefixes.
        if (grant.length % 8) continue;
        auto octets = QHostAddress(grant.base).toString().split('.');
        for (int n = grant.length / 8; n < 4; ++n) octets[n] = "*";
        rules << octets.join('.');
    }
    return rules;
}

void Session::grant(QByteArray option) {
    quint32 base = 0;
    int length = route_prefix(option, &base);
    Prefix value{base, length};
    if (length > 0 && grants.size() < 128 && !grants.contains(value)) grants.append(value);
}

// Management logs PUSH_REPLY before the engine applies its pull filters.
// Never re-create a route or resolver the profile explicitly filtered out.
bool Session::acceptsPush(const QByteArray &option) const {
    if (noPull) return false;
    for (const auto &filter : filters)
        if (option.startsWith(filter.prefix)) return filter.accept;
    return true;
}

void Session::launch() {
    if (!wanted) return;
    clear();
    cause = 0;
    sent = received = 0;
    auto error = credentialsError(profile);
    if (!error.isEmpty()) return stop(error);
    Profile effective = profile;
    if (!learnedDns.isEmpty()) effective.dns = learnedDns;
    auto data = effective.config(error);
    if (!error.isEmpty()) return stop(error);
    int flags = profile_flags(data);
    if ((flags & 2) && (profile.user.isEmpty() || (profile.dynamic ? profile.seed : profile.password).isEmpty()))
        return stop("请先填写用户名及密码或动态口令密钥");
    dns.id = profile.id;
    dns.only = dnsDomains(profile.domains);
    bool compatible = true;
    static const QRegularExpression rule(
        R"rx(^pull-filter\s+(accept|ignore|reject)\s+(?:"([^"\\]*)"|'([^'\\]*)'|([^\s"'\\]+))(?:\s+[#;].*)?$)rx");
    for (const auto &raw : data.split('\n')) {
        const auto option = raw.simplified();
        if (option == "route-nopull" || option.startsWith("route-nopull ")) noPull = true;
        if (option.startsWith("pull-filter ")) {
            auto m = rule.match(QString::fromUtf8(raw));
            if (!m.hasMatch() || filters.size() >= 128) {
                noPull = true;
                compatible = false;
            } else {
                filters.append(PullRule{(m.captured(2) + m.captured(3) + m.captured(4)).toUtf8(),
                                        m.captured(1) == "accept"});
            }
        }
        if (option.startsWith("route ")) grant(option);
        if (option.startsWith("route-gateway "))
            gateway = QHostAddress(QString::fromLatin1(option.split(' ').value(1))).toIPv4Address();
        if (option.startsWith("dns ") || option.startsWith("dhcp-option ")) dns.observe(option);
        // Retain native handling when the profile requires a particular DNS
        // transport, a firewall rule or a customized pull filter.
        if (option.startsWith("block-outside-dns") || option.startsWith("dns server -128 ")
            || (option.startsWith("dns ") && (option.contains(" transport ") || option.contains(" dnssec ")))
            || (profile.dns.isEmpty() && option.startsWith("pull-filter ")
                && (option.contains("dns") || option.contains("dhcp-option")))) compatible = false;
    }
    if (compatible && engine.resolver && engine.resolver->join(dns)) {
        forwarding = true;
        excluded = engine.resolver->pools();
        // OpenVPN 2.7 prioritizes the lowest server ID. The service restores
        // Windows NRPT state when this process disconnects or crashes.
        data += "dns server -128 address 127.0.0.1\n";
    }
    auto dir = QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation) + "/run";
    QDir().mkpath(dir);
    runtime.setFileTemplate(dir + "/session-XXXXXX.ovpn");
    data += extra;
    extra.clear();
    if (!runtime.open() || runtime.write(data) != data.size() || !runtime.flush())
        return stop("无法生成临时连接配置");
    runtime.close();
    if (!listener.listen(QHostAddress::LocalHost, 0)) return stop("无法监听本地管理端口");
    token = QUuid::createUuid().toByteArray(QUuid::Id128) + QUuid::createUuid().toByteArray(QUuid::Id128);
    auto *job = new QFutureWatcher<Launch>(this);
    connect(job, &QFutureWatcher<Launch>::finished, this, [this, job, current = generation] {
        auto result = job->result();
        job->deleteLater();
        if (current != generation) return;
        if (!result.pid) return stop(result.error);
        pid = result.pid;
        accept();
    });
    deadline.start(25000);
    setStatus("正在启动 OpenVPN");
    job->setFuture(QtConcurrent::run(engine.launch, runtime.fileName(), listener.serverPort(), token));
}

void Session::accept() {
    if (!pid || socket) return;
    while (auto *candidate = listener.nextPendingConnection()) {
        if (!engine.owns(pid, candidate->peerPort(), listener.serverPort())) {
            candidate->abort();
            candidate->deleteLater();
            continue;
        }
        listener.close();
        socket = candidate;
        socket->setReadBufferSize(256 * 1024);
        connect(socket, &QTcpSocket::readyRead, this, &Session::read);
        connect(socket, &QTcpSocket::disconnected, this, [this] { lost("引擎已退出"); });
        command(token);
        token.fill(0);
        read();
        break;
    }
}

void Session::command(QByteArray data) {
    if (socket) socket->write(data + '\n');
}

void Session::read() {
    while (socket && socket->canReadLine()) line(socket->readLine().trimmed());
    if (socket && socket->bytesAvailable() > 128*1024) stop("管理消息过长");
}

void Session::authorize() {
    if (!pending || !socket) return;
    if (profile.seed.isEmpty()) {
        if (staticChallenge) {
            deadline.stop();
            setStatus("等待二次验证码");
            emit challenge(profile.name);
            return;
        }
        return respond({});
    }
    auto now = engine.now();
    QSettings settings;
    const auto key = profile.settingsKey() + "counter";
    int code = next_code(profile.seed.toUtf8(), now, settings.value(key, -1).toLongLong());
    if (code == -2) {
        setStatus("等待下一轮动态口令");
        otpWait.start(500);
        return;
    }
    if (code < 0) return stop("动态口令密钥无效");
    settings.setValue(key, now / 30);
    settings.sync();
    if (settings.status() != QSettings::NoError) return stop("无法保存动态口令计数");
    respond(QByteArray::number(code).rightJustified(6, '0'));
}

void Session::respond(QByteArray answer) {
    if (!socket || !pending) return;
    if (answer.size() > 128 || answer.contains('\r') || answer.contains('\n') || answer.contains('\0')
        || (staticChallenge && answer.isEmpty())) return stop("二次验证已取消或格式错误");
    pending = false;
    QByteArray password = profile.password.toUtf8();
    if (staticChallenge) password = "SCRV1:" + password.toBase64() + ":" + answer.toBase64();
    else password += answer;
    command("username \"Auth\" " + quoteField(profile.user.toUtf8()));
    command("password \"Auth\" " + quoteField(password));
    deadline.start(120000);
    setStatus("正在验证身份");
}

void Session::line(const QByteArray &event) {
    if (!ready) {
        if (event.contains("SUCCESS: password is correct")) {
            ready = true;
            runtime.remove();
            command("state on\nlog on all\nbytecount 5\nhold release");
            setStatus("正在连接");
            deadline.start(120000);
        } else if (event.contains("ERROR:")) stop("管理通道认证失败");
        return;
    }
    const auto kind = event_kind(event);
    if (kind && cause != 1 && cause != 2) cause = kind;
    if (event.contains("All ovpn-dco adapters") || event.contains("All TAP-Windows")
        || event.contains("There are no available TAP-Windows"))
        return stop("虚拟网卡不足，请在设置中添加网卡");
    if (event.startsWith(">PASSWORD:Verification Failed") || kind == 1) {
        cause = 1; return lost({});
    }
    if (event.startsWith(">PASSWORD:Need 'Auth'")) {
        if (pending) return;
        staticChallenge = event.contains(" SC:");
        pending = true;
        return authorize();
    }
    if (event.startsWith(">PASSWORD:Need 'Private Key'")) {
        if (profile.keyPassword.isEmpty()) return stop("需要私钥密码");
        return command("password \"Private Key\" " + quoteField(profile.keyPassword.toUtf8()));
    }
    if (event.startsWith(">PASSWORD:Need")) return stop("不支持的身份验证方式");
    const QByteArray marker = ",PUSH: Received control message: 'PUSH_REPLY,";
    auto push = event.startsWith(">LOG:") ? event.indexOf(marker) : -1;
    if (push >= 0) {
        auto options = event.mid(push + marker.size()).split(',');
        for (auto option : options) {
            if (option.endsWith(39)) option.chop(1);
            if (!acceptsPush(option)) continue;
            option = option.simplified();
            if (option.startsWith("route ")) grant(option);
            if (option.startsWith("route-gateway "))
                gateway = QHostAddress(QString::fromLatin1(option.simplified().split(' ').value(1))).toIPv4Address();
            if (profile.dns.isEmpty()) dns.observe(option);
        }
        if (!forwarding && profile.dns.isEmpty() && !dns.only.isEmpty() &&
            learnedDns.isEmpty() && !dns.servers.isEmpty()) {
            learnedDns = dns.servers.first().toString();
            reconnect();
            return setStatus("已获取 VPN DNS，正在应用专用域名");
        }
    }
    if (event.startsWith(">STATE:")) {
        auto fields = event.split(',');
        if (fields.value(1) == "CONNECTED" && fields.value(2) == "SUCCESS") {
            if (!dns.only.isEmpty() && dns.servers.isEmpty())
                return stop("未获取分流 DNS，请在高级设置中填写服务器地址");
            online = established = true;
            address = QString::fromLatin1(fields.value(3));
            peer = QHostAddress(QString::fromLatin1(fields.value(4)));
            dns.local = QHostAddress(address);
            dns.index = localInterface(dns.local);
            dns.routes = grants;
            if (forwarding && engine.resolver) engine.resolver->update(dns);
            delay = 3;
            cause = failures = 0;
            deadline.start(45000);
            duration.start();
            poll.start(10000);
            if (profile.repair) monitor.start(2000);
            setStatus("已连接");
        } else if (fields.value(1) == "RECONNECTING") {
            if (!cause) cause = 3;
            lost("隧道中断");
        } else if (fields.value(1) == "EXITING") lost("连接已结束");
    } else if (online && event.startsWith("Auth read bytes,")) {
        auto count = event.mid(16).toULongLong();
        if (count > health.authenticated) health.alive(duration.elapsed());
        health.authenticated = count;
    } else if (event.startsWith(">BYTECOUNT:") && online) {
        auto counts = event.mid(11).split(',');
        if (counts.value(0).toULongLong() > received) health.alive(duration.elapsed());
        received = counts.value(0).toULongLong();
        sent = counts.value(1).toULongLong();
        deadline.start(45000);
        emit changed();
    } else if (event.startsWith(">FATAL:")) lost("引擎启动失败，请检查配置和驱动");
}

void Session::routeResult(RouteLease::Reply reply) {
    if (!online || reply.index != quint32(dns.index) || reply.local != dns.local.toIPv4Address()) return;
    if (reply.error) setStatus("已连接，部分路由冲突");
    else if (status.contains("路由冲突")) setStatus("已连接");
}

void Session::excludePools(QList<Prefix> pools) {
    if (excluded == pools) return;
    excluded = std::move(pools);
    if (engine.guard) engine.guard->drop(dns.index,dns.local.toIPv4Address());
}

bool Session::refine(Prefix target, const QList<SystemRoute> &table) {
    if (!engine.guard || !engine.guard->available() || !dns.index) return false;
    for (const auto &pool : std::as_const(excluded))
        if (pool.contains(target.base) || target.contains(pool.base)) return false;
    Prefix parent{};
    for (const auto &grant : std::as_const(grants))
        if (grant.contains(target.base) && grant.length > parent.length) parent = grant;
    RouteLease::Request r{quint32(dns.index), dns.local.toIPv4Address(), peer.toIPv4Address(),
                          parent.base, quint32(parent.length), target.base, quint32(target.length)};
    if (!r.allowed()) return false;
    bool active = false, conflict = false;
    for (const auto &entry : table) {
        if (entry.own) {
            active |= entry.prefix == parent;
            if (entry.prefix == target) return false;
        } else if (entry.prefix.contains(target.base) || target.contains(entry.prefix.base)) {
            if (entry.local || entry.otherVpn || entry.prefix.length >= target.length) return false;
            conflict |= entry.prefix.length >= parent.length;
        }
    }
    return active && conflict && engine.guard->request(r);
}

void Session::protectAddress(quint32 ip) {
    if (!online || !profile.repair || !dns.index) return;
    auto via = bestInterface(ip);
    if (!via || via == dns.index) return;
    refine({ip,32},routeTable(dns.local));
}

void Session::checkRoutes() {
    if (!online) return;
    if (profile.repair && !grants.isEmpty()) {
        auto table = routeTable(dns.local);
        auto plan = repairs(grants, table, peer.toIPv4Address());
        plan.removeIf([&](Prefix p) {
            for (auto pool : std::as_const(excluded))
                if (pool.contains(p.base) || p.contains(pool.base)) return true;
            return refine(p,table);
        });
        if (!plan.isEmpty()) {
            if (repairAttempts >= 2 || (engine.guard && !engine.guard->available()))
                setStatus("已连接，部分路由冲突");
            else {
                ++repairAttempts;
                for (auto prefix : plan) {
                    auto entry = prefix.directive();
                    if (!extra.contains(entry) && extra.count('\n') < 128) extra += entry;
                }
                reconnect();
                return setStatus("正在重连以恢复业务路由");
            }
        }
    }
}

void Session::check() {
    if (!online) return;
    QHostAddress local(address);
    command("status");
    if (gateway && dns.index) {
        auto *task = new QFutureWatcher<int>(this);
        connect(task,&QFutureWatcher<int>::finished,this,[this,task,current=generation] {
            auto result = task->result();
            task->deleteLater();
            if (current != generation || !online) return;
            health.observe(result,duration.elapsed());
            if (health.lost(duration.elapsed())) lost("隧道网关连续超时且没有 VPN 回包");
        });
        task->setFuture(QtConcurrent::run(gatewayEcho,local.toIPv4Address(),gateway,dns.index));
    }
    if (profile.probe.isEmpty() || checking) return;
    auto target = profile.probe.split(':');
    auto ip = QHostAddress(target.first()).toIPv4Address();
    bool inside = false;
    for (auto grant : std::as_const(grants)) inside |= grant.contains(ip);
    if (!inside || !dns.index || bestInterface(ip) != dns.index)
        return setStatus("已连接，检测地址不在本线路内");
    checking = true;
    if (!probe.bind(local, 0)) return probeDone(false);
    probeTimer.start(4000);
    probe.connectToHost(QHostAddress(target.first()), target.last().toUShort());
}

void Session::probeDone(bool ok) {
    if (!checking) return;
    checking = false;
    probeTimer.stop();
    probe.abort();
    if (ok) {
        health.alive(duration.elapsed());
        if (status.contains("内网服务") || status.contains("检测地址")) setStatus("已连接");
        failures = 0;
    } else if (++failures >= 3) setStatus("已连接，内网服务异常");
}
