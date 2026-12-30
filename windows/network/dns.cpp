#include "dns.h"
#include <algorithm>
#include <tuple>
#ifdef Q_OS_WIN
#include <winsock2.h>
#include <ws2tcpip.h>
#endif

namespace {
QByteArray frame(QByteArray bytes) {
    auto size = bytes.size();
    bytes.prepend(char(size & 255));
    bytes.prepend(char(size >> 8));
    return bytes;
}

QByteArray readFrame(QTcpSocket *socket) {
    if (socket->bytesAvailable() < 2) return {};
    auto header = socket->peek(2);
    int length = (quint8(header[0]) << 8) | quint8(header[1]);
    if (length < 12) { socket->abort(); return {}; }
    if (socket->bytesAvailable() < length + 2) return {};
    socket->read(2);
    return socket->read(length);
}

struct Answer {
    QByteArray raw;
    DnsPacket packet{};
};

// Each exchange uses a fresh, connected socket and random transaction ID.
// Binding both address and interface prevents private queries switching to
// the system default if a VPN goes away while a request is being processed.
class Exchange : public QObject {
    DnsLine source;
    QByteArray request, outgoing;
    bool stream;
    QTimer deadline;
    QAbstractSocket *socket = nullptr;
    std::function<void(Answer)> done;
    int next = 0;
    void finish(Answer answer) {
        deadline.stop();
        if (socket) {
            socket->disconnect(this);
            socket->abort();
            socket->deleteLater();
            socket = nullptr;
        }
        if (answer.raw.isEmpty() && next < source.servers.size()) {
            QTimer::singleShot(0, this, [this] { attempt(); });
            return;
        }
        deleteLater();
        if (auto callback = std::exchange(done, {})) callback(std::move(answer));
    }
    void receive(QByteArray bytes) {
        Answer answer;
        if (bytes.isEmpty() || !rl_dns_packet(bytes.constData(), bytes.size(),
            outgoing.constData(), outgoing.size(), &answer.packet)) return;
        if (answer.packet.code && answer.packet.code != 3) return finish({});
        bytes.replace(0, 2, request.left(2));
        answer.raw = std::move(bytes);
        finish(std::move(answer));
    }
    void attempt() {
        if (!done || next >= source.servers.size() || source.local.isNull()) {
            next = int(source.servers.size());
            return finish({});
        }
        auto target = source.servers[next++];
        outgoing = request;
        auto id = QRandomGenerator::system()->generate();
        outgoing[0] = char(id >> 8);
        outgoing[1] = char(id);
        if (stream) {
            auto *tcp = new QTcpSocket(this);
            socket = tcp;
            tcp->setReadBufferSize(65537);
            connect(tcp, &QTcpSocket::readyRead, this, [this,tcp] { receive(readFrame(tcp)); });
            connect(tcp, &QTcpSocket::connected, this, [this,tcp] { tcp->write(frame(outgoing)); });
        } else {
            auto *udp = new QUdpSocket(this);
            socket = udp;
            connect(udp, &QUdpSocket::readyRead, this, [this,udp] {
                if (udp->hasPendingDatagrams()) receive(udp->receiveDatagram(65535).data());
            });
            connect(udp, &QUdpSocket::connected, this, [this,udp] { udp->write(outgoing); });
        }
        if (!socket->bind(source.local, 0, QAbstractSocket::DontShareAddress)) return finish({});
#ifdef Q_OS_WIN
        if (source.index) {
            DWORD idx = htonl(DWORD(source.index));
            if (setsockopt(SOCKET(socket->socketDescriptor()), IPPROTO_IP, IP_UNICAST_IF,
                           reinterpret_cast<const char *>(&idx), sizeof(idx))) return finish({});
        }
#endif
        connect(socket, &QAbstractSocket::errorOccurred, this, [this] { finish({}); });
        deadline.start(qMax(350, 1400 / int(source.servers.size())));
        socket->connectToHost(target, source.port);
    }
public:
    Exchange(QObject *parent, DnsLine upstream, QByteArray raw, bool tcp,
             std::function<void(Answer)> callback)
        : QObject(parent), source(std::move(upstream)), request(std::move(raw)),
          stream(tcp), done(std::move(callback)) {
        deadline.setSingleShot(true);
        connect(&deadline, &QTimer::timeout, this, [this] { finish({}); });
        QTimer::singleShot(0, this, [this] { attempt(); });
    }
};

QByteArray probeQuery(const QByteArray &name) {
    auto bytes = QByteArray::fromHex("000001000001000000000000");
    for (const auto &label : name.split('.')) {
        bytes.append(char(label.size()));
        bytes += label;
    }
    return bytes + QByteArray::fromHex("0000010001");
}

QByteArray failure(const QByteArray &request) {
    QByteArray bytes(512, '\0');
    auto size = rl_dns_failure(request.constData(),request.size(),bytes.data(),bytes.size());
    bytes.resize(qsizetype(size));
    return bytes;
}
}

DnsRelay::DnsRelay(std::function<DnsSources()> fn) : discover(std::move(fn)) {
    refresh.setInterval(5000);
    drain.setSingleShot(true);
    connect(&drain, &QTimer::timeout, this, [this] {
        if (!lines.isEmpty()) return;
        tcp.close();
        udp.close();
        refresh.stop();
        base.clear();
        ++discovery;
        if (poolsChanged) poolsChanged({});
        changed();
    });
    connect(&refresh, &QTimer::timeout, this, &DnsRelay::reload);
    connect(&tcp, &QTcpServer::newConnection, this, &DnsRelay::accept);
    connect(&udp, &QUdpSocket::readyRead, this, [this] {
        while (udp.hasPendingDatagrams()) {
            auto packet = udp.receiveDatagram(65535);
            auto ip = packet.senderAddress();
            auto port = packet.senderPort();
            if (ip != QHostAddress::LocalHost || port <= 0) continue;
            query(packet.data(), false, [this,ip,port](QByteArray bytes) {
                if (udp.state() == QAbstractSocket::BoundState)
                    udp.writeDatagram(bytes, ip, quint16(port));
            });
        }
    });
}

void DnsRelay::accept() {
    while (auto *socket = tcp.nextPendingConnection()) {
        if (socket->peerAddress() != QHostAddress::LocalHost || clients >= 64) {
            socket->deleteLater();
            continue;
        }
        ++clients;
        socket->setReadBufferSize(65537);
        auto *guard = new QTimer(socket);
        guard->setSingleShot(true);
        connect(guard, &QTimer::timeout, socket, &QTcpSocket::abort);
        connect(socket, &QTcpSocket::disconnected, this, [this,socket] {
            --clients;
            socket->deleteLater();
        });
        auto read = [this,socket,guard] {
            for (int i = 0; i < 16; ++i) {
                auto bytes = readFrame(socket);
                if (bytes.isEmpty()) return;
                guard->start(5000);
                query(bytes, true, [s = QPointer<QTcpSocket>(socket)](QByteArray answer) {
                    if (s && s->state() == QAbstractSocket::ConnectedState) {
                        if (s->bytesToWrite() > 262144) s->abort();
                        else s->write(frame(answer));
                    }
                });
            }
            if (socket->bytesAvailable()) socket->abort();
        };
        connect(socket, &QTcpSocket::readyRead, this, read);
        guard->start(5000);
        read();
    }
}

void DnsRelay::changed() {
    ++revision;
    preferences.clear();
}

bool DnsRelay::join(const DnsLine &line, quint16 requested) {
    if (!tcp.isListening()) {
        base = discover();
        if (base.isEmpty() || !tcp.listen(QHostAddress::LocalHost, requested)) return false;
        if (!udp.bind(QHostAddress::LocalHost, tcp.serverPort(), QAbstractSocket::DontShareAddress)) {
            tcp.close();
            return false;
        }
        refresh.start();
        probe();
    }
    drain.stop();
    update(line);
    return true;
}

void DnsRelay::update(const DnsLine &line) {
    lines.insert(line.id, line);
    changed();
}

void DnsRelay::leave(const QString &id) {
    if (!lines.remove(id)) return;
    changed();
    if (lines.isEmpty()) drain.start(3000);
}

QString DnsRelay::owner(const QString &host) const {
    int best = 0;
    QString id;
    for (const auto &line : lines) {
        auto n = line.scope(host);
        if (n > best) { id = line.id; best = n; }
    }
    return id;
}

QList<Prefix> DnsRelay::pools() const {
    if (base.isEmpty() || !base.first().synthetic.length) return {};
    return {base.first().synthetic};
}

void DnsRelay::reload() {
    auto next = discover();
    bool same = next.size() == base.size();
    for (int i = 0; same && i < base.size(); ++i)
        same = next[i].id == base[i].id && next[i].local == base[i].local
            && next[i].servers == base[i].servers && next[i].tunnel == base[i].tunnel;
    if (!same) {
        base = next;
        changed();
        if (poolsChanged) poolsChanged({});
    }
    if (!same || nextProbe.hasExpired()) probe();
}

void DnsRelay::probe() {
    nextProbe = QDeadlineTimer(300000);
    const auto generation = ++discovery;
    if (base.isEmpty() || !base.first().tunnel) return;
    const auto source = base.first();
    const auto nonce = QUuid::createUuid().toByteArray(QUuid::Id128);
    auto publish = [this,generation](Prefix pool) {
        if (generation != discovery || base.isEmpty() || base.first().synthetic == pool) return;
        base.first().synthetic = pool;
        changed();
        if (poolsChanged) poolsChanged(pools());
    };
    struct Sample {
        QList<quint32> answers = {0,0,0,0,0};
        int remaining = 2;
    };
    auto sample = std::make_shared<Sample>();
    // Only ask public names if two non-existent names have already
    // returned distinct addresses in the same candidate pool.
    for (int i = 0; i < 2; ++i) {
        auto name = (i ? "rl-b-" : "rl-a-") + nonce + ".invalid";
        new Exchange(this, source, probeQuery(name), false,
                     [this,source,generation,sample,publish,i](Answer a) {
            if (generation != discovery) return;
            if (a.packet.count == 1) sample->answers[i] = a.packet.addresses[0];
            if (--sample->remaining) return;
            if (!fakeCandidate(sample->answers[0], sample->answers[1]).length) return publish({});
            const QList<QByteArray> names{"www.baidu.com", "www.qq.com", "www.jd.com"};
            sample->remaining = int(names.size());
            for (int j = 0; j < names.size(); ++j) {
                new Exchange(this, source, probeQuery(names[j]), false, [sample,publish,j](Answer b) {
                    if (b.packet.count == 1) sample->answers[j+2] = b.packet.addresses[0];
                    if (!--sample->remaining) publish(fakePool(sample->answers));
                });
            }
        });
    }
}

void DnsRelay::query(QByteArray request, bool stream, Reply send) {
    DnsPacket q{};
    if (!rl_dns_packet(request.constData(), request.size(), nullptr, 0, &q)) return;
    QString host = QString::fromLatin1(q.name);
    auto restricted = owner(host);
    auto preferred = preferences.value(host);
    DnsSources targets;
    const bool proxy = !base.isEmpty() && base.first().tunnel;
    if (!restricted.isEmpty()) {
        const auto &line = lines[restricted];
        if (!line.servers.isEmpty() && !line.local.isNull()) targets << line;
    } else {
        // Keep the system exit and the interface-bound primary resolver
        // distinct even when they advertise the same server address.
        if (proxy && q.kind != 1) targets << base.first();
        else targets = base;
        for (const auto &line : lines)
            if (line.full && !line.servers.isEmpty() && !line.local.isNull() && targets.size() < 12)
                targets << line;
        const bool remembered = !preferred.source.isEmpty() && !preferred.until.hasExpired()
            && (q.kind != 1 || lines.contains(preferred.source));
        if (remembered) {
            targets.removeIf([&](const DnsLine &line) { return line.id != preferred.source; });
        } else if (q.kind != 1 && !base.isEmpty()) targets = {base.first()};
    }
    if (pending >= 64 || targets.isEmpty()) return send(failure(request));

    using Rank = std::tuple<int, bool, bool, bool, bool, bool, int>;
    struct Round {
        int left = 0;
        Rank score{};
        Answer winner;
        QString source;
        Prefix skip{};
    };
    auto round = std::make_shared<Round>();
    round->left = int(targets.size());
    ++pending;
    for (int i = 0; i < targets.size(); ++i) {
        auto line = targets[i];
        new Exchange(this, line, request, stream, [this, round, line, request, send, restricted,
                                                    proxy, i, rev = revision, q, host](Answer a) {
            auto &m = a.packet;
            int length = 0;
            bool own = false, fake = false;
            const bool vpn = lines.contains(line.id);
            for (quint32 j = 0; j < m.count; ++j) {
                auto ip = m.addresses[j];
                if (line.synthetic.contains(ip)) {
                    fake = true;
                    continue;
                }
                for (const auto &candidate : std::as_const(lines)) {
                    for (auto grant : candidate.routes) {
                        if (!grant.contains(ip)) continue;
                        if (grant.length > length || (grant.length == length && candidate.id == line.id)) {
                            length = grant.length;
                            own = candidate.id == line.id;
                        }
                    }
                }
            }
            // A primary answer without a grant is only a fallback, below
            // even a negative proxy answer. A matching /32 still wins.
            const bool fallback = proxy && q.kind == 1 && !vpn && !line.tunnel && !length;
            auto rank = Rank{fallback ? -1 : length, own, bool(m.truncated), bool(m.positive), fake, !vpn, -i};
            if (!a.raw.isEmpty() && (!proxy || !vpn || !restricted.isEmpty() || length || q.kind != 1)
                && (round->winner.raw.isEmpty() || rank > round->score)) {
                round->winner = std::move(a);
                round->score = rank;
                round->source = line.id;
                round->skip = line.synthetic;
            }
            if (--round->left) return;
            --pending;
            auto &answer = round->winner;
            if (rev != revision || answer.raw.isEmpty()) {
                if (rev == revision) preferences.remove(host);
                return send(failure(request));
            }
            if (q.kind == 1) preferences.remove(host);
            if (restricted.isEmpty() && q.kind == 1 && std::get<0>(round->score) >= 0
                && answer.packet.positive && answer.packet.ttl
                && (std::get<1>(round->score) || !lines.contains(round->source))) {
                if (preferences.size() >= 1024) preferences.erase(preferences.begin());
                preferences[host] = {round->source, QDeadlineTimer(1000 * int(answer.packet.ttl))};
            }
            if (protect) for (quint32 j = 0; j < answer.packet.count; ++j) {
                quint32 ip = answer.packet.addresses[j];
                if (round->skip.contains(ip)) continue;
                int bits = 0;
                QString active;
                for (const auto &candidate : std::as_const(lines))
                    for (auto route : candidate.routes)
                        if (route.contains(ip) && route.length > bits) {
                            active = candidate.id;
                            bits = route.length;
                        }
                if (!active.isEmpty()) protect(active, ip);
            }
            send(answer.raw);
        });
    }
}
