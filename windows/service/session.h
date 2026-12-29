#pragma once
#include "platform.h"
#include "profile.h"
#include "network/dns.h"
#include "network/guard.h"

struct Engine {
    std::function<Launch(QString,quint16,QByteArray)> launch = startEngine;
    std::function<bool(quint32,quint16,quint16)> owns = ownsConnection;
    std::function<qint64()> now = QDateTime::currentSecsSinceEpoch;
    QPointer<DnsRelay> resolver;
    QPointer<RouteGuard> guard;
};

class Session : public QObject {
    Q_OBJECT
public:
    explicit Session(QObject *parent = nullptr, Engine engine = {});
    ~Session() override;
    Profile profile;
    QString status = "未连接", address;
    QElapsedTimer duration;
    quint64 received = 0, sent = 0;
    QStringList proxyRules() const;
    const DnsLine &network() const { return dns; }
    bool smartDns() const { return forwarding; }
    void protectAddress(quint32 address);
    void excludePools(QList<Prefix> pools);
    void routeResult(RouteLease::Reply result);
    bool active() const { return wanted; }
    bool connected() const { return online; }
    void start();
    void stop(QString message = "已断开");
    void reconnect();
    void respond(QByteArray answer);
signals:
    void changed();
    void challenge(QString prompt);
private:
    Engine engine;
    QTcpServer listener;
    QTcpSocket *socket = nullptr;
    QTimer deadline, retry, otpWait, poll, probeTimer, monitor;
    QTcpSocket probe;
    QTemporaryFile runtime;
    QByteArray token, extra;
    QString learnedDns;
    DnsLine dns;
    struct PullRule { QByteArray prefix; bool accept; };
    QList<PullRule> filters;
    bool noPull = false;
    bool acceptsPush(const QByteArray &option) const;
    QHostAddress peer;
    quint32 gateway = 0;
    GatewayHealth health;
    QList<Prefix> grants, excluded;
    quint32 pid = 0;
    int generation = 0, delay = 3, failures = 0, cause = 0, repairAttempts = 0;
    bool online = false, wanted = false, established = false, staticChallenge = false;
    bool pending = false, ready = false, checking = false, forwarding = false;
    void setStatus(QString message);
    void clear();
    void launch();
    void accept();
    void read();
    void line(const QByteArray &event);
    void command(QByteArray data);
    void authorize();
    void lost(QString message);
    void check();
    void checkRoutes();
    bool refine(Prefix target, const QList<SystemRoute> &table);
    void probeDone(bool ok);
    void grant(QByteArray option);
};
