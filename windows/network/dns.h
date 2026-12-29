#pragma once
#include "routes.h"
#include <functional>

struct DnsLine {
    QString id;
    QHostAddress local;
    int index = 0;
    QList<QHostAddress> servers;
    QStringList only, domains;
    QList<Prefix> routes;
    bool full = false, tunnel = false;
    Prefix synthetic{};
    quint16 port = 53;
    void observe(QByteArray option);
    int scope(const QString &name) const;
};

struct DnsPacket {
    char name[256];
    quint32 addresses[16], count, ttl;
    quint16 kind, code;
    quint8 truncated, positive;
};
extern "C" bool rl_dns_packet(const char *, size_t, const char *, size_t, DnsPacket *);
extern "C" size_t rl_dns_failure(const char *, size_t, char *, size_t);

using DnsSources = QList<DnsLine>;
DnsSources systemResolvers();
Prefix fakeCandidate(quint32 first, quint32 second);
Prefix fakePool(const QList<quint32> &answers);
QStringList dnsDomains(const QString &value);
bool validDnsDomain(const QString &domain);

// All sessions use a single loopback endpoint. OpenVPN owns the lifetime of
// the corresponding Windows DNS policies and removes them on tunnel exit.
class DnsRelay : public QObject {
public:
    explicit DnsRelay(std::function<DnsSources()> discover = systemResolvers);
    bool join(const DnsLine &line, quint16 port = 53);
    void update(const DnsLine &line);
    void leave(const QString &id);
    quint16 port() const { return tcp.serverPort(); }
    QString owner(const QString &host) const;
    QList<Prefix> pools() const;
    std::function<void(QString, quint32)> protect;
    std::function<void(QList<Prefix>)> poolsChanged;

private:
    using Reply = std::function<void(QByteArray)>;
    QTcpServer tcp;
    QUdpSocket udp;
    QTimer refresh, drain;
    QDeadlineTimer nextProbe;
    quint64 discovery = 0;
    std::function<DnsSources()> discover;
    DnsSources base;
    QMap<QString, DnsLine> lines;
    struct Preference { QString source; QDeadlineTimer until; };
    QMap<QString, Preference> preferences;
    quint64 revision = 0;
    int pending = 0, clients = 0;
    void reload();
    void changed();
    void probe();
    void query(QByteArray request, bool stream, Reply send);
    void accept();
};
