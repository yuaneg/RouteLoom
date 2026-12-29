#pragma once
#include <QtNetwork>

struct Prefix {
    quint32 base;
    int length;
    bool operator==(const Prefix &o) const { return base == o.base && length == o.length; }
    bool contains(quint32 ip) const { return length > 0 && (ip >> (32-length)) == (base >> (32-length)); }
    QByteArray directive() const;
};
struct SystemRoute {
    Prefix prefix;
    bool own, local, otherVpn;
};
QList<Prefix> repairs(const QList<Prefix> &grants, const QList<SystemRoute> &table, quint32 peer);
QList<SystemRoute> routeTable(const QHostAddress &local);
int bestInterface(quint32 ip);
int localInterface(const QHostAddress &address);

bool privateAddress(quint32 ip);
// -1 if the interface or probe is unavailable, 0 on timeout, 1 on reply.
int gatewayEcho(quint32 local, quint32 gateway, int index);

struct GatewayHealth {
    int replies = 0, missed = 0;
    qint64 lastReply = 0;
    quint64 authenticated = 0;
    void alive(qint64 now) { missed = 0; lastReply = now; }
    void observe(int reply, qint64 now) {
        if (reply > 0) { replies = qMin(2, replies + 1); alive(now); }
        else if (!reply) missed = qMin(3,missed + 1);
    }
    bool lost(qint64 now) const { return replies >= 2 && missed >= 3 && now - lastReply >= 30000; }
};
