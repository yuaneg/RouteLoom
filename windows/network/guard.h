#pragma once
#include "lease.h"
#include "routes.h"
#include <functional>

class RouteGuard : public QObject {
public:
    RouteGuard();
    bool request(RouteLease::Request request);
    void drop(int index, quint32 local);
    bool available() const { return !disabled; }
    std::function<void(RouteLease::Reply)> report;
private:
    QLocalServer server;
    QPointer<QLocalSocket> worker;
    QList<RouteLease::Request> waiting;
    QTimer startup;
    bool disabled = false;
    quint32 pid = 0;
    void start();
    void accept();
    void fail();
};
