#pragma once
#include <QtCore>

struct Launch { quint32 pid = 0; QString error; };
Launch startEngine(QString path, quint16 port, QByteArray token);
bool ownsConnection(quint32 pid, quint16 source, quint16 destination);
void applyBypass(QStringList desired);
bool addAdapter();
