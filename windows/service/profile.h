#pragma once
#include <QtCore>

extern "C" {
int profile_flags(const char *);
int next_code(const char *, quint64, qint64);
int event_kind(const char *);
int route_prefix(const char *, quint32 *);
}

struct Profile {
    QString id, name, file, user, password, seed, keyPassword;
    QString dns, domains, probe, bypassDomains;
    bool bypass = true, dynamic = false, certOnly = false;
    bool automatic = true, repair = true, remember = false;
    QString settingsKey() const { return "profiles/" + id + "/"; }
    bool save(const QByteArray &replacement = {});
    bool remove() const;
    static Profile load(const QString &id);
    QByteArray config(QString &error, bool importing = false, QByteArray raw = {}) const;
};

QByteArray quoteField(QByteArray text);
QString credentialsError(const Profile &p);
QByteArray protect(const QByteArray &input, bool encrypt);
