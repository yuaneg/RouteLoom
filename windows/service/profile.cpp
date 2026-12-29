#include "profile.h"
#include "network/dns.h"
#include <QHostAddress>

namespace {
QString profileDir() {
    return QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation) + "/profiles";
}
bool safeId(const QString &id) {
    static const QRegularExpression pattern(R"(^[a-f0-9]{32}\z)");
    return pattern.match(id).hasMatch();
}
bool managedFile(const QString &id, const QString &path) {
    // Also recognize copies from earlier releases. A settings entry must
    // never give deletion rights to the original imported configuration.
    const QFileInfo dir(profileDir());
    if (!safeId(id) || dir.isSymLink() || dir.isJunction() || QFileInfo(path).path() != profileDir())
        return false;
    return QRegularExpression("^" + id + R"((?:-[a-zA-Z0-9]{6})?\.ovpn\z)")
        .match(QFileInfo(path).fileName()).hasMatch();
}
}

bool Profile::save(const QByteArray &replacement) {
    if (!safeId(id)) return false;
    QByteArray vault;
    if (remember) {
        auto data = QJsonDocument(QJsonArray{password, seed, keyPassword}).toJson(QJsonDocument::Compact);
        vault = protect(data, true);
        data.fill('\0');
        if (vault.isEmpty()) return false;
    }
    // Keep the previous copy intact until both the new copy and its
    // settings have been written. A cancelled dialog creates no files.
    QTemporaryFile copy(profileDir() + "/" + id + "-XXXXXX.ovpn");
    QString selected = file;
    if (!replacement.isNull()) {
        if (replacement.isEmpty() || !QDir().mkpath(profileDir()) || QFileInfo(profileDir()).isSymLink()
            || QFileInfo(profileDir()).isJunction() || !copy.open()
            || copy.write(replacement) != replacement.size() || !copy.flush()) return false;
        selected = copy.fileName();
        copy.close();
    }
    if (!managedFile(id, selected)) return false;
    QSettings s;
    s.beginGroup("profiles/" + id);
    QVariantMap previous;
    for (const auto &key : s.childKeys()) previous.insert(key, s.value(key));
    if (s.status() != QSettings::NoError) return false;
    s.setValue("name", name);
    s.setValue("file", selected);
    s.setValue("user", user);
    s.setValue("dns", dns);
    s.setValue("domains", domains);
    s.setValue("probe", probe);
    s.setValue("dynamic", dynamic);
    s.setValue("certOnly", certOnly);
    s.setValue("bypass", bypass);
    s.setValue("bypassDomains", bypassDomains);
    s.setValue("automatic", automatic);
    s.setValue("repair", repair);
    if (remember) s.setValue("vault", vault);
    else s.remove("vault");
    s.sync();
    if (s.status() != QSettings::NoError) {
        for (const auto &key : s.childKeys()) if (!previous.contains(key)) s.remove(key);
        for (auto it = previous.cbegin(); it != previous.cend(); ++it) s.setValue(it.key(), it.value());
        s.sync();
        return false;
    }
    if (selected != file) {
        copy.setAutoRemove(false);
        if (managedFile(id, file)) QFile::remove(file);
        file = selected;
    }
    return true;
}

bool Profile::remove() const {
    if (!safeId(id)) return false;
    if (managedFile(id, file) && QFile::exists(file) && !QFile::remove(file)) return false;
    QSettings s;
    s.remove("profiles/" + id);
    s.sync();
    return s.status() == QSettings::NoError;
}

Profile Profile::load(const QString &id) {
    QSettings s;
    s.beginGroup("profiles/" + id);
    Profile p;
    p.id = id;
    p.name = s.value("name").toString();
    p.file = s.value("file").toString();
    p.user = s.value("user").toString();
    p.dns = s.value("dns").toString();
    p.domains = s.value("domains").toString();
    p.probe = s.value("probe").toString();
    p.dynamic = s.value("dynamic").toBool();
    p.certOnly = s.value("certOnly").toBool();
    p.bypass = s.value("bypass", true).toBool();
    p.bypassDomains = s.value("bypassDomains").toString();
    p.automatic = s.value("automatic", true).toBool();
    p.repair = s.value("repair", true).toBool();
    auto data = QJsonDocument::fromJson(protect(s.value("vault").toByteArray(), false)).array();
    if (data.size() == 3) {
        p.password = data.at(0).toString();
        p.seed = data.at(1).toString();
        p.keyPassword = data.at(2).toString();
        p.remember = true;
    }
    return p;
}

QByteArray quoteField(QByteArray text) {
    return '"' + text.replace("\\", "\\\\").replace("\"", "\\\"") + '"';
}

QString credentialsError(const Profile &p) {
    for (auto &s : {p.user, p.password, p.keyPassword, p.seed}) {
        if (s.toUtf8().size() > 240 || s.contains('\n') || s.contains('\r') || s.contains(QChar(0)))
            return "凭据过长或含有无效字符";
    }
    if (!p.seed.isEmpty() && next_code(p.seed.toUtf8(), 0, -1) < 0) return "TOTP 密钥格式错误";
    if (p.bypass && !p.bypassDomains.isEmpty()) {
        for (auto d : p.bypassDomains.split(',',Qt::SkipEmptyParts)) {
            if (!QRegularExpression(R"(^(?:\*\.)?[A-Za-z0-9][A-Za-z0-9.-]*$)").match(d.trimmed()).hasMatch())
                return "代理绕过域名格式错误";
        }
    }
    if (!p.probe.isEmpty()) {
        auto parts = p.probe.split(':');
        if (parts.size() != 2 || !privateAddress(QHostAddress(parts[0]).toIPv4Address())
            || !parts[1].toUShort()) return "内网服务检测需要私有 IPv4 地址和有效端口";
    }
    return {};
}

// Resolve only real, adjacent certificate/key files; never follow a profile
// to an absolute path, network share, symlink or external credentials file.
static QByteArray attachment(const QString &source, QByteArray key, QByteArray line, QString &error) {
    static const QRegularExpression syntax(R"rx(^\S+\s+(?:"([^"]+)"|'([^']+)'|([^\s"']+))(?:\s+([01]))?(?:\s+[#;].*)?$)rx");
    const auto m = syntax.match(QString::fromUtf8(line));
    const auto name = m.captured(1) + m.captured(2) + m.captured(3);
    error = "请使用配置目录内的有效证书或密钥：" + QString::fromLatin1(key);
    if (!m.hasMatch() || name.contains(':') || name.startsWith('/') || name.startsWith('\\')
        || (!m.captured(4).isEmpty() && key != "tls-auth")) return {};
    auto dir = QFileInfo(source).canonicalPath();
    auto info = QFileInfo(QDir(dir), name);
    if (!info.isFile() || info.isSymLink() || !info.canonicalFilePath().startsWith(dir + '/')
        || info.size() > 4194304) return {};
    QFile f(info.canonicalFilePath());
    if (!f.open(QIODevice::ReadOnly)) return {};
    auto bytes = f.read(4194305);
    if (bytes.isEmpty() || bytes.size() > 4194304) return {};
    if (key == "pkcs12") {
        if (bytes[0] != 0x30 || !QStringList{"p12","pfx"}.contains(info.suffix().toLower())) return {};
        auto encoded = bytes.toBase64();
        bytes.clear();
        for (int i = 0; i < encoded.size(); i += 64) bytes += encoded.mid(i,64) + '\n';
    } else {
        if (bytes.contains('<') || bytes.contains('\0')) return {};
        if (key == "key") {
            if (!bytes.contains("PRIVATE KEY-----")) return {};
        } else if (key.startsWith("tls-")) {
            if (!bytes.contains("-----BEGIN OpenVPN ")) return {};
        } else if (!bytes.contains("-----BEGIN CERTIFICATE-----")) return {};
    }
    error.clear();
    QByteArray result = "<" + key + ">\n" + bytes.trimmed() + "\n</" + key + ">\n";
    if (!m.captured(4).isEmpty()) result += "key-direction " + m.captured(4).toLatin1() + "\n";
    return result;
}

// Only accept self-contained client profiles at runtime. Never inherit commands, external
// credentials, management sockets or includes from an imported configuration.
QByteArray Profile::config(QString &error, bool importing, QByteArray raw) const {
    error.clear();
    if (raw.isNull()) {
        QFile f(file);
        if (!f.open(QIODevice::ReadOnly) || f.size() > 16*1024*1024) {
            error = "无法读取配置，或文件超过 16 MB"; return {};
        }
        raw = f.read(16*1024*1024+1);
    }
    if (raw.size() > 16*1024*1024) { error = "配置超过 16 MB"; return {}; }
    if (raw.startsWith("\xef\xbb\xbf")) raw.remove(0, 3);
    int flags = profile_flags(raw);
    if (flags < 0 || raw.contains('\0') || (!(flags & 1) && !QString::fromUtf8(raw).contains(
        QRegularExpression(R"((?m)^\s*dev\s+tap(?:\s|$))")))) {
        error = "需要 UTF-8 编码的 dev tun 或 dev tap 配置"; return {};
    }
    static const auto allowed = QByteArray("client tls-client pull dev proto remote port rport nobind "
        "resolv-retry connect-retry connect-retry-max connect-timeout remote-random remote-random-hostname "
        "persist-key persist-tun float auth auth-nocache auth-user-pass static-challenge remote-cert-tls "
        "verify-x509-name peer-fingerprint key-direction cipher data-ciphers data-ciphers-fallback "
        "tls-version-min tls-version-max tls-cipher tls-ciphersuites tls-cert-profile reneg-sec route "
        "route-metric route-delay redirect-gateway redirect-private route-ipv6 dhcp-option dns ping ping-restart ping-exit keepalive "
        "tun-mtu mssfix explicit-exit-notify sndbuf rcvbuf fast-io verb mute allow-compression "
        "compress comp-lzo auth-retry disable-dco windows-driver register-dns block-outside-dns "
        "pull-filter route-nopull proto-force setenv setenv-safe remote-cert-ku remote-cert-eku topology tun-mtu-extra fragment ifconfig route-gateway tls-timeout hand-window replay-window server-poll-timeout mute-replay-warnings").split(' ');
    static const auto blocks = QByteArray("ca cert key tls-auth tls-crypt tls-crypt-v2 pkcs12 extra-certs peer-fingerprint").split(' ');
    QByteArray output, end;
    bool remote = false, timer = false, ping = false;
    bool negotiated = false, fallback = false;
    QByteArray legacy;
    for (auto line : raw.split('\n')) {
        line = line.trimmed();
        if (!end.isEmpty()) {
            if (line.startsWith('<') && line != end) { error = "内嵌证书块格式错误"; return {}; }
            output += line + '\n';
            if (line == end) end.clear();
            continue;
        }
        if (line.isEmpty() || line.startsWith('#') || line.startsWith(';')) continue;
        auto key = line.simplified().split(' ').first();
        if (line.startsWith('<') && line.endsWith('>') && blocks.contains(line.mid(1, line.size()-2))) {
            end = "</" + line.mid(1);
        } else if (importing && key != "peer-fingerprint" && blocks.contains(key)) {
            output += attachment(file, key, line, error);
            if (!error.isEmpty()) return {};
            continue;
        } else if (key == "http-proxy" || key == "socks-proxy") {
            if (!QString::fromUtf8(line).contains(QRegularExpression(
                R"(^(?:http|socks)-proxy\s+[a-zA-Z0-9._:-]+\s+\d{1,5}$)"))) {
                error = "代理仅支持主机和端口"; return {};
            }
        } else if (key == "auth-user-pass") {
            line = key;
        } else if (key == "askpass") {
            line = key;
        } else if (key == "auth-retry" || key == "verb" || key == "mute") {
            continue;
        } else if (!allowed.contains(key) || line.endsWith('\\') || line.contains('\r')) {
            error = "不支持的配置项，请使用内嵌证书和密钥：" + QString::fromUtf8(key.left(48)); return {};
        }
        if (key == "setenv" || key == "setenv-safe" || key == "redirect-gateway"
            || key == "redirect-private" || key == "route-ipv6") continue;
        if (key == "cipher") legacy = line.simplified().split(' ').value(1);
        negotiated |= key == "data-ciphers";
        fallback |= key == "data-ciphers-fallback";
        if (!dns.isEmpty() && (key == "dns" || key == "dhcp-option" || key == "block-outside-dns")) continue;
        remote |= key == "remote";
        timer |= key == "ping-restart" || key == "ping-exit" || key == "keepalive";
        ping |= key == "ping" || key == "keepalive";
        output += line + '\n';
    }
    if (!end.isEmpty() || !remote) { error = "缺少 remote 或内嵌证书块未闭合"; return {}; }
    if (output.size() > 16*1024*1024) { error = "配置与附件共计超过 16 MB"; return {}; }
    if (importing) return output;
    if (certOnly && (flags & 6)) { error = "该线路需要账号登录"; return {}; }
    if (!certOnly && !(flags & 2) && !user.isEmpty()) output += "auth-user-pass\n";
    if (!negotiated && (legacy == "AES-128-CBC" || legacy == "AES-192-CBC" || legacy == "AES-256-CBC")) {
        output += "data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305:" + legacy + '\n';
        if (!fallback) output += "data-ciphers-fallback " + legacy + '\n';
    }
    if (!ping) output += "ping 10\n";
    if (!timer) output += "ping-restart 90\n";
    if (!dns.isEmpty() || !domains.isEmpty()) {
        const auto address = QHostAddress(dns);
        auto suffixes = dnsDomains(domains);
        quint32 ip = 0;
        if ((!dns.isEmpty() && (address.protocol() != QAbstractSocket::IPv4Protocol
            || route_prefix("route " + address.toString().toLatin1(), &ip) != 32)) || suffixes.isEmpty()) {
            error = "分流 DNS 需要 IPv4 服务器和专用域名"; return {};
        }
        if (suffixes.size() > 16) { error = "最多设置 16 个专用域名"; return {}; }
        for (const auto &d : suffixes) {
            if (!validDnsDomain(d)) { error = "专用域名格式错误"; return {}; }
        }
        if (!dns.isEmpty()) {
            output += "pull-filter ignore \"dhcp-option DNS\"\npull-filter ignore \"dhcp-option DOMAIN\"\n"
                  "pull-filter ignore \"dns \"\npull-filter ignore \"block-outside-dns\"\n";
            output += "dns server -1 address " + address.toString().toLatin1() + "\n";
            output += "dns server -1 resolve-domains " + suffixes.join(' ').toLatin1() + "\n";
        }
    }
    output.prepend("pull-filter ignore \"redirect-gateway\"\npull-filter ignore \"redirect-private\"\n");
    output += "script-security 1\nauth-nocache\nauth-retry none\nverb 3\n";
    return output;
}
