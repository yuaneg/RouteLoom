#include <QtTest>
#include "service/session.h"
#include "network/dns.h"

class ClientTests : public QObject {
    Q_OBJECT
    QTemporaryDir dir;
    Profile profile;
    void write(QByteArray input) {
        QFile f(profile.file);
        QVERIFY(f.open(QIODevice::WriteOnly));
        QCOMPARE(f.write(input), input.size());
    }
private slots:
    void initTestCase() {
        QVERIFY(dir.isValid());
        QStandardPaths::setTestModeEnabled(true);
        QCoreApplication::setOrganizationName("RouteLoomTests");
        QSettings::setDefaultFormat(QSettings::IniFormat);
        QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, dir.path());
        profile.id = "sample";
        profile.name = "开发线路";
        profile.file = dir.filePath("开发.ovpn");
        profile.user = "sample";
        profile.password = "secret";
    }
    void init() {
        write("client\r\ndev tun\r\nremote vpn.example 1194\r\nauth-user-pass private.txt\r\n");
    }
    void policy() {
        QString error;
        auto p = profile;
        p.dns = "10.2.0.1";
        p.domains = "example.org, dev.internal";
        auto config = p.config(error);
        QVERIFY2(error.isEmpty(), qPrintable(error));
        QVERIFY(config.contains("dns server -1 resolve-domains example.org dev.internal"));
        QVERIFY(!config.contains("private.txt"));
        QVERIFY(!config.contains(p.password.toUtf8()));
        p.domains = "a.com\nup /bad";
        QVERIFY(p.config(error).isEmpty());
        write("dev tun\nremote x\nup dangerous\n");
        QVERIFY(profile.config(error).isEmpty());
        write("dev tun\nremote x\n<ca>\n-----BEGIN CERTIFICATE-----\n");
        QVERIFY(profile.config(error).isEmpty());
        QCOMPARE(quoteField("a\"b\\c"), QByteArray("\"a\\\"b\\\\c\""));
    }
    void attachments() {
        QFile ca(dir.filePath("root ca.crt"));
        QVERIFY(ca.open(QIODevice::WriteOnly));
        ca.write("-----BEGIN CERTIFICATE-----\ntest\n-----END CERTIFICATE-----\n");
        ca.close();
        QString error;
        write("client\ndev tun\nremote test\nca \"root ca.crt\"\n");
        auto imported = profile.config(error,true);
        QVERIFY2(imported.contains("<ca>"),qPrintable(error));
        QVERIFY(!imported.contains("root ca.crt"));
        write("client\ndev tun\nremote test\nca ../file.crt\n");
        QVERIFY(profile.config(error,true).isEmpty());
        write("client\ndev tun\nremote test\nca C:/outside.crt\n");
        QVERIFY(profile.config(error,true).isEmpty());
    }
    void profileCopy() {
        auto p = profile;
        QString error;
        auto data = p.config(error, true);
        QVERIFY2(!data.isEmpty(), qPrintable(error));
        QVERIFY(!p.save(data));
        p.id = QUuid::createUuid().toString(QUuid::Id128);
        QVERIFY(p.save(data));
        auto previous = p.file;
        QVERIFY(previous != profile.file && QFile::exists(previous));
        QCOMPARE(Profile::load(p.id).file, previous);
        QVERIFY(!p.save(QByteArray("")));
        QCOMPARE(Profile::load(p.id).file, previous);
        QVERIFY(QFile::exists(previous));
        QVERIFY(p.save(data + "verb 3\n"));
        QVERIFY(!QFile::exists(previous));
        QVERIFY(QFile::exists(p.file));
        QCOMPARE(Profile::load(p.id).file, p.file);
        QVERIFY(p.remove());
        QVERIFY(!QFile::exists(p.file));
        QVERIFY(Profile::load(p.id).file.isEmpty());
        p.file = profile.file;
        QVERIFY(p.remove());
        QVERIFY(QFile::exists(profile.file));
    }
    void otp() {
        const char *seed = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        QCOMPARE(next_code(seed, 30, -1), 287082);
        QCOMPARE(next_code(seed, 39, 1), -2);
        QCOMPARE(next_code(seed, 59, -1), -2);
        QCOMPARE(next_code("!", 30, -1), -1);
    }
    void dnsSelection() {
        DnsLine line;
        line.observe("dhcp-option DNS 10.1.0.2");
        line.observe("dns server 1 address 10.1.0.3 127.0.0.1");
        line.observe("dhcp-option DNSMODE full");
        line.observe("dns server 1 resolve-domains OFFICE.test. invalid..name");
        QVERIFY(line.full);
        QCOMPARE(line.servers.size(), 2);
        QCOMPARE(line.domains, QStringList{"office.test"});
        QVERIFY(line.scope("api.office.test") > 0);
        QCOMPARE(line.scope("api-office.test"), 0);
        auto pool = fakePool({0xc6120001,0xc6130022,0xc6130033,0xc6120101,0x01010101});
        QCOMPARE(pool.length, 15);
        QCOMPARE(fakePool({1,1,1,1}).length, 0);
        QCOMPARE(fakePool({0x0a000001,0x0a000002,0x0a000003,0x0a000004}).length, 24);
        QCOMPARE(fakePool({0x0a000001,0x0a000002,0x0a000003,0x0a000104}).length, 0);
    }
    void dnsLoopback() {
        QUdpSocket primary, vpn, second, client;
        int normal = 0, corp = 0, other = 0;
        auto listen = [&](QUdpSocket &server, int &hits, QByteArray ip) {
            QVERIFY(server.bind(QHostAddress::LocalHost, 0));
            connect(&server, &QUdpSocket::readyRead, &server, [&, ip] {
                while (server.hasPendingDatagrams()) {
                    auto incoming = server.receiveDatagram();
                    ++hits;
                    auto answer = incoming.data();
                    answer[2] = char(0x81);
                    answer[7] = 1;
                    answer += QByteArray::fromHex("c00c000100010000003c0004") + ip;
                    server.writeDatagram(answer, incoming.senderAddress(), quint16(incoming.senderPort()));
                }
            });
        };
        listen(primary,normal,QByteArray::fromHex("01010101"));
        listen(vpn,corp,QByteArray::fromHex("0a010203"));
        listen(second,other,QByteArray::fromHex("0a020203"));
        DnsLine base;
        base.id = "physical";
        base.local = QHostAddress::LocalHost;
        base.servers = {base.local};
        base.port = primary.localPort();
        DnsRelay relay([&] { return DnsSources{base}; });
        DnsLine line = base;
        line.id = "corp";
        line.only = {"corp.test"};
        line.full = true;
        line.port = vpn.localPort();
        line.routes = {{0x0a010000,16}};
        auto newer = line;
        newer.id = "other";
        newer.only.clear();
        newer.domains = {"app.corp.test"};
        newer.port = second.localPort();
        newer.routes.clear();
        QVERIFY(relay.join(line,0));
        QVERIFY(relay.join(newer,0));
        QCOMPARE(relay.owner("app.corp.test"), QString("corp"));
        QString learned;
        relay.protect = [&](QString id, quint32 ip) {
            QCOMPARE(ip, 0x0a010203u);
            learned = id;
        };
        auto ask = [&](QByteArray host) {
            auto bytes = QByteArray::fromHex("123401000001000000000000");
            for (auto word : host.split('.')) bytes += char(word.size()) + word;
            bytes += QByteArray::fromHex("0000010001");
            QCOMPARE(client.writeDatagram(bytes, QHostAddress::LocalHost, relay.port()),bytes.size());
            QTRY_VERIFY_WITH_TIMEOUT(client.hasPendingDatagrams(),3000);
        };
        ask("app.corp.test");
        auto answer = client.receiveDatagram().data();
        QCOMPARE(answer.left(2).toHex(), QByteArray("1234"));
        QCOMPARE(answer.right(4).toHex(), QByteArray("0a010203"));
        QCOMPARE(normal,0);
        QCOMPARE(corp,1);
        QCOMPARE(other,0);
        QCOMPARE(learned, QString("corp"));
        ask("uncategorized.test");
        QCOMPARE(client.receiveDatagram().data().right(4).toHex(), QByteArray("0a010203"));
        QCOMPARE(normal,1);
        QCOMPARE(other,1);
        disconnect(&vpn, nullptr, &vpn, nullptr);
        ask("timeout.corp.test");
        auto timeout = client.receiveDatagram().data();
        QCOMPARE(timeout.at(3) & 15, 2);
        QCOMPARE(timeout.left(2).toHex(), QByteArray("1234"));
        QCOMPARE(timeout.mid(4,2).toHex(), QByteArray("0001"));
        QVERIFY(timeout.contains("timeout"));
        QCOMPARE(normal,1);
        QCOMPARE(other,1);
        relay.leave("corp");
        QCOMPARE(relay.owner("app.corp.test"), QString("other"));
        relay.leave("other");
    }
    void directDnsAlongsideSystemExit() {
        QUdpSocket primary, tunnel, client;
        QByteArray real = QByteArray::fromHex("cb00712a");
        QByteArray fake = QByteArray::fromHex("c6120021");
        int direct = 0, system = 0;
        auto listen = [&](QUdpSocket &server, int &hits, QByteArray &ip) {
            QVERIFY(server.bind(QHostAddress::LocalHost, 0));
            connect(&server, &QUdpSocket::readyRead, &server, [&] {
                while (server.hasPendingDatagrams()) {
                    auto packet = server.receiveDatagram();
                    auto bytes = packet.data();
                    if (bytes.contains("invalid")) continue;
                    ++hits;
                    bytes[2] = char(0x81);
                    if (ip.size() == 4) {
                        bytes[7] = 1;
                        bytes += QByteArray::fromHex("c00c000100010000003c0004") + ip;
                    } else {
                        bytes[3] = ip.at(0);
                    }
                    server.writeDatagram(bytes, packet.senderAddress(), quint16(packet.senderPort()));
                }
            });
        };
        listen(primary, direct, real);
        listen(tunnel, system, fake);
        DnsLine native;
        native.id = "physical";
        native.local = QHostAddress::LocalHost;
        native.servers = {native.local};
        native.port = primary.localPort();
        auto exit = native;
        exit.id = "system";
        exit.tunnel = true;
        exit.port = tunnel.localPort();
        DnsRelay relay([&] { return DnsSources{exit, native}; });
        DnsLine vpn;
        vpn.id = "business";
        vpn.routes = {{0xcb00712au, 32}};
        QVERIFY(relay.join(vpn, 0));
        auto ask = [&] {
            auto bytes = QByteArray::fromHex("1234010000010000000000000364657604746573740000010001");
            QCOMPARE(client.writeDatagram(bytes, QHostAddress::LocalHost, relay.port()), bytes.size());
            QTRY_VERIFY_WITH_TIMEOUT(client.hasPendingDatagrams(), 3000);
        };
        ask();
        QCOMPARE(client.receiveDatagram().data().right(4), real);
        real = QByteArray::fromHex("cb00712b");
        ask();
        QCOMPARE(client.receiveDatagram().data().right(4), fake);
        fake = QByteArray(1, char(3)); // NXDOMAIN
        ask();
        QCOMPARE(client.receiveDatagram().data().at(3) & 15, 3);
        fake = QByteArray(1, char(2)); // SERVFAIL
        ask();
        QCOMPARE(client.receiveDatagram().data().right(4), real);
        vpn.only = {"dev.test"};
        relay.update(vpn);
        ask();
        QCOMPARE(client.receiveDatagram().data().at(3) & 15, 2);
        QCOMPARE(direct, 4);
        QCOMPARE(system, 4);
    }
    void syntheticDnsProbe() {
        for (bool fake : {false,true}) {
            QUdpSocket tunnel;
            QVERIFY(tunnel.bind(QHostAddress::LocalHost, 0));
            int probes = 0, publicNames = 0;
            connect(&tunnel, &QUdpSocket::readyRead, &tunnel, [&] {
                while (tunnel.hasPendingDatagrams()) {
                    auto packet = tunnel.receiveDatagram();
                    auto answer = packet.data();
                    ++probes;
                    if (!answer.contains("invalid")) ++publicNames;
                    answer[2] = char(0x81);
                    if (fake) {
                        answer[7] = 1;
                        answer += QByteArray::fromHex("c00c000100010000003c0004c61200") + char(probes);
                    } else answer[3] = char(0x83);
                    tunnel.writeDatagram(answer, packet.senderAddress(), quint16(packet.senderPort()));
                }
            });
            DnsLine source;
            source.id = "test";
            source.local = QHostAddress::LocalHost;
            source.servers = {source.local};
            source.tunnel = true;
            source.port = tunnel.localPort();
            DnsRelay relay([&] { return DnsSources{source}; });
            DnsLine vpn;
            vpn.id = "vpn";
            QVERIFY(relay.join(vpn, 0));
            if (fake) {
                QTRY_VERIFY(!relay.pools().isEmpty());
                QCOMPARE(relay.pools().first().length, 15);
                QCOMPARE(publicNames, 3);
            } else {
                QTRY_COMPARE(probes, 2);
                QTest::qWait(100);
                QCOMPARE(publicNames, 0);
                QVERIFY(relay.pools().isEmpty());
            }
        }
    }
    void dnsOverTcp() {
        QTcpServer dns;
        QVERIFY(dns.listen(QHostAddress::LocalHost));
        DnsLine system;
        system.id = "physical";
        system.local = QHostAddress::LocalHost;
        system.servers << system.local;
        system.port = dns.serverPort();
        DnsRelay relay([&] { return DnsSources{system}; });
        DnsLine vpn;
        vpn.id = "unused";
        QVERIFY(relay.join(vpn,0));
        QTcpSocket query;
        query.connectToHost(QHostAddress::LocalHost, relay.port());
        QTRY_COMPARE(query.state(), QAbstractSocket::ConnectedState);
        auto packet = QByteArray::fromHex("1234010000010000000000000364657604746573740000010001");
        query.write(QByteArray(1,'\0'));
        query.write(char(packet.size()) + packet);
        QTRY_VERIFY(dns.hasPendingConnections());
        auto *request = dns.nextPendingConnection();
        QTRY_COMPARE(request->bytesAvailable(), packet.size() + 2);
        auto reply = request->readAll();
        reply[4] = char(0x81);
        request->write(reply.left(7));
        request->write(reply.mid(7));
        QTRY_COMPARE(query.bytesAvailable(), reply.size());
        QCOMPARE(query.readAll().mid(2,2), packet.left(2));
        query.disconnectFromHost();
    }
    void pushedDnsWithoutReconnect() {
        write("client\ndev tun\nremote vpn.example\nauth-user-pass\n"
              "pull-filter accept \"route 10.9.\"\npull-filter ignore 'route '\n");
        DnsLine native;
        native.id = "physical";
        DnsRelay relay([&] { return DnsSources{native}; });
        DnsLine placeholder;
        placeholder.id = "pending";
        QVERIFY(relay.join(placeholder, 0));
        Engine engine;
        engine.resolver = &relay;
        int launches = 0;
        QTcpSocket fake;
        engine.launch = [&](QString file, quint16 port, QByteArray) {
            QFile options(file);
            if (!options.open(QIODevice::ReadOnly)
                || !options.readAll().contains("dns server -128 address 127.0.0.1\n"))
                return Launch{0, "missing resolver"};
            QMetaObject::invokeMethod(&fake, [&,port] {
                ++launches;
                fake.connectToHost(QHostAddress::LocalHost,port);
            });
            return Launch{55,{}};
        };
        engine.owns = [](quint32 pid, quint16, quint16) { return pid == 55; };
        Session s(nullptr, engine);
        s.profile = profile;
        s.profile.domains = "Office.test";
        s.start();
        QTRY_VERIFY(fake.bytesAvailable());
        fake.write("SUCCESS: password is correct\n"
                   ">LOG:1,I,PUSH_REPLY,route 10.9.0.254\n"
                   ">LOG:1,I,PUSH: Received control message: 'PUSH_REPLY,dhcp-option DNS 10.9.0.1,dhcp-option DOMAIN corp.example,route 10.9.0.0 255.255.0.0,route 10.0.0.0 255.0.0.0'\n"
                   ">STATE:1,CONNECTED,SUCCESS,10.9.0.2,192.0.2.1,1194\n");
        QTRY_VERIFY(s.connected());
        QCOMPARE(s.network().servers, QList<QHostAddress>{QHostAddress("10.9.0.1")});
        QCOMPARE(relay.owner("wiki.office.test"),profile.id);
        QCOMPARE(relay.owner("repo.corp.example"),profile.id);
        QVERIFY(s.proxyRules().contains("*.corp.example"));
        QCOMPARE(s.network().routes.size(),1);
        QCOMPARE(launches,1);
        s.stop();
        QVERIFY(relay.owner("wiki.office.test").isEmpty());
        QVERIFY(relay.owner("repo.corp.example").isEmpty());
    }
    void routePolicy() {
        quint32 base;
        QCOMPARE(route_prefix("route 10.2.0.0 255.255.0.0", &base), 16);
        QCOMPARE(route_prefix("route 0.0.0.0 0.0.0.0", &base), -1);
        QCOMPARE(route_prefix("route 10.2.0.0 255.255.0.0 net_gateway", &base), -1);
        Prefix grant{base, 16}, child{base+256,24};
        QList<SystemRoute> table{{grant,true,false,false},{child,false,false,false}};
        auto plan = repairs({grant}, table, 0);
        QCOMPARE(plan.size(), 2);
        QCOMPARE(plan[0].directive(), QByteArray("route 10.2.1.0 255.255.255.128 vpn_gateway\n"));
        QCOMPARE(repairs({grant}, table, child.base+1).size(), 1);
        table[1].local = true;
        QVERIFY(repairs({grant}, table, 0).isEmpty());
        table[1] = {child,false,false,true};
        QVERIFY(repairs({grant}, table, 0).isEmpty());
        table[1] = {{child.base,32},false,false,false};
        QVERIFY(repairs({grant}, table, 0).isEmpty());
    }
    void routeLease() {
        RouteLease::Request host{3,0x0a010001,0x01010101,0x0a010000,16,0x0a010205,32};
        QVERIFY(host.allowed());
        auto split = host;
        split.target = 0x0a010200;
        split.prefix = 24;
        QVERIFY(split.allowed());
        for (quint32 width : {0u, 16u, 33u, 255u, 0xffffffffu}) {
            auto attempt = split;
            attempt.prefix = width;
            QVERIFY(!attempt.allowed());
        }
        host.target = host.local;
        QVERIFY(!host.allowed());
        host.target = 0x0a010111;
        host.peer = host.target;
        QVERIFY(!host.allowed());
        host.target = 0x0a020102;
        QVERIFY(!host.allowed());
        host.network = 0x08080000;
        host.target = 0x08080808;
        QVERIFY(!host.allowed());
        host.bits = 0;
        QVERIFY(!host.allowed());
    }
    void gatewayHealth() {
        GatewayHealth health;
        for (int i=0; i<18; ++i) health.observe(0,i*10000);
        QVERIFY(!health.lost(180000));
        health.observe(1,190000);
        health.observe(1,200000);
        health.observe(0,210000);
        health.observe(0,220000);
        QVERIFY(!health.lost(230000));
        health.observe(0,230000);
        QVERIFY(health.lost(230000));
        health.alive(230100);
        QVERIFY(!health.lost(250000));
        auto p = profile;
        p.probe = "1.1.1.1:443";
        QVERIFY(!credentialsError(p).isEmpty());
        p.probe = "10.0.0.8:443";
        QVERIFY(credentialsError(p).isEmpty());
    }
    void protocol() {
        QTcpSocket fake;
        QByteArray token, output;
        Engine engine;
        engine.launch = [&](QString file, quint16 port, QByteArray password) {
            if (!QFile::exists(file)) return Launch{0,"配置不存在"};
            QMetaObject::invokeMethod(&fake, [&, password, port] {
                token = password;
                fake.connectToHost(QHostAddress::LocalHost, port);
            });
            return Launch{42, {}};
        };
        engine.owns = [](quint32 pid, quint16, quint16) { return pid == 42; };
        connect(&fake, &QTcpSocket::readyRead, &fake, [&] { output += fake.readAll(); });
        engine.now = []{return 30;};
        Session s(nullptr, engine);
        s.profile = profile;
        s.start();
        QTRY_VERIFY(!token.isEmpty() && output.contains(token));
        fake.write("ENTER PASSWORD:SUCCESS: password is correct\r\n");
        QTRY_VERIFY(output.contains("hold release\n"));
        fake.write(">PASSWORD:Need 'Auth' username/password SC:1,Enter PIN\r\n");
        QSignalSpy challenge(&s, &Session::challenge);
        QTRY_COMPARE(challenge.count(), 1);
        s.respond("123456");
        QTRY_VERIFY(output.contains("SCRV1:c2VjcmV0:MTIzNDU2"));
        fake.write(">STATE:100,CONNECTED,SUCCESS,10.2.0.7,192.0.2.8,1194\r\n>BYTECOUNT:123,45\r\n");
        QTRY_VERIFY(s.connected());
        QCOMPARE(s.received, 123ULL);
        QCOMPARE(s.sent, 45ULL);
        QCOMPARE(s.address, QString("10.2.0.7"));
        fake.write(">STATE:101,RECONNECTING,ping-restart,,,,\r\n");
        QTRY_VERIFY(!s.connected() && s.active());
        s.stop();
        QVERIFY(!s.active());
        QTRY_COMPARE(fake.state(), QAbstractSocket::UnconnectedState);
        output.clear();
        token.clear();
        s.start();
        QTRY_VERIFY(!token.isEmpty() && output.contains(token));
        fake.write("SUCCESS: password is correct\n>PASSWORD:Need 'Auth' username/password\n");
        QTRY_VERIFY(output.contains("password \"Auth\" \"secret\""));
        fake.write(">PASSWORD:Verification Failed: 'Auth'\n");
        QTRY_VERIFY(!s.active());
        QVERIFY(s.status.contains("身份验证失败"));
        QTRY_COMPARE(fake.state(), QAbstractSocket::UnconnectedState);
        output.clear();
        token.clear();
        s.profile.dynamic = true;
        s.profile.seed = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        s.start();
        QTRY_VERIFY(!token.isEmpty() && output.contains(token));
        fake.write("SUCCESS: password is correct\n>PASSWORD:Need 'Auth' username/password\n");
        QTRY_VERIFY(output.contains("secret287082"));
        fake.write(">PASSWORD:Need 'Auth' username/password\n");
        QTRY_VERIFY(s.status.contains("等待下一轮"));
        QCOMPARE(output.count("secret287082"), 1);
        s.stop();
    }
#ifdef Q_OS_WIN
    void loopbackTls() {
        if (!qEnvironmentVariableIsSet("ROUTELOOM_TEST_LOOPBACK"))
            QSKIP("Requires the local test server in tests/loopback.py");
        QFile config("client.ovpn");
        QVERIFY(config.open(QIODevice::ReadOnly));
        write(config.readAll());
        Engine engine;
        engine.launch = [](QString path, quint16 port, QByteArray token) {
            // The product only accepts tun/tap. Substitute a null device here
            // so the TLS interoperability test never configures a real adapter.
            QFile run(path);
            if (!run.open(QIODevice::ReadWrite)) return Launch{0,"Cannot open runtime profile"};
            auto data = run.readAll();
            if (!data.contains("\nremote 127.0.0.1 ") || !data.contains("\ndev tun\n"))
                return Launch{0,"Incorrect test fixture"};
            data.replace("\ndev tun\n","\ndev null\nifconfig-noexec\nroute-noexec\n");
            if (!run.resize(0) || !run.seek(0) || run.write(data) != data.size() || !run.flush())
                return Launch{0,"Cannot prepare loopback profile"};
            run.close();
            return startEngine(path,port,token);
        };
        Session s(nullptr,engine);
        s.profile = profile;
        s.profile.certOnly = true;
        s.profile.user.clear();
        s.profile.password.clear();
        s.profile.automatic = false;
        s.profile.repair = false;
        s.start();
        QTRY_VERIFY_WITH_TIMEOUT(s.connected() || !s.active(),20000);
        QVERIFY2(s.connected(), qPrintable(s.status));
        s.stop();
        QVERIFY(!s.active());
    }
    void installedService() {
        if (!qEnvironmentVariableIsSet("ROUTELOOM_TEST_INSTALLED"))
            QSKIP("Only run on a disposable machine after installing RouteLoom");
        // Hold at the management prompt. No VPN endpoint or real credentials
        // are needed to test the installed service, engine and PID checks.
        write("client\ndev null\nauth-user-pass\ndns server -128 address 127.0.0.1\nremote 127.0.0.1 1\npeer-fingerprint "
              + QByteArray(32, '\x01').toHex(':') + "\n");
        QTcpServer server;
        QVERIFY(server.listen(QHostAddress::LocalHost, 0));
        auto token = QUuid::createUuid().toByteArray(QUuid::Id128);
        auto result = startEngine(profile.file, server.serverPort(), token);
        QVERIFY2(result.pid, qPrintable(result.error));
        QVERIFY(server.hasPendingConnections() || server.waitForNewConnection(15000));
        auto *socket = server.nextPendingConnection();
        QVERIFY(socket);
        QVERIFY(ownsConnection(result.pid, socket->peerPort(), server.serverPort()));
        QVERIFY(!ownsConnection(0, socket->peerPort(), server.serverPort()));
        socket->write(token + '\n');
        QByteArray response;
        connect(socket, &QTcpSocket::readyRead, this, [&] { response += socket->readAll(); });
        response += socket->readAll();
        QTRY_VERIFY_WITH_TIMEOUT(response.contains("SUCCESS: password is correct"), 10000);
        socket->write("signal SIGTERM\n");
        socket->flush();
        QTRY_COMPARE_WITH_TIMEOUT(socket->state(), QAbstractSocket::UnconnectedState, 10000);
    }
    void windowsVault() {
        auto encrypted = protect("sample-credential", true);
        QVERIFY(!encrypted.isEmpty());
        QVERIFY(!encrypted.contains("sample-credential"));
        QCOMPARE(protect(encrypted,false), QByteArray("sample-credential"));
        auto p = profile;
        p.id = QUuid::createUuid().toString(QUuid::Id128);
        p.remember = true;
        p.keyPassword = "test-passphrase";
        p.seed = "JBSWY3DPEHPK3PXP";
        QString error;
        QVERIFY(p.save(p.config(error, true)));
        auto restored = Profile::load(p.id);
        QVERIFY(restored.remember);
        QCOMPARE(restored.password, p.password);
        QCOMPARE(restored.seed, p.seed);
        QCOMPARE(restored.keyPassword, p.keyPassword);
        p.remember = false;
        QVERIFY(p.save());
        QVERIFY(!QSettings().contains(p.settingsKey() + "vault"));
        restored = Profile::load(p.id);
        QVERIFY(!restored.remember && restored.password.isEmpty() &&
                restored.seed.isEmpty() && restored.keyPassword.isEmpty());
        QVERIFY(p.remove());
    }
#endif
};
QTEST_GUILESS_MAIN(ClientTests)
#include "client.moc"
