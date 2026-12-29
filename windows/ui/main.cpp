#include <QtWidgets>
#include "service/session.h"

static QLabel *label(QString value, QString style = {}) {
    auto *l = new QLabel(value);
    l->setTextFormat(Qt::PlainText);
    l->setObjectName(style);
    if (style == "brand" || style == "heading") {
        auto font = l->font();
        font.setPointSizeF(QFontInfo(font).pointSizeF() + (style == "brand" ? 6 : 2));
        font.setWeight(QFont::DemiBold);
        l->setFont(font);
    }
    return l;
}

static QPushButton *button(QString title, QString style = {}) {
    auto *b = new QPushButton(title);
    b->setObjectName(style);
    b->setCursor(Qt::PointingHandCursor);
    return b;
}

static QLineEdit *field(QFormLayout *form, QString title, QString value,
                        QString hint = {}, bool secret = false) {
    auto *box = new QLineEdit(value);
    if (secret) box->setEchoMode(QLineEdit::Password);
    box->setPlaceholderText(hint);
    form->addRow(title, box);
    return box;
}

static int edit(QWidget *parent, Profile &profile, bool importing, const QString &source = {},
                QByteArray replacement = {}) {
    QDialog dialog(parent);
    dialog.setWindowTitle(importing ? "导入 OpenVPN 线路" : "编辑线路");
    dialog.resize(500, 525);
    auto *layout = new QVBoxLayout(&dialog);
    auto *scroll = new QScrollArea;
    scroll->setWidgetResizable(true);
    scroll->setFrameShape(QFrame::NoFrame);
    auto *page = new QWidget;
    auto *form = new QFormLayout(page);
    form->setSpacing(12);
    form->addRow(label("线路配置", "heading"));
    auto *file = new QLineEdit(QDir::toNativeSeparators(importing ? source : profile.file));
    auto *choose = button("选择文件…");
    auto *path = new QHBoxLayout;
    path->addWidget(file,1);
    path->addWidget(choose);
    form->addRow("配置文件",path);
    file->setReadOnly(true);
    file->setCursorPosition(0);
    auto *name = field(form, "线路名称", profile.name);
    form->addRow(label("登录凭据", "heading"));
    auto *method = new QComboBox;
    method->addItems({"静态密码", "动态验证码 TOTP", "客户端证书"});
    method->setCurrentIndex(profile.certOnly ? 2 : profile.dynamic ? 1 : 0);
    form->addRow("认证方式", method);
    auto *user = field(form, "用户名", profile.user);
    auto *password = field(form, "密码", profile.password, {}, true);
    auto *seed = field(form, "TOTP 密钥", profile.seed, "Base32 密钥（非六位验证码）", true);
    auto *remember = new QCheckBox("使用 Windows 当前用户加密保存凭据");
    remember->setChecked(importing || profile.remember);
    form->addRow(remember);
    auto *advanced = button("▸  高级设置", "link");
    advanced->setCheckable(true);
    form->addRow(advanced);
    auto *options = new QWidget;
    auto *more = new QFormLayout(options);
    more->setContentsMargins(0,0,0,0);
    auto *bypass = new QCheckBox("自动绕过系统代理");
    bypass->setChecked(profile.bypass);
    more->addRow(bypass);
    auto *domains = field(more, "额外域名", profile.bypassDomains, "默认 *.300.cn，多个域名用逗号分隔");
    auto *suffix = field(more, "仅本线路解析", profile.domains, "corp.example，包含子域名");
    auto *dns = field(more, "分流 DNS", profile.dns, "可选，默认从服务器获取");
    auto *probe = field(more, "内网服务检测", profile.probe, "可选，如 10.0.0.8:443");
    auto *key = field(more, "私钥密码", profile.keyPassword, "可选，支持 PKCS#12", true);
    auto *prefix = field(more, "固定密码", profile.dynamic ? profile.password : "", "可选，放在验证码之前", true);
    auto *automatic = new QCheckBox("网络中断后自动重连");
    automatic->setChecked(profile.automatic);
    auto *repair = new QCheckBox("自动修复业务路由");
    repair->setToolTip("首次修复冲突可能需要管理员授权。缺失路由时会尝试重连。");
    repair->setChecked(profile.repair);
    more->addRow(automatic);
    more->addRow(repair);
    auto *privacy = label("专用域名只交给本线路解析。普通域名可能同时发送给系统和请求全局 DNS 的 VPN，请只连接可信线路。","muted");
    privacy->setWordWrap(true);
    more->addRow(privacy);
    form->addRow(options);
    options->hide();
    if (profile.dynamic) password->clear();
    auto update = [=] {
        int index = method->currentIndex();
        form->setRowVisible(user, index != 2);
        form->setRowVisible(seed, index == 1);
        form->setRowVisible(password, index == 0);
        more->setRowVisible(prefix, index == 1);
        more->setRowVisible(domains, bypass->isChecked());
    };
    update();
    QObject::connect(method, &QComboBox::currentIndexChanged, &dialog, update);
    auto clearLogin = [=] { password->clear(); seed->clear(); prefix->clear(); };
    QObject::connect(method, &QComboBox::currentIndexChanged, &dialog, clearLogin);
    QObject::connect(user, &QLineEdit::textEdited, &dialog, [=](const QString &) {
        if (user->isModified() && !importing && !user->property("changed").toBool()) {
            clearLogin();
            user->setProperty("changed",true);
        }
    });
    QObject::connect(choose, &QPushButton::clicked, &dialog, [&] {
        const auto selected = QFileDialog::getOpenFileName(&dialog, "选择可信的 OpenVPN 配置", {},
                                                           "OpenVPN (*.ovpn *.conf)");
        if (selected.isEmpty()) return;
        Profile candidate;
        candidate.file = selected;
        QString error;
        auto bytes = candidate.config(error, true);
        if (!error.isEmpty()) { QMessageBox::warning(&dialog, "无法导入", error); return; }
        replacement = bytes;
        file->setText(QDir::toNativeSeparators(selected));
        file->setCursorPosition(0);
        if (importing) name->setText(QFileInfo(selected).completeBaseName());
        clearLogin();
        key->clear();
        method->setCurrentIndex(profile_flags(bytes) & 6 ? 0 : 2);
    });
    QObject::connect(bypass, &QCheckBox::toggled, &dialog, update);
    QObject::connect(advanced, &QPushButton::toggled, &dialog, [=](bool open) {
        options->setVisible(open);
        advanced->setText(open ? "▾  高级设置" : "▸  高级设置");
    });
    scroll->setWidget(page);
    layout->addWidget(scroll);
    auto *buttons = new QHBoxLayout;
    if (!importing) {
        auto *remove = button("删除线路", "danger");
        buttons->addWidget(remove);
        QObject::connect(remove, &QPushButton::clicked, &dialog, [&] {
            if (QMessageBox::question(&dialog, "删除线路", "将移除配置副本和已保存的凭据，保留原文件。继续？")
                == QMessageBox::Yes) dialog.done(3);
        });
    }
    buttons->addStretch();
    auto *cancel = button("取消");
    buttons->addWidget(cancel);
    QObject::connect(cancel, &QPushButton::clicked, &dialog, &QDialog::reject);
    auto save = [&](int action) {
        Profile p = profile;
        p.name = name->text().trimmed();
        p.dynamic = method->currentIndex() == 1;
        p.certOnly = method->currentIndex() == 2;
        p.user = p.certOnly ? "" : user->text().trimmed();
        p.password = p.certOnly ? "" : p.dynamic ? prefix->text() : password->text();
        p.seed = p.dynamic ? seed->text().simplified().remove(' ') : "";
        p.keyPassword = key->text();
        p.dns = dns->text().trimmed();
        p.domains = suffix->text().trimmed();
        p.bypass = bypass->isChecked();
        p.bypassDomains = domains->text().trimmed();
        p.probe = probe->text().trimmed();
        p.automatic = automatic->isChecked();
        p.repair = repair->isChecked();
        p.remember = remember->isChecked();
        QString error = credentialsError(p);
        if (error.isEmpty()) p.config(error,false,replacement);
        if (p.name.isEmpty()) error = "请输入线路名称";
        if (!p.certOnly && (p.user.isEmpty() || (p.dynamic ? p.seed : p.password).isEmpty()))
            error = "请填写用户名和登录凭据";
        if (!error.isEmpty()) {
            QMessageBox::warning(&dialog, "无法保存", error);
            return;
        }
        if (!p.save(replacement)) {
            QMessageBox::warning(&dialog, "无法保存", "未能保存线路或加密凭据，请检查本机存储权限。");
            return;
        }
        profile = p;
        dialog.done(action);
    };
    auto *store = button("保存", importing ? "" : "action");
    buttons->addWidget(store);
    QObject::connect(store, &QPushButton::clicked, &dialog, [&] { save(1); });
    if (importing) {
        auto *start = button("导入并连接", "action");
        start->setDefault(true);
        buttons->addWidget(start);
        QObject::connect(start, &QPushButton::clicked, &dialog, [&] { save(2); });
    }
    layout->addLayout(buttons);
    return dialog.exec();
}

class Switch : public QAbstractButton {
public:
    QColor activeTint{"#16ac78"};
    Switch() {
        setCheckable(true);
        setCursor(Qt::PointingHandCursor);
        setFixedSize(46, 26);
    }
    void paintEvent(QPaintEvent *) override {
        QPainter p(this);
        p.setRenderHint(QPainter::Antialiasing);
        p.setPen(Qt::NoPen);
        p.setBrush(isChecked() ? activeTint : QColor("#c6cbd4"));
        p.drawRoundedRect(rect(),13,13);
        p.setBrush(Qt::white);
        p.drawEllipse(isChecked() ? 22 : 2,2,22,22);
        if (hasFocus()) {
            p.setBrush(Qt::NoBrush);
            p.setPen(QPen(QColor("#2983e5"),2));
            p.drawRoundedRect(rect().adjusted(1,1,-1,-1),12,12);
        }
    }
};

static QIcon onlineIcon() {
    QPixmap image(64,64);
    image.fill(Qt::transparent);
    QPainter painter(&image);
    painter.setRenderHint(QPainter::Antialiasing);
    QColor green("#20bb70");
    painter.setPen(QPen(green,6,Qt::SolidLine,Qt::RoundCap,Qt::RoundJoin));
    painter.drawPolygon(QPolygon{{32,10},{10,50},{54,50}});
    painter.setBrush(green);
    for (auto p : {QPoint(32,10),QPoint(10,50),QPoint(54,50)}) painter.drawEllipse(p,7,7);
    painter.end();
    return QIcon(image);
}

static QPixmap shield(bool dynamic) {
    QPixmap image(92,92);
    image.fill(Qt::transparent);
    QPainter p(&image);
    p.setRenderHint(QPainter::Antialiasing);
    p.setPen(Qt::NoPen);
    p.setBrush(QColor(dynamic ? "#ddf5f5" : "#e6f1ff"));
    p.drawRoundedRect(0,0,92,92,26,26);
    const QColor tint(dynamic ? "#159eaa" : "#1877eb");
    QPainterPath path;
    path.moveTo(46,19);
    path.lineTo(68,27);
    path.cubicTo(68,50,68,61,46,74);
    path.cubicTo(24,61,24,50,24,27);
    path.closeSubpath();
    p.fillPath(path,tint);
    if (dynamic) {
        p.setClipPath(path);
        p.fillRect(46,23,18,44,QColor("#81d4db"));
    } else {
        p.setPen(QPen(Qt::white,4));
        p.drawArc(39,34,14,18,0,180*16);
        p.setBrush(Qt::white);
        p.drawRoundedRect(37,44,18,12,2,2);
    }
    p.end();
    image.setDevicePixelRatio(2);
    return image;
}

class Card : public QFrame {
public:
    Session *s;
    QLabel *badge = label(""), *name = label("", "heading"), *auth = label("", "muted");
    QLabel *dot = label("●"), *state = label(""), *info = label("", "muted");
    QPushButton *pencil = button("✎", "pencil");
    Switch *toggle = new Switch;
    explicit Card(Session *session) : s(session) {
        setObjectName("card");
        auto *box = new QVBoxLayout(this);
        box->setContentsMargins(18,14,18,14);
        box->setSpacing(10);
        auto *main = new QHBoxLayout;
        main->setSpacing(12);
        main->addWidget(badge);
        auto *text = new QVBoxLayout;
        text->setSpacing(3);
        text->addWidget(name);
        text->addWidget(auth);
        main->addLayout(text,1);
        pencil->setFixedSize(30,30);
        main->addWidget(pencil);
        main->addWidget(toggle);
        box->addLayout(main);
        auto *divider = new QFrame;
        divider->setFixedHeight(1);
        divider->setStyleSheet("background:#e8eaf0");
        box->addWidget(divider);
        auto *row = new QHBoxLayout;
        row->addWidget(dot);
        state->setWordWrap(true);
        row->addWidget(state,1);
        info->setTextInteractionFlags(Qt::TextSelectableByMouse);
        row->addWidget(info);
        box->addLayout(row);
        connect(toggle, &Switch::clicked, s, [session](bool on) {
            if (on) session->start(); else session->stop();
        });
        connect(s, &Session::changed, this, [this] { refresh(); });
        refresh();
    }
    void refresh() {
        auto &p = s->profile;
        badge->setPixmap(shield(p.dynamic));
        name->setText(name->fontMetrics().elidedText(p.name,Qt::ElideRight,240));
        name->setToolTip(p.name);
        auth->setText(p.certOnly ? "客户端证书" : p.dynamic ? "动态验证码 · TOTP" : "静态密码");
        pencil->setToolTip(s->active() ? "请先断开线路再编辑" : "编辑线路");
        pencil->setAccessibleName("编辑线路 " + p.name);
        toggle->setChecked(s->active());
        toggle->setAccessibleName(p.name);
        state->setText(s->status);
        auto tint = s->connected() && s->status == "已连接" ? "#16ac78" : s->active() ? "#e99920" : "#929aab";
        dot->setStyleSheet(QString("color:%1").arg(tint));
        toggle->activeTint = QColor(tint);
        toggle->update();
        tick();
    }
    void tick() {
        if (!s->connected()) return info->clear();
        auto n = s->duration.elapsed()/1000;
        auto &net = s->network();
        auto device = net.index ? QString("网卡 %1").arg(net.index) : s->address;
        info->setText(QString("%1 · %2 条路由    |    %3:%4:%5").arg(device).arg(net.routes.size()).arg(n/3600,2,10,QChar('0'))
            .arg(n/60%60,2,10,QChar('0')).arg(n%60,2,10,QChar('0')));
        info->setToolTip(s->address + (s->smartDns() ? " · 智能 DNS" : " · 系统 DNS") +
            "\n下载 " + QLocale().formattedDataSize(s->received) + "   上传 " + QLocale().formattedDataSize(s->sent));
    }
};

class Window : public QWidget {
    DnsRelay resolver;
    RouteGuard routes;
    QList<Card *> cards;
    QSystemTrayIcon tray;
    bool green = false;
    QMenu menu;
    QTimer clock;
    QLabel *count = label("OpenVPN", "muted");
    QPushButton *all = button("全部连接");
    QWidget *empty = new QWidget, *lines = new QWidget;
    QVBoxLayout *stack;
    bool smoke = QCoreApplication::arguments().contains("--smoke-test");

    bool allOn() const {
        return std::all_of(cards.cbegin(), cards.cend(), [](Card *c) { return c->s->active(); });
    }
    void changeAll(bool on) {
        for (auto *card : cards) {
            if (on) card->s->start();
            else card->s->stop();
        }
    }
    void refresh() {
        int connected = 0;
        QStringList rules;
        for (auto *card : cards) {
            if (!card->s->connected()) continue;
            ++connected;
            rules += card->s->proxyRules();
        }
        if (!smoke) applyBypass(rules);
        count->setText(cards.isEmpty() ? "OpenVPN" :
            QString("已连接 %1 / %2 条线路").arg(connected).arg(cards.size()));
        tray.setToolTip("RouteLoom · " + count->text());
        if (green != (connected > 0)) {
            green = connected > 0;
            tray.setIcon(green ? onlineIcon() : windowIcon());
        }
        all->setText(allOn() ? "全部断开" : "全部连接");
        all->setVisible(!cards.isEmpty());
        empty->setVisible(cards.isEmpty());
        lines->setVisible(!cards.isEmpty());
    }
    void fit() {
        resize(500, cards.size() <= 1 ? 320 : cards.size() == 2 ? 415 : 500);
        refresh();
    }
    void editCard(Card *card) {
        auto *s = card->s;
        if (s->active()) return warn("请先断开这条线路再编辑。");
        int result = edit(this,s->profile,false);
        if (result == 1) {
            card->refresh();
        } else if (result == 3) {
            if (!s->profile.remove()) return warn("无法移除配置副本或已保存的凭据。");
            cards.removeOne(card);
            stack->removeWidget(card);
            card->deleteLater();
            s->deleteLater();
            fit();
        }
    }
    void append(Profile p, bool start = false) {
        Engine engine;
        engine.resolver = &resolver;
        engine.guard = &routes;
        auto *s = new Session(this, engine);
        s->profile = p;
        auto *card = new Card(s);
        cards.append(card);
        stack->addWidget(card);
        connect(card->pencil, &QPushButton::clicked, this, [this, card] { editCard(card); });
        connect(s, &Session::changed, this, [this] { refresh(); });
        connect(s, &Session::challenge, this, [this,s](QString title) {
            showPanel();
            auto *dialog = new QInputDialog(this);
            dialog->setAttribute(Qt::WA_DeleteOnClose);
            dialog->setWindowTitle(title);
            dialog->setLabelText("请输入二次验证码");
            dialog->setTextEchoMode(QLineEdit::Password);
            connect(dialog, &QDialog::finished, s, [s, dialog](int result) {
                s->respond(result == QDialog::Accepted ? dialog->textValue().toUtf8() : QByteArray());
            });
            connect(s, &Session::changed, dialog, [s, dialog] {
                if (s->status != "等待二次验证码") dialog->reject();
            });
            dialog->open();
        });
        fit();
        if (start) s->start();
    }
    void importFile() {
        auto file = QFileDialog::getOpenFileName(this, "选择可信的 OpenVPN 配置", {}, "OpenVPN (*.ovpn *.conf)");
        if (file.isEmpty()) return;
        Profile p;
        p.name = QFileInfo(file).completeBaseName();
        p.id = QUuid::createUuid().toString(QUuid::Id128);
        p.file = file;
        QString error;
        auto config = p.config(error, true);
        if (!error.isEmpty()) return warn(error);
        p.certOnly = !(profile_flags(config) & 6);
        int result = edit(this,p,true,file,config);
        if (!result) return;
        append(p,result == 2);
    }
    void warn(const QString &msg) { QMessageBox::warning(this,"RouteLoom",msg); }
    void diagnose() {
        bool ok = false;
        auto host = QInputDialog::getText(this,"网络诊断","输入域名或 IPv4 地址，检查当前出口",
                                          QLineEdit::Normal,{},&ok).trimmed().toLower();
        if (!ok || host.isEmpty()) return;
        if (host.endsWith('.')) host.chop(1);
        if (host.size() > 253 || !QRegularExpression("^[a-z0-9._-]+$").match(host).hasMatch())
            return warn("请输入域名或 IPv4 地址，无需协议和端口。");
        auto show = [this,host](QList<QHostAddress> addresses) {
            QStringList report;
            QSet<quint32> seen;
            int priority = 0;
            QString resolverName;
            for (auto *card : cards) if (card->s->connected()) {
                const auto &line = card->s->network();
                if (line.scope(host) > priority) {
                    priority = line.scope(host);
                    resolverName = card->s->profile.name;
                }
            }
            for (const auto &ip : addresses) {
                if (ip.protocol() != QAbstractSocket::IPv4Protocol || seen.contains(ip.toIPv4Address())) continue;
                auto number = ip.toIPv4Address();
                seen.insert(number);
                auto via = bestInterface(number);
                auto actual = via ? QNetworkInterface::interfaceFromIndex(via).humanReadableName() : QString{};
                if (actual.isEmpty()) actual = via ? QString("网卡 %1").arg(via) : "无可用出口";
                Prefix longest{};
                QString expected = "跟随系统选路";
                int expectedIndex = 0;
                for (auto *c : cards) if (c->s->connected()) {
                    const auto &net = c->s->network();
                    if (via && net.index == via) actual = c->s->profile.name + " · " + actual;
                    for (auto route : net.routes) if (route.contains(number) && route.length > longest.length) {
                        longest = route;
                        expectedIndex = net.index;
                        expected = c->s->profile.name + " · " + QHostAddress(route.base).toString()
                                 + "/" + QString::number(route.length);
                    }
                }
                auto conflict = expectedIndex && via && via != expectedIndex;
                report << ip.toString() + (conflict ? "   ·   出口与线路不一致" : "")
                    + "\n匹配规则    " + expected + "\n实际出口    " + actual;
                if (seen.size() == 8) break;
            }
            if (report.isEmpty()) return warn("系统解析器没有返回 IPv4 地址，请检查域名和线路 DNS。");
            if (!resolverName.isEmpty()) report.prepend("匹配的 DNS 规则    " + resolverName);
            QMessageBox box(QMessageBox::Information,"网络诊断",{},QMessageBox::Ok,this);
            box.setTextFormat(Qt::PlainText);
            box.setText(host + "\n\n" + report.join("\n\n"));
            box.setTextInteractionFlags(Qt::TextSelectableByMouse);
            box.exec();
        };
        auto numeric = QHostAddress(host);
        if (numeric.protocol() == QAbstractSocket::IPv4Protocol) return show({numeric});
        QHostInfo::lookupHost(host, this, [show](const QHostInfo &result) { show(result.addresses()); });
    }
    void updates() {
        auto *manager = new QNetworkAccessManager(this);
        QNetworkRequest request(QUrl("https://github.com/yuaneg/RouteLoom/releases/latest"));
        request.setTransferTimeout(12000);
        auto *reply = manager->head(request);
        connect(reply,&QNetworkReply::finished,this,[this,manager,reply] {
            manager->deleteLater();
            const auto url = reply->url();
            auto match = QRegularExpression(R"(^https://github\.com/yuaneg/RouteLoom/releases/tag/v(\d+\.\d+\.\d+)$)").match(url.toString());
            if (reply->error() || !match.hasMatch()) return warn("暂时无法检查更新");
            if (QVersionNumber::fromString(match.captured(1)) > QVersionNumber::fromString(qApp->applicationVersion())) {
                if (QMessageBox::question(this,"检查更新","发现版本 " + match.captured(1) + "，查看发布页？")
                    == QMessageBox::Yes) QDesktopServices::openUrl(url);
            } else QMessageBox::information(this,"检查更新","当前版本 " + qApp->applicationVersion());
        });
    }
    void showPanel() { showNormal(); raise(); activateWindow(); }
    void menuItems() {
        menu.clear();
        if (!cards.isEmpty()) {
            menu.addSection("我的线路");
            for (auto *card : cards) {
                auto *s = card->s;
                auto *a = menu.addAction(s->profile.name + "    " + s->status,s,[s] {
                    if (s->active()) s->stop(); else s->start();
                });
                a->setCheckable(true);
                a->setChecked(s->active());
            }
            menu.addSeparator();
            menu.addAction("全部连接",this,[this]{changeAll(true);})->setEnabled(!allOn());
            menu.addAction("全部断开",this,[this]{changeAll(false);});
            auto *retry = menu.addMenu("重新连接");
            for (auto *c : cards) if (c->s->active()) retry->addAction(c->s->profile.name,c->s,&Session::reconnect);
            retry->setEnabled(!retry->isEmpty());
            menu.addSeparator();
        }
        menu.addAction("打开 RouteLoom",this,&Window::showPanel);
        menu.addAction("网络诊断…",this,&Window::diagnose);
        menu.addAction("导入线路…",this,&Window::importFile);
        auto *settings = menu.addMenu("设置");
        auto *vault = settings->addMenu("凭据管理");
        vault->setEnabled(!cards.isEmpty());
        for (auto *card : cards) {
            auto *s = card->s;
            auto *item = vault->addMenu(s->profile.name);
            item->setEnabled(!s->active());
            item->addAction("编辑",card,[this,card]{ editCard(card); });
            item->addAction("清除凭据…",s,[this,s] {
                if (QMessageBox::question(this,"清除凭据","清除此线路保存的密码和密钥？") != QMessageBox::Yes) return;
                auto p = s->profile;
                p.password.clear(); p.seed.clear(); p.keyPassword.clear(); p.remember = false;
                if (!p.save()) return warn("清除凭据失败，请检查本机存储权限。");
                s->profile = p;
            });
        }
        settings->addAction("网络助手管理…",this,[] {
            auto system = qEnvironmentVariable("SystemRoot") + "/System32/";
            QProcess::startDetached(system + "mmc.exe",{system + "services.msc"});
        });
        settings->addAction("添加并发线路网卡…",this,[this] {
            if (QMessageBox::question(this,"添加 OpenVPN 网卡",
                "每条并发线路都需要一块可用虚拟网卡。是否通过 Windows 管理员授权添加一块 DCO 网卡？") == QMessageBox::Yes
                && !addAdapter()) warn("未能启动网卡管理工具，请检查管理员授权和 OpenVPN 安装目录");
        });
        settings->addAction("卸载 RouteLoom…",this,[] { QDesktopServices::openUrl(QUrl("ms-settings:appsfeatures")); });
        menu.addAction("检查更新…",this,&Window::updates);
        menu.addSeparator();
        menu.addAction("退出 RouteLoom",qApp,&QCoreApplication::quit);
    }
    void closeEvent(QCloseEvent *event) override {
        if (tray.isVisible()) { hide(); event->ignore(); }
        else QWidget::closeEvent(event);
    }
public:
    Window() {
        resolver.protect = [this](QString id, quint32 ip) {
            for (auto *card : cards) if (card->s->profile.id == id) card->s->protectAddress(ip);
        };
        resolver.poolsChanged = [this](const QList<Prefix> &pools) {
            for (auto *card : cards) card->s->excludePools(pools);
        };
        routes.report = [this](RouteLease::Reply reply) {
            for (auto *card : cards) card->s->routeResult(reply);
        };
        setWindowTitle("RouteLoom");
        setMinimumWidth(480);
        setObjectName("panel");
        qApp->setStyleSheet(R"(
            QWidget { color:#182335; }
            QWidget#panel, QDialog { background:#f4f6fa; }
            QScrollArea, QScrollArea > QWidget > QWidget { background:transparent; }
            QLabel#muted { color:#647184; }
            QFrame#card { background:white; border:1px solid #e1e6ed; border-radius:17px; }
            QLineEdit, QComboBox { background:white; border:1px solid #d9dee7; border-radius:6px; padding:7px; }
            QPushButton { background:white; border:1px solid #dce1e9; border-radius:15px; padding:7px 14px; }
            QPushButton#link, QPushButton#pencil { background:#e1edff; color:#0968d7; border:none; }
            QPushButton#link { border-radius:14px; }
            QPushButton#pencil { font:17px "Segoe UI Symbol"; padding:0; }
            QPushButton#action { background:#1477ed; color:white; border:none; padding:9px 18px; }
            QPushButton#danger { color:#cb3440; }
            QPushButton:hover { background:#d4e7ff; }
            QPushButton:disabled { color:#96a0ae; }
            QMenu { background:white; padding:5px; }
            QMenu::item { padding:7px 22px; }
            QMenu::item:selected { background:#e1edff; }
            QMenu::item:disabled { color:#8e99aa; }
        )");
        // Installing the style sheet resets Qt's separate Windows menu font.
        // Apply the panel's font afterwards, including newly created submenus.
        QApplication::setFont(QApplication::font(), "QMenu");
        auto *layout = new QVBoxLayout(this);
        layout->setContentsMargins(22,14,22,16);
        layout->setSpacing(13);
        auto *head = new QHBoxLayout;
        auto *icon = new QLabel;
        icon->setPixmap(windowIcon().pixmap(56,56));
        head->addWidget(icon);
        auto *brand = new QVBoxLayout;
        brand->setSpacing(2);
        brand->addWidget(label("RouteLoom","brand"));
        brand->addWidget(count);
        head->addLayout(brand,1);
        head->addWidget(all);
        layout->addLayout(head);
        connect(all,&QPushButton::clicked,this,[this] { changeAll(!allOn()); });
        auto *placeholder = new QVBoxLayout(empty);
        auto *add = button("＋  导入线路","action");
        auto *logo = new QLabel;
        logo->setPixmap(shield(false));
        placeholder->addStretch();
        placeholder->addWidget(logo,0,Qt::AlignCenter);
        placeholder->addWidget(label("导入 OpenVPN 配置，添加第一条线路","muted"),0,Qt::AlignCenter);
        placeholder->addSpacing(8);
        placeholder->addWidget(add,0,Qt::AlignCenter);
        placeholder->addStretch();
        connect(add,&QPushButton::clicked,this,&Window::importFile);
        layout->addWidget(empty,1);
        auto *content = new QVBoxLayout(lines);
        content->setContentsMargins(0,0,0,0);
        auto *subhead = new QHBoxLayout;
        subhead->addWidget(label("我的线路","heading"),1);
        auto *more = button("＋  导入线路","link");
        connect(more,&QPushButton::clicked,this,&Window::importFile);
        subhead->addWidget(more);
        content->addLayout(subhead);
        auto *scroll = new QScrollArea;
        scroll->setWidgetResizable(true);
        scroll->setFrameShape(QFrame::NoFrame);
        auto *page = new QWidget;
        stack = new QVBoxLayout(page);
        stack->setContentsMargins(0,4,0,0);
        stack->setSpacing(14);
        stack->setAlignment(Qt::AlignTop);
        scroll->setWidget(page);
        content->addWidget(scroll,1);
        layout->addWidget(lines,1);
        connect(&menu,&QMenu::aboutToShow,this,&Window::menuItems);
        setContextMenuPolicy(Qt::CustomContextMenu);
        connect(this,&QWidget::customContextMenuRequested,this,[this](QPoint p){menu.popup(mapToGlobal(p));});
        if (!smoke && QSystemTrayIcon::isSystemTrayAvailable()) {
            tray.setIcon(windowIcon());
            tray.setContextMenu(&menu);
            connect(&tray,&QSystemTrayIcon::activated,this,[this](auto reason) {
                if (reason == QSystemTrayIcon::Trigger) showPanel();
            });
            tray.show();
        }
        if (!smoke) {
            QSettings store;
            store.beginGroup("profiles");
            for (const auto &id : store.childGroups()) append(Profile::load(id));
        }
        fit();
        connect(&clock,&QTimer::timeout,this,[this] { for (auto *c : cards) c->tick(); });
        clock.start(1000);
    }
    bool checkMenuFonts() {
        menuItems();
        auto popups = menu.findChildren<QMenu *>();
        popups.append(&menu);
        for (auto *popup : popups) {
            popup->ensurePolished();
            if (popup->font() != font()) return false;
        }
        return true;
    }
    ~Window() override {
        if (!smoke) applyBypass({});
        tray.hide();
        tray.setContextMenu(nullptr);
    }
};
int main(int argc, char **argv) {
    QApplication app(argc, argv);
    // Keep the Windows UI font and size, with smoother outlines on scaled displays.
    auto font = app.font();
    font.setHintingPreference(QFont::PreferNoHinting);
    app.setFont(font);
    app.setOrganizationName("RouteLoom");
    app.setApplicationName("RouteLoom");
    app.setApplicationVersion(QStringLiteral(ROUTELOOM_VERSION));
    bool smoke = app.arguments().contains("--smoke-test");
    if (smoke) QStandardPaths::setTestModeEnabled(true);
    QString dir = QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation);
    QDir().mkpath(dir);
    QLockFile lock(dir + "/client.lock");
    if (!lock.tryLock()) {
        if (!smoke) QMessageBox::information(nullptr, "RouteLoom", "已在运行，请从系统托盘打开");
        return smoke ? 1 : 0;
    }
    QDir run(dir + "/run");
    if (!smoke) for (const auto &file : run.entryList({"session-*.ovpn"}, QDir::Files)) run.remove(file);
    QIcon icon(app.applicationDirPath() + "/RouteLoom.png");
    app.setWindowIcon(icon.isNull() ? app.style()->standardIcon(QStyle::SP_ComputerIcon) : icon);
    Window window;
    window.show();
    if (smoke) {
        if (!window.checkMenuFonts()) {
            qCritical("Tray menu font differs from the main window");
            return 3;
        }
        // Allow slow desktops to expose the native window before declaring success.
        QTimer::singleShot(5000, &app, [] { QCoreApplication::exit(2); });
        auto *probe = new QTimer(&window);
        QObject::connect(probe, &QTimer::timeout, &window, [&window] {
            if (window.isVisible() && window.windowHandle() && window.windowHandle()->isExposed())
                QCoreApplication::quit();
        });
        probe->start(150);
    }
    return app.exec();
}
