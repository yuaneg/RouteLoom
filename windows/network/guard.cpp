#include "guard.h"
#include <QtConcurrent>
#ifdef Q_OS_WIN
#include <windows.h>
#include <shellapi.h>
#include <shlobj.h>
#endif

namespace {
quint32 authorize(const QString &nonce) {
#ifdef Q_OS_WIN
    // Fixed Program Files path. No executable or arguments come from a VPN.
    PWSTR folder = nullptr;
    if (FAILED(SHGetKnownFolderPath(FOLDERID_ProgramFiles, 0, nullptr, &folder))) return 0;
    auto dir = std::wstring(folder) + L"\\RouteLoom";
    CoTaskMemFree(folder);
    auto file = dir + L"\\RouteLoomRoutes.exe";
    auto args = nonce.toStdWString();
    SHELLEXECUTEINFOW info{};
    info.cbSize = sizeof(info);
    info.lpFile = file.c_str();
    info.lpDirectory = dir.c_str();
    info.lpVerb = L"runas";
    info.lpParameters = args.c_str();
    info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI;
    info.nShow = SW_HIDE;
    auto hr = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    bool ok = ShellExecuteExW(&info) && info.hProcess;
    if (SUCCEEDED(hr)) CoUninitialize();
    if (!ok) return 0;
    auto id = GetProcessId(info.hProcess);
    CloseHandle(info.hProcess);
    return id;
#else
    Q_UNUSED(nonce);
    return 0;
#endif
}
}

RouteGuard::RouteGuard() {
    startup.setSingleShot(true);
    connect(&startup, &QTimer::timeout, this, &RouteGuard::fail);
    server.setSocketOptions(QLocalServer::UserAccessOption);
    connect(&server, &QLocalServer::newConnection, this, &RouteGuard::accept);
}

void RouteGuard::start() {
    auto nonce = QUuid::createUuid().toString(QUuid::Id128);
    if (!server.listen(QString::fromWCharArray(RouteLease::pipePrefix) + nonce)) return fail();
    startup.start(90000);
    auto *job = new QFutureWatcher<quint32>(this);
    connect(job, &QFutureWatcher<quint32>::finished, this, [this,job] {
        pid = job->result();
        job->deleteLater();
        if (!pid) return fail();
        accept();
    });
    job->setFuture(QtConcurrent::run(authorize, nonce));
}

void RouteGuard::accept() {
    if (!pid || disabled || worker) return;
    while (auto *candidate = server.nextPendingConnection()) {
#ifdef Q_OS_WIN
        ULONG owner = 0;
        if (!GetNamedPipeClientProcessId(reinterpret_cast<HANDLE>(candidate->socketDescriptor()), &owner)
            || owner != pid) {
            candidate->abort();
            candidate->deleteLater();
            continue;
        }
#endif
        worker = candidate;
        startup.stop();
        server.close();
        if (worker->state() != QLocalSocket::ConnectedState) return fail();
        connect(worker, &QLocalSocket::disconnected, this, &RouteGuard::fail);
        connect(worker, &QLocalSocket::readyRead, this, [this] {
            RouteLease::Reply reply{};
            while (worker && worker->bytesAvailable() >= qint64(sizeof(reply))) {
                if (worker->read(reinterpret_cast<char *>(&reply), sizeof(reply)) != sizeof(reply)) return fail();
                if (report) report(reply);
            }
        });
        for (auto r : std::exchange(waiting, {})) request(r);
        return;
    }
}

void RouteGuard::fail() {
    disabled = true;
    startup.stop();
    if (worker) {
        worker->disconnect(this);
        worker->deleteLater();
        worker = nullptr;
    }
    server.close();
    for (auto r : std::exchange(waiting, {}))
        if (report) report({r.index, r.local, 5});
}

bool RouteGuard::request(RouteLease::Request r) {
    if (disabled || !r.allowed()) return false;
    if (worker) {
        if (worker->bytesToWrite() >= 32768) return false;
        return worker->write(reinterpret_cast<const char *>(&r), sizeof(r)) == sizeof(r);
    }
    if (waiting.size() >= 128) return false;
    for (const auto &item : std::as_const(waiting))
        if (item.index == r.index && item.local == r.local && item.target == r.target &&
            item.prefix == r.prefix) return true;
    waiting.push_back(r);
    if (!server.isListening()) start();
    return !disabled;
}

void RouteGuard::drop(int index, quint32 local) {
    if (!index || !local) return;
    RouteLease::Request r{quint32(index), local, 0, 0, 0, 0, 0};
    waiting.removeIf([&](const auto &item) { return item.index == r.index && item.local == local; });
    if (worker) worker->write(reinterpret_cast<const char *>(&r), sizeof(r));
}
