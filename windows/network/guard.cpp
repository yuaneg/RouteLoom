#include "guard.h"

#include <windows.h>
#include <shellapi.h>
#include <shlobj.h>

namespace {
DWORD authorize(const wstring &nonce) {

    // Fixed Program Files path. No executable or arguments come from a VPN.
    PWSTR folder = nullptr;
    if (FAILED(SHGetKnownFolderPath(FOLDERID_ProgramFiles, 0, nullptr, &folder)))
        return 0;
    auto dir = std::wstring(folder) + L"\\RouteLoom";
    CoTaskMemFree(folder);
    auto file = dir + L"\\RouteLoomRoutes.exe";
    auto args = nonce;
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
    if (SUCCEEDED(hr))
        CoUninitialize();
    if (!ok)
        return 0;
    auto id = GetProcessId(info.hProcess);
    CloseHandle(info.hProcess);
    return id;
}
} // namespace
bool RouteGuard::start() {
    if (disabled)
        return false;
    if (pipe != INVALID_HANDLE_VALUE)
        return true;
    disabled = true;
    auto nonce = wide(randomId());
    auto name = wstring(L"\\\\.\\pipe\\") + RouteLease::pipePrefix + nonce;
    pipe = CreateNamedPipeW(name.c_str(), PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
                            PIPE_REJECT_REMOTE_CLIENTS | PIPE_NOWAIT, 1, 4096, 4096, 0, nullptr);
    if (pipe == INVALID_HANDLE_VALUE)
        return false;
    auto pid = authorize(nonce);
    if (!pid)
        return false;
    for (int i = 0; i < 100; i++) {
        if (ConnectNamedPipe(pipe, nullptr) || GetLastError() == ERROR_PIPE_CONNECTED) {
            ULONG actual = 0;
            if (!GetNamedPipeClientProcessId(pipe, &actual) || actual != pid)
                return false;
            disabled = false;
            return true;
        }
        Sleep(30);
    }
    return false;
}
bool RouteGuard::refine(Prefix target, const vector<Prefix> &grants, const vector<SystemRoute> &table,
                        Ip local, Ip peer, unsigned index) {
    Prefix parent{};
    for (auto r : grants)
        if (r.contains(target.base) && r.length > parent.length)
            parent = r;
    RouteLease::Request request{
        index, local, peer, parent.base, unsigned(parent.length), target.base, unsigned(target.length)};
    if (!request.allowed())
        return false;
    bool active = false, conflict = false;
    for (auto &e : table) {
        if (e.own) {
            active |= e.prefix == parent;
            if (e.prefix == target)
                return false;
        } else if (e.prefix.contains(target.base) || target.contains(e.prefix.base)) {
            if (e.local || e.otherVpn || e.prefix.length >= target.length)
                return false;
            conflict |= e.prefix.length >= parent.length;
        }
    }
    if (!active || !conflict || !start())
        return false;
    DWORD n = 0;
    RouteLease::Reply reply{};
    if (WriteFile(pipe, &request, sizeof request, &n, nullptr) && n == sizeof request) {
        for (int i = 0; i < 60; i++) {
            if (ReadFile(pipe, &reply, sizeof reply, &n, nullptr) && n == sizeof reply)
                return !reply.error && reply.local == local && reply.index == index;
            Sleep(30);
        }
    }
    disabled = true;
    return false;
}

void RouteGuard::drop(unsigned index, Ip local) {
    if (pipe == INVALID_HANDLE_VALUE || disabled)
        return;
    RouteLease::Request clear{index, local, 0, 0, 0, 0, 0};
    DWORD n = 0;
    if (!WriteFile(pipe, &clear, sizeof clear, &n, nullptr) || n != sizeof clear) {
        CloseHandle(pipe);
        pipe = INVALID_HANDLE_VALUE;
        disabled = true;
    }
}
