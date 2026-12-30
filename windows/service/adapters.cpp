#include "platform.h"
#include "engine.h"
#include <shellapi.h>
#include <shlobj.h>

// Called at most once per manual connection attempt. Never accept an
// executable, hardware identifier or command line from management logs.
bool provisionAdapter(bool tap) {
    static std::mutex gate;
    std::lock_guard g(gate);
    const wchar_t *msg =
        tap ? L"TAP 虚拟网卡不足，是否添加一块并重试连接？" : L"DCO 虚拟网卡不足，是否添加一块并重试连接？";
    if (MessageBoxW(nullptr, msg, L"RouteLoom",
                    MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2 | MB_SETFOREGROUND) != IDYES)
        return false;
    PWSTR root = nullptr;
    if (FAILED(SHGetKnownFolderPath(FOLDERID_ProgramFiles, 0, nullptr, &root)))
        return false;
    auto file = wstring(root) + OpenVpn::engineDir + L"\\bin\\tapctl.exe";
    CoTaskMemFree(root);
    SHELLEXECUTEINFOW info{sizeof info};
    info.lpVerb = L"runas";
    info.lpFile = file.c_str();
    info.lpParameters = tap ? L"create --hwid root\\tap0901" : L"create --hwid ovpn-dco";
    info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
    info.nShow = SW_HIDE;
    auto hr = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    bool launched = ShellExecuteExW(&info) && info.hProcess;
    if (SUCCEEDED(hr))
        CoUninitialize();
    if (!launched)
        return false;
    DWORD code = 1;
    bool done = WaitForSingleObject(info.hProcess, 30000) == WAIT_OBJECT_0 &&
                GetExitCodeProcess(info.hProcess, &code);
    CloseHandle(info.hProcess);
    return done && !code;
}
