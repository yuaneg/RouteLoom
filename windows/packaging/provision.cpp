// Runs only inside the elevated installer. Never runs user profiles, changes
// group membership, or configures/stops an existing vendor service.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <winsvc.h>
#include <winver.h>
#include <shlobj.h>
#include <setupapi.h>
#include <cfgmgr32.h>
#include <devguid.h>
#include <cstdio>
#include <string>
#include <vector>
#include "../service/engine.h"

using std::wstring;

struct Failure { const char *stage; DWORD code; };
[[noreturn]] static void fail(const char *stage, DWORD code = GetLastError()) {
    throw Failure{stage, code ? code : ERROR_GEN_FAILURE};
}
struct Service {
    SC_HANDLE h;
    ~Service() { if (h) CloseServiceHandle(h); }
};
struct Registry {
    HKEY key = nullptr;
    ~Registry() { if (key) RegCloseKey(key); }
};

static wstring programFiles() {
    PWSTR path = nullptr;
    HRESULT hr = SHGetKnownFolderPath(FOLDERID_ProgramFiles, 0, nullptr, &path);
    if (FAILED(hr)) fail("ProgramFiles", HRESULT_CODE(hr));
    wstring result(path);
    CoTaskMemFree(path);
    return result;
}

// A running client or a redirected installation directory must be detected
// before stopping the service, replacing elevated executables or uninstalling.
static void checkLocation(const wstring &base, bool checkClient) {
    for (auto subdir : {L"", L"\\generic", L"\\imageformats", L"\\networkinformation", L"\\styles", L"\\licenses", L"\\platforms", L"\\tls", L"\\engine",
                        L"\\engine\\ssl", L"\\engine\\ssl\\modules", L"\\engine\\bin", L"\\engine\\drivers",
                        L"\\engine\\drivers\\dco", L"\\engine\\drivers\\tap"}) {
        auto flags = GetFileAttributesW((base + subdir).c_str());
        if (flags == INVALID_FILE_ATTRIBUTES) {
            auto code = GetLastError();
            if (code != ERROR_PATH_NOT_FOUND && code != ERROR_FILE_NOT_FOUND)
                fail("InspectInstallDir", code);
        } else if (!(flags & FILE_ATTRIBUTE_DIRECTORY) || (flags & FILE_ATTRIBUTE_REPARSE_POINT)) {
            fail("UnsafeInstallDir", ERROR_CANT_ACCESS_FILE);
        }
    }
    if (!checkClient) return;
    auto app = CreateFileW((base + L"\\RouteLoom.exe").c_str(), GENERIC_WRITE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (app != INVALID_HANDLE_VALUE) {
        CloseHandle(app);
        return;
    }
    auto code = GetLastError();
    if (code != ERROR_PATH_NOT_FOUND && code != ERROR_FILE_NOT_FOUND)
        fail("CheckRouteLoomInUse", code);
}

static SERVICE_STATUS_PROCESS status(SC_HANDLE svc) {
    SERVICE_STATUS_PROCESS s{};
    DWORD bytes;
    if (!QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, reinterpret_cast<BYTE *>(&s),
                              sizeof(s), &bytes)) fail("QueryServiceStatusEx");
    return s;
}

static void waitFor(SC_HANDLE svc, DWORD target) {
    auto until = GetTickCount64() + 20000;
    for (;;) {
        auto s = status(svc);
        if (s.dwCurrentState == target) return;
        if (s.dwCurrentState == SERVICE_STOPPED && target == SERVICE_RUNNING)
            fail("ServiceExited", s.dwWin32ExitCode == ERROR_SERVICE_SPECIFIC_ERROR
                ? s.dwServiceSpecificExitCode : s.dwWin32ExitCode);
        if (GetTickCount64() >= until) fail("WaitForService", ERROR_TIMEOUT);
        Sleep(200);
    }
}

// Check both the service and its actual engine. A registry entry alone can
// belong to a previous or incomplete installation. Connect 3 uses another API.
static bool usableSystem(SC_HANDLE manager) {
    Service svc{OpenServiceW(manager, OpenVpn::system.service, SERVICE_QUERY_STATUS)};
    SERVICE_STATUS_PROCESS state{};
    DWORD needed = 0;
    if (!svc.h || !QueryServiceStatusEx(svc.h, SC_STATUS_PROCESS_INFO,
        reinterpret_cast<BYTE *>(&state), sizeof(state), &needed) || state.dwCurrentState != SERVICE_RUNNING) {
        puts("Default service not running or unavailable");
        return false;
    }
    wchar_t path[MAX_PATH]{};
    DWORD size = sizeof(path);
    auto rc = RegGetValueW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\OpenVPN", L"exe_path",
                           RRF_RT_REG_SZ, nullptr, path, &size);
    if (rc == ERROR_FILE_NOT_FOUND) {
        // The vendor service falls back to the default install directory.
        size = sizeof(path);
        if (RegGetValueW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\OpenVPN", nullptr,
                         RRF_RT_REG_SZ, nullptr, path, &size) || !*path) return false;
        auto exe = wstring(path) + L"\\bin\\openvpn.exe";
        if (exe.size() >= MAX_PATH) return false;
        wcscpy_s(path, MAX_PATH, exe.c_str());
    } else if (rc) return false;
    DWORD ignored = 0;
    DWORD bytes = GetFileVersionInfoSizeW(path, &ignored);
    if (!bytes || bytes > 1024 * 1024) return false;
    std::vector<BYTE> data(bytes);
    VS_FIXEDFILEINFO *info = nullptr;
    UINT length = 0;
    if (!GetFileVersionInfoW(path, 0, bytes, data.data()) ||
        !VerQueryValueW(data.data(), L"\\", reinterpret_cast<void **>(&info), &length) ||
        length < sizeof(*info)) return false;
    printf("Default engine %u.%u.%u\n", unsigned(HIWORD(info->dwFileVersionMS)),
           unsigned(LOWORD(info->dwFileVersionMS)), unsigned(HIWORD(info->dwFileVersionLS)));
    if (HIWORD(info->dwFileVersionMS) != 2 || LOWORD(info->dwFileVersionMS) < 7) return false;
    return WaitNamedPipeW(OpenVpn::system.pipe, 2000) != FALSE;
}

static void verifyOwned(SC_HANDLE svc, const wstring &command) {
    DWORD bytes = 0;
    QueryServiceConfigW(svc, nullptr, 0, &bytes);
    if (!bytes) fail("QueryServiceConfig");
    std::vector<BYTE> data(bytes);
    auto cfg = reinterpret_cast<QUERY_SERVICE_CONFIGW *>(data.data());
    if (!QueryServiceConfigW(svc, cfg, bytes, &bytes)) fail("QueryServiceConfig");
    if (_wcsicmp(cfg->lpBinaryPathName, command.c_str()) ||
        cfg->dwServiceType != SERVICE_WIN32_OWN_PROCESS)
        fail("PrivateServiceNameConflict", ERROR_ALREADY_EXISTS);
}

static void stopLocal(SC_HANDLE svc) {
    auto state = status(svc).dwCurrentState;
    if (state == SERVICE_STOPPED) return;
    if (state != SERVICE_STOP_PENDING) {
        SERVICE_STATUS result{};
        if (!ControlService(svc, SERVICE_CONTROL_STOP, &result) &&
            GetLastError() != ERROR_SERVICE_NOT_ACTIVE) fail("StopRouteLoomService");
    }
    waitFor(svc, SERVICE_STOPPED);
}

static void verifyKey(HKEY key, const wstring &dir) {
    wchar_t previous[MAX_PATH]{};
    DWORD size = sizeof(previous);
    const auto err = RegGetValueW(key, nullptr, nullptr, RRF_RT_REG_SZ, nullptr, previous, &size);
    if (err || _wcsicmp(previous, dir.c_str())) fail("PrivateRegistryConflict", ERROR_ALREADY_EXISTS);
}

static bool ownedKey(const wstring &dir) {
    Registry reg;
    auto rc = RegOpenKeyExW(HKEY_LOCAL_MACHINE, OpenVpn::registry, 0, KEY_QUERY_VALUE, &reg.key);
    if (rc == ERROR_FILE_NOT_FOUND) return false;
    if (rc) fail("InspectPrivateRegistry", rc);
    verifyKey(reg.key, dir);
    return true;
}

static void createLocal(SC_HANDLE manager, Service &svc, const wstring &command,
                        const wstring &dir, bool &newKey) {
    Registry reg;
    DWORD created = 0;
    auto err = RegCreateKeyExW(HKEY_LOCAL_MACHINE, OpenVpn::registry, 0, nullptr, 0,
                               KEY_SET_VALUE | KEY_QUERY_VALUE, nullptr, &reg.key, &created);
    if (err) fail("CreatePrivateRegistry", err);
    newKey = created == REG_CREATED_NEW_KEY;
    if (!newKey) verifyKey(reg.key, dir);
    const auto set = [&](const wchar_t *key, const wstring &value) {
        auto rc = RegSetValueExW(reg.key, key, 0, REG_SZ,
            reinterpret_cast<const BYTE *>(value.c_str()), DWORD((value.size()+1) * sizeof(wchar_t)));
        if (rc) fail("ConfigurePrivateRegistry", rc);
    };
    set(nullptr, dir);
    set(L"exe_path", dir + LR"(\bin\openvpn.exe)");
    set(L"config_dir", dir + L"\\config\\");
    set(L"bin_dir", dir + L"\\bin\\");
    if (svc.h) return;
    svc.h = CreateServiceW(manager, OpenVpn::local.service, L"RouteLoom - OpenVPN Interactive Service",
        SERVICE_START | SERVICE_QUERY_STATUS | DELETE | SERVICE_STOP, SERVICE_WIN32_OWN_PROCESS,
        SERVICE_AUTO_START, SERVICE_ERROR_NORMAL, command.c_str(), nullptr, nullptr, L"Dhcp\0", nullptr, nullptr);
    if (!svc.h) fail("CreateRouteLoomService");
}

static void startLocal(SC_HANDLE svc) {
    if (status(svc).dwCurrentState == SERVICE_STOPPED &&
        !StartServiceW(svc, 0, nullptr) && GetLastError() != ERROR_SERVICE_ALREADY_RUNNING)
        fail("StartRouteLoomService");
    waitFor(svc, SERVICE_RUNNING);
    for (int i = 0; i < 30; ++i) {
        if (WaitNamedPipeW(OpenVpn::local.pipe, 250)) return;
        if (GetLastError() != ERROR_FILE_NOT_FOUND && GetLastError() != ERROR_SEM_TIMEOUT)
            fail("InteractivePipe");
        Sleep(100);
    }
    fail("InteractivePipe", ERROR_TIMEOUT);
}

struct Adapters { bool dco = false, tap = false; };
static Adapters adapters() {
    Adapters present;
    auto set = SetupDiGetClassDevsW(&GUID_DEVCLASS_NET, nullptr, nullptr, DIGCF_PRESENT);
    if (set == INVALID_HANDLE_VALUE) fail("ListAdapters");
    SP_DEVINFO_DATA device{};
    device.cbSize = sizeof(device);
    for (DWORD i = 0; SetupDiEnumDeviceInfo(set, i, &device); ++i) {
        wchar_t ids[4098]{};
        DWORD type = 0;
        if (!SetupDiGetDeviceRegistryPropertyW(set, &device, SPDRP_HARDWAREID, &type,
            reinterpret_cast<BYTE *>(ids), sizeof(ids)-4, nullptr) || type != REG_MULTI_SZ) continue;
        for (auto p = ids; *p; p += wcslen(p)+1) {
            bool dco = !_wcsicmp(p, L"ovpn-dco");
            bool tap = !_wcsicmp(p, L"root\\tap0901") || !_wcsicmp(p, L"tap0901");
            if (!dco && !tap) continue;
            ULONG flags = 0, problem = 0;
            if (CM_Get_DevNode_Status(&flags, &problem, device.DevInst, 0) == CR_SUCCESS &&
                (flags & DN_HAS_PROBLEM)) {
                printf("%s device problem %lu\n", dco ? "DCO" : "TAP", problem);
                continue;
            }
            present.dco |= dco;
            present.tap |= tap;
        }
    }
    auto error = GetLastError();
    SetupDiDestroyDeviceInfoList(set);
    if (error != ERROR_NO_MORE_ITEMS) fail("EnumerateAdapters", error);
    return present;
}

static DWORD ensureAdapter(const wstring &dir, bool dco) {
    const auto inf = dir + (dco ? LR"(\drivers\dco\ovpn-dco.inf)" : LR"(\drivers\tap\OemVista.inf)");
    // Stage the signed INF for a new device. Do not force an update on
    // existing adapters, which may currently be in use by another client.
    const char *name = dco ? "DCO" : "TAP";
    if (!SetupCopyOEMInfW(inf.c_str(), nullptr, SPOST_PATH, 0, nullptr, 0, nullptr, nullptr)) {
        auto code = GetLastError();
        printf("%s SetupCopyOEMInf failed 0x%08lX\n", name, code);
        return code;
    }
    const auto exe = dir + LR"(\bin\tapctl.exe)";
    wstring command = L"\"" + exe + L"\" create --hwid " + (dco ? L"ovpn-dco" : L"root\\tap0901");
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    // Forward tapctl's actual device-install error through nsExec to the
    // installer log. Its generic process exit code 1 is not a Win32 error.
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    si.hStdOutput = GetStdHandle(STD_OUTPUT_HANDLE);
    si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    PROCESS_INFORMATION proc{};
    printf("Creating %s adapter\n", name);
    fflush(stdout);
    if (!CreateProcessW(exe.c_str(), command.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW,
                        nullptr, dir.c_str(), &si, &proc)) return GetLastError();
    CloseHandle(proc.hThread);
    auto wait = WaitForSingleObject(proc.hProcess, 120000);
    DWORD exitCode = wait == WAIT_FAILED ? GetLastError() : ERROR_TIMEOUT;
    if (wait == WAIT_OBJECT_0) {
        if (!GetExitCodeProcess(proc.hProcess, &exitCode)) exitCode = GetLastError();
        else if (exitCode) {
            printf("%s tapctl exit %lu\n", name, exitCode);
            exitCode = ERROR_DEVICE_NOT_AVAILABLE;
        }
    }
    CloseHandle(proc.hProcess);
    return exitCode;
}

static void checkDrivers(const wstring &dir) {
    auto before = adapters();
    DWORD dco = before.dco ? 0 : ensureAdapter(dir, true);
    DWORD tap = before.tap ? 0 : ensureAdapter(dir, false);
    auto after = adapters();
    printf("DCO=%s (%lu), TAP=%s (%lu)\n",
        after.dco ? "present" : "missing", dco, after.tap ? "present" : "missing", tap);
    if (!after.dco && !after.tap) {
        puts("See %WINDIR%\\INF\\setupapi.dev.log");
        fail("VPNAdapters", dco ? dco : (tap ? tap : ERROR_DEVICE_NOT_AVAILABLE));
    }
}

static void configure(const wstring &action, const wstring &client) {
    const auto root = programFiles();
    const auto dir = root + OpenVpn::engineDir;
    const auto command = L"\"" + dir + LR"(\bin\openvpnserv.exe" -instance interactive -RouteLoom)";
    const bool install = action == L"install";
    const bool remove = action == L"remove";
    if (!install && !remove && action != L"prepare") fail("Arguments", ERROR_INVALID_PARAMETER);
    if (client.size() <= 3 || client[1] != L':' || client[2] != L'\\' ||
        GetDriveTypeW(client.substr(0, 3).c_str()) != DRIVE_FIXED)
        fail("InvalidClientDir", ERROR_INVALID_NAME);
    for (auto pos = client.find(L'\\', 3); pos != wstring::npos; pos = client.find(L'\\', pos + 1)) {
        auto flags = GetFileAttributesW(client.substr(0, pos).c_str());
        if (flags != INVALID_FILE_ATTRIBUTES && (flags & FILE_ATTRIBUTE_REPARSE_POINT))
            fail("UnsafeClientDir", ERROR_CANT_ACCESS_FILE);
    }
    checkLocation(root + L"\\RouteLoom", false);
    checkLocation(client, !install);
    Service manager{OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT | (install ? SC_MANAGER_CREATE_SERVICE : 0))};
    if (!manager.h) fail("OpenServiceManager");
    Service svc{OpenServiceW(manager.h, OpenVpn::local.service, SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG |
                              SERVICE_STOP | SERVICE_START | DELETE)};
    if (!svc.h && GetLastError() != ERROR_SERVICE_DOES_NOT_EXIST) fail("OpenRouteLoomService");
    if (svc.h) verifyOwned(svc.h, command);
    const bool hasKey = ownedKey(dir);
    if (!install) {
        if (svc.h) stopLocal(svc.h);
        if (remove) {
            if (svc.h && !DeleteService(svc.h)) fail("DeleteRouteLoomService");
            if (hasKey) {
                const auto err = RegDeleteKeyW(HKEY_LOCAL_MACHINE, OpenVpn::registry);
                if (err && err != ERROR_FILE_NOT_FOUND) fail("RemovePrivateRegistry", err);
            }
        }
        return;
    }
    checkDrivers(dir);
    if (!svc.h && usableSystem(manager.h)) {
        puts("Using existing OpenVPNServiceInteractive");
        return;
    }
    const bool fresh = !svc.h;
    bool newKey = false;
    try {
        createLocal(manager.h, svc, command, dir, newKey);
        startLocal(svc.h);
    } catch (...) {
        if (fresh && svc.h) {
            SERVICE_STATUS ignored{};
            ControlService(svc.h, SERVICE_CONTROL_STOP, &ignored);
            DeleteService(svc.h);
        }
        if (fresh && newKey) RegDeleteKeyW(HKEY_LOCAL_MACHINE, OpenVpn::registry);
        throw;
    }
    puts("Using OpenVPNServiceInteractive-RouteLoom");
}

int wmain(int argc, wchar_t **argv) {
    try {
        if (argc != 3) fail("Arguments", ERROR_INVALID_PARAMETER);
        configure(argv[1], argv[2]);
        return 0;
    } catch (const Failure &err) {
        printf("%s failed (Win32 %lu / 0x%08lX)\n", err.stage, err.code, err.code);
        return static_cast<int>(err.code);
    }
}
