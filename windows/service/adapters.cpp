#include "platform.h"
#include "engine.h"
#include <shellapi.h>
#include <shlobj.h>
#include <iphlpapi.h>
#include <netioapi.h>

namespace {
constexpr std::string_view tapPrefix = "RouteLoom TAP ";
std::mutex leaseLock;
std::set<unsigned> leased;
std::map<unsigned, bool> namedTaps() {
    MIB_IF_TABLE2 *table = nullptr;
    require(GetIfTable2(&table) == NO_ERROR, "无法枚举 TAP 网卡");
    std::map<unsigned, bool> result;
    for (ULONG i = 0; i < table->NumEntries; ++i) {
        auto &row = table->Table[i];
        if (!std::wstring_view(row.Description).starts_with(L"TAP-Windows Adapter"))
            continue;
        if (auto n = TapLease::number(text(row.Alias)))
            result[n] = row.AdminStatus == NET_IF_ADMIN_STATUS_UP && row.OperStatus != IfOperStatusUp;
    }
    FreeMibTable(table);
    return result;
}
} // namespace

unsigned TapLease::number(std::string_view alias) {
    if (!alias.starts_with(tapPrefix))
        return 0;
    alias.remove_prefix(tapPrefix.size());
    if (alias.empty() || alias.front() == '0')
        return 0;
    unsigned n = 0;
    auto [end, ec] = std::from_chars(alias.data(), alias.data() + alias.size(), n);
    return ec == std::errc{} && end == alias.data() + alias.size() ? n : 0;
}
std::optional<string> TapLease::acquire(const std::map<unsigned, bool> &adapters) {
    std::lock_guard lock(leaseLock);
    if (!slot && adapters.empty())
        return string{}; // No dedicated pool. Keep the standard OpenVPN selection.
    if (!slot)
        for (auto [n, available] : adapters)
            if (n && available && leased.insert(n).second) {
                slot = n;
                break;
            }
    if (!slot)
        return std::nullopt;
    return "dev-node \"" + string(tapPrefix) + to_string(slot) + "\"\n";
}
std::optional<string> TapLease::acquire() { return acquire(namedTaps()); }
TapLease::~TapLease() {
    std::lock_guard lock(leaseLock);
    leased.erase(slot);
}

// Only supply fixed arguments to the signed tapctl shipped with the engine.
// An explicit request in Settings can establish the first dedicated TAP.
static bool createAdapter(bool tap, bool forRetry) {
    PWSTR root = nullptr;
    if (FAILED(SHGetKnownFolderPath(FOLDERID_ProgramFiles, 0, nullptr, &root)))
        return false;
    auto file = wstring(root) + OpenVpn::engineDir + L"\\bin\\tapctl.exe";
    CoTaskMemFree(root);
    SHELLEXECUTEINFOW info{sizeof info};
    info.lpVerb = L"runas";
    info.lpFile = file.c_str();
    wstring args = tap ? L"create --hwid root\\tap0901" : L"create --hwid ovpn-dco";
    if (tap) {
        auto adapters = namedTaps();
        if (!forRetry || !adapters.empty()) {
            unsigned n = 1;
            while (adapters.contains(n))
                ++n;
            args += L" --name \"RouteLoom TAP " + std::to_wstring(n) + L"\"";
        }
    }
    info.lpParameters = args.c_str();
    info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
    info.nShow = SW_HIDE;
    auto hr = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    bool launched = ShellExecuteExW(&info) && info.hProcess;
    if (SUCCEEDED(hr))
        CoUninitialize();
    if (!launched)
        return false;
    if (!forRetry) {
        CloseHandle(info.hProcess);
        return true;
    }
    DWORD code = 1;
    bool done = WaitForSingleObject(info.hProcess, 30000) == WAIT_OBJECT_0 &&
                GetExitCodeProcess(info.hProcess, &code);
    CloseHandle(info.hProcess);
    return done && !code;
}
bool addAdapter(bool tap) { return createAdapter(tap, false); }

// Called at most once per manual connection attempt.
bool provisionAdapter(bool tap, std::stop_token stop) {
    static std::mutex gate;
    std::lock_guard g(gate);
    if (stop.stop_requested())
        return false;
    const wchar_t *msg =
        tap ? L"TAP 虚拟网卡不足，是否添加一块并重试连接？" : L"DCO 虚拟网卡不足，是否添加一块并重试连接？";
    if (MessageBoxW(nullptr, msg, L"RouteLoom",
                    MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2 | MB_SETFOREGROUND) != IDYES)
        return false;
    return !stop.stop_requested() && createAdapter(tap, true);
}
