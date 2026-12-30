#include "profile.h"
#include "platform.h"
#include "importer.h"
#include "network/health.h"
#include <bcrypt.h>
#include <shlobj.h>
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.Data.Json.h>
using namespace winrt::Windows::Data::Json;

fs::path storage() {
    PWSTR root = nullptr;
    require(SUCCEEDED(SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, nullptr, &root)), "无法获取数据目录");
    fs::path dir(root);
    CoTaskMemFree(root);
    for (auto name : {"RouteLoom", "RouteLoom", "profiles"}) {
        dir /= name;
        fs::create_directory(dir);
        require(!(GetFileAttributesW(dir.c_str()) & FILE_ATTRIBUTE_REPARSE_POINT), "配置目录不能是链接");
    }
    return dir;
}
void storeFile(const fs::path &dest, const string &bytes) {
    HANDLE file =
        CreateFileW(dest.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    require(file != INVALID_HANDLE_VALUE, "无法创建配置副本");
    DWORD n = 0;
    bool ok = WriteFile(file, bytes.data(), DWORD(bytes.size()), &n, nullptr) && n == bytes.size() &&
              FlushFileBuffers(file);
    CloseHandle(file);
    if (!ok) {
        DeleteFileW(dest.c_str());
        throw std::runtime_error("配置写入失败");
    }
}
static bool managed(const Profile &p) {
    return !p.file.empty() && p.file.parent_path() == storage() &&
           std::regex_match(text(p.file.filename().wstring()),
                            std::regex(p.id + "(-[a-zA-Z0-9]{6})?\\.ovpn")) &&
           !(GetFileAttributesW(p.file.c_str()) & FILE_ATTRIBUTE_REPARSE_POINT);
}
wstring Profile::key() const {
    require(std::regex_match(id, std::regex("[a-f0-9]{32}")), "线路标识无效");
    return settings + L"\\profiles\\" + wide(id);
}
static const std::map<wstring, string Profile::*> fields = {
    {L"name", &Profile::name},   {L"user", &Profile::user},
    {L"dns", &Profile::dns},     {L"domains", &Profile::domains},
    {L"probe", &Profile::probe}, {L"bypassDomains", &Profile::bypassDomains}};
static const std::map<wstring, bool Profile::*> flags = {{L"bypass", &Profile::bypass},
                                                         {L"dynamic", &Profile::dynamic},
                                                         {L"certOnly", &Profile::certOnly},
                                                         {L"automatic", &Profile::automatic},
                                                         {L"repair", &Profile::repair}};
void Profile::save(string replacement) {
    auto path = key();
    validate();
    if (password.empty() && seed.empty() && keyPassword.empty())
        remember = false;
    string encrypted;
    if (remember) {
        JsonArray arr;
        for (auto *s : {&password, &seed, &keyPassword})
            arr.Append(JsonValue::CreateStringValue(wide(*s)));
        encrypted = protect(text(arr.Stringify()), true);
        require(!encrypted.empty(), "无法加密凭据");
    }
    fs::path next = file;
    bool retireCopy = !replacement.empty() && managed(*this);
    if (!replacement.empty()) {
        next = storage() / (id + "-" + randomId().substr(0, 6) + ".ovpn");
        storeFile(next, replacement);
    } else
        require(managed(*this), "配置副本无效");
    try {
        SettingsTransaction update;
        auto values = update.open(path);
        if (position && file.empty())
            values.write(L"position", to_string(position));
        for (auto &[k, m] : fields)
            values.write(k, this->*m);
        for (auto &[k, m] : flags)
            values.write(k, this->*m ? "true" : "false");
        if (remember)
            values.write(L"vault", encrypted, REG_BINARY);
        else
            values.erase(L"vault");
        values.write(L"file", text(next.wstring()));
        update.commit();
    } catch (...) {
        if (next != file)
            DeleteFileW(next.c_str());
        throw;
    }
    if (retireCopy)
        DeleteFileW(file.c_str());
    file = std::move(next);
    vaultUnavailable = false;
}
void Profile::clearCredentials() {
    eraseKey(key(), L"vault");
    password.clear();
    seed.clear();
    keyPassword.clear();
    remember = false;
    vaultUnavailable = false;
}
bool Profile::remove() const {
    auto path = key();
    bool retireCopy = managed(*this);
    require(!RegDeleteTreeW(HKEY_CURRENT_USER, path.c_str()), "无法移除线路");
    return !retireCopy || DeleteFileW(file.c_str());
}
vector<Profile> Profile::load() {
    vector<Profile> result;
    HKEY h = nullptr;
    auto status = RegOpenKeyExW(HKEY_CURRENT_USER, (settings + L"\\profiles").c_str(), 0, KEY_READ, &h);
    if (status == ERROR_FILE_NOT_FOUND || status == ERROR_PATH_NOT_FOUND)
        return {};
    require(status == ERROR_SUCCESS, "无法读取线路列表");
    std::unique_ptr<std::remove_pointer_t<HKEY>, decltype(&RegCloseKey)> guard(h, &RegCloseKey);
    wchar_t name[256];
    for (DWORD i = 0;; i++) {
        auto item = RegEnumKeyW(h, i, name, 256);
        if (item == ERROR_NO_MORE_ITEMS)
            break;
        require(item == ERROR_SUCCESS, "无法完整读取线路列表");
        Profile p;
        p.id = text(name);
        if (!std::regex_match(p.id, std::regex("[a-f0-9]{32}")))
            continue;
        auto path = p.key();
        p.file = wide(readKey(path, L"file"));
        auto order = readKey(path, L"position");
        auto [end, error] = std::from_chars(order.data(), order.data() + order.size(), p.position);
        if (error != std::errc{} || end != order.data() + order.size() || p.position > UINT32_MAX)
            p.position = 0;
        for (auto &[k, m] : fields)
            p.*m = readKey(path, k);
        for (auto &[k, m] : flags) {
            auto v = readKey(path, k, p.*m ? "true" : "false");
            p.*m = v == "true" || v == "1";
        }
        auto data = readKey(path, L"vault");
        p.vaultUnavailable = !data.empty();
        // Qt QSettings may store the entire @ByteArray wrapper as UTF-16LE
        // in REG_BINARY. Each original byte maps to one Latin-1 code point.
        if (data.starts_with(std::string_view("@\0B\0", 4)) && data.size() % 2 == 0) {
            string decoded;
            decoded.reserve(data.size() / 2);
            for (size_t i = 0; i < data.size(); i += 2) {
                if (data[i + 1] != 0)
                    break;
                decoded.push_back(data[i]);
            }
            if (decoded.size() == data.size() / 2 && decoded.starts_with("@ByteArray(") &&
                decoded.ends_with(')'))
                data = std::move(decoded);
        }
        // Earlier builds stored binary registry values with a ByteArray marker.
        if (data.starts_with("@ByteArray(") && data.ends_with(')'))
            data = data.substr(11, data.size() - 12);
        auto plain = protect(data, false);
        if (!plain.empty())
            try {
                auto a = JsonArray::Parse(wide(plain));
                if (a.Size() == 3) {
                    // Decode all three fields before making any of them available to a session.
                    auto secrets = std::make_tuple(text(a.GetStringAt(0)), text(a.GetStringAt(1)),
                                                   text(a.GetStringAt(2)));
                    std::tie(p.password, p.seed, p.keyPassword) = std::move(secrets);
                    p.remember = true;
                    p.vaultUnavailable = false;
                }
            } catch (...) {
            }
        result.push_back(std::move(p));
    }
    std::stable_sort(result.begin(), result.end(), [](auto &a, auto &b) { return a.position < b.position; });
    uint64_t last = 0;
    for (auto &p : result)
        p.position = last = std::max(last + 1, p.position);
    return result;
}
string otp(string seed, uint64_t step) {
    string key;
    unsigned acc = 0, bits = 0;
    while (seed.ends_with('='))
        seed.pop_back();
    for (auto c : lower(seed)) {
        auto v = std::string_view("abcdefghijklmnopqrstuvwxyz234567").find(c);
        require(v < 32, "TOTP 密钥格式错误");
        acc = (acc << 5) | unsigned(v);
        bits += 5;
        if (bits >= 8) {
            bits -= 8;
            key += char(acc >> bits);
        }
    }
    require(!key.empty(), "TOTP 密钥为空");
    UCHAR hash[20];
    auto be = _byteswap_uint64(step);
    auto status = BCryptHash(BCRYPT_HMAC_SHA1_ALG_HANDLE, (PUCHAR)key.data(), ULONG(key.size()), (PUCHAR)&be,
                             8, hash, 20);
    SecureZeroMemory(key.data(), key.size());
    require(!status, "无法生成动态口令");
    uint32_t n;
    memcpy(&n, hash + (hash[19] & 15), 4);
    return to_string(1000000 + (ntohl(n) & 0x7fffffff) % 1000000).substr(1);
}
// Keep the last window for the whole switch-on cycle, including retries.
// Reserve it on disk before submitting, and never persist the code itself.
std::optional<string> Profile::reserveCode(uint64_t now, std::optional<uint64_t> &previous) const {
    if (!freshWindow(now, previous))
        return {};
    SettingsTransaction update;
    auto settings = update.open(key());
    auto stored = parseCounter(settings.read(L"counter", RRF_RT_REG_SZ | RRF_RT_REG_DWORD));
    if (!freshWindow(now, stored))
        return {};
    auto step = now / 30;
    auto code = otp(seed, step);
    if ((previous && otp(seed, *previous) == code) ||
        (stored && stored != previous && otp(seed, *stored) == code))
        return {};
    settings.write(L"counter", to_string(step));
    update.commit();
    previous = step;
    return code;
}
string quoteField(string s) {
    string out = "\"";
    for (char c : s) {
        if (c == '\\' || c == '"')
            out += '\\';
        out += c;
    }
    return out + '"';
}
void Profile::validate() const {
    validateCredentials();
    if (dynamic) {
        require(!certOnly, "仅使用客户端证书时不能启用动态验证码");
        require(!seed.empty(), "请输入 TOTP 密钥");
        otp(seed, 0);
    }
    if (!dns.empty())
        require(parseRoute("route " + dns) && ipv4(dns) && !domainsOf(domains).empty(),
                "请填写分流 DNS IPv4 地址和域名");
    domainsOf(domains);
    if (bypass)
        proxyDomainsOf(bypassDomains);
    HealthTarget::parse(probe);
}
static string readFile(const fs::path &path, size_t limit) {
    require(fs::is_regular_file(path) && fs::file_size(path) <= limit, "配置或证书不存在或过大");
    std::ifstream in(path, std::ios::binary);
    string b(size_t(fs::file_size(path)), 0);
    require(!b.empty() && b.size() <= limit && bool(in.read(b.data(), b.size())), "无法读取配置或证书");
    return b;
}
static string attachment(const fs::path &source, const string &key, const string &line) {
    static const std::regex syntax(
        R"re(^\S+\s+(?:"([^"]+)"|'([^']+)'|([^\s"']+))(?:\s+([01]))?(?:\s+[#;].*)?$)re");
    std::smatch m;
    require(line.size() < 2048 && std::regex_match(line, m, syntax), "附件路径无效");
    auto rel = fs::path(wide(m[1].str() + m[2].str() + m[3].str()));
    require(!rel.has_root_path() && !has(text(rel.wstring()), ":") && (!m[4].matched || key == "tls-auth"),
            "仅允许配置目录内的附件");
    auto path = source.parent_path();
    for (const auto &part : rel) {
        require(part != "..", "附件路径越界");
        path /= part;
        require(!(GetFileAttributesW(path.c_str()) & FILE_ATTRIBUTE_REPARSE_POINT), "附件不存在或为链接");
    }
    auto b = readFile(path, 4194304);
    if (key == "pkcs12") {
        auto extension = lower(text(path.extension().wstring()));
        require(b[0] == '0' && (extension == ".p12" || extension == ".pfx"), "无效的 PKCS#12");
        auto enc = base64(b);
        b.clear();
        for (size_t i = 0; i < enc.size(); i += 64)
            b += enc.substr(i, 64) + "\n";
    } else {
        require(!has(b, "<") && b.find('\0') == string::npos, "附件内容无效");
        require(has(b, key == "key"              ? "PRIVATE KEY"
                       : key.starts_with("tls-") ? "OpenVPN"
                                                 : "CERTIFICATE"),
                "证书或私钥格式无效");
    }
    return "<" + key + ">\n" + b + "\n</" + key + ">\n" +
           (m[4].matched ? "key-direction " + m[4].str() + "\n" : "");
}
string Profile::config(bool importing, string raw) const {
    if (raw.empty()) {
        if (!importing)
            require(managed(*this), "请重新导入线路");
        raw = readFile(file, 16 * 1024 * 1024);
    }
    wide(raw); // Validate UTF-8 before interpreting paths or options.
    ReadAttachment read;
    if (importing)
        read = [this](const string &key, const string &line) { return attachment(file, key, line); };
    auto use = importing ? ConfigUse::importProfile : dns.empty() ? ConfigUse::connect : ConfigUse::customDns;
    auto parsed = parseConfig(std::move(raw), read, use);
    if (importing)
        return std::move(parsed.content);
    auto &out = parsed.content;
    const auto &legacy = parsed.cipher;
    validate();
    require(!certOnly || !parsed.login, "该线路需要账号登录");
    if (!certOnly) {
        require(!needsLogin(), "请先填写登录凭据");
        if (!parsed.login)
            out += "auth-user-pass\n";
    }
    if (!parsed.negotiated &&
        (legacy == "AES-128-CBC" || legacy == "AES-192-CBC" || legacy == "AES-256-CBC")) {
        out += "data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305:" + legacy + "\n";
        if (!parsed.fallback)
            out += "data-ciphers-fallback " + legacy + "\n";
    }
    out += heartbeatDefaults(parsed.ping, parsed.timer);
    if (automatic)
        out += supervisedOptions;
    if (!dns.empty())
        out +=
            "pull-filter ignore \"dhcp-option DNS\"\npull-filter ignore \"dhcp-option DOMAIN\"\npull-filter "
            "ignore \"dns \"\npull-filter ignore \"block-outside-dns\"\ndns server -1 address " +
            dns + "\ndns server -1 resolve-domains " + join(domainsOf(domains), ' ') + "\n";
    return "pull-filter ignore \"redirect-gateway\"\npull-filter ignore \"redirect-private\"\n" + out +
           "script-security 1\nauth-nocache\nauth-retry none\nverb 3\n";
}
