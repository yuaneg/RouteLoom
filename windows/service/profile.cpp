#include "profile.h"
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
    string encrypted;
    if (remember) {
        JsonArray arr;
        for (auto *s : {&password, &seed, &keyPassword})
            arr.Append(JsonValue::CreateStringValue(wide(*s)));
        encrypted = protect(text(arr.Stringify()), true);
        require(!encrypted.empty(), "无法加密凭据");
    }
    fs::path next = file;
    if (!replacement.empty()) {
        next = storage() / (id + "-" + randomId().substr(0, 6) + ".ovpn");
        storeFile(next, replacement);
    } else
        require(managed(*this), "配置副本无效");
    try {
        if (position && file.empty())
            writeKey(path, L"position", to_string(position));
        for (auto &[k, m] : fields)
            writeKey(path, k, this->*m);
        for (auto &[k, m] : flags)
            writeKey(path, k, this->*m ? "true" : "false");
        if (remember)
            writeKey(path, L"vault", encrypted, REG_BINARY);
        else
            eraseKey(path, L"vault");
        writeKey(path, L"file", text(next.wstring()));
    } catch (...) {
        if (next != file)
            DeleteFileW(next.c_str());
        throw;
    }
    if (next != file && managed(*this))
        DeleteFileW(file.c_str());
    file = next;
}
void Profile::remove() const {
    auto path = key();
    if (managed(*this))
        require(DeleteFileW(file.c_str()), "无法删除配置副本");
    require(!RegDeleteTreeW(HKEY_CURRENT_USER, path.c_str()), "无法移除线路");
}
vector<Profile> Profile::load() {
    vector<Profile> result;
    HKEY h = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, (settings + L"\\profiles").c_str(), 0, KEY_READ, &h))
        return {};
    wchar_t name[256];
    for (DWORD i = 0; !RegEnumKeyW(h, i, name, 256); i++) {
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
                    p.password = text(a.GetStringAt(0));
                    p.seed = text(a.GetStringAt(1));
                    p.keyPassword = text(a.GetStringAt(2));
                    p.remember = true;
                }
            } catch (...) {
            }
        result.push_back(std::move(p));
    }
    RegCloseKey(h);
    std::stable_sort(result.begin(), result.end(),
                     [](auto &a, auto &b) { return a.position < b.position; });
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
string quoteField(string s) {
    string out = "\"";
    for (char c : s) {
        if (c == '\\' || c == '"')
            out += '\\';
        out += c;
    }
    return out + '"';
}
bool validDomain(const string &domain) {
    if (domain.empty() || domain.size() > 253 || domain.ends_with('.'))
        return false;
    static const std::regex label("[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?");
    for (auto &part : split(domain, '.'))
        if (!std::regex_match(part, label))
            return false;
    return true;
}
bool validSuffix(const string &host) {
    auto dot = host.rfind('.');
    return dot != string::npos && validDomain(host) &&
           host.find_first_of("abcdefghijklmnopqrstuvwxyz", dot + 1) != string::npos;
}
static Strings domainList(string value, bool proxy) {
    for (auto i = value.find("，"); i != string::npos; i = value.find("，", i + 1))
        value.replace(i, string("，").size(), ",");
    for (auto &c : value)
        if (c == ',' || c == '\t' || c == '\n' || c == '\r')
            c = ' ';
    Strings out;
    for (auto d : split(lower(value))) {
        if (d.ends_with('.'))
            d.pop_back();
        auto host = proxy && d.starts_with("*.") ? d.substr(2) : d;
        require(validSuffix(host), proxy ? "请填写完整的代理绕过域名，如 corp.example 或 *.corp.example"
                                         : "请填写完整的专用域名，如 corp.example，无需添加 *.");
        if (std::find(out.begin(), out.end(), d) == out.end())
            out.push_back(d);
    }
    require(out.size() <= (proxy ? 32 : 16), proxy ? "最多设置 32 个绕过域名" : "最多设置 16 个专用域名");
    return out;
}
Strings domainsOf(string value) { return domainList(std::move(value), false); }
Strings proxyDomainsOf(string value) { return domainList(std::move(value), true); }
void Profile::retainCredentials(const Profile &old, bool changedFile) {
    if (!changedFile && keyPassword.empty())
        keyPassword = old.keyPassword;
    if (certOnly) {
        user.clear();
        password.clear();
        seed.clear();
        dynamic = false;
        return;
    }
    if (!changedFile && !old.certOnly && user == old.user && dynamic == old.dynamic) {
        if (password.empty())
            password = old.password;
        if (dynamic && seed.empty())
            seed = old.seed;
    }
    if (!dynamic)
        seed.clear();
    require(!user.empty() && (dynamic ? !seed.empty() : !password.empty()),
            dynamic ? "请填写用户名和 TOTP 密钥" : "请填写用户名和密码");
    if (dynamic)
        require(seed.find_last_not_of('=') != string::npos && seed.find_last_not_of('=') >= 7,
                "请输入有效的 Base32 密钥");
}
void Profile::validate() const {
    for (auto &s : {user, password, keyPassword, seed})
        require(s.size() <= 240 && s.find_first_of("\r\n\0", 0, 3) == string::npos, "凭据过长或含无效字符");
    if (!seed.empty())
        otp(seed, 0);
    if (dynamic)
        require(!seed.empty(), "请输入 TOTP 密钥");
    if (!dns.empty())
        require(parseRoute("route " + dns) && ipv4(dns) && !domainsOf(domains).empty(),
                "请填写分流 DNS IPv4 地址和域名");
    domainsOf(domains);
    if (bypass)
        proxyDomainsOf(bypassDomains);
    if (!probe.empty()) {
        auto pair = split(probe, ':');
        require(pair.size() == 2 && privateAddress(ipv4(pair[0])) &&
                    std::regex_match(pair[1], std::regex("[0-9]{1,5}")) && std::stoi(pair[1]) > 0 &&
                    std::stoi(pair[1]) <= 65535,
                "请输入内网 IPv4:端口");
    }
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
    for (auto &part : rel) {
        require(part != "..", "附件路径越界");
        path /= part;
        require(!(GetFileAttributesW(path.c_str()) & FILE_ATTRIBUTE_REPARSE_POINT), "附件不存在或为链接");
    }
    auto b = readFile(path, 4194304);
    if (key == "pkcs12") {
        require(b[0] == '0' && (path.extension() == ".p12" || path.extension() == ".pfx"), "无效的 PKCS#12");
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
    require(raw.size() <= 16 * 1024 * 1024 && raw.find('\0') == string::npos, "配置过大或内容无效");
    wide(raw);
    if (raw.starts_with("\xef\xbb\xbf"))
        raw.erase(0, 3);
    static const auto allowed = split(
        "client tls-client pull dev proto remote port rport nobind "
        "resolv-retry connect-retry connect-retry-max connect-timeout remote-random remote-random-hostname "
        "persist-key persist-tun float auth auth-nocache auth-user-pass static-challenge remote-cert-tls "
        "verify-x509-name peer-fingerprint key-direction cipher data-ciphers data-ciphers-fallback "
        "tls-version-min tls-version-max tls-cipher tls-ciphersuites tls-cert-profile reneg-sec route "
        "route-metric route-delay redirect-gateway redirect-private route-ipv6 dhcp-option dns ping "
        "ping-restart ping-exit keepalive "
        "tun-mtu mssfix explicit-exit-notify sndbuf rcvbuf fast-io verb mute allow-compression "
        "compress comp-lzo auth-retry disable-dco windows-driver register-dns block-outside-dns "
        "pull-filter route-nopull proto-force setenv setenv-safe remote-cert-ku remote-cert-eku topology "
        "tun-mtu-extra fragment ifconfig route-gateway tls-timeout hand-window replay-window "
        "server-poll-timeout mute-replay-warnings");
    static const auto blocks =
        split("ca cert key tls-auth tls-crypt tls-crypt-v2 pkcs12 extra-certs peer-fingerprint");
    string out, end, legacy;
    bool remote = false, dev = false, auth = false, ping = false, timer = false, neg = false,
         fallback = false;
    for (auto line : split(raw, '\n')) {
        line = trim(line);
        require(line.size() < 65536 && line.find('\r') == string::npos, "配置行无效");
        if (!end.empty()) {
            require(!line.starts_with('<') || line == end, "证书块格式错误");
            out += line + '\n';
            if (line == end)
                end.clear();
            continue;
        }
        if (line.empty() || line[0] == '#' || line[0] == ';')
            continue;
        auto words = line;
        std::replace(words.begin(), words.end(), '\t', ' ');
        auto v = split(words);
        auto k = at(v, 0), arg = at(v, 1);
        auto contains = [](const Strings &set, const string &s) {
            return std::find(set.begin(), set.end(), s) != set.end();
        };
        if (line.starts_with('<') && line.ends_with('>') && contains(blocks, line.substr(1, line.size() - 2)))
            end = "</" + line.substr(1);
        else if (importing && k != "peer-fingerprint" && contains(blocks, k)) {
            out += attachment(file, k, line);
            require(out.size() <= 16777216, "附件过大");
            continue;
        } else if (k == "http-proxy" || k == "socks-proxy")
            require(
                line.size() < 512 &&
                    std::regex_match(line, std::regex(R"((http|socks)-proxy\s+[a-zA-Z0-9._:-]+\s+\d{1,5})")),
                "代理仅支持主机和端口");
        else if (k == "auth-user-pass" || k == "askpass")
            line = k;
        else if (k == "auth-retry" || k == "verb" || k == "mute" || k == "setenv" || k == "setenv-safe" ||
                 k == "redirect-gateway" || k == "redirect-private" || k == "route-ipv6")
            continue;
        else
            require(contains(allowed, k) && !line.ends_with('\\'), "不支持的配置项 " + k.substr(0, 48));
        if (k == "dev") {
            require(arg == "tun" || arg == "tap", "请选择 tun 或 tap");
            dev = true;
        }
        if (k == "cipher")
            legacy = arg;
        remote |= k == "remote";
        auth |= k == "auth-user-pass" || k == "static-challenge";
        neg |= k == "data-ciphers";
        fallback |= k == "data-ciphers-fallback";
        ping |= k == "ping" || k == "keepalive";
        timer |= k == "ping-restart" || k == "ping-exit" || k == "keepalive";
        if (!importing && !dns.empty() && (k == "dns" || k == "dhcp-option" || k == "block-outside-dns"))
            continue;
        out += line + '\n';
    }
    require(end.empty() && remote && dev && out.size() <= 16777216, "请检查 remote、dev、内嵌证书和配置大小");
    if (importing)
        return out;
    validate();
    require(!certOnly || !auth, "该线路需要账号登录");
    if (!certOnly) {
        require(!user.empty() && (!password.empty() || !seed.empty()), "请先填写登录凭据");
        if (!auth)
            out += "auth-user-pass\n";
    }
    if (!neg && (legacy == "AES-128-CBC" || legacy == "AES-192-CBC" || legacy == "AES-256-CBC")) {
        out += "data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305:" + legacy + "\n";
        if (!fallback)
            out += "data-ciphers-fallback " + legacy + "\n";
    }
    if (!ping)
        out += "ping 10\n";
    if (!timer)
        out += "ping-restart 90\n";
    if (!dns.empty())
        out +=
            "pull-filter ignore \"dhcp-option DNS\"\npull-filter ignore \"dhcp-option DOMAIN\"\npull-filter "
            "ignore \"dns \"\npull-filter ignore \"block-outside-dns\"\ndns server -1 address " +
            dns + "\ndns server -1 resolve-domains " + join(domainsOf(domains), ' ') + "\n";
    return "pull-filter ignore \"redirect-gateway\"\npull-filter ignore \"redirect-private\"\n" + out +
           "script-security 1\nauth-nocache\nauth-retry none\nverb 3\n";
}
