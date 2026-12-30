#include "importer.h"

string ConfigDirectives::read(const string &raw) {
    auto line = trim(raw);
    if (!end.empty()) {
        if (line == end)
            end.clear();
        return {};
    }
    if (line.empty() || line[0] == '#' || line[0] == ';')
        return {};
    if (line.starts_with('<') && line.ends_with('>')) {
        end = "</" + line.substr(1);
        return {};
    }
    std::replace(line.begin(), line.end(), '\t', ' ');
    return line;
}

bool requiresAccount(const string &config) {
    ConfigDirectives options;
    for (const auto &raw : split(config, '\n')) {
        auto line = options.read(raw);
        auto key = line.substr(0, line.find(' '));
        if (key == "auth-user-pass" || key == "static-challenge")
            return true;
    }
    return false;
}

// Mirrors Importer.arguments for proxy and challenge options. Keep path
// parsing separate because Windows also uses backslashes as separators.
static Strings arguments(const string &line) {
    Strings fields;
    string token;
    char quote = 0;
    bool escaped = false;
    for (char c : line) {
        if (escaped) {
            token += c;
            escaped = false;
        } else if (c == '\\' && quote != '\'')
            escaped = true;
        else if (quote) {
            if (quote == c)
                quote = 0;
            else
                token += c;
        } else if (c == '"' || c == '\'')
            quote = c;
        else if (c == ' ' || c == '\t') {
            if (!token.empty()) {
                fields.push_back(std::move(token));
                token.clear();
            }
        } else if ((c == '#' || c == ';') && token.empty())
            break;
        else
            token += c;
    }
    require(!escaped && !quote, "配置项的引号或转义不完整");
    if (!token.empty())
        fields.push_back(std::move(token));
    return fields;
}

static string proxyOption(const string &line) {
    const string invalid = "代理仅支持主机和端口，不支持凭据文件";
    require(line.size() < 512, invalid);
    auto args = arguments(line);
    require(args.size() == 3 && (args[0] == "http-proxy" || args[0] == "socks-proxy") &&
                args[1].find_first_not_of(
                    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._:-") == string::npos,
            invalid);
    auto &number = args[2];
    uint16_t port = 0;
    auto end = number.data() + number.size();
    auto [ptr, error] = std::from_chars(number.data() + number.starts_with('+'), end, port);
    require(error == std::errc{} && ptr == end && port, invalid);
    return args[0] + " " + args[1] + " " + to_string(port);
}

ParsedConfig parseConfig(string raw, const ReadAttachment &read, ConfigUse use) {
    require(raw.size() <= 16 * 1024 * 1024 && raw.find('\0') == string::npos, "配置过大或内容无效");
    if (raw.starts_with("\xef\xbb\xbf"))
        raw.erase(0, 3);
    const bool importing = use == ConfigUse::importProfile;
    auto lines = split(raw, '\n');
    // Incoming profiles use pushed routes and DNS. Keep legacy copies and
    // Windows profiles that explicitly disable pulling or restrict DNS intact.
    bool localPolicy = !importing;
    if (importing && (has(raw, "route-nopull") || has(raw, "block-outside-dns"))) {
        ConfigDirectives options;
        for (auto &line : lines) {
            auto option = options.read(line);
            auto key = option.substr(0, option.find(' '));
            if (key == "route-nopull" || key == "block-outside-dns") {
                localPolicy = true;
                break;
            }
        }
    }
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
    ParsedConfig result;
    auto &out = result.content;
    string end;
    std::set<string> attachments;
    bool remote = false, dev = false, challenge = false;
    for (auto &line : lines) {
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
        else if (read && k != "peer-fingerprint" && contains(blocks, k)) {
            require(attachments.insert(k).second, "重复的文件引用 " + k);
            out += read(k, line);
            require(out.size() <= 16777216, "附件过大");
            continue;
        } else if (k == "http-proxy" || k == "socks-proxy")
            line = proxyOption(line);
        else if (k == "askpass" && importing && arguments(line).size() > 1)
            throw std::runtime_error(
                "不支持私钥密码文件，请移除 askpass 的文件路径，在高级设置中填写私钥密码");
        else if (k == "auth-user-pass" || k == "askpass")
            line = k;
        else if (!localPolicy && (k == "route" || k == "dhcp-option" || k == "register-dns"))
            continue;
        else if ((!importing && (k == "auth-retry" || k == "verb" || k == "mute")) || k == "setenv" ||
                 k == "setenv-safe" || k == "redirect-gateway" || k == "redirect-private" ||
                 k == "route-ipv6")
            continue;
        else
            require(contains(allowed, k) && !line.ends_with('\\'), "不支持的配置项 " + k.substr(0, 48));
        if (k == "dev") {
            require(arg == "tun" || arg == "tap", "请选择 tun 或 tap");
            dev = true;
        }
        if (k == "cipher")
            result.cipher = arg;
        remote |= k == "remote";
        if (k == "auth-user-pass")
            result.login = true;
        else if (k == "static-challenge") {
            auto args = arguments(line);
            require(!challenge && args.size() == 3 && (args[2] == "0" || args[2] == "1"), "静态挑战格式错误");
            challenge = true;
        } else if (k == "remote")
            require(arguments(line).size() >= 2, "请填写 VPN 服务器地址");
        result.negotiated |= k == "data-ciphers";
        result.fallback |= k == "data-ciphers-fallback";
        result.ping |= k == "ping" || k == "keepalive";
        result.timer |= k == "ping-restart" || k == "ping-exit" || k == "keepalive";
        if (use == ConfigUse::customDns && (k == "dns" || k == "dhcp-option" || k == "block-outside-dns"))
            continue;
        out += line + '\n';
    }
    require(end.empty() && remote && dev && out.size() <= 16777216, "请检查 remote、dev、内嵌证书和配置大小");
    require(!challenge || result.login, "静态挑战需要 auth-user-pass");
    return result;
}
