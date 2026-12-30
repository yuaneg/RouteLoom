#include "reconnect.h"
#include "importer.h"

Cause classify(const string &line) {
    // Servers may prefix a cipher negotiation error with AUTH_FAILED.
    if (has(line, "Data channel cipher negotiation failed") || has(line, "no shared cipher"))
        return Cause::config;
    if (line.starts_with(">PASSWORD:Verification Failed: 'Private Key'"))
        return Cause::privateKey;
    if (has(line, "AUTH_FAILED") || has(line, "auth-failure") ||
        line.starts_with(">PASSWORD:Verification Failed"))
        return Cause::auth;
    for (auto e : {
             "VERIFY ERROR",
             "VERIFY X509NAME ERROR",
             "VERIFY KU ERROR",
             "VERIFY EKU ERROR",
             "certificate verify failed",
             "Options error",
             "Cannot load",
             "AUTH: Received control message: AUTH_PENDING_FAILED",
             "TLS Error: TLS handshake failed due to certificate",
         })
        if (has(line, e))
            return Cause::config;
    for (auto e : {
             "Connection reset",
             "Cannot assign requested address",
             "Can't assign requested address",
             "Network dropped connection",
             "TCP: connect to",
             "Connection refused",
             "Connection timed out",
             "Network is unreachable",
             "No route to host",
             "Network is down",
             "RESOLVE: Cannot resolve host address",
             "Inactivity timeout (--ping-restart)",
             "TLS Error: TLS key negotiation failed to occur within",
             "[soft,ping-restart]",
             "[soft,connection-reset]",
             "[soft,connection_timeout]",
             "[soft,connection-failed]",
             "[soft,network-unreachable]",
             "Broken pipe",
             "Operation timed out",
             "Host is down",
         })
        if (has(line, e))
            return Cause::network;
    return Cause::unknown;
}
// Render only known states. Never forward raw management messages, which
// may contain credentials, private domains or server-supplied text, to XAML.
string connectionStage(const string &line) {
    if (line.starts_with(">STATE:")) {
        auto stage = at(split(line, ','), 1);
        if (stage == "RESOLVE")
            return "正在解析 VPN 服务器域名";
        if (stage == "TCP_CONNECT")
            return "正在连接 VPN 服务器";
        if (stage == "WAIT")
            return "正在等待 VPN 服务器响应";
        if (stage == "AUTH")
            return "正在验证服务器与登录凭据";
        if (stage == "GET_CONFIG")
            return "正在获取线路配置";
        if (stage == "ASSIGN_IP")
            return "正在配置虚拟网卡";
        if (stage == "ADD_ROUTES")
            return "正在设置分流路由";
    }
    if (line.starts_with(">LOG:")) {
        if (has(line, "RESOLVE: Cannot resolve host address"))
            return "VPN 服务器域名解析失败，正在重试";
        if (has(line, "Connection refused"))
            return "服务器拒绝连接，正在重试";
        if (has(line, "Connection timed out"))
            return "服务器连接超时，正在重试";
        if (has(line, "TCP connection established"))
            return "已连接服务器，正在建立安全通道";
        if (has(line, "Peer Connection Initiated"))
            return "已通过握手，正在获取线路配置";
        if (has(line, "PUSH_REPLY,"))
            return "已收到配置，正在设置虚拟网卡";
        if (has(line, "SIGUSR1[soft,"))
            return "连接中断，正在重试";
    }
    return {};
}

// Select one eligible remote per supervised attempt, preserving the exact
// directive and its protocol. OpenVPN still handles static challenges.
string selectRemote(const string &config, size_t attempt, size_t randomOffset) {
    auto lines = split(config, '\n');
    vector<bool> omit(lines.size());
    struct Remote {
        size_t line;
        string protocol;
    };
    vector<Remote> remotes;
    string protocol = "udp", force;
    ConfigDirectives options;
    bool random = false;
    for (size_t i = 0; i < lines.size(); ++i) {
        auto line = options.read(lines[i]);
        if (line.empty())
            continue;
        auto words = split(line);
        auto key = at(words, 0);
        if (key == "proto")
            protocol = at(words, 1);
        else if (key == "remote") {
            auto proto = at(words, 3);
            if (proto.starts_with('#') || proto.starts_with(';'))
                proto.clear();
            remotes.push_back({i, std::move(proto)});
        } else if (key == "remote-random") {
            random = true;
            omit[i] = true;
        } else if (key == "proto-force") {
            force = at(words, 1);
            omit[i] = true;
        }
    }
    vector<size_t> eligible;
    for (const auto &remote : remotes) {
        const auto &proto = remote.protocol.empty() ? protocol : remote.protocol;
        if (proto.starts_with(force))
            eligible.push_back(remote.line);
    }
    require(!eligible.empty(), "没有匹配的 remote 地址");
    auto selected = eligible[(attempt + (random ? randomOffset : 0)) % eligible.size()];
    for (const auto &remote : remotes)
        if (selected != remote.line)
            omit[remote.line] = true;
    string result;
    result.reserve(config.size());
    for (size_t i = 0; i < lines.size(); ++i)
        if (!omit[i])
            result += lines[i] + '\n';
    return result;
}
