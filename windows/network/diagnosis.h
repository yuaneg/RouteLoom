#pragma once
#include "dns_line.h"

// Diagnostic input is passed to the system resolver verbatim, including
// an absolute trailing dot. Private DNS suffix rules are stricter.
inline string diagnosisHost(const string &value) {
    auto host = trimField(value);
    require(!host.empty() && host.size() <= 254 &&
                host.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-") ==
                    string::npos,
            "请输入域名或 IPv4 地址，无需协议和端口。");
    return host;
}

struct LineNetwork {
    string name;
    DnsLine network;
};
struct Destination {
    Ip address;
    int index;
};
inline string interfaceName(int index) {
    return index ? "接口 " + to_string(index) : "未找到路由";
}
inline string prefixText(Prefix route) {
    return ipText(route.base) + (route.length == 32 ? "" : "/" + to_string(route.length));
}

inline string diagnosisReport(const string &host, const vector<Destination> &destinations,
                              const vector<LineNetwork> &lines) {
    Strings reports, resolvers;
    for (auto [ip, index] : destinations) {
        string report = ipText(ip) + "  →  " + interfaceName(index);
        bool matched = false;
        for (const auto &[name, net] : lines) {
            if (auto route = longestMatch(net.routes, ip)) {
                matched = true;
                report += "\n" + name + " · " + prefixText(*route) + " → " + interfaceName(net.index) +
                          (index && net.index == index ? " · 出口匹配" : " · 出口不符");
            }
        }
        if (!matched)
            report += "\n没有匹配的业务路由";
        reports.push_back(std::move(report));
    }
    if (reports.empty())
        return "系统解析器没有返回 IPv4 地址。请检查域名和线路 DNS 配置。";
    auto suffix = lower(host);
    suffix.erase(0, suffix.find_first_not_of('.'));
    while (suffix.ends_with('.'))
        suffix.pop_back();
    for (const auto &[name, net] : lines) {
        if (net.servers.empty() || (!net.full && !net.scope(suffix)))
            continue;
        Strings servers;
        for (auto ip : net.servers)
            servers.push_back(ipText(ip));
        resolvers.push_back(name + " · " + join(servers, ','));
    }
    string result;
    for (const auto &report : reports)
        result += report + "\n\n";
    if (!resolvers.empty())
        result += "匹配的 DNS 配置（实际应答来源可能不同）\n" + join(resolvers, '\n') + "\n\n";
    return result + "结果反映系统选路。代理或应用自带 DNS 可能使用其他出口。";
}
