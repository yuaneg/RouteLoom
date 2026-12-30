#include "dns_line.h"
#include <regex>

// Match Swift's whitespace handling for pasted network settings. This
// applies to form fields only, never to passwords or raw OpenVPN options.
static string normalizeNetworkInput(const string &value) {
    static const std::regex spaces(
        R"([\x09-\x0D]|\xC2[\x85\xA0]|\xE1\x9A\x80|\xE2\x80[\x80-\x8A\xA8\xA9\xAF]|\xE2\x81\x9F|\xE3\x80\x80)");
    return trim(std::regex_replace(value, spaces, " "));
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
    value = normalizeNetworkInput(value);
    for (auto i = value.find("，"); i != string::npos; i = value.find("，", i + 1))
        value.replace(i, string("，").size(), ",");
    std::replace(value.begin(), value.end(), ',', ' ');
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

void DnsLine::observe(string option) {
    for (auto &ch : option)
        if (ch == '\t' || ch == '\r' || ch == '\n' || ch == '\f')
            ch = ' ';
    auto v = split(option);
    auto kind = at(v, 1);
    size_t first = 2;
    if (at(v, 0) == "dns") {
        if (kind == "server") {
            auto field = at(v, 3);
            if (field != "address" && field != "resolve-domains")
                return;
            kind = field == "address" ? "DNS" : "DOMAIN";
            first = 4;
        } else if (kind == "search-domains")
            kind = "DOMAIN";
        else
            return;
    } else if (at(v, 0) != "dhcp-option")
        return;
    if (kind == "DNSMODE") {
        if (v.size() == 3)
            full = lower(v[2]) == "full";
        return;
    }
    for (size_t i = first; i < v.size(); i++) {
        if (kind == "DNS") {
            auto r = parseRoute("route " + v[i]);
            if (r && r->length == 32 && servers.size() < 3 &&
                std::find(servers.begin(), servers.end(), r->base) == servers.end())
                servers.push_back(r->base);
        } else if (kind == "DOMAIN" || kind == "DOMAIN-SEARCH" || kind == "ADAPTER_DOMAIN_SUFFIX") {
            // A pushed search suffix can be a single label. Only user-entered
            // rules and automatic proxy exceptions require a full domain.
            auto d = lower(v[i]);
            while (d.ends_with('.'))
                d.pop_back();
            if (domains.size() < 16 && validDomain(d) &&
                std::find(domains.begin(), domains.end(), d) == domains.end())
                domains.push_back(std::move(d));
        }
    }
}

// Reserve private suffixes while OpenVPN is starting, but do not claim
// answers or offer a server before its interface and routes are ready.
DnsLine DnsLine::pending() const {
    DnsLine line;
    line.id = id;
    line.order = order;
    line.only = only;
    return line;
}

DnsLine DnsLine::reachable(const vector<Prefix> &effective, Ip gateway) const {
    auto line = *this;
    line.routes = effective;
    // A reachable address alone does not grant the resolver a query scope.
    if (!full && only.empty() && domains.empty())
        line.servers.clear();
    std::erase_if(line.servers, [&](Ip ip) {
        return ip != gateway &&
               std::none_of(effective.begin(), effective.end(), [&](Prefix r) { return r.contains(ip); });
    });
    // Retain user pins even without a usable upstream: never leak their requests.
    if (line.servers.empty()) {
        line.domains.clear();
        line.full = false;
    }
    return line;
}
int DnsLine::scope(const string &name) const {
    int score = 0;
    auto check = [&](auto &list, int priority) {
        for (auto &d : list)
            if (name == d || name.ends_with("." + d))
                score = std::max(score, priority + int(d.size()));
    };
    check(only, 256);
    check(domains, 0);
    return score;
}

std::pair<int, string> routeOwner(const std::map<string, DnsLine> &lines, Ip ip) {
    int length = 0;
    uint64_t order = UINT64_MAX;
    string owner;
    for (auto &[id, line] : lines)
        for (auto net : line.routes)
            if (net.contains(ip) && (net.length > length || (net.length == length && line.order < order))) {
                length = net.length;
                order = line.order;
                owner = id;
            }
    return {length, owner};
}

string selectOwner(const std::map<string, DnsLine> &lines, const string &name) {
    string owner;
    int longest = 0;
    for (auto &[id, line] : lines) {
        int n = line.scope(name);
        if (n > longest || (n > 0 && n == longest && line.order < lines.at(owner).order)) {
            longest = n;
            owner = id;
        }
    }
    return owner;
}

void DnsLine::addRoute(Prefix route) {
    // Keep specific grants until the manager has compared the other lines.
    // A nested route can still win a range that its parent would lose.
    if (std::find(routes.begin(), routes.end(), route) == routes.end())
        routes.push_back(route);
}
void DnsLine::extendRoutes(Ip gateway) {
    if (!full && only.empty() && domains.empty())
        return;
    for (Ip server : servers) {
        if (server == local || server == gateway ||
            std::any_of(routes.begin(), routes.end(), [&](auto r) { return r.contains(server); }))
            continue;
        if (auto host = parseRoute("route " + ipText(server)))
            addRoute(*host);
    }
}
