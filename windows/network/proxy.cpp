#include "proxy.h"

ProxyOverrides ProxyOverrides::reconcile(const Strings &wanted, bool enabled) const {
    auto existing = split(value.value_or(""), ';');
    if (value && value->ends_with(';'))
        existing.emplace_back();
    auto previous = split(added, ';');
    std::multiset<string> pending(previous.begin(), previous.end());
    // Entries were appended. Prefer removing the last matching copy so a
    // duplicate inserted by the user keeps its original position.
    std::reverse(existing.begin(), existing.end());
    std::erase_if(existing, [&](const string &entry) {
        auto it = pending.find(entry);
        if (it == pending.end())
            return false;
        pending.erase(it);
        return true;
    });
    std::reverse(existing.begin(), existing.end());
    std::set<string> present;
    for (const auto &s : existing)
        present.insert(lower(trim(s)));
    Strings owned;
    if (enabled)
        for (const auto &rule : wanted)
            if (!rule.empty() && present.insert(lower(rule)).second) {
                existing.push_back(rule);
                owned.push_back(rule);
            }
    if (added.empty() && owned.empty())
        return *this;
    bool original = added.empty() ? value.has_value() : existed;
    ProxyOverrides result;
    if (!existing.empty() || original) {
        result.value.emplace();
        for (size_t i = 0; i < existing.size(); ++i) {
            if (i)
                *result.value += ';';
            *result.value += existing[i];
        }
    }
    result.added = join(owned, ';');
    result.existed = !owned.empty() && original;
    return result;
}

Strings bypassRules(bool enabled, const string &domains, const Strings &pushed,
                    const vector<Prefix> &routes) {
    if (!enabled)
        return {};
    auto custom = proxyDomainsOf(domains);
    if (custom.empty())
        custom.push_back("*.300.cn");
    std::set<string> rules;
    auto add = [&](const string &domain) {
        if (domain.starts_with("*.")) {
            if (validSuffix(domain.substr(2)))
                rules.insert(domain);
        } else if (validSuffix(domain)) {
            rules.insert(domain);
            rules.insert("*." + domain);
        }
    };
    for (const auto &domain : custom)
        add(domain);
    // A DNS-only suffix scopes resolver selection. It does not opt browser
    // traffic out of the system proxy.
    for (const auto &domain : pushed)
        add(domain);
    // WinINet accepts octet wildcards rather than CIDR. Split a /20 into
    // sixteen /24s, for example, without including any adjacent network.
    for (auto prefix : routes) {
        if (prefix.length < 1 || prefix.length > 32)
            continue;
        int width = (prefix.length + 7) / 8 * 8;
        unsigned count = 1u << (width - prefix.length);
        for (unsigned n = 0; n < count; ++n) {
            auto parts = split(ipText(prefix.base | (n << (32 - width))), '.');
            for (int i = width / 8; i < 4; i++)
                parts[i] = "*";
            rules.insert(join(parts, '.'));
        }
    }
    return {rules.begin(), rules.end()};
}
