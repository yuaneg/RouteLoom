#pragma once
#include "common.h"

// Scan a validated OpenVPN configuration. Keep inline certificates and
// keys intact when selecting a server or rebuilding the route directives.
class ConfigDirectives {
    string end;

  public:
    string read(const string &raw);
};

bool requiresAccount(const string &config);
using ReadAttachment = std::function<string(const string &key, const string &line)>;
struct ParsedConfig {
    string content, cipher;
    bool login = false, ping = false, timer = false, negotiated = false, fallback = false;
};
enum class ConfigUse { importProfile, connect, customDns };
ParsedConfig parseConfig(string raw, const ReadAttachment &read = {},
                         ConfigUse use = ConfigUse::importProfile);
