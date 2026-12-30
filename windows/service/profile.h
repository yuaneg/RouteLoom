#pragma once
#include <filesystem>
#include "service/reconnect.h"
#include "network/dns_line.h"

struct Profile {
    string id, name, user, password, seed, keyPassword, dns, domains, probe, bypassDomains;
    std::filesystem::path file;
    // Saved list position. Legacy profiles keep their previous display order.
    uint64_t position = 0;
    bool bypass = true, dynamic = false, certOnly = false, automatic = true, repair = true, remember = false;
    bool vaultUnavailable = false;
    wstring key() const;
    void save(string replacement = {});
    // Throws if the profile is retained. False means only the copy needs cleanup.
    bool remove() const;
    bool needsLogin(Cause failure = Cause::unknown) const {
        return failure == Cause::privateKey ||
               (!certOnly &&
                (user.empty() || (dynamic ? seed.empty() : password.empty() || failure == Cause::auth)));
    }
    bool hasCredentials() const {
        return vaultUnavailable || remember || !password.empty() || !seed.empty() || !keyPassword.empty();
    }
    string storageSummary() const;
    void clearCredentials();
    static vector<Profile> load();
    string config(bool importing = false, string raw = {}) const;
    void validateCredentials() const;
    void validate() const;
    void retainCredentials(const Profile &old, bool changedFile);
    std::optional<string> reserveCode(uint64_t now, std::optional<uint64_t> &previous) const;
};
std::optional<uint64_t> parseCounter(const std::optional<string> &stored);
inline bool freshWindow(uint64_t now, std::optional<uint64_t> previous) {
    return now % 30 < 25 && (!previous || now / 30 > *previous);
}
std::filesystem::path storage();
void storeFile(const std::filesystem::path &, const string &);
string quoteField(string);
string otp(string seed, uint64_t step);
