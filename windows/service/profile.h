#pragma once
#include "network/routes.h"

struct Profile {
    string id, name, user, password, seed, keyPassword, dns, domains, probe, bypassDomains;
    fs::path file;
    // Saved list position. Legacy profiles keep their previous display order.
    uint64_t position = 0;
    bool bypass = true, dynamic = false, certOnly = false, automatic = true, repair = true, remember = false;
    wstring key() const;
    void save(string replacement = {});
    void remove() const;
    static vector<Profile> load();
    string config(bool importing = false, string raw = {}) const;
    void validate() const;
    void retainCredentials(const Profile &old, bool changedFile);
};
fs::path storage();
void storeFile(const fs::path &, const string &);
string quoteField(string);
string otp(string seed, uint64_t step);
Strings domainsOf(string);
Strings proxyDomainsOf(string);
bool validDomain(const string &);
bool validSuffix(const string &);
