#pragma once
#include "network/routes.h"

struct Profile {
    string id, name, user, password, seed, keyPassword, dns, domains, probe, bypassDomains;
    fs::path file;
    bool bypass = true, dynamic = false, certOnly = false, automatic = true, repair = true, remember = false;
    wstring key() const;
    void save(string replacement = {});
    void remove() const;
    static vector<Profile> load();
    string config(bool importing = false, string raw = {}) const;
    void validate() const;
};
fs::path storage();
void storeFile(const fs::path &, const string &);
string quoteField(string);
string otp(string seed, uint64_t step);
Strings domainsOf(string);
bool validDomain(const string &);
