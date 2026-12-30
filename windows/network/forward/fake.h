#pragma once
#include "../routes.h"
struct PassiveProbe {
    Ip sample = 0;
    uint64_t sampled = 0, next = 0;
    bool observe(Ip ip, Prefix known, uint64_t now);
};
Prefix confirmPool(const string &nonce, const std::function<Ip(string)> &query);
