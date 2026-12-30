#pragma once
#include "../dns.h"
struct Answer {
    string raw;
    Packet packet;
};
struct Decision {
    Answer answer;
    string source;
    bool reused = false, learn = false;
    bool failedExit = false;
    vector<std::pair<int, Ip>> samples;
};
using Exchange = std::function<Answer(const DnsLine &, uint64_t)>;
Decision chooseAnswer(const std::map<string, DnsLine> &lines, DnsSources choices, const string &preferred,
                      bool restricted, unsigned kind, Exchange ask);
