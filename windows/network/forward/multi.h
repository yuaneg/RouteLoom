#pragma once
#include "../dns.h"
struct Answer {
    string raw;
    Packet packet;
};
struct Decision {
    Answer answer;
    string source;
    bool reused = false;
    bool failedExit = false;
    bool external = false;
};
using Exchange = std::function<Answer(const DnsLine &, uint64_t)>;
Decision chooseAnswer(const std::map<string, DnsLine> &lines, DnsSources choices, const string &preferred,
                      bool restricted, unsigned kind, Exchange ask);
