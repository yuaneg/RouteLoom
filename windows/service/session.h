#pragma once
#include "profile.h"
#include "network/dns.h"
#include "network/guard.h"

struct Snapshot {
    string status = "未连接", address;
    bool online = false, active = false, challenge = false, smart = false;
    uint64_t started = 0, received = 0, sent = 0;
    Strings rules;
    DnsLine network;
};
struct Management {
    Socket server{socket(AF_INET, SOCK_STREAM, 0)};
    Socket channel{INVALID_SOCKET};
    fs::path runtime;
    Management() = default;
    Management(const Management &) = delete;
    ~Management();
    void open(const string &config, std::stop_token stop);
    void command(string line);
    string input;
};
enum class Cause { unknown, network, auth, config };
Cause classify(const string &);
class Session {
    DnsRelay *relay;
    inline static std::atomic<uint64_t> nextOrder{0};
    uint64_t order = 0;
    string replacementFilters;
    std::optional<vector<Prefix>> installed;
    bool adjusting = false, adapterTried = false;
    mutable std::mutex lock;
    Snapshot state;
    std::optional<string> answer;
    std::atomic<bool> restart = false;
    std::jthread worker;
    void run(Profile p, std::stop_token stop);
    void connectOnce(Profile p, std::stop_token stop, Cause &cause, bool &established, string &extra,
                     int &attempts, string &learned);
    void status(string s);

  public:
    Profile profile;
    explicit Session(Profile p, DnsRelay *dns = nullptr) : relay(dns), profile(std::move(p)) {}
    ~Session() { shutdown(); }
    void shutdown() {
        stop();
        if (worker.joinable())
            worker.join();
    }
    Snapshot snapshot() const {
        std::lock_guard g(lock);
        return state;
    }
    void start();
    void respond(string value) {
        std::lock_guard g(lock);
        answer = value;
    }
    void stop() { worker.request_stop(); }
    void reconnect() {
        if (snapshot().active)
            restart = true;
        else
            start();
    }
    std::function<void(string &)> prepare;
};
