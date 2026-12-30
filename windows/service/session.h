#pragma once
#include "profile.h"
#include "line_state.h"
#include "reconnect.h"
#include "network/dns.h"

struct Snapshot : LineStatus {
    string address;
    bool smart = false;
    Cause failure = Cause::unknown;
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
class Session {
    DnsRelay *relay;
    inline static std::atomic<uint64_t> nextOrder{0};
    struct Run;
    mutable std::mutex lock;
    Snapshot state;
    uint64_t challengeSerial = 0;
    std::optional<string> answer;
    std::atomic<bool> restart = false, waking = false;
    std::jthread worker;
    void run(Profile p, std::stop_token stop);
    void connectOnce(Profile p, std::stop_token stop, Run &run);
    void status(Phase phase, string details = {});

  public:
    Profile profile;
    explicit Session(Profile p, DnsRelay *dns = nullptr) : relay(dns), profile(std::move(p)) {}
    ~Session() { shutdown(); }
    void replaceProfile(Profile saved, string note = {}) {
        std::lock_guard g(lock);
        require(!state.active(), "请先断开连接");
        profile = std::move(saved);
        state = {};
        state.details = std::move(note);
    }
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
    void respond(uint64_t id, string value) {
        std::lock_guard g(lock);
        if (!state.awaiting(id) || restart || answer)
            return;
        if (value.empty() || !singleLine(value)) {
            worker.request_stop();
            static_cast<LineStatus &>(state) = {Phase::stopping, {}};
        } else {
            answer = std::move(value);
            static_cast<LineStatus &>(state) = {Phase::dial, "正在提交验证码"};
        }
    }
    void stop() {
        worker.request_stop();
        std::lock_guard g(lock);
        if (state.active())
            static_cast<LineStatus &>(state) = {Phase::stopping, {}};
    }
    void reconnect() {
        if (snapshot().desired())
            restart = true;
    }
    void wake() {
        if (snapshot().desired())
            waking = true;
    }
    std::function<void(string &)> prepare;
};
