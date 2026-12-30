#pragma once
#include "common.h"

// Keep UI labels, desired state and the lifetime of an established tunnel
// distinct. A degraded tunnel is still stoppable and keeps its start time.
enum class Phase {
    idle,
    dial,
    otp,
    challenge,
    authorization,
    authenticated,
    online,
    checking,
    degraded,
    noRoutes,
    retry,
    stopping,
    error
};
inline const char *phaseLabel(Phase phase) {
    switch (phase) {
    case Phase::idle: return "未连接";
    case Phase::dial: return "正在连接";
    case Phase::otp: return "等待新验证码";
    case Phase::challenge: return "等待验证码";
    case Phase::authorization: return "等待授权";
    case Phase::authenticated: return "配置网络";
    case Phase::online: return "已连接";
    case Phase::checking: return "检测中";
    case Phase::degraded: return "网络异常";
    case Phase::noRoutes: return "无可用路由";
    case Phase::retry: return "等待重连";
    case Phase::stopping: return "正在断开";
    case Phase::error: return "连接中断";
    }
    return "未连接";
}
struct LineStatus {
    Phase phase = Phase::idle;
    string details;
    uint64_t challengeId = 0;
    bool awaiting(uint64_t id) const { return phase == Phase::challenge && id && challengeId == id; }
    bool active() const { return phase != Phase::idle && phase != Phase::error; }
    bool stopping() const { return phase == Phase::stopping; }
    bool desired() const { return active() && !stopping(); }
    bool established() const {
        return phase == Phase::online || phase == Phase::checking || phase == Phase::degraded ||
               phase == Phase::noRoutes;
    }
    bool connected() const { return phase == Phase::online; }
    void note(const string &message) {
        if (!details.empty())
            details += " · ";
        details += message;
    }
    string summary() const {
        return details.empty() ? phaseLabel(phase) : string(phaseLabel(phase)) + " · " + details;
    }
};
