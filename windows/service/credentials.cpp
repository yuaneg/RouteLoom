#include "profile.h"

std::optional<uint64_t> parseCounter(const std::optional<string> &stored) {
    if (!stored)
        return {};
    uint64_t step = 0;
    const auto end = stored->data() + stored->size();
    const auto [pos, err] = std::from_chars(stored->data(), end, step);
    require(err == std::errc{} && pos == end && step <= UINT64_MAX / 30, "验证码时间异常");
    return step;
}

string Profile::storageSummary() const {
    if (vaultUnavailable)
        return "已保存的凭据无法读取，请清除或重新填写";
    Strings types;
    if (certOnly)
        types.push_back("客户端证书");
    if (dynamic && !seed.empty())
        types.push_back("TOTP 密钥");
    if (!password.empty())
        types.push_back(dynamic ? "固定密码" : "密码");
    if (!keyPassword.empty())
        types.push_back("私钥密码");
    if (types.empty())
        return "尚未保存凭据";
    if (certOnly && types.size() == 1)
        return types.front();
    return (remember ? "已保存 · " : "仅本次使用 · ") + join(types, '/');
}

void Profile::retainCredentials(const Profile &old, bool changedFile) {
    if (!changedFile && keyPassword.empty())
        keyPassword = old.keyPassword;
    if (certOnly) {
        user.clear();
        password.clear();
        seed.clear();
        dynamic = false;
        return;
    }
    if (dynamic && !seed.empty()) {
        require(seed.size() <= 512 && singleLine(seed), "凭据过长或含无效字符");
        std::erase(seed, ' ');
        for (auto &c : seed)
            if (c >= 'a' && c <= 'z')
                c -= 'a' - 'A';
        auto length = seed.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567");
        require(length == string::npos ? seed.size() >= 8
                                       : length >= 8 && seed.find_first_not_of('=', length) == string::npos,
                "请输入有效的 Base32 密钥");
    }
    if (!changedFile && !old.certOnly && user == old.user && dynamic == old.dynamic) {
        if (password.empty())
            password = old.password;
        if (dynamic && seed.empty())
            seed = old.seed;
    }
    if (!dynamic)
        seed.clear();
    require(!user.empty() && (dynamic ? !seed.empty() : !password.empty()),
            dynamic ? "请填写用户名和 TOTP 密钥" : "请填写用户名和密码");
}

void Profile::validateCredentials() const {
    // The primary secret is the Base32 seed in TOTP mode. The optional
    // fixed prefix and the private key password have the smaller limit.
    auto valid = [](const string &value, size_t maxBytes) {
        return value.size() <= maxBytes && singleLine(value);
    };
    require(valid(user, 512) && valid(seed, 512) && valid(password, dynamic ? 240 : 512) &&
                valid(keyPassword, 240),
            "凭据过长或含无效字符");
}
