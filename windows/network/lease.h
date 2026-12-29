#pragma once
#include <cstdint>

namespace RouteLease {
using Word = std::uint32_t;
struct Request {
    Word index, local, peer;
    Word network, bits;
    Word target, prefix;
    bool allowed() const {
        if (!index || !local || !bits || prefix > 32 || bits >= prefix) return false;
        auto mask = ~Word(0) << (32 - bits);
        auto narrow = ~Word(0) << (32 - prefix);
        // The guard can only refine a real RFC 1918 route. It cannot grant
        // a default route, public destinations, or the connection's peer.
        bool privateNet = (bits >= 8 && network >> 24 == 10)
            || (bits >= 12 && network >> 20 == 0xac1)
            || (bits >= 16 && network >> 16 == 0xc0a8);
        return privateNet && (target & mask) == network && (target & narrow) == target
            && (peer & narrow) != target && (local & narrow) != target;
    }
};
struct Reply { Word index, local, error; };
static_assert(sizeof(Request) == 28 && sizeof(Reply) == 12);
inline constexpr auto pipePrefix = L"RouteLoom-Routes-";
}
