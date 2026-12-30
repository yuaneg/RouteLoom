#include "dns.h"
#include "forward/multi.h"
#include <bcrypt.h>

// Limit pointer jumps and expanded names independently of packet size. Only
// addresses on the question's CNAME chain may trigger a route refinement.
namespace {
struct Reader {
    const string &b;
    size_t pos = 0;
    unsigned byte() { return (unsigned char)b.at(pos++); }
    unsigned word() {
        auto h = byte();
        return (h << 8) | byte();
    }
    uint32_t number() {
        auto h = word();
        return (h << 16) | word();
    }
    string name() {
        size_t resume = 0;
        string out;
        for (int i = 0; i < 128; i++) {
            auto n = byte();
            if (!n) {
                if (resume)
                    pos = resume;
                return lower(out);
            }
            if (n >= 192) {
                auto dest = ((n & 63) << 8) | byte();
                require(dest >= 12 && dest < pos - 2, "DNS pointer");
                if (!resume)
                    resume = pos;
                pos = dest;
                continue;
            }
            require(n <= 63 && pos + n <= b.size() && out.size() + n < 254, "DNS label");
            if (!out.empty())
                out += '.';
            for (unsigned j = 0; j < n; j++) {
                auto c = byte();
                require(c > 32 && c < 127 && c != '.', "DNS character");
                out += char(c);
            }
        }
        throw std::runtime_error("DNS depth");
    }
};
string frame(const string &b) { return string{char(b.size() >> 8), char(b.size())} + b; }
int remaining(uint64_t deadline) {
    auto now = GetTickCount64();
    require(deadline > now, "DNS deadline");
    return int(std::min(dnsLimitMs, deadline - now));
}
string receive(SOCKET s, int n, uint64_t deadline) {
    string b(n, 0);
    for (int i = 0; i < n;) {
        if (!ready(s, remaining(deadline)))
            return {};
        int got = recv(s, b.data() + i, n - i, 0);
        if (got <= 0)
            return {};
        i += got;
    }
    return b;
}
string readFrame(SOCKET s, uint64_t deadline = GetTickCount64() + dnsLimitMs) {
    auto len = receive(s, 2, deadline);
    return len.size() == 2 ? receive(s, Reader{len}.word(), deadline) : "";
}
string failure(string q) {
    Reader reader{q, 12};
    reader.name();
    q.resize(reader.pos + 4);
    q[2] = char(0x80 | (q[2] & 1));
    q[3] = char(0x82);
    std::fill(q.begin() + 6, q.begin() + 12, 0);
    return q;
}
Answer dnsAttempt(const DnsLine &line, Ip ip, const string &q, bool stream, uint64_t deadline,
                  bool compare) try {
    string request = q;
    // Use a fresh upstream ID for each attempt. Only the original
    // client's ID may be returned to the relay or a waiting client.
    require(BCryptGenRandom(nullptr, reinterpret_cast<PUCHAR>(request.data()), 2,
                            BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0,
            "无法生成 DNS 查询编号");
    Socket s(socket(AF_INET, stream ? SOCK_STREAM : SOCK_DGRAM, 0));
    s.timeout(remaining(deadline));
    auto source = endpoint(line.local, 0);
    auto index = htonl(line.index);
    if ((index && setsockopt(s, IPPROTO_IP, IP_UNICAST_IF, (char *)&index, sizeof index)) ||
        bind(s, (sockaddr *)&source, sizeof source) || !dial(s, endpoint(ip, line.port), remaining(deadline)))
        return {};
    if (!sendAll(s, stream ? frame(request) : request))
        return {};
    string raw;
    if (stream)
        raw = readFrame(s, deadline);
    else {
        raw.resize(65535);
        if (!ready(s, remaining(deadline)))
            return {};
        int n = recv(s, raw.data(), int(raw.size()), 0);
        if (n <= 0)
            return {};
        raw.resize(n);
    }
    auto packet = inspect(raw, request);
    auto rcode = raw.at(3) & 15;
    if (rcode == 2 || (compare && rcode != 0 && rcode != 3))
        return {};
    raw.replace(0, 2, q, 0, 2);
    return {std::move(raw), std::move(packet)};
} catch (const std::exception &) {
    return {};
}
Answer exchangeDns(const DnsLine &line, const string &q, bool stream, uint64_t timeout, bool compare) {
    if (q.size() < 12)
        return {};
    for (auto ip : line.servers) {
        auto deadline = GetTickCount64() + timeout;
        auto answer = dnsAttempt(line, ip, q, stream, deadline, compare);
        if (answer.raw.empty())
            continue;
        if (!stream && answer.packet.truncated) {
            // Windows also retries via TCP. A failed retry must not discard a
            // valid truncated reply or change that server's time budget.
            auto full = dnsAttempt(line, ip, q, true, deadline, compare);
            if (!full.raw.empty())
                return full;
        }
        return answer;
    }
    return {};
}
} // namespace
Packet inspect(const string &bytes, const string &request) {
    Reader r{bytes};
    Packet p;
    auto id = r.word(), flags = r.word();
    require((flags & 0xf800) == (request.empty() ? 0 : 0x8000) && r.word() == 1, "DNS header");
    auto count = r.word(), ns = r.word(), ar = r.word();
    require(request.empty() ? count == 0 : true, "DNS query");
    p.name = r.name();
    p.kind = r.word();
    require(r.word() == 1, "DNS class");
    if (!request.empty()) {
        auto q = inspect(request);
        require(Reader{request}.word() == id && p.name == q.name && p.kind == q.kind, "DNS response");
    }
    p.truncated = (flags & 512) != 0;
    if (p.truncated)
        return p;
    std::map<string, string> aliases;
    std::map<string, vector<Ip>> records;
    for (unsigned i = 0; i < count + ns + ar; i++) {
        auto name = r.name();
        auto type = r.word(), cls = r.word(), ttl = r.number(), length = r.word();
        auto end = r.pos + length;
        require(end <= bytes.size() && type != 250 && type != 24, "DNS record");
        if (i < count && cls == 1 && (flags & 15) == 0) {
            p.ttl = std::min(p.ttl, ttl);
            if (type == 5) {
                aliases[name] = r.name();
                require(r.pos == end, "DNS alias");
            }
            if (type == 1 && length == 4)
                records[name].push_back(r.number());
            if (p.kind != 1)
                p.positive = true;
        }
        r.pos = end;
    }
    require(r.pos == bytes.size(), "DNS trailing data");
    if (p.kind == 1) {
        auto name = p.name;
        for (int i = 0; i < 16 && aliases.contains(name); i++)
            name = aliases[name];
        if (!aliases.contains(name))
            p.ips = records[name];
        p.positive = !p.ips.empty();
    }
    return p;
}
string PendingDns::lookup(uint64_t revision, const Packet &q, bool stream, const string &query,
                          uint64_t deadline, std::function<string()> exchange) {
    Key key{revision, q.name, q.kind, stream};
    std::unique_lock guard(mutex);
    if (auto it = pending.find(key); it != pending.end()) {
        // Never share flags, DNSSEC/EDNS options or question casing.
        if (it->second.wire != query.substr(2))
            return {};
        auto answer = it->second.answer;
        guard.unlock();
        auto now = GetTickCount64();
        if (now >= deadline ||
            answer.wait_for(std::chrono::milliseconds(deadline - now)) != std::future_status::ready)
            return {};
        auto bytes = answer.get();
        if (bytes.size() >= 2)
            bytes.replace(0, 2, query, 0, 2);
        return bytes;
    }
    std::promise<string> promise;
    pending.emplace(key, Flight{query.substr(2), promise.get_future().share()});
    guard.unlock();
    string answer;
    try {
        answer = exchange();
    } catch (...) {
        // A failed leader must wake its waiters and allow the next attempt.
    }
    guard.lock();
    pending.erase(key);
    promise.set_value(answer);
    return answer;
}
string DnsRelay::owner(const string &host) {
    std::lock_guard g(lock);
    return selectOwner(lines, lower(host));
}
vector<Ip> DnsRelay::take(const string &id) {
    std::lock_guard g(lock);
    auto set = std::exchange(targets[id], {});
    return {set.begin(), set.end()};
}
vector<SyntheticPool> DnsRelay::pools() {
    std::lock_guard g(lock);
    vector<SyntheticPool> out;
    for (auto &s : base)
        if (s.tunnel && s.index && s.synthetic.length)
            out.push_back({s.synthetic, s.index});
    return out;
}
string DnsRelay::resolve(const string &q, bool stream) {
    auto query = inspect(q);
    DnsSources choices;
    std::map<string, DnsLine> snapshot;
    uint64_t rev;
    string ownerId, preferred;
    {
        std::lock_guard g(lock);
        if (lines.empty())
            return failure(q);
        rev = revision;
        snapshot = lines;
        snapshot.insert(nativeRoutes.begin(), nativeRoutes.end());
        ownerId = selectOwner(lines, query.name);
        if (!ownerId.empty()) {
            auto &line = lines.at(ownerId);
            if (line.local && !line.servers.empty())
                choices.push_back(line);
        } else {
            choices = base;
            for (auto &[id, line] : lines)
                if (line.full && line.local && !line.servers.empty() && choices.size() < 20)
                    choices.push_back(line);
            preferred = preferences.get(query.name, GetTickCount64());
        }
    }
    auto decision = chooseAnswer(
        snapshot, choices, preferred, !ownerId.empty(), query.kind,
        [&](const DnsLine &source) -> Answer {
            const bool compare = ownerId.empty();
            auto timeout = resolverTimeout(source.servers.size(), compare);
            if (!source.egress)
                return exchangeDns(source, q, stream, timeout, compare);
            auto bytes = pending.lookup(rev, query, stream, q, GetTickCount64() + dnsLimitMs,
                                        [&] { return exchangeDns(source, q, stream, timeout, compare).raw; });
            if (bytes.empty())
                return {};
            auto packet = inspect(bytes, q);
            return {std::move(bytes), std::move(packet)};
        },
        bestPath);
    auto &winner = decision.answer;
    auto &provider = decision.source;
    std::lock_guard g(lock);
    if (rev != revision)
        return failure(q);
    // One result per question, irrespective of how many external sources
    // were compared. Keep the loopback listener alive for private suffixes.
    bool wasDegraded = external.degraded();
    external.record(decision.externalReply);
    if (!wasDegraded && external.degraded())
        events.notify();
    if (query.kind == 1 && ownerId.empty())
        preferences.update(query.name, preferred, decision, GetTickCount64());
    if (winner.raw.empty())
        return failure(q);
    if (query.kind == 1) {
        auto now = GetTickCount64();
        for (auto [index, ip] : decision.samples)
            for (auto &source : base)
                if (source.index == index && hints[index].observe(ip, source.synthetic, now))
                    probeDue = 0;
        Prefix skip{};
        for (auto &b : base)
            if (b.id == provider)
                skip = b.synthetic;
        for (auto &[ip, via] : routeTargets(snapshot, winner.packet, skip)) {
            auto &batch = targets[via];
            if (batch.size() < 128 && batch.insert(ip).second && batch.size() == 1)
                manager.changed();
        }
    }
    if (!stream && winner.raw.size() > 512) {
        auto t = failure(q);
        t[2] |= 2;
        t[3] = char(0x80);
        return t;
    }
    return winner.raw;
}
void DnsRelay::serve(std::stop_token stop, bool stream) {
    SOCKET listener = stream ? tcp.fd : udp.fd;
    while (!stop.stop_requested())
        try {
            if (!ready(listener, 150))
                continue;
            if (stream) {
                sockaddr_in addr{};
                int size = sizeof addr;
                Socket client(accept(listener, (sockaddr *)&addr, &size));
                if (client.fd == INVALID_SOCKET || ntohl(addr.sin_addr.s_addr) != INADDR_LOOPBACK)
                    continue;
                u_long mode = 0;
                ioctlsocket(client, FIONBIO, &mode);
                client.timeout(1500);
                for (int i = 0; i < 32 && !stop.stop_requested(); i++) {
                    auto q = readFrame(client);
                    if (q.empty() || !sendAll(client, frame(resolve(q, true))))
                        break;
                }
            } else {
                sockaddr_in peer{};
                int size = sizeof peer;
                string q(65535, 0);
                int n = recvfrom(listener, q.data(), int(q.size()), 0, (sockaddr *)&peer, &size);
                if (n <= 0 || ntohl(peer.sin_addr.s_addr) != INADDR_LOOPBACK)
                    continue;
                q.resize(n);
                auto a = resolve(q, false);
                sendto(listener, a.data(), int(a.size()), 0, (sockaddr *)&peer, size);
            }
        } catch (const std::exception &) { /* Malformed datagrams do not receive a reply. */
        }
}
static Prefix detectPool(const DnsLine &line, std::stop_token stop) {
    auto query = [&](string name) -> Ip {
        if (stop.stop_requested())
            return 0;
        string q(12, 0);
        q.replace(0, 2, randomId().substr(0, 2));
        q[2] = 1;
        q[5] = 1;
        for (auto &label : split(name, '.')) {
            q += char(label.size());
            q += label;
        }
        q.append("\0\0\1\0\1", 5);
        auto answer = exchangeDns(line, q, false, 400, true);
        return answer.packet.ips.size() == 1 ? answer.packet.ips[0] : 0;
    };
    return confirmPool(randomId(), query);
}
void DnsRelay::refresh(std::stop_token stop) {
    while (!stop.stop_requested()) {
        auto observed = events.revision();
        try {
            auto sources = discover();
            bool probe = false;
            {
                std::lock_guard g(lock);
                if (!std::equal(base.begin(), base.end(), sources.begin(), sources.end(),
                                [](auto &a, auto &b) {
                                    return a.id == b.id && a.index == b.index && a.port == b.port &&
                                           a.local == b.local && a.servers == b.servers &&
                                           a.egress == b.egress && a.tunnel == b.tunnel;
                                })) {
                    base = sources;
                    external = {};
                    manager.changed();
                    preferences.clear();
                    hints.clear();
                    probeDue = 0;
                    ++revision;
                }
                if (GetTickCount64() >= probeDue) {
                    probe = true;
                    probeDue = GetTickCount64() + 300000;
                }
            }
            if (probe) {
                bool proxy = !sources.empty() && sources.front().egress;
                for (auto &source : sources)
                    if (source.tunnel && (!proxy || source.egress) && !stop.stop_requested()) {
                        // Probe one resolver only. Never combine evidence across
                        // DNS endpoints or test against a managed VPN server.
                        {
                            std::lock_guard g(lock);
                            bool managed = std::any_of(lines.begin(), lines.end(), [&](const auto &entry) {
                                auto &line = entry.second;
                                return line.index == source.index ||
                                       std::any_of(source.servers.begin(), source.servers.end(), [&](Ip ip) {
                                           return ip == line.local || std::find(line.servers.begin(),
                                               line.servers.end(), ip) != line.servers.end();
                                       });
                            });
                            if (managed || source.servers.empty())
                                continue;
                        }
                        source.servers.resize(1);
                        auto pool = detectPool(source, stop);
                        std::lock_guard g(lock);
                        if (events.revision() != observed) {
                            // A result from the previous adapter cannot
                            // authorize excluding a subnet on the new one.
                            probeDue = 0;
                            break;
                        }
                        for (auto &b : base)
                            if (b.id == source.id && !(b.synthetic == pool)) {
                                b.synthetic = pool;
                                manager.changed();
                                preferences.clear();
                                ++revision;
                            }
                    }
            }
        } catch (std::exception const &) { /* Retry discovery after the network settles. */
        }
        for (int i = 0; i < 50 && !stop.stop_requested(); i++) {
            Sleep(100);
            if (i >= 4 && observed != events.revision())
                break;
        }
    }
}
unsigned short DnsRelay::port() const {
    sockaddr_in address{};
    int n = sizeof address;
    return getsockname(tcp, (sockaddr *)&address, &n) ? 0 : ntohs(address.sin_port);
}
bool DnsRelay::join(DnsLine line, unsigned short requested) {
    std::lock_guard lifetime(lifecycle);
    std::lock_guard g(lock);
    if (workers.empty()) {
        base = discover();
        external = {};
        probeDue = 0;
        hints.clear();
        if (base.empty())
            return false;
        auto addr = endpoint(INADDR_LOOPBACK, requested);
        auto open = [&](Socket &s, int type) {
            Socket fresh(socket(AF_INET, type, 0));
            BOOL on = TRUE;
            if (setsockopt(fresh, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (char *)&on, sizeof on) ||
                bind(fresh, (sockaddr *)&addr, sizeof addr))
                return false;
            u_long mode = 1;
            ioctlsocket(fresh, FIONBIO, &mode);
            s.fd = std::exchange(fresh.fd, INVALID_SOCKET);
            return true;
        };
        for (int attempt = 0;; ++attempt) {
            auto candidate = requested ? requested :
                static_cast<unsigned short>(20000 + std::hash<string>{}(randomId()) % 28000);
            addr.sin_port = htons(candidate);
            if (open(udp, SOCK_DGRAM) && open(tcp, SOCK_STREAM) && !listen(tcp, 16))
                break;
            if (tcp.fd != INVALID_SOCKET)
                closesocket(std::exchange(tcp.fd, INVALID_SOCKET));
            if (udp.fd != INVALID_SOCKET)
                closesocket(std::exchange(udp.fd, INVALID_SOCKET));
            if (requested || attempt >= 31)
                return false;
        }

        for (int i = 0; i < 10; i++)
            workers.emplace_back([this, i](std::stop_token t) { serve(t, i < 2); });
        workers.emplace_back([this](std::stop_token t) { refresh(t); });
    }
    nativeRoutes.erase(line.id);
    lines[line.id] = line;
    preferences.clear();
    ++revision;
    return true;
}
void DnsRelay::update(DnsLine line) {
    std::lock_guard g(lock);
    nativeRoutes.erase(line.id);
    lines[line.id] = line;
    preferences.clear();
    ++revision;
}
// A line using native DNS can still own a business route. Include only
// its effective prefixes in scoring, never use it as a relay upstream.
void DnsRelay::publishRoutes(const DnsLine &line) {
    std::lock_guard g(lock);
    DnsLine routes;
    routes.id = line.id;
    routes.order = line.order;
    routes.routes = line.routes;
    nativeRoutes[line.id] = std::move(routes);
    preferences.clear();
    ++revision;
}
void DnsRelay::leave(const string &id) {
    std::lock_guard lifetime(lifecycle);
    {
        std::lock_guard g(lock);
        bool native = nativeRoutes.erase(id) != 0;
        if (!lines.erase(id) && !native)
            return;
        targets.erase(id);
        preferences.clear();
        ++revision;
        if (native || !lines.empty())
            return;
    }
    shutdownRelay();
}
void DnsRelay::shutdownRelay() {
    for (auto &w : workers)
        w.request_stop();
    workers.clear();
    for (auto *s : {&udp, &tcp})
        if (s->fd != INVALID_SOCKET)
            closesocket(std::exchange(s->fd, INVALID_SOCKET));
}
DnsRelay::~DnsRelay() { shutdownRelay(); }
