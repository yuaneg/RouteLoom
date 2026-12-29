#include "dns.h"
#include "service/profile.h"
#include <future>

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
string receive(SOCKET s, int n) {
    string b(n, 0);
    for (int i = 0; i < n;) {
        int got = recv(s, b.data() + i, n - i, 0);
        if (got <= 0)
            return {};
        i += got;
    }
    return b;
}
string readFrame(SOCKET s) {
    auto len = receive(s, 2);
    return len.size() == 2 ? receive(s, Reader{len}.word()) : "";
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
struct Answer {
    string raw;
    Packet packet;
};
Answer exchangeDns(const DnsLine &line, const string &q, bool stream) {
    for (auto ip : line.servers)
        try {
            bool tcp = stream;
            for (int attempt = 0; attempt < 2; attempt++) {
                Socket s(socket(AF_INET, tcp ? SOCK_STREAM : SOCK_DGRAM, 0));
                s.timeout(850);
                auto source = endpoint(line.local, 0);
                auto index = htonl(line.index);
                if ((index && setsockopt(s, IPPROTO_IP, IP_UNICAST_IF, (char *)&index, sizeof index)) ||
                    bind(s, (sockaddr *)&source, sizeof source) || !dial(s, endpoint(ip, line.port), 850))
                    break;
                if (!sendAll(s, tcp ? frame(q) : q))
                    break;
                string raw;
                if (tcp)
                    raw = readFrame(s);
                else {
                    raw.resize(65535);
                    int n = recv(s, raw.data(), int(raw.size()), 0);
                    if (n <= 0)
                        break;
                    raw.resize(n);
                }
                auto packet = inspect(raw, q);
                if (!tcp && packet.truncated) {
                    tcp = true;
                    continue;
                }
                return {std::move(raw), packet};
            }
        } catch (const std::exception &) {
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
static string selectOwner(const std::map<string, DnsLine> &lines, const string &name) {
    string owner;
    int longest = 0;
    for (auto &[id, line] : lines) {
        int n = line.scope(name);
        if (n > longest) {
            longest = n;
            owner = id;
        }
    }
    return owner;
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
vector<Prefix> DnsRelay::pools() {
    std::lock_guard g(lock);
    vector<Prefix> out;
    for (auto &s : base)
        if (s.synthetic.length)
            out.push_back(s.synthetic);
    return out;
}
string DnsRelay::resolve(const string &q, bool stream) {
    auto query = inspect(q);
    DnsSources choices;
    std::map<string, DnsLine> snapshot;
    uint64_t rev;
    bool proxy = false;
    string ownerId;
    {
        std::lock_guard g(lock);
        rev = revision;
        snapshot = lines;
        ownerId = selectOwner(lines, query.name);
        if (!ownerId.empty()) {
            auto &s = lines.at(ownerId);
            if (s.local && !s.servers.empty())
                choices.push_back(s);
        } else {
            if (!base.empty()) {
                proxy = base[0].tunnel;
                choices.push_back(base[0]);
            }
            for (auto &[id, line] : lines)
                if (line.full && line.local && !line.servers.empty() && choices.size() < 12)
                    choices.push_back(line);
            auto it = preferences.find(query.name);
            if (it != preferences.end() && it->second.second > GetTickCount64() &&
                (query.kind != 1 || lines.contains(it->second.first))) {
                std::erase_if(choices, [&](auto &l) { return l.id != it->second.first; });
            } else if (query.kind != 1 && !base.empty())
                choices = {base[0]};
        }
    }
    vector<std::future<Answer>> futures;
    for (auto &line : choices)
        futures.push_back(std::async(std::launch::async, exchangeDns, line, q, stream));
    std::tuple<int, bool, bool, bool, bool, bool> best{};
    Answer winner;
    string provider;
    for (size_t i = 0; i < choices.size(); i++) {
        auto a = futures[i].get();
        if (a.raw.empty())
            continue;
        auto &line = choices[i];
        bool vpn = snapshot.contains(line.id), own = false, fake = false;
        int length = 0;
        for (auto ip : a.packet.ips) {
            if (line.synthetic.contains(ip)) {
                fake = true;
                continue;
            }
            for (auto &[id, l] : snapshot)
                for (auto r : l.routes)
                    if (r.contains(ip) && (r.length > length || (r.length == length && id == line.id))) {
                        length = r.length;
                        own = id == line.id;
                    }
        }
        if (proxy && vpn && ownerId.empty() && !length && query.kind == 1)
            continue;
        auto rank = std::tuple{length, own, a.packet.truncated, a.packet.positive, fake, !vpn};
        if (winner.raw.empty() || rank > best) {
            best = rank;
            winner = std::move(a);
            provider = line.id;
        }
    }
    std::lock_guard g(lock);
    if (rev != revision || winner.raw.empty())
        return failure(q);
    if (query.kind == 1) {
        preferences.erase(query.name);
        if (winner.packet.positive && ownerId.empty() && preferences.size() < 4096)
            preferences[query.name] = {provider, GetTickCount64() + winner.packet.ttl * 1000};
        for (auto ip : winner.packet.ips) {
            if (std::any_of(base.begin(), base.end(), [&](auto &b) { return b.synthetic.contains(ip); }))
                continue;
            int length = 0;
            string via;
            for (auto &[id, l] : snapshot)
                for (auto r : l.routes)
                    if (r.contains(ip) && (r.length > length || (r.length == length && provider == id))) {
                        length = r.length;
                        via = id;
                    }
            if (length && targets[via].size() < 128)
                targets[via].insert(ip);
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
        auto answer = exchangeDns(line, q, false);
        return answer.packet.ips.size() == 1 ? answer.packet.ips[0] : 0;
    };
    auto a = query(randomId() + ".invalid");
    if (!a)
        return {};
    auto b = query(randomId() + ".invalid");
    if (!b || b == a)
        return {};
    Prefix pool{};
    if ((a >> 17) == 0x6309)
        pool = {0xc6120000, 15};
    else if (parseRoute("route " + ipText(a)))
        pool = {a & 0xffffff00u, 24};
    if (!pool.contains(b))
        return {};
    std::set<Ip> ips{a, b};
    for (auto domain : {"www.baidu.com", "www.qq.com", "www.jd.com"}) {
        auto ip = query(domain);
        if (pool.contains(ip))
            ips.insert(ip);
        if (ips.size() >= 4)
            return pool;
    }
    return {};
}
void DnsRelay::refresh(std::stop_token stop) {
    uint64_t nextProbe = 0;
    while (!stop.stop_requested()) {
        try {
            auto sources = discover();
            auto same = [](auto &l, auto &r) {
                return l.id == r.id && l.local == r.local && l.servers == r.servers && l.tunnel == r.tunnel;
            };
            {
                std::lock_guard g(lock);
                if (!std::equal(base.begin(), base.end(), sources.begin(), sources.end(), same)) {
                    base = sources;
                    preferences.clear();
                    ++revision;
                    nextProbe = 0;
                }
            }
            if (!sources.empty() && sources.front().tunnel && GetTickCount64() >= nextProbe) {
                auto pool = detectPool(sources.front(), stop);
                nextProbe = GetTickCount64() + 300000;
                std::lock_guard g(lock);
                if (!(base.front().synthetic == pool)) {
                    base.front().synthetic = pool;
                    preferences.clear();
                    ++revision;
                }
            }
        } catch (std::exception const &) { /* Retry discovery after the network settles. */
        }
        for (int i = 0; i < 50 && !stop.stop_requested(); i++)
            Sleep(100);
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
            if (type == SOCK_STREAM)
                addr.sin_port = htons(port());
            return true;
        };
        if (!open(tcp, SOCK_STREAM) || listen(tcp, 16) || !open(udp, SOCK_DGRAM)) {
            closesocket(tcp.fd);
            tcp.fd = INVALID_SOCKET;
            return false;
        }

        for (int i = 0; i < 10; i++)
            workers.emplace_back([this, i](std::stop_token t) { serve(t, i < 2); });
        workers.emplace_back([this](std::stop_token t) { refresh(t); });
    }
    lines[line.id] = line;
    preferences.clear();
    ++revision;
    return true;
}
void DnsRelay::update(DnsLine line) {
    std::lock_guard g(lock);
    lines[line.id] = line;
    preferences.clear();
    ++revision;
}
void DnsRelay::leave(const string &id) {
    std::lock_guard lifetime(lifecycle);
    {
        std::lock_guard g(lock);
        if (!lines.erase(id))
            return;
        targets.erase(id);
        preferences.clear();
        ++revision;
        if (!lines.empty())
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
