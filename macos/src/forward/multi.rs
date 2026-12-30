// Only unscoped questions with multi-VPN DNS enabled reach this module.
// Keep complete, original DNS responses. Never splice records or extend a TTL.
use super::*;
use hickory_proto::rr::RecordType;
use std::sync::{mpsc, LazyLock};

// A distinct pool prevents DNS request workers waiting on their own queue.
// At capacity dispatch drops the task; no unbounded work sits behind an outage.
static UPSTREAMS: LazyLock<Mutex<Workers<64>>> = LazyLock::new(Mutex::default);
const MAX_HOSTS: usize = 1024;
const MAX_TTL: u32 = 300;

// Grants are unique across reconnects. External resolvers are scoped to
// the current listener, which restarts on interface or DNS changes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Source {
    Native,
    Egress(u32),
    Tunnel(u32),
    Vpn(u64),
}

#[derive(Clone, Copy)]
struct Preference {
    source: Source,
    expiry: Instant,
}

#[derive(Default)]
pub(super) struct Preferences {
    grants: Vec<u64>,
    hosts: BTreeMap<String, Preference>,
}
impl Preferences {
    fn get(&mut self, lines: &Lines, host: &str, now: Instant) -> Option<Source> {
        if !self
            .grants
            .iter()
            .copied()
            .eq(lines.iter().map(|l| l.grant))
        {
            self.grants = lines.iter().map(|l| l.grant).collect();
            self.hosts.clear();
        }
        let entry = self.hosts.get(host)?;
        if entry.expiry <= now {
            self.hosts.remove(host);
            return None;
        }
        Some(entry.source)
    }
    fn remember(&mut self, lines: &Lines, host: &str, source: Source, ttl: u32, now: Instant) {
        if ttl == 0
            || !self
                .grants
                .iter()
                .copied()
                .eq(lines.iter().map(|l| l.grant))
        {
            return;
        }
        if self.hosts.len() >= MAX_HOSTS {
            self.hosts.retain(|_, entry| entry.expiry > now);
            if self.hosts.len() >= MAX_HOSTS {
                self.hosts.pop_first();
            }
        }
        let expiry = now + Duration::from_secs(ttl.min(MAX_TTL).into());
        self.hosts
            .insert(host.to_owned(), Preference { source, expiry });
    }
}

// Only the requested name and its CNAME chain may influence route choice.
// An unrelated additional address must not turn a public answer into a VPN hit.
pub(super) fn addresses(message: &Message) -> impl Iterator<Item = Ip> + '_ {
    let mut name = message.queries[0].name();
    for _ in 0..16 {
        let Some(next) = message.answers.iter().find_map(|r| match &r.data {
            RData::CNAME(c) if r.dns_class == DNSClass::IN && &r.name == name => Some(&c.0),
            _ => None,
        }) else {
            break;
        };
        name = next;
    }
    message.answers.iter().filter_map(move |r| match &r.data {
        RData::A(a) if r.dns_class == DNSClass::IN && &r.name == name => Some(a.0),
        _ => None,
    })
}

#[derive(Clone)]
enum Target {
    Vpn(Arc<Line>),
    Native,
    Tunnel(u32),
    Egress(egress::Endpoint),
}
impl Target {
    fn source(&self) -> Source {
        match self {
            Self::Vpn(l) => Source::Vpn(l.grant),
            Self::Native => Source::Native,
            Self::Tunnel(i) => Source::Tunnel(*i),
            Self::Egress(p) => Source::Egress(p.tunnel),
        }
    }
    fn ask(&self, q: &Query<'_>) -> Option<Answer> {
        match self {
            Self::Vpn(l) => q.lookup(Some(l), true),
            Self::Native => q.lookup(None, true),
            Self::Tunnel(i) => {
                if !guard::is_tun(*i) {
                    return None;
                }
                q.send_to(q.base.extra.tunnels.get(i)?, *i, 53, None, true)
            }
            Self::Egress(p) => p
                .current()
                .then(|| q.health.pending.lookup(q, *p))
                .flatten(),
        }
    }
}

// Read unscoped IPv4 routes once per comparison. A tunnel's catch-all
// must never outrank an explicit RouteLoom VPN grant.
struct Paths {
    pools: Vec<guard::Entry>,
    primary: u32,
    rows: Vec<guard::Entry>,
}
impl Paths {
    fn read(base: &Upstream) -> Self {
        let extra = &base.extra;
        #[cfg(test)]
        if extra.egress.is_some_and(|p| p.tunnel == u32::MAX) {
            return Self {
                primary: base.index,
                pools: vec![],
                rows: vec![(
                    PushedRoute {
                        net: Ip::UNSPECIFIED,
                        prefix: 0,
                    },
                    u32::MAX,
                )],
            };
        }
        let rows = if extra.egress.is_some() || !extra.tunnels.is_empty() {
            guard::paths().unwrap_or_default()
        } else {
            Vec::new()
        };
        Self {
            primary: base.index,
            pools: vec![],
            rows,
        }
    }
    fn synthetic(&self, source: Source, ip: Ip) -> Option<PushedRoute> {
        let (Source::Tunnel(i) | Source::Egress(i)) = source else {
            return None;
        };
        self.pools
            .iter()
            .find(|(pool, iface)| *iface == i && pool.covers(ip))
            .map(|(pool, _)| *pool)
    }
    fn match_source(&self, source: Source, ip: Ip) -> Option<u32> {
        let iface = match source {
            Source::Native => self.primary,
            Source::Tunnel(i) | Source::Egress(i) => i,
            Source::Vpn(_) => return None,
        };
        let (prefix, owner) = self
            .rows
            .iter()
            .filter(|(net, _)| net.covers(ip))
            .map(|(net, i)| (net.prefix, *i))
            .max_by_key(|(bits, _)| *bits)
            .unwrap_or((0, self.primary));
        (owner == iface).then_some(prefix)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Rank {
    prefix: u32,
    own_route: bool,
    truncated: bool,
    positive: bool,
    synthetic: bool,
    egress: Option<u32>,
    local: bool,
    order: std::cmp::Reverse<Source>,
}

fn rank(lines: &Lines, source: Source, message: &Message, paths: &Paths) -> Rank {
    let valid =
        message.metadata.response_code == ResponseCode::NoError && !message.metadata.truncation;
    let mut result = Rank {
        positive: valid && !message.answers.is_empty(),
        truncated: message.metadata.truncation,
        prefix: 0,
        own_route: false,
        synthetic: false,
        egress: None,
        local: !matches!(source, Source::Vpn(_)),
        order: std::cmp::Reverse(source),
    };
    if valid && message.queries[0].query_type() == RecordType::A {
        result.positive = false;
        for ip in addresses(message) {
            result.positive = true;
            if paths.synthetic(source, ip).is_some() {
                result.synthetic |= paths.match_source(source, ip).is_some();
                continue;
            }
            if let Some((prefix, owner)) = route(lines, ip) {
                let own = source == Source::Vpn(owner.grant);
                if (prefix, own) > (result.prefix, result.own_route) {
                    result.prefix = prefix;
                    result.own_route = own;
                }
            } else {
                result.egress = result.egress.max(paths.match_source(source, ip));
            }
        }
    }
    result
}

fn reusable(rank: Rank) -> bool {
    rank.positive && (rank.own_route || (rank.local && rank.prefix == 0 && rank.egress.is_some()))
}

pub(super) fn resolve(
    query: &Query<'_>,
    lines: &Lines,
    host: &str,
) -> Option<(Answer, Option<PushedRoute>)> {
    let is_a = query.message.queries[0].query_type() == RecordType::A;
    let mut sources: Vec<_> = lines
        .iter()
        .filter(|l| l.dns.multi && l.dns.full && !l.dns.servers.is_empty())
        .map(|l| Target::Vpn(l.clone()))
        .collect();
    let base = query.base;
    let proxy_mode = base.extra.egress.is_some();
    if !proxy_mode {
        sources.extend(base.extra.tunnels.keys().copied().map(Target::Tunnel));
    }
    if (!proxy_mode || is_a) && !base.servers.is_empty() {
        sources.push(Target::Native);
    }
    if let Some(proxy) = base.extra.egress {
        sources.push(Target::Egress(proxy));
    }
    let mut paths = Paths::read(base);
    paths.pools = query.health.pools.lock().unwrap().clone();
    let selected = |source, answer: Answer| {
        let skip = addresses(&answer.1).find_map(|ip| paths.synthetic(source, ip));
        Some((answer, skip))
    };
    let mut best = None;
    let mut complete = true;
    let preferred = query
        .health
        .preferences
        .lock()
        .unwrap()
        .get(lines, host, Instant::now());
    // A new physical or proxy answer can now be a routed VPN address. Keep
    // comparing external sources when more than one is available. A learned
    // VPN source stays private until it expires or stops matching.
    let first = if is_a {
        preferred.filter(|s| {
            matches!(s, Source::Vpn(_))
                || (base.extra.egress.is_none() && base.extra.tunnels.is_empty())
        })
    } else {
        preferred.or_else(|| sources.last().map(Target::source))
    };
    let mut external = None;
    let mut observed = |source, ok| {
        if !matches!(source, Source::Vpn(_)) {
            external = Some(ok || external.unwrap_or(false));
        }
    };
    if let Some(pos) = sources.iter().position(|l| Some(l.source()) == first) {
        let target = sources.remove(pos);
        let source = target.source();
        let answer = target.ask(query);
        observed(source, answer.is_some());
        if let Some(answer) = answer {
            let score = rank(lines, source, &answer.1, &paths);
            if (is_a && reusable(score))
                || (!is_a
                    && (preferred.is_some()
                        || score.positive
                        || matches!(source, Source::Egress(_))))
            {
                if score.local {
                    query.health.record(true);
                }
                return selected(source, answer);
            }
            if !proxy_mode || score.prefix > 0 {
                best = Some((score, source, answer));
            }
        } else {
            complete = false;
        }
        if is_a {
            query.health.preferences.lock().unwrap().hosts.remove(host);
        }
    }
    let mut native_fallback = None;
    let mut consider = |source, answer: Option<Answer>| {
        observed(source, answer.is_some());
        let Some(answer) = answer else {
            complete = false;
            return;
        };
        if let Source::Tunnel(i) | Source::Egress(i) = source {
            let m = &answer.1;
            if is_a && !m.metadata.truncation && m.metadata.response_code == ResponseCode::NoError {
                let known = paths
                    .pools
                    .iter()
                    .find(|(_, iface)| *iface == i)
                    .map(|(r, _)| *r);
                let mut hints = query.health.passive.lock().unwrap();
                if let Some(ip) = addresses(m).next() {
                    hints.observe(i, ip, known, Instant::now());
                }
            }
        }
        let score = rank(lines, source, &answer.1, &paths);
        // Only a route match can displace a valid proxy response, even NXDOMAIN.
        if proxy_mode && score.prefix == 0 && !matches!(source, Source::Egress(_)) {
            if source == Source::Native {
                native_fallback = Some(answer);
            }
            return;
        }
        if best
            .as_ref()
            .is_none_or(|(previous, _, _)| score > *previous)
        {
            best = Some((score, source, answer));
        }
    };
    if let Some(current) = sources.pop() {
        let deadline = Instant::now() + LIMIT + Duration::from_millis(200);
        let (tx, rx) = mpsc::channel();
        let count = sources.len();
        if count > 0 {
            let request = Arc::new((
                query.raw.to_vec(),
                query.message.clone(),
                base.clone(),
                query.health.clone(),
            ));
            let tcp = query.tcp;
            for target in sources {
                let tx = tx.clone();
                let request = request.clone();
                let task = Box::new(move || {
                    let q = Query {
                        raw: &request.0,
                        message: &request.1,
                        base: &request.2,
                        health: &request.3,
                        tcp,
                    };
                    let _ = tx.send((target.source(), target.ask(&q)));
                    Ok(())
                });
                let _ = UPSTREAMS.lock().unwrap().dispatch(task);
            }
        }
        drop(tx);
        consider(current.source(), current.ask(query));
        for _ in 0..count {
            match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                Ok((source, answer)) => consider(source, answer),
                Err(_) => {
                    complete = false;
                    break;
                }
            }
        }
    }
    // Reuse the parallel A response. Other record types still query on failure.
    if proxy_mode && best.is_none() && !base.servers.is_empty() {
        let answer = if is_a {
            native_fallback
        } else {
            Target::Native.ask(query)
        };
        query.health.record(answer.is_some());
        return answer.map(|a| (a, None));
    }
    if let Some(ok) = external {
        query.health.record(ok);
    }
    let (score, source, answer) = best?;
    if is_a && reusable(score) && (complete || score.own_route) {
        let ttl = answer.1.answers.iter().map(|r| r.ttl).min().unwrap_or(0);
        query
            .health
            .preferences
            .lock()
            .unwrap()
            .remember(lines, host, source, ttl, Instant::now());
    }
    selected(source, answer)
}

#[cfg(test)]
#[path = "multi_tests.rs"]
mod tests;
