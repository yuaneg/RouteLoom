// Only unscoped questions with an opted-in full resolver reach this module.
// Keep complete, original DNS responses. Never splice records or extend a TTL.
use super::*;
use hickory_proto::rr::RecordType;
use std::sync::{mpsc, LazyLock};

// A distinct pool prevents DNS request workers waiting on their own queue.
// At capacity dispatch drops the task; no unbounded work sits behind an outage.
static UPSTREAMS: LazyLock<Mutex<Workers<64>>> = LazyLock::new(Mutex::default);
const MAX_HOSTS: usize = 1024;
const MAX_TTL: u32 = 300;

// None denotes the primary interface. A VPN identity is a unique grant,
// not a utun name or index that macOS can reuse across connections.
type Source = Option<u64>;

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

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Rank {
    // A routed answer wins. Without one, let the client retry an incomplete
    // result over TCP before accepting an unscoped public address.
    prefix: u32,
    own_route: bool,
    truncated: bool,
    positive: bool,
    local: bool,
    order: std::cmp::Reverse<Source>,
}

fn rank(lines: &Lines, source: Source, message: &Message) -> Rank {
    let valid =
        message.metadata.response_code == ResponseCode::NoError && !message.metadata.truncation;
    let mut result = Rank {
        positive: valid && !message.answers.is_empty(),
        truncated: message.metadata.truncation,
        prefix: 0,
        own_route: false,
        local: source.is_none(),
        order: std::cmp::Reverse(source),
    };
    if valid && message.queries[0].query_type() == RecordType::A {
        result.positive = false;
        for ip in addresses(message) {
            result.positive = true;
            if let Some((prefix, owner)) = route(lines, ip) {
                let own = source == Some(owner.grant);
                if (prefix, own) > (result.prefix, result.own_route) {
                    result.prefix = prefix;
                    result.own_route = own;
                }
            }
        }
    }
    result
}

fn reusable(rank: Rank) -> bool {
    rank.positive && (rank.own_route || (rank.local && rank.prefix == 0))
}

pub(super) fn resolve(query: &Query<'_>, lines: &Lines, host: &str) -> Option<Answer> {
    let is_a = query.message.queries[0].query_type() == RecordType::A;
    let mut sources: Vec<_> = lines
        .iter()
        .filter(|l| l.dns.multi && l.dns.full && !l.dns.servers.is_empty())
        .map(|l| Some(l.clone()))
        .collect();
    if !query.base.servers.is_empty() {
        sources.push(None);
    }
    let id = |l: &Option<Arc<Line>>| l.as_ref().map(|l| l.grant);
    let mut best = None;
    let mut complete = true;
    let preferred = query
        .health
        .preferences
        .lock()
        .unwrap()
        .get(lines, host, Instant::now());
    // Non-A records cannot be matched against IPv4 routes. Prefer the source
    // learned for this host, otherwise use the local resolver first.
    let first = preferred.or_else(|| (!is_a).then_some(None));
    if let Some(pos) = sources.iter().position(|l| Some(id(l)) == first) {
        let source = sources.remove(pos);
        if let Some(answer) = query.lookup(source.as_deref(), true) {
            let score = rank(lines, id(&source), &answer.1);
            if (is_a && reusable(score)) || (!is_a && (preferred.is_some() || score.positive)) {
                return Some(answer);
            }
            best = Some((score, id(&source), answer));
        } else {
            complete = false;
        }
        if is_a {
            query.health.preferences.lock().unwrap().hosts.remove(host);
        }
    }

    let mut consider = |source, answer: Option<Answer>| {
        let Some(answer) = answer else {
            complete = false;
            return;
        };
        let score = rank(lines, source, &answer.1);
        if best
            .as_ref()
            .is_none_or(|(previous, _, _)| score > *previous)
        {
            best = Some((score, source, answer));
        }
    };
    // The request worker handles one lookup (normally the local DNS).
    // Other queries run concurrently, with a shared time budget.
    if let Some(current) = sources.pop() {
        let deadline = Instant::now() + LIMIT + Duration::from_millis(200);
        let (tx, rx) = mpsc::channel();
        let count = sources.len();
        if count > 0 {
            let request = Arc::new((
                query.raw.to_vec(),
                query.message.clone(),
                query.base.clone(),
                query.health.clone(),
            ));
            let tcp = query.tcp;
            for source in sources {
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
                    let result = q.lookup(source.as_deref(), true);
                    let _ = tx.send((id(&source), result));
                    Ok(())
                });
                let _ = UPSTREAMS.lock().unwrap().dispatch(task);
            }
        }
        drop(tx);
        consider(id(&current), query.lookup(current.as_deref(), true));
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
    Some(answer)
}

#[cfg(test)]
#[path = "multi_tests.rs"]
mod tests;
