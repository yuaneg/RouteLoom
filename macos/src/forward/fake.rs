// Probe only independently discovered DNS endpoints, never our own resolver.
// The result is scoped to the current listener and external interface.
use super::*;
use hickory_proto::rr::{Name, RecordType};
use std::sync::atomic::AtomicU32;

pub(super) type Pools = Arc<Mutex<Vec<guard::Entry>>>;

pub(super) const FALLBACK: Duration = Duration::from_secs(300);

// Ordinary answers can request validation but never authorize route edits.
// Keep at most one sample, no domain names, and cap rechecks on noisy DNS.
#[derive(Default)]
pub(super) struct Passive {
    sample: Option<(u32, Ip, Instant)>,
    pending: bool,
    running: bool,
    last: Option<Instant>,
    last_hint: Option<Instant>,
}
impl Passive {
    pub(super) fn observe(&mut self, iface: u32, ip: Ip, known: Option<PushedRoute>, now: Instant) {
        if self.pending
            || self.running
            || known.is_some_and(|p| p.covers(ip))
            || ip.is_unspecified()
            || ip.is_loopback()
            || ip.is_multicast()
            || ip.is_broadcast()
        {
            return;
        }
        if matches!(ip.octets(), [198, 18 | 19, ..]) {
            self.pending = true;
            return;
        }
        if !PushedRoute::host(ip).allowed() {
            return;
        }
        if let Some((i, old, t)) = self.sample {
            if i == iface
                && old != ip
                && now.duration_since(t) < Duration::from_secs(15)
                && ((u32::from(old) >> 8 == u32::from(ip) >> 8
                    && (ip.is_private() || u32::from(old).abs_diff(u32::from(ip)) <= 4))
                    || (known.is_some() && !old.is_private() && !ip.is_private()))
            {
                self.pending = true;
                self.sample = None;
                return;
            }
        }
        self.sample = Some((iface, ip, now));
    }
    pub(super) fn begin(&mut self, now: Instant) -> bool {
        if self.running {
            return false;
        }
        if let Some(last) = self.last {
            let age = now.duration_since(last);
            if age < FALLBACK {
                if !self.pending
                    || self
                        .last_hint
                        .is_some_and(|t| now.duration_since(t) < Duration::from_secs(30))
                {
                    return false;
                }
                self.last_hint = Some(now);
            }
        }
        self.running = true;
        self.pending = false;
        self.sample = None;
        true
    }
    pub(super) fn finish(&mut self, now: Instant) {
        self.last = Some(now);
        self.running = false;
    }
}

#[test]
fn passive_hints_are_scoped_rate_limited_and_periodically_revalidated() -> Result<()> {
    let mut p = Passive::default();
    let now = Instant::now();
    let at = |secs| now + Duration::from_secs(secs);
    assert!(p.begin(now));
    assert!(!p.begin(at(1)));
    p.finish(now);
    let addr = |i| Ip::new(10, 42, 5, i);
    p.observe(7, addr(1), None, at(1));
    p.observe(8, addr(2), None, at(2));
    p.observe(8, addr(2), None, at(3));
    assert!(!p.pending);
    p.observe(8, addr(3), None, at(4));
    assert!(p.begin(at(5)));
    p.finish(at(6));
    p.observe(8, Ip::new(198, 18, 0, 1), None, at(7));
    assert!(!p.begin(at(8)));
    assert!(p.begin(at(35)));
    p.finish(at(36));
    let pool = Some(PushedRoute::cidr("10.42.5.0/24")?);
    p.observe(8, addr(4), pool, at(37));
    assert!(!p.pending);
    p.observe(8, Ip::new(1, 1, 1, 1), pool, at(71));
    p.observe(8, Ip::new(8, 8, 8, 8), pool, at(72));
    assert!(p.begin(at(72)));
    p.finish(at(73));
    assert!(!p.begin(at(372)));
    assert!(p.begin(at(373)));
    p.finish(at(374));
    p.observe(7, Ip::new(198, 18, 0, 8), None, at(400));
    assert!(p.begin(at(400)));
    p.finish(at(401));
    p.observe(7, Ip::new(198, 99, 7, 1), None, at(440));
    p.observe(7, Ip::new(198, 99, 7, 2), None, at(441));
    assert!(p.begin(at(442)));
    Ok(())
}

fn infer(samples: [Option<Ip>; 5]) -> Option<PushedRoute> {
    // Two independent nonexistent names plus at least two public names.
    // A captive portal returning the same IP for everything is not a pool.
    let a = samples[0]?;
    let b = samples[1]?;
    let benchmark = matches!(a.octets(), [198, 18 | 19, ..]);
    if !benchmark && !PushedRoute::host(a).allowed() {
        return None;
    }
    let pool = if benchmark {
        PushedRoute {
            net: Ip::new(198, 18, 0, 0),
            prefix: 15,
        }
    } else {
        // Never extrapolate a custom allocation beyond one /24.
        PushedRoute {
            net: Ip::from(u32::from(a) & 0xffffff00),
            prefix: 24,
        }
    };
    let distinct: BTreeSet<_> = samples
        .into_iter()
        .flatten()
        .filter(|ip| pool.covers(*ip))
        .collect();
    (a != b && pool.covers(b) && distinct.len() >= 4).then_some(pool)
}

fn probe(addr: SocketAddr, iface: u32, host: &str) -> Option<Ip> {
    let mut msg = Message::query();
    msg.metadata.recursion_desired = true;
    msg.queries.push(hickory_proto::op::Query::query(
        Name::from_ascii(host).ok()?,
        RecordType::A,
    ));
    let (_, m) = exchange(
        addr,
        iface,
        &msg.to_vec().ok()?,
        &msg,
        false,
        Duration::from_millis(400),
    )
    .ok()?;
    if m.metadata.response_code != ResponseCode::NoError || m.metadata.truncation {
        return None;
    }
    let mut ips = multi::addresses(&m);
    let ip = ips.next()?;
    ips.next().is_none().then_some(ip)
}

fn detect(addr: SocketAddr, iface: u32, alive: &AtomicBool) -> Option<PushedRoute> {
    let mut random = [0u8; 8];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut random).ok()?;
    let id = u64::from_be_bytes(random);
    let mut samples = [None; 5];
    for (i, host) in [
        format!("rl-a-{id:x}.invalid."),
        format!("rl-b-{id:x}.invalid."),
        "www.baidu.com.".into(),
        "www.qq.com.".into(),
        "www.jd.com.".into(),
    ]
    .iter()
    .enumerate()
    {
        if !alive.load(Ordering::Acquire) {
            return None;
        }
        samples[i] = probe(addr, iface, host);
        if i < 2 {
            samples[i]?;
        }
    }
    if let Some(pool) = infer(samples) {
        return Some(pool);
    }
    // Some clients bypass synthetic answers for domestic websites.
    for (i, name) in ["www.wikipedia.org.", "www.github.com."]
        .into_iter()
        .enumerate()
    {
        if !alive.load(Ordering::Acquire) {
            return None;
        }
        samples[2 + i] = probe(addr, iface, name);
    }
    infer(samples)
}

pub(super) fn scan(base: &Upstream, alive: &AtomicBool, pools: &Pools) {
    let mut found = Vec::new();
    let mut inspect = |tunnel, addr, iface| {
        if let Some(net) = detect(addr, iface, alive) {
            found.push((net, tunnel));
        }
    };
    if let Some(p) = base.extra.egress.filter(|p| p.current()) {
        inspect(p.tunnel, (p.server, p.port).into(), p.binding());
    } else {
        for (&i, servers) in base.extra.tunnels.iter().take(8) {
            if guard::is_tun(i) {
                if let Some(ip) = servers.first() {
                    inspect(i, (*ip, 53).into(), i);
                }
            }
        }
    }
    let mut current = pools.lock().unwrap();
    if alive.load(Ordering::Acquire) {
        *current = found;
    }
}

#[test]
fn rejects_wildcard_and_noisy_or_incomplete_evidence() {
    let sample = |x| Some(Ip::new(10, 42, 7, x));
    assert!(infer([sample(1); 5]).is_none());
    assert!(infer([None, sample(2), sample(3), sample(4), sample(5)]).is_none());
    assert!(infer([
        sample(1),
        sample(2),
        sample(3),
        None,
        Some(Ip::new(10, 42, 8, 1))
    ])
    .is_none());
    let net = infer([sample(1), sample(2), sample(3), sample(4), None]).unwrap();
    assert!(net.covers(sample(77).unwrap()));
    assert!(!net.covers(Ip::new(10, 42, 8, 1)));
    assert!(infer([1, 2, 3, 4, 5].map(|i| Some(Ip::new(127, 8, 8, i)))).is_none());
}

#[test]
fn probes_synthetic_dns_without_system_resolver() -> Result<()> {
    let s = UdpSocket::bind((Ip::LOCALHOST, 0))?;
    s.set_read_timeout(Some(Duration::from_secs(3)))?;
    let addr = s.local_addr()?;
    let worker = thread::spawn(move || {
        for i in 1..=5 {
            let mut buf = [0; 512];
            let (n, peer) = s.recv_from(&mut buf).unwrap();
            let q = Message::from_vec(&buf[..n]).unwrap();
            assert_eq!(
                q.queries[0].name().to_ascii().ends_with(".invalid."),
                i <= 2
            );
            let mut response = super::tests::reply(&buf[..n]);
            response[n + 12..].copy_from_slice(&[198, 18, 2, i]);
            s.send_to(&response, peer).unwrap();
        }
    });
    assert_eq!(
        detect(addr, index("lo0"), &AtomicBool::new(true)),
        Some(PushedRoute::cidr("198.18.0.0/15")?)
    );
    worker.join().unwrap();
    Ok(())
}

// One watcher per OpenVPN session. DNS I/O stays off the packet loop and
// outside the cross-process planning lock, including during tunnel changes.
pub(crate) struct Watch {
    alive: Arc<AtomicBool>,
    exclusions: Arc<Mutex<Vec<PushedRoute>>>,
    wake: std::sync::mpsc::SyncSender<()>,
    force: Arc<AtomicBool>,
    own: Arc<AtomicU32>,
}
impl Drop for Watch {
    fn drop(&mut self) {
        self.alive.store(false, Ordering::Release);
        let _ = self.wake.try_send(());
    }
}

fn verified(
    pools: &[guard::Entry],
    rows: &[guard::Entry],
    pushed: &[PushedRoute],
    reserved: &[Ip],
    own: u32,
) -> Vec<PushedRoute> {
    let mut out = vec![];
    for &(pool, iface) in pools {
        if iface == own || iface == 0 {
            continue;
        }
        // Predict the longest match after releasing our lease. A competing
        // interface (including an equal prefix) cannot prove proxy ownership.
        for &route in pushed.iter().filter(|r| r.allowed()) {
            let (wide, overlap) = if route.prefix < pool.prefix {
                (route, pool)
            } else {
                (pool, route)
            };
            if !wide.covers(overlap.net) {
                continue;
            }
            let Some(best) = rows
                .iter()
                .filter(|(r, i)| *i == iface && r.prefix <= overlap.prefix && r.covers(overlap.net))
                .map(|(r, _)| r.prefix)
                .max()
            else {
                continue;
            };
            let mut keep: Vec<_> = reserved.iter().copied().map(PushedRoute::host).collect();
            keep.extend(
                rows.iter()
                    .filter(|(r, i)| {
                        *i != own
                            && *i != iface
                            && r.prefix >= best
                            && (r.covers(overlap.net) || overlap.covers(r.net))
                    })
                    .map(|(r, _)| *r),
            );
            out.extend(without(vec![overlap], &keep));
        }
    }
    out.sort_unstable_by_key(|r| (r.net, r.prefix));
    out.dedup();
    out
}

impl Watch {
    pub(crate) fn start(enabled: bool, pushed: &[PushedRoute], dns: &Dns, ip: Ip, gw: Ip) -> Self {
        let (wake, events) = std::sync::mpsc::sync_channel(1);
        let state = Self {
            wake,
            force: Arc::default(),
            own: Arc::default(),
            alive: Arc::new(true.into()),
            exclusions: Arc::default(),
        };
        if !enabled || !pushed.iter().any(|r| r.allowed()) {
            return state;
        }
        let alive = state.alive.clone();
        let output = state.exclusions.clone();
        let force = state.force.clone();
        let current_interface = state.own.clone();
        let mut reserved = dns.servers.clone();
        reserved.extend([ip, gw]);
        let pushed = pushed.to_vec();
        let (ready, rx) = std::sync::mpsc::sync_channel(1);
        let _ = thread::Builder::new()
            .name("dns-preflight".into())
            .spawn(move || {
                let mut previous = None;
                let mut published = Vec::new();
                let mut next = Instant::now();
                let pools = Pools::default();
                let mut initial = Some(ready);
                while alive.load(Ordering::Acquire) {
                    let own = current_interface.load(Ordering::Acquire);
                    let mut base = primary();
                    base.extra = interfaces::Resolvers::discover(true);
                    base.extra.exclude_managed(&vec![]);
                    base.extra
                        .follow_routes(&mut base.servers, base.index, &vec![]);
                    // Never probe a VPN-provided DNS through the preflight path.
                    base.extra
                        .tunnels
                        .retain(|i, v| *i != own && !v.iter().any(|ip| reserved.contains(ip)));
                    base.extra.egress = base
                        .extra
                        .egress
                        .filter(|ep| ep.tunnel != own && !reserved.contains(&ep.server));
                    if force.swap(false, Ordering::AcqRel)
                        || previous.as_ref() != Some(&base)
                        || Instant::now() >= next
                    {
                        if previous.as_ref() != Some(&base) {
                            output.lock().unwrap().clear();
                        }
                        scan(&base, &alive, &pools);
                        previous = Some(base);
                        next = Instant::now() + FALLBACK;
                    }
                    if let Ok(rows) = guard::paths() {
                        *output.lock().unwrap() =
                            verified(&pools.lock().unwrap(), &rows, &pushed, &reserved, own);
                    }
                    let current = output.lock().unwrap().clone();
                    if current != published {
                        published = current;
                        if let Ok(cache) = crate::route_dir()
                            .and_then(|d| Ok(std::fs::File::open(d.join("Pushed"))?))
                        {
                            crate::route_events::signal(&cache);
                        }
                    }
                    if let Some(ready) = initial.take() {
                        let _ = ready.send(());
                    }
                    if let Err(std::sync::mpsc::RecvTimeoutError::Disconnected) =
                        events.recv_timeout(next.saturating_duration_since(Instant::now()))
                    {
                        break;
                    }
                }
            });
        let _ = rx.recv_timeout(Duration::from_millis(850));
        state
    }
    pub(crate) fn set_interface(&self, own: u32) {
        if self.own.swap(own, Ordering::AcqRel) != own {
            self.notify(false);
        }
    }
    pub(crate) fn notify(&self, force: bool) {
        if force {
            self.force.store(true, Ordering::Release);
        }
        let _ = self.wake.try_send(());
    }
    pub(crate) fn pools(&self) -> Vec<PushedRoute> {
        self.exclusions.lock().unwrap().clone()
    }
}

#[test]
fn startup_order_keeps_real_routes_and_recovers_when_proxy_leaves() -> Result<()> {
    let broad = PushedRoute::cidr("10.0.0.0/8")?;
    let pool = PushedRoute::cidr("10.42.7.0/24")?;
    let ip = Ip::new(10, 42, 7, 1);
    let evidence = [(pool, 7)];
    let calc = |rows: &[guard::Entry], samples: &[guard::Entry]| {
        let blocked = verified(samples, rows, &[broad], &[], 4);
        prioritize(vec![broad], &blocked, &[])
    };
    assert_eq!(calc(&[], &[]), vec![broad]);
    let first = calc(&evidence, &evidence);
    let later = calc(&[(broad, 4), (pool, 7)], &evidence);
    assert_eq!(later, first);
    assert!(!first.iter().any(|r| r.covers(ip)));
    assert!(first.iter().any(|r| r.covers(Ip::new(10, 42, 8, 1))));
    assert_eq!(calc(&[], &evidence), vec![broad]);
    assert_eq!(calc(&[(pool, 8)], &evidence), vec![broad]);
    let blocked = verified(&evidence, &evidence, &[broad], &[ip], 4);
    assert!(!blocked.iter().any(|r| r.covers(ip)));
    assert!(blocked.iter().any(|r| r.covers(pool.net)));
    for route in [
        pool,
        PushedRoute::host(ip),
        PushedRoute::cidr("10.42.7.0/25")?,
    ] {
        assert_eq!(
            verified(&evidence, &[(pool, 7), (route, 4)], &[route], &[], 4),
            vec![route]
        );
    }
    Ok(())
}

#[test]
fn custom_fake_ip_wins_over_pushed_public_host_only_with_matching_exit() -> Result<()> {
    let pool = infer([1, 2, 3, 4, 5].map(|i| Some(Ip::new(198, 99, 7, i)))).unwrap();
    assert_eq!(pool, PushedRoute::cidr("198.99.7.0/24")?);
    let host = PushedRoute::host(Ip::new(198, 99, 7, 25));
    let other = PushedRoute::host(Ip::new(198, 99, 8, 25));
    let half = PushedRoute::cidr("128.0.0.0/1")?;
    let calc = |rows: &[guard::Entry]| {
        let plan = vec![host, other];
        let exclude = verified(&[(pool, 7)], rows, &plan, &[], 4);
        without(plan, &exclude)
    };
    assert_eq!(calc(&[(half, 7), (host, 4)]), vec![other]);
    assert_eq!(calc(&[(half, 7)]), vec![other]);
    for rows in [
        vec![],
        vec![(half, 8)],
        vec![(half, 7), (pool, 8)],
        vec![(half, 7), (half, 8)],
    ] {
        assert_eq!(calc(&rows), vec![host, other]);
    }
    Ok(())
}
