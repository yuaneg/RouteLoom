// One loopback listener for all opted-in tunnels. No DNS names are persisted.
use super::*;
use hickory_proto::{
    op::{Message, MessageType, OpCode, ResponseCode},
    rr::{DNSClass, RData},
};
use network::index;
use socket2::{Socket, Type};
use std::io::Read;
use std::{
    net::{SocketAddr, TcpListener, TcpStream, UdpSocket},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Condvar,
    },
    time::Instant,
};

mod egress;
pub(crate) mod fake;
mod interfaces;
mod multi;

struct Line {
    #[cfg(test)]
    port: Option<u16>,
    active: AtomicBool,
    name: String,
    index: u32,
    grant: u64,
    status: std::sync::atomic::AtomicU8,
    routes: Arc<Vec<PushedRoute>>,
    dns: Dns,
}
type Lines = Vec<Arc<Line>>;
static LINES: Mutex<Lines> = Mutex::new(Vec::new());
static CHANGE: Condvar = Condvar::new();
static DIRTY: AtomicBool = AtomicBool::new(false);
// Three unused bits in the lease status byte carry coalesced change counters.
// The helper and the per-line planners run in separate processes.
static REVISION: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);
pub(super) fn network_changed() {
    let lines = LINES.lock().unwrap();
    if !lines.is_empty() {
        DIRTY.store(true, Ordering::Release);
        CHANGE.notify_one();
    }
}
pub(super) fn revision() -> u8 {
    REVISION.load(Ordering::Acquire)
}
fn publish_change() {
    let _ = REVISION.fetch_update(Ordering::AcqRel, Ordering::Acquire, |old| {
        Some((old & POOL_CHANGED) | (old.wrapping_add(16) & NETWORK_CHANGED))
    });
}

pub(super) struct Lease(Arc<Line>);
impl Lease {
    pub(super) fn status(&self) -> u8 {
        self.0.status.load(Ordering::Acquire)
    }
    pub(super) fn new(name: &str, grant: u64, routes: Arc<Vec<PushedRoute>>, dns: &Dns) -> Self {
        let l = Arc::new(Line {
            #[cfg(test)]
            port: None,
            active: true.into(),
            name: name.into(),
            index: index(name),
            grant,
            status: DNS_PENDING.into(),
            routes,
            dns: dns.clone(),
        });
        // Keep the original DNS ordering and replace a live plan atomically.
        let mut lines = LINES.lock().unwrap();
        if let Some(slot) = lines
            .iter_mut()
            .find(|old| old.grant == grant && old.name == name)
        {
            slot.active.store(false, Ordering::Release);
            *slot = l.clone();
        } else {
            lines.push(l.clone());
        }
        drop(lines);
        CHANGE.notify_one();
        Self(l)
    }
}
impl Drop for Lease {
    fn drop(&mut self) {
        self.0.active.store(false, Ordering::Release);
        LINES.lock().unwrap().retain(|l| !Arc::ptr_eq(&self.0, l));
        CHANGE.notify_one();
    }
}
fn scope(line: &Line, host: &str) -> Option<(bool, usize)> {
    // User restrictions precede server-supplied suffixes, even a more
    // specific one from another tunnel. Match whole labels only.
    let longest = |domains: &[String]| {
        domains
            .iter()
            .filter(|d| {
                host == d.as_str()
                    || host
                        .strip_suffix(d.as_str())
                        .is_some_and(|s| s.ends_with('.'))
            })
            .map(String::len)
            .max()
    };
    longest(&line.dns.only)
        .map(|n| (true, n))
        .or_else(|| longest(&line.dns.domains).map(|n| (false, n)))
}

fn choose<'a>(lines: &'a Lines, host: &str) -> Option<&'a Line> {
    lines
        .iter()
        .rev()
        .filter_map(|l| scope(l, host).map(|s| (s, l.as_ref())))
        .max_by_key(|(score, _)| *score)
        .map(|(_, line)| line)
        .or_else(|| lines.iter().find(|l| l.dns.full).map(AsRef::as_ref))
}

fn route(lines: &Lines, ip: Ip) -> Option<(u32, &Line)> {
    lines
        .iter()
        .rev()
        .filter_map(|l| {
            let prefix = l
                .routes
                .iter()
                .filter(|r| r.covers(ip))
                .map(|r| r.prefix)
                .max()?;
            Some((prefix, l.as_ref()))
        })
        .max_by_key(|(prefix, _)| *prefix)
}
fn owner(lines: &Lines, ip: Ip) -> Option<&Line> {
    route(lines, ip).map(|(_, line)| line)
}
#[derive(Clone, PartialEq, Default)]
struct Upstream {
    extra: interfaces::Resolvers,
    #[cfg(test)]
    port: Option<u16>,
    index: u32,
    servers: Vec<Ip>,
}
impl Upstream {
    fn available(&self) -> bool {
        self.extra.egress.is_some() || !self.extra.tunnels.is_empty() || !self.servers.is_empty()
    }
}

fn use_egress(lines: &Lines) -> bool {
    lines.iter().any(|l| l.dns.multi) && !lines.iter().any(|l| l.dns.native_only)
}

fn primary() -> Upstream {
    extern "C" {
        fn rl_primary_dns(out: *mut u8) -> u32;
    }
    let mut bytes = [[0u8; 4]; 3];
    let index = unsafe { rl_primary_dns(bytes.as_mut_ptr().cast()) };
    if index == 0 || guard::is_tun(index) {
        return Upstream::default();
    }
    let servers = bytes
        .into_iter()
        .map(Ip::from)
        .filter(|ip| {
            !ip.is_loopback() && !ip.is_unspecified() && !ip.is_multicast() && !ip.is_broadcast()
        })
        .collect();
    Upstream {
        extra: Default::default(),
        index,
        servers,
        #[cfg(test)]
        port: None,
    }
}
const LIMIT: Duration = Duration::from_millis(1400);
fn socket(kind: Type, interface: u32, timeout: Duration) -> Result<Socket> {
    let s = network::bound_socket(kind, interface)?;
    s.set_read_timeout(Some(timeout))?;
    s.set_write_timeout(Some(timeout))?;
    Ok(s)
}
fn read_frame(s: &mut TcpStream) -> Result<Vec<u8>> {
    let start = Instant::now();
    let mut size = [0; 2];
    s.read_exact(&mut size)?;
    let mut data = vec![0; u16::from_be_bytes(size) as usize];
    let mut left = &mut data[..];
    while !left.is_empty() {
        s.set_read_timeout(Some(
            LIMIT
                .checked_sub(start.elapsed())
                .context("DNS timeout")?
                .max(Duration::from_millis(1)),
        ))?;
        let n = s.read(left)?;
        ensure!(n != 0, "EOF");
        left = &mut left[n..];
    }
    Ok(data)
}
fn write_frame(s: &mut TcpStream, bytes: &[u8]) -> Result<()> {
    s.write_all(&u16::try_from(bytes.len())?.to_be_bytes())?;
    s.write_all(bytes)?;
    Ok(())
}
fn exchange(
    addr: SocketAddr,
    interface: u32,
    raw: &[u8],
    q: &Message,
    tcp: bool,
    timeout: Duration,
) -> Result<(Vec<u8>, Message)> {
    let mut request = raw.to_vec();
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut request[..2])
        .map_err(|_| anyhow::anyhow!("random ID"))?;
    let mut data = if tcp {
        let sock = socket(Type::STREAM, interface, timeout)?;
        sock.connect_timeout(&addr.into(), timeout)?;
        let mut s = TcpStream::from(sock);
        write_frame(&mut s, &request)?;
        read_frame(&mut s)?
    } else {
        let s = UdpSocket::from(socket(Type::DGRAM, interface, timeout)?);
        s.connect(addr)?;
        s.send(&request)?;
        let mut buf = vec![0; 65535];
        let n = s.recv(&mut buf)?;
        buf.truncate(n);
        buf
    };
    let m = Message::from_vec(&data)?;
    ensure!(
        data[..2] == request[..2]
            && m.metadata.message_type == MessageType::Response
            && m.metadata.op_code == OpCode::Query
            && m.queries == q.queries,
        "DNS response mismatch"
    );
    data[..2].copy_from_slice(&raw[..2]);
    Ok((data, m))
}
fn protect(lines: &Lines, m: &Message, skip: Option<PushedRoute>) -> Result<()> {
    if m.metadata.response_code != ResponseCode::NoError {
        return Ok(());
    }
    let targets: BTreeSet<_> = multi::addresses(m).collect();
    let requests: Vec<_> = targets
        .into_iter()
        .filter(|ip| !skip.is_some_and(|net| net.covers(*ip)))
        .filter_map(|ip| owner(lines, ip).map(|line| (line.grant, ip)))
        .take(16)
        .collect();
    manager::protect(&requests)
}
#[derive(Default)]
struct Health {
    passive: Mutex<fake::Passive>,
    pools: fake::Pools,
    preferences: Mutex<multi::Preferences>,
    pending: egress::Pending,
    failures: std::sync::atomic::AtomicUsize,
}
impl Health {
    fn record(&self, success: bool) {
        if success {
            self.failures.store(0, Ordering::Release);
        } else {
            self.failures.fetch_add(1, Ordering::AcqRel);
        }
    }
    fn degraded(&self) -> bool {
        self.failures.load(Ordering::Acquire) >= 3
    }
}
fn resolve(raw: &[u8], tcp: bool, base: &Upstream, health: &Arc<Health>) -> Result<Vec<u8>> {
    let q = Message::from_vec(raw)?;
    ensure!(
        q.metadata.message_type == MessageType::Query
            && q.metadata.op_code == OpCode::Query
            && q.queries.len() == 1
            && q.queries[0].query_class() == DNSClass::IN
            && q.signature.is_none(),
        "invalid DNS request"
    );
    let host = q.queries[0]
        .name()
        .to_ascii()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let lines = LINES.lock().unwrap().clone();
    let fail = || {
        let mut m = Message::error_msg(q.metadata.id, OpCode::Query, ResponseCode::ServFail);
        m.queries = q.queries.clone();
        m.metadata.recursion_desired = q.metadata.recursion_desired;
        m.metadata.recursion_available = true;
        m.to_vec().map_err(anyhow::Error::from)
    };
    if lines.is_empty() {
        return fail();
    }
    let query = Query {
        raw,
        tcp,
        message: &q,
        base,
        health,
    };
    let Some(((bytes, m), skip)) = query.select(&lines, &host) else {
        return fail();
    };
    if !same(&lines, &LINES.lock().unwrap())
        || (!m.metadata.truncation && protect(&lines, &m, skip).is_err())
    {
        return fail();
    }
    Ok(bytes)
}

type Answer = (Vec<u8>, Message);

struct Query<'a> {
    raw: &'a [u8],
    tcp: bool,
    message: &'a Message,
    base: &'a Upstream,
    health: &'a Arc<Health>,
}
impl Query<'_> {
    #[cfg(test)]
    fn answer(&self, lines: &Lines, host: &str) -> Option<Answer> {
        self.select(lines, host).map(|(answer, _)| answer)
    }
    fn select(&self, lines: &Lines, host: &str) -> Option<(Answer, Option<PushedRoute>)> {
        let selected = choose(lines, host);
        if selected.is_none_or(|l| scope(l, host).is_none())
            && lines
                .iter()
                .any(|l| l.dns.multi && (l.dns.full || selected.is_none()))
        {
            multi::resolve(self, lines, host)
        } else {
            let answer = self.lookup(selected, false);
            if selected.is_none() && !self.base.servers.is_empty() {
                self.health.record(answer.is_some());
            }
            answer.map(|a| (a, None))
        }
    }

    fn lookup(&self, line: Option<&Line>, compare: bool) -> Option<Answer> {
        let (servers, iface) = match line {
            Some(l) if index(&l.name) == l.index => (&l.dns.servers, l.index),
            Some(_) => return None,
            None => (&self.base.servers, self.base.index),
        };
        #[cfg(test)]
        let port = line.and_then(|l| l.port).or(self.base.port).unwrap_or(53);
        #[cfg(not(test))]
        let port = 53;
        self.send_to(servers, iface, port, line, compare)
    }

    fn send_to(
        &self,
        servers: &[Ip],
        iface: u32,
        port: u16,
        line: Option<&Line>,
        compare: bool,
    ) -> Option<Answer> {
        if servers.is_empty() {
            return None;
        }
        let timeout = if compare {
            LIMIT / servers.len() as u32
        } else {
            LIMIT
        };
        for &ip in servers {
            if line.is_some_and(|l| !l.active.load(Ordering::Acquire)) {
                return None;
            }
            if let Ok((bytes, m)) = exchange(
                (ip, port).into(),
                iface,
                self.raw,
                self.message,
                self.tcp,
                timeout,
            ) {
                if m.metadata.response_code == ResponseCode::ServFail
                    || (compare
                        && !matches!(
                            m.metadata.response_code,
                            ResponseCode::NoError | ResponseCode::NXDomain
                        ))
                {
                    continue;
                }
                return Some((bytes, m));
            }
        }
        None
    }
}
fn same(a: &Lines, b: &Lines) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(x, y)| Arc::ptr_eq(x, y))
}
type Job = Box<dyn FnOnce() -> Result<()> + Send>;
#[derive(Default)]
struct Workers<const MAX: usize>(Vec<std::sync::mpsc::SyncSender<Job>>);
impl<const MAX: usize> Workers<MAX> {
    // Zero queue: no stale queries waiting behind a failed upstream. Reuse
    // idle workers and retire them after an idle period or listener shutdown.
    fn dispatch(&mut self, mut job: Job) -> Result<()> {
        use std::sync::mpsc::{sync_channel, TrySendError};
        let mut i = 0;
        while i < self.0.len() {
            match self.0[i].try_send(job) {
                Ok(()) => return Ok(()),
                Err(TrySendError::Full(task)) => {
                    job = task;
                    i += 1;
                }
                Err(TrySendError::Disconnected(task)) => {
                    job = task;
                    self.0.swap_remove(i);
                }
            }
        }
        if self.0.len() < MAX {
            let (tx, rx) = sync_channel::<Job>(0);
            thread::Builder::new().spawn(move || {
                let _ = job();
                while let Ok(task) = rx.recv_timeout(Duration::from_secs(30)) {
                    let _ = task();
                }
            })?;
            self.0.push(tx);
        }
        Ok(())
    }
}
struct Server {
    udp: Arc<UdpSocket>,
    tcp: TcpListener,
    alive: Arc<AtomicBool>,
    health: Arc<Health>,
    base: Upstream,
}
impl Server {
    fn bind(base: Upstream) -> Result<Self> {
        let udp = UdpSocket::bind((Ip::LOCALHOST, 0))?;
        let tcp = TcpListener::bind(udp.local_addr()?)?;
        tcp.set_nonblocking(true)?;
        Ok(Self {
            udp: Arc::new(udp),
            tcp,
            base,
            health: Arc::default(),
            alive: Arc::new(AtomicBool::new(true)),
        })
    }
    fn run(self, beat: Arc<Mutex<Instant>>) -> Result<()> {
        let mut fds = [self.udp.as_raw_fd(), self.tcp.as_raw_fd()].map(|fd| libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        });
        let mut workers = Workers::<32>::default();
        while self.alive.load(Ordering::Acquire) {
            *beat.lock().unwrap() = Instant::now();
            if (self.base.extra.egress.is_some() || !self.base.extra.tunnels.is_empty())
                && self.health.passive.lock().unwrap().begin(Instant::now())
            {
                let (base, alive, health) =
                    (self.base.clone(), self.alive.clone(), self.health.clone());
                if thread::Builder::new()
                    .name("dns-verify".into())
                    .spawn(move || {
                        let before = health.pools.lock().unwrap().clone();
                        fake::scan(&base, &alive, &health.pools);
                        if alive.load(Ordering::Acquire) && before != *health.pools.lock().unwrap()
                        {
                            *health.preferences.lock().unwrap() = multi::Preferences::default();
                            REVISION.fetch_xor(POOL_CHANGED, Ordering::AcqRel);
                            manager::invalidate();
                        }
                        health.passive.lock().unwrap().finish(Instant::now());
                    })
                    .is_err()
                {
                    self.health.passive.lock().unwrap().finish(Instant::now());
                }
            }
            let ready = unsafe { libc::poll(fds.as_mut_ptr(), 2, 250) };
            if ready < 0 {
                if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                break;
            }
            if ready == 0 {
                continue;
            }
            for (i, fd) in fds.iter().enumerate() {
                if fd.revents & libc::POLLIN == 0 {
                    continue;
                }
                let health = self.health.clone();
                let task: Job = if i == 0 {
                    let mut buf = vec![0; 8192];
                    let (n, peer) = self.udp.recv_from(&mut buf)?;
                    if n == buf.len() || !peer.ip().is_loopback() {
                        continue;
                    }
                    buf.truncate(n);
                    let udp = self.udp.clone();
                    let base = self.base.clone();
                    Box::new(move || {
                        let reply = resolve(&buf, false, &base, &health)?;
                        udp.send_to(&reply, peer)?;
                        Ok(())
                    })
                } else {
                    let (mut stream, peer) = match self.tcp.accept() {
                        Ok(v) => v,
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                        Err(e) => return Err(e.into()),
                    };
                    if !peer.ip().is_loopback() {
                        continue;
                    }
                    let base = self.base.clone();
                    Box::new(move || {
                        // Darwin accepts from our nonblocking listener before any bytes
                        // are available. The worker uses blocking, deadline-bound I/O.
                        stream.set_nonblocking(false)?;
                        stream.set_read_timeout(Some(LIMIT))?;
                        stream.set_write_timeout(Some(LIMIT))?;
                        let reply = resolve(&read_frame(&mut stream)?, true, &base, &health)?;
                        write_frame(&mut stream, &reply)
                    })
                };
                workers.dispatch(task)?;
            }
        }
        Ok(())
    }
}
struct Running {
    _store: DnsStore,
    alive: Arc<AtomicBool>,
    health: Arc<Health>,
    beat: Arc<Mutex<Instant>>,
    worker: thread::JoinHandle<Result<()>>,
}
impl Drop for Running {
    fn drop(&mut self) {
        self.alive.store(false, Ordering::Release);
        self.health.pools.lock().unwrap().clear();
    }
}
fn stalled(beat: Instant) -> bool {
    beat.elapsed() > Duration::from_secs(3)
}
fn registration(lines: &Lines, base: &Upstream) -> Option<Dns> {
    if lines.is_empty() {
        return None;
    }
    let mut domains: BTreeSet<_> = lines
        .iter()
        .flat_map(|l| l.dns.domains.iter().chain(&l.dns.only).cloned())
        .collect();
    let full = lines
        .iter()
        .any(|l| l.dns.full || (l.dns.enhanced && base.available()));
    if full {
        domains.insert(String::new());
    }
    if domains.is_empty() {
        return None;
    }
    Some(Dns {
        servers: vec![Ip::LOCALHOST],
        domains: domains.into_iter().collect(),
        ..Dns::default()
    })
}
fn start(config: Dns, base: Upstream) -> Result<Running> {
    let server = Server::bind(base)?;
    let port = server.udp.local_addr()?.port();
    let alive = server.alive.clone();
    let health = server.health.clone();
    manager::watch_pools(&health.pools);
    let beat = Arc::new(Mutex::new(Instant::now()));
    let clock = beat.clone();
    let worker = thread::Builder::new().spawn(move || server.run(clock))?;
    match config.register("forward", port) {
        Ok(store) => Ok(Running {
            _store: store,
            health,
            alive,
            beat,
            worker,
        }),
        Err(e) => {
            alive.store(false, Ordering::Release);
            Err(e)
        }
    }
}
pub(super) fn supervise() {
    let mut running: Option<Running> = None;
    let mut prev = None;
    let mut fallback = Vec::new();
    let mut retry_at = Instant::now();
    let mut scan_at = Instant::now();
    let mut cached = Upstream::default();
    let mut last_lines = Vec::new();
    loop {
        let mut lines = LINES.lock().unwrap();
        while lines.is_empty() {
            if running.take().is_some() {
                network::rl_network_changed();
            }
            fallback.clear();
            retry_at = Instant::now();
            prev = None;
            last_lines.clear();
            cached = Upstream::default();
            lines = CHANGE.wait(lines).unwrap();
        }
        let snapshot = lines.clone();
        drop(lines);
        if running.as_ref().is_some_and(|r| r.health.degraded()) {
            retry_at = Instant::now() + Duration::from_secs(30);
            drop(running.take());
        }
        let event = DIRTY.swap(false, Ordering::AcqRel);
        let base = if Instant::now() < retry_at || !snapshot.iter().any(|l| l.dns.enhanced) {
            scan_at = retry_at;
            Upstream::default()
        } else {
            if event || Instant::now() >= scan_at || !same(&last_lines, &snapshot) {
                let mut upstream = primary();
                if use_egress(&snapshot) {
                    upstream.extra = interfaces::Resolvers::discover(true);
                    upstream.extra.exclude_managed(&snapshot);
                    upstream
                        .extra
                        .follow_routes(&mut upstream.servers, upstream.index, &snapshot);
                }
                cached = upstream;
                last_lines = snapshot.clone();
                scan_at = Instant::now() + fake::FALLBACK;
            }
            cached.clone()
        };
        if event {
            publish_change();
        }
        let desired = registration(&snapshot, &base).map(|cfg| (cfg, base));
        if desired != prev
            || desired.is_some()
                && running
                    .as_ref()
                    .is_none_or(|r| r.worker.is_finished() || stalled(*r.beat.lock().unwrap()))
        {
            drop(running.take());
            fallback.clear();
            prev = desired.clone();
            if let Some((config, base)) = desired {
                running = start(config, base)
                    .inspect_err(|e| eprintln!("智能 DNS 未启用：{e}"))
                    .ok();
                if running.is_none() {
                    for l in &snapshot {
                        if !l.dns.servers.is_empty() {
                            if let Ok(store) = l.dns.install(&l.name) {
                                fallback.push((l.grant, store));
                            }
                        }
                    }
                }
            }
            if running.is_some() || !fallback.is_empty() {
                network::connected();
            } else {
                network::rl_network_changed();
            }
        }
        for line in &snapshot {
            let state = if !line.dns.only.is_empty() && line.dns.servers.is_empty() {
                DNS_FAILED
            } else if running.is_some()
                && (!line.dns.servers.is_empty()
                    || (line.dns.enhanced
                        && prev.as_ref().is_some_and(|(_, base)| base.available())))
            {
                0
            } else if fallback.iter().any(|(id, _)| *id == line.grant) {
                DNS_FALLBACK
            } else if !line.dns.servers.is_empty() || line.dns.enhanced {
                DNS_FAILED
            } else {
                0
            };
            line.status.store(state, Ordering::Release);
        }
        let lines = LINES.lock().unwrap();
        if same(&snapshot, &lines) && !DIRTY.load(Ordering::Acquire) {
            drop(CHANGE.wait_timeout(lines, Duration::from_secs(1)).unwrap());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    pub(super) fn line(domain: &str, net: &str, full: bool) -> Arc<Line> {
        Arc::new(Line {
            port: None,
            active: true.into(),
            name: "lo0".into(),
            index: index("lo0"),
            grant: 1,
            status: DNS_PENDING.into(),
            routes: Arc::new(vec![PushedRoute::cidr(net).unwrap()]),
            dns: Dns {
                smart: true,
                enhanced: true,
                full,
                domains: if full { vec![] } else { vec![domain.into()] },
                servers: vec![Ip::LOCALHOST],
                ..Dns::default()
            },
        })
    }
    #[test]
    fn multi_line() {
        let a = line("corp.test", "10.0.0.0/8", false);
        let b = line("dev.corp.test", "10.24.0.0/16", false);
        let c = line("", "172.16.0.0/12", true);
        let mut lines = vec![a.clone(), b.clone()];
        let pick =
            |v: &Lines, h: &str, l: &Arc<Line>| std::ptr::eq(choose(v, h).unwrap(), l.as_ref());
        assert!(pick(&lines, "dev.corp.test", &b));
        assert!(pick(&lines, "x.dev.corp.test", &b));
        assert!(pick(&lines, "dev2.corp.test", &a));
        assert!(choose(&lines, "notcorp.test").is_none());
        assert!(std::ptr::eq(
            owner(&lines, "10.24.2.3".parse().unwrap()).unwrap(),
            b.as_ref()
        ));
        assert!(owner(&lines, "1.1.1.1".parse().unwrap()).is_none());
        assert_eq!(
            registration(&lines, &Upstream::default())
                .unwrap()
                .domains
                .len(),
            2
        );
        lines.insert(0, c.clone());
        assert!(pick(&lines, "other.test", &c));
        assert!(pick(&lines, "dev.corp.test", &b));
        lines.pop();
        assert!(pick(&lines, "x.dev.corp.test", &a));
        lines.push(line("corp.test", "10.23.0.0/16", false));
        assert!(pick(&lines, "corp.test", &a));
        assert!(registration(&lines, &Upstream::default())
            .unwrap()
            .domains
            .contains(&String::new()));
    }
    #[test]
    fn wire_policy() -> Result<()> {
        let mut d = Dns {
            smart: true,
            ..Dns::default()
        };
        let gw = "10.20.0.1".parse()?;
        assert_eq!(Dns::decode(&d.encode(), &[], gw)?, d);
        d.servers.push(gw);
        d.domains.push("corp.test".into());
        assert_eq!(Dns::decode(&d.encode(), &[], gw)?, d);
        assert!(Dns::decode("local-forward\nlocal-forward\n", &[], gw).is_err());
        assert!(Dns::decode(
            "local-forward\ndhcp-option DNS 127.0.0.1\ndhcp-option DOMAIN corp.test\n",
            &[],
            gw
        )
        .is_err());
        Ok(())
    }
    pub(super) fn reply(raw: &[u8]) -> Vec<u8> {
        let mut out = raw.to_vec();
        out[2] = 0x81;
        out[3] = 0x80;
        out[7] = 1;
        out.extend_from_slice(&[192, 12, 0, 1, 0, 1, 0, 0, 0, 15, 0, 4, 192, 0, 2, 42]);
        out
    }
    #[test]
    fn loopback_forward_and_stop() -> Result<()> {
        let udp = UdpSocket::bind((Ip::LOCALHOST, 0))?;
        let port = udp.local_addr()?.port();
        let tcp = TcpListener::bind(udp.local_addr()?)?;
        let up = Upstream {
            extra: Default::default(),
            index: index("lo0"),
            servers: vec![Ip::LOCALHOST],
            port: Some(port),
        };
        let srv = Server::bind(up)?;
        let addr = srv.udp.local_addr()?;
        let alive = srv.alive.clone();
        let worker = thread::spawn(move || srv.run(Arc::new(Mutex::new(Instant::now()))));
        let l = line("corp.test", "10.0.0.0/8", false);
        let lease = Lease::new("lo0", 1, l.routes.clone(), &l.dns);
        let mock = thread::spawn(move || -> Result<()> {
            let mut buf = [0; 1024];
            let (n, peer) = udp.recv_from(&mut buf)?;
            udp.send_to(&reply(&buf[..n]), peer)?;
            let (mut conn, _) = tcp.accept()?;
            let req = read_frame(&mut conn)?;
            write_frame(&mut conn, &reply(&req))
        });
        let raw=b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03git\x04corp\x04test\x00\x00\x01\x00\x01";
        let client = UdpSocket::bind((Ip::LOCALHOST, 0))?;
        client.set_read_timeout(Some(Duration::from_secs(4)))?;
        client.connect(addr)?;
        client.send(raw)?;
        let mut buf = [0; 1024];
        let n = client.recv(&mut buf)?;
        assert_eq!(&buf[..n], reply(raw));
        let mut conn = TcpStream::connect(addr)?;
        conn.set_read_timeout(Some(Duration::from_secs(4)))?;
        // Real TCP clients may connect before writing the frame, or split its header.
        thread::sleep(Duration::from_millis(30));
        let size = (raw.len() as u16).to_be_bytes();
        conn.write_all(&size[..1])?;
        thread::sleep(Duration::from_millis(10));
        conn.write_all(&size[1..])?;
        conn.write_all(&raw[..5])?;
        thread::sleep(Duration::from_millis(10));
        conn.write_all(&raw[5..])?;
        assert_eq!(read_frame(&mut conn)?, reply(raw));
        mock.join().unwrap()?;
        let bad = Lease::new(
            "missing0",
            2,
            Arc::default(),
            &Dns {
                domains: vec!["git.corp.test".into()],
                servers: vec![Ip::LOCALHOST],
                ..Dns::default()
            },
        );
        client.send(raw)?;
        let n = client.recv(&mut buf)?;
        assert_eq!(
            Message::from_vec(&buf[..n])?.metadata.response_code,
            ResponseCode::ServFail
        );
        drop(bad);
        drop(lease);
        client.send(raw)?;
        let n = client.recv(&mut buf)?;
        assert_eq!(
            Message::from_vec(&buf[..n])?.metadata.response_code,
            ResponseCode::ServFail
        );
        alive.store(false, Ordering::Release);
        worker.join().unwrap()?;
        Ok(())
    }
    #[test]
    fn registration_and_health() {
        let up = Upstream {
            servers: vec![Ip::LOCALHOST],
            index: index("lo0"),
            ..Default::default()
        };
        assert!(registration(&vec![], &up).is_none());
        let lines = vec![line("corp.test", "10.24.0.0/16", false)];
        assert_eq!(
            registration(&lines, &up).unwrap().domains,
            ["", "corp.test"]
        );
        let mut scoped = line("corp.test", "10.24.0.0/16", false);
        Arc::get_mut(&mut scoped).unwrap().dns.enhanced = false;
        assert_eq!(
            registration(&vec![scoped.clone()], &up).unwrap().domains,
            ["corp.test"]
        );
        Arc::get_mut(&mut scoped).unwrap().dns.domains.clear();
        assert!(registration(&vec![scoped], &up).is_none());
        let h = Health::default();
        for _ in 0..2 {
            h.record(false);
        }
        assert!(!h.degraded());
        h.record(false);
        assert!(h.degraded());
        h.record(true);
        assert!(!h.degraded());
        assert!(!stalled(Instant::now()));
        assert!(stalled(Instant::now() - Duration::from_secs(4)));
    }
    #[test]
    fn wrong_id_rejected() -> Result<()> {
        let s = UdpSocket::bind((Ip::LOCALHOST, 0))?;
        let addr = s.local_addr()?;
        let mock = thread::spawn(move || -> Result<()> {
            let mut buf = [0; 512];
            let (n, peer) = s.recv_from(&mut buf)?;
            let mut out = reply(&buf[..n]);
            out[0] ^= 1;
            s.send_to(&out, peer)?;
            Ok(())
        });
        let raw=b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03git\x04corp\x04test\x00\x00\x01\x00\x01";
        assert!(exchange(
            addr,
            index("lo0"),
            raw,
            &Message::from_vec(raw)?,
            false,
            LIMIT
        )
        .is_err());
        mock.join().unwrap()?;
        Ok(())
    }
    #[test]
    fn primary_probe() {
        let cfg = primary();
        assert!(cfg.servers.iter().all(|ip| !ip.is_loopback()));
        eprintln!(
            "primary interface {} servers {}",
            cfg.index,
            cfg.servers.len()
        );
    }
}

// This test never registers a default resolver. Only the child owns the store.
#[test]
#[ignore = "requires administrator; temporarily registers only a unique .test resolver"]
fn resolver_crash_cleanup() -> Result<()> {
    let flag = "ROUTELOOM_SCOPED_CHILD";
    if std::env::var_os(flag).is_some() {
        let domain = format!("rl-{}.test", std::process::id());
        let config = Dns {
            domains: vec![domain],
            servers: vec![Ip::LOCALHOST],
            ..Dns::default()
        };
        let mock = UdpSocket::bind((Ip::LOCALHOST, 0))?;
        let up = Upstream {
            extra: Default::default(),
            index: index("lo0"),
            servers: vec![Ip::LOCALHOST],
            port: Some(mock.local_addr()?.port()),
        };
        let _lease = Lease::new("lo0", 1, Arc::default(), &Dns::default());
        thread::spawn(move || -> Result<()> {
            let mut buf = [0; 4096];
            loop {
                let (n, peer) = mock.recv_from(&mut buf)?;
                let q = Message::from_vec(&buf[..n])?;
                let mut m = Message::response(q.metadata.id, OpCode::Query);
                m.metadata.recursion_available = true;
                m.queries = q.queries;
                if m.queries[0].query_type() == hickory_proto::rr::RecordType::A {
                    m.add_answer(hickory_proto::rr::Record::from_rdata(
                        m.queries[0].name().clone(),
                        1,
                        RData::A(hickory_proto::rr::rdata::A::new(192, 0, 2, 42)),
                    ));
                }
                mock.send_to(&m.to_vec()?, peer)?;
            }
        });
        let _active = start(config, up)?;
        thread::sleep(Duration::from_secs(15));
        return Ok(());
    }
    ensure!(unsafe { libc::geteuid() } == 0, "requires administrator");
    let mut child = Command::new(env::current_exe()?)
        .args(["--ignored", "--exact", "forward::resolver_crash_cleanup"])
        .env(flag, "1")
        .spawn()?;
    let suffix = format!("rl-{}.test", child.id());
    let wait = |present: bool| -> Result<()> {
        for _ in 0..50 {
            let out = Command::new("/usr/sbin/scutil").arg("--dns").output()?;
            ensure!(out.status.success(), "scutil failed");
            let text = String::from_utf8(out.stdout)?;
            let block = text.split("resolver #").find(|s| {
                s.lines().any(|l| {
                    l.split_once(':')
                        .is_some_and(|(k, v)| k.trim() == "domain" && v.trim() == suffix)
                })
            });
            if block.is_some() == present {
                if let Some(b) = block {
                    ensure!(b.contains("127.0.0.1"), "missing loopback: {b}");
                }
                return Ok(());
            }
            thread::sleep(Duration::from_millis(100));
        }
        anyhow::bail!("resolver visibility did not become {present}")
    };
    let registered = wait(true).and_then(|_| -> Result<()> {
        let out = Command::new("/usr/bin/dscacheutil")
            .args(["-q", "host", "-a", "name", &format!("probe.{suffix}")])
            .output()?;
        ensure!(
            String::from_utf8_lossy(&out.stdout).contains("192.0.2.42"),
            "system query failed"
        );
        Ok(())
    });
    let killed = child.kill();
    let _ = child.wait()?;
    wait(false)?;
    registered?;
    killed?;
    Ok(())
}
