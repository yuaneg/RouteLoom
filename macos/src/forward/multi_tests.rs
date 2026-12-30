use super::*;
use crate::forward::tests::{line, reply};
use std::sync::atomic::AtomicUsize;

const RAW: &[u8] =
    b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03git\x04corp\x04test\x00\x00\x01\x00\x01";
const HOST: &str = "git.corp.test";
const PUBLIC: [u8; 4] = [192, 0, 2, 55];
const A: [u8; 4] = [10, 1, 1, 20];
const B: [u8; 4] = [10, 2, 3, 40];

#[derive(Clone, Copy)]
enum Reply {
    Ip([u8; 4]),
    Error(u8),
    Silent,
}

struct Mock {
    port: u16,
    result: Arc<Mutex<Reply>>,
    requests: Arc<AtomicUsize>,
    live: Arc<AtomicBool>,
    worker: Option<thread::JoinHandle<()>>,
}
impl Mock {
    fn new(value: Reply) -> Self {
        let socket = UdpSocket::bind((Ip::LOCALHOST, 0)).unwrap();
        let port = socket.local_addr().unwrap().port();
        let result = Arc::new(Mutex::new(value));
        let requests = Arc::new(AtomicUsize::new(0));
        let live = Arc::new(AtomicBool::new(true));
        let (action, count, running) = (result.clone(), requests.clone(), live.clone());
        let worker = thread::spawn(move || {
            socket
                .set_read_timeout(Some(Duration::from_millis(50)))
                .unwrap();
            let mut buf = [0; 512];
            while running.load(Ordering::Acquire) {
                let Ok((n, addr)) = socket.recv_from(&mut buf) else {
                    continue;
                };
                count.fetch_add(1, Ordering::Relaxed);
                let mut out = reply(&buf[..n]);
                match *action.lock().unwrap() {
                    Reply::Ip(ip) => out[n + 12..].copy_from_slice(&ip),
                    Reply::Error(rcode) => {
                        out.truncate(n);
                        out[7] = 0;
                        out[3] |= rcode;
                    }
                    Reply::Silent => continue,
                }
                socket.send_to(&out, addr).unwrap();
            }
        });
        Self {
            port,
            result,
            requests,
            live,
            worker: Some(worker),
        }
    }
    fn count(&self) -> usize {
        self.requests.load(Ordering::Relaxed)
    }
    fn vpn(&self, subnet: &str, grant: u64) -> Arc<Line> {
        let mut connection = line("", subnet, true);
        let l = Arc::get_mut(&mut connection).unwrap();
        l.port = Some(self.port);
        l.grant = grant;
        l.dns.multi = true;
        connection
    }
    fn base(&self) -> Upstream {
        Upstream {
            extra: Default::default(),
            port: Some(self.port),
            index: index("lo0"),
            servers: vec![Ip::LOCALHOST],
        }
    }
}
impl Drop for Mock {
    fn drop(&mut self) {
        self.live.store(false, Ordering::Release);
        self.worker.take().unwrap().join().unwrap();
    }
}

fn ask(lines: &Lines, local: &Mock, health: &Arc<Health>) -> Option<Answer> {
    let query = Query {
        raw: RAW,
        message: &Message::from_vec(RAW).unwrap(),
        base: &local.base(),
        health,
        tcp: false,
    };
    let answer = query.answer(lines, HOST)?;
    assert_eq!(&answer.0[..2], &RAW[..2]);
    Some(answer)
}
fn lookup(lines: &Lines, local: &Mock, health: &Arc<Health>) -> [u8; 4] {
    let (_, m) = ask(lines, local, health).unwrap();
    let ip = addresses(&m).next().unwrap();
    ip.octets()
}

#[test]
fn two_full_lines_choose_by_ip_reuse_and_relearn() {
    let local = Mock::new(Reply::Ip(PUBLIC));
    let a = Mock::new(Reply::Error(3));
    let b = Mock::new(Reply::Ip(B));
    let lines = vec![a.vpn("10.1.0.0/16", 1), b.vpn("10.2.0.0/16", 2)];
    let health = Arc::default();
    assert_eq!(lookup(&lines, &local, &health), B);
    assert_eq!(lookup(&lines, &local, &health), B);
    assert_eq!((local.count(), a.count(), b.count()), (1, 1, 2));
    *b.result.lock().unwrap() = Reply::Error(2);
    *a.result.lock().unwrap() = Reply::Ip(A);
    assert_eq!(lookup(&lines, &local, &health), A);
    assert_eq!((local.count(), a.count(), b.count()), (2, 2, 3));
    let swapped = vec![lines[1].clone(), lines[0].clone()];
    assert_eq!(lookup(&swapped, &local, &Arc::default()), A);
}

#[test]
fn public_prefers_local_and_reconnect_invalidates_the_preference() {
    let local = Mock::new(Reply::Ip(PUBLIC));
    let a = Mock::new(Reply::Ip([192, 0, 2, 80]));
    let b = Mock::new(Reply::Error(3));
    let mut lines = vec![a.vpn("10.1.0.0/16", 1), b.vpn("10.2.0.0/16", 2)];
    let health = Arc::default();
    assert_eq!(lookup(&lines, &local, &health), PUBLIC);
    assert_eq!(lookup(&lines, &local, &health), PUBLIC);
    assert_eq!((local.count(), a.count(), b.count()), (2, 1, 1));
    lines[1] = b.vpn("10.2.0.0/16", 3);
    *b.result.lock().unwrap() = Reply::Ip(B);
    assert_eq!(lookup(&lines, &local, &health), B);
    assert_eq!((local.count(), a.count(), b.count()), (3, 2, 2));
}

#[test]
fn pins_and_server_suffixes_never_fan_out_even_on_failure() {
    let local = Mock::new(Reply::Ip(PUBLIC));
    let a = Mock::new(Reply::Error(3));
    let b = Mock::new(Reply::Ip(B));
    let mut lines = vec![a.vpn("10.1.0.0/16", 1), b.vpn("10.2.0.0/16", 2)];
    Arc::get_mut(&mut lines[0])
        .unwrap()
        .dns
        .only
        .push("corp.test".into());
    Arc::get_mut(&mut lines[1])
        .unwrap()
        .dns
        .domains
        .push(HOST.into());
    assert_eq!(
        ask(&lines, &local, &Arc::default())
            .unwrap()
            .1
            .metadata
            .response_code,
        ResponseCode::NXDomain
    );
    *a.result.lock().unwrap() = Reply::Error(2);
    assert!(ask(&lines, &local, &Arc::default()).is_none());
    assert_eq!((local.count(), a.count(), b.count()), (0, 2, 0));
    lines.remove(0);
    assert_eq!(lookup(&lines, &local, &Arc::default()), B);
    assert_eq!((local.count(), a.count(), b.count()), (0, 2, 1));
}

#[test]
fn longest_prefix_then_owning_line_then_registration_order() {
    let local = Mock::new(Reply::Ip(PUBLIC));
    let a = Mock::new(Reply::Ip(A));
    let b = Mock::new(Reply::Ip(B));
    let mut lines = vec![a.vpn("10.0.0.0/8", 1), b.vpn("10.2.0.0/16", 2)];
    assert_eq!(lookup(&lines, &local, &Arc::default()), B);
    *a.result.lock().unwrap() = Reply::Ip([10, 2, 1, 4]);
    assert_eq!(lookup(&lines, &local, &Arc::default()), B);
    lines[0] = a.vpn("10.1.0.0/16", 1);
    *a.result.lock().unwrap() = Reply::Ip(A);
    assert_eq!(lookup(&lines, &local, &Arc::default()), A);
    let host = [8, 8, 8, 8];
    lines[1] = b.vpn("8.8.8.8/32", 3);
    *b.result.lock().unwrap() = Reply::Ip(host);
    assert_eq!(lookup(&lines, &local, &Arc::default()), host);
}

#[test]
fn unresponsive_vpn_does_not_prevent_another_vpn_answer() {
    let local = Mock::new(Reply::Error(3));
    let a = Mock::new(Reply::Silent);
    let b = Mock::new(Reply::Ip(B));
    let lines = vec![a.vpn("10.1.0.0/16", 1), b.vpn("10.2.0.0/16", 2)];
    assert_eq!(lookup(&lines, &local, &Arc::default()), B);
}

#[test]
fn preference_is_bounded_and_does_not_extend_dns_ttl() {
    let mut cache = Preferences::default();
    let lines = vec![line("", "10.2.0.0/16", true)];
    let t = Instant::now();
    assert_eq!(cache.get(&lines, HOST, t), None);
    cache.remember(&lines, HOST, Source::Vpn(1), 2, t);
    assert_eq!(
        cache.get(&lines, HOST, t + Duration::from_secs(1)),
        Some(Source::Vpn(1))
    );
    assert_eq!(cache.get(&lines, HOST, t + Duration::from_secs(2)), None);
    cache.remember(&lines, HOST, Source::Native, 0, t);
    assert_eq!(cache.get(&lines, HOST, t), None);
    for i in 0..MAX_HOSTS + 3 {
        cache.remember(&lines, &i.to_string(), Source::Native, 5000, t);
    }
    assert_eq!(cache.hosts.len(), MAX_HOSTS);
    assert_eq!(cache.get(&lines, "9", t + Duration::from_secs(301)), None);
}

#[test]
fn cname_route_matches_but_an_unrelated_address_cannot_win() -> Result<()> {
    use hickory_proto::rr::{rdata::CNAME, Name, Record};
    let mut message = Message::from_vec(&reply(RAW))?;
    let lines = vec![line("", "10.2.0.0/16", true)];
    let paths = Paths::read(&Upstream::default());
    let alias = Name::from_ascii("backend.corp.test.")?;
    let mut target = message.answers[0].clone();
    target.name = alias.clone();
    target.data = RData::A(Ip::from(B).into());
    message.answers.push(target);
    assert_eq!(rank(&lines, Source::Vpn(1), &message, &paths).prefix, 0);
    message.answers[0] = Record::from_rdata(
        message.queries[0].name().clone(),
        4,
        RData::CNAME(CNAME(alias)),
    );
    assert_eq!(rank(&lines, Source::Vpn(1), &message, &paths).prefix, 16);
    assert_eq!(addresses(&message).collect::<Vec<_>>(), [Ip::from(B)]);
    message.metadata.truncation = true;
    assert!(!reusable(rank(&lines, Source::Vpn(1), &message, &paths)));
    Ok(())
}

#[test]
fn tcp_resolves_when_primary_is_unavailable() -> Result<()> {
    let upstream = TcpListener::bind((Ip::LOCALHOST, 0))?;
    let mut l = line("", "10.2.0.0/16", true);
    let vpn = Arc::get_mut(&mut l).unwrap();
    vpn.dns.multi = true;
    vpn.port = Some(upstream.local_addr()?.port());
    let worker = thread::spawn(move || -> Result<()> {
        let (mut stream, _) = upstream.accept()?;
        let raw = read_frame(&mut stream)?;
        let mut bytes = reply(&raw);
        bytes[raw.len() + 12..].copy_from_slice(&B);
        write_frame(&mut stream, &bytes)
    });
    let q = Query {
        raw: RAW,
        message: &Message::from_vec(RAW)?,
        base: &Upstream::default(),
        health: &Arc::default(),
        tcp: true,
    };
    let (bytes, m) = q.answer(&vec![l], HOST).unwrap();
    assert_eq!(&bytes[..2], &RAW[..2]);
    assert_eq!(addresses(&m).collect::<Vec<_>>(), [Ip::from(B)]);
    worker.join().unwrap()
}

#[test]
fn old_full_mode_is_unchanged_and_unselected_lines_are_excluded() {
    let local = Mock::new(Reply::Ip(PUBLIC));
    let a = Mock::new(Reply::Ip(A));
    let b = Mock::new(Reply::Ip(B));
    let mut lines = vec![a.vpn("10.1.0.0/16", 1), b.vpn("10.2.0.0/16", 2)];
    for l in &mut lines {
        Arc::get_mut(l).unwrap().dns.multi = false;
    }
    assert_eq!(lookup(&lines, &local, &Arc::default()), A);
    assert_eq!((local.count(), a.count(), b.count()), (0, 1, 0));
    Arc::get_mut(&mut lines[1]).unwrap().dns.multi = true;
    assert_eq!(lookup(&lines, &local, &Arc::default()), B);
    assert_eq!((local.count(), a.count(), b.count()), (1, 1, 1));
}

fn via_proxy(lines: &Lines, proxy: &Mock, local: &Mock, health: &Arc<Health>) -> Option<Answer> {
    let mut base = local.base();
    if use_egress(lines) {
        base.extra.egress = Some(egress::Endpoint::mock(proxy.port));
    }
    let q = Query {
        raw: RAW,
        message: &Message::from_vec(RAW).unwrap(),
        base: &base,
        health,
        tcp: false,
    };
    q.answer(lines, HOST)
}

#[test]
fn egress_public_fake_ip_and_real_ip_do_not_override_vpn_routes() {
    let local = Mock::new(Reply::Ip(PUBLIC));
    let fake = [198, 18, 0, 44];
    let proxy = Mock::new(Reply::Ip(fake));
    let a = Mock::new(Reply::Ip([9, 9, 9, 9]));
    let b = Mock::new(Reply::Error(3));
    let mut lines = vec![a.vpn("10.1.0.0/16", 1), b.vpn("10.2.0.0/16", 2)];
    let ask = |lines: &Lines, health: &Arc<Health>| {
        let (bytes, m) = via_proxy(lines, &proxy, &local, health).unwrap();
        assert_eq!(&bytes[..2], &RAW[..2]);
        let address = addresses(&m).next().unwrap();
        address.octets()
    };
    let health = Arc::default();
    assert_eq!(ask(&lines, &health), fake);
    *proxy.result.lock().unwrap() = Reply::Ip([1, 2, 3, 4]);
    assert_eq!(ask(&lines, &health), [1, 2, 3, 4]);
    assert_eq!(
        (local.count(), proxy.count(), a.count(), b.count()),
        (2, 2, 2, 2)
    );
    *b.result.lock().unwrap() = Reply::Ip(B);
    *proxy.result.lock().unwrap() = Reply::Ip(fake);
    let health = Arc::default();
    assert_eq!(ask(&lines, &health), B);
    assert_eq!(ask(&lines, &health), B);
    assert_eq!(
        (local.count(), proxy.count(), a.count(), b.count()),
        (3, 3, 3, 4)
    );
    lines[0] = a.vpn("9.9.9.9/32", 3);
    assert_eq!(ask(&lines, &health), [9, 9, 9, 9]);
}

#[test]
fn egress_unavailable_falls_back_recovers_and_respects_scopes() {
    let local = Mock::new(Reply::Ip(PUBLIC));
    let proxy = Mock::new(Reply::Error(2));
    let a = Mock::new(Reply::Error(2));
    let mut lines = vec![a.vpn("10.1.0.0/16", 1)];
    let h = Arc::default();
    let ask = |lines: &Lines| {
        via_proxy(lines, &proxy, &local, &h)
            .and_then(|(_, m)| addresses(&m).next().map(|ip| ip.octets()))
    };
    assert_eq!(ask(&lines), Some(PUBLIC));
    *proxy.result.lock().unwrap() = Reply::Silent;
    assert_eq!(ask(&lines), Some(PUBLIC));
    *proxy.result.lock().unwrap() = Reply::Ip([9, 9, 9, 9]);
    assert_eq!(ask(&lines), Some([9, 9, 9, 9]));
    assert!(!h.degraded());
    assert_eq!((local.count(), proxy.count()), (3, 3));
    Arc::get_mut(&mut lines[0])
        .unwrap()
        .dns
        .only
        .push(HOST.into());
    assert_eq!(ask(&lines), None);
    assert_eq!((local.count(), proxy.count()), (3, 3));
    let l = Arc::get_mut(&mut lines[0]).unwrap();
    l.dns.only.clear();
    l.dns.full = false;
    assert_eq!(ask(&lines), Some([9, 9, 9, 9]));
    Arc::get_mut(&mut lines[0]).unwrap().dns.native_only = true;
    assert_eq!(ask(&lines), Some(PUBLIC));
    assert_eq!((local.count(), proxy.count()), (5, 4));
}

#[test]
fn egress_tcp_works_without_primary_dns() -> Result<()> {
    let upstream = TcpListener::bind((Ip::LOCALHOST, 0))?;
    let base = Upstream {
        extra: interfaces::Resolvers {
            egress: Some(egress::Endpoint::mock(upstream.local_addr()?.port())),
            ..Default::default()
        },
        ..Default::default()
    };
    let mut l = line("private.example", "10.2.0.0/16", false);
    Arc::get_mut(&mut l).unwrap().dns.multi = true;
    let lines = vec![l];
    assert!(registration(&lines, &base)
        .unwrap()
        .domains
        .contains(&String::new()));
    let worker = thread::spawn(move || -> Result<()> {
        let (mut stream, _) = upstream.accept()?;
        let raw = read_frame(&mut stream)?;
        write_frame(&mut stream, &reply(&raw))
    });
    let q = Query {
        raw: RAW,
        message: &Message::from_vec(RAW)?,
        base: &base,
        health: &Arc::default(),
        tcp: true,
    };
    assert_eq!(q.answer(&lines, HOST).unwrap().0, reply(RAW));
    worker.join().unwrap()
}

#[test]
fn concurrent_identical_questions_keep_their_ids_and_use_egress() {
    let local = Mock::new(Reply::Ip(PUBLIC));
    let proxy = UdpSocket::bind((Ip::LOCALHOST, 0)).unwrap();
    proxy
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut base = local.base();
    base.extra.egress = Some(egress::Endpoint::mock(proxy.local_addr().unwrap().port()));
    let h = Arc::default();
    thread::scope(|threads| {
        let lookup = |id: u8| {
            let mut raw = RAW.to_vec();
            raw[0] = id;
            let q = Query {
                raw: &raw,
                message: &Message::from_vec(&raw).unwrap(),
                tcp: false,
                base: &base,
                health: &h,
            };
            let (out, _) = q
                .health
                .pending
                .lookup(&q, base.extra.egress.unwrap())
                .unwrap();
            assert_eq!(out, reply(&raw));
        };
        threads.spawn(move || lookup(3));
        let mut buf = [0u8; 1024];
        let (n, peer) = proxy.recv_from(&mut buf).unwrap();
        threads.spawn(move || lookup(7));
        thread::sleep(Duration::from_millis(60));
        proxy.send_to(&reply(&buf[..n]), peer).unwrap();
    });
    assert_eq!(local.count(), 0);
}

#[test]
fn native_host_route_beats_proxy_fake_ip_without_vpn_dns() {
    let proxy = Mock::new(Reply::Ip([198, 18, 0, 7]));
    let local = Mock::new(Reply::Ip([203, 0, 113, 42]));
    let mut line = line("private.test", "203.0.113.42/32", false);
    let dns = &mut Arc::get_mut(&mut line).unwrap().dns;
    dns.multi = true;
    dns.servers.clear();
    let lines = vec![line];
    let health = Arc::default();
    let (_, answer) = via_proxy(&lines, &proxy, &local, &health).unwrap();
    assert_eq!(addresses(&answer).next(), Some(Ip::new(203, 0, 113, 42)));
    *local.result.lock().unwrap() = Reply::Ip([203, 0, 113, 43]);
    let (_, answer) = via_proxy(&lines, &proxy, &local, &health).unwrap();
    assert_eq!(addresses(&answer).next(), Some(Ip::new(198, 18, 0, 7)));
    assert_eq!((local.count(), proxy.count()), (2, 2));
}

#[test]
fn egress_negative_answers_are_final_unless_vpn_has_a_route() {
    let proxy = Mock::new(Reply::Error(3));
    let local = Mock::new(Reply::Ip(PUBLIC));
    let vpn = Mock::new(Reply::Ip([9, 9, 9, 9]));
    let lines = vec![vpn.vpn("10.1.0.0/16", 1)];
    let ask = || {
        via_proxy(&lines, &proxy, &local, &Arc::default())
            .unwrap()
            .1
    };
    assert_eq!(ask().metadata.response_code, ResponseCode::NXDomain);
    *proxy.result.lock().unwrap() = Reply::Error(0);
    assert!(ask().answers.is_empty());
    *vpn.result.lock().unwrap() = Reply::Ip(A);
    *proxy.result.lock().unwrap() = Reply::Error(2);
    assert_eq!(addresses(&ask()).next(), Some(Ip::from(A)));
    assert_eq!(local.count(), 3);
}

#[test]
fn other_ipv4_routes_select_the_corresponding_interface_dns() -> Result<()> {
    let mut paths = Paths {
        pools: vec![],
        primary: 2,
        rows: vec![
            (
                PushedRoute {
                    net: Ip::UNSPECIFIED,
                    prefix: 0,
                },
                5,
            ),
            (PushedRoute::cidr("192.168.20.0/24")?, 2),
            (PushedRoute::cidr("172.25.0.0/16")?, 11),
        ],
    };
    let lines = vec![line("", "10.2.0.0/16", true)];
    let score = |paths: &Paths, src, ip: Ip| {
        let mut m = Message::from_vec(&reply(RAW)).unwrap();
        m.answers[0].data = RData::A(ip.into());
        rank(&lines, src, &m, paths)
    };
    let public = Ip::new(9, 9, 9, 9);
    let lan = Ip::new(192, 168, 20, 25);
    let proxy = score(&paths, Source::Egress(5), public);
    assert!(proxy > score(&paths, Source::Native, public));
    assert!(score(&paths, Source::Native, lan) > proxy);
    assert!(score(&paths, Source::Tunnel(11), Ip::new(172, 25, 1, 2)) > proxy);
    assert!(score(&paths, Source::Native, Ip::from(B)) > proxy);
    paths.rows.clear();
    assert!(score(&paths, Source::Native, public) > score(&paths, Source::Egress(5), public));
    Ok(())
}

#[test]
fn synthetic_addresses_are_scoped_to_the_returning_interface() -> Result<()> {
    let lines = vec![line("private.test", "10.1.0.0/16", false)];
    let mut msg = Message::from_vec(&reply(RAW))?;
    msg.answers[0].data = RData::A(hickory_proto::rr::rdata::A(Ip::from(A)));
    let pool = PushedRoute::cidr("10.1.1.0/24")?;
    let paths = Paths {
        primary: 2,
        pools: vec![(pool, 7)],
        rows: vec![(pool, 7)],
    };
    for source in [Source::Egress(7), Source::Tunnel(7)] {
        let score = rank(&lines, source, &msg, &paths);
        assert_eq!(score.prefix, 0);
        assert!(score.synthetic);
    }
    for source in [
        Source::Tunnel(8),
        Source::Native,
        Source::Vpn(lines[0].grant),
    ] {
        let score = rank(&lines, source, &msg, &paths);
        assert_eq!(score.prefix, 16);
        assert!(!score.synthetic);
    }
    Ok(())
}

#[test]
fn fake_private_pool_cannot_steal_a_real_vpn_answer() -> Result<()> {
    let local = Mock::new(Reply::Ip(PUBLIC));
    let proxy = Mock::new(Reply::Ip(A));
    let vpn = Mock::new(Reply::Ip(B));
    let lines = vec![
        vpn.vpn("10.0.0.0/8", 2),
        line("private.test", "10.1.1.0/24", false),
    ];
    let pool = PushedRoute::cidr("10.1.1.0/24")?;
    let mut base = local.base();
    base.extra.egress = Some(egress::Endpoint::mock(proxy.port));
    let health = Arc::new(Health::default());
    health.pools.lock().unwrap().push((pool, u32::MAX));
    let q = Query {
        raw: RAW,
        message: &Message::from_vec(RAW)?,
        base: &base,
        health: &health,
        tcp: false,
    };
    let ((_, m), skip) = q.select(&lines, HOST).unwrap();
    assert_eq!(addresses(&m).next(), Some(Ip::from(B)));
    assert_eq!(skip, None);
    *vpn.result.lock().unwrap() = Reply::Error(3);
    let ((_, m), skip) = q.select(&lines, HOST).unwrap();
    assert_eq!(addresses(&m).next(), Some(Ip::from(A)));
    assert_eq!(skip, Some(pool));
    Ok(())
}

#[test]
fn only_external_answers_request_background_validation() {
    let local = Mock::new(Reply::Ip(PUBLIC));
    let proxy = Mock::new(Reply::Ip(PUBLIC));
    let vpn = Mock::new(Reply::Ip([198, 18, 1, 2]));
    let lines = vec![vpn.vpn("10.1.0.0/16", 1)];
    let health = Arc::new(Health::default());
    let now = Instant::now();
    health.passive.lock().unwrap().finish(now);
    via_proxy(&lines, &proxy, &local, &health).unwrap();
    assert!(!health.passive.lock().unwrap().begin(Instant::now()));
    *proxy.result.lock().unwrap() = Reply::Ip([198, 18, 1, 3]);
    via_proxy(&lines, &proxy, &local, &health).unwrap();
    assert!(health.passive.lock().unwrap().begin(Instant::now()));
    assert!(health.pools.lock().unwrap().is_empty());
    assert_eq!(local.count(), 2);
}
