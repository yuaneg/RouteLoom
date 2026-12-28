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
    cache.remember(&lines, HOST, Some(1), 2, t);
    assert_eq!(
        cache.get(&lines, HOST, t + Duration::from_secs(1)),
        Some(Some(1))
    );
    assert_eq!(cache.get(&lines, HOST, t + Duration::from_secs(2)), None);
    cache.remember(&lines, HOST, None, 0, t);
    assert_eq!(cache.get(&lines, HOST, t), None);
    for i in 0..MAX_HOSTS + 3 {
        cache.remember(&lines, &i.to_string(), None, 5000, t);
    }
    assert_eq!(cache.hosts.len(), MAX_HOSTS);
    assert_eq!(cache.get(&lines, "9", t + Duration::from_secs(301)), None);
}

#[test]
fn cname_route_matches_but_an_unrelated_address_cannot_win() -> Result<()> {
    use hickory_proto::rr::{rdata::CNAME, Name, Record};
    let mut message = Message::from_vec(&reply(RAW))?;
    let lines = vec![line("", "10.2.0.0/16", true)];
    let alias = Name::from_ascii("backend.corp.test.")?;
    let mut target = message.answers[0].clone();
    target.name = alias.clone();
    target.data = RData::A(Ip::from(B).into());
    message.answers.push(target);
    assert_eq!(rank(&lines, Some(1), &message).prefix, 0);
    message.answers[0] = Record::from_rdata(
        message.queries[0].name().clone(),
        4,
        RData::CNAME(CNAME(alias)),
    );
    assert_eq!(rank(&lines, Some(1), &message).prefix, 16);
    assert_eq!(addresses(&message).collect::<Vec<_>>(), [Ip::from(B)]);
    message.metadata.truncation = true;
    assert!(!reusable(rank(&lines, Some(1), &message)));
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
