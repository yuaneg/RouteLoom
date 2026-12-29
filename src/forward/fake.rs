// Probe only independently discovered DNS endpoints, never our own resolver.
// The result is scoped to the current listener and external interface.
use super::*;
use hickory_proto::rr::{Name, RecordType};

pub(super) type Pools = Arc<Mutex<Vec<guard::Entry>>>;

fn infer(samples: [Option<Ip>; 5]) -> Option<PushedRoute> {
    // Two independent nonexistent names plus at least two public names.
    // A captive portal returning the same IP for everything is not a pool.
    let a = samples[0]?;
    let b = samples[1]?;
    let benchmark = matches!(a.octets(), [198, 18 | 19, ..]);
    if !benchmark && !a.is_private() {
        return None;
    }
    let pool = if benchmark {
        PushedRoute {
            net: Ip::new(198, 18, 0, 0),
            prefix: 15,
        }
    } else {
        // Never extrapolate an arbitrary private allocation beyond one /24.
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
    if let Some(p) = base.extra.mihomo.filter(|p| p.current()) {
        inspect(p.tunnel, (Ip::LOCALHOST, p.port).into(), index("lo0"));
    } else {
        for (&i, servers) in base.extra.tunnels.iter().take(8) {
            if guard::is_tun(i) {
                if let Some(ip) = servers.first() {
                    inspect(i, (*ip, 53).into(), i);
                }
            }
        }
    }
    if alive.load(Ordering::Acquire) {
        *pools.lock().unwrap() = found;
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
    assert!(infer([1, 2, 3, 4, 5].map(|i| Some(Ip::new(8, 8, 8, i)))).is_none());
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
