// Read only local ClashX Meta DIRECT failures. Active exceptions remain lease-scoped.
use super::*;
use std::net::ToSocketAddrs;

fn candidate(line: &str) -> Option<(String, Ip)> {
    let event: serde_json::Value = serde_json::from_str(line).ok()?;
    if event["type"] != "warning" {
        return None;
    }
    let msg = event["payload"]
        .as_str()?
        .strip_prefix("[TCP] dial DIRECT ")?;
    let (source, rest) = msg.rsplit_once(" --> ")?;
    if !source.contains(" 127.0.0.1:") && !source.contains(" [::1]:") {
        return None;
    }
    let (target, err) = rest.split_once(" error: dial tcp ")?;
    let (host, port) = target.rsplit_once(':')?;
    let (remote, _) = err.split_once(": ")?;
    let addr = remote.parse::<std::net::SocketAddrV4>().ok()?;
    if !valid_suffix(host) || port.parse::<u16>().ok()? != addr.port() {
        return None;
    }
    Some((host.to_ascii_lowercase(), *addr.ip()))
}

fn verified(host: &str, ip: Ip, routes: &[PushedRoute], name: &str) -> bool {
    if !routes.iter().any(|r| r.covers(ip)) {
        return false;
    }
    resolve(host, routes, name) == Some(ip)
}

fn connect() -> Option<UnixStream> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let mut sockets = vec![];
    for file in fs::read_dir("/private/tmp").ok()?.flatten() {
        let n = file.file_name();
        let Some(n) = n.to_str() else { continue };
        if !n.starts_with("clashx_meta_") || !n.ends_with(".sock") {
            continue;
        }
        let Ok(m) = file.metadata() else { continue };
        if m.uid() == 0 && m.file_type().is_socket() {
            sockets.push((m.mtime(), file.path()))
        }
    }
    sockets.sort_unstable();
    for (_, path) in sockets.into_iter().rev().take(16) {
        let Ok(mut stream) = UnixStream::connect(path) else {
            continue;
        };
        if peer(&stream).ok() != Some(0) {
            continue;
        }
        stream.set_read_timeout(Some(Duration::from_secs(1))).ok()?;
        stream
            .set_write_timeout(Some(Duration::from_secs(1)))
            .ok()?;
        stream
            .write_all(b"GET /logs?level=warning HTTP/1.0\r\nHost: localhost\r\n\r\n")
            .ok()?;
        return Some(stream);
    }
    None
}

fn resolve(host: &str, routes: &[PushedRoute], name: &str) -> Option<Ip> {
    let mut addresses = (host, 0).to_socket_addrs().ok()?;
    let std::net::IpAddr::V4(ip) = addresses.next()?.ip() else {
        return None;
    };
    if addresses.any(|a| a.ip() != std::net::IpAddr::V4(ip)) || !routes.iter().any(|r| r.covers(ip))
    {
        return None;
    }
    (egress(ip).as_deref() == Some(name)).then_some(ip)
}

fn revalidate(
    history: &[String],
    mut valid: impl FnMut(&str) -> Option<bool>,
) -> Option<BTreeSet<String>> {
    let mut next = BTreeSet::new();
    for host in history {
        if valid(host)? {
            next.insert(host.clone());
        }
    }
    Some(next)
}

#[test]
fn network_recovery_retries_unreachable_names() {
    let history = vec!["git.example".into(), "wiki.example".into()];
    let initial = revalidate(&history, |host| Some(host.starts_with("git"))).unwrap();
    assert_eq!(initial.len(), 1);
    assert!(revalidate(&history, |_| None).is_none());
    assert_eq!(revalidate(&history, |_| Some(true)).unwrap().len(), 2);
    assert!(revalidate(&history, |_| Some(false)).unwrap().is_empty());
}

pub(super) fn start(
    lease: &ProxyLease,
    name: String,
    routes: Vec<PushedRoute>,
    cached: Vec<String>,
    notify: std::sync::mpsc::SyncSender<String>,
) {
    let key = lease.0.clone();
    let _ = thread::Builder::new()
        .name("proxy-discovery".into())
        .spawn(move || {
            // Retain the full per-profile history, including names that failed
            // during the last transition. Never remove explicit exceptions.
            let mut history = cached;
            let mut learned = BTreeSet::new();
            let mut generation = None;
            let mut refresh = Instant::now();
            let mut retry = None;
            let mut reader = None;
            let mut reconnect = Instant::now();
            let mut line = String::new();
            let mut last = Instant::now();
            let mut count = 0;
            loop {
                if !PROXY_STATE.lock().unwrap().lines.contains_key(&key) {
                    return;
                }
                let current = network::generation();
                let changed = generation != Some(current);
                if changed
                    || retry.is_some_and(|t| Instant::now() >= t)
                    || refresh.elapsed() >= Duration::from_secs(60)
                {
                    generation = Some(current);
                    let Some(next) = revalidate(&history, |host| {
                        if network::generation() != current
                            || !PROXY_STATE.lock().unwrap().lines.contains_key(&key)
                        {
                            return None;
                        }
                        Some(resolve(host, &routes, &name).is_some())
                    }) else {
                        continue;
                    };
                    if network::generation() != current {
                        continue;
                    }
                    let mut state = PROXY_STATE.lock().unwrap();
                    let Some(set) = state.lines.get_mut(&key) else {
                        return;
                    };
                    let before = set.clone();
                    for d in learned.difference(&next) {
                        set.remove(d);
                    }
                    learned.retain(|d| next.contains(d));
                    for d in next {
                        if set.insert(d.clone()) {
                            learned.insert(d);
                        }
                    }
                    if before != *set || changed {
                        state.sync();
                    }
                    refresh = Instant::now();
                    retry = if changed && !history.is_empty() {
                        Some(refresh + Duration::from_secs(3))
                    } else {
                        None
                    };
                }
                if reader.is_none() {
                    if Instant::now() < reconnect {
                        thread::sleep(Duration::from_millis(200));
                        continue;
                    }
                    reader = connect().map(BufReader::new);
                    reconnect = Instant::now() + Duration::from_secs(5);
                    if reader.is_none() {
                        continue;
                    }
                }
                let input = reader.as_mut().unwrap();
                match input.read_line(&mut line) {
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                        ) =>
                    {
                        continue
                    }
                    Ok(n) if n > 0 && line.len() < 16384 => {}
                    _ => {
                        reader = None;
                        line.clear();
                        reconnect = Instant::now() + Duration::from_secs(5);
                        continue;
                    }
                }
                let event = candidate(&line);
                line.clear();
                let Some((host, ip)) = event else { continue };
                if learned.contains(&host) || !routes.iter().any(|r| r.covers(ip)) {
                    continue;
                }
                if last.elapsed() >= Duration::from_secs(1) {
                    last = Instant::now();
                    count = 0;
                }
                if count >= 8 {
                    continue;
                }
                count += 1;
                if !verified(&host, ip, &routes, &name) {
                    continue;
                }
                let mut state = PROXY_STATE.lock().unwrap();
                let Some(set) = state.lines.get_mut(&key) else {
                    return;
                };
                if set.insert(host.clone()) {
                    let _ = notify.try_send(host.clone());
                    if !history.contains(&host) {
                        history.push(host.clone());
                    }
                    learned.insert(host);
                    state.sync();
                }
            }
        });
}

#[test]
fn direct_warning() {
    let msg="[TCP] dial DIRECT (match RuleSet/cncidr) 127.0.0.1:1234(browser) --> git.example.test:443 error: dial tcp 10.20.30.40:443: connect: connection refused";
    let parse = |s: &str| candidate(&serde_json::json!({"type":"warning","payload":s}).to_string());
    assert_eq!(
        parse(msg),
        Some(("git.example.test".into(), Ip::new(10, 20, 30, 40)))
    );
    for (a, b) in [
        ("DIRECT", "Proxy"),
        ("127.0.0.1", "10.0.0.1"),
        ("git.", "*."),
        (":443 error", ":80 error"),
        ("git.example.test", "10.20.30.40"),
    ] {
        assert!(parse(&msg.replace(a, b)).is_none());
    }
}

#[test]
#[ignore = "requires local ClashX Meta and a connected test VPN"]
fn local_probe() -> Result<()> {
    let host = env::var("RL_PROBE_HOST")?;
    ensure!(valid_suffix(&host), "invalid probe host");
    let ip: Ip = env::var("RL_PROBE_IP")?.parse()?;
    let name = env::var("RL_PROBE_TUN")?;
    assert!(!verified(&host, ip, &[], &name));
    assert!(!verified(
        &host,
        ip,
        &[PushedRoute::host(ip)],
        "utun-invalid"
    ));
    let (owner, _) = ProxyLease::acquire(BTreeSet::new());
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    start(
        &owner,
        name.clone(),
        vec![PushedRoute::host(ip)],
        vec![],
        tx,
    );
    thread::sleep(Duration::from_millis(400));
    let mut child = Command::new("/usr/bin/curl")
        .args([
            "-q",
            "--noproxy",
            "",
            "-x",
            "http://127.0.0.1:7890",
            "--max-time",
            "5",
            "-o",
            "/dev/null",
            &format!("https://{host}/"),
        ])
        .stderr(Stdio::null())
        .spawn()?;
    let _ = child.wait();
    let expected = BTreeSet::from([host.as_str()]);
    let matched = PROXY_STATE.lock().unwrap().union() == expected;
    assert!(matched);
    let received = rx.try_recv()?;
    assert_eq!(received, host);
    let id = format!(
        "probe-{}-{}",
        std::process::id(),
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
    );
    domain_cache::remember(&id, received)?;
    let cached = domain_cache::load(&id);
    fs::remove_file(domain_cache::file(&id)?)?;
    assert_eq!(cached, vec![host.clone()]);
    drop(owner);
    assert!(PROXY_STATE.lock().unwrap().union().is_empty());
    Ok(())
}

#[test]
#[ignore = "requires a reachable VPN host and macOS dynamic store"]
fn live_network_recovery() -> Result<()> {
    let host = env::var("RL_PROBE_HOST")?;
    let ip: Ip = env::var("RL_PROBE_IP")?.parse()?;
    let name = env::var("RL_PROBE_TUN")?;
    let expected = BTreeSet::from([host.as_str()]);
    let cached = vec![host.clone()];
    let (next, _) = ProxyLease::acquire(BTreeSet::new());
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    start(&next, name, vec![PushedRoute::host(ip)], cached, tx);
    for _ in 0..50 {
        if PROXY_STATE.lock().unwrap().union() == expected {
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    let restored = PROXY_STATE.lock().unwrap().union() == expected;
    assert!(restored && rx.try_recv().is_err());
    // Simulate a TUN rebuild without touching the real proxy preferences.
    let _subscription = network::start().context("network watch")?;
    PROXY_STATE
        .lock()
        .unwrap()
        .lines
        .get_mut(&next.0)
        .unwrap()
        .remove(&host);
    let started = Instant::now();
    network::rl_network_changed();
    while started.elapsed() < Duration::from_millis(2600) {
        if PROXY_STATE.lock().unwrap().union() == expected {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    let recovered = PROXY_STATE.lock().unwrap().union() == expected;
    assert!(recovered);
    println!(
        "Revalidated after simulated network event in {:?}",
        started.elapsed()
    );
    drop(next);
    Ok(())
}
