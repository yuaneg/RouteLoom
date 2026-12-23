// Monitor the outer OpenVPN peer, never a business host inside the VPN.
use std::time::Instant;

fn transport_peer(line: &str) -> Option<Ip> {
    let (prefix, address) = line.split_once("[AF_INET]")?;
    if ![
        "TCP connection established with ",
        "link remote: ",
        "Preserving recently used remote address: ",
    ]
    .iter()
    .any(|marker| prefix.ends_with(marker))
    {
        return None;
    }
    Some(
        address
            .split_whitespace()
            .next()?
            .parse::<std::net::SocketAddrV4>()
            .ok()?
            .ip()
            .to_owned(),
    )
}

fn egress(peer: Ip) -> Option<String> {
    let result = Command::new("/sbin/route")
        .args(["-n", "get", &peer.to_string()])
        .output()
        .ok()?;
    if !result.status.success() {
        return None;
    }
    let text = std::str::from_utf8(&result.stdout).ok()?;
    text.lines().find_map(|l| {
        l.trim()
            .strip_prefix("interface: ")
            .map(|s| s.trim().to_owned())
    })
}

struct PathState {
    current: String,
    pending: Option<(String, Instant)>,
}
impl PathState {
    fn observe(&mut self, next: String, now: Instant, received: Instant) -> bool {
        if next == self.current {
            self.pending = None;
            return false;
        }
        if let Some((name, since)) = &self.pending {
            if *name == next {
                if now.duration_since(*since) < Duration::from_millis(1500) {
                    return false;
                }
                // An established connection may remain usable despite a new default.
                let lost = self.current.starts_with("utun") && received <= *since;
                self.current = next;
                self.pending = None;
                return lost;
            }
        }
        self.pending = Some((next, now));
        false
    }
}

struct PathWatch {
    peer: Ip,
    events: Option<Sock>,
    state: PathState,
    last_check: Instant,
    last_rx: Instant,
    last_scan: Instant,
    missing: bool,
}
impl PathWatch {
    fn new(peer: Ip) -> Option<Self> {
        let fd = unsafe { libc::socket(libc::PF_ROUTE, libc::SOCK_RAW, libc::AF_INET) };
        let events = if fd >= 0 {
            let s = unsafe { Sock::from_raw_fd(fd) };
            if s.set_nonblocking(true).is_ok()
                && unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } >= 0
            {
                Some(s)
            } else {
                None
            }
        } else {
            None
        };
        let now = Instant::now();
        Some(Self {
            peer,
            events,
            state: PathState {
                current: egress(peer)?,
                pending: None,
            },
            last_check: now,
            last_rx: now,
            last_scan: now,
            missing: false,
        })
    }
    fn lost(&mut self) -> bool {
        if self.last_scan.elapsed() < Duration::from_millis(500) {
            return false;
        }
        self.last_scan = Instant::now();
        let mut refresh = self.state.pending.is_some()
            || self.last_check.elapsed()
                >= Duration::from_secs(if self.events.is_some() && !self.missing {
                    30
                } else {
                    2
                });
        if let Some(events) = &self.events {
            let mut b = [0u8; 2048];
            for _ in 0..128 {
                match events.recv(&mut b) {
                    Ok(n) if n >= 4 => {
                        // Darwin rt_msghdr: skip GET queries and cloned host entries.
                        match b[3] as i32 {
                            libc::RTM_ADD | libc::RTM_DELETE | libc::RTM_CHANGE if n >= 12 => {
                                let flags = i32::from_ne_bytes(b[8..12].try_into().unwrap());
                                refresh |= flags & libc::RTF_WASCLONED == 0;
                            }
                            libc::RTM_NEWADDR | libc::RTM_DELADDR | libc::RTM_IFINFO => {
                                refresh = true
                            }
                            _ => (),
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    _ => {
                        refresh = true;
                        break;
                    }
                }
            }
        }
        if !refresh {
            return false;
        }
        self.last_check = Instant::now();
        if let Some(next) = egress(self.peer) {
            self.missing = false;
            return self.state.observe(next, Instant::now(), self.last_rx);
        }
        // No usable replacement yet. Keep waiting for the next route event.
        self.missing = true;
        self.state.pending = None;
        false
    }
}

#[test]
fn transport_switch_policy() {
    let t = Instant::now();
    let later = |ms| t + Duration::from_millis(ms);
    let mut p = PathState {
        current: "utun7".into(),
        pending: None,
    };
    assert!(!p.observe("en0".into(), later(100), t));
    assert!(!p.observe("utun7".into(), later(500), t));
    assert!(!p.observe("en0".into(), later(1000), t));
    assert!(!p.observe("en0".into(), later(2000), t));
    assert!(p.observe("en0".into(), later(2500), t));
    assert!(!p.observe("en0".into(), later(4000), t));
    assert!(!p.observe("utun7".into(), later(5000), t));
    assert!(!p.observe("utun7".into(), later(7000), t));
    assert!(!p.observe("en0".into(), later(8000), t));
    assert!(!p.observe("en0".into(), later(10000), later(9000)));
}

#[test]
fn transport_log_and_local_route() {
    for msg in [
        "TCP connection established with ",
        "UDPv4 link remote: ",
        "TCPv4_CLIENT link remote: ",
        "TCP/UDP: Preserving recently used remote address: ",
    ] {
        assert_eq!(
            transport_peer(&format!("{msg}[AF_INET]192.0.2.7:1194")),
            Some(Ip::new(192, 0, 2, 7))
        );
    }
    assert!(transport_peer("PUSH_REPLY,route [AF_INET]192.0.2.7:1194").is_none());
    let mut watch = PathWatch::new(Ip::LOCALHOST).unwrap();
    assert_eq!(watch.state.current, "lo0");
    watch.last_scan -= Duration::from_secs(1);
    assert!(!watch.lost());
}

#[test]
fn route_event_rechecks_kernel_egress() {
    let mut watch = PathWatch::new(Ip::LOCALHOST).unwrap();
    let (sender, receiver) = Sock::pair().unwrap();
    receiver.set_nonblocking(true).unwrap();
    watch.events = Some(receiver);
    watch.state.current = "utun99".into();
    let mut message = [0u8; 16];
    message[3] = libc::RTM_DELETE as u8;
    sender.send(&message).unwrap();
    watch.last_scan -= Duration::from_secs(1);
    assert!(!watch.lost());
    let (name, since) = watch.state.pending.as_mut().unwrap();
    assert_eq!(name, "lo0");
    *since -= Duration::from_secs(2);
    watch.last_rx -= Duration::from_secs(3);
    watch.last_scan -= Duration::from_secs(1);
    assert!(watch.lost());
    assert!(!watch.lost());
}
