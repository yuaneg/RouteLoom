// Discover a local DNS listener without reading client configs or controller
// credentials. A port number or an unrelated utun alone is never sufficient.
use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Endpoint {
    pub(super) port: u16,
    pid: i32,
    pub(super) tunnel: u32,
}

impl Endpoint {
    pub(super) fn current(self) -> bool {
        #[cfg(test)]
        if self.pid == 0 {
            return true;
        }
        core(self.pid) && guard::is_tun(self.tunnel)
    }

    #[cfg(test)]
    pub(super) fn mock(port: u16) -> Self {
        Self {
            port,
            pid: 0,
            tunnel: u32::MAX,
        }
    }
}

// Coalesce repeated questions without reusing a completed answer. In
// particular, if Mihomo asks the system resolver for the same question, it
// must not start another round trip to itself. Waits have a fixed deadline.
type Key = (hickory_proto::rr::Name, hickory_proto::rr::RecordType, bool);
#[derive(Default)]
pub(super) struct Pending(Mutex<BTreeMap<Key, Arc<Flight>>>);
struct Flight {
    wire: Vec<u8>,
    result: Mutex<Option<Option<Vec<u8>>>>,
    ready: Condvar,
}

impl Pending {
    pub(super) fn lookup(&self, q: &Query<'_>, endpoint: Endpoint) -> Option<Answer> {
        let question = &q.message.queries[0];
        let key = (question.name().to_lowercase(), question.query_type(), q.tcp);
        let mut pending = self.0.lock().unwrap();
        if let Some(existing) = pending.get(&key).cloned() {
            drop(pending);
            // Do not replay another client's flags, EDNS options or case.
            if existing.wire != q.raw[2..] {
                return None;
            }
            let (response, _) = existing
                .ready
                .wait_timeout_while(existing.result.lock().unwrap(), LIMIT, |r| r.is_none())
                .unwrap();
            let mut bytes = response.as_ref()?.clone()?;
            bytes[..2].copy_from_slice(&q.raw[..2]);
            let m = Message::from_vec(&bytes).ok()?;
            return Some((bytes, m));
        }
        let flight = Arc::new(Flight {
            wire: q.raw[2..].to_vec(),
            result: Mutex::new(None),
            ready: Condvar::new(),
        });
        pending.insert(key.clone(), flight.clone());
        drop(pending);
        let response = exchange(
            (Ip::LOCALHOST, endpoint.port).into(),
            index("lo0"),
            q.raw,
            q.message,
            q.tcp,
            LIMIT,
        )
        .ok()
        .filter(|(_, m)| {
            matches!(
                m.metadata.response_code,
                ResponseCode::NoError | ResponseCode::NXDomain
            )
        });
        *flight.result.lock().unwrap() = Some(response.as_ref().map(|a| a.0.clone()));
        flight.ready.notify_all();
        self.0.lock().unwrap().remove(&key);
        response
    }
}

fn core(pid: i32) -> bool {
    if pid <= 1 {
        return false;
    }
    let mut path = [0u8; 4096];
    // The network helper can see other login sessions. Only accept a root
    // core holding the TUN, never a user process named after a proxy.
    unsafe {
        let mut info: libc::proc_bsdshortinfo = std::mem::zeroed();
        let len = std::mem::size_of_val(&info) as i32;
        if libc::proc_pidinfo(
            pid,
            libc::PROC_PIDT_SHORTBSDINFO,
            0,
            (&mut info as *mut libc::proc_bsdshortinfo).cast(),
            len,
        ) != len
            || info.pbsi_uid != 0
            || info.pbsi_pid != pid as u32
        {
            return false;
        }
        if libc::proc_pidpath(pid, path.as_mut_ptr().cast(), path.len() as u32) <= 0 {
            return false;
        }
    }
    let Ok(path) = std::ffi::CStr::from_bytes_until_nul(&path) else {
        return false;
    };
    matches!(
        path.to_bytes().rsplit(|&b| b == b'/').next(),
        Some(
            b"mihomo"
                | b"mihomo-alpha"
                | b"verge-mihomo"
                | b"verge-mihomo-alpha"
                | b"clash-meta"
                | b"com.metacubex.ClashX.ProxyConfigHelper.meta"
        )
    )
}

fn snapshot(family: &str) -> Option<String> {
    let out = Command::new("/usr/sbin/netstat")
        .env_clear()
        .env("LC_ALL", "C")
        .args(["-anv", "-f", family])
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

fn pid(row: &str) -> Option<i32> {
    row.split_ascii_whitespace().find_map(|item| {
        let (name, id) = item.rsplit_once(':')?;
        (!name.is_empty()).then(|| id.parse().ok()).flatten()
    })
}

fn tunnel(rows: &str, verified: impl Fn(i32) -> bool) -> Option<(i32, u32)> {
    let mut found = None;
    for row in rows
        .lines()
        .filter(|r| r.starts_with("kctl ") && r.trim_end().ends_with(" com.apple.net.utun_control"))
    {
        let Some(owner) = pid(row).filter(|&p| verified(p)) else {
            continue;
        };
        // Darwin control units start at one, utun interface numbers at zero.
        let unit = row
            .split_ascii_whitespace()
            .rev()
            .nth(2)?
            .parse::<u32>()
            .ok()?;
        if found.is_some() {
            return None;
        }
        found = Some((owner, unit.checked_sub(1)?));
    }
    found
}

fn listener(rows: &str, owner: i32) -> Option<u16> {
    let mut ports = BTreeMap::<u16, u8>::new();
    for row in rows.lines() {
        let mut fields = row.split_ascii_whitespace();
        let flag = match fields.next() {
            Some("udp4" | "udp46") => 1,
            Some("tcp4" | "tcp46") => 2,
            _ => continue,
        };
        let Some((addr, port)) = fields.nth(2).and_then(|s| s.rsplit_once('.')) else {
            continue;
        };
        if !matches!(addr, "*" | "127.0.0.1" | "0.0.0.0")
            || fields.next() != Some("*.*")
            || (flag == 2 && fields.next() != Some("LISTEN"))
        {
            continue;
        }
        let Ok(port @ (53 | 1053 | 7874)) = port.parse::<u16>() else {
            continue;
        };
        *ports.entry(port).or_default() |= if pid(row) == Some(owner) { flag } else { 4 };
    }
    // Reject ambiguous ports, including a more specific loopback bind.
    let mut matched = ports.into_iter().filter(|&(_, mask)| mask == 3);
    let (port, _) = matched.next()?;
    matched.next().is_none().then_some(port)
}

pub(super) fn discover() -> Option<Endpoint> {
    let (pid, unit) = tunnel(&snapshot("systm")?, core)?;
    let tunnel = index(&format!("utun{unit}"));
    if tunnel == 0 || !guard::paths().ok()?.iter().any(|(_, i)| *i == tunnel) {
        return None;
    }
    let port = listener(&snapshot("inet")?, pid)?;
    Some(Endpoint { pid, tunnel, port })
}

#[cfg(test)]
mod tests {
    use super::*;
    const TUN: &str =
        "kctl 0 0 0 0 0 0 com.metacubex.Cl:77 0 0 0 0 0 1 0 0 5 5 com.apple.net.utun_control";
    const UDP: &str = "udp46 0 0 *.1053 *.* 0 0 0 0 com.metacubex.Cl:77 0 0";
    const TCP: &str = "tcp46 0 0 *.1053 *.* LISTEN 0 0 0 0 com.metacubex.Cl:77 0 0";
    #[test]
    fn require_same_tunnel_and_exclusive_udp_tcp_owner() {
        assert_eq!(tunnel(TUN, |_| false), None);
        assert_eq!(tunnel(TUN, |p| p == 77), Some((77, 4)));
        assert_eq!(tunnel(&TUN.replace(" 5 5 ", " 0 5 "), |_| true), None);
        let rows = format!("{UDP}\n{TCP}");
        assert_eq!(listener(&rows, 77), Some(1053));
        assert_eq!(
            listener(&rows.replace("*.1053", "127.0.0.1.53"), 77),
            Some(53)
        );
        assert_eq!(listener(&rows.replace("1053", "7890"), 77), None);
        assert_eq!(
            listener(&rows.replace("*.1053", "192.168.1.2.1053"), 77),
            None
        );
        assert_eq!(listener(UDP, 77), None);
        assert_eq!(listener(&rows, 79), None);
        assert_eq!(
            listener(&format!("{rows}\nudp4 0 0 127.0.0.1.1053 *.* fake:44"), 77),
            None
        );
        assert_eq!(
            listener(&format!("{rows}\n{}", rows.replace("1053", "53")), 77),
            None
        );
    }
}

#[test]
#[ignore = "requires a local Mihomo TUN and DNS listener; queries example.com"]
fn live_mihomo() -> Result<()> {
    let upstream = discover().context("no matching Mihomo TUN and DNS listener")?;
    ensure!(upstream.current(), "Mihomo exited");
    let base = Upstream::default();
    let raw =
        b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01";
    for tcp in [false, true] {
        let query = Query {
            raw,
            message: &Message::from_vec(raw)?,
            base: &base,
            health: &Arc::default(),
            tcp,
        };
        let (_, m) = query
            .health
            .pending
            .lookup(&query, upstream)
            .context("Mihomo query failed")?;
        ensure!(
            multi::addresses(&m).next().is_some(),
            "expected an IPv4 answer"
        );
        eprintln!("Mihomo DNS {} (tcp={tcp}) verified", upstream.port);
    }
    Ok(())
}
