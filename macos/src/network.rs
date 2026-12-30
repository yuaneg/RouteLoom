use super::*;
use socket2::{Domain, Socket, Type};
use std::sync::{mpsc, OnceLock};

pub(super) fn index(name: &str) -> u32 {
    let c = CString::new(name).unwrap();
    unsafe { libc::if_nametoindex(c.as_ptr()) }
}

pub(super) fn bound_socket(kind: Type, interface: u32) -> Result<Socket> {
    let s = Socket::new(Domain::IPV4, kind, None)?;
    ensure!(interface != 0, "missing interface");
    unsafe {
        checked(libc::setsockopt(
            s.as_raw_fd(),
            libc::IPPROTO_IP,
            libc::IP_BOUND_IF,
            (&interface as *const u32).cast(),
            4,
        ))?;
    }
    Ok(s)
}

extern "C" {
    fn rl_watch_network() -> *mut libc::c_void;
    fn rl_stop_network(store: *mut libc::c_void);
}
pub struct Watch(*mut libc::c_void);
impl Drop for Watch {
    fn drop(&mut self) {
        unsafe { rl_stop_network(self.0) }
    }
}
fn subscribe() -> Option<Watch> {
    let store = unsafe { rl_watch_network() };
    (!store.is_null()).then(|| Watch(store))
}

static SIGNAL: OnceLock<mpsc::SyncSender<()>> = OnceLock::new();

#[no_mangle]
pub extern "C" fn rl_network_changed() {
    if let Some(tx) = SIGNAL.get() {
        let _ = tx.try_send(());
    }
}

fn coalesce(rx: &mpsc::Receiver<()>, quiet: Duration, limit: Duration) -> bool {
    if rx.recv().is_err() {
        return false;
    }
    let start = Instant::now();
    while start.elapsed() < limit && rx.recv_timeout(quiet).is_ok() {}
    true
}

// Kernel routing socket messages are independent of Dynamic Store updates.
// Ignore lookups and transient host clones, including those from DNS probes.
pub(super) fn route_change(data: &[u8]) -> bool {
    if data.len() < 4 {
        return false;
    }
    match data[3] as i32 {
        libc::RTM_ADD | libc::RTM_DELETE | libc::RTM_CHANGE if data.len() >= 12 => {
            let flags = i32::from_ne_bytes(data[8..12].try_into().unwrap());
            flags & (libc::RTF_WASCLONED | libc::RTF_LLINFO) == 0
        }
        libc::RTM_NEWADDR | libc::RTM_DELADDR | libc::RTM_IFINFO => true,
        _ => false,
    }
}

pub(super) fn route_socket() -> Option<Sock> {
    let fd = unsafe { libc::socket(libc::PF_ROUTE, libc::SOCK_RAW, libc::AF_INET) };
    if fd < 0 {
        return None;
    }
    let s = unsafe { Sock::from_raw_fd(fd) };
    (unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } >= 0).then_some(s)
}

fn route_notifications(s: Sock) {
    let mut data = [0; 4096];
    loop {
        match s.recv(&mut data) {
            Ok(0) => break,
            Ok(n) => {
                if route_change(&data[..n]) {
                    rl_network_changed()
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) if e.raw_os_error() == Some(libc::ENOBUFS) => rl_network_changed(),
            Err(_) => break,
        }
    }
}

pub fn start() -> Option<Watch> {
    let (tx, rx) = mpsc::sync_channel(1);
    SIGNAL.set(tx).ok()?;
    if let Some(socket) = route_socket() {
        let _ = thread::Builder::new()
            .name("route-notices".into())
            .spawn(move || route_notifications(socket));
    }
    thread::spawn(move || {
        while coalesce(&rx, Duration::from_millis(100), Duration::from_millis(300)) {
            manager::network_changed();
            forward::network_changed();
            let mut state = PROXY_STATE.lock().unwrap();
            if state.retry || !state.lines.is_empty() {
                state.sync();
            }
        }
    });
    subscribe()
}

// Flush once after installing VPN DNS, never on every route-table poll.
// Keep failures nonfatal and coalesce simultaneous desktop connections.
pub fn connected() {
    static LAST: Mutex<Option<Instant>> = Mutex::new(None);
    let mut last = LAST.lock().unwrap();
    if last.is_none_or(|t| t.elapsed() >= Duration::from_secs(2)) {
        for (program, args) in [
            ("/usr/bin/dscacheutil", &["-flushcache"][..]),
            (
                "/usr/bin/killall",
                &["-HUP", "-u", "_mdnsresponder", "mDNSResponder"][..],
            ),
        ] {
            if !Command::new(program)
                .args(args)
                .output()
                .is_ok_and(|o| o.status.success())
            {
                eprintln!("RouteLoom: DNS 缓存刷新失败 {program}");
            }
        }
        *last = Some(Instant::now());
    }
    rl_network_changed();
}

#[test]
fn dynamic_store_subscription() {
    let _watch = subscribe().expect("macOS network notifications");
    let (tx, rx) = mpsc::sync_channel(1);
    for _ in 0..20 {
        let _ = tx.try_send(());
    }
    assert!(coalesce(
        &rx,
        Duration::from_millis(5),
        Duration::from_millis(50)
    ));
    assert!(rx.try_recv().is_err());
}

#[test]
fn notification_filter_rejects_lookups_and_traffic_noise() {
    let mut data = [0; 16];
    for kind in [
        libc::RTM_ADD,
        libc::RTM_DELETE,
        libc::RTM_CHANGE,
        libc::RTM_NEWADDR,
        libc::RTM_DELADDR,
        libc::RTM_IFINFO,
    ] {
        data[3] = kind as u8;
        assert!(route_change(&data));
    }
    data[3] = libc::RTM_GET as u8;
    assert!(!route_change(&data));
    data[3] = libc::RTM_ADD as u8;
    for flag in [libc::RTF_WASCLONED, libc::RTF_LLINFO] {
        data[8..12].copy_from_slice(&flag.to_ne_bytes());
        assert!(!route_change(&data));
    }
    assert!(!route_change(&data[..8]));
}
