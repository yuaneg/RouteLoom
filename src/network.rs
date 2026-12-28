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

pub fn start() -> Option<Watch> {
    let (tx, rx) = mpsc::sync_channel(1);
    SIGNAL.set(tx).ok()?;
    thread::spawn(move || {
        while coalesce(&rx, Duration::from_millis(350), Duration::from_secs(2)) {
            manager::invalidate();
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
