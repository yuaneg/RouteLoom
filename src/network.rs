use super::*;
use std::sync::{
    atomic::{AtomicU64, Ordering},
    mpsc, OnceLock,
};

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
static GENERATION: AtomicU64 = AtomicU64::new(0);
pub fn generation() -> u64 {
    GENERATION.load(Ordering::Acquire)
}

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
            GENERATION.fetch_add(1, Ordering::Release);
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
