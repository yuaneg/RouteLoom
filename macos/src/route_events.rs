// Wake the bridge on profile replacement, route publication and lease changes.
// The notification is a hint only. Re-read the locked snapshot before acting.
use super::*;
use std::path::Path;

pub(super) fn signal(dir: &fs::File) {
    let _ = dir.set_modified(SystemTime::now());
}

pub(super) struct Events {
    queue: OwnedFd,
    _dirs: [fs::File; 2],
}

impl Events {
    pub(super) fn new(dir: &Path) -> Result<Self> {
        let queue = unsafe { OwnedFd::from_raw_fd(checked(libc::kqueue())?) };
        let dirs = [fs::File::open(dir)?, fs::File::open(dir.join("Pushed"))?];
        for file in &dirs {
            let event = libc::kevent {
                ident: file.as_raw_fd() as _,
                filter: libc::EVFILT_VNODE,
                flags: libc::EV_ADD | libc::EV_CLEAR,
                fflags: libc::NOTE_WRITE
                    | libc::NOTE_ATTRIB
                    | libc::NOTE_RENAME
                    | libc::NOTE_DELETE,
                data: 0,
                udata: std::ptr::null_mut(),
            };
            checked(unsafe {
                libc::kevent(
                    queue.as_raw_fd(),
                    &event,
                    1,
                    std::ptr::null_mut(),
                    0,
                    std::ptr::null(),
                )
            })?;
        }
        Ok(Self { queue, _dirs: dirs })
    }

    pub(super) fn fd(&self) -> i32 {
        self.queue.as_raw_fd()
    }

    pub(super) fn drain(&self) -> Result<()> {
        let mut events = [std::mem::MaybeUninit::<libc::kevent>::uninit(); 2];
        let zero = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        checked(unsafe {
            libc::kevent(
                self.fd(),
                std::ptr::null(),
                0,
                events.as_mut_ptr().cast(),
                2,
                &zero,
            )
        })?;
        Ok(())
    }
}

#[test]
fn lease_and_cache_wake_poll() -> Result<()> {
    let dir = env::temp_dir().join(format!("rl-events-{}", std::process::id()));
    fs::create_dir_all(dir.join("Pushed"))?;
    let result = (|| -> Result<()> {
        let events = Events::new(&dir)?;
        let wake = || -> Result<()> {
            let mut poll = libc::pollfd {
                fd: events.fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            ensure!(
                unsafe { libc::poll(&mut poll, 1, 1000) } == 1 && poll.revents == libc::POLLIN,
                "missing notification"
            );
            events.drain()
        };
        let lease = OnlineRouteLease::acquire(&dir, "A")?;
        wake()?;
        drop(lease);
        wake()?;
        let lease = OnlineRouteLease::acquire(&dir, "A")?;
        wake()?;
        fs::write(dir.join("Pushed/A"), "10.0.0.0/8")?;
        wake()?;
        drop(lease);
        Ok(())
    })();
    fs::remove_dir_all(dir)?;
    result
}

pub(super) struct Schedule {
    next: Instant,
    interval: Duration,
}

impl Schedule {
    pub(super) fn new(subscribed: bool) -> Self {
        let interval = Duration::from_secs(if subscribed { 30 } else { 1 });
        Self {
            next: Instant::now() + interval,
            interval,
        }
    }
    pub(super) fn retry(&mut self) {
        self.next = Instant::now() + Duration::from_secs(2);
    }
    pub(super) fn notify(&mut self) {
        self.next = self.next.min(Instant::now() + Duration::from_millis(100));
    }
    pub(super) fn due(&mut self) -> bool {
        if Instant::now() < self.next {
            return false;
        }
        self.next = Instant::now() + self.interval;
        true
    }
    pub(super) fn timeout(&self) -> i32 {
        self.next
            .saturating_duration_since(Instant::now())
            .as_millis()
            .min(499) as i32
            + 1
    }
}

#[test]
fn bursts_do_not_postpone_checks() {
    let mut schedule = Schedule::new(true);
    schedule.notify();
    let first = schedule.next;
    schedule.notify();
    assert_eq!(first, schedule.next);
    schedule.next = Instant::now();
    assert!(schedule.due());
    assert!(!schedule.due());
}
