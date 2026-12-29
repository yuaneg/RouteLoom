// A full datagram queue is not a dead tunnel. Keep retry budgets short so the
// same thread can drain the reverse direction, including OpenVPN control traffic.
#[derive(Default)]
struct PacketIo {
    blocked_since: Option<std::time::Instant>,
    last_pressure: Option<std::time::Instant>,
}

impl PacketIo {
    fn attempt(
        &mut self,
        mut op: impl FnMut() -> std::io::Result<usize>,
    ) -> std::io::Result<Option<usize>> {
        for delay in [1, 2, 4, 0] {
            match op() {
                Ok(n) => {
                    self.blocked_since = None;
                    return Ok(Some(n));
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e)
                    if e.raw_os_error() == Some(libc::ENOBUFS)
                        || e.kind() == std::io::ErrorKind::WouldBlock =>
                {
                    let now = std::time::Instant::now();
                    if self
                        .last_pressure
                        .replace(now)
                        .is_some_and(|last| now.duration_since(last) > Duration::from_secs(1))
                    {
                        self.blocked_since = None;
                    }
                    let since = self
                        .blocked_since
                        .get_or_insert_with(std::time::Instant::now);
                    if since.elapsed() >= Duration::from_secs(15) {
                        return Err(e);
                    }
                    if delay == 0 || stopped() {
                        break;
                    }
                    thread::sleep(Duration::from_millis(delay));
                }
                Err(e) => return Err(e),
            }
        }
        // A lost IP packet is preferable to tearing down all active flows.
        Ok(None)
    }

    fn write(&mut self, socket: &Sock, data: &[u8]) -> Result<()> {
        let sent = self.attempt(|| {
            let n = unsafe {
                libc::send(
                    socket.as_raw_fd(),
                    data.as_ptr().cast(),
                    data.len(),
                    libc::MSG_DONTWAIT,
                )
            };
            if n < 0 {
                Err(std::io::Error::last_os_error())
            } else {
                Ok(n as usize)
            }
        })?;
        ensure!(sent.is_none_or(|n| n == data.len()), "数据报写入不完整");
        Ok(())
    }
}

#[test]
fn transient_buffer_pressure() {
    let mut io = PacketIo::default();
    let full = || Err(std::io::Error::from_raw_os_error(libc::ENOBUFS));
    let mut calls = 0;
    assert_eq!(
        io.attempt(|| {
            calls += 1;
            if calls < 3 {
                full()
            } else {
                Ok(42)
            }
        })
        .unwrap(),
        Some(42)
    );
    assert_eq!(calls, 3);
    assert_eq!(io.attempt(full).unwrap(), None);
    assert_eq!(io.attempt(|| Ok(7)).unwrap(), Some(7));
    assert!(io.blocked_since.is_none());
    io.blocked_since = Some(std::time::Instant::now() - Duration::from_secs(16));
    io.last_pressure = io.blocked_since;
    assert_eq!(io.attempt(full).unwrap(), None);
    io.blocked_since = Some(std::time::Instant::now() - Duration::from_secs(16));
    assert_eq!(
        io.attempt(full).unwrap_err().raw_os_error(),
        Some(libc::ENOBUFS)
    );
    assert_eq!(
        io.attempt(|| Err(std::io::Error::from_raw_os_error(libc::EPIPE)))
            .unwrap_err()
            .raw_os_error(),
        Some(libc::EPIPE)
    );
}

#[test]
fn saturated_datagram_queue_recovers() -> Result<()> {
    let (sender, receiver) = Sock::pair()?;
    sender.set_nonblocking(true)?;
    receiver.set_nonblocking(true)?;
    let packet = [7u8; 1400];
    let mut count = 0;
    while count < 8192 {
        match sender.send(&packet) {
            Ok(_) => count += 1,
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.raw_os_error() == Some(libc::ENOBUFS) =>
            {
                break
            }
            Err(e) => return Err(e.into()),
        }
    }
    assert!((1..8192).contains(&count));
    sender.set_nonblocking(false)?;
    sender.set_write_timeout(Some(Duration::from_millis(200)))?;
    let mut io = PacketIo::default();
    io.write(&sender, &packet)?;
    assert!(io.blocked_since.is_some());
    let mut buf = [0; 1500];
    for _ in 0..count {
        receiver.recv(&mut buf)?;
    }
    io.write(&sender, b"recovered")?;
    let n = receiver.recv(&mut buf)?;
    assert_eq!(&buf[..n], b"recovered");
    assert!(io.blocked_since.is_none());
    Ok(())
}
