// Health belongs to one route plan. No probe may follow the default route or
// survive a change of interface. Poll alongside the bridge, never wait for I/O.
use super::*;
use socket2::{Socket, Type};
use std::{net::SocketAddrV4, process::Child, sync::mpsc::Receiver};

const INTERVAL: Duration = Duration::from_secs(10);
const GRACE: Duration = Duration::from_secs(30);

pub(super) fn target(value: &str) -> Result<Option<SocketAddrV4>> {
    let text = value.trim();
    if text.is_empty() {
        return Ok(None);
    }
    let addr = text
        .parse::<SocketAddrV4>()
        .context("健康检测需要内网 IPv4 和端口")?;
    ensure!(
        addr.ip().is_private() && addr.port() != 0,
        "健康检测仅支持私有 IPv4 和有效端口"
    );
    Ok(Some(addr))
}

// OpenVPN 2.7 counts authenticated bytes before stripping its own keepalives.
// SIGUSR2 requests these local statistics through the existing stdout pipe.
pub(super) fn authenticated_bytes(line: &str) -> Option<u64> {
    let (prefix, bytes) = line.split_once("Auth read bytes,")?;
    if !prefix.is_empty() && !prefix.ends_with(' ') {
        return None;
    }
    bytes.trim().parse().ok()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Status {
    Online,
    Checking(&'static str),
    Degraded(&'static str),
    Lost(&'static str),
}

struct Evidence {
    last_rx: Instant,
    unanswered: Option<Instant>,
    last_tx: Option<Instant>,
    gateway_replies: u8,
    gateway_timeouts: u8,
    service_failures: u8,
    missing_since: Option<Instant>,
    last_stats: Option<Instant>,
    waking: bool,
}
impl Evidence {
    fn new(now: Instant) -> Self {
        Self {
            last_rx: now,
            unanswered: None,
            last_tx: None,
            gateway_replies: 0,
            gateway_timeouts: 0,
            service_failures: 0,
            missing_since: None,
            last_stats: None,
            waking: false,
        }
    }
    fn wake(&mut self, now: Instant) {
        // Keep the capability learned before sleep, discard pending failures.
        let replies = self.gateway_replies;
        let stats = self.last_stats.map(|_| now);
        *self = Self::new(now);
        self.last_stats = stats;
        self.gateway_replies = replies;
        self.waking = true;
    }
    fn alive(&mut self, now: Instant) {
        self.last_rx = now;
        self.gateway_timeouts = 0;
        self.waking = false;
    }
    fn sent(&mut self, now: Instant) {
        if self
            .last_tx
            .is_none_or(|t| now.duration_since(t) >= INTERVAL)
        {
            self.unanswered = None;
        }
        self.unanswered.get_or_insert(now);
        self.last_tx = Some(now);
    }
    fn gateway(&mut self, now: Instant, reply: bool) {
        if reply {
            self.gateway_replies = self.gateway_replies.saturating_add(1);
            self.alive(now);
        } else {
            self.gateway_timeouts = self.gateway_timeouts.saturating_add(1);
        }
    }
    fn service(&mut self, now: Instant, connected: bool) {
        if connected {
            self.service_failures = 0;
            self.alive(now);
        } else {
            self.service_failures = self.service_failures.saturating_add(1);
        }
    }
    fn state(&self, now: Instant) -> Status {
        let quiet = now.duration_since(self.last_rx);
        let stalled = self
            .last_stats
            .map(|s| now.duration_since(s))
            .unwrap_or_default();
        let missing = self
            .missing_since
            .map(|s| now.duration_since(s))
            .unwrap_or_default();
        let missed = self.gateway_replies >= 2 && self.gateway_timeouts >= 3;
        if quiet >= GRACE {
            if stalled >= GRACE {
                return Status::Lost("OpenVPN 进程持续无响应");
            }
            if missing >= GRACE {
                return Status::Lost("VPN 服务器出口持续不可用");
            }
            if missed {
                return Status::Lost("隧道网关连续超时且未收到 VPN 回包");
            }
        }
        if self.service_failures >= 3 {
            return Status::Degraded("内网服务连续检测失败");
        }
        if missing >= INTERVAL {
            return Status::Degraded("VPN 服务器出口不可用");
        }
        if self.waking && quiet < GRACE {
            return Status::Checking("唤醒后正在验证隧道");
        }
        if (stalled >= INTERVAL * 2 && quiet >= INTERVAL)
            || (self.gateway_replies >= 2 && self.gateway_timeouts >= 2)
        {
            return Status::Checking("正在确认隧道响应");
        }
        if self
            .unanswered
            .is_some_and(|t| now.duration_since(t) >= GRACE)
            && self
                .last_tx
                .is_some_and(|t| now.duration_since(t) < INTERVAL)
        {
            return Status::Degraded("内网流量持续无回包");
        }
        if quiet >= GRACE {
            return Status::Checking("暂无回包，保留连接");
        }
        Status::Online
    }
}

// A bounded nonblocking TCP handshake. Never send application data.
struct Connect {
    socket: Socket,
    deadline: Instant,
}
impl Connect {
    fn start(index: u32, addr: SocketAddrV4, now: Instant) -> Result<Self> {
        let socket = network::bound_socket(Type::STREAM, index)?;
        socket.set_nonblocking(true)?;
        if let Err(e) = socket.connect(&addr.into()) {
            ensure!(e.raw_os_error() == Some(libc::EINPROGRESS), "{e}");
        }
        Ok(Self {
            socket,
            deadline: now + Duration::from_secs(3),
        })
    }
    fn result(&self, now: Instant) -> Option<bool> {
        let mut fd = libc::pollfd {
            fd: self.socket.as_raw_fd(),
            events: libc::POLLOUT,
            revents: 0,
        };
        if unsafe { libc::poll(&mut fd, 1, 0) } > 0 {
            return Some(fd.revents & libc::POLLOUT != 0 && self.socket.peer_addr().is_ok());
        }
        (now >= self.deadline).then_some(false)
    }
}

struct Echo {
    child: Child,
    forwarded: bool,
}
impl Drop for Echo {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
impl Echo {
    fn start(name: &str, ip: Ip, gw: Ip) -> std::io::Result<Self> {
        let child = Command::new("/sbin/ping")
            .args([
                "-n",
                "-q",
                "-b",
                name,
                "-S",
                &ip.to_string(),
                "-c",
                "1",
                "-t",
                "3",
                "-W",
                "2000",
                &gw.to_string(),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        Ok(Self {
            child,
            forwarded: false,
        })
    }
}

pub(super) struct Monitor<'a> {
    name: &'a str,
    ip: Ip,
    gw: Ip,
    target: Option<SocketAddrV4>,
    outside: bool,
    echo: Option<Echo>,
    connect: Option<Connect>,
    evidence: Evidence,
    authenticated: Option<u64>,
    next_tick: Instant,
    next_stats: Instant,
    next_echo: Instant,
    next_service: Instant,
}
impl<'a> Monitor<'a> {
    pub(super) fn new(
        name: &'a str,
        ip: Ip,
        gw: Ip,
        target: Option<SocketAddrV4>,
        routes: &[PushedRoute],
    ) -> Self {
        let now = Instant::now();
        let outside = target.is_some_and(|a| !routes.iter().any(|r| r.covers(*a.ip())));
        Self {
            name,
            ip,
            gw,
            target,
            outside,
            echo: None,
            connect: None,
            evidence: Evidence::new(now),
            authenticated: None,
            next_tick: now,
            next_stats: now,
            next_echo: now,
            next_service: now,
        }
    }

    // Only allow a local echo request during our check. Other gateway traffic
    // stays subject to the normal DNS and route policy.
    pub(super) fn echo_request(&mut self, packet: &[u8]) -> bool {
        if let Some(echo) = &mut self.echo {
            if packet.len() >= 28
                && packet[0] == 0x45
                && packet[9] == 1
                && packet[12..16] == self.ip.octets()
                && packet[16..20] == self.gw.octets()
                && packet[20..22] == [8, 0]
            {
                echo.forwarded = true;
                return true;
            }
        }
        false
    }
    pub(super) fn received(&mut self, packet: &[u8], now: Instant) {
        self.evidence.alive(now);
        if packet[12..16] != self.gw.octets() {
            self.evidence.unanswered = None;
        }
    }
    pub(super) fn sent(&mut self, now: Instant) {
        self.evidence.sent(now);
    }
    pub(super) fn poll(
        &mut self,
        pid: u32,
        stats: &Receiver<u64>,
        missing: bool,
    ) -> Option<Status> {
        let now = Instant::now();
        if now < self.next_tick {
            return None;
        }
        self.next_tick = now + Duration::from_millis(200);
        if WAKE.swap(false, std::sync::atomic::Ordering::Relaxed) {
            self.evidence.wake(now);
            // A sample queued before sleep cannot verify the new network.
            self.authenticated = None;
            for _ in stats.try_iter() {}
            self.echo = None;
            self.connect = None;
            self.next_echo = now;
            self.next_stats = now;
            self.next_service = now;
        }
        if missing {
            self.evidence.missing_since.get_or_insert(now);
        } else {
            self.evidence.missing_since = None;
        }
        for bytes in stats.try_iter() {
            self.evidence.last_stats = Some(now);
            if self
                .authenticated
                .replace(bytes)
                .is_some_and(|last| bytes > last)
            {
                self.evidence.alive(now);
            }
        }
        if now >= self.next_stats {
            // The bridge owns the unreaped child until it leaves this loop.
            unsafe {
                libc::kill(pid as i32, libc::SIGUSR2);
            }
            self.next_stats = now + INTERVAL;
        }
        if let Some(echo) = &mut self.echo {
            match echo.child.try_wait() {
                Ok(None) => (),
                Ok(Some(status)) if echo.forwarded && matches!(status.code(), Some(0 | 2)) => {
                    self.evidence.gateway(now, status.success());
                    self.echo = None;
                }
                // Local launch, binding and forwarding failures do not
                // establish anything about the remote end.
                _ => {
                    self.evidence.gateway_timeouts = 0;
                    self.echo = None;
                }
            }
        }
        if self.echo.is_none()
            && now >= self.next_echo
            && (self.evidence.waking
                || self.evidence.gateway_replies == 1
                || self.evidence.last_stats.is_none()
                || now.duration_since(self.evidence.last_rx) >= INTERVAL)
        {
            self.echo = Echo::start(self.name, self.ip, self.gw).ok();
            if self.echo.is_none() {
                self.evidence.gateway_timeouts = 0;
            }
            let unsupported =
                self.evidence.gateway_replies < 2 && self.evidence.gateway_timeouts >= 3;
            self.next_echo = now + if unsupported { INTERVAL * 6 } else { INTERVAL };
        }
        if let Some(ok) = self.connect.as_ref().and_then(|c| c.result(now)) {
            self.evidence.service(now, ok);
            self.connect = None;
        }
        if let Some(target) = self
            .target
            .filter(|_| !self.outside && now >= self.next_service)
        {
            self.next_service = now + INTERVAL;
            match Connect::start(network::index(self.name), target, now) {
                Ok(c) => self.connect = Some(c),
                Err(_) => self.evidence.service(now, false),
            }
        }
        let status = self.evidence.state(now);
        Some(if self.outside && !matches!(status, Status::Lost(_)) {
            Status::Degraded("检测地址不在本线路路由内")
        } else {
            status
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{SocketAddr, TcpListener};

    #[test]
    fn silent_gateway_and_long_idle_never_trigger_reauthentication() {
        let start = Instant::now();
        let mut h = Evidence::new(start);
        for i in 1..=8640 {
            let now = start + INTERVAL * i;
            h.last_stats = Some(now); // Live engine, unchanged inbound counter.
            h.gateway(now, false);
            assert!(!matches!(h.state(now), Status::Lost(_)));
            if i >= 3 {
                assert!(matches!(h.state(now), Status::Checking(_)));
            }
        }
        h.alive(start + INTERVAL * 8640);
        assert_eq!(h.state(start + INTERVAL * 8640), Status::Online);
    }

    #[test]
    fn only_a_previously_responsive_gateway_can_trigger_recovery() {
        let start = Instant::now();
        let mut h = Evidence::new(start);
        h.gateway(start, true);
        for i in 1..=4 {
            h.gateway(start + INTERVAL * i, false);
        }
        assert!(!matches!(h.state(start + INTERVAL * 4), Status::Lost(_)));
        h.gateway(start + INTERVAL * 5, true);
        let base = start + INTERVAL * 5;
        h.gateway(base + INTERVAL, false);
        assert_eq!(h.state(base + INTERVAL), Status::Online);
        h.gateway(base + INTERVAL * 2, false);
        assert!(matches!(h.state(base + INTERVAL * 2), Status::Checking(_)));
        h.alive(base + INTERVAL * 2); // Authenticated keepalive or ordinary traffic.
        h.gateway(base + INTERVAL * 3, false);
        assert_eq!(h.state(base + INTERVAL * 3), Status::Online);
        h.gateway(base + INTERVAL * 4, false);
        h.gateway(base + INTERVAL * 5, false);
        assert!(matches!(h.state(base + INTERVAL * 5), Status::Lost(_)));
    }

    #[test]
    fn confirmed_loss_redials_once_but_auth_failure_stops_the_loop() {
        let mut attempts = 0;
        let result = retry_loop(true, |session| {
            attempts += 1;
            assert!(!session.established);
            session.established = true;
            if attempts == 1 {
                let now = Instant::now();
                let mut h = Evidence::new(now);
                h.gateway_replies = 2;
                h.gateway_timeouts = 3;
                let Status::Lost(reason) = h.state(now + GRACE) else {
                    panic!("expected disconnect")
                };
                anyhow::bail!("{reason}");
            }
            assert_eq!(attempts, 2);
            session.cause.observe("AUTH_FAILED");
            anyhow::bail!("test authentication failure")
        });
        assert_eq!(attempts, 2);
        assert_eq!(
            result.unwrap_err().to_string(),
            "test authentication failure"
        );
    }

    #[test]
    fn wake_requires_fresh_failures_and_data_can_cancel_the_retry() {
        let now = Instant::now();
        let mut h = Evidence::new(now);
        h.gateway_replies = 2;
        h.gateway_timeouts = 2;
        h.last_stats = Some(now);
        h.missing_since = Some(now);
        let wake = now + Duration::from_secs(3600);
        h.wake(wake);
        assert!(matches!(h.state(wake), Status::Checking(_)));
        h.gateway(wake, false);
        h.alive(wake + INTERVAL);
        assert_eq!(h.state(wake + INTERVAL), Status::Online);
        h.last_stats = Some(wake + INTERVAL);
        assert!(matches!(h.state(wake + INTERVAL + GRACE), Status::Lost(_)));
        h.last_stats = None;
        h.missing_since = Some(wake + INTERVAL);
        assert!(matches!(h.state(wake + INTERVAL + GRACE), Status::Lost(_)));
    }

    #[test]
    fn isolated_service_or_business_traffic_failure_only_warns() {
        let start = Instant::now();
        let mut h = Evidence::new(start);
        for i in 1..=60 {
            let now = start + INTERVAL * i;
            h.service(now, false);
            if i < 3 {
                assert_eq!(h.state(now), Status::Online)
            } else {
                assert!(matches!(h.state(now), Status::Degraded(_)))
            }
        }
        let recovered = start + INTERVAL * 61;
        h.service(recovered, true);
        assert_eq!(h.state(recovered), Status::Online);
        for i in 0..=31 {
            h.sent(recovered + Duration::from_secs(i));
        }
        assert!(matches!(
            h.state(recovered + Duration::from_secs(31)),
            Status::Degraded(_)
        ));
        h.sent(recovered + GRACE * 4);
        assert!(!matches!(
            h.state(recovered + GRACE * 4),
            Status::Degraded(_)
        ));
    }

    #[test]
    fn authenticated_stats_and_target_limits() -> Result<()> {
        assert_eq!(
            authenticated_bytes("2026-12-28 12:34:56 Auth read bytes,123"),
            Some(123)
        );
        for line in [
            "TCP/UDP read bytes,22",
            "Auth read bytes,-1",
            "Auth read bytes,123 extra",
        ] {
            assert_eq!(authenticated_bytes(line), None);
        }
        assert_eq!(target("  ")?, None);
        for bad in [
            "10.0.0.1:0",
            "host:443",
            "8.8.8.8:443",
            "127.0.0.1:80",
            "[::1]:80",
            "10.0.0.1:65536",
        ] {
            assert!(target(bad).is_err());
        }
        let service = target(" 10.6.5.4:443 ")?;
        let ip = "10.2.2.3".parse()?;
        let gw = "10.2.2.1".parse()?;
        assert!(Monitor::new("utun1", ip, gw, service, &[]).outside);
        assert!(
            !Monitor::new(
                "utun1",
                ip,
                gw,
                service,
                &[PushedRoute::cidr("10.6.5.0/24")?]
            )
            .outside
        );
        Ok(())
    }

    #[test]
    fn bound_tcp_check_uses_a_short_connection_without_payload() -> Result<()> {
        use std::io::Read;
        let server = TcpListener::bind((Ip::LOCALHOST, 0))?;
        let SocketAddr::V4(addr) = server.local_addr()? else {
            unreachable!()
        };
        let now = Instant::now();
        assert!(Connect::start(0, addr, now).is_err());
        let client = Connect::start(network::index("lo0"), addr, now)?;
        while client.result(Instant::now()).is_none() {
            thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(client.result(Instant::now()), Some(true));
        drop(client);
        let (mut incoming, _) = server.accept()?;
        incoming.set_read_timeout(Some(Duration::from_secs(1)))?;
        assert_eq!(incoming.read(&mut [0; 1])?, 0);
        Ok(())
    }

    #[test]
    fn local_echo_is_interface_bound_and_only_allows_gateway_requests() -> Result<()> {
        let ip = Ip::LOCALHOST;
        let gw = Ip::new(10, 90, 0, 1);
        let mut monitor = Monitor::new("lo0", ip, gw, None, &[]);
        let mut packet = [0u8; 28];
        packet[0] = 0x45;
        packet[9] = 1;
        packet[12..16].copy_from_slice(&ip.octets());
        packet[16..20].copy_from_slice(&gw.octets());
        packet[20] = 8;
        assert!(!monitor.echo_request(&packet));
        monitor.echo = Some(Echo::start("lo0", ip, ip)?);
        assert!(monitor.echo_request(&packet));
        packet[20] = 0;
        assert!(!monitor.echo_request(&packet));
        packet[20] = 8;
        packet[19] = 3;
        assert!(!monitor.echo_request(&packet));
        assert!(monitor.echo.as_mut().unwrap().child.wait()?.success());
        Ok(())
    }
}
