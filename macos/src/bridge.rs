include!("packet_io.rs");
type Mac = [u8; 6];
fn local(ip: Ip) -> Mac {
    let [a, b, c, d] = ip.octets();
    [2, 42, a, b, c, d]
}
fn arp(s: &Sock, ip: Ip, gw: Ip, dst: Mac, reply: bool) -> Result<()> {
    let m = local(ip);
    PacketIo::default().write(
        s,
        &[
            &dst[..],
            &m,
            &[8, 6, 0, 1, 8, 0, 6, 4, 0, if reply { 2 } else { 1 }],
            &m,
            &ip.octets(),
            &if reply { dst } else { [0; 6] },
            &gw.octets(),
        ]
        .concat(),
    )?;
    Ok(())
}
fn answer(s: &Sock, ip: Ip, p: &[u8]) -> Result<()> {
    if p.len() >= 42 && p[12..14] == [8, 6] && p[20..22] == [0, 1] && p[38..42] == ip.octets() {
        arp(
            s,
            ip,
            Ip::new(p[28], p[29], p[30], p[31]),
            p[22..28].try_into()?,
            true,
        )?
    }
    Ok(())
}
fn resolve(s: &Sock, ip: Ip, gw: Ip) -> Result<Mac> {
    s.set_read_timeout(Some(Duration::from_millis(500)))?;
    let mut buf = [0; 2048];
    for _ in 0..6 {
        arp(s, ip, gw, [255; 6], false)?;
        let start = std::time::Instant::now();
        while start.elapsed() < Duration::from_secs(1) {
            let Ok(n) = s.recv(&mut buf) else { break };
            answer(s, ip, &buf[..n])?;
            if n >= 42
                && buf[12..14] == [8, 6]
                && buf[28..32] == gw.octets()
                && buf[38..42] == ip.octets()
            {
                return Ok(buf[22..28].try_into()?);
            }
        }
    }
    anyhow::bail!("网关 {gw} 无 ARP 回复")
}
fn checked(code: i32) -> std::io::Result<i32> {
    if code < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(code)
    }
}
// Darwin kernel control socket. Closing the last descriptor removes its interface.
fn utun() -> Result<(Sock, String)> {
    unsafe {
        let fd = checked(libc::socket(
            libc::PF_SYSTEM,
            libc::SOCK_DGRAM,
            libc::SYSPROTO_CONTROL,
        ))?;
        let sock = Sock::from_raw_fd(fd);
        checked(libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC))?;
        let mut info: libc::ctl_info = std::mem::zeroed();
        for (a, b) in info.ctl_name.iter_mut().zip(b"com.apple.net.utun_control") {
            *a = *b as _
        }
        checked(libc::ioctl(fd, libc::CTLIOCGINFO, &mut info))?;
        let mut addr: libc::sockaddr_ctl = std::mem::zeroed();
        addr.sc_len = std::mem::size_of_val(&addr) as u8;
        addr.sc_family = libc::AF_SYSTEM as u8;
        addr.ss_sysaddr = libc::AF_SYS_CONTROL as _;
        addr.sc_id = info.ctl_id;
        checked(libc::connect(
            fd,
            (&addr as *const libc::sockaddr_ctl).cast(),
            addr.sc_len.into(),
        ))?;
        let mut buf = [0i8; 32];
        let mut len = 32;
        checked(libc::getsockopt(
            fd,
            libc::SYSPROTO_CONTROL,
            libc::UTUN_OPT_IFNAME,
            buf.as_mut_ptr().cast(),
            &mut len,
        ))?;
        let name = std::ffi::CStr::from_ptr(buf.as_ptr()).to_str()?.to_owned();
        Ok((sock, name))
    }
}
struct Tunnel {
    mac: Mac,
    ip: Ip,
    gw: Ip,
    routes: Vec<PushedRoute>,
    dns: Dns,
    stats: std::sync::mpsc::Receiver<u64>,
    path: Option<PathWatch>,
}
#[derive(Default)]
struct LiveBridge {
    flows: handoff::Flows,
    interface: Option<Interface>,
    online: Option<OnlineRouteLease>,
    plan: Vec<PushedRoute>,
    dns: Dns,
}

impl Drop for LiveBridge {
    fn drop(&mut self) {
        let Some(lease) = self.online.take() else {
            return;
        };
        drop(lease);
        let Some(interface) = &self.interface else {
            return;
        };
        let Ok(dir) = route_dir() else { return };
        let Ok(peers) = online_peers(&dir, "") else {
            return;
        };
        let mut shared = Vec::new();
        for id in peers {
            if let Ok(cache) = fs::read_to_string(dir.join("Pushed").join(id)) {
                for line in cache.lines() {
                    if let Ok(r) = PushedRoute::cidr(line) {
                        if r.prefix == 32 && self.plan.contains(&r) {
                            shared.push(r);
                        }
                    }
                }
            }
        }
        if shared.is_empty() {
            return;
        }
        self.flows.release(&interface.tun, |dst| {
            shared.contains(&PushedRoute::host(dst))
        });
        let index = network::index(&interface.name);
        let deadline = Instant::now() + Duration::from_millis(600);
        while Instant::now() < deadline
            && guard::snapshot()
                .is_ok_and(|rows| shared.iter().any(|r| rows.contains(&(*r, index))))
        {
            thread::sleep(Duration::from_millis(20));
        }
    }
}

fn bridge(
    tunnel: Tunnel,
    s: &Sock,
    child: &mut std::process::Child,
    session: &mut Session,
    profile: &Profile,
) -> Result<()> {
    let Tunnel {
        mac,
        ip,
        gw,
        routes: pushed,
        dns: pushed_dns,
        stats,
        mut path,
    } = tunnel;
    let watch = forward::fake::Watch::start(
        profile.multi_dns && profile.prefer_egress,
        &pushed,
        &pushed_dns,
        ip,
        gw,
    );
    // Drop the online lock before closing the descriptor so a surviving
    // session can move a shared host route while both utuns still exist.
    let mut live = LiveBridge::default();
    let events = route_events::Events::new(&route_dir()?).ok();
    let notices = network::route_socket().filter(|s| s.set_nonblocking(true).is_ok());
    let event_fds = [
        events.as_ref().map_or(-1, route_events::Events::fd),
        notices.as_ref().map_or(-1, AsRawFd::as_raw_fd),
    ];
    loop {
        if stopped() {
            return Ok(());
        }
        let dir = route_dir()?;
        let lock = fs::File::open(dir.join("Pushed"))?;
        checked(unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) })?;
        let snapshot = || -> Result<RouteStamp> {
            Ok(RouteStamp {
                pools: watch.pools(),
                ..route_stamp(&dir, &profile.id)?
            })
        };
        // Readers also take a shared directory lock. A provisional lease and
        // its push become observable together only after successful setup.
        let pending = if live.online.is_none() {
            Some(OnlineRouteLease::acquire(&dir, &profile.id)?)
        } else {
            None
        };
        let mut stamp = snapshot()?;
        let prepare = |state: &RouteStamp| -> Result<RoutePlan> {
            let mut plan = route_plan_in(
                &dir,
                &profile.id,
                &pushed,
                ip,
                gw,
                state.local.clone(),
                &state.online,
            )?;
            if !state.pools.is_empty() {
                let trimmed = without(plan.routes.clone(), &state.pools);
                ensure!(trimmed.len() <= 128, "排除 Fake-IP 后分流规则超过 128 条");
                plan.routes = trimmed;
            }
            Ok(plan)
        };
        let candidate = prepare(&stamp)?;
        let mut dns = pushed_dns.reachable(&candidate.routes, gw);
        dns.smart = profile.smart_dns;
        dns.enhanced = profile.smart_dns && profile.inspect_all_dns;
        dns.multi = profile.multi_dns;
        dns.native_only = profile.multi_dns && !profile.prefer_egress;
        let proxy = profile
            .proxy_domains
            .as_ref()
            .map(|custom| proxy_domains(custom, &pushed_dns.domains))
            .transpose()?;
        let mut retry = false;
        let (mut plan, ()) = candidate.activate(|ips| {
            ensure!(!stopped(), "已停止");
            if let Some(current) = live.interface.as_mut() {
                if ips != live.plan || dns != live.dns {
                    retry = !current.update(ips, &dns, proxy.as_deref())?;
                }
            } else if ips.is_empty() && dns.servers.is_empty() {
                validate_request(unsafe { libc::getuid() }, ip, gw, ips, &stamp.local)?;
            } else {
                live.interface = Some(authorized(ip, gw, ips, &dns, proxy.as_deref())?);
            }
            ensure!(!stopped() && child.try_wait()?.is_none(), "OpenVPN 已断开");
            Ok(())
        })?;
        if retry {
            eprintln!("RouteLoom: 路由更新被拒绝，保留原接口并重试");
            plan = live.plan.clone();
            dns = live.dns.clone();
        } else {
            if plan != live.plan {
                if let Some(interface) = &live.interface {
                    live.flows
                        .release(&interface.tun, |dst| !plan.iter().any(|r| r.covers(dst)));
                }
            }
            live.plan = plan.clone();
            live.dns = dns.clone();
        }
        let network = live.interface.as_ref();
        if let Some(lease) = pending {
            live.online = Some(lease);
        }
        drop(lock);
        watch.set_interface(network.as_ref().map_or(0, |n| network::index(&n.name)));
        let ips = plan.as_slice();
        let mut schedule = route_events::Schedule::new(events.is_some() && notices.is_some());
        if retry {
            schedule.retry();
        }
        let idle = network.is_none();
        let receive = |fds: &[libc::pollfd], schedule: &mut route_events::Schedule| -> Result<()> {
            if let Some(events) = events.as_ref().filter(|_| fds[0].revents != 0) {
                events.drain()?;
                schedule.notify();
            }
            if let Some(socket) = notices.as_ref().filter(|_| fds[1].revents != 0) {
                let mut data = [0; 4096];
                let mut relevant = false;
                for _ in 0..64 {
                    match socket.recv(&mut data) {
                        Ok(n) => relevant |= network::route_change(&data[..n]),
                        Err(e) => {
                            relevant |= e.raw_os_error() == Some(libc::ENOBUFS);
                            break;
                        }
                    }
                }
                if relevant {
                    if idle {
                        watch.notify(false);
                    }
                    schedule.notify();
                }
            }
            Ok(())
        };
        let mut changed = |schedule: &mut route_events::Schedule| -> Result<bool> {
            if !schedule.due() {
                return Ok(false);
            }
            // Do not stall packet forwarding behind another line's setup.
            let read_lock = fs::File::open(dir.join("Pushed"))?;
            if unsafe { libc::flock(read_lock.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) } != 0 {
                let error = std::io::Error::last_os_error();
                if error.kind() == std::io::ErrorKind::WouldBlock {
                    schedule.notify();
                    return Ok(false);
                }
                return Err(error.into());
            }
            let current = snapshot()?;
            if !retry && current == stamp {
                return Ok(false);
            }
            let next = prepare(&current)?;
            stamp = current;
            Ok(next.routes != plan)
        };
        session.established = true;
        let Some(network) = network else {
            event("noRoutes", "无匹配路由");
            // Without a helper lease there are no status notifications.
            let mut fds = event_fds.map(|fd| libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            });
            watch.notify(false);
            while !stopped() && !changed(&mut schedule)? {
                ensure!(child.try_wait()?.is_none(), "OpenVPN 已断开");
                if let Err(e) =
                    checked(unsafe { libc::poll(fds.as_mut_ptr(), 2, schedule.timeout()) })
                {
                    if e.kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(e.into());
                }
                receive(&fds, &mut schedule)?;
            }
            continue;
        };
        let Interface {
            tun,
            name,
            control: lease,
            status,
            handoffs,
        } = network;
        use health::Status;
        let mut monitor = health::Monitor::new(name, ip, gw, profile.health_target, ips);
        let report = |flags: u8, health: Status| {
            let mut message = format!("{name} · {} 条路由", ips.len());
            let (kind, label, detail) = match health {
                _ if ips.is_empty() => ("noRoutes", "无可用路由", "无匹配路由"),
                Status::Checking(reason) => ("checking", "检测中", reason),
                Status::Degraded(reason) | Status::Lost(reason) => ("degraded", "网络异常", reason),
                Status::Online if flags & CONFLICT != 0 || flags & DNS_MASK == DNS_FAILED => {
                    ("degraded", "网络异常", "")
                }
                Status::Online => ("online", "已连接", ""),
            };
            if !detail.is_empty() {
                message.push_str(" · ");
                message.push_str(detail);
            }
            if flags & CONFLICT != 0 {
                message.push_str(" · 部分路由冲突");
            }
            if flags & PROXY_PENDING != 0 {
                message.push_str(" · 代理例外待重试");
            }
            message.push_str(match flags & DNS_MASK {
                DNS_PENDING => " · DNS 配置中",
                DNS_FALLBACK => " · DNS 已回退",
                DNS_FAILED => " · 智能 DNS 不可用",
                _ => "",
            });
            if env::args().any(|a| a == "--events") {
                println!(
                    "{}",
                    serde_json::json!({"kind":kind,"message":message,
                    "network":{"interface":name,"routes":ips.iter().map(ToString::to_string).collect::<Vec<_>>(),
                    "servers":dns.servers,"domains":dns.domains.iter().chain(&dns.only).collect::<Vec<_>>(),"full":dns.full}})
                );
            } else {
                println!("VPN {label} · {message}");
            }
        };
        let mut flags = *status;
        watch.notify(false);
        let mut health = Status::Online;
        report(flags, health);
        let mut fds = [
            s.as_raw_fd(),
            tun.as_raw_fd(),
            lease.as_raw_fd(),
            event_fds[0],
            event_fds[1],
        ]
        .map(|fd| libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        });
        let mut b = [0u8; 65536];
        let mut to_tun = PacketIo::default();
        let mut to_vpn = PacketIo::default();
        let mut from_tun = PacketIo::default();
        let mut from_vpn = PacketIo::default();
        while !stopped() && !changed(&mut schedule)? {
            ensure!(child.try_wait()?.is_none(), "OpenVPN 已断开");
            if let Err(e) = checked(unsafe { libc::poll(fds.as_mut_ptr(), 5, schedule.timeout()) })
            {
                if e.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(e.into());
            }
            ensure!(
                !fds.iter()
                    .any(|f| f.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0),
                "隧道接口异常"
            );
            receive(&fds[3..], &mut schedule)?;
            if fds[2].revents & libc::POLLIN != 0 {
                use std::io::Read;
                let mut status = [0];
                (&*lease).read_exact(&mut status)?;
                let delta = flags ^ status[0];
                flags = status[0];
                if delta & (NETWORK_CHANGED | POOL_CHANGED) != 0 {
                    schedule.notify();
                    watch.notify(delta & POOL_CHANGED != 0);
                }
                if delta & !(NETWORK_CHANGED | POOL_CHANGED) != 0 {
                    report(flags, health);
                }
            }
            if fds[0].revents & 1 != 0 {
                let n = from_vpn
                    .attempt(|| s.recv(&mut b))
                    .context("读取 OpenVPN 失败")?
                    .unwrap_or(0);
                let mut record = |packet: &[u8]| {
                    let now = Instant::now();
                    monitor.received(packet, now);
                    if let Some(watch) = &mut path {
                        watch.last_rx = now;
                    }
                };
                if profile.tun {
                    if n >= 20 && n <= b.len() - 4 && b[0] >> 4 == 4 && b[16..20] == ip.octets() {
                        record(&b[..n]);
                        b.copy_within(..n, 4);
                        b[..4].copy_from_slice(&[0, 0, 0, 2]);
                        to_tun.write(tun, &b[..n + 4]).context("写入 utun 失败")?;
                    }
                } else {
                    answer(s, ip, &b[..n])?;
                    if n >= 34 && b[12..14] == [8, 0] && b[14] >> 4 == 4 && b[30..34] == ip.octets()
                    {
                        record(&b[14..n]);
                        b[10..14].copy_from_slice(&[0, 0, 0, 2]);
                        to_tun.write(tun, &b[10..n]).context("写入 utun 失败")?;
                    }
                }
            }
            if path.as_mut().is_some_and(PathWatch::lost) {
                session.path_lost = true;
                anyhow::bail!("VPN 服务器出口已切换");
            }
            if fds[1].revents & 1 != 0 {
                let n = from_tun
                    .attempt(|| tun.recv(&mut b))
                    .context("读取 utun 失败")?
                    .unwrap_or(0);
                if n >= 24 && b[..4] == [0, 0, 0, 2] {
                    let dst = Ip::new(b[20], b[21], b[22], b[23]);
                    let allowed = if dst == gw {
                        monitor.echo_request(&b[4..n]) || dns.servers.contains(&gw)
                    } else {
                        ips.iter().any(|r| r.covers(dst))
                    };
                    if allowed {
                        if dst != gw
                            && b[16..20] != ip.octets()
                            && handoffs.reject_stale(tun, ip, &b[..n])
                        {
                            continue;
                        }
                        if dst != gw {
                            if b[13] == 6
                                && b[16..20] == ip.octets()
                                && ips.contains(&PushedRoute::host(dst))
                            {
                                live.flows.observe(&b[4..n]);
                            }
                            monitor.sent(Instant::now());
                        }
                        if profile.tun {
                            to_vpn.write(s, &b[4..n]).context("写入 OpenVPN 失败")?;
                        } else {
                            let frame = [&mac[..], &local(ip), &[8, 0], &b[4..n]].concat();
                            to_vpn.write(s, &frame).context("写入 OpenVPN 失败")?;
                        }
                    }
                }
            }
            if let Some(next) =
                monitor.poll(child.id(), &stats, path.as_ref().is_some_and(|p| p.missing))
            {
                if let Status::Lost(reason) = next {
                    anyhow::bail!("{reason}");
                }
                if next != health {
                    health = next;
                    report(flags, health);
                }
            }
        }
    }
}
static STOP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
fn configure(ip: Ip, gw: Ip, ips: &[PushedRoute]) -> Result<(Sock, String)> {
    let (tun, name) = utun()?;
    ensure!(
        Command::new("/sbin/ifconfig")
            .args([
                &name,
                "inet",
                &ip.to_string(),
                &gw.to_string(),
                "netmask",
                "255.255.255.255",
                "mtu",
                "1400",
                "up"
            ])
            .output()?
            .status
            .success(),
        "配置接口失败"
    );
    manager::install(&name, ips)?;
    Ok((tun, name))
}

fn add_business_route(dst: &PushedRoute, name: &str) -> Result<()> {
    let result = Command::new("/sbin/route")
        .args([
            "-n",
            "add",
            if dst.prefix == 32 { "-host" } else { "-net" },
            &dst.to_string(),
            "-interface",
            name,
        ])
        .output()?;
    ensure!(result.status.success(), "路由失败 {dst}");
    Ok(())
}
