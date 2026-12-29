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
                ..route_stamp(&dir)?
            })
        };
        let mut stamp = snapshot()?;
        let prepare = |state: &RouteStamp| -> Result<RoutePlan> {
            let mut plan = route_plan_in(&dir, &profile.id, &pushed, ip, gw, state.local.clone())?;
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
        let (plan, network) = candidate.activate(|ips| {
            ensure!(!stopped(), "已停止");
            let network = if ips.is_empty() && dns.servers.is_empty() {
                // A valid connected line can have its entire range reserved by peers.
                validate_request(unsafe { libc::getuid() }, ip, gw, ips, &stamp.local)?;
                None
            } else {
                let proxy = profile
                    .proxy_domains
                    .as_ref()
                    .map(|custom| proxy_domains(custom, &pushed_dns.domains))
                    .transpose()?;
                Some(authorized(ip, gw, ips, &dns, proxy.as_deref())?)
            };
            ensure!(!stopped() && child.try_wait()?.is_none(), "OpenVPN 已断开");
            Ok(network)
        })?;
        drop(lock);
        watch.set_interface(network.as_ref().map_or(0, |n| network::index(&n.name)));
        let ips = plan.as_slice();
        let mut last = std::time::Instant::now();
        let mut changed = || -> Result<bool> {
            if last.elapsed() < Duration::from_secs(1) {
                return Ok(false);
            }
            last = std::time::Instant::now();
            let current = snapshot()?;
            if current == stamp {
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
            let notices = network::route_socket().filter(|s| s.set_nonblocking(true).is_ok());
            watch.notify(false);
            while !stopped() && !changed()? {
                if let Some(socket) = &notices {
                    let mut data = [0; 4096];
                    for _ in 0..64 {
                        let Ok(n) = socket.recv(&mut data) else { break };
                        if network::route_change(&data[..n]) {
                            watch.notify(false);
                            break;
                        }
                    }
                }
                ensure!(child.try_wait()?.is_none(), "OpenVPN 已断开");
                thread::sleep(Duration::from_millis(300))
            }
            continue;
        };
        let Interface {
            tun,
            name,
            control: lease,
            status,
        } = &network;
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
        let mut fds = [s.as_raw_fd(), tun.as_raw_fd(), lease.as_raw_fd()].map(|fd| libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        });
        let mut b = [0u8; 65536];
        let mut to_tun = PacketIo::default();
        let mut to_vpn = PacketIo::default();
        let mut from_tun = PacketIo::default();
        let mut from_vpn = PacketIo::default();
        while !stopped() && !changed()? {
            ensure!(child.try_wait()?.is_none(), "OpenVPN 已断开");
            if let Err(e) = checked(unsafe { libc::poll(fds.as_mut_ptr(), 3, 500) }) {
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
            if fds[2].revents & libc::POLLIN != 0 {
                use std::io::Read;
                let mut status = [0];
                (&*lease).read_exact(&mut status)?;
                let delta = flags ^ status[0];
                flags = status[0];
                if delta & (NETWORK_CHANGED | POOL_CHANGED) != 0 {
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
                        if dst != gw {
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
