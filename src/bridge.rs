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
fn bridge(
    mac: Mac,
    s: &Sock,
    ip: Ip,
    gw: Ip,
    pushed: &[PushedRoute],
    pushed_dns: &Dns,
    mut path: Option<PathWatch>,
    child: &mut std::process::Child,
    session: &mut Session,
    profile: &Profile,
) -> Result<()> {
    loop {
        if stopped() {
            return Ok(());
        }
        let mut stamp = route_stamp()?;
        let plan = route_plan(profile, pushed, ip, gw)?;
        let ips = plan.as_slice();
        let mut last = std::time::Instant::now();
        let mut changed = || -> Result<bool> {
            if last.elapsed() < Duration::from_secs(1) {
                return Ok(false);
            }
            last = std::time::Instant::now();
            let current = route_stamp()?;
            if current == stamp {
                return Ok(false);
            }
            stamp = current;
            Ok(route_plan(profile, pushed, ip, gw)? != plan)
        };
        let dns = pushed_dns.reachable(ips, gw);
        if ips.is_empty() && dns.servers.is_empty() {
            session.interface = None;
            session.healthy = true;
            println!("VPN 已连接 · 无匹配路由");
            while !stopped() && !changed()? {
                ensure!(child.try_wait()?.is_none(), "OpenVPN 已断开");
                thread::sleep(Duration::from_millis(300))
            }
            continue;
        }
        let proxy = profile
            .proxy_domains
            .as_ref()
            .map(|custom| proxy_domains(custom, &pushed_dns.domains))
            .transpose()?;
        let mut applied = true;
        let mut lease = None;
        let mut _local_dns = None;
        if proxy.is_some()
            || !dns.servers.is_empty()
            || !session
                .interface
                .as_ref()
                .is_some_and(|(i, g, t, _, _, control)| {
                    *i == ip && *g == gw && t == ips
                        && control.as_ref().is_none_or(|s| guard::active(s, 0))
                })
        {
            session.interface = None;
            if stopped() {
                return Ok(());
            }
            let (tun, name) = if unsafe { libc::geteuid() } == 0 {
                let pair = configure(ip, gw, ips)?;
                if !dns.servers.is_empty() {
                    _local_dns = Some(dns.install(&pair.1)?);
                }
                pair
            } else {
                let (tun, name, control, ok) = authorized(ip, gw, ips, &dns, proxy.as_deref(), &profile.id)?;
                applied = ok;
                lease = control;
                (tun, name)
            };
            session.interface = Some((ip, gw, ips.to_vec(), tun, name, lease));
        }
        let (_, _, _, tun, name, lease) = session.interface.as_ref().unwrap();
        ensure!(child.try_wait()?.is_none(), "OpenVPN 已断开");
        session.healthy = true;
        let warning = if applied {
            ""
        } else {
            " · 代理例外待重试"
        };
        println!("VPN 已连接 · {name} · {} 条路由{warning}", ips.len());
        let mut fds = [
            s.as_raw_fd(),
            tun.as_raw_fd(),
            lease.as_ref().map_or(-1, AsRawFd::as_raw_fd),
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
        while !stopped() && !changed()? {
            ensure!(child.try_wait()?.is_none(), "OpenVPN 已断开");
            if let Err(e) = checked(unsafe {
                libc::poll(fds.as_mut_ptr(), if lease.is_some() { 3 } else { 2 }, 500)
            }) {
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
                lease.as_ref().context("网络助手已退出")?.read_exact(&mut status)?;
                if status[0] > 1 {
                    let mut bytes = vec![0; status[0] as usize];
                    lease.as_ref().context("网络助手已退出")?.read_exact(&mut bytes)?;
                    if let Ok(host) = String::from_utf8(bytes) {
                        if domain_cache::remember(&profile.id, host).is_err() {
                            eprintln!("无法保存域名学习记录");
                        }
                    }
                } else {
                    let notice = if status[0] == 1 { " · 部分路由冲突" } else { "" };
                    println!("VPN 已连接 · {name} · {} 条路由{notice}{warning}", ips.len());
                }
            }
            if fds[0].revents & 1 != 0 {
                let n = from_vpn
                    .attempt(|| s.recv(&mut b))
                    .context("读取 OpenVPN 失败")?
                    .unwrap_or(0);
                if n > 0 {
                    if let Some(watch) = &mut path {
                        watch.last_rx = Instant::now();
                    }
                }
                if profile.tun {
                    if n >= 20 && n <= b.len() - 4 && b[0] >> 4 == 4 && b[16..20] == ip.octets() {
                        b.copy_within(..n, 4);
                        b[..4].copy_from_slice(&[0, 0, 0, 2]);
                        to_tun.write(tun, &b[..n + 4]).context("写入 utun 失败")?;
                    }
                } else {
                    answer(s, ip, &b[..n])?;
                    if n >= 34 && b[12..14] == [8, 0] && b[30..34] == ip.octets() {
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
                if n >= 24 && b[..4] == [0, 0, 0, 2] && {
                    let dst = Ip::new(b[20], b[21], b[22], b[23]);
                    ips.iter().any(|r| r.covers(dst)) || (dst == gw && dns.servers.contains(&gw))
                } {
                    if profile.tun {
                        to_vpn.write(s, &b[4..n]).context("写入 OpenVPN 失败")?;
                    } else {
                        let frame = [&mac[..], &local(ip), &[8, 0], &b[4..n]].concat();
                        to_vpn.write(s, &frame).context("写入 OpenVPN 失败")?;
                    }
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
    for dst in ips {
        if let Err(err) = add_business_route(dst, &name) {
            // A pre-existing TUN entry is handled by the lease monitor.
            if !guard::occupied(*dst) { return Err(err); }
        }
    }
    Ok((tun, name))
}

fn add_business_route(dst: &PushedRoute, name: &str) -> Result<()> {
    let result = Command::new("/sbin/route")
        .args(["-n", "add", if dst.prefix == 32 { "-host" } else { "-net" },
            &dst.to_string(), "-interface", name])
        .output()?;
    ensure!(result.status.success(), "路由失败 {dst}");
    Ok(())
}
