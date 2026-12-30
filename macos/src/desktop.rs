use std::os::unix::net::{UnixListener, UnixStream};
// Transfer the configured utun descriptor. OpenVPN and credentials stay in the user session.
fn transfer(stream: &UnixStream, send: Option<&Sock>) -> Result<Option<Sock>> {
    unsafe {
        let mut byte = 1u8;
        let mut io = libc::iovec {
            iov_base: (&mut byte as *mut u8).cast(),
            iov_len: 1,
        };
        let mut control = [0u64; 8];
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut io;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = libc::CMSG_SPACE(4);
        if let Some(t) = send {
            let h = libc::CMSG_FIRSTHDR(&msg);
            (*h).cmsg_level = libc::SOL_SOCKET;
            (*h).cmsg_type = libc::SCM_RIGHTS;
            (*h).cmsg_len = libc::CMSG_LEN(4);
            libc::CMSG_DATA(h)
                .cast::<i32>()
                .write_unaligned(t.as_raw_fd());
            checked(libc::sendmsg(stream.as_raw_fd(), &msg, 0) as i32)?;
            return Ok(None);
        }
        ensure!(
            libc::recvmsg(stream.as_raw_fd(), &mut msg, 0) == 1,
            "未收到接口"
        );
        let h = libc::CMSG_FIRSTHDR(&msg);
        ensure!(
            !h.is_null()
                && (*h).cmsg_level == libc::SOL_SOCKET
                && (*h).cmsg_type == libc::SCM_RIGHTS
                && (*h).cmsg_len == libc::CMSG_LEN(4),
            "接口传递失败"
        );
        let fd = libc::CMSG_DATA(h).cast::<i32>().read_unaligned();
        // SCM_RIGHTS does not preserve FD_CLOEXEC. A later OpenVPN must not
        // hold a reference to the previous utun after a route change.
        let tun = Sock::from_raw_fd(fd);
        checked(libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC))?;
        Ok(Some(tun))
    }
}
const CONTROL: &str = concat!("/var/run/", env!("RL_ID"), ".sock");
fn peer(s: &UnixStream) -> Result<u32> {
    let (mut uid, mut gid) = (0, 0);
    checked(unsafe { libc::getpeereid(s.as_raw_fd(), &mut uid, &mut gid) })?;
    Ok(uid)
}
// Status byte: ready handshake, route conflict, pending proxy and DNS state.
const READY: u8 = 0x80;
const CONFLICT: u8 = 1;
const PROXY_PENDING: u8 = 2;
const DNS_PENDING: u8 = 4;
const DNS_FALLBACK: u8 = 8;
const DNS_FAILED: u8 = 12;
const DNS_MASK: u8 = 12;
const NETWORK_CHANGED: u8 = 0x30;
const POOL_CHANGED: u8 = 0x40;
fn serve_one(mut s: UnixStream) -> Result<()> {
    use std::io::Read;
    let uid = peer(&s)?;
    ensure!(enrolled(uid) && same_client(&s)?, "未获授权的调用方");
    s.set_read_timeout(Some(Duration::from_secs(4)))?;
    s.set_write_timeout(Some(Duration::from_secs(4)))?;
    let mut addr = [0u8; 12];
    s.read_exact(&mut addr)?;
    if addr == HELPER_PROBE {
        s.write_all(&[READY])?;
        return Ok(());
    }
    let field = |n: usize| Ip::new(addr[n], addr[n + 1], addr[n + 2], addr[n + 3]);
    let (ip, gw, dst) = (field(0), field(4), field(8));
    let mut routes = vec![];
    if dst == Ip::UNSPECIFIED {
        let mut count = [0u8];
        s.read_exact(&mut count)?;
        ensure!(count[0] <= 128, "无效路由数量");
        for _ in 0..count[0] {
            let mut data = [0; 5];
            s.read_exact(&mut data)?;
            routes.push(PushedRoute {
                net: Ip::new(data[0], data[1], data[2], data[3]),
                prefix: data[4] as u32,
            });
        }
    } else {
        routes.push(PushedRoute::host(dst))
    }
    validate_request(uid, ip, gw, &routes, &local_networks()?)?;
    let mut size = [0; 2];
    s.read_exact(&mut size)?;
    let len = u16::from_be_bytes(size) as usize;
    ensure!(len <= 10000, "DNS 配置过长");
    let mut data = vec![0; len];
    s.read_exact(&mut data)?;
    let dns = Dns::decode(std::str::from_utf8(&data)?, &routes, gw)?;
    ensure!(
        !routes.is_empty() || dns.servers.contains(&gw),
        "无路由或网关 DNS"
    );
    let mut proxy_size = [0; 4];
    s.read_exact(&mut proxy_size)?;
    let length = u32::from_be_bytes(proxy_size) as usize;
    ensure!(length <= 13000, "代理例外过长");
    let proxy = if length > 0 {
        let mut data = vec![0; length];
        s.read_exact(&mut data)?;
        let names: Vec<String> = serde_json::from_slice(&data)?;
        Some(bypass_rules(&routes, &names)?)
    } else {
        None
    };
    let (tun, name) = configure(ip, gw, &routes)?;
    transfer(&s, Some(&tun))?;
    s.write_all(format!("{name}\n").as_bytes())?;
    // Keep the descriptor installed until the client confirms receipt.
    s.read_exact(&mut [0])?;
    {
        // The control stream is the lease. Never retain the utun in this thread.
        s.set_read_timeout(None)?;
        thread::Builder::new().spawn(move || {
            let Ok(grant) = manager::Lease::new(&s, &name, uid, ip, gw, &routes) else {
                return;
            };
            let forward = dns
                .smart
                .then(|| forward::Lease::new(&name, grant.0, &routes, &dns));
            let _store = if dns.smart || dns.servers.is_empty() {
                None
            } else {
                let Ok(store) = dns.install(&name) else {
                    return;
                };
                Some(store)
            };
            if !dns.smart {
                network::connected();
            }
            let lease = proxy.map(ProxyLease::acquire);
            let flags = || {
                let proxy_pending = lease.is_some() && PROXY_STATE.lock().unwrap().retry;
                let dns_state = forward.as_ref().map_or(0, forward::Lease::status);
                dns_state | forward::revision() | if proxy_pending { PROXY_PENDING } else { 0 }
            };
            let initial = flags();
            if s.write_all(&[READY | initial]).is_ok() {
                grant.monitor(&s, initial, flags);
            }
            drop(forward);
            drop(lease);
        })?;
    }
    Ok(())
}
fn service() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    ensure!(unsafe { libc::geteuid() } == 0, "需要系统服务权限");
    let _ = fs::remove_file(CONTROL);
    let listener = UnixListener::bind(CONTROL)?;
    fs::set_permissions(CONTROL, fs::Permissions::from_mode(0o666))?;
    let _network_watch = network::start();
    thread::Builder::new().spawn(forward::supervise)?;
    PROXY_STATE.lock().unwrap().sync();
    thread::spawn(|| loop {
        thread::sleep(Duration::from_secs(4));
        let mut state = PROXY_STATE.lock().unwrap();
        if state.retry || !state.lines.is_empty() {
            state.sync();
        }
    });
    for s in listener.incoming().flatten() {
        let _ = serve_one(s);
    }
    Ok(())
}
// A live network belongs to a single bridge iteration, never to retry state.
struct Interface {
    control: UnixStream,
    tun: Sock,
    name: String,
    status: u8,
}
fn authorized(
    ip: Ip,
    gw: Ip,
    ips: &[PushedRoute],
    dns: &Dns,
    proxy: Option<&[String]>,
) -> Result<Interface> {
    ensure!(
        ips.len() <= 128 && (!ips.is_empty() || dns.servers.contains(&gw)),
        "路由数量异常"
    );
    if !env::args().any(|s| s == "--desktop") {
        ensure_helper()?;
    }
    request_interface(ip, gw, ips, dns, proxy)
}
fn request_interface(
    ip: Ip,
    gw: Ip,
    ips: &[PushedRoute],
    dns: &Dns,
    proxy: Option<&[String]>,
) -> Result<Interface> {
    let mut s = (0..50)
        .find_map(|_| {
            UnixStream::connect(CONTROL).ok().or_else(|| {
                thread::sleep(Duration::from_millis(100));
                None
            })
        })
        .context("网络助手未启动")?;
    ensure!(peer(&s)? == 0, "网络助手身份异常");
    s.set_read_timeout(Some(Duration::from_secs(8)))?;
    let single = ips.len() == 1 && ips[0].prefix == 32;
    s.write_all(
        &[
            ip.octets(),
            gw.octets(),
            if single { ips[0].net.octets() } else { [0; 4] },
        ]
        .concat(),
    )?;
    if !single {
        s.write_all(&[ips.len() as u8])?;
        for dst in ips {
            s.write_all(&dst.net.octets())?;
            s.write_all(&[dst.prefix as u8])?;
        }
    }
    let data = dns.encode();
    s.write_all(&(data.len() as u16).to_be_bytes())?;
    s.write_all(data.as_bytes())?;
    let data = proxy
        .map(serde_json::to_vec)
        .transpose()?
        .unwrap_or_default();
    ensure!(data.len() <= 13000, "代理例外过长");
    s.write_all(&(data.len() as u32).to_be_bytes())?;
    s.write_all(&data)?;
    let tun = transfer(&s, None)?.context("接口无效")?;
    s.write_all(&[1])?;
    let mut name = String::new();
    let mut reader = BufReader::new(&s);
    reader.read_line(&mut name)?;
    ensure!(name.starts_with("utun"), "助手返回接口异常");
    use std::io::Read;
    let mut ok = [0];
    reader.read_exact(&mut ok).context("网络助手配置失败")?;
    ensure!(ok[0] & READY != 0, "网络助手配置异常");
    Ok(Interface {
        control: s,
        tun,
        name: name.trim().to_owned(),
        status: ok[0] & !READY,
    })
}
#[test]
fn descriptor() -> Result<()> {
    let (a, b) = UnixStream::pair()?;
    let (x, y) = Sock::pair()?;
    transfer(&a, Some(&x))?;
    drop(x);
    let z = transfer(&b, None)?.unwrap();
    z.send(b"ok")?;
    let mut buf = [0; 2];
    y.recv(&mut buf)?;
    assert_eq!(&buf, b"ok");
    Ok(())
}
