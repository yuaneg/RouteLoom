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
const CONTROL: &str = "/var/run/local.yuaneg.dualvpn.sock";
const RULES: &str = "/Library/PrivilegedHelperTools/local.yuaneg.dualvpn.routes";
fn rule(uid: u32, ip: Ip, gw: Ip, dst: Ip) -> Result<String> {
    for addr in [ip, gw, dst] {
        ensure!(
            addr.octets()[0] > 0
                && addr.octets()[0] < 224
                && !addr.is_loopback()
                && !addr.is_link_local(),
            "不支持该地址"
        );
    }
    ensure!(ip != gw && dst != ip && dst != gw, "目标与接口冲突");
    let [a, b, c, _] = ip.octets();
    Ok(format!("{uid} {a}.{b}.{c} {gw} {dst}"))
}
fn grant(uid: u32, ip: Ip, gw: Ip, dst: PushedRoute) -> Result<String> {
    ensure!(dst.prefix == 32 || dst.private(), "禁止非内网网段");
    ensure!(
        PushedRoute::cidr(&dst.to_string())? == dst && !dst.covers(ip) && !dst.covers(gw),
        "无效路由"
    );
    let key = rule(uid, ip, gw, dst.net)?;
    Ok(if dst.prefix == 32 {
        key
    } else {
        format!("{key}/{}", dst.prefix)
    })
}
fn approved(key: &str) -> bool {
    fs::read_to_string(RULES).is_ok_and(|s| s.lines().any(|l| l == key))
}
fn peer(s: &UnixStream) -> Result<u32> {
    let (mut uid, mut gid) = (0, 0);
    checked(unsafe { libc::getpeereid(s.as_raw_fd(), &mut uid, &mut gid) })?;
    Ok(uid)
}
fn serve_one(mut s: UnixStream) -> Result<()> {
    use std::io::Read;
    let uid = peer(&s)?;
    ensure!(uid >= 500, "无权限");
    s.set_read_timeout(Some(Duration::from_secs(4)))?;
    s.set_write_timeout(Some(Duration::from_secs(4)))?;
    let mut addr = [0u8; 12];
    s.read_exact(&mut addr)?;
    let field = |n: usize| Ip::new(addr[n], addr[n + 1], addr[n + 2], addr[n + 3]);
    let (ip, gw, dst) = (field(0), field(4), field(8));
    let mut routes = vec![];
    if dst == Ip::UNSPECIFIED {
        let mut count = [0u8];
        s.read_exact(&mut count)?;
        ensure!((1..=128).contains(&count[0]), "无效路由数量");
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
    for r in &routes {
        ensure!(approved(&grant(uid, ip, gw, *r)?), "线路未获授权")
    }
    let (tun, name) = configure(ip, gw, &routes)?;
    transfer(&s, Some(&tun))?;
    s.write_all(format!("{name}\n").as_bytes())?;
    // Keep the descriptor installed until the client confirms receipt.
    s.read_exact(&mut [0])?;
    Ok(())
}
fn service() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    ensure!(unsafe { libc::geteuid() } == 0, "需要系统服务权限");
    let _ = fs::remove_file(CONTROL);
    let listener = UnixListener::bind(CONTROL)?;
    fs::set_permissions(CONTROL, fs::Permissions::from_mode(0o666))?;
    for s in listener.incoming().flatten() {
        let _ = serve_one(s);
    }
    Ok(())
}
fn authorized(ip: Ip, gw: Ip, ips: &[PushedRoute]) -> Result<(Sock, String)> {
    ensure!(!ips.is_empty() && ips.len() <= 128, "路由数量异常");
    let uid = unsafe { libc::getuid() };
    let keys = ips
        .iter()
        .map(|r| grant(uid, ip, gw, *r))
        .collect::<Result<Vec<_>>>()?;
    let exe = env::current_exe()?;
    let lock = fs::File::open(&exe)?;
    checked(unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) })?;
    ensure!(!stopped(), "手动断开");
    let installed =
        std::path::Path::new("/Library/LaunchDaemons/local.yuaneg.dualvpn.network.plist").exists();
    // The original local helper can serve existing routes until its first upgrade.
    let old = installed && !std::path::Path::new(RULES).exists();
    if old && ips.len() == 1 && ips[0].prefix == 32 {
        if let Ok(tun) = request_interface(ip, gw, ips) {
            return Ok(tun);
        }
    }
    if !installed || keys.iter().any(|k| !approved(k)) {
        let mut lines = keys
            .iter()
            .filter(|k| !approved(k))
            .cloned()
            .collect::<Vec<_>>();
        // Preserve the current user's previously approved host routes during upgrade.
        if old {
            let path = std::path::PathBuf::from(env::var("HOME")?)
                .join("Library/Application Support/DualVPN/legacy-hosts");
            if let Ok(snapshot) = fs::read_to_string(path) {
                for l in snapshot.lines() {
                    let fields = l
                        .split_whitespace()
                        .map(|f| f.parse::<Ip>())
                        .collect::<std::result::Result<Vec<_>, _>>()?;
                    if let [i, g, d] = fields[..] {
                        lines.push(rule(uid, i, g, d)?)
                    }
                }
            }
        }
        let key = lines.join("\n");

        let installer = exe.parent().unwrap().join("../Resources/install.sh");
        ensure!(installer.is_file(), "请在桌面应用中授权此目标");
        println!("等待系统授权");
        let status = Command::new("/usr/bin/osascript")
            .args(["-e", INSTALL_SCRIPT, "--"])
            .arg(installer)
            .arg(&key)
            .arg(network_prompt(lines.len()))
            .status()?;
        ensure!(status.success(), "授权取消或安装失败");
    }
    request_interface(ip, gw, ips)
}
fn request_interface(ip: Ip, gw: Ip, ips: &[PushedRoute]) -> Result<(Sock, String)> {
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
    let tun = transfer(&s, None)?.context("接口无效")?;
    s.write_all(&[1])?;
    let mut name = String::new();
    BufReader::new(&s).read_line(&mut name)?;
    ensure!(name.starts_with("utun"), "助手返回接口异常");
    Ok((tun, name.trim().to_owned()))
}
#[test]
fn routes() {
    let mk = |dst: &str| {
        rule(
            501,
            "10.3.4.5".parse().unwrap(),
            "10.3.4.1".parse().unwrap(),
            dst.parse().unwrap(),
        )
    };
    assert_eq!(
        mk("192.168.4.4").unwrap(),
        "501 10.3.4 10.3.4.1 192.168.4.4"
    );
    assert!(mk("0.0.0.0").is_err());
    assert!(mk("127.0.0.1").is_err());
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

const INSTALL_SCRIPT: &str = r#"on run argv
do shell script "/bin/sh " & quoted form of (item 1 of argv) & " " & quoted form of (item 2 of argv) with prompt (item 3 of argv) with administrator privileges
end run"#;

fn network_prompt(count: usize) -> String {
    format!("RouteLoom 需要管理员授权，以更新网络助手并添加 {count} 条 VPN 分流规则。同一批规则下次连接时无需再次授权。")
}

#[test]
fn concise_authorization() {
    for count in [1, 46, 128] {
        let message = network_prompt(count);
        assert!(message.contains(&format!("{count} 条")));
        assert!(message.chars().count() < 80 && !message.contains('\n'));
    }
    assert!(INSTALL_SCRIPT.contains("with prompt (item 3 of argv) with administrator privileges"));
}
