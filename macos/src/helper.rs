const TOOL: &str = concat!("/Library/PrivilegedHelperTools/", env!("RL_HELPER"));
const OWNERS: &str = concat!("/Library/PrivilegedHelperTools/", env!("RL_ID"), ".users");
const PLIST: &str = concat!("/Library/LaunchDaemons/", env!("RL_HELPER"), ".plist");

fn trusted_file(path: &str) -> bool {
    use std::os::unix::fs::MetadataExt;
    fs::symlink_metadata(path).is_ok_and(|m| m.is_file() && m.uid() == 0 && m.mode() & 0o022 == 0)
}
fn enrolled(uid: u32) -> bool {
    uid >= 500
        && trusted_file(OWNERS)
        && fs::read_to_string(OWNERS).is_ok_and(|data| data.lines().any(|l| l.parse() == Ok(uid)))
}

// LOCAL_PEERTOKEN binds the kernel audit token (including pidversion) to this
// connection. Compare the running code hashes, never a path supplied by a caller.
fn same_client(s: &UnixStream) -> Result<bool> {
    extern "C" {
        fn csops(pid: i32, op: u32, buf: *mut u8, len: usize) -> i32;
        fn csops_audittoken(
            pid: i32,
            op: u32,
            buf: *mut u8,
            len: usize,
            token: *const [u32; 8],
        ) -> i32;
    }
    const CS_OPS_CDHASH: u32 = 5;
    const LOCAL_PEERTOKEN: i32 = 6;
    let mut token = [0u32; 8];
    let mut size = std::mem::size_of_val(&token) as libc::socklen_t;
    let mut ours = [0u8; 20];
    let mut theirs = [0u8; 20];
    unsafe {
        checked(libc::getsockopt(
            s.as_raw_fd(),
            0,
            LOCAL_PEERTOKEN,
            token.as_mut_ptr().cast(),
            &mut size,
        ))?;
        ensure!(size == 32 && token[5] > 0, "缺少调用方身份");
        checked(csops(
            libc::getpid(),
            CS_OPS_CDHASH,
            ours.as_mut_ptr(),
            ours.len(),
        ))?;
        checked(csops_audittoken(
            token[5] as i32,
            CS_OPS_CDHASH,
            theirs.as_mut_ptr(),
            theirs.len(),
            &token,
        ))?;
    }
    Ok(ours != [0; 20] && ours == theirs)
}

fn validate_request(
    uid: u32,
    ip: Ip,
    gw: Ip,
    routes: &[PushedRoute],
    local: &[PushedRoute],
) -> Result<()> {
    ensure!(uid >= 500 && ip != gw, "用户或隧道端点无效");
    ensure!(routes.len() <= 128, "路由数量异常");
    ensure!(
        ip.is_private() && gw.is_private(),
        "隧道地址和网关必须为私有 IPv4"
    );
    ensure!(
        !local.iter().any(|l| l.covers(ip) || l.covers(gw)),
        "隧道与本地网络冲突"
    );
    for &r in routes {
        ensure!((1..=32).contains(&r.prefix), "无效前缀");
        ensure!(r.allowed() && PushedRoute::cidr(&r.to_string())? == r
            && !r.covers(ip) && !r.covers(gw), "仅允许不覆盖隧道端点的私网或公网单主机路由");
        ensure!(
            !local.iter().any(|l| l.covers(r.net) || r.covers(l.net)),
            "禁止覆盖本地网络"
        );
    }
    Ok(())
}

// Reserved request with no tunnel endpoints. The service authenticates the
// caller before replying, without creating an interface or changing routes.
const HELPER_PROBE: [u8; 12] = [0; 12];

fn check_helper_stream(mut stream: UnixStream) -> Result<()> {
    use std::io::Read;
    let timeout = Some(Duration::from_secs(2));
    stream.set_read_timeout(timeout)?;
    stream.set_write_timeout(timeout)?;
    stream.write_all(&HELPER_PROBE)?;
    let mut response = [0];
    stream.read_exact(&mut response)?;
    ensure!(response == [READY], "网络助手响应异常");
    Ok(())
}

#[test]
fn helper_probe_requires_a_ready_reply() -> Result<()> {
    use std::io::Read;
    for response in [Some(READY), Some(0), None] {
        let (client, mut service) = UnixStream::pair()?;
        let worker = thread::spawn(move || {
            let mut request = [1; 12];
            service.read_exact(&mut request).unwrap();
            assert_eq!(request, HELPER_PROBE);
            if let Some(byte) = response {
                service.write_all(&[byte]).unwrap();
            }
        });
        assert_eq!(check_helper_stream(client).is_ok(), response == Some(READY));
        worker.join().unwrap();
    }
    Ok(())
}

fn helper_responds(attempts: usize) -> bool {
    for i in 0..attempts {
        if stopped() {
            break;
        }
        if let Ok(stream) = UnixStream::connect(CONTROL) {
            if peer(&stream).ok() != Some(0) {
                return false;
            }
            return check_helper_stream(stream).is_ok();
        }
        if i + 1 < attempts {
            thread::sleep(Duration::from_millis(100));
        }
    }
    false
}

fn ensure_helper() -> Result<()> {
    install_helper(false)
}

fn install_helper(force: bool) -> Result<()> {
    let uid = unsafe { libc::getuid() };
    ensure!(uid >= 500, "请使用普通用户安装");
    let exe = env::current_exe()?;
    let lock = fs::File::open(&exe)?;
    checked(unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) })?;
    ensure!(!stopped(), "手动断开");
    let installed = || {
        enrolled(uid)
            && trusted_file(TOOL)
            && trusted_file(PLIST)
            && fs::read(TOOL).is_ok_and(|data| fs::read(&exe).is_ok_and(|client| data == client))
    };
    if force || !installed() || !helper_responds(6) {
        ensure!(!stopped(), "手动断开");
        let installer = exe
            .parent()
            .context("安装路径无效")?
            .join("../Resources/install.sh");
        ensure!(installer.is_file(), "请从应用程序包安装网络助手");
        event("authorization","等待系统授权");
        let status = Command::new("/usr/bin/osascript")
            .args(["-e", INSTALL_SCRIPT, "--"])
            .arg(installer)
            .arg(uid.to_string())
            .status()?;
        ensure!(status.success(), "授权取消或安装失败");
        ensure!(installed(), "网络助手文件或授权记录未通过检查");
        ensure!(helper_responds(50), "网络助手未响应，请在网络助手管理中重新授权");
    }
    Ok(())
}
const INSTALL_SCRIPT: &str = r#"on run argv
do shell script "/bin/sh " & quoted form of (item 1 of argv) & " " & quoted form of (item 2 of argv) with prompt "此应用需要安装或更新网络助手，允许当前用户连接 VPN 并配置下发的路由、临时 DNS 和系统代理例外。日常连接无需再次授权。" with administrator privileges
end run"#;

#[test]
fn automatic_private_grants() -> Result<()> {
    let ip = "10.92.0.2".parse()?;
    let gw = "10.92.0.1".parse()?;
    let local = [PushedRoute::cidr("192.168.7.0/24")?];
    for net in ["10.80.0.0/16", "172.16.0.0/12", "192.168.5.2", "93.184.216.34"] {
        validate_request(501, ip, gw, &[PushedRoute::cidr(net)?], &local)?;
    }
    for net in [
        "192.168.7.1",
        "192.168.0.0/16",
        "10.92.0.0/16",
        "8.8.8.0/24",
        "198.18.0.1",
        "203.0.113.99",
        "127.0.0.1",
    ] {
        assert!(validate_request(501, ip, gw, &[PushedRoute::cidr(net)?], &local).is_err());
    }
    for prefix in [0, 33, 255] {
        assert!(validate_request(501, ip, gw, &[PushedRoute { net: ip, prefix }], &local).is_err());
    }
    Ok(())
}
#[test]
fn kernel_peer_identity() -> Result<()> {
    let path = env::temp_dir().join(format!("rl-{}.sock", std::process::id()));
    let listener = UnixListener::bind(&path)?;
    let _c = UnixStream::connect(&path)?;
    let (s, _) = listener.accept()?;
    fs::remove_file(path)?;
    assert!(same_client(&s)?);
    Ok(())
}

#[test]
fn foreign_process_denied() -> Result<()> {
    let path = env::temp_dir().join(format!("foreign-{}.sock", std::process::id()));
    let listener = UnixListener::bind(&path)?;
    let mut child = Command::new("/usr/bin/nc")
        .arg("-U")
        .arg(&path)
        .stdin(Stdio::piped())
        .spawn()?;
    let (conn, _) = listener.accept()?;
    fs::remove_file(&path)?;
    let identity = same_client(&conn);
    let _ = child.kill();
    child.wait()?;
    assert!(!identity?);
    Ok(())
}
