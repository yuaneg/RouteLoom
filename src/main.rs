use anyhow::{ensure, Context, Result};
use ring::hmac;
use std::{
    env, fs,
    io::{BufRead, BufReader, Write},
    net::Ipv4Addr as Ip,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::{net::UnixDatagram as Sock, process::CommandExt},
    },
    process::{Command, Stdio},
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
fn otp(secret: &str, t: u64) -> Result<String> {
    let mut data = vec![];
    let (mut acc, mut n) = (0u32, 0);
    for c in secret
        .trim()
        .trim_end_matches('=')
        .to_ascii_uppercase()
        .bytes()
    {
        let v = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
            .iter()
            .position(|x| *x == c)
            .context("Base32 格式错误")?;
        acc = acc << 5 | v as u32;
        n += 5;
        if n >= 8 {
            n -= 8;
            data.push((acc >> n) as u8)
        }
    }
    ensure!(!data.is_empty(), "密钥为空");
    let h = hmac::sign(
        &hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &data),
        &(t / 30).to_be_bytes(),
    );
    let h = h.as_ref();
    let i = (h[19] & 15) as usize;
    Ok(format!(
        "{:06}",
        (u32::from_be_bytes(h[i..i + 4].try_into()?) & 0x7fffffff) % 1000000
    ))
}
#[test]
fn vector() {
    assert_eq!(
        otp("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 59).unwrap(),
        "287082"
    );
}
struct Profile {
    health_target: Option<std::net::SocketAddrV4>,
    smart_dns: bool,
    inspect_all_dns: bool,
    multi_dns: bool,
    prefer_mihomo: bool,
    dns_only: Vec<String>,
    proxy_domains: Option<Vec<String>>,
    id: String,
    config: std::path::PathBuf,
    username: String,
    secret: String,
    key_password: String,
    otp_prefix: String,
    challenge: bool,
    answers: Option<std::sync::mpsc::Receiver<String>>,
    dynamic: bool,
    cert_only: bool,
    tun: bool,
}
impl Profile {
    fn read(v: &serde_json::Value) -> Result<Self> {
        let get = |key: &str| v[key].as_str().map(str::to_owned).context("线路缺少字段");
        let config = std::path::PathBuf::from(get("path")?);
        ensure!(config.is_absolute() && config.is_file(), "找不到配置文件");
        let contents = fs::read_to_string(&config)?;
        let tun = contents.lines().find_map(|l| {
            let mut w = l.split_whitespace();
            if w.next() == Some("dev") {
                w.next()
            } else {
                None
            }
        }) == Some("tun");
        let challenge = contents
            .lines()
            .any(|l| l.split_whitespace().next() == Some("static-challenge"));
        let dynamic = v["dynamic"].as_bool().unwrap_or(false);
        let cert_only = v["certOnly"].as_bool().unwrap_or(false);
        ensure!(!challenge || !cert_only, "静态挑战需要账号");
        let (username, secret) = if cert_only {
            ensure!(
                !dynamic
                    && !contents
                        .lines()
                        .any(|l| l.split_whitespace().next() == Some("auth-user-pass")),
                "该配置要求用户名和密码"
            );
            (String::new(), String::new())
        } else {
            (get("username")?, get("secret")?)
        };
        for item in [&username, &secret] {
            if cert_only {
                break;
            }
            ensure!(
                !item.is_empty() && item.len() <= 512 && !item.contains(['\n', '\r', '\0']),
                "账号或密码格式错误"
            )
        }
        if dynamic {
            otp(&secret, 0)?;
        }
        let key_password = v["keyPassword"].as_str().unwrap_or_default().to_owned();
        let otp_prefix = v["otpPrefix"].as_str().unwrap_or_default().to_owned();
        for item in [&key_password, &otp_prefix] {
            ensure!(
                item.len() <= 240 && !item.contains(['\n', '\r', '\0']),
                "附加凭据格式错误"
            );
        }
        let proxy_domains = if v["proxyBypass"].as_bool().unwrap_or(true) {
            let custom: Vec<String> = if v["proxyDomains"].is_null() {
                vec![]
            } else {
                serde_json::from_value(v["proxyDomains"].clone())?
            };
            Some(proxy_domains(&custom, &[])?)
        } else {
            None
        };
        let smart_dns = v["smartDNS"].as_bool().unwrap_or(true);
        let inspect = v["inspectAllDNS"].as_bool();
        let multi_dns = smart_dns && v["multiVPNDNS"].as_bool().unwrap_or(inspect != Some(false));
        let dns_only: Vec<String> = if multi_dns && !v["dnsOnlyDomains"].is_null() {
            serde_json::from_value(v["dnsOnlyDomains"].clone())?
        } else {
            vec![]
        };
        ensure!(valid_dns_domains(&dns_only), "专用 DNS 域名无效");
        Ok(Self {
            multi_dns,
            prefer_mihomo: multi_dns && v["mihomoDNS"].as_bool().unwrap_or(true),
            dns_only,
            health_target: health::target(v["healthTarget"].as_str().unwrap_or_default())?,
            inspect_all_dns: multi_dns || inspect.unwrap_or(false),
            smart_dns,
            proxy_domains,
            challenge,
            answers: None,
            key_password,
            otp_prefix,
            id: v["id"]
                .as_str()
                .filter(|s| safe_id(s))
                .unwrap_or_default()
                .to_owned(),
            config,
            username,
            secret,
            dynamic,
            cert_only,
            tun,
        })
    }
    fn auth(&self, session: &mut Session) -> Result<String> {
        use base64::{engine::general_purpose::STANDARD, Engine};
        let scrv = |password: &str, answer: &str| {
            format!(
                "SCRV1:{}:{}",
                STANDARD.encode(password),
                STANDARD.encode(answer)
            )
        };
        let password = if self.dynamic {
            let mut waiting = false;
            loop {
                ensure!(!stopped(), "已停止");
                let t = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
                if let Some(code) = self.reserve_code(t, &session.previous)? {
                    session.previous = Some((t / 30, code.clone()));
                    if self.challenge {
                        break scrv(&self.otp_prefix, &code);
                    }
                    break format!("{}{code}", self.otp_prefix);
                }
                if !waiting {
                    event("otp", "等待新验证码");
                    waiting = true;
                }
                thread::sleep(Duration::from_millis(250))
            }
        } else if self.challenge {
            let rx = self.answers.as_ref().context("请从桌面应用进行二次验证")?;
            event("challenge", "需要二次验证码");
            let reply = rx.recv().context("已取消二次验证")?;
            ensure!(!reply.is_empty() && reply.len() <= 128, "验证码格式错误");
            scrv(&self.secret, &reply)
        } else {
            self.secret.clone()
        };
        Ok(format!("{}\n{password}\n", self.username))
    }
}
#[derive(Default)]
struct Session {
    established: bool,
    path_lost: bool,
    previous: Option<(u64, String)>,
    cause: Cause,
    attempt: usize,
}
static WAKE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
fn stopped() -> bool {
    STOP.load(std::sync::atomic::Ordering::Relaxed)
}
fn supervise(profile: &Profile, probe: bool) -> Result<()> {
    let reconnect = !probe && env::args().any(|s| s == "--desktop");
    if reconnect {
        ensure_helper()?;
    }
    retry_loop(reconnect, |session| run(profile, probe, session))
}
fn retry_loop(reconnect: bool, mut attempt: impl FnMut(&mut Session) -> Result<()>) -> Result<()> {
    let mut session = Session::default();
    let mut delay = 3;
    while !stopped() {
        WAKE.store(false, std::sync::atomic::Ordering::Relaxed);
        session.established = false;
        session.path_lost = false;
        session.cause = Cause::Unknown;
        match attempt(&mut session) {
            Ok(()) => return Ok(()),
            Err(e) if !reconnect || !session.cause.retry(session.established) || stopped() => {
                return Err(e)
            }
            Err(e) => {
                if stopped() {
                    break;
                }
                if session.established {
                    delay = 3
                }
                if session.path_lost {
                    event("retry", "自动重连 · VPN 服务器出口已切换");
                    continue;
                }
                event("retry", &format!("自动重连 · {delay} 秒后重试 · {e}"));
                for _ in 0..delay * 10 {
                    if stopped() {
                        return Ok(());
                    }
                    if WAKE.swap(false, std::sync::atomic::Ordering::Relaxed) {
                        break;
                    }
                    thread::sleep(Duration::from_millis(100))
                }
                delay = (delay * 2).min(60);
            }
        }
    }
    Ok(())
}
fn run(profile: &Profile, probe: bool, session: &mut Session) -> Result<()> {
    let name = profile.id.as_str();
    let (tap, peer) = Sock::pair()?;
    let (reader, mut writer) = std::io::pipe()?;
    if !profile.cert_only {
        writer.write_all(profile.auth(session)?.as_bytes())?;
    }
    drop(writer);
    let fd = reader.as_raw_fd();
    let config = fs::read_to_string(&profile.config)?;
    let selected = select_remote(&config, session.attempt)?;
    session.attempt = session.attempt.wrapping_add(1);
    let (config_reader, mut config_writer) = std::io::pipe()?;
    let config_fd = config_reader.as_raw_fd();
    let (key_reader, mut key_writer) = std::io::pipe()?;
    let key_fd = key_reader.as_raw_fd();
    if !profile.key_password.is_empty() {
        writeln!(key_writer, "{}", profile.key_password)?;
    }
    drop(key_writer);
    let engine = env::current_exe()?.with_file_name("openvpn");
    ensure!(
        engine.is_file(),
        "缺少内置 OpenVPN，请重新安装完整的 RouteLoom.app"
    );
    let mut cmd = Command::new(engine);
    cmd.current_dir(profile.config.parent().context("缺少配置目录")?)
        .args([
            "--config",
            &format!("/dev/fd/{config_fd}"),
            "--script-security",
            "1",
            "--verb",
            "3",
            "--dev-node",
            "/dev/fd/0",
            "--ifconfig-noexec",
            "--route-noexec",
            "--resolv-retry",
            "5",
            "--connect-retry-max",
            "1",
            "--connect-timeout",
            "10",
            "--auth-retry",
            "none",
            "--auth-nocache",
            "--remap-usr1",
            "SIGTERM",
        ])
        .stdin(OwnedFd::from(peer))
        .stdout(Stdio::piped());
    if !profile.cert_only {
        cmd.args(["--auth-user-pass", &format!("/dev/fd/{fd}")]);
    }
    if !profile.key_password.is_empty() {
        cmd.args(["--askpass", &format!("/dev/fd/{key_fd}")]);
    }
    let has = |name: &str| {
        config
            .lines()
            .any(|line| line.split_whitespace().next() == Some(name))
    };
    if !has("data-ciphers") {
        let legacy = config.lines().find_map(|line| {
            let mut words = line.split_whitespace();
            if words.next() == Some("cipher") {
                words.next()
            } else {
                None
            }
        });
        if let Some(cbc) =
            legacy.filter(|v| matches!(*v, "AES-128-CBC" | "AES-192-CBC" | "AES-256-CBC"))
        {
            cmd.args([
                "--data-ciphers",
                &format!("AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305:{cbc}"),
            ]);
            if !has("data-ciphers-fallback") {
                cmd.args(["--data-ciphers-fallback", cbc]);
            }
        }
    }
    if let (Ok(u), Ok(g)) = (env::var("SUDO_UID"), env::var("SUDO_GID")) {
        cmd.uid(u.parse()?).gid(g.parse()?);
    }
    unsafe {
        cmd.pre_exec(move || {
            if [fd, config_fd, key_fd]
                .iter()
                .any(|&f| libc::fcntl(f, libc::F_SETFD, 0) < 0)
            {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    ensure!(!stopped(), "已停止");
    event("dial", "正在拨号");
    let mut child = cmd.spawn()?;
    drop(cmd);
    drop(reader);
    drop(key_reader);
    drop(config_reader);
    if let Err(e) = config_writer.write_all(selected.as_bytes()) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(e.into());
    }
    drop(config_writer);
    let out = child.stdout.take().unwrap();
    let (done, watch) = std::sync::mpsc::channel::<()>();
    let pid = child.id();
    let watcher = thread::spawn(move || {
        while watch.recv_timeout(Duration::from_millis(200))
            == Err(std::sync::mpsc::RecvTimeoutError::Timeout)
        {
            if stopped() {
                unsafe {
                    libc::kill(pid as i32, libc::SIGTERM);
                };
                break;
            }
        }
    });
    let mut tail = None;
    let result = (|| -> Result<()> {
        let mut ip = None;
        let mut gw = None;
        let mut peer_ip = None;
        let mut pushed = Vec::new();
        let mut dns = Dns::default();
        let mut remote = None;
        let mut logs = BufReader::new(out).lines();
        while let Some(line) = logs.next() {
            let l = line?;
            session.cause.observe(&l);
            if let Some(addr) = transport_peer(&l) {
                remote = Some(addr);
            }
            if stopped() {
                return Ok(());
            }
            if l.contains("AUTH_FAILED") {
                anyhow::bail!("身份验证失败")
            }
            if let Some((_, push)) = l.split_once("PUSH_REPLY,") {
                for opt in push.trim_end_matches('\'').split(',') {
                    dns.parse(opt);
                    if let Some(route) = PushedRoute::parse(opt) {
                        if probe {
                            println!("下发 {}/{}", route.net, route.prefix)
                        }
                        pushed.push(route);
                    }
                    let mut words = opt.split_whitespace();
                    match words.next() {
                        Some("ifconfig") => {
                            ip = words.next().and_then(|x| x.parse::<Ip>().ok());
                            peer_ip = words.next().and_then(|x| x.parse::<Ip>().ok())
                        }
                        Some("route-gateway") => {
                            gw = words.next().and_then(|x| x.parse::<Ip>().ok())
                        }
                        _ => (),
                    }
                }
            } else if l.contains("Initialization Sequence Completed") {
                event("authenticated", "VPN 已认证");
                if probe {
                    return Ok(());
                }
                if profile.tun && gw.is_none() {
                    gw = peer_ip.filter(|i| i.octets()[0] != 255)
                }
                let mac = if profile.tun {
                    [0; 6]
                } else {
                    resolve(&tap, ip.context("无 IP")?, gw.context("无网关")?)
                        .inspect_err(|_| session.cause = Cause::Network)?
                };
                fs::create_dir_all(
                    std::path::PathBuf::from(env::var("HOME")?)
                        .join("Library/Application Support/RouteLoom/Pushed"),
                )?;
                let _ = done.send(());
                let (stats_tx, stats) = std::sync::mpsc::channel();
                tail = Some(thread::spawn(move || {
                    let mut cause = Cause::Unknown;
                    for line in logs.map_while(Result::ok) {
                        if let Some(bytes) = health::authenticated_bytes(&line) {
                            let _ = stats_tx.send(bytes);
                        }
                        cause.observe(&line)
                    }
                    cause
                }));
                dns.apply_scope(profile.smart_dns, profile.inspect_all_dns);
                dns.multi = profile.multi_dns;
                dns.only.clone_from(&profile.dns_only);
                dns.extend_routes(&mut pushed, ip.context("无 IP")?, gw.context("无网关")?);
                bridge(
                    Tunnel {
                        mac,
                        ip: ip.context("未下发 IPv4")?,
                        gw: gw.context("未下发网关")?,
                        routes: pushed,
                        dns,
                        stats,
                        path: remote.and_then(PathWatch::new),
                    },
                    &tap,
                    &mut child,
                    session,
                    profile,
                )?;
                return Ok(());
            } else if [
                "ERROR",
                "Error",
                "failed",
                "Cannot",
                "AUTH_FAILED",
                "Exiting",
                "Options error",
                "WARNING",
                "Connection refused",
                "timed out",
            ]
            .iter()
            .any(|s| l.contains(s))
            {
                eprintln!("[{name}] {l}")
            }
        }
        anyhow::bail!("{name} 连接结束")
    })();
    drop(done);
    let _ = watcher.join();
    let _ = child.kill();
    let _ = child.wait();
    if let Some(t) = tail {
        session.cause = t.join().unwrap_or_default();
    }
    if stopped() {
        return Ok(());
    }
    if session.cause == Cause::Auth {
        anyhow::bail!("身份验证失败，请检查账号或凭据")
    }
    result
}
// Preserve the CLI text protocol for existing integrations. The desktop reads
// only structured stdout; OpenVPN diagnostics never drive UI state directly.
fn event(kind: &str, message: &str) {
    if env::args().any(|a| a == "--events") {
        println!("{}", serde_json::json!({"kind":kind,"message":message}));
    } else if kind != "error" {
        println!("{message}");
    }
}
fn main() -> Result<()> {
    start_app().inspect_err(|e| event("error", &e.to_string()))
}
fn start_app() -> Result<()> {
    if env::args().nth(1).as_deref() == Some("--clear-proxy-leases") {
        ensure!(
            unsafe { libc::geteuid() } == 0 && PROXY_STATE.lock().unwrap().sync(),
            "无法清理代理例外"
        );
        return Ok(());
    }
    if env::args().nth(1).as_deref() == Some("--network-service") {
        return service();
    }
    ensure!(
        unsafe { libc::geteuid() } != 0,
        "请用普通用户身份运行，网络权限由助手提供"
    );
    if env::args().nth(1).as_deref() == Some("--install-helper") {
        return ensure_helper();
    }
    ctrlc::set_handler(|| STOP.store(true, std::sync::atomic::Ordering::Relaxed))?;
    let a = env::args().nth(1).unwrap_or("all".into());
    let probe = env::args().any(|s| s == "--probe");

    let profile = if a == "--profile" {
        ensure!(unsafe { libc::geteuid() } != 0, "请以普通用户启动桌面线路");
        let mut json = String::new();
        std::io::stdin().read_line(&mut json)?;
        let mut parsed = Profile::read(&serde_json::from_str(&json)?)?;
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        parsed.answers = Some(rx);
        thread::spawn(move || {
            for line in std::io::stdin().lock().lines() {
                if let Ok(Some(answer)) = line.as_deref().map(|s| s.strip_prefix("answer ")) {
                    if tx.try_send(answer.to_owned()).is_err() {
                        break;
                    }
                    continue;
                }
                if line.as_deref().ok() != Some("wake") {
                    break;
                }
                WAKE.store(true, std::sync::atomic::Ordering::Relaxed);
            }
            STOP.store(true, std::sync::atomic::Ordering::Relaxed);
        });
        parsed
    } else {
        anyhow::bail!("请从 RouteLoom 应用启动线路")
    };
    supervise(&profile, probe)
}
include!("bridge.rs");

include!("desktop.rs");
include!("routes.rs");
mod forward;
mod guard;
mod health;
mod manager;
include!("transport.rs");
include!("dns.rs");
include!("proxy.rs");

include!("reconnect.rs");

include!("helper.rs");
mod network;
