use routeloom_core::reconnect::{Cause, fresh_code};

impl Profile {
    // Persist a counter only. An atomic rename under a per-line lock prevents
    // two successive desktop processes from submitting the same TOTP window.
    fn reserve_code(&self, now: u64, previous: &Option<(u64, String)>) -> Result<Option<String>> {
        let Some(code) = fresh_code(&self.secret, now, previous)? else {
            return Ok(None);
        };
        ensure!(safe_id(&self.id), "无效线路 ID");
        let dir = route_dir()?.join("Counters");
        fs::create_dir_all(&dir)?;
        let lock = fs::File::open(&dir)?;
        checked(unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) })?;
        let file = dir.join(&self.id);
        match fs::read_to_string(&file) {
            Ok(s) => {
                let last = s.parse::<u64>()?;
                if now / 30 <= last
                    || otp(
                        &self.secret,
                        last.checked_mul(30).context("验证码时间异常")?,
                    )? == code
                {
                    return Ok(None);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(e) => return Err(e.into()),
        }
        let tmp = dir.join(format!("{}.tmp", self.id));
        fs::write(&tmp, (now / 30).to_string())?;
        fs::rename(tmp, file)?;
        Ok(Some(code))
    }
}

// --remap-usr1 exits after a transport failure so each new process can get
// fresh credentials. Select the next eligible endpoint in the supervisor.
fn select_remote(config: &str, attempt: usize) -> Result<String> {
    let mut options = Vec::new();
    let mut block = false;
    for (i, line) in config.lines().enumerate() {
        let line = line.trim();
        if line.starts_with('<') {
            block = !line.starts_with("</");
            continue;
        }
        if !block {
            options.push((i, line.split_whitespace().collect::<Vec<_>>()))
        }
    }
    let option = |name: &str| {
        options
            .iter()
            .rev()
            .find(|(_, v)| v.first() == Some(&name))
            .and_then(|(_, v)| v.get(1).copied())
    };
    let proto = option("proto").unwrap_or("udp");
    let force = option("proto-force");
    let mut skip = std::collections::HashSet::new();
    let mut remotes = Vec::new();
    let mut random = false;
    for (i, v) in &options {
        match v.first().copied() {
            Some("remote") => {
                let p = v
                    .get(3)
                    .copied()
                    .filter(|p| !p.starts_with(['#', ';']))
                    .unwrap_or(proto);
                if force.is_none_or(|f| p.starts_with(f)) {
                    remotes.push(*i)
                }
            }
            Some("static-challenge") => (),
            Some("remote-random") => random = true,
            Some("proto-force") => (),
            _ => continue,
        }
        skip.insert(*i);
    }
    ensure!(!remotes.is_empty(), "没有匹配的 remote 地址");
    let offset = if random {
        std::process::id() as usize
    } else {
        0
    };
    skip.remove(&remotes[attempt.wrapping_add(offset) % remotes.len()]);
    let mut result = String::new();
    for (i, line) in config.lines().enumerate() {
        if !skip.contains(&i) {
            result.push_str(line);
            result.push('\n')
        }
    }
    // OpenVPN pings are one-way. Keep NAT state alive, but don't let the
    // implicit UDP receive timer disconnect a silent peer every 120 seconds.
    // Explicit timers and subsequent server pushes retain precedence.
    if option("keepalive").is_none() {
        if option("ping").is_none() {
            result.push_str("ping 10\n");
        }
        if option("ping-restart").is_none() && option("ping-exit").is_none() {
            result.push_str("ping-restart 0\n");
        }
    }
    Ok(result)
}
#[test]
fn rotate_endpoints() -> Result<()> {
    let cfg = "proto tcp\nremote a 1\nremote b 2 udp\nremote c 3 tcp-client\nproto-force tcp\n";
    for (n, host) in ["a", "c", "a"].iter().enumerate() {
        let s = select_remote(cfg, n)?;
        assert_eq!(s.matches("remote ").count(), 1);
        assert!(s.contains(&format!("remote {host} ")));
    }
    Ok(())
}

#[test]
fn heartbeat_defaults_preserve_explicit_timers() -> Result<()> {
    let select = |timers: &str| select_remote(&format!("client\nremote vpn.example\n{timers}"), 0);
    assert!(select("")?.ends_with("ping 10\nping-restart 0\n"));
    assert!(select("keepalive 15 90")?.ends_with("keepalive 15 90\n"));
    assert!(select("ping 20\nping-restart 75")?.ends_with("ping 20\nping-restart 75\n"));
    assert!(select("ping-restart 180")?.ends_with("ping-restart 180\nping 10\n"));
    assert!(select("ping 0")?.ends_with("ping 0\nping-restart 0\n"));
    assert!(
        select("<ca>\nping 99\n</ca>\n# keepalive 10 60")?.ends_with("ping 10\nping-restart 0\n")
    );
    Ok(())
}
