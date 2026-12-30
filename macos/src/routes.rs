use routeloom_core::routes::{PushedRoute, without};

fn local_networks() -> Result<Vec<PushedRoute>> {
    local_networks_except(None)
}
fn local_networks_except(exclude: Option<&str>) -> Result<Vec<PushedRoute>> {
    let mut nets = vec![];
    // The live LAN prefix can change after moving between Wi-Fi networks.
    unsafe {
        let mut head = std::ptr::null_mut();
        checked(libc::getifaddrs(&mut head))?;
        let mut ptr = head;
        while !ptr.is_null() {
            let a = &*ptr;
            ptr = a.ifa_next;
            // Active lease validation must not reject its own utun address.
            if exclude.is_some_and(|name| {
                !a.ifa_name.is_null()
                    && std::ffi::CStr::from_ptr(a.ifa_name).to_bytes() == name.as_bytes()
            }) || a.ifa_addr.is_null()
                || a.ifa_netmask.is_null()
                || (*a.ifa_addr).sa_family as i32 != libc::AF_INET
                || a.ifa_flags & libc::IFF_UP as u32 == 0
            {
                continue;
            }
            let addr = Ip::from(
                (*(a.ifa_addr as *const libc::sockaddr_in))
                    .sin_addr
                    .s_addr
                    .to_ne_bytes(),
            );
            let mask = Ip::from(
                (*(a.ifa_netmask as *const libc::sockaddr_in))
                    .sin_addr
                    .s_addr
                    .to_ne_bytes(),
            );
            if let Some(net) = PushedRoute::parse(&format!("route {addr} {mask}")) {
                nets.push(net)
            }
        }
        libc::freeifaddrs(head);
    }
    nets.sort_unstable_by_key(|net| (net.net, net.prefix));
    nets.dedup();
    Ok(nets)
}
// A profile's cache survives disconnects. Only the bridge holding the exclusive
// lock publishes it as live. The kernel releases the lock on crash as well.
struct OnlineRouteLease {
    file: fs::File,
    cache: fs::File,
}
impl Drop for OnlineRouteLease {
    fn drop(&mut self) {
        unsafe { libc::flock(self.file.as_raw_fd(), libc::LOCK_UN) };
        route_events::signal(&self.cache);
    }
}
impl OnlineRouteLease {
    fn acquire(dir: &std::path::Path, id: &str) -> Result<Self> {
        use std::os::unix::fs::OpenOptionsExt;
        ensure!(safe_id(id), "线路 ID 无效");
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .custom_flags(libc::O_NOFOLLOW)
            .mode(0o600)
            .open(dir.join("Pushed").join(format!("{id}.online")))?;
        checked(unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) })
            .context("此线路已有在线会话")?;
        let cache = fs::File::open(dir.join("Pushed"))?;
        route_events::signal(&cache);
        Ok(Self { file, cache })
    }
}

fn online_peers(dir: &std::path::Path, own: &str) -> Result<Vec<String>> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut peers = Vec::new();
    for entry in fs::read_dir(dir.join("Pushed"))? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(id) = name.to_str().and_then(|s| s.strip_suffix(".online")) else {
            continue;
        };
        if id == own || !safe_id(id) || !entry.file_type()?.is_file() {
            continue;
        }
        let file = match fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW).open(entry.path()) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e.into()),
        };
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) } != 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() != std::io::ErrorKind::WouldBlock {
                return Err(error.into());
            }
            peers.push(id.to_owned());
        }
    }
    peers.sort();
    Ok(peers)
}

// Planning is read-only. The directory lock serializes
// publishers across the independent line processes, never the forwarding loop.
struct RoutePlan {
    routes: Vec<PushedRoute>,
    dest: std::path::PathBuf,
    reservation: String,
}
impl RoutePlan {
    fn activate<T>(
        self,
        configure: impl FnOnce(&[PushedRoute]) -> Result<T>,
    ) -> Result<(Vec<PushedRoute>, T)> {
        let live = configure(&self.routes)?;
        if fs::read_to_string(&self.dest).ok().as_ref() != Some(&self.reservation) {
            let tmp = self
                .dest
                .with_extension(format!("{}.tmp", std::process::id()));
            let publish = || -> std::io::Result<()> {
                fs::write(&tmp, &self.reservation)?;
                fs::rename(&tmp, &self.dest)
            };
            if let Err(err) = publish() {
                let _ = fs::remove_file(&tmp);
                return Err(err.into()); // Drop the provisional control socket and utun.
            }
        }
        Ok((self.routes, live))
    }
}
fn route_dir() -> Result<std::path::PathBuf> {
    Ok(std::path::PathBuf::from(env::var("HOME")?)
        .join("Library/Application Support")
        .join(env!("RL_FOLDER")))
}
fn route_plan_in(
    dir: &std::path::Path,
    id: &str,
    push: &[PushedRoute],
    ip: Ip,
    gw: Ip,
    mut blocked: Vec<PushedRoute>,
    online: &[String],
) -> Result<RoutePlan> {
    ensure!(safe_id(id), "线路 ID 无效");
    let cache = dir.join("Pushed");
    let accepted: Vec<_> = push.iter().copied().filter(|r| r.allowed()).collect();
    let text = accepted
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("\n");
    let dest = cache.join(id);
    blocked.extend([PushedRoute::host(ip), PushedRoute::host(gw)]);
    let store: serde_json::Value = serde_json::from_slice(&fs::read(dir.join("profiles.json"))?)?;
    ensure!(store["format"] == "RouteLoom/2", "线路格式不受支持");
    let profiles = store["profiles"].as_array().context("无效线路列表")?;
    let position = profiles
        .iter()
        .position(|p| p["id"] == id)
        .context("线路已删除")?;
    let mut rivals = vec![];
    for (other, p) in profiles.iter().enumerate() {
        if let Some(id) = p["id"].as_str().filter(|v| safe_id(v) && *v != id && online.iter().any(|peer| peer == v)) {
            if let Ok(routes) = fs::read_to_string(cache.join(id)) {
                for line in routes.lines() {
                    rivals.push((PushedRoute::cidr(line)?, other < position));
                }
            }
        }
    }
    let plan = prioritize(accepted, &blocked, &rivals);
    ensure!(plan.len() <= 128, "分流规则过多");
    Ok(RoutePlan {
        routes: plan,
        dest,
        reservation: text,
    })
}
fn safe_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}
#[test]
fn exclude_overlap() -> Result<()> {
    let r = PushedRoute::cidr("10.77.0.0/16")?;
    let skip = [
        PushedRoute::cidr("10.77.21.0/24")?,
        PushedRoute::cidr("10.77.23.0/24")?,
    ];
    let plan = without(vec![r, r], &skip);
    for i in 0..65536u32 {
        let ip = Ip::from(u32::from(r.net) + i);
        assert_eq!(
            plan.iter().filter(|r| r.covers(ip)).count(),
            usize::from(!skip.iter().any(|b| b.covers(ip)))
        );
    }
    assert!(without(vec![r], &[PushedRoute::cidr("10.0.0.0/8")?]).is_empty());
    Ok(())
}

// Split a broad route around the other profile's more-specific networks.
// Equal prefixes use saved profile order, independent of connection timing.
fn prioritize(
    routes: Vec<PushedRoute>,
    local: &[PushedRoute],
    rivals: &[(PushedRoute, bool)],
) -> Vec<PushedRoute> {
    let mut winners = vec![];
    for own in routes {
        let excluded: Vec<_> = rivals
            .iter()
            .filter(|(r, first)| r.prefix > own.prefix || (*first && r.prefix == own.prefix))
            .map(|(r, _)| *r)
            .collect();
        winners.extend(without(vec![own], &excluded));
    }
    without(winners, local)
}
#[test]
fn prefer_specific() -> Result<()> {
    let broad = PushedRoute::cidr("10.77.0.0/16")?;
    let child = PushedRoute::cidr("10.77.21.0/24")?;
    assert_eq!(prioritize(vec![child], &[], &[(broad, true)]), vec![child]);
    assert!(!prioritize(vec![broad], &[], &[(child, false)])
        .iter()
        .any(|r| r.covers(child.net)));
    assert!(prioritize(vec![child], &[], &[(child, true)]).is_empty());
    assert_eq!(prioritize(vec![child], &[], &[(child, false)]), vec![child]);
    assert!(prioritize(vec![child], &[broad], &[]).is_empty());
    Ok(())
}

#[test]
fn multiple_vpns_partition_every_address() -> Result<()> {
    let broad = PushedRoute::cidr("10.77.0.0/16")?;
    let specific = PushedRoute::cidr("10.77.21.0/24")?;
    let narrow = PushedRoute::cidr("10.77.21.128/25")?;
    let lan = PushedRoute::cidr("10.77.21.192/26")?;
    let pushed = [broad, specific, narrow, specific];
    let plans: Vec<_> = pushed
        .iter()
        .enumerate()
        .map(|(i, &own)| {
            let others: Vec<_> = pushed
                .iter()
                .enumerate()
                .filter(|(j, _)| *j != i)
                .map(|(j, &r)| (r, j < i))
                .collect();
            prioritize(vec![own], &[lan], &others)
        })
        .collect();
    for offset in 0..65536 {
        let addr = Ip::from(u32::from(broad.net) + offset);
        let winners: Vec<_> = plans
            .iter()
            .enumerate()
            .filter(|(_, plan)| plan.iter().any(|r| r.covers(addr)))
            .map(|(i, _)| i)
            .collect();
        let expected = if lan.covers(addr) {
            vec![]
        } else if narrow.covers(addr) {
            vec![2]
        } else if specific.covers(addr) {
            vec![1]
        } else {
            vec![0]
        };
        assert_eq!(winners, expected, "{addr}");
    }
    Ok(())
}

// Watch atomic cache renames, including the first push from a new peer.
// Also detect profile reorder/removal without polling network destinations.
#[derive(PartialEq)]
struct RouteStamp {
    pools: Vec<PushedRoute>,
    pushed: SystemTime,
    online: Vec<String>,
    profiles: SystemTime,
    local: Vec<PushedRoute>,
}
fn route_stamp(dir: &std::path::Path, id: &str) -> Result<RouteStamp> {
    Ok(RouteStamp {
        pools: vec![],
        online: online_peers(dir, id)?,
        pushed: fs::metadata(dir.join("Pushed"))?.modified()?,
        profiles: fs::metadata(dir.join("profiles.json"))?.modified()?,
        local: local_networks()?,
    })
}

#[test]
fn public_host_split_routing() -> Result<()> {
    let host = PushedRoute::parse("route 93.184.216.34 255.255.255.255").unwrap();
    assert!(host.allowed());
    assert!(PushedRoute::parse("route 93.184.216.34 255.255.255.255 net_gateway").is_none());
    for net in [
        "93.184.216.0/24",
        "93.184.216.34/31",
        "127.0.0.1",
        "169.254.1.1",
        "198.18.0.1",
        "224.0.0.1",
        "0.0.0.0",
        "255.255.255.255",
        "100.64.0.1",
    ] {
        assert!(!PushedRoute::cidr(net)?.allowed());
    }
    assert!(prioritize(vec![host], &[host], &[]).is_empty());
    assert!(prioritize(vec![host], &[], &[(host, true)]).is_empty());
    assert_eq!(prioritize(vec![host], &[], &[(host, false)]), vec![host]);
    Ok(())
}

#[test]
fn failed_plan_preserves_last_good_routes() -> Result<()> {
    let dir = env::temp_dir().join(format!("rl-plan-{}", std::process::id()));
    fs::create_dir(&dir)?;
    let result = (|| -> Result<()> {
        fs::create_dir(dir.join("Pushed"))?;
        fs::write(
            dir.join("profiles.json"),
            r#"{"format":"RouteLoom/2","profiles":[{"id":"A"},{"id":"B"}]}"#,
        )?;
        let previous = dir.join("Pushed/B");
        fs::write(&previous, "10.10.0.0/16")?;
        let ip = "10.211.140.16".parse()?;
        let gw = "10.211.140.1".parse()?;
        let hosts: Vec<_> = (1..=129)
            .map(|i| PushedRoute::host(Ip::new(10, 135, 7, i)))
            .collect();
        assert!(route_plan_in(&dir, "B", &hosts, ip, gw, vec![], &[]).is_err());
        let broad = PushedRoute::cidr("10.135.7.0/24")?;
        let plan = route_plan_in(&dir, "A", &[broad], ip, gw, vec![], &[])?;
        assert_eq!(fs::read_to_string(&previous)?, "10.10.0.0/16");
        assert_eq!(plan.routes, [broad]);
        let prepare = |local| route_plan_in(&dir, "B", &hosts[..1], ip, gw, local, &[]);
        assert!(prepare(vec![])?
            .activate::<()>(|_| anyhow::bail!("helper rejected"))
            .is_err());
        assert_eq!(fs::read_to_string(&previous)?, "10.10.0.0/16");
        prepare(vec![])?.activate(|_| Ok(()))?;
        assert_eq!(fs::read_to_string(&previous)?, "10.135.7.1");
        assert!(prepare(vec![broad])?.routes.is_empty());
        assert_eq!(prepare(vec![])?.routes, &hosts[..1]);
        Ok(())
    })();
    fs::remove_dir_all(&dir)?;
    result
}

#[test]
fn only_live_profiles_reserve_routes() -> Result<()> {
    let dir = env::temp_dir().join(format!("rl-online-{}", std::process::id()));
    fs::create_dir(&dir)?;
    let test = (|| -> Result<()> {
        let cache = dir.join("Pushed");
        fs::create_dir(&cache)?;
        fs::write(dir.join("profiles.json"), r#"{"format":"RouteLoom/2","profiles":[{"id":"A"},{"id":"B"}]}"#)?;
        let host = PushedRoute::cidr("106.75.40.33")?;
        let net = PushedRoute::cidr("10.24.0.0/16")?;
        let subnet = PushedRoute::cidr("10.24.21.0/24")?;
        fs::write(cache.join("A"), format!("{host}\n{subnet}"))?;
        fs::write(cache.join("B"), format!("{host}\n{net}"))?;
        let plan = |id, routes: &[PushedRoute]| -> Result<Vec<PushedRoute>> {
            Ok(route_plan_in(&dir, id, routes, "10.66.0.4".parse()?, "10.66.0.1".parse()?,
                             vec![], &online_peers(&dir, id)?)?.routes)
        };
        let _b = OnlineRouteLease::acquire(&dir, "B")?;
        let full = plan("B", &[host, net])?;
        assert!(full.contains(&host) && full.contains(&net));
        for _ in 0..2 {
            let a = OnlineRouteLease::acquire(&dir, "A")?;
            assert!(OnlineRouteLease::acquire(&dir, "A").is_err());
            let partial = plan("B", &[host, net])?;
            assert!(!partial.iter().any(|r| r.covers(host.net) || r.covers(subnet.net)));
            assert!(partial.iter().any(|r| r.covers(Ip::new(10, 24, 22, 1))));
            assert!(plan("A", &[host, subnet])?.contains(&host));
            drop(a);
            assert_eq!(plan("B", &[host, net])?, full);
        }
        Ok(())
    })();
    fs::remove_dir_all(dir)?;
    test
}
