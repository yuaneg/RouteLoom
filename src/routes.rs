#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PushedRoute {
    net: Ip,
    prefix: u32,
}
impl PushedRoute {
    fn parse(option: &str) -> Option<Self> {
        let mut args = option.split_whitespace();
        if args.next()? != "route" {
            return None;
        }
        let net = args.next()?.parse::<Ip>().ok()?;
        let mask = u32::from(
            args.next()
                .unwrap_or("255.255.255.255")
                .parse::<Ip>()
                .ok()?,
        );
        let prefix = mask.leading_ones();
        if prefix == 0 || mask != u32::MAX << (32 - prefix) || args.next() == Some("net_gateway") {
            return None;
        }
        Some(Self {
            net: Ip::from(u32::from(net) & mask),
            prefix,
        })
    }
    fn covers(&self, ip: Ip) -> bool {
        (u32::from(ip) ^ u32::from(self.net)).leading_zeros() >= self.prefix
    }
}
#[test]
fn pushed_routes() {
    let r = PushedRoute::parse("route 10.77.0.0 255.255.0.0 vpn_gateway 20").unwrap();
    assert!(r.covers("10.77.0.42".parse().unwrap()));
    assert!(!r.covers("10.25.0.233".parse().unwrap()));
    assert!(PushedRoute::parse("route 192.0.2.1").unwrap().prefix == 32);
    for line in [
        "redirect-gateway def1",
        "route 0.0.0.0 0.0.0.0",
        "route 10.0.0.0 255.0.255.0",
        "route 10.0.0.0 255.0.0.0 net_gateway",
    ] {
        assert!(PushedRoute::parse(line).is_none());
    }
}
impl std::fmt::Display for PushedRoute {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.prefix == 32 {
            write!(f, "{}", self.net)
        } else {
            write!(f, "{}/{}", self.net, self.prefix)
        }
    }
}
impl PushedRoute {
    fn host(net: Ip) -> Self {
        Self { net, prefix: 32 }
    }
    fn private(self) -> bool {
        let [a, b, _, _] = self.net.octets();
        match (a, b) {
            (10, _) => self.prefix >= 8,
            (172, 16..=31) => self.prefix >= 12,
            (192, 168) => self.prefix >= 16,
            _ => false,
        }
    }
    // Public networks remain on the original connection. Only unicast hosts
    // explicitly pushed by this server can be forwarded outside RFC 1918.
    fn allowed(self) -> bool {
        if self.private() {
            return true;
        }
        self.prefix == 32
            && !matches!(
                self.net.octets(),
                [0 | 127 | 224..=255, ..]
                    | [100, 64..=127, ..]
                    | [169, 254, ..]
                    | [192, 0, 0 | 2, _]
                    | [192, 88, 99, _]
                    | [198, 18 | 19, ..]
                    | [198, 51, 100, _]
                    | [203, 0, 113, _]
            )
    }
    fn cidr(s: &str) -> Result<Self> {
        let (address, bits) = s.split_once('/').unwrap_or((s, "32"));
        let route = Self {
            net: address.parse()?,
            prefix: bits.parse()?,
        };
        ensure!(
            (1..=32).contains(&route.prefix)
                && route.net == Ip::from(u32::from(route.net) & (u32::MAX << (32 - route.prefix))),
            "网段无效"
        );
        Ok(route)
    }
}
impl PushedRoute {
    fn subtract(self, other: Self, out: &mut Vec<Self>) {
        if other.prefix <= self.prefix && other.covers(self.net) {
            return;
        }
        if !self.covers(other.net) {
            out.push(self);
            return;
        }
        let prefix = self.prefix + 1;
        let right = Ip::from(u32::from(self.net) | (1 << (32 - prefix)));
        for net in [self.net, right] {
            Self { net, prefix }.subtract(other, out)
        }
    }
}
fn without(mut list: Vec<PushedRoute>, blocked: &[PushedRoute]) -> Vec<PushedRoute> {
    for &ban in blocked {
        let mut next = vec![];
        for r in list {
            r.subtract(ban, &mut next)
        }
        list = next;
    }
    list.sort_by_key(|r| (r.prefix, r.net));
    let mut keep: Vec<PushedRoute> = vec![];
    for r in list {
        if !keep.iter().any(|b| b.covers(r.net)) {
            keep.push(r)
        }
    }
    keep
}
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
// Per-user reservations. Planning is read-only. The directory lock serializes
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
        if let Some(id) = p["id"].as_str().filter(|v| safe_id(v) && *v != id) {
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
    profiles: SystemTime,
    local: Vec<PushedRoute>,
}
fn route_stamp(dir: &std::path::Path) -> Result<RouteStamp> {
    Ok(RouteStamp {
        pools: vec![],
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
        assert!(route_plan_in(&dir, "B", &hosts, ip, gw, vec![]).is_err());
        let broad = PushedRoute::cidr("10.135.7.0/24")?;
        let plan = route_plan_in(&dir, "A", &[broad], ip, gw, vec![])?;
        assert_eq!(fs::read_to_string(&previous)?, "10.10.0.0/16");
        assert_eq!(plan.routes, [broad]);
        let prepare = |local| route_plan_in(&dir, "B", &hosts[..1], ip, gw, local);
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
