// One controller in the privileged helper. The control socket authorizes the
// lifetime, the granted prefixes bound every repair. Never hold a utun here.
use super::*;
use guard::{active, host_conflict, repairs, Entry};
use std::sync::LazyLock;

static MANAGER: LazyLock<Mutex<Manager>> = LazyLock::new(Mutex::default);

struct Grant {
    control: UnixStream,
    name: String,
    index: u32,
    uid: u32,
    ip: Ip,
    gw: Ip,
    routes: Vec<PushedRoute>,
    hosts: BTreeSet<Ip>,
    conflict: bool,
    retry: Option<Instant>,
}

impl Grant {
    fn live(&self) -> bool {
        active(&self.control, 0) && index(&self.name) == self.index
    }

    fn add(&self, dst: PushedRoute) -> Result<()> {
        ensure!(
            self.routes
                .iter()
                .any(|r| r.prefix <= dst.prefix && r.covers(dst.net)),
            "超出线路授权范围"
        );
        let local = local_networks_except(Some(&self.name))?;
        validate_request(self.uid, self.ip, self.gw, &[dst], &local)?;
        ensure!(self.live(), "线路已断开");
        add_business_route(&dst, &self.name)
    }
}

fn index(name: &str) -> u32 {
    let label = CString::new(name).unwrap();
    unsafe { libc::if_nametoindex(label.as_ptr()) }
}

// A token, not an interface number: macOS may reuse a utun name immediately.
pub(super) struct Lease(pub(super) u64);

impl Lease {
    pub(super) fn new(
        s: &UnixStream,
        name: &str,
        uid: u32,
        ip: Ip,
        gw: Ip,
        routes: &[PushedRoute],
    ) -> Result<Self> {
        let mut manager = MANAGER.lock().unwrap();
        let index = index(name);
        ensure!(index != 0 && active(s, 0), "接口已关闭");
        let grant = Grant {
            control: s.try_clone()?,
            name: name.into(),
            index,
            uid,
            ip,
            gw,
            routes: routes.to_vec(),
            hosts: BTreeSet::new(),
            conflict: false,
            retry: None,
        };
        manager.serial += 1;
        let id = manager.serial;
        manager.grants.insert(id, grant);
        manager.invalidate();
        Ok(Self(id))
    }

    pub(super) fn monitor(
        &self,
        mut stream: &UnixStream,
        mut previous: u8,
        flags: impl Fn() -> u8,
    ) {
        while active(stream, 1000) {
            // The first caller performs a single pass for the entire machine.
            // Never hold the controller lock while notifying a slow client.
            let conflict = {
                let mut manager = MANAGER.lock().unwrap();
                let Some(grant) = manager.grants.get(&self.0) else {
                    return;
                };
                if !grant.live() {
                    return;
                }
                if manager
                    .last_pass
                    .is_none_or(|t| t.elapsed() >= Duration::from_secs(1))
                {
                    manager.last_pass = Some(Instant::now());
                    if let Ok(rows) = guard::snapshot() {
                        manager.reconcile(rows, guard::is_tun, Grant::add);
                    }
                }
                manager.grants[&self.0].conflict
            };
            let status = flags() | u8::from(conflict);
            if status != previous {
                if stream.write_all(&[status]).is_err() {
                    return;
                }
                previous = status;
            }
        }
    }
}
impl Drop for Lease {
    fn drop(&mut self) {
        let mut manager = MANAGER.lock().unwrap();
        manager.grants.remove(&self.0);
        manager.invalidate();
    }
}

#[derive(Default)]
struct Manager {
    serial: u64,
    grants: BTreeMap<u64, Grant>,
    last_pass: Option<Instant>,
    cache: Option<(Instant, Vec<Entry>)>,
}

impl Manager {
    fn invalidate(&mut self) {
        self.cache = None;
        self.last_pass = None;
    }

    fn reconcile(
        &mut self,
        mut rows: Vec<Entry>,
        tun: impl Fn(u32) -> bool,
        mut add: impl FnMut(&Grant, PushedRoute) -> Result<()>,
    ) {
        let managed: BTreeSet<_> = self.grants.values().map(|g| g.index).collect();
        let external = |i| !managed.contains(&i) && tun(i);
        for grant in self.grants.values_mut() {
            let own = grant.index;
            grant
                .hosts
                .retain(|&ip| rows.contains(&(PushedRoute::host(ip), own)));
            let pending = repairs(&grant.routes, own, &rows, external);
            grant.conflict = host_conflict(&grant.routes, own, &rows, external);
            if pending.is_empty() {
                grant.retry = None;
                continue;
            }
            if grant.retry.is_some_and(|t| Instant::now() < t) {
                grant.conflict = true;
                continue;
            }
            for route in pending.into_iter().take(16) {
                if add(grant, route).is_ok() {
                    rows.push((route, own));
                    network::rl_network_changed();
                } else {
                    grant.conflict = true;
                    grant.retry = Some(Instant::now() + Duration::from_secs(5));
                }
            }
        }
        self.cache = Some((Instant::now(), rows));
    }

    fn needs_host(&self, id: u64, dst: Ip, rows: &[Entry], tun: impl Fn(u32) -> bool) -> bool {
        let Some(g) = self.grants.get(&id) else {
            return false;
        };
        if !g.routes.iter().any(|r| r.covers(dst)) {
            return false;
        }
        let Some(&(block, via)) = rows
            .iter()
            .filter(|(r, _)| r.covers(dst))
            .max_by_key(|(r, _)| r.prefix)
        else {
            return false;
        };
        block.prefix < 32 && !self.grants.values().any(|l| l.index == via) && tun(via)
    }

    fn protect(
        &mut self,
        targets: &[(u64, Ip)],
        read: impl FnOnce() -> Result<Vec<Entry>>,
        tun: impl Fn(u32) -> bool + Copy,
        mut add: impl FnMut(&Grant, PushedRoute) -> Result<()>,
    ) -> Result<()> {
        // Share a short-lived negative lookup across a burst, but never change
        // the routing table based on a cached conflict.
        if let Some((at, rows)) = &self.cache {
            if at.elapsed() < Duration::from_millis(100)
                && !targets.iter().any(|&(id, ip)| {
                    self.grants.get(&id).is_some_and(|g| g.hosts.contains(&ip))
                        || self.needs_host(id, ip, rows, tun)
                })
            {
                return Ok(());
            }
        }
        let mut rows = read()?;
        for &(id, ip) in targets {
            if !self.needs_host(id, ip, &rows, tun) {
                continue;
            }
            let grant = self.grants.get_mut(&id).unwrap();
            grant
                .hosts
                .retain(|&h| rows.contains(&(PushedRoute::host(h), grant.index)));
            let route = PushedRoute::host(ip);
            if grant.hosts.len() < 128 && add(grant, route).is_ok() {
                rows.push((route, grant.index));
                grant.hosts.insert(ip);
            }
        }
        self.cache = Some((Instant::now(), rows));
        Ok(())
    }
}

pub(super) fn protect(targets: &[(u64, Ip)]) -> Result<()> {
    if targets.is_empty() {
        return Ok(());
    }
    MANAGER
        .lock()
        .unwrap()
        .protect(targets, guard::snapshot, guard::is_tun, Grant::add)
}

pub(super) fn invalidate() {
    MANAGER.lock().unwrap().invalidate();
}

pub(super) fn install(name: &str, routes: &[PushedRoute]) -> Result<()> {
    let mut manager = MANAGER.lock().unwrap();
    manager.invalidate();
    for dst in routes {
        if let Err(err) = add_business_route(dst, name) {
            // An occupied TUN prefix can be split once the grant is active.
            if !guard::occupied(*dst) {
                return Err(err);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn grant(index: u32, prefix: &str) -> Result<(Grant, UnixStream)> {
        let (control, peer) = UnixStream::pair()?;
        Ok((
            Grant {
                index,
                name: format!("utun{index}"),
                control,
                uid: 501,
                ip: "10.99.9.2".parse()?,
                gw: "10.99.9.1".parse()?,
                routes: vec![PushedRoute::cidr(prefix)?],
                hosts: BTreeSet::new(),
                conflict: false,
                retry: None,
            },
            peer,
        ))
    }

    #[test]
    fn dns_reinstates_removed_hosts_and_respects_other_leases() -> Result<()> {
        let mut m = Manager::default();
        let (a, _peer) = grant(4, "10.80.0.0/16")?;
        let (b, _other) = grant(5, "10.81.0.0/16")?;
        m.grants.insert(1, a);
        m.grants.insert(2, b);
        let ip = "10.80.5.7".parse()?;
        let block = PushedRoute::cidr("10.80.5.0/24")?;
        let host = PushedRoute::host(ip);
        let requests = [(1, ip), (1, ip), (2, ip), (99, ip)];
        let mut writes = Vec::new();
        for table in [
            vec![(block, 7)],
            vec![(block, 7), (host, 4)],
            vec![(block, 7)],
            vec![(block, 5)],
            vec![(host, 7)],
            vec![(block, 8)],
        ] {
            m.protect(
                &requests,
                || Ok(table),
                |id| id != 8,
                |g, r| {
                    writes.push((r, g.index));
                    Ok(())
                },
            )?;
        }
        assert_eq!(writes, [(host, 4), (host, 4)]);
        m.grants.remove(&1);
        m.invalidate();
        m.protect(
            &requests,
            || Ok(vec![(block, 7)]),
            |_| true,
            |_, _| panic!("expired grant"),
        )?;
        Ok(())
    }

    #[test]
    fn shared_pass_repairs_only_external_conflicts_and_missing_routes() -> Result<()> {
        let mut m = Manager::default();
        let (a, _peer) = grant(4, "10.80.0.0/16")?;
        let (b, _other) = grant(5, "10.80.5.0/24")?;
        let mut table = vec![(a.routes[0], a.index), (b.routes[0], b.index)];
        m.grants.insert(1, a);
        m.grants.insert(2, b);
        m.reconcile(
            table.clone(),
            |_| true,
            |_, _| panic!("competing with our own tunnel"),
        );
        table.pop();
        table.push((PushedRoute::cidr("10.80.7.0/24")?, 7));
        let mut writes = vec![];
        m.reconcile(
            table,
            |_| true,
            |g, r| {
                writes.push((r, g.index));
                Ok(())
            },
        );
        assert_eq!(writes.len(), 3);
        assert_eq!(writes[2], (PushedRoute::cidr("10.80.5.0/24")?, 5));
        let (_, table) = m.cache.take().unwrap();
        m.reconcile(table, |_| true, |_, _| panic!("duplicate route"));
        Ok(())
    }

    #[test]
    fn live_budget_and_cache_invalidation() -> Result<()> {
        let mut manager = Manager::default();
        let (mut a, _peer) = grant(4, "10.80.0.0/16")?;
        let ip = "10.80.5.2".parse()?;
        let collision = (PushedRoute::cidr("10.80.5.0/24")?, 7);
        let mut rows = vec![collision];
        for i in 1..=128 {
            let addr = Ip::new(10, 80, 6, i);
            rows.push((PushedRoute::host(addr), 4));
            a.hosts.insert(addr);
        }
        manager.grants.insert(1, a);
        manager.protect(
            &[(1, ip)],
            || Ok(rows.clone()),
            |_| true,
            |_, _| panic!("budget"),
        )?;
        rows.pop();
        manager.invalidate();
        manager.protect(&[(1, ip)], || Ok(rows), |_| true, |_, _| Ok(()))?;
        assert_eq!(manager.grants[&1].hosts.len(), 128);
        assert!(manager.grants[&1].hosts.contains(&ip));
        manager.cache = Some((
            Instant::now(),
            vec![(PushedRoute::cidr("10.80.0.0/16")?, 4)],
        ));
        manager.protect(
            &[(1, "10.80.8.1".parse()?)],
            || panic!("cached"),
            |_| true,
            |_, _| panic!("cached"),
        )?;
        Ok(())
    }

    #[test]
    fn closing_control_invalidates_grant() -> Result<()> {
        let (mut line, peer) = grant(4, "10.80.0.0/16")?;
        line.index = index("lo0");
        line.name = "lo0".into();
        assert!(line.live());
        drop(peer);
        assert!(!line.live());
        Ok(())
    }
}
