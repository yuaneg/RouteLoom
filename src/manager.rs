// One controller in the privileged helper. The control socket authorizes the
// lifetime, the granted prefixes bound every repair. Never hold a utun here.
use super::*;
use guard::{active, host_conflict, repairs, Entry};
use network::index;
use std::sync::{Arc, LazyLock};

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
    splits: Vec<PushedRoute>,
    conflict: bool,
    retry: Option<Instant>,
}

// A DNS sample alone cannot authorize a route change. Require a matching
// specific route on the same external tunnel, not just its default route.
fn protected(
    dst: PushedRoute,
    rows: &[Entry],
    pools: &[Entry],
    external: impl Fn(u32) -> bool,
) -> bool {
    pools.iter().any(|(pool, i)| {
        dst.prefix >= pool.prefix
            && pool.covers(dst.net)
            && external(*i)
            && rows.iter().any(|(block, via)| {
                via == i
                    && block.prefix >= pool.prefix
                    && block.prefix < dst.prefix
                    && block.covers(dst.net)
            })
    })
}

impl Grant {
    fn live(&self) -> bool {
        active(&self.control, 0) && index(&self.name) == self.index
    }

    fn temporary(&self, dst: PushedRoute) -> bool {
        !self.routes.contains(&dst)
            && (self.splits.contains(&dst) || (dst.prefix == 32 && self.hosts.contains(&dst.net)))
    }

    fn withdraw(&self, dst: PushedRoute, pools: &[Entry], external: impl Fn(u32) -> bool) -> bool {
        if !self.temporary(dst) || !self.live() {
            return false;
        }
        let Ok(rows) = guard::snapshot() else {
            return false;
        };
        if !rows.contains(&(dst, self.index))
            || rows.iter().any(|(r, i)| *r == dst && *i != self.index)
            || !protected(dst, &rows, pools, external)
            || !self.live()
        {
            return false;
        }
        Command::new("/sbin/route")
            .args([
                "-n",
                "delete",
                if dst.prefix == 32 { "-host" } else { "-net" },
                &dst.to_string(),
                "-interface",
                &self.name,
            ])
            .output()
            .is_ok_and(|out| out.status.success())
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
            splits: Vec::new(),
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
    pools: std::sync::Weak<Mutex<Vec<Entry>>>,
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
        let pools = self
            .pools
            .upgrade()
            .map(|p| p.lock().unwrap().clone())
            .unwrap_or_default();
        let managed: BTreeSet<_> = self.grants.values().map(|g| g.index).collect();
        let external = |i| !managed.contains(&i) && tun(i);
        for grant in self.grants.values_mut() {
            let own = grant.index;
            grant
                .hosts
                .retain(|&ip| rows.contains(&(PushedRoute::host(ip), own)));
            grant.splits.retain(|r| rows.contains(&(*r, own)));
            let stale: Vec<_> = grant
                .splits
                .iter()
                .copied()
                .chain(grant.hosts.iter().copied().map(PushedRoute::host))
                .filter(|r| protected(*r, &rows, &pools, external))
                .take(8)
                .collect();
            for r in stale {
                if grant.withdraw(r, &pools, external) {
                    rows.retain(|entry| *entry != (r, own));
                    grant.splits.retain(|old| *old != r);
                    if r.prefix == 32 {
                        grant.hosts.remove(&r.net);
                    }
                    network::rl_network_changed();
                }
            }
            let mut pending = repairs(&grant.routes, own, &rows, external);
            pending.retain(|r| grant.routes.contains(r) || !protected(*r, &rows, &pools, external));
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
                    if !grant.routes.contains(&route) {
                        grant.splits.push(route);
                    }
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
        let external = |i| !self.grants.values().any(|l| l.index == i) && tun(i);
        block.prefix < 32
            && external(via)
            && !self.pools.upgrade().is_some_and(|p| {
                protected(PushedRoute::host(dst), rows, &p.lock().unwrap(), external)
            })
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

pub(super) fn watch_pools(pools: &Arc<Mutex<Vec<Entry>>>) {
    MANAGER.lock().unwrap().pools = Arc::downgrade(pools);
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
                splits: Vec::new(),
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
    fn fake_pool_requires_live_matching_tunnel_and_never_withdraws_grants() -> Result<()> {
        let pool = PushedRoute::cidr("10.80.5.0/24")?;
        let owner = Arc::new(Mutex::new(vec![(pool, 7)]));
        let mut m = Manager {
            pools: Arc::downgrade(&owner),
            ..Default::default()
        };
        let (mut g, _peer) = grant(4, "10.80.0.0/16")?;
        let table = vec![(g.routes[0], 4), (pool, 7)];
        let ip = "10.80.5.42".parse()?;
        let host = PushedRoute::host(ip);
        assert!(!g.temporary(host));
        g.hosts.insert(ip);
        assert!(g.temporary(host));
        g.routes.push(host);
        assert!(!g.temporary(host));
        g.routes.pop();
        g.hosts.clear();
        m.grants.insert(1, g);
        m.reconcile(
            table.clone(),
            |_| true,
            |_, _| panic!("split inside proxy pool"),
        );
        assert!(!m.needs_host(1, ip, &table, |_| true));
        assert!(m.needs_host(1, ip, &[(pool, 8)], |_| true));
        assert!(m.needs_host(1, ip, &[(PushedRoute::cidr("10.80.0.0/20")?, 7)], |_| true));
        drop(owner);
        assert!(m.needs_host(1, ip, &table, |_| true));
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
