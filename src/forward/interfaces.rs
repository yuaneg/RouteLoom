// Read configured IPv4 servers directly, never query the merged system resolver.
use super::*;

#[derive(Clone, Default, PartialEq)]
pub(super) struct Resolvers {
    pub(super) system: Vec<Ip>,
    pub(super) tunnels: BTreeMap<u32, Vec<Ip>>,
    pub(super) egress: Option<egress::Endpoint>,
}

fn parse(data: &str, interface: impl Fn(&str) -> u32) -> BTreeMap<u32, Vec<Ip>> {
    let mut result = BTreeMap::new();
    for block in data.split("resolver #").skip(1) {
        let mut servers = Vec::new();
        let mut iface = Some(0); // no interface restriction
        let mut global = true;
        for (field, value) in block.lines().filter_map(|l| l.split_once(':')) {
            let v = value.trim();
            match field.trim() {
                "domain" if !v.is_empty() && v != "." => global = false,
                "port" if v != "53" => global = false,
                "options" if !v.is_empty() => global = false,
                "if_index" => {
                    iface = None;
                    if let Some((num, dev)) = v.split_once(" (") {
                        let name = dev.trim_end_matches(')');
                        if name
                            .strip_prefix("utun")
                            .is_some_and(|s| s.parse::<u32>().is_ok())
                        {
                            let idx = interface(name);
                            if idx > 0 && num.parse() == Ok(idx) {
                                iface = Some(idx);
                            }
                        }
                    }
                }
                key if key.starts_with("nameserver[") => {
                    if let Ok(ip) = v.parse::<Ip>() {
                        if !ip.is_unspecified()
                            && !ip.is_loopback()
                            && !ip.is_multicast()
                            && !ip.is_broadcast()
                        {
                            servers.push(ip);
                        }
                    }
                }
                _ => (),
            }
        }
        if let Some(i) = iface.filter(|_| global && !servers.is_empty()) {
            let entries = result.entry(i).or_insert_with(Vec::new);
            for ip in servers {
                if entries.len() < 3 && !entries.contains(&ip) {
                    entries.push(ip);
                }
            }
        }
    }
    result
}
impl Resolvers {
    pub(super) fn discover(prefer_egress: bool) -> Self {
        if !prefer_egress {
            return Self::default();
        }

        let mut tunnels = Command::new("/usr/sbin/scutil")
            .arg("--dns")
            .env_clear()
            .env("LC_ALL", "C")
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| parse(&String::from_utf8_lossy(&o.stdout), index))
            .unwrap_or_default();
        Self {
            system: tunnels.remove(&0).unwrap_or_default(),
            tunnels,
            egress: None,
        }
    }
    pub(super) fn exclude_managed(&mut self, lines: &Lines) {
        self.tunnels
            .retain(|i, _| !lines.iter().any(|l| l.index == *i) && guard::is_tun(*i));
    }
}

#[test]
fn skip_scoped_names_loopback_stale_and_unsupported_resolvers() {
    let text = "resolver #1
  nameserver[0] : 127.0.0.1
  port : 51512
  if_index : 8 (utun2)
resolver #2
  domain : private.example
  nameserver[0] : 10.11.0.1
  if_index : 8 (utun2)
resolver #3
  nameserver[0] : 10.12.0.1
  if_index : 7 (utun2)
resolver #4
  nameserver[0] : 10.13.0.1
  nameserver[1] : 127.0.0.1
  nameserver[2] : ::1
  if_index : 8 (utun2)
resolver #5
  nameserver[0] : 10.14.0.1
  if_index : 8 (en0)
resolver #6
  nameserver[0] : 10.15.0.1
  if_index : 8 (utun2)
  port : 8080
resolver #7
  nameserver[0] : 114.114.114.114
resolver #8
  nameserver[0] : 127.0.0.1
  port : 53789
";
    assert_eq!(
        parse(text, |_| 8),
        BTreeMap::from([
            (0, vec![Ip::new(114, 114, 114, 114)]),
            (8, vec![Ip::new(10, 13, 0, 1)])
        ])
    );
}

// A DNS endpoint is chosen from network configuration, never from process
// names or listening sockets. Follow the primary server's actual IPv4 egress,
// excluding this helper's VPNs and its own loopback resolver.
fn routed(
    servers: &[Ip],
    rows: &[guard::Entry],
    eligible: impl Fn(u32) -> bool,
) -> Option<egress::Endpoint> {
    let server = *servers.first()?;
    let (_, tunnel) = rows
        .iter()
        .filter(|(r, _)| r.covers(server))
        .max_by_key(|(r, _)| r.prefix)?;
    eligible(*tunnel).then_some(egress::Endpoint {
        server,
        tunnel: *tunnel,
        port: 53,
    })
}
impl Resolvers {
    pub(super) fn follow_routes(&mut self, servers: &mut Vec<Ip>, primary: u32, lines: &Lines) {
        let Ok(rows) = guard::paths() else {
            return;
        };
        let global = if self.system.is_empty() {
            servers.as_slice()
        } else {
            &self.system
        };
        self.egress = routed(global, &rows, |i| {
            guard::is_tun(i) && !lines.iter().any(|l| l.index == i)
        });
        if self.egress.is_none() && primary != 0 && !self.system.is_empty() {
            let configured: Vec<_> = self
                .system
                .iter()
                .copied()
                .filter(|&ip| routed(&[ip], &rows, |i| i == primary).is_some())
                .collect();
            if !configured.is_empty() {
                *servers = configured;
            }
        }
        if let Some(ep) = self.egress.as_mut() {
            if let Some(server) = self
                .tunnels
                .remove(&ep.tunnel)
                .and_then(|v| v.first().copied())
            {
                ep.server = server;
            }
        }
    }
}

#[test]
fn dns_egress_follows_tun_start_stop_and_excludes_managed_routes() -> Result<()> {
    let server = Ip::new(114, 114, 114, 114);
    let mut rows = vec![(
        PushedRoute {
            net: Ip::UNSPECIFIED,
            prefix: 0,
        },
        2,
    )];
    let select = |rows: &[guard::Entry]| routed(&[server], rows, |i| i == 7);
    assert_eq!(select(&rows), None);
    rows.push((PushedRoute::cidr("0.0.0.0/1")?, 7));
    assert_eq!(select(&rows).unwrap().server, server);
    rows.push((PushedRoute::host(server), 8));
    assert_eq!(select(&rows), None);
    rows.truncate(1);
    assert_eq!(select(&rows), None);
    Ok(())
}

#[test]
#[ignore = "requires the primary DNS server to be routed through an external utun"]
fn live_external_dns() -> Result<()> {
    let mut base = primary();
    base.extra = Resolvers::discover(true);
    base.extra.exclude_managed(&vec![]);
    base.extra
        .follow_routes(&mut base.servers, base.index, &vec![]);
    let ep = base
        .extra
        .egress
        .context("no external route for primary DNS")?;
    let raw =
        b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01";
    for tcp in [false, true] {
        let q = Query {
            raw,
            message: &Message::from_vec(raw)?,
            base: &base,
            health: &Arc::default(),
            tcp,
        };
        let (_, m) = q
            .health
            .pending
            .lookup(&q, ep)
            .context("DNS query failed")?;
        ensure!(multi::addresses(&m).next().is_some(), "no A records");
    }
    Ok(())
}
