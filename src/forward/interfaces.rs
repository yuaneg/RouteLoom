// Only unscoped IPv4 DNS advertised for a specific utun participates.
// Never guess a DNS server from a tunnel address, or use the merged resolver
// (which also contains RouteLoom's own loopback listener).
use super::*;

#[derive(Clone, Default, PartialEq)]
pub(super) struct Resolvers {
    pub(super) tunnels: BTreeMap<u32, Vec<Ip>>,
    pub(super) mihomo: Option<mihomo::Endpoint>,
}

fn parse(data: &str, interface: impl Fn(&str) -> u32) -> BTreeMap<u32, Vec<Ip>> {
    let mut result = BTreeMap::new();
    for block in data.split("resolver #").skip(1) {
        let mut servers = Vec::new();
        let mut iface = None;
        let mut global = true;
        for (field, value) in block.lines().filter_map(|l| l.split_once(':')) {
            let v = value.trim();
            match field.trim() {
                "domain" if !v.is_empty() && v != "." => global = false,
                "port" if v != "53" => global = false,
                "options" if !v.is_empty() => global = false,
                "if_index" => {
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
    pub(super) fn discover(prefer_mihomo: bool) -> Self {
        if !prefer_mihomo {
            return Self::default();
        }
        let mihomo = mihomo::discover();
        let tunnels = Command::new("/usr/sbin/scutil")
            .arg("--dns")
            .env_clear()
            .env("LC_ALL", "C")
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| parse(&String::from_utf8_lossy(&o.stdout), index))
            .unwrap_or_default();
        Self { tunnels, mihomo }
    }
    pub(super) fn exclude_managed(&mut self, lines: &Lines) {
        self.tunnels.retain(|i, _| {
            !lines.iter().any(|l| l.index == *i)
                && !self.mihomo.is_some_and(|p| p.tunnel == *i)
                && guard::is_tun(*i)
        });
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
";
    assert_eq!(
        parse(text, |_| 8),
        BTreeMap::from([(8, vec![Ip::new(10, 13, 0, 1)])])
    );
}
