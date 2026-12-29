use std::ffi::{c_char, c_void, CString};
extern "C" {
    fn rl_dns_open(
        name: *const c_char,
        servers: *const *const c_char,
        domains: *const *const c_char,
        port: i32,
    ) -> *mut c_void;
    fn rl_dns_close(store: *mut c_void);
}

struct DnsStore(*mut c_void);
impl Drop for DnsStore {
    fn drop(&mut self) {
        unsafe { rl_dns_close(self.0) }
    }
}

fn valid_dns_domains(domains: &[String]) -> bool {
    domains.len() <= 16
        && domains
            .iter()
            .all(|d| valid_suffix(d) && d.to_ascii_lowercase() == *d)
        && domains.iter().collect::<BTreeSet<_>>().len() == domains.len()
}

#[derive(Default, Debug, PartialEq, Clone)]
struct Dns {
    smart: bool,
    enhanced: bool,
    multi: bool,
    native_only: bool,
    only: Vec<String>,
    // RouteLoom never installs a default IP route. Automatic therefore uses
    // split DNS unless the server explicitly requests full DNS.
    full: bool,
    servers: Vec<Ip>,
    domains: Vec<String>,
}
impl Dns {
    fn parse(&mut self, opt: &str) {
        let fields: Vec<_> = opt.split_ascii_whitespace().collect();
        let (kind, values) = match fields.as_slice() {
            ["dhcp-option", "DNSMODE", mode] => {
                self.full = mode.eq_ignore_ascii_case("full");
                return;
            }
            ["dhcp-option", k, rest @ ..] => (*k, rest),
            ["dns", "server", _, "address", rest @ ..] => ("DNS", rest),
            ["dns", "server", _, "resolve-domains", rest @ ..]
            | ["dns", "search-domains", rest @ ..] => ("DOMAIN", rest),
            _ => return,
        };
        for value in values {
            match kind {
                "DNS" => {
                    if let Ok(a) = value.parse::<Ip>() {
                        if self.servers.len() < 3
                            && PushedRoute::host(a).allowed()
                            && !self.servers.contains(&a)
                        {
                            self.servers.push(a);
                        }
                    }
                }
                "DOMAIN" | "DOMAIN-SEARCH" | "ADAPTER_DOMAIN_SUFFIX" => {
                    let d = value.trim_end_matches('.').to_ascii_lowercase();
                    if self.domains.len() < 16
                        && d.len() <= 253
                        && d.split('.').all(|l| {
                            (1..=63).contains(&l.len())
                                && !l.starts_with('-')
                                && !l.ends_with('-')
                                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                        })
                        && !self.domains.contains(&d)
                    {
                        self.domains.push(d);
                    }
                }
                _ => (),
            }
        }
    }
    fn apply_scope(&mut self, smart: bool, enhanced: bool) {
        if smart && !enhanced {
            self.full = false;
        }
    }
    fn selected(&self) -> Self {
        if self.multi && self.servers.is_empty() {
            return Dns {
                smart: self.smart,
                enhanced: self.enhanced,
                multi: true,
                native_only: self.native_only,
                only: self.only.clone(),
                ..Dns::default()
            };
        }
        if self.servers.is_empty()
            || (!self.full && self.domains.is_empty() && self.only.is_empty())
        {
            return Self::default();
        }
        let mut dns = self.clone();
        if dns.full && !dns.multi {
            dns.domains.clear();
        }
        dns
    }
    fn extend_routes(&self, routes: &mut Vec<PushedRoute>, ip: Ip, gw: Ip) {
        for a in self.selected().servers {
            if a != ip && a != gw && !routes.iter().any(|r| r.allowed() && r.covers(a)) {
                routes.push(PushedRoute::host(a));
            }
        }
    }
    fn reachable(&self, routes: &[PushedRoute], gw: Ip) -> Self {
        let mut dns = self.selected();
        dns.servers
            .retain(|&a| a == gw || routes.iter().any(|r| r.covers(a)));
        if dns.servers.is_empty() {
            return dns.selected();
        }
        dns
    }
    fn encode(&self) -> String {
        self.smart
            .then(|| {
                if self.multi && self.native_only {
                    "local-forward-multi-native\n"
                } else if self.multi {
                    "local-forward-multi\n"
                } else if self.enhanced {
                    "local-forward-all\n"
                } else {
                    "local-forward\n"
                }
                .to_owned()
            })
            .into_iter()
            .chain(self.only.iter().map(|d| format!("local-domain {d}\n")))
            .chain(
                self.servers
                    .iter()
                    .map(|a| format!("dhcp-option DNS {a}\n")),
            )
            .chain(self.full.then(|| "dhcp-option DNSMODE full\n".to_owned()))
            .chain(
                self.domains
                    .iter()
                    .map(|d| format!("dhcp-option DOMAIN {d}\n")),
            )
            .collect()
    }
    fn decode(data: &str, routes: &[PushedRoute], gw: Ip) -> Result<Self> {
        let native_only = data.starts_with("local-forward-multi-native\n");
        let mut dns = Self {
            native_only,
            multi: native_only || data.starts_with("local-forward-multi\n"),
            ..Self::default()
        };
        let enhanced = dns.multi || data.starts_with("local-forward-all\n");
        let marker = if native_only {
            "local-forward-multi-native\n"
        } else if dns.multi {
            "local-forward-multi\n"
        } else if enhanced {
            "local-forward-all\n"
        } else {
            "local-forward\n"
        };
        let smart = data.starts_with(marker);
        for opt in data.lines() {
            if let Some(domain) = opt.strip_prefix("local-domain ") {
                dns.only.push(domain.to_owned());
            } else {
                dns.parse(opt);
            }
        }
        ensure!(
            !(smart && !enhanced && dns.full)
                && (dns.only.is_empty() || dns.multi)
                && valid_dns_domains(&dns.only)
                && dns.encode() == data.strip_prefix(marker).unwrap_or(data)
                && dns.reachable(routes, gw) == dns,
            "无效 DNS 请求"
        );
        dns.smart = smart;
        dns.enhanced = enhanced;
        Ok(dns)
    }
    fn install(&self, name: &str) -> Result<DnsStore> {
        if self.multi {
            // If the shared listener fails, never register multiple competing
            // default resolvers. Only explicit suffixes can safely fall back.
            let mut scoped = self.clone();
            scoped.domains.extend(self.only.iter().cloned());
            ensure!(
                !scoped.domains.is_empty() && !scoped.servers.is_empty(),
                "无可独立注册的 DNS 域名"
            );
            return scoped.register(name, 0);
        }
        ensure!(
            !self.servers.is_empty() && self.selected() == *self,
            "DNS 模式或地址无效"
        );
        self.register(name, 0)
    }
    fn register(&self, name: &str, port: u16) -> Result<DnsStore> {
        let name = CString::new(name)?;
        let servers: Vec<_> = self
            .servers
            .iter()
            .map(|ip| CString::new(ip.to_string()).unwrap())
            .collect();
        let domains: Vec<_> = self
            .domains
            .iter()
            .map(|d| CString::new(d.as_str()))
            .collect::<std::result::Result<_, _>>()?;
        let ptrs = |v: &[CString]| {
            v.iter()
                .map(|s| s.as_ptr())
                .chain([std::ptr::null()])
                .collect::<Vec<_>>()
        };
        let store = unsafe {
            rl_dns_open(
                name.as_ptr(),
                ptrs(&servers).as_ptr(),
                ptrs(&domains).as_ptr(),
                port.into(),
            )
        };
        ensure!(!store.is_null(), "无法注册 macOS 系统 DNS");
        Ok(DnsStore(store))
    }
}

#[test]
fn pushed_dns_policy() -> Result<()> {
    let mut dns = Dns::default();
    for opt in [
        "dhcp-option DNS 10.1.0.1",
        "dns server 0 address 10.1.0.1 10.2.0.2",
        "dhcp-option DNS 127.0.0.1",
        "dhcp-option DNS ::1",
    ] {
        dns.parse(opt);
    }
    assert_eq!(dns.servers.len(), 2);
    assert!(dns.domains.is_empty());
    for opt in [
        "dhcp-option DOMAIN Corp.test.",
        "dhcp-option DOMAIN-SEARCH corp.test a.test",
        "dns server 0 resolve-domains b.test",
        "dhcp-option DOMAIN *",
    ] {
        dns.parse(opt);
    }
    assert_eq!(dns.domains, ["corp.test", "a.test", "b.test"]);
    let gw = "10.1.0.1".parse()?;
    let mut routes = vec![];
    dns.extend_routes(&mut routes, "10.1.0.4".parse()?, gw);
    assert_eq!(routes, [PushedRoute::cidr("10.2.0.2/32")?]);
    assert_eq!(Dns::decode(&dns.encode(), &routes, gw)?, dns);
    assert!(Dns::decode(&dns.encode(), &[], gw).is_err());
    assert!(Dns::decode("dhcp-option DNS 127.0.0.1\n", &routes, gw).is_err());
    Ok(())
}

#[test]
#[ignore = "isolated macOS system resolver test; requires administrator"]
fn macos_dns_lifetime() -> Result<()> {
    let visible = |domain: &str| -> Result<bool> {
        let output = Command::new("/usr/sbin/scutil").arg("--dns").output()?;
        Ok(String::from_utf8_lossy(&output.stdout).contains(domain))
    };
    let wait = |domain: &str, expected: bool| -> Result<()> {
        for _ in 0..60 {
            if visible(domain)? == expected {
                return Ok(());
            }
            thread::sleep(Duration::from_millis(100));
        }
        anyhow::bail!("unexpected visibility {domain}, expected {expected}")
    };
    let a = "routeloom-a.test";
    let b = "routeloom-b.test";
    ensure!(
        !visible(a)? && !visible(b)?,
        "test domain already configured"
    );
    let mut dns = Dns::default();
    dns.parse("dhcp-option DNS 10.222.230.53");
    dns.parse(&format!("dhcp-option DOMAIN {a}"));
    let first = dns.install("testA")?;
    dns.domains = vec![b.into()];
    let second = dns.install("testB")?;
    wait(a, true)?;
    wait(b, true)?;
    drop(first);
    wait(a, false)?;
    wait(b, true)?;
    drop(second);
    wait(b, false)?;
    Ok(())
}

#[test]
fn automatic_dns_modes() -> Result<()> {
    let gw = "10.11.0.1".parse()?;
    let ip = "10.11.0.2".parse()?;
    let mut dns = Dns::default();
    dns.parse("dhcp-option DNSMODE full");
    assert_eq!(dns.selected(), Dns::default());
    dns = Dns::default();
    dns.parse("dhcp-option DNS 10.20.0.53");
    let mut routes = vec![];
    dns.extend_routes(&mut routes, ip, gw);
    assert!(routes.is_empty());
    assert!(dns.reachable(&[], gw).servers.is_empty());
    assert_eq!(dns.selected(), Dns::default());
    dns.parse("dhcp-option DNSMODE full");
    dns.extend_routes(&mut routes, ip, gw);
    assert_eq!(routes.len(), 1);
    dns.parse("dhcp-option DOMAIN corp.test");
    let full = dns.reachable(&routes, gw);
    assert!(full.full && full.domains.is_empty());
    assert_eq!(Dns::decode(&full.encode(), &routes, gw)?, full);
    dns.parse("dhcp-option DNSMODE split");
    let split = dns.reachable(&routes, gw);
    assert!(!split.full);
    assert_eq!(split.domains, ["corp.test"]);
    assert_eq!(Dns::decode(&split.encode(), &routes, gw)?, split);
    assert_eq!(dns.reachable(&[], gw), Dns::default());
    assert!(Dns::decode("dhcp-option DNS 10.20.0.53\n", &routes, gw).is_err());
    Ok(())
}

#[test]
fn smart_scope_and_full_dns_round_trip() -> Result<()> {
    let gw = "10.92.0.1".parse()?;
    let mut pushed = Dns::default();
    pushed.parse("dhcp-option DNS 10.92.0.1");
    pushed.parse("dhcp-option DNSMODE full");
    let mut scoped = pushed.clone();
    scoped.apply_scope(true, false);
    assert!(scoped.selected().servers.is_empty());
    scoped.parse("dhcp-option DOMAIN corp.test");
    scoped.smart = true;
    assert_eq!(Dns::decode(&scoped.encode(), &[], gw)?, scoped);
    pushed.apply_scope(true, true);
    pushed.smart = true;
    pushed.enhanced = true;
    assert!(pushed.selected().full);
    assert_eq!(Dns::decode(&pushed.encode(), &[], gw)?, pushed);
    pushed.enhanced = false;
    assert!(Dns::decode(&pushed.encode(), &[], gw).is_err());
    Ok(())
}

#[test]
fn multi_dns_wire_scope_and_validation() -> Result<()> {
    let gw = "10.92.0.1".parse()?;
    let mut dns = Dns {
        smart: true,
        multi: true,
        enhanced: true,
        only: vec!["private.example".into()],
        ..Dns::default()
    };
    dns.parse("dhcp-option DNS 10.92.0.1");
    dns.parse("dhcp-option DOMAIN svc.example");
    dns.parse("dhcp-option DNSMODE full");
    assert_eq!(dns.reachable(&[], gw), dns);
    assert_eq!(Dns::decode(&dns.encode(), &[], gw)?, dns);
    for bad in [
        "local-forward-multi\nlocal-domain *.corp.test\n",
        "local-forward-multi\nlocal-domain bad..test\n",
        "local-forward-multi\nlocal-domain corp.test\nlocal-domain corp.test\n",
        "local-forward-all\nlocal-domain corp.test\n",
        "local-forward-multi\ndhcp-option DNS 10.92.0.8\ndhcp-option DNSMODE full\n",
    ] {
        assert!(Dns::decode(bad, &[], gw).is_err());
    }
    dns.native_only = true;
    assert_eq!(Dns::decode(&dns.encode(), &[], gw)?, dns);
    dns.servers.clear();
    let restricted = dns.reachable(&[], gw);
    assert_eq!(restricted.only, ["private.example"]);
    assert!(!restricted.full);
    assert!(Dns::decode(&restricted.encode(), &[], gw).is_ok());
    Ok(())
}
