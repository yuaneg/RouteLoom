use anyhow::{ensure, Result};
use std::net::Ipv4Addr as Ip;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PushedRoute {
    pub net: Ip,
    pub prefix: u32,
}
impl PushedRoute {
    pub fn parse(option: &str) -> Option<Self> {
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
    pub fn covers(&self, ip: Ip) -> bool {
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
    pub fn host(net: Ip) -> Self {
        Self { net, prefix: 32 }
    }
    pub fn private(self) -> bool {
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
    pub fn allowed(self) -> bool {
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
    pub fn cidr(s: &str) -> Result<Self> {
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
pub fn without(mut list: Vec<PushedRoute>, blocked: &[PushedRoute]) -> Vec<PushedRoute> {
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
