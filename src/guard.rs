// The helper only adds routes within the live lease. Never delete another TUN's entries.
use super::*;
use std::mem::size_of;
type Entry = (PushedRoute, u32);

fn snapshot() -> Result<Vec<Entry>> {
    let mut mib = [
        libc::CTL_NET,
        libc::PF_ROUTE,
        0,
        libc::AF_INET,
        libc::NET_RT_DUMP,
        0,
    ];
    let mut size = 0;
    let mut read = |ptr, len| unsafe {
        checked(libc::sysctl(
            mib.as_mut_ptr(),
            6,
            ptr,
            len,
            std::ptr::null_mut(),
            0,
        ))
    };
    read(std::ptr::null_mut(), &mut size)?;
    ensure!(size < 32 * 1024 * 1024, "route dump too large");
    size += 4096;
    let mut bytes = vec![0u8; size];
    read(bytes.as_mut_ptr().cast(), &mut size)?;
    decode(&bytes[..size])
}

fn decode(mut data: &[u8]) -> Result<Vec<Entry>> {
    let mut rows = vec![];
    let header = size_of::<libc::rt_msghdr>();
    while !data.is_empty() {
        ensure!(data.len() >= header, "short route header");
        let h = unsafe { data.as_ptr().cast::<libc::rt_msghdr>().read_unaligned() };
        let len = h.rtm_msglen as usize;
        ensure!((header..=data.len()).contains(&len), "invalid route length");
        let mut row = &data[header..len];
        data = &data[len..];
        if h.rtm_flags & (libc::RTF_UP | libc::RTF_WASCLONED | libc::RTF_IFSCOPE) != libc::RTF_UP {
            continue;
        }
        let mut dst = None;
        let mut mask = [0u8; 4];
        // Darwin pads each sockaddr to 4 bytes and omits trailing zero mask bytes.
        for bit in [1, 2, 4] {
            if h.rtm_addrs & bit == 0 {
                continue;
            }
            let n = *row.first().context("missing sockaddr")? as usize;
            let stride = n.max(1).next_multiple_of(4);
            ensure!(stride <= row.len(), "short sockaddr");
            if bit == 1 && n >= 8 && row[1] == libc::AF_INET as u8 {
                dst = Some(Ip::new(row[4], row[5], row[6], row[7]));
            }
            if bit == 4 && n > 4 {
                mask[..n.min(8) - 4].copy_from_slice(&row[4..n.min(8)]);
            }
            row = &row[stride..];
        }
        let prefix = if h.rtm_flags & libc::RTF_HOST != 0 {
            32
        } else {
            u32::from_be_bytes(mask).leading_ones()
        };
        if let Some(net) = dst.filter(|_| prefix > 0) {
            rows.push((PushedRoute { net, prefix }, h.rtm_index.into()));
        }
    }
    Ok(rows)
}

fn repairs(
    routes: &[PushedRoute],
    own: u32,
    rows: &[Entry],
    other_tun: impl Fn(u32) -> bool,
) -> Vec<PushedRoute> {
    let mut add = vec![];
    for &r in routes {
        let mut candidates = vec![r];
        for &(block, index) in rows {
            if index == own
                || block.prefix < r.prefix
                || !r.covers(block.net)
                || !other_tun(index)
                || block.prefix == 32
            {
                continue;
            }
            let prefix = block.prefix + 1;
            for net in [
                block.net,
                Ip::from(u32::from(block.net) | (1 << (32 - prefix))),
            ] {
                candidates.push(PushedRoute { net, prefix });
            }
        }
        for c in candidates {
            if !rows.iter().any(|(net, _)| *net == c) && !add.contains(&c) {
                add.push(c);
            }
        }
    }
    add
}

fn is_tun(index: u32) -> bool {
    let mut name = [0; libc::IF_NAMESIZE];
    unsafe {
        !libc::if_indextoname(index, name.as_mut_ptr()).is_null()
            && std::ffi::CStr::from_ptr(name.as_ptr())
                .to_bytes()
                .starts_with(b"utun")
    }
}

pub(super) fn occupied(dst: PushedRoute) -> bool {
    snapshot().is_ok_and(|rows| rows.iter().any(|&(net, i)| net == dst && is_tun(i)))
}

fn host_conflict(
    routes: &[PushedRoute],
    own: u32,
    rows: &[Entry],
    other_tun: impl Fn(u32) -> bool,
) -> bool {
    rows.iter().any(|&(net, i)| {
        net.prefix == 32 && i != own && routes.iter().any(|r| r.covers(net.net)) && other_tun(i)
    })
}

pub(super) fn active(s: &UnixStream, timeout: i32) -> bool {
    let mut fd = libc::pollfd {
        fd: s.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    loop {
        let n = unsafe { libc::poll(&mut fd, 1, timeout) };
        if n >= 0 || std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
            return n == 0;
        }
    }
}

pub(super) fn monitor(
    s: &UnixStream,
    name: &str,
    uid: u32,
    ip: Ip,
    gw: Ip,
    routes: &[PushedRoute],
    learned: std::sync::mpsc::Receiver<String>,
) {
    let label = std::ffi::CString::new(name).unwrap();
    let index = || unsafe { libc::if_nametoindex(label.as_ptr()) };
    let own = index();
    let mut warned = false;
    let mut cooldown = 0;
    let mut stream = s;
    while own != 0 && active(s, 1000) && index() == own {
        // 0/1 are route status bytes. Longer frames carry an exact DNS name.
        for host in learned.try_iter().take(64) {
            let frame = [&[host.len() as u8][..], host.as_bytes()].concat();
            if stream.write_all(&frame).is_err() {
                return;
            }
        }
        if routes.is_empty() {
            continue;
        }
        let Ok(rows) = snapshot() else { continue };
        let pending = repairs(routes, own, &rows, is_tun);
        let mut conflict = host_conflict(routes, own, &rows, is_tun);
        if cooldown > 0 && !pending.is_empty() {
            cooldown -= 1;
            conflict = true;
        } else if !pending.is_empty() {
            let Ok(local) = local_networks() else {
                continue;
            };
            for dst in pending.into_iter().take(16) {
                if !active(s, 0) || index() != own {
                    return;
                }
                if validate_request(uid, ip, gw, &[dst], &local).is_err()
                    || add_business_route(&dst, name).is_err()
                {
                    conflict = true;
                    cooldown = 4;
                } else {
                    network::rl_network_changed();
                }
            }
        }
        if warned != conflict {
            if stream.write_all(&[u8::from(conflict)]).is_err() {
                return;
            }
            warned = conflict;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn live_table() -> Result<()> {
        let rows = snapshot()?;
        assert!(rows.iter().any(|(r, _)| r.covers(Ip::LOCALHOST)));
        assert!(decode(&[1, 2]).is_err());
        Ok(())
    }
    #[test]
    fn tun_changes() -> Result<()> {
        let r = PushedRoute::cidr("10.80.0.0/16")?;
        let host = PushedRoute::cidr("93.184.216.34")?;
        let wide = PushedRoute::cidr("10.0.0.0/8")?;
        let child = PushedRoute::cidr("10.80.2.0/24")?;
        let plan = |rows: &[Entry]| repairs(&[r, host], 4, rows, |i| i == 7);
        assert_eq!(plan(&[(wide, 7), (r, 4)]), vec![host]);
        assert!(plan(&[(r, 4), (host, 4), (wide, 7), (child, 2)]).is_empty());
        let mut table = vec![(r, 4), (host, 4), (child, 7)];
        let fix = plan(&table);
        assert_eq!(
            fix,
            vec![
                PushedRoute::cidr("10.80.2.0/25")?,
                PushedRoute::cidr("10.80.2.128/25")?
            ]
        );
        table.extend(fix.into_iter().map(|c| (c, 4)));
        assert!(plan(&table).is_empty());
        assert_eq!(plan(&[(r, 7), (host, 7)]).len(), 2);
        assert!(host_conflict(&[host], 4, &[(host, 7)], |i| i == 7));
        assert!(!host_conflict(&[host], 4, &[(host, 4)], |_| true));
        assert!(!host_conflict(&[r], 4, &[(host, 7)], |_| true));
        let (a, b) = UnixStream::pair()?;
        assert!(active(&a, 0));
        drop(b);
        assert!(!active(&a, 1000));
        Ok(())
    }
}
