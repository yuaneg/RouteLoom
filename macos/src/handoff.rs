// This table comes exclusively from the authenticated helper after verified
// /32 transfers. It is local to one interface and never persisted.
use super::*;
use std::io::Read;

#[derive(Default)]
pub(super) struct Recent(BTreeMap<Ip, (Ip, Instant)>);

impl Recent {
    pub(super) fn receive(
        &mut self,
        reader: &mut impl Read,
        routes: &[PushedRoute],
        accepted: bool,
    ) -> Result<()> {
        let mut count = [0];
        reader.read_exact(&mut count)?;
        ensure!(
            count[0] <= 128 && (accepted || count[0] == 0),
            "无效交接数量"
        );
        if !accepted {
            return Ok(());
        }
        let now = Instant::now();
        self.0
            .retain(|dst, (_, until)| *until > now && routes.contains(&PushedRoute::host(*dst)));
        for _ in 0..count[0] {
            let mut addr = [0; 4];
            reader.read_exact(&mut addr)?;
            let dst = Ip::from(addr);
            reader.read_exact(&mut addr)?;
            let old = Ip::from(addr);
            ensure!(
                old.is_private() && routes.contains(&PushedRoute::host(dst)),
                "无效交接地址"
            );
            self.0.insert(dst, (old, now + Duration::from_secs(120)));
        }
        Ok(())
    }

    // Called only on the outgoing side of our own utun. Never process
    // VPN ingress here. Return a local socket error on this same descriptor;
    // neither the old payload nor the rejection is sent to the VPN server.
    pub(super) fn reject_stale(&self, tun: &Sock, local: Ip, frame: &[u8]) -> bool {
        use smoltcp::phy::ChecksumCapabilities;
        use smoltcp::wire::{IpProtocol, Ipv4Packet, Ipv4Repr, TcpControl, TcpPacket, TcpRepr};
        if frame.len() < 24 || !frame.starts_with(&[0, 0, 0, 2]) {
            return false;
        }
        if self.0.is_empty() {
            return false;
        }
        let checks = ChecksumCapabilities::default();
        let Ok(packet) = Ipv4Packet::new_checked(&frame[4..]) else {
            return false;
        };
        let Ok(ip) = Ipv4Repr::parse(&packet, &checks) else {
            return false;
        };
        let Some(&(old, until)) = self.0.get(&ip.dst_addr) else {
            return false;
        };
        if ip.src_addr != old {
            return false;
        }
        if old == local {
            return false;
        }
        if Instant::now() >= until {
            return false;
        }
        if ip.next_header != IpProtocol::Tcp {
            return false;
        }
        if packet.more_frags() || packet.frag_offset() != 0 {
            return false;
        }
        let Ok(segment) = TcpPacket::new_checked(packet.payload()) else {
            return false;
        };
        let Ok(tcp) = TcpRepr::parse(&segment, &old.into(), &ip.dst_addr.into(), &checks) else {
            return false;
        };
        let Some(ack) = tcp.ack_number else {
            return false;
        };
        if tcp.payload.is_empty() {
            return false;
        }
        if !matches!(tcp.control, TcpControl::None | TcpControl::Psh) {
            return false;
        }
        reset(tun, old, ip.dst_addr, tcp.src_port, tcp.dst_port, ack);
        true
    }
}

use smoltcp::phy::ChecksumCapabilities;
use smoltcp::wire::{
    IpProtocol, Ipv4Packet, Ipv4Repr, TcpControl, TcpPacket, TcpRepr, TcpSeqNumber,
};

// Keep only the latest local ACK for a bounded set of exact host routes.
// The original utun must still own the local address when the reply arrives.
#[derive(Default)]
pub(super) struct Flows(BTreeMap<(Ip, Ip, u16, u16), (TcpSeqNumber, Instant)>);
impl Flows {
    pub(super) fn observe(&mut self, bytes: &[u8]) {
        let checks = ChecksumCapabilities::default();
        let Ok(packet) = Ipv4Packet::new_checked(bytes) else {
            return;
        };
        let Ok(ip) = Ipv4Repr::parse(&packet, &checks) else {
            return;
        };
        if ip.next_header != IpProtocol::Tcp || packet.more_frags() || packet.frag_offset() != 0 {
            return;
        }
        let Ok(segment) = TcpPacket::new_checked(packet.payload()) else {
            return;
        };
        let Ok(tcp) = TcpRepr::parse(&segment, &ip.src_addr.into(), &ip.dst_addr.into(), &checks)
        else {
            return;
        };
        let key = (ip.src_addr, ip.dst_addr, tcp.src_port, tcp.dst_port);
        if !matches!(tcp.control, TcpControl::None | TcpControl::Psh) {
            self.0.remove(&key);
            return;
        }
        let Some(ack) = tcp.ack_number else { return };
        if self.0.len() >= 1024 && !self.0.contains_key(&key) {
            if let Some(k) = self.0.iter().min_by_key(|(_, v)| v.1).map(|(k, _)| *k) {
                self.0.remove(&k);
            }
        }
        self.0.insert(key, (ack, Instant::now()));
    }
    pub(super) fn release(&mut self, tun: &Sock, lost: impl Fn(Ip) -> bool) {
        self.0.retain(|&(old, dst, port, remote), (ack, time)| {
            if time.elapsed() >= Duration::from_secs(120) {
                return false;
            }
            if !lost(dst) {
                return true;
            }
            reset(tun, old, dst, port, remote, *ack);
            false
        });
    }
}
fn reset(tun: &Sock, old: Ip, dst: Ip, port: u16, remote: u16, ack: TcpSeqNumber) {
    let checks = ChecksumCapabilities::default();
    let closed = TcpRepr {
        src_port: remote,
        dst_port: port,
        control: TcpControl::Rst,
        seq_number: ack,
        ack_number: None,
        window_len: 0,
        window_scale: None,
        max_seg_size: None,
        sack_permitted: false,
        sack_ranges: [None; 3],
        timestamp: None,
        payload: &[],
    };
    let reply = Ipv4Repr {
        src_addr: dst,
        dst_addr: old,
        next_header: IpProtocol::Tcp,
        payload_len: closed.buffer_len(),
        hop_limit: 64,
    };
    let mut buf = [0u8; 44];
    buf[3] = 2;
    let mut out = Ipv4Packet::new_unchecked(&mut buf[4..]);
    reply.emit(&mut out, &checks);
    closed.emit(
        &mut TcpPacket::new_unchecked(out.payload_mut()),
        &reply.src_addr.into(),
        &old.into(),
        &checks,
    );
    if let Err(e) = PacketIo::default().write(tun, &buf) {
        eprintln!("RouteLoom: 本机失效连接通知失败 {e}");
    }
}

#[test]
fn only_stale_data_after_verified_host_transfer_is_rejected() -> Result<()> {
    use smoltcp::phy::ChecksumCapabilities;
    use smoltcp::wire::{
        IpProtocol, Ipv4Packet, Ipv4Repr, TcpControl, TcpPacket, TcpRepr, TcpSeqNumber,
    };
    let old = Ip::new(10, 18, 21, 6);
    let local = Ip::new(10, 66, 0, 174);
    let dst = Ip::new(10, 24, 50, 151);
    let route = PushedRoute::host(dst);
    let mut recent = Recent::default();
    let (tun, kernel) = Sock::pair()?;
    kernel.set_read_timeout(Some(Duration::from_secs(1)))?;
    let checks = ChecksumCapabilities::default();
    let mut data = [0u8; 45];
    data[3] = 2;
    let mut out = Ipv4Packet::new_unchecked(&mut data[4..]);
    Ipv4Repr {
        src_addr: old,
        dst_addr: dst,
        next_header: IpProtocol::Tcp,
        payload_len: 21,
        hop_limit: 64,
    }
    .emit(&mut out, &checks);
    TcpRepr {
        src_port: 50001,
        dst_port: 443,
        control: TcpControl::Psh,
        seq_number: TcpSeqNumber(100),
        ack_number: Some(TcpSeqNumber(200)),
        window_len: 4096,
        window_scale: None,
        max_seg_size: None,
        sack_permitted: false,
        sack_ranges: [None; 3],
        timestamp: None,
        payload: b"x",
    }
    .emit(
        &mut TcpPacket::new_unchecked(out.payload_mut()),
        &old.into(),
        &dst.into(),
        &checks,
    );
    let note = [[1].as_slice(), &dst.octets(), &old.octets()].concat();
    assert!(!recent.reject_stale(&tun, local, &data));
    assert!(recent.receive(&mut note.as_slice(), &[], true).is_err());
    recent.receive(&mut note.as_slice(), &[route], true)?;
    assert!(!recent.reject_stale(&tun, old, &data));
    assert!(!recent.reject_stale(&tun, local, &data[..40]));
    assert!(recent.reject_stale(&tun, local, &data));
    let mut response = [0; 64];
    let n = kernel.recv(&mut response)?;
    assert_eq!(n, 44);
    let packet = Ipv4Packet::new_checked(&response[4..n]).unwrap();
    let header = Ipv4Repr::parse(&packet, &checks).unwrap();
    assert_eq!((header.src_addr, header.dst_addr), (dst, old));
    let segment = TcpPacket::new_checked(packet.payload()).unwrap();
    let reply = TcpRepr::parse(&segment, &dst.into(), &old.into(), &checks).unwrap();
    assert_eq!(reply.control, TcpControl::Rst);
    assert_eq!((reply.src_port, reply.dst_port), (443, 50001));
    assert!(reply.payload.is_empty());
    let mut flows = Flows::default();
    flows.observe(&data[4..]);
    flows.release(&tun, |_| false);
    assert_eq!(flows.0.len(), 1);
    flows.release(&tun, |host| host == dst);
    assert!(flows.0.is_empty());
    let mut owner = [0; 64];
    assert_eq!(kernel.recv(&mut owner)?, n);
    assert_eq!(owner, response);
    assert_eq!(reply.seq_number, TcpSeqNumber(200));
    recent.0.get_mut(&dst).unwrap().1 = Instant::now();
    assert!(!recent.reject_stale(&tun, local, &data));
    recent.receive(&mut note.as_slice(), &[route], true)?;
    recent.receive(&mut &[0][..], &[], true)?;
    assert!(!recent.reject_stale(&tun, local, &data));
    Ok(())
}
