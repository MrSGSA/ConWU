//! Raw IP wire boundary. Mimic's zero-padding format rotates the first twelve
//! UDP payload octets to the tail; TCPRAW puts each datagram in a PSH segment.
use crate::Carrier;
use fake_tcp::packet::MAX_PACKET_LEN;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
#[cfg(target_os = "windows")]
use std::net::SocketAddrV4;

pub const FIN: u8 = 1;
pub const SYN: u8 = 2;
pub const RST: u8 = 4;
pub const PSH: u8 = 8;
pub const ACK: u8 = 16;
pub const MAX_DATAGRAM: usize = 1448;
pub const MIMIC_WINDOW: u32 = 0x3400000;
pub const MIMIC_SCALE: u8 = 12;

#[derive(Debug)]
pub struct Segment<'a> {
    pub local: SocketAddr,
    pub remote: SocketAddr,
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    pub window: u16,
    pub scale: u8,
    pub timestamp: Option<(u32, u32)>,
    pub payload: &'a [u8],
}
fn word(data: &[u8], offset: usize) -> u16 {
    u16::from_be_bytes(data[offset..offset + 2].try_into().unwrap())
}
fn dword(data: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes(data[offset..offset + 4].try_into().unwrap())
}
#[cfg(target_os = "windows")]
pub fn tcp_remote(bytes: &[u8]) -> Option<SocketAddrV4> {
    if bytes.len() < 40 || bytes[0] >> 4 != 4 || bytes[9] != 6 { return None; }
    let start = (bytes[0] & 15) as usize * 4;
    if start < 20 || bytes.len() < start + 20 { return None; }
    Some(SocketAddrV4::new(Ipv4Addr::new(bytes[12],bytes[13],bytes[14],bytes[15]),word(bytes,start)))
}
#[cfg(target_os = "windows")]
pub fn tcp_destination(bytes: &[u8]) -> Option<SocketAddrV4> {
    tcp_remote(bytes)?;
    let start = (bytes[0] & 15) as usize * 4;
    Some(SocketAddrV4::new(Ipv4Addr::new(bytes[16],bytes[17],bytes[18],bytes[19]),word(bytes,start+2)))
}
pub fn parse(bytes: &[u8]) -> Option<Segment<'_>> {
    let (source, destination, start, end) = match bytes.first()? >> 4 {
        4 if bytes.len() >= 40 && bytes[9] == 6 && word(bytes, 6) & 0x3fff == 0 => (
            Ipv4Addr::new(bytes[12], bytes[13], bytes[14], bytes[15]).into(),
            Ipv4Addr::new(bytes[16], bytes[17], bytes[18], bytes[19]).into(),
            (bytes[0] & 15) as usize * 4,
            word(bytes, 2) as usize,
        ),
        6 if bytes.len() >= 60 && bytes[6] == 6 => (
            Ipv6Addr::from(<[u8; 16]>::try_from(&bytes[8..24]).ok()?).into(),
            Ipv6Addr::from(<[u8; 16]>::try_from(&bytes[24..40]).ok()?).into(),
            40,
            40 + word(bytes, 4) as usize,
        ),
        _ => return None,
    };
    if start < 20 || end > bytes.len() || end > MAX_PACKET_LEN || end < start + 20 {
        return None;
    }
    let tcp = &bytes[start..end];
    let header = (tcp[12] >> 4) as usize * 4;
    if header < 20 || header > tcp.len() {
        return None;
    }
    let mut scale = 0;
    let mut timestamp = None;
    let mut offset = 20;
    while offset < header {
        let kind = tcp[offset];
        if kind == 0 {
            break;
        }
        if kind == 1 {
            offset += 1;
            continue;
        }
        if offset + 2 > header {
            return None;
        }
        let len = tcp[offset + 1] as usize;
        if len < 2 || offset + len > header {
            return None;
        }
        match (kind, len) {
            (3, 3) if tcp[offset + 2] <= 14 => scale = tcp[offset + 2],
            (8, 10) => timestamp = Some((dword(tcp, offset + 2), dword(tcp, offset + 6))),
            _ => {}
        }
        offset += len;
    }
    Some(Segment {
        local: SocketAddr::new(destination, word(tcp, 2)),
        remote: SocketAddr::new(source, word(tcp, 0)),
        seq: dword(tcp, 4),
        ack: dword(tcp, 8),
        flags: tcp[13],
        window: word(tcp, 14),
        scale,
        timestamp,
        payload: &tcp[header..],
    })
}
pub fn after(value: u32, before: u32) -> bool {
    value.wrapping_sub(before) as i32 > 0
}
fn sum(data: &[u8]) -> u32 {
    data.chunks(2)
        .map(|p| ((p[0] as u32) << 8) | p.get(1).copied().unwrap_or(0) as u32)
        .sum()
}
fn checksum(mut value: u32) -> u16 {
    while value >> 16 != 0 {
        value = (value & 65535) + (value >> 16);
    }
    !(value as u16)
}
pub fn build(
    local: SocketAddr,
    remote: SocketAddr,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    options: &[u8],
    payload: &[u8],
) -> Vec<u8> {
    let ip_len = if local.is_ipv6() { 40 } else { 20 };
    let tcp_len = 20 + options.len() + payload.len();
    let total = ip_len + tcp_len;
    assert!(options.len() <= 40 && options.len() % 4 == 0 && total <= MAX_PACKET_LEN);
    let mut packet = vec![0u8; total];
    let (ip, tcp) = packet.split_at_mut(ip_len);
    let address_sum = match (local, remote) {
        (SocketAddr::V4(local), SocketAddr::V4(remote)) => {
            ip[0] = 0x45;
            ip[2..4].copy_from_slice(&(total as u16).to_be_bytes());
            ip[6] = 0x40;
            ip[8] = 64;
            ip[9] = 6;
            ip[12..16].copy_from_slice(&local.ip().octets());
            ip[16..20].copy_from_slice(&remote.ip().octets());
            let ip_sum = checksum(sum(ip));
            ip[10..12].copy_from_slice(&ip_sum.to_be_bytes());
            sum(&ip[12..20])
        }
        (SocketAddr::V6(local), SocketAddr::V6(remote)) => {
            ip[0] = 0x60;
            ip[4..6].copy_from_slice(&(tcp_len as u16).to_be_bytes());
            ip[6] = 6;
            ip[7] = 64;
            ip[8..24].copy_from_slice(&local.ip().octets());
            ip[24..40].copy_from_slice(&remote.ip().octets());
            sum(&ip[8..40])
        }
        _ => unreachable!("raw carrier endpoints must use the same address family"),
    };
    tcp[0..2].copy_from_slice(&local.port().to_be_bytes());
    tcp[2..4].copy_from_slice(&remote.port().to_be_bytes());
    tcp[4..8].copy_from_slice(&seq.to_be_bytes());
    tcp[8..12].copy_from_slice(&ack.to_be_bytes());
    tcp[12] = (((20 + options.len()) / 4) as u8) << 4;
    tcp[13] = flags;
    tcp[14..16].copy_from_slice(&window.to_be_bytes());
    tcp[20..20 + options.len()].copy_from_slice(options);
    tcp[20 + options.len()..].copy_from_slice(payload);
    let check = checksum(address_sum + 6 + tcp_len as u32 + sum(tcp));
    tcp[16..18].copy_from_slice(&check.to_be_bytes());
    packet
}
pub fn mimic_encode(data: &[u8]) -> Vec<u8> {
    let n = data.len().min(12);
    [&data[n..], &data[..n]].concat()
}
pub fn mimic_decode(data: &[u8]) -> Vec<u8> {
    let n = data.len().min(12);
    [&data[data.len() - n..], &data[..data.len() - n]].concat()
}
pub fn max_datagram(local: SocketAddr, carrier: Carrier) -> usize {
    match local {
        SocketAddr::V4(_) => MAX_DATAGRAM,
        // Reserve TCP timestamp space as for IPv4, plus the larger IP header.
        SocketAddr::V6(_) if carrier == Carrier::TcpRaw => MAX_DATAGRAM - 20,
        SocketAddr::V6(_) => MAX_PACKET_LEN - 60,
    }
}

pub fn syn_options(local: SocketAddr) -> [u8; 8] {
    let mss = MAX_PACKET_LEN - if local.is_ipv6() { 60 } else { 40 };
    let [high, low] = (mss as u16).to_be_bytes();
    [2, 4, high, low, 1, 3, 3, MIMIC_SCALE]
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn mimic_rotation() {
        for n in [0, 1, 2, 11, 12, 13, 127, 128, 1448] {
            let input: Vec<u8> = (0..n).map(|i| i as u8).collect();
            let wire = mimic_encode(&input);
            assert_eq!(wire.len(), n);
            assert_eq!(mimic_decode(&wire), input);
            if n > 12 {
                assert_eq!(&wire[..n - 12], &input[12..]);
            }
        }
    }
    #[test]
    fn full_packet() {
        let a = "198.18.0.1:41420".parse().unwrap();
        let b = "198.18.0.2:41421".parse().unwrap();
        let packet = build(a, b, u32::MAX, 4, ACK | PSH, 65535, &[], &[1, 2, 3]);
        let parsed = parse(&packet).unwrap();
        assert_eq!(parsed.local, b);
        assert_eq!(parsed.remote, a);
        assert_eq!(parsed.seq, u32::MAX);
        assert_eq!(parsed.payload, &[1, 2, 3]);
        assert_eq!(checksum(sum(&packet[..20])), 0);
        assert_eq!(
            checksum(sum(&packet[12..20]) + 6 + (packet.len() - 20) as u32 + sum(&packet[20..])),
            0
        );
    }
    #[test]
    fn ipv6_packet_and_checksum() {
        let a = "[2001:db8::1]:41420".parse().unwrap();
        let b = "[2001:db8::2]:41421".parse().unwrap();
        let data = [1, 2, 3, 4, 5];
        let packet = build(a, b, 30, 40, ACK | PSH, 2048, &[], &data);
        let parsed = parse(&packet).unwrap();
        assert_eq!((parsed.local, parsed.remote), (b, a));
        assert_eq!((parsed.seq, parsed.ack, parsed.window), (30, 40, 2048));
        assert_eq!(parsed.payload, &data);
        assert_eq!(word(&packet, 4) as usize, 20 + data.len());
        assert_eq!(checksum(sum(&packet[8..40]) + 6 + word(&packet, 4) as u32 + sum(&packet[40..])), 0);
        assert_eq!(word(&syn_options(a), 2), 1440);
        assert!(parse(&packet[..packet.len() - 1]).is_none());
        let mut non_tcp = packet;
        non_tcp[6] = 44;
        assert!(parse(&non_tcp).is_none());
    }
    #[test]
    fn malformed() {
        let a = "198.18.0.1:41420".parse().unwrap();
        let b = "198.18.0.2:41421".parse().unwrap();
        let valid = build(a, b, 0, 0, SYN, 65535, &syn_options(a), &[]);
        for n in 0..valid.len() {
            assert!(parse(&valid[..n]).is_none());
        }
        for (at, value) in [(0, 0x44), (6, 0x20), (32, 0x40), (32, 0xf0), (41, 0xff)] {
            let mut bad = valid.clone();
            bad[at] = value;
            assert!(parse(&bad).is_none());
        }
    }
    #[test]
    fn wrap_and_loss() {
        assert!(after(3, u32::MAX - 5));
        assert!(!after(u32::MAX - 5, 3));
        let newer = mimic_encode(&[5; 100]);
        let older = mimic_encode(&[6; 100]);
        assert_eq!(mimic_decode(&newer), [5; 100]);
        assert_eq!(mimic_decode(&older), [6; 100]);
    }
}
