//! Closed wire vocabulary of the two consenting CT1 stream endpoints.
//! This is a datagram experiment, not an implementation of a reliable stream.
//! RFC 6994 experimental SYN identifier on both profiles. No arbitrary options.
use std::net::{IpAddr, SocketAddr};

pub(super) const ACK: u8 = 16;
pub(super) const SYN: u8 = 2;
pub(super) const SYN_ACK: u8 = SYN | ACK;
pub(super) const END: u8 = 1 | ACK;
pub(super) const DATA: u8 = 8 | ACK;
pub(super) const MAX: usize = 1500;
pub(super) const WINDOW: u32 = 65535 << 7;
const LABEL: [u8; 8] = [254, 8, b'C', b'T', b'1', b'D', 1, 0];

#[derive(Clone, Copy)]
pub(super) struct Pair {
    pub local: SocketAddr,
    pub peer: SocketAddr,
    pub options: bool,
}
#[derive(Clone, Copy, Debug)]
pub(super) struct Header {
    pub flags: u8,
    pub seq: u32,
    pub ack: u32,
    pub stamp: u32,
    pub echo: u32,
}
fn u16at(b: &[u8]) -> u16 {
    u16::from_be_bytes([b[0], b[1]])
}
fn u32at(b: &[u8]) -> u32 {
    u32::from_be_bytes(b[..4].try_into().unwrap())
}

// The pseudoheader parts are even in length. Only the TCP segment can have
// a terminal byte, which is the high byte of the last checksum word.
fn add(b: &[u8]) -> u32 {
    let mut words = b.chunks_exact(2);
    let s = words.by_ref().map(|v| u16at(v) as u32).sum::<u32>();
    s + (u32::from(words.remainder().first().copied().unwrap_or(0)) << 8)
}
fn finish(mut n: u32) -> u16 {
    while n > 0xffff {
        n = (n & 0xffff) + (n >> 16);
    }
    !(n as u16)
}
fn transport(ip: &[u8], tcp: &[u8]) -> u16 {
    let addresses = if ip.len() == 20 { &ip[12..] } else { &ip[8..] };
    finish(add(addresses) + 6 + tcp.len() as u32 + add(tcp))
}
impl Pair {
    pub fn reverse(self) -> Self {
        Self {
            local: self.peer,
            peer: self.local,
            ..self
        }
    }
    fn ip_len(self) -> usize {
        if self.local.is_ipv6() { 40 } else { 20 }
    }
    fn payload(self, b: &[u8]) -> bool {
        // Two fixed-size, plan-bound Noise KK flights. The upper layer
        // authenticates the envelope before advancing the receive edge.
        if b.starts_with(b"CKK1") {
            return matches!(b.len(), 116 | 120);
        }
        // A fixed-size nomination on this already opened stream. The caller
        // verifies the direction-specific MAC bound to the signed plan.
        if b.starts_with(b"CT2R") {
            return b.len() == 38
                && (b[4] == super::StreamLink::PRIMARY
                    || (b[4] == super::StreamLink::IPV4_FALLBACK && self.local.is_ipv4()))
                && (1..=4).contains(&b[5]);
        }
        let cost = if self.options { 60 } else { 44 };
        (cost..=1280 + cost).contains(&b.len())
            && b[..2] == [0xc7, if self.options { 0xd2 } else { 0xd1 }]
            && u16at(&b[2..]) as usize + 16 == b.len()
    }
    fn options(self, syn: bool, h: Header, dst: &mut [u8]) -> usize {
        let mut n = 0;
        if syn {
            // Both directions negotiate a window large enough for 60 Mbps
            // and 60 ms RTT. Scale applies only after the SYN exchange.
            dst[..2].copy_from_slice(&[2, 4]);
            dst[2..4].copy_from_slice(&((MAX - self.ip_len() - 20) as u16).to_be_bytes());
            dst[4..8].copy_from_slice(&[1, 3, 3, 7]);
            dst[8..16].copy_from_slice(&LABEL);
            n = 16;
        }
        if self.options {
            dst[n..n + 4].copy_from_slice(&[1, 1, 8, 10]);
            dst[n + 4..n + 8].copy_from_slice(&h.stamp.to_be_bytes());
            dst[n + 8..n + 12].copy_from_slice(&h.echo.to_be_bytes());
            n += 12;
        }
        n
    }
    pub fn encode(self, h: Header, b: &[u8], buf: &mut [u8; MAX]) -> Option<usize> {
        self.encode_hops(h, b, buf, 64)
    }
    pub(super) fn encode_hops(
        self,
        h: Header,
        b: &[u8],
        buf: &mut [u8; MAX],
        hops: u8,
    ) -> Option<usize> {
        if hops != 64 && (h.flags != SYN || !(1..=8).contains(&hops) || self.local.is_ipv6()) {
            return None;
        }
        match h.flags {
            DATA if self.payload(b) => (),
            SYN | SYN_ACK | ACK | END if b.is_empty() => (),
            _ => return None,
        }
        let (ip, tcp) = buf.split_at_mut(self.ip_len());
        let len = 20 + self.options(h.flags & SYN != 0, h, &mut tcp[20..]);
        let tcp = &mut tcp[..len + b.len()];
        let n = ip.len() + tcp.len();
        ip.fill(0);
        match (self.local.ip(), self.peer.ip()) {
            (IpAddr::V4(a), IpAddr::V4(z)) => {
                ip[0] = 0x45;
                ip[2..4].copy_from_slice(&(n as u16).to_be_bytes());
                ip[6] = 0x40; // DF, atomic IP ID (RFC 6864)
                ip[8] = hops;
                ip[9] = 6;
                ip[12..16].copy_from_slice(&a.octets());
                ip[16..20].copy_from_slice(&z.octets());
                let sum = finish(add(ip));
                ip[10..12].copy_from_slice(&sum.to_be_bytes());
            }
            (IpAddr::V6(a), IpAddr::V6(z)) => {
                ip[0] = 0x60;
                ip[4..6].copy_from_slice(&(tcp.len() as u16).to_be_bytes());
                ip[6] = 6;
                ip[7] = 64;
                ip[8..24].copy_from_slice(&a.octets());
                ip[24..40].copy_from_slice(&z.octets());
            }
            _ => return None,
        }
        tcp[..2].copy_from_slice(&self.local.port().to_be_bytes());
        tcp[2..4].copy_from_slice(&self.peer.port().to_be_bytes());
        tcp[4..8].copy_from_slice(&h.seq.to_be_bytes());
        tcp[8..12].copy_from_slice(&h.ack.to_be_bytes());
        tcp[12] = (len as u8) << 2;
        tcp[13] = h.flags;
        tcp[14..16].copy_from_slice(&u16::MAX.to_be_bytes());
        tcp[16..20].fill(0);
        tcp[len..].copy_from_slice(b);
        let sum = transport(ip, tcp);
        tcp[16..18].copy_from_slice(&sum.to_be_bytes());
        Some(n)
    }
    #[cfg(any(windows, test))]
    pub(super) fn normalize_local_ipv4(b: &mut [u8]) -> bool {
        // WFP can report locally injected IPv4 before header checksum offload.
        // Only on local smoke sockets, with *both* addresses on 127/8, and
        // with a missing checksum. TCP checksums are always verified normally.
        if b.len() >= 40 && b[0] == 0x45 && b[12] == 127 && b[16] == 127 && b[10..12] == [0; 2] {
            let sum = finish(add(&b[..20]));
            b[10..12].copy_from_slice(&sum.to_be_bytes());
            return true;
        }
        false
    }
    pub fn diagnose(self, b: &[u8]) -> String {
        let il = self.ip_len();
        if b.len() < il + 20 {
            return format!("short segment len={}", b.len());
        }
        let (ip, tcp) = b.split_at(il);
        let ip_ok = self.local.is_ipv6() || finish(add(ip)) == 0;
        format!(
            "len={} v={} ip_check={} df={} tcp_check={} flags={:02x} header={} ports={} options_label={}",
            b.len(),
            b[0] >> 4,
            ip_ok,
            self.local.is_ipv6() || u16at(&ip[6..]) == 0x4000,
            transport(ip, tcp) == 0,
            tcp[13],
            tcp[12] >> 4,
            u16at(tcp) == self.local.port() && u16at(&tcp[2..]) == self.peer.port(),
            tcp.get(28..36) == Some(&LABEL)
        )
    }
    pub fn parse(self, b: &[u8]) -> Option<(Header, &[u8])> {
        let il = self.ip_len();
        if !(il + 20..=MAX).contains(&b.len()) {
            return None;
        }
        let (ip, tcp) = b.split_at(il);
        let valid = match (self.local.ip(), self.peer.ip()) {
            (IpAddr::V4(a), IpAddr::V4(z)) => {
                ip[0] == 0x45
                    && u16at(&ip[2..]) as usize == b.len()
                    && ip[8] > 0
                    && ip[9] == 6
                    && u16at(&ip[6..]) == 0x4000
                    && ip[12..16] == a.octets()
                    && ip[16..] == z.octets()
                    && finish(add(ip)) == 0
            }
            (IpAddr::V6(a), IpAddr::V6(z)) => {
                ip[0] >> 4 == 6
                    && u16at(&ip[4..]) as usize == tcp.len()
                    && ip[6] == 6
                    && ip[7] > 0
                    && ip[8..24] == a.octets()
                    && ip[24..] == z.octets()
            }
            _ => false,
        };
        if !valid
            || u16at(tcp) != self.local.port()
            || u16at(&tcp[2..]) != self.peer.port()
            || tcp[12] & 15 != 0
            || u16at(&tcp[14..]) != u16::MAX
            || u16at(&tcp[18..]) != 0
            || transport(ip, tcp) != 0
        {
            return None;
        }
        let len = (tcp[12] >> 4) as usize * 4;
        let flags = tcp[13];
        let ext = tcp.get(20..len)?;
        let mut h = Header {
            flags,
            seq: u32at(&tcp[4..]),
            ack: u32at(&tcp[8..]),
            stamp: 0,
            echo: 0,
        };
        if self.options {
            let tail = ext.get(ext.len().checked_sub(12)?..)?;
            h.stamp = u32at(&tail[4..]);
            h.echo = u32at(&tail[8..]);
        }
        let mut expected = [0; 28];
        let syn = flags & SYN != 0;
        let want = self.options(syn, h, &mut expected);
        if ext != &expected[..want] || (flags == SYN && (h.ack != 0 || h.echo != 0)) {
            return None;
        }
        let payload = &tcp[len..];
        match flags {
            DATA if self.payload(payload) => Some((h, payload)),
            SYN | SYN_ACK | ACK | END if payload.is_empty() => Some((h, payload)),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn pair(v6: bool, options: bool) -> Pair {
        let (a, b) = if v6 {
            ("[fd23::1]:52131", "[fd23::2]:52132")
        } else {
            ("10.7.0.1:52131", "10.7.0.2:52132")
        };
        Pair {
            local: a.parse().unwrap(),
            peer: b.parse().unwrap(),
            options,
        }
    }
    fn independent_checksum(b: &[u8]) -> u16 {
        let mut acc = 0u64;
        for (i, x) in b.iter().enumerate() {
            acc += u64::from(*x) << ((1 - i % 2) * 8);
        }
        (acc % 65535) as u16
    }
    #[test]
    fn ipv4_ipv6_both_layouts_odd_even_pseudo_headers_and_no_fragmentation() {
        for (v6, options, max) in [
            (false, false, 1364),
            (true, false, 1384),
            (false, true, 1392),
            (true, true, 1412),
        ] {
            let p = pair(v6, options);
            for flags in [SYN, SYN_ACK, ACK, DATA, END] {
                let mut b = [0; MAX];
                let h = Header {
                    flags,
                    seq: u32::MAX - 10,
                    ack: if flags == SYN { 0 } else { 17 },
                    stamp: 12345,
                    echo: 0,
                };
                for odd in [0, 1] {
                    let mut record = vec![0x5a; 1280 + if options { 60 } else { 44 } - odd];
                    record[..2].copy_from_slice(&[0xc7, if options { 0xd2 } else { 0xd1 }]);
                    let n = record.len() - 16;
                    record[2..4].copy_from_slice(&(n as u16).to_be_bytes());
                    let body = if flags == DATA { &record[..] } else { &[] };
                    let n = p.encode(h, body, &mut b).unwrap();
                    let raw = &b[..n];
                    let (decoded, got) = p.parse(raw).unwrap();
                    assert_eq!(decoded.seq, h.seq);
                    assert_eq!(decoded.flags, h.flags);
                    assert_eq!(decoded.stamp, if options { 12345 } else { 0 });
                    assert_eq!(got, body);
                    assert!(p.reverse().parse(raw).is_none());
                    if flags == DATA {
                        assert_eq!(n + odd, max);
                    }
                    let tcp = &raw[p.ip_len()..];
                    let mut pseudo = if v6 {
                        assert_eq!(raw[6], 6);
                        [
                            raw[8..40].to_vec(),
                            (tcp.len() as u32).to_be_bytes().to_vec(),
                            vec![0, 0, 0, 6],
                        ]
                        .concat()
                    } else {
                        assert_eq!(&raw[6..8], &[64, 0]);
                        assert_eq!(independent_checksum(&raw[..20]), 0);
                        [
                            raw[12..20].to_vec(),
                            vec![0, 6],
                            (tcp.len() as u16).to_be_bytes().to_vec(),
                        ]
                        .concat()
                    };
                    pseudo.extend(tcp);
                    assert_eq!(independent_checksum(&pseudo), 0);
                    for i in 0..n {
                        assert!(p.parse(&raw[..i]).is_none());
                    }
                    for i in (if v6 { 8 } else { 0 })..n {
                        b[i] ^= 1;
                        assert!(p.parse(&b[..n]).is_none(), "byte {i}");
                        b[i] ^= 1;
                    }
                }
            }
        }
    }
    #[test]
    fn paired_kk_lengths_and_fixture_hop_limits_are_closed() {
        let mut b = [0; MAX];
        let syn = Header {
            flags: SYN,
            seq: 11,
            ack: 0,
            stamp: 1,
            echo: 0,
        };
        let data = Header {
            flags: DATA,
            ack: 23,
            ..syn
        };
        for v6 in [false, true] {
            for options in [false, true] {
                let p = pair(v6, options);
                for ttl in [0, 1, 2, 3, 4, 5, 6, 63, 65, 255] {
                    let n = p.encode_hops(syn, &[], &mut b, ttl);
                    assert_eq!(n.is_some(), !v6 && (1..=8).contains(&ttl));
                    if let Some(n) = n {
                        assert_eq!(b[8], ttl);
                        assert_eq!(p.parse(&b[..n]).unwrap().0.flags, SYN);
                    }
                    assert!(
                        p.encode_hops(
                            Header {
                                flags: SYN_ACK,
                                ..data
                            },
                            &[],
                            &mut b,
                            ttl
                        )
                        .is_none()
                    );
                }
                let mut vote = [0u8; 39];
                vote[..5].copy_from_slice(b"CT2R\xff");
                for code in 0..=5 {
                    vote[5] = code;
                    for n in 37..=39 {
                        let wire = p.encode(data, &vote[..n], &mut b);
                        assert_eq!(wire.is_some(), n == 38 && (1..=4).contains(&code));
                        if let Some(size) = wire {
                            assert_eq!(p.parse(&b[..size]).unwrap().1, &vote[..n]);
                        }
                    }
                }
                vote[5] = 1;
                for route in 0..=u8::MAX {
                    vote[4] = route;
                    assert_eq!(
                        p.encode(data, &vote[..38], &mut b).is_some(),
                        route == 255 || route == 254 && !v6
                    );
                }
                for len in 115..=121 {
                    let mut body = vec![0; len];
                    body[..4].copy_from_slice(b"CKK1");
                    assert!(p.encode_hops(data, &body, &mut b, 2).is_none());
                    let n = p.encode(data, &body, &mut b);
                    assert_eq!(n.is_some(), matches!(len, 116 | 120));
                    if let Some(n) = n {
                        assert_eq!(p.parse(&b[..n]).unwrap().1, body);
                    }
                    body[3] ^= 1;
                    assert!(p.encode(data, &body, &mut b).is_none());
                }
            }
        }
    }
    #[test]
    fn only_local_missing_checksum_can_be_materialized() {
        let mut b = [0; 40];
        b[0] = 0x45;
        b[12] = 127;
        assert!(!Pair::normalize_local_ipv4(&mut b));
        b[16] = 127;
        assert!(Pair::normalize_local_ipv4(&mut b));
        assert_eq!(finish(add(&b[..20])), 0);
        b[10] ^= 1;
        assert!(!Pair::normalize_local_ipv4(&mut b));
    }
    #[test]
    fn alien_headers_are_rejected_even_with_a_recomputed_tcp_checksum() {
        let p = pair(false, true);
        let mut b = [0; MAX];
        let n = p
            .encode(
                Header {
                    flags: SYN,
                    seq: 2,
                    ack: 0,
                    stamp: 1,
                    echo: 0,
                },
                &[],
                &mut b,
            )
            .unwrap();
        for i in [12, 13, 15, 19, 20, 26, 30, 36] {
            let mut bad = b;
            let (ip, t) = bad[..n].split_at_mut(20);
            t[i] ^= 1;
            t[16..18].fill(0);
            let c = transport(ip, t);
            t[16..18].copy_from_slice(&c.to_be_bytes());
            assert!(p.parse(&bad[..n]).is_none());
        }
        for n in 0..1600 {
            assert!(p.parse(&vec![0xff; n]).is_none())
        }
    }
}
