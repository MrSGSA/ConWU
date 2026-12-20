//! Passive structural and checksum validation. No packet constructor.
//! The fixture accepts ordinary TCP only, with no IP options/extension headers,
//! no fragmentation, and no claims about acceptance by a NAT or middlebox.
use crate::wire::{be16, be32};
use anyhow::{Result, bail, ensure};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

pub const FIN: u8 = 1;
pub const SYN: u8 = 2;
pub const RST: u8 = 4;
pub const ACK: u8 = 16;
#[derive(PartialEq, Eq, Debug, Clone, Copy, Default)]
pub struct Options {
    pub mss: Option<u16>,
    pub scale: Option<u8>,
    pub timestamps: Option<(u32, u32)>,
}
fn options(mut b: &[u8], syn: bool) -> Result<Options> {
    let mut o = Options::default();
    while let Some(&kind) = b.first() {
        match kind {
            0 => {
                ensure!(b.iter().all(|&v| v == 0), "nonzero TCP padding");
                break;
            }
            1 => {
                b = &b[1..];
                continue;
            }
            _ => {}
        }
        ensure!(b.len() >= 2, "short TCP option");
        let n = b[1] as usize;
        ensure!((2..=b.len()).contains(&n), "bad TCP option size");
        match kind {
            2 => {
                ensure!(syn && n == 4 && o.mss.is_none() && be16(&b[2..]) > 0, "MSS");
                o.mss = Some(be16(&b[2..]));
            }
            3 => {
                ensure!(syn && n == 3 && b[2] <= 14 && o.scale.is_none(), "scale");
                o.scale = Some(b[2]);
            }
            4 => ensure!(syn && n == 2, "SACK-permitted"),
            5 => ensure!(!syn && n >= 10 && (n - 2).is_multiple_of(8), "SACK"),
            8 => {
                ensure!(n == 10 && o.timestamps.is_none(), "timestamps");
                o.timestamps = Some((be32(&b[2..]), be32(&b[6..])));
            }
            _ => {}
        }
        b = &b[n..];
    }
    Ok(o)
}
fn words(b: &[u8]) -> u32 {
    let mut it = b.chunks_exact(2);
    let sum: u32 = it.by_ref().map(|w| u32::from(be16(w))).sum();
    sum + u32::from(it.remainder().first().copied().unwrap_or_default()) * 256
}
fn valid(mut s: u32) -> bool {
    while s > 0xffff {
        s = (s & 0xffff) + (s >> 16);
    }
    s == 0xffff
}

#[derive(Debug, Clone, Copy)]
pub struct Observed {
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    pub payload: usize,
    pub ip_ok: Option<bool>,
    pub tcp_ok: bool,
    pub options: Options,
}
impl Observed {
    pub fn verified(&self) -> bool {
        self.tcp_ok && self.ip_ok != Some(false)
    }
    pub fn verify(ip: &[u8]) -> Result<Self> {
        let p = Self::inspect(ip)?;
        ensure!(p.verified(), "unverified checksums");
        Ok(p)
    }
    /// For read-only counters. Offload can make a host copy unverifiable.
    /// Never deliver such a copy to a session.
    pub fn inspect(ip: &[u8]) -> Result<Self> {
        ensure!((40..=65_575).contains(&ip.len()));
        let (tcp, src, dst, ip_ok, addr_sum) = match ip[0] >> 4 {
            4 => {
                ensure!(
                    ip[0] == 0x45
                        && be16(&ip[2..]) as usize == ip.len()
                        && ip[9] == 6
                        && be16(&ip[6..]) & 0xbfff == 0
                        && ip[8] != 0,
                    "IPv4 length, fragment or protocol"
                );
                let addr = |i| IpAddr::V4(Ipv4Addr::from(be32(&ip[i..])));
                (
                    &ip[20..],
                    addr(12),
                    addr(16),
                    Some(valid(words(&ip[..20]))),
                    words(&ip[12..20]),
                )
            }
            6 => {
                ensure!(
                    ip.len() >= 60
                        && be16(&ip[4..]) as usize == ip.len() - 40
                        && ip[6] == 6
                        && ip[7] != 0,
                    "IPv6 length or next header"
                );
                let addr = |i: usize| {
                    IpAddr::V6(Ipv6Addr::from(
                        <[u8; 16]>::try_from(&ip[i..i + 16]).unwrap(),
                    ))
                };
                (&ip[40..], addr(8), addr(24), None, words(&ip[8..40]))
            }
            _ => bail!("version"),
        };
        let off = usize::from(tcp[12] >> 4) * 4;
        let flags = tcp[13];
        ensure!(
            (20..=tcp.len()).contains(&off) && tcp[12] & 0x0e == 0,
            "TCP offset"
        );
        ensure!(be16(tcp) != 0 && be16(&tcp[2..]) != 0, "port zero");
        ensure!(
            (flags & (FIN | SYN | RST)).count_ones() <= 1,
            "contradictory flags"
        );
        Ok(Self {
            src: SocketAddr::new(src, be16(tcp)),
            dst: SocketAddr::new(dst, be16(&tcp[2..])),
            seq: be32(&tcp[4..]),
            ack: be32(&tcp[8..]),
            flags,
            payload: tcp.len() - off,
            ip_ok,
            tcp_ok: valid(addr_sum + 6 + tcp.len() as u32 + words(tcp)),
            options: options(&tcp[20..off], flags & SYN != 0)?,
        })
    }
}

/// Conservative, ordered fixture for one ordinary TCP connection. It is a
/// trace oracle only: gaps, simultaneous open and arbitrary packet reordering
/// are inconclusive rather than accepted as cumulative delivery.
#[derive(Debug, PartialEq, Eq, Clone, Copy, Default)]
pub enum Stage {
    #[default]
    Empty,
    Syn,
    Reply,
    Established,
    Closing,
    Closed,
    Reset,
}
#[derive(Default, Clone, Copy)]
pub struct Tracking {
    stage: Stage,
    pair: Option<[SocketAddr; 2]>,
    next: [u32; 2],
    fin: [bool; 2],
    last_fin: usize,
}
impl Tracking {
    pub fn stage(&self) -> Stage {
        self.stage
    }
    pub fn observe(&mut self, p: Observed) -> Result<()> {
        let mut candidate = *self;
        candidate.transition(p)?;
        *self = candidate;
        Ok(())
    }
    fn transition(&mut self, p: Observed) -> Result<()> {
        use Stage::*;
        ensure!(p.src != p.dst && !matches!(self.stage, Closed | Reset));
        let syn = p.flags & SYN != 0;
        let ack = p.flags & ACK != 0;
        let fin = p.flags & FIN != 0;
        let reset = p.flags & RST != 0;
        if self.stage == Empty {
            ensure!(syn && !ack && !fin && !reset && p.payload == 0);
            self.pair = Some([p.src, p.dst]);
            self.next[0] = p.seq.wrapping_add(1);
            self.stage = Syn;
            return Ok(());
        }
        let pair = self.pair.unwrap();
        let i = usize::from(p.src != pair[0]);
        ensure!(pair[i] == p.src && pair[1 - i] == p.dst, "wrong tuple");
        if reset {
            ensure!(
                self.stage != Syn && p.seq == self.next[i] && !syn && !fin,
                "invalid reset"
            );
            self.stage = Reset;
            return Ok(());
        }
        ensure!(
            ack && p.ack == self.next[1 - i],
            "gap or unobserved cumulative ack"
        );
        if self.stage == Syn {
            ensure!(i == 1 && syn && p.payload == 0);
            self.next[i] = p.seq.wrapping_add(1);
            self.stage = Reply;
            return Ok(());
        }
        ensure!(!syn && p.seq == self.next[i], "non-contiguous trace");
        if self.stage == Reply {
            ensure!(i == 0);
            self.stage = Established;
        }
        ensure!(!self.fin[i] || (!fin && p.payload == 0), "data after FIN");
        self.next[i] = p
            .seq
            .wrapping_add(p.payload as u32)
            .wrapping_add(u32::from(fin));
        if fin {
            self.fin[i] = true;
            self.last_fin = i;
            self.stage = Closing;
        } else if self.fin == [true; 2] && i != self.last_fin {
            self.stage = Closed;
        }
        Ok(())
    }
}

/// Offline single-vantage conntrack fixture, keyed by unordered endpoint pair
/// (TCP is implicit). No address rewriting, kernel table or network access.
/// Rejects unverified/ambiguous samples without refreshing the entry. A
/// closed tuple remains reserved for the caller-specified retention time.
pub struct TraceTable {
    entries: std::collections::BTreeMap<[SocketAddr; 2], (Tracking, u64)>,
    last: u64,
    capacity: usize,
    idle_us: u64,
    retired_us: u64,
}
impl TraceTable {
    pub fn new(capacity: usize, idle_us: u64, retired_us: u64) -> Result<Self> {
        ensure!(capacity > 0 && idle_us > 0 && retired_us > 0);
        Ok(Self {
            entries: Default::default(),
            last: 0,
            capacity,
            idle_us,
            retired_us,
        })
    }
    pub fn advance(&mut self, now: u64) -> Result<usize> {
        ensure!(now >= self.last, "clock rolled back");
        self.last = now;
        self.entries.retain(|_, v| v.1 > now);
        Ok(self.entries.len())
    }
    pub fn inspect(&mut self, now: u64, bytes: &[u8]) -> Result<Stage> {
        self.observe(now, Observed::verify(bytes)?)
    }
    fn observe(&mut self, now: u64, p: Observed) -> Result<Stage> {
        ensure!(p.verified() && p.src.is_ipv4() == p.dst.is_ipv4());
        self.advance(now)?;
        let mut tuple = [p.src, p.dst];
        tuple.sort_unstable();
        let mut trace = match self.entries.get(&tuple) {
            Some(e) => e.0,
            None => {
                ensure!(self.entries.len() < self.capacity, "trace table full");
                Tracking::default()
            }
        };
        trace.observe(p)?;
        let stage = trace.stage();
        let age = if matches!(stage, Stage::Closed | Stage::Reset) {
            self.retired_us
        } else {
            self.idle_us
        };
        let expires = now
            .checked_add(age)
            .ok_or_else(|| anyhow::anyhow!("deadline overflow"))?;
        self.entries.insert(tuple, (trace, expires));
        Ok(stage)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const V4: &str =
        "45000028000140004006b6cbc0000201c0000202c00001bb12345678000000005002faf006860000";
    const V6: &str = "600000000017064020010db800000000000000000000000120010db8000000000000000000000002c00001bb1234567987654321501810004b630000010203";
    const OPT: &str = "4500003c000140004006b6b7c0000201c0000202c00001bb1234567800000000a002faf0f3e70000020405b40402080a0000aabb0000000001030307";
    #[test]
    fn verified_pseudo_headers_odd_data_options_and_truncation() -> Result<()> {
        for record in [V4, V6, OPT] {
            let mut b = hex::decode(record)?;
            let p = Observed::verify(&b)?;
            if record == V6 {
                assert_eq!((p.ip_ok, p.payload), (None, 3));
            }
            if record == OPT {
                assert_eq!(
                    p.options,
                    Options {
                        mss: Some(1460),
                        scale: Some(7),
                        timestamps: Some((0xaabb, 0))
                    }
                );
            }
            for n in 0..b.len() {
                assert!(Observed::verify(&b[..n]).is_err());
            }
            let addr = if record == V6 { 8 } else { 12 };
            for i in addr..b.len() {
                b[i] ^= 0x40;
                assert!(Observed::verify(&b).is_err(), "{record} offset {i}");
                b[i] ^= 0x40;
            }
        }
        Ok(())
    }
    #[test]
    fn rejects_fragments_bad_offsets_options_and_contradictory_flags() -> Result<()> {
        for (i, x) in [
            (6, 0x20),
            (7, 1),
            (32, 0x40),
            (33, 3),
            (41, 0),
            (41, 3),
            (59, 15),
        ] {
            let mut b = hex::decode(OPT)?;
            b[i] = x;
            assert!(Observed::inspect(&b).is_err(), "{i}");
        }
        let mut b = hex::decode(V6)?;
        b[6] = 44;
        assert!(Observed::inspect(&b).is_err());
        b[6] = 6;
        b[56..58].fill(0);
        assert!(!Observed::inspect(&b)?.verified());
        Ok(())
    }
    #[test]
    fn conntrack_pair_expiry_capacity_and_closed_tuple_quarantine() -> Result<()> {
        let bytes = hex::decode(V4)?;
        let syn = Observed::verify(&bytes)?;
        let mut table = TraceTable::new(1, 100, 20)?;
        assert!(table.inspect(0, &hex::decode(V6)?).is_err());
        assert_eq!(table.advance(0)?, 0);
        assert_eq!(table.inspect(1, &bytes)?, Stage::Syn);
        let reply = Observed {
            src: syn.dst,
            dst: syn.src,
            seq: 100,
            ack: syn.seq + 1,
            flags: SYN | ACK,
            ..syn
        };
        assert_eq!(table.observe(2, reply)?, Stage::Reply);
        let ack = Observed {
            seq: syn.seq + 1,
            ack: 101,
            flags: ACK,
            ..syn
        };
        assert_eq!(table.observe(3, ack)?, Stage::Established);
        let mut other = syn;
        other.src.set_port(55555);
        assert!(table.observe(4, other).is_err());
        assert!(table.observe(5, Observed { ack: 102, ..ack }).is_err());
        assert!(
            table
                .observe(
                    6,
                    Observed {
                        tcp_ok: false,
                        ..ack
                    }
                )
                .is_err()
        );
        assert!(
            table
                .observe(
                    7,
                    Observed {
                        seq: ack.seq + 1,
                        ..ack
                    }
                )
                .is_err()
        );
        assert!(table.advance(2).is_err());
        assert_eq!(table.advance(102)?, 1);
        assert_eq!(table.advance(103)?, 0);
        assert!(table.observe(103, ack).is_err());
        table.observe(104, syn)?;
        table.observe(105, reply)?;
        table.observe(106, ack)?;
        assert_eq!(
            table.observe(107, Observed { flags: RST, ..ack })?,
            Stage::Reset
        );
        assert!(table.observe(126, syn).is_err());
        assert_eq!(table.observe(127, other)?, Stage::Syn);
        assert!(table.observe(128, reply).is_err());
        assert_eq!(table.advance(227)?, 0);
        Ok(())
    }
    #[test]
    fn passive_ordered_trace_detects_hole_invalid_reset_and_tuple_change() -> Result<()> {
        let syn = Observed::verify(&hex::decode(V4)?)?;
        let mut a = Tracking::default();
        a.observe(syn)?;
        let server = Observed {
            src: syn.dst,
            dst: syn.src,
            flags: SYN | ACK,
            seq: u32::MAX,
            ack: syn.seq + 1,
            ..syn
        };
        assert!(a.observe(Observed { ack: 0, ..server }).is_err());
        assert_eq!(a.stage(), Stage::Syn);
        a.observe(server)?;
        let ready = Observed {
            flags: ACK,
            seq: syn.seq + 1,
            ack: 0,
            ..syn
        };
        a.observe(ready)?;
        assert_eq!(a.stage(), Stage::Established);
        assert!(
            a.observe(Observed {
                seq: ready.seq + 1,
                flags: RST,
                ..ready
            })
            .is_err()
        );
        assert!(
            a.observe(Observed {
                dst: ready.src,
                ..ready
            })
            .is_err()
        );
        let mut aborted = a;
        aborted.observe(Observed {
            flags: RST,
            ..ready
        })?;
        assert_eq!(aborted.stage(), Stage::Reset);
        let data = Observed {
            payload: 128,
            ..ready
        };
        a.observe(data)?;
        let reply = Observed {
            seq: 0,
            flags: ACK,
            ack: data.seq + 128,
            ..server
        };
        assert!(
            a.observe(Observed {
                ack: reply.ack + 1,
                ..reply
            })
            .is_err()
        );
        a.observe(reply)?;
        a.observe(Observed {
            seq: reply.ack,
            flags: ACK | FIN,
            ..ready
        })?;
        assert!(
            a.observe(Observed {
                seq: reply.ack + 1,
                ..data
            })
            .is_err()
        );
        a.observe(Observed {
            ack: reply.ack + 1,
            flags: ACK | FIN,
            ..reply
        })?;
        a.observe(Observed {
            seq: 1,
            ack: reply.ack + 1,
            ..reply
        })?;
        assert_eq!(a.stage(), Stage::Closing);
        a.observe(Observed {
            seq: reply.ack + 1,
            ack: 1,
            ..ready
        })?;
        assert_eq!(a.stage(), Stage::Closed);
        assert!(a.observe(syn).is_err());
        Ok(())
    }
}
