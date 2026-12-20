//! CT/1 P and path envelopes. No ambient network access.
use anyhow::{Result, bail, ensure};
use serde::Serialize;

pub const MTU: usize = 1280;
pub const P_HEADER: usize = 12;
pub const P_MAX: usize = P_HEADER + MTU;
pub const WIRE_MAX: usize = P_MAX + 16 + 16 + 16;
pub const HARD_PN: u32 = (1 << 31) - 1;
pub const KEY_HOUR_US: u64 = 3_600_000_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[repr(u8)]
pub enum Profile {
    DFast,
    DStealth,
    TF,
    TS,
}
impl Profile {
    pub const ALL: [Self; 4] = [Self::DFast, Self::DStealth, Self::TF, Self::TS];
    pub const fn bit(self) -> u8 {
        1 << (self as u8)
    }
    pub const fn datagram(self) -> bool {
        matches!(self, Self::DFast | Self::DStealth)
    }
    pub const fn ct_cost(self) -> usize {
        match self {
            Self::DFast => 44,
            Self::DStealth => 60,
            _ => 36,
        }
    }
    pub const fn outer_cost(self, v6: bool) -> usize {
        (if v6 { 40 } else { 20 }) + if matches!(self, Self::DFast) { 20 } else { 32 }
    }
    pub fn payload_cap(self, pmtu: usize, v6: bool) -> usize {
        MTU.min(pmtu.saturating_sub(self.outer_cost(v6) + self.ct_cost()))
    }
    pub fn suggested_video(self, pmtu: usize, v6: bool) -> usize {
        (self.payload_cap(pmtu, v6).saturating_sub(76) & !15).min(1120)
    }
    pub(crate) fn magic(self) -> [u8; 2] {
        match self {
            Self::TF => [0xc7, 0x71],
            Self::DFast => [0xc7, 0xd1],
            Self::DStealth => [0xc7, 0xd2],
            Self::TS => unreachable!(),
        }
    }
}
#[derive(Debug, Clone, Copy, Eq, PartialEq, Hash)]
#[repr(u8)]
pub enum Class {
    System,
    Interactive,
    Audio,
    Video,
    Other,
}
impl Class {
    pub const ALL: [Self; 5] = [
        Self::System,
        Self::Interactive,
        Self::Audio,
        Self::Video,
        Self::Other,
    ];
    pub fn deadline(self, born: u64) -> u64 {
        born.saturating_add(match self {
            Self::Audio => 20_000,
            Self::Video => 25_000,
            _ => u64::MAX,
        })
    }
}
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
#[repr(u8)]
pub enum Kind {
    Data = 1,
    Challenge,
    Echo,
    Bind,
    Reply,
    Commit,
    Ack,
    Report,
    Sync,
    Close,
    Done,
    Ready,
}
impl Kind {
    const ALL: [Self; 12] = [
        Self::Data,
        Self::Challenge,
        Self::Echo,
        Self::Bind,
        Self::Reply,
        Self::Commit,
        Self::Ack,
        Self::Report,
        Self::Sync,
        Self::Close,
        Self::Done,
        Self::Ready,
    ];
}
pub fn be16(p: &[u8]) -> u16 {
    u16::from_be_bytes(p[..2].try_into().unwrap())
}
pub fn be32(p: &[u8]) -> u32 {
    u32::from_be_bytes(p[..4].try_into().unwrap())
}
pub fn be64(p: &[u8]) -> u64 {
    u64::from_be_bytes(p[..8].try_into().unwrap())
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct Packet<'a> {
    pub kind: Kind,
    pub class: Class,
    pub flow: u16,
    pub seq: u32,
    pub tick: u32,
    pub body: &'a [u8],
}
impl<'a> Packet<'a> {
    pub fn system(kind: Kind, seq: u32, body: &'a [u8]) -> Self {
        Self {
            kind,
            class: Class::System,
            flow: 0,
            seq,
            tick: 0,
            body,
        }
    }
    pub fn validate(&self) -> Result<()> {
        use Kind::*;
        let b = self.body;
        ensure!(self.seq != u32::MAX, "sequence exhausted");
        if self.kind == Data {
            ensure!(self.class != Class::System && self.flow != 0, "data class");
            ensure!(
                (20..=MTU).contains(&b.len())
                    && b[0] >> 4 == 4
                    && be16(&b[2..]) as usize == b.len(),
                "IP envelope"
            );
            return Ok(());
        }
        ensure!(
            self.class == Class::System && self.flow == 0,
            "control class"
        );
        let n = match self.kind {
            Data => unreachable!(),
            Challenge | Echo | Ready => 16,
            Bind => 80,
            Reply => 64,
            Commit => 41,
            Ack | Done => 25,
            Report => 32,
            Sync => 30,
            Close => 2,
        };
        ensure!(b.len() == n, "control length");
        match self.kind {
            Commit | Ack | Done => ensure!(
                b[8] <= 1 && be64(b) != 0 && b[9..25] != [0; 16],
                "bad commit"
            ),
            Report => {
                let rx = be32(&b[4..]);
                let ot = be32(&b[8..]);
                ensure!(
                    (10_000..=5_000_000).contains(&be32(b))
                        && (ot == u32::MAX || ot <= rx)
                        && be32(&b[28..]) & !3 == 0,
                    "report"
                )
            }
            Sync => ensure!(matches!(&b[24..28], b"PRJ2" | b"PRJ3"), "sync"),
            Close => ensure!(be16(b) <= 5, "close reason"),
            _ => {}
        }
        Ok(())
    }
    pub fn encode(self, out: &mut [u8]) -> Result<usize> {
        self.validate()?;
        let len = P_HEADER + self.body.len();
        ensure!(out.len() >= len, "P buffer");
        out[0] = (self.kind as u8) << 4 | (self.class as u8);
        out[1] = 0;
        out[2..4].copy_from_slice(&self.flow.to_be_bytes());
        out[4..8].copy_from_slice(&self.seq.to_be_bytes());
        out[8..12].copy_from_slice(&self.tick.to_be_bytes());
        out[12..len].copy_from_slice(self.body);
        Ok(len)
    }
    pub fn decode(b: &'a [u8]) -> Result<Self> {
        ensure!(
            (P_HEADER..=P_MAX).contains(&b.len()) && b[1] == 0,
            "P header"
        );
        let k = (b[0] >> 4) as usize;
        let c = (b[0] & 15) as usize;
        ensure!((1..=12).contains(&k) && c < 5, "kind/class");
        let p = Self {
            kind: Kind::ALL[k - 1],
            class: Class::ALL[c],
            flow: be16(&b[2..]),
            seq: be32(&b[4..]),
            tick: be32(&b[8..]),
            body: &b[12..],
        };
        p.validate()?;
        Ok(p)
    }
}

/// Commit this window only after authentication AND semantic checks.
#[derive(Default, Clone, Debug)]
pub struct Window {
    high: Option<u32>,
    seen: [u64; 16],
}
impl Window {
    pub fn accepts(&self, pn: u32) -> bool {
        self.high.is_none_or(|h| {
            pn > h
                || (h - pn < 1024
                    && self.seen[((h - pn) / 64) as usize] & (1 << ((h - pn) % 64)) == 0)
        })
    }
    pub fn mark(&mut self, pn: u32) -> Result<()> {
        ensure!(self.accepts(pn), "duplicate/old");
        if let Some(h) = self.high
            && pn > h
        {
            let delta = (pn - h) as usize;
            if delta >= 1024 {
                self.seen = [0; 16]
            } else {
                let (words, bits) = (delta / 64, delta % 64);
                for i in (0..16).rev() {
                    let mut w = if i >= words {
                        self.seen[i - words] << bits
                    } else {
                        0
                    };
                    if bits > 0 && i > words {
                        w |= self.seen[i - words - 1] >> (64 - bits);
                    }
                    self.seen[i] = w;
                }
            }
        }
        let h = pn.max(self.high.unwrap_or(pn));
        self.high = Some(h);
        self.seen[((h - pn) / 64) as usize] |= 1 << ((h - pn) % 64);
        Ok(())
    }
}

pub fn tls_prefix(p: Packet<'_>, out: &mut [u8]) -> Result<usize> {
    ensure!(out.len() >= 2);
    let len = p.encode(&mut out[2..])?;
    out[..2].copy_from_slice(&(len as u16).to_be_bytes());
    Ok(2 + len)
}

/// Bounded incremental reader. A fatal stream error permanently poisons this reader.
pub struct Frames {
    tls_plain: bool,
    bytes: [u8; WIRE_MAX],
    used: usize,
    failed: bool,
}
impl Frames {
    pub fn new(profile: Profile) -> Result<Self> {
        ensure!(!profile.datagram(), "stream profile required");
        Ok(Self {
            tls_plain: profile == Profile::TS,
            bytes: [0; WIRE_MAX],
            used: 0,
            failed: false,
        })
    }
    pub fn feed(
        &mut self,
        mut input: &[u8],
        mut emit: impl FnMut(&[u8]) -> Result<()>,
    ) -> Result<()> {
        ensure!(!self.failed, "poisoned stream");
        self.failed = true;
        let start = if self.tls_plain { 2 } else { 8 };
        while !input.is_empty() {
            if self.used < start {
                let n = input.len().min(start - self.used);
                self.bytes[self.used..self.used + n].copy_from_slice(&input[..n]);
                self.used += n;
                input = &input[n..];
                if self.used < start {
                    break;
                }
            }
            let n = if self.tls_plain {
                let n = be16(&self.bytes) as usize;
                ensure!((P_HEADER..=P_MAX).contains(&n), "TLS frame length");
                n
            } else {
                ensure!(self.bytes[..2] == Profile::TF.magic(), "TF magic");
                let n = be16(&self.bytes[2..]) as usize;
                ensure!((P_HEADER + 16..=P_MAX + 16).contains(&n), "TF length");
                n
            };
            let take = input.len().min(start + n - self.used);
            self.bytes[self.used..self.used + take].copy_from_slice(&input[..take]);
            self.used += take;
            input = &input[take..];
            if self.used == start + n {
                emit(&self.bytes[if self.tls_plain { 2 } else { 0 }..self.used])?;
                self.used = 0;
            }
        }
        self.failed = false;
        Ok(())
    }
    pub fn finish(&self) -> Result<()> {
        if self.failed || self.used != 0 {
            bail!("truncated or failed stream")
        }
        Ok(())
    }
}
