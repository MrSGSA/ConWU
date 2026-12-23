//! Membership-bound in-memory handshakes and authenticated record codecs.
//! The loopback runner transfers the resulting encrypted records over OS TCP.
use crate::{Digest, Id, hash, plan::*, random_id, wire::*};
use anyhow::{Context, Result, ensure};
mod admission;
pub(crate) mod network;
pub use network::PeerKeys;
mod noise;
pub use noise::{Keys as MemberKeys, MemberExchange};
pub use admission::PathEvidence;
mod tls;

pub const BUFFER: usize = 2048;
pub enum Credentials {
    Noise([noise::Keys; 2]),
    Tls(Box<tls::Keys>),
}
impl Credentials {
    pub fn generate(p: Profile) -> Result<Self> {
        Ok(if p == Profile::TS {
            Self::Tls(Box::new(tls::Keys::generate()?))
        } else {
            Self::Noise([noise::Keys::generate()?, noise::Keys::generate()?])
        })
    }
    pub fn pins(&self) -> [Digest; 2] {
        match self {
            Self::Noise(keys) => keys.each_ref().map(noise::Keys::public),
            Self::Tls(keys) => keys.pins(),
        }
    }
    pub fn connect(&self, n: &Negotiation, now: u64) -> Result<Pair> {
        let v = n.active(now)?;
        ensure!(self.pins() == v.credentials(), "signed credential mismatch");
        let mut pair = match self {
            Self::Noise(keys) => noise::handshake(keys, v),
            Self::Tls(keys) => {
                ensure!(v.profile() == Profile::TS);
                tls::handshake(keys, v)
            }
        }?;
        pair.ready.at_us = now;
        Ok(pair)
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ready {
    pub(crate) pid: Id,
    pub(crate) ctx: ContextId,
    pub(crate) profile: Profile,
    pub(crate) h: Digest,
    pub(crate) directory: Digest,
    pub(crate) version: u32,
    pub(crate) at_us: u64,
    pub(crate) end_us: u64,
}
impl Ready {
    pub fn ready_at(self) -> u64 {
        self.at_us
    }
    pub fn pid(self) -> Id {
        self.pid
    }
    pub fn context(self) -> ContextId {
        self.ctx
    }
    pub fn digest(self) -> Digest {
        self.h
    }
    pub fn profile(self) -> Profile {
        self.profile
    }
    pub fn version(self) -> u32 {
        self.version
    }
}
pub struct Pair {
    pub ends: [Channel; 2],
    pub ready: Ready,
    pub(crate) permit: Permit,
    pub(crate) binding: Digest,
}
impl Pair {
    pub fn lab(profile: Profile) -> Result<Self> {
        Self::at(profile, ContextId::fresh(), &Members::generate())
    }
    pub fn at(profile: Profile, ctx: ContextId, m: &Members) -> Result<Self> {
        let mut a = Negotiation::new(
            m.directory(ctx),
            ctx,
            [Policy::only(profile); 2],
            60_000_000,
        );
        let c = Credentials::generate(profile)?;
        a.accept(&m.sign(a.propose(c.pins(), 0)?)?, 0)?;
        c.connect(&a, 0)
    }
    fn new(v: &Verified, pid: Id, i: Channel, r: Channel) -> Self {
        Self {
            ends: [i, r],
            permit: v.permit.clone(),
            binding: v.h(),
            ready: Ready {
                pid,
                ctx: v.context(),
                profile: v.profile(),
                h: v.h(),
                directory: v.directory,
                version: v.plan().version(),
                at_us: v.plan().start_us,
                end_us: v.plan().end_us,
            },
        }
    }
    pub fn exchange(
        &mut self,
        from: usize,
        p: Packet<'_>,
        mut check: impl FnMut(&[u8]) -> Result<()>,
    ) -> Result<()> {
        ensure!(from < 2);
        let mut wire = [0; BUFFER];
        let n = self.ends[from].seal(p, &mut wire)?;
        let mut seen = false;
        self.ends[1 - from].receive(&wire[..n], |q| {
            ensure!(
                q.kind == p.kind && q.seq == p.seq && !seen,
                "handshake order"
            );
            seen = true;
            check(q.body)
        })?;
        ensure!(seen, "missing message");
        Ok(())
    }
    fn prove(&mut self, echo: Id, expected: Id, seq: u32) -> Result<()> {
        self.exchange(0, Packet::system(Kind::Echo, seq, &echo), |b| {
            ensure!(b == expected, "challenge");
            Ok(())
        })?;
        let pid = self.ready.pid;
        self.exchange(1, Packet::system(Kind::Ready, seq, &pid), |b| {
            ensure!(b == pid, "ready pid");
            Ok(())
        })
    }
}
enum Backend {
    Noise(Box<noise::Codec>),
    Tls(Box<rustls::Connection>),
}
pub struct Channel {
    udp: bool,
    profile: Profile,
    backend: Backend,
    frames: Option<Box<Frames>>,
    failed: bool,
    write_closed: bool,
    read_closed: bool,
    started: u64,
    tx: u32,
    rx: u32,
    gate: tls::Envelope,
}
impl Channel {
    pub fn profile(&self) -> Profile {
        self.profile
    }
    fn new(profile: Profile, backend: Backend, started: u64) -> Result<Self> {
        Ok(Self {
            udp: false,
            profile,
            backend,
            frames: if profile.datagram() {
                None
            } else {
                Some(Box::new(Frames::new(profile)?))
            },
            failed: false,
            write_closed: false,
            read_closed: false,
            started,
            tx: 0,
            rx: 0,
            gate: tls::Envelope::default(),
        })
    }
    pub fn outer_bytes(&self, v6: bool) -> usize {
        if self.udp {
            if v6 { 48 } else { 28 }
        } else {
            self.profile.outer_cost(v6)
        }
    }
    /// The carrier overhead is local to this path; legacy fixtures keep
    /// their old budget. UDP never silently falls back to IP fragmentation.
    pub fn set_udp_budget(&mut self, pmtu: usize, v6: bool) -> Result<usize> {
        ensure!(self.profile.datagram(), "UDP requires D");
        self.udp = true;
        self.apply_budget(pmtu, v6)
    }
    pub fn set_budget(&mut self, pmtu: usize, v6: bool) -> Result<usize> {
        self.udp = false;
        self.apply_budget(pmtu, v6)
    }
    fn apply_budget(&mut self, pmtu: usize, v6: bool) -> Result<usize> {
        let cap = MTU.min(pmtu.saturating_sub(self.outer_bytes(v6) + self.profile.ct_cost()));
        if self.profile.datagram()
            && let Backend::Noise(c) = &mut self.backend
        {
            c.cap = cap;
            ensure!(cap >= 80, "incompatible MTU");
        }
        Ok(cap)
    }
    pub fn check_age(&mut self, now: u64) -> Result<bool> {
        let age = now.checked_sub(self.started).context("clock")?;
        self.failed |= age >= 8 * KEY_HOUR_US;
        ensure!(!self.failed, "expired");
        Ok(age >= 6 * KEY_HOUR_US || self.tx.max(self.rx) >= 1 << 30)
    }
    pub fn seal(&mut self, p: Packet<'_>, out: &mut [u8]) -> Result<usize> {
        ensure!(
            !self.failed && !self.write_closed && self.tx < HARD_PN && out.len() >= BUFFER,
            "channel unavailable"
        );
        let n = match &mut self.backend {
            Backend::Noise(c) => c.seal(p, out)?,
            Backend::Tls(end) => {
                self.failed = true;
                if self.tx > 0 && self.tx.is_multiple_of((1 << 23) - 1) {
                    end.refresh_traffic_keys()?;
                }
                let n = tls::seal(end, p, out)?;
                self.failed = false;
                n
            }
        };
        self.tx += 1;
        Ok(n)
    }
    pub fn receive(
        &mut self,
        input: &[u8],
        mut emit: impl FnMut(Packet<'_>) -> Result<()>,
    ) -> Result<()> {
        ensure!(!self.failed && !self.read_closed, "closed stream");
        let mut deliver = |p: Packet<'_>| {
            ensure!(self.rx < HARD_PN, "rx exhausted");
            self.rx += 1;
            emit(p)
        };
        if let Some(frames) = &mut self.frames {
            self.failed = true;
            match &mut self.backend {
                Backend::Noise(c) => frames.feed(input, |b| c.open(b, &mut deliver))?,
                Backend::Tls(end) => {
                    self.gate.check(input)?;
                    tls::feed(end, input, frames, &mut deliver)?;
                    if end.process_new_packets()?.peer_has_closed() {
                        self.gate.close()?;
                    }
                }
            }
            self.failed = false;
        } else if let Backend::Noise(c) = &mut self.backend {
            c.open(input, &mut deliver)?;
        }
        Ok(())
    }
    pub fn close(&mut self, out: &mut [u8]) -> Result<usize> {
        if self.write_closed {
            return Ok(0);
        }
        self.write_closed = true;
        if let Backend::Tls(end) = &mut self.backend {
            end.send_close_notify();
            return tls::flush(end, out);
        }
        Ok(0)
    }
    pub fn finish(&mut self) -> Result<()> {
        ensure!(!self.failed, "poisoned stream");
        if self.read_closed {
            return Ok(());
        }
        self.failed = true;
        if let Some(f) = &self.frames {
            f.finish()?;
        }
        if let Backend::Tls(end) = &mut self.backend {
            self.gate.close()?;
            ensure!(
                end.process_new_packets()?.peer_has_closed(),
                "truncated TLS (no close_notify)"
            );
        }
        self.read_closed = true;
        self.failed = false;
        Ok(())
    }
}
