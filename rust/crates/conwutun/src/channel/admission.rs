//! A deterministic driver for the two locally approved members.
//! Path observations are inputs from a fixture, never network probes.
use super::{Credentials, Pair};
use crate::{
    plan::{Failure, Members, Negotiation, Verified},
    wire::{MTU, Profile},
};
use anyhow::{Result, bail, ensure};

#[derive(Debug, Copy, Clone)]
pub struct PathEvidence {
    pub pmtu: usize,
    pub ipv6: bool,
    /// Largest IPv4 packet required by the application, not just its payload.
    pub required_inner: usize,
    /// A path requiring contiguous delivery cannot admit unreliable datagrams.
    pub requires_byte_stream: bool,
}

impl PathEvidence {
    fn compatible(self, p: Profile) -> Result<Self, Failure> {
        if !(20..=MTU).contains(&self.required_inner) {
            return Err(Failure::Policy);
        }
        if p.datagram() && self.requires_byte_stream {
            return Err(Failure::Incompatible);
        }
        let cap = p.payload_cap(self.pmtu, self.ipv6);
        if (self.ipv6 && self.pmtu < 1280)
            || cap < 80
            || (p.datagram() && cap < self.required_inner)
        {
            return Err(Failure::Mtu);
        }
        Ok(self)
    }
}

impl Pair {
    /// Each observation supplies an absolute completion time on the fixture clock.
    /// Return READY, never an active route. Only the commit transaction activates it.
    pub fn negotiate_lab(
        n: &mut Negotiation,
        members: &Members,
        mut now: u64,
        mut assess: impl FnMut(&Verified) -> (u64, Result<PathEvidence, Failure>),
    ) -> Result<Self> {
        for _ in 0..2 {
            let keys = Credentials::generate(n.selected()?)?;
            let proposal = members.sign(n.propose(keys.pins(), now)?)?;
            let verified = n.accept(&proposal, now)?;
            let (done, evidence) = assess(verified);
            if done < now || !verified.valid_at(done) {
                let _ = n.fail(Failure::Policy, done);
                bail!("invalid path assessment time");
            }
            now = done;
            let evidence = match evidence.and_then(|e| e.compatible(verified.profile())) {
                Ok(path) => path,
                Err(reason) => {
                    n.fail(reason, now)?;
                    continue;
                }
            };
            let mut pair = keys.connect(n, now).inspect_err(|_| {
                let _ = n.fail(Failure::Authentication, now);
            })?;
            for end in &mut pair.ends {
                end.set_budget(evidence.pmtu, evidence.ipv6)?;
            }
            ensure!(n.active(now)?.h() == pair.ready.digest());
            return Ok(pair);
        }
        bail!("fallback budget exhausted")
    }
}
