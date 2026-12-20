//! Profile D physical copies are independent AEAD records with the same logical ID.
//! The surrounding path owns the scheduler clock and the shared pacing credit.
use crate::{
    Id,
    channel::{BUFFER, Channel},
    schedule::{Lease, Pacer, Pool},
    wire::{Class, Packet, Window},
};
use anyhow::{Result, ensure};
use std::collections::{BTreeMap, VecDeque};

const MAX_PENDING: usize = 64;
const RATE_BPS: u64 = 280_000;
const BURST_BYTES: u64 = 1500;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Policy {
    delay: u64,
}
impl Policy {
    pub fn paired(delay_us: u64) -> Result<Self> {
        ensure!((1_000..=2_000).contains(&delay_us), "copy delay");
        Ok(Self { delay: delay_us })
    }
    pub fn due(self, at: u64, class: Class) -> Option<u64> {
        (self.delay > 0 && matches!(class, Class::System | Class::Interactive))
            .then(|| at.saturating_add(self.delay))
    }
}
#[derive(Debug, Default, Clone, Copy, serde::Serialize)]
pub struct Counters {
    pub scheduled: u64,
    pub sent: u64,
    pub wire_bytes: u64,
    pub rate_limited: u64,
    pub stale: u64,
    pub queue_full: u64,
    pub late: u64,
}
/// Extra bytes get a separate budget, in addition to debiting the path pacer.
pub struct CopyBudget {
    at: u64,
    credit: u64,
}
impl Default for CopyBudget {
    fn default() -> Self {
        Self {
            at: 0,
            credit: BURST_BYTES * 8_000_000,
        }
    }
}
impl CopyBudget {
    pub fn permit(&mut self, now: u64, bytes: usize) -> bool {
        if now < self.at || bytes > BURST_BYTES as usize {
            return false;
        }
        let add = (now - self.at).saturating_mul(RATE_BPS);
        self.credit = self.credit.saturating_add(add).min(BURST_BYTES * 8_000_000);
        self.at = now;
        let cost = bytes as u64 * 8_000_000;
        if cost > self.credit {
            return false;
        }
        self.credit -= cost;
        true
    }
}
struct Later {
    due: u64,
    expiry: u64,
    lease: Lease,
}
/// One instance per direction and authenticated path. Destroy it on retirement.
pub struct Repeater {
    path: Id,
    policy: Policy,
    pool: Pool,
    pending: VecDeque<Later>,
    budget: CopyBudget,
    stats: Counters,
}
impl Repeater {
    pub fn new(path: Id, policy: Policy) -> Self {
        Self {
            path,
            policy,
            pool: Pool::new(0, MAX_PENDING),
            pending: VecDeque::with_capacity(MAX_PENDING),
            budget: CopyBudget::default(),
            stats: Counters::default(),
        }
    }
    pub fn counters(&self) -> Counters {
        self.stats
    }
    pub fn due(&self) -> Option<u64> {
        self.pending.front().map(|p| p.due)
    }
    pub fn held(&self) -> usize {
        self.pool.used()
    }
    pub fn cancel(&mut self) {
        self.stats.stale += self.pending.len() as u64;
        self.pending.clear();
    }
    /// Called only after submitting the primary. Misses never delay the primary.
    pub fn submitted(&mut self, now: u64, expires: u64, p: Packet<'_>) -> Result<()> {
        let Some(due) = self.policy.due(now, p.class) else {
            return Ok(());
        };
        if due >= expires {
            self.stats.late += 1;
            return Ok(());
        }
        let mut plain = [0; crate::wire::P_MAX];
        let n = p.encode(&mut plain)?;
        let Some(lease) = self.pool.copy(Class::System, &plain[..n]) else {
            self.stats.queue_full += 1;
            return Ok(());
        };
        self.pending.push_back(Later {
            due,
            expiry: expires.min(due.saturating_add(2_000)),
            lease,
        });
        self.stats.scheduled += 1;
        Ok(())
    }
    /// Optional second transmission never borrows from a blocked primary writer.
    pub fn take_due(
        &mut self,
        now: u64,
        live: Id,
        channel: &mut Channel,
        pacer: &mut Pacer,
        v6: bool,
        out: &mut [u8; BUFFER],
    ) -> Result<Option<usize>> {
        ensure!(channel.profile().datagram(), "D only");
        if live != self.path {
            self.cancel();
            return Ok(None);
        }
        if self.due().is_none_or(|due| due > now) {
            return Ok(None);
        }
        let item = self.pending.pop_front().expect("queued");
        if item.expiry <= now {
            self.stats.late += 1;
            return Ok(None);
        }
        let p = Packet::decode(item.lease.as_ref())?;
        let profile = channel.profile();
        let cost = p.body.len() + profile.ct_cost() + channel.outer_bytes(v6);
        if pacer.wait(now, cost, p.class) != 0 || !self.budget.permit(now, cost) {
            self.stats.rate_limited += 1;
            return Ok(None);
        }
        channel.check_age(now)?;
        let n = channel.seal(p, out)?;
        ensure!(pacer.pay(now, cost, p.class));
        self.stats.sent += 1;
        self.stats.wire_bytes += cost as u64;
        Ok(Some(n))
    }
}
/// Apply *after* authentication and before side effects. Scope this to a receive
/// direction. Ordinary data still goes through PeerSession's IP/flow checks.
#[derive(Default)]
pub struct Gate {
    system: Window,
    other: BTreeMap<u16, Window>,
    duplicate: u64,
}
impl Gate {
    pub fn duplicate(&self) -> u64 {
        self.duplicate
    }
    pub fn first(&mut self, p: Packet<'_>) -> Result<bool> {
        p.validate()?;
        if !matches!(p.class, Class::System | Class::Interactive) {
            return Ok(true);
        }
        self.mark(p.flow, p.seq)
    }
    pub fn mark(&mut self, flow: u16, seq: u32) -> Result<bool> {
        let w = if flow == 0 {
            &mut self.system
        } else {
            ensure!(
                self.other.contains_key(&flow) || self.other.len() < 64,
                "flow quota"
            );
            self.other.entry(flow).or_default()
        };
        if !w.accepts(seq) {
            self.duplicate += 1;
            return Ok(false);
        }
        w.mark(seq)?;
        Ok(true)
    }
}
