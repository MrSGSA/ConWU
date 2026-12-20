//! Abstract identifiers only. No addresses, ports, socket calls or drivers.
use crate::{Digest, wire::Profile};
use anyhow::{Result, ensure};
use serde::Serialize;
use std::collections::BTreeSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Topology {
    Light,
    Asymmetric,
    Unknown,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Pressure {
    Normal,
    Busy,
    Gentle,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Slots {
    pub first: u16,
    pub second: u16,
    pub interval_ms: u8,
    pub pending: Option<u8>,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Scope {
    pub topology: Topology,
    pub pressure: Pressure,
    pub observation: Digest,
}
impl Default for Scope {
    fn default() -> Self {
        Self {
            topology: Topology::Light,
            pressure: Pressure::Normal,
            observation: [0; 32],
        }
    }
}
impl Scope {
    pub fn slots(self, p: Profile) -> Result<Slots> {
        use Pressure::*;
        let (first, second, interval_ms, pending) = match self.topology {
            Topology::Light => (8, 0, 0, Some(2)),
            Topology::Unknown => anyhow::bail!("no authorized candidate evidence"),
            Topology::Asymmetric => {
                ensure!(self.observation != [0; 32], "missing observation");
                match (p.datagram(), self.pressure) {
                    (false, Normal) => (128, 192, 12, Some(96)),
                    (false, _) => (96, 192, 18, Some(72)),
                    (true, Normal) => (256, 384, 3, None),
                    (true, Busy) => (128, 512, 3, None),
                    (true, Gentle) => (96, 384, 8, None),
                }
            }
        };
        Ok(Slots {
            first,
            second,
            interval_ms,
            pending,
        })
    }
}
#[derive(Debug, Default, Clone, Copy)]
pub struct Signals {
    pub no_buffers: u32,
    pub addr_in_use: u32,
    pub resets: u32,
    pub commands: u32,
    pub unanswered: u32,
    pub local_timeout: u32,
}
#[derive(Default)]
pub struct Feedback {
    until: u64,
}
impl Feedback {
    pub fn observe(&mut self, now: u64, s: Signals) {
        if s.no_buffers != 0
            || s.addr_in_use >= 4
            || (s.resets >= 8 && s.resets.saturating_mul(4) >= s.commands)
        {
            self.until = now.saturating_add(60_000_000);
        }
    }
    pub fn at(&self, now: u64) -> Pressure {
        if now < self.until {
            Pressure::Busy
        } else {
            Pressure::Normal
        }
    }
}
#[derive(Default)]
pub struct Ledger {
    previous: Vec<u32>,
    // Spray targets belong to the parent, independent of a replaced local slot.
    seen: BTreeSet<u32>,
}
#[derive(Default, Debug)]
pub struct Count {
    pub accepted: Vec<(u32, u32)>,
    pub duplicate: usize,
    pub conflicts: usize,
    pub exhausted: usize,
    pub reused: usize,
}
impl Ledger {
    /// Exercise local slot reuse and independent target uniqueness with finite ID sets.
    pub fn subround(
        &mut self,
        quota: u16,
        pool: &[u32],
        destinations: &[u32],
        conflicts: &BTreeSet<u32>,
    ) -> Count {
        let mut c = Count::default();
        let mut considered = BTreeSet::new();
        let mut destinations = destinations.iter().copied();
        for &id in self.previous.iter().chain(pool) {
            if c.accepted.len() >= quota as usize {
                break;
            }
            if !considered.insert(id) {
                continue;
            }
            if conflicts.contains(&id) {
                c.conflicts += 1;
                continue;
            }
            let Some(peer) = destinations.find(|&d| {
                if self.seen.contains(&d) {
                    c.duplicate += 1;
                    false
                } else {
                    true
                }
            }) else {
                break;
            };
            self.seen.insert(peer);
            c.accepted.push((id, peer));
            if self.previous.contains(&id) {
                c.reused += 1;
            }
        }
        c.exhausted = quota as usize - c.accepted.len();
        self.previous = c.accepted.iter().map(|item| item.0).collect();
        c
    }
}
