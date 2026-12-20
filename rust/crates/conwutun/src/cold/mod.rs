//! The NAT table maps opaque slot identifiers, never routable targets.
//! A kernel trial can only connect the two ends of our own loopback fixture.
use crate::{
    budget::{Feedback, Ledger, Pressure, Scope, Signals, Slots, Topology},
    hash,
    wire::Profile,
};
use anyhow::{Context, Result, ensure};
use rand::{Rng, SeedableRng, rngs::StdRng, seq::SliceRandom};
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fs::OpenOptions,
    io::Write,
    path::Path,
};
mod sockets;

const SPACE: u32 = 64512;
const CONNECT: u32 = 1900;
const PHASE: u32 = 7000;
const RESERVE: u32 = 1000;
const TOTAL: u32 = 45000;
const SUBS: u8 = 2;
const PARENTS: u8 = 3;
const RETRY: u32 = 1000;
pub(crate) fn limits(tier: &str) -> Value {
    if tier == "tcp-1d-model" {
        json!({"kind":"owned-loopback-only","subrounds":SUBS,"phaseMs":PHASE,"connectMs":CONNECT,
             "reserveMs":RESERVE,"parents":PARENTS,"retryMs":RETRY,"absoluteMs":TOTAL,
             "openLeadMs":0,"bindAttempts":4,"source":"same","ttl":"system"})
    } else {
        Value::Null
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
enum Shape {
    V6Wall,
    EimEim,
    EimEdm,
    Pressure,
}
const SHAPES: [Shape; 4] = [Shape::V6Wall, Shape::EimEim, Shape::EimEdm, Shape::Pressure];
impl Shape {
    fn asymmetric(self) -> bool {
        matches!(self, Self::EimEdm | Self::Pressure)
    }
    fn quota(self, pressure: Pressure) -> Result<Slots> {
        Scope {
            topology: if self.asymmetric() {
                Topology::Asymmetric
            } else {
                Topology::Light
            },
            pressure,
            observation: hash(&[b"simulated-tcp-observation"]),
        }
        .slots(Profile::TF)
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Random,
    Guided,
    Never,
}
#[derive(Default, Debug, Serialize)]
struct Batch {
    opened: usize,
    reused: usize,
    sent: usize,
    rejected_repeat: usize,
    pending_peak: usize,
    cancelled: usize,
    timed_out: usize,
    hit_ms: Option<u32>,
    duration_ms: u32,
    #[serde(skip)]
    commands: Vec<Command>,
}
#[derive(Clone, Copy, Debug)]
enum Command {
    Open(u32),
    Submit(u32, Option<usize>),
    Hit(u32, usize),
}
impl Command {
    fn at(self) -> u32 {
        match self {
            Self::Open(t) | Self::Submit(t, _) | Self::Hit(t, _) => t,
        }
    }
}
struct Parent {
    ledger: Ledger,
    targets: BTreeSet<u32>,
    mapping: BTreeMap<u32, usize>,
    // The sampling domains are independent. Repeated local slots on the
    // same endpoint retain a mapping. A new parent has a new mapping.
    a: StdRng,
    b: StdRng,
    index: u8,
    slots: Slots,
    outcome: Outcome,
}
impl Parent {
    fn new(seed: u64, slots: Slots, outcome: Outcome) -> Self {
        Self {
            ledger: Ledger::default(),
            targets: BTreeSet::new(),
            mapping: BTreeMap::new(),
            a: StdRng::seed_from_u64(seed ^ 0x44132f7b),
            b: StdRng::seed_from_u64(seed ^ 0x8ac11204),
            index: 0,
            slots,
            outcome,
        }
    }
    fn targets(&mut self) -> Result<(Vec<u32>, usize)> {
        let n = self.slots.second as usize;
        // Two shuffled strata draws per ordinal to fill holes. The prefix
        // deliberately re-proposes the last round to exercise the shared set.
        let mut candidates = self.targets.iter().copied().collect::<Vec<_>>();
        let width = SPACE / n as u32;
        for _ in 0..4 {
            let mut lane = (0..n as u32)
                .map(|j| j * width + self.a.gen_range(0..width))
                .collect::<Vec<_>>();
            lane.shuffle(&mut self.a);
            candidates.extend(lane)
        }
        let q = self.ledger.subround(
            n as u16,
            &(0..n as u32).collect::<Vec<_>>(),
            &candidates,
            &BTreeSet::new(),
        );
        ensure!(q.exhausted == 0 && q.accepted.len() == n);
        let dst = q.accepted.iter().map(|p| p.1).collect::<Vec<_>>();
        for target in &dst {
            ensure!(self.targets.insert(*target), "duplicate target")
        }
        Ok((dst, q.duplicate))
    }
    fn batch(&mut self, limit: u32) -> Result<Batch> {
        ensure!(limit > 0 && limit <= PHASE, "window");
        ensure!(self.index < SUBS && self.slots.second == 192);
        let q = self.slots;
        let (dst, duplicate) = self.targets()?;
        let step = u32::from(q.interval_ms);
        let capacity = usize::from(q.pending.context("pending")?);
        let mut stats = Batch {
            rejected_repeat: duplicate,
            ..Default::default()
        };
        // Unconditional random samples are never forced to have a winner.
        if self.outcome == Outcome::Random && self.mapping.is_empty() {
            while self.mapping.len() < q.first as usize {
                let ord = self.mapping.len();
                self.mapping
                    .entry(self.b.gen_range(0..SPACE))
                    .or_insert(ord);
            }
        }
        let mut inflight = VecDeque::<u32>::new();
        let mut t = 0;
        let mut winner = None;
        for (ordinal, target) in dst.iter().enumerate() {
            if inflight.len() == capacity {
                t = t.max(*inflight.front().unwrap())
            }
            if t >= limit || winner.is_some_and(|(hit, _)| t >= hit) {
                break;
            }
            while inflight.front().is_some_and(|&at| at <= t) {
                inflight.pop_front();
                stats.timed_out += 1
            }
            let slot = match self.outcome {
                Outcome::Random => self.mapping.get(target).copied(),
                Outcome::Guided if self.index == 1 && ordinal == 36 => Some(9),
                _ => None,
            };
            let valid = slot.filter(|i| *i as u32 * step <= t + 1000);
            let mut instant = None;
            if let Some(i) = valid {
                let hit = t + if i as u32 * step <= t { 0 } else { 1000 };
                if hit < limit && winner.is_none_or(|(last, _)| hit < last) {
                    winner = Some((hit, i));
                    if t == hit {
                        instant = Some(i);
                    }
                }
            }
            stats.commands.push(Command::Submit(t, instant));
            inflight.push_back(t + CONNECT);
            stats.pending_peak = stats.pending_peak.max(inflight.len());
            stats.sent += 1;
            t += step;
        }
        stats.hit_ms = winner.map(|(t, _)| t);
        stats.duration_ms = stats
            .hit_ms
            .unwrap_or_else(|| inflight.back().copied().unwrap_or(0).min(limit));
        let opened = usize::min(q.first as usize, (stats.duration_ms / step + 1) as usize);
        for n in 0..opened {
            stats.commands.push(Command::Open(n as u32 * step))
        }
        if let Some((hit, i)) = winner
            && !stats
                .commands
                .iter()
                .any(|v| matches!(v,Command::Submit(t,Some(_)) if *t==hit))
        {
            stats.commands.push(Command::Hit(hit, i));
        }
        stats
            .commands
            .sort_by_key(|c| (c.at(), !matches!(c, Command::Open(_))));
        stats.opened = opened;
        if self.index != 0 {
            stats.reused = opened
        }
        stats.timed_out += inflight
            .iter()
            .filter(|&&at| at <= stats.duration_ms)
            .count();
        stats.cancelled = stats.sent - stats.timed_out - usize::from(winner.is_some());
        ensure!(stats.pending_peak <= capacity && stats.sent <= q.second as usize);
        self.index += 1;
        Ok(stats)
    }
}

#[derive(Default, Serialize)]
struct Snapshot {
    parents: u8,
    phases: u8,
    elapsed_ms: u32,
    first_ip: bool,
    opened: usize,
    reused: usize,
    sent: usize,
    rejected_repeat: usize,
    peak: usize,
    expired: usize,
    cancelled: usize,
}

fn replay(shape: Shape, cold: usize, seed: u64, outcome: Outcome) -> Result<Snapshot> {
    let mut r = Snapshot {
        elapsed_ms: 150,
        ..Default::default()
    };
    let mut fb = Feedback::default();
    if shape == Shape::Pressure {
        fb.observe(
            0,
            Signals {
                addr_in_use: 4,
                ..Default::default()
            },
        );
    }
    // A 60ms RTT fixture with 150ms startup. Each distinct offer and the
    // subsequent arm allowance cost 600ms. Four RTTs for final admission.
    for p in 0..PARENTS {
        let q = shape.quota(fb.at(u64::from(r.elapsed_ms) * 1000))?;
        let mut parent = Parent::new(
            seed ^ ((p as u64 + 1) << 32) ^ ((cold as u64) << 48),
            q,
            outcome,
        );
        r.parents += 1;
        for _ in 0..if shape.asymmetric() { SUBS } else { 1 } {
            if r.elapsed_ms + 600 + RESERVE >= TOTAL {
                r.elapsed_ms = TOTAL;
                return Ok(r);
            }
            r.phases += 1;
            r.elapsed_ms += 600;
            let (hit, dt) = if shape.asymmetric() {
                let s = parent.batch(PHASE.min(TOTAL - r.elapsed_ms - RESERVE))?;
                r.opened += s.opened;
                r.sent += s.sent;
                r.reused += s.reused;
                r.rejected_repeat += s.rejected_repeat;
                r.expired += s.timed_out;
                r.cancelled += s.cancelled;
                r.peak = r.peak.max(s.pending_peak);
                (s.hit_ms.is_some(), s.duration_ms)
            } else {
                // The two direct candidates consent before either is admitted.
                r.sent += 1;
                r.opened += 1;
                r.peak = 1;
                (outcome != Outcome::Never, 60)
            };
            r.elapsed_ms += dt;
            if r.elapsed_ms + RESERVE > TOTAL {
                r.elapsed_ms = TOTAL;
                return Ok(r);
            }
            if hit {
                r.elapsed_ms += 240;
                r.first_ip = true;
                return Ok(r);
            }
        }
        if p + 1 < PARENTS {
            r.elapsed_ms += RETRY;
        }
    }
    r.elapsed_ms = TOTAL;
    Ok(r)
}

pub fn run(mode: &str, out: &Path) -> Result<()> {
    ensure!(!out.exists(), "new output required");
    let rows = match mode {
        "model" => {
            let mut a = Vec::new();
            for shape in SHAPES {
                for cold in 0..=1 {
                    for seed in 163000u64..163128 {
                        let r = replay(shape, cold, seed, Outcome::Random)?;
                        a.push(json!({"shape":shape,"cold":cold,"seed":seed,"result":r}))
                    }
                }
            }
            json!({"kind":"clock-model-only","samples":a})
        }
        "sockets" => sockets::panel()?,
        _ => anyhow::bail!("cold model|sockets NEW_JSON"),
    };
    let mut f = OpenOptions::new().create_new(true).write(true).open(out)?;
    serde_json::to_writer(&mut f, &rows)?;
    writeln!(f)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn two_batches_share_target_ledger_and_preserve_quota() -> Result<()> {
        for p in [Pressure::Normal, Pressure::Busy] {
            let q = Shape::EimEdm.quota(p)?;
            let mut f = Parent::new(7, q, Outcome::Never);
            let a = f.batch(PHASE)?;
            let b = f.batch(PHASE)?;
            assert_eq!(
                (a.opened, b.reused, f.targets.len()),
                (q.first as usize, q.first as usize, 384)
            );
            assert!(b.rejected_repeat >= 192 && b.pending_peak == q.pending.unwrap() as usize);
            assert!(b.duration_ms <= PHASE && b.timed_out + b.cancelled == b.sent);
            assert!(f.batch(PHASE).is_err());
        }
        Ok(())
    }
    #[test]
    fn release_at_parent_deadline_even_if_connect_is_pending() -> Result<()> {
        let q = Shape::Pressure.quota(Pressure::Busy)?;
        let mut p = Parent::new(1, q, Outcome::Never);
        let v = p.batch(5520)?;
        assert_eq!(v.duration_ms, 5520);
        assert!(v.cancelled > 0 && v.timed_out + v.cancelled == v.sent);
        assert!(p.batch(0).is_err());
        Ok(())
    }
    #[test]
    fn additional_parent_requires_budget_and_no_silent_success() -> Result<()> {
        for s in SHAPES {
            let r = replay(s, 1, 9, Outcome::Never)?;
            assert!(!r.first_ip && r.elapsed_ms == TOTAL && r.parents == 3);
            let r = replay(s, 0, 9, Outcome::Guided)?;
            assert!(r.first_ip && r.phases == if s.asymmetric() { 2 } else { 1 });
        }
        Ok(())
    }
}
