//! Single-writer two-party route commit. All times are monotonic microseconds.
use crate::{
    Digest, Id,
    channel::Ready,
    plan::{ContextId, Directory, Lane},
    wire::{Class, Kind, Packet, be64},
};
use anyhow::{Context, Result, bail, ensure};
use std::collections::VecDeque;

pub const DRAIN_US: u64 = 750_000;
#[derive(Clone, Copy, Eq, PartialEq, Debug)]
pub enum Role {
    I,
    R,
}
#[derive(Clone, Copy, Eq, PartialEq, Debug)]
pub enum State {
    Preparing,
    Active,
    Warming,
    Committing,
    Recovering,
    Closed,
}

#[derive(Clone, Copy, Eq, PartialEq, Debug)]
pub struct Txn {
    pub epoch: u64,
    pub lane: Lane,
    pub pid: Id,
    pub prev: Id,
}
impl Txn {
    pub fn write(self, kind: Kind, b: &mut [u8; 41]) -> Result<usize> {
        ensure!(matches!(kind, Kind::Commit | Kind::Ack | Kind::Done));
        b[..8].copy_from_slice(&self.epoch.to_be_bytes());
        b[8] = self.lane.index() as u8;
        b[9..25].copy_from_slice(&self.pid);
        b[25..41].copy_from_slice(&self.prev);
        Ok(if kind == Kind::Commit { 41 } else { 25 })
    }
    fn read(packet: Packet<'_>, path: Id) -> Result<Self> {
        packet.validate()?;
        ensure!(matches!(packet.kind, Kind::Commit | Kind::Ack | Kind::Done));
        let b = packet.body;
        let pid = b[9..25].try_into()?;
        ensure!(path == pid, "wrong confirmation path");
        Ok(Self {
            epoch: be64(b),
            pid,
            lane: if b[8] == 0 { Lane::L0 } else { Lane::L1 },
            prev: if packet.kind == Kind::Commit {
                b[25..41].try_into()?
            } else {
                [0; 16]
            },
        })
    }
    fn matches(self, other: Self, kind: Kind) -> bool {
        self.pid == other.pid
            && self.epoch == other.epoch
            && self.lane == other.lane
            && (kind != Kind::Commit || self.prev == other.prev)
    }
}
#[derive(Debug, Clone, Copy)]
struct Pending {
    candidate: Ready,
    txn: Txn,
    until: u64,
    proposed: bool,
}
#[derive(Debug, Clone, Copy)]
struct Old {
    path: Ready,
    until: u64,
}
pub struct Routes {
    permit: Option<crate::plan::Permit>,
    role: Role,
    ctx: ContextId,
    directory: Digest,
    top: u64,
    active: [Option<Ready>; 2],
    old: [Option<Old>; 2],
    pending: Option<Pending>,
    history: VecDeque<Txn>,
    state: State,
    block_l1: bool,
}
impl Routes {
    pub fn new(role: Role, ctx: ContextId, d: &Directory) -> Result<Self> {
        ensure!(
            !d.closed
                && d.network == ctx.network
                && d.revision == ctx.revision
                && d.keys[0] != d.keys[1],
            "directory"
        );
        Ok(Self {
            role,
            permit: None,
            ctx,
            directory: d.binding(),
            top: 0,
            active: [None; 2],
            old: [None; 2],
            pending: None,
            history: VecDeque::with_capacity(4),
            state: State::Preparing,
            block_l1: false,
        })
    }
    pub fn state(&self) -> State {
        self.state
    }
    pub fn highest(&self) -> u64 {
        self.top
    }
    pub fn path(&self, lane: Lane) -> Option<Ready> {
        self.active[lane.index()]
    }
    pub fn outgoing(&self, c: Class) -> Option<Ready> {
        if matches!(self.state, State::Recovering | State::Closed) {
            return None;
        }
        let main = self.active[0]?;
        Some(if c == Class::Video {
            self.active[1].unwrap_or(main)
        } else {
            main
        })
    }
    pub fn accepts(&self, pid: Id, c: Class, now: u64) -> bool {
        if matches!(self.state, State::Recovering | State::Closed) {
            return false;
        }
        let valid = |p: Ready| {
            p.pid == pid && (p.ctx.lane == Lane::L0 || matches!(c, Class::Video | Class::System))
        };
        self.active.into_iter().flatten().any(valid)
            || self
                .old
                .into_iter()
                .flatten()
                .any(|o| o.until > now && valid(o.path))
            || self.pending.is_some_and(|p| {
                self.role == Role::I && p.proposed && now < p.until && valid(p.candidate)
            })
    }
    pub fn update_generation(&mut self, g: [u64; 2]) -> Result<()> {
        ensure!(
            self.state != State::Closed
                && self
                    .ctx
                    .generation
                    .iter()
                    .zip(g)
                    .all(|(prev, next)| next >= *prev)
        );
        if self.ctx.generation != g {
            self.ctx.generation = g;
            if let Some(p) = self.pending {
                self.cancel(p.candidate.h);
            }
        }
        Ok(())
    }
    /// Called after the owner's verified offer/credential/READY transaction.
    pub fn stage(&mut self, pair: &crate::channel::Pair, now: u64, srtt: u64) -> Result<Txn> {
        let p = pair.ready;
        ensure!(pair.binding == p.h && pair.permit.live(), "superseded plan");
        self.stage_verified(p, pair.permit.clone(), now, srtt)
    }
    pub(crate) fn stage_verified(
        &mut self,
        p: Ready,
        permit: crate::plan::Permit,
        now: u64,
        srtt: u64,
    ) -> Result<Txn> {
        self.tick(now);
        ensure!(
            self.state != State::Closed && self.pending.is_none(),
            "busy/closed"
        );
        let c = p.ctx;
        ensure!(
            p.directory == self.directory
                && c.instance == self.ctx.instance
                && c.sid == self.ctx.sid
                && c.network == self.ctx.network
                && c.boot == self.ctx.boot
                && c.cid == self.ctx.cid
                && c.revision == self.ctx.revision
                && c.generation == self.ctx.generation,
            "stale identity"
        );
        ensure!(
            c.epoch > self.top && p.at_us <= now && p.end_us > now && p.pid != [0; 16],
            "stale epoch"
        );
        if c.lane == Lane::L1 {
            let l0 = self.active[0].context("no L0")?;
            ensure!(
                !self.block_l1
                    && self.state == State::Active
                    && !p.profile.datagram()
                    && l0.profile == p.profile
                    && l0.ctx.generation == c.generation,
                "L1 isolation"
            );
        }
        let txn = Txn {
            epoch: c.epoch,
            lane: c.lane,
            pid: p.pid,
            prev: self.path(c.lane).map_or([0; 16], Ready::pid),
        };
        self.permit = Some(permit);
        self.pending = Some(Pending {
            candidate: p,
            txn,
            until: p
                .end_us
                .min(now.saturating_add(2_000_000.max(srtt.saturating_mul(6)))),
            proposed: false,
        });
        self.state = State::Warming;
        Ok(txn)
    }
    pub fn propose(&mut self, now: u64) -> Result<Txn> {
        self.tick(now);
        ensure!(self.role == Role::I);
        let p = self.pending.as_mut().context("not staged")?;
        self.permit.as_ref().context("no plan")?.commit()?;
        p.proposed = true;
        self.state = State::Committing;
        Ok(p.txn)
    }
    fn install(&mut self, p: Pending, now: u64) {
        let lane = p.txn.lane.index();
        for i in lane..2 {
            self.old[i] = self.active[i].take().map(|path| Old {
                path,
                until: if self.role == Role::R {
                    p.until
                } else {
                    now.saturating_add(DRAIN_US)
                },
            });
        }
        self.active[lane] = Some(p.candidate);
        self.top = p.txn.epoch;
        if lane == 0 {
            self.block_l1 = false;
        }
        if self.history.len() == 4 {
            self.history.pop_front();
        }
        self.history.push_back(p.txn);
    }
    /// Input must have passed the path codec. The caller sends the returned
    /// response on the very same authenticated path, using a new physical PN.
    pub fn receive(
        &mut self,
        path: Id,
        packet: Packet<'_>,
        now: u64,
    ) -> Result<Option<(Kind, Txn)>> {
        self.tick(now);
        ensure!(
            !matches!(self.state, State::Closed | State::Recovering),
            "inactive"
        );
        let kind = packet.kind;
        let t = Txn::read(packet, path)?;
        let response = match (self.role, kind) {
            (Role::I, Kind::Ack) => Some(Kind::Done),
            (Role::R, Kind::Commit) => Some(Kind::Ack),
            (Role::R, Kind::Done) => None,
            _ => bail!("wrong role"),
        };
        if t.epoch <= self.top {
            let old = *self
                .history
                .iter()
                .find(|v| v.matches(t, kind))
                .context("conflicting/stale commit")?;
            ensure!(
                self.path(t.lane).is_some_and(|p| p.pid == path),
                "retired commit"
            );
            if kind == Kind::Done && self.pending.is_some_and(|p| p.proposed && p.txn == old) {
                for o in self.old[t.lane.index()..].iter_mut().flatten() {
                    o.until = now.saturating_add(DRAIN_US);
                }
                self.pending = None;
                self.permit = None;
                self.state = State::Active;
            }
            return Ok(response.map(|r| (r, old)));
        }
        let p = self.pending.context("no approved commit")?;
        ensure!(
            p.txn.matches(t, kind) && p.txn.prev == self.path(t.lane).map_or([0; 16], Ready::pid),
            "wrong predecessor"
        );
        match kind {
            Kind::Commit => {
                self.permit.as_ref().context("no plan")?.commit()?;
                self.install(p, now);
                self.state = State::Committing;
                self.pending = Some(Pending {
                    proposed: true,
                    ..p
                });
            }
            Kind::Ack => {
                ensure!(p.proposed, "unsolicited ACK");
                self.install(p, now);
                self.state = State::Active;
                self.pending = None;
                self.permit = None;
            }
            _ => bail!("DONE without COMMIT"),
        }
        Ok(response.map(|r| (r, p.txn)))
    }
    pub fn cancel(&mut self, h: Digest) {
        if let Some(p) = self.pending
            && p.candidate.h == h
        {
            self.pending = None;
            self.permit = None;
            if p.proposed {
                self.top = self.top.max(p.txn.epoch);
                if p.txn.lane == Lane::L1 && self.active[0].is_some() {
                    self.active[1] = None;
                    self.old[1] = None;
                    self.block_l1 = true;
                    self.state = State::Active;
                } else {
                    // An uncertain main route must not come back when the
                    // next authenticated candidate enters Warming.
                    self.active = [None; 2];
                    self.old = [None; 2];
                    self.state = State::Recovering;
                }
            } else if self.active[0].is_some() {
                self.state = State::Active;
            } else {
                self.state = State::Preparing;
            }
        }
    }
    pub fn lost(&mut self, pid: Id) {
        if self.pending.is_some_and(|p| p.candidate.pid == pid) {
            self.cancel(self.pending.unwrap().candidate.h);
        }
        for old in &mut self.old {
            if old.is_some_and(|o| o.path.pid == pid) {
                *old = None
            }
        }
        if self.active[1].is_some_and(|p| p.pid == pid) {
            self.active[1] = None;
            self.block_l1 = true;
        }
        if self.active[0].is_some_and(|p| p.pid == pid) {
            self.active = [None; 2];
            self.state = State::Recovering;
            if let Some(p) = self.pending {
                self.cancel(p.candidate.h);
            }
        }
    }
    pub fn tick(&mut self, now: u64) {
        if let Some(p) = self.pending
            && (now >= p.until || self.permit.as_ref().is_none_or(|v| !v.live()))
        {
            self.cancel(p.candidate.h);
        }
        for o in &mut self.old {
            if o.is_some_and(|o| now >= o.until) {
                *o = None
            }
        }
    }
    pub fn retire(&mut self) {
        self.active = [None; 2];
        self.old = [None; 2];
        self.pending = None;
        self.permit = None;
        self.history.clear();
        self.state = State::Closed;
    }
}
