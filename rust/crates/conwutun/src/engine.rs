//! Minimal CT/1 peer, one writer per direction. No driver or socket ownership.
use crate::{
    Id,
    channel::Channel,
    plan::{ContextId, Directory},
    route::{Role, Routes, State},
    schedule::*,
    wire::*,
};
use anyhow::{Context, Result, ensure};
use std::net::Ipv4Addr;

const TTL: u64 = 4_000_000;
const MAX_FLOWS: usize = 64;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Five {
    src: Ipv4Addr,
    dst: Ipv4Addr,
    proto: u8,
    src_port: u16,
    dst_port: u16,
}
pub fn checksum(ip: &[u8]) -> u16 {
    let mut s = ip.chunks_exact(2).map(|b| be16(b) as u32).sum::<u32>();
    while s > 65535 {
        s = (s & 65535) + (s >> 16);
    }
    !(s as u16)
}
impl Five {
    pub(crate) fn endpoints(self) -> (u8, (Ipv4Addr, u16), (Ipv4Addr, u16)) {
        (
            self.proto,
            (self.src, self.src_port),
            (self.dst, self.dst_port),
        )
    }
    pub fn parse(ip: &[u8]) -> Result<Self> {
        ensure!(
            (20..=MTU).contains(&ip.len())
                && ip[0] >> 4 == 4
                && be16(&ip[2..]) as usize == ip.len(),
            "IPv4 size"
        );
        let len = 4 * usize::from(ip[0] & 15);
        ensure!(
            (20..=ip.len()).contains(&len)
                && ip[8] != 0
                && be16(&ip[6..]) & !0x4000 == 0
                && checksum(&ip[..len]) == 0,
            "IPv4 header"
        );
        // Options (including source routes) require an explicit policy, absent in M0.
        ensure!(len == 20, "IP options not negotiated");
        let l4 = &ip[len..];
        match ip[9] {
            6 => ensure!(
                l4.len() >= 20 && (20..=l4.len()).contains(&(4 * usize::from(l4[12] >> 4))),
                "TCP header"
            ),
            17 => ensure!(
                l4.len() >= 8 && be16(&l4[4..]) as usize == l4.len(),
                "UDP length"
            ),
            _ => anyhow::bail!("not an authorized TCP/UDP flow"),
        }
        ensure!(be16(l4) != 0 && be16(&l4[2..]) != 0, "zero port");
        Ok(Self {
            src: Ipv4Addr::from(be32(&ip[12..])),
            dst: Ipv4Addr::from(be32(&ip[16..])),
            proto: ip[9],
            src_port: be16(l4),
            dst_port: be16(&l4[2..]),
        })
    }
}
#[derive(Clone, Copy, Default)]
struct Notice {
    port: u16,
    last: Option<u64>,
    until: u64,
}
pub struct Projection {
    sid: Id,
    host: Ipv4Addr,
    instance: Option<u16>,
    live: bool,
    notices: [Notice; 2],
}
impl Projection {
    pub fn new(sid: Id, host: Ipv4Addr, base: Option<u16>) -> Result<Self> {
        ensure!(base.is_none_or(|b| (1029..=65514).contains(&b)));
        Ok(Self {
            sid,
            host,
            instance: base,
            live: true,
            notices: [Notice::default(); 2],
        })
    }
    fn apply(&mut self, p: Packet<'_>, now: u64) -> Result<()> {
        p.validate()?;
        ensure!(
            self.live && p.kind == Kind::Sync && p.body[..16] == self.sid,
            "PRJ epoch"
        );
        let idx = usize::from(&p.body[24..28] == b"PRJ3");
        let serial = be64(&p.body[16..]);
        let port = be16(&p.body[28..]);
        ensure!(
            port == 0
                || if idx == 0 {
                    (1029..=65514).contains(&port) && self.instance == Some(port)
                } else {
                    port >= 1024 && !self.admin(port)
                },
            "PRJ port"
        );
        let n = &mut self.notices[idx];
        ensure!(n.last.is_none_or(|v| v < serial), "stale PRJ");
        *n = Notice {
            port,
            last: Some(serial),
            until: now.saturating_add(TTL),
        };
        Ok(())
    }
    fn admin(&self, port: u16) -> bool {
        port == 48290 || self.instance.is_some_and(|b| b + 1 == port)
    }
    pub fn ports(&self, now: u64) -> [Option<u16>; 2] {
        self.notices
            .map(|n| (n.port != 0 && now < n.until).then_some(n.port))
    }
    pub fn stop_instance(&mut self) {
        // Keep the admin denial even after a non-default instance stops.
        self.live = false;
        for n in &mut self.notices {
            n.port = 0;
        }
    }
    fn classify(&self, tuple: Five, now: u64) -> Result<Class> {
        let forward = tuple.src == self.host;
        let port = if forward {
            tuple.src_port
        } else {
            tuple.dst_port
        };
        ensure!(!self.admin(port), "management port denied");
        let [base, companion] = self.ports(now);
        if tuple.proto != 17 || companion == Some(port) {
            return Ok(Class::Other);
        }
        let Some(offset) = base.and_then(|b| port.checked_sub(b)) else {
            return Ok(Class::Other);
        };
        Ok(match (forward, offset) {
            (_, 10) | (false, 9 | 11) => Class::Interactive,
            (true, 9) => Class::Video,
            (true, 11) => Class::Audio,
            _ => Class::Other,
        })
    }
}
pub fn announcement(sid: Id, serial: u64, companion: bool, port: u16) -> [u8; 30] {
    let mut b = [0; 30];
    b[..16].copy_from_slice(&sid);
    b[16..24].copy_from_slice(&serial.to_be_bytes());
    b[24..28].copy_from_slice(if companion { b"PRJ3" } else { b"PRJ2" });
    b[28..].copy_from_slice(&port.to_be_bytes());
    b
}
struct Stream {
    id: u16,
    tuple: Five,
    next: u32,
    window: Window,
}
#[derive(Default)]
struct Flows {
    list: Vec<Stream>,
    used: Vec<u64>,
}
impl Flows {
    fn bind(&mut self, id: u16, t: Five) -> Result<&mut Stream> {
        ensure!(id != 0);
        if let Some(idx) = self.list.iter().position(|f| f.id == id) {
            ensure!(self.list[idx].tuple == t, "tuple changed");
            return Ok(&mut self.list[idx]);
        }
        ensure!(
            self.list.len() < MAX_FLOWS && !self.list.iter().any(|s| s.tuple == t),
            "flow limit/alias"
        );
        if self.used.is_empty() {
            self.used.resize(1024, 0);
        }
        let word = &mut self.used[id as usize / 64];
        let bit = 1 << (id % 64);
        ensure!(*word & bit == 0, "retired ID");
        *word |= bit;
        self.list.push(Stream {
            id,
            tuple: t,
            next: 0,
            window: Window::default(),
        });
        Ok(self.list.last_mut().unwrap())
    }
}
pub struct PeerSession {
    pub routes: Routes,
    pub projection: Projection,
    local: Ipv4Addr,
    remote: Ipv4Addr,
    tx: Flows,
    rx: Flows,
}
impl PeerSession {
    pub fn new(
        role: Role,
        ctx: ContextId,
        d: &Directory,
        ips: [Ipv4Addr; 2],
        host: Ipv4Addr,
        base: Option<u16>,
    ) -> Result<Self> {
        ensure!(
            ips[0] != ips[1]
                && ips.contains(&host)
                && ips.iter().all(|ip| !ip.is_unspecified()
                    && !ip.is_multicast()
                    && !ip.is_broadcast()
                    && !ip.is_loopback())
        );
        let i = usize::from(role == Role::R);
        Ok(Self {
            routes: Routes::new(role, ctx, d)?,
            projection: Projection::new(ctx.sid, host, base)?,
            local: ips[i],
            remote: ips[1 - i],
            tx: Flows::default(),
            rx: Flows::default(),
        })
    }
    pub fn announce(&mut self, pid: Id, p: Packet<'_>, now: u64) -> Result<()> {
        ensure!(
            self.local == self.projection.host,
            "only the local host advertises"
        );
        self.authorized_sync(pid, p, now)
    }
    pub fn sync(&mut self, pid: Id, p: Packet<'_>, now: u64) -> Result<()> {
        ensure!(
            self.remote == self.projection.host,
            "unexpected PRJ direction"
        );
        self.authorized_sync(pid, p, now)
    }
    fn authorized_sync(&mut self, pid: Id, p: Packet<'_>, now: u64) -> Result<()> {
        ensure!(
            self.routes.accepts(pid, Class::System, now),
            "uncommitted notice"
        );
        self.projection.apply(p, now)
    }
    pub fn classify(&self, outgoing: bool, b: &[u8], now: u64) -> Result<(Class, Five)> {
        let t = Five::parse(b)?;
        let pair = if outgoing {
            (self.local, self.remote)
        } else {
            (self.remote, self.local)
        };
        ensure!((t.src, t.dst) == pair, "wrong virtual pair");
        Ok((self.projection.classify(t, now)?, t))
    }
    /// Invoked from a verified Channel::receive callback, never before AEAD.
    pub fn accept_data(&mut self, pid: Id, p: Packet<'_>, now: u64) -> Result<Class> {
        self.first_data(pid, p, now)?
            .context("duplicate or too old")
    }
    pub(crate) fn first_data(&mut self, pid: Id, p: Packet<'_>, now: u64) -> Result<Option<Class>> {
        p.validate()?;
        ensure!(p.kind == Kind::Data);
        let (class, tuple) = self.classify(false, p.body, now)?;
        ensure!(
            self.routes.accepts(pid, class, now),
            "uncommitted/lane mismatch"
        );
        let f = self.rx.bind(p.flow, tuple)?;
        if !f.window.accepts(p.seq) {
            return Ok(None);
        }
        f.window.mark(p.seq)?;
        Ok(Some(class))
    }
    pub fn close_flow(&mut self, tx: bool, id: u16) {
        let flows = if tx { &mut self.tx } else { &mut self.rx };
        flows.list.retain(|f| f.id != id);
    }
}
#[derive(Default, Debug, serde::Serialize)]
pub struct Ledger {
    pub input: u64,
    pub delivered: u64,
    pub full: u64,
    pub expired: u64,
    pub pool: u64,
    pub stopped: u64,
    pub invalid: u64,
    pub no_route: u64,
    pub duplicate: u64,
    pub stale: u64,
}
impl Ledger {
    fn discard(&mut self, r: DropReason) {
        let counter = match r {
            DropReason::Full => &mut self.full,
            DropReason::Deadline => &mut self.expired,
            DropReason::Pool => &mut self.pool,
            DropReason::Stopped => &mut self.stopped,
            DropReason::Invalid => &mut self.invalid,
            DropReason::NoRoute => &mut self.no_route,
            DropReason::Duplicate => &mut self.duplicate,
            DropReason::Stale => &mut self.stale,
        };
        *counter += 1;
    }
    pub fn accounted(&self) -> u64 {
        self.delivered
            + self.full
            + self.expired
            + self.pool
            + self.stopped
            + self.invalid
            + self.no_route
            + self.duplicate
            + self.stale
    }
}
pub struct PeerEngine {
    pub session: PeerSession,
    pub counts: Ledger,
    pool: Pool,
    q: Scheduler<Lease>,
    pub pacer: Pacer,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    Idle,
    Wait(u64),
    Sent,
    Dropped,
}
impl PeerEngine {
    pub fn new(session: PeerSession, bps: u64) -> Self {
        Self {
            session,
            counts: Ledger::default(),
            pool: Pool::default(),
            q: Scheduler::default(),
            pacer: Pacer::new(0, bps, BURST_US),
        }
    }
    pub fn used(&self) -> usize {
        self.pool.used()
    }
    pub fn pending(&self) -> usize {
        self.q.len()
    }
    pub fn submit(&mut self, now: u64, flow: u16, b: &[u8]) -> bool {
        self.counts.input += 1;
        let result = (|| {
            if self.session.routes.state() == State::Closed {
                return Err(DropReason::Stopped);
            }
            let (class, t) = self
                .session
                .classify(true, b, now)
                .map_err(|_| DropReason::Invalid)?;
            let profile = self
                .session
                .routes
                .outgoing(class)
                .ok_or(DropReason::NoRoute)?
                .profile();
            self.session
                .tx
                .bind(flow, t)
                .map_err(|_| DropReason::Invalid)?;
            let value = self.pool.copy(class, b).ok_or(DropReason::Pool)?;
            let cost = b.len() + profile.ct_cost() + profile.outer_cost(false);
            self.q.push(
                Job {
                    value,
                    class,
                    flow,
                    cost,
                    born: now,
                },
                now,
                self.pacer.rate(),
            )
        })();
        if let Err(r) = result {
            self.counts.discard(r);
            false
        } else {
            true
        }
    }
    pub fn tick(&mut self, now: u64) {
        self.session.routes.tick(now);
        self.q
            .expire(now, |_| self.counts.discard(DropReason::Deadline));
    }
    /// The caller must consume each ciphertext in order, or close a broken
    /// stream. A transmit completion is never counted as delivery by itself.
    pub fn step(
        &mut self,
        now: u64,
        writable: [bool; 5],
        send: impl FnMut(Id, Packet<'_>) -> Result<()>,
    ) -> Result<Step> {
        self.step_guarded(now, writable, |_| true, send)
    }
    /// Recheck any application lease on the last queue boundary, including
    /// TCP and companion traffic that is classified as Other.
    pub(crate) fn step_guarded(
        &mut self,
        now: u64,
        writable: [bool; 5],
        allow: impl FnOnce(&[u8]) -> bool,
        mut send: impl FnMut(Id, Packet<'_>) -> Result<()>,
    ) -> Result<Step> {
        self.tick(now);
        let Some(j) = self.q.peek(writable) else {
            return Ok(Step::Idle);
        };
        let Some(path) = self.session.routes.outgoing(j.class) else {
            return Ok(Step::Idle);
        };
        let cost =
            j.value.as_ref().len() + path.profile().ct_cost() + path.profile().outer_cost(false);
        let delay = self.pacer.wait(now, cost, j.class);
        if delay != 0 {
            return Ok(Step::Wait(
                now.saturating_add(delay).min(self.q.next_deadline()),
            ));
        }
        let j = self.q.take(writable).unwrap();
        let Some(f) = self
            .session
            .tx
            .list
            .iter_mut()
            .find(|f| f.id == j.flow && f.next < u32::MAX)
        else {
            self.counts.discard(DropReason::Invalid);
            return Ok(Step::Dropped);
        };
        if !allow(j.value.as_ref())
            || (j.class != Class::Other
                && self.session.projection.classify(f.tuple, now).ok() != Some(j.class))
        {
            self.counts.discard(DropReason::Stale);
            return Ok(Step::Dropped);
        }
        let seq = f.next;
        f.next += 1;
        assert!(self.pacer.pay(now, cost, j.class));
        let p = Packet {
            kind: Kind::Data,
            class: j.class,
            flow: j.flow,
            seq,
            tick: (now / 100) as u32,
            body: j.value.as_ref(),
        };
        match send(path.pid(), p) {
            Ok(()) => {
                self.counts.delivered += 1;
                Ok(Step::Sent)
            }
            Err(e) => {
                self.counts.discard(DropReason::Invalid);
                Err(e)
            }
        }
    }
    pub fn stop(&mut self) {
        self.session.routes.retire();
        self.session.projection.stop_instance();
        self.q.drain(|_| self.counts.discard(DropReason::Stopped));
    }
}
/// Synchronous end-to-end loop inside the memory lab. Includes both codecs.
pub fn transfer(
    ends: &mut [Channel; 2],
    pid: Id,
    p: Packet<'_>,
    peer: &mut PeerSession,
    now: u64,
) -> Result<()> {
    let [tx, rx] = ends;
    tx.check_age(now)?;
    rx.check_age(now)?;
    let mut b = [0; crate::channel::BUFFER];
    let n = tx.seal(p, &mut b)?;
    let mut received = None;
    rx.receive(&b[..n], |q| {
        ensure!(q == p && received.is_none());
        received = Some(peer.accept_data(pid, q, now)?);
        Ok(())
    })?;
    received.context("no delivery")?;
    Ok(())
}
