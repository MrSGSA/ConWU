//! Single-owner, readiness-driven media loop. Bounded work each direction,
//! no waiting on a full virtual NIC, no retransmission of expired video.
use super::{
    Config, Link, Status, Traffic,
    path::{Media, blocked},
    pieces::{self, HEAD, Join, TAIL},
};
use crate::{
    Id,
    channel::BUFFER,
    redundancy::{Gate, Policy, Repeater},
    schedule::{BURST_US, DropReason, Job, Lease, Pacer, Pool, Scheduler},
    wire::{Class, Kind, MTU, Packet},
};
use anyhow::{Result, ensure};
use conwutun_platform::{Tun, interrupted};
use cpu_time::ProcessTime;
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    collections::VecDeque,
    io,
    time::{Duration, Instant},
};

const MASK: [bool; 5] = [true; 5];
const BATCH: usize = 32;
const HEARTBEAT: u64 = 100_000;
const DEAD: u64 = 8_000_000;
const IDLE_PING: u64 = 10_000_000;
const IDLE_DEAD: u64 = 35_000_000;

struct KeepAlive {
    active_until: u64,
    resumed: u64,
    last_data: u64,
    next: u64,
}
impl KeepAlive {
    fn new(pre_punch: bool) -> Self {
        Self {
            active_until: if pre_punch { 0 } else { u64::MAX },
            resumed: 0,
            last_data: 0,
            next: 0,
        }
    }
    fn activity(&mut self, now: u64, stats: &Stats) {
        // Control echoes and TUN packets dropped by the ACL are not
        // business traffic. Counting either keeps the fast timer alive.
        let data = stats.rx_bytes.saturating_add(stats.tx_bytes);
        if self.last_data != data && self.active_until != u64::MAX {
            if now >= self.active_until {
                self.resumed = now;
                self.next = now;
            }
            self.last_data = data;
            self.active_until = now.saturating_add(IDLE_PING);
        }
    }
    fn due(&mut self, now: u64, last_echo: u64) -> Result<bool> {
        if now < self.next {
            return Ok(false);
        }
        let idle = now >= self.active_until;
        let dead = if idle { IDLE_DEAD } else { DEAD };
        ensure!(
            now.saturating_sub(last_echo.max(self.resumed)) < dead,
            "no authenticated echo"
        );
        self.next = now + if idle { IDLE_PING } else { HEARTBEAT };
        Ok(true)
    }
}
const SECOND: u64 = 1_000_000;

#[derive(Default, Serialize)]
struct Stats {
    read: u64,
    split: u64,
    joined: u64,
    sent: [u64; 5],
    delivered: [u64; 5],
    tx_bytes: u64,
    rx_bytes: u64,
    acl_out: u64,
    full: u64,
    deadline: u64,
    unsent: u64,
    shutdown: u64,
    acl_in: u64,
    auth_drop: u64,
    write_full: u64,
    duplicate: [u64; 2],
    copy_unsent: u64,
    peak_queue: u64,
    peak_wait_us: u64,
    probe_sent: u64,
    probe_echo: u64,
    probe_expired: u64,
}
impl Stats {
    fn sample(&self, gate: u64, rtt_us: Option<u64>) -> Status {
        Status::Sample(Traffic {
            sent: self.tx_bytes,
            received: self.rx_bytes,
            dropped: self.full + self.deadline + self.unsent + self.write_full + gate,
            rtt_us,
        })
    }
}

struct Item {
    body: Lease,
    kind: Kind,
    seq: u32,
    part: u16,
}
struct Tx {
    stats: Stats,
    path: Id,
    v6: bool,
    overhead: usize,
    cap: usize,
    seq: [u32; 5],
    pool: Pool,
    q: Scheduler<Item>,
    pacer: Pacer,
    blocked_deadline: Option<u64>,
    copies: Repeater,
}
impl Tx {
    fn new(c: &Config, pid: Id, cap: usize) -> Result<Self> {
        Ok(Self {
            cap,
            stats: Stats::default(),
            path: pid,
            v6: c.local.is_ipv6(),
            overhead: c.required() - MTU,
            seq: [4; 5],
            pool: Pool::default(),
            q: Scheduler::default(),
            pacer: Pacer::new(0, c.rate, BURST_US),
            blocked_deadline: None,
            copies: Repeater::new(
                pid,
                if c.profile.datagram() {
                    Policy::paired(2000)?
                } else {
                    Policy::default()
                },
            ),
        })
    }
    fn enqueue(&mut self, now: u64, kind: Kind, class: Class, body: &[u8]) -> Result<()> {
        let seq = self.seq[class as usize];
        ensure!(seq < u32::MAX, "logical sequence exhausted");
        self.seq[class as usize] += 1;
        let job = |body: &[u8], part| {
            self.pool.copy(class, body).map(|body| Job {
                class,
                flow: class as u16,
                cost: body.as_ref().len() + self.overhead,
                born: now,
                value: Item {
                    kind,
                    seq,
                    body,
                    part,
                },
            })
        };
        let (first, next) = if body.len() <= self.cap {
            (job(body, 0), None)
        } else {
            ensure!(kind == Kind::Data && body.len() <= MTU);
            let (mut a, mut b) = ([0; MTU], [0; MTU]);
            let (a, b) = pieces::split(body, self.cap, &mut a, &mut b);
            let Some(tail) = job(b, TAIL) else {
                self.stats.full += 1;
                return Ok(());
            };
            (job(a, HEAD), Some(tail))
        };
        let Some(first) = first else {
            self.stats.full += 1;
            return Ok(());
        };
        let tail = next.as_ref().map_or(0, |j| j.cost);
        match self.q.push_reserved(first, now, self.pacer.rate(), tail) {
            Ok(()) => {
                if let Some(last) = next {
                    ensure!(
                        self.q.push(last, now, self.pacer.rate()).is_ok(),
                        "tail lost reserved capacity"
                    );
                    self.stats.split += 1;
                }
                self.stats.peak_queue = self.stats.peak_queue.max(self.q.len() as u64);
            }
            Err(DropReason::Deadline) => self.stats.deadline += 1,
            Err(DropReason::Full) => self.stats.full += 1,
            Err(_) => anyhow::bail!("invalid job"),
        }
        Ok(())
    }
    fn pull(&mut self, now: u64, c: &Config, tun: &mut Tun) -> Result<bool> {
        let mut b = [0; MTU + 1];
        for _ in 0..BATCH {
            let n = match tun.read(&mut b) {
                Ok(n) if n > 0 => n,
                Ok(_) => anyhow::bail!("TUN closed"),
                Err(e) if blocked(&e) => return Ok(false),
                Err(e) => return Err(e.into()),
            };
            self.stats.read += 1;
            match c.classify(&b[..n], true) {
                Ok(class) => self.enqueue(now, Kind::Data, class, &b[..n])?,
                Err(_) => self.stats.acl_out += 1,
            }
        }
        Ok(true)
    }
    fn expiry(&mut self, now: u64) {
        self.q.expire(now, |_| self.stats.deadline += 1);
    }
    fn next(&mut self, now: u64) -> u64 {
        let mut target = self
            .copies
            .due()
            .unwrap_or(u64::MAX)
            .min(self.q.next_deadline());
        if let Some(j) = self.q.peek(MASK) {
            target = target.min(now + self.pacer.wait(now, j.cost, j.class));
        }
        target
    }
    fn submit(&mut self, now: u64, link: &mut Link) -> Result<()> {
        self.expiry(now);
        if self.blocked_deadline.take().is_some_and(|d| now < d) {
            self.pacer.resume_queued(now);
        }
        let mut out = [0; BUFFER];
        for _ in 0..BATCH {
            let Some(front) = self.q.peek(MASK) else {
                break;
            };
            if !self.pacer.pay(now, front.cost, front.class) {
                self.blocked_deadline = Some(front.deadline());
                break;
            }
            let j = self.q.take(MASK).expect("just observed");
            let p = Packet {
                kind: j.value.kind,
                class: j.class,
                seq: j.value.seq,
                flow: j.flow | j.value.part,
                tick: j.born as u32,
                body: j.value.body.as_ref(),
            };
            let submitted = if let Media::Dual(d) = &mut link.media {
                d.send(&mut link.channel, p, &mut out)?
            } else {
                let n = link.channel.seal(p, &mut out)?;
                send(&mut link.media, &out[..n])?
            };
            if submitted {
                self.stats.sent[j.class as usize] += 1;
                self.stats.peak_wait_us = self.stats.peak_wait_us.max(now - j.born);
                if p.kind == Kind::Data {
                    self.stats.tx_bytes +=
                        p.body.len() as u64 - if j.value.part == TAIL { 20 } else { 0 }
                }
                self.copies.submitted(now, now + 4000, p)?;
            } else {
                // This PN has already been consumed. Never retry a blocked media send.
                self.stats.unsent += 1;
            }
        }
        for _ in 0..BATCH {
            if self.copies.due().is_none_or(|d| d > now) {
                break;
            }
            if let Some(n) = self.copies.take_due(
                now,
                self.path,
                &mut link.channel,
                &mut self.pacer,
                self.v6,
                &mut out,
            )? && !send(&mut link.media, &out[..n])?
            {
                self.stats.copy_unsent += 1;
            }
        }
        Ok(())
    }
}
fn send(media: &mut Media, b: &[u8]) -> Result<bool> {
    match media.transport()?.send(b) {
        Ok(n) => {
            ensure!(n == b.len(), "short datagram");
            Ok(true)
        }
        Err(e) if blocked(&e) => Ok(false),
        Err(e) => Err(e.into()),
    }
}

struct Rx {
    gate: Gate,
    probes: VecDeque<(Id, u64)>,
    rtt: VecDeque<(u64, u64)>,
    last_echo: u64,
    closed: bool,
}
impl Rx {
    fn new() -> Self {
        Self {
            gate: Gate::default(),
            probes: VecDeque::with_capacity(96),
            rtt: VecDeque::with_capacity(128),
            last_echo: 0,
            closed: false,
        }
    }
    fn ping(&mut self, now: u64, tx: &mut Tx) -> Result<()> {
        while self.probes.front().is_some_and(|(_, at)| now - *at >= DEAD) {
            self.probes.pop_front();
            tx.stats.probe_expired += 1;
        }
        let id = crate::random_id();
        self.probes.push_back((id, now));
        tx.stats.probe_sent += 1;
        tx.enqueue(now, Kind::Challenge, Class::System, &id)
    }
    fn accept(
        &mut self,
        p: Packet<'_>,
        c: &Config,
        now: u64,
        tx: &mut Tx,
        tun: Option<&mut Tun>,
    ) -> Result<()> {
        if p.kind == Kind::Data {
            if p.flow != p.class as u16
                || c.classify(p.body, false).ok() != Some(p.class)
                || tun.is_none()
            {
                tx.stats.acl_in += 1;
                return Ok(());
            }
        } else if !matches!(p.kind, Kind::Challenge | Kind::Echo | Kind::Close) {
            tx.stats.acl_in += 1;
            return Ok(());
        }
        if !self.gate.first(p)? {
            tx.stats.duplicate[p.class as usize] += 1;
            return Ok(());
        }
        let k = p.class as usize;
        match p.kind {
            Kind::Challenge => tx.enqueue(now, Kind::Echo, Class::System, p.body)?,
            Kind::Echo => {
                if let Some(i) = self.probes.iter().position(|(nonce, _)| nonce == p.body) {
                    let (_, start) = self.probes.remove(i).expect("matched probe");
                    self.last_echo = now;
                    tx.stats.probe_echo += 1;
                    self.rtt.push_back((now, now - start));
                    while self
                        .rtt
                        .front()
                        .is_some_and(|(at, _)| now - *at > 10 * SECOND)
                    {
                        self.rtt.pop_front();
                    }
                }
            }
            Kind::Close => self.closed = true,
            Kind::Data => match tun.expect("validated data").write(p.body) {
                Ok(n) => {
                    ensure!(n == p.body.len(), "partial TUN write");
                    tx.stats.rx_bytes += n as u64
                }
                Err(e) if blocked(&e) => {
                    tx.stats.write_full += 1;
                    return Ok(());
                }
                Err(e) => return Err(e.into()),
            },
            _ => unreachable!(),
        }
        tx.stats.delivered[k] += 1;
        Ok(())
    }
    fn drain(
        &mut self,
        now: u64,
        c: &Config,
        link: &mut Link,
        tx: &mut Tx,
        join: &mut Join,
        mut tun: Option<&mut Tun>,
    ) -> Result<bool> {
        let mut buf = [0; BUFFER];
        for _ in 0..BATCH {
            if self.closed || link.media.closed() {
                return Ok(false);
            }
            let mut result = Ok(());
            let deliver = |p: Packet<'_>| {
                if p.kind == Kind::Data && p.flow & HEAD != 0 {
                    match join.push(p, now) {
                        Ok(Some(joined)) => {
                            tx.stats.joined += 1;
                            result = self.accept(joined, c, now, tx, tun.as_deref_mut())
                        }
                        Ok(None) => (),
                        Err(_) => tx.stats.acl_in += 1,
                    }
                } else {
                    result = self.accept(p, c, now, tx, tun.as_deref_mut());
                }
                Ok(())
            };
            if let Media::Dual(d) = &mut link.media {
                if !d.receive(&mut link.channel, &mut buf, deliver)? {
                    return Ok(false);
                }
                result?;
            } else {
                let n = match link.media.transport()?.recv(&mut buf) {
                    Ok(0) => continue,
                    Ok(n) => n,
                    Err(e) if blocked(&e) => return Ok(false),
                    Err(e) => return Err(e.into()),
                };
                if link.channel.receive(&buf[..n], deliver).is_err() {
                    tx.stats.auth_drop += 1;
                } else {
                    link.media.confirm();
                    result?;
                }
            }
        }
        Ok(true)
    }
    fn quantiles(&self, now: u64) -> [Option<u64>; 2] {
        let mut r: Vec<_> = self
            .rtt
            .iter()
            .filter(|(at, _)| now - *at <= 10 * SECOND)
            .map(|(_, t)| *t)
            .collect();
        if r.is_empty() {
            return [None, None];
        }
        r.sort_unstable();
        [50, 99].map(|p| Some(r[(r.len() * p - 1) / 100]))
    }
}

fn close(link: &mut Link, seq: u32) -> Result<()> {
    if !link.media.closed() {
        let mut out = [0; BUFFER];
        let close = Packet::system(Kind::Close, seq, &[0, 0]);
        if let Media::Dual(d) = &mut link.media {
            d.send(&mut link.channel, close, &mut out)?;
            return Ok(());
        }
        let n = link.channel.seal(close, &mut out)?;
        match send(&mut link.media, &out[..n]) {
            Err(e)
                if e.downcast_ref::<io::Error>()
                    .is_some_and(|e| e.kind() == io::ErrorKind::ConnectionRefused) => {}
            r => {
                r?;
            }
        }
    }
    Ok(())
}
fn now_us(start: Instant) -> u64 {
    start.elapsed().as_micros() as u64
}
fn ms(t: Option<u64>) -> String {
    t.map_or_else(|| "-".to_string(), |x| format!("{:.2}", x as f64 / 1000.0))
}
pub(super) fn run(
    c: &Config,
    link: &mut Link,
    mut tun: Option<&mut Tun>,
    status: &mut Option<Box<dyn FnMut(Status)>>,
) -> Result<Value> {
    let mut tx = Tx::new(c, link.pid, link.cap)?;
    let mut join = Join::new(link.cap);
    let mut rx = Rx::new();
    let cpu = ProcessTime::now();
    let start = Instant::now();
    let mut last = (0u64, 0u64, 0u64, Duration::ZERO);
    let mut keep = KeepAlive::new(c.pre_punch);
    let mut tick = SECOND;
    let end = if c.seconds == 0 {
        u64::MAX
    } else {
        c.seconds * SECOND
    };
    let reason = loop {
        let now = now_us(start);
        if interrupted() {
            break "interrupt";
        }
        if now >= end {
            break "duration";
        }
        keep.activity(now, &tx.stats);
        if keep.due(now, rx.last_echo)? {
            if !link.alive()? {
                break "control-eof";
            }
            ensure!(!link.channel.check_age(now)?, "session renewal required");
            if let Media::Dual(d) = &mut link.media {
                d.check_age(now)?;
            }
            rx.ping(now, &mut tx)?;
        }
        let mut again = rx.drain(now, c, link, &mut tx, &mut join, tun.as_deref_mut())?;
        if rx.closed || link.media.closed() {
            break "peer-close";
        }
        if let Some(t) = tun.as_deref_mut() {
            again |= tx.pull(now_us(start), c, t)?;
        }
        tx.submit(now_us(start), link)?;
        link.media.service()?;
        let now = now_us(start);
        if now >= tick {
            let [p50, p99] = rx.quantiles(now);
            let elapsed = cpu.elapsed();
            let dt = (now - last.0) as f64;
            let s = &tx.stats;
            if let Some(cb) = status.as_mut() {
                cb(s.sample(tx.q.gate_drops(), p50));
            } else {
                println!(
                    "STATS {} tx={:.3} rx={:.3}Mbps queue={}({}B video) gate={} deadline={} rtt50/99={}/{}ms copies={} dedup={}/{} cpu={:.3}core",
                    c.mode,
                    ((s.tx_bytes - last.1) * 8) as f64 / dt,
                    ((s.rx_bytes - last.2) * 8) as f64 / dt,
                    tx.q.len(),
                    tx.q.video_bytes(),
                    tx.q.gate_drops(),
                    s.deadline,
                    ms(p50),
                    ms(p99),
                    tx.copies.counters().sent - s.copy_unsent,
                    s.duplicate[0],
                    s.duplicate[1],
                    (elapsed - last.3).as_secs_f64() * 1e6 / dt
                );
            }
            last = (now, s.tx_bytes, s.rx_bytes, elapsed);
            tick = now + SECOND;
        }
        if !again {
            let target = tx.next(now).min(keep.next).min(tick).min(end);
            let left = target.saturating_sub(now_us(start));
            if left != 0 {
                link.media.wait(tun.as_deref(), left)?
            }
        }
    };
    let duration = now_us(start);
    if let Some(cb) = status.as_mut() {
        cb(tx
            .stats
            .sample(tx.q.gate_drops(), rx.quantiles(duration)[0]));
    }
    let cores = cpu.elapsed().as_secs_f64() * 1e6 / duration.max(1) as f64;
    if !rx.closed && reason != "control-eof" {
        close(link, tx.seq[0])?
    }
    tx.q.drain(|_| tx.stats.shutdown += 1);
    tx.copies.cancel();
    ensure!(tx.pool.used() == 0 && tx.copies.held() == 0, "buffer leak");
    Ok(
        json!({"reason":reason,"duration_us":duration,"cpu_cores":cores,"stats":tx.stats,
        "incomplete":join.incomplete+join.pending(),"gate":tx.q.gate_drops(),"rtt_us":rx.quantiles(duration),"copies":tx.copies.counters(),"leases":0}),
    )
}

#[cfg(test)]
mod tests {
    #[test]
    fn warm_link_only_changes_control_frequency_and_expires_without_echo() {
        let mut k = super::KeepAlive::new(true);
        assert!(k.due(0, 0).unwrap());
        assert!(!k.due(9_999_999, 1).unwrap());
        let mut stats = Stats {
            read: 2,
            acl_out: 2,
            delivered: [2, 0, 0, 0, 0],
            probe_echo: 1,
            ..Stats::default()
        };
        k.activity(9_999_999, &stats);
        assert!(!k.due(9_999_999, 1).unwrap());
        stats.rx_bytes = 1280;
        k.activity(9_999_999, &stats);
        assert!(k.due(9_999_999, 1).unwrap());
        assert_eq!(k.next, 10_099_999);
        assert!(k.due(18_000_000, 1).is_err());
        let mut idle = super::KeepAlive::new(true);
        for n in 0..4 {
            assert!(idle.due(n * 10_000_000, 0).unwrap());
        }
        assert!(idle.due(40_000_000, 0).is_err());
    }
    use super::*;
    #[test]
    fn coalesced_wakes_preserve_rate_without_banking_idle_or_expired_credit() {
        let mut p = Pacer::new(0, 60_000_000, BURST_US);
        let pay = |p: &mut Pacer, now| {
            let mut n = 0;
            while p.pay(now, 1280, Class::Video) {
                n += 1;
            }
            n
        };
        // No backlog before start. Even after one idle second only one
        // 1280-byte packet is initially allowed at this budget.
        assert_eq!(pay(&mut p, SECOND), 1);
        let mut n = 0;
        for i in 1..=2000 {
            let at = SECOND + 500 * i;
            p.resume_queued(at);
            n += pay(&mut p, at);
        }
        // 60 Mbit/s * 1 s / 10240 bits. One record of rounding either way.
        assert!((5858..=5860).contains(&n));
        p.resume_queued(2 * SECOND + 10_000);
        assert_eq!(pay(&mut p, 2 * SECOND + 10_000), 4);
        // A new burst is back to 250 us. No unbounded catch-up.
        assert_eq!(pay(&mut p, 3 * SECOND), 1);
        p.resume_queued(3 * SECOND);
        assert_eq!(pay(&mut p, 3 * SECOND), 0);
    }
    #[test]
    fn backpressure_releases_leases_and_does_not_admit_until_one_frame() {
        let c = Config::parse(
            "client --local 10.1.0.1:44000 --peer 10.1.0.2:44000 --profile d-fast"
                .split_whitespace()
                .map(str::to_string),
        )
        .unwrap();
        let mut tx = Tx::new(&c, [7; 16], MTU).unwrap();
        let bytes = [0; 1280];
        for _ in 0..210 {
            tx.enqueue(1, Kind::Data, Class::Video, &bytes).unwrap();
        }
        assert!(tx.q.gate_drops() > 0);
        let high = tx.q.video_bytes();
        assert!(high <= 187_500 && high > 180_000);
        tx.enqueue(1, Kind::Challenge, Class::System, &[1; 16])
            .unwrap();
        assert_eq!(tx.q.take(MASK).unwrap().class, Class::System);
        while tx.q.video_bytes() > 80_000 {
            tx.q.take(MASK);
        }
        let cutoff = tx.q.gate_drops();
        tx.enqueue(1, Kind::Data, Class::Video, &bytes).unwrap();
        assert_eq!(tx.q.gate_drops(), cutoff + 1);
        while tx.q.video_bytes() > 60_000 {
            tx.q.take(MASK);
        }
        tx.enqueue(1, Kind::Data, Class::Video, &bytes).unwrap();
        assert_eq!(tx.q.gate_drops(), cutoff + 1);
        tx.expiry(25_001);
        assert_eq!(tx.pool.used(), 0);
    }
    #[test]
    fn independent_control_copies_have_one_side_effect() {
        let c = Config::parse(
            "client --local 10.0.0.1:44000 --peer 10.0.0.2:44000 --profile udp"
                .split_whitespace()
                .map(str::to_string),
        )
        .unwrap();
        let mut tx = Tx::new(&c, [8; 16], MTU).unwrap();
        let mut rx = Rx::new();
        let p = Packet::system(Kind::Challenge, 100, &[9; 16]);
        rx.accept(p, &c, 0, &mut tx, None).unwrap();
        rx.accept(p, &c, 2000, &mut tx, None).unwrap();
        assert_eq!(tx.q.len(), 1);
        assert_eq!(tx.stats.duplicate, [1, 0]);
        let id = [1; 16];
        rx.probes.push_back((id, 100));
        rx.accept(
            Packet::system(Kind::Echo, 101, &[2; 16]),
            &c,
            300,
            &mut tx,
            None,
        )
        .unwrap();
        assert_eq!(rx.last_echo, 0);
        rx.accept(Packet::system(Kind::Echo, 102, &id), &c, 400, &mut tx, None)
            .unwrap();
        assert_eq!(rx.quantiles(401), [Some(300); 2]);
        assert_eq!(rx.quantiles(10_000_401), [None; 2]);
    }
}
