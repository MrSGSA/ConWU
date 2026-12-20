//! Deterministic, packet-granularity, virtual-time model. This deliberately
//! does not emulate a specific Windows/Linux TCP congestion controller.
use super::*;
use conwutun::redundancy::Policy;
use metrics::Loss;
mod diversity;
pub(crate) use diversity::measure as diversity_matrix;
use std::collections::VecDeque;

#[derive(Clone, Copy)]
struct Period {
    warm: u64,
    measure: u64,
    after: u64,
    phase: u64,
}
impl Period {
    fn full(s: Scenario) -> Self {
        if s.step() {
            Self {
                warm: 60,
                measure: 240,
                after: 120,
                phase: 60,
            }
        } else {
            Self {
                warm: 60,
                measure: 600,
                after: 120,
                phase: 600,
            }
        }
    }
    fn phases(self) -> usize {
        (self.measure / self.phase) as usize
    }
    fn seconds(self) -> usize {
        (self.warm + self.measure + self.after) as usize
    }
    fn measured(self, t: u64) -> Option<usize> {
        let d = t.wrapping_sub(self.warm * SECOND);
        (d < self.measure * SECOND).then_some((d / (self.phase * SECOND)) as usize)
    }
}
struct Book {
    time: Period,
    rows: Vec<Summary>,
    scenario: Scenario,
    seed: u64,
    v: Variant,
}
impl Book {
    fn new(v: Variant, s: Scenario, time: Period, seed: u64) -> Self {
        let rows = (0..time.phases())
            .map(|i| {
                Summary::new(
                    (time.warm + i as u64 * time.phase) * SECOND,
                    time.phase as usize,
                    seed,
                    v,
                )
            })
            .collect();
        Self {
            rows,
            v,
            seed,
            scenario: s,
            time,
        }
    }
    fn get(&mut self, u: Unit) -> Option<&mut Summary> {
        self.time.measured(u.born).map(|i| &mut self.rows[i])
    }
    fn lose(&mut self, u: Unit, why: Loss) {
        if let Some(row) = self.get(u) {
            row.lose(u, why);
        }
    }
    fn arrive(&mut self, u: Unit, delay: u64) {
        if let Some(i) = self.time.measured(u.born) {
            let back = if u.class == Class::Interactive {
                self.reverse(u, false).0
            } else {
                0
            };
            self.rows[i].finish(u, Some(delay), back);
        }
    }
    fn reverse(&self, u: Unit, loss: bool) -> (u64, bool) {
        let scenario = self.scenario;
        let ser = serialization(
            load::INPUT_IP + self.v.overhead(),
            if scenario == Scenario::Lan {
                1_000_000_000
            } else {
                10_000_000
            },
        );
        let random = mix(self.seed ^ u.order_id() ^ 0xec03);
        let jitter = if scenario == Scenario::Lan {
            0
        } else {
            random % 2001
        };
        let missed =
            loss && matches!(scenario, Scenario::Loss(_)) && (random >> 16).is_multiple_of(1000);
        if missed && self.v.datagram() {
            return (metrics::CENSORED, true);
        }
        (
            ser + jitter + if missed { scenario.base_us() * 2 } else { 0 },
            false,
        )
    }
    fn offer(&mut self, u: Unit) {
        if let Some(i) = self.time.measured(u.born) {
            if u.class == Class::Interactive {
                let (dt, miss) = self.reverse(u, true);
                self.rows[i].reverse.push(dt);
                self.rows[i].rev_lost += miss as u64;
            }
            self.rows[i].offered(u);
        }
    }
}
struct Faults {
    seed: u64,
    scenario: Scenario,
    time: Period,
    last: Option<u64>,
    remaining: u16,
}
impl Faults {
    fn hit(&mut self, u: Unit, at: u64, book: &mut Book) -> bool {
        if self.remaining > 0 {
            self.remaining -= 1;
            return true;
        }
        match self.scenario {
            Scenario::Loss(n) => {
                u.born < (self.time.warm + self.time.measure) * SECOND
                    && mix(self.seed ^ u.order_id()) % 1000 < u64::from(n)
            }
            Scenario::Burst(n) if u.class == Class::Video => {
                if self.time.measured(u.born).is_none() {
                    return false;
                }
                let offset = (u.born / SECOND) - self.time.warm;
                if !offset.is_multiple_of(5) {
                    return false;
                }
                let event = offset / 5;
                let random = mix(self.seed ^ event);
                let burst = (event + self.seed).is_multiple_of(2);
                let frame = if burst { 0 } else { 1 + (random % 117) as u32 };
                let part = (random >> 16) as u16 % if burst { 95 } else { 16 };
                if self.last != Some(event) && u.index % 120 == frame && u.part == part {
                    self.last = Some(event);
                    self.remaining = n - 1;
                    let m = book.get(u).expect("sample window");
                    m.n3_times.push(at);
                    m.n3_burst += burst as u32;
                    return true;
                }
                false
            }
            _ => false,
        }
    }
}

#[derive(Clone, Copy)]
struct Retry {
    lane: usize,
    due: u64,
    ticket: u64,
    cost: usize,
    source: Unit,
}
struct Blocked {
    unit: Unit,
    arrival: u64,
    ticket: u64,
}
#[derive(Default)]
struct Ordered {
    issued: u64,
    ack: u64,
    watermark: u64,
    blocked: VecDeque<Blocked>,
}
impl Ordered {
    fn deliver(&mut self, u: Unit, at: u64, book: &mut Book) {
        self.watermark = self.watermark.max(at);
        book.arrive(
            u,
            self.watermark
                .saturating_sub(u.born + book.scenario.base_us()),
        );
    }
    fn ready(&mut self, u: Unit, arrival: u64, book: &mut Book) {
        if self.issued > self.ack {
            self.blocked.push_back(Blocked {
                unit: u,
                arrival,
                ticket: self.issued,
            });
        } else {
            self.deliver(u, arrival, book)
        }
    }
    fn repaired(&mut self, ticket: u64, at: u64, book: &mut Book) {
        assert_eq!(self.ack + 1, ticket);
        self.ack = ticket;
        self.watermark = self.watermark.max(at);
        while self.blocked.front().is_some_and(|b| b.ticket <= ticket) {
            let b = self.blocked.pop_front().unwrap();
            self.deliver(b.unit, b.arrival, book);
        }
    }
}

/// Single downstream bottleneck shared by both lanes. TCP repairs pay
/// serialization costs again. A gap blocks its lane only, never the reverse.
struct Link {
    scenario: Scenario,
    v: Variant,
    period: Period,
    seed: u64,
    free: u64,
    repairs: VecDeque<Retry>,
    lanes: [Ordered; 2],
    fault: Faults,
    copies: diversity::Copies,
}
impl Link {
    fn new(v: Variant, scenario: Scenario, period: Period, seed: u64) -> Self {
        Self {
            v,
            scenario,
            period,
            seed,
            free: 0,
            repairs: VecDeque::new(),
            lanes: Default::default(),
            copies: Default::default(),
            fault: Faults {
                seed,
                scenario,
                time: period,
                last: None,
                remaining: 0,
            },
        }
    }
    fn bps(&self, us: u64) -> u64 {
        if self.scenario.step() {
            self.scenario.rate(self.period.measured(us).unwrap_or(0))
        } else {
            self.scenario.initial_bps()
        }
    }
    fn jitter(&self, us: u64) -> u64 {
        if self.scenario == Scenario::Lan {
            0
        } else {
            mix((us / 5_000) ^ self.seed ^ 0x27c1) % 2001
        }
    }
    fn pump(&mut self, now: u64, book: &mut Book) {
        while self.repairs.front().is_some_and(|r| r.due <= now) {
            let item = self.repairs.pop_front().unwrap();
            let start = item.due.max(self.free);
            self.free = start + serialization(item.cost, self.bps(start));
            let at = self.free + self.scenario.base_us() + self.jitter(self.free);
            self.lanes[item.lane].repaired(item.ticket, at, book);
            if let Some(r) = book.get(item.source) {
                r.retx += 1;
                r.bytes += item.cost as u64;
            }
        }
    }
    fn transmit(&mut self, u: Unit, now: u64, book: &mut Book, feedback: &mut Monitor) {
        let cost = u.cost(self.v);
        let wait = self.free.saturating_sub(now);
        let depth = self.scenario.depth_us();
        if let Some(row) = book.get(u) {
            row.sender_wait(u, now);
            row.queue.push(wait.min(depth));
            row.max_unsent = row.max_unsent.max(wait.saturating_sub(depth));
            row.bytes += cost as u64;
        }
        if self.v.datagram() && wait >= depth {
            feedback.tail += 1;
            book.lose(u, Loss::Tail);
            return;
        }
        let start = self.free.max(now);
        self.free = start + serialization(cost, self.bps(start));
        let hit = self.fault.hit(u, start, book);
        feedback.packets += 1;
        feedback.max_wait = feedback.max_wait.max(wait);
        feedback.min_wait = feedback.min_wait.min(wait);
        feedback.bytes += cost as u64;
        if hit && let Some(row) = book.get(u) {
            row.impaired += 1;
        }
        let at = self.free + self.scenario.base_us() + self.jitter(self.free);
        if self.v.datagram() {
            self.record_primary(u, now, (!hit).then_some(at), book);
        } else {
            let index = self.v.lane(u.class);
            let lane = &mut self.lanes[index];
            if hit {
                lane.issued += 1;
                // Optimistic one-RTT selective repair. Original and repair
                // consume the same bottleneck. No synthetic cwnd collapse.
                self.repairs.push_back(Retry {
                    lane: index,
                    due: self.free + self.scenario.base_us() * 2,
                    ticket: lane.issued,
                    cost,
                    source: u,
                });
            }
            lane.ready(u, at, book);
        }
    }
    fn writable_at(&self, pacer: &Pacer) -> u64 {
        if self.v.datagram() {
            return 0;
        }
        let bytes = if self.v.base() {
            128 * 1500
        } else {
            pacer.unsent_limit()
        };
        self.free
            .saturating_sub(self.scenario.depth_us() + serialization(bytes, pacer.rate()))
    }
}

/// 200 ms observation windows. No access to the link rate or impairment seed.
/// Fixed source in every run. A recommendation does not reconfigure the source.
#[derive(Default)]
struct Monitor {
    tick: u64,
    tail: u64,
    min_wait: u64,
    max_wait: u64,
    packets: u64,
    blocked: bool,
    bytes: u64,
    hot: u8,
    cool: u8,
    hold_until: u64,
    demand_bytes: u64,
    demand_bps: u64,
}
impl Monitor {
    fn start() -> Self {
        Self {
            tick: 200_000,
            min_wait: u64::MAX,
            ..Self::default()
        }
    }
    fn update(&mut self, now: u64, book: &mut Book, pacer: &mut Pacer) {
        if now < self.tick {
            return;
        }
        let p = book.time.measured(now - 1);
        let row = p.map(|n| &mut book.rows[n]);
        let threshold = self.tail * 50 > self.packets.max(1)
            || self.blocked
            || (self.min_wait > 3_000 && self.max_wait > 8_000 && self.packets != 0);
        self.hot = if threshold {
            self.hot.saturating_add(1)
        } else {
            0
        };
        self.cool = if !threshold && self.max_wait < 3_000 && self.packets > 0 {
            self.cool.saturating_add(1)
        } else {
            0
        };
        if !book.v.base() && now >= self.hold_until {
            if self.hot >= 2 {
                pacer.retune(now, (pacer.rate() * 85 / 100).max(4_000_000));
                self.hold_until = now + 400_000;
                self.hot = 0;
            } else if self.cool >= 10 && self.bytes * 40 >= pacer.rate() * 8 / 10 {
                let inc = (pacer.rate() / 20).min(1_000_000);
                pacer.retune(now, (pacer.rate() + inc).min(book.scenario.initial_bps()));
                self.hold_until = now + 1_000_000;
            }
        }
        if now.is_multiple_of(SECOND) {
            self.demand_bps = self.demand_bytes * 8;
            self.demand_bytes = 0;
        }
        let alerted = threshold || pacer.rate() < self.demand_bps;
        if let Some(r) = row {
            if !book.v.base() && alerted && r.alert.is_none() {
                r.alert = Some(now.saturating_sub(r.start));
            }
            r.target_bps = pacer.rate();
            r.under_pressure += threshold as u64;
            // bytes per source second are observed on the offered trace.
            let expansion = r.video * (load::VIDEO_IP + book.v.overhead()) as u64;
            let overhead = 120 * (load::INPUT_IP + book.v.overhead())
                + 200 * (load::AUDIO_IP + book.v.overhead());
            let available = (pacer.rate() * 9 / 10).saturating_sub(overhead as u64 * 8);
            r.target_video_bps =
                (u128::from(available) * u128::from(load::SOURCE) * u128::from(now - r.start))
                    .checked_div(u128::from(expansion) * u128::from(SECOND))
                    .unwrap_or(0) as u64;
        }
        self.tick += 200_000;
        self.tail = 0;
        self.max_wait = 0;
        self.min_wait = u64::MAX;
        self.packets = 0;
        self.blocked = false;
        self.bytes = 0;
    }
}

/// Work conserving; wake on source, pacing, deadlines or socket backpressure.
/// Baselines use FIFO and never hold a packet solely to complete a batch.
pub struct Queue {
    v: Variant,
    pub overhead: usize,
    fifo: VecDeque<Unit>,
    ct: Scheduler<Unit>,
    pub pacer: Pacer,
    pub writable: [bool; 5],
}
impl Queue {
    pub fn new(v: Variant, bps: u64, tuning: Tuning) -> Self {
        Self {
            v,
            overhead: v.overhead(),
            fifo: VecDeque::with_capacity(128),
            ct: Scheduler::default(),
            pacer: Pacer::new(0, bps, tuning.burst_us),
            writable: [true; 5],
        }
    }
    pub fn len(&self) -> usize {
        if self.v.base() {
            self.fifo.len()
        } else {
            self.ct.len()
        }
    }
    pub fn push(&mut self, u: Unit, now: u64) -> std::result::Result<(), Loss> {
        if self.v.base() {
            if self.fifo.len() >= 128 {
                return Err(Loss::Full);
            }
            self.fifo.push_back(u);
        } else {
            let mut j = u.job(self.v);
            j.cost = u.ip_len() + self.overhead;
            self.ct.push(j, now, self.pacer.rate()).map_err(|r| {
                if r == conwutun::schedule::DropReason::Full {
                    Loss::Full
                } else {
                    Loss::Deadline
                }
            })?;
        }
        Ok(())
    }
    #[cfg(target_os = "linux")]
    pub fn discard_older_video(&mut self, now: u64, max_age: u64, mut f: impl FnMut(Unit)) {
        let only_video = Class::ALL.map(|c| c == Class::Video);
        while self
            .ct
            .peek(only_video)
            .is_some_and(|j| now.saturating_sub(j.born) > max_age)
        {
            f(self.ct.take(only_video).unwrap().value);
        }
    }
    #[cfg(target_os = "linux")]
    pub fn has_video(&self) -> bool {
        self.ct.video_bytes() != 0
    }
    pub fn expire(&mut self, now: u64, mut f: impl FnMut(Unit)) {
        if !self.v.base() {
            self.ct.expire(now, |j| f(j.value));
        }
    }
    pub fn front(&self) -> Option<Unit> {
        if self.v.base() {
            self.fifo.front().copied()
        } else {
            self.ct.peek(self.writable).map(|j| j.value)
        }
    }
    pub fn next(&mut self, now: u64) -> u64 {
        let Some(u) = self.front() else {
            return u64::MAX;
        };
        if self.v.base() {
            u.born.div_ceil(1000) * 1000
        } else {
            now + self.pacer.wait(now, u.ip_len() + self.overhead, u.class)
        }
    }
    pub fn pop(&mut self, now: u64) -> Unit {
        if self.v.base() {
            self.fifo.pop_front().unwrap()
        } else {
            let j = self.ct.take(self.writable).unwrap();
            assert!(self.pacer.pay(now, j.cost, j.class));
            j.value
        }
    }
    pub fn batch(&mut self, now: u64, mut f: impl FnMut(Unit)) -> usize {
        let first = self.front().unwrap();
        let cap = self.v.batch(&self.pacer, first.ip_len() + self.overhead);
        let mut used = 0;
        let mut count = 0;
        while count < cap {
            let Some(u) = self.front() else { break };
            let bytes = u.cost(self.v) - 52;
            if self.v.lane(u.class) != self.v.lane(first.class)
                || used + bytes > self.v.max_bytes()
                || self.next(now) > now
            {
                break;
            }
            f(self.pop(now));
            used += bytes;
            count += 1;
        }
        assert!(count > 0);
        count
    }
}

fn simulate(
    v: Variant,
    s: Scenario,
    seed: u64,
    tuning: Tuning,
    period: Period,
) -> Result<Vec<Summary>> {
    Ok(simulate_policy(v, s, seed, tuning, period, Policy::default())?.0)
}
fn simulate_policy(
    v: Variant,
    s: Scenario,
    seed: u64,
    tuning: Tuning,
    period: Period,
    policy: Policy,
) -> Result<(Vec<Summary>, diversity::Copies)> {
    let mut src = Source::new(period.seconds(), seed);
    let mut book = Book::new(v, s, period, seed);
    let mut queue = Queue::new(v, s.initial_bps(), tuning);
    let mut link = Link::new(v, s, period, seed);
    link.copies.policy = policy;
    let mut observer = Monitor::start();
    let mut now = 0;
    while src.time() != u64::MAX || queue.len() != 0 || link.next_copy() != u64::MAX {
        link.pump(now, &mut book);
        observer.update(now, &mut book, &mut queue.pacer);
        queue.expire(now, |u| book.lose(u, Loss::Deadline));
        while src.time() <= now {
            src.emit(|u| {
                book.offer(u);
                observer.demand_bytes += u.cost(v) as u64;
                if let Err(loss) = queue.push(u, now) {
                    book.lose(u, loss);
                }
                if let Some(row) = book.get(u) {
                    row.max_jobs = row.max_jobs.max(queue.len());
                }
            });
        }
        if link.next_copy() <= now {
            link.submit_due(now, &mut book, &mut queue.pacer, &mut observer)?;
        }
        let writable = link.writable_at(&queue.pacer);
        let next = queue.next(now).max(writable);
        if next > now {
            if writable > now && queue.len() > 0 {
                observer.blocked = true;
            }
            let wake = src
                .time()
                .min(next)
                .min(link.next_copy())
                .min(observer.tick)
                .min(queue.ct.next_deadline());
            if src.time() == u64::MAX && queue.len() == 0 && link.next_copy() == u64::MAX {
                break;
            }
            ensure!(wake > now && wake != u64::MAX, "non-advancing lab clock");
            now = wake;
            continue;
        }
        let first = queue.front().unwrap();
        let count = queue.batch(now, |u| link.transmit(u, now, &mut book, &mut observer));
        if let Some(row) = book.get(first) {
            row.batches += 1;
            row.max_batch = row.max_batch.max(count);
        }
    }
    link.pump(u64::MAX, &mut book);
    ensure!(
        link.lanes
            .iter()
            .all(|l| l.issued == l.ack && l.blocked.is_empty()),
        "unrepaired stream"
    );
    Ok((book.rows, link.copies))
}
pub fn matrix(dir: &Path, tuning: Tuning) -> Result<()> {
    let mut table = Table::new(dir, "model.csv")?;
    let start = Instant::now();
    for s in Scenario::ALL {
        for seed in 16301u64..=16310 {
            for j in 0..8 {
                let v = Variant::ALL[(j + seed as usize) % 8];
                for (phase, row) in simulate(v, s, seed, tuning, Period::full(s))?
                    .into_iter()
                    .enumerate()
                {
                    let data = row.row(&s.label(), phase, s.base_us())?;
                    if let Scenario::Burst(k) = s {
                        ensure!(
                            row.n3_times.len() == 120
                                && row.n3_burst == 60
                                && row.impaired == u64::from(k) * 120,
                            "burst injection count"
                        );
                    }
                    table.write(&data)?;
                }
            }
            eprintln!(
                "{} seed={} elapsed={:.1}s",
                s.label(),
                seed,
                start.elapsed().as_secs_f64()
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn common_trace_and_injected_gaps() -> Result<()> {
        let t = Period {
            warm: 0,
            measure: 10,
            after: 0,
            phase: 10,
        };
        let mut source = None;
        for s in [Scenario::Lan, Scenario::Burst(6), Scenario::Loss(5)] {
            for v in Variant::ALL {
                let data = simulate(v, s, 16301, SESSION, t)?;
                let row = &data[0];
                row.row("fixture", 0, s.base_us())?;
                assert_eq!(row.input, *source.get_or_insert(row.input));
                if s == Scenario::Lan {
                    assert_eq!(
                        (row.video_late, row.expired, row.full, row.tail),
                        (0, 0, 0, 0)
                    );
                }
                if s == Scenario::Burst(6) {
                    assert_eq!(row.impaired, 12);
                }
                if v.datagram() {
                    assert_eq!((row.retx, row.unrepaired), (0, row.impaired));
                } else {
                    assert_eq!((row.retx, row.unrepaired), (row.impaired, 0));
                }
            }
        }
        Ok(())
    }
    #[test]
    fn reduced_capacity_accounts_all_drops() -> Result<()> {
        let t = Period {
            warm: 0,
            measure: 4,
            after: 0,
            phase: 1,
        };
        for v in [Variant::Base128, Variant::TF2, Variant::DS] {
            for r in simulate(v, Scenario::Step(5000), 16301, SESSION, t)? {
                r.row("fixture", 0, 15_000)?;
            }
        }
        Ok(())
    }
}
