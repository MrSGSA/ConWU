//! Bounded single-owner scheduling shared between the memory engine and lab.
use crate::wire::{Class, MTU};
use std::{cell::RefCell, collections::VecDeque, rc::Rc};

pub const BLOCK: usize = 1536;
pub const DATA: usize = 512;
pub const RESERVED: usize = 64;
pub const MSS: usize = 1500;
/// One 60 Mbps media segment serializes in ~171 µs. Limit the
/// short-term grant; never shrink below one full legal packet.
pub const BURST_US: u64 = 250;

type Free = Rc<RefCell<Vec<Box<[u8; BLOCK]>>>>;
pub struct Pool {
    free: [Free; 2],
    max: [usize; 2],
}
impl Default for Pool {
    fn default() -> Self {
        Self::new(DATA, RESERVED)
    }
}
impl Pool {
    pub fn new(data: usize, system: usize) -> Self {
        let max = [data, system];
        Self {
            max,
            free: max
                .map(|n| Rc::new(RefCell::new((0..n).map(|_| Box::new([0; BLOCK])).collect()))),
        }
    }
    pub fn copy(&self, c: Class, b: &[u8]) -> Option<Lease> {
        if b.len() > BLOCK {
            return None;
        }
        let free = &self.free[usize::from(c == Class::System)];
        let mut block = free.borrow_mut().pop()?;
        block[..b.len()].copy_from_slice(b);
        Some(Lease {
            free: free.clone(),
            block: Some(block),
            n: b.len(),
        })
    }
    pub fn used(&self) -> usize {
        self.max.iter().sum::<usize>() - self.free.iter().map(|f| f.borrow().len()).sum::<usize>()
    }
}
pub struct Lease {
    free: Free,
    block: Option<Box<[u8; BLOCK]>>,
    n: usize,
}
impl AsRef<[u8]> for Lease {
    fn as_ref(&self) -> &[u8] {
        &self.block.as_ref().expect("owned storage")[..self.n]
    }
}
impl Drop for Lease {
    fn drop(&mut self) {
        if let Some(mut block) = self.block.take() {
            block[..self.n].fill(0);
            self.free.borrow_mut().push(block);
        }
    }
}

pub fn serialization(bytes: usize, bps: u64) -> u64 {
    (bytes as u64 * 8_000_000).div_ceil(bps.max(1))
}
/// Credit in millionths of a bit, to avoid dependence on wakeup frequency.
pub struct Pacer {
    last: u64,
    credit: i64,
    bps: u64,
    burst_us: u64,
}
impl Pacer {
    pub fn new(now: u64, bps: u64, burst_us: u64) -> Self {
        let mut p = Self {
            last: now,
            credit: 0,
            bps: bps.clamp(1, 100_000_000_000),
            burst_us: burst_us.min(10_000),
        };
        p.credit = p.limit();
        p
    }
    fn limit(&self) -> i64 {
        ((self.bps * self.burst_us) as i64)
            .clamp(MSS as i64 * 8_000_000, 4 * MSS as i64 * 8_000_000)
    }
    pub fn burst_bytes(&self) -> usize {
        (self.limit() / 8_000_000) as usize
    }
    pub fn rate(&self) -> u64 {
        self.bps
    }
    pub fn retune(&mut self, now: u64, bps: u64) {
        self.refill(now);
        self.bps = bps.clamp(1, 100_000_000_000);
        self.credit = self.credit.min(self.limit());
    }
    fn refill(&mut self, now: u64) {
        self.refill_to(now, self.limit());
    }
    /// Retain actual elapsed credit only for a writer that ran out of
    /// tokens with a live job. One coalesced tick at most, never > 4 MSS.
    /// New bursts after idle still start with the normal 250 us ceiling.
    pub(crate) fn resume_queued(&mut self, now: u64) {
        let tick = (self.bps * 1_000).min(4 * MSS as u64 * 8_000_000);
        self.refill_to(now, self.limit().max(tick as i64));
    }
    fn refill_to(&mut self, now: u64, ceiling: i64) {
        if now <= self.last {
            return;
        }
        let delta = now - self.last;
        self.last = now;
        let increment = delta.saturating_mul(self.bps).min(i64::MAX as u64) as i64;
        self.credit = ceiling.min(self.credit.saturating_add(increment));
    }
    pub fn wait(&mut self, now: u64, cost: usize, c: Class) -> u64 {
        self.refill(now);
        debug_assert!(cost <= MSS);
        let loan = if matches!(c, Class::System | Class::Interactive) {
            MSS
        } else {
            0
        };
        (((cost as i64 - loan as i64) * 8_000_000 - self.credit).max(0) as u64).div_ceil(self.bps)
    }
    pub fn pay(&mut self, now: u64, cost: usize, c: Class) -> bool {
        if cost > MSS || self.wait(now, cost, c) != 0 {
            return false;
        }
        self.credit -= cost as i64 * 8_000_000;
        true
    }
    pub fn batch_limit(&self, cost: usize) -> usize {
        (self.burst_bytes() / cost.max(1)).clamp(1, 4)
    }
    pub fn unsent_limit(&self) -> usize {
        (2 * MSS).max((self.bps / 4000) as usize)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropReason {
    Full,
    Deadline,
    Pool,
    Stopped,
    Invalid,
    NoRoute,
    Duplicate,
    Stale,
}
pub struct Job<T> {
    pub value: T,
    pub class: Class,
    pub flow: u16,
    pub cost: usize,
    pub born: u64,
}
impl<T> Job<T> {
    pub fn deadline(&self) -> u64 {
        self.class.deadline(self.born)
    }
}
struct Flow<T> {
    id: u16,
    deficit: usize,
    q: VecDeque<Job<T>>,
}
pub struct Scheduler<T> {
    q: [VecDeque<Job<T>>; 4],
    other: VecDeque<Flow<T>>,
    other_count: usize,
    video_bytes: usize,
    shedding: bool,
    shed: u64,
    ordinary_wait: u8,
    priority_bytes: usize,
}
impl<T> Default for Scheduler<T> {
    fn default() -> Self {
        Self {
            q: std::array::from_fn(|_| VecDeque::new()),
            other: VecDeque::new(),
            other_count: 0,
            video_bytes: 0,
            shedding: false,
            shed: 0,
            ordinary_wait: 0,
            priority_bytes: 0,
        }
    }
}
impl<T> Scheduler<T> {
    pub fn len(&self) -> usize {
        self.q.iter().map(VecDeque::len).sum::<usize>() + self.other_count
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    pub fn gate_drops(&self) -> u64 {
        self.shed
    }
    pub fn video_bytes(&self) -> usize {
        self.video_bytes
    }
    pub fn push(&mut self, j: Job<T>, now: u64, rate: u64) -> Result<(), DropReason> {
        self.push_reserved(j, now, rate, 0)
    }
    /// One owner. When a wide virtual packet requires two sealed records,
    /// reserve the trailing piece in the same admission decision.
    pub(crate) fn push_reserved(
        &mut self,
        j: Job<T>,
        now: u64,
        rate: u64,
        tail: usize,
    ) -> Result<(), DropReason> {
        let extra = usize::from(tail != 0);
        if tail > MSS || j.cost == 0 || j.cost > MSS || now < j.born {
            return Err(DropReason::Invalid);
        }
        if now >= j.deadline() {
            return Err(DropReason::Deadline);
        }
        let sys = self.q[0].len();
        if (j.class == Class::System && sys + extra >= RESERVED)
            || (j.class != Class::System && self.len() - sys + extra >= DATA)
        {
            return Err(DropReason::Full);
        }
        if j.class == Class::Video {
            let limit = ((rate / 320) as usize).clamp(4 * MTU, 256 * 1024);
            // Under persistent overload, making room for a few fragments
            // every tick can damage *every* frame. Close video admission
            // until the oldest backlog drains from 3T toward one T. Never
            // inspect or infer frame IDs. Audio/control still have access.
            if self.shedding && self.video_bytes > limit / 3 {
                self.shed += 1;
                return Err(DropReason::Full);
            }
            self.shedding = self.video_bytes + j.cost + tail > limit;
            if self.shedding {
                self.shed += 1;
                return Err(DropReason::Full);
            }
            if now.saturating_add(serialization(
                self.video_bytes + if extra == 0 { 0 } else { j.cost },
                rate,
            )) >= j.deadline()
            {
                return Err(DropReason::Deadline);
            }
            self.video_bytes += j.cost;
        }
        if j.class == Class::Other {
            let i = if let Some(i) = self.other.iter().position(|f| f.id == j.flow) {
                i
            } else {
                if self.other.len() >= 64 {
                    return Err(DropReason::Full);
                }
                self.other.push_back(Flow {
                    id: j.flow,
                    deficit: 0,
                    q: VecDeque::new(),
                });
                self.other.len() - 1
            };
            self.other[i].q.push_back(j);
            self.other_count += 1;
        } else {
            self.q[j.class as usize].push_back(j);
        }
        Ok(())
    }
    pub fn next_deadline(&self) -> u64 {
        self.q[2..]
            .iter()
            .filter_map(|q| q.front().map(Job::deadline))
            .min()
            .unwrap_or(u64::MAX)
    }
    pub fn expire(&mut self, now: u64, mut drop: impl FnMut(Job<T>)) {
        for c in [Class::Audio, Class::Video] {
            let q = &mut self.q[c as usize];
            while q.front().is_some_and(|j| j.deadline() <= now) {
                let j = q.pop_front().unwrap();
                if c == Class::Video {
                    self.video_bytes -= j.cost;
                }
                drop(j);
            }
        }
    }
    fn choose(&self, writable: [bool; 5]) -> Option<Class> {
        let ready = |i: usize| {
            writable[i]
                && if i == 4 {
                    self.other_count > 0
                } else {
                    !self.q[i].is_empty()
                }
        };
        if ready(0) {
            return Some(Class::System);
        }
        if ready(4) && self.ordinary_wait >= 7 {
            return Some(Class::Other);
        }
        if self.priority_bytes >= 4 * MTU && ready(3) {
            if ready(2) && self.q[2][0].deadline() <= self.q[3][0].deadline() {
                return Some(Class::Audio);
            }
            return Some(Class::Video);
        }
        (1..5).find(|&i| ready(i)).map(|i| Class::ALL[i])
    }
    pub fn peek(&self, writable: [bool; 5]) -> Option<&Job<T>> {
        match self.choose(writable)? {
            Class::Other => self.other.front()?.q.front(),
            c => self.q[c as usize].front(),
        }
    }
    pub fn take(&mut self, writable: [bool; 5]) -> Option<Job<T>> {
        let c = self.choose(writable)?;
        let j = if c == Class::Other {
            let mut f = self.other.pop_front()?;
            let item = f.q.pop_front()?;
            if f.deficit < item.cost {
                f.deficit += MSS;
            }
            f.deficit -= item.cost;
            if let Some(next) = f.q.front() {
                if f.deficit >= next.cost {
                    self.other.push_front(f)
                } else {
                    self.other.push_back(f)
                }
            }
            self.other_count -= 1;
            self.ordinary_wait = 0;
            item
        } else {
            if c != Class::System && self.other_count != 0 {
                self.ordinary_wait = self.ordinary_wait.saturating_add(1);
            }
            self.q[c as usize].pop_front()?
        };
        if c == Class::Video {
            self.video_bytes -= j.cost;
        }
        if matches!(c, Class::Audio | Class::Interactive) {
            self.priority_bytes = (self.priority_bytes + j.cost).min(4 * MTU);
        } else if c != Class::System {
            self.priority_bytes = 0;
        }
        Some(j)
    }
    pub fn drain(&mut self, mut f: impl FnMut(Job<T>)) {
        while let Some(j) = self.take([true; 5]) {
            f(j);
        }
    }
}
