//! One descriptor set, one signed schedule, one winner. There is no public
//! constructor from a port list. Dropping a pending round closes every port.
use super::*;
use crate::admission::{
    Permit,
    batch::{Candidate, STEP_MS, WINDOW_US},
};
use std::time::{SystemTime, UNIX_EPOCH};

pub struct PendingBatch {
    link: StreamLink,
    candidates: Vec<Candidate>,
    pairs: Vec<Pair>,
    anchor: bool,
    exit_hops: u8,
    end_ms: u32,
    step_ms: u16,
    expires: u128,
}

pub struct BatchResult {
    pub link: Option<StreamLink>,
    pub tuple: Option<(SocketAddr, SocketAddr)>,
    pub index: Option<usize>,
    pub phase: Option<u8>,
    pub sent_us: Vec<u64>,
}
fn ms(n: u32) -> Duration {
    Duration::from_millis(u64::from(n))
}

impl PendingBatch {
    pub fn bind(ctrl: &TcpStream, permit: Permit, isn: [u32; 2]) -> io::Result<Self> {
        let grant = permit.bind(ctrl.local_addr()?, ctrl.peer_addr()?)?;
        let (candidates, anchor, end_ms, step_ms) =
            grant.lane.ok_or(io::ErrorKind::PermissionDenied)?;
        let pairs: Vec<_> = candidates
            .iter()
            .map(|c| Pair {
                local: SocketAddr::new(grant.local.ip(), c.source_port),
                peer: c.peer,
                options: grant.options,
            })
            .collect();
        let pair = *pairs.first().ok_or(io::ErrorKind::InvalidInput)?;
        let control = ctrl.local_addr()?;
        if pairs.iter().any(|p| p.local == control) {
            return Err(io::Error::other("source collision"));
        }
        let link = StreamLink {
            hops: None,
            io: os::Driver::open_set(pair, &pairs)?,
            pair,
            flow: Flow::new(true, isn[0], isn[1]),
            clock: Instant::now(),
            stats: StreamCounters::default(),
            closing: false,
        };
        Ok(Self {
            link,
            candidates,
            pairs,
            exit_hops: grant.hops.unwrap_or(2),
            anchor,
            end_ms,
            step_ms: step_ms.max(STEP_MS),
            expires: grant.expires,
        })
    }

    fn send(&mut self, k: usize) -> io::Result<()> {
        let raw = &mut self.link;
        let mut buf = [0; MAX];
        let header = raw.flow.header(SYN, raw.now());
        let hops = if self.anchor { self.exit_hops } else { 64 };
        let n = self.pairs[k]
            .encode_hops(header, &[], &mut buf, hops)
            .ok_or(io::ErrorKind::InvalidData)?;
        raw.io.send(&buf[..n])?;
        raw.flow.sent(SYN, 0);
        raw.stats.syn += 1;
        raw.stats.tx += 1;
        raw.stats.tx_bytes += n as u64;
        Ok(())
    }

    fn winner(&mut self, sent: usize) -> io::Result<Option<usize>> {
        let raw = &mut self.link;
        let mut buf = [0; MAX];
        let n = match raw.io.receive(&mut buf) {
            Err(e) if would_block(&e) => return Ok(None),
            result => result?,
        };
        // The filter also contains future candidates. Only a tuple we have
        // actually opened, carrying the H-bound peer ISN, may win.
        for (k, &pair) in self.pairs[..sent].iter().enumerate() {
            let Some((h, [])) = pair.reverse().parse(&buf[..n]) else {
                continue;
            };
            if h.flags != if self.anchor { SYN } else { SYN_ACK } {
                continue;
            }
            let Action::Reply(flags) = raw.flow.ingest(h, 0) else {
                continue;
            };
            raw.io.commit(pair)?;
            raw.pair = pair;
            raw.stats.rx += 1;
            raw.stats.rx_bytes += n as u64;
            raw.emit(flags, &[])?;
            return Ok(Some(k));
        }
        raw.stats.discarded += 1;
        Ok(None)
    }

    pub fn run(mut self, start: Instant, deadline: Instant) -> io::Result<BatchResult> {
        let now = Instant::now();
        let end = start + ms(self.end_ms);
        let utc = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_millis();
        if start > now
            || now.duration_since(start) > ms(125)
            || end >= deadline
            || deadline.duration_since(start).as_micros() > u128::from(WINDOW_US) + 1_000
            || utc + end.duration_since(now).as_millis() >= self.expires
        {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let mut sent_us = Vec::with_capacity(self.pairs.len());
        let mut next = start;
        loop {
            if interrupted() {
                return Err(io::ErrorKind::Interrupted.into());
            }
            let count = sent_us.len();
            if let Some(k) = self.winner(count)? {
                let phase = self.candidates[k].phase;
                let tuple = (self.link.pair.local, self.link.pair.peer);
                self.link.finish_open(
                    deadline.min(Instant::now() + ms(1400)),
                    Instant::now() + ms(300),
                )?;
                return Ok(BatchResult {
                    link: Some(self.link),
                    tuple: Some(tuple),
                    index: Some(k),
                    phase: Some(phase),
                    sent_us,
                });
            }
            let now = Instant::now();
            if now >= end {
                if count != self.pairs.len() {
                    return Err(io::Error::other("missed candidate slot"));
                }
                return Ok(BatchResult {
                    link: None,
                    tuple: None,
                    index: None,
                    phase: None,
                    sent_us,
                });
            }
            if let Some(c) = self.candidates.get(count) {
                if now >= start + ms(c.stop_ms) {
                    return Err(io::Error::other("candidate slot overrun"));
                }
                next = next.max(start + ms(c.start_ms));
                if now >= next {
                    self.send(count)?;
                    sent_us.push(now.duration_since(start).as_micros() as u64);
                    next = Instant::now() + ms(u32::from(self.step_ms));
                    continue;
                }
            } else {
                next = end;
            }
            self.link
                .io
                .wait(None, next.saturating_duration_since(now).min(ms(10)))?;
        }
    }
}
