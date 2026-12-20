use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, atomic::{AtomicU8, AtomicU64, Ordering}},
    time::{Duration, Instant},
};

pub const SYN: u8 = 1;
pub const RESPONSE: u8 = 2;
pub const RESET: u8 = 4;
pub const TIMEOUT: u8 = 8;
pub const RESET_SENT: u8 = 16;
pub const CANCELLED: u8 = 32;
pub const PASSIVE_HANDOFF: u8 = 64;
const EVENTS: [u8; 7] = [SYN, RESPONSE, RESET, TIMEOUT, RESET_SENT, CANCELLED, PASSIVE_HANDOFF];

pub(crate) struct RoundTimes {
    start: Instant,
    first_syn_ms: AtomicU64,
    last_event_ms: AtomicU64,
    counts: [AtomicU64; EVENTS.len()],
}

#[derive(Clone, Default)]
pub(crate) enum Observations {
    #[default]
    Untracked,
    Tracked(Arc<AtomicU8>, Arc<RoundTimes>),
}

impl Observations {
    pub fn mark(&self, flags: u8) {
        if let Self::Tracked(value, times) = self {
            let previous = value.fetch_or(flags, Ordering::Relaxed);
            let new = flags & !previous;
            if new == 0 { return; }
            for (bit, count) in EVENTS.into_iter().zip(&times.counts) {
                if new & bit != 0 { count.fetch_add(1, Ordering::Relaxed); }
            }
            let elapsed = times.start.elapsed().as_millis() as u64;
            times.last_event_ms.fetch_max(elapsed, Ordering::Relaxed);
            if new & SYN != 0 { times.first_syn_ms.fetch_min(elapsed, Ordering::Relaxed); }
        }
    }
}

struct Round {
    times: Arc<RoundTimes>,
    last: Instant,
    commands: u32,
    reused: u32,
    skipped: u32,
    peers: HashMap<SocketAddr, Arc<AtomicU8>>,
}

impl Round {
    fn summary(&self, id: &str, shutdown: bool, per_attempt: bool) -> serde_json::Value {
        let count = |bit: u8| self.times.counts[bit.trailing_zeros() as usize].load(Ordering::Relaxed);
        let first = self.times.first_syn_ms.load(Ordering::Relaxed);
        let mut summary = serde_json::json!({"event":"round-summary","round":id,"commands":self.commands,
            "firstSynMs":(first != u64::MAX).then_some(first),
            "lastEventMs":EVENTS.into_iter().any(|bit| count(bit) != 0)
                .then(|| self.times.last_event_ms.load(Ordering::Relaxed)),
            "reused":self.reused,"skipped":self.skipped,"firstSyn":count(SYN),"response":count(RESPONSE),
            "rst":count(RESET),"timeout":count(TIMEOUT),"shutdown":shutdown});
        if per_attempt {
            summary["rstSent"] = serde_json::json!(count(RESET_SENT));
            summary["cancelled"] = serde_json::json!(count(CANCELLED));
            if count(PASSIVE_HANDOFF) > 0 {
                summary["passiveHandoff"] = serde_json::json!(count(PASSIVE_HANDOFF));
            }
        }
        summary
    }
}

pub struct RoundCounts {
    rows: HashMap<String, Round>,
    emit: Box<dyn Fn(serde_json::Value) + Send + Sync>,
    per_attempt: bool,
}

impl RoundCounts {
    pub fn new(emit: impl Fn(serde_json::Value) + Send + Sync + 'static) -> Self {
        Self { rows: HashMap::new(), emit: Box::new(emit), per_attempt: false }
    }
    pub fn for_attempts(emit: impl Fn(serde_json::Value) + Send + Sync + 'static) -> Self {
        let mut counts = Self::new(emit);
        counts.per_attempt = true;
        counts
    }
    pub fn command(&mut self, id: &str, peer: SocketAddr, reused: bool, skipped: bool) -> Observations {
        if !valid_id(id) || (self.rows.len() >= 16 && !self.rows.contains_key(id)) { return Default::default(); }
        let row = self.rows.entry(id.to_owned()).or_insert_with(|| Round {
            times: Arc::new(RoundTimes { start: Instant::now(), first_syn_ms: AtomicU64::new(u64::MAX),
                last_event_ms: AtomicU64::new(0), counts: Default::default() }),
            last: Instant::now(), commands: 0, reused: 0, skipped: 0, peers: HashMap::new(),
        });
        row.last = Instant::now();
        row.commands += 1;
        row.reused += u32::from(reused);
        row.skipped += u32::from(skipped);
        if skipped { return Default::default(); }
        if self.per_attempt {
            return if reused { Default::default() } else {
                Observations::Tracked(Arc::default(), row.times.clone())
            };
        }
        if row.peers.len() >= 64 && !row.peers.contains_key(&peer) { return Default::default(); }
        Observations::Tracked(row.peers.entry(peer).or_default().clone(), row.times.clone())
    }

    pub fn flush(&mut self, shutdown: bool) {
        self.rows.retain(|id, row| {
            let active = self.per_attempt && Arc::strong_count(&row.times) > 1;
            if !shutdown && (active || row.last.elapsed() < Duration::from_secs(45)) { return true; }
            (self.emit)(row.summary(id, shutdown, self.per_attempt));
            false
        });
    }
}

impl Drop for RoundCounts {
    fn drop(&mut self) { self.flush(true); }
}

pub fn valid_id(id: &str) -> bool { id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()) }

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reused_targets_and_late_responses_stay_in_the_original_round() {
        let mut rows = RoundCounts::new(|_| {});
        let first = "1".repeat(32);
        let second = "2".repeat(32);
        let peer: SocketAddr = "192.0.2.1:45000".parse().unwrap();
        let sent = rows.command(&first, peer, false, false);
        sent.mark(SYN);
        rows.command(&first, peer, true, false).mark(SYN);
        rows.command(&first, peer, false, true).mark(TIMEOUT);
        rows.command(&second, peer, false, false).mark(TIMEOUT);
        sent.mark(RESPONSE | RESET);
        let old = rows.rows[&first].summary(&first, false, false);
        let new = rows.rows[&second].summary(&second, false, false);
        assert_eq!(old["commands"], 3);
        assert_eq!(old["reused"], 1);
        assert_eq!(old["skipped"], 1);
        assert_eq!(old["firstSyn"], 1);
        assert_eq!(old["response"], 1);
        assert_eq!(old["rst"], 1);
        assert_eq!(old["timeout"], 0);
        assert_eq!(new["firstSyn"], 0);
        assert_eq!(new["rst"], 0);
        assert_eq!(new["timeout"], 1);
        rows.flush(false);
        assert_eq!(rows.rows.len(), 2);
        rows.flush(true);
        assert!(rows.rows.is_empty());
    }

    #[test]
    fn attempts_count_retried_tuples_and_distinguish_sent_and_received_resets() {
        let mut rows = RoundCounts::for_attempts(|_| {});
        let round = "3".repeat(32);
        let peer = "192.0.2.1:45000".parse().unwrap();
        let first = rows.command(&round, peer, false, false);
        first.mark(SYN);
        first.mark(SYN | TIMEOUT | RESET_SENT);
        rows.command(&round, peer, false, false).mark(SYN | RESPONSE | RESET);
        rows.command(&round, peer, false, false).mark(CANCELLED);
        rows.command(&round, peer, false, false).mark(PASSIVE_HANDOFF);
        let summary = rows.rows[&round].summary(&round, false, true);
        assert_eq!(summary["commands"], 4);
        assert_eq!(summary["passiveHandoff"], 1);
        assert_eq!(summary["response"], 1);
        assert_eq!(summary["firstSyn"], 2);
        assert_eq!(summary["cancelled"], 1);
        assert_eq!(summary["timeout"], 1);
        assert_eq!(summary["rst"], 1);
        assert_eq!(summary["rstSent"], 1);
    }
}
