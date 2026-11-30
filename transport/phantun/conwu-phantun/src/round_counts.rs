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

struct RoundTimes {
    start: Instant,
    first_syn_ms: AtomicU64,
    last_event_ms: AtomicU64,
}

#[derive(Clone, Default)]
pub struct Observations(Option<(Arc<AtomicU8>, Arc<RoundTimes>)>);

impl Observations {
    pub fn tracked(&self) -> bool { self.0.is_some() }
    pub fn mark(&self, flags: u8) {
        if let Some((value, times)) = &self.0 {
            let previous = value.fetch_or(flags, Ordering::Relaxed);
            if flags & !previous == 0 { return; }
            let elapsed = times.start.elapsed().as_millis() as u64;
            times.last_event_ms.fetch_max(elapsed, Ordering::Relaxed);
            if flags & SYN != 0 { times.first_syn_ms.fetch_min(elapsed, Ordering::Relaxed); }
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
    fn summary(&self, id: &str, shutdown: bool) -> serde_json::Value {
        let count = |bit| self.peers.values().filter(|p| p.load(Ordering::Relaxed) & bit != 0).count();
        let first = self.times.first_syn_ms.load(Ordering::Relaxed);
        serde_json::json!({"event":"round-summary","round":id,"commands":self.commands,
            "firstSynMs":(first != u64::MAX).then_some(first),
            "lastEventMs":self.peers.values().any(|p| p.load(Ordering::Relaxed) != 0)
                .then(|| self.times.last_event_ms.load(Ordering::Relaxed)),
            "reused":self.reused,"skipped":self.skipped,"firstSyn":count(SYN),"response":count(RESPONSE),
            "rst":count(RESET),"timeout":count(TIMEOUT),"shutdown":shutdown})
    }
}

pub struct RoundCounts {
    rows: HashMap<String, Round>,
    emit: Box<dyn Fn(serde_json::Value) + Send + Sync>,
}

impl RoundCounts {
    pub fn new(emit: impl Fn(serde_json::Value) + Send + Sync + 'static) -> Self {
        Self { rows: HashMap::new(), emit: Box::new(emit) }
    }
    pub fn command(&mut self, id: &str, peer: SocketAddr, reused: bool, skipped: bool) -> Observations {
        if !valid_id(id) || (self.rows.len() >= 16 && !self.rows.contains_key(id)) { return Default::default(); }
        let row = self.rows.entry(id.to_owned()).or_insert_with(|| Round {
            times: Arc::new(RoundTimes { start: Instant::now(), first_syn_ms: AtomicU64::new(u64::MAX),
                last_event_ms: AtomicU64::new(0) }),
            last: Instant::now(), commands: 0, reused: 0, skipped: 0, peers: HashMap::new(),
        });
        row.last = Instant::now();
        row.commands += 1;
        row.reused += u32::from(reused);
        row.skipped += u32::from(skipped);
        if skipped || (row.peers.len() >= 64 && !row.peers.contains_key(&peer)) { return Default::default(); }
        Observations(Some((row.peers.entry(peer).or_default().clone(), row.times.clone())))
    }

    pub fn flush(&mut self, shutdown: bool) {
        self.rows.retain(|id, row| {
            if !shutdown && row.last.elapsed() < Duration::from_secs(45) { return true; }
            (self.emit)(row.summary(id, shutdown));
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
        let old = rows.rows[&first].summary(&first, false);
        let new = rows.rows[&second].summary(&second, false);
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
}
