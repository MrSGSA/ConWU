use fake_tcp::HandshakeOptions;
use serde_json::{Map, Value};
use std::{
    collections::HashMap,
    future,
    net::{SocketAddr, SocketAddrV4},
    time::Duration,
};
use tokio::{sync::watch, time::Instant};

use crate::round_counts::valid_id;

pub type PeerKey = (u16, SocketAddr);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PunchOptions {
    pub max_syn_attempts: Option<u8>,
    pub suppress_timeout_rst: bool,
    pub cancel_pending_on_established: bool,
    pub pacing_interval_ms: u64,
    pub timeout_ms: Option<u64>,
    pub retry_interval_ms: Option<u64>,
    pub local_port: Option<u16>,
    pub opening_ttl: Option<u8>,
}

impl PunchOptions {
    pub fn is_controlled_batch(self) -> bool {
        self.suppress_timeout_rst
            && self.cancel_pending_on_established
            && self.max_syn_attempts.is_some_and(|n| (1..=2).contains(&n))
    }
}

impl From<PunchOptions> for HandshakeOptions {
    fn from(options: PunchOptions) -> Self {
        Self {
            max_syn_attempts: options.max_syn_attempts,
            suppress_timeout_rst: options.suppress_timeout_rst,
            timeout_ms: options.timeout_ms,
            retry_interval_ms: options.retry_interval_ms,
            candidate_capacity: options.is_controlled_batch().then_some(512),
            opening_ttl: options.opening_ttl,
        }
    }
}

pub struct Punch {
    pub peer: SocketAddrV4,
    pub greeting: Vec<u8>,
    pub probe: Option<String>,
    pub round: Option<String>,
    pub options: PunchOptions,
}

pub enum Command {
    Punch(Punch),
    Protect(SocketAddrV4, String),
}

pub fn parse(line: &[u8]) -> Option<Command> {
    fn take_id(fields: &mut Map<String, Value>, name: &str) -> Option<String> {
        let value = fields.remove(name)?;
        Some(value.as_str().filter(|id| valid_id(id))?.to_owned())
    }

    let mut fields: Map<String, Value> = serde_json::from_slice(line).ok()?;
    let peer: SocketAddrV4 = fields.remove("peer")?.as_str()?.parse().ok()?;
    if peer.port() == 0 || peer.ip().is_unspecified() || peer.ip().is_loopback()
        || peer.ip().is_multicast() || peer.ip().is_broadcast()
    {
        return None;
    }
    let kind = fields.remove("command")?;
    let mut greeting = Vec::new();
    let (probe, round) = match kind.as_str()? {
        "protect" => {
            let id = fields.remove("id")?;
            let id = id.as_str().filter(|id| valid_id(id))?;
            return fields.is_empty().then(|| Command::Protect(peer, id.into()));
        }
        "probe" => (Some(take_id(&mut fields, "id")?), None),
        "round-punch" => (None, Some(take_id(&mut fields, "round")?)),
        "round-probe" => (Some(take_id(&mut fields, "id")?), Some(take_id(&mut fields, "round")?)),
        "punch" => {
            if let Some(hello) = fields.remove("hello") {
                let hello = hello.as_str().filter(|text| !text.is_empty() && text.len() <= 256
                    && text.len() % 2 == 0 && text.bytes().all(|byte| byte.is_ascii_hexdigit()))?;
                greeting = (0..hello.len()).step_by(2)
                    .map(|index| u8::from_str_radix(&hello[index..index + 2], 16).unwrap()).collect();
            }
            (None, None)
        }
        _ => return None,
    };
    let options: PunchOptions = serde_json::from_value(Value::Object(fields)).ok()?;
    HandshakeOptions::from(options).deadline()?;
    if options.local_port.is_some_and(|p| p < 1024)
        || options.opening_ttl.is_some_and(|ttl| !(1..=8).contains(&ttl))
        || options.retry_interval_ms.is_some_and(|ms| ms == 0 || ms > 10_000)
    {
        return None;
    }
    Some(Command::Punch(Punch { peer, greeting, probe, round, options }))
}

#[derive(Default)]
struct Progress {
    next_turn: u64,
    last_syn: Option<Instant>,
    winner: Option<PeerKey>,
    cancel_pending: bool,
}

impl Progress {
    fn stopped(&self) -> bool {
        self.cancel_pending && self.winner.is_some()
    }
}

pub struct Round {
    progress: watch::Sender<Progress>,
    next_ticket: u64,
    pacing: Duration,
    last_command: Instant,
}

impl Round {
    fn new() -> Self {
        Self {
            progress: watch::channel(Progress::default()).0,
            next_ticket: 0,
            pacing: Duration::ZERO,
            last_command: Instant::now(),
        }
    }

    pub fn configure(&mut self, options: PunchOptions) {
        self.last_command = Instant::now();
        if options.cancel_pending_on_established {
            self.progress.send_if_modified(|state| {
                !std::mem::replace(&mut state.cancel_pending, true)
            });
        }
        if options.pacing_interval_ms != 0 {
            self.pacing = Duration::from_millis(options.pacing_interval_ms);
        }
    }

    pub fn cancelled(&self, peer: PeerKey, reused: bool) -> bool {
        let state = self.progress.borrow();
        state.stopped() && !(reused && state.winner == Some(peer))
    }

    pub fn schedule(&mut self) -> Schedule {
        let turn = (!self.pacing.is_zero()).then(|| {
            let ticket = self.next_ticket;
            self.next_ticket += 1;
            (ticket, self.pacing)
        });
        Schedule { progress: Some(self.progress.clone()), turn }
    }
}

#[derive(Default)]
pub struct Rounds(HashMap<String, Round>);

impl Rounds {
    pub fn get(&mut self, id: &str) -> &mut Round {
        // Live rounds also own peer slots. Keep a bounded history so commands
        // already in transit can still see a winner after its tasks finish.
        if self.0.len() >= 80 && !self.0.contains_key(id)
            && let Some(oldest) = self.0.iter().filter(|(_, row)| row.progress.sender_count() == 1)
                .min_by_key(|(_, row)| row.last_command).map(|(id, _)| id.clone())
        {
            self.0.remove(&oldest);
        }
        self.0.entry(id.to_owned()).or_insert_with(Round::new)
    }

    pub fn expire(&mut self) {
        self.0.retain(|_, row| row.progress.sender_count() > 1
            || row.last_command.elapsed() < Duration::from_secs(45));
    }
}

#[derive(Default)]
pub struct Schedule {
    progress: Option<watch::Sender<Progress>>,
    turn: Option<(u64, Duration)>,
}

impl Schedule {
    pub async fn ready(&self) {
        if let (Some(progress), Some((ticket, interval))) = (&self.progress, self.turn) {
            let mut receiver = progress.subscribe();
            let last_syn = receiver.wait_for(|state| state.next_turn == ticket)
                .await.expect("round sender held").last_syn;
            if let Some(last_syn) = last_syn {
                let due = last_syn + interval;
                let now = Instant::now();
                if due > now {
                    tokio::time::sleep_until(due.into()).await;
                }
            }
        }
    }

    pub async fn cancelled(&self) {
        if let Some(progress) = &self.progress {
            drop(progress.subscribe().wait_for(Progress::stopped).await);
        } else {
            future::pending::<()>().await;
        }
    }

    pub fn submitted(&self) {
        let now = Instant::now();
        let stamp = match (&self.progress, self.turn) {
            (Some(progress), Some((_, interval))) if !interval.is_zero() => {
                let prev = progress.borrow().last_syn;
                match prev {
                    Some(prev) if now.saturating_duration_since(prev) <= Duration::from_millis(250) => {
                        let floor = now.checked_sub(interval.saturating_mul(6)).unwrap_or(now);
                        (prev + interval).max(floor)
                    }
                    _ => now,
                }
            }
            _ => now,
        };
        self.advance(Some(stamp));
    }

    pub fn release_turn(&self) {
        self.advance(None);
    }

    fn advance(&self, sent: Option<Instant>) {
        if let Some(progress) = &self.progress {
            progress.send_if_modified(|state| {
                if let Some(sent) = sent {
                    state.last_syn = state.last_syn.max(Some(sent));
                }
                if self.turn.is_some_and(|(ticket, _)| ticket == state.next_turn) {
                    state.next_turn += 1;
                    return true;
                }
                false
            });
        }
    }

    pub fn established(&self, peer: PeerKey) {
        if let Some(progress) = &self.progress {
            progress.send_if_modified(|state| {
                if state.winner.is_some() { return false; }
                state.winner = Some(peer);
                true
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tokio::time::timeout;

    #[test]
    fn command_options_are_optional_and_keep_ids_and_greetings() {
        let round = "A".repeat(32);
        let id = "B".repeat(32);
        let peer = "192.0.2.1:43000";
        let legacy = json!({"command":"punch","peer":peer,"hello":"01fe"});
        let Some(Command::Punch(punch)) = parse(&serde_json::to_vec(&legacy).unwrap()) else {
            panic!("legacy punch");
        };
        assert_eq!(punch.options, PunchOptions::default());
        assert_eq!(punch.greeting, [1, 254]);
        let mut configured = json!({"command":"round-probe","peer":peer,"round":round,"id":id,
            "max_syn_attempts":1,"suppress_timeout_rst":true,
            "cancel_pending_on_established":true,"pacing_interval_ms":20});
        let Some(Command::Punch(punch)) = parse(&serde_json::to_vec(&configured).unwrap()) else {
            panic!("configured round probe");
        };
        assert_eq!(punch.round, Some(round));
        assert_eq!(punch.probe, Some(id));
        assert_eq!(punch.options, PunchOptions {
            max_syn_attempts: Some(1),
            suppress_timeout_rst: true,
            cancel_pending_on_established: true,
            pacing_interval_ms: 20,
            timeout_ms: None,
            retry_interval_ms: None,
            local_port: None, opening_ttl: None,
        });
        configured["max_syn_attempts"] = json!(256);
        assert!(parse(&serde_json::to_vec(&configured).unwrap()).is_none());
    }

    #[test]
    fn command_rejects_deadlines_outside_the_supported_range() {
        let mut command = json!({"command":"punch","peer":"192.0.2.1:43000"});
        for timeout_ms in [1, 10_000] {
            command["timeout_ms"] = json!(timeout_ms);
            let Some(Command::Punch(punch)) = parse(&serde_json::to_vec(&command).unwrap()) else {
                panic!("valid deadline rejected");
            };
            assert_eq!(punch.options.timeout_ms, Some(timeout_ms));
            assert_eq!(HandshakeOptions::from(punch.options).deadline(), Some(Duration::from_millis(timeout_ms)));
        }
        for timeout_ms in [0, 10_001] {
            command["timeout_ms"] = json!(timeout_ms);
            assert!(parse(&serde_json::to_vec(&command).unwrap()).is_none());
        }
    }

    #[tokio::test]
    async fn paced_tickets_follow_submissions_and_cancel_only_their_round() {
        let mut round = Round::new();
        round.configure(PunchOptions {
            cancel_pending_on_established: true,
            pacing_interval_ms: 20,
            ..Default::default()
        });
        let first = round.schedule();
        let second = round.schedule();
        let third = round.schedule();
        assert!(timeout(Duration::from_millis(5), second.ready()).await.is_err());
        first.ready().await;
        let sent = Instant::now();
        first.submitted();
        second.ready().await;
        assert!(sent.elapsed() >= Duration::from_millis(20));
        second.release_turn();
        third.ready().await;

        let other = Round::new().schedule();
        let remote = "192.0.2.1:43000".parse().unwrap();
        let winner = (43001, remote);
        first.established(winner);
        second.cancelled().await;
        third.cancelled().await;
        assert!(round.cancelled(winner, false));
        assert!(!round.cancelled(winner, true));
        assert!(round.cancelled((43002, remote), true));
        assert!(timeout(Duration::from_millis(5), other.cancelled()).await.is_err());
    }
}
