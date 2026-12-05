use crate::raw::{Control, PhantunPunchOptions};
use anyhow::Result;
use conwu_core::nat_tcp_punch::collision::{self, PortHint, SprayPermutation};
use serde::Serialize;
use std::{collections::HashSet, net::SocketAddrV4, sync::{Arc, Mutex}, time::{Duration, Instant}};
use tokio::time;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

const ZERO_RESPONSE_LIMIT: usize = 2;
const NATIVE_PRESSURE_COOLDOWN: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Level {
    Normal,
    Gentle,
}

pub(crate) fn budget(level: Level, kernel: bool, pressure: bool) -> (usize, usize, Duration) {
    let (open, spray, pace) = match (kernel, level, pressure) {
        (false, Level::Gentle, _) => (96, 384, 8),
        (false, Level::Normal, true) => (128, 512, 3),
        (false, Level::Normal, false) => (collision::EDM_OPEN_PORTS, collision::STRATA_COUNT, 3),
        (true, Level::Gentle, _) => (96, 192, 18),
        (true, Level::Normal, _) => (128, 192, 12),
    };
    (open, spray, Duration::from_millis(pace))
}

#[derive(Default)]
pub(crate) struct Backoff(Mutex<History>);

#[derive(Default)]
struct History {
    latest: u64,
    responded: u64,
    zero: Vec<u64>,
    native_pressure: Option<(u64, Instant)>,
}

impl Backoff {
    pub(crate) fn begin(self: &Arc<Self>) -> Round {
        let mut history = self.0.lock().unwrap();
        history.latest += 1;
        let level = if history.zero.len() >= ZERO_RESPONSE_LIMIT { Level::Gentle } else { Level::Normal };
        Round { number: history.latest, level, backoff: self.clone(), progress: Arc::default(), spray: Arc::default() }
    }

    pub(crate) fn connected(&self) {
        let mut history = self.0.lock().unwrap();
        history.responded = history.latest;
        history.zero.clear();
        history.native_pressure = None;
    }

    fn response(&self, number: u64) {
        let mut history = self.0.lock().unwrap();
        history.responded = history.responded.max(number);
        let responded = history.responded;
        history.zero.retain(|&failed| failed > responded);
        if history.native_pressure.is_some_and(|(round, _)| round <= responded) {
            history.native_pressure = None;
        }
    }

    fn zero(&self, number: u64) {
        let mut history = self.0.lock().unwrap();
        if number <= history.responded || history.zero.contains(&number) { return; }
        history.zero.push(number);
        history.zero.sort_unstable();
        if history.zero.len() > ZERO_RESPONSE_LIMIT { history.zero.remove(0); }
    }
}

#[derive(Default)]
struct Progress {
    pending: usize,
    zero_batches: usize,
    inconclusive: bool,
    exhausted: bool,
}

#[derive(Clone)]
pub(crate) struct Round {
    number: u64,
    pub(crate) level: Level,
    backoff: Arc<Backoff>,
    progress: Arc<Mutex<Progress>>,
    spray: Arc<Mutex<Option<Spray>>>,
}

struct Spray {
    order: SprayPermutation,
    used: HashSet<u16>,
}

pub(crate) struct Batch<'a> {
    pub round: Uuid,
    pub index: usize,
    pub subround: Uuid,
    pub sprayer: bool,
    pub pressure: bool,
    pub opening_ttl: Option<u8>,
    pub opener_attempts: u8,
    pub hint: Option<&'a PortHint>,
    pub range: Option<crate::model::LocalPortRange>,
}

impl Round {
    pub(crate) fn native_level(&self) -> Level {
        let history = self.backoff.0.lock().unwrap();
        if history.native_pressure.is_some_and(|(_, until)| Instant::now() < until) {
            Level::Gentle
        } else {
            Level::Normal
        }
    }

    pub(crate) fn native_result(&self, response: usize, pressure: bool) {
        if response > 0 {
            self.backoff.response(self.number);
        } else if pressure {
            let mut history = self.backoff.0.lock().unwrap();
            if self.number > history.responded
                && history.native_pressure.is_none_or(|(round, _)| round <= self.number)
            {
                history.native_pressure = Some((self.number, Instant::now() + NATIVE_PRESSURE_COOLDOWN));
            }
        }
    }

    pub(crate) fn spray_ports(&self, parent: Uuid, index: usize, count: usize, hint: Option<&PortHint>) -> Vec<u16> {
        let mut state = self.spray.lock().unwrap();
        let (left, right) = parent.as_u64_pair();
        let spray = state.get_or_insert_with(|| Spray {
            order: SprayPermutation::new(left ^ right.rotate_left(17)), used: HashSet::new(),
        });
        let ports = spray.order.spray(index, count, hint, &spray.used);
        spray.used.extend(ports.iter().copied());
        ports
    }

    pub(crate) fn zero_response(&self) -> bool {
        let progress = self.progress.lock().unwrap();
        progress.pending == 0 && progress.zero_batches > 0 && !progress.inconclusive
    }

    pub(crate) fn registered(&self) {
        self.progress.lock().unwrap().pending += 1;
    }

    pub(crate) fn reported(&self, first_syn: u64, response: u64) {
        let mut progress = self.progress.lock().unwrap();
        progress.pending -= 1;
        if response > 0 {
            progress.inconclusive = true;
            self.backoff.response(self.number);
        } else if first_syn > 0 {
            progress.zero_batches += 1;
        } else {
            progress.inconclusive = true;
        }
        self.record_if_complete(&progress);
    }

    pub(crate) fn exhausted(&self) {
        let mut progress = self.progress.lock().unwrap();
        progress.exhausted = true;
        self.record_if_complete(&progress);
    }

    pub(crate) fn connected(&self) {
        self.backoff.response(self.number);
    }

    fn record_if_complete(&self, progress: &Progress) {
        if progress.exhausted && progress.pending == 0
            && progress.zero_batches > 0 && !progress.inconclusive
        {
            self.backoff.zero(self.number);
        }
    }

    pub(crate) async fn queue(
        &self, control: &Control, target: SocketAddrV4, source: SocketAddrV4, batch: Batch<'_>, stop: &CancellationToken,
    ) -> Result<usize> {
        let seed = u64::from_le_bytes(conwu_core::crypto::random::<8>());
        let gentle = self.level == Level::Gentle;
        let (open, spray, pacing) = budget(self.level, false, batch.pressure);
        let count = if batch.sprayer { spray } else { open };
        let ports = if batch.sprayer {
            self.spray_ports(batch.round, batch.index, count, batch.hint)
        } else {
            opener_ports(seed, source, count, batch.range)
        };
        let options = PhantunPunchOptions {
            opening_ttl: if batch.sprayer { None } else { batch.opening_ttl },
            ..PhantunPunchOptions::collision(batch.sprayer, if gentle { 1 } else { batch.opener_attempts }, pacing)
        };
        let mut queued = 0;
        for port in ports {
            if gentle && queued == count / 2 {
                // Let the first group drain before sending the second. Both
                // groups keep the same worker cancellation and scheduling ID.
                tokio::select! {
                    _ = stop.cancelled() => break,
                    _ = time::sleep(pacing * queued as u32 + Duration::from_millis(150)) => {}
                }
            }
            if stop.is_cancelled() { break; }
            let (peer, options) = if batch.sprayer {
                (SocketAddrV4::new(*target.ip(), port), options)
            } else {
                (target, PhantunPunchOptions { local_port: Some(port), ..options })
            };
            control.round_punch_with_options(peer.into(), batch.subround, options).await?;
            queued += 1;
        }
        Ok(queued)
    }
}

pub(crate) fn opener_ports(
    seed: u64, source: SocketAddrV4, count: usize, range: Option<crate::model::LocalPortRange>,
) -> Vec<u16> {
    let Some(range) = range else {
        return collision::opener_local_ports_count(seed, source.port(), count);
    };
    let mut reserved = Vec::with_capacity(count);
    for port in range.ports(0).filter(|port| *port != source.port()) {
        if let Ok(listener) = std::net::TcpListener::bind((*source.ip(), port)) {
            reserved.push((port, listener));
            if reserved.len() == count { break; }
        }
    }
    if reserved.len() < count {
        tracing::warn!(purpose = "collision", preferred = reserved.len(), requested = count,
            "本地端口区间用尽，使用系统动态端口");
        while reserved.len() < count {
            let Ok(listener) = std::net::TcpListener::bind((*source.ip(), 0)) else { break; };
            let Ok(address) = listener.local_addr() else { break; };
            if address.port() != source.port() {
                reserved.push((address.port(), listener));
            }
        }
    }
    reserved.into_iter().map(|(port, _)| port).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_uses_complete_zero_response_rounds_and_discards_stale_results() {
        let network = Arc::new(Backoff::default());
        let first = network.begin();
        first.registered();
        first.registered();
        first.reported(30, 0);
        first.exhausted();
        assert_eq!(network.begin().level, Level::Normal);
        first.reported(50, 0);
        let second = network.begin();
        second.registered();
        second.reported(70, 0);
        second.exhausted();
        assert_eq!(network.begin().level, Level::Gentle);
        assert_eq!(Arc::new(Backoff::default()).begin().level, Level::Normal);
        let responsive = network.begin();
        responsive.registered();
        responsive.reported(80, 1);
        responsive.exhausted();
        assert_eq!(network.begin().level, Level::Normal);
        let late = network.begin();
        late.registered();
        late.exhausted();
        network.connected();
        late.reported(95, 0);
        assert_eq!(network.begin().level, Level::Normal);
    }

    #[tokio::test]
    async fn gentle_mode_sends_two_smaller_groups_under_the_same_cancellation_id() -> Result<()> {
        let backoff = Arc::new(Backoff::default());
        for _ in 0..ZERO_RESPONSE_LIMIT {
            let failed = backoff.begin();
            failed.registered();
            failed.reported(256, 0);
            failed.exhausted();
        }
        let round = backoff.begin();
        let target: SocketAddrV4 = "198.51.100.9:46000".parse()?;
        let (mut receiver, _) = crate::raw::CandidateReceiver::test_member_bridge(
            "127.0.0.1:45000".parse()?, target.into(),
        ).await?;
        let mut commands = receiver.test_collision_commands();
        let id = Uuid::new_v4();
        let count = round.queue(&receiver.control, target, "127.0.0.1:45000".parse()?, Batch {
            round: Uuid::new_v4(), index: 0, subround: id,
            sprayer: false, pressure: false, opening_ttl: None, opener_attempts: 2, hint: None, range: None,
        }, &CancellationToken::new()).await?;
        assert_eq!(count, 96);
        for _ in 0..count {
            let command = commands.try_recv()?;
            assert_eq!(command["round"], id.simple().to_string());
            assert_eq!(command["max_syn_attempts"], 1);
            assert_eq!(command["pacing_interval_ms"], 8);
            assert_eq!(command["suppress_timeout_rst"], true);
        }
        assert!(commands.try_recv().is_err());
        Ok(())
    }

    #[test]
    fn temporary_ports_skip_a_busy_range_and_prefer_a_free_port() -> Result<()> {
        use crate::model::LocalPortRange;
        use std::collections::HashSet;
        let occupied = std::net::TcpListener::bind("127.0.0.1:0")?;
        let port = occupied.local_addr()?.port();
        let source = SocketAddrV4::new(std::net::Ipv4Addr::LOCALHOST, port);
        let range = LocalPortRange { min: port, max: port };
        let ports = opener_ports(42, source, 4, Some(range));
        assert_eq!(ports.iter().collect::<HashSet<_>>().len(), 4);
        assert!(!ports.contains(&port));
        drop(occupied);
        let some_other_source = SocketAddrV4::new(*source.ip(), 0);
        let ports = opener_ports(42, some_other_source, 4, Some(range));
        assert_eq!(ports.first(), Some(&port));
        assert_eq!(ports.iter().collect::<HashSet<_>>().len(), 4);
        Ok(())
    }
}
