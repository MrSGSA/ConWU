use crate::raw::{Control, PhantunPunchOptions};
use anyhow::Result;
use conwu_core::nat_tcp_punch::collision::{self, PortHint};
use serde::Serialize;
use std::{net::SocketAddrV4, sync::{Arc, Mutex}, time::Duration};
use tokio::time;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

const ZERO_RESPONSE_LIMIT: usize = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Level {
    Normal,
    Gentle,
}

pub(crate) fn kernel_budget(level: Level, sprayer: bool) -> (usize, Duration) {
    let (count, pacing) = if sprayer { (96, 20) } else { (64, 18) };
    if level == Level::Gentle { (count / 2, Duration::from_millis(pacing * 2)) }
    else { (count, Duration::from_millis(pacing)) }
}

#[derive(Default)]
pub(crate) struct Backoff(Mutex<History>);

#[derive(Default)]
struct History {
    latest: u64,
    responded: u64,
    zero: Vec<u64>,
}

impl Backoff {
    pub(crate) fn begin(self: &Arc<Self>) -> Round {
        let mut history = self.0.lock().unwrap();
        history.latest += 1;
        let level = if history.zero.len() >= ZERO_RESPONSE_LIMIT { Level::Gentle } else { Level::Normal };
        Round { number: history.latest, level, backoff: self.clone(), progress: Arc::default() }
    }

    pub(crate) fn connected(&self) {
        let mut history = self.0.lock().unwrap();
        history.responded = history.latest;
        history.zero.clear();
    }

    fn response(&self, number: u64) {
        let mut history = self.0.lock().unwrap();
        history.responded = history.responded.max(number);
        let responded = history.responded;
        history.zero.retain(|&failed| failed > responded);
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
}

impl Round {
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
        &self, control: &Control, target: SocketAddrV4, source_port: u16, subround: Uuid,
        sprayer: bool, opener_attempts: u8, hint: Option<&PortHint>, stop: &CancellationToken,
    ) -> Result<usize> {
        let seed = u64::from_le_bytes(conwu_core::crypto::random::<8>());
        let gentle = self.level == Level::Gentle;
        let (count, pacing) = if control.uses_kernel_connects() {
            kernel_budget(self.level, sprayer)
        } else {
            let count = if sprayer { collision::STRATA_COUNT } else { collision::EDM_OPEN_PORTS };
            if gentle { (count / 2, Duration::from_millis(8)) } else { (count, collision::PACING_INTERVAL) }
        };
        let ports = if sprayer {
            collision::stratified_grid_ports_with_hint(seed, count, hint)
        } else {
            collision::opener_local_ports_count(seed, source_port, count)
        };
        let mut options = PhantunPunchOptions::collision(sprayer, if gentle || control.uses_kernel_connects() { 1 } else { opener_attempts }, pacing);
        if control.uses_kernel_connects() {
            options.timeout_ms = Some(1450);
            options.retry_interval_ms = None;
        }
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
            let (peer, options) = if sprayer {
                (SocketAddrV4::new(*target.ip(), port), options)
            } else {
                (target, PhantunPunchOptions { local_port: Some(port), ..options })
            };
            control.round_punch_with_options(peer.into(), subround, options).await?;
            queued += 1;
        }
        Ok(queued)
    }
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
        let count = round.queue(&receiver.control, target, 45000, id, false, 2, None, &CancellationToken::new()).await?;
        assert_eq!(count, collision::EDM_OPEN_PORTS / 2);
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
}
