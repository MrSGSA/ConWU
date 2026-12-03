use super::{
    Client, RawRoundExpired, TCP_PREDICTION_TTL, port_prediction::check_room_prediction,
    raw_pair_roles, transient_signal,
};
use anyhow::{Context, Result, ensure};
use conwu_core::nat_tcp_punch::collision::{
    COLLISION_ROUND_COOLDOWN, COLLISION_ROUNDS, CollisionAction, CollisionRound, EIM_SPRAY_DELAY,
    NatMappingKind, negotiate_collision,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::time;
use uuid::Uuid;

pub(crate) const CAPABILITY: &str = "RawCollisionSync";
pub(crate) const EXTENDED_CAPABILITY: &str = "RawCollisionExtended";
pub(super) const UPDATE: &str = "RawCollisionUpdate";
pub(super) const REPORT: &str = "RawCollisionReport";
pub(crate) const WINDOW: Duration = Duration::from_secs(7);
pub(crate) const FINISH_GRACE: Duration = Duration::from_secs(1);
// Reserve the two waits, coordination lead, cooldown, and helper startup/shutdown.
pub(crate) const RESERVE: Duration = Duration::from_secs(40);
const LEGACY_RESERVE: Duration = Duration::from_secs(35);
pub(crate) const LEGACY_ROUND_LIFETIME: Duration =
    TCP_PREDICTION_TTL.saturating_add(LEGACY_RESERVE);
pub(crate) const ROUND_LIFETIME: Duration = TCP_PREDICTION_TTL.saturating_add(RESERVE);
const START_LEAD: Duration = Duration::from_millis(2500);
const ARM_LEAD: Duration = Duration::from_millis(100);
const POLL: Duration = Duration::from_millis(300);
const ACK_POLL: Duration = Duration::from_millis(100);
const MAX_RTT: Duration = Duration::from_millis(800);
const MAX_WAKE_LATENESS: Duration = Duration::from_millis(250);
pub(crate) const ACTIVE_WINDOW: Duration = EIM_SPRAY_DELAY.saturating_add(WINDOW);

pub(crate) fn supported(mode: &str) -> bool {
    matches!(mode, "mimic" | "phantun")
}

pub(crate) fn enabled(state: &Value) -> bool {
    state[CAPABILITY] == 1 && raw_pair_roles(state) && state["Mode"].as_str().is_some_and(supported)
}

pub(crate) fn reserve(state: &Value) -> Duration {
    if state[EXTENDED_CAPABILITY] == 1 {
        RESERVE
    } else {
        LEGACY_RESERVE
    }
}

pub(crate) struct Plan {
    pub rounds: Vec<CollisionRound>,
    pub directed: bool,
    pub dual_edm: bool,
}

impl Plan {
    pub(crate) fn first_pair(slot: u8, local: NatMappingKind, peer: NatMappingKind) -> Option<Self> {
        use NatMappingKind::{EdmSameIp, Eim, Unknown};
        let directed = matches!((local, peer), (Eim, EdmSameIp) | (EdmSameIp, Eim));
        let dual_edm = (local, peer) == (EdmSameIp, EdmSameIp);
        // A single STUN pair cannot establish that the peer-facing mappings both vary.
        let (local, peer) = if dual_edm { (Unknown, Unknown) } else { (local, peer) };
        let CollisionAction::Run(rounds) = negotiate_collision(slot, local, 1 - slot, peer) else {
            return None;
        };
        Some(Self { rounds, directed, dual_edm })
    }
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "PascalCase")]
pub(super) struct Update {
    pub round: Uuid,
    pub index: usize,
    pub ack: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timing: Option<Timing>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "PascalCase")]
pub(super) struct Report {
    pub round: Uuid,
    pub timing: Timing,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Reason {
    WaitingForPeerReady,
    WaitingForPeerAck,
    WaitingForStart,
    SignalingRetry,
    Scheduled,
    AckReceived,
    Armed,
    Started,
    InvalidIndex,
    RoundChanged,
    EndpointChanging,
    ContextMismatch,
    RolesPending,
    PreviousSubroundActive,
    RoundBudgetInsufficient,
    ScheduleMissing,
    ScheduleChanged,
    AckDeadline,
    StartElapsed,
    PeerAckTimeout,
    RttOverLimit,
    StartTooClose,
    InvalidStart,
    WakeupLate,
    InvalidReply,
    RequestFailed,
    RoomExpired,
    RoundExpired,
    RoundDeadline,
    Cancelled,
    EgressChanged,
    ObserverLost,
}

impl std::fmt::Display for Reason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for Reason {}

impl Reason {
    pub(crate) fn expired(self) -> anyhow::Error {
        anyhow::Error::new(RawRoundExpired).context(self)
    }

    pub(crate) fn pending(self) -> bool {
        matches!(
            self,
            Self::WaitingForPeerReady
                | Self::WaitingForPeerAck
                | Self::WaitingForStart
                | Self::SignalingRetry
                | Self::RttOverLimit
                | Self::StartTooClose
                | Self::InvalidStart
        )
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub(crate) struct Timing {
    pub index: usize,
    pub collision: Option<Uuid>,
    pub rtt_ms: Option<u64>,
    pub clock_offset_ms: Option<i64>,
    pub ack_lead_ms: Option<i64>,
    pub wakeup_late_ms: Option<u64>,
    pub reason: Reason,
    pub sample_rejection: Option<Reason>,
}

impl Timing {
    pub(super) fn new(index: usize) -> Self {
        Self {
            index,
            collision: None,
            rtt_ms: None,
            clock_offset_ms: None,
            ack_lead_ms: None,
            wakeup_late_ms: None,
            reason: Reason::WaitingForPeerReady,
            sample_rejection: None,
        }
    }

    pub(crate) fn log_fields(&self) -> Value {
        json!({
            "index": self.index.saturating_add(1), "collision": self.collision,
            "rtt_ms": self.rtt_ms, "clock_offset_ms": self.clock_offset_ms,
            "ack_lead_ms": self.ack_lead_ms, "wakeup_late_ms": self.wakeup_late_ms,
            "reason": self.reason, "sample_rejection": self.sample_rejection
        })
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "PascalCase")]
pub(super) struct Start {
    pub index: usize,
    pub id: Uuid,
    pub start_after_milliseconds: u64,
    pub armed: bool,
    #[serde(default)]
    pub server_unix_ms: Option<i64>,
    #[serde(default)]
    pub ack_lead_ms: Option<i64>,
}

impl Start {
    fn local_start(&self, received: time::Instant, rtt: Duration) -> Result<time::Instant, Reason> {
        let delay = Duration::from_millis(self.start_after_milliseconds);
        if rtt > MAX_RTT {
            return Err(Reason::RttOverLimit);
        }
        if delay > START_LEAD {
            return Err(Reason::InvalidStart);
        }
        let lead = delay.saturating_sub(rtt / 2);
        if lead <= ARM_LEAD {
            return Err(Reason::StartTooClose);
        }
        // The peer uses the same coordinator countdown and its own half RTT.
        // Wall-clock offsets are diagnostic only. Asymmetric transit can still skew the estimate.
        Ok(received + lead)
    }
}

fn unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

fn wakeup_lateness(start: time::Instant, now: time::Instant) -> (u64, Reason) {
    let late = now.saturating_duration_since(start);
    (
        late.as_millis() as u64,
        if late <= MAX_WAKE_LATENESS {
            Reason::Started
        } else {
            Reason::WakeupLate
        },
    )
}

fn ack_lead_ms(start: Instant, now: Instant) -> i64 {
    if now <= start {
        (start - now).as_millis() as i64
    } else {
        -((now - start).as_millis() as i64)
    }
}

impl Subround {
    fn armed(&self) -> bool {
        self.ack_leads.iter().all(Option::is_some)
    }
}

#[derive(Default)]
struct Subround {
    ready: [bool; 2],
    start: Option<(Uuid, Instant)>,
    ack_leads: [Option<i64>; 2],
    reported: [bool; 2],
}

#[derive(Default)]
pub(super) struct Schedule {
    subrounds: [Subround; COLLISION_ROUNDS],
}

impl Schedule {
    #[cfg(test)]
    pub(super) fn update(
        &mut self,
        slot: usize,
        request: Update,
        now: Instant,
        end: Instant,
    ) -> Result<(Option<Start>, bool)> {
        self.update_with_timing(slot, request, now, end, true)
    }

    pub(super) fn update_with_timing(
        &mut self,
        slot: usize,
        request: Update,
        now: Instant,
        end: Instant,
        extended: bool,
    ) -> Result<(Option<Start>, bool)> {
        let (start_lead, arm_lead, response_grace) = if extended {
            (START_LEAD, ARM_LEAD, MAX_WAKE_LATENESS)
        } else {
            (
                Duration::from_secs(2),
                Duration::from_millis(150),
                Duration::ZERO,
            )
        };
        let index = request.index;
        ensure!(index < self.subrounds.len(), Reason::InvalidIndex.expired());
        if index > 0 {
            let previous = &self.subrounds[index - 1];
            ensure!(
                previous.armed()
                    && previous
                        .start
                        .is_some_and(|(_, start)| now >= start + ACTIVE_WINDOW),
                Reason::PreviousSubroundActive.expired()
            );
        }

        let repeats = (COLLISION_ROUNDS - index - 1) as u32;
        let remaining = ACTIVE_WINDOW
            + FINISH_GRACE
            + (COLLISION_ROUND_COOLDOWN + start_lead + ACTIVE_WINDOW) * repeats;
        let row = &mut self.subrounds[index];
        let mut scheduled = false;
        if request.ack.is_none() && row.start.is_none() {
            ensure!(
                now + start_lead + remaining <= end,
                Reason::RoundBudgetInsufficient.expired()
            );
            row.ready[slot] = true;
            if row.ready == [true; 2] {
                row.start = Some((Uuid::new_v4(), now + start_lead));
                scheduled = true;
            }
        }
        let Some((id, start)) = row.start else {
            ensure!(request.ack.is_none(), Reason::ScheduleMissing.expired());
            return Ok((None, false));
        };
        ensure!(
            start + remaining <= end,
            Reason::RoundBudgetInsufficient.expired()
        );
        if let Some(ack) = request.ack {
            ensure!(ack == id, Reason::ScheduleChanged.expired());
            if row.ack_leads[slot].is_none() {
                ensure!(now + arm_lead <= start, Reason::AckDeadline.expired());
                row.ack_leads[slot] = Some(ack_lead_ms(start, now));
            }
        }
        let armed = row.armed();
        ensure!(
            now < start || armed && extended && now <= start + response_grace,
            if armed {
                Reason::StartElapsed
            } else {
                Reason::PeerAckTimeout
            }
            .expired()
        );
        Ok((
            Some(Start {
                index,
                id,
                start_after_milliseconds: start.saturating_duration_since(now).as_millis() as u64,
                armed,
                server_unix_ms: Some(unix_ms()),
                ack_lead_ms: row.ack_leads[slot],
            }),
            scheduled,
        ))
    }

    pub(super) fn acknowledgement(&self, index: usize, slot: usize) -> Option<i64> {
        self.subrounds.get(index)?.ack_leads[slot]
    }

    pub(super) fn ack_arrival(&self, index: usize, ack: Uuid, now: Instant) -> Option<i64> {
        let (id, start) = self.subrounds.get(index)?.start?;
        (id == ack).then(|| ack_lead_ms(start, now))
    }

    pub(super) fn record_report(&mut self, slot: usize, timing: &mut Timing) -> bool {
        let Some(row) = self.subrounds.get_mut(timing.index) else {
            return false;
        };
        if !row.ready[slot] || row.reported[slot] {
            return false;
        }
        if timing.reason == Reason::Started && (!row.armed() || timing.collision.is_none()) {
            return false;
        }
        if timing
            .collision
            .is_some_and(|id| row.start.is_none_or(|start| start.0 != id))
        {
            return false;
        }
        row.reported[slot] = true;
        timing.ack_lead_ms = row.ack_leads[slot];
        true
    }
}

impl Client {
    pub(crate) async fn wait_raw_collision(
        &self,
        state: &Value,
        round: Uuid,
        index: usize,
        mut record: impl FnMut(Timing),
    ) -> Result<(Uuid, time::Instant)> {
        let room = state["Room"].as_str().context("配对房间编号缺失")?;
        let mut timing = Timing::new(index);
        record(timing);
        let mut schedule = None;
        let result = async { loop {
            let ack = schedule.map(|(id, _)| id);
            let update = Update { round, index, ack, timing: timing.rtt_ms.map(|_| timing) };
            let message =
                json!({"Token":state["Token"], "ProbeHash":state["ProbeHash"], (UPDATE):update});
            let sent = time::Instant::now();
            let sent_wall = unix_ms();
            let response = match self.room(room, &message).await {
                Ok(response) => response,
                Err(error) if transient_signal(&error) => {
                    timing.reason = Reason::SignalingRetry;
                    record(timing);
                    time::sleep(if schedule.is_some() { ACK_POLL } else { POLL }).await;
                    continue;
                }
                Err(error) => {
                    timing.reason = error.downcast_ref::<Reason>().copied().unwrap_or_else(|| {
                        if error.is::<RawRoundExpired>() { Reason::RoundExpired } else { Reason::RequestFailed }
                    });
                    return Err(error);
                }
            };
            let received = time::Instant::now();
            if let Err(error) = check_room_prediction(state, &response, round) {
                timing.reason = Reason::RoundChanged;
                return Err(error);
            }
            if !enabled(&response) { return Err(Reason::ContextMismatch.expired()); }
            if !response["RawCollision"].is_null() {
                timing.reason = Reason::InvalidReply;
                let reply: Start = serde_json::from_value(response["RawCollision"].clone())?;
                ensure!(
                    reply.index == index && !reply.id.is_nil(),
                    "碰撞子轮调度无效"
                );
                if let Some((id, start)) = schedule {
                    ensure!(reply.id == id, Reason::ScheduleChanged.expired());
                    timing.ack_lead_ms = reply.ack_lead_ms.or(timing.ack_lead_ms);
                    if reply.armed {
                        timing.reason = Reason::WaitingForStart;
                        record(timing);
                        time::sleep_until(start).await;
                        let (late, reason) = wakeup_lateness(start, time::Instant::now());
                        timing.wakeup_late_ms = Some(late);
                        timing.reason = reason;
                        ensure!(reason == Reason::Started, reason.expired());
                        return Ok((id, start));
                    }
                    timing.reason = Reason::WaitingForPeerAck;
                        ensure!(received <= start + MAX_WAKE_LATENESS, Reason::PeerAckTimeout.expired());
                } else {
                    let rtt = received - sent;
                    timing.collision = Some(reply.id);
                    timing.rtt_ms = Some(rtt.as_millis() as u64);
                    timing.clock_offset_ms = reply.server_unix_ms.map(|server| {
                        server.saturating_sub(sent_wall.saturating_add((rtt / 2).as_millis() as i64))
                    });
                    match reply.local_start(received, rtt) {
                        Ok(start) => {
                            timing.reason = Reason::WaitingForPeerAck;
                            schedule = Some((reply.id, start));
                            record(timing);
                            continue;
                        }
                        Err(reason) => {
                            timing.reason = reason;
                            timing.sample_rejection = Some(reason);
                        }
                    }
                }
            } else {
                timing.reason = Reason::WaitingForPeerReady;
            }
            record(timing);
            time::sleep(if schedule.is_some() { ACK_POLL } else { POLL }).await;
        }}.await;
        if let Err(error) = &result
            && let Some(reason) = error.downcast_ref::<Reason>()
        {
            timing.reason = *reason;
        }
        record(timing);
        self.report_raw_collision(state, round, timing);
        result
    }

    pub(crate) fn report_raw_collision(&self, state: &Value, round: Uuid, timing: Timing) {
        let Some(room) = state["Room"].as_str() else {
            return;
        };
        let room = room.to_owned();
        let message = json!({"Token":state["Token"], "ProbeHash":state["ProbeHash"],
            (REPORT):Report { round, timing }});
        let client = self.clone();
        // Reporting must never delay the first collision packet, including with a slow coordinator.
        tokio::spawn(async move {
            let _ = client.room(&room, &message).await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check_both_subrounds(later_fallback: Duration) -> Result<()> {
        let mut schedule = Schedule::default();
        let round = Uuid::new_v4();
        let beginning = Instant::now();
        let end = beginning + ROUND_LIFETIME;
        let mut ready = [
            beginning + TCP_PREDICTION_TTL - later_fallback,
            beginning + TCP_PREDICTION_TTL,
        ];
        for index in 0..COLLISION_ROUNDS {
            let request = |ack| Update {
                round,
                index,
                ack,
                timing: None,
            };
            let prepare =
                |slot, now, schedule: &mut Schedule| schedule.update(slot, request(None), now, end);
            let early = usize::from(ready[1] < ready[0]);
            let late = 1 - early;
            assert!(prepare(early, ready[early], &mut schedule)?.0.is_none());
            let (scheduled, new) = prepare(late, ready[late], &mut schedule)?;
            let scheduled = scheduled.unwrap();
            assert!(new && !scheduled.armed);
            let repeated_at = ready[late] + POLL;
            let repeated = prepare(early, repeated_at, &mut schedule)?.0.unwrap();
            assert_eq!(repeated.id, scheduled.id);
            assert!(!repeated.armed);

            // Keep the regression for asymmetric 200 ms paths and unequal polling times.
            let rtt = Duration::from_millis(200);
            let early_receipt = time::Instant::from_std(repeated_at + rtt);
            let late_receipt = time::Instant::from_std(ready[late]);
            let early_start = repeated.local_start(early_receipt, rtt).unwrap();
            let late_start = scheduled.local_start(late_receipt, rtt).unwrap();
            let first_ack_at = ready[late] + rtt;
            let second_ack_at = repeated_at + rtt;
            assert!(
                !schedule
                    .update(late, request(Some(scheduled.id)), first_ack_at, end)?
                    .0
                    .unwrap()
                    .armed
            );
            assert!(
                schedule
                    .update(early, request(Some(scheduled.id)), second_ack_at, end)?
                    .0
                    .unwrap()
                    .armed
            );
            assert!(
                schedule
                    .update(late, request(Some(scheduled.id)), second_ack_at + POLL, end)?
                    .0
                    .unwrap()
                    .armed
            );

            let early_wake = early_start + Duration::from_millis(60);
            assert!(early_wake.duration_since(late_start) < Duration::from_millis(300));
            assert!(late_start.into_std() > second_ack_at);
            assert!(early_wake.into_std() + ACTIVE_WINDOW + FINISH_GRACE < end);
            if index + 1 < COLLISION_ROUNDS {
                // The opening receiver can outlast the sprayer during cleanup.
                ready[early] = early_wake.into_std() + ACTIVE_WINDOW + COLLISION_ROUND_COOLDOWN;
                ready[late] = late_start.into_std()
                    + ACTIVE_WINDOW
                    + COLLISION_ROUND_COOLDOWN
                    + Duration::from_secs(2);
            }
        }
        Ok(())
    }

    #[test]
    fn attempt_one_dial_handoff_waits_for_the_burst_ticket_window() -> Result<()> {
        check_both_subrounds(Duration::from_millis(9_750))
    }

    #[test]
    fn staggered_forecast_drift_keeps_the_collision_subrounds_aligned() -> Result<()> {
        check_both_subrounds(Duration::from_millis(1_753))
    }

    #[test]
    fn two_subrounds_fit_after_23_seconds_with_350_and_600_ms_rtt() -> Result<()> {
        let origin = Instant::now();
        let end = origin + Duration::from_secs(50);
        let mut offered_at = origin + Duration::from_secs(23);
        let round = Uuid::new_v4();
        let mut schedule = Schedule::default();
        let host_rtt = Duration::from_millis(350);
        let guest_rtt = Duration::from_millis(600);
        let lateness = Duration::from_millis(120);

        for index in 0..COLLISION_ROUNDS {
            let request = |ack| Update {
                round,
                index,
                ack,
                timing: None,
            };
            assert!(
                schedule
                    .update(0, request(None), offered_at - ACK_POLL, end)?
                    .0
                    .is_none()
            );
            let (guest_offer, scheduled) = schedule.update(1, request(None), offered_at, end)?;
            let guest_offer = guest_offer.unwrap();
            assert!(scheduled);
            let host_sample_at = offered_at + POLL;
            let host_offer = schedule
                .update(0, request(None), host_sample_at, end)?
                .0
                .unwrap();
            let host_starts = host_offer.local_start(
                time::Instant::from_std(host_sample_at + host_rtt / 2),
                host_rtt,
            )?;
            let guest_starts = guest_offer.local_start(
                time::Instant::from_std(offered_at + guest_rtt / 2),
                guest_rtt,
            )?;
            assert_eq!(host_starts, guest_starts);

            let guest_ack_at = offered_at + guest_rtt;
            assert!(
                !schedule
                    .update(1, request(Some(guest_offer.id)), guest_ack_at, end)?
                    .0
                    .unwrap()
                    .armed
            );
            let host_ack_at = host_sample_at + host_rtt;
            let armed = schedule
                .update(0, request(Some(host_offer.id)), host_ack_at, end)?
                .0
                .unwrap();
            assert!(armed.armed && armed.ack_lead_ms.unwrap() >= 100);
            let peer_ready_at = guest_ack_at + guest_rtt + ACK_POLL;
            assert!(
                schedule
                    .update(1, request(Some(guest_offer.id)), peer_ready_at, end)?
                    .0
                    .unwrap()
                    .armed
            );
            assert!(peer_ready_at + guest_rtt / 2 < guest_starts.into_std());

            let late_host = host_starts + lateness;
            let late_reply = schedule
                .update(0, request(Some(host_offer.id)), late_host.into_std(), end)?
                .0
                .unwrap();
            assert!(late_reply.armed && late_reply.start_after_milliseconds == 0);
            assert_eq!(
                wakeup_lateness(host_starts, late_host),
                (120, Reason::Started)
            );
            assert!(late_host.into_std() + ACTIVE_WINDOW + FINISH_GRACE < end);
            offered_at = late_host.into_std() + ACTIVE_WINDOW + COLLISION_ROUND_COOLDOWN + ACK_POLL;
        }
        Ok(())
    }

    #[test]
    fn late_or_incomplete_schedules_cannot_arm_a_collision() -> Result<()> {
        let mut schedule = Schedule::default();
        let round = Uuid::new_v4();
        let now = Instant::now();
        let end = now + RESERVE;
        let update = |index, ack| Update {
            round,
            index,
            ack,
            timing: None,
        };
        assert!(schedule.update(0, update(1, None), now, end).is_err());
        assert!(
            schedule
                .update(0, update(0, None), now + Duration::from_secs(20), end)
                .unwrap_err()
                .is::<RawRoundExpired>()
        );
        schedule.update(0, update(0, None), now, end)?;
        let start = schedule.update(1, update(0, None), now, end)?.0.unwrap();
        assert!(
            start
                .local_start(time::Instant::from_std(now), MAX_RTT)
                .is_ok()
        );
        assert_eq!(
            start.local_start(
                time::Instant::from_std(now),
                MAX_RTT + Duration::from_millis(1)
            ),
            Err(Reason::RttOverLimit)
        );
        assert!(
            schedule
                .update(0, update(0, Some(Uuid::new_v4())), now, end)
                .unwrap_err()
                .is::<RawRoundExpired>()
        );
        assert!(
            !schedule
                .update(0, update(0, Some(start.id)), now, end)?
                .0
                .unwrap()
                .armed
        );
        assert!(
            schedule
                .update(
                    1,
                    update(0, Some(start.id)),
                    now + START_LEAD - ARM_LEAD + Duration::from_millis(1),
                    end
                )
                .unwrap_err()
                .is::<RawRoundExpired>()
        );
        assert!(
            schedule
                .update(1, update(1, None), now + START_LEAD + ACTIVE_WINDOW, end)
                .is_err()
        );
        Ok(())
    }
}
