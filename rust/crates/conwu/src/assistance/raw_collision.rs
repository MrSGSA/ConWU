use super::{
    Client, RawRoundExpired, TCP_PREDICTION_TTL, port_prediction::check_room_prediction,
    raw_pair_roles, transient_signal,
};
use anyhow::{Context, Result, ensure};
use conwu_core::nat_tcp_punch::collision::{
    COLLISION_ROUND_COOLDOWN, COLLISION_ROUNDS, EIM_SPRAY_DELAY,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::time::{Duration, Instant};
use tokio::time;
use uuid::Uuid;

pub(crate) const CAPABILITY: &str = "RawCollisionSync";
pub(super) const UPDATE: &str = "RawCollisionUpdate";
pub(crate) const WINDOW: Duration = Duration::from_secs(7);
pub(crate) const FINISH_GRACE: Duration = Duration::from_secs(1);
// Reserve the two waits, coordination lead, cooldown, and helper startup/shutdown.
pub(crate) const RESERVE: Duration = Duration::from_secs(35);
pub(crate) const ROUND_LIFETIME: Duration = TCP_PREDICTION_TTL.saturating_add(RESERVE);
const START_LEAD: Duration = Duration::from_secs(2);
const ARM_LEAD: Duration = Duration::from_millis(150);
const POLL: Duration = Duration::from_millis(300);
const MAX_RTT: Duration = Duration::from_millis(200);
const MAX_WAKE_LATENESS: Duration = Duration::from_millis(60);
pub(crate) const ACTIVE_WINDOW: Duration = EIM_SPRAY_DELAY.saturating_add(WINDOW);

pub(crate) fn supported(mode: &str) -> bool {
    matches!(mode, "mimic" | "phantun")
}

pub(crate) fn enabled(state: &Value) -> bool {
    state[CAPABILITY] == 1 && raw_pair_roles(state) && state["Mode"].as_str().is_some_and(supported)
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "PascalCase")]
pub(super) struct Update {
    pub round: Uuid,
    pub index: usize,
    pub ack: Option<Uuid>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "PascalCase")]
pub(super) struct Start {
    pub index: usize,
    pub id: Uuid,
    pub start_after_milliseconds: u64,
    pub armed: bool,
}

impl Start {
    fn local_start(&self, received: time::Instant, rtt: Duration) -> Option<time::Instant> {
        let delay = Duration::from_millis(self.start_after_milliseconds);
        // Each midpoint estimate errs by at most half its RTT. Bound both
        // errors and local timer lateness so two starts differ by <300 ms.
        (rtt <= MAX_RTT && delay > rtt && delay <= START_LEAD).then(|| received + (delay - rtt / 2))
    }
}

#[derive(Default)]
struct Subround {
    ready: [bool; 2],
    start: Option<(Uuid, Instant)>,
    acked: [bool; 2],
}

#[derive(Default)]
pub(super) struct Schedule {
    subrounds: [Subround; COLLISION_ROUNDS],
}

impl Schedule {
    pub(super) fn update(
        &mut self,
        slot: usize,
        request: Update,
        now: Instant,
        end: Instant,
    ) -> Result<(Option<Start>, bool)> {
        let index = request.index;
        ensure!(index < self.subrounds.len(), "碰撞子轮序号无效");
        if index > 0 {
            let previous = &self.subrounds[index - 1];
            ensure!(
                previous.acked == [true; 2]
                    && previous
                        .start
                        .is_some_and(|(_, start)| now >= start + ACTIVE_WINDOW),
                "上一碰撞子轮尚未结束"
            );
        }

        let repeats = (COLLISION_ROUNDS - index - 1) as u32;
        let remaining = ACTIVE_WINDOW
            + FINISH_GRACE
            + (COLLISION_ROUND_COOLDOWN + START_LEAD + ACTIVE_WINDOW) * repeats;
        let row = &mut self.subrounds[index];
        let mut scheduled = false;
        if let Some(ack) = request.ack {
            let (id, start) = row.start.context("碰撞子轮尚未调度")?;
            ensure!(ack == id, RawRoundExpired);
            ensure!(row.acked[slot] || now + ARM_LEAD < start, RawRoundExpired);
            row.acked[slot] = true;
        } else if row.start.is_none() {
            ensure!(now + START_LEAD + remaining <= end, RawRoundExpired);
            row.ready[slot] = true;
            if row.ready == [true; 2] {
                row.start = Some((Uuid::new_v4(), now + START_LEAD));
                scheduled = true;
            }
        }
        let Some((id, start)) = row.start else {
            return Ok((None, false));
        };
        ensure!(now < start && start + remaining <= end, RawRoundExpired);
        Ok((
            Some(Start {
                index,
                id,
                start_after_milliseconds: (start - now).as_millis() as u64,
                armed: row.acked == [true; 2],
            }),
            scheduled,
        ))
    }
}

impl Client {
    pub(crate) async fn wait_raw_collision(
        &self,
        state: &Value,
        round: Uuid,
        index: usize,
    ) -> Result<(Uuid, time::Instant)> {
        let room = state["Room"].as_str().context("配对房间编号缺失")?;
        let mut schedule = None;
        loop {
            let ack = schedule.map(|(id, _)| id);
            let update = Update { round, index, ack };
            let message =
                json!({"Token":state["Token"], "ProbeHash":state["ProbeHash"], (UPDATE):update});
            let sent = time::Instant::now();
            let response = match self.room(room, &message).await {
                Ok(response) => response,
                Err(error) if transient_signal(&error) => {
                    time::sleep(POLL).await;
                    continue;
                }
                Err(error) => return Err(error),
            };
            let received = time::Instant::now();
            check_room_prediction(state, &response, round)?;
            ensure!(enabled(&response), RawRoundExpired);
            if !response["RawCollision"].is_null() {
                let reply: Start = serde_json::from_value(response["RawCollision"].clone())?;
                ensure!(
                    reply.index == index && !reply.id.is_nil(),
                    "碰撞子轮调度无效"
                );
                if let Some((id, start)) = schedule {
                    ensure!(reply.id == id && received < start, RawRoundExpired);
                    if reply.armed {
                        time::sleep_until(start).await;
                        ensure!(start.elapsed() <= MAX_WAKE_LATENESS, RawRoundExpired);
                        return Ok((id, start));
                    }
                } else if let Some(start) = reply.local_start(received, received - sent) {
                    schedule = Some((reply.id, start));
                    continue;
                }
            }
            time::sleep(POLL).await;
        }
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
            let request = |ack| Update { round, index, ack };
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

            // Model the largest RTT in opposite directions, including unequal polling times.
            let early_receipt = time::Instant::from_std(repeated_at + Duration::from_millis(200));
            let late_receipt = time::Instant::from_std(ready[late]);
            let early_start = repeated.local_start(early_receipt, MAX_RTT).unwrap();
            let late_start = scheduled.local_start(late_receipt, MAX_RTT).unwrap();
            let first_ack_at = ready[late] + MAX_RTT;
            let second_ack_at = repeated_at + MAX_RTT;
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

            let early_wake = early_start + MAX_WAKE_LATENESS;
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
    fn late_or_incomplete_schedules_cannot_arm_a_collision() -> Result<()> {
        let mut schedule = Schedule::default();
        let round = Uuid::new_v4();
        let now = Instant::now();
        let end = now + RESERVE;
        let update = |index, ack| Update { round, index, ack };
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
                .local_start(
                    time::Instant::from_std(now),
                    MAX_RTT + Duration::from_millis(1)
                )
                .is_none()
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
                    now + START_LEAD - ARM_LEAD,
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
