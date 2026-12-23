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

mod member;
pub(super) use member::{MemberMessage, MemberSignal, MemberState};
pub(crate) use member::{AUTH_GRACE, MEMBER_CAPABILITY, MemberChannel, member_deadline, member_enabled};

pub(crate) const CAPABILITY: &str = "RawCollisionSync";
pub(crate) const EXTENDED_CAPABILITY: &str = "RawCollisionExtended";
pub(crate) const RECOVERY_CAPABILITY: &str = "RawCollisionRecovery";
pub(crate) const PORT_HINT_CAPABILITY: &str = "CollisionPortHints";
pub(crate) const OPENING_CAPABILITY: &str = "CollisionOpeningTtl";
pub(crate) const OPENING_TTL: u8 = 5;
pub(crate) const DISABLED: &str = "DisableSymmetricCollision";
pub(super) const UPDATE: &str = "RawCollisionUpdate";
pub(super) const REPORT: &str = "RawCollisionReport";
pub(super) const COMPLETE: &str = "RawCollisionComplete";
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
const MAX_RTT: Duration = Duration::from_millis(1800);
const LEGACY_WAKE_LATENESS: Duration = Duration::from_millis(250);
const MAX_WAKE_LATENESS: Duration = Duration::from_millis(1500);
pub(crate) const RECOVERY_BUDGET: Duration = Duration::from_secs(15);
const OPENER_LEAD: Duration = Duration::from_millis(500);
pub(crate) const ACTIVE_WINDOW: Duration = OPENER_LEAD.saturating_add(WINDOW);

pub(crate) fn supported(mode: &str) -> bool {
    conwu_core::code::stream_mode(mode) || conwu_core::code::legacy_raw_prediction(mode)
}

pub(crate) fn enabled(state: &Value) -> bool {
    state[CAPABILITY] == 1 && state["ProbeHash"].is_string()
        && state["Mode"].as_str().is_some_and(|mode| {
            supported(mode) && (raw_pair_roles(state)
                || conwu_core::code::stream_mode(mode) && state["TcpPrediction"] == true)
        })
}

pub(crate) fn advertise(message: &mut Value, mode: &str, disabled: bool) {
    if disabled {
        message[DISABLED] = json!(true);
    } else if supported(mode) {
        for capability in [CAPABILITY, EXTENDED_CAPABILITY, RECOVERY_CAPABILITY] {
            message[capability] = json!(1);
        }
    }
}

pub(crate) fn recovery_enabled(state: &Value) -> bool {
    enabled(state) && state[RECOVERY_CAPABILITY] == 1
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
    pub pressure: bool,
}

impl Plan {
    pub(crate) fn first_pair(slot: u8, local: NatMappingKind, peer: NatMappingKind) -> Option<Self> {
        Self::for_slots(slot, local, 1 - slot, peer)
    }

    fn for_slots(slot: u8, local: NatMappingKind, peer_slot: u8, peer: NatMappingKind) -> Option<Self> {
        use NatMappingKind::{EdmSameIp, Eim, Unknown};
        let pressure = local.weak_symmetric() || peer.weak_symmetric();
        let (local, peer) = (local.coarse(), peer.coarse());
        let directed = matches!((local, peer), (Eim, EdmSameIp) | (EdmSameIp, Eim));
        let dual_edm = (local, peer) == (EdmSameIp, EdmSameIp);
        // A single STUN pair cannot establish that the peer-facing mappings both vary.
        let (local, peer) = if dual_edm { (Unknown, Unknown) } else { (local, peer) };
        let CollisionAction::Run(rounds) = negotiate_collision(slot, local, peer_slot, peer) else {
            return None;
        };
        Some(Self { rounds, directed, dual_edm, pressure })
    }

    pub(crate) fn round(&self, index: usize, host_opens_second: bool) -> Option<CollisionRound> {
        let round = *self.rounds.get(index)?;
        if index == 1 && host_opens_second {
            Some(CollisionRound { sprayer: 1, opener: 0 })
        } else {
            Some(round)
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "PascalCase")]
pub(super) struct Update {
    pub round: Uuid,
    pub index: usize,
    pub ack: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timing: Option<Timing>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub opening_role: Option<OpeningRole>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub(crate) enum OpeningRole {
    Sprayer,
    ProbeOpener,
    DefaultOpener,
}

impl OpeningRole {
    pub(crate) fn new(sprayer: bool, probe_available: bool) -> Self {
        if sprayer { Self::Sprayer }
        else if probe_available { Self::ProbeOpener }
        else { Self::DefaultOpener }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
pub(crate) enum Opening {
    Probe,
    LaterSubround,
    Retry,
    TtlUnavailable,
}

impl Opening {
    fn lead(self) -> Duration {
        if matches!(self, Self::Probe) { OPENER_LEAD } else { Duration::ZERO }
    }
    fn ttl(self) -> Option<u8> {
        matches!(self, Self::Probe).then_some(OPENING_TTL)
    }
    fn fallback(self) -> Option<&'static str> {
        match self {
            Self::Probe => None,
            Self::LaterSubround => Some("later_subround"),
            Self::Retry => Some("rescheduled"),
            Self::TtlUnavailable => Some("opening_ttl_unavailable"),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "PascalCase")]
pub(super) struct Report {
    pub round: Uuid,
    pub timing: Timing,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) enum Completion {
    Finished,
    MissedStart,
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) enum Settlement {
    Waiting,
    Advance,
    Retry,
    HostOpener,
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
    PeerMappingTimeout,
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

    pub(crate) fn subround_failure(self) -> bool {
        matches!(self, Self::EndpointChanging | Self::PeerAckTimeout | Self::StartElapsed | Self::WakeupLate)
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub opening: Option<Opening>,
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
            opening: None,
        }
    }

    pub(crate) fn log_fields(&self) -> Value {
        json!({
            "index": self.index.saturating_add(1), "collision": self.collision,
            "rtt_ms": self.rtt_ms, "clock_offset_ms": self.clock_offset_ms,
            "ack_lead_ms": self.ack_lead_ms, "wakeup_late_ms": self.wakeup_late_ms,
            "reason": self.reason, "sample_rejection": self.sample_rejection,
            "opening_ttl": self.opening.and_then(Opening::ttl),
            "opener_lead_ms": self.opening.map(|opening| opening.lead().as_millis() as u64),
            "opening_fallback": self.opening.and_then(Opening::fallback),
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
    #[serde(default)]
    pub late_milliseconds: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub opening: Option<Opening>,
}

pub(crate) struct StartTime {
    pub id: Uuid,
    pub at: time::Instant,
    pub opening: Option<Opening>,
}

impl StartTime {
    pub(crate) fn spray_at(&self) -> time::Instant {
        self.at + self.opening.map_or(EIM_SPRAY_DELAY, Opening::lead)
    }
    pub(crate) fn opening_ttl(&self) -> Option<u8> {
        self.opening.and_then(Opening::ttl)
    }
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

    fn confirmed_start(&self, estimated: time::Instant, received: time::Instant) -> time::Instant {
        if self.late_milliseconds == 0 {
            estimated
        } else {
            let late = Duration::from_millis(self.late_milliseconds);
            estimated.min(received.checked_sub(late).unwrap_or(received))
        }
    }
}

fn unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

fn wakeup_lateness(start: time::Instant, now: time::Instant, grace: Duration) -> (u64, Reason) {
    let late = now.saturating_duration_since(start);
    (
        late.as_millis() as u64,
        if late <= grace {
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
    opening_roles: [Option<OpeningRole>; 2],
    start: Option<(Uuid, Instant)>,
    ack_leads: [Option<i64>; 2],
    reported: [bool; 2],
    completed: [Option<Completion>; 2],
    retried: Vec<Uuid>,
    host_endpoint_changed: bool,
}

impl Subround {
    fn reset_for_retry(&mut self, id: Uuid, ready: [bool; 2]) {
        self.retried.push(id);
        self.ready = ready;
        if ready == [false; 2] { self.opening_roles = [None; 2]; }
        self.start = None;
        self.ack_leads = [None; 2];
        self.reported = [false; 2];
        self.completed = [None; 2];
    }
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
        self.update_with_timing(slot, request, now, end, true, false)
    }

    pub(super) fn update_with_timing(
        &mut self,
        slot: usize,
        request: Update,
        now: Instant,
        end: Instant,
        extended: bool,
        recovery: bool,
    ) -> Result<(Option<Start>, bool)> {
        let (start_lead, arm_lead, response_grace) = if recovery {
            (START_LEAD, ARM_LEAD, MAX_WAKE_LATENESS)
        } else if extended {
            (START_LEAD, ARM_LEAD, LEGACY_WAKE_LATENESS)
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
                previous.host_endpoint_changed && !previous.armed()
                || previous.armed()
                    && previous
                        .start
                        .is_some_and(|(_, start)| now >= start + ACTIVE_WINDOW),
                Reason::PreviousSubroundActive.expired()
            );
        }

        let repeats = if recovery { 0 } else { (COLLISION_ROUNDS - index - 1) as u32 };
        let remaining = ACTIVE_WINDOW
            + FINISH_GRACE
            + (COLLISION_ROUND_COOLDOWN + start_lead + ACTIVE_WINDOW) * repeats;
        let row = &mut self.subrounds[index];
        ensure!(!row.host_endpoint_changed, Reason::EndpointChanging.expired());
        let stale_ack = request.ack.is_some_and(|ack| row.retried.contains(&ack));
        if let Some(ack) = request.ack.filter(|_| !stale_ack) {
            let (id, _) = row.start.ok_or_else(|| Reason::ScheduleMissing.expired())?;
            ensure!(ack == id, Reason::ScheduleChanged.expired());
        }
        if recovery && !row.armed()
            && let Some((id, start)) = row.start
            && now + arm_lead > start
            && end.saturating_duration_since(now) >= RECOVERY_BUDGET
        {
            // Both helpers already reached this barrier. A stale ACK can discover
            // the replacement schedule, but cannot arm it.
            row.reset_for_retry(id, [true; 2]);
        }
        let mut scheduled = false;
        if row.start.is_none() && (request.ack.is_none() || row.ready == [true; 2]) {
            ensure!(
                now + start_lead + remaining <= end,
                Reason::RoundBudgetInsufficient.expired()
            );
            row.ready[slot] = true;
            row.opening_roles[slot] = request.opening_role;
            if row.ready == [true; 2] {
                row.start = Some((Uuid::new_v4(), now + start_lead));
                scheduled = true;
            }
        }
        let Some((id, start)) = row.start else {
            ensure!(request.ack.is_none() || stale_ack, Reason::ScheduleMissing.expired());
            return Ok((None, false));
        };
        ensure!(
            start + remaining <= end,
            Reason::RoundBudgetInsufficient.expired()
        );
        if request.ack == Some(id)
            && row.ack_leads[slot].is_none() {
                ensure!(now + arm_lead <= start, Reason::AckDeadline.expired());
                row.ack_leads[slot] = Some(ack_lead_ms(start, now));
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
        let opening = match row.opening_roles {
            [Some(first), Some(second)] if (first == OpeningRole::Sprayer) != (second == OpeningRole::Sprayer) => {
                Some(if index > 0 { Opening::LaterSubround }
                else if !row.retried.is_empty() { Opening::Retry }
                else if row.opening_roles.contains(&Some(OpeningRole::ProbeOpener)) { Opening::Probe }
                else { Opening::TtlUnavailable })
            }
            _ => None,
        };
        Ok((
            Some(Start {
                index,
                id,
                start_after_milliseconds: start.saturating_duration_since(now).as_millis() as u64,
                armed,
                server_unix_ms: Some(unix_ms()),
                ack_lead_ms: row.ack_leads[slot],
                late_milliseconds: if recovery { now.saturating_duration_since(start).as_millis() as u64 } else { 0 },
                opening,
            }),
            scheduled,
        ))
    }

    pub(super) fn first_skipped(&self) -> bool {
        self.subrounds[0].host_endpoint_changed
    }

    pub(super) fn skip_first(&mut self) {
        if self.subrounds[1].ready == [false; 2]
            && self.subrounds[0].completed.iter().any(Option::is_none)
        {
            self.subrounds[0].host_endpoint_changed = true;
        }
    }

    pub(super) fn is_retry(&self, index: usize) -> bool {
        self.subrounds.get(index).is_some_and(|row| !row.retried.is_empty())
    }

    pub(super) fn complete(
        &mut self, slot: usize, index: usize, id: Uuid, completion: Completion, now: Instant, end: Instant,
    ) -> Result<Settlement> {
        let row = self.subrounds.get_mut(index).ok_or_else(|| Reason::InvalidIndex.expired())?;
        if row.retried.contains(&id) {
            return Ok(Settlement::Retry);
        }
        ensure!(row.armed() && row.start.is_some_and(|(current, _)| id == current), Reason::ScheduleChanged.expired());
        if row.host_endpoint_changed {
            return Ok(Settlement::HostOpener);
        }
        row.completed[slot].get_or_insert(completion);
        if row.completed.iter().any(Option::is_none) {
            return Ok(Settlement::Waiting);
        }
        if row.completed.contains(&Some(Completion::MissedStart)) && end.saturating_duration_since(now) >= RECOVERY_BUDGET {
            row.reset_for_retry(id, [false; 2]);
            return Ok(Settlement::Retry);
        }
        Ok(Settlement::Advance)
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

#[derive(Clone, Copy)]
pub(crate) enum Channel<'a> {
    Room(&'a Value),
    Member(MemberChannel<'a>),
}

impl Channel<'_> {
    fn recovery(self) -> bool {
        match self {
            Self::Room(state) => recovery_enabled(state),
            Self::Member(_) => true,
        }
    }

    fn check(self, response: &Value, round: Uuid) -> Result<()> {
        match self {
            Self::Room(state) => {
                check_room_prediction(state, response, round).map_err(|error| error.context(Reason::RoundChanged))?;
                ensure!(enabled(response) && recovery_enabled(response) == self.recovery(),
                    Reason::ContextMismatch.expired());
            }
            Self::Member(member) => member.check(response, round)?,
        }
        Ok(())
    }

    fn post(self, message: MemberMessage) -> Result<CollisionPost> {
        if let Self::Member(member) = self {
            return member.post(message);
        }
        let Self::Room(state) = self else { unreachable!() };
        let room = state["Room"].as_str().context("配对房间编号缺失")?.to_owned();
        let mut input = json!({"Token":state["Token"], "ProbeHash":state["ProbeHash"]});
        match message {
            MemberMessage::Update { update, completion } => {
                input[UPDATE] = json!(update);
                if let Some(completion) = completion { input[COMPLETE] = json!(completion); }
            }
            MemberMessage::Report(report) => input[REPORT] = json!(report),
            _ => unreachable!("首配角色通过现有房间消息声明"),
        }
        Ok(CollisionPost::Room(room, input))
    }
}

enum CollisionPost {
    Room(String, Value),
    Member { path: String, auth: String, input: Value },
}

impl CollisionPost {
    async fn send(self, client: &Client) -> Result<Value> {
        match self {
            Self::Room(room, input) => client.room(&room, &input).await,
            Self::Member { path, auth, input } => client.post(&path, &input, Some(&auth)).await,
        }
    }
}

impl Client {
    #[cfg(test)]
    pub(crate) async fn wait_raw_collision(
        &self, channel: Channel<'_>, round: Uuid, index: usize, record: impl FnMut(Timing),
    ) -> Result<(Uuid, time::Instant)> {
        let start = self.wait_collision_with_opening(channel, round, index, None, record).await?;
        Ok((start.id, start.at))
    }

    pub(crate) async fn wait_collision_with_opening(
        &self,
        channel: Channel<'_>,
        round: Uuid,
        index: usize,
        opening_role: Option<OpeningRole>,
        mut record: impl FnMut(Timing),
    ) -> Result<StartTime> {
        loop {
            let mut timing = Timing::new(index);
            record(timing);
            let result = self.await_collision_start(channel, round, opening_role, &mut timing, &mut record).await;
            if let Err(error) = &result
                && let Some(reason) = error.downcast_ref::<Reason>()
            {
                timing.reason = *reason;
            }
            record(timing);
            self.report_raw_collision(channel, round, timing);
            if channel.recovery()
                && matches!(timing.reason, Reason::StartElapsed | Reason::WakeupLate)
                && let Some(id) = timing.collision
            {
                match self.finish_raw_collision(channel, round, index, id, Completion::MissedStart).await? {
                    Settlement::Retry => continue,
                    Settlement::HostOpener => return Err(Reason::EndpointChanging.expired()),
                    _ => {}
                }
            }
            return result;
        }
    }

    async fn await_collision_start(
        &self, channel: Channel<'_>, round: Uuid, opening_role: Option<OpeningRole>,
        timing: &mut Timing, mut record: impl FnMut(Timing),
    ) -> Result<StartTime> {
        let recovery = channel.recovery();
        let grace = if recovery { MAX_WAKE_LATENESS } else { LEGACY_WAKE_LATENESS };
        let index = timing.index;
        let mut schedule: Option<(Uuid, time::Instant)> = None;
        loop {
            let ack = schedule.map(|(id, _)| id);
            let update = Update { round, index, ack, timing: timing.rtt_ms.map(|_| *timing), opening_role };
            let post = channel.post(MemberMessage::Update { update, completion: None })?;
            let sent = time::Instant::now();
            let sent_wall = unix_ms();
            let response = match post.send(self).await {
                Ok(response) => response,
                Err(error) if transient_signal(&error) || recovery
                    && error.downcast_ref::<Reason>() == Some(&Reason::PreviousSubroundActive) => {
                    timing.reason = Reason::SignalingRetry;
                    record(*timing);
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
            channel.check(&response, round)?;
            if !response["RawCollision"].is_null() {
                timing.reason = Reason::InvalidReply;
                let reply: Start = serde_json::from_value(response["RawCollision"].clone())?;
                ensure!(
                    reply.index == index && !reply.id.is_nil()
                        && reply.late_milliseconds <= grace.as_millis() as u64,
                    "碰撞子轮调度无效"
                );
                ensure!(recovery || schedule.is_none_or(|(id, _)| reply.id == id), Reason::ScheduleChanged.expired());
                if let Some((id, start)) = schedule.filter(|(id, _)| reply.id == *id) {
                    timing.opening = reply.opening;
                    timing.ack_lead_ms = reply.ack_lead_ms.or(timing.ack_lead_ms);
                    if reply.armed {
                        let start = reply.confirmed_start(start, received);
                        timing.reason = Reason::WaitingForStart;
                        record(*timing);
                        time::sleep_until(start).await;
                        let (late, reason) = wakeup_lateness(start, time::Instant::now(), grace);
                        timing.wakeup_late_ms = Some(late);
                        timing.reason = reason;
                        ensure!(reason == Reason::Started, reason.expired());
                        return Ok(StartTime { id, at: start, opening: reply.opening });
                    }
                    timing.reason = Reason::WaitingForPeerAck;
                    ensure!(recovery || received <= start + grace, Reason::PeerAckTimeout.expired());
                } else {
                    schedule = None;
                    let rtt = received - sent;
                    if timing.collision != Some(reply.id) {
                        *timing = Timing::new(index);
                    }
                    timing.collision = Some(reply.id);
                    timing.opening = reply.opening;
                    timing.rtt_ms = Some(rtt.as_millis() as u64);
                    timing.clock_offset_ms = reply.server_unix_ms.map(|server| {
                        server.saturating_sub(sent_wall.saturating_add((rtt / 2).as_millis() as i64))
                    });
                    let start = reply.local_start(received, rtt).or_else(|reason| {
                        if recovery && reason == Reason::StartTooClose {
                            // ACK against the coordinator's deadline even if this
                            // sample estimates little time until the start.
                            Ok(received + Duration::from_millis(reply.start_after_milliseconds).saturating_sub(rtt / 2))
                        } else {
                            Err(reason)
                        }
                    });
                    match start {
                        Ok(start) => {
                            timing.reason = Reason::WaitingForPeerAck;
                            schedule = Some((reply.id, start));
                            record(*timing);
                            continue;
                        }
                        Err(reason) => {
                            timing.reason = reason;
                            timing.sample_rejection = Some(reason);
                        }
                    }
                }
            } else {
                if recovery { schedule = None; }
                timing.reason = Reason::WaitingForPeerReady;
            }
            record(*timing);
            time::sleep(if schedule.is_some() { ACK_POLL } else { POLL }).await;
        }
    }

    pub(crate) async fn finish_raw_collision(
        &self, channel: Channel<'_>, round: Uuid, index: usize, id: Uuid, completion: Completion,
    ) -> Result<Settlement> {
        loop {
            let update = Update { round, index, ack: Some(id), timing: None, opening_role: None };
            let post = channel.post(MemberMessage::Update { update, completion: Some(completion) })?;
            match post.send(self).await {
                Ok(response) => {
                    channel.check(&response, round)?;
                    let result = serde_json::from_value::<Settlement>(response["RawCollisionSettlement"].clone())?;
                    if result != Settlement::Waiting { return Ok(result); }
                }
                Err(error) if transient_signal(&error) => {}
                Err(error) => return Err(error),
            }
            time::sleep(POLL).await;
        }
    }

    pub(crate) fn report_raw_collision(&self, channel: Channel<'_>, round: Uuid, timing: Timing) {
        let Ok(post) = channel.post(MemberMessage::Report(Report { round, timing })) else {
            return;
        };
        let client = self.clone();
        // Reporting must never delay the first collision packet, including with a slow coordinator.
        tokio::spawn(async move {
            let _ = post.send(&client).await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opening_ttl_requires_both_roles_and_falls_back_on_retry_and_second_subround() -> Result<()> {
        let now = Instant::now();
        let end = now + Duration::from_secs(60);
        let round = Uuid::new_v4();
        let message = |index, ack, opening_role| Update { round, index, ack, opening_role, timing: None };
        let roles = [Some(OpeningRole::ProbeOpener), Some(OpeningRole::Sprayer)];
        let mut schedule = Schedule::default();
        let ready = |schedule: &mut Schedule, index, when| -> Result<Start> {
            assert!(schedule.update_with_timing(0, message(index, None, roles[0]), when, end, true, true)?.0.is_none());
            Ok(schedule.update_with_timing(1, message(index, None, roles[1]), when, end, true, true)?.0.unwrap())
        };
        let first = ready(&mut schedule, 0, now)?;
        assert_eq!(first.opening.and_then(Opening::ttl), Some(5));
        assert!((300..=600).contains(&first.opening.unwrap().lead().as_millis()));
        let acknowledged = now + Duration::from_millis(400);
        for (slot, role) in roles.into_iter().enumerate() {
            schedule.update_with_timing(slot, message(0, Some(first.id), role), acknowledged, end, true, true)?;
        }
        let second = ready(&mut schedule, 1, now + START_LEAD + ACTIVE_WINDOW)?;
        assert!(matches!(second.opening, Some(Opening::LaterSubround)));
        let mut retry = Schedule::default();
        ready(&mut retry, 0, now)?;
        let replacement = retry.update_with_timing(0, message(0, None, roles[0]), now + START_LEAD, end, true, true)?.0.unwrap();
        assert!(matches!(replacement.opening, Some(Opening::Retry)));
        let mut legacy = Schedule::default();
        legacy.update_with_timing(0, message(0, None, roles[0]), now, end, true, true)?;
        let mixed = legacy.update_with_timing(1, message(0, None, None), now, end, true, true)?.0.unwrap();
        assert!(mixed.opening.is_none());
        Ok(())
    }

    #[test]
    fn default_ttl_opener_and_sprayer_share_the_armed_start() -> Result<()> {
        let now = Instant::now();
        let end = now + ROUND_LIFETIME;
        let round = Uuid::new_v4();
        let update = |slot, ack| Update { round, index: 0, ack, timing: None,
            opening_role: Some(OpeningRole::new(slot == 1, false)) };
        let mut schedule = Schedule::default();
        assert!(schedule.update_with_timing(0, update(0, None), now, end, true, true)?.0.is_none());
        let start = schedule.update_with_timing(1, update(1, None), now, end, true, true)?.0.unwrap();
        for slot in 0..2 {
            let reply = schedule.update_with_timing(slot, update(slot, Some(start.id)), now, end, true, true)?.0.unwrap();
            assert_eq!(reply.armed, slot == 1);
            let at = time::Instant::from_std(now + START_LEAD);
            let go = StartTime { id: reply.id, at, opening: reply.opening };
            assert_eq!(go.opening_ttl(), None);
            assert_eq!(go.spray_at(), at);
        }
        Ok(())
    }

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
                timing: None, opening_role: None,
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
                timing: None, opening_role: None,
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
                wakeup_lateness(host_starts, late_host, LEGACY_WAKE_LATENESS),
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
            timing: None, opening_role: None,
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

    #[test]
    fn recovery_arms_with_1200_ms_rtt_and_releases_a_500_ms_late_peer() -> Result<()> {
        let round = Uuid::new_v4();
        let mut schedule = Schedule::default();
        let now = Instant::now();
        let end = now + RESERVE;
        let rtt = Duration::from_millis(1200);
        let update = |ack| Update { round, index: 0, ack, timing: None, opening_role: None, };
        schedule.update_with_timing(0, update(None), now, end, true, true)?;
        let offer = schedule.update_with_timing(1, update(None), now, end, true, true)?.0.unwrap();
        let host_sample = schedule.update_with_timing(0, update(None), now + POLL, end, true, true)?.0.unwrap();
        let expected = time::Instant::from_std(now + START_LEAD);
        assert_eq!(offer.local_start(time::Instant::from_std(now + rtt / 2), rtt)?, expected);
        assert_eq!(host_sample.local_start(time::Instant::from_std(now + POLL + rtt / 2), rtt)?, expected);
        let ack = Some(offer.id);
        assert!(!schedule.update_with_timing(1, update(ack), now + rtt, end, true, true)?.0.unwrap().armed);
        let armed = schedule.update_with_timing(0, update(ack), now + POLL + rtt, end, true, true)?.0.unwrap();
        assert!(armed.armed);
        assert_eq!(armed.confirmed_start(expected, time::Instant::from_std(now + POLL + rtt)), expected);
        let wake = expected + Duration::from_millis(500);
        let late = schedule.update_with_timing(1, update(ack), wake.into_std(), end, true, true)?.0.unwrap();
        assert!(late.armed);
        assert_eq!(late.start_after_milliseconds, 0);
        assert_eq!(late.late_milliseconds, 500);
        assert_eq!(wakeup_lateness(late.confirmed_start(expected, wake), wake, MAX_WAKE_LATENESS), (500, Reason::Started));
        assert!(expected + ACTIVE_WINDOW - wake > Duration::from_millis(5500));
        let too_late = now + START_LEAD + MAX_WAKE_LATENESS + Duration::from_millis(1);
        let error = schedule.update_with_timing(1, update(ack), too_late, end, true, true).unwrap_err();
        assert_eq!(error.downcast_ref::<Reason>(), Some(&Reason::StartElapsed));
        Ok(())
    }

    #[test]
    fn a_missed_ack_replaces_the_unarmed_schedule_without_reusing_an_ack() -> Result<()> {
        let mut schedule = Schedule::default();
        let round = Uuid::new_v4();
        let now = Instant::now();
        let end = now + RESERVE;
        let ready = |ack| Update { round, index: 0, ack, timing: None, opening_role: None, };
        schedule.update_with_timing(0, ready(None), now, end, true, true)?;
        let first = schedule.update_with_timing(1, ready(None), now, end, true, true)?.0.unwrap();
        schedule.update_with_timing(0, ready(Some(first.id)), now, end, true, true)?;
        let missed = now + START_LEAD;
        let (fresh, scheduled) = schedule.update_with_timing(1, ready(Some(first.id)), missed, end, true, true)?;
        let fresh = fresh.unwrap();
        assert!(scheduled && fresh.id != first.id && !fresh.armed);
        let rediscovered = schedule.update_with_timing(0, ready(Some(first.id)), missed, end, true, true)?.0.unwrap();
        assert_eq!(rediscovered.id, fresh.id);
        assert_eq!(rediscovered.ack_lead_ms, None);
        assert!(!schedule.update_with_timing(0, ready(Some(fresh.id)), missed, end, true, true)?.0.unwrap().armed);
        assert!(schedule.update_with_timing(1, ready(Some(fresh.id)), missed, end, true, true)?.0.unwrap().armed);
        Ok(())
    }

    #[test]
    fn late_armed_retry_waits_for_the_other_carrier_to_finish() -> Result<()> {
        let mut schedule = Schedule::default();
        let round = Uuid::new_v4();
        let now = Instant::now();
        let end = now + RESERVE;
        let ready = |ack| Update { round, index: 0, ack, timing: None, opening_role: None, };
        schedule.update_with_timing(0, ready(None), now, end, true, true)?;
        let first = schedule.update_with_timing(1, ready(None), now, end, true, true)?.0.unwrap();
        for slot in 0..2 {
            schedule.update_with_timing(slot, ready(Some(first.id)), now, end, true, true)?;
        }
        let missed = now + START_LEAD + MAX_WAKE_LATENESS + Duration::from_millis(1);
        assert_eq!(schedule.complete(0, 0, first.id, Completion::MissedStart, missed, end)?, Settlement::Waiting);
        let finished = now + START_LEAD + ACTIVE_WINDOW;
        assert_eq!(schedule.complete(1, 0, first.id, Completion::Finished, finished, end)?, Settlement::Retry);
        assert_eq!(schedule.complete(0, 0, first.id, Completion::MissedStart, finished, end)?, Settlement::Retry);
        assert!(schedule.update_with_timing(0, ready(Some(first.id)), finished, end, true, true)?.0.is_none());
        assert!(schedule.update_with_timing(1, ready(None), finished, end, true, true)?.0.is_none());
        let fresh = schedule.update_with_timing(0, ready(None), finished, end, true, true)?.0.unwrap();
        assert_ne!(fresh.id, first.id);
        assert!(!fresh.armed);
        Ok(())
    }
}
