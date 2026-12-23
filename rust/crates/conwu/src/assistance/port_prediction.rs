use super::{Assist, Client, MemberRequest, RoomEvent, TCP_PREDICTION_TTL, raw_collision, signed};
use anyhow::{Context, Result, ensure};
use conwu_core::{
    code::{legacy_raw_prediction, stream_mode},
    crypto as c,
    identity::{Member, Profile},
    nat_tcp_punch::collision::{NatMappingKind, PortHint},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{collections::BTreeMap, net::SocketAddr, time::{Duration, Instant}};
use uuid::Uuid;

const ROUNDS: usize = 2;
pub(crate) const MAX_PORTS: usize = 16;
pub(crate) const FORECAST_CAPABILITY: &str = "TcpForecastBarrier";
const FORECAST_WINDOW: Duration = Duration::from_secs(7);
const FORECAST_START_LEAD: Duration = Duration::from_millis(750);
pub(crate) const ROOM_CANDIDATE_WINDOW: Duration = Duration::from_secs(12);

pub(crate) fn raw_pair_roles(state: &Value) -> bool {
    state["RawPairRoles"].as_u64() == Some(1)
        && state["Mode"].as_str().is_some_and(legacy_raw_prediction) && state["ProbeHash"].is_string()
}

pub(super) fn valid_ports(ports: &[u16]) -> bool {
    ports.len() <= MAX_PORTS
        && ports.iter().enumerate()
            .all(|(i, port)| *port >= 1024 && !ports[..i].contains(port))
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "PascalCase")]
pub(crate) struct PredictionUpdate {
    pub round: Uuid,
    pub can_burst: bool,
    pub offer: Option<PredictionOffer>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role_hint: Option<PredictionRole>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dual: Option<DualPrediction>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mapping_kind: Option<NatMappingKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collision_port_hint: Option<PortHint>,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub(crate) enum PredictionRole {
    Strided,
    Sequential,
}

#[derive(Clone, PartialEq, Eq)]
struct Declaration {
    can_burst: bool,
    role: Option<PredictionRole>,
    hash: Option<String>,
    dual: bool,
    mapping: Option<NatMappingKind>,
    port_hint: Option<PortHint>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "PascalCase")]
pub(crate) struct PredictionOffer {
    pub attempt: u8,
    pub ports: Vec<u16>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "PascalCase")]
pub(crate) struct DualPrediction {
    pub forecast: Option<DualForecast>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "PascalCase")]
pub(crate) struct DualForecast {
    pub attempt: u8,
    pub ports: Vec<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drift: Option<[i32; 2]>,
}

impl DualForecast {
    pub(crate) fn has_drift([immediate, delayed]: [i32; 2]) -> bool {
        let step = immediate.unsigned_abs();
        (1..=16).contains(&step) && immediate.signum() == delayed.signum()
            && (2 * step..=u32::from(u16::MAX)).contains(&delayed.unsigned_abs())
    }

    fn valid(&self) -> bool {
        usize::from(self.attempt) < ROUNDS && self.ports.len() <= 3 && valid_ports(&self.ports)
            && self.drift.is_none_or(|gaps| self.ports.is_empty() && Self::has_drift(gaps))
    }
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub(crate) enum ForecastDecision {
    AwaitRoles,
    Sample,
    Predict,
    Ordinary,
    Drift([i32; 2]),
    End,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "PascalCase")]
pub(crate) struct ForecastBarrierReply {
    pub attempt: u8,
    pub decision: ForecastDecision,
    pub remaining_milliseconds: u64,
    pub start_after_milliseconds: u64,
}

impl ForecastBarrierReply {
    pub(crate) fn start_delay(&self, round_trip: Duration) -> Duration {
        Duration::from_millis(self.start_after_milliseconds).saturating_sub(round_trip / 2)
    }
}

pub(super) struct ForecastWindow {
    pub now: Instant,
    pub round_end: Instant,
    pub attempt: Option<u8>,
}

#[derive(Default)]
struct ForecastBarrier {
    confirmed: [bool; 2],
    deadline: Option<Instant>,
    decision: Option<ForecastDecision>,
    start: Option<Instant>,
}

impl ForecastBarrier {
    fn advance(&mut self, slot: usize, window: &ForecastWindow, forecast: Option<&DualForecast>) -> ForecastBarrierReply {
        let attempt = window.attempt.unwrap();
        let latest = window.round_end - ROOM_CANDIDATE_WINDOW - FORECAST_START_LEAD;
        self.confirmed[slot] = true;
        let mut remaining = 0;
        let decision = if let Some(decision) = self.decision {
            decision
        } else if window.now >= latest {
            ForecastDecision::End
        } else if self.deadline.is_some_and(|deadline| window.now >= deadline) {
            ForecastDecision::Ordinary
        } else if let Some(drift) = forecast.and_then(|forecast| forecast.drift) {
            ForecastDecision::Drift(drift)
        } else if forecast.is_some_and(|forecast| forecast.ports.is_empty()) {
            ForecastDecision::Ordinary
        } else if !self.confirmed.iter().all(|confirmed| *confirmed) {
            remaining = latest.duration_since(window.now).as_millis() as u64;
            ForecastDecision::AwaitRoles
        } else {
            let deadline = *self.deadline.get_or_insert_with(|| (window.now + FORECAST_WINDOW).min(latest));
            if forecast.is_some() {
                ForecastDecision::Predict
            } else {
                remaining = deadline.duration_since(window.now).as_millis() as u64;
                ForecastDecision::Sample
            }
        };
        if !matches!(decision, ForecastDecision::AwaitRoles | ForecastDecision::Sample) {
            self.decision = Some(decision);
        }
        let start_after_milliseconds = if self.accepts_offer() {
            self.start.get_or_insert(window.now + FORECAST_START_LEAD)
                .saturating_duration_since(window.now).as_millis() as u64
        } else { 0 };
        ForecastBarrierReply { attempt, decision, remaining_milliseconds: remaining, start_after_milliseconds }
    }

    fn accepts_offer(&self) -> bool {
        matches!(self.decision, Some(ForecastDecision::Predict | ForecastDecision::Ordinary))
    }
}

impl PredictionUpdate {
    pub(crate) fn room_message(&self, state: &Value) -> Value {
        let key = if raw_pair_roles(state) { "RawPairRoleUpdate" } else { "PredictionUpdate" };
        json!({"Token":state["Token"], (key):self})
    }

    fn declaration(&self) -> Declaration {
        Declaration { can_burst: self.can_burst, role: self.role_hint, hash: self.plan_hash.clone(),
            dual: self.dual.is_some(), mapping: self.mapping_kind, port_hint: self.collision_port_hint.clone() }
    }

    pub(crate) fn validate(&self) -> Result<()> {
        ensure!(!self.round.is_nil(), "端口预测轮次无效");
        ensure!((self.can_burst || self.role_hint.is_none()) && self.plan_hash.as_ref().is_none_or(|hash|
            hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit())), "端口预测声明无效");
        ensure!(self.collision_port_hint.as_ref().is_none_or(|hint| {
            self.mapping_kind == Some(NatMappingKind::EdmSameIp) && hint.valid_for(hint.public_ip)
        }), "碰撞采样提示无效");
        if let Some(offer) = &self.offer {
            ensure!(
                self.can_burst
                    && usize::from(offer.attempt) < ROUNDS
                    && valid_ports(&offer.ports),
                "端口预测候选无效"
            );
        }
        if let Some(dual) = &self.dual {
            ensure!(self.can_burst && self.plan_hash.is_some(), "双端预测需要双方确认的探测计划");
            if let Some(forecast) = &dual.forecast {
                ensure!(self.offer.is_none() && forecast.valid(), "双端预测预报无效");
            }
        }
        Ok(())
    }
}

pub(super) struct RoomPrediction {
    round: Uuid,
    ready: [Option<Declaration>; 2],
    offers: [Option<PredictionOffer>; ROUNDS],
    forecasts: [Option<DualForecast>; ROUNDS],
    barriers: [ForecastBarrier; ROUNDS],
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "PascalCase")]
pub(crate) struct RoomPredictionReply {
    pub round: Uuid,
    pub senders: Option<Vec<u8>>,
    pub offers: [Option<PredictionOffer>; ROUNDS],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forecasts: Option<[Option<DualForecast>; ROUNDS]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forecast_barrier: Option<ForecastBarrierReply>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_mapping: Option<NatMappingKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_port_hint: Option<PortHint>,
}

pub(super) fn check_room_prediction(state: &Value, response: &Value, round: Uuid) -> Result<()> {
    let raw = raw_pair_roles(state);
    if raw || raw_collision::enabled(state) {
        ensure!((!raw || raw_pair_roles(response)) && response["Round"] == round.to_string(), super::RawRoundExpired);
    }
    ensure!(["Room","Token","HostRoom","Commitment","HostEndpoint","GuestEndpoint","Mode","ProbePlan","ProbeHash"]
        .iter().all(|key| response[*key] == state[*key]) && (raw || response["TcpPrediction"] == true),
        "首次配对预测与本轮端点不符");
    Ok(())
}

impl RoomPredictionReply {
    pub(crate) fn read(state: &Value, response: &Value, round: Uuid, slot: u8) -> Result<Self> {
        check_room_prediction(state, response, round)?;
        let reply: Self = serde_json::from_value(response["Prediction"].clone())?;
        ensure!(reply.round == round && slot < 2, "首次配对预测轮次或槽位无效");
        for (attempt, offer) in reply.offers.iter().enumerate() {
            if let Some(offer) = offer {
                ensure!(usize::from(offer.attempt) == attempt && valid_ports(&offer.ports)
                    && reply.senders.as_ref().and_then(|s| s.get(attempt)) == Some(&(1 - slot)),
                    "端口预测候选与对端角色或序号不符");
            }
        }
        if let Some(forecasts) = &reply.forecasts {
            ensure!(reply.senders.as_ref().is_some_and(|senders| senders.len() == ROUNDS), "双端预测角色未确认");
            for (attempt, forecast) in forecasts.iter().enumerate() {
                if let Some(forecast) = forecast {
                    ensure!(usize::from(forecast.attempt) == attempt && forecast.valid()
                        && reply.senders.as_ref().and_then(|s| s.get(attempt)) == Some(&slot),
                        "双端预测预报与本轮角色不符");
                }
            }
        }
        Ok(reply)
    }
}

impl RoomPrediction {
    pub(super) fn collision_plan(&self) -> Option<raw_collision::Plan> {
        let [host, guest] = self.ready.each_ref().map(|role| role.as_ref().and_then(|role| role.mapping));
        raw_collision::Plan::first_pair(0, host?, guest?)
    }

    pub(super) fn update(
        state: &mut Option<Self>,
        slot: usize,
        update: PredictionUpdate,
        window: Option<ForecastWindow>,
    ) -> Result<RoomPredictionReply> {
        update.validate()?;
        if state.as_ref().is_none_or(|state| state.round != update.round) {
            *state = Some(Self { round: update.round, ready: Default::default(), offers: Default::default(),
                forecasts: Default::default(), barriers: Default::default() });
        }
        let state = state.as_mut().unwrap();
        let mut declaration = update.declaration();
        if let Some(previous) = &state.ready[slot] {
            // Older clients omit MappingKind on polls and offers after declaring it.
            declaration.mapping = declaration.mapping.or(previous.mapping);
            declaration.port_hint = declaration.port_hint.or_else(|| previous.port_hint.clone());
            ensure!(previous == &declaration, "端口预测配置或角色已改变");
        }
        // A rejected offer must not pin the role before this participant declares it.
        let mut ready = state.ready.each_ref().map(Option::as_ref);
        ready[slot] = Some(&declaration);
        let both = ready[0].zip(ready[1]);
        let dual = both.is_some_and(|(a, b)| a.dual && b.dual);
        let senders = both.map(|(a, b)| {
            let legacy = sender_order(0, a, 1, b)?;
            Ok::<_, anyhow::Error>(if dual { vec![0, 1] } else { legacy })
        }).transpose()?;
        let gated = dual && window.is_some();
        let forecast = update.dual.and_then(|dual| dual.forecast);
        let mut forecast_barrier = None;
        if let Some(window) = window.filter(|window| window.attempt.is_some()) {
            let attempt = usize::from(window.attempt.unwrap());
            ensure!(gated && attempt < ROUNDS && update.offer.is_none(),
                "此轮未确认预报同步或方向无效");
            ensure!(state.barriers[..attempt].iter().all(|barrier| barrier.decision.is_some()),
                "上一预报方向尚未结束");
            if let Some(forecast) = &forecast {
                ensure!(usize::from(forecast.attempt) == attempt && (forecast.ports.is_empty()
                    || senders.as_ref().and_then(|plan| plan.get(attempt)) == Some(&(1 - slot as u8))
                        && state.barriers[attempt].deadline.is_some()),
                    "双端预测预报与本轮方向或角色不符");
            }
            let barrier = &mut state.barriers[attempt];
            let pending = barrier.decision.is_none();
            let reply = barrier.advance(slot, &window, forecast.as_ref());
            if pending && reply.decision == ForecastDecision::Predict {
                state.forecasts[attempt] = forecast.clone();
            }
            forecast_barrier = Some(reply);
        } else {
            ensure!(!gated || forecast.is_none(), "本轮预报必须通过同步窗口提交");
        }
        if let Some(offer) = update.offer {
            let attempt = usize::from(offer.attempt);
            ensure!(
                senders.as_ref().and_then(|plan| plan.get(attempt)) == Some(&(slot as u8)),
                "端口预测发送角色无效"
            );
            ensure!(!dual || if gated { state.barriers[attempt].accepts_offer() }
                    else { state.forecasts[attempt].as_ref().is_some_and(|forecast| forecast.drift.is_none()) },
                    "双端候选需要本轮可用预报");
            ensure!(
                *state.offers[attempt].get_or_insert_with(|| offer.clone()) == offer,
                "端口预测候选已提交"
            );
        }
        if !gated && let Some(forecast) = forecast {
            let attempt = usize::from(forecast.attempt);
            ensure!(dual && senders.as_ref().and_then(|plan| plan.get(attempt)) == Some(&(1 - slot as u8)),
                "双端预测预报发布者与本轮角色不符");
            ensure!(state.forecasts[attempt].is_some() || state.offers[attempt].is_none(), "双端预测预报已过期");
            ensure!(*state.forecasts[attempt].get_or_insert_with(|| forecast.clone()) == forecast,
                "本轮双端预测预报已提交");
        }
        state.ready[slot].get_or_insert(declaration);
        let offers = std::array::from_fn(|attempt| {
            senders.as_ref().and_then(|plan| plan.get(attempt))
                .filter(|&&sender| usize::from(sender) != slot)
                .and(state.offers[attempt].as_ref())
                .cloned()
        });
        let forecasts = dual.then(|| std::array::from_fn(|attempt| {
            senders.as_ref().and_then(|plan| plan.get(attempt))
                .filter(|&&sender| usize::from(sender) == slot)
                .and(state.forecasts[attempt].as_ref()).cloned()
        }));
        let peer_mapping = state.ready[1 - slot].as_ref().and_then(|peer| peer.mapping);
        let peer_port_hint = state.ready[1 - slot].as_ref().and_then(|peer| peer.port_hint.clone());
        Ok(RoomPredictionReply { round: state.round, senders, offers, forecasts, forecast_barrier, peer_mapping, peer_port_hint })
    }
}

fn sender_order(a: u8, first: &Declaration, b: u8, second: &Declaration) -> Result<Vec<u8>> {
    ensure!(first.hash == second.hash, "双方端口预测配置哈希不一致");
    Ok(match (first.can_burst, second.can_burst) {
        (true, true) if first.role == Some(PredictionRole::Strided) && second.role == Some(PredictionRole::Sequential) => vec![a],
        (true, true) if second.role == Some(PredictionRole::Strided) && first.role == Some(PredictionRole::Sequential) => vec![b],
        (true, true) => vec![a.min(b), a.max(b)],
        (true, false) => vec![a; ROUNDS],
        (false, true) => vec![b; ROUNDS],
        (false, false) => vec![],
    })
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "PascalCase")]
pub(super) struct PredictionSignal {
    pub(super) update: Option<PredictionUpdate>,
    signature: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) round_control: Option<RoundControl>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "PascalCase")]
pub(super) struct RoundControl {
    pub(super) finished: Option<Uuid>,
    signature: String,
}

fn signed_control(network: &str, request: &MemberRequest, finished: Option<Uuid>) -> Result<Vec<u8>> {
    c::signed_json(&json!({
        "domain":"conwu-member-prediction-round-v1",
        "report":hex::encode(c::hash(&signed(network, request)?)),
        "finished":finished,
    }))
}
fn signed_update(
    network: &str,
    request: &MemberRequest,
    update: &Option<PredictionUpdate>,
) -> Result<Vec<u8>> {
    c::signed_json(&json!({
        "domain": "conwu-tcp-port-prediction-v1",
        "report": hex::encode(c::hash(&signed(network, request)?)),
        "update": update,
    }))
}

impl PredictionSignal {
    pub(super) fn verify(
        &self,
        network: &str,
        request: &MemberRequest,
        member: &Member,
    ) -> Result<()> {
        ensure!(stream_mode(&request.mode) || legacy_raw_prediction(&request.mode), "承载不支持 TCP 预测");
        if let Some(update) = &self.update {
            update.validate()?;
        }
        ensure!(
            c::verify(
                &member.signing_key,
                &signed_update(network, request, &self.update)?,
                &self.signature
            ),
            "端口预测签名无效"
        );
        if let Some(control) = &self.round_control {
            ensure!(self.update.is_none() && control.finished.is_none_or(|id| !id.is_nil())
                && c::verify(&member.signing_key, &signed_control(network, request, control.finished)?, &control.signature),
                "预测轮次状态签名无效");
        }
        Ok(())
    }
}

impl MemberRequest {
    pub(super) fn enable_prediction(
        &mut self,
        profile: &Profile,
        update: Option<PredictionUpdate>,
    ) -> Result<()> {
        // Keep the primary report signature readable by older coordinators.
        let signature = c::sign(
            &profile.signing_private,
            &signed_update(&profile.pair.network, self, &update)?,
        )?;
        self.prediction = Some(PredictionSignal { update, signature, round_control: None });
        Ok(())
    }

    pub(super) fn synchronize_prediction(&mut self, profile: &Profile, finished: Option<Uuid>) -> Result<()> {
        self.enable_prediction(profile, None)?;
        let signature = c::sign(&profile.signing_private, &signed_control(&profile.pair.network, self, finished)?)?;
        self.prediction.as_mut().unwrap().round_control = Some(RoundControl { finished, signature });
        Ok(())
    }
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "PascalCase")]
pub(crate) struct PredictionReply {
    pub round: Uuid,
    pub senders: Option<Vec<u8>>,
    offers: [Option<MemberRequest>; ROUNDS],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    forecasts: Option<[Option<MemberRequest>; ROUNDS]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_mapping: Option<NatMappingKind>,
}

impl PredictionReply {
    pub(crate) fn supports_dual(&self) -> bool { self.forecasts.is_some() }

    pub(crate) fn peer_forecast(
        &self, network: &str, peer: &Member, endpoint: SocketAddr, mode: &str, attempt: usize,
    ) -> Result<Option<&DualForecast>> {
        let Some(report) = self.forecasts.as_ref().and_then(|reports| reports.get(attempt)).and_then(Option::as_ref) else {
            return Ok(None);
        };
        report.verify(network, peer, endpoint.ip())?;
        ensure!(report.endpoint.parse::<SocketAddr>()? == endpoint && report.mode == mode,
                "双端预测预报与成员候选不符");
        let update = report.prediction_update().context("双端预测声明缺失")?;
        let forecast = update.dual.as_ref().and_then(|dual| dual.forecast.as_ref()).context("双端预测预报缺失")?;
        ensure!(update.round == self.round && usize::from(forecast.attempt) == attempt,
                "双端预测预报轮次不符");
        Ok(Some(forecast))
    }

    pub(crate) fn peer_offer(
        &self,
        network: &str,
        peer: &Member,
        endpoint: SocketAddr,
        mode: &str,
        attempt: usize,
    ) -> Result<Option<&PredictionOffer>> {
        let Some(report) = self.offers.get(attempt).context("端口预测序号无效")? else {
            return Ok(None);
        };
        report.verify(network, peer, endpoint.ip())?;
        ensure!(
            report.endpoint.parse::<SocketAddr>()? == endpoint && report.mode == mode,
            "端口预测与对端候选不符"
        );
        let update = report.prediction_update().context("端口预测内容缺失")?;
        let offer = update.offer.as_ref().context("端口预测候选缺失")?;
        ensure!(
            update.round == self.round && usize::from(offer.attempt) == attempt,
            "端口预测与协调轮次不符"
        );
        Ok(Some(offer))
    }
}

pub(super) struct RoundPrediction {
    round: Uuid,
    deadline: Instant,
    ready: BTreeMap<u8, Declaration>,
    offers: [Option<MemberRequest>; ROUNDS],
    forecasts: [Option<MemberRequest>; ROUNDS],
    collision: raw_collision::MemberState,
}

impl RoundPrediction {
    pub(super) fn collision_declared(&self, round: Uuid) -> bool {
        self.round == round && self.collision.both_declared()
    }

    fn new(round: Uuid, deadline: Instant) -> Self {
        Self {
            round,
            deadline,
            ready: BTreeMap::new(),
            offers: Default::default(),
            forecasts: Default::default(),
            collision: Default::default(),
        }
    }

    fn senders(&self, a: u8, b: u8) -> Result<Option<Vec<u8>>> {
        self.ready.get(&a).zip(self.ready.get(&b)).map(|(first, second)| {
            let legacy = sender_order(a, first, b, second)?;
            Ok(if first.dual && second.dual { vec![a.min(b), a.max(b)] } else { legacy })
        }).transpose()
    }

    fn dual(&self, a: u8, b: u8) -> bool {
        [a, b].into_iter().all(|slot| self.ready.get(&slot).is_some_and(|declaration| declaration.dual))
    }
}

impl Assist {
    fn with_member_round(
        &self,
        network: &str,
        input: &MemberRequest,
        peer: &Member,
        round: Uuid,
        collision: bool,
        apply: impl FnOnce(&mut RoundPrediction, Instant) -> Result<Value>,
    ) -> Result<Value> {
        let now = Instant::now();
        let members = self.members.lock().unwrap();
        let reports = members.get(&(network.into(), input.slot)).zip(members.get(&(network.into(), peer.slot)));
        let valid = reports.is_some_and(|(caller, remote)| {
            [caller, remote].into_iter().all(|report| {
                report.confirmed && report.latest.prediction.is_some() && (!collision || report.latest.supports_member_collision())
                    && now.duration_since(report.received) < if collision {
                        report.latest.member_ttl()
                    } else {
                        TCP_PREDICTION_TTL
                    }
            })
                && caller.latest.boot == input.boot
                && caller.latest.device == input.device
                && caller.latest.endpoint == input.endpoint
                && caller.latest.mode == input.mode
                && remote.latest.device == peer.device
                && remote.latest.mode == input.mode
        });
        if !valid {
            if collision { return Err(raw_collision::Reason::ContextMismatch.expired()); }
            anyhow::bail!("端口预测的成员或出口已改变");
        }
        let rounds = self.rounds.lock().unwrap();
        let Some(schedule) = rounds
            .get(network)
            .filter(|row| {
                row.prediction && row.round == round && (!collision || row.collision)
                    && now.duration_since(row.start) < if collision { row.lifetime() } else { TCP_PREDICTION_TTL }
            }) else {
            if collision { return Err(raw_collision::Reason::RoundExpired.expired()); }
            anyhow::bail!("端口预测轮次无效或过期");
        };
        let deadline = schedule.start + schedule.lifetime();
        let mut predictions = self.predictions.lock().unwrap();
        predictions.retain(|_, row| now < row.deadline);
        let state = predictions
            .entry(network.into())
            .or_insert_with(|| RoundPrediction::new(round, deadline));
        if state.round != round {
            *state = RoundPrediction::new(round, deadline);
        }
        apply(state, now)
    }

    pub(crate) fn exchange_member_collision(
        &self, network: &str, input: MemberRequest, peer: &Member, events: &mut Vec<RoomEvent>,
    ) -> Result<Value> {
        ensure!(input.slot != peer.slot, raw_collision::Reason::ContextMismatch.expired());
        let message = input.member_collision_message().context("成员碰撞消息缺失")?;
        let round = message.round().context("成员碰撞轮次缺失")?;
        self.with_member_round(network, &input, peer, round, true, |state, now| {
            state.collision.exchange(&input, peer.slot, message, now, state.deadline, events)
        })
    }

    /// Called under the coordinator's current membership authorization.
    pub(crate) fn exchange_prediction(&self, network: &str, input: MemberRequest, peer: &Member) -> Result<Value> {
        let update = input.prediction_update().context("端口预测内容缺失")?;
        self.with_member_round(network, &input, peer, update.round, false, |state, _| {
            state.update(&input, update, peer)
        })
    }
}

impl RoundPrediction {
    fn update(&mut self, input: &MemberRequest, update: &PredictionUpdate, peer: &Member) -> Result<Value> {
        let state = self;
        let declaration = update.declaration();
        let forecast = update.dual.as_ref().and_then(|dual| dual.forecast.as_ref());
        let senders = if let Some(forecast) = forecast {
            ensure!(state.ready.get(&input.slot) == Some(&declaration) && state.dual(input.slot, peer.slot),
                    "成员双端预测尚未确认");
            let senders = state.senders(input.slot, peer.slot)?.context("端口预测尚未同步")?;
            let attempt = usize::from(forecast.attempt);
            ensure!(senders.get(attempt) == Some(&peer.slot), "成员双端预测预报发布者无效");
            if let Some(previous) = &state.forecasts[attempt] {
                ensure!(previous.prediction_update().and_then(|update| update.dual.as_ref())
                    .and_then(|dual| dual.forecast.as_ref()) == Some(forecast), "成员双端预报已提交");
            } else {
                ensure!(state.offers[attempt].is_none(), "成员双端预报已过期");
                state.forecasts[attempt] = Some(input.clone());
            }
            Some(senders)
        } else if let Some(offer) = &update.offer {
            ensure!(state.ready.get(&input.slot) == Some(&declaration), "端口预测配置或角色已改变");
            let senders = state
                .senders(input.slot, peer.slot)?
                .context("端口预测尚未同步")?;
            let attempt = usize::from(offer.attempt);
            ensure!(
                senders.get(attempt) == Some(&input.slot),
                "端口预测发送角色无效"
            );
            ensure!(!state.dual(input.slot, peer.slot) || state.forecasts[attempt].as_ref()
                .and_then(MemberRequest::prediction_update).and_then(|update| update.dual.as_ref())
                .and_then(|dual| dual.forecast.as_ref()).is_some_and(|forecast| forecast.drift.is_none()),
                "成员双端候选需要本轮可用预报");
            if let Some(prior) = &state.offers[attempt] {
                ensure!(
                    prior.prediction_update().and_then(|r| r.offer.as_ref()) == Some(offer),
                    "端口预测候选已提交"
                );
            } else {
                state.offers[attempt] = Some(input.clone());
            }
            Some(senders)
        } else {
            ensure!(
                *state.ready.entry(input.slot).or_insert_with(|| declaration.clone()) == declaration,
                "端口预测配置或角色已改变"
            );
            state.senders(input.slot, peer.slot)?
        };
        let offers = state.offers.each_ref().map(|offer| {
            offer
                .as_ref()
                .filter(|report| report.slot == peer.slot)
                .cloned()
        });
        let forecasts = state.dual(input.slot, peer.slot).then(|| state.forecasts.each_ref()
            .map(|report| report.as_ref().filter(|report| report.slot == peer.slot).cloned()));
        let peer_mapping = state.ready.get(&peer.slot).and_then(|decl| decl.mapping);
        Ok(serde_json::to_value(PredictionReply {
            round: state.round,
            senders,
            offers,
            forecasts,
            peer_mapping,
        })?)
    }
}

impl Client {
    pub(crate) async fn prediction(
        &self,
        profile: &Profile,
        boot: Uuid,
        endpoint: SocketAddr,
        update: PredictionUpdate,
    ) -> Result<PredictionReply> {
        let round = update.round;
        let mut request = MemberRequest::create(profile, boot, endpoint)?;
        request.enable_prediction(profile, Some(update))?;
        let auth = hex::encode_upper(profile.pair.key("discovery-auth"));
        let path = format!("v3/mesh/{}/tcp-assist", profile.pair.network);
        let input = serde_json::to_value(request)?;
        let response = super::retry_pair_step("同步成员预测", super::transient_signal,
            |_| self.post(&path, &input, Some(&auth))).await?;
        let reply: PredictionReply = serde_json::from_value(response)?;
        ensure!(reply.round == round, "端口预测协调轮次已改变");
        Ok(reply)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collision_plan_keeps_both_roles_for_dual_edm_and_preserves_directed_roles() -> Result<()> {
        use NatMappingKind::{EdmDifferentIp, EdmSameIp, Eim};
        let round = Uuid::new_v4();
        for (host, guest, directed, sprayers) in [
            (EdmSameIp, EdmSameIp, false, [0, 1]),
            (Eim, EdmSameIp, true, [0, 0]),
            (EdmSameIp, Eim, true, [1, 1]),
        ] {
            let mut room = None;
            for (slot, mapping) in [host, guest].into_iter().enumerate() {
                RoomPrediction::update(&mut room, slot, PredictionUpdate {
                    round, mapping_kind: Some(mapping), ..Default::default()
                }, None)?;
            }
            let coordinator = room.unwrap().collision_plan().context("协调器未排程碰撞")?;
            let joiner = raw_collision::Plan::first_pair(1, guest, host).unwrap();
            assert_eq!(coordinator.rounds, joiner.rounds);
            assert_eq!(coordinator.directed, directed);
            assert_eq!(coordinator.dual_edm, !directed);
            assert_eq!(coordinator.rounds.len(), sprayers.len());
            for (subround, sprayer) in coordinator.rounds.iter().zip(sprayers) {
                assert_eq!((subround.sprayer, subround.opener), (sprayer, 1 - sprayer));
            }
        }
        assert!(raw_collision::Plan::first_pair(0, EdmDifferentIp, EdmSameIp).is_none());
        Ok(())
    }

    #[test]
    fn coordinator_deadline_beats_late_forecasts_and_reserves_candidate_time() {
        let start = Instant::now();
        let round_end = start + TCP_PREDICTION_TTL;
        let window = |now| ForecastWindow { now, round_end, attempt: Some(0) };
        let mut barrier = ForecastBarrier::default();
        assert_eq!(barrier.advance(0, &window(start), None).decision, ForecastDecision::AwaitRoles);
        let confirmed = start + Duration::from_millis(1500);
        assert_eq!(barrier.advance(1, &window(confirmed), None).remaining_milliseconds, 7000);
        let late = DualForecast { attempt: 0, ports: vec![], drift: Some([1, 342]) };
        assert_eq!(barrier.advance(1, &window(confirmed + FORECAST_WINDOW), Some(&late)).decision,
            ForecastDecision::Ordinary);
        assert_eq!(barrier.advance(0, &window(confirmed + FORECAST_WINDOW), None).decision,
            ForecastDecision::Ordinary);
        let mut barrier = ForecastBarrier::default();
        let latest = round_end - ROOM_CANDIDATE_WINDOW - FORECAST_START_LEAD;
        assert_eq!(barrier.advance(0, &window(latest), None).decision, ForecastDecision::End);
        assert_eq!(barrier.advance(1, &window(latest), None).decision, ForecastDecision::End);
    }

    #[test]
    fn late_role_confirmation_and_empty_forecast_share_the_ordinary_candidate_stage() -> Result<()> {
        let start = Instant::now();
        let round_end = start + TCP_PREDICTION_TTL;
        let round = Uuid::new_v4();
        let role = PredictionUpdate {
            round, can_burst: true, offer: None, role_hint: Some(PredictionRole::Sequential),
            plan_hash: Some("a".repeat(64)), dual: Some(DualPrediction { forecast: None }),
            mapping_kind: None,
            collision_port_hint: None,
        };
        let mut room = None;
        let window = |milliseconds, attempt| Some(ForecastWindow {
            now: start + Duration::from_millis(milliseconds), round_end, attempt,
        });
        RoomPrediction::update(&mut room, 0, role.clone(), window(0, None))?;
        RoomPrediction::update(&mut room, 1, role.clone(), window(0, None))?;
        let early = RoomPrediction::update(&mut room, 0, role.clone(), window(0, Some(0)))?
            .forecast_barrier.unwrap();
        assert_eq!(early.decision, ForecastDecision::AwaitRoles);
        let late = RoomPrediction::update(&mut room, 1, role.clone(), window(1500, Some(0)))?
            .forecast_barrier.unwrap();
        assert_eq!(late.decision, ForecastDecision::Sample);
        assert_eq!(late.remaining_milliseconds, 7000);

        let decline = PredictionUpdate {
            dual: Some(DualPrediction { forecast: Some(DualForecast { attempt: 0, ports: vec![], drift: None }) }),
            ..role.clone()
        };
        // The old sender's 3.5-second wait would already have ended.
        let first = RoomPrediction::update(&mut room, 1, decline, window(3680, Some(0)))?;
        let second = RoomPrediction::update(&mut room, 0, role.clone(), window(3900, Some(0)))?;
        let first = first.forecast_barrier.unwrap();
        let second = second.forecast_barrier.unwrap();
        assert_eq!(first.decision, ForecastDecision::Ordinary);
        assert_eq!(second.decision, ForecastDecision::Ordinary);
        assert_eq!(first.start_after_milliseconds, 750);
        assert_eq!(second.start_after_milliseconds, 530);
        assert_eq!(second.start_delay(Duration::from_millis(80)), Duration::from_millis(490));
        let candidate = PredictionOffer { attempt: 0, ports: vec![42000] };
        RoomPrediction::update(&mut room, 0, PredictionUpdate { offer: Some(candidate.clone()), ..role.clone() },
            window(4500, None))?;
        let received = RoomPrediction::update(&mut room, 1, role.clone(), window(4650, None))?;
        assert_eq!(received.offers[0], Some(candidate));

        let drift = PredictionUpdate {
            dual: Some(DualPrediction { forecast: Some(DualForecast {
                attempt: 1, ports: vec![], drift: Some([1, 342]),
            }) }),
            ..role.clone()
        };
        for (slot, update) in [(1, drift), (0, role)] {
            let result = RoomPrediction::update(&mut room, slot, update, window(16000, Some(1)))?;
            assert_eq!(result.forecast_barrier.unwrap().decision, ForecastDecision::Drift([1, 342]));
        }
        Ok(())
    }

    #[test]
    fn dual_forecast_requires_both_capabilities_and_is_bound_to_the_dialer() -> Result<()> {
        let round = Uuid::new_v4();
        let declaration = PredictionUpdate {
            round, can_burst: true, plan_hash: Some("A".repeat(64)),
            dual: Some(DualPrediction { forecast: None }), ..Default::default()
        };
        let update = PredictionUpdate {
            dual: Some(DualPrediction { forecast: Some(DualForecast { attempt: 0, ports: vec![42000, 42003, 42006], drift: None }) }),
            ..declaration.clone()
        };
        let mut room = None;
        assert!(RoomPrediction::update(&mut room, 0, declaration.clone(), None)?.forecasts.is_none());
        assert!(RoomPrediction::update(&mut room, 1, PredictionUpdate { dual: None, ..declaration.clone() }, None)?.forecasts.is_none());
        assert!(RoomPrediction::update(&mut room, 1, update.clone(), None).is_err());
        let mut room = None;
        RoomPrediction::update(&mut room, 0, declaration.clone(), None)?;
        assert!(RoomPrediction::update(&mut room, 1, declaration.clone(), None)?.forecasts.is_some());
        assert!(RoomPrediction::update(&mut room, 0, update.clone(), None).is_err());
        assert!(RoomPrediction::update(&mut room, 1, update, None)?.forecasts.unwrap()[0].is_none());
        let reply = RoomPrediction::update(&mut room, 0, declaration, None)?;
        assert_eq!(reply.forecasts.unwrap()[0].as_ref().unwrap().ports, [42000, 42003, 42006]);
        Ok(())
    }

    #[test]
    fn strided_peer_sends_without_reversing_roles_and_mismatched_hashes_are_rejected() -> Result<()> {
        let round = Uuid::new_v4();
        let make = |role, hash: &str| PredictionUpdate {
            round, can_burst: true, role_hint: Some(role), plan_hash: Some(hash.repeat(64)), ..Default::default()
        };
        let sequential = make(PredictionRole::Sequential, "a");
        let strided = make(PredictionRole::Strided, "a");
        for slot in [0, 1] {
            let mut room = None;
            assert!(RoomPrediction::update(&mut room, slot, sequential.clone(), None)?.senders.is_none());
            assert_eq!(RoomPrediction::update(&mut room, 1 - slot, strided.clone(), None)?.senders, Some(vec![(1 - slot) as u8]));
        }
        let mut room = None;
        RoomPrediction::update(&mut room, 0, sequential, None)?;
        assert!(RoomPrediction::update(&mut room, 1, make(PredictionRole::Strided, "b"), None).is_err());
        Ok(())
    }

    #[test]
    fn dial_only_peers_wait_for_both_declarations_before_stopping() -> Result<()> {
        let update = PredictionUpdate { round: Uuid::new_v4(), ..Default::default() };
        let mut room = None;
        assert!(RoomPrediction::update(&mut room, 0, update.clone(), None)?.senders.is_none());
        assert_eq!(RoomPrediction::update(&mut room, 1, update.clone(), None)?.senders, Some(vec![]));
        assert_eq!(RoomPrediction::update(&mut room, 0, update, None)?.senders, Some(vec![]));
        Ok(())
    }

    #[test]
    fn signed_offers_are_bound_to_the_current_member_round_and_sender() -> Result<()> {
        for mode in ["tcp", "phantun", "mimic"] {
            verify_signed_member_offer(mode).with_context(|| format!("{mode} 成员重连候选校验"))?;
        }
        Ok(())
    }

    fn verify_signed_member_offer(mode: &str) -> Result<()> {
        let service = Assist::default();
        let mut owner = Profile::create(mode)?;
        let guest = Profile::import(&owner.issue(None)?.export()?)?;
        let network = &owner.pair.network;
        let a: SocketAddr = "203.0.113.1:44000".parse()?;
        let b: SocketAddr = "203.0.113.2:44001".parse()?;
        let a_boot = Uuid::new_v4();
        let b_boot = Uuid::new_v4();
        let request =
            |profile: &Profile, boot, endpoint: SocketAddr, update: Option<PredictionUpdate>| -> Result<MemberRequest> {
                let mut report = MemberRequest::create(profile, boot, endpoint)?;
                if update.is_some() {
                    report.enable_prediction(profile, update)?;
                } else {
                    report.synchronize_prediction(profile, None)?;
                }
                report.verify(network, &profile.member, endpoint.ip())?;
                Ok(report)
            };
        service.member(network, request(&owner, a_boot, a, None)?, &guest.member)?;
        let scheduled =
            service.member(network, request(&guest, b_boot, b, None)?, &owner.member)?;
        assert_eq!(scheduled["TcpPrediction"], true);
        let round = serde_json::from_value::<Uuid>(scheduled["Round"].clone())?;
        let ready = |can_burst, offer| {
            Some(PredictionUpdate {
                round,
                can_burst,
                offer,
                ..Default::default()
            })
        };
        let a_ready = request(&owner, a_boot, a, ready(true, None))?;
        let b_ready = request(&guest, b_boot, b, ready(true, None))?;
        service.exchange_prediction(network, a_ready, &guest.member)?;
        service.exchange_prediction(network, b_ready.clone(), &owner.member)?;

        let offer = PredictionOffer {
            attempt: 0,
            ports: vec![45001, 45003],
        };
        let bad_role = request(&guest, b_boot, b, ready(true, Some(offer.clone())))?;
        assert!(
            service
                .exchange_prediction(network, bad_role, &owner.member)
                .is_err()
        );
        let stale_boot = request(&owner, Uuid::new_v4(), a, ready(true, Some(offer.clone())))?;
        assert!(
            service
                .exchange_prediction(network, stale_boot, &guest.member)
                .is_err()
        );

        let signed = request(&owner, a_boot, a, ready(true, Some(offer.clone())))?;
        let mut forged = signed.clone();
        forged
            .prediction
            .as_mut()
            .unwrap()
            .update
            .as_mut()
            .unwrap()
            .offer
            .as_mut()
            .unwrap()
            .ports[0] = 45002;
        assert!(forged.verify(network, &owner.member, a.ip()).is_err());
        service.exchange_prediction(network, signed, &guest.member)?;
        let replacement = PredictionOffer {
            ports: vec![45002],
            ..offer.clone()
        };
        let replacement = request(&owner, a_boot, a, ready(true, Some(replacement)))?;
        assert!(
            service
                .exchange_prediction(network, replacement, &guest.member)
                .is_err()
        );
        let reply: PredictionReply = serde_json::from_value(service.exchange_prediction(
            network,
            b_ready,
            &owner.member,
        )?)?;
        assert_eq!(
            reply.peer_offer(network, &owner.member, a, mode, 0)?,
            Some(&offer)
        );
        assert!(
            reply
                .peer_offer(network, &owner.member, b, mode, 0)
                .is_err()
        );
        assert!(
            reply
                .peer_offer(network, &owner.member, a, mode, 1)?
                .is_none()
        );
        Ok(())
    }
}
