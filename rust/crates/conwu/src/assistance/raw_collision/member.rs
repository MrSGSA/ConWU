use super::{CollisionPost, Completion, Plan, Reason, Report, Schedule, Timing, Update, POLL};
use crate::assistance::{Client, MemberRequest, RoomEvent, signed, transient_signal};
use anyhow::{Result, ensure};
use conwu_core::{
    crypto as c,
    identity::{Member, Profile},
    nat_tcp_punch::collision::{CollisionRound, NatMappingKind, PortHint},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{net::SocketAddr, time::{Duration, Instant}};
use tokio::time;
use uuid::Uuid;

pub(crate) const MEMBER_CAPABILITY: &str = "MemberRawCollision";
pub(crate) const AUTH_GRACE: Duration = Duration::from_secs(5);

pub(crate) fn member_enabled(state: &Value) -> bool {
    state[MEMBER_CAPABILITY] == 1 && state["Mode"].as_str().is_some_and(super::supported)
}

pub(crate) fn member_deadline(state: &Value, round_trip: Duration) -> Option<time::Instant> {
    let window = Duration::from_millis(state["PredictionWindowMilliseconds"].as_u64()?);
    if !member_enabled(state) || window > super::ROUND_LIFETIME {
        return None;
    }
    let server_wait = Duration::from_millis(state["ServerWaitMilliseconds"].as_u64().unwrap_or(0));
    Some(time::Instant::now() + window.saturating_sub(round_trip.saturating_sub(server_wait) / 2))
}

impl Plan {
    pub(crate) fn member(slot: u8, local: NatMappingKind, peer_slot: u8, peer: NatMappingKind) -> Option<Self> {
        let mut plan = Self::for_slots(slot, local, peer_slot, peer)?;
        if !plan.directed {
            let first = plan.rounds[0];
            plan.rounds[1] = CollisionRound { sprayer: first.opener, opener: first.sprayer };
        }
        Some(plan)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all_fields = "PascalCase")]
pub(in crate::assistance) enum MemberMessage {
    Capability,
    Declare {
        round: Uuid,
        mapping: NatMappingKind,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        port_hint: Option<PortHint>,
    },
    Update { update: Update, completion: Option<Completion> },
    Report(Report),
}

impl MemberMessage {
    pub(in crate::assistance) fn round(&self) -> Option<Uuid> {
        match self {
            Self::Capability => None,
            Self::Declare { round, .. } => Some(*round),
            Self::Update { update, .. } => Some(update.round),
            Self::Report(report) => Some(report.round),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "PascalCase")]
pub(in crate::assistance) struct MemberSignal {
    message: MemberMessage,
    signature: String,
}

fn signed_message(network: &str, request: &MemberRequest, message: &MemberMessage) -> Result<Vec<u8>> {
    c::signed_json(&json!({
        "domain": "conwu-member-raw-collision-v1",
        "report": hex::encode(c::hash(&signed(network, request)?)),
        "message": message,
    }))
}

impl MemberSignal {
    pub(in crate::assistance) fn verify(&self, network: &str, request: &MemberRequest, member: &Member) -> Result<()> {
        ensure!(
            super::supported(&request.mode) && request.ready
                && match self.message.round() {
                    None => request.round_control().is_some(),
                    Some(round) => !round.is_nil() && request.prediction.is_none(),
                }
                && c::verify(&member.signing_key, &signed_message(network, request, &self.message)?, &self.signature),
            "成员碰撞消息无效"
        );
        Ok(())
    }
}

impl MemberRequest {
    pub(in crate::assistance) fn uses_legacy_collision_signal(&self) -> bool {
        matches!(self.mode.as_str(), "mimic" | "phantun")
    }

    pub(in crate::assistance) fn collision_signal(&self) -> Option<&MemberSignal> {
        self.collision.as_ref().or(self.collision_v2.as_ref())
    }

    pub(in crate::assistance) fn sign_member_collision(&mut self, profile: &Profile, message: MemberMessage) -> Result<()> {
        let signature = c::sign(&profile.signing_private, &signed_message(&profile.pair.network, self, &message)?)?;
        let signal = MemberSignal { message, signature };
        if self.uses_legacy_collision_signal() {
            self.collision = Some(signal);
        } else {
            // A 1.6.2 coordinator ignores this optional extension and still
            // verifies the original member report and prediction signature.
            self.collision_v2 = Some(signal);
        }
        Ok(())
    }

    pub(in crate::assistance) fn supports_member_collision(&self) -> bool {
        self.collision_signal().is_some_and(|signal| matches!(signal.message, MemberMessage::Capability))
    }

    pub(in crate::assistance) fn member_collision_message(&self) -> Option<&MemberMessage> {
        self.collision_signal().filter(|signal| signal.message.round().is_some()).map(|signal| &signal.message)
    }

    pub(crate) fn has_member_collision_update(&self) -> bool {
        self.member_collision_message().is_some()
    }
}

#[derive(Clone, Copy)]
pub(crate) struct MemberChannel<'a> {
    pub profile: &'a Profile,
    pub boot: Uuid,
    pub endpoint: SocketAddr,
}

impl MemberChannel<'_> {
    pub(super) fn post(self, message: MemberMessage) -> Result<CollisionPost> {
        let profile = self.profile;
        let mut request = MemberRequest::create(profile, self.boot, self.endpoint)?;
        request.sign_member_collision(profile, message)?;
        Ok(CollisionPost::Member {
            path: format!("v3/mesh/{}/tcp-assist", profile.pair.network),
            auth: hex::encode_upper(profile.pair.key("discovery-auth")),
            input: serde_json::to_value(request)?,
        })
    }

    pub(super) fn check(self, response: &Value, round: Uuid) -> Result<()> {
        ensure!(response["Round"] == round.to_string(), Reason::RoundChanged.expired());
        ensure!(member_enabled(response) && response["Mode"] == self.profile.pair.mode, Reason::ContextMismatch.expired());
        Ok(())
    }

    pub(crate) async fn declare(
        self, client: &Client, round: Uuid, mapping: NatMappingKind, port_hint: Option<&PortHint>,
    ) -> Result<(NatMappingKind, Option<PortHint>)> {
        loop {
            let post = self.post(MemberMessage::Declare { round, mapping: mapping.coarse(), port_hint: port_hint.cloned() })?;
            match post.send(client).await {
                Ok(response) => {
                    self.check(&response, round)?;
                    if !response["PeerMapping"].is_null() {
                        return Ok((serde_json::from_value(response["PeerMapping"].clone())?,
                            serde_json::from_value(response["PeerPortHint"].clone())?));
                    }
                }
                Err(error) if transient_signal(&error) => {}
                Err(error) => return Err(error),
            }
            time::sleep(POLL).await;
        }
    }
}

#[derive(Default)]
pub(in crate::assistance) struct MemberState {
    mapping: [Option<NatMappingKind>; 2],
    port_hints: [Option<PortHint>; 2],
    schedule: Schedule,
}

impl MemberState {
    pub(in crate::assistance) fn both_declared(&self) -> bool { self.mapping.iter().all(Option::is_some) }

    pub(in crate::assistance) fn exchange(
        &mut self, input: &MemberRequest, peer_slot: u8, message: &MemberMessage, now: Instant, deadline: Instant,
        events: &mut Vec<RoomEvent>,
    ) -> Result<Value> {
        let member_slot = input.slot;
        let slot = usize::from(member_slot > peer_slot);
        let round = message.round().ok_or_else(|| Reason::ContextMismatch.expired())?;
        let mut response = json!({"Mode": input.mode, "Round": round, (MEMBER_CAPABILITY): 1});
        let event = |stage: &str, timing: &Timing| {
            let mut fields = timing.log_fields();
            fields["flow"] = json!("reconnect");
            fields["round"] = json!(round);
            fields["slot"] = json!(member_slot);
            fields["round_remaining_ms"] = json!(deadline.saturating_duration_since(now).as_millis() as u64);
            RoomEvent { text: format!("成员协调 round={round} mode={} slot={member_slot} stage={stage}", input.mode), collision_sync: Some(fields) }
        };
        match message {
            MemberMessage::Declare { mapping, port_hint, .. } => {
                ensure!(port_hint.as_ref().is_none_or(|hint| {
                    *mapping == NatMappingKind::EdmSameIp && input.endpoint.parse::<std::net::SocketAddrV4>()
                        .is_ok_and(|endpoint| hint.valid_for(*endpoint.ip()))
                }), Reason::ContextMismatch.expired());
                ensure!(self.mapping[slot].is_none() || self.port_hints[slot] == *port_hint,
                    Reason::ContextMismatch.expired());
                ensure!(*self.mapping[slot].get_or_insert(*mapping) == *mapping, Reason::ContextMismatch.expired());
                self.port_hints[slot] = port_hint.clone();
                response["PeerMapping"] = json!(self.mapping[1 - slot]);
                response["PeerPortHint"] = json!(self.port_hints[1 - slot]);
            }
            MemberMessage::Report(report) => {
                let mut timing = report.timing;
                if !timing.reason.pending() && self.schedule.record_report(slot, &mut timing) {
                    events.push(event("collision_client_report", &timing));
                }
            }
            MemberMessage::Update { update, completion } => {
                let index = update.index;
                let mut timing = update.timing.unwrap_or_else(|| Timing::new(index));
                timing.index = index;
                timing.ack_lead_ms = update.ack.and_then(|ack| self.schedule.ack_arrival(index, ack, now));
                timing.wakeup_late_ms = None;
                let previously_acked = update.ack.is_some() && self.schedule.acknowledgement(index, slot).is_some();
                let end = deadline - AUTH_GRACE;
                let outcome = (|| {
                    let plan = self.mapping[0].zip(self.mapping[1]).and_then(|(a, b)| {
                        Plan::member(member_slot.min(peer_slot), a, member_slot.max(peer_slot), b)
                    })
                        .ok_or_else(|| Reason::RolesPending.expired())?;
                    let roles = plan.round(index, false).ok_or_else(|| Reason::InvalidIndex.expired())?;
                    ensure!(update.opening_role.is_none_or(|role| {
                        (role == super::OpeningRole::Sprayer) == (roles.sprayer == member_slot)
                    }), Reason::ContextMismatch.expired());
                    if let Some(completion) = completion {
                        let id = update.ack.ok_or_else(|| Reason::ScheduleMissing.expired())?;
                        response["RawCollisionSettlement"] = json!(self.schedule.complete(slot, index, id, *completion, now, end)?);
                        return Ok(());
                    }
                    let (start, scheduled) = self.schedule.update_with_timing(slot, update.clone(), now, end, true, true)?;
                    if let Some(start) = &start {
                        timing.collision = Some(start.id);
                        timing.opening = start.opening;
                        timing.ack_lead_ms = start.ack_lead_ms;
                        if scheduled {
                            timing.reason = Reason::Scheduled;
                            let mut scheduled = event("collision_scheduled", &timing);
                            if let Some(fields) = &mut scheduled.collision_sync {
                                fields["retry"] = json!(self.schedule.is_retry(index));
                            }
                            events.push(scheduled);
                        } else if start.ack_lead_ms.is_some() && !previously_acked {
                            timing.reason = if start.armed { Reason::Armed } else { Reason::AckReceived };
                            events.push(event(if start.armed { "collision_armed" } else { "collision_ack_received" }, &timing));
                        }
                    }
                    response["RawCollision"] = json!(start);
                    Ok::<_, anyhow::Error>(())
                })();
                if let Err(error) = outcome {
                    if let Some(reason) = error.downcast_ref::<Reason>() {
                        timing.reason = *reason;
                        events.push(event("collision_rejected", &timing));
                    }
                    return Err(error);
                }
            }
            MemberMessage::Capability => return Err(Reason::ContextMismatch.expired()),
        }
        Ok(response)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assistance::{Assist, TCP_PREDICTION_TTL};
    use std::net::Ipv4Addr;

    #[test]
    fn uncertain_mappings_reverse_roles_even_when_only_one_mapping_is_known() {
        use NatMappingKind::{EdmSameIp, Eim, Unknown};
        for (a, b) in [(Unknown, Eim), (Eim, Unknown), (Unknown, EdmSameIp), (EdmSameIp, Unknown), (EdmSameIp, EdmSameIp)] {
            let a_plan = Plan::member(1, a, 7, b).unwrap();
            let b_plan = Plan::member(7, b, 1, a).unwrap();
            assert!(!a_plan.directed);
            assert_eq!(a_plan.rounds, b_plan.rounds);
            assert_eq!(a_plan.rounds[0].sprayer, a_plan.rounds[1].opener);
            assert_eq!(a_plan.rounds[0].opener, a_plan.rounds[1].sprayer);
        }
    }

    #[test]
    fn missing_peer_mapping_releases_the_unstarted_mimic_round_for_both_peers() -> Result<()> {
        let assist = Assist::default();
        let mut host = Profile::create("mimic")?;
        let guest = Profile::import(&host.issue(None)?.export()?)?;
        let network = &host.pair.network;
        let boots = [Uuid::new_v4(), Uuid::new_v4()];
        let report = |slot: usize, port, finished| -> Result<MemberRequest> {
            let profile = [&host, &guest][slot];
            let mut req = MemberRequest::create(profile, boots[slot], (Ipv4Addr::LOCALHOST, port).into())?;
            req.synchronize_prediction(profile, finished)?;
            req.sign_member_collision(profile, MemberMessage::Capability)?;
            Ok(req)
        };
        assist.member(network, report(0, 44000, None)?, &guest.member)?;
        let first = assist.member(network, report(1, 44001, None)?, &host.member)?;
        let round = Uuid::parse_str(first["Round"].as_str().unwrap())?;
        let mut declare = MemberRequest::create(&host, boots[0], (Ipv4Addr::LOCALHOST, 44000).into())?;
        declare.sign_member_collision(&host, MemberMessage::Declare { round, mapping: NatMappingKind::Eim, port_hint: None })?;
        let reply = assist.exchange_member_collision(network, declare, &guest.member, &mut Vec::new())?;
        assert!(reply["PeerMapping"].is_null());
        let waiting = assist.member(network, report(0, 45000, Some(round))?, &guest.member)?;
        assert_eq!(waiting["MemberReadiness"], "report_changed");
        let next = assist.member(network, report(1, 44001, None)?, &host.member)?;
        assert_eq!(next["MemberReadiness"], "scheduled");
        assert_ne!(next["Round"], first["Round"]);
        assert_eq!(next["PeerEndpoint"], "127.0.0.1:45000");
        Ok(())
    }

    #[test]
    fn member_round_retains_signed_endpoints_past_prediction_ttl_until_both_finish() -> Result<()> {
        for mode in ["tcp", "phantun", "mimic"] {
            verify_member_round(mode)?;
        }
        Ok(())
    }

    fn verify_member_round(mode: &str) -> Result<()> {
        let assist = Assist::default();
        let mut host = Profile::create(mode)?;
        let guest = Profile::import(&host.issue(None)?.export()?)?;
        let network = &host.pair.network;
        let (a, b) = (SocketAddr::from((Ipv4Addr::LOCALHOST, 44000)), SocketAddr::from((Ipv4Addr::LOCALHOST, 44001)));
        let (a_boot, b_boot) = (Uuid::new_v4(), Uuid::new_v4());
        let report = |p: &Profile, boot, endpoint, enabled, finished| -> Result<MemberRequest> {
            let mut request = MemberRequest::create(p, boot, endpoint)?;
            request.synchronize_prediction(p, finished)?;
            if enabled { request.sign_member_collision(p, MemberMessage::Capability)?; }
            request.verify(network, &p.member, endpoint.ip())?;
            Ok(request)
        };
        let probe = report(&host, a_boot, a, true, None)?;
        let mut wire = serde_json::to_value(&probe)?;
        if probe.uses_legacy_collision_signal() {
            assert!(wire.get("Collision").is_some() && wire.get("CollisionV2").is_none());
        } else {
            assert!(wire.get("Collision").is_none() && wire.get("CollisionV2").is_some());
            wire.as_object_mut().unwrap().remove("CollisionV2");
            let old_view: MemberRequest = serde_json::from_value(wire)?;
            old_view.verify(network, &host.member, a.ip())?;
            assert!(!old_view.supports_member_collision() && old_view.round_control().is_some());
        }
        assist.member(network, report(&host, a_boot, a, true, None)?, &guest.member)?;
        let legacy = assist.member(network, report(&guest, b_boot, b, false, None)?, &host.member)?;
        assert!(!member_enabled(&legacy));

        let assist = Assist::default();
        assist.member(network, report(&host, a_boot, a, true, None)?, &guest.member)?;
        let scheduled = assist.member(network, report(&guest, b_boot, b, true, None)?, &host.member)?;
        assert!(member_enabled(&scheduled));
        assert!(scheduled["PredictionWindowMilliseconds"].as_u64().unwrap() >= 84_000);
        let round = scheduled["Round"].as_str().unwrap().parse()?;
        let age = TCP_PREDICTION_TTL + Duration::from_secs(1);
        assist.rounds.lock().unwrap().get_mut(network).unwrap().start -= age;
        for member in assist.members.lock().unwrap().values_mut() { member.received -= age; }

        let message = |p: &Profile, other: &Profile, boot, endpoint: SocketAddr, action: MemberMessage| {
            let mut request = MemberRequest::create(p, boot, endpoint)?;
            request.sign_member_collision(p, action)?;
            let request: MemberRequest = conwu_core::parse_rest(&serde_json::to_vec(&request)?)?;
            request.verify(network, &p.member, endpoint.ip())?;
            assist.exchange_member_collision(network, request, &other.member, &mut Vec::new())
        };
        message(&host, &guest, a_boot, a, MemberMessage::Declare { round, mapping: NatMappingKind::Eim, port_hint: None })?;
        message(&guest, &host, b_boot, b, MemberMessage::Declare { round, mapping: NatMappingKind::EdmSameIp, port_hint: None })?;
        let update = |ack| MemberMessage::Update { update: Update { round, index: 0, ack, timing: None, opening_role: None, }, completion: None };
        assert!(message(&host, &guest, a_boot, a, update(None))?["RawCollision"].is_null());
        let scheduled = message(&guest, &host, b_boot, b, update(None))?;
        let id = scheduled["RawCollision"]["Id"].as_str().unwrap().parse()?;
        assert_eq!(message(&host, &guest, a_boot, a, update(Some(id)))?["RawCollision"]["Armed"], false);
        let a_next = SocketAddr::from((Ipv4Addr::LOCALHOST, 45000));
        let waiting = assist.member(network, report(&host, a_boot, a_next, true, Some(round))?, &guest.member)?;
        assert_eq!(waiting["Round"], Uuid::nil().to_string());
        assert_eq!(message(&guest, &host, b_boot, b, update(Some(id)))?["RawCollision"]["Armed"], true);
        assert!(message(&host, &guest, a_boot, a_next, update(Some(id))).is_err());
        let next = assist.member(network, report(&guest, b_boot, b, true, Some(round))?, &host.member)?;
        assert_ne!(next["Round"], round.to_string());
        assert!(message(&guest, &host, b_boot, b, update(Some(id))).is_err());
        Ok(())
    }
}
