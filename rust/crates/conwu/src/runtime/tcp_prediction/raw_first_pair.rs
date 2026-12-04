use super::*;
use crate::{
    assistance::{RawRoundExpired, raw_collision},
    native_map::ReflexiveSyns,
    raw::{CandidateReceiver, ClientObservation, Firewall},
    runtime::{FirstContact, RAW_CANDIDATE_INTERVAL, pair_delivery::{CollisionListener, CollisionPath}, rpc, validate_pair_ticket},
    transport::{PINNED_HTTP_TIMEOUT, Pipe},
};
use conwu_core::pairing::{Request, Ticket};
use futures_util::FutureExt;
use serde_json::Value;
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Clone, Copy)]
pub(super) enum Participant<'a> {
    Host(&'a str),
    Guest(&'a str, &'a ClientObservation, &'a Request),
}

pub(super) type Joined = (Pipe, Ticket, SocketAddr);
type Selected = (Joined, Option<CollisionPath>);

#[derive(Default)]
struct CollisionLease {
    host_opener: AtomicBool,
    port_changed: AtomicBool,
}

#[derive(Debug)]
struct DualEdmCollisionExhausted;

impl std::fmt::Display for DualEdmCollisionExhausted {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("两轮一维碰撞均未命中。双 STUN 观察到两端均随目标换端口，可能存在双端对称 NAT。可启用双方公网 IPv6 或在一端配置端口转发")
    }
}

impl std::error::Error for DualEdmCollisionExhausted {}

const FINAL_OFFER_WAIT: Duration = PINNED_HTTP_TIMEOUT.saturating_add(Duration::from_secs(4));
const FINAL_ATTEMPT_WINDOW: Duration = FINAL_OFFER_WAIT.saturating_add(Duration::from_secs(6));
const STANDARD_ATTEMPT_WINDOW: Duration = crate::assistance::ROOM_CANDIDATE_WINDOW;

fn first_pair_waits(plan: &SenderPlan, attempt: usize) -> (Duration, Duration) {
    if !plan.dual && attempt + 1 == plan.senders.len() {
        (FINAL_OFFER_WAIT, FINAL_ATTEMPT_WINDOW)
    } else {
        (RAW_MEMBER_OFFER_WAIT, STANDARD_ATTEMPT_WINDOW)
    }
}

fn role_wait(round_remaining: Duration) -> Duration {
    let reserve = STANDARD_ATTEMPT_WINDOW.min(round_remaining / 2);
    round_remaining - reserve
}

fn collision_capable(mode: &str, state: &Value, locally_disabled: bool) -> bool {
    !locally_disabled && state[raw_collision::DISABLED] != true
        && (matches!(mode, "mimic" | "phantun") || raw_collision::enabled(state))
}

#[test]
fn newly_supported_raw_modes_require_a_negotiated_collision() {
    for mode in ["faketcp", "tcpraw"] {
        let mut state = serde_json::json!({"Mode":mode,"RawPairRoles":1,"ProbeHash":"bound"});
        assert!(!collision_capable(mode, &state, false));
        state[raw_collision::CAPABILITY] = serde_json::json!(1);
        assert!(collision_capable(mode, &state, false));
        assert!(!collision_capable(mode, &state, true));
        state[raw_collision::DISABLED] = serde_json::json!(true);
        assert!(!collision_capable(mode, &state, false));
    }
}

impl Engine {
    pub(super) async fn raw_first_pair_host(
        self: &Arc<Self>, id: &str, mode: &str, path: ObservedPath,
        observation: &tokio::sync::Mutex<Option<TcpObservation>>, client: &Client,
        state: &Value, round: Uuid, peer: SocketAddr, stun_servers: &[String], stop: &CancellationToken,
    ) -> Result<()> {
        self.raw_first_pair(Participant::Host(id), mode, path, observation, client, state, round, peer, stun_servers, stop).await?;
        Ok(())
    }

    pub(in crate::runtime) async fn raw_first_pair_guest(
        self: &Arc<Self>, id: &str, observed: &ClientObservation, request: &Request, client: &Client,
        state: &Value, round: Uuid, peer: SocketAddr, stun_servers: &[String], stop: &CancellationToken,
    ) -> Result<Selected> {
        let mode = state["Mode"].as_str().context("配对承载缺失")?;
        let path = ObservedPath::new(observed.local, observed.mapped, observed.observer)
            .context("原始承载首配缺少 IPv4 同源观察")?;
        self.raw_first_pair(Participant::Guest(id, observed, request), mode, path, observed.tcp_observation(),
            client, state, round, peer, stun_servers, stop).await?.context(FirstContact::NoReply { mode: mode.into(), prediction: true })
    }

    async fn raw_first_pair(
        self: &Arc<Self>, side: Participant<'_>, mode: &str, path: ObservedPath,
        observation: &tokio::sync::Mutex<Option<TcpObservation>>, client: &Client,
        state: &Value, round: Uuid, peer: SocketAddr, stun_servers: &[String], stop: &CancellationToken,
    ) -> Result<Option<Selected>> {
        let guest = matches!(side, Participant::Guest(..));
        let (local_key, peer_key) = if guest { ("GuestEndpoint", "HostEndpoint") } else { ("HostEndpoint", "GuestEndpoint") };
        let plan = ProbePlan::read(state, mode)?.context("首配角色协商缺少探测计划")?;
        ensure!(raw_pair_roles(state) && !round.is_nil() && state["Round"] == round.to_string()
            && plan.observer == SocketAddr::V4(path.observer)
            && state[local_key] == path.mapped.to_string() && state[peer_key] == peer.to_string(),
            RawRoundExpired);
        let SocketAddr::V4(target) = peer else { anyhow::bail!("首配角色协商需要 IPv4 对端"); };
        ensure!(discovery::local_route(peer)? == IpAddr::V4(*path.local.ip()), "对端与观察器使用不同的出口");
        let id = match side { Participant::Host(id) | Participant::Guest(id, ..) => id };
        let (locally_disabled, backoff) = if guest {
            self.guests.lock().unwrap().get(id)
                .map(|attempt| (attempt.disable_collision, attempt.collision_backoff.clone()))
                .unwrap_or_default()
        } else {
            self.current(id).map(|running| {
                (running.config.read().unwrap().settings.disable_symmetric_collision, running.collision_backoff.clone())
            }).unwrap_or_default()
        };
        let trace = Trace::new(round, "first_pair", if guest { "guest" } else { "host" }, mode).for_network(id);
        trace.paths(state.get("LocalPathSummary"));
        let mut log = RoundLog::new(trace.clone(), &self.events);
        if mode == "mimic" { log.watch_mimic(&self.components, path.local.into(), peer); }
        let session = Session {
            trace: trace.clone(), components: &self.components, client,
            signal: Signal::Room { state, slot: u8::from(guest), supports_dual: false }, round,
            plan_hash: Some(plan.hash()?), mapping_kind: None, local_port_hint: None, path, observation, target, stop,
        };
        let window = state["PredictionWindowMilliseconds"].as_u64().map(Duration::from_millis)
            .filter(|window| !window.is_zero() && *window <= crate::assistance::prediction_window_limit(state))
            .context(RawRoundExpired)?;
        let round_deadline = time::Instant::now() + window;
        let collision_capable = collision_capable(mode, state, locally_disabled);
        let collision_sync = collision_capable && raw_collision::enabled(state);
        if raw_collision::supported(mode) && !collision_capable { trace.stage("collision_disabled"); }
        let prediction_deadline = if collision_sync {
            round_deadline - raw_collision::reserve(state).min(window)
        } else { round_deadline };
        let entry = self.tcp_prediction.entry(Egress::read(path).await?);
        let mut receiver = None;
        let collision_lease = CollisionLease::default();
        let operation = StunLease::during_with_port_change(observation, path.addresses(), time::Instant::now() + Duration::from_secs(3),
            |status| trace.stun_lease(status), || {
                if !collision_lease.host_opener.load(Ordering::Relaxed) { return false; }
                collision_lease.port_changed.store(true, Ordering::Relaxed);
                trace.stage("collision_old_lease_drift_ignored");
                true
            }, async { Ok(()) }, |_| async {
                let mut reflexive = match side {
                    Participant::Guest(_, observed, _) => observed.native_mapping().and_then(|mapping| {
                        match mapping.reflexive_syns(peer) {
                            Ok(syns) => {
                                trace.stage("reflexive_receiver_ready");
                                Some(syns)
                            }
                            Err(error) => {
                                trace.stage("reflexive_receiver_unavailable");
                                trace.error(&error);
                                None
                            }
                        }
                    }),
                    Participant::Host(_) => None,
                };
                trace.stage("warmup");
                let (local_mapping, local_hint) = if collision_capable {
                    entry.triage_profile(path, stun_servers, stop, &trace,
                        state[raw_collision::PORT_HINT_CAPABILITY] == 1).await
                } else {
                    (NatMappingKind::Unknown, None)
                };
                if collision_capable && local_mapping == NatMappingKind::EdmDifferentIp {
                    trace.block_prediction("observer_public_ip_changed", 2);
                    anyhow::bail!("双 IP STUN 检测到跨目标公网 IPv4 出口变化，一维碰撞无法收敛。请启用双方公网 IPv6 或在一端配置端口转发");
                }
                let skip_warmup = collision_capable && matches!(local_mapping.coarse(), NatMappingKind::Eim | NatMappingKind::EdmSameIp);
                let estimate = if local_mapping.weak_symmetric() {
                    match time::timeout(SYMMETRIC_SAMPLE_WAIT,
                        entry.estimate(path, stop, Some(&trace), stun_servers, Some(target))).await
                    {
                        Ok(Ok(estimate)) => estimate,
                        Ok(Err(error)) if error.is::<ExitChanged>() => return Err(error),
                        Ok(Err(error)) => { trace.error(&error); None }
                        Err(_) => None,
                    }
                } else if skip_warmup {
                    None
                } else {
                    entry.estimate(path, stop, Some(&trace), stun_servers, Some(target)).await?
                };
                let wants_sender = estimate.as_ref().is_some_and(|e| e.raw_pair_sender(path));
                let sender_ready = match side {
                    Participant::Guest(_, observed, _) if mode != "faketcp" => {
                        match observed.first_pair_receiver(self, mode, peer, wants_sender).await {
                            Ok(ready) => receiver = ready,
                            Err(error) => {
                                trace.stage("receiver_unavailable");
                                trace.error(&error);
                            }
                        }
                        if receiver.as_ref().is_some_and(|r| r.learns_peer_port(peer.ip())) {
                            trace.stage("reflexive_receiver_ready");
                        }
                        receiver.as_ref().is_some_and(|r| r.control.confirms_syn)
                    }
                    Participant::Guest(_, observed, _) => observed.native_mapping().is_some(),
                    Participant::Host(_) if mode == "faketcp" => self.faketcp_receiver(path.local.port()).is_ok(),
                    Participant::Host(_) => self.raw_controls.lock().unwrap().get(&(mode.into(), path.local.port()))
                        .is_some_and(|c| c.source == SocketAddr::V4(path.local) && c.confirms_syn),
                };
                let prediction = estimate.as_ref().filter(|_| sender_ready);
                let session = Session {
                    mapping_kind: collision_capable.then_some(local_mapping),
                    local_port_hint: local_hint.filter(|_| state[raw_collision::PORT_HINT_CAPABILITY] == 1),
                    ..session.enable_dual(prediction)
                };
                let remaining = prediction_deadline.saturating_duration_since(time::Instant::now());
                let selection = session.plan_with_mapping(prediction, role_wait(remaining)).await?;
                let peer_hint = selection.as_ref().and_then(|(_, _, hint)| hint.clone());
                let collision_plan = if collision_capable && let Some(pm) = selection.as_ref().and_then(|(_, pm, _)| *pm) {
                    let Some(plan) = raw_collision::Plan::first_pair(u8::from(guest), local_mapping, pm) else {
                        trace.stage("collision_stopped_different_ip");
                        anyhow::bail!("对端或本端跨目标公网 IPv4 出口变化，一维碰撞无法收敛。请启用双方公网 IPv6 或在一端配置端口转发");
                    };
                    if plan.directed {
                        trace.stage("collision_direct_eim_edm");
                        return self.run_raw_first_pair_collision(side, mode, &session, receiver.as_mut(), &plan,
                            peer_hint.as_ref(), &backoff, &collision_lease, round_deadline).await;
                    }
                    if plan.dual_edm {
                        trace.stage("collision_dual_edm_fallback");
                        let _ = self.events.try_send(crate::runtime::Event::Log {
                            level: "WARN".into(),
                            text: format!("{mode} 双 STUN 观察到两端均随目标换端口，将保留两轮一维碰撞尝试 round={round}"),
                        });
                    }
                    Some(plan)
                } else { None };
                let Some((plan, _, _)) = selection.filter(|(plan, _, _)| !plan.senders.is_empty()) else {
                    trace.attempt(0, "dial");
                    trace.stage("registered_candidate");
                    let registered = async { match (side, receiver.as_mut()) {
                        (Participant::Host(id), _) => self.punch_unpaired_round(id, peer, None, round).await.map(|()| None),
                        (Participant::Guest(_, _, request), Some(prepared)) => {
                            self.join_receiver_candidates(prepared, &trace, &mut None, state,
                                peer, request, stop, 0, true, async { Ok(vec![peer]) }).await.map(Some)
                        }
                        (Participant::Guest(_, observed, request), None) => self.join_raw_candidates(observed, mode, state, peer,
                            vec![peer], request, stop, &trace, 0, reflexive.as_mut()).await.map(Some),
                    }};
                    let registered = time::timeout_at(prediction_deadline, registered).await
                        .unwrap_or_else(|_| Err(RawRoundExpired.into()));
                    // A host handing off to its listener does not know whether the guest will join.
                    let fallback = registered.is_err() || collision_sync && matches!(&registered, Ok(None));
                    if fallback && let Some(plan) = &collision_plan && !stop.is_cancelled() {
                        trace.stage("collision_fallback_after_registered");
                        return self.run_raw_first_pair_collision(side, mode, &session, receiver.as_mut(), plan,
                            peer_hint.as_ref(), &backoff, &collision_lease, round_deadline).await;
                    }
                    if registered.is_err() && trace.random_rechecked() && !stop.is_cancelled() {
                        trace.stage("ipv4_no_reliable_model");
                        anyhow::bail!("登记端点未完成配对，重复观测也未得到可用的 IPv4 预测候选。可启用双方公网 IPv6 或在一端配置端口转发");
                    }
                    return registered.map(|joined| joined.map(|joined| (joined, None)));
                };
                let mut deferred = 0;
                for (attempt, &sender) in plan.senders.iter().enumerate() {
                    if time::Instant::now() >= prediction_deadline { break; }
                    let burst = sender == plan.local_slot;
                    trace.attempt(attempt, if burst { "burst" } else { "dial" });
                    let synchronized = if session.synchronized_forecast(&plan) {
                        let forecast = session.prepare_dual(&plan, burst, attempt);
                        let Ok(dual) = time::timeout_at(prediction_deadline, forecast).await else {
                            trace.close("attempt_deadline");
                            break;
                        };
                        Some(dual?)
                    } else { None };
                    let (_, attempt_window) = first_pair_waits(&plan, attempt);
                    let deadline = (time::Instant::now() + attempt_window).min(prediction_deadline);
                    let step = async {
                        let dual = match synchronized {
                            Some(result) => result,
                            None => session.prepare_dual(&plan, burst, attempt).await?,
                        };
                        if matches!(&dual, DualAttempt::Deferred) {
                            deferred += 1;
                            return Ok(None);
                        }
                        let scoped = if let DualAttempt::Burst(target) = &dual {
                            Some(Session { target: *target, ..session.clone() })
                        } else { None };
                        scoped.as_ref().unwrap_or(&session).first_pair_attempt(self, side, state, mode, &entry,
                            estimate.as_ref(), &plan, burst, !matches!(&dual, DualAttempt::Normal),
                            attempt, receiver.as_mut(), reflexive.as_mut()).await
                    };
                    match time::timeout_at(deadline, step).await {
                        Ok(Ok(Some(joined))) => return Ok(Some((joined, None))),
                        Ok(Ok(None)) => {}
                        Ok(Err(error)) if error.is::<FirstContact>() => trace.close("no_valid_ticket"),
                        Ok(Err(error)) => return Err(error),
                        Err(_) => trace.close("attempt_deadline"),
                    }
                    if attempt + 1 < plan.senders.len() && !trace.dual_attempt_deferred(attempt) {
                        time::sleep_until(deadline).await;
                    }
                }
                if let Some(plan) = &collision_plan && !stop.is_cancelled() {
                    trace.stage("collision_fallback_after_prediction");
                    return self.run_raw_first_pair_collision(side, mode, &session, receiver.as_mut(), plan,
                        peer_hint.as_ref(), &backoff, &collision_lease, round_deadline).await;
                }
                if deferred != 0 && deferred == plan.senders.len() {
                    trace.stop_dual_prediction();
                    anyhow::bail!("双端 IPv4 出口端口分配漂移，已停止本轮候选探测。可启用双方公网 IPv6 或在一端配置端口转发");
                }
                Ok(None)
            });
        let report_abort = |reason| {
            if let Some(timing) = trace.abort_collision(reason) {
                client.report_raw_collision(raw_collision::Channel::Room(state), round, timing);
            }
        };
        let result = tokio::select! {
            _ = stop.cancelled() => {
                report_abort(raw_collision::Reason::Cancelled);
                Err(anyhow::anyhow!("首配已取消"))
            }
            _ = entry.retired.cancelled() => {
                report_abort(raw_collision::Reason::EgressChanged);
                Err(ExitChanged.into())
            }
            outcome = time::timeout_at(round_deadline, operation) => outcome.unwrap_or_else(|_| {
                report_abort(raw_collision::Reason::RoundDeadline);
                Err(raw_collision::Reason::RoundDeadline.expired())
            }),
        };
        if let Some(receiver) = receiver { receiver.finish().await; }
        if let Err(error) = &result {
            if error.is::<discovery::StunLeaseLost>() {
                report_abort(raw_collision::Reason::ObserverLost);
            }
            if error.is::<ExitChanged>() { self.tcp_prediction.retire(&entry); }
            trace.error(error);
            trace.close(if error.is::<DualEdmCollisionExhausted>() {
                "collision_exhausted"
            } else if error.downcast_ref::<raw_collision::Reason>().is_some_and(|reason| reason.subround_failure()) {
                "collision_sync_failed"
            } else if error.is::<RawRoundExpired>() {
                "round_expired"
            } else {
                "pairing_failed"
            });
        }
        result
    }
}

impl Engine {
    async fn run_raw_first_pair_collision(
        self: &Arc<Self>,
        side: Participant<'_>,
        mode: &str,
        session: &Session<'_>,
        mut receiver: Option<&mut CandidateReceiver>,
        plan: &raw_collision::Plan,
        peer_hint: Option<&PortHint>,
        backoff: &Arc<crate::collision_feedback::Backoff>,
        lease: &CollisionLease,
        round_deadline: time::Instant,
    ) -> Result<Option<Selected>> {
        use raw_collision::{Completion, Reason, Settlement};

        enum Carrier {
            Sprayer(crate::raw::Control),
            Opener(CandidateReceiver),
            FakeTcp,
        }
        let Signal::Room { state, slot, .. } = session.signal else {
            anyhow::bail!("首配碰撞需要协调房间");
        };
        let (path, target, trace, stop) = (session.path, session.target, &session.trace, session.stop);
        let rounds = &plan.rounds;
        let synchronized = raw_collision::enabled(state);
        let recovering = raw_collision::recovery_enabled(state);
        let channel = raw_collision::Channel::Room(state);
        let feedback = backoff.begin();
        trace.collision_backoff(feedback.level);
        let mut tried_bridges = std::collections::HashSet::<SocketAddr>::new();
        let mut idx = 0;
        let mut host_opens_second = false;
        while let Some(round_plan) = plan.round(idx, host_opens_second) {
            if stop.is_cancelled() { return Ok(None); }
            let is_sprayer = round_plan.sprayer == slot;
            lease.host_opener.store(!is_sprayer && matches!(side, Participant::Host(_)), Ordering::Relaxed);
            ensure!(!is_sprayer || !lease.port_changed.load(Ordering::Relaxed), raw_collision::Reason::EndpointChanging.expired());
            // Start the potentially slow helper before advertising readiness.
            let carrier = if mode == "faketcp" {
                Carrier::FakeTcp
            } else if is_sprayer {
                let control = match side {
                    Participant::Host(_) => self.raw_controls.lock().unwrap()
                        .get(&(mode.into(), path.local.port())).cloned().context("主机缺少同源碰撞接收器")?,
                    Participant::Guest(..) => receiver.as_deref().context("从机缺少同源碰撞接收器")?.control.clone(),
                };
                ensure!(control.supports_punch_options(), "{mode} 承载组件不支持轻量一维碰撞控制");
                Carrier::Sprayer(control)
            } else {
                let opener = crate::raw::open_collision_opener(self, mode, path.local.into(), target, path.observer.into()).await?;
                ensure!(opener.control.supports_multi_source_port(), "{mode} 承载组件不支持多源口碰撞");
                Carrier::Opener(opener)
            };
            let (sub_round, start) = if synchronized {
                trace.stage("collision_wait_peer");
                match session.client.wait_raw_collision(channel, session.round, idx,
                    |timing| trace.collision_timing(timing)).await
                {
                    Err(error) if recovering && idx == 0 && rounds.len() > 1
                        && error.downcast_ref::<Reason>() == Some(&Reason::EndpointChanging)
                        && round_deadline.saturating_duration_since(time::Instant::now()) >= raw_collision::RECOVERY_BUDGET => {
                        trace.stage("collision_first_subround_skipped");
                        host_opens_second = true;
                        idx += 1;
                        continue;
                    }
                    result => result?,
                }
            } else { (Uuid::new_v4(), time::Instant::now()) };
            let collision = CollisionPath { round: session.round, subround: sub_round, index: idx };
            let subround_end = || if synchronized { start + raw_collision::ACTIVE_WINDOW }
                else { time::Instant::now() + collision::COLLISION_ROUND_WINDOW };
            trace.stage(if is_sprayer { "collision_round_sprayer" } else { "collision_round_opener" });
            trace.stage(if idx == 0 { "collision_subround_1" } else { "collision_subround_2" });
            let _ = self.events.try_send(crate::runtime::Event::Log {
                level: "INFO".into(),
                text: format!("{mode} 一维分层随机网格碰撞第 {}/{} 轮开始（角色：{}） round={} collision={sub_round}",
                    idx + 1, rounds.len(), if is_sprayer { "EIM 喷射端" } else { "EDM 开洞端" }, session.round),
            });
            if let Carrier::FakeTcp = carrier {
                use super::fake_collision::FakeMatch;
                if is_sprayer {
                    tokio::select! {
                        _ = stop.cancelled() => return Ok(None),
                        _ = time::sleep_until(start + collision::EIM_SPRAY_DELAY) => {}
                    }
                }
                match session.fake_pair_batch(self, side, state, collision, is_sprayer, peer_hint,
                    &feedback, subround_end()).await?
                {
                    Some(FakeMatch::Guest(joined)) => {
                        feedback.connected();
                        trace.stage("collision_ticket_handoff");
                        trace.close("ticket_handoff");
                        return Ok(Some((joined, Some(collision))));
                    }
                    Some(FakeMatch::Host) => {
                        feedback.connected();
                        trace.stage("collision_host_carrier_retained");
                        trace.close("listener_handoff");
                        return Ok(None);
                    }
                    Some(FakeMatch::Member) => unreachable!(),
                    None => {}
                }
            } else if let Carrier::Sprayer(control) = carrier {
                tokio::select! {
                    _ = stop.cancelled() => return Ok(None),
                    _ = time::sleep_until(start + collision::EIM_SPRAY_DELAY) => {}
                }
                control.track_collision(session.round, idx, sub_round, true, "first_pair", &feedback);
                let queued = feedback.queue(&control, target, path.local.port(), sub_round, true, 2, peer_hint, stop).await?;
                trace.collision_worker(idx, sub_round, true, queued);
                match side {
                    Participant::Host(_) => tokio::select! {
                        _ = stop.cancelled() => return Ok(None),
                        _ = time::sleep_until(subround_end()) => {}
                    },
                    Participant::Guest(_, _, request) => {
                        let prepared = receiver.as_deref_mut().context("从机缺少同源碰撞接收器")?;
                        let deadline = subround_end();
                        if let Some(joined) = self.await_collision_guest_bridge(prepared, *target.ip(), state, request, &mut tried_bridges, deadline, stop).await? {
                            feedback.connected();
                            trace.stage("collision_ticket_handoff");
                            trace.close("ticket_handoff");
                            return Ok(Some((joined, Some(collision))));
                        }
                    }
                }
            } else if let Carrier::Opener(mut opener) = carrier {
                match side {
                    Participant::Host(id) => {
                        let running = self.current(id).context("网络已删除")?;
                        let listener = Arc::new(CollisionListener::new(id, collision));
                        let member_rx = opener.serve_first_pair(self, mode, &running.cancel, &running.raw_reconnect_workers, listener.clone());
                        member_rx.control.track_collision(session.round, idx, sub_round, false, "first_pair", &feedback);
                        let queued = feedback.queue(&member_rx.control, target, path.local.port(), sub_round, false, 2, None, stop).await?;
                        trace.collision_worker(idx, sub_round, false, queued);
                        tokio::select! {
                            _ = stop.cancelled() => {}
                            _ = time::sleep_until(subround_end()) => {}
                            _ = listener.claimed() => {}
                        }
                        if member_rx.finish_collision().await {
                            feedback.connected();
                            trace.stage("collision_host_opener_retained");
                            trace.close("listener_handoff");
                            return Ok(None);
                        }
                    }
                    Participant::Guest(_, _, request) => {
                        opener.control.track_collision(session.round, idx, sub_round, false, "first_pair", &feedback);
                        let queued = feedback.queue(&opener.control, target, path.local.port(), sub_round, false, 2, None, stop).await?;
                        trace.collision_worker(idx, sub_round, false, queued);
                        let deadline = subround_end();
                        let mut opener_tried = std::collections::HashSet::new();
                        let found = self.await_collision_guest_bridge(&mut opener, *target.ip(), state, request, &mut opener_tried, deadline, stop).await?;
                        if let Some(joined) = found {
                            feedback.connected();
                            trace.stage("collision_ticket_handoff");
                            trace.close("ticket_handoff");
                            return Ok(Some((joined, Some(collision))));
                        }
                        opener.finish().await;
                    }
                }
            }
            if recovering {
                match session.client.finish_raw_collision(channel, session.round, idx, sub_round, Completion::Finished).await? {
                    Settlement::Retry => {
                        trace.stage("collision_subround_rescheduled");
                        tried_bridges.clear();
                        continue;
                    }
                    Settlement::HostOpener => {
                        trace.stage("collision_first_subround_skipped");
                        host_opens_second = true;
                    }
                    _ => {}
                }
            }
            idx += 1;
            if idx < rounds.len() {
                tokio::select! {
                    _ = stop.cancelled() => return Ok(None),
                    _ = time::sleep(collision::COLLISION_ROUND_COOLDOWN) => {}
                }
            } else if synchronized && matches!(side, Participant::Guest(..)) {
                // Do not withdraw while a peer whose estimate is slightly later is still listening.
                tokio::select! {
                    _ = stop.cancelled() => return Ok(None),
                    _ = time::sleep_until(subround_end() + raw_collision::FINISH_GRACE) => {}
                }
            }
        }
        if !stop.is_cancelled() {
            feedback.exhausted();
            trace.close("collision_exhausted");
            if plan.dual_edm && matches!(side, Participant::Guest(..)) {
                return Err(DualEdmCollisionExhausted.into());
            }
        }
        Ok(None)
    }

    async fn await_collision_guest_bridge(
        &self,
        receiver: &mut CandidateReceiver,
        peer_ip: Ipv4Addr,
        state: &Value,
        request: &Request,
        tried: &mut std::collections::HashSet<SocketAddr>,
        deadline: time::Instant,
        stop: &CancellationToken,
    ) -> Result<Option<Joined>> {
        loop {
            if let Some((bridge, peer_addr)) = receiver.bridges().into_iter().find_map(|bridge| {
                if tried.contains(&bridge) { return None; }
                receiver.peer(bridge).filter(|addr| addr.ip() == IpAddr::V4(peer_ip)).map(|addr| (bridge, addr))
            }) {
                tried.insert(bridge);
                let mut pipe = receiver.select(bridge, self, stop).await?;
                let ticket = rpc(&mut pipe, &mut request.clone(), stop).await?.ticket.context("主机未返回配对票据")?;
                validate_pair_ticket(&ticket, Some(state))?;
                return Ok(Some((pipe, ticket, peer_addr)));
            }
            if time::Instant::now() >= deadline {
                return Ok(None);
            }
            tokio::select! {
                _ = stop.cancelled() => return Ok(None),
                _ = time::sleep_until(deadline) => return Ok(None),
                _ = receiver.wait_bridge() => {}
            }
        }
    }
}

#[cfg(test)]
#[test]
fn role_wait_accepts_late_participants_and_preserves_the_attempt_window() {
    let remaining = crate::assistance::TCP_PREDICTION_TTL - Duration::from_secs(2);
    let late_participant = Duration::from_secs(27);
    assert!(role_wait(remaining) >= late_participant + ROOM_ROLE_POLL);
    assert_eq!(remaining - role_wait(remaining), STANDARD_ATTEMPT_WINDOW);
    assert_eq!(role_wait(Duration::from_secs(6)), Duration::from_secs(3));
    assert_eq!(role_wait(Duration::ZERO), Duration::ZERO);
}

#[cfg(test)]
#[tokio::test]
async fn second_collision_bridge_delivers_approval_after_ten_seconds_and_lost_poll_replies() -> Result<()> {
    use crate::{backend::App, runtime::{Event, GuestAttempt, GuestPair, pair_delivery::PairRoom}, store::Store};
    use conwu_core::{code::DirectCode, pairing::{self, Host, KeyExchange, Reply}};
    use std::sync::atomic::AtomicUsize;

    let mode = "phantun";
    let rounds = raw_collision::Plan::first_pair(0, NatMappingKind::EdmSameIp, NatMappingKind::EdmSameIp)
        .context("双 EDM 应保留轮换尝试")?.rounds;
    assert_eq!((rounds[1].opener, rounds[1].sprayer), (0, 1));
    let path = CollisionPath { round: Uuid::new_v4(), subround: Uuid::new_v4(), index: 1 };
    let host = crate::tests::app().await?;
    let guest_root = host.store.root.join("guest");
    let (guest, mut events) = App::open(Arc::new(Store::open(&guest_root)?), guest_root.join("components"), true)?;
    let guest_id = conwu_core::id();
    let guest_private = guest.db.read().unwrap().node_private.clone();
    let key = KeyExchange::new(Some(&guest_private))?;
    let profile = Profile::create(mode)?;
    let running = super::tests::install_peer_with_listener(&host, profile, true, "tcp").await?;
    let id = running.config.read().unwrap().id.clone();
    let room = Host::new("建网端", None)?;
    let local_stun = ["192.0.2.42:3478".to_owned()];
    let host_endpoint: SocketAddr = "198.51.100.1:45000".parse()?;
    let guest_endpoint: SocketAddr = "192.0.2.1:45001".parse()?;
    let target = DirectCode { endpoint: host_endpoint, mode: mode.into(), room: room.ticket.code.clone(), punch: true, coordinator: true };
    let state = serde_json::json!({"Commitment":room.key.commitment});
    host.engine.rooms.lock().unwrap().insert(id.clone(), PairRoom::new(room, String::new()));
    let request = Request {
        method: "join".into(), code: target.room.clone(), commitment: key.commitment.clone(), name: "加入端".into(),
        identity: key.identity.clone(), network_settings_version: 1, ..Default::default()
    };

    // Use the real loopback bridges and enrollment protocol with a synthetic raw link.
    let (opener, host_io) = CandidateReceiver::test_member_bridge((Ipv4Addr::LOCALHOST, 45000).into(), guest_endpoint).await?;
    let (mut sprayer, guest_io) = CandidateReceiver::test_member_bridge((Ipv4Addr::LOCALHOST, 45001).into(), host_endpoint).await?;
    let (host_udp, guest_udp) = (opener.socket.local_addr()?, sprayer.socket.local_addr()?);
    let listener = Arc::new(CollisionListener::new(&id, path));
    let worker = opener.serve_first_pair(&host.engine, mode, &running.cancel, &running.raw_reconnect_workers, listener.clone());
    let polls = Arc::new(AtomicUsize::new(0));
    let relay_polls = polls.clone();
    let chunks = Arc::new(AtomicUsize::new(0));
    let relay_chunks = chunks.clone();
    let relay = tokio::spawn(async move {
        let mut from_host = [0; 2048];
        let mut from_guest = [0; 2048];
        let mut revealed = false;
        let mut latest_poll = String::new();
        let mut losses = 2;
        loop {
            tokio::select! {
                packet = host_io.recv_from(&mut from_host) => {
                    let (size, _) = packet?;
                    let frame = &from_host[..size];
                    if losses > 0 && !latest_poll.is_empty() && pairing::decode::<Reply>(frame).is_ok_and(|reply| reply.id == latest_poll) {
                        losses -= 1;
                        continue;
                    }
                    guest_io.send_to(frame, guest_udp).await?;
                }
                packet = guest_io.recv_from(&mut from_guest) => {
                    let (size, _) = packet?;
                    let frame = &from_guest[..size];
                    if let Ok(request) = pairing::decode::<Request>(frame) {
                        if request.method == "chunk" { relay_chunks.fetch_add(1, Ordering::Relaxed); }
                        if request.method == "reveal" { revealed = true; }
                        if revealed && request.method == "poll" {
                            latest_poll = request.id;
                            relay_polls.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    host_io.send_to(frame, host_udp).await?;
                }
            }
        }
        #[allow(unreachable_code)]
        Ok::<_, std::io::Error>(())
    });

    let result = time::timeout(Duration::from_secs(25), async {
        let probe_stop = CancellationToken::new();
        let guest_finished = CancellationToken::new();
        guest.engine.guests.lock().unwrap().insert(guest_id.clone(), GuestAttempt {
            stop: probe_stop.clone(), finished: guest_finished.clone(), disable_collision: false, collision_backoff: Arc::default(),
        });
        let deadline = time::Instant::now() + raw_collision::ACTIVE_WINDOW;
        let (pipe, ticket, peer) = guest.engine.await_collision_guest_bridge(&mut sprayer, Ipv4Addr::new(198, 51, 100, 1),
            &state, &request, &mut Default::default(), deadline, &probe_stop).await?.context("碰撞未交接票据")?;
        assert_eq!(peer, host_endpoint);
        let winner = listener.claimed().await;
        // The host coordinator probe can end as soon as the ticket is in place.
        drop(worker);
        assert!(!winner.is_cancelled());

        let approve = async {
            let verification = loop {
                if let Ok(sas) = host.engine.rooms.lock().unwrap()[&id].host.sas() { break sas; }
                time::sleep(Duration::from_millis(20)).await;
            };
            time::sleep(Duration::from_secs(10)).await;
            assert!(polls.load(Ordering::Relaxed) >= 8);
            assert!(running.pair_delivery_pending() && !winner.is_cancelled());
            let mut config = running.config.read().unwrap().as_ref().clone();
            let profile = config.profile.as_mut().unwrap();
            let mut settings = config.settings.clone();
            settings.path_selection = format!("{mode}-only");
            let mut approved = settings.approved(profile, &config.name, &[]);
            approved["TestPayload"] = serde_json::json!("x".repeat(6500));
            host.engine.rooms.lock().unwrap().get_mut(&id).unwrap().host.approve(profile, &verification, &[], Some(approved))?;
            host.engine.install(config).await?;
            Arc::make_mut(&mut running.config.write().unwrap()).settings.path_selection = format!("{mode}-only");
            Ok::<_, anyhow::Error>(())
        };
        let install = async {
            loop {
                let Some(event) = events.recv().await else { anyhow::bail!("加入端未交付网络配置"); };
                let Event::Joined { id, profile, settings, installed, reply, .. } = event else { continue; };
                assert_eq!(id, guest_id);
                assert_eq!(profile.pair.mode, mode);
                assert_eq!(settings.path_selection, format!("{mode}-only"));
                assert_eq!(settings.tcp_stun, local_stun);
                let mut config = running.config.read().unwrap().as_ref().clone();
                config.id = id.clone();
                config.created_here = false;
                config.profile = Some(profile);
                config.settings.listen_port = crate::raw::free_tcp()?;
                config.settings.path_selection = "tcp-only".into();
                guest.engine.install(config).await?;
                let installed_network = guest.engine.current(&id).unwrap();
                assert!(installed_network.pair_delivery_pending());
                Arc::make_mut(&mut installed_network.config.write().unwrap()).settings.path_selection = format!("{mode}-only");
                installed.context("首配应复用胜出承载")?.send(()).unwrap();
                reply.send(Ok(())).unwrap();
                return Ok::<_, anyhow::Error>(installed_network);
            }
        };
        let finish = async {
            let _finished = guest_finished.drop_guard();
            guest.engine.finish_guest_pair(GuestPair {
                id: &guest_id, target: &target, key: &key, node_private: &guest_private, rejoin_digest: None,
                coordinated: true, collision: Some(path), stream_peer: None, observation: None,
                stun_override: Some(&local_stun), stop: &probe_stop,
            }, pipe, ticket).await
        };
        let (_, peer, ()) = tokio::try_join!(approve, install, finish)?;
        assert!(!peer.pair_delivery_pending());
        {
            let rooms = host.engine.rooms.lock().unwrap();
            let room = &rooms[&id].host;
            assert!(room.delivered && !running.pair_delivery_pending());
            let expected = room.state.ciphertext.len().div_ceil(800);
            assert!(expected >= 14);
            assert_eq!(chunks.load(Ordering::Relaxed), expected, "分片发生超时重试");
        }
        while !running.metrics.read().unwrap().connected || !peer.metrics.read().unwrap().connected {
            time::sleep(Duration::from_millis(20)).await;
        }
        assert!(!winner.is_cancelled());
        Ok::<_, anyhow::Error>(())
    }).await;
    relay.abort();
    let _ = relay.await;
    tokio::try_join!(host.engine.shutdown(), guest.engine.shutdown())?;
    result?
}

impl Session<'_> {
    async fn first_pair_offer(&self, plan: &SenderPlan, attempt: usize) -> Result<Option<PredictionOffer>> {
        self.trace.stage("await_candidates");
        let (offer_wait, _) = first_pair_waits(plan, attempt);
        self.poll(plan.can_burst, plan.role_hint, offer_wait, Some(attempt), |reply| reply.offer).await
    }

    async fn first_pair_attempt(
        &self, engine: &Arc<Engine>, side: Participant<'_>, state: &Value, mode: &str,
        entry: &CachedEgress, estimate: Option<&Estimate>, plan: &SenderPlan, burst: bool, dual: bool, attempt: usize,
        receiver: Option<&mut CandidateReceiver>,
        reflexive: Option<&mut ReflexiveSyns>,
    ) -> Result<Option<Joined>> {
        let peer = SocketAddr::V4(self.target);
        let trace = &self.trace;
        let guest = match side { Participant::Guest(_, observed, _) => Some(observed), _ => None };
        let fake = guest.and_then(ClientObservation::native_mapping);
        let mut native_pipe = None;
        let mut punch_targets = !burst;
        let targets = if burst {
            let mut attachment = None;
            let mut guard = None;
            if let Some(mapping) = fake {
                guard = Some(Firewall::open(mode, false, self.path.local.into(), peer)?);
                attachment = Some(mapping.prepare_worker(peer, true, false, true, Some(self.round)).await?);
            }
            let punch = RawPunch {
                mode, path: self.path, peer, client: guest.is_some(), fake: fake.map(Arc::as_ref),
                control: receiver.as_ref().map(|r| &r.control), member: false, dual,
                trace, attempt, stop: self.stop,
            };
            let mut ports = match punch.candidates_on(engine, entry, estimate, self.path.mapped.port(), attachment.clone()).await {
                Ok((ports, _)) => ports,
                Err(error) if error.is::<ExitChanged>() => return Err(error),
                Err(error) => { trace.error(&error); trace.stage("anchors_failed"); Vec::new() }
            };
            if dual { ports.truncate(1); }
            trace.ports(attempt, &ports);
            punch_targets = ports.is_empty() && !dual;
            self.signal(plan.can_burst, plan.role_hint,
                Some(PredictionOffer { attempt: attempt as u8, ports }), None).await?;
            trace.stage("offer_published");
            if let (Some(mapping), Some(worker)) = (fake, attachment) {
                native_pipe = Some(mapping.leased_candidate_pipe(peer, worker, guard, self.stop).await?);
            }
            vec![peer]
        } else {
            let mut offer = self.first_pair_offer(plan, attempt).await?
                .context(FirstContact::NoReply { mode: mode.into(), prediction: true })?;
            trace.ports(attempt, &offer.ports);
            trace.stage("offer_received");
            if dual {
                ensure!(!offer.ports.is_empty(), FirstContact::NoReply { mode: mode.into(), prediction: true });
                offer.ports.truncate(1);
                if attempt > 0 { time::sleep(Duration::from_millis(45)).await; }
            }
            let mut targets: Vec<_> = offer.ports.into_iter().map(|port| SocketAddr::new(peer.ip(), port)).collect();
            if targets.is_empty() { targets.push(peer); }
            targets
        };
        match side {
            Participant::Host(id) => {
                if punch_targets {
                    let mut delivered = false;
                    for (index, target) in targets.into_iter().enumerate() {
                        if index > 0 { time::sleep(RAW_CANDIDATE_INTERVAL).await; }
                        match engine.punch_unpaired_round(id, target, None, self.round).await {
                            Ok(()) => { delivered = true; trace.socket(attempt, self.path.local.into(), target, "punch_queued", None); }
                            Err(error) => trace.error(&error),
                        }
                    }
                    ensure!(delivered, "建网端未能从原监听器提交候选");
                }
                trace.close("listener_handoff");
                Ok(None)
            }
            Participant::Guest(_, observed, request) => {
                let selected = if let Some(mut pipe) = native_pipe {
                    let exchange = async move {
                        let ticket = rpc(&mut pipe, &mut request.clone(), self.stop).await.map_err(|error| {
                            if error.downcast_ref::<std::io::Error>().is_some_and(|e|
                                matches!(e.kind(), std::io::ErrorKind::TimedOut | std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::BrokenPipe))
                            { error.context(FirstContact::NoReply { mode: mode.into(), prediction: true }) } else { error }
                        })?.ticket.context("主机未返回配对票据")?;
                        validate_pair_ticket(&ticket, Some(state))?;
                        Ok((pipe, ticket, peer))
                    };
                    if let Some(syns) = reflexive {
                        let observed = engine.join_raw_candidates(observed, mode, state, peer, Vec::new(),
                            request, self.stop, trace, attempt, Some(syns));
                        futures_util::future::select_ok([exchange.boxed(), observed.boxed()]).await?.0
                    } else {
                        exchange.await?
                    }
                } else if let Some(prepared) = receiver {
                    let mut lease = None; // The enclosing StunLease::during owns the observation.
                    engine.join_receiver_candidates(prepared, trace, &mut lease, state, peer, request, self.stop,
                        attempt, punch_targets, async { Ok(targets) }).await?
                } else {
                    engine.join_raw_candidates(observed, mode, state, peer, targets, request, self.stop,
                        trace, attempt, reflexive).await?
                };
                trace.outer_path(OuterPath::read(selected.2));
                trace.close("ticket_handoff");
                Ok(Some(selected))
            }
        }
    }
}

#[cfg(test)]
#[tokio::test]
async fn first_pair_keeps_waiting_after_a_transient_and_slow_coordinator_reply() -> Result<()> {
    use axum::{Json, Router, http::StatusCode, response::IntoResponse, routing::post};
    use crate::runtime::{RAW_CANDIDATE_HELPER_WAIT, RAW_CANDIDATE_WAIT};
    use std::sync::atomic::{AtomicUsize, Ordering};

    assert!(FINAL_OFFER_WAIT > PINNED_HTTP_TIMEOUT + SIGNAL_POLL);
    assert!(FINAL_ATTEMPT_WINDOW >= FINAL_OFFER_WAIT + RAW_CANDIDATE_HELPER_WAIT + RAW_CANDIDATE_WAIT);
    assert!(PLAN_WAIT + STANDARD_ATTEMPT_WINDOW + FINAL_ATTEMPT_WINDOW <= crate::assistance::TCP_PREDICTION_TTL);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let endpoint = listener.local_addr()?;
    let round = Uuid::new_v4();
    let host: SocketAddr = "127.0.0.1:43000".parse()?;
    let guest: SocketAddr = "127.0.0.1:43001".parse()?;
    let hash = "A".repeat(64);
    let state = serde_json::json!({
        "Room":"123456", "HostRoom":"234567", "Token":"B".repeat(64), "Commitment":"C".repeat(64),
        "Mode":"faketcp", "RawPairRoles":1, "ProbeHash":hash, "Round":round,
        "HostEndpoint":host, "GuestEndpoint":guest, "Expires":conwu_core::unix_seconds()+120,
    });
    let mut response = state.clone();
    response["Prediction"] = serde_json::json!({ "Round":round, "Senders":[0],
        "Offers":[{"Attempt":0,"Ports":[43101]}, null] });
    let calls = Arc::new(AtomicUsize::new(0));
    let router = Router::new().route("/v1/punch-assist/123456", post({
        let calls = calls.clone();
        move |Json(input): Json<Value>| {
            let first = calls.fetch_add(1, Ordering::Relaxed) == 0;
            let response = response.clone();
            async move {
                assert_eq!(input["RawPairRoleUpdate"]["Round"], response["Round"]);
                if first { return StatusCode::BAD_GATEWAY.into_response(); }
                time::sleep(Duration::from_millis(6300)).await;
                Json(response).into_response()
            }
        }
    }));
    let stop = CancellationToken::new();
    let check = async {
        let _shutdown = stop.clone().drop_guard();
        let client = Client::open(&format!("http://{endpoint}/"), "", false).await?;
        let observation = tokio::sync::Mutex::new(None);
        let session = Session {
            trace: Trace::new(round, "first_pair", "guest", "faketcp"), components: std::path::Path::new(""),
            client: &client, signal: Signal::Room { state: &state, slot: 1, supports_dual: false },
            round, plan_hash: Some(hash), mapping_kind: None, local_port_hint: None, path: ObservedPath::new(guest, guest, endpoint).unwrap(),
            observation: &observation, target: "127.0.0.1:43000".parse()?, stop: &stop,
        };
        let plan = SenderPlan { senders: vec![0], local_slot: 1, can_burst: false, role_hint: None, dual: false };
        let offer = session.first_pair_offer(&plan, 0).await?.context("候选等待提前结束")?;
        assert_eq!(offer.ports, vec![43101]);
        assert_eq!(calls.load(Ordering::Relaxed), 2);
        Ok::<_, anyhow::Error>(())
    };
    let serve = async {
        axum::serve(listener, router).with_graceful_shutdown(stop.clone().cancelled_owned()).await
    };
    let (result, server) = tokio::join!(check, serve);
    server?;
    result
}

#[cfg(test)]
#[tokio::test]
async fn late_forecast_decline_keeps_the_mapping_declaration_through_candidate_polling() -> Result<()> {
    use axum::{Json, Router, extract::Path, response::IntoResponse, routing::post};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let service = listener.local_addr()?;
    // Keep the STUN listener open without responding. This exhausts only the
    // local sampling budget and gives the dialer an empty report to publish.
    let observer = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let observation_endpoint = observer.local_addr()?;
    let coordinator = Arc::new(crate::assistance::Assist::default());
    let host: SocketAddr = "127.0.0.1:43010".parse()?;
    let guest: SocketAddr = "127.0.0.1:43011".parse()?;
    let plan = ProbePlan::new("phantun", observation_endpoint);
    let hash = plan.hash()?;
    let host_state = coordinator.request("create", &serde_json::json!({
        "Endpoint":host, "HostRoom":"123456", "Mode":"phantun", "Commitment":"A".repeat(64),
        "ProbePlan":plan, "ProbeHash":hash, "RawHostPrediction":true, "RawMultiCandidate":true,
        "RawRoundSync":true, "RawPairRoles":1, "TcpForecastBarrier":1,
    }), host.ip())?;
    let room = host_state["Room"].as_str().unwrap();
    let guest_state = coordinator.request("join", &serde_json::json!({
        "Code":room, "Mode":"phantun", "RequestId":conwu_core::id(), "Commitment":"B".repeat(64),
        "RawHostPrediction":true, "RawMultiCandidate":true, "RawRoundSync":true,
        "RawPairRoles":1, "TcpForecastBarrier":1,
    }), guest.ip())?;
    let guest_state = coordinator.request(room, &serde_json::json!({
        "Token":guest_state["Token"], "Endpoint":guest, "Ready":true, "ProbeHash":hash,
    }), guest.ip())?;
    let host_state = coordinator.request(room, &serde_json::json!({
        "Token":host_state["Token"], "Ready":true,
    }), host.ip())?;
    let round = serde_json::from_value(host_state["Round"].clone())?;
    assert_eq!(host_state["TcpForecastBarrier"], 1);
    let stop = CancellationToken::new();
    let router = Router::new().route("/v1/punch-assist/{room}", post(
        move |Path(room): Path<String>, Json(input): Json<Value>| {
            let coordinator = coordinator.clone();
            async move {
                assert_eq!(input["RawPairRoleUpdate"]["MappingKind"], serde_json::json!(NatMappingKind::Unknown));
                if input["RawPairRoleUpdate"]["Dual"]["Forecast"].is_object() {
                    time::sleep(Duration::from_millis(450)).await;
                }
                match coordinator.request(&room, &input, host.ip()) {
                    Ok(reply) => Json(reply).into_response(),
                    Err(error) => (axum::http::StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({"Error":error.to_string()}))).into_response(),
                }
            }
        },
    ));
    let check = async {
        let _shutdown = stop.clone().drop_guard();
        let client = Client::open(&format!("http://{service}/"), "", false).await?;
        let observation = tokio::sync::Mutex::new(None);
        let session = |state, slot, local, peer| Session {
            trace: Trace::new(round, "first_pair", "test", "phantun"),
            components: std::path::Path::new(""),
            client: &client, signal: Signal::Room { state, slot, supports_dual: true },
            round, plan_hash: Some(hash.clone()), mapping_kind: Some(NatMappingKind::Unknown), local_port_hint: None,
            path: ObservedPath::new(local, local, observation_endpoint).unwrap(),
            observation: &observation, target: peer, stop: &stop,
        };
        let localhost = |endpoint| match endpoint { SocketAddr::V4(endpoint) => endpoint, _ => unreachable!() };
        let left = session(&host_state, 0, host, localhost(guest));
        let right = session(&guest_state, 1, guest, localhost(host));
        let estimate = Estimate {
            stale: Default::default(), samples: 6, preserves_ports: false, domain: PortDomain::default(),
            alternate_domain: None, pools: None, rechecked_random: false,
            regime: NatRegime::Sequential { beta: conwu_core::nat_tcp_punch::estimator::PortCoupling::Independent },
        };
        let wait = Duration::from_secs(5);
        let (first, second) = tokio::try_join!(
            left.plan_with_mapping(Some(&estimate), wait),
            right.plan_with_mapping(Some(&estimate), wait),
        )?;
        let (first, right_mapping, _) = first.context("主机角色未确认")?;
        let (second, left_mapping, _) = second.context("从机角色未确认")?;
        assert_eq!([left_mapping, right_mapping], [Some(NatMappingKind::Unknown); 2]);
        assert!(first.dual && second.dual);
        let start = time::Instant::now();
        let sender = async {
            assert!(matches!(left.prepare_dual(&first, true, 0).await?, DualAttempt::Normal));
            let released = time::Instant::now();
            left.signal(first.can_burst, first.role_hint, Some(PredictionOffer { attempt: 0, ports: vec![43101] }), None).await?;
            Ok::<_, anyhow::Error>(released)
        };
        let dialer = async {
            time::sleep(Duration::from_millis(1500)).await;
            assert!(matches!(right.prepare_dual(&second, false, 0).await?, DualAttempt::Normal));
            let released = time::Instant::now();
            let offer = right.first_pair_offer(&second, 0).await?.context("普通候选未收到")?;
            assert_eq!(offer.ports, [43101]);
            Ok::<_, anyhow::Error>(released)
        };
        let (first, second) = time::timeout(Duration::from_secs(9), async {
            tokio::try_join!(sender, dialer)
        }).await??;
        assert!(first.duration_since(start) > DUAL_FORECAST_WAIT);
        assert!(first.max(second).duration_since(first.min(second)) < Duration::from_millis(500));
        Ok::<_, anyhow::Error>(())
    };
    let serve = axum::serve(listener, router).with_graceful_shutdown(stop.clone().cancelled_owned());
    let (result, server) = tokio::join!(check, async { serve.await });
    server?;
    result
}
