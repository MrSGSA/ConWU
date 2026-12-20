use super::*;
use crate::{
    assistance::raw_collision::{self, Channel, Completion, MemberChannel, Plan, Reason, Settlement},
    raw::{ClientObservation, Control, MemberReceiver},
};
use std::collections::VecDeque;

struct MemberRound {
    index: usize,
    id: Uuid,
    sprayer: bool,
}

const REPORT_MAX_AGE: Duration = Duration::from_secs(40);
const RECENT_PORTS: usize = 32;

pub(in crate::runtime) struct RawMemberObservation {
    pub(in crate::runtime) path: ObservedPath,
    pub(in crate::runtime) observation: ClientObservation,
    measured: time::Instant,
    bound_route: Option<discovery::TcpIpv4Route>,
    prewarm: Option<Uuid>,
}

impl RawMemberObservation {
    pub(super) async fn egress(&self) -> Result<Egress> {
        let current = Egress::read(self.path).await.map_err(|error| {
            if self.bound_route.is_some() { error.context(ExitChanged) } else { error }
        })?;
        if let Some(route) = self.bound_route
            && (current.interface != route.interface || current.gateway != route.gateway)
        {
            return Err(ExitChanged.into());
        }
        Ok(current)
    }
}

#[derive(Default)]
pub(in crate::runtime) struct RawMemberReconnect {
    pending: Option<RawMemberObservation>,
    used_ports: VecDeque<u16>,
}

impl RawMemberReconnect {
    pub(in crate::runtime) async fn prepare(&mut self, base: ObservedPath,
        range: Option<crate::model::LocalPortRange>,
    ) -> Result<SocketAddr> {
        if let Some(pending) = &self.pending
            && pending.prewarm.is_none() && pending.measured.elapsed() < REPORT_MAX_AGE
            && pending.path.local.ip() == base.local.ip()
            && pending.path.mapped.ip() == base.mapped.ip()
            && pending.path.observer == base.observer
        {
            return Ok(pending.path.mapped.into());
        }

        self.pending = None;
        let observation = ClientObservation::rotated(
            base.local.into(), base.observer.into(), self.used_ports.make_contiguous(), range,
        ).await?;
        let path = ObservedPath::new(observation.local, observation.mapped, observation.observer)
            .context("原始承载成员重连缺少新端口的 IPv4 映射")?;
        if path.mapped.ip() != base.mapped.ip() {
            return Err(ExitChanged.into());
        }
        let mapped = observation.mapped;
        self.remember(path, observation, None, None);
        Ok(mapped)
    }

    pub(in crate::runtime) async fn prepare_dedicated(
        &mut self, id: Option<Uuid>, engine: &Engine, mode: &str, settings: &crate::model::Settings,
    ) -> Result<(TcpAddresses, discovery::TcpIpv4Route, bool)> {
        if let Some(pending) = &self.pending
            && let Some(route) = pending.bound_route
            && pending.prewarm == id && pending.measured.elapsed() < REPORT_MAX_AGE
            && discovery::tcp_ipv4_route(pending.path.observer).await.is_ok_and(|current| current == route)
        {
            return Ok((pending.path.addresses(), route, true));
        }
        self.pending = None;
        let mut excluded = self.used_ports.iter().copied().collect::<Vec<_>>();
        excluded.push(settings.listen_port);
        let port = crate::raw::free_tcp_in(settings.local_port_range, &excluded)?;
        let observation = discovery::observe_tcp_replacement(settings.listen_port, port, &settings.tcp_stun, engine, mode).await?;
        let path = ObservedPath::new(observation.local, observation.mapped, observation.observer)
            .context("独立源端口缺少 IPv4 STUN 映射")?;
        let route = observation.bound_route.context("独立 TCP STUN 未保留绑定出口")?;
        ensure!(discovery::tcp_ipv4_route(path.observer).await? == route, "独立端口采样期间物理出口已改变");
        self.remember(path, ClientObservation::tcp(observation), Some(route), id);
        Ok((path.addresses(), route, false))
    }

    fn remember(&mut self, path: ObservedPath, observation: ClientObservation, bound_route: Option<discovery::TcpIpv4Route>, prewarm: Option<Uuid>) {
        if self.used_ports.len() == RECENT_PORTS {
            self.used_ports.pop_front();
        }
        self.used_ports.push_back(path.local.port());
        self.pending = Some(RawMemberObservation { path, observation, measured: time::Instant::now(), bound_route, prewarm });
    }

    pub(in crate::runtime) fn take(&mut self) -> Option<RawMemberObservation> {
        self.pending.take()
    }
}

pub(super) struct AttemptLog<'a> {
    control: &'a Control,
    trace: &'a Trace,
    peer: IpAddr,
    attempt: usize,
    since: i64,
}

impl<'a> AttemptLog<'a> {
    pub(super) fn new(control: &'a Control, peer: SocketAddr, trace: &'a Trace, attempt: usize) -> Self {
        trace.source(attempt, "mimic_helper");
        let since = if attempt == 0 { trace.started_unix_ms() } else { diagnostics::unix_ms() };
        Self { control, trace, peer: peer.ip(), attempt, since }
    }
}

impl Drop for AttemptLog<'_> {
    fn drop(&mut self) {
        let start = self.trace.started_unix_ms();
        self.control.visit_handshakes(self.peer, self.since, |peer, stage, at, injected| {
            self.trace.at(self.attempt, (self.control.source, peer), stage, at - start, None, injected);
        });
    }
}

pub(super) fn mimic_handshake_progress(control: &Control, peer: IpAddr, since: i64) -> bool {
    let mut received = false;
    control.visit_handshakes(peer, since, |_, stage, _, _| {
        received |= matches!(stage, "rx_syn" | "rx_syn_ack" | "rx_final_ack" | "bridge_opened");
    });
    received
}

fn verified_route(running: &Running, receiver: &MemberReceiver) -> Option<CancellationToken> {
    verified_bridge(running, &receiver.control, None).map(|(_, token)| token)
}

fn verified_bridge(running: &Running, control: &Control, peer_ip: Option<Ipv4Addr>) -> Option<(SocketAddr, CancellationToken)> {
    let peer = running.peer.lock().unwrap();
    let peer = peer.as_ref().filter(|peer| peer.link.connected())?;
    peer.chosen.as_ref().and_then(|id| peer.routes.get(id)).into_iter().chain(peer.routes.values()).find_map(|route| {
        (route.verified && !route.cancel.is_cancelled()
            && peer_ip.is_none_or(|ip| route.endpoint.ip() == IpAddr::V4(ip))
            && route.raw_bridge.and_then(|bridge| control.bridge_peer(bridge)) == Some(route.endpoint))
            .then(|| (route.endpoint, route.cancel.clone()))
    })
}

impl Session<'_> {
    pub(super) async fn reconnect_raw(
        &self, MemberPath { engine, running, network, entry }: MemberPath<'_>, isolated: Option<&MemberReceiver>, collision_deadline: Option<time::Instant>,
        supports_port_hints: bool,
    ) -> Result<bool> {
        let regular_prediction = |hint: Option<PortHint>| async move {
            self.trace.stage("warmup");
            let estimate = entry.estimate(self.path, self.stop, Some(&self.trace), &network.settings.tcp_stun, Some(self.target)).await?;
            self.clone().enable_dual(estimate.as_ref()).run_raw(MemberPath { engine, running, network, entry },
                estimate.as_ref(), isolated, hint.as_ref()).await
        };
        let Some(deadline) = collision_deadline else {
            if network.settings.disable_symmetric_collision { self.trace.stage("collision_disabled"); }
            return regular_prediction(None).await;
        };
        let Signal::Member { profile, boot, .. } = self.signal else { unreachable!() };
        let channel = MemberChannel { profile, boot, endpoint: self.path.mapped.into() };
        let prediction_deadline = deadline - raw_collision::RESERVE;
        let declaration_deadline = deadline - raw_collision::RECOVERY_BUDGET - raw_collision::AUTH_GRACE;
        let plan = async {
            self.trace.stage("collision_triage");
            let (local, hint) = entry.triage_profile(self.path, &network.settings.tcp_stun, self.stop,
                &self.trace, supports_port_hints, self.local_port_range).await;
            self.trace.stage("collision_declare_mapping");
            self.member_collision_plan(channel, local, hint.as_ref()).await
        };
        let (plan, peer_hint) = tokio::select! {
            _ = self.stop.cancelled() => return Ok(false),
            result = time::timeout_at(declaration_deadline, plan) => result
                .map_err(|_| Reason::RoundDeadline.expired())??,
        };

        if !plan.as_ref().is_some_and(|plan| plan.directed) {
            let prediction_hint = peer_hint.clone().filter(|_| plan.as_ref().is_some_and(|plan| plan.dual_edm));
            let result = time::timeout_at(prediction_deadline, regular_prediction(prediction_hint)).await.unwrap_or(Ok(false));
            match result {
                Ok(true) => return Ok(true),
                Err(error) if plan.is_none() || error.is::<ExitChanged>() => return Err(error),
                Err(error) => self.trace.error(&error),
                Ok(false) => {}
            }
            if self.stop.is_cancelled() { return Ok(false); }
        }
        let Some(plan) = plan else { return Ok(false); };
        if !plan.directed {
            self.trace.stage("collision_fallback_after_prediction");
        }
        let outcome = self.run_member_collision(MemberPath { engine, running, network, entry }, isolated, channel, &plan,
            peer_hint.as_ref(), deadline).await;
        let reason = if self.stop.is_cancelled() {
            Some(Reason::Cancelled)
        } else {
            outcome.as_ref().err().map(|error| error.downcast_ref::<Reason>().copied().unwrap_or_else(|| {
                if error.is::<StunLeaseLost>() { Reason::ObserverLost } else { Reason::RequestFailed }
            }))
        };
        if let Some(timing) = reason.and_then(|reason| self.trace.abort_collision(reason)) {
            self.client.report_raw_collision(Channel::Member(channel), self.round, timing);
        }
        outcome
    }

    pub(super) async fn member_collision_plan(
        &self, channel: MemberChannel<'_>, local: NatMappingKind, hint: Option<&PortHint>,
    ) -> Result<(Option<Plan>, Option<PortHint>)> {
        let Signal::Member { peer: member, .. } = self.signal else { unreachable!() };
        let (peer, peer_hint) = tokio::select! {
            _ = self.stop.cancelled() => return Err(Reason::Cancelled.expired()),
            result = time::timeout(raw_collision::RECOVERY_BUDGET, channel.declare(self.client, self.round, local, hint)) =>
                result.map_err(|_| Reason::PeerMappingTimeout.expired())??,
        };
        let peer_hint = peer_hint.filter(|hint| hint.valid_for(*self.target.ip()));
        let plan = Plan::member(channel.profile.member.slot, local, member.slot,
            peer_hint.as_ref().map_or(peer, |hint| hint.kind));
        if plan.as_ref().is_some_and(|plan| plan.directed) {
            self.trace.stage("collision_direct_eim_edm");
        } else if plan.is_none() {
            self.trace.stage("collision_stopped_different_ip");
        }
        Ok((plan, peer_hint))
    }

    async fn run_member_collision(
        &self, MemberPath { engine, running, network, entry }: MemberPath<'_>, isolated: Option<&MemberReceiver>, channel: MemberChannel<'_>, plan: &Plan,
        peer_hint: Option<&PortHint>, deadline: time::Instant,
    ) -> Result<bool> {
        let mode = network.settings.mode()?;
        let signal = Channel::Member(channel);
        let feedback = running.collision_backoff.begin();
        self.trace.collision_backoff(feedback.level);
        let mut index = 0;
        while let Some(roles) = plan.round(index, false) {
            if self.stop.is_cancelled() { return Ok(false); }
            if self.verified(running, None) { return Ok(true); }
            let sprayer = roles.sprayer == channel.profile.member.slot;
            let mut opener = None;
            let control = if sprayer {
                let control = isolated.map(|receiver| receiver.control.clone()).or_else(|| {
                    engine.raw_controls.lock().unwrap().get(&(mode.into(), self.path.local.port())).cloned()
                }).context("成员重连缺少同源喷射接收器")?;
                ensure!(control.source == SocketAddr::V4(self.path.local) && control.supports_punch_options(),
                    "成员重连接收器不支持同源一维碰撞");
                control
            } else {
                let prepare = async {
                    #[cfg(test)]
                    if let Some(receiver) = engine.test_member_receivers.lock().unwrap().remove(&(self.path.local.into(), true)) {
                        return Ok(receiver);
                    }
                    crate::raw::open_collision_opener(engine, mode, self.path.local.into(), self.target, self.path.observer.into()).await
                };
                let receiver = tokio::select! {
                    _ = self.stop.cancelled() => return Ok(false),
                    result = time::timeout_at(deadline, prepare) => result.map_err(|_| Reason::RoundDeadline.expired())??,
                };
                ensure!(receiver.control.supports_multi_source_port(), "成员重连接收器不支持临时源口");
                opener.insert(receiver.serve_scoped_member(engine, mode, &running.cancel,
                    &running.raw_reconnect_workers, &network.id)).control.clone()
            };
            let mut flight = None;
            let mut low_ttl_opener = false;
            let start = async {
                self.trace.stage("collision_wait_peer");
                let try_probe = entry.allow_opening_probe(plan.directed, *self.target.ip());
                if index == 0 && !sprayer && !try_probe { self.trace.stage("opening_system_ttl_path_policy"); }
                let role = self.collision_opening.then(|| raw_collision::OpeningRole::new(sprayer, control.supports_opening_ttl() && try_probe));
                let start = self.client.wait_collision_with_opening(signal, self.round, index, role,
                    |timing| self.trace.collision_timing(timing)).await?;
                low_ttl_opener = !sprayer && start.opening_ttl().is_some();
                flight = Some(crate::runtime::mobility::CollisionFlight::begin(Some(running), self.prewarm_after, start.id)?);
                self.trace.stage(if index == 0 { "collision_subround_1" } else { "collision_subround_2" });
                self.trace.stage(if sprayer { "collision_round_sprayer" } else { "collision_round_opener" });
                if sprayer { time::sleep_until(start.spray_at()).await; }
                let id = start.id;
                let hairpin_tail = index > 0 && self.path.mapped.ip() == self.target.ip() && feedback.zero_response();
                self.queue_member_collision(&control, MemberRound { index, id, sprayer }, &feedback, peer_hint, plan.pressure, start.opening_ttl()).await?;
                let window = if hairpin_tail { Duration::from_secs(5) } else { raw_collision::ACTIVE_WINDOW };
                self.await_member_collision_bridge(running, channel.profile, &control,
                    (start.at + window + raw_collision::AUTH_GRACE).min(deadline)).await?;
                if hairpin_tail && !self.verified(running, None) { self.trace.stage("hairpin_unsupported_suspected"); }
                Ok(id)
            };
            let execute = async {
                if sprayer {
                    StunLease::during(self.observation, self.path.addresses(), deadline.min(time::Instant::now() + Duration::from_secs(3)),
                        |status| self.trace.stun_lease(status), async { Ok(()) }, |_| start).await
                } else {
                    start.await
                }
            };
            let result = tokio::select! {
                result = time::timeout_at(deadline, execute) => result.unwrap_or_else(|_| Err(Reason::RoundDeadline.expired())),
                _ = self.stop.cancelled() => Err(Reason::Cancelled.expired()),
            };
            if self.finish_member_collision_bridge(running, &control, opener).await {
                if let Some(flight) = flight { flight.handoff(); }
                feedback.connected();
                return Ok(true);
            }
            if self.stop.is_cancelled() { return Ok(false); }
            drop(flight);
            let id = result?;
            if low_ttl_opener { entry.opening_probe_missed(*self.target.ip()); }
            let settlement = tokio::select! {
                _ = self.stop.cancelled() => return Ok(false),
                result = time::timeout_at(deadline, self.client.finish_raw_collision(signal, self.round, index, id, Completion::Finished)) =>
                    result.map_err(|_| Reason::RoundDeadline.expired())??,
            };
            if settlement == Settlement::Retry {
                self.trace.stage("collision_subround_rescheduled");
                continue;
            }
            index += 1;
        }
        self.trace.stage("collision_exhausted");
        feedback.exhausted();
        if plan.dual_edm { self.trace.ipv4_guidance(); }
        Ok(false)
    }

    async fn await_member_collision_bridge(
        &self, running: &Running, profile: &Profile, control: &Control, deadline: time::Instant,
    ) -> Result<()> {
        let peer_ip = *self.target.ip();
        while time::Instant::now() < deadline {
            if verified_bridge(running, control, Some(peer_ip)).is_some() || self.verified(running, None) {
                break;
            }
            control.greet_bridges(peer_ip.into(), &running.member_greeting(profile)?)?;
            time::sleep_until(deadline.min(time::Instant::now() + Duration::from_millis(250))).await;
        }
        Ok(())
    }

    async fn queue_member_collision(
        &self, control: &Control, MemberRound { index, id, sprayer }: MemberRound,
        feedback: &crate::collision_feedback::Round, hint: Option<&PortHint>, pressure: bool, opening_ttl: Option<u8>,
    ) -> Result<()> {
        self.trace.collision_budget(index, crate::collision_feedback::budget(feedback.level, false, pressure));
        let batch = crate::collision_feedback::Batch { round: self.round, index, subround: id, sprayer,
            pressure, opening_ttl, opener_attempts: 1, hint, range: self.local_port_range };
        control.track_collision(self.round, index, id, sprayer, "reconnect", feedback);
        let queued = feedback.queue(control, self.target, self.path.local, batch, self.stop).await?;
        self.trace.collision_worker(index, id, sprayer, queued);
        Ok(())
    }

    async fn finish_member_collision_bridge(
        &self, running: &Running, control: &Control, receiver: Option<MemberReceiver>,
    ) -> bool {
        if let Some((peer, route)) = verified_bridge(running, control, Some(*self.target.ip())) {
            if let Some(receiver) = receiver {
                receiver.retain(&running.raw_reconnect_workers, route);
            }
            self.trace.outer_path(OuterPath::read(peer));
            self.trace.stage("collision_member_handoff");
            return true;
        }
        if let Some(receiver) = receiver { receiver.finish().await; }
        self.verified(running, None)
    }
}

impl Engine {
    pub(in crate::runtime) async fn predict_private_raw_member(
        self: &Arc<Self>, running: &Arc<Running>, client: &Client, prepared: RawMemberObservation,
        mode: &str, MemberPrediction { target, trace, prediction, state, collision_deadline, request, prewarm_after }: MemberPrediction<'_>,
    ) -> Result<bool> {
        let mut log = RoundLog::new(trace.clone(), &self.events);
        let network = running.config.read().unwrap().clone();
        let SocketAddr::V4(target) = target else {
            trace.close("ipv6");
            return Ok(false);
        };
        if network.settings.mode()? != mode || network.paused || !network.enabled
            || network.settings.existing_only() || network.settings.discovery_mode != "coordinator"
        {
            trace.close("connection_or_settings_changed");
            return Ok(false);
        }
        if member_link_verified_since(running, None, prewarm_after) {
            trace.close("already_connected");
            return Ok(true);
        }
        let profile = network.profile.as_ref().context("原始承载成员身份缺失")?;
        let peer = remote_member(profile).context("原始承载对端成员已移除")?;
        let path = prepared.path;
        let supports_dual = state["TcpDual"].as_u64() == Some(1);
        trace.stage("rotate_stun_path");
        let stop = request.child_token();
        let _stop_guard = stop.clone().drop_guard();
        let mut helper = None;
        let operation = async {
            ensure!(discovery::raw_route(target.into())? == IpAddr::V4(*path.local.ip()),
                "重连对端与新 TCP STUN 观察使用不同的本机出口");
            let create_receiver = async {
                #[cfg(test)]
                if let Some(receiver) = self.test_member_receivers.lock().unwrap().remove(&(path.local.into(), false)) {
                    return Ok(receiver);
                }
                if collision_deadline.is_some() {
                    prepared.observation.member_collision_receiver(self, mode, target).await
                } else {
                    prepared.observation.recovery_receiver(self, mode, target.into()).await
                }
            };
            let receiver = tokio::select! {
                _ = stop.cancelled() => return Ok(false),
                result = async {
                    if let Some(deadline) = collision_deadline {
                        time::timeout_at(deadline, create_receiver).await.map_err(|_| Reason::RoundDeadline.expired())?
                    } else {
                        create_receiver.await
                    }
                } => result?,
            };
            // Cancellation of a round never owns the parent of a subsequently
            // authenticated route. On failure we explicitly join the receiver.
            let receiver = helper.insert(if collision_deadline.is_some() {
                receiver.serve_scoped_member(self, mode, &running.cancel, &running.raw_reconnect_workers, &network.id)
            } else {
                receiver.serve_member(self, mode, &running.cancel, &running.raw_reconnect_workers)
            });
            ensure!(receiver.control.confirms_syn, "重连 helper 未确认支持同源 SYN");
            if mode == "mimic" {
                log.watch_mimic(&self.components, path.local.into(), target.into());
            }
            trace.stage("reconnect_helper_ready");
            let observation = prepared.observation.tcp_observation();
            if !prediction {
                trace.attempt(0, "dial");
                let _events = (mode == "mimic").then(|| AttemptLog::new(&receiver.control, target.into(), trace, 0));
                let next = time::Instant::now() + RawMemberTiming::for_mode(mode).round;
                return time::timeout_at(next, StunLease::during(
                    observation, path.addresses(), next, |status| trace.stun_lease(status),
                    async { Ok(()) }, |_| async {
                        let greeting = running.member_greeting(profile)?;
                        receiver.control.punch(target.into(), &greeting).await?;
                        Ok(wait_for_member_link_since(running, next, Some(target.into()), prewarm_after).await)
                    },
                )).await.unwrap_or(Ok(false));
            }
            trace.stage("check_egress");
            let entry = self.tcp_prediction.member_entry(prepared.egress().await?, prepared.prewarm.is_some());
            let session = Session {
                trace: trace.clone(),
                components: &self.components,
                client,
                signal: Signal::Member { profile, peer: &peer, boot: running.boot, supports_dual },
                round: trace.round(),
                plan_hash: (network.settings.tcp_stun.len() == 1)
                    .then(|| ProbePlan::new(mode, path.observer.into()).hash()).transpose()?,
                mapping_kind: None, local_port_hint: None, local_port_range: network.settings.local_port_range,
                collision_opening: state[raw_collision::OPENING_CAPABILITY] == 1,
                prewarm_after,
                path,
                observation,
                target,
                stop: &stop,
            };
            let result = tokio::select! {
                _ = entry.retired.cancelled() => return Err(ExitChanged.into()),
                result = session.reconnect_raw(MemberPath { engine: self, running, network: &network, entry: &entry }, Some(receiver), collision_deadline,
                    state[raw_collision::PORT_HINT_CAPABILITY] == 1) => result,
            };
            if prepared.prewarm.is_none() && result.as_ref().is_err_and(|error: &anyhow::Error| error.is::<ExitChanged>()) {
                self.tcp_prediction.retire(&entry);
            }
            result
        };
        let result = tokio::select! {
            biased;
            _ = running.cancel.cancelled() => Ok(false),
            _ = request.cancelled(), if collision_deadline.is_none() => Ok(false),
            result = operation => result,
        };
        let mut authenticated = matches!(result, Ok(true));
        if let Some(receiver) = helper {
            // A bridge alone is not enough. Keep the helper only for a live,
            // authenticated route and close just this round's receiver otherwise.
            if let Some(route) = verified_route(running, &receiver) {
                authenticated = true;
                receiver.retain(&self.tracker, route);
            } else {
                receiver.finish().await;
                trace.stage(if authenticated { "reconnect_unused_helper_released" } else { "reconnect_helper_stopped" });
            }
        }
        drop(prepared);
        if running.cancel.is_cancelled() {
            trace.close("network_stopped");
            return Ok(false);
        }
        if authenticated {
            trace.outer_path(authenticated_outer_path(running));
            trace.stage("mesh_authenticated");
            trace.close("success");
            return Ok(true);
        }
        if request.is_cancelled() || stop.is_cancelled() {
            trace.close("round_cancelled");
        } else if let Err(error) = &result {
            trace.error(error);
            trace.close(reconnect_failure(error));
        } else {
            if trace.used_candidates() { trace.stream_fallback_guidance(); }
            trace.close(if trace.tried_collision() { "collision_exhausted" }
                else if trace.dialed_registered_endpoint() { "registered_endpoint_timeout" }
                else if trace.used_candidates() { "raw_reconnect_timeout" } else { "no_valid_candidates" });
        }
        result
    }
}

pub(super) fn reconnect_failure(error: &anyhow::Error) -> &'static str {
    if error.is::<StunLeaseLost>() {
        "stun_lease_lost"
    } else if error.is::<ExitChanged>() {
        "egress_changed"
    } else if error.downcast_ref::<Reason>() == Some(&Reason::RoundDeadline) {
        "round_deadline"
    } else if error.downcast_ref::<Reason>() == Some(&Reason::PeerMappingTimeout) {
        "peer_mapping_timeout"
    } else if error.is::<Reason>() {
        "collision_sync_failed"
    } else {
        "prediction_failed"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::raw::CandidateReceiver;
    use crate::runtime::reconnect::RoundOutcome;
    use tokio::net::{TcpListener, UdpSocket};

    async fn fresh_base(observer: SocketAddr) -> Result<ObservedPath> {
        let source = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?.local_addr()?;
        Ok(ObservedPath::new(source, source, observer).unwrap())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn scheduled_phantun_prewarm_survives_listener_refresh_and_drains_old_carrier() -> Result<()> {
        use crate::model::LocalPortRange;
        use super::super::tests::install_peer_with_listener;

        let host = crate::tests::app().await?;
        let guest = crate::tests::app().await?;
        let mut owner = Profile::create("phantun")?;
        let member = Profile::import(&owner.issue(None)?.export()?)?;
        let a = install_peer_with_listener(&host, owner.clone(), true, "tcp").await?;
        let b = install_peer_with_listener(&guest, member.clone(), false, "tcp").await?;
        let address = |port| SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let (a_listen, b_listen) = (a.config.read().unwrap().settings.listen_port, b.config.read().unwrap().settings.listen_port);
        for running in [&a, &b] {
            Arc::make_mut(&mut running.config.write().unwrap()).settings.path_selection = "phantun-only".into();
        }
        let (a_old, a_old_io) = CandidateReceiver::test_member_bridge(address(a_listen), address(b_listen)).await?;
        let (b_old, b_old_io) = CandidateReceiver::test_member_bridge(address(b_listen), address(a_listen)).await?;
        let (a_udp, b_udp) = (a_old.socket.local_addr()?, b_old.socket.local_addr()?);
        let (a_id, b_id) = (a.config.read().unwrap().id.clone(), b.config.read().unwrap().id.clone());
        let a_old = a_old.serve_scoped_member(&host.engine, "phantun", &a.cancel, &a.raw_reconnect_workers, &a_id);
        let b_old = b_old.serve_scoped_member(&guest.engine, "phantun", &b.cancel, &b.raw_reconnect_workers, &b_id);
        a_old_io.send_to(&b.member_greeting(&member)?, a_udp).await?;
        let old_relay = relay_bridges(a_old_io, b_old_io, a_udp, b_udp);
        let deadline = time::Instant::now() + Duration::from_secs(5);
        assert!(wait_for_member_link(&a, deadline, None).await && wait_for_member_link(&b, deadline, None).await);
        let a_old_route = verified_route(&a, &a_old).context("主机旧承载未认证")?;
        let b_old_route = verified_route(&b, &b_old).context("加入端旧承载未认证")?;
        a_old.retain(&host.engine.tracker, a_old_route.clone());
        b_old.retain(&guest.engine.tracker, b_old_route.clone());

        let a_port = crate::raw::free_tcp_in(None, &[a_listen, b_listen])?;
        let b_port = crate::raw::free_tcp_in(None, &[a_listen, b_listen, a_port])?;
        let (coordinator, observer, stop, server, _) = crate::coordinator::prediction_fixture(
            host.clone(), &owner, |source| async move { Some(source) },
        ).await?;
        let _stop = stop.clone().drop_guard();
        let make_path = |port| ObservedPath::new(address(port), address(port), observer).unwrap();
        let (a_path, b_path) = (make_path(a_port), make_path(b_port));
        let (a_listener, b_listener) = (
            host.engine.tcp_prediction.entry(Egress::read(a_path).await?),
            guest.engine.tcp_prediction.entry(Egress::read(b_path).await?),
        );

        // Model a worker hit only after the real member round and collision
        // barrier have allowed both sides to submit their batches.
        let (mut spray, a_io) = CandidateReceiver::test_member_bridge(address(a_port), address(b_port)).await?;
        let (mut idle, _idle_io) = CandidateReceiver::test_member_bridge(address(b_port), address(a_port)).await?;
        let (mut open, b_io) = CandidateReceiver::test_member_bridge(address(b_port), address(a_port)).await?;
        let (a_udp, b_udp) = (spray.socket.local_addr()?, open.socket.local_addr()?);
        let (mut spray_commands, mut idle_commands, mut open_commands) = (
            spray.test_collision_commands(), idle.test_collision_commands(), open.test_collision_commands(),
        );
        host.engine.test_member_receivers.lock().unwrap().insert((address(a_port), false), spray);
        guest.engine.test_member_receivers.lock().unwrap().extend([
            ((address(b_port), false), idle), ((address(b_port), true), open),
        ]);
        for (running, port) in [(&a, a_port), (&b, b_port)] {
            let mut config = running.config.write().unwrap();
            let network = Arc::make_mut(&mut config);
            network.settings.discovery_mode = "coordinator".into();
            network.settings.service = format!("http://{coordinator}/");
            network.settings.tcp_stun = vec![observer.to_string()];
            network.settings.local_port_range = Some(LocalPortRange { min: port, max: port });
        }
        let stale_ip = Ipv4Addr::new(10, 8, 0, 2);
        let stale = TcpAddresses { local: SocketAddr::from((stale_ip, a_listen)), mapped: address(a_listen), observer };
        *a.observed_tcp.write().unwrap() = Some(stale);
        host.engine.physical_link_changed(false).await;
        let goal = a.mobility.lock().unwrap().goal().context("出口切换未启动预热")?;

        let collision = async {
            // Both contenders are executing the scheduled round. Simulate a
            // late failed refresh and a different listener cache generation.
            tokio::try_join!(worker_command(&mut spray_commands, "punch"), worker_command(&mut idle_commands, "punch"))?;
            for (app, listener) in [(&host, &a_listener), (&guest, &b_listener)] {
                app.engine.tcp_prediction.refresh(stale).await;
                assert!(!listener.retired.is_cancelled());
                app.engine.tcp_prediction.entry(Egress { local: stale_ip, ..listener.key });
                assert!(listener.retired.is_cancelled());
            }
            let (spray, open) = tokio::try_join!(worker_command(&mut spray_commands, "round-punch"), worker_command(&mut open_commands, "round-punch"))?;
            assert_eq!(spray["round"], open["round"]);
            let subround = Uuid::parse_str(spray["round"].as_str().context("缺少子轮编号")?)?;
            for running in [&a, &b] {
                running.mobility.lock().unwrap().expire_with_flight(subround);
            }
            for (running, profile, network, events) in [
                (&a, &owner, &a_id, &host.engine.events), (&b, &member, &b_id, &guest.engine.events),
            ] {
                let mut peer = running.peer.lock().unwrap();
                running.service_prewarm(peer.as_mut().unwrap(), profile, network, events);
            }
            assert!(!a_old_route.is_cancelled() && !b_old_route.is_cancelled());
            Ok::<_, anyhow::Error>((subround, relay_bridges(a_io, b_io, a_udp, b_udp)))
        };
        let receive = async |running: &Running, packet: Vec<u8>| -> Result<()> {
            time::timeout(Duration::from_secs(2), async {
                loop {
                    let delivered = running.memory.as_ref().unwrap().drain();
                    if !delivered.is_empty() { assert_eq!(delivered, [packet]); break; }
                    time::sleep(Duration::from_millis(10)).await;
                }
            }).await?;
            Ok(())
        };
        let (a_ip, b_ip) = (owner.local_ip()?, member.local_ip()?);
        let payload = async {
            for marker in 0u32.. {
                let left = crate::tests::packet(a_ip, b_ip, marker as u8);
                let right = crate::tests::packet(b_ip, a_ip, marker as u8);
                a.memory.as_ref().unwrap().inject(left.clone())?;
                b.memory.as_ref().unwrap().inject(right.clone())?;
                tokio::try_join!(receive(&b, left), receive(&a, right))?;
                if a_old_route.is_cancelled() && b_old_route.is_cancelled() { return Ok::<_, anyhow::Error>(()); }
                time::sleep(Duration::from_millis(60)).await;
            }
            unreachable!()
        };
        let ((subround, new_relay), ()) = time::timeout(Duration::from_secs(40), async {
            tokio::try_join!(collision, payload)
        }).await.context("已排程的 Phantun 预热未完成碰撞、认证和排空")??;
        for app in [&host, &guest] {
            time::timeout(Duration::from_secs(2), async {
                loop {
                    let journal = std::fs::read_to_string(app.store.root.join("conwu.log.jsonl"))?;
                    let records: Vec<Value> = journal.lines().filter_map(|line| serde_json::from_str(line).ok()).collect();
                    let paths: Vec<_> = records.iter().map(|entry| &entry["path"])
                        .filter(|path| path["attempt"] == goal.id.to_string()).collect();
                    let scheduled = paths.iter().find(|path| path["status"] == "member_scheduled" && path["collision"] == true);
                    if let Some(scheduled) = scheduled && let Some(punch) = records.iter().map(|entry| &entry["punch"])
                        .find(|punch| punch["round"] == scheduled["round"])
                    {
                        assert_eq!(punch["close_reason"], "success");
                        assert!(punch["stages_ms"]["collision_member_handoff"].is_number());
                        assert_eq!(punch["collision_workers"][0]["collision"], subround.to_string());
                        if paths.iter().any(|path| path["status"] == "drain_finished" && path["reason"].is_null()
                            && path["elapsed_ms"].as_u64().is_some_and(|ms| ms >= 750))
                        {
                            assert!(paths.iter().any(|path| path["status"] == "inflight_collision_grace" && path["grace_subround"] == subround.to_string()));
                            assert!(paths.iter().any(|path| path["status"] == "replacement_authenticated"));
                            assert!(paths.iter().any(|path| path["status"] == "switched"));
                            return Ok::<_, anyhow::Error>(());
                        }
                    }
                    time::sleep(Duration::from_millis(15)).await;
                }
            }).await??;
        }
        old_relay.abort();
        new_relay.abort();
        stop.cancel();
        server.await?;
        tokio::try_join!(host.engine.shutdown(), guest.engine.shutdown())?;
        Ok(())
    }

    async fn worker_command(commands: &mut tokio::sync::mpsc::Receiver<Value>, kind: &str) -> Result<Value> {
        while let Some(command) = commands.recv().await {
            if command["command"] == kind { return Ok(command); }
        }
        anyhow::bail!("工作器在 {kind} 提交前已关闭")
    }

    #[tokio::test]
    async fn mimic_can_report_and_schedule_with_no_listener_mapping_on_either_side() -> Result<()> {
        let host = crate::tests::app().await?;
        let guest = crate::tests::app().await?;
        let mut owner = Profile::create("mimic")?;
        let member = Profile::import(&owner.issue(None)?.export()?)?;
        let a = super::super::tests::install_peer_with_listener(&host, owner.clone(), true, "tcp").await?;
        let b = super::super::tests::install_peer_with_listener(&guest, member.clone(), false, "tcp").await?;
        let (coordinator, observer, stop, server, _) = crate::coordinator::prediction_fixture(
            host.clone(), &owner, |source| async move { Some(source) }).await?;
        let _stop = stop.clone().drop_guard();
        let config = |running: &Running| {
            let mut n = running.config.read().unwrap().as_ref().clone();
            n.settings.path_selection = "mimic-only".into();
            n.settings.service = format!("http://{coordinator}/");
            n.settings.tcp_stun = vec![observer.to_string()];
            n
        };
        let (left, right) = (config(&a), config(&b));
        let (mut ar, mut br) = (RawMemberReconnect::default(), RawMemberReconnect::default());
        let (mut ac, mut bc) = (None, None);
        let waiting = host.engine.coordinate_member(&a, &left, &owner, (&[], None), &mut ac, &mut ar).await;
        assert!(waiting);
        assert_eq!(a.member_readiness.lock().unwrap().as_deref(), Some("peer_report_missing"));
        assert!(!crate::runtime::standalone_candidates_allowed("mimic", waiting));
        assert!(crate::runtime::standalone_candidates_allowed("mimic", false));
        assert!(crate::runtime::standalone_candidates_allowed("phantun", waiting));
        assert!(crate::runtime::standalone_candidates_allowed("tcp", waiting));
        assert!(a.dialing.try_lock().is_ok());
        let (a_ready, b_ready) = tokio::join!(
            host.engine.coordinate_member(&a, &left, &owner, (&[], None), &mut ac, &mut ar),
            guest.engine.coordinate_member(&b, &right, &member, (&[], None), &mut bc, &mut br),
        );
        assert!(a_ready && b_ready);
        for running in [&a, &b] {
            assert_eq!(running.member_readiness.lock().unwrap().as_deref(), Some("scheduled"));
        }
        stop.cancel();
        server.await?;
        host.engine.shutdown().await?;
        guest.engine.shutdown().await?;
        Ok(())
    }

    #[tokio::test]
    async fn mimic_fallback_releases_the_member_reservation_during_helper_startup() -> Result<()> {
        use crate::runtime::CarrierDial;
        use tokio::{io::AsyncReadExt, net::TcpStream};

        let app = crate::tests::app().await?;
        let mut owner = Profile::create("mimic")?;
        owner.issue(None)?;
        let running = super::super::tests::install_peer_with_listener(&app, owner, true, "tcp").await?;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let endpoint = listener.local_addr()?;

        for cancel_epoch in [true, false] {
            let request = running.reconnect.lock().unwrap().report().0;
            let active = running.clone();
            let worker = tokio::spawn(async move {
                let _reservation = active.dialing.lock().await;
                let window = if cancel_epoch { Duration::from_secs(5) } else { Duration::from_millis(500) };
                CarrierDial::authenticate_standalone(&active, &request, Some(time::Instant::now() + window), async {
                    let _bridge = TcpStream::connect(endpoint).await?;
                    std::future::pending().await
                }).await
            });
            let (mut bridge, _) = time::timeout(Duration::from_secs(2), listener.accept()).await??;
            if cancel_epoch {
                assert!(running.dialing.try_lock().is_err());
                running.reconnect.lock().unwrap().reset();
            }
            let authenticated = time::timeout(Duration::from_secs(2), worker).await??;
            assert_eq!(authenticated, if cancel_epoch { None } else { Some(false) });
            assert_eq!(time::timeout(Duration::from_secs(1), bridge.read(&mut [0])).await??, 0);
            assert!(running.dialing.try_lock().is_ok());
        }
        app.engine.shutdown().await?;
        Ok(())
    }

    #[tokio::test]
    async fn stopped_prewarm_records_network_shutdown_with_a_live_request_token() -> Result<()> {
        let app = crate::tests::app().await?;
        let mut owner = Profile::create("phantun")?;
        owner.issue(None)?;
        let running = super::super::tests::install_peer_with_listener(&app, owner.clone(), true, "tcp").await?;
        let (coordinator, observer, stop, server, _) = crate::coordinator::prediction_fixture(
            app.clone(), &owner, |source| async move { Some(source) },
        ).await?;
        let _stop = stop.clone().drop_guard();
        let service = format!("http://{coordinator}/");
        let settings = {
            let mut config = running.config.write().unwrap();
            let network = Arc::make_mut(&mut config);
            network.settings.path_selection = "phantun-only".into();
            network.settings.discovery_mode = "coordinator".into();
            network.settings.service = service.clone();
            network.settings.tcp_stun = vec![observer.to_string()];
            network.settings.clone()
        };
        let mut reconnect = RawMemberReconnect::default();
        reconnect.prepare_dedicated(Some(Uuid::new_v4()), &app.engine, "phantun", &settings).await?;
        let client = Client::open(&service, "", false).await?;
        let trace = Trace::new(Uuid::new_v4(), "reconnect", "member", "phantun");
        let request = CancellationToken::new();
        running.cancel.cancel();
        assert!(!app.engine.predict_private_raw_member(&running, &client, reconnect.take().unwrap(),
            "phantun", MemberPrediction { target: observer, trace: &trace, prediction: true, state: &Value::Null, collision_deadline: Some(time::Instant::now() + Duration::from_secs(60)), request: &request, prewarm_after: Some(std::time::Instant::now()) }).await?);
        assert!(!request.is_cancelled());
        assert_eq!(trace.snapshot()["close_reason"], "network_stopped");
        stop.cancel();
        server.await?;
        app.engine.shutdown().await?;
        Ok(())
    }

    #[tokio::test]
    async fn managed_raw_collision_arms_and_hands_off_an_authenticated_route_for_both_carriers() -> Result<()> {
        for mode in ["phantun", "mimic"] {
            verify_managed_collision(mode).await.with_context(|| format!("验证 {mode} 受管碰撞"))?;
        }
        Ok(())
    }

    async fn verify_managed_collision(mode: &str) -> Result<()> {
        let a_app = crate::tests::app().await?;
        let b_app = crate::tests::app().await?;
        let mut owner = Profile::create(mode)?;
        let guest = Profile::import(&owner.issue(None)?.export()?)?;
        let a = super::super::tests::install_peer_with_listener(&a_app, owner.clone(), true, "tcp").await?;
        let b = super::super::tests::install_peer_with_listener(&b_app, guest.clone(), false, "tcp").await?;
        for running in [&a, &b] {
            Arc::make_mut(&mut running.config.write().unwrap()).settings.path_selection = format!("{mode}-only");
        }
        let (coordinator, observer, stop, server, _) = crate::coordinator::prediction_fixture(
            a_app.clone(), &owner, |source| async move { Some(source) },
        ).await?;
        let _stop = stop.clone().drop_guard();
        let client = Client::open(&format!("http://{coordinator}/"), "", false).await?;
        let a_path = fresh_base(observer).await?;
        let mut b_path = fresh_base(observer).await?;
        while a_path.local == b_path.local { b_path = fresh_base(observer).await?; }
        let a_channel = MemberChannel { profile: &owner, boot: a.boot, endpoint: a_path.mapped.into() };
        let b_channel = MemberChannel { profile: &guest, boot: b.boot, endpoint: b_path.mapped.into() };
        let ((a_state, a_rtt), (b_state, b_rtt)) = tokio::try_join!(
            client.member(&owner, a.boot, a_channel.endpoint, crate::assistance::MemberPoll { wait: true, prediction: true, finished: None, collision: true }),
            client.member(&guest, b.boot, b_channel.endpoint, crate::assistance::MemberPoll { wait: true, prediction: true, finished: None, collision: true }),
        )?;
        let round: Uuid = a_state["Round"].as_str().unwrap().parse()?;
        assert_eq!(b_state["Round"], round.to_string());
        assert!(!round.is_nil());
        assert!(raw_collision::member_deadline(&a_state, a_rtt).unwrap() > time::Instant::now() + Duration::from_secs(80));
        assert!(raw_collision::member_deadline(&b_state, b_rtt).is_some());
        let (a_round, b_round) = (CancellationToken::new(), CancellationToken::new());
        let no_lease = tokio::sync::Mutex::new(None);
        let a_session = Session {
            trace: Trace::new(round, "reconnect", "member", mode),
            components: &a_app.engine.components, client: &client,
            signal: Signal::Member { profile: &owner, peer: &guest.member, boot: a.boot, supports_dual: false },
            round, plan_hash: None, mapping_kind: None, local_port_hint: None, local_port_range: None, collision_opening: false, prewarm_after: None, path: a_path, observation: &no_lease,
            target: b_path.mapped, stop: &a_round,
        };
        let b_session = Session {
            trace: Trace::new(round, "reconnect", "member", mode),
            components: &b_app.engine.components, client: &client,
            signal: Signal::Member { profile: &guest, peer: &owner.member, boot: b.boot, supports_dual: false },
            round, plan_hash: None, mapping_kind: None, local_port_hint: None, local_port_range: None, collision_opening: false, prewarm_after: None, path: b_path, observation: &no_lease,
            target: a_path.mapped, stop: &b_round,
        };
        let samples = PortHint { public_ip: *b_path.mapped.ip(), kind: NatMappingKind::EdmIncremental,
            ports: vec![40960, 40962, 40964, 40966, 40968, 40970] };
        let ((a_plan, a_hint), (b_plan, b_hint)) = time::timeout(Duration::from_secs(6), async {
            tokio::try_join!(
                a_session.member_collision_plan(a_channel, NatMappingKind::Eim, None),
                b_session.member_collision_plan(b_channel, NatMappingKind::EdmIncremental, Some(&samples)),
            )
        }).await??;
        let a_plan = a_plan.unwrap();
        let b_plan = b_plan.unwrap();
        assert_eq!(a_hint.as_ref(), Some(&samples));
        assert!(b_hint.is_none());
        assert!(a_plan.directed && b_plan.directed);
        assert_eq!(a_plan.rounds, b_plan.rounds);
        assert!(a_plan.rounds.iter().all(|roles| (roles.sprayer, roles.opener) == (owner.member.slot, guest.member.slot)));

        // Simulate a worker hit at a temporary EDM endpoint, distinct from
        // the endpoint that the client signed for rendezvous.
        let edm_endpoint = SocketAddr::new(b_channel.endpoint.ip(), if b_channel.endpoint.port() == 65432 { 65431 } else { 65432 });
        let (mut a_raw, a_io) = CandidateReceiver::test_member_bridge(a_path.local.into(), edm_endpoint).await?;
        let (mut b_raw, b_io) = CandidateReceiver::test_member_bridge(b_path.local.into(), a_channel.endpoint).await?;
        let (mut spray, mut open) = (a_raw.test_collision_commands(), b_raw.test_collision_commands());
        let (a_udp, b_udp) = (a_raw.socket.local_addr()?, b_raw.socket.local_addr()?);
        let (a_id, b_id) = (a.config.read().unwrap().id.clone(), b.config.read().unwrap().id.clone());
        let a_rx = a_raw.serve_scoped_member(&a_app.engine, mode, &a.cancel, &a.raw_reconnect_workers, &a_id);
        let b_rx = b_raw.serve_scoped_member(&b_app.engine, mode, &b.cancel, &b.raw_reconnect_workers, &b_id);
        let ((subround, a_start), (remote_subround, b_start)) = time::timeout(Duration::from_secs(8), async {
            tokio::try_join!(
                client.wait_raw_collision(Channel::Member(a_channel), round, 0, |timing| a_session.trace.collision_timing(timing)),
                client.wait_raw_collision(Channel::Member(b_channel), round, 0, |timing| b_session.trace.collision_timing(timing)),
            )
        }).await??;
        assert_eq!(subround, remote_subround);
        assert!(a_start.max(b_start) - a_start.min(b_start) < Duration::from_millis(300));
        let (a_feedback, b_feedback) = (a.collision_backoff.begin(), b.collision_backoff.begin());
        tokio::try_join!(
            a_session.queue_member_collision(&a_rx.control, MemberRound { index: 0, id: subround, sprayer: true }, &a_feedback, a_hint.as_ref(), a_plan.pressure, None),
            b_session.queue_member_collision(&b_rx.control, MemberRound { index: 0, id: subround, sprayer: false }, &b_feedback, None, b_plan.pressure, None),
        )?;
        for (commands, count, opener) in [
            (&mut spray, 512, false),
            (&mut open, 128, true),
        ] {
            let mut ports = std::collections::HashSet::new();
            for index in 0..count {
                let request = commands.try_recv()?;
                assert_eq!(request["command"], "round-punch");
                assert_eq!(request["round"], subround.simple().to_string());
                assert_eq!(request["max_syn_attempts"], 1);
                assert_eq!(request["suppress_timeout_rst"], true);
                assert_eq!(request["cancel_pending_on_established"], true);
                assert_eq!(request["pacing_interval_ms"], collision::PACING_INTERVAL.as_millis() as u64);
                let peer: SocketAddr = request["peer"].as_str().unwrap().parse()?;
                if opener {
                    assert_eq!(peer, a_channel.endpoint);
                    let port = request["local_port"].as_u64().unwrap();
                    assert_ne!(port, u64::from(b_path.local.port()));
                    assert!(ports.insert(port));
                } else {
                    assert!(request["local_port"].is_null());
                    if index < count / 5 && index % 5 != 4 {
                        assert!((40960..41472).contains(&peer.port()));
                    }
                    assert!(ports.insert(u64::from(peer.port())));
                }
            }
            assert!(commands.try_recv().is_err());
        }

        let relay = relay_bridges(a_io, b_io, a_udp, b_udp);
        let deadline = time::Instant::now() + Duration::from_secs(6);
        tokio::try_join!(
            a_session.await_member_collision_bridge(&a, &owner, &a_rx.control, deadline),
            b_session.await_member_collision_bridge(&b, &guest, &b_rx.control, deadline),
        )?;
        assert!(member_link_verified(&a, Some(edm_endpoint)) && member_link_verified(&b, Some(a_channel.endpoint)));
        let (a_control, b_control) = (a_rx.control.clone(), b_rx.control.clone());
        // Round cancellation racing with verification must leave the authenticated worker alive.
        a_round.cancel();
        b_round.cancel();
        assert!(a_session.finish_member_collision_bridge(&a, &a_control, Some(a_rx)).await);
        assert!(b_session.finish_member_collision_bridge(&b, &b_control, Some(b_rx)).await);
        for session in [&a_session, &b_session] {
            let summary = session.trace.snapshot();
            assert!(summary["stages_ms"]["collision_direct_eim_edm"].is_number());
            assert_eq!(summary["last_stage"], "collision_member_handoff");
            assert_eq!(summary["collision_sync"][0]["reason"], "started");
            assert_eq!(summary["collision_workers"][0]["collision"], subround.to_string());
            assert!(summary["attempts"].as_object().unwrap().is_empty());
        }
        let packet = crate::tests::packet(owner.local_ip()?, guest.local_ip()?, 0x37);
        a.memory.as_ref().unwrap().inject(packet.clone())?;
        time::timeout(Duration::from_secs(5), async {
            while b.metrics.read().unwrap().received == 0 { time::sleep(Duration::from_millis(20)).await; }
        }).await?;
        assert_eq!(b.memory.as_ref().unwrap().drain(), [packet]);
        tokio::try_join!(a_app.engine.remove(&a_id), b_app.engine.remove(&b_id))?;
        assert!(a.raw_reconnect_workers.is_empty() && b.raw_reconnect_workers.is_empty());
        assert!(UdpSocket::bind(a_udp).await.is_ok() && UdpSocket::bind(b_udp).await.is_ok());
        relay.abort();
        let _ = relay.await;
        stop.cancel();
        server.await?;
        a_app.engine.shutdown().await?;
        b_app.engine.shutdown().await?;
        Ok(())
    }

    #[tokio::test]
    async fn mimic_member_dial_retry_measures_a_new_port_before_the_next_report() -> Result<()> {
        let app = crate::tests::app().await?;
        let profile = Profile::create("mimic")?;
        let (_, observer, stop, server, _) =
            crate::coordinator::prediction_fixture(app, &profile, |source| async move { Some(source) }).await?;
        let _stop = stop.clone().drop_guard();
        let base = fresh_base(observer).await?;
        let mut reconnect = RawMemberReconnect::default();
        let mut used = vec![base.local.port()];
        for _ in 0..3 {
            let endpoint = reconnect.prepare(base, None).await?;
            assert_eq!(reconnect.prepare(base, None).await?, endpoint, "Keep the same endpoint while negotiating one round");
            let prepared = reconnect.take().unwrap();
            assert_eq!(prepared.path.mapped, prepared.path.local);
            assert_eq!(prepared.path.mapped.port(), endpoint.port());
            assert!(!used.contains(&endpoint.port()));
            used.push(endpoint.port());
            let lease = prepared.observation.retain_stun().await?;
            let status = serde_json::to_value(*lease.status().borrow())?;
            assert_eq!(status["local"], endpoint.to_string());
            assert_eq!(status["observer"], observer.to_string());
            assert_eq!(status["state"], "binding_ok");
        }
        stop.cancel();
        server.await?;
        Ok(())
    }

    #[tokio::test]
    async fn mimic_member_burst_retry_submits_from_the_replacement_helper_source() -> Result<()> {
        let app = crate::tests::app().await?;
        let profile = Profile::create("mimic")?;
        let (_, observer, stop, server, _) =
            crate::coordinator::prediction_fixture(app.clone(), &profile, |source| async move { Some(source) }).await?;
        let _stop = stop.clone().drop_guard();
        let base = fresh_base(observer).await?;
        let peer = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?.local_addr()?;
        let entry = Cache::default().entry(Egress {
            local: *base.local.ip(), public: *base.mapped.ip(), interface: 1, gateway: None, observer: base.observer,
        });
        let mut reconnect = RawMemberReconnect::default();
        let mut previous = base.local.port();
        for _ in 0..2 {
            reconnect.prepare(base, None).await?;
            let prepared = reconnect.take().unwrap();
            let path = prepared.path;
            assert_ne!(path.local.port(), previous);
            previous = path.local.port();
            let control = Control::test_probe_control(path.local.into(), true);
            let trace = Trace::new(Uuid::new_v4(), "reconnect", "burst", "mimic");
            trace.attempt(0, "burst");
            {
                let _events = AttemptLog::new(&control, peer, &trace, 0);
                let punch = RawPunch { mode: "mimic", path, peer,
                    control: Some(&control), dual: false, trace: &trace, attempt: 0, stop: &stop };
                let (ports, complete) = punch.candidates(&app.engine, &entry, None, path.mapped.port()).await?;
                assert!(complete && ports.contains(&path.mapped.port()));
            }
            let data = trace.snapshot();
            assert_eq!(data["attempts"]["0"]["l_mid"], path.local.port());
            assert_eq!(data["attempts"]["0"]["packets_from"], "mimic_helper");
            assert!(data["attempts"]["0"]["sockets"].as_array().unwrap().iter().any(|socket|
                socket["local"] == path.local.to_string() && socket["times_ms"]["syn_confirmed_by_helper"].is_number()));
            trace.close("raw_reconnect_timeout");
        }
        stop.cancel();
        server.await?;
        Ok(())
    }

    #[tokio::test]
    async fn raw_member_retry_with_new_helper_transfers_authenticated_packets_and_releases_on_cold_stop() -> Result<()> {
        for mode in ["phantun", "mimic"] {
            verify_raw_member_retry(mode).await.with_context(|| format!("验证 {mode} 重连数据面"))?;
        }
        Ok(())
    }

    async fn verify_raw_member_retry(mode: &str) -> Result<()> {
        let left_app = crate::tests::app().await?;
        let right_app = crate::tests::app().await?;
        let mut owner = Profile::create(mode)?;
        let guest = Profile::import(&owner.issue(None)?.export()?)?;
        // Exercise the real MeshLink/UDP bridge with a loopback stand-in for
        // the packet driver. Tests need no host driver or network privileges.
        let left = super::super::tests::install_peer_with_listener(&left_app, owner.clone(), true, "tcp").await?;
        let right = super::super::tests::install_peer_with_listener(&right_app, guest.clone(), false, "tcp").await?;
        for running in [&left, &right] {
            let mut cfg = running.config.write().unwrap();
            Arc::make_mut(&mut cfg).settings.path_selection = format!("{mode}-only");
        }
        let (_, observer, stop, server, _) = crate::coordinator::prediction_fixture(
            left_app.clone(), &owner, |source| async move { Some(source) },
        ).await?;
        let _server_stop = stop.clone().drop_guard();
        let (base_left, base_right) = (fresh_base(observer).await?, fresh_base(observer).await?);
        let first = Uuid::new_v4();
        for running in [&left, &right] {
            let mut reconnect = running.reconnect.lock().unwrap();
            assert!(!reconnect.private_raw());
            let (request, _) = reconnect.report();
            assert!(reconnect.begin(first, None, &request).is_ok());
        }
        let (old, old_bridge) = CandidateReceiver::test_member_bridge(base_left.local.into(), base_right.mapped.into()).await?;
        let old_address = old.socket.local_addr()?;
        let old = old.serve_member(&left_app.engine, mode, &left.cancel, &left.raw_reconnect_workers);
        // The first candidate fails with a silent bridge.
        assert!(!wait_for_member_link(&left, time::Instant::now() + Duration::from_millis(40), None).await);
        old.finish().await;
        assert!(UdpSocket::bind(old_address).await.is_ok(), "old bridge still owns its local socket");
        drop(old_bridge);
        for running in [&left, &right] {
            let mut reconnect = running.reconnect.lock().unwrap();
            let (request, _) = reconnect.report();
            reconnect.complete(first, &request, RoundOutcome::RawTimedOut);
            assert!(reconnect.private_raw() && reconnect.retiring_raw_listener());
        }

        let mut left_retry = RawMemberReconnect::default();
        let mut right_retry = RawMemberReconnect::default();
        let left_endpoint = left_retry.prepare(base_left, None).await?;
        let right_endpoint = right_retry.prepare(base_right, None).await?;
        let left_path = left_retry.take().unwrap();
        let right_path = right_retry.take().unwrap();
        assert_ne!(left_path.path.local, base_left.local);
        assert_ne!(right_path.path.local, base_right.local);
        let (left_raw, left_io) = CandidateReceiver::test_member_bridge(left_path.path.local.into(), right_endpoint).await?;
        let (right_raw, right_io) = CandidateReceiver::test_member_bridge(right_path.path.local.into(), left_endpoint).await?;
        let (left_udp, right_udp) = (left_raw.socket.local_addr()?, right_raw.socket.local_addr()?);
        let left_receiver = left_raw.serve_member(&left_app.engine, mode, &left.cancel, &left.raw_reconnect_workers);
        let right_receiver = right_raw.serve_member(&right_app.engine, mode, &right.cancel, &right.raw_reconnect_workers);
        assert_eq!(left_receiver.control.source, left_endpoint);
        assert_eq!(right_receiver.control.source, right_endpoint);
        let greeting = right.member_greeting(&guest)?;
        left_io.send_to(&greeting, left_udp).await?;
        let relay = relay_bridges(left_io, right_io, left_udp, right_udp);
        let end = time::Instant::now() + Duration::from_secs(5);
        let (left_ok, right_ok) = tokio::join!(
            wait_for_member_link(&left, end, Some(right_endpoint)),
            wait_for_member_link(&right, end, Some(left_endpoint)),
        );
        assert!(left_ok && right_ok);
        let left_route = verified_route(&left, &left_receiver).unwrap();
        let right_route = verified_route(&right, &right_receiver).unwrap();
        left_receiver.retain(&left_app.engine.tracker, left_route);
        right_receiver.retain(&right_app.engine.tracker, right_route);
        drop((left_path, right_path));
        let outgoing = crate::tests::packet(owner.local_ip()?, guest.local_ip()?, 0x42);
        let incoming = crate::tests::packet(guest.local_ip()?, owner.local_ip()?, 0x71);
        left.memory.as_ref().unwrap().inject(outgoing.clone())?;
        right.memory.as_ref().unwrap().inject(incoming.clone())?;
        time::timeout(Duration::from_secs(5), async {
            while left.metrics.read().unwrap().received == 0 || right.metrics.read().unwrap().received == 0 {
                time::sleep(Duration::from_millis(20)).await;
            }
        }).await?;
        assert_eq!(left.memory.as_ref().unwrap().drain(), [incoming]);
        assert_eq!(right.memory.as_ref().unwrap().drain(), [outgoing]);
        let left_id = left.config.read().unwrap().id.clone();
        let right_id = right.config.read().unwrap().id.clone();
        tokio::try_join!(left_app.engine.remove(&left_id), right_app.engine.remove(&right_id))?;
        assert!(left.raw_reconnect_workers.is_empty() && right.raw_reconnect_workers.is_empty());
        assert!(UdpSocket::bind(left_udp).await.is_ok() && UdpSocket::bind(right_udp).await.is_ok());
        relay.abort();
        let _ = relay.await;
        stop.cancel();
        server.await?;
        left_app.engine.shutdown().await?;
        right_app.engine.shutdown().await?;
        Ok(())
    }

    fn relay_bridges(
        left_io: UdpSocket, right_io: UdpSocket, left: SocketAddr, right: SocketAddr,
    ) -> tokio::task::JoinHandle<std::io::Result<()>> {
        tokio::spawn(async move {
            let mut from_left = [0; 2048];
            let mut from_right = [0; 2048];
            loop {
                tokio::select! {
                    packet = left_io.recv_from(&mut from_left) => {
                        let (size, _) = packet?;
                        right_io.send_to(&from_left[..size], right).await?;
                    }
                    packet = right_io.recv_from(&mut from_right) => {
                        let (size, _) = packet?;
                        left_io.send_to(&from_right[..size], left).await?;
                    }
                }
            }
        })
    }
}
