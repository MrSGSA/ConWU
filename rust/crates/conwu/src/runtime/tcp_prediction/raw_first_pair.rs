use super::*;
use crate::{
    assistance::RawRoundExpired,
    native_map::ReflexiveSyns,
    raw::{CandidateReceiver, ClientObservation, Firewall},
    runtime::{FirstContact, RAW_CANDIDATE_INTERVAL, rpc, validate_pair_ticket},
    transport::Pipe,
};
use conwu_core::pairing::{Request, Ticket};
use futures_util::FutureExt;
use serde_json::Value;

#[derive(Clone, Copy)]
enum Participant<'a> {
    Host(&'a str),
    Guest(&'a str, &'a ClientObservation, &'a Request),
}

type Joined = (Pipe, Ticket, SocketAddr);

impl Engine {
    pub(super) async fn raw_first_pair_host(
        self: &Arc<Self>, id: &str, mode: &str, path: ObservedPath,
        observation: &tokio::sync::Mutex<Option<TcpObservation>>, client: &Client,
        state: &Value, round: Uuid, peer: SocketAddr, stop: &CancellationToken,
    ) -> Result<()> {
        self.raw_first_pair(Participant::Host(id), mode, path, observation, client, state, round, peer, stop).await?;
        Ok(())
    }

    pub(in crate::runtime) async fn raw_first_pair_guest(
        self: &Arc<Self>, id: &str, observed: &ClientObservation, request: &Request, client: &Client,
        state: &Value, round: Uuid, peer: SocketAddr, stop: &CancellationToken,
    ) -> Result<Joined> {
        let mode = state["Mode"].as_str().context("配对承载缺失")?;
        let path = ObservedPath::new(observed.local, observed.mapped, observed.observer)
            .context("原始承载首配缺少 IPv4 同源观察")?;
        self.raw_first_pair(Participant::Guest(id, observed, request), mode, path, observed.tcp_observation(),
            client, state, round, peer, stop).await?.context(FirstContact::NoReply { mode: mode.into(), prediction: true })
    }

    async fn raw_first_pair(
        self: &Arc<Self>, side: Participant<'_>, mode: &str, path: ObservedPath,
        observation: &tokio::sync::Mutex<Option<TcpObservation>>, client: &Client,
        state: &Value, round: Uuid, peer: SocketAddr, stop: &CancellationToken,
    ) -> Result<Option<Joined>> {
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
        let alternate = self.current(id).and_then(|network|
            network.config.read().unwrap().settings.tcp_nat_alternate(path.observer, *target.ip()));
        let trace = Trace::new(round, "first_pair", if guest { "guest" } else { "host" }, mode).for_network(id);
        let mut log = RoundLog::new(trace.clone(), &self.events);
        if mode == "mimic" { log.watch_mimic(&self.components, path.local.into(), peer); }
        let session = Session {
            trace: trace.clone(), components: &self.components, client,
            signal: Signal::Room { state, slot: u8::from(guest), supports_dual: false }, round,
            plan_hash: Some(plan.hash()?), path, observation, target, stop,
        };
        let entry = self.tcp_prediction.entry(Egress::read(path).await?);
        let mut receiver = None;
        let window = state["PredictionWindowMilliseconds"].as_u64().map(Duration::from_millis)
            .filter(|window| !window.is_zero() && *window <= crate::assistance::TCP_PREDICTION_TTL)
            .context(RawRoundExpired)?;
        let operation = StunLease::during(observation, path.addresses(), time::Instant::now() + Duration::from_secs(3),
            |status| trace.stun_lease(status), async { Ok(()) }, |_| async {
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
                let estimate = entry.estimate(path, stop, Some(&trace), alternate).await?;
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
                let session = session.enable_dual(prediction);
                let selection = session.plan(prediction).await?;
                let Some(plan) = selection.filter(|plan| !plan.senders.is_empty()) else {
                    trace.attempt(0, "dial");
                    trace.stage("registered_candidate");
                    let registered = match (side, receiver.as_mut()) {
                        (Participant::Host(id), _) => self.punch_unpaired(id, peer, None).await.map(|()| None),
                        (Participant::Guest(_, _, request), Some(prepared)) => {
                            self.join_receiver_candidates(prepared, &trace, &mut None, state,
                                peer, request, stop, 0, true, async { Ok(vec![peer]) }).await.map(Some)
                        }
                        (Participant::Guest(_, observed, request), None) => self.join_raw_candidates(observed, mode, state, peer,
                            vec![peer], request, stop, &trace, 0, reflexive.as_mut()).await.map(Some),
                    };
                    if registered.is_err() && trace.random_rechecked() && !stop.is_cancelled() {
                        trace.stage("ipv4_no_reliable_model");
                        anyhow::bail!("登记端点未完成配对，重复观测也未得到可用的 IPv4 预测候选。可启用双方公网 IPv6 或在一端配置端口转发");
                    }
                    return registered;
                };
                let mut deferred = 0;
                for (attempt, &sender) in plan.senders.iter().enumerate() {
                    let burst = sender == plan.local_slot;
                    trace.attempt(attempt, if burst { "burst" } else { "dial" });
                    let deadline = time::Instant::now() + Duration::from_secs(12);
                    let step = async {
                        let dual = session.prepare_dual(&plan, burst, attempt).await?;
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
                        Ok(Ok(joined @ Some(_))) => return Ok(joined),
                        Ok(Ok(None)) => {}
                        Ok(Err(error)) if error.is::<FirstContact>() => trace.close("no_valid_ticket"),
                        Ok(Err(error)) => return Err(error),
                        Err(_) => trace.close("attempt_deadline"),
                    }
                    if attempt + 1 < plan.senders.len() && !trace.dual_attempt_deferred(attempt) {
                        time::sleep_until(deadline).await;
                    }
                }
                if deferred != 0 && deferred == plan.senders.len() {
                    trace.stop_dual_prediction();
                    anyhow::bail!("双端 IPv4 出口端口分配漂移，已停止本轮候选探测。可启用双方公网 IPv6 或在一端配置端口转发");
                }
                Ok(None)
            });
        let result = tokio::select! {
            _ = stop.cancelled() => Err(anyhow::anyhow!("首配已取消")),
            _ = entry.retired.cancelled() => Err(ExitChanged.into()),
            outcome = time::timeout(window, operation) =>
                outcome.unwrap_or_else(|_| Err(RawRoundExpired.into())),
        };
        if let Some(receiver) = receiver { receiver.finish().await; }
        if let Err(error) = &result {
            if error.is::<ExitChanged>() { self.tcp_prediction.retire(&entry); }
            trace.error(error);
            trace.close(if error.is::<RawRoundExpired>() { "round_expired" } else { "pairing_failed" });
        }
        result
    }
}

impl Session<'_> {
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
                attachment = Some(mapping.prepare_burst(peer, true).await?);
            }
            let punch = RawPunch {
                mode, path: self.path, peer, client: guest.is_some(), fake,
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
            let mut offer = self.poll(plan.can_burst, plan.role_hint, RAW_MEMBER_OFFER_WAIT,
                Some(attempt), |reply| reply.offer).await?.context(FirstContact::NoReply { mode: mode.into(), prediction: true })?;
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
                        match engine.punch_unpaired(id, target, None).await {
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
                trace.close("ticket_handoff");
                Ok(Some(selected))
            }
        }
    }
}
