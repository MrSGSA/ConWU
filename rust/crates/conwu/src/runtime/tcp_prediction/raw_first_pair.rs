use super::*;
use crate::{
    assistance::RawRoundExpired,
    native_map::ReflexiveSyns,
    raw::{CandidateReceiver, ClientObservation, Firewall},
    runtime::{FirstContact, RAW_CANDIDATE_INTERVAL, rpc, validate_pair_ticket},
    transport::{PINNED_HTTP_TIMEOUT, Pipe},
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
        trace.paths(state.get("LocalPathSummary"));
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
        let round_deadline = time::Instant::now() + window;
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
                let observer = client.room_tcp_observers(state, path.observer);
                let peer_observer = alternate.or(observer.filter(|address| address.ip() == target.ip()));
                let estimate = entry.estimate(path, stop, Some(&trace), peer_observer, observer).await?;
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
                let remaining = round_deadline.saturating_duration_since(time::Instant::now());
                let selection = session.plan(prediction, role_wait(remaining)).await?;
                let Some(plan) = selection.filter(|plan| !plan.senders.is_empty()) else {
                    trace.attempt(0, "dial");
                    trace.stage("registered_candidate");
                    let registered = match (side, receiver.as_mut()) {
                        (Participant::Host(id), _) => self.punch_unpaired_round(id, peer, None, round).await.map(|()| None),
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
                    let synchronized = if session.synchronized_forecast(&plan) {
                        Some(session.prepare_dual(&plan, burst, attempt).await?)
                    } else { None };
                    let (_, attempt_window) = first_pair_waits(&plan, attempt);
                    let deadline = time::Instant::now() + attempt_window;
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
            outcome = time::timeout_at(round_deadline, operation) =>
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
            round, plan_hash: Some(hash), path: ObservedPath::new(guest, guest, endpoint).unwrap(),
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
async fn late_forecast_decline_releases_both_clients_into_ordinary_candidates() -> Result<()> {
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
            round, plan_hash: Some(hash.clone()),
            path: ObservedPath::new(local, local, observation_endpoint).unwrap(),
            observation: &observation, target: peer, stop: &stop,
        };
        let localhost = |endpoint| match endpoint { SocketAddr::V4(endpoint) => endpoint, _ => unreachable!() };
        let left = session(&host_state, 0, host, localhost(guest));
        let right = session(&guest_state, 1, guest, localhost(host));
        let hint = Some(PredictionRole::Sequential);
        left.signal(true, hint, None, None).await?;
        let ready = right.signal(true, hint, None, None).await?;
        assert!(ready.dual);
        let senders = ready.senders.context("双方角色未确认")?;
        let first = SenderPlan { senders: senders.clone(), local_slot: 0, can_burst: true, role_hint: hint, dual: true };
        let second = SenderPlan { senders, local_slot: 1, can_burst: true, role_hint: hint, dual: true };
        let start = time::Instant::now();
        let sender = async {
            assert!(matches!(left.prepare_dual(&first, true, 0).await?, DualAttempt::Normal));
            let released = time::Instant::now();
            left.signal(true, hint, Some(PredictionOffer { attempt: 0, ports: vec![43101] }), None).await?;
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
