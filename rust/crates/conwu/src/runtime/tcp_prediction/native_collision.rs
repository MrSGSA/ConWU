use super::*;
use crate::{
    assistance::raw_collision::{self, Channel, Completion, MemberChannel, Plan, Reason, Settlement},
    collision_feedback::{Backoff, Round, budget},
    runtime::pair_delivery::CollisionPath,
};
use conwu_core::{crypto, nat_tcp_punch::handover::{connect_bound_on, opening_probe}};
use futures_util::{StreamExt, stream::FuturesUnordered};
use std::io;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub(super) type StreamMatch = (TcpStream, Option<CollisionPath>);

// Kernel connects may retransmit. Bound both the total and the number of
// pending sockets independently of the userspace carriers' SYN budgets.
const PENDING_LIMIT: usize = 32;
const CONNECT_WAIT: Duration = Duration::from_millis(1450);
const SELECTED: u8 = 1;

#[derive(Default)]
struct KernelCounts {
    commands: usize,
    response: usize,
    timeout: usize,
}

fn proof(path: CollisionPath, sprayer: bool) -> [u8; 32] {
    let message = [b"conwu-native-collision-v1".as_slice(), path.round.as_bytes(), &[u8::from(sprayer)]].concat();
    crypto::mac(path.subround.as_bytes(), &message)
}

async fn prove_stream(mut stream: TcpStream, path: CollisionPath, sprayer: bool) -> io::Result<TcpStream> {
    stream.set_nodelay(true)?;
    stream.write_all(&proof(path, sprayer)).await?;
    let mut received = [0; 32];
    stream.read_exact(&mut received).await?;
    if received != proof(path, !sprayer) {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "wrong collision peer"));
    }
    // Only one side nominates a socket. Two simultaneous hits must not
    // cause each side to hand a different stream to the application.
    if !sprayer {
        if stream.read_u8().await? != SELECTED {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid collision selection"));
        }
        stream.write_u8(SELECTED).await?;
    }
    Ok(stream)
}

async fn nominate(mut stream: TcpStream, deadline: time::Instant) -> Option<TcpStream> {
    let accepted = async {
        stream.write_u8(SELECTED).await?;
        Ok::<_, io::Error>(stream.read_u8().await? == SELECTED)
    };
    matches!(time::timeout_at(deadline.min(time::Instant::now() + CONNECT_WAIT), accepted).await, Ok(Ok(true)))
        .then_some(stream)
}

impl Session<'_> {
    pub(super) async fn collide_stream_pair(
        &self, entry: &CachedEgress, state: &Value, servers: &[String], backoff: &Arc<Backoff>,
    ) -> Result<Option<StreamMatch>> {
        let Signal::Room { slot, .. } = self.signal else { unreachable!() };
        let (local_endpoint, peer_endpoint) = if slot == 0 { ("HostEndpoint", "GuestEndpoint") }
            else { ("GuestEndpoint", "HostEndpoint") };
        ensure!(state["Round"] == self.round.to_string() && state[local_endpoint] == self.path.mapped.to_string()
            && state[peer_endpoint] == self.target.to_string(), Reason::ContextMismatch.expired());
        ensure!(discovery::local_route(self.target.into())? == IpAddr::V4(*self.path.local.ip()),
            "对端与 TCP STUN 观测使用不同的出口");
        let window = state["PredictionWindowMilliseconds"].as_u64().map(Duration::from_millis)
            .filter(|window| !window.is_zero() && *window <= crate::assistance::prediction_window_limit(state))
            .context("TCP 碰撞轮次缺少有效期限")?;
        let deadline = time::Instant::now() + window;
        let prediction_deadline = deadline - raw_collision::reserve(state).min(window);
        let (local, hint) = entry.triage_profile(self.path, servers, self.stop, &self.trace,
            state[raw_collision::PORT_HINT_CAPABILITY] == 1, self.local_port_range).await;
        let estimate = if local.weak_symmetric() || local == NatMappingKind::Unknown {
            time::timeout_at(prediction_deadline, entry.estimate(self.path, self.stop, Some(&self.trace), servers,
                Some(self.target))).await.unwrap_or(Ok(None))?
        } else { None };
        let session = Session { mapping_kind: Some(local), local_port_hint: hint, ..self.clone().enable_dual(estimate.as_ref()) };
        let (prediction, peer, peer_hint) = session.plan_with_mapping(estimate.as_ref(), PLAN_WAIT).await?
            .context("TCP 碰撞等待对端声明超时")?;
        let plan = peer.and_then(|peer| Plan::first_pair(slot, local, peer_hint.as_ref().map_or(peer, |hint| hint.kind)));
        if !plan.as_ref().is_some_and(|plan| plan.directed) {
            match time::timeout_at(prediction_deadline, session.run_native_plan(estimate, &prediction)).await {
                Ok(Ok(Some(stream))) => return Ok(Some((stream, None))),
                Ok(Err(error)) if plan.is_none() || error.is::<ExitChanged>() || error.is::<StunLeaseLost>() => return Err(error),
                Ok(Err(error)) => self.trace.error(&error),
                _ => {}
            }
        }
        let Some(plan) = plan else { return Ok(None) };
        self.trace.stage(if plan.directed { "collision_direct_eim_edm" } else { "collision_fallback_after_prediction" });
        let stream = self.run_stream_collision(Channel::Room(state), slot, &plan, peer_hint.as_ref(), backoff, deadline).await?;
        Ok(stream.map(|(stream, path)| (stream, Some(path))))
    }

    pub(super) async fn collide_stream_member(
        &self, entry: &CachedEgress, network: &crate::model::Network, backoff: &Arc<Backoff>,
        deadline: time::Instant, supports_port_hints: bool,
    ) -> Result<Option<TcpStream>> {
        let Signal::Member { profile, boot, .. } = self.signal else { unreachable!() };
        ensure!(discovery::local_route(self.target.into())? == IpAddr::V4(*self.path.local.ip()),
            "成员与 TCP STUN 观测使用不同的出口");
        let channel = MemberChannel { profile, boot, endpoint: self.path.mapped.into() };
        let prediction_deadline = deadline - raw_collision::RESERVE;
        let (plan, hint) = time::timeout_at(deadline - raw_collision::RECOVERY_BUDGET, async {
            let (local, hint) = entry.triage_profile(self.path, &network.settings.tcp_stun, self.stop, &self.trace,
                supports_port_hints, self.local_port_range).await;
            self.member_collision_plan(channel, local, hint.as_ref()).await
        }).await.map_err(|_| Reason::RoundDeadline.expired())??;
        if !plan.as_ref().is_some_and(|plan| plan.directed) {
            let result = time::timeout_at(prediction_deadline, async {
                let estimate = entry.estimate(self.path, self.stop, Some(&self.trace), &network.settings.tcp_stun,
                    Some(self.target)).await?;
                self.clone().enable_dual(estimate.as_ref()).run(estimate).await
            }).await;
            match result {
                Ok(Ok(Some(stream))) => return Ok(Some(stream)),
                Ok(Err(error)) if plan.is_none() || error.is::<ExitChanged>() => return Err(error),
                Ok(Err(error)) => self.trace.error(&error),
                _ => {}
            }
        }
        let Some(plan) = plan else { return Ok(None) };
        if !plan.directed { self.trace.stage("collision_fallback_after_prediction"); }
        let stream = self.run_stream_collision(Channel::Member(channel), profile.member.slot, &plan,
            hint.as_ref(), backoff, deadline).await?;
        Ok(stream.map(|(stream, _)| stream))
    }

    async fn run_stream_collision(
        &self, channel: Channel<'_>, slot: u8, plan: &Plan, hint: Option<&PortHint>,
        backoff: &Arc<Backoff>, deadline: time::Instant,
    ) -> Result<Option<(TcpStream, CollisionPath)>> {
        let feedback = backoff.begin();
        self.trace.collision_backoff(feedback.level);
        let mut index = 0;
        let mut host_opens = false;
        let exercise = async {
            while let Some(roles) = plan.round(index, host_opens) {
                let sprayer = roles.sprayer == slot;
                let subround = async {
                    self.trace.stage("collision_wait_peer");
                    let role = self.collision_opening.then(|| {
                        let probe_available = !sprayer && socket2::Socket::new(socket2::Domain::IPV4,
                            socket2::Type::STREAM, Some(socket2::Protocol::TCP))
                            .and_then(|socket| socket.set_ttl_v4(u32::from(raw_collision::OPENING_TTL))).is_ok();
                        raw_collision::OpeningRole::new(sprayer, probe_available)
                    });
                    let start = self.client.wait_collision_with_opening(channel, self.round, index, role,
                        |timing| self.trace.collision_timing(timing)).await?;
                    let path = CollisionPath { round: self.round, subround: start.id, index };
                    self.trace.stage(if index == 0 { "collision_subround_1" } else { "collision_subround_2" });
                    if sprayer { time::sleep_until(start.spray_at()).await; }
                    let hairpin_tail = index > 0 && self.path.mapped.ip() == self.target.ip() && feedback.zero_response();
                    let window = if hairpin_tail { Duration::from_secs(5) } else { raw_collision::ACTIVE_WINDOW };
                    let end = (start.at + window).min(deadline);
                    let (stream, counts, cancelled) = self.stream_batch(path, sprayer, hint, &feedback, &start, plan.pressure, end).await;
                    feedback.registered();
                    feedback.reported(counts.commands as u64, counts.response as u64);
                    self.trace.socket_collision_worker(path, sprayer, counts.commands, counts.response, cancelled, counts.timeout);
                    if hairpin_tail && counts.response == 0 { self.trace.stage("hairpin_unsupported_suspected"); }
                    Ok::<_, anyhow::Error>((stream, path))
                };
                let attempted = if sprayer {
                    StunLease::during(self.observation, self.path.addresses(), deadline.min(time::Instant::now() + Duration::from_secs(3)),
                        |status| self.trace.stun_lease(status), async { Ok(()) }, |_| subround).await
                } else { subround.await };
                let (stream, path) = match attempted {
                    Err(error) if index == 0 && plan.rounds.len() > 1
                        && error.downcast_ref::<Reason>() == Some(&Reason::EndpointChanging)
                        && deadline.saturating_duration_since(time::Instant::now()) >= raw_collision::RECOVERY_BUDGET => {
                        self.trace.stage("collision_first_subround_skipped");
                        host_opens = true;
                        index += 1;
                        continue;
                    }
                    result => result?,
                };
                if let Some(stream) = stream {
                    feedback.connected();
                    self.trace.stage("collision_socket_handoff");
                    return Ok(Some((stream, path)));
                }
                match self.client.finish_raw_collision(channel, self.round, index, path.subround, Completion::Finished).await? {
                    Settlement::Retry => {
                        self.trace.stage("collision_subround_rescheduled");
                        continue;
                    }
                    Settlement::HostOpener => { host_opens = true; }
                    _ => {}
                }
                index += 1;
            }
            self.trace.stage("collision_exhausted");
            feedback.exhausted();
            if plan.dual_edm { self.trace.ipv4_guidance(); }
            Ok(None)
        };
        let result = tokio::select! {
            _ = self.stop.cancelled() => Err(Reason::Cancelled.expired()),
            result = time::timeout_at(deadline, exercise) => result.unwrap_or_else(|_| Err(Reason::RoundDeadline.expired())),
        };
        if let Err(error) = &result {
            let reason = error.downcast_ref::<Reason>().copied().unwrap_or(if error.is::<StunLeaseLost>() {
                Reason::ObserverLost
            } else { Reason::RequestFailed });
            if let Some(timing) = self.trace.abort_collision(reason) {
                self.client.report_raw_collision(channel, self.round, timing);
            }
        }
        result
    }

    async fn stream_batch(
        &self, path: CollisionPath, sprayer: bool, hint: Option<&PortHint>, feedback: &Round,
        start: &raw_collision::StartTime, pressure: bool, deadline: time::Instant,
    ) -> (Option<TcpStream>, KernelCounts, usize) {
        let (open, spray, pacing) = budget(feedback.level, true, pressure);
        self.trace.collision_budget(path.index, (open, spray, pacing));
        let count = if sprayer { spray } else { open };
        let Ok(interface) = discovery::source_interface((*self.path.local.ip()).into()) else {
            return (None, KernelCounts::default(), 0);
        };
        let seed = u64::from_le_bytes(crypto::random::<8>());
        let mut ports = if sprayer { feedback.spray_ports(path.round, path.index, count, hint) }
            else { crate::collision_feedback::opener_ports(seed, self.path.local, count, self.local_port_range) }.into_iter().peekable();
        let mut pending = FuturesUnordered::new();
        let mut next = time::Instant::now();
        let mut counts = KernelCounts::default();
        let winner = loop {
            if pending.is_empty() && ports.peek().is_none() { break None; }
            tokio::select! {
                biased;
                _ = self.stop.cancelled() => break None,
                _ = time::sleep_until(deadline) => break None,
                result = pending.next(), if !pending.is_empty() => {
                    match result {
                        Some(Ok(Ok(stream))) => {
                            counts.response += 1;
                            if !sprayer { break Some(stream); }
                            if let Some(stream) = nominate(stream, deadline).await { break Some(stream); }
                        }
                        Some(Err(_)) => counts.timeout += 1,
                        _ => {}
                    }
                }
                _ = time::sleep_until(next), if pending.len() < PENDING_LIMIT && ports.peek().is_some() => {
                    let port = ports.next().unwrap();
                    let (local, peer) = if sprayer {
                        (self.path.local, SocketAddrV4::new(*self.target.ip(), port))
                    } else { (SocketAddrV4::new(*self.path.local.ip(), port), self.target) };
                    next = time::Instant::now() + pacing;
                    counts.commands += 1;
                    let setup_end = (time::Instant::now() + CONNECT_WAIT).min(deadline);
                    pending.push(time::timeout_at(setup_end, async move {
                        if !sprayer && let Some(ttl) = start.opening_ttl() {
                            match opening_probe(local.into(), peer.into(), interface, ttl) {
                                Ok(probe) => {
                                    time::sleep(Duration::from_millis(35)).await;
                                    drop(probe);
                                    time::sleep_until(start.spray_at()).await;
                                }
                                Err(error) => {
                                    self.trace.stage("collision_opening_probe_fallback");
                                    tracing::debug!(parent = %path.round, %error, "低 TTL TCP 探针未送出，使用默认 TTL");
                                }
                            }
                        }
                        let stream = connect_bound_on(local.into(), peer.into(), sprayer, interface).await?;
                        prove_stream(stream, path, sprayer).await
                    }));
                }
            }
        };
        (winner, counts, pending.len())
    }
}

#[tokio::test]
async fn selected_socket_carries_data_after_collision_proof() -> Result<()> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let path = CollisionPath { round: Uuid::new_v4(), subround: Uuid::new_v4(), index: 0 };
    let server = async {
        let (stream, _) = listener.accept().await?;
        let mut stream = prove_stream(stream, path, false).await?;
        let mut request = [0; 4];
        stream.read_exact(&mut request).await?;
        assert_eq!(&request, b"mesh");
        stream.write_all(b"ack").await?;
        Ok::<_, anyhow::Error>(())
    };
    let client = async {
        let stream = connect_bound_on("127.0.0.1:0".parse()?, address, false, None).await?;
        let stream = prove_stream(stream, path, true).await?;
        let mut stream = nominate(stream, time::Instant::now() + Duration::from_secs(1)).await.context("socket not selected")?;
        stream.write_all(b"mesh").await?;
        let mut reply = [0; 3];
        stream.read_exact(&mut reply).await?;
        assert_eq!(&reply, b"ack");
        Ok::<_, anyhow::Error>(())
    };
    time::timeout(Duration::from_secs(3), async { tokio::try_join!(server, client).map(drop) }).await??;
    Ok(())
}

#[tokio::test]
async fn another_collision_cannot_nominate_the_socket() -> Result<()> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let (left, right) = tokio::try_join!(TcpStream::connect(listener.local_addr()?), listener.accept())?;
    let path = CollisionPath { round: Uuid::new_v4(), subround: Uuid::new_v4(), index: 0 };
    let different = CollisionPath { subround: Uuid::new_v4(), ..path };
    let (left, right) = time::timeout(Duration::from_secs(2), async {
        tokio::join!(prove_stream(left, path, true), prove_stream(right.0, different, false))
    }).await?;
    assert_eq!(left.unwrap_err().kind(), io::ErrorKind::InvalidData);
    assert_eq!(right.unwrap_err().kind(), io::ErrorKind::InvalidData);
    Ok(())
}
