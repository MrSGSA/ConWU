use super::*;
use super::raw_first_pair::{Joined, Participant};
use crate::{
    assistance::raw_collision::{self, Channel, Completion, MemberChannel, Plan, Reason, Settlement},
    collision_feedback::{Level, Round},
    native::Attachment,
    native_map::{CollisionBridge, Mapping, PeerAddresses},
    raw::{bind_bridge, serve_fake_candidate},
    runtime::{pair_delivery::{CollisionListener, CollisionPath}, rpc, validate_pair_ticket},
};
use conwu_core::{crypto, pairing::Request};
use futures_util::{StreamExt, stream::FuturesUnordered};
use tokio_util::task::TaskTracker;

const WORKER_LIMIT: usize = 6;
const CANDIDATE_WAIT: Duration = Duration::from_millis(2100);

#[derive(Clone, Copy)]
enum Side<'a> {
    Host(&'a Arc<Running>, &'a CollisionListener),
    Guest(&'a Value, &'a Request),
    Member(&'a Arc<Running>, &'a crate::model::Network),
}

impl Side<'_> {
    fn server(self) -> bool {
        match self {
            Side::Host(..) => true,
            Side::Guest(..) => false,
            Side::Member(_, network) => network.created_here,
        }
    }

}

pub(super) enum FakeMatch {
    Host,
    Guest(Joined),
    Member,
}

struct Candidate {
    mapping: Arc<Mapping>,
    attachment: Arc<Attachment>,
    peer: SocketAddr,
    temporary: bool,
    stop: CancellationToken,
    claim: Option<Arc<CollisionListener>>,
    tracker: TaskTracker,
}

impl Candidate {
    fn retain(self, until: CancellationToken) {
        self.tracker.clone().spawn(async move {
            until.cancelled().await;
            drop(self);
        });
    }
}

impl Drop for Candidate {
    fn drop(&mut self) {
        let retained = self.claim.clone().filter(|claim| claim.stop_unless_claimed(&self.stop));
        if retained.is_none() { self.stop.cancel(); }
        let mapping = self.mapping.clone();
        let attachment = self.attachment.clone();
        let (peer, temporary, stop) = (self.peer, self.temporary, self.stop.clone());
        self.tracker.spawn(async move {
            if let Some(claim) = retained { claim.claimed().await.cancelled().await; }
            stop.cancel();
            if temporary { mapping.finish().await; }
            else if let Err(error) = mapping.retire_prepared(peer, Some(&attachment)).await {
                tracing::debug!(error = %crate::logging::redact(&error.to_string()), "FakeTCP 碰撞候选清理延后");
            }
        });
    }
}

async fn member_route(
    running: &Running, peer: SocketAddr, bridge: impl Fn(SocketAddr) -> bool, deadline: time::Instant,
) -> Option<CancellationToken> {
    loop {
        let route = running.peer.lock().unwrap().as_ref().filter(|peer| peer.link.connected())
            .and_then(|node| node.routes.values().find(|route| route.endpoint == peer && route.verified
                && !route.cancel.is_cancelled() && route.raw_bridge.is_some_and(&bridge)))
            .map(|route| route.cancel.clone());
        if route.is_some() || time::Instant::now() >= deadline { return route; }
        time::sleep_until(deadline.min(time::Instant::now() + Duration::from_millis(40))).await;
    }
}

impl Session<'_> {
    pub(super) async fn fake_pair_batch(
        &self, engine: &Arc<Engine>, side: Participant<'_>, state: &Value, path: CollisionPath,
        sprayer: bool, hint: Option<&PortHint>, feedback: &Round, deadline: time::Instant,
    ) -> Result<Option<FakeMatch>> {
        let host = if let Participant::Host(id) = side {
            Some((engine.current(id).context("首配网络已删除")?, CollisionListener::new(id, path)))
        } else { None };
        let (side, base) = match side {
            Participant::Host(_) => {
                let (running, listener) = host.as_ref().unwrap();
                (Side::Host(running, listener), sprayer.then(|| engine.faketcp_receiver(self.path.local.port())).transpose()?)
            }
            Participant::Guest(_, observed, request) => (Side::Guest(state, request),
                if sprayer { Some(observed.native_mapping().context("首配缺少 FakeTCP 同源接收器")?.clone()) } else { None }),
        };
        Ok(self.fake_batch(engine, side, base.as_ref(), path, sprayer, hint, feedback, deadline).await)
    }

    pub(super) async fn run_fake_member_collision(
        &self, engine: &Arc<Engine>, running: &Arc<Running>, network: &crate::model::Network,
        channel: MemberChannel<'_>, plan: &Plan, hint: Option<&PortHint>, deadline: time::Instant,
    ) -> Result<bool> {
        let signal = Channel::Member(channel);
        let feedback = running.collision_backoff.begin();
        self.trace.collision_backoff(feedback.level);
        let mut index = 0;
        while let Some(roles) = plan.round(index, false) {
            if member_link_verified(running, None) { return Ok(true); }
            let sprayer = roles.sprayer == channel.profile.member.slot;
            let base = sprayer.then(|| engine.faketcp_receiver(self.path.local.port())).transpose()?;
            let run = async {
                self.trace.stage("collision_wait_peer");
                let (id, start) = self.client.wait_raw_collision(signal, self.round, index, |timing| self.trace.collision_timing(timing)).await?;
                self.trace.stage(if index == 0 { "collision_subround_1" } else { "collision_subround_2" });
                if sprayer { time::sleep_until(start + collision::EIM_SPRAY_DELAY).await; }
                let path = CollisionPath { round: self.round, index, subround: id };
                let end = (start + raw_collision::ACTIVE_WINDOW).min(deadline);
                let found = self.fake_batch(engine, Side::Member(running, network), base.as_ref(), path,
                    sprayer, hint, &feedback, end).await;
                Ok::<_, anyhow::Error>((id, found.is_some()))
            };
            let guarded = async {
                if sprayer {
                    StunLease::during(self.observation, self.path.addresses(), deadline.min(time::Instant::now() + Duration::from_secs(3)),
                        |status| self.trace.stun_lease(status), async { Ok(()) }, |_| run).await
                } else { run.await }
            };
            let (id, found) = tokio::select! {
                _ = self.stop.cancelled() => return Ok(false),
                result = time::timeout_at(deadline, guarded) => result.map_err(|_| Reason::RoundDeadline.expired())??,
            };
            if found || member_link_verified(running, None) {
                self.trace.stage("collision_member_handoff");
                return Ok(true);
            }
            let settlement = time::timeout_at(deadline,
                self.client.finish_raw_collision(signal, self.round, index, id, Completion::Finished)).await
                .map_err(|_| Reason::RoundDeadline.expired())??;
            if settlement == Settlement::Retry {
                self.trace.stage("collision_subround_rescheduled");
                continue;
            }
            index += 1;
        }
        feedback.exhausted();
        if plan.dual_edm { self.trace.ipv4_guidance(); }
        Ok(false)
    }

    async fn fake_batch(
        &self, engine: &Arc<Engine>, side: Side<'_>, base: Option<&Arc<Mapping>>, path: CollisionPath,
        sprayer: bool, hint: Option<&PortHint>, feedback: &Round, deadline: time::Instant,
    ) -> Option<FakeMatch> {
        let (count, limit, pace) = if feedback.level == Level::Gentle { (12, WORKER_LIMIT / 2, 80) }
            else { (24, WORKER_LIMIT, 40) };
        let seed = u64::from_le_bytes(crypto::random::<8>());
        let mut ports = if sprayer { collision::stratified_grid_ports_with_hint(seed, count, hint) }
            else { collision::opener_local_ports_count(seed, self.path.local.port(), count) }.into_iter().peekable();
        let mut pending = FuturesUnordered::new();
        let mut commands = 0;
        let mut next = time::Instant::now();
        let matched = loop {
            if pending.is_empty() && ports.peek().is_none() { break None; }
            tokio::select! {
                biased;
                found = pending.next(), if !pending.is_empty() => match found {
                    Some(Ok(Ok(Some(found)))) => break Some(found),
                    Some(Ok(Err(error))) => self.trace.error(&error),
                    _ => {},
                },
                _ = self.stop.cancelled() => break None,
                _ = time::sleep_until(deadline) => break None,
                _ = time::sleep_until(next), if pending.len() < limit && ports.peek().is_some() => {
                    let port = ports.next().unwrap();
                    let (local, peer) = if sprayer { (self.path.local, SocketAddrV4::new(*self.target.ip(), port)) }
                        else { (SocketAddrV4::new(*self.path.local.ip(), port), self.target) };
                    let candidate_end = (time::Instant::now() + CANDIDATE_WAIT).min(deadline);
                    next = time::Instant::now() + Duration::from_millis(pace);
                    commands += 1;
                    pending.push(time::timeout_at(candidate_end, self.fake_candidate(engine, side, base, local.into(), peer.into(), path, candidate_end)));
                }
            }
        };
        feedback.registered();
        feedback.reported(commands as u64, u64::from(matched.is_some()));
        self.trace.collision_worker(path.index, path.subround, sprayer, commands);
        matched
    }

    async fn fake_candidate(
        &self, engine: &Arc<Engine>, side: Side<'_>, base: Option<&Arc<Mapping>>, local: SocketAddr,
        peer: SocketAddr, path: CollisionPath, deadline: time::Instant,
    ) -> Result<Option<FakeMatch>> {
        let parent = match side {
            Side::Host(running, _) | Side::Member(running, _) => &running.cancel,
            Side::Guest(..) => &engine.cancel,
        };
        let mapping = match base {
            Some(mapping) => mapping.clone(),
            None => Mapping::bind_direct(engine, local, None, peer, parent)?,
        };
        ensure!(mapping.local == local, "FakeTCP 碰撞源端口已改变");
        let receiver = if side.server() { Some(bind_bridge().await?) } else { None };
        let bridge = receiver.as_ref().map(|socket| -> Result<CollisionBridge> {
            Ok(CollisionBridge { socket: socket.local_addr()?, peers: PeerAddresses::default() })
        }).transpose()?;
        let claim = match side {
            Side::Host(_, listener) => Some(Arc::new(listener.for_socket(bridge.as_ref().unwrap().socket))),
            _ => None,
        };
        let stop = parent.child_token();
        let attachment = mapping.prepare_collision(peer, bridge.as_ref(), path.subround).await?;
        let candidate = Candidate { mapping: mapping.clone(), attachment: attachment.clone(), peer,
            temporary: base.is_none(), stop: stop.clone(), claim: claim.clone(), tracker: engine.tracker.clone() };
        if let (Some(socket), Some(bridge)) = (receiver, bridge) {
            let engine = engine.clone();
            let peers = bridge.peers.clone();
            let listen = stop.clone();
            let collision = claim.clone();
            let id = match side { Side::Member(_, network) => Some(network.id.clone()), _ => None };
            engine.tracker.clone().spawn(async move { serve_fake_candidate(&engine, socket, peers, listen, collision, id.as_deref()).await });
            mapping.start_punch(peer, &[], &attachment).await?;
            if let Some(claim) = claim {
                let until = claim.claimed().await;
                if claim.selected() {
                    candidate.retain(until);
                    return Ok(Some(FakeMatch::Host));
                }
            } else if let Side::Member(running, _) = side {
                if let Some(until) = member_route(running, peer, |source| bridge.peers.lock().unwrap().get(&source) == Some(&peer), deadline).await {
                    candidate.retain(until);
                    return Ok(Some(FakeMatch::Member));
                }
            }
            return Ok(None);
        }
        let mut pipe = mapping.leased_candidate_pipe(peer, attachment, None, &stop).await?;
        match side {
            Side::Guest(state, request) => {
                let ticket = rpc(&mut pipe, &mut request.clone(), self.stop).await?.ticket.context("主机未返回配对票据")?;
                validate_pair_ticket(&ticket, Some(state))?;
                candidate.retain(pipe.cancel.clone());
                Ok(Some(FakeMatch::Guest((pipe, ticket, peer))))
            }
            Side::Member(running, network) => {
                let engine = engine.clone();
                let id = network.id.clone();
                let local = mapping.local;
                engine.tracker.clone().spawn(async move { engine.serve_raw_bridge(pipe, "faketcp".into(), peer, local, Some(id)).await });
                if let Some(until) = member_route(running, peer, |source| source == local, deadline).await {
                    candidate.retain(until);
                    Ok(Some(FakeMatch::Member))
                } else { Ok(None) }
            }
            Side::Host(..) => unreachable!(),
        }
    }
}
