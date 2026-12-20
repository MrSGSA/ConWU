use super::*;
use crate::{
    assistance::raw_collision::{self, Channel, Completion, MemberChannel, OpeningRole, Plan, Reason, Settlement},
    collision_feedback::{Backoff, Level, Round, budget},
    runtime::pair_delivery::CollisionPath,
};
use conwu_core::{crypto, nat_tcp_punch::handover::bound_socket_on};
use futures_util::{StreamExt, stream::FuturesUnordered};
use serde_json::json;
use std::{collections::{BTreeMap, HashSet}, io};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpSocket;
#[cfg(test)]
use tokio::net::TcpListener;

pub(super) type StreamMatch = (TcpStream, Option<CollisionPath>);

// The opener keeps one live socket per port. Sprayer sockets may share their
// source tuple's address and port across destinations, with a separate ceiling.
const SPRAY_PENDING_LIMIT: usize = 96;
const GENTLE_SPRAY_PENDING_LIMIT: usize = 72;
const CONNECT_WAIT: Duration = Duration::from_millis(1900);
const BIND_ATTEMPTS: usize = 4;
const SELECTED: u8 = 1;

#[derive(Clone, Copy)]
struct BatchSize {
    open: usize,
    spray: usize,
    pacing: Duration,
    spray_pending: usize,
}

impl BatchSize {
    fn new(level: Level) -> Self {
        let (open, spray, pacing) = budget(level, true, false);
        let spray_pending = if level == Level::Gentle { GENTLE_SPRAY_PENDING_LIMIT } else { SPRAY_PENDING_LIMIT };
        Self { open, spray, pacing, spray_pending }
    }
}

#[derive(Default)]
struct KernelCounts {
    commands: usize,
    response: usize,
    timeout: usize,
    cancelled: usize,
    pending_peak: usize,
    reused_opener_ports: usize,
    bind_conflicts_recovered: usize,
    bind_exhausted: usize,
    errors: BTreeMap<(&'static str, Option<i32>, String), usize>,
    deadlines: BTreeMap<&'static str, usize>,
    addr_in_use: usize,
    no_buffers: usize,
    resets: usize,
}

impl KernelCounts {
    fn deadline(&mut self, stage: &'static str) {
        self.timeout += 1;
        *self.deadlines.entry(stage).or_default() += 1;
    }

    fn error(&mut self, stage: &'static str, error: &io::Error) {
        let kind = error.kind();
        let code = error.raw_os_error();
        self.addr_in_use += usize::from(matches!(stage, "bind" | "connect") && kind == io::ErrorKind::AddrInUse);
        self.resets += usize::from(kind == io::ErrorKind::ConnectionReset);
        self.no_buffers += usize::from(socket_pressure(code));
        self.os_error(stage, error);
    }

    fn os_error(&mut self, stage: &'static str, error: &io::Error) {
        *self.errors.entry((stage, error.raw_os_error(), format!("{:?}", error.kind()))).or_default() += 1;
    }

    fn pressure(&self) -> Option<&'static str> {
        if self.no_buffers > 0 {
            Some("socket_resource_pressure")
        } else if self.addr_in_use >= 4 {
            Some("address_in_use")
        } else if self.resets >= 8 && self.resets * 4 >= self.commands {
            Some("dense_connection_resets")
        } else {
            None
        }
    }

    fn summary(&self, path: CollisionPath, sprayer: bool, level: Level, elapsed: Duration, end: &'static str) -> Value {
        let errors: Vec<_> = self.errors.iter().map(|((stage, code, kind), count)| {
            json!({"stage":stage, "errno":code, "error_kind":kind, "count":count})
        }).collect();
        json!({
            "basis":"kernel_connect_submission","index":path.index + 1,"collision":path.subround,
            "role":if sprayer { "sprayer" } else { "opener" },
            "commands":self.commands,"response":self.response,"cancelled":self.cancelled,
            "timeout":self.timeout,"elapsed_ms":elapsed.as_millis(),"end_reason":end,"pending_peak":self.pending_peak,
            "opener_ports_reused":self.reused_opener_ports,"os_errors":errors,"local_deadlines":self.deadlines,
            "bind_conflicts_recovered":self.bind_conflicts_recovered,"bind_exhausted":self.bind_exhausted,
            "socket_backoff":level,"pressure_signal":self.pressure(),
        })
    }
}

fn socket_pressure(code: Option<i32>) -> bool {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Networking::WinSock::{WSAEMFILE, WSAENOBUFS};
        matches!(code, Some(WSAENOBUFS | WSAEMFILE))
    }
    #[cfg(unix)]
    {
        matches!(code, Some(libc::ENOBUFS | libc::ENOMEM | libc::EMFILE | libc::ENFILE))
    }
}

enum Failure {
    Socket(&'static str, io::Error),
    Deadline(&'static str),
}

fn bind_collision_socket(
    source: SocketAddrV4,
    preferred: &mut impl Iterator<Item = (u16, bool)>,
    mut used_opener_ports: Option<&mut HashSet<u16>>,
    counts: &mut KernelCounts,
    mut bind: impl FnMut(SocketAddrV4) -> io::Result<TcpSocket>,
) -> Option<(TcpSocket, u16)> {
    let mut conflicts = 0;
    for attempt in 1..=BIND_ATTEMPTS {
        // Spraying uses the source tuple advertised through STUN. The peer
        // targets the opener's public IP across many ports.
        let (port, reused) = match used_opener_ports.as_deref_mut() {
            Some(used) => preferred.find(|(port, _)| used.insert(*port)).unwrap_or((0, false)),
            None => (source.port(), false),
        };
        let address = SocketAddrV4::new(*source.ip(), port);
        match bind(address).and_then(|socket| socket.local_addr().map(|local| (socket, local.port()))) {
            Ok((socket, bound_port)) => {
                if port == 0 && let Some(used) = used_opener_ports.as_deref_mut() && !used.insert(bound_port) {
                    continue;
                }
                counts.bind_conflicts_recovered += conflicts;
                counts.reused_opener_ports += usize::from(reused);
                return Some((socket, bound_port));
            }
            Err(error) if attempt < BIND_ATTEMPTS
                && matches!(error.kind(), io::ErrorKind::PermissionDenied | io::ErrorKind::AddrInUse) => {
                counts.os_error("bind", &error);
                conflicts += 1;
            }
            Err(error) => {
                counts.error("bind", &error);
                break;
            }
        }
    }
    counts.bind_exhausted += 1;
    None
}

async fn open_candidate(
    socket: TcpSocket, peer: SocketAddrV4, sprayer: bool,
    path: CollisionPath, connect_end: time::Instant, end: time::Instant,
) -> std::result::Result<TcpStream, Failure> {
    let stream = time::timeout_at(connect_end, socket.connect(peer.into())).await
        .map_err(|_| Failure::Deadline("connect"))?
        .map_err(|error| Failure::Socket("connect", error))?;
    time::timeout_at(end.min(time::Instant::now() + CONNECT_WAIT), prove_stream(stream, path, sprayer)).await
        .map_err(|_| Failure::Deadline("proof"))?
        .map_err(|error| Failure::Socket("proof", error))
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

async fn nominate(mut stream: TcpStream, deadline: time::Instant) -> std::result::Result<TcpStream, Failure> {
    let accepted = async {
        stream.write_u8(SELECTED).await?;
        if stream.read_u8().await? != SELECTED {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "collision selection not acknowledged"));
        }
        Ok(())
    };
    time::timeout_at(deadline.min(time::Instant::now() + CONNECT_WAIT), accepted).await
        .map_err(|_| Failure::Deadline("nominate"))?
        .map_err(|error| Failure::Socket("nominate", error))?;
    Ok(stream)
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
        let stream = self.run_stream_collision((Channel::Room(state), slot), &plan, peer_hint.as_ref(), backoff, deadline, None).await?;
        Ok(stream.map(|(stream, path)| (stream, Some(path))))
    }

    pub(super) async fn collide_stream_member(
        &self, entry: &CachedEgress, network: &crate::model::Network, running: &Running,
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
        let stream = self.run_stream_collision((Channel::Member(channel), profile.member.slot), &plan,
            hint.as_ref(), &running.collision_backoff, deadline, Some(running)).await?;
        Ok(stream.map(|(stream, _)| stream))
    }

    async fn run_stream_collision(
        &self, (channel, slot): (Channel<'_>, u8), plan: &Plan, hint: Option<&PortHint>,
        backoff: &Arc<Backoff>, deadline: time::Instant, running: Option<&Running>,
    ) -> Result<Option<(TcpStream, CollisionPath)>> {
        let feedback = backoff.begin();
        let mut index = 0;
        let mut host_opens = false;
        let mut previous_no_reply = false;
        let mut opener_ports = Vec::new();
        let exercise = async {
            while let Some(roles) = plan.round(index, host_opens) {
                let sprayer = roles.sprayer == slot;
                let subround = async {
                    self.trace.stage("collision_wait_peer");
                    // The scheduled instant starts both native batches. Each
                    // connect uses the same default-TTL socket until it finishes.
                    let role = Some(OpeningRole::new(sprayer, false));
                    let start = self.client.wait_collision_with_opening(channel, self.round, index, role,
                        |timing| self.trace.collision_timing(timing)).await?;
                    let flight = crate::runtime::mobility::CollisionFlight::begin(running, self.prewarm_after, start.id)?;
                    let path = CollisionPath { round: self.round, subround: start.id, index };
                    self.trace.stage(if index == 0 { "collision_subround_1" } else { "collision_subround_2" });
                    let hairpin_tail = index > 0 && self.path.mapped.ip() == self.target.ip() && previous_no_reply;
                    let window = if hairpin_tail { Duration::from_secs(5) } else { raw_collision::WINDOW };
                    let level = feedback.native_level();
                    self.trace.collision_backoff(level);
                    let end = (start.at + window).min(deadline);
                    let (stream, counts) = self.stream_batch(path, sprayer, hint, (&feedback, level), end, &mut opener_ports).await;
                    let pressured = counts.pressure().is_some();
                    if pressured { opener_ports.clear(); }
                    previous_no_reply = counts.commands > 0 && counts.response == 0 && !pressured;
                    feedback.native_result(counts.response, pressured);
                    if hairpin_tail && previous_no_reply { self.trace.stage("hairpin_unsupported_suspected"); }
                    if stream.is_some() { flight.handoff(); }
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
        &self, path: CollisionPath, sprayer: bool, hint: Option<&PortHint>, (feedback, level): (&Round, Level), deadline: time::Instant, openers: &mut Vec<u16>,
    ) -> (Option<TcpStream>, KernelCounts) {
        let began = time::Instant::now();
        let size = BatchSize::new(level);
        self.trace.collision_budget(path.index, (size.open, size.spray, size.pacing));
        let mut counts = KernelCounts::default();
        let interface = match discovery::source_interface((*self.path.local.ip()).into()) {
            Ok(interface) => interface,
            Err(error) => {
                self.trace.error(&error);
                self.trace.socket_collision_worker(counts.summary(
                    path, sprayer, level, began.elapsed(), "source_interface_unavailable",
                ));
                return (None, counts);
            }
        };
        // Rebind only ports that were successfully opened. Keep each new socket
        // bound through connect so another socket cannot take its dynamic port.
        let mut preferred = std::mem::take(openers).into_iter().map(|port| (port, true))
            .chain(self.local_port_range.into_iter().flat_map(|range| range.ports(0)).map(|port| (port, false)));
        let mut used = HashSet::from([self.path.local.port()]);
        let mut destinations = if sprayer { feedback.spray_ports(path.round, path.index, size.spray, hint) } else { Default::default() }.into_iter();
        let (quota, limit) = if sprayer { (destinations.len(), size.spray_pending) } else { (size.open, size.open) };
        let mut pending = FuturesUnordered::new();
        let mut next = time::Instant::now();
        let mut warned_range_exhausted = false;
        let (winner, end) = loop {
            let launch = counts.commands < quota && counts.pressure().is_none();
            if pending.is_empty() && !launch {
                break (None, if counts.pressure().is_some() { "socket_pressure" } else { "out_of_candidates" });
            }
            tokio::select! {
                biased;
                _ = self.stop.cancelled() => break (None, "cancelled"),
                _ = time::sleep_until(deadline) => break (None, "subround_deadline"),
                result = pending.next(), if !pending.is_empty() => {
                    let failure = match result.expect("pending is not empty") {
                        Ok(stream) => {
                            counts.response += 1;
                            if !sprayer { break (Some(stream), "winner"); }
                            match nominate(stream, deadline).await {
                                Ok(stream) => break (Some(stream), "winner"),
                                Err(error) => error,
                            }
                        }
                        Err(error) => error,
                    };
                    match failure {
                        Failure::Socket(stage, error) => counts.error(stage, &error),
                        Failure::Deadline(stage) => counts.deadline(stage),
                    }
                }
                _ = time::sleep_until(next), if launch && pending.len() < limit => {
                    let allocation = (!sprayer).then_some(&mut used);
                    let bound = bind_collision_socket(self.path.local, &mut preferred, allocation, &mut counts,
                        |address| bound_socket_on(address.into(), sprayer, interface));
                    let launched = time::Instant::now();
                    next = launched + size.pacing;
                    let Some((socket, port)) = bound else { continue; };
                    let peer = if sprayer {
                        SocketAddrV4::new(*self.target.ip(), destinations.next().expect("spray destination quota"))
                    } else {
                        if !warned_range_exhausted && self.local_port_range.is_some_and(|range| !range.contains(port)) {
                            warned_range_exhausted = true;
                            tracing::warn!(purpose = "tcp_collision", "本地端口区间用尽，使用系统动态端口");
                        }
                        openers.push(port);
                        self.target
                    };
                    counts.commands += 1;
                    let connect_end = if sprayer { (launched + CONNECT_WAIT).min(deadline) } else { deadline };
                    pending.push(open_candidate(socket, peer, sprayer, path, connect_end, deadline));
                    counts.pending_peak = counts.pending_peak.max(pending.len());
                }
            }
        };
        counts.cancelled = pending.len();
        self.trace.socket_collision_worker(counts.summary(path, sprayer, level, began.elapsed(), end));
        (winner, counts)
    }
}

#[tokio::test]
async fn denied_and_busy_opener_ports_are_replaced_without_losing_slots() -> Result<()> {
    let source = "127.0.0.1:25000".parse::<SocketAddrV4>()?;
    let denied = 25001;
    let busy = 25002;
    let mut preferred = [(denied, true), (busy, true)].into_iter();
    let mut used = HashSet::from([source.port()]);
    let mut counts = KernelCounts::default();
    let quota = BatchSize::new(Level::Normal).open;
    let mut sockets = Vec::new();

    for _ in 0..quota {
        let bound = bind_collision_socket(source, &mut preferred, Some(&mut used), &mut counts, |address| {
            let kind = match address.port() {
                port if port == denied => io::ErrorKind::PermissionDenied,
                port if port == busy => io::ErrorKind::AddrInUse,
                _ => return bound_socket_on(address.into(), false, None),
            };
            #[cfg(windows)]
            {
                use windows_sys::Win32::Networking::WinSock::{WSAEACCES, WSAEADDRINUSE};
                Err(io::Error::from_raw_os_error(if kind == io::ErrorKind::PermissionDenied { WSAEACCES }
                    else { WSAEADDRINUSE }))
            }
            #[cfg(not(windows))]
            Err(kind.into())
        });
        let (socket, port) = bound.context("every opener slot must get a bound socket")?;
        assert!(![source.port(), denied, busy].contains(&port));
        sockets.push(socket);
    }

    assert_eq!(sockets.len(), 128);
    assert_eq!(used.len(), quota + 3);
    assert_eq!(counts.bind_conflicts_recovered, 2);
    assert_eq!(counts.bind_exhausted, 0);
    assert_eq!(counts.reused_opener_ports, 0);
    assert_eq!(counts.pressure(), None);
    Ok(())
}

#[tokio::test]
async fn sprayer_retries_its_advertised_port_before_exhausting_the_bind() -> Result<()> {
    let socket = bound_socket_on("127.0.0.1:0".parse()?, true, None)?;
    let SocketAddr::V4(source) = socket.local_addr()? else { unreachable!() };
    let mut preferred = std::iter::empty();
    let mut counts = KernelCounts::default();
    let mut attempts = 0;
    let mut bind = |address: SocketAddrV4| {
        assert_eq!(address, source);
        attempts += 1;
        if attempts < 3 { return Err(io::ErrorKind::AddrInUse.into()); }
        bound_socket_on(address.into(), true, None)
    };
    for _ in 0..BatchSize::new(Level::Normal).spray {
        let (_, port) = bind_collision_socket(source, &mut preferred, None, &mut counts, &mut bind)
            .context("each spray destination must get a socket on the STUN port")?;
        assert_eq!(port, source.port());
    }
    let exhausted = bind_collision_socket(
        source, &mut preferred, None, &mut counts,
        |address| {
            assert_eq!(address, source);
            Err(io::ErrorKind::PermissionDenied.into())
        },
    );
    assert!(exhausted.is_none());
    assert_eq!(counts.bind_conflicts_recovered, 2);
    assert_eq!(counts.bind_exhausted, 1);
    Ok(())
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
        let SocketAddr::V4(address) = address else { unreachable!() };
        let end = time::Instant::now() + Duration::from_secs(1);
        let socket = bound_socket_on("127.0.0.1:0".parse()?, true, None)?;
        let stream = open_candidate(socket, address, true, path, end, end).await
            .map_err(|_| anyhow::anyhow!("candidate did not authenticate"))?;
        let default = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
        assert_eq!(stream.ttl()?, default.ttl_v4()?);
        let mut stream = nominate(stream, time::Instant::now() + Duration::from_secs(1)).await
            .map_err(|_| anyhow::anyhow!("socket not selected"))?;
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

#[test]
fn native_collision_budget_and_feedback_distinguish_misses_from_pressure() {
    let backoff = Arc::new(Backoff::default());
    let normal = BatchSize::new(Level::Normal);
    assert_eq!((normal.open, normal.spray, normal.pacing.as_millis()), (128, 192, 12));
    let gentle = BatchSize::new(Level::Gentle);
    assert_eq!((gentle.open, gentle.spray, gentle.pacing.as_millis()), (96, 192, 18));
    assert!(gentle.open * gentle.spray >= normal.open * normal.spray / 2);
    assert!(gentle.spray_pending < normal.spray_pending);

    for _ in 0..3 {
        let round = backoff.begin();
        let mut misses = KernelCounts { commands: 192, ..Default::default() };
        for _ in 0..80 {
            misses.deadline("connect");
            misses.error("connect", &io::Error::from(io::ErrorKind::ConnectionRefused));
        }
        assert_eq!(misses.pressure(), None);
        round.native_result(misses.response, misses.pressure().is_some());
        assert_eq!(backoff.begin().native_level(), Level::Normal);
    }

    let round = backoff.begin();
    let mut busy = KernelCounts::default();
    for _ in 0..3 {
        busy.error("bind", &io::Error::from(io::ErrorKind::AddrInUse));
    }
    assert_eq!(busy.pressure(), None);
    busy.error("bind", &io::Error::from(io::ErrorKind::AddrInUse));
    assert_eq!(busy.pressure(), Some("address_in_use"));
    round.native_result(busy.response, busy.pressure().is_some());
    assert_eq!(backoff.begin().native_level(), Level::Gentle);
    backoff.begin().native_result(1, false);
    round.native_result(0, true);
    assert_eq!(backoff.begin().native_level(), Level::Normal);
}

#[test]
fn native_collision_reports_socket_errors_and_local_deadlines_independently() {
    let mut counts = KernelCounts { commands: 32, ..Default::default() };
    for _ in 0..8 {
        counts.error("connect", &io::Error::from(io::ErrorKind::ConnectionReset));
    }
    assert_eq!(counts.pressure(), Some("dense_connection_resets"));
    counts.commands = 100;
    assert_eq!(counts.pressure(), None);
    counts.deadline("proof");
    #[cfg(windows)]
    let no_buffers = windows_sys::Win32::Networking::WinSock::WSAENOBUFS;
    #[cfg(unix)]
    let no_buffers = libc::ENOBUFS;
    counts.error("bind", &io::Error::from_raw_os_error(no_buffers));
    let path = CollisionPath { round: Uuid::new_v4(), subround: Uuid::new_v4(), index: 1 };
    let observed = counts.summary(path, true, Level::Normal, Duration::from_millis(13), "exhausted");
    assert_eq!(observed["os_errors"][0]["errno"], no_buffers);
    assert_eq!(observed["os_errors"][1]["error_kind"], "ConnectionReset");
    assert_eq!(observed["os_errors"][1]["count"], 8);
    assert_eq!(observed["local_deadlines"]["proof"], 1);
    assert_eq!(observed["elapsed_ms"], 13);
    assert_eq!(observed["pressure_signal"], "socket_resource_pressure");
}

#[tokio::test]
async fn native_sprayer_reuses_the_source_port_across_two_live_destinations() -> Result<()> {
    let a = TcpListener::bind("127.0.0.1:0").await?;
    let b = TcpListener::bind("127.0.0.1:0").await?;
    let first = bound_socket_on("127.0.0.1:0".parse()?, true, None)?;
    let local = first.local_addr()?;
    let second = bound_socket_on(local, true, None)?;
    let (left, right, (_, from_a), (_, from_b)) = tokio::try_join!(
        first.connect(a.local_addr()?), second.connect(b.local_addr()?), a.accept(), b.accept(),
    )?;
    assert_eq!(left.local_addr()?, local);
    assert_eq!(right.local_addr()?, local);
    assert_eq!(from_a, from_b);
    Ok(())
}

#[cfg(test)]
async fn nominated_pair(path: CollisionPath) -> Result<(TcpStream, TcpStream)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let SocketAddr::V4(address) = listener.local_addr()? else { unreachable!() };
    let end = time::Instant::now() + Duration::from_secs(3);
    let server = async {
        let (stream, _) = listener.accept().await?;
        Ok::<_, anyhow::Error>(prove_stream(stream, path, false).await?)
    };
    let client = async {
        let socket = bound_socket_on("127.0.0.1:0".parse()?, true, None)?;
        let stream = open_candidate(socket, address, true, path, end, end).await
            .map_err(|_| anyhow::anyhow!("candidate did not authenticate"))?;
        nominate(stream, end).await.map_err(|_| anyhow::anyhow!("candidate was not selected"))
    };
    time::timeout_at(end, async { tokio::try_join!(server, client) }).await?
}

#[cfg(test)]
async fn expect_split_link_and_payload(a: &Running, b: &Running) -> Result<()> {
    time::timeout(Duration::from_secs(5), async {
        loop {
            if [a, b].iter().all(|running| {
                let metrics = running.metrics.read().unwrap();
                metrics.connected && metrics.stream_flows["negotiated"] == true
            }) {
                break;
            }
            time::sleep(Duration::from_millis(20)).await;
        }
    }).await.context("TCP 流分离未完成协商")?;
    let ip = |running: &Running| running.config.read().unwrap().profile.as_ref().unwrap().local_ip();
    let (a_ip, b_ip) = (ip(a)?, ip(b)?);
    let inbound = crate::tests::packet(b_ip, a_ip, 93);
    let outbound = crate::tests::packet(a_ip, b_ip, 92);
    let (a_memory, b_memory) = (a.memory.as_ref().unwrap(), b.memory.as_ref().unwrap());
    a_memory.inject(outbound.clone())?;
    b_memory.inject(inbound.clone())?;
    time::timeout(Duration::from_secs(3), async {
        while [a, b].iter().any(|running| running.metrics.read().unwrap().received == 0) {
            time::sleep(Duration::from_millis(20)).await;
        }
    }).await?;
    assert_eq!(a_memory.drain(), [inbound]);
    assert_eq!(b_memory.drain(), [outbound]);
    Ok(())
}

#[tokio::test]
async fn split_tcp_collision_carries_approval_and_authenticates_after_cold_stop() -> Result<()> {
    use crate::{backend::App, runtime::{CollisionListener, Event, GuestAttempt, GuestPair, pair_delivery::PairRoom}, store::Store};
    use conwu_core::{code::DirectCode, pairing::{Host, KeyExchange, Request}};

    let host = crate::tests::app().await?;
    let guest_root = host.store.root.join("collision-guest");
    let (guest, mut events) = App::open(Arc::new(Store::open(&guest_root)?), guest_root.join("components"), true)?;
    let owner = Profile::create("tcp")?;
    let running = super::tests::install_peer_with_listener(&host, owner, true, "tcp").await?;
    let host_id = running.config.read().unwrap().id.clone();
    Arc::make_mut(&mut running.config.write().unwrap()).settings.stream_flow_lanes = true;

    let result = time::timeout(Duration::from_secs(17), async {
        let path = CollisionPath { round: Uuid::new_v4(), subround: Uuid::new_v4(), index: 1 };
        let (left, right) = nominated_pair(path).await?;
        let endpoint = left.local_addr()?;
        let room = Host::new("主机", None)?;
        let target = DirectCode { endpoint, mode:"tcp".into(), room:room.ticket.code.clone(), punch:true, coordinator:true };
        host.engine.rooms.lock().unwrap().insert(host_id.clone(), PairRoom::new(room, String::new()));
        let receiver = Arc::new(CollisionListener::new(&host_id, path));
        let remote = left.peer_addr()?;
        let pipe = transport::socket_pipe(left, &running.cancel)?;
        host.engine.tracker.spawn(host.engine.clone().serve_collision(pipe, "tcp".into(), remote, receiver));

        let guest_id = conwu_core::id();
        let guest_private = guest.db.read().unwrap().node_private.clone();
        let key = KeyExchange::new(Some(&guest_private))?;
        let stop = CancellationToken::new();
        let finished = CancellationToken::new();
        guest.engine.guests.lock().unwrap().insert(guest_id.clone(), GuestAttempt {
            stop:stop.clone(), finished:finished.clone(), disable_collision:false,
            local_port_range:None, collision_backoff:Arc::default(),
        });
        let mut pipe = transport::socket_pipe(right, &guest.engine.cancel)?;
        let mut request = Request { method:"join".into(), code:target.room.clone(), commitment:key.commitment.clone(),
            name:"加入端".into(), identity:key.identity.clone(), network_settings_version:1, ..Default::default() };
        let ticket = crate::runtime::rpc(&mut pipe, &mut request, &stop).await?.ticket.context("缺少碰撞首配票据")?;

        let approve = async {
            let verification = loop {
                if let Ok(value) = host.engine.rooms.lock().unwrap()[&host_id].host.sas() { break value; }
                time::sleep(Duration::from_millis(20)).await;
            };
            let mut config = running.config.read().unwrap().as_ref().clone();
            let owner = config.profile.as_mut().unwrap();
            let approved = config.settings.approved(owner, &config.name, &[]);
            host.engine.rooms.lock().unwrap().get_mut(&host_id).unwrap().host.approve(owner, &verification, &[], Some(approved))?;
            host.engine.install(config).await
        };
        let install = async {
            while let Some(event) = events.recv().await {
                let Event::Joined(joined) = event else { continue };
                let crate::runtime::JoinedNetwork { id, profile, mut settings, installed, reply, .. } = *joined;
                assert_eq!(id, guest_id);
                assert!(settings.stream_flow_lanes);
                settings.listen_port = crate::raw::free_tcp()?;
                settings.source_port = crate::raw::free_tcp_excluding(&[settings.listen_port])?;
                let mut config = running.config.read().unwrap().as_ref().clone();
                config.id = id.clone();
                config.created_here = false;
                config.profile = Some(profile);
                config.settings = settings;
                guest.engine.install(config).await?;
                installed.context("加入端必须复用碰撞连接")?.send(()).ok().context("加入端已放弃交接")?;
                reply.send(Ok(())).ok().context("加入端已结束批准流程")?;
                return guest.engine.current(&id).context("加入端运行实例缺失");
            }
            anyhow::bail!("加入端未收到批准配置")
        };
        let finish = async {
            let _finished = finished.drop_guard();
            guest.engine.finish_guest_pair(GuestPair {
                id:&guest_id, target:&target, key:&key, node_private:&guest_private, rejoin_digest:None,
                coordinated:true, collision:Some(path), stream_peer:Some(endpoint), observation:None, stop:&stop,
            }, pipe, ticket).await
        };
        let (_, joined, ()) = tokio::try_join!(approve, install, finish)?;
        expect_split_link_and_payload(&running, &joined).await?;
        assert!(host.engine.rooms.lock().unwrap()[&host_id].host.delivered);
        guest.engine.cancel_guest(&guest_id);

        let a_config = running.config.read().unwrap().as_ref().clone();
        let b_config = joined.config.read().unwrap().as_ref().clone();
        tokio::try_join!(host.engine.remove(&host_id), guest.engine.remove(&guest_id))?;
        assert!(running.cancel.is_cancelled() && joined.cancel.is_cancelled());
        tokio::try_join!(host.engine.install(a_config), guest.engine.install(b_config))?;
        let a = host.engine.current(&host_id).context("主机冷启动失败")?;
        let b = guest.engine.current(&guest_id).context("加入端冷启动失败")?;
        assert_ne!(a.boot, running.boot);
        assert_ne!(b.boot, joined.boot);
        let configure = |running: &Running| {
            let mut config = running.config.write().unwrap();
            Arc::make_mut(&mut config).settings.discovery_mode = "coordinator".into();
            config.clone()
        };
        let (a_config, b_config) = (configure(&a), configure(&b));
        let a_peer = remote_member(a_config.profile.as_ref().unwrap()).unwrap();
        let b_peer = remote_member(b_config.profile.as_ref().unwrap()).unwrap();
        let (left, right) = nominated_pair(CollisionPath { round:Uuid::new_v4(), subround:Uuid::new_v4(), index:0 }).await?;
        tokio::try_join!(
            host.engine.serve_predicted_socket(&a, &a_config, &a_peer, left, None),
            guest.engine.serve_predicted_socket(&b, &b_config, &b_peer, right, None),
        )?;
        expect_split_link_and_payload(&a, &b).await
    }).await;
    tokio::try_join!(host.engine.shutdown(), guest.engine.shutdown())?;
    result?
}
