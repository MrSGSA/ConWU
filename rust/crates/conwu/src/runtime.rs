use crate::{
    adapter::{self, Adapter, Memory},
    assistance::{PAIRING_RETRIES, retry_pair_step, transient_signal},
    discovery::{self, direct_paths::DirectPaths},
    model::{Entry, Network, Settings},
    pkarr,
    transport::{self, Pipe, TlsIdentity},
};
use anyhow::{Context, Result, ensure};
use conwu_core::{
    code::{DirectCode, legacy_raw_prediction, raw_tcp_mode, stream_mode},
    crypto as c,
    identity::{self, Member, Profile},
    link::{self, Link},
    pairing::{self, Host, KeyExchange, Reply, Request},
    unix_seconds,
};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashMap},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::PathBuf,
    sync::{Arc, Mutex, RwLock},
    time::{Duration, Instant},
};
use tokio::sync::{Semaphore, mpsc, oneshot};
use tokio_util::{sync::{CancellationToken, DropGuard}, task::TaskTracker};

mod candidates;
mod ct_mesh;
mod tcp_prediction;
mod reconnect;
mod direct_paths;
mod link_monitor;
mod mobility;
pub(crate) mod pair_delivery;

use pair_delivery::{CollisionListener, CollisionPath, PairRoom, PendingDelivery, RpcLog, reply_status};
use candidates::CandidateAttempts;
use reconnect::RoundOutcome;

const FIRST_CONTACT_TCP_WINDOW: Duration = Duration::from_secs(6);
const RAW_CANDIDATE_CONCURRENCY: usize = 8;
const RAW_CANDIDATE_INTERVAL: Duration = Duration::from_millis(60);
const RAW_CANDIDATE_WAIT: Duration = crate::assistance::RAW_CANDIDATE_WAIT;
const RAW_CANDIDATE_HELPER_WAIT: Duration = Duration::from_secs(3);
const RAW_CANDIDATE_RPC_WAIT: Duration = Duration::from_millis(470);
const MIMIC_CANDIDATE_WINDOW: Duration = crate::assistance::MIMIC_OFFER_WINDOW;

const PAIR_RPC_WAIT: Duration = Duration::from_secs(3);
const PAIR_RPC_ATTEMPTS: u8 = 3;
const RAW_APPROVAL_RPC_ATTEMPTS: u8 = 5;
const COLLISION_RPC_WAIT: Duration = Duration::from_millis(900);
const COLLISION_RPC_ATTEMPTS: u8 = 35;
const COLLISION_APPROVAL_POLL: Duration = Duration::from_millis(750);
const PAIR_DELIVERY_IDLE: Duration = Duration::from_secs(40);

fn raw_candidate_attempts<C, T, F>(targets: impl futures_util::Stream<Item = C>, run: impl Fn(usize, C) -> F)
    -> impl futures_util::Stream<Item = T>
where F: std::future::Future<Output = T>,
{
    use futures_util::StreamExt;
    let schedule = Arc::new(tokio::sync::Mutex::new(tokio::time::Instant::now()));
    targets.enumerate().map(move |(index, target)| {
        let run = run(index, target);
        let schedule = schedule.clone();
        async move {
            let mut next = schedule.lock().await;
            tokio::time::sleep_until(*next).await;
            *next = tokio::time::Instant::now() + RAW_CANDIDATE_INTERVAL;
            drop(next);
            run.await
        }
    }).buffer_unordered(RAW_CANDIDATE_CONCURRENCY)
}

#[cfg(test)]
#[tokio::test]
async fn transient_read_and_pause_keep_the_same_adapter_until_cold_stop() -> Result<()> {
    use std::sync::atomic::Ordering;

    let app = crate::tests::app().await?;
    let mut owner = Profile::create("tcp")?;
    owner.issue(None)?;
    let running =
        tcp_prediction::tests::install_peer_with_listener(&app, owner, true, "tcp").await?;
    let memory = running.memory.as_ref().unwrap();
    let held = running.adapter.read().unwrap().clone().unwrap();
    let mut config = running.config.read().unwrap().as_ref().clone();
    let start = Instant::now();
    memory.fail_next_read.store(true, Ordering::Release);
    tokio::time::timeout(Duration::from_secs(3), async {
        while memory.fail_next_read.load(Ordering::Acquire) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await?;
    // A local invalid packet is counted on the first successful read.
    // It is never eligible for transmission to a real endpoint.
    let before = running.metrics.read().unwrap().dropped;
    memory.inject(vec![0])?;
    for paused in [true, false, true, false] {
        config.paused = paused;
        app.engine.install(config.clone()).await?;
        assert!(!running.cancel.is_cancelled());
        assert!(Arc::ptr_eq(
            &running,
            &app.engine.current(&config.id).unwrap()
        ));
        assert!(Arc::ptr_eq(
            &held,
            running.adapter.read().unwrap().as_ref().unwrap()
        ));
    }
    tokio::time::timeout(Duration::from_secs(5), async {
        while running.metrics.read().unwrap().dropped == before {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await?;
    assert!(start.elapsed() >= Duration::from_secs(1));
    assert_ne!(
        running.metrics.read().unwrap().error,
        "simulated network interface transition"
    );
    app.engine.remove(&config.id).await?;
    assert!(running.adapter.read().unwrap().is_none());
    app.engine.shutdown().await
}

#[cfg(test)]
#[tokio::test]
async fn raw_candidates_are_staggered_and_hold_at_most_eight_slots() -> Result<()> {
    use futures_util::StreamExt;

    let (started, mut starts) = mpsc::unbounded_channel();
    let permits = Arc::new(Semaphore::new(0));
    let gates = permits.clone();
    let candidates = (43000..43010).map(|port| SocketAddr::from(([127, 0, 0, 1], port)));
    let task = tokio::spawn(async move {
        raw_candidate_attempts(futures_util::stream::iter(candidates), |index, target| {
            let started = started.clone();
            let gates = gates.clone();
            async move {
                let _ = started.send((index, target.port(), tokio::time::Instant::now()));
                gates.acquire().await.unwrap().forget();
            }
        }).collect::<Vec<_>>().await
    });
    let mut previous = None;
    for index in 0..RAW_CANDIDATE_CONCURRENCY {
        let (actual, port, instant) = tokio::time::timeout(Duration::from_secs(2), starts.recv()).await?
            .context("候选未启动")?;
        assert_eq!((actual, port), (index, 43000 + index as u16));
        if let Some(previous) = previous { assert!(instant - previous >= RAW_CANDIDATE_INTERVAL); }
        previous = Some(instant);
    }
    assert!(tokio::time::timeout(Duration::from_millis(150), starts.recv()).await.is_err());
    permits.add_permits(10);
    let first = tokio::time::timeout(Duration::from_secs(2), starts.recv()).await?.unwrap();
    let second = tokio::time::timeout(Duration::from_secs(2), starts.recv()).await?.unwrap();
    assert_eq!((first.0, second.0), (8, 9));
    assert!(second.2 - first.2 >= RAW_CANDIDATE_INTERVAL);
    assert_eq!(task.await?.len(), 10);
    Ok(())
}

#[cfg(test)]
#[tokio::test]
async fn interrupted_mimic_stop_waits_for_the_same_helper_on_retry() -> Result<()> {
    let app = crate::tests::app().await?;
    let key = ("mimic".to_owned(), 44680);
    let cancel = CancellationToken::new();
    let finished = CancellationToken::new();
    app.engine.listeners.lock().unwrap().insert(key.clone(), Listener {
        cancel: cancel.clone(), finished: finished.clone(),
        policy: ListenerPolicy { stun: vec![], autonomous: true },

        ipv6: None,
        ipv4_finished: finished.clone(),
        gateway: None,
    });
    let mut first = Box::pin(app.engine.release_unused_listener(&key));
    assert!(futures_util::poll!(&mut first).is_pending() && cancel.is_cancelled());
    drop(first);
    let mut retry = Box::pin(app.engine.release_unused_listener(&key));
    assert!(futures_util::poll!(&mut retry).is_pending());
    assert!(app.engine.listeners.lock().unwrap().contains_key(&key));
    finished.cancel();
    retry.await?;
    assert!(!app.engine.listeners.lock().unwrap().contains_key(&key));
    app.engine.shutdown().await
}

fn coordinated_first_contact(state: &Value) -> Duration {
    if state["ProbePlan"].is_null() { FIRST_CONTACT_TCP_WINDOW } else { crate::assistance::COORDINATED_FIRST_CONTACT }
}

fn changed_host_port(
    registered: Option<SocketAddr>, observed: Option<SocketAddr>, reported: Option<SocketAddr>, changes: &mut u8,
) -> Result<Option<SocketAddr>> {
    let Some(mapped) = observed.filter(|mapped| Some(*mapped) != registered) else { return Ok(None); };
    ensure!(registered.is_none_or(|old| old.ip() == mapped.ip()), "public_ip_changed");
    if reported != Some(mapped) {
        ensure!(*changes < 2, "confirmed_endpoint_change_limit");
        *changes += 1;
    }
    Ok(Some(mapped))
}

#[test]
fn missing_observations_do_not_spend_confirmed_endpoint_changes() {
    let endpoint = |p| Some(SocketAddr::from(([198,51,100,5], p)));
    let mut changes = 0;
    for observation in [None, None, None, endpoint(2000)] {
        assert_eq!(changed_host_port(endpoint(2000), observation, None, &mut changes).unwrap(), None);
    }
    for (port, reported) in [(2001,None),(2001,endpoint(2001)),(2002,None)] {
        assert_eq!(changed_host_port(endpoint(2000), endpoint(port), reported, &mut changes).unwrap(), endpoint(port));
    }
    assert_eq!(changes, 2);
    assert!(changed_host_port(endpoint(2000), endpoint(2003), None, &mut changes).is_err());
}

struct GuestExchange<'a> {
    key: KeyExchange,
    rejoin: Option<(String, conwu_core::rejoin::Proof)>,
    host_binding: Option<(String, String)>,
    stun_servers: &'a [String],
}

struct GuestAttempt {
    stop: CancellationToken,
    finished: CancellationToken,
    disable_collision: bool,
    local_port_range: Option<crate::model::LocalPortRange>,
    collision_backoff: Arc<crate::collision_feedback::Backoff>,
}

struct GuestPair<'a> {
    id: &'a str,
    target: &'a DirectCode,
    key: &'a KeyExchange,
    node_private: &'a str,
    rejoin_digest: Option<String>,
    coordinated: bool,
    collision: Option<CollisionPath>,
    stream_peer: Option<SocketAddr>,
    observation: Option<crate::raw::ClientObservation>,
    stop: &'a CancellationToken,
}

#[derive(Debug)]
enum FirstContact {
    NoReply { mode: String, prediction: bool },
    TryPrediction,
    HostPortChanged,
    RetryGuestStun,
    NativeNoReply,
    RetryRound,
    RetryFixedRawRound,
}

fn native_prediction_contact_error(error: anyhow::Error) -> anyhow::Error {
    if error.is::<tcp_prediction::NativeAttemptSocket>() || transient_signal(&error) || discovery::transient_observer(&error) {
        error.context(FirstContact::NativeNoReply)
    } else {
        error
    }
}

#[test]
fn native_socket_error_uses_existing_bounded_round_retry() {
    let os = std::io::Error::from_raw_os_error(10022);
    let error = native_prediction_contact_error(anyhow::Error::new(os).context(tcp_prediction::NativeAttemptSocket));
    assert!(matches!(error.downcast_ref(), Some(FirstContact::NativeNoReply)));
    assert_eq!(error.downcast_ref::<std::io::Error>().unwrap().raw_os_error(), Some(10022));
    let invalid = anyhow::anyhow!("配对认证失败");
    assert!(!native_prediction_contact_error(invalid).is::<FirstContact>());
}

impl std::fmt::Display for FirstContact {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoReply { mode, prediction: true } => write!(f, "{mode} 端口预测重试未收到主机回复"),
            Self::NoReply { mode, prediction: false } => write!(f, "协调已同步，{mode} 首次配对未收到主机回复"),
            Self::TryPrediction => f.write_str("普通双向探测未收到回复，可使用主机端口预测重试"),
            Self::HostPortChanged => f.write_str("首次配对期间主机公网端口已变化，正在刷新协调入口"),
            Self::RetryGuestStun => f.write_str("从机 TCP STUN 映射已失效，需要重新登记"),
            Self::NativeNoReply => f.write_str("首次配对的 TCP 探测未建立直连"),
            Self::RetryRound => f.write_str("本轮双向探测未建立直连"),
            Self::RetryFixedRawRound => f.write_str(
                "使用固定的建网端预测角色时，双向探测未建立直连。可交换建网与加入方向，或使用支持双端角色协商的协调器。",
            ),
        }
    }
}
impl std::error::Error for FirstContact {}

fn validate_pair_ticket(ticket: &pairing::Ticket, host: Option<&Value>) -> Result<()> {
    if let Some(host) = host {
        ensure!(
            ticket.host_commitment == host["Commitment"],
            "配对回应与协调辅助承诺不符"
        );
    }
    ensure!(
        ticket.expires > unix_seconds()
            && ticket.expires <= unix_seconds() + 360
            && conwu_core::valid_id(&ticket.room)
            && conwu_core::valid_id(&ticket.candidate)
            && pairing::valid_commitment(&ticket.host_commitment),
        "主机会话无效"
    );
    if let Some(identity) = &ticket.identity {
        ensure!(identity.valid(&ticket.host_commitment), "主机设备证明无效");
    }
    Ok(())
}

fn candidate_ticket(frame: &[u8], request_id: &str, host: &Value) -> Option<pairing::Ticket> {
    let reply = pairing::decode::<Reply>(frame).ok()?;
    if reply.id != request_id || !reply.error.is_empty() {
        return None;
    }
    let ticket = reply.ticket?;
    validate_pair_ticket(&ticket, Some(host)).ok()?;
    Some(ticket)
}

async fn accept_pair_source(
    listener: Option<&tokio::net::TcpListener>,
    host: IpAddr,
) -> Result<tokio::net::TcpStream> {
    let Some(listener) = listener else { return std::future::pending().await };
    loop {
        let (stream, peer) = listener.accept().await?;
        if peer.ip() == host {
            return Ok(stream);
        }
    }
}

struct IncomingPath {
    outbound: Option<OutboundPath>,
    nomination: Option<(conwu_core::path::Context, i64, Duration)>,
    punch_log: Option<tcp_prediction::diagnostics::RoundLog>,
    collision: Option<Arc<CollisionListener>>,
    raw_bridge: Option<(SocketAddr, Option<String>)>,
}

struct AttachedPath {
    flow: Option<Arc<crate::flow::Group>>,
    nomination: Option<(conwu_core::path::Context, i64, Duration)>,
    raw_bridge: Option<SocketAddr>,
}

pub(crate) struct GuestEnrollment {
    pub(crate) name: String,
    pub(crate) node_private: String,
    pub(crate) requested_ip: String,
    pub(crate) retained: Option<conwu_core::rejoin::Credential>,
    pub(crate) disable_collision: bool,
    pub(crate) local_port_range: Option<crate::model::LocalPortRange>,
}

struct GuestIdentity<'a> {
    id: &'a str,
    name: &'a str,
    node_private: &'a str,
    requested_ip: &'a str,
    retained: Option<&'a conwu_core::rejoin::Credential>,
}

struct PairRegistration<'a> {
    client: &'a crate::assistance::Client,
    state: &'a Value,
    round: uuid::Uuid,
    registered: SocketAddr,
}

struct ReceiverRequest<'a> {
    state: &'a Value,
    registered: SocketAddr,
    request: &'a Request,
    stop: &'a CancellationToken,
}

pub struct JoinedNetwork {
    pub id: String,
    pub profile: Profile,
    pub settings: Settings,
    pub approved: Value,
    pub peer_name: String,
    pub bootstrap: SocketAddr,
    pub installed: Option<oneshot::Sender<()>>,
    pub reply: oneshot::Sender<Result<()>>,
}

pub enum Event {
    DepartureDelivered {
        id: String,
    },
    Joined(Box<JoinedNetwork>),
    GuestState {
        id: String,
        state: Value,
    },
    Departure {
        network: String,
        notice: Value,
        reply: oneshot::Sender<Result<Value>>,
    },
    Discovery {
        id: String,
        sequence: i64,
        reply: oneshot::Sender<Result<()>>,
    },
    Snapshot {
        id: String,
        snapshot: conwu_core::metadata::Snapshot,
    },
    PunchSummary(Value),
    CollisionWorker { text: String, summary: Value },
    GatewayMapping(Value),
    PairRpc(Value),
    PathDiagnostic(Value),
    Log {
        level: String,
        text: String,
    },
}
#[derive(Default, Clone)]
pub struct Metrics {
    pub managed: Value,
    pub stream_flows: Value,
    pub active_ct_profile: Option<crate::ct_desktop::Profile>,
    pub connected: bool,
    pub since: i64,
    pub rtt: Option<f64>,
    pub sent: u64,
    pub received: u64,
    pub dropped: u64,
    pub endpoint: String,
    pub phase: String,
    pub error: String,
    pub adapter: String,
    pub route_warnings: Vec<Value>,
    pub peer_paused: bool,
    pub pkarr: Value,
    pub local_endpoints: Vec<String>,

    pub gateway_endpoint: Option<SocketAddr>,
}
struct OutboundPath {
    network: String,
    offer_flow_lanes: bool,
}

struct Route {
    #[cfg(windows)]
    carrier: String,
    nomination: Option<conwu_core::path::Nomination>,
    path: uuid::Uuid,
    flow: Option<Arc<crate::flow::Group>>,
    tx: mpsc::Sender<Vec<u8>>,
    cancel: CancellationToken,
    endpoint: SocketAddr,
    outer_path: Option<OuterPath>,
    raw_bridge: Option<SocketAddr>,
    challenge: i64,
    rtt_recorded: bool,
    verified: bool,
    resume_probe_pending: bool,
    seen: Instant,
    challenged: Instant,
    opened: Instant,
    missed_pongs: u8,
    slow_pongs: u8,
    baseline_rtt_ms: Option<f64>,
}

#[derive(Clone, Copy)]
struct OuterPath {
    kind: &'static str,
    endpoint: SocketAddr,
}

impl OuterPath {
    fn read(endpoint: SocketAddr) -> Option<Self> {
        let endpoint = discovery::direct_paths::normalize_endpoint(endpoint);
        if endpoint.ip().is_unspecified() || endpoint.port() == 0 { return None; }
        let kind = if discovery::direct_paths::on_link_lan(endpoint) { "lan" }
            else if endpoint.is_ipv6() { "ipv6" } else { "ipv4" };
        Some(Self { kind, endpoint })
    }
}

#[cfg(test)]
#[test]
fn outer_path_normalizes_ipv4_mapped_ipv6_before_recording() {
    let mapped = OuterPath::read("[::ffff:192.0.2.4]:44000".parse().unwrap()).unwrap();
    assert_eq!(mapped.kind, "ipv4");
    assert_eq!(mapped.endpoint, "192.0.2.4:44000".parse().unwrap());
    let ipv6 = OuterPath::read("[2001:470::2]:44000".parse().unwrap()).unwrap();
    assert_eq!(ipv6.kind, "ipv6");
    assert_eq!(ipv6.endpoint, "[2001:470::2]:44000".parse().unwrap());
    assert!(OuterPath::read("0.0.0.0:0".parse().unwrap()).is_none());
    for observed in [
        OuterPath { kind: "lan", endpoint: "10.61.0.2:44000".parse().unwrap() },
        ipv6,
        mapped,
    ] {
        let trace = tcp_prediction::diagnostics::Trace::new(uuid::Uuid::new_v4(), "reconnect", "member", "phantun");
        trace.outer_path(Some(observed));
        trace.stage("mesh_authenticated");
        let row = trace.snapshot();
        assert_eq!(row["outer_path"], observed.kind);
        assert_eq!(row["outer_remote_endpoint"], observed.endpoint.to_string());
    }
}

struct CarrierDial {
    endpoint: SocketAddr,
    cancel: CancellationToken,
    released: CancellationToken,
    cleanup: DropGuard,
}

const RAW_DIAL_AUTH_WINDOW: Duration = Duration::from_secs(18);

fn standalone_candidates_allowed(mode: &str, coordinator_available: bool) -> bool {
    // A waiting member report still needs the next poll. A remembered Mimic
    // endpoint must yield the shared reservation to that report.
    mode != "mimic" || !coordinator_available
}

impl CarrierDial {
    async fn authenticate_standalone(
        running: &Running, request: &CancellationToken, deadline: Option<tokio::time::Instant>,
        connect: impl std::future::Future<Output = Result<Option<Self>>>,
    ) -> Option<bool> {
        let opened = if let Some(deadline) = deadline {
            tokio::select! {
                biased;
                _ = running.cancel.cancelled() => return None,
                _ = request.cancelled() => return None,
                result = tokio::time::timeout_at(deadline, connect) => match result {
                    Ok(result) => result,
                    Err(_) => return Some(false),
                },
            }
        } else {
            connect.await
        };
        match opened {
            Ok(Some(dial)) => {
                let deadline = deadline.unwrap_or_else(|| tokio::time::Instant::now() + RAW_DIAL_AUTH_WINDOW);
                Some(dial.authenticate_until(running, request, deadline).await)
            }
            // A shared receiver or an existing pending carrier owns this path.
            Ok(None) => None,
            Err(_) => Some(false),
        }
    }

    async fn authenticate_until(
        self, running: &Running, request: &CancellationToken, deadline: tokio::time::Instant,
    ) -> bool {
        let authenticated = tokio::select! {
            _ = request.cancelled() => false,
            _ = self.cancel.cancelled() => false,
            result = tcp_prediction::wait_for_member_link(running, deadline, Some(self.endpoint)) => result,
        } || tcp_prediction::member_link_verified(running, Some(self.endpoint));
        if authenticated {
            self.cleanup.disarm();
        } else {
            self.cancel.cancel();
            if tokio::time::timeout(crate::raw::HELPER_EXIT_BUDGET, self.released.cancelled()).await.is_err() {
                tracing::warn!("承载工作器未在回收预算内退出");
            }
        }
        authenticated
    }
}
struct Peer {
    link: Link,
    ct: ct_mesh::Session,
    routes: BTreeMap<String, Route>,
    chosen: Option<String>,
    drain: Option<mobility::RouteDrain>,
    assembly: Option<conwu_core::metadata::Assembly>,
    projection: Option<crate::projection::Advertisement>,
    sunshine: Option<crate::projection::Advertisement>,
    projection_companion: Option<crate::projection::Advertisement>,
}

struct CoordinatorPublication {
    service: String,
    certificate_pin: String,
    directory_signature: String,
}

impl CoordinatorPublication {
    fn matches(&self, network: &Network) -> bool {
        network.settings.discovery_mode == "coordinator"
            && !network.settings.existing_only()
            && !network.paused
            && self.service == network.settings.service
            && self.certificate_pin == network.settings.certificate_pin
            && network.profile.as_ref().and_then(|p| p.directory.as_ref())
                .is_some_and(|directory| directory.signature == self.directory_signature)
    }
}

pub struct Running {
    dialing: Arc<tokio::sync::Mutex<()>>,
    network_finished: CancellationToken,
    discovery_finished: CancellationToken,
    managed_finished: CancellationToken,
    refresh: tokio::sync::Notify,
    mobility: Mutex<mobility::Mobility>,
    pub(crate) boot: uuid::Uuid,
    peer_state: Mutex<Option<conwu_core::rendezvous::State>>,
    observed_tcp: RwLock<Option<discovery::TcpAddresses>>,
    invalidate_stun: std::sync::atomic::AtomicBool,
    tcp_observation: tokio::sync::Mutex<Option<discovery::TcpObservation>>,
    reconnect: Mutex<reconnect::Reconnect>,
    raw_reconnect_workers: TaskTracker,
    pair_delivery: Mutex<Option<PendingDelivery>>,
    guest_attempt_finished: Option<CancellationToken>,
    coordinator_publication: RwLock<Option<CoordinatorPublication>>,
    // Scoped to this running network, including successive coordinator rounds.
    raw_sender_recovery: tcp_prediction::SenderRecovery,
    collision_backoff: Arc<crate::collision_feedback::Backoff>,
    pub config: RwLock<Arc<Network>>,
    pub metrics: RwLock<Metrics>,
    #[cfg(any(test, feature = "lab-api"))]
    pub memory: Option<Arc<Memory>>,
    adapter: RwLock<Option<Arc<dyn Adapter>>>,
    peer: Mutex<Option<Peer>>,
    member_readiness: Mutex<Option<String>>,
    pub cancel: CancellationToken,
    pub projection_listener: Mutex<crate::projection::Listener>,
    pub projection_sunshine: Mutex<crate::projection::Listener>,
    pub projection_companion: Mutex<crate::projection::Listener>,
}

impl Running {
    pub(crate) fn pair_delivery_pending(&self) -> bool {
        self.guest_attempt_finished.as_ref().is_some_and(|finished| !finished.is_cancelled())
            || self.pair_delivery.lock().unwrap().as_ref().is_some_and(PendingDelivery::active)
    }

    // A soft pause retains the transport and the link epoch. Only a fresh
    // authenticated pong on this particular route can requalify it on resume.
    pub(crate) fn resume_routes(&self, remote_paused: Option<bool>) {
        let network = self.config.read().unwrap().clone();
        let mut guard = self.peer.lock().unwrap();
        let mut metrics = self.metrics.write().unwrap();
        if let Some(paused) = remote_paused {
            let previous = std::mem::replace(&mut metrics.peer_paused, paused);
            if !previous || paused { return; }
        }
        let Some(peer) = guard.as_mut() else { return; };
        let Some(profile) = network.profile.as_ref() else { return; };
        metrics.connected = false;
        metrics.rtt = None;
        peer.chosen = None;
        for route in peer.routes.values_mut() {
            route.verified = false;
            route.resume_probe_pending = true;
            route.challenged = Instant::now();
            route.challenge = i64::from_be_bytes(c::random());
            route.rtt_recorded = false;
            route.missed_pongs = 0;
            route.slow_pongs = 0;
            if let Ok(Some(frame)) = peer.link.probe(route.challenge)
                && let Ok(frame) = link::wrap(&profile.pair.network, &frame)
            {
                let _ = route.tx.try_send(frame);
            }
        }
        self.refresh.notify_one();
    }

    pub(crate) fn managed_discovery_ready(&self, network: &Network) -> bool {
        !self.pair_delivery_pending()
            && self.coordinator_publication.read().unwrap().as_ref().is_some_and(|publication| {
                publication.matches(network) && publication.matches(&self.config.read().unwrap())
            })
    }
}
#[derive(PartialEq, Eq)]
struct ListenerPolicy {
    stun: Vec<String>,
    autonomous: bool,

}
struct Listener {
    cancel: CancellationToken,
    finished: CancellationToken,
    policy: ListenerPolicy,


    ipv6: Option<IpAddr>,
    ipv4_finished: CancellationToken,
    gateway: Option<crate::gateway::Mapping>,
}
struct MemberCoordinator {
    service: String,
    pin: String,
    binding: Option<(uuid::Uuid, discovery::TcpIpv4Route)>,
    client: crate::assistance::Client,
}

pub struct Engine {
    pub(crate) desktop_pairs: crate::ct_desktop::Registry,
    preparing: Mutex<HashMap<String, CancellationToken>>,
    pub(crate) stun_cursor: Mutex<HashMap<(String, u16), usize>>,
    tcp_prediction: tcp_prediction::Cache,
    #[cfg(test)]
    test_member_receivers: Mutex<HashMap<(SocketAddr, bool), crate::raw::CandidateReceiver>>,
    assists: Mutex<HashMap<String, CancellationToken>>,
    pub flow_groups: Mutex<HashMap<String, Arc<crate::flow::Group>>>,
    pub device_name: RwLock<String>,
    pub node_private: RwLock<String>,
    pub raw_controls: Mutex<HashMap<(String, u16), crate::raw::Control>>,
    pub raw_tables: Mutex<HashMap<(String, u16), String>>,
    pub raw_observers: Mutex<std::collections::HashSet<String>>,
    pub networks: RwLock<HashMap<String, Arc<Running>>>,
    pub(crate) rooms: Mutex<HashMap<String, PairRoom>>,
    listeners: Mutex<HashMap<(String, u16), Listener>>,
    listener_retries: Mutex<HashMap<(String, u16), reconnect::ListenerRetry>>,
    listener_transaction: tokio::sync::Mutex<()>,
    link_monitor: std::sync::OnceLock<()>,
    pub guest_states: RwLock<HashMap<String, Value>>,
    guests: Mutex<HashMap<String, GuestAttempt>>,
    pub identity: TlsIdentity,
    pub events: mpsc::Sender<Event>,
    pub tracker: TaskTracker,
    pub cancel: CancellationToken,
    pub components: PathBuf,
    pub memory: bool,
    pub pkarr: Arc<pkarr::Client>,
    semaphore: Arc<Semaphore>,
}
impl Engine {
    pub fn new(
        identity: TlsIdentity,
        events: mpsc::Sender<Event>,
        components: PathBuf,
        memory: bool,
        pkarr: Arc<pkarr::Client>,
        store: Arc<crate::store::Store>,
    ) -> Arc<Self> {
        Arc::new(Self {
            desktop_pairs: crate::ct_desktop::Registry::new(store),
            preparing: Mutex::default(),
            stun_cursor: Mutex::new(HashMap::new()),
            tcp_prediction: tcp_prediction::Cache::default(),
            #[cfg(test)]
            test_member_receivers: Mutex::new(HashMap::new()),
            assists: Mutex::new(HashMap::new()),
            flow_groups: Mutex::new(HashMap::new()),
            device_name: RwLock::new("ConWU".into()),
            node_private: RwLock::new(String::new()),
            raw_controls: Mutex::new(HashMap::new()),
            raw_tables: Mutex::new(HashMap::new()),
            raw_observers: Mutex::new(std::collections::HashSet::new()),
            networks: RwLock::new(HashMap::new()),
            rooms: Mutex::new(HashMap::new()),
            listeners: Mutex::new(HashMap::new()),
            listener_retries: Mutex::new(HashMap::new()),
            listener_transaction: tokio::sync::Mutex::new(()),
            link_monitor: std::sync::OnceLock::new(),
            guest_states: RwLock::new(HashMap::new()),
            guests: Mutex::new(HashMap::new()),
            identity,
            events,
            tracker: TaskTracker::new(),
            cancel: CancellationToken::new(),
            components,
            memory,
            pkarr,
            semaphore: Arc::new(Semaphore::new(32)),
        })
    }
    pub fn current(&self, id: &str) -> Option<Arc<Running>> {
        self.networks.read().unwrap().get(id).cloned()
    }
    fn local_port_range(&self, id: &str) -> Option<crate::model::LocalPortRange> {
        self.current(id).and_then(|running| running.config.read().unwrap().settings.local_port_range)
            .or_else(|| self.guests.lock().unwrap().get(id).and_then(|attempt| attempt.local_port_range))
    }
    pub async fn notify_directory(&self, id: &str, directory: identity::Directory) -> Result<()> {
        let Some(running) = self.current(id) else {
            return Ok(());
        };
        let profile = running
            .config
            .read()
            .unwrap()
            .profile
            .clone()
            .context("网络身份缺失")?;
        conwu_core::metadata::successor(
            &directory,
            profile.directory.as_ref().context("成员目录缺失")?,
        )?;
        let snapshot = conwu_core::metadata::Snapshot {
            directory,
            nodes: vec![],
            traversal: vec![],
            capabilities: Default::default(),
        };
        for _ in 0..3 {
            let frames = conwu_core::metadata::frames(&snapshot)?;
            {
                let mut guard = running.peer.lock().unwrap();
                let Some(peer) = guard.as_mut() else {
                    return Ok(());
                };
                let targets = peer
                    .routes
                    .values()
                    .filter(|r| r.verified)
                    .map(|r| r.tx.clone())
                    .collect::<Vec<_>>();
                for payload in frames {
                    if let Some(frame) = peer.link.synchronize(&payload)? {
                        let frame = link::wrap(&profile.pair.network, &frame)?;
                        for tx in &targets {
                            let _ = tx.try_send(frame.clone());
                        }
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(80)).await;
        }
        Ok(())
    }
    pub fn find_wire(&self, wire: &str) -> Option<Arc<Running>> {
        self.networks
            .read()
            .unwrap()
            .values()
            .find(|r| {
                r.config
                    .read()
                    .unwrap()
                    .profile
                    .as_ref()
                    .is_some_and(|p| p.pair.network == wire)
            })
            .cloned()
    }
    pub(crate) fn interrupt_setup(&self, id: &str) {
        if let Some(token) = self.preparing.lock().unwrap().get(id) {
            token.cancel();
        }
    }
    pub async fn install(self: &Arc<Self>, mut network: Network) -> Result<()> {
        // A signed snapshot or departure can be queued before a cold stop
        // and applied afterwards. Persisting it must respect the local stop.
        if !network.enabled {
            return self.remove(&network.id).await;
        }
        if network.desktop_pair() {
            ensure!(
                self.current(&network.id).is_none(),
                "已有旧承载不能转换为 Conwutun"
            );
            return self.desktop_pairs.install(self, &network).await;
        }
        if self
            .current(&network.id)
            .is_some_and(|r| r.cancel.is_cancelled())
        {
            self.remove(&network.id).await?;
        }
        let profile = network.profile.as_ref().context("网络身份尚未批准")?;
        profile.validate()?;
        ensure!(
            profile
                .directory
                .as_ref()
                .is_some_and(|d| d.members.len() <= 2),
            "Rust 实验版仅接收主从双机网络；旧多成员网络需要单独迁移"
        );
        network.settings.validate()?;
        if let Some(prior) = self.current(&network.id) {
            let old = prior.config.read().unwrap().clone();
            let previous = old.profile.as_ref().context("旧身份缺失")?;
            ensure!(
                previous.pair.network == profile.pair.network && previous.member == profile.member,
                "运行中的本机身份不可替换"
            );
            let mode = network.settings.mode()?.to_owned();
            self.listen(&mode, &mut network.settings, Some(&old.settings)).await?;
            let changed_member = remote_member(previous) != remote_member(profile);
            if changed_member {
                let next_peer = remote_member(profile)
                    .map(|m| {
                        Ok::<_, anyhow::Error>(Peer {
                            ct: Default::default(),
                            link: Link::new(profile.member.slot, m.slot, *profile.shared_key(&m)?)?,
                            routes: BTreeMap::new(),
                            chosen: None,
                            drain: None,
                            assembly: None,
                            projection: None,
                            sunshine: None,
                            projection_companion: None,
                        })
                    })
                    .transpose()?;
                let mut peer = prior.peer.lock().unwrap();
                if let Some(p) = peer.as_ref() {
                    for route in p.routes.values() {
                        route.cancel.cancel();
                    }
                }
                *peer = next_peer;
            } else if old.settings.listen_port != network.settings.listen_port
                || old.settings.source_port != network.settings.source_port
                || old.settings.stream_flow_lanes != network.settings.stream_flow_lanes
            {
                // Metadata revisions and subscription updates must not reset the
                // link's epoch/replay state or interrupt healthy data routes.
                if let Some(peer) = prior.peer.lock().unwrap().as_mut() {
                    for route in peer.routes.values() {
                        route.cancel.cancel();
                    }
                    peer.routes.clear();
                    peer.chosen = None;
                }
            }
            let old_key = (old.settings.mode()?.to_owned(), old.settings.listen_port);
            let new_key = (
                network.settings.mode()?.to_owned(),
                network.settings.listen_port,
            );
            let restart_discovery = changed_member || old.paused != network.paused
                || !reconnect::same_local_settings(&old.settings, &network.settings);
            let disable_collision = !old.settings.disable_symmetric_collision && network.settings.disable_symmetric_collision;
            let wake_discovery = restart_discovery || old.bootstrap != network.bootstrap
                || old.peer_pkarr != network.peer_pkarr
                || old.settings.extra.get("coordinatorEndpoints") != network.settings.extra.get("coordinatorEndpoints");
            if old.paused && !network.paused { prior.resume_routes(None); }
            if old.settings.tcp_stun != network.settings.tcp_stun
                || old.settings.listen_port != network.settings.listen_port
            {
                let mut observation = prior.tcp_observation.lock().await;
                observation.take();
                *prior.observed_tcp.write().unwrap() = None;
                *prior.config.write().unwrap() = Arc::new(network);
            } else {
                *prior.config.write().unwrap() = Arc::new(network);
            }
            if restart_discovery {
                prior.reconnect.lock().unwrap().reset();
            }
            if disable_collision
                && let Some(token) = self.assists.lock().unwrap().remove(&old.id)
            {
                token.cancel();
            }
            if wake_discovery {
                prior.refresh.notify_one();
            }
            if old_key != new_key {
                self.release_unused_listener(&old_key).await?;
            }
            return Ok(());
        }
        let setup_started = Instant::now();
        let peer = profile
            .directory
            .as_ref()
            .and_then(|d| d.members.iter().find(|m| m.slot != profile.member.slot))
            .map(|m| {
                Ok::<_, anyhow::Error>(Peer {
                    ct: Default::default(),
                    link: Link::new(profile.member.slot, m.slot, *profile.shared_key(m)?)?,
                    routes: BTreeMap::new(),
                    chosen: None,
                    drain: None,
                    assembly: None,
                    projection: None,
                    sunshine: None,
                    projection_companion: None,
                })
            })
            .transpose()?;
        // Resolve the listener first. A busy carrier or offline helper must
        // not create and immediately destroy a Wintun device on every retry.
        let id = network.id.clone();
        let mode = network.settings.mode()?.to_string();
        let adapter_id = profile.pair.network.clone();
        let ip = profile.local_ip()?;
        let listener_started = Instant::now();
        self.listen(&mode, &mut network.settings, None).await?;
        let listener_time = listener_started.elapsed();
        let adapter_started = Instant::now();
        let memory = self.memory.then(Memory::new);
        let adapter: Arc<dyn Adapter> = if let Some(m) = &memory {
            m.clone()
        } else {
            let path = self.components.clone();
            let cancel = self.cancel.child_token();
            self.preparing
                .lock()
                .unwrap()
                .insert(id.clone(), cancel.clone());
            let legacy = network.legacy_adapter.clone();
            let events = self.events.clone();
            let result = tokio::task::spawn_blocking(move || {
                adapter::open(&adapter_id, ip, &path, &cancel, legacy.as_ref(), &events)
            })
            .await
            .map_err(anyhow::Error::from)
            .and_then(|result| result);
            self.preparing.lock().unwrap().remove(&id);
            match result {
                Ok(adapter) => adapter,
                Err(error) => {
                    self.release_unused_listener(&(mode, network.settings.listen_port))
                        .await?;
                    return Err(error);
                }
            }
        };
        let adapter_time = adapter_started.elapsed();
        let metrics = Metrics {
            adapter: adapter.provider().into(),
            route_warnings: adapter.warnings(),
            phase: if peer.is_none() {
                "等待另一台设备加入"
            } else {
                "等待对方上线"
            }
            .into(),
            ..Default::default()
        };
        tracing::info!(%mode, adapter_ms = adapter_time.as_millis(),
            listener_ms = listener_time.as_millis(),
            setup_ms = setup_started.elapsed().as_millis(), "网络运行实例已就绪");
        // A saved profile can be installed by the supervisor during the
        // receipt RPC. Every installation path must keep discovery paused then.
        let guest_attempt_finished = self.guests.lock().unwrap().get(&id).map(|attempt| attempt.finished.clone());
        let running = Arc::new(Running {
            projection_listener: Mutex::default(),
            projection_sunshine: Mutex::default(),
            projection_companion: Mutex::default(),
            dialing: Arc::new(tokio::sync::Mutex::new(())),
            network_finished: CancellationToken::new(),
            discovery_finished: CancellationToken::new(),
            managed_finished: CancellationToken::new(),
            refresh: tokio::sync::Notify::new(),
            mobility: Mutex::default(),
            boot: uuid::Uuid::new_v4(),
            peer_state: Mutex::new(None),
            observed_tcp: RwLock::new(None),
            invalidate_stun: std::sync::atomic::AtomicBool::new(false),
            tcp_observation: tokio::sync::Mutex::new(None),
            reconnect: Mutex::default(),
            raw_reconnect_workers: TaskTracker::new(),
            pair_delivery: Mutex::default(),
            guest_attempt_finished,
            coordinator_publication: RwLock::new(None),
            raw_sender_recovery: Default::default(),
            member_readiness: Mutex::default(),
            collision_backoff: Arc::default(),
            config: RwLock::new(Arc::new(network)),
            metrics: RwLock::new(metrics),
            #[cfg(any(test, feature = "lab-api"))]
            memory,
            adapter: RwLock::new(Some(adapter.clone())),
            peer: Mutex::new(peer),
            cancel: self.cancel.child_token(),
        });
        self.networks.write().unwrap().insert(id, running.clone());
        if !self.memory {
            self.link_monitor.get_or_init(|| {
                self.tracker.spawn(link_monitor::monitor(self.clone()));
            });
        }
        let engine = self.clone();
        let run = running.clone();
        self.tracker.spawn(async move {
            let _finished = run.network_finished.clone().drop_guard();
            engine.network_loop(run, adapter).await;
        });
        let engine = self.clone();
        let run = running.clone();
        self.tracker.spawn(async move {
            let _finished = run.discovery_finished.clone().drop_guard();
            engine.discovery_loop(run).await;
        });
        let engine = self.clone();
        self.tracker.spawn(async move {
            let _finished = running.managed_finished.clone().drop_guard();
            crate::managed::run(engine, running).await;
        });
        Ok(())
    }
    pub async fn remove(&self, id: &str) -> Result<()> {
        self.desktop_pairs.remove(id).await?;
        self.cancel_guest(id);
        if let Some(stop) = self.assists.lock().unwrap().remove(id) {
            stop.cancel();
        }
        // Keep the cancelled generation registered until its tasks have released
        // their sockets. A timed out stop must not allow a new generation to
        // bind the same port while the old owner is still alive.
        let removed = self.current(id);
        if let Some(r) = removed {
            r.cancel.cancel();
            if let Some(peer) = r.peer.lock().unwrap().as_mut() {
                for route in peer.routes.values() {
                    route.cancel.cancel();
                }
            }
            tokio::time::timeout(Duration::from_secs(45), async {
                tokio::join!(
                    r.network_finished.cancelled(),
                    r.discovery_finished.cancelled(),
                    r.managed_finished.cancelled()
                );
                r.raw_reconnect_workers.close();
                r.raw_reconnect_workers.wait().await;
            })
            .await
            .context("旧网络资源尚未释放，请稍后重试")?;
            let key = {
                let n = r.config.read().unwrap();
                (n.settings.mode()?.to_owned(), n.settings.listen_port)
            };
            self.release_unused_listener(&key).await?;
            r.tcp_observation.lock().await.take();
            *r.observed_tcp.write().unwrap() = None;
            // Other tasks may still hold a reference to Running. Close the
            // device here after the reader exits and any synchronous write ends.
            r.adapter.write().unwrap().take();
            {
                let mut networks = self.networks.write().unwrap();
                if networks
                    .get(id)
                    .is_some_and(|current| Arc::ptr_eq(current, &r))
                {
                    networks.remove(id);
                }
            }
        }
        self.rooms.lock().unwrap().remove(id);
        self.cancel_guest(id);
        Ok(())
    }
    pub(crate) async fn release_unused_listener(&self, key: &(String, u16)) -> Result<()> {
        let _transaction = self.listener_transaction.lock().await;
        let used = self.networks.read().unwrap().values().any(|r| {
            let n = r.config.read().unwrap();
            !r.cancel.is_cancelled() && n.settings.mode().ok() == Some(key.0.as_str()) && n.settings.listen_port == key.1
        });
        if !used {
            self.stop_listener(key).await?;
            self.listener_retries.lock().unwrap().remove(key);
        }
        Ok(())
    }
    // Both callers hold listener_transaction. Keep the entry on timeout so a
    // retry also waits for the old helper to exit before it reuses the port.
    async fn stop_listener(&self, key: &(String, u16)) -> Result<()> {
        let (finished, gateway) = {
            let listeners = self.listeners.lock().unwrap();
            let Some(listener) = listeners.get(key) else { return Ok(()); };
            listener.cancel.cancel();
            (listener.finished.clone(), listener.gateway.as_ref().map(|mapping| mapping.finished.clone()))
        };
        tokio::time::timeout(Duration::from_secs(25), async {
            finished.cancelled().await;
            if let Some(gateway) = gateway { gateway.cancelled().await; }
        })
            .await
            .context("旧监听未能及时释放，请查看承载组件状态")?;
        self.listeners.lock().unwrap().remove(key);
        Ok(())
    }

    fn gateway_allowed(&self, settings: &Settings) -> bool {
        !self.memory && !settings.existing_only()
            && settings.extra.get("disableGatewayMapping") != Some(&json!(true))
    }

    fn sync_gateway(&self, listener: &mut Listener, port: u16, enabled: bool) {
        let ipv4 = !listener.ipv4_finished.is_cancelled();
        let ipv6 = listener.ipv6.is_some();
        if enabled && (ipv4 || ipv6) && !listener.cancel.is_cancelled() {
            if listener.gateway.as_ref().is_none_or(|mapping| mapping.finished.is_cancelled()) {
                listener.gateway = Some(crate::gateway::Mapping::start(
                    port, ipv4, ipv6, &listener.cancel, &self.tracker, self.events.clone(),
                ));
            }
        } else if let Some(mapping) = &listener.gateway {
            mapping.stop.cancel();
        }
    }

    fn gateway_endpoint(&self, settings: &Settings) -> Option<SocketAddr> {
        if !self.gateway_allowed(settings) { return None; }
        let mode = settings.mode().ok()?;
        let port = settings.listen_port;
        let mut listeners = self.listeners.lock().unwrap();
        let listener = listeners.get_mut(&(mode.to_owned(), port))?;
        self.sync_gateway(listener, port, true);
        if listener.ipv4_finished.is_cancelled() { return None; }
        let (endpoint, local) = listener.gateway.as_ref()?.endpoint(false)?;
        if raw_tcp_mode(mode) {
            let controls = self.raw_controls.lock().unwrap();
            let source = controls.get(&(mode.into(), port))?.source.ip();
            if !source.is_unspecified() && source != local { return None; }
        }
        Some(endpoint)
    }

    pub(crate) fn gateway_changed(&self, port: u16) {
        for running in self.networks.read().unwrap().values() {
            if running.config.read().unwrap().settings.listen_port == port {
                running.refresh.notify_one();
            }
        }
    }
    pub(crate) fn gateway_lease_warning(&self, port: u16) {
        let networks: Vec<_> = self.networks.read().unwrap().values().cloned().collect();
        for running in networks {
            if running.config.read().unwrap().settings.listen_port == port {
                running.request_prewarm("gateway_lease_renew_failed", &self.events);
            }
        }
    }

    async fn physical_link_changed(&self, resumed: bool) {
        let networks: Vec<_> = self.networks.read().unwrap().values().cloned().collect();
        let reason = if resumed { "system_resumed" } else { "physical_route_changed" };
        for running in networks {
            if running.cancel.is_cancelled() || running.pair_delivery_pending() { continue; }
            let observed = *running.observed_tcp.read().unwrap();
            if let Some(observed) = observed
                && !self.tcp_prediction.link_changed(observed, resumed).await
            {
                continue;
            }
            running.reconnect.lock().unwrap().reset();
            *running.observed_tcp.write().unwrap() = None;
            running.invalidate_stun.store(true, std::sync::atomic::Ordering::Release);
            if let Ok(mut lease) = running.tcp_observation.try_lock() { lease.take(); }
            self.wake_listener_retry(&running);
            running.request_prewarm(reason, &self.events);
            running.refresh.notify_one();
            let _ = self.events.try_send(Event::PathDiagnostic(json!({"event":"link_changed",
                "network_id":running.config.read().unwrap().id,"reason":reason})));
        }
    }
    pub fn cancel_guest(&self, id: &str) {
        let mut guests = self.guests.lock().unwrap();
        if let Some(attempt) = guests.remove(id) {
            attempt.stop.cancel();
        }
        self.guest_states.write().unwrap().remove(id);
    }
    pub fn refresh_discovery(&self, id: &str) -> Result<()> {
        let running = self.current(id).context("网络尚未运行")?;
        running.reconnect.lock().unwrap().reset();
        self.wake_listener_retry(&running);
        running.refresh.notify_one();
        Ok(())
    }

    pub(crate) fn note_peer_snapshot(&self, running: &Running, profile: &Profile, snapshot: &conwu_core::metadata::Snapshot) {
        let Some(presence) = reconnect::PeerPresence::read(profile, snapshot) else { return };
        let prewarm = presence.prewarm;
        let warming = running.mobility.lock().unwrap().goal().is_some();
        let (changed, retire_routes) = {
            let mut reconnect = running.reconnect.lock().unwrap();
            let (changed, restarted) = reconnect.update_peer(presence, warming);
            if restarted && profile.pair.mode == "mimic" {
                reconnect.retire_raw_listener(true);
            }
            let retire_routes = restarted
                && !(stream_mode(&profile.pair.mode) && reconnect.direct_paths().is_some());
            (changed, retire_routes)
        };
        // A TCP/HTTPS socket from the new process can authenticate before its
        // presence arrives. Its transport and link handshake already retire stale streams.
        if retire_routes {
            if let Some(peer) = running.peer.lock().unwrap().as_mut() {
                for route in peer.routes.values() { route.cancel.cancel(); }
                peer.routes.clear();
                peer.chosen = None;
            }
            running.metrics.write().unwrap().connected = false;
        }
        if changed {
            self.wake_listener_retry(running);
            running.refresh.notify_one();
        }
        if changed && let Some(prewarm) = prewarm { running.accept_peer_prewarm(prewarm, &self.events); }
    }
    fn wake_listener_retry(&self, running: &Running) {
        let network = running.config.read().unwrap();
        if let Ok(mode) = network.settings.mode()
            && let Some(retry) = self.listener_retries.lock().unwrap().get_mut(&(mode.into(), network.settings.listen_port))
        {
            retry.wake();
        }
    }
    fn retire_failed_raw_listener(&self, running: &Arc<Running>, mode: &str, port: u16) -> bool {
        let Ok(_transaction) = self.listener_transaction.try_lock() else { return false; };
        if tcp_prediction::member_link_verified(running, None) {
            return true;
        }
        let shared = self.networks.read().unwrap().values().any(|other| {
            if Arc::ptr_eq(other, running) || other.cancel.is_cancelled() { return false; }
            let cfg = other.config.read().unwrap();
            cfg.settings.mode().ok() == Some(mode) && cfg.settings.listen_port == port
        });
        if !shared {
            let key = (mode.to_owned(), port);
            let mut listeners = self.listeners.lock().unwrap();
            if let Some(listener) = listeners.get(&key) {
                listener.cancel.cancel();
                if !listener.finished.is_cancelled() { return false; }
            }
            let Ok(mut observation) = running.tcp_observation.try_lock() else { return false; };
            listeners.remove(&key);
            observation.take();
        }
        true
    }
    async fn listen(
        self: &Arc<Self>,
        mode: &str,
        settings: &mut Settings,
        old: Option<&Settings>,
    ) -> Result<()> {
        let _transaction = self.listener_transaction.lock().await;
        let autonomous = !settings.existing_only();
        if let Some(range) = settings.local_port_range {
            let preferred = settings.listen_port;
            let current = old.filter(|old| old.local_port_range == Some(range) && old.mode().ok() == Some(mode))
                .map(|old| old.listen_port)
                .filter(|current| !range.contains(preferred) || *current == preferred);
            let choices = current.into_iter().chain(range.ports(preferred));
            for port in choices.filter(|port| *port != settings.source_port) {
                let key = (mode.to_owned(), port);
                let in_use = self.listeners.lock().unwrap().keys().any(|(_, used)| *used == port);
                if in_use && (current != Some(port) || !self.listeners.lock().unwrap().contains_key(&key)) { continue; }
                if !in_use && std::net::TcpListener::bind((Ipv4Addr::UNSPECIFIED, port)).is_err() { continue; }
                settings.listen_port = port;
                match self.listen_selected(mode, settings, autonomous).await {
                    Err(error) if discovery::stun_address_in_use(&error) => continue,
                    result => return result,
                }
            }
            settings.listen_port = crate::raw::free_tcp_excluding(&[settings.source_port])?;
            tracing::warn!(purpose = "listener", port = settings.listen_port, "本地端口区间用尽，使用系统动态端口");
        }
        self.listen_selected(mode, settings, autonomous).await
    }

    async fn listen_selected(
        self: &Arc<Self>,
        mode: &str,
        settings: &Settings,
        autonomous: bool,
    ) -> Result<()> {
        let port = settings.listen_port;
        let gateway = autonomous && self.gateway_allowed(settings);
        let stun = &settings.tcp_stun;
        let key = (mode.into(), port);
        let policy = ListenerPolicy {
            stun: if stream_mode(mode) || !autonomous {
                vec![]
            } else {
                stun.to_vec()
            },
            autonomous: !stream_mode(mode) && autonomous,
        };
        let unchanged = self.listeners.lock().unwrap().get(&key).is_some_and(|listener| {
            listener.policy == policy && !listener.cancel.is_cancelled() && !listener.finished.is_cancelled()
        });
        if unchanged {
            if let Some(listener) = self.listeners.lock().unwrap().get_mut(&key) {
                self.sync_gateway(listener, port, gateway);
            }
            return Ok(());
        }
        self.stop_listener(&key).await?;
        let finished = CancellationToken::new();
        if !stream_mode(mode) {
            let stop = self.cancel.child_token();
            let ipv6_listener = match crate::raw::Ipv6Listener::open(self, mode, port, &stop).await {
                Ok(listener) => Some(listener),
                Err(error) => {
                    tracing::debug!(%mode, reason = %crate::logging::redact(&error.to_string()), "原始承载 IPv6 接收器未就绪");
                    None
                }
            };
            let ipv6 = ipv6_listener.as_ref().map(crate::raw::Ipv6Listener::address);
            let ipv4_finished = if ipv6.is_some() { CancellationToken::new() } else { finished.clone() };
            match crate::raw::listen(
                self,
                mode,
                port,
                stun,
                autonomous,
                stop.clone(),
                ipv4_finished.clone(),
            )
            .await {
                Ok(()) => {},
                Err(error) if ipv6.is_some() => {
                    ipv4_finished.cancel();
                    tracing::debug!(%mode, reason = %crate::logging::redact(&error.to_string()), "原始承载使用 IPv6 接收器");
                }
                Err(error) => return Err(error),
            };
            if let Some(listener) = ipv6_listener {
                let engine = self.clone();
                let mode = mode.to_owned();
                let cancel = stop.clone();
                let finished = finished.clone();
                let ipv4_finished = ipv4_finished.clone();
                self.tracker.spawn(async move {
                    let _finished = finished.drop_guard();
                    listener.serve(&engine, &mode, &cancel).await;
                    ipv4_finished.cancelled().await;
                });
            }
            let mut listener = Listener {
                    cancel: stop,
                    finished,
                    policy,
                    ipv6,
                    ipv4_finished,
                    gateway: None,
            };
            self.sync_gateway(&mut listener, port, gateway);
            self.listeners.lock().unwrap().insert(key, listener);
            return Ok(());
        }
        let listener = transport::listener(port, false).await?;
        let ipv6 = transport::listener(port, true).await.ok();
        let cancel = self.cancel.child_token();
        let mut runtime_listener = Listener {
                cancel: cancel.clone(),
                finished: finished.clone(),
                policy,


                ipv6: ipv6.as_ref().map(|_| Ipv6Addr::UNSPECIFIED.into()),
                ipv4_finished: finished.clone(),
                gateway: None,
        };
        self.sync_gateway(&mut runtime_listener, port, gateway);
        self.listeners.lock().unwrap().insert(key, runtime_listener);
        let mut tasks = Vec::new();
        for listener in std::iter::once(listener).chain(ipv6) {
            let engine = self.clone();
            let stop = cancel.clone();
            let mode = mode.to_string();
            tasks.push(async move {
                loop {
                    let accept = tokio::select! {_=stop.cancelled()=>break,r=listener.accept()=>r};
                    let Ok((socket, endpoint)) = accept else {
                        break;
                    };
                    let Ok(permit) = engine.semaphore.clone().try_acquire_owned() else {
                        drop(socket);
                        continue;
                    };
                    let server = engine.clone();
                    let mode = mode.clone();
                    let token = stop.child_token();
                    engine.tracker.spawn(async move {
                        let _permit = permit;
                        if token.is_cancelled() {
                            return;
                        }
                        if let Ok(pipe) = transport::socket_pipe(socket, &token) {
                            server.serve(pipe, mode, endpoint, None).await;
                        }
                    });
                }
            });
        }
        self.tracker.spawn(async move {
            let _finished = finished.drop_guard();
            futures_util::future::join_all(tasks).await;
        });
        Ok(())
    }

    async fn restore_listener(self: &Arc<Self>, mode: &str, settings: &Settings) -> Result<()> {
        let _transaction = self.listener_transaction.lock().await;
        self.listen_selected(mode, settings, !settings.existing_only()).await
    }


    async fn try_dial(
        self: &Arc<Self>,
        id: &str,
        endpoint: SocketAddr,
        running: &Arc<Running>,
        coordinated: bool,
    ) -> bool {
        #[cfg(feature = "lab-api")]
        if std::env::var_os("CONWU_LAB_ONLY_MEMBER_ASSIST").is_some() {
            return false;
        }
        if running.cancel.is_cancelled() || running.metrics.read().unwrap().connected
            || running.config.read().unwrap().paused
        {
            return false;
        }
        let Ok(dialing) = running.dialing.clone().try_lock_owned() else {
            return false;
        };
        let request = {
            let state = running.reconnect.lock().unwrap();
            if !state.standalone_ready() { return false; }
            state.report().0
        };
        let (raw, coordinated_mimic) = running.config.read().unwrap().settings.mode()
            .map_or((false, false), |mode| (raw_tcp_mode(mode), coordinated && mode == "mimic"));
        if raw {
            let engine = self.clone();
            let running = running.clone();
            let id = id.to_owned();
            let tracker = running.raw_reconnect_workers.clone();
            tracker.spawn(async move {
                if request.is_cancelled() || running.cancel.is_cancelled() { return; }
                // A managed Mimic fallback shares the member round reservation.
                // Include helper startup in its deadline and honor epoch changes during startup.
                let deadline = coordinated_mimic.then(|| tokio::time::Instant::now() + RAW_DIAL_AUTH_WINDOW);
                let authenticated = CarrierDial::authenticate_standalone(&running, &request, deadline,
                    engine.dial_reserved(&id, endpoint, &running)).await;
                if authenticated == Some(false) && !running.cancel.is_cancelled()
                    && !tcp_prediction::member_link_verified(&running, None)
                {
                    running.reconnect.lock().unwrap().standalone_failed(&request, coordinated);
                }
                drop(dialing);
                let wake = if request.is_cancelled() { coordinated_mimic } else { authenticated.is_some() };
                if wake && !running.cancel.is_cancelled() {
                    running.refresh.notify_one();
                }
            });
        } else {
            let _ = self.dial_reserved(id, endpoint, running).await;
        }
        true
    }
    async fn dial_reserved(self: &Arc<Self>, id: &str, endpoint: SocketAddr, running: &Arc<Running>)
        -> Result<Option<CarrierDial>>
    {
        #[cfg(feature = "lab-api")]
        ensure!(
            std::env::var_os("CONWU_LAB_FORCE_MANAGED").is_none(),
            "实验强制验证受管路径"
        );
        ensure!(!running.cancel.is_cancelled(), "网络已取消");
        if running.metrics.read().unwrap().connected {
            return Ok(None);
        }
        if running.peer.lock().unwrap().as_ref().is_some_and(|peer| {
            let link_online = peer.link.connected();
            peer.routes.values().any(|route| {
                route.endpoint == endpoint
                    && !route.cancel.is_cancelled()
                    && route.seen.elapsed() < Duration::from_secs(15)
                    && (!route.verified || link_online)
            })
        }) {
            return Ok(None);
        }
        let config = running.config.read().unwrap().clone();
        let profile = config.profile.as_ref().unwrap();
        let mode = config.settings.mode()?;
        if endpoint.is_ipv4() && !config.settings.existing_only() && !stream_mode(mode) {
            let control = self
                .raw_controls
                .lock()
                .unwrap()
                .get(&(mode.into(), config.settings.listen_port))
                .cloned();
            if let Some(control) = control {
                let greeting = running.member_greeting(profile)?;
                control.punch(endpoint, &greeting).await?;
                return Ok(None);
            }
        }
        let mut carrier_dial = None;
        let pipe = if stream_mode(mode) {
            let port = if config.settings.existing_only() {
                0
            } else {
                config.settings.listen_port
            };
            let local = running.observed_tcp.read().unwrap().map(|observed| observed.local)
                .filter(|source| source.port() == port && source.is_ipv4() == endpoint.is_ipv4());
            let local = match local {
                Some(local) => local,
                None => SocketAddr::new(discovery::local_route(endpoint)?, port),
            };
            tokio::select! {_=running.cancel.cancelled()=>anyhow::bail!("network stopped"),r=transport::connect_from(endpoint, local, &running.cancel)=>r?}
        } else {
            let source_port = running.reconnect.lock().unwrap().raw_source_port(&config.settings, mode, endpoint)?;
            if source_port != config.settings.source_port {
                let _ = self.events.try_send(Event::Log {
                    level: "INFO".into(),
                    text: format!("网络 {}：{mode} 现有入口使用新源端口 {} 重连", config.name, source_port),
                });
            }
            let (pipe, released) = crate::raw::connect(
                self,
                mode,
                endpoint,
                source_port,
                &running.cancel,
            )
            .await?;
            let cancel = pipe.cancel.clone();
            let cleanup = cancel.clone().drop_guard();
            carrier_dial = Some(CarrierDial { endpoint, cancel, released, cleanup });
            pipe
        };
        let server = self.clone();
        let mode = mode.to_string();
        let id = id.to_string();
        self.tracker.spawn(async move {
            server.serve(pipe, mode, endpoint, Some(id)).await;
        });
        Ok(carrier_dial)
    }
    pub async fn serve(
        self: Arc<Self>,
        pipe: Pipe,
        mode: String,
        endpoint: SocketAddr,
        outbound: Option<String>,
    ) {
        let outbound = outbound.map(|network| OutboundPath {
            network,
            offer_flow_lanes: true,
        });
        self.serve_inner(
            pipe,
            mode,
            endpoint,
            IncomingPath {
                outbound,
                nomination: None,
                punch_log: None,
                collision: None,
                raw_bridge: None,
            },
        )
        .await;
    }
    pub(crate) async fn serve_collision(
        self: Arc<Self>, pipe: Pipe, mode: String, endpoint: SocketAddr, listener: Arc<CollisionListener>,
    ) {
        self.serve_inner(
            pipe,
            mode,
            endpoint,
            IncomingPath {
                outbound: None,
                nomination: None,
                punch_log: None,
                collision: Some(listener),
                raw_bridge: None,
            },
        )
        .await;
    }
    pub(crate) async fn serve_raw_bridge(
        self: Arc<Self>, pipe: Pipe, mode: String, endpoint: SocketAddr, bridge: SocketAddr, member: Option<String>,
    ) {
        self.serve_inner(
            pipe,
            mode,
            endpoint,
            IncomingPath {
                outbound: None,
                nomination: None,
                punch_log: None,
                collision: None,
                raw_bridge: Some((bridge, member)),
            },
        )
        .await;
    }
    async fn serve_inner(
        self: Arc<Self>,
        mut pipe: Pipe,
        mode: String,
        endpoint: SocketAddr,
        IncomingPath {
            outbound,
            nomination,
            mut punch_log,
            collision,
            raw_bridge,
        }: IncomingPath,
    ) {
        let route = conwu_core::id();
        let pair_log = RpcLog { events: &self.events, mode: &mode, carrier: &route, side: "host",
            collision: collision.as_ref().map(|listener| listener.path) };
        let mut delivery: Option<Arc<Running>> = None;
        let mut accepted = HashMap::<String, CancellationToken>::new();
        let mut last_valid = Instant::now();
        let mut last_route_check = Instant::now();
        let mut flow: Option<Arc<crate::flow::Group>> = None;
        let member_scope = raw_bridge.as_ref().and_then(|(_, member)| member.as_deref());
        if let Some(OutboundPath { network: id, offer_flow_lanes }) = outbound
            && let Some(running) = self.current(&id) {
                let n = running.config.read().unwrap().clone();
                if offer_flow_lanes && n.settings.stream_flow_lanes && stream_mode(&mode)
                    && let Some(profile) = n.profile.as_ref() {
                        let mut groups = self.flow_groups.lock().unwrap();
                        if groups.len() < 16
                            && let Ok(group) =
                                crate::flow::Group::client(&self, profile, &route, &pipe, endpoint)
                            {
                                groups.insert(group.key.clone(), group.clone());
                                flow = Some(group);
                            }
                    }
                if let Some(cancel) = self.attach(
                    &running,
                    &route,
                    &mode,
                    &pipe,
                    endpoint,
                    AttachedPath { flow: flow.clone(), nomination: nomination.clone(), raw_bridge: None },
                ) {
                    accepted.insert(id, cancel);
                }
            }
        loop {
            if last_route_check.elapsed() >= Duration::from_secs(1) {
                last_route_check = Instant::now();
                let pending_delivery = delivery.as_ref().is_some_and(|running| {
                    running.pair_delivery.lock().unwrap().as_ref()
                        .is_some_and(|pending| pending.carrier == route && pending.active())
                });
                let verified = accepted.keys().any(|id| self.current(id).is_some_and(|running| {
                    running.peer.lock().unwrap().as_ref().and_then(|peer| peer.routes.get(&route))
                        .is_some_and(|route| route.verified && !route.cancel.is_cancelled())
                }));
                let idle_limit = if pending_delivery { PAIR_DELIVERY_IDLE }
                    else if verified { Duration::from_secs(68) } else { Duration::from_secs(18) };
                if last_valid.elapsed() >= idle_limit {
                    break;
                }
                if !pending_delivery && !accepted.is_empty()
                    && accepted.keys().all(|id| {
                        self.current(id).is_none_or(|r| {
                            r.peer.lock().unwrap().as_ref().is_none_or(|p| {
                                p.routes.get(&route).is_none_or(|p| p.cancel.is_cancelled())
                            })
                        })
                    })
                {
                    break;
                }
            }
            if flow.as_ref().is_some_and(|g| g.cancel.is_cancelled()) {
                break;
            }
            let routes_closed = async {
                for cancel in accepted.values() { cancel.cancelled().await; }
                if delivery.as_ref().is_some_and(|running| running.pair_delivery.lock().unwrap().as_ref()
                    .is_some_and(|pending| pending.carrier == route && pending.active()))
                {
                    std::future::pending::<()>().await;
                }
            };
            let frame = tokio::select! {
                _ = self.cancel.cancelled() => break,
                _ = pipe.cancel.cancelled() => break,
                _ = routes_closed, if !accepted.is_empty() => break,
                _ = tokio::time::sleep(Duration::from_secs(3)) => continue,
                frame = pipe.rx.recv() => match frame { Some(frame) => frame, None => break },
            };
            if conwu_core::stream::is_control(&frame) && stream_mode(&mode) {
                if frame[5] == 5 {
                    let key = hex::encode(&frame[28..44]);
                    let group = self.flow_groups.lock().unwrap().get(&key).cloned();
                    if let Some(group) = group
                        && group.mode() == mode
                    {
                        let _ = group.accept_aux(&self, pipe, &frame).await;
                        return;
                    }
                    break;
                }
                if flow.is_none() && frame[5] == 1 {
                    let wire = hex::encode(&frame[8..24]);
                    if let Some(running) = self.find_wire(&wire) {
                        let n = running.config.read().unwrap().clone();
                        if n.settings.stream_flow_lanes && n.settings.mode().ok() == Some(&mode) {
                            let mut groups = self.flow_groups.lock().unwrap();
                            let key = hex::encode(&frame[28..44]);
                            if groups.len() < 16
                                && !groups.contains_key(&key)
                                && let Ok(group) = crate::flow::Group::server(
                                    &self,
                                    n.profile.as_ref().unwrap(),
                                    &route,
                                    &pipe,
                                    endpoint,
                                    &frame,
                                ) {
                                    groups.insert(group.key.clone(), group.clone());
                                    drop(groups);
                                    // Simultaneous open may already have attached the primary
                                    // route before this authenticated stream offer arrives.
                                    if accepted.contains_key(&n.id)
                                        && let Some(peer) = running.peer.lock().unwrap().as_mut()
                                        && let Some(attached) = peer.routes.get_mut(&route)
                                    {
                                        attached.tx = group.tx.clone();
                                        attached.flow = Some(group.clone());
                                    }
                                    flow = Some(group);
                                }
                        }
                    }
                } else if let Some(group) = &flow {
                    group.handle(&frame);
                }
                continue;
            }
            if frame.starts_with(b"SLP1") {
                if member_scope.is_none()
                    && self.pair_request(&frame, &pipe, &pair_log, endpoint, collision.as_deref(), &mut delivery).await {
                    last_valid = Instant::now();
                }
                continue;
            }
            let Some((wire, body)) = link::unwrap(&frame) else {
                continue;
            };
            if nomination
                .as_ref()
                .is_some_and(|(context, _, _)| context.network_id != wire)
            {
                continue;
            }
            if flow.as_ref().is_some_and(|g| g.network != wire) {
                continue;
            }
            let Some(running) = self.find_wire(&wire) else {
                continue;
            };
            let id = {
                let n = running.config.read().unwrap();
                if n.settings.mode().ok() != Some(&mode) {
                    continue;
                }
                n.id.clone()
            };
            if collision.as_ref().is_some_and(|listener| listener.network != id)
                || member_scope.is_some_and(|network| network != id) {
                continue;
            }
            if let std::collections::hash_map::Entry::Vacant(e) = accepted.entry(id) {
                let Some(cancel) = self.attach(
                    &running,
                    &route,
                    &mode,
                    &pipe,
                    endpoint,
                    AttachedPath {
                        flow: flow.clone(),
                        nomination: None,
                        raw_bridge: raw_bridge.as_ref().map(|(bridge, _)| *bridge),
                    },
                ) else {
                    continue;
                };
                e.insert(cancel);
            }
            if running.receive(body, &route, &self.events) {
                if let Some(log) = punch_log.take() {
                    log.trace.outer_path(OuterPath::read(endpoint));
                    log.trace.stage("mesh_authenticated");
                    log.trace.close("success");
                }
                last_valid = Instant::now();
            }
        }
        if let Some(flow) = flow {
            flow.close();
        }
        for id in accepted.into_keys() {
            if let Some(running) = self.current(&id)
                && let Some(peer) = running.peer.lock().unwrap().as_mut() {
                    if let Some(route) = peer.routes.remove(&route) { route.cancel.cancel(); }
                    if peer.chosen.as_ref() == Some(&route) {
                        peer.chosen = peer.routes.iter().find(|(_, route)| route.verified && !route.cancel.is_cancelled())
                            .map(|(id, _)| id.clone());
                    }
                }
        }
    }
    fn attach(
        &self,
        running: &Running,
        id: &str,
        carrier: &str,
        pipe: &Pipe,
        endpoint: SocketAddr,
        AttachedPath {
            flow,
            nomination,
            raw_bridge,
        }: AttachedPath,
    ) -> Option<CancellationToken> {
        let outer_path = OuterPath::read(endpoint);
        let n = running.config.read().unwrap();
        let mut guard = running.peer.lock().unwrap();
        let peer = guard.as_mut()?;
        if peer.routes.len() >= 8 {
            return None;
        }
        let path = uuid::Uuid::new_v4();
        let nomination = match nomination {
            Some((context, revision, remaining)) => {
                match conwu_core::path::Nomination::new(context, path, revision, remaining, true) {
                    Ok(n) => Some(n),
                    Err(_) => return None,
                }
            }
            None => None,
        };
        #[cfg(not(windows))]
        let _ = carrier;
        let route = Route {
            #[cfg(windows)]
            carrier: carrier.to_owned(),
            path,
            nomination,
            tx: flow
                .as_ref()
                .map(|f| f.tx.clone())
                .unwrap_or_else(|| pipe.tx.clone()),
            flow,
            cancel: pipe.cancel.child_token(),
            endpoint,
            outer_path,
            raw_bridge,
            challenge: i64::from_be_bytes(c::random()),
            rtt_recorded: false,
            verified: false,
            resume_probe_pending: false,
            seen: Instant::now(),
            challenged: Instant::now() - Duration::from_secs(6),
            opened: Instant::now(),
            missed_pongs: 0,
            slow_pongs: 0,
            baseline_rtt_ms: None,
        };
        if let Ok(hello) = peer.link.hello() {
            let _ = route
                .tx
                .try_send(link::wrap(&n.profile.as_ref().unwrap().pair.network, &hello).unwrap());
        }
        let cancel = route.cancel.clone();
        peer.routes.insert(id.into(), route);
        Some(cancel)
    }
    async fn pair_request(
        &self, frame: &[u8], pipe: &Pipe, log: &RpcLog<'_>, endpoint: SocketAddr, collision: Option<&CollisionListener>,
        delivery: &mut Option<Arc<Running>>,
    ) -> bool {
        let Ok(request) = pairing::decode::<Request>(frame) else {
            return false;
        };
        if !conwu_core::valid_id(&request.id) {
            return false;
        }
        let started = tokio::time::Instant::now();
        let tx = &pipe.tx;
        if request.method == "member-leave" {
            if let Some(notice) = request.departure {
                let network = notice["n"].as_str().unwrap_or("").to_string();
                let (send, recv) = oneshot::channel();
                if self
                    .events
                    .try_send(Event::Departure {
                        network,
                        notice,
                        reply: send,
                    })
                    .is_ok()
                    && let Ok(Ok(Ok(receipt))) =
                        tokio::time::timeout(Duration::from_secs(2), recv).await
                    {
                        let response = json!({"Id":request.id,"Departure":receipt});
                        if let Ok(bytes) = pairing::encode(&response) {
                            let _ = tx.try_send(bytes);
                        }
                        return true;
                    }
            }
            return false;
        }
        let mut rooms = self.rooms.lock().unwrap();
        let mut admission_target = None;
        if request.method == "join"
            && request.entry_admission
            && request.code == pairing::ENTRY_LOCATOR
        {
            let mut eligible =
                self.networks
                    .read()
                    .unwrap()
                    .iter()
                    .filter_map(|(id, running)| {
                        let n = running.config.read().unwrap();
                        let p = n.profile.as_ref()?;
                        if !n.enabled
                            || n.paused
                            || p.owner_private.is_empty()
                            || p.directory.as_ref()?.closed
                            || !request.target_network.is_empty()
                                && request.target_network != p.pair.network
                        {
                            return None;
                        }
                        let known =
                            request.identity.as_ref().is_some_and(|i| {
                                i.valid(&request.commitment)
                                    && identity::network_id(&i.public_key).ok().is_some_and(
                                        |device| {
                                            p.directory.as_ref().unwrap().members.iter().any(|m| {
                                                m.slot != p.member.slot && m.device == device
                                            })
                                        },
                                    )
                            });
                        let former = request
                            .rejoin
                            .as_ref()
                            .is_some_and(|p2| p2["Network"] == p.pair.network);
                        if p.directory.as_ref().unwrap().members.len() >= 2 && !known && !former {
                            return None;
                        }
                        if rooms.get(id).is_some_and(|PairRoom { host, .. }| {
                            host.ticket.expires > unix_seconds()
                                && host.state.outcome.is_empty()
                                && (!host.state.approved || !host.delivered)
                                && !host.state.candidate.is_empty()
                                && (!host.entry_admission
                                    || host.state.guest_commitment != request.commitment)
                        }) {
                            return None;
                        }
                        Some((
                            if known {
                                0
                            } else if former {
                                1
                            } else {
                                2
                            },
                            id.clone(),
                        ))
                    })
                    .collect::<Vec<_>>();
            eligible.sort();
            if let Some((_, id)) = eligible.first() {
                admission_target = Some(id.clone());
                if !rooms.get(id).is_some_and(|PairRoom { host, .. }| {
                    host.entry_admission
                        && host.ticket.expires > unix_seconds()
                        && host.state.outcome.is_empty()
                        && !host.state.approved
                }) && let Ok(mut host) = Host::new(
                    &self.device_name.read().unwrap(),
                    Some(&self.node_private.read().unwrap()),
                ) {
                    host.entry_admission = true;
                    rooms.insert(id.clone(), PairRoom::new(host, String::new()));
                }
            } else {
                return false;
            }
        }
        let mut ignored = "room_not_found";
        for (network, room) in rooms.iter_mut() {
            if collision.is_some_and(|listener| listener.network != *network) {
                continue;
            }
            if admission_target.as_ref().is_some_and(|id| id != network) {
                continue;
            }
            let host = &room.host;
            let matches = if request.method == "join" {
                request.entry_admission == host.entry_admission
                    && request.code
                        == if host.entry_admission {
                            pairing::ENTRY_LOCATOR
                        } else {
                            &host.ticket.code
                        }
            } else {
                request.room == host.ticket.room
            };
            if !matches {
                continue;
            }
            let running = self.current(network);
            let wire = running
                .as_ref()
                .and_then(|r| {
                    r.config
                        .read()
                        .unwrap()
                        .profile
                        .as_ref()
                        .map(|p| p.pair.network.clone())
                })
                .unwrap_or_default();
            // A lost reveal reply can be retried after the operator has approved it.
            let raw_pair = (raw_tcp_mode(log.mode) || collision.is_some()) && !request.entry_admission;
            let replay = if raw_pair && request.method == "reveal" && host.state.approved
                && !request.public_key.is_empty() && request.public_key == host.state.guest_public
            {
                Some(Request { method: "poll".into(), public_key: String::new(), ..request.clone() })
            } else { None };
            let decoded = match room.reply(replay.as_ref().unwrap_or(&request), &wire) {
                Ok(reply) => reply,
                Err(reason) => {
                    ignored = reason;
                    continue;
                }
            };
            let Ok(reply) = pairing::encode(&decoded) else {
                ignored = "reply_encode_failed";
                continue;
            };
            let host = &room.host;
            let first_ticket = collision.is_some() && decoded.ticket.is_some();
            if first_ticket && collision.is_some_and(|listener| !listener.claim(log.carrier, &pipe.cancel)) {
                log.record(&request, started, None, "ignored", Some("collision_carrier_unavailable"));
                return false;
            }
            let valid_reveal = raw_pair && request.method == "reveal" && decoded.error.is_empty() && !host.delivered;
            if (first_ticket || valid_reveal) && let Some(running) = &running {
                let mut pending = running.pair_delivery.lock().unwrap();
                if pending.as_ref().is_none_or(|old| old.carrier == log.carrier || !old.active()) {
                    if pending.as_ref().is_none_or(|old| !old.matches(log.carrier, &host.ticket)) {
                        *pending = Some(PendingDelivery::new(log.carrier, &host.ticket, &pipe.cancel));
                    }
                    *delivery = Some(running.clone());
                }
            }
            match tx.try_send(reply) {
                Ok(()) => {
                    let (status, reason) = reply_status(&request, &decoded);
                    log.record(&request, started, None, status, reason);
                    if status == "received" && let Some(running) = &running {
                        let settings = running.config.read().unwrap();
                        if settings.settings.tcp_peer_reflexive
                            && running.reconnect.lock().unwrap().authenticated_endpoint(endpoint, &settings.bootstrap)
                        {
                            let _ = self.events.try_send(Event::PathDiagnostic(json!({"event":"prflx_promoted",
                                "network_id":network,"flow":"first_pair","carrier":log.carrier,"endpoint":endpoint})));
                        }
                    }
                    if matches!(status, "received" | "terminal") && let Some(running) = &running
                    {
                        let mut delivery = running.pair_delivery.lock().unwrap();
                        if let Some(pending) = delivery.as_mut().filter(|pending| pending.matches(log.carrier, &host.ticket)) {
                            pending.finish();
                            running.refresh.notify_one();
                        }
                    }
                    if log.mode == "mimic" && decoded.ticket.is_some() && let Some(running) = &running {
                        let port = running.config.read().unwrap().settings.listen_port;
                        if let Some(control) = self.raw_controls.lock().unwrap().get(&(log.mode.to_owned(), port)) {
                            control.ticket_queued(endpoint);
                        }
                    }
                }
                Err(error) => {
                    let reason = match error {
                        mpsc::error::TrySendError::Full(_) => "reply_queue_full",
                        mpsc::error::TrySendError::Closed(_) => "carrier_closed",
                    };
                    log.record(&request, started, None, "send_failed", Some(reason));
                }
            }
            return true;
        }
        log.record(&request, started, None, "ignored", Some(ignored));
        false
    }
    pub fn pairing(&self, id: &str) -> Value {
        if let Some(v) = self.guest_states.read().unwrap().get(id) {
            return v.clone();
        }
        if let Some(room) = self.rooms.lock().unwrap().get(id) {
            let PairRoom { host, code, .. } = room;
            let s = &host.state;
            let expired = host.ticket.expires <= unix_seconds();
            let active = !expired && !host.delivered && s.outcome.is_empty();
            let pending = active && !s.approved && !s.candidate.is_empty();
            let (phase, message) = if host.delivered && s.approved {
                ("Completed", "已批准，网络配置已交付")
            } else if s.outcome == "Rejected" {
                ("Rejected", "已拒绝申请")
            } else if s.outcome == "Cancelled" {
                ("Cancelled", "申请已取消")
            } else if expired {
                ("Expired", "配对会话已过期")
            } else if s.approved {
                ("Delivering", "已批准，正在交付网络配置")
            } else if pending {
                ("Pending", "请核对校验码后批准")
            } else {
                ("Waiting", "等待另一台设备输入直连码")
            };
            // The room remains available for configuration/ACK retries even
            // after the user has decided. A delivery is not another approval.
            let compact = code.split_once('@').map_or(code.as_str(), |(compact, _)| compact);
            let short = crate::assistance::short_code(compact);
            let coordinated = short || DirectCode::import(compact).is_ok_and(|code| code.coordinator);
            return json!({"active":active,"pending":pending,"phase":phase,"approved":s.approved,"delivered":host.delivered,"outcome":s.outcome,"owner":true,"code":compact,"shareCode":code,"verification":host.sas().unwrap_or_default(),"candidate":s.candidate,"peerName":s.guest_name,"expires":s.expires,"state":message,"format":if short {"short"} else {"compact"},"method":if coordinated {"coordinator"} else {"direct"},"coordinated":coordinated,"direct":true,"proposedIp":s.requested_ip});
        }
        Value::Null
    }
    pub fn create_code(
        self: &Arc<Self>,
        id: &str,
        endpoint: SocketAddr,
        name: &str,
        node_private: &str,
    ) -> Result<String> {
        let running = self.current(id).context("请先启动该网络")?;
        let n = running.config.read().unwrap();
        let p = n.profile.as_ref().unwrap();
        ensure!(
            !p.owner_private.is_empty() && !n.paused,
            "请在主机连接网络后生成直连码"
        );
        let mut rooms = self.rooms.lock().unwrap();
        if let Some(PairRoom { host: prior, .. }) = rooms.get(id) {
            ensure!(
                !prior.state.approved || prior.delivered || prior.ticket.expires <= unix_seconds(),
                "上一台设备仍在接收批准信息"
            );
        }
        let host = Host::new(name, Some(node_private))?;
        let code = DirectCode {
            endpoint,
            mode: p.pair.mode.clone(),
            room: host.ticket.code.clone(),
            punch: p.pair.mode == "mimic"
                && n.settings.discovery_mode == "pkarr"
                && !n.settings.existing_only(),
            coordinator: false,
        }
        .issue()?;
        rooms.insert(id.into(), PairRoom::new(host, code.clone()));
        drop(rooms);
        drop(n);
        if let Some(previous) = self.assists.lock().unwrap().remove(id) {
            previous.cancel();
        }
        if DirectCode::import(&code)?.punch {
            self.first_contact(id, code.clone())?;
        }
        Ok(code)
    }
    fn first_contact(self: &Arc<Self>, id: &str, code: String) -> Result<()> {
        let running = self.current(id).context("网络已移除")?;
        let stop = running.cancel.child_token();
        let seed = c::hash(format!("conwu-mimic-first-contact-v1/{code}").as_bytes());
        let source = pkarr::source(&seed);
        if let Some(old) = self.assists.lock().unwrap().insert(id.into(), stop.clone()) {
            old.cancel();
        }
        let engine = self.clone();
        let id = id.to_owned();
        let gateways = running
            .config
            .read()
            .unwrap()
            .settings
            .pkarr_gateways
            .clone();
        self.tracker.spawn(async move {
            let until=unix_seconds()+300;let mut targets=std::collections::HashSet::new();
            while unix_seconds()<until&&!stop.is_cancelled() {
                if let Ok(record)=tokio::select!{_=stop.cancelled()=>break,r=engine.pkarr.resolve(&source,"mimic",&gateways)=>r} {
                    let a=record.announcement;
                    if a.state.as_deref()==Some("conwu-mimic-first-contact-v1")&&a.endpoints.len()==1&&a.expires<=unix_seconds()+100
                        && let Ok(peer)=crate::assistance::candidate(&a.endpoints[0])
                            && crate::discovery::public(peer.ip())&&(targets.contains(&peer)||targets.len()<8){targets.insert(peer);let _=engine.punch_unpaired(&id,peer,None).await;}
                }
                tokio::select!{_=stop.cancelled()=>break,_=tokio::time::sleep(Duration::from_secs(4))=>{}}
            }
        });
        Ok(())
    }
    async fn observe_pair_endpoint(&self, running: &Running, network: &Arc<Network>, mode: &str)
        -> Result<discovery::TcpAddresses>
    {
        let mut current = running.tcp_observation.lock().await;
        if running.invalidate_stun.swap(false, std::sync::atomic::Ordering::AcqRel) { current.take(); }
        ensure!(Arc::ptr_eq(network, &running.config.read().unwrap()), "网络设置已改变，请重新生成直连码");
        let port = network.settings.listen_port;
        if let Some(path) = current.as_ref().filter(|path| path.local.port() == port && discovery::public(path.mapped.ip())) {
            let addresses = path.addresses();
            *running.observed_tcp.write().unwrap() = Some(addresses);
            return Ok(addresses);
        }
        current.take();
        let path = discovery::observe_tcp_invite(port, &network.settings.tcp_stun, self, mode).await?;
        ensure!(discovery::public(path.mapped.ip()), "TCP STUN 未返回公网地址");
        let addresses = path.addresses();
        *current = Some(path);
        *running.observed_tcp.write().unwrap() = Some(addresses);
        Ok(addresses)
    }

    pub async fn assist_code(
        self: &Arc<Self>,
        id: &str,
        endpoint: Option<SocketAddr>,
        name: &str,
        node_private: &str,
    ) -> Result<()> {
        let running = self.current(id).context("网络已移除")?;
        let n = running.config.read().unwrap().clone();
        ensure!(
            n.enabled && !n.paused && n.profile.as_ref().is_some_and(|profile| !profile.owner_private.is_empty()),
            "请在主机连接网络后生成直连码"
        );
        let mode = n.settings.mode()?;
        let locator = crate::assistance::InviteLocator::new(
            &n.settings.service,
            &n.settings.certificate_pin,
        )?;
        let automatic = n.settings.manual_endpoint.is_empty();
        let native_port = n.settings.listen_port;
        let client = locator.connect().await?;
        let gateway = automatic.then(|| self.gateway_endpoint(&n.settings)).flatten();
        let direct_paths = automatic.then(|| self.local_direct_paths(&n, discovery::local_route(client.endpoint).ok()));
        let fast_available = gateway.is_some() || direct_paths.as_ref().is_some_and(|paths| !paths.is_empty());
        let trickle = automatic && client.endpoint.is_ipv4() && !n.settings.tcp_stun.is_empty()
            && fast_available && running.observed_tcp.read().unwrap().is_none()
            && client.supports_candidate_trickle().await;
        let mut same_source = if !automatic || client.endpoint.is_ipv6() || n.settings.tcp_stun.is_empty() || trickle {
            None
        } else {
            match self.observe_pair_endpoint(&running, &n, mode).await {
                Ok(path) => Some(path),
                Err(_) if fast_available => None,
                Err(error) => return Err(error),
            }
        };
        let endpoint = same_source.map(|path| path.mapped).or(endpoint).filter(|_| client.endpoint.is_ipv4());
        let gateway = gateway.or_else(|| automatic.then(|| self.gateway_endpoint(&n.settings)).flatten())
            .filter(|_| client.endpoint.is_ipv4());
        let endpoint = endpoint.or(gateway);
        ensure!(endpoint.is_some() || direct_paths.as_ref().is_some_and(|paths| !paths.is_empty()),
            "尚未取得可用的直连候选，请检查本机监听与协调入口");
        let prediction = same_source.filter(|_| stream_mode(mode) && automatic)
            .and_then(|path| tcp_prediction::ObservedPath::new(path.local, path.mapped, path.observer));
        let probe = same_source.map(|path| crate::assistance::ProbePlan::new(mode, path.observer));
        let probe_hash = probe.as_ref().map(crate::assistance::ProbePlan::hash).transpose()?;
        let host = Host::new(name, Some(node_private))?;
        let mut create = json!({
            "Endpoint":endpoint.map(|endpoint| endpoint.to_string()).unwrap_or_default(),"HostRoom":host.ticket.code,"Commitment":host.key.commitment,
            "Mode":mode,"Ready":true,"TcpPrediction":prediction.is_some() || trickle && stream_mode(mode),
            "RawHostPrediction":legacy_raw_prediction(mode) && n.settings.manual_endpoint.is_empty(),
            "RawMultiCandidate":true,"RawRoundSync":true,"MimicEndpointRotation":mode == "mimic","ProbePlan":probe,"ProbeHash":probe_hash
        });
        if let Some(gateway) = gateway { create["GatewayEndpoint"] = json!(gateway); }
        if let Some(paths) = &direct_paths {
            create["DirectPaths"] = json!(1);
            create["LanEndpoints"] = json!(paths.lan);
            if paths.ipv6.is_some() && client.ipv6_local_ip().is_some() {
                create[crate::assistance::ipv6_open::CAPABILITY] = json!(1);
            }
            if client.endpoint.is_ipv6() && paths.ipv6.is_some() {
                create["Ipv6ListenPort"] = json!(native_port);
            }
        }
        if trickle { create[crate::assistance::TRICKLE] = json!(1); }
        if automatic && (probe.is_some() || trickle) {
            if legacy_raw_prediction(mode) { create["RawPairRoles"] = json!(1); }
            crate::assistance::raw_collision::advertise(&mut create, mode, n.settings.disable_symmetric_collision);
        }
        create[crate::assistance::FORECAST_CAPABILITY] = json!(1);
        create["HostAckV1"] = json!(1);
        create[crate::assistance::PREPARE_RENEWAL] = json!(1);
        let (state, retries) = client.create_pair_room(create).await?;
        if direct_paths.as_ref().is_some_and(|paths| paths.ipv6.is_some()) {
            let _ = client.register_ipv6(&state, native_port).await;
        }
        if retries > 0 {
            let _ = self.events.try_send(Event::Log { level: "INFO".into(),
                text: format!("协调配对创建房间重试 {retries} 次后成功") });
        }
        let confirmed = crate::assistance::ProbePlan::read(&state, mode)?;
        ensure!(confirmed == probe, "协调器返回了不同的 TCP STUN 探测配置");
        let room = state["Room"].as_str().filter(|s| crate::assistance::short_code(s)).context("辅助会话编号无效")?;
        let locator_endpoint = if client.endpoint.is_ipv6() {
            SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), client.endpoint.port())
        } else { client.endpoint };
        let code = DirectCode { endpoint: locator_endpoint, mode: mode.into(), room: room.into(),
            punch: false, coordinator: true }.issue()?;
        let code = locator.share_code(&code);
        let ticket_expires = host.ticket.expires;
        {
            let mut rooms = self.rooms.lock().unwrap();
            ensure!(Arc::ptr_eq(&n, &running.config.read().unwrap()), "网络设置已改变，请重新生成直连码");
            if let Some(PairRoom { host: prior, .. }) = rooms.get(id) {
                ensure!(
                    !prior.state.approved || prior.delivered || prior.ticket.expires <= unix_seconds(),
                    "上一台设备仍在接收批准信息"
                );
            }
            rooms.insert(id.into(), PairRoom::new(host, code));
        }
        let stop = running.cancel.child_token();
        if let Some(prior) = self.assists.lock().unwrap().insert(id.into(), stop.clone()) {
            prior.cancel();
        }
        if probe.is_some()
            && let Some(path) = prediction.or_else(|| {
                same_source.filter(|_| legacy_raw_prediction(mode))
                    .and_then(|path| tcp_prediction::ObservedPath::new(path.local, path.mapped, path.observer))
            })
        {
            let engine = self.clone();
            let stop = stop.clone();
            self.tracker.spawn(async move { engine.prewarm_pair_prediction(path, &stop).await; });
        }
        let pending_sample = trickle.then(|| {
            let (send, receive) = oneshot::channel();
            let (engine, running, network, stop) = (self.clone(), running.clone(), n.clone(), stop.clone());
            let mode = mode.to_owned();
            self.tracker.spawn(async move {
                let result = tokio::select! {
                    _ = stop.cancelled() => return,
                    result = engine.observe_pair_endpoint(&running, &network, &mode) => result,
                };
                let _ = send.send(result.ok());
            });
            receive
        });
        let engine = self.clone();
        let id = id.to_owned();
        let transport_stop = running.cancel.clone();
        self.tracker.spawn(async move {
            let _stop_on_exit = stop.clone().drop_guard();
            let mut state = state;
            let commitment = state["Commitment"].clone();
            let mut pending_sample = pending_sample;
            let mut publish_probe: Option<(Value, Option<discovery::TcpAddresses>)> = None;
            let key = state["Room"].as_str().unwrap().to_owned();
            let mut ticket_expires = ticket_expires;
            let mut invitation_expires = state["Expires"].as_i64().unwrap_or(0);
            let mut signaling_expires = invitation_expires;
            let set_ticket_expiry = |expires| {
                let mut rooms = engine.rooms.lock().unwrap();
                if let Some(PairRoom { host, .. }) = rooms.get_mut(&id)
                    && commitment == host.key.commitment.as_str()
                    && host.state.guest_public.is_empty()
                {
                    host.ticket.expires = expires;
                    host.state.expires = expires;
                }
            };
            let mut ack_for: Option<(String, SocketAddr)> = None;
            let mut endpoint = endpoint;
            let mut reported_change = None;
            let mut drift_checks = 0;
            let mut poll_failures = 0u32;
            let mut prior = uuid::Uuid::nil();
            let mut prior_started = Instant::now();
            let mut retry = String::new();
            let mut guest_endpoint = None;
            let mut probe_stop = stop.child_token();
            let mut mimic_task = None::<tokio::task::JoinHandle<()>>;
            let mut previous_mimic = None;
            let mut ipv6_generation = None;
            loop {
                if signaling_expires <= unix_seconds() {
                    engine.pair_log("INFO", "首配主机结束 reason=invitation_expired".into());
                    break;
                }
                // Retire only the coordinator probe. The selected collision listener
                // owns its bridge through the approval and credential exchange.
                if engine.rooms.lock().unwrap().get(&id)
                    .is_none_or(|room| !room.host.state.guest_public.is_empty())
                {
                    engine.pair_log("INFO", "首配主机结束 reason=room_removed_or_commitment_revealed".into());
                    break;
                }
                if let Some(sample) = pending_sample.as_mut() {
                    let observation = match sample.try_recv() {
                        Ok(observation) => Some(observation),
                        Err(oneshot::error::TryRecvError::Closed) => Some(None),
                        Err(oneshot::error::TryRecvError::Empty) => None,
                    };
                    if let Some(observation) = observation {
                        let plan = observation.map(|path| crate::assistance::ProbePlan::new(
                            state["Mode"].as_str().unwrap_or_default(), path.observer));
                        let hash = plan.as_ref().and_then(|plan| plan.hash().ok());
                        publish_probe = Some((json!({"Endpoint":observation.map(|path| path.mapped),
                            "ProbePlan":plan,"ProbeHash":hash}), observation));
                        pending_sample = None;
                    }
                }
                let mut input = json!({"Token":state["Token"],"Ready":true,"RetryRound":retry,"ProbeHash":state["ProbeHash"]});
                if let Some((probe, _)) = &publish_probe { input["TrickleProbe"] = probe.clone(); }
                if automatic && client.endpoint.is_ipv4() {
                    let config = running.config.read().unwrap().clone();
                    input["GatewayEndpoint"] = json!(engine.gateway_endpoint(&config.settings));
                }
                if let Some((generation, guest)) = &ack_for {
                    input["HostAckFor"] = json!(generation);
                    input["AckEndpoint"] = json!(guest);
                    let listening = state["Mode"].as_str().is_some_and(|mode| {
                        engine.listeners.lock().unwrap().get(&(mode.to_owned(), native_port))
                            .is_some_and(|listener| !listener.cancel.is_cancelled() && !listener.finished.is_cancelled())
                    });
                    if !listening { input["Ready"] = json!(false); }
                    if automatic && let Some(previous) = same_source {
                        let mut live = *running.observed_tcp.read().unwrap();
                        live = live.filter(|p| p.local.port() == native_port && p.observer == previous.observer);
                        let current_endpoint = live.map(|p| p.mapped);
                        if current_endpoint != endpoint && (reported_change.is_none() || current_endpoint != reported_change) {
                            let refresh = async {
                                let mut observation = running.tcp_observation.lock().await;
                                let config = running.config.read().unwrap().clone();
                                let fresh = discovery::refresh_or_observe_tcp(observation.take(), native_port,
                                    &config.settings.tcp_stun, &engine, config.settings.mode()?, same_source.map(|p| p.observer)).await?;
                                let addresses = fresh.addresses();
                                *observation = Some(fresh);
                                *running.observed_tcp.write().unwrap() = Some(addresses);
                                Ok::<_, anyhow::Error>(addresses)
                            };
                            live = tokio::select! {
                                _ = stop.cancelled() => break,
                                result = tokio::time::timeout(Duration::from_secs(3), refresh) => result.ok().and_then(Result::ok),
                            };
                        }
                        if let Some(path) = live.filter(|p| p.local.port() == native_port
                            && same_source.is_some_and(|old| old.observer == p.observer)) {
                            same_source = Some(path);
                        } else { live = None; input["Ready"] = json!(false); }
                        match changed_host_port(endpoint, live.map(|p| p.mapped), reported_change, &mut drift_checks) {
                            Ok(Some(mapped)) => {
                                if reported_change != Some(mapped) {
                                    engine.pair_log("INFO", format!("主机端点漂移 generation={generation} refresh={drift_checks}/2"));
                                }
                                input["NextHostEndpoint"] = json!(mapped);
                                input["Ready"] = json!(false);
                                reported_change = Some(mapped);
                            }
                            Ok(None) => {}
                            Err(reason) => {
                                engine.pair_log("WARN", format!("首配主机结束 generation={generation} reason={reason}"));
                                break;
                            }
                        }
                    }
                }
                let sent = Instant::now();
                let updated = tokio::select! {_=stop.cancelled()=>break,r=client.room(&key,&input)=>r};
                let round_trip = sent.elapsed();
                if let Ok(mut updated) = updated {
                    poll_failures = 0;
                    let matching = ["Room", "Token", "HostRoom", "Commitment", "Mode"]
                        .iter().all(|k| updated[*k] == state[*k]);
                    if !matching { engine.pair_log("WARN", "首配主机结束 reason=room_binding_changed".into()); break; }
                    if let Some((published, observation)) = publish_probe.take() {
                        if updated["ProbePending"] == true || updated["ProbeHash"] != published["ProbeHash"]
                            || updated["ProbePlan"] != published["ProbePlan"]
                        {
                            engine.pair_log("WARN", "首配主机结束 reason=trickle_probe_mismatch".into());
                            break;
                        }
                        if let Some(observation) = observation {
                            same_source = Some(observation);
                            endpoint = Some(observation.mapped);
                        }
                        state["ProbeHash"] = updated["ProbeHash"].clone();
                        state["ProbePlan"] = updated["ProbePlan"].clone();
                    } else if updated["ProbePlan"] != state["ProbePlan"] || updated["ProbeHash"] != state["ProbeHash"] {
                        engine.pair_log("WARN", "首配主机结束 reason=room_binding_changed".into());
                        break;
                    }
                    if updated["Ipv6OpenRequested"] == true
                        && let Some(generation) = updated["GuestGeneration"].as_str()
                        && ipv6_generation.as_deref() != Some(generation)
                    {
                        ipv6_generation = Some(generation.to_owned());
                        let (engine, client, state, parent, setup) =
                            (engine.clone(), client.clone(), updated.clone(), transport_stop.clone(), stop.clone());
                        let mode = state["Mode"].as_str().unwrap_or_default().to_owned();
                        let tracker = engine.tracker.clone();
                        tracker.spawn(async move {
                            let result = tokio::select! {
                                _ = setup.cancelled() => return,
                                result = engine.pair_ipv6_open(&client, &state, &mode, &parent) => result,
                            };
                            if let Ok((peer, pipe)) = result { engine.serve(pipe, mode, peer, None).await; }
                        });
                    }
                    if let Some(end) = updated["PreparationExpires"].as_i64()
                        && end > invitation_expires && end <= state["Expires"].as_i64().unwrap_or(0) + crate::assistance::RENEW_SECONDS
                    {
                        invitation_expires = end;
                        signaling_expires = end;
                        ticket_expires = end;
                        set_ticket_expiry(end);
                    }
                    let round_expiry = if updated[crate::assistance::raw_collision::EXTENDED_CAPABILITY] == 1
                        && crate::assistance::raw_collision::enabled(&updated)
                    {
                        let limit = invitation_expires.saturating_add(
                            crate::assistance::raw_collision::ROUND_LIFETIME.as_secs() as i64 + 1);
                        updated["Expires"].as_i64().unwrap_or(invitation_expires).clamp(invitation_expires, limit)
                    } else { invitation_expires };
                    if round_expiry != signaling_expires {
                        signaling_expires = round_expiry;
                        set_ticket_expiry(if round_expiry > invitation_expires { round_expiry } else { ticket_expires });
                    }
                    let reported = updated["HostEndpoint"].as_str().and_then(|s| s.parse::<SocketAddr>().ok());
                    if reported_change.is_some() && reported == reported_change {
                        endpoint = reported;
                        reported_change = None;
                    }
                    if reported != endpoint {
                        engine.pair_log("WARN", "建网轮询结束：登记端点与本机观测不一致".into());
                        break;
                    }
                    let guest = updated["GuestEndpoint"].as_str()
                        .and_then(|s| crate::assistance::candidate(s).ok());
                    let next_ack = updated["GuestGeneration"].as_str().filter(|s| conwu_core::valid_id(s))
                        .zip(guest).map(|(s, endpoint)| (s.to_owned(), endpoint));
                    let generation_changed = next_ack != ack_for;
                    if generation_changed {
                        if let Some((generation, _)) = &next_ack {
                            engine.pair_log("INFO", format!("首配主机看到申请 generation={generation}"));
                        }
                        ack_for = next_ack;
                    }
                    if guest != guest_endpoint || generation_changed {
                        guest_endpoint = guest;
                        prior = uuid::Uuid::nil();
                        retry.clear();
                        probe_stop.cancel();
                    }
                    match crate::assistance::Schedule::read_for_host(&updated, round_trip, prior, prior_started) {
                        Ok(crate::assistance::Schedule::Waiting) if !prior.is_nil() => {
                            probe_stop.cancel();
                            prior = uuid::Uuid::nil();
                            retry.clear();
                        }
                        Ok(crate::assistance::Schedule::Expired(round)) => {
                            probe_stop.cancel();
                            retry = round.to_string();
                        }
                        Ok(crate::assistance::Schedule::Ready(round, delay)) if round != prior => {
                            if let Some(peer) = guest {
                                if let Some((old_peer, old_round)) = previous_mimic {
                                    probe_stop.cancel();
                                    if let Some(task) = mimic_task.take() { let _ = task.await; }
                                    let control = engine.raw_controls.lock().unwrap().get(&("mimic".into(), native_port)).cloned();
                                    if let Some(control) = control
                                        && let Err(error) = control.discard_pair_probe(old_peer, old_round).await {
                                        tracing::warn!(%error, "Mimic 旧轮次清理尚未确认");
                                        tokio::time::sleep(Duration::from_millis(400)).await;
                                        continue;
                                    }
                                }
                                prior = round;
                                prior_started = Instant::now();
                                retry.clear();
                                probe_stop.cancel();
                                probe_stop = stop.child_token();
                                let host = engine.clone();
                                let task_id = id.clone();
                                let token = probe_stop.clone();
                                let transport_stop = transport_stop.clone();
                                let client = client.clone();
                                let running = running.clone();
                                let source = same_source.map(|path| path.local);
                                let prediction = prediction.and_then(|old| {
                                    if updated["TcpPrediction"] != true { return None; }
                                    if updated["HostAckV1"] != 1 { return Some(old); }
                                    same_source.and_then(|p| tcp_prediction::ObservedPath::new(p.local, p.mapped, p.observer))
                                });
                                let raw_roles = tcp_prediction::raw_pair_roles(&updated);
                                updated["LocalPathSummary"] = json!({
                                    "role":"host", "localLan":direct_paths.as_ref().map(|p| p.lan.len()),
                                    "localIpv6":direct_paths.as_ref().map(|p| usize::from(p.ipv6.is_some())),
                                    "localIpv4":usize::from(endpoint.is_some()), "registeredIpv4":usize::from(reported.is_some()),
                                    "registeredLan":updated["HostPaths"]["Lan"].as_array().map(Vec::len),
                                    "registeredIpv6":updated["HostPaths"].as_object().map(|_| usize::from(updated["HostPaths"]["Ipv6"].is_string())),
                                    "attemptedLan":0,"attemptedIpv6":0,"reason":"passive_listener"
                                });
                                let mimic_pair = updated["Mode"] == "mimic" && (updated["RawMultiCandidate"] == true || raw_roles);
                                let task = engine.tracker.spawn(async move {
                                    tokio::select! {_=token.cancelled()=>return,_=tokio::time::sleep(delay)=>{}}
                                    updated["LocalPathSummary"]["attemptedIpv4"] = json!(1);
                                    host.pair_log("INFO", format!("首配主机启动 round={round} generation={} {}",
                                        updated["GuestGeneration"].as_str().unwrap_or("legacy"), direct_paths::summary_fields(&updated["LocalPathSummary"])));
                                    if raw_roles || updated["Mode"].as_str().is_some_and(legacy_raw_prediction) && updated["RawHostPrediction"] == true {
                                        let result = tokio::select! {
                                            _=token.cancelled()=>return,
                                            result=host.raw_pair_probe(&task_id, peer, (&client, &updated), round, same_source, &token)=>result,
                                        };
                                        if let Err(error) = result {
                                            host.pair_log("WARN", format!("首配主机 round={round} 预测结束：{}",
                                                crate::logging::redact(&error.to_string())));
                                        }
                                        return;
                                    }
                                    let deadline = tokio::time::Instant::now() + coordinated_first_contact(&updated);
                                    let ordinary = tokio::select! {
                                        _=token.cancelled()=>return,
                                        result=tokio::time::timeout_at(deadline, host.punch_unpaired_round(&task_id,peer,source,round))=>result,
                                    };
                                    if let Some(path) = prediction
                                        && match ordinary { Err(_) => true, Ok(Err(ref error)) => error.is::<transport::TcpOpenError>(), _ => false }
                                    {
                                        tokio::select! {
                                            _=token.cancelled()=>return,
                                            _=tokio::time::sleep_until(deadline)=>{}
                                        }
                                        let config = running.config.read().unwrap().clone();
                                        let result = host.predict_room_path(
                                            &task_id, &client, &updated, crate::runtime::tcp_prediction::RoomPath { owner: true, path, observation: &running.tcp_observation, target: peer, round, stun_servers: &config.settings.tcp_stun }, &token,
                                        ).await;
                                        match result {
                                            Ok(Some((socket, collision))) => {
                                                let mode = updated["Mode"].as_str().unwrap_or_default();
                                                if let Ok(remote) = socket.peer_addr()
                                                    && let Ok(pipe) = transport::socket_pipe(socket, &transport_stop)
                                                {
                                                    if let Some(path) = collision {
                                                        host.serve_collision(pipe, mode.into(), remote,
                                                            Arc::new(CollisionListener::new(&task_id, path))).await;
                                                    } else {
                                                        host.serve(pipe, mode.into(), remote, None).await;
                                                    }
                                                }
                                            }
                                            Ok(None) => {}
                                            Err(error) => {
                                                if error.is::<discovery::StunLeaseLost>() {
                                                    running.refresh.notify_one();
                                                }
                                                tracing::debug!(
                                                    reason = %crate::logging::redact(&error.to_string()),
                                                    "首次配对 TCP 预测未完成"
                                                );
                                            }
                                        }
                                    }
                                });
                                if mimic_pair {
                                    previous_mimic = Some((peer, round));
                                    mimic_task = Some(task);
                                }
                            }
                        }
                        Err(e) => { engine.pair_log("WARN", format!("建网调度无效：{e}")); break; }
                        _ => {}
                    }
                } else {
                    poll_failures = poll_failures.saturating_add(1);
                    if poll_failures.is_power_of_two() {
                        engine.pair_log("WARN", format!("建网轮询连续失败次数={poll_failures}"));
                    }
                }
                tokio::select! {_=stop.cancelled()=>break,_=tokio::time::sleep(Duration::from_millis(400))=>{}}
            }
            probe_stop.cancel();
            if signaling_expires > invitation_expires { set_ticket_expiry(ticket_expires); }
            if stop.is_cancelled() {
                engine.pair_log("INFO", format!("首配主机结束 round={prior} reason=invitation_cancelled"));
            }
            let _ = client.room(&key,&json!({"Token":state["Token"],"Close":true})).await;
        });
        Ok(())
    }
    async fn punch_unpaired(
        self: &Arc<Self>,
        id: &str,
        endpoint: SocketAddr,
        source: Option<SocketAddr>,
    ) -> Result<()> {
        self.punch_unpaired_round(id, endpoint, source, uuid::Uuid::nil()).await
    }

    async fn punch_unpaired_round(
        self: &Arc<Self>, id: &str, endpoint: SocketAddr, source: Option<SocketAddr>, round: uuid::Uuid,
    ) -> Result<()> {
        let running = self.current(id).context("网络已移除")?;
        let n = running.config.read().unwrap().clone();
        let mode = n.settings.mode()?;
        if stream_mode(mode) {
            let local = source.or_else(|| running.observed_tcp.read().unwrap().map(|observed| observed.local));
            let local = match local.filter(|source| source.port() == n.settings.listen_port) {
                Some(local) => local,
                None => SocketAddr::new(discovery::local_route(endpoint)?, n.settings.listen_port),
            };
            let pipe = transport::connect_from(endpoint, local, &running.cancel)
            .await?;
            let engine = self.clone();
            let mode = mode.to_owned();
            self.tracker.spawn(async move {
                engine.serve(pipe, mode, endpoint, None).await;
            });
        } else {
            let control = self
                .raw_controls
                .lock()
                .unwrap()
                .get(&(mode.to_owned(), n.settings.listen_port))
                .cloned()
                .context("此原始承载尚无同步探测控制句柄")?;
            control.round_punch(endpoint, round).await?;
        }
        Ok(())
    }
    fn pair_log(&self, level: &str, text: String) {
        let event = Event::Log { level: level.into(), text };
        if let Err(mpsc::error::TrySendError::Full(event)) = self.events.try_send(event) {
            let events = self.events.clone();
            self.tracker.spawn(async move { let _ = events.send(event).await; });
        }
    }
    async fn network_loop(self: Arc<Self>, running: Arc<Running>, adapter: Arc<dyn Adapter>) {
        const ADAPTER_BATCH: usize = 64;
        let mut timer = tokio::time::interval(Duration::from_millis(1));
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut drain_again = false;
        let mut read_retry = None::<(Instant, String)>;
        let mut last_control = Instant::now() - Duration::from_secs(10);
        let mut last_metadata = Instant::now() - Duration::from_secs(10);
        let mut metadata_revision = 0;
        let mut projection_ports = [None; 3];
        let mut projection_sent_at = Instant::now();
        let mut projection_route = None;
        let mut announced_directory = None;
        loop {
            tokio::select! {
                biased;
                _ = running.cancel.cancelled() => break,
                _ = tokio::task::yield_now(), if drain_again => {}
                _ = timer.tick(), if !drain_again => {}
            }
            drain_again = false;
            let n = running.config.read().unwrap().clone();
            let Some(profile) = n.profile.as_ref() else {
                break;
            };
            let mut peer_guard = running.peer.lock().unwrap();
            let Some(peer) = peer_guard.as_mut() else {
                continue;
            };
            mobility::finish_drain(peer, &n.id, &self.events);
            if peer.link.connected() {
                for route in peer.routes.values_mut() {
                    if let Some(nomination) = route.nomination.as_mut() {
                        for control in nomination.tick() {
                            if let Ok(Some(frame)) = peer.link.control(&control) {
                                let _ = route
                                    .tx
                                    .try_send(link::wrap(&profile.pair.network, &frame).unwrap());
                            }
                        }
                        if nomination.stage == conwu_core::path::Stage::Cancelled {
                            route.cancel.cancel();
                        }
                    }
                }
            }
            if last_control.elapsed() >= Duration::from_secs(1) {
                last_control = Instant::now();
                let mode = n.settings.mode().unwrap_or_default();
                let path = peer.chosen.as_ref().and_then(|id| peer.routes.get(id))
                    .and_then(|route| route.outer_path).map(|path| path.kind);
                let interval = {
                    let mut mobility = running.mobility.lock().unwrap();
                    if let Some(path) = *running.observed_tcp.read().unwrap()
                        && let Some((fingerprint, edm)) = self.tcp_prediction.keepalive_profile(path)
                    {
                        mobility.observed(fingerprint, edm);
                    }
                    mobility.interval(mode, path)
                };
                let idle_timeout = interval * 3 + Duration::from_secs(3);
                peer.link.set_idle_timeout(idle_timeout);
                peer.routes.retain(|_, r| {
                    let budget = if r.verified { idle_timeout } else { Duration::from_secs(15) };
                    let active = !r.cancel.is_cancelled() && r.seen.elapsed() < budget;
                    if !active { r.cancel.cancel(); }
                    active
                });
                for route in peer.routes.values_mut() {
                    let message = if !peer.link.connected() {
                        peer.link.hello().ok()
                    } else {
                        let retry = if route.verified { interval } else { Duration::from_secs(5) };
                        if route.verified && route.challenged.elapsed() < retry { continue; }
                        if route.challenged.elapsed() >= retry {
                            if route.verified && !route.rtt_recorded {
                                route.missed_pongs = route.missed_pongs.saturating_add(1);
                            }
                            route.challenge = i64::from_be_bytes(c::random());
                            route.challenged = Instant::now();
                            route.rtt_recorded = false;
                        }
                        peer.link.probe(route.challenge).ok().flatten()
                    };
                    if let Some(m) = message {
                        let _ = route
                            .tx
                            .try_send(link::wrap(&profile.pair.network, &m).unwrap());
                    }
                }
                if peer
                    .chosen
                    .as_ref()
                    .is_none_or(|id| peer.routes.get(id).is_none_or(|r| !r.verified))
                {
                    peer.chosen = peer
                        .routes
                        .iter()
                        .find(|(_, r)| r.verified)
                        .map(|(id, _)| id.clone());
                }
                let authenticated = peer.chosen.is_some() && peer.link.connected();
                if authenticated && n.settings.ct_mesh
                    && let Some(offer) = peer.ct.tick(&peer.link, &n.settings, !profile.owner_private.is_empty())
                    && let Ok(Some(frame)) = peer.link.synchronize(&offer)
                    && let Some(route) = peer.chosen.as_ref().and_then(|id| peer.routes.get(id))
                {
                    let _ = route.tx.try_send(link::wrap(&profile.pair.network, &frame).unwrap());
                }
                let connected = authenticated && (!n.settings.ct_mesh || peer.ct.ready());
                if connected && !n.paused && !running.pair_delivery_pending() {
                    let degraded = peer.chosen.as_ref().and_then(|id| peer.routes.get(id)).and_then(|route| {
                        if route.missed_pongs >= 2 { Some("keepalive_loss") }
                        else if route.slow_pongs >= 3 { Some("latency_regression") }
                        else { None }
                    });
                    if let Some(reason) = degraded {
                        running.request_prewarm_on(peer, profile, &n.id, reason, &self.events);
                    }
                }
                if !n.paused { running.service_prewarm(peer, profile, &n.id, &self.events); }
                if connected {
                    use crate::projection::Endpoint;
                    let allowed = n.enabled && !n.paused && n.projection.allowed;
                    let (legacy, sunshine, companion) = if allowed {
                        (
                            running.projection_listener.lock().unwrap().port(n.projection.port),
                            running.projection_sunshine.lock().unwrap().port(crate::projection::SUNSHINE_PORT),
                            running.projection_companion.lock().unwrap().live_port(),
                        )
                    } else {
                        (0, 0, 0)
                    };
                    if let Some(route) = peer.chosen.as_ref().and_then(|id| peer.routes.get(id)) {
                        let refresh = projection_route != peer.chosen || projection_sent_at.elapsed() >= Duration::from_secs(1);
                        for (index, (port, endpoint)) in [
                            (legacy, Endpoint::Legacy(legacy)),
                            (sunshine, Endpoint::Sunshine(sunshine)),
                            (companion, Endpoint::Companion(companion)),
                        ].into_iter().enumerate() {
                            let last = &mut projection_ports[index];
                            if (port != 0 || last.is_some_and(|port| port != 0))
                                && (refresh || *last != Some(port))
                                && let Ok(Some(frame)) = peer
                                    .link
                                    .synchronize(&crate::projection::announce(endpoint))
                            {
                                let _ = route
                                    .tx
                                    .try_send(link::wrap(&profile.pair.network, &frame).unwrap());
                                *last = Some(port);
                            }
                        }
                        if refresh {
                            projection_route.clone_from(&peer.chosen);
                            projection_sent_at = Instant::now();
                        }
                    }
                }
                let mut metrics = running.metrics.write().unwrap();
                if metrics.connected != connected {
                    if connected {
                        running.reconnect.lock().unwrap().connected();
                        running.collision_backoff.connected();
                        running.member_readiness.lock().unwrap().take();
                        if let Ok(mode) = n.settings.mode()
                            && let Some(retry) = self.listener_retries.lock().unwrap()
                                .get_mut(&(mode.to_owned(), n.settings.listen_port))
                        {
                            retry.authenticated();
                        }
                    }
                    if !connected {
                        running.reconnect.lock().unwrap().disconnected();
                        if !n.paused && remote_member(profile).is_some() {
                            let mut mobility = running.mobility.lock().unwrap();
                            if mobility.idle_disconnected(interval) {
                                let _ = self.events.try_send(Event::PathDiagnostic(json!({"event":"keepalive_tightened",
                                    "network_id":n.id,"previous_ms":interval.as_millis(),
                                    "interval_ms":mobility.interval(mode, path).as_millis()})));
                            }
                        }
                        // A healthy channel may use a 60-second discovery
                        // interval. Loss must wake that sleeper immediately
                        // so both NATs can take part in the next round.
                        running.refresh.notify_one();
                    }
                    let path = peer.chosen.as_ref().and_then(|id| peer.routes.get(id)).and_then(|route| route.outer_path);
                    let message = if connected {
                        path.map_or_else(|| "已建立直连".to_owned(),
                            |path| format!("已建立直连（{} {}）", path.kind, path.endpoint))
                    } else {
                        "直连已中断，正在恢复".to_owned()
                    };
                    let _ = self.events.try_send(Event::Log {
                        level: "INFO".into(),
                        text: format!("网络 {}：{message}", n.name),
                    });
                }
                if connected && !metrics.connected {
                    metrics.since = unix_seconds();
                }
                metrics.connected = connected;
                metrics.active_ct_profile = peer.ct.active_profile();
                metrics.phase = if n.paused {
                    "已断开连接，保持入口与控制信息更新"
                } else if connected {
                    "已直连"
                } else {
                    "等待对方上线"
                }
                .into();
                if let Some(id) = &peer.chosen {
                    let endpoint = peer.routes[id].endpoint;
                    metrics.endpoint = if endpoint.ip().is_unspecified() {
                        String::new()
                    } else {
                        endpoint.to_string()
                    };
                    metrics.stream_flows=peer.routes[id].flow.as_ref().map(|f|f.status()).unwrap_or_else(||json!({"negotiated":false,"connections":1,"splitActive":false,"rejectedPackets":0}));
                }
                let directory_signature = profile.directory.as_ref().map(|directory| &directory.signature);
                if connected && (last_metadata.elapsed() >= interval || announced_directory.as_ref() != directory_signature) {
                    last_metadata = Instant::now();
                    announced_directory = directory_signature.cloned();
                    metadata_revision = (unix_seconds() * 1000).max(metadata_revision + 1);
                    let own = metrics.local_endpoints.clone();
                    let name = self.device_name.read().unwrap().clone();
                    let source = c::unb64(&n.pkarr_seed)
                        .ok()
                        .and_then(|s| s.as_slice().try_into().ok())
                        .map(|s| pkarr::source(&s));
                    let announcement = conwu_core::metadata::Announcement {
                        slot: profile.member.slot,
                        device: profile.member.device.clone(),
                        revision: metadata_revision,
                        expires: unix_seconds() + 120,
                        endpoint: own
                            .iter()
                            .find(|s| s.parse::<SocketAddr>().is_ok_and(|e| e.is_ipv4()))
                            .cloned()
                            .unwrap_or_default(),
                        name,
                        boot_id: Some(running.boot),
                        traversal: running.mobility.lock().unwrap().goal().map(|goal| json!({"Prewarm":goal.id})),
                        direct_paths: None,
                        pkarr_source: source,
                        existing_endpoints: Some(own),
                        gateway_endpoint: metrics.gateway_endpoint.map(|endpoint| endpoint.to_string()),
                        existing_entry_only: n.settings.existing_only(),
                        connection_paused: n.paused,
                    };
                    if let Ok(envelope) =
                        conwu_core::metadata::Envelope::seal(profile, &announcement)
                    {
                        let snapshot = conwu_core::metadata::Snapshot {
                            capabilities: Default::default(),
                            traversal: vec![],
                            directory: profile.directory.clone().unwrap(),
                            nodes: vec![envelope],
                        };
                        if let Ok(frames) = conwu_core::metadata::frames(&snapshot) {
                            for frame in frames {
                                if let Ok(Some(m)) = peer.link.synchronize(&frame)
                                    && let Some(route) =
                                        peer.chosen.as_ref().and_then(|id| peer.routes.get(id))
                                    {
                                        let _ = route.tx.try_send(
                                            link::wrap(&profile.pair.network, &m).unwrap(),
                                        );
                                    }
                            }
                        }
                    }
                }
            }
            let mut addresses = None;
            let mut sent = 0;
            let mut dropped = 0;
            if read_retry
                .as_ref()
                .is_some_and(|(at, _)| Instant::now() < *at)
            {
                continue;
            }
            let mut adapter_error = None;
            for index in 0..ADAPTER_BATCH {
                let packet = match adapter.read() {
                    Ok(Some(p)) => p,
                    Ok(None) => break,
                    Err(e) => {
                        adapter_error = Some(e.to_string());
                        break;
                    }
                };
                // Large video bursts can fill a batch before the next Windows timer tick.
                // Yield between full batches so carrier tasks can empty their output queues.
                drain_again = index + 1 == ADAPTER_BATCH;
                if n.paused || !n.enabled || !link::valid_packet(&packet) {
                    dropped += 1;
                    continue;
                }
                let (local, remote) = *addresses.get_or_insert_with(|| {
                    let local = profile.local_ip().unwrap().octets();
                    let remote = remote_member(profile)
                        .map(|member| member_ip(profile, &member).unwrap().octets());
                    (local, remote)
                });
                if packet[12..16] != local {
                    dropped += 1;
                    continue;
                }
                let Some(remote) = remote else {
                    continue;
                };
                if packet[16..20] != remote {
                    continue;
                }
                let Some(route) = peer.chosen.as_ref().and_then(|id| peer.routes.get(id)) else {
                    dropped += 1;
                    continue;
                };
                let lane = if route.flow.as_ref().is_some_and(|f| f.negotiated()) {
                    conwu_core::stream::lane(&packet)
                } else {
                    0
                };
                let data = if n.settings.ct_mesh {
                    if peer.link.connected() && route.verified { peer.ct.seal(&packet) } else { None }
                } else {
                    peer.link.data(&packet, lane).ok().flatten()
                };
                if let Some(bytes) = data {
                    if route
                        .tx
                        .try_send(link::wrap(&profile.pair.network, &bytes).unwrap())
                        .is_ok()
                    {
                        crate::uu::observe(&n.id, &packet, true);
                        sent += packet.len() as u64;
                    } else {
                        dropped += 1;
                    }
                }
            }
            if sent != 0 || dropped != 0 || adapter_error.is_some() || read_retry.is_some() {
                if sent != 0 { running.mobility.lock().unwrap().data(); }
                let mut metrics = running.metrics.write().unwrap();
                metrics.sent += sent;
                metrics.dropped += dropped;
                if let Some(error) = adapter_error {
                    // Keep the owner and LUID across transient device state
                    // changes. Retry only reads, never rebuild from the media loop.
                    metrics.error.clone_from(&error);
                    read_retry = Some((Instant::now() + Duration::from_secs(1), error));
                } else if let Some((_, old)) = read_retry.take()
                    && metrics.error == old
                {
                    metrics.error.clear();
                }
            }
        }
    }
    fn member_readiness(&self, running: &Running, reason: &str) {
        {
            let mut previous = running.member_readiness.lock().unwrap();
            // Record transitions so an offline peer cannot flood the INFO archive.
            if previous.as_deref() == Some(reason) { return; }
            *previous = Some(reason.to_owned());
        }
        let _ = self.events.try_send(Event::PathDiagnostic(json!({"event":"member_readiness",
            "network_id":running.config.read().unwrap().id,"reason":reason})));
    }

    async fn coordinate_member(
        self: &Arc<Self>, running: &Arc<Running>, network: &Network, profile: &Profile,
        (endpoints, mapping): (&[SocketAddr], Option<discovery::TcpAddresses>),
        client_cache: &mut Option<MemberCoordinator>,
        raw_reconnect: &mut tcp_prediction::RawMemberReconnect,
    ) -> bool {
        let prewarm = running.mobility.lock().unwrap().goal();
        let prewarm_after = prewarm.map(|goal| goal.began);
        if network.paused || running.metrics.read().unwrap().connected && prewarm_after.is_none() || remote_member(profile).is_none() {
            raw_reconnect.take();
            return false;
        }
        if prewarm.is_some_and(|goal| tokio::time::Instant::now() >= goal.deadline()) { return true; }
        if prewarm_after.is_some() && tcp_prediction::member_link_verified_since(running, None, prewarm_after) {
            return true;
        }
        if !running.reconnect.lock().unwrap().delay().is_zero() {
            if prewarm.is_none() { self.member_readiness(running, "retry_backoff"); }
            return true;
        }
        let public_v4 = |endpoint: &SocketAddr| endpoint.is_ipv4() && (discovery::public(endpoint.ip())
            || cfg!(test) && self.memory && endpoint.ip().is_loopback());
        let mode = profile.pair.mode.as_str();
        let Ok(reservation) = running.dialing.clone().try_lock_owned() else {
            if prewarm.is_none() { self.member_readiness(running, "dial_in_progress"); }
            return true;
        };
        let (request, finished, retry_raw, retire_raw) = {
            let state = running.reconnect.lock().unwrap();
            let (request, finished) = state.report();
            (request, finished, state.private_raw(), state.retiring_raw_listener())
        };
        let isolated_raw = mode == "mimic" || (retry_raw || prewarm_after.is_some()) && mode == "phantun";
        let temporary = isolated_raw || prewarm_after.is_some();
        if prewarm.is_none() && isolated_raw && retire_raw {
            if !self.retire_failed_raw_listener(running, mode, network.settings.listen_port) {
                return true;
            }
            if request.is_cancelled() { return true; }
            running.reconnect.lock().unwrap().retire_raw_listener(false);
        }
        let needs_dedicated_sample = isolated_raw && prewarm.is_none()
            && !mapping.is_some_and(|base| public_v4(&base.mapped))
            && !network.settings.tcp_stun.is_empty();
        let (mut endpoint, prediction, binding) = if let Some(goal) = prewarm {
            let prepared = tokio::select! {
                _ = running.cancel.cancelled() => return false,
                _ = request.cancelled() => return true,
                result = tokio::time::timeout_at(goal.deadline(), raw_reconnect.prepare_dedicated(Some(goal.id), self, mode, &network.settings)) => result,
            };
            let (observed, route, reused) = match prepared {
                Ok(Ok(result)) => result,
                failure => {
                    let reason = match failure {
                        Ok(Err(error)) => crate::logging::redact(&format!("{error:#}")),
                        Err(_) => "warmup_deadline".into(),
                        Ok(Ok(_)) => unreachable!(),
                    };
                    running.prewarm_progress(goal, &self.events, "egress_unavailable", json!({"reason":reason,"local_ready":false}));
                    running.reconnect.lock().unwrap().waiting_for_peer(&request);
                    return false;
                }
            };
            let ready = public_v4(&observed.mapped);
            if !reused || !ready {
                running.prewarm_progress(goal, &self.events, "egress_resolved", json!({
                    "interface":route.interface,"gateway":route.gateway,"local":observed.local,
                    "mapped":observed.mapped,"observer":observed.observer,"local_ready":ready,
                    "reason":(!ready).then_some("stun_mapping_not_public"),
                }));
            }
            if !ready {
                raw_reconnect.take();
                return false;
            }
            (observed.mapped, tcp_prediction::ObservedPath::for_report(observed, observed.mapped), Some((goal.id, route)))
        } else if needs_dedicated_sample {
            // The isolated helper signs and uses its own measured tuple. A stale
            // listener lease must not prevent it from reporting this endpoint.
            let prepared = tokio::select! {
                _ = running.cancel.cancelled() => return false,
                _ = request.cancelled() => return true,
                result = raw_reconnect.prepare_dedicated(None, self, mode, &network.settings) => result,
            };
            match prepared {
                Ok((observed, _, _)) if public_v4(&observed.mapped) => (
                    observed.mapped, tcp_prediction::ObservedPath::for_report(observed, observed.mapped), None),
                _ => {
                    // A configured public entry can still run a non-predictive round.
                    let Some(endpoint) = endpoints.iter().copied().find(public_v4) else {
                        self.member_readiness(running, "local_mapping_unavailable");
                        running.reconnect.lock().unwrap().waiting_for_peer(&request);
                        return false;
                    };
                    (endpoint, None, None)
                }
            }
        } else {
            let Some(endpoint) = mapping.map(|path| path.mapped).filter(public_v4)
                .or_else(|| endpoints.iter().copied().find(public_v4)) else {
                self.member_readiness(running, "local_mapping_unavailable");
                running.reconnect.lock().unwrap().waiting_for_peer(&request);
                return false;
            };
            let prediction = mapping.filter(|observed| {
                isolated_raw || stream_mode(mode) || self.raw_controls.lock().unwrap()
                    .get(&(mode.to_owned(), network.settings.listen_port))
                    .is_some_and(|control| control.source == observed.local && control.confirms_syn)
            }).and_then(|observed| tcp_prediction::ObservedPath::for_report(observed, endpoint));
            (endpoint, prediction, None)
        };
        let prediction = prediction.filter(|_| stream_mode(mode) || legacy_raw_prediction(mode));
        if prewarm.is_none() && temporary && !needs_dedicated_sample && let Some(base) = prediction {
            let prepared = tokio::select! {
                _ = running.cancel.cancelled() => return false,
                _ = request.cancelled() => return true,
                result = raw_reconnect.prepare(base, network.settings.local_port_range) => result,
            };
            match prepared {
                Ok(mapped) => endpoint = mapped,
                Err(error) => {
                    self.member_readiness(running, "rotated_mapping_unavailable");
                    tracing::debug!(mode, reason = %crate::logging::redact(&error.to_string()), "成员重连的新 STUN 映射未就绪");
                    running.reconnect.lock().unwrap().waiting_for_peer(&request);
                    return false;
                }
            }
        }
        if !temporary || prediction.is_none() {
            raw_reconnect.take();
        }
        let settings = &network.settings;
        let cached = client_cache.as_ref().filter(|cached| cached.service == settings.service
            && cached.pin == settings.certificate_pin && cached.binding == binding).map(|cached| cached.client.clone());
        let opened = cached.is_none();
        if opened && let Some(goal) = prewarm {
            running.prewarm_progress(goal, &self.events, "member_reporting", json!({"endpoint":endpoint,"local_ready":true}));
        }
        let negotiate = async {
            let client = match (cached, binding) {
                (Some(client), _) => client,
                (None, Some((_, route))) => crate::assistance::Client::open_member_from(&settings.service, &settings.certificate_pin, route.source).await?,
                (None, None) => crate::assistance::Client::open(&settings.service, &settings.certificate_pin, false).await?,
            };
            let (state, rtt) = client
                .member(
                    profile,
                    running.boot,
                    endpoint,
                    crate::assistance::MemberPoll {
                        wait: true,
                        prediction: prediction.is_some(),
                        finished,
                        collision: crate::assistance::raw_collision::supported(mode) && !settings.disable_symmetric_collision,
                    },
                )
                .await?;
            Ok::<_, anyhow::Error>((client, state, rtt))
        };
        let result = tokio::select! {
            _ = running.cancel.cancelled() => return false,
            _ = request.cancelled() => {
                if let Some(goal) = prewarm {
                    running.prewarm_progress(goal, &self.events, "member_report_cancelled", json!({"local_ready":true}));
                }
                return true;
            }
            result = negotiate => result,
        };
        let (client, state, rtt) = match result {
            Ok(result) => result,
            Err(error) => {
                if transient_signal(&error) { *client_cache = None; }
                if let Some(goal) = prewarm {
                    running.prewarm_progress(goal, &self.events, "member_report_failed", json!({
                        "local_ready":true,"endpoint":endpoint,"reason":crate::logging::redact(&error.to_string()),
                    }));
                }
                if prewarm.is_none() { self.member_readiness(running, "report_failed"); }
                tracing::debug!(reason = %crate::logging::redact(&error.to_string()), "未取得成员协调响应");
                running.reconnect.lock().unwrap().waiting_for_peer(&request);
                return false;
            }
        };
        if opened {
            *client_cache = Some(MemberCoordinator { service: settings.service.clone(), pin: settings.certificate_pin.clone(), binding, client: client.clone() });
        }
        if state["Version"] != 1 || state["Mode"] != mode {
            if let Some(goal) = prewarm {
                running.prewarm_progress(goal, &self.events, "member_report_failed", json!({"reason":"invalid_coordinator_response"}));
            }
            return false;
        }
        let schedule = crate::assistance::Schedule::read(&state, rtt);
        let peer = state["PeerEndpoint"].as_str().and_then(|value| crate::assistance::candidate(value).ok()).filter(public_v4);
        let (Ok(crate::assistance::Schedule::Ready(round, delay)), Some(peer)) = (&schedule, peer) else {
            let reason = match schedule {
                Ok(crate::assistance::Schedule::Waiting) => state["MemberReadiness"].as_str().unwrap_or("peer_not_ready"),
                Ok(crate::assistance::Schedule::Ready(..)) => "invalid_peer_endpoint",
                Ok(crate::assistance::Schedule::Expired(_)) => "schedule_expired",
                Err(_) => "invalid_schedule",
            };
            if let Some(goal) = prewarm {
                running.prewarm_progress(goal, &self.events, "member_wait_peer", json!({
                    "local_ready":true,"endpoint":endpoint,"rtt_ms":rtt.as_millis(),
                    "reason":reason,"round":state["Round"],"server_wait_ms":state["ServerWaitMilliseconds"],
                }));
            } else { self.member_readiness(running, reason); }
            running.reconnect.lock().unwrap().waiting_for_peer(&request);
            return true;
        };
        let (round, delay) = (*round, *delay);
        let peer_boot = state["PeerBoot"].as_str().and_then(|id| id.parse().ok());
        let collision_deadline = crate::assistance::raw_collision::member_deadline(&state, rtt);
        let collision_deadline = collision_deadline.filter(|_| crate::assistance::raw_collision::supported(mode) && !settings.disable_symmetric_collision);
        let admitted = {
            let mut reconnect = running.reconnect.lock().unwrap();
            let admitted = reconnect.begin(round, peer_boot, &request);
            if admitted.is_ok() && collision_deadline.is_some() {
                reconnect.preserve_collision_round(peer_boot);
            }
            admitted
        };
        if let Some(goal) = prewarm {
            running.prewarm_progress(goal, &self.events, if admitted.is_ok() { "member_scheduled" } else { "member_schedule_rejected" }, json!({
                "round":round,"endpoint":endpoint,"peer_endpoint":peer,"peer_boot":peer_boot,
                "local_ready":true,"peer_ready":true,"prediction":state["TcpPrediction"],
                "collision":collision_deadline.is_some(),"rtt_ms":rtt.as_millis(),
                "reason":admitted.err(),"server_wait_ms":state["ServerWaitMilliseconds"],
            }));
        }
        if prewarm.is_none() { self.member_readiness(running, admitted.err().unwrap_or("scheduled")); }
        if admitted.is_err() { return true; }
        let predicts = prediction.is_some() && state["TcpPrediction"] == true;
        let path = prediction.filter(|_| predicts);
        let private = (temporary && prediction.is_some()).then(|| raw_reconnect.take()).flatten();
        let (raw_private, tcp_private) = if isolated_raw { (private, None) } else { (None, private) };
        let engine = self.clone();
        let running = running.clone();
        let id = network.id.clone();
        let mode = mode.to_owned();
        let lifetime = raw_private.is_some()
            .then(|| running.raw_reconnect_workers.token());
        self.tracker.spawn(async move {
            let _lifetime = lifetime;
            let dial = async {
                if let Some(goal) = prewarm {
                    return Some(engine.dial_replacement(&running, &mode, peer, goal, &request, None).await.unwrap_or(false));
                }
                let result = tokio::select! {
                    _ = running.cancel.cancelled() => return None,
                    _ = request.cancelled() => return None,
                    result = engine.dial_reserved(&id, peer, &running) => result,
                };
                match result {
                    Ok(Some(dial)) => {
                        let deadline = tokio::time::Instant::now() + Duration::from_secs(18);
                        Some(dial.authenticate_until(&running, &request, deadline).await)
                    }
                    Err(_) if raw_tcp_mode(&mode) => Some(false),
                    _ => None,
                }
            };
            let attempt = async {
                if tcp_prediction::member_link_verified_since(&running, None, prewarm_after) { return RoundOutcome::Connected; }
                let path = path.map(|path| tcp_private.as_ref().map_or(path, |prepared| prepared.path));
                if let Some(path) = path {
                    let trace = tcp_prediction::diagnostics::Trace::new(round, "reconnect", "member", &mode).for_network(&id);
                    match engine.predict_member_path(&running, &client, path, crate::runtime::tcp_prediction::RemotePath { target: peer, trace: &trace, state: &state, collision_deadline, request: &request, warmup: tcp_private.as_ref(), prewarm_after }).await {
                        Ok(true) => return RoundOutcome::Connected,
                        Ok(false) => {},
                        Err(error) => tracing::debug!(%round, reason = %crate::logging::redact(&error.to_string()), "成员预测未完成"),
                    }
                    if trace.dual_prediction_stopped() || trace.repeated_resets()
                        || trace.random_rechecked() && trace.dialed_registered_endpoint()
                    { return RoundOutcome::Cooldown; }
                    if trace.native_sampling_failed() { return RoundOutcome::NativeResample; }
                    if trace.tried_collision() {
                        return if mode == "tcp" && prewarm.is_none() { RoundOutcome::NativeCollisionMiss } else { RoundOutcome::RawTimedOut };
                    }
                    let registered = trace.dialed_registered_endpoint();
                    if matches!(mode.as_str(), "phantun" | "conwutun") && (trace.raw_reconnect_timed_out() || registered) {
                        return RoundOutcome::RawTimedOut;
                    }
                    if registered { return RoundOutcome::CandidatesTried; }
                    if !trace.used_candidates() { return RoundOutcome::Resample; }
                    return match dial.await {
                        Some(true) => RoundOutcome::Connected,
                        Some(false) => RoundOutcome::RawTimedOut,
                        None => RoundOutcome::CandidatesTried,
                    };
                }
                match dial.await {
                    Some(true) => RoundOutcome::Connected,
                    Some(false) => RoundOutcome::RawTimedOut,
                    None => RoundOutcome::Resample,
                }
            };
            let started = tokio::select! {
                _ = running.cancel.cancelled() => false,
                _ = request.cancelled() => false,
                _ = tokio::time::sleep(delay) => true,
            };
            let result = if !started {
                None
            } else if let Some(private) = raw_private {
                let trace = tcp_prediction::diagnostics::Trace::new(round, "reconnect", "member", &mode).for_network(&id);
                Some(match engine.predict_private_raw_member(&running, &client, private, &mode, crate::runtime::tcp_prediction::MemberPrediction { target: peer, trace: &trace, prediction: predicts, state: &state, collision_deadline, request: &request, prewarm_after }).await {
                    Ok(true) => RoundOutcome::Connected,
                    result => {
                        if let Err(error) = result {
                            tracing::debug!(%round, reason = %crate::logging::redact(&error.to_string()), "独立接收器成员重连未完成");
                        }
                        if trace.dual_prediction_stopped() || trace.repeated_resets()
                            || trace.random_rechecked() && trace.dialed_registered_endpoint()
                        { RoundOutcome::Cooldown }
                        else if trace.tried_collision() || trace.used_candidates() || trace.dialed_registered_endpoint() {
                            RoundOutcome::CandidatesTried
                        } else { RoundOutcome::Resample }
                    }
                })
            } else {
                Some(attempt.await)
            };
            let outcome = result.map(|outcome| {
                if tcp_prediction::member_link_verified_since(&running, None, prewarm_after) { RoundOutcome::Connected } else { outcome }
            });
            let cancelled = if running.cancel.is_cancelled() {
                Some("network_stopped")
            } else if request.is_cancelled() && !matches!(outcome, Some(RoundOutcome::Connected)) {
                Some("round_cancelled")
            } else {
                None
            };
            if let Some(goal) = prewarm {
                if !matches!(outcome, Some(RoundOutcome::Connected)) {
                    running.mobility.lock().unwrap().failed_round(goal);
                }
                running.prewarm_progress(goal, &engine.events, "member_round_finished", json!({
                    "round":round,
                    "outcome":outcome.filter(|_| cancelled.is_none()).map_or_else(|| "Cancelled".into(), |outcome| format!("{outcome:?}")),
                    "cancelled":cancelled.is_some(),"reason":cancelled,
                }));
            }
            if let Some(outcome) = outcome.filter(|_| cancelled.is_none()) {
                running.reconnect.lock().unwrap().complete(round, &request, outcome);
            }
            drop(reservation);
            running.refresh.notify_one();
        });
        true
    }

    async fn dial_replacement(
        self: &Arc<Self>, running: &Arc<Running>, mode: &str, peer: SocketAddr,
        goal: mobility::Goal, request: &CancellationToken, source: Option<SocketAddr>,
    ) -> Result<bool> {
        let stop = running.cancel.child_token();
        let cleanup = stop.clone().drop_guard();
        let began = Instant::now();
        let (listen_port, range, coordinated) = {
            let network = running.config.read().unwrap();
            let settings = &network.settings;
            (settings.listen_port, settings.local_port_range, settings.discovery_mode == "coordinator" && !settings.existing_only())
        };
        let deadline = if coordinated {
            (tokio::time::Instant::now() + Duration::from_secs(4)).min(goal.deadline())
        } else {
            goal.deadline()
        };
        let connect = async {
            let route = tokio::task::spawn_blocking(move || discovery::physical_route(peer)).await??;
            let local = match source {
                Some(local) => {
                    ensure!(local.ip() == route.source, "协商备用源地址已迁移到其他物理出口");
                    local
                }
                None => SocketAddr::new(route.source, if peer.is_ipv4() && (range.is_some() || raw_tcp_mode(mode)) {
                    crate::raw::free_tcp_in(range, &[listen_port])?
                } else { 0 }),
            };
            running.prewarm_progress(goal, &self.events, "direct_dial", json!({
                "peer_endpoint":peer,"local":local,"interface":route.interface,"gateway":route.gateway,
            }));
            if stream_mode(mode) { transport::connect_from(peer, local, &stop).await }
            else { crate::raw::connect_direct_from(self, mode, peer, local, &stop, "备用路径预热").await }
        };
        let connected = tokio::select! {
            _ = request.cancelled() => Ok(Err(anyhow::anyhow!("request_cancelled"))),
            result = tokio::time::timeout_at(deadline, connect) => result,
        };
        let pipe = match connected {
            Ok(Ok(pipe)) => pipe,
            failure => {
                let error = match failure {
                    Ok(Err(error)) => error,
                    Err(_) => anyhow::anyhow!("direct_connect_timeout"),
                    Ok(Ok(_)) => unreachable!(),
                };
                running.prewarm_progress(goal, &self.events, "direct_dial_failed", json!({
                    "peer_endpoint":peer,"duration_ms":began.elapsed().as_millis(),"reason":crate::logging::redact(&format!("{error:#}")),
                }));
                return Err(error);
            }
        };
        let closed = pipe.cancel.clone();
        let id = running.config.read().unwrap().id.clone();
        self.tracker.spawn(self.clone().serve(pipe, mode.into(), peer, Some(id)));
        let auth_deadline = (tokio::time::Instant::now() + Duration::from_secs(5)).min(deadline);
        let failure = tokio::select! {
            _ = request.cancelled() => Some("request_cancelled"),
            _ = closed.cancelled() => Some("carrier_closed_before_authentication"),
            result = tcp_prediction::wait_for_member_link_since(running, auth_deadline, Some(peer), Some(goal.began)) =>
                (!result).then_some("member_authentication_timeout"),
        };
        if failure.is_none() { cleanup.disarm(); }
        running.prewarm_progress(goal, &self.events, if failure.is_none() { "direct_authenticated" } else { "direct_dial_failed" }, json!({
            "peer_endpoint":peer,"duration_ms":began.elapsed().as_millis(), "reason":failure,
        }));
        Ok(failure.is_none())
    }

    async fn announce_member(
        &self,
        running: &Running,
        network: &Network,
        profile: &Profile,
        (own, mapping): (&[SocketAddr], Option<discovery::TcpAddresses>),
        paths: Option<&DirectPaths>,
        gateway: Option<SocketAddr>,
    ) {
        let name = self.device_name.read().unwrap().clone();
        let announcement = conwu_core::metadata::Announcement {
            slot: profile.member.slot,
            device: profile.member.device.clone(),
            revision: tcp_prediction::diagnostics::unix_ms(),
            expires: unix_seconds() + 120,
            endpoint: gateway.or_else(|| mapping.map(|path| path.mapped)).or_else(|| own.iter().find(|e| e.is_ipv4()).copied())
                .map(|endpoint| endpoint.to_string()).unwrap_or_default(),
            name: name.clone(),
            boot_id: Some(running.boot),
            traversal: running.mobility.lock().unwrap().goal().map(|goal| json!({"Prewarm":goal.id})),
            direct_paths: paths.and_then(|paths| serde_json::to_value(paths).ok()),
            pkarr_source: None,
            existing_endpoints: Some(own.iter().take(8).map(ToString::to_string).collect()),
            gateway_endpoint: gateway.map(|endpoint| endpoint.to_string()),
            existing_entry_only: false,
            connection_paused: network.paused,
        };
        if let Ok(envelope) = conwu_core::metadata::Envelope::seal(profile, &announcement) {
            let exchange = crate::coordinator::exchange(&network.settings, profile, &envelope, &name);
            if let Ok(snapshot) = tokio::select! { _ = running.cancel.cancelled() => return, result = exchange => result } {
                self.note_peer_snapshot(running, profile, &snapshot);
                // A signed watch is safe once the coordinator has accepted this
                // boot's announcement under the directory the runtime is using.
                if snapshot.directory.members.contains(&profile.member)
                    && snapshot.nodes.iter().any(|node| {
                        node.slot == envelope.slot && node.device == envelope.device
                            && node.revision == envelope.revision && node.data == envelope.data
                            && node.signature == envelope.signature
                    })
                    && profile.directory.as_ref().is_some_and(|prior|
                        conwu_core::metadata::successor(&snapshot.directory, prior).is_ok())
                {
                    *running.coordinator_publication.write().unwrap() = Some(CoordinatorPublication {
                        service: network.settings.service.clone(),
                        certificate_pin: network.settings.certificate_pin.clone(),
                        directory_signature: snapshot.directory.signature.clone(),
                    });
                }
                tokio::select! {
                    _ = running.cancel.cancelled() => {},
                    _ = self.events.send(Event::Snapshot { id: network.id.clone(), snapshot }) => {},
                }
            }
        }
    }

    async fn discovery_loop(self: Arc<Self>, running: Arc<Running>) {
        let mut last_publish = 0i64;
        let mut last_sequence = 0i64;
        let mut last_own = Vec::new();
        let mut last_ack = uuid::Uuid::nil();
        let mut candidate_attempts = CandidateAttempts::default();
        let mut last_connected_since = 0;
        let mut mimic_bootstrap_wait = None;
        let mut raw_reconnect = tcp_prediction::RawMemberReconnect::default();
        let mut member_client = None;
        let mut announced_endpoints = Vec::new();
        let mut candidate_route = None;
        let mut prior_route = None;
        loop {
            if running.pair_delivery_pending() {
                tokio::select! {
                    _ = running.cancel.cancelled() => break,
                    _ = running.refresh.notified() => {},
                    _ = tokio::time::sleep(Duration::from_millis(350)) => {},
                }
                continue;
            }
            let n = running.config.read().unwrap().clone();
            let Some(profile) = n.profile.as_ref() else {
                break;
            };
            let mode = n.settings.mode().unwrap();
            let connected = running.metrics.read().unwrap().connected;
            let coordinated = n.settings.discovery_mode == "coordinator"
                && !n.settings.existing_only() && !n.settings.service.is_empty();
            let warming = running.mobility.lock().unwrap().goal().is_some();
            let direct_paths = coordinated && conwu_core::code::supports_coordinated_direct_paths(mode);
            if raw_tcp_mode(mode) && !connected {
                let observed = *running.observed_tcp.read().unwrap();
                if let Some(target) = observed.map(|path| path.observer).or(candidate_route) {
                    let current = match target {
                        SocketAddr::V4(address) => discovery::tcp_ipv4_route(address).await.ok()
                            .map(|route| (IpAddr::V4(route.source), Some((route.interface, route.gateway)))),
                        SocketAddr::V6(_) => discovery::local_route(target).ok().map(|ip| (ip, None)),
                    };
                    if let Some(current) = current {
                        if prior_route.is_some_and(|(endpoint, route)| endpoint == target && route != current) {
                            running.reconnect.lock().unwrap().reset();
                            self.wake_listener_retry(&running);
                        }
                        prior_route = Some((target, current));
                    }
                }
            }
            let presence_only = running.reconnect.lock().unwrap().presence_delay().is_some();
            if coordinated && !connected && !n.paused && presence_only {
                raw_reconnect.take();
                let observed = *running.observed_tcp.read().unwrap();
                if !raw_tcp_mode(mode) && observed.is_some_and(|path|
                    discovery::local_route(path.observer).is_ok_and(|source| source != path.local.ip()))
                {
                    running.reconnect.lock().unwrap().reset();
                } else {
                    let paths = direct_paths
                        .then(|| self.local_direct_paths(&n, observed.map(|path| path.local.ip())));
                    self.announce_member(
                        &running,
                        &n,
                        profile,
                        (&announced_endpoints, observed),
                        paths.as_ref(),
                        self.gateway_endpoint(&n.settings),
                    )
                    .await;
                    let delay = running.reconnect.lock().unwrap().presence_delay();
                    if let Some(delay) = delay {
                        tokio::select! {
                            _ = running.cancel.cancelled() => break,
                            _ = running.refresh.notified() => {},
                            _ = tokio::time::sleep(delay) => {},
                        }
                    }
                    continue;
                }
            }
            let key = (mode.into(), n.settings.listen_port);
            let restart = self
                .listeners
                .lock()
                .unwrap()
                .get(&key)
                .is_none_or(|l| l.finished.is_cancelled() || l.cancel.is_cancelled());
            if restart && raw_tcp_mode(mode) {
                let retiring = !connected && running.reconnect.lock().unwrap().retiring_raw_listener();
                let start = !retiring && self.listener_retries.lock().unwrap().entry(key.clone())
                    .or_default().begin(tokio::time::Instant::now());
                if start {
                    let engine = self.clone();
                    let running = running.clone();
                    let network = n.clone();
                    let tracker = running.raw_reconnect_workers.clone();
                    tracker.spawn(async move {
                        if !running.cancel.is_cancelled() && !running.pair_delivery_pending()
                            && Arc::ptr_eq(&network, &running.config.read().unwrap())
                        {
                            let mode = network.settings.mode().unwrap();
                            let restart = engine.restore_listener(mode, &network.settings);
                            let result = tokio::select! {
                                _ = running.cancel.cancelled() => Ok(()),
                                result = restart => result,
                            };
                            if let Err(error) = result {
                                running.metrics.write().unwrap().error = format!("接收器恢复失败：{error}");
                            }
                        }
                        if let Some(retry) = engine.listener_retries.lock().unwrap().get_mut(&key) {
                            retry.finished();
                        }
                        running.refresh.notify_one();
                    });
                }
            } else if restart && let Err(e) = self.restore_listener(mode, &n.settings).await {
                running.metrics.write().unwrap().error = format!("接收器恢复失败：{e}");
            }
            let observed = *running.observed_tcp.read().unwrap();
            let paths = direct_paths.then(|| self.local_direct_paths(&n, observed.map(|path| path.local.ip())));
            let ipv4_available = paths.as_ref().is_none_or(|paths| paths.ipv6.is_none())
                || discovery::direct_paths::ipv4_available(&n.settings.tcp_stun);
            let fast_poll = if ipv4_available && direct_paths && stream_mode(mode) && !connected && !n.paused {
                let state = running.reconnect.lock().unwrap();
                state.fast_native_poll().map(|wait| (wait, state.retry_native_collision(), state.direct_paths()))
            } else { None };
            let fast_poll = fast_poll.and_then(|(wait, collision, paths)| {
                (collision || paths.is_none_or(|paths| paths.dial_tiers(true).iter().all(Vec::is_empty)))
                    .then_some(wait)
            });
            if let (Some(wait), Some(observed)) = (fast_poll, observed)
                && observed.local.port() == n.settings.listen_port
            {
                tokio::select! {
                    _ = running.cancel.cancelled() => break,
                    _ = tokio::time::sleep(wait) => {},
                }
                let observation_current = *running.observed_tcp.read().unwrap() == Some(observed);
                if observation_current && Arc::ptr_eq(&n, &running.config.read().unwrap())
                    && !running.invalidate_stun.load(std::sync::atomic::Ordering::Acquire)
                    && running.reconnect.lock().unwrap().take_fast_native_poll()
                {
                    // A sampling failure can re-enter member coordination
                    // immediately using the measured listener tuple.
                    self.coordinate_member(
                        &running,
                        &n,
                        profile,
                        (&[], Some(observed)),
                        &mut member_client,
                        &mut raw_reconnect,
                    )
                    .await;
                }
            }
            let now = unix_seconds();
            let local = n
                .settings
                .existing_entries
                .iter()
                .filter(|e| e.peer_slot == 0)
                .cloned()
                .collect::<Vec<_>>();
            let mut own = tokio::select! {_=running.cancel.cancelled()=>break,r=discovery::resolve(&local,n.settings.listen_port,mode,&self.pkarr,&n.settings.pkarr_gateways)=>r};
            let mut mapping = None;
            let gateway = ipv4_available.then(|| self.gateway_endpoint(&n.settings)).flatten();
            if let Some(endpoint) = gateway {
                own.retain(|&candidate| candidate != endpoint);
                own.insert(0, endpoint);
            }
            if !n.settings.existing_only() {
                let ipv6 = if let Some(paths) = &paths { paths.ipv6 } else if conwu_core::code::ipv6_entry_mode(mode) {
                    self.local_direct_paths(&n, None).ipv6
                } else { None };
                if let Some(candidate) = ipv6 {
                    own.push(candidate)
                }
                if ipv4_available && !(coordinated && warming) {
                    let mut observation = tokio::select! {
                        _ = running.cancel.cancelled() => break,
                        observation = running.tcp_observation.lock() => observation,
                    };
                    // A settings update may have invalidated the configuration
                    // this pass cloned before obtaining the observation lock.
                    if !Arc::ptr_eq(&n, &running.config.read().unwrap()) {
                        continue;
                    }
                    if running.invalidate_stun.swap(false, std::sync::atomic::Ordering::AcqRel) { observation.take(); }
                    *observation = tokio::select! {
                        _ = running.cancel.cancelled() => break,
                        result = discovery::refresh_or_observe_tcp(
                            observation.take(), n.settings.listen_port, &n.settings.tcp_stun, &self, mode, None,
                        ) => result.ok(),
                    };
                    if running.invalidate_stun.load(std::sync::atomic::Ordering::Acquire) {
                        observation.take();
                        continue;
                    }
                    mapping = observation.as_ref().map(discovery::TcpObservation::addresses);
                    drop(observation);
                    if let Some(observed) = mapping {
                        if n.settings.discovery_mode == "coordinator" {
                            self.tcp_prediction.refresh(observed).await;
                        }
                        own.push(observed.mapped);
                    }
                }
            }
            *running.observed_tcp.write().unwrap() = mapping;
            {
                let mut metrics = running.metrics.write().unwrap();
                metrics.local_endpoints = own.iter().map(ToString::to_string).collect();
                metrics.gateway_endpoint = gateway;
            }
            let mut peer_candidates: Vec<SocketAddr> = Vec::new();
            let mut peer_boot = None;
            let mut coordinator_available = false;
            let mut preferred_connected = false;
            if n.settings.discovery_mode == "pkarr"
                && !n.settings.existing_only()
                && !n.peer_pkarr.is_empty()
                && let Ok(record) = tokio::select! { _ = running.cancel.cancelled() => break, result = self.pkarr.resolve(&n.peer_pkarr, mode, &n.settings.pkarr_gateways) => result }
                {
                    peer_candidates = record
                        .announcement
                        .endpoints
                        .iter()
                        .filter_map(|s| s.parse().ok())
                        .collect();
                    if let Some(peer) = remote_member(profile)
                        && let Ok(state) = conwu_core::rendezvous::State::open(
                            profile,
                            &peer,
                            &n.peer_pkarr,
                            &record.announcement,
                        ) {
                            peer_boot = Some(state.boot);
                            let acknowledged = state.acknowledged_boot == running.boot;
                            let mut metrics = running.metrics.write().unwrap();
                            if !metrics.pkarr.is_object() {
                                metrics.pkarr = json!({});
                            }
                            metrics.pkarr["peerState"] = json!({"name":state.name,"boot":state.boot,"entry":state.entry,"acknowledged":acknowledged,"observedAt":state.observed_at});
                            *running.peer_state.lock().unwrap() = Some(state);
                        }
                }
            if coordinated {
                self.announce_member(
                    &running,
                    &n,
                    profile,
                    (&own, mapping),
                    paths.as_ref(),
                    gateway,
                )
                .await;
                if running.cancel.is_cancelled() {
                    break;
                }
                announced_endpoints.clone_from(&own);
                if direct_paths && !connected && remote_member(profile).is_some() {
                    preferred_connected = self.reconnect_direct_paths(&running, &n).await;
                }
            }
            if connected && running.mobility.lock().unwrap().goal().is_some() {
                let bootstrap = n.bootstrap.iter().find_map(|entry| entry.parse::<SocketAddr>().ok());
                let (entry, ipv6) = if coordinated {
                    let reconnect = running.reconnect.lock().unwrap();
                    let ipv6 = reconnect.direct_paths().is_some_and(|paths| paths.ipv6.is_some());
                    (reconnect.gateway_endpoint().or_else(|| reconnect.reflexive_endpoint()),
                        ipv6)
                } else {
                    (None, false)
                };
                let entry = if ipv6 { entry } else { entry.or(bootstrap) };
                let goal = (entry.is_some() || ipv6).then(|| running.mobility.lock().unwrap().try_direct_prewarm()).flatten();
                if let Some(goal) = goal {
                    let request = running.reconnect.lock().unwrap().report().0;
                    if let Some(peer) = entry {
                        let _ = self.dial_replacement(&running, mode, peer, goal, &request, None).await;
                    } else {
                        let ipv6 = self.open_member_ipv6(&running, &n, Some(goal.began));
                        let reason = tokio::select! {
                            _ = running.cancel.cancelled() => break,
                            _ = request.cancelled() => "request_cancelled".into(),
                            result = tokio::time::timeout(Duration::from_secs(4), ipv6) => match result {
                                Ok(Ok(())) => "no_authenticated_ipv6_path".into(),
                                Ok(Err(error)) => crate::logging::redact(&error.to_string()),
                                Err(_) => "ipv6_open_timeout".into(),
                            }
                        };
                        if !tcp_prediction::member_link_verified_since(&running, None, Some(goal.began)) {
                            running.prewarm_progress(goal, &self.events, "direct_dial_failed", json!({"family":"ipv6","reason":reason}));
                        }
                    }
                }
            }
            if coordinated {
                coordinator_available = preferred_connected
                    || self
                        .coordinate_member(
                            &running,
                            &n,
                            profile,
                            (&own, mapping),
                            &mut member_client,
                            &mut raw_reconnect,
                        )
                        .await;
            }
            if n.settings.discovery_mode == "pkarr"
                && !n.settings.existing_only()
                && !n.pkarr_seed.is_empty()
                && !own.is_empty()
                && (now - last_publish >= 30
                    || own != last_own
                    || running
                        .peer_state
                        .lock()
                        .unwrap()
                        .as_ref()
                        .is_some_and(|s| s.entry != last_ack))
                && let Ok(seed) = c::unb64(&n.pkarr_seed)
                    .and_then(|v| <[u8; 32]>::try_from(v.as_slice()).map_err(anyhow::Error::from))
                {
                    let sequence = (now * 1_000_000)
                        .max(n.pkarr_sequence + 1)
                        .max(last_sequence + 1);
                    let (send, recv) = oneshot::channel(); // Sequence reservation is persisted by the event actor before publication below.
                    let reserved = tokio::select! {
                        _ = running.cancel.cancelled() => break,
                        result = self.events.send(Event::Discovery {
                            id: n.id.clone(), sequence, reply: send,
                        }) => result.is_ok()
                    };
                    let persisted = if reserved {
                        tokio::select! {
                            _ = running.cancel.cancelled() => break,
                            result = recv => matches!(result, Ok(Ok(())))
                        }
                    } else {
                        false
                    };
                    if persisted {
                        last_sequence = sequence;
                        let mut a = pkarr::Announcement {
                            version: 1,
                            mode: mode.into(),
                            expires: unix_seconds() + 180,
                            endpoints: own.iter().take(8).map(ToString::to_string).collect(),
                            state: None,
                        };
                        let source = pkarr::source(&seed);
                        if let Some(peer) = remote_member(profile) {
                            let mut state = conwu_core::rendezvous::State::new(
                                running.boot,
                                self.device_name.read().unwrap().as_str(),
                            );
                            if let Some(remote) = running
                                .peer_state
                                .lock()
                                .unwrap()
                                .as_ref()
                                .filter(|s| s.expires > now)
                            {
                                state.acknowledged_boot = remote.boot;
                                state.acknowledged_entry = remote.entry;
                            }
                            a.state = state.seal(profile, &peer, &source, &a).ok();
                        }
                        let published = tokio::select! {
                            _ = running.cancel.cancelled() => break,
                            result = self.pkarr.publish(&seed, sequence, &a, &n.settings.pkarr_gateways) => result
                        };
                        {
                            let mut metrics = running.metrics.write().unwrap();
                            let peer = metrics
                                .pkarr
                                .get("peerState")
                                .cloned()
                                .unwrap_or(Value::Null);
                            metrics.pkarr = json!({"enabled":true,"source":source,"state":if published.is_ok(){"已发布"}else{"发布重试中"},"publishedAt":if published.is_ok(){now}else{0},"error":published.as_ref().err().map(ToString::to_string).unwrap_or_default(),"endpoints":a.endpoints,"peerState":peer});
                        }
                        if published.is_ok() {
                            last_publish = now;
                            last_own = own.clone();
                            last_ack = running
                                .peer_state
                                .lock()
                                .unwrap()
                                .as_ref()
                                .map_or(uuid::Uuid::nil(), |s| s.entry);
                        }
                    }
                }
            let (connected, connected_since, last_direct) = {
                let metrics = running.metrics.read().unwrap();
                (
                    metrics.connected,
                    metrics.since,
                    metrics.endpoint.parse().ok(),
                )
            };
            if connected_since != last_connected_since {
                candidate_attempts.clear();
                last_connected_since = connected_since;
                mimic_bootstrap_wait = None;
            }
            let raw = raw_tcp_mode(mode);
            if !connected && !preferred_connected && remote_member(profile).is_some()
                && standalone_candidates_allowed(mode, coordinator_available)
                && (raw && !coordinated || running.reconnect.lock().unwrap().presence_delay().is_none())
            {
                let mut entries = n
                    .settings
                    .existing_entries
                    .iter()
                    .filter(|e| e.peer_slot < 0)
                    .cloned()
                    .collect::<Vec<_>>();
                if n.settings.discovery_mode == "coordinator"
                    && !n.settings.existing_only()
                    && let Some(endpoints) = n
                        .settings
                        .extra
                        .get("coordinatorEndpoints")
                        .and_then(Value::as_array)
                    {
                        for e in endpoints.iter().filter_map(Value::as_str) {
                            entries.push(Entry {
                                peer_slot: -1,
                                source: e.into(),
                            });
                        }
                    }
                // Direct discovery has no subscription to resolve. A peer
                // may still advertise its PKARR identity during a live link.
                let direct = !n.settings.existing_only() && n.settings.discovery_mode == "direct";
                let host_port = n.host_port();
                let mut targets: Vec<SocketAddr> = if entries.is_empty() && (direct || n.peer_pkarr.is_empty())
                {
                    // Give a responding coordinator time to schedule both
                    // peers before trying the remembered address on our own.
                    // An early SYN can leave this tuple half-open at a NAT.
                    if coordinator_available
                        && mimic_bootstrap_wait.get_or_insert_with(Instant::now).elapsed() < Duration::from_secs(15)
                    {
                        vec![]
                    } else {
                        n.bootstrap.iter().filter_map(|s| s.parse().ok()).collect()
                    }
                } else {
                    tokio::select! {_=running.cancel.cancelled()=>break,r=discovery::resolve(&entries,host_port,mode,&self.pkarr,&n.settings.pkarr_gateways)=>r}
                };
                if !n.settings.existing_only() {
                    targets.extend(peer_candidates);
                }
                if raw && !coordinated && running.reconnect.lock().unwrap().update_fallback(&targets, peer_boot) {
                    self.wake_listener_retry(&running);
                }
                let mut candidates = candidate_attempts.order(targets, last_direct);
                if let Some(reflexive) = running.reconnect.lock().unwrap().reflexive_endpoint() {
                    candidates.retain(|endpoint| *endpoint != reflexive);
                    candidates.insert(0, reflexive);
                }
                for target in candidates.into_iter().take(4) {
                    if !self.try_dial(&n.id, target, &running, coordinated).await {
                        break;
                    }
                    if raw { candidate_route = Some(discovery::direct_paths::normalize_endpoint(target)); }
                    candidate_attempts.record(target);
                }
            }
            let presence_delay = running.reconnect.lock().unwrap().presence_delay();
            let poll = if running.mobility.lock().unwrap().goal().is_some() { Duration::from_secs(1) }
                else if connected { Duration::from_secs(n.settings.entry_refresh_seconds.clamp(5, 60)) }
                else if let Some(delay) = presence_delay { delay }
                else if coordinator_available {
                    let retry = running.reconnect.lock().unwrap().delay();
                    if retry.is_zero() { Duration::from_secs(1) } else { retry }
                } else { Duration::from_secs(5) };
            tokio::select! {
                _ = running.cancel.cancelled() => break,
                _ = running.refresh.notified() => { last_publish = 0; }
                _ = tokio::time::sleep(poll) => {}
            }
        }
        *running.observed_tcp.write().unwrap() = None;
        running.tcp_observation.lock().await.take();
    }
    pub fn start_guest(
        self: &Arc<Self>,
        id: String,
        codes: Vec<DirectCode>,
        coordinator: Option<crate::assistance::InviteLocator>,
        coordinated_only: bool,
        GuestEnrollment {
            name,
            node_private,
            requested_ip,
            retained,
            disable_collision,
            local_port_range,
        }: GuestEnrollment,
    ) {
        self.cancel_guest(&id);
        self.guest_states.write().unwrap().insert(id.clone(),json!({"active":true,"owner":false,"state":"正在联系目标主机","code":"","verification":"","candidate":"","peerName":"","expires":unix_seconds()+300,"format":"compact","method":"direct","direct":true}));
        let stop = self.cancel.child_token();
        let finished = CancellationToken::new();
        self.guests.lock().unwrap().insert(id.clone(), GuestAttempt {
            stop: stop.clone(), finished: finished.clone(), disable_collision, local_port_range, collision_backoff: Arc::default(),
        });
        let engine = self.clone();
        self.tracker.spawn(async move {
            let _finished = finished.drop_guard();
            let stun_servers = crate::model::default_tcp_stun();
            let mut last=anyhow::anyhow!("没有可联系的入口");
            for code in codes {
                let key = match KeyExchange::new(Some(&node_private)) {
                    Ok(key) => key,
                    Err(error) => { last = error; break; }
                };
                let mut exchange = GuestExchange { key, rejoin: None, host_binding: None, stun_servers: &stun_servers };
                let mut raw_retry = code.coordinator && legacy_raw_prediction(&code.mode);
                let mut retried = 0;
                let mut refreshed = false;
                loop {
                    if stop.is_cancelled() { return; }
                    let result = engine.join(&code, coordinator.as_ref(), GuestIdentity { id: &id, name: &name, node_private: &node_private, requested_ip: &requested_ip, retained: retained.as_ref() }, &mut exchange, (raw_retry, coordinated_only), &stop).await;
                    if stop.is_cancelled() { return; }
                    let Err(error) = result else { return };
                    if crate::assistance::retry_expired_pair(&mut refreshed, &error) {
                        engine.pair_log("INFO", "辅助会话已过期，用原直连码重新登记一次".into());
                        continue;
                    }
                    if retried >= PAIRING_RETRIES {
                        last = error;
                        break;
                    }
                    let reason = match error.downcast_ref() {
                        Some(FirstContact::TryPrediction) if legacy_raw_prediction(&code.mode) => {
                            raw_retry = true;
                            "正在协调主机 TCP 端口预测"
                        }
                        Some(FirstContact::HostPortChanged) => "主机公网端口已变化，正在用更新后的入口重试",
                        Some(FirstContact::RetryGuestStun) => "从机 TCP STUN 映射已失效，正在重新登记",
                        Some(FirstContact::RetryRound | FirstContact::RetryFixedRawRound) => "正在重新同步双向探测",
                        _ => { last = error; break; }
                    };
                    retried += 1;
                    engine.guest_state(&id, json!({"active":true,"owner":false,
                        "state":format!("{reason}（重试 {retried}/{PAIRING_RETRIES}）"),"expires":unix_seconds()+60})).await;
                    tokio::select! {
                        _ = stop.cancelled() => return,
                        _ = tokio::time::sleep(Duration::from_millis(350)) => {}
                    }
                }
            }
            let reason = crate::logging::redact(&last.to_string());
            let _=engine.events.send(Event::GuestState{id,state:json!({"active":false,"owner":false,"state":reason,"error":reason,"code":"","expires":0})}).await;
        });
    }
    async fn guest_state(&self, id: &str, state: Value) {
        let guests = self.guests.lock().unwrap();
        if guests.contains_key(id) {
            self.guest_states.write().unwrap().insert(id.into(), state);
        }
    }
    async fn join(
        self: &Arc<Self>,
        code: &DirectCode,
        coordinator: Option<&crate::assistance::InviteLocator>,
        GuestIdentity {
            id,
            name,
            node_private,
            requested_ip,
            retained,
        }: GuestIdentity<'_>,
        exchange: &mut GuestExchange<'_>,
        (raw_retry, coordinated_only): (bool, bool),
        stop: &CancellationToken,
    ) -> Result<()> {
        let assistance = if code.coordinator {
            ensure!(!code.locator_only() || coordinator.is_some(), "此直连码需要完整的 HTTPS 协调地址");
            let connect = async {
                if let Some(locator) = coordinator {
                    locator.connect().await.context("无法连接直连码中的 HTTPS 协调服务器")
                } else {
                    crate::assistance::Client::open(&format!("https://{}/", code.endpoint), "", true).await
                }
            };
            let client = tokio::select! {
                _ = stop.cancelled() => anyhow::bail!("加入已取消"),
                result = connect => result?,
            };
            // After submission, keep the bounded HTTPS exchange alive long
            // enough to receive the token needed to withdraw this request.
            let mut input = json!({
                "Code":code.room,"RequestId":conwu_core::id(),"Commitment":exchange.key.commitment,
                "Mode":code.mode,"TcpPrediction":stream_mode(&code.mode),"RawHostPrediction":raw_retry,"RawMultiCandidate":true,"RawRoundSync":true
            });
            if raw_retry {
                input["RawPairRoles"] = json!(1);
            }
            if raw_retry || stream_mode(&code.mode) {
                let disabled = self.guests.lock().unwrap().get(id).is_some_and(|attempt| attempt.disable_collision);
                crate::assistance::raw_collision::advertise(&mut input, &code.mode, disabled);
            }
            input[crate::assistance::FORECAST_CAPABILITY] = json!(1);
            input["HostAckV1"] = json!(1);
            input[crate::assistance::TRICKLE] = json!(1);
            if conwu_core::code::supports_coordinated_direct_paths(&code.mode) {
                input["DirectPaths"] = json!(1);
                input["LanEndpoints"] = json!([]);
                if client.ipv6_local_ip().is_some() {
                    input[crate::assistance::ipv6_open::CAPABILITY] = json!(1);
                }
            }
            if let Some((room, commitment)) = &exchange.host_binding {
                input["ExpectedHostRoom"] = json!(room);
                input["ExpectedHostCommitment"] = json!(commitment);
            }
            let (state, retries) = client.join_pair_room(&input).await.map_err(|error| {
                if coordinator.is_none() && transient_signal(&error) {
                    error.context("无法通过直连码中的 IP 访问协调服务器，请粘贴主机复制的完整直连码或填写协调地址")
                } else {
                    error
                }
            })?;
            let binding = (state["HostRoom"].as_str().context("缺少主机房间")?.to_owned(),
                state["Commitment"].as_str().context("缺少主机承诺")?.to_owned());
            if exchange.host_binding.get_or_insert_with(|| binding.clone()) != &binding {
                let _ = client.room(&code.room, &json!({"Token":state["Token"],"Withdraw":true})).await;
                anyhow::bail!("重新登记的辅助会话与原主机身份不符");
            }
            if retries > 0 {
                let _ = self.events.try_send(Event::Log { level: "INFO".into(),
                    text: format!("协调配对提交申请重试 {retries} 次后成功") });
            }
            Some((client, state))
        } else {
            None
        };
        let result = tokio::select! {
            biased;
            _ = stop.cancelled() => Err(anyhow::anyhow!("加入已取消")),
            result = self.join_peer(code, exchange, GuestIdentity { id, name, node_private, requested_ip, retained }, assistance.as_ref(), coordinated_only, stop) => result,
        };
        let Err(error) = result else { return Ok(()); };
        if let Some((client, state)) = assistance {
            let room = state["Room"].as_str().unwrap();
            let input = json!({"Token": state["Token"], "Withdraw": true});
            let withdraw = retry_pair_step("撤回并刷新协调轮次", transient_signal, |_| client.room(room, &input));
            let wait = if raw_retry && tcp_prediction::raw_pair_roles(&state) && !stop.is_cancelled() {
                transport::PINNED_HTTP_TIMEOUT + Duration::from_secs(2)
            } else {
                Duration::from_secs(4)
            };
            let withdrawn = tokio::time::timeout(wait, withdraw).await;
            if let Ok(Ok(updated)) = withdrawn
                && ["Room","Token","HostRoom","Commitment","Mode"].iter().all(|k| updated[*k] == state[*k])
            {
                if error.is::<discovery::StunLeaseLost>() {
                    return Err(error.context(FirstContact::RetryGuestStun));
                }
                if let Some(FirstContact::NoReply { prediction, .. }) = error.downcast_ref() {
                    if !raw_retry && legacy_raw_prediction(&code.mode) && state["RawPredictionSupported"] == true {
                        return Err(error.context(FirstContact::TryPrediction));
                    }
                    if updated["HostEndpoint"] != state["HostEndpoint"] {
                        return Err(error.context(FirstContact::HostPortChanged));
                    }
                    let retry = if *prediction && state["RawHostPrediction"] == true
                        && !tcp_prediction::raw_pair_roles(&state)
                    {
                        FirstContact::RetryFixedRawRound
                    } else {
                        FirstContact::RetryRound
                    };
                    return Err(error.context(retry));
                }
                if matches!(error.downcast_ref(), Some(FirstContact::NativeNoReply))
                    || raw_retry && (error.is::<crate::assistance::RawRoundExpired>() || transient_signal(&error))
                {
                    return Err(error.context(FirstContact::RetryRound));
                }
            }
        }
        Err(error)
    }
    async fn join_raw_candidates(
        &self,
        observed: &crate::raw::ClientObservation,
        mode: &str,
        ReceiverRequest {
            state,
            registered,
            request,
            stop,
        }: ReceiverRequest<'_>,
        targets: Vec<SocketAddr>,
        (trace, attempt): (&tcp_prediction::diagnostics::Trace, usize),
    ) -> Result<(Pipe, pairing::Ticket, SocketAddr)> {
        use futures_util::{StreamExt, stream};

        ensure!(
            discovery::local_route(registered)? == observed.local.ip(),
            "主机与 TCP STUN 使用不同的本机出口"
        );
        let total = targets.len();
        let legacy = total == 1 && state["ProbePlan"].is_null();
        let wait = if legacy {
            let timeout = if cfg!(windows) && mode == "mimic" { 55 } else { 16 };
            Duration::from_secs(timeout)
        } else {
            RAW_CANDIDATE_WAIT
        };
        let interval = if legacy {
            Duration::from_secs(3)
        } else {
            RAW_CANDIDATE_RPC_WAIT
        };
        let attempts = raw_candidate_attempts(stream::iter(targets), |index, target| async move {
            trace.socket(attempt, observed.local, target, "candidate_started", None);
            let trial = async {
                let mut pipe = tokio::time::timeout(if legacy { wait } else { RAW_CANDIDATE_HELPER_WAIT },
                    observed.candidate_pipe(self, mode, target, total == 1, stop, trace.round())).await??;
                trace.socket(attempt, observed.local, target, "bridge_ready", None);
                let mut request = request.clone();
                let reply = tokio::time::timeout(wait, rpc_with_wait(&mut pipe, &mut request, stop, interval)).await??;
                let ticket = reply.ticket.context("候选未返回配对会话")?;
                validate_pair_ticket(&ticket, Some(state))?;
                Ok::<_, anyhow::Error>((pipe, ticket, target))
            };
            let result = trial.await.inspect(|selected| {
                trace.socket(attempt, observed.local, selected.2, "ticket_validated", None);
            }).inspect_err(|error| {
                let io = error.chain().find_map(|cause| cause.downcast_ref::<std::io::Error>());
                let stage = if error.is::<tokio::time::error::Elapsed>() { "deadline" } else { "candidate_failed" };
                trace.socket(attempt, observed.local, target, stage, io);
            });
            (index, result)
        });
        tokio::pin!(attempts);
        loop {
            let next = tokio::select! {
                _ = stop.cancelled() => anyhow::bail!("加入已取消"),
                next = attempts.next() => next,
            };
            match next {
                Some((index, Ok(selected))) => {
                    tracing::debug!(
                        mode, candidate = index + 1, planned = total, changed = selected.2 != registered,
                        "已选择原始 TCP 主机候选"
                    );
                    return Ok(selected);
                }
                Some((index, Err(error))) => tracing::debug!(
                    mode, candidate = index + 1, total,
                    reason = %crate::logging::redact(&error.to_string()), "原始 TCP 主机候选未取得配对回应"
                ),
                None => anyhow::bail!(FirstContact::NoReply { mode: mode.to_owned(), prediction: true }),
            }
        }
    }

    async fn join_mimic_candidates(
        &self,
        prepared: &mut crate::raw::CandidateReceiver,
        log: tcp_prediction::diagnostics::RoundLog,
        stun_lease: &mut Option<discovery::StunLease>,
        PairRegistration {
            client,
            state,
            round,
            registered,
        }: PairRegistration<'_>,
        request: &Request,
        stop: &CancellationToken,
    ) -> Result<(Pipe, pairing::Ticket, SocketAddr)> {
        let trace = log.trace.clone();
        self.join_receiver_candidates(
            prepared,
            &trace,
            stun_lease,
            ReceiverRequest {
                state,
                registered,
                request,
                stop,
            },
            (0, true),
            client.raw_pair_candidates(state, round),
        )
        .await
    }

    async fn join_receiver_candidates(
        &self,
        prepared: &mut crate::raw::CandidateReceiver,
        trace: &tcp_prediction::diagnostics::Trace,
        stun_lease: &mut Option<discovery::StunLease>,
        ReceiverRequest {
            state,
            registered,
            request,
            stop,
        }: ReceiverRequest<'_>,
        (attempt, punch_registered): (usize, bool),
        plan: impl std::future::Future<Output = Result<Vec<SocketAddr>>>,
    ) -> Result<(Pipe, pairing::Ticket, SocketAddr)> {
        let mode = state["Mode"].as_str().context("配对承载缺失")?;
        let dynamic = tcp_prediction::raw_pair_roles(state);
        let learns_port = dynamic && prepared.learns_peer_port(registered.ip());
        let accepts_peer = |peer: SocketAddr, allowed: &[SocketAddr], offer_ready: bool| {
            peer.ip() == registered.ip()
                && (!dynamic || allowed.contains(&peer) || learns_port && offer_ready)
        };
        trace.stage("registered_candidate");
        let result = async {
            if punch_registered {
                prepared.control.round_punch(registered, trace.round()).await?;
                trace.socket(attempt, prepared.control.source, registered, "punch_queued", None);
            }
            let mut request = request.clone();
            request.id = conwu_core::id();
            let frame = pairing::encode(&request)?;
            tokio::pin!(plan);
            let deadline = tokio::time::sleep(MIMIC_CANDIDATE_WINDOW);
            tokio::pin!(deadline);
            let mut plan_received = false;
            let mut allowed = vec![registered];
            let retry_interval = Duration::from_secs(1);
            let mut attempts = HashMap::<SocketAddr, (u8, tokio::time::Instant)>::new();
            let mut resend = tokio::time::interval(retry_interval);
            resend.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut buffer = [0; 2049];
            loop {
                tokio::select! {
                    _ = stop.cancelled() => anyhow::bail!("加入已取消"),
                    error = discovery::StunLease::lost(stun_lease) => {
                        trace.close("stun_lease_lost");
                        return Err(error);
                    }
                    _ = &mut deadline => {
                        trace.close("ticket_timeout");
                        anyhow::bail!(FirstContact::NoReply { mode: mode.into(), prediction: true });
                    }
                    result = &mut plan, if !plan_received => {
                        let candidates = result?;
                        if !dynamic {
                            trace.ports(attempt, &candidates.iter().map(|c| c.port()).collect::<Vec<_>>());
                        }
                        trace.stage("offer_received");
                        for candidate in &candidates {
                            if *candidate != registered {
                                allowed.push(*candidate);
                                prepared.control.round_punch(*candidate, trace.round()).await?;
                                trace.socket(attempt, prepared.control.source, *candidate, "punch_queued", None);
                            }
                        }
                        plan_received = true;
                        if !state["ProbePlan"].is_null() {
                            let reply_by = tokio::time::Instant::now() + crate::assistance::MIMIC_REPLY_WINDOW;
                            let end = reply_by.min(deadline.deadline());
                            deadline.as_mut().reset(end);
                        }
                        let _ = self.events.try_send(Event::Log {
                            level: "INFO".into(),
                            text: format!("{mode} 从机已准备同端口接收，尝试 {} 个主机候选", candidates.len()),
                        });
                    }
                    _ = async {
                        tokio::select! { _ = resend.tick() => {}, _ = prepared.wait_bridge() => {} }
                    } => {
                        for bridge in prepared.bridges() {
                            if !prepared.peer(bridge).is_some_and(|peer| accepts_peer(peer, &allowed, plan_received)) {
                                continue;
                            }
                            let now = tokio::time::Instant::now();
                            let (count, next) = attempts.entry(bridge).or_insert_with(|| {
                                trace.stage("bridge_opened");
                                (0, now)
                            });
                            if *count < 3 && now >= *next && prepared.socket.send_to(&frame, bridge).await.is_ok() {
                                *count += 1;
                                *next = now + retry_interval;
                                trace.stage("ticket_requested");
                            }
                        }
                    }
                    result = prepared.socket.recv_from(&mut buffer) => {
                        let (length, bridge) = result?;
                        let Some(peer) = prepared.peer(bridge) else { continue };
                        if !accepts_peer(peer, &allowed, plan_received) { continue; }
                        let reflexive = learns_port && !allowed.contains(&peer);
                        if reflexive && attempts.get(&bridge).is_none_or(|(sent, _)| *sent == 0) { continue; }
                        if let Some(ticket) = candidate_ticket(&buffer[..length], &request.id, state) {
                            trace.stage("ticket_validated");
                            let pipe = prepared.select(bridge, self, stop).await?;
                            if reflexive {
                                trace.socket(attempt, prepared.control.source, peer, "reflexive_selected", None);
                                trace.stage("reflexive_ticket_validated");
                            }
                            trace.stage("bridge_selected");
                            trace.outer_path(OuterPath::read(peer));
                            trace.close("success");
                            return Ok((pipe, ticket, peer));
                        }
                    }
                }
            }
        }.await;
        if let Err(e) = &result {
            trace.error(e);
            if e.is::<crate::assistance::RawRoundExpired>() {
                trace.close("round_expired");
            } else if transient_signal(e) {
                trace.close("signal_failed");
            } else if !stop.is_cancelled() && !e.is::<FirstContact>() && !e.is::<discovery::StunLeaseLost>() {
                trace.close("pairing_failed");
            }
        }
        result
    }

    async fn join_peer(
        self: &Arc<Self>,
        code: &DirectCode,
        exchange: &mut GuestExchange<'_>,
        GuestIdentity {
            id,
            name,
            node_private,
            requested_ip,
            retained,
        }: GuestIdentity<'_>,
        assistance: Option<&(crate::assistance::Client, Value)>,
        coordinated_only: bool,
        stop: &CancellationToken,
    ) -> Result<()> {
        let mut target = code.clone();
        let stream_pair = stream_mode(&code.mode);
        // A retained CT transport becomes a member route after approval. Pipe::drop
        // still cancels failed and superseded invitations immediately.
        let carrier_stop = if code.mode == "conwutun" { &self.cancel } else { stop };
        let raw_roles = assistance.is_some_and(|(_, state)| tcp_prediction::raw_pair_roles(state));
        let raw_prediction = legacy_raw_prediction(&code.mode) &&
            assistance.is_some_and(|(_, state)| state["RawHostPrediction"] == true);
        let probe = assistance.map(|(_, state)| crate::assistance::ProbePlan::read(state, &code.mode))
            .transpose()?.flatten();
        let direct_paths = assistance.map(|(_, state)| crate::assistance::room_host_paths(state)).transpose()?.flatten();
        let gateway = assistance.and_then(|(_, state)| state["GatewayEndpoint"].as_str())
            .and_then(|endpoint| crate::assistance::candidate(endpoint).ok());
        ensure!(!coordinated_only || probe.is_some() || direct_paths.is_some() || gateway.is_some(), "协调服务器未提供统一探测配置");
        if raw_prediction {
            tracing::debug!(mode = %code.mode, "首次配对进入原始 TCP 主机端口预测");
        }
        let mut ipv4_fallback = true;
        if let Some((client, state)) = assistance {
            ipv4_fallback = client.endpoint.is_ipv4() && state["HostEndpoint"].as_str().is_some_and(|s| !s.is_empty());
            if ipv4_fallback {
                target.endpoint = crate::assistance::candidate(state["HostEndpoint"].as_str().unwrap())?;
            }
            target.room = state["HostRoom"].as_str().unwrap().into();
        }
        let key = &exchange.key;
        // A lost first reply can leave the original commitment pending at the host.
        if let Some(credential) = retained && exchange.rejoin.as_ref().is_none_or(|(room, _)| room != &target.room) {
            exchange.rejoin = Some((target.room.clone(), credential.prove(&target.room, &key.commitment)?));
        }
        let rejoin = exchange.rejoin.as_ref().map(|(_, proof)| proof);
        let rejoin_digest = rejoin.map(|p| p.fingerprint()).transpose()?;
        let mut request = Request {
            method: "join".into(),
            code: target.room.clone(),
            commitment: key.commitment.clone(),
            name: name.into(),
            network_settings_version: 1,
            identity: key.identity.clone(),
            requested_ip: requested_ip.into(),
            rejoin: rejoin.map(|p| serde_json::to_value(p).unwrap()),
            entry_admission: target.room == pairing::ENTRY_LOCATOR,
            ..Default::default()
        };
        // XDP initialization already has its own 45-second bound. The first
        // contact must allow that setup plus the bounded pairing RPC to finish.
        let initial_limit = if cfg!(windows) && code.mode == "mimic" { 55 } else { 8 };
        let attempted = Default::default();
        let local_port_range = self.local_port_range(id);
        let mut early_observation = None;
        let (mut preferred, local_sources, mut early_stun) = if let Some((_, state)) = assistance {
            let empty = DirectPaths::default();
            let paths = direct_paths.as_ref().unwrap_or(&empty);
            let shared = state["SharedPublicIpv4"] == true;
            let tiers = paths.dial_tiers_with_shared_ipv4(state["SharedLan"] == true || shared, shared);
            let local = tiers.each_ref().map(|tier| tier.iter().map(|(_, source)| source.ip())
                .collect::<std::collections::BTreeSet<_>>().len());
            let public: Vec<_> = gateway.or_else(|| {
                (ipv4_fallback && probe.is_none() && !coordinated_only).then_some(target.endpoint)
            }).into_iter().filter_map(|peer| {
                discovery::local_route(peer).ok().map(|source| (peer, SocketAddr::new(source, 0)))
            }).collect();
            let has_fast = tiers.iter().any(|tier| !tier.is_empty()) || !public.is_empty();
            let mut early_stun = probe.as_ref().filter(|_| has_fast).map(|probe| {
                let agreed = [probe.observer.to_string()];
                Box::pin(async move {
                    tokio::time::sleep(direct_paths::FAST_PATH_LEAD).await;
                    crate::raw::observe_client(self, &code.mode, &agreed, false, local_port_range, stop).await
                })
            });
            let fast = self.pair_direct_paths(
                &code.mode,
                (state, paths),
                (tiers, public),
                &request,
                stop,
                &attempted,
            );
            tokio::pin!(fast);
            let winner = if let Some(observation) = early_stun.as_mut() {
                tokio::select! {
                    result = &mut fast => result,
                    result = observation => {
                        early_observation = result.ok();
                        early_stun = None;
                        fast.await
                    }
                }
            } else { fast.await };
            (winner, Some(local), early_stun)
        } else { (None, None, None) };
        if preferred.is_none() && attempted[1].load(std::sync::atomic::Ordering::Relaxed) > 0
            && let Some((client, state)) = assistance
            && state[crate::assistance::ipv6_open::CAPABILITY] == 1
        {
            let open = async {
                let (peer, mut pipe) = self.pair_ipv6_open(client, state, &code.mode, &self.cancel).await?;
                let ticket = rpc(&mut pipe, &mut request.clone(), stop).await?.ticket.context("IPv6 双向探测缺少配对票据")?;
                validate_pair_ticket(&ticket, Some(state))?;
                let _ = self.events.try_send(Event::PathDiagnostic(json!({"event":"ipv6_simultaneous_authenticated",
                    "network_id":id,"flow":"first_pair","endpoint":peer})));
                Ok::<_, anyhow::Error>((peer, pipe, ticket))
            };
            preferred = tokio::select! {
                _ = stop.cancelled() => anyhow::bail!("加入已取消"),
                result = tokio::time::timeout(Duration::from_secs(8), open) => result.ok().and_then(Result::ok),
            };
        }
        if preferred.is_none() && let Some((client, state)) = assistance && state["ProbePending"] == true {
            let updated = client.wait_for_trickle_probe(state).await?;
            let combined = (client.clone(), updated);
            return Box::pin(self.join_peer(
                code,
                exchange,
                GuestIdentity {
                    id,
                    name,
                    node_private,
                    requested_ip,
                    retained,
                },
                Some(&combined),
                coordinated_only,
                stop,
            ))
            .await;
        }
        if preferred.is_some() {
            early_stun.take();
            early_observation.take();
        }
        let [lan, ipv6, ipv4] = attempted.map(|n| n.into_inner());
        let path_reason = |offered: usize, tried: usize, lan_tier: bool| {
            if direct_paths.is_none() { "not_negotiated" }
            else if offered == 0 { "no_candidate" }
            else if tried != 0 { "attempted" }
            else if lan_tier && assistance.is_some_and(|(_, s)| s["SharedLan"] != true && s["SharedPublicIpv4"] != true) { "not_shared_lan" }
            else if preferred.is_some() { "earlier_path_connected" } else { "no_eligible_route" }
        };
        let offered_lan = direct_paths.as_ref().map_or(0, |p| p.lan.len());
        let offered_ipv6 = usize::from(direct_paths.as_ref().is_some_and(|p| p.ipv6.is_some()));
        let mut path_summary = json!({"role":"guest","localEnumeration":"eligible_dial_sources",
            "localLan":local_sources.map(|n| n[0]),"localIpv6":local_sources.map(|n| n[1]),
            "registeredLan":assistance.and_then(|(_,s)| s["GuestPaths"]["Lan"].as_array()).map(Vec::len),
            "registeredIpv6":assistance.and_then(|(_,s)| s["GuestPaths"].as_object())
                .map(|paths| usize::from(paths.get("Ipv6").is_some_and(Value::is_string))),
            "offeredLan":offered_lan,"offeredIpv6":offered_ipv6,"offeredIpv4":usize::from(ipv4_fallback),
            "attemptedLan":lan,"attemptedIpv6":ipv6,"attemptedIpv4":ipv4,
            "lanReason":path_reason(offered_lan,lan,true),"ipv6Reason":path_reason(offered_ipv6,ipv6,false)});
        let generation = assistance.and_then(|(_, state)| state["GuestGeneration"].as_str()).unwrap_or("legacy");
        path_summary["ipv4Reason"] = json!(if preferred.is_some() { "earlier_path_connected" }
            else if !ipv4_fallback { "no_candidate" } else { "pending" });
        self.pair_log("INFO", format!("首配级联 generation={generation} {}", direct_paths::summary_fields(&path_summary)));
        let initial = if let Some((peer, pipe, ticket)) = preferred {
            target.endpoint = peer;
            Some(Ok(Ok((pipe, ticket))))
        } else if !ipv4_fallback {
            anyhow::bail!("协调登记的 LAN／IPv6 入口未回应，当前没有可用的 IPv4 协调路径");
        } else if coordinated_only || probe.is_some() { None } else {
            let direct = async {
                ensure!(!raw_prediction, "普通双向探测已完成，进入端口预测");
                #[cfg(feature = "lab-api")]
                anyhow::ensure!(
                    std::env::var_os("CONWU_LAB_FORCE_ASSISTANCE").is_none(),
                    "实验强制验证协同准备分支"
                );
                path_summary["attemptedIpv4"] = json!(1);
                path_summary["ipv4Reason"] = json!("direct_connect");
                self.pair_log("INFO", format!("首配加入端 generation={generation} ipv4=direct_connect"));
                let mut pipe = if stream_pair {
                    // The stream can outlive the invitation after approval.
                    transport::connect(target.endpoint, &self.cancel).await?
                } else {
                    crate::raw::connect_ref(self, &code.mode, target.endpoint, 0, carrier_stop, "首次配对").await?
                };
                let ticket = rpc(&mut pipe, &mut request, stop)
                    .await?
                    .ticket
                    .context("主机没有返回配对会话")?;
                Ok::<_, anyhow::Error>((pipe, ticket))
            };
            Some(tokio::time::timeout(Duration::from_secs(initial_limit), direct).await)
        };
        let mut observation: Option<crate::raw::ClientObservation>;
        let mut stun_lease = None;
        let mut stream_peer = None;
        let mut collision = None;
        let (pipe, ticket) = match initial {
            Some(Ok(Ok(connected))) => {
                observation = None;
                connected
            }
            Some(Ok(Err(error))) if error.is::<crate::raw::LocalCarrierError>() => return Err(error),
            failure => 'coordinated: {
                if !code.punch && !code.coordinator {
                    return match failure {
                        Some(Ok(Err(e))) => Err(e),
                        _ => Err(anyhow::anyhow!(
                            "主机入口未回应配对，请确认地址、协议与可达性"
                        )),
                    };
                }
                self.guest_state(id,json!({"active":true,"owner":false,"state":"准备同端口候选，继续双向探测","expires":unix_seconds()+60})).await;
                let agreed = probe.as_ref().map(|plan| [plan.observer.to_string()]);
                let observers = agreed.as_ref().map_or(exchange.stun_servers, |servers| servers.as_slice());
                let mut mimic_candidates = None;
                let multiple_raw_candidates = raw_prediction
                    && assistance.is_some_and(|(_, state)| state["RawMultiCandidate"] == true);
                let scoped_mimic = cfg!(windows) && code.mode == "mimic" && multiple_raw_candidates;
                let mut candidate_log = multiple_raw_candidates.then(|| {
                    let trace = tcp_prediction::diagnostics::Trace::new(
                        uuid::Uuid::nil(), "first_pair", "dial", &code.mode,
                    ).for_network(id);
                    trace.attempt(0, "dial");
                    trace.stage("observe_stun");
                    tcp_prediction::diagnostics::RoundLog::new(trace, &self.events)
                });
                let observe = || crate::raw::observe_client(self, &code.mode, observers, scoped_mimic && probe.is_none(),
                    local_port_range, stop);
                if let Some(early_stun) = early_stun.take() {
                    early_observation = early_stun.await.ok();
                }
                let mut observed = if let Some(observation) = early_observation {
                    observation
                } else if probe.is_some() {
                    retry_pair_step("从机 TCP STUN 观察", discovery::transient_observer, |_| observe()).await?
                } else {
                    observe().await?
                };
                if let Some(log) = &candidate_log { log.trace.stage("stun_observed"); }
                let mut pipe = if stream_pair {
                    None
                } else {
                    if scoped_mimic {
                        // Capture must be ready before signalling; a cached host
                        // profile can produce its first SYN as soon as the round starts.
                        let log = candidate_log.as_mut().unwrap();
                        let prepare = async {
                            let prepared = tokio::time::timeout(Duration::from_secs(6),
                                observed.prepare_mimic_candidates(self, target.endpoint)).await.ok().and_then(Result::ok);
                            Ok::<_, anyhow::Error>(prepared)
                        };
                        let (prepared, lease) = tokio::try_join!(prepare, observed.retain_stun())?;
                        mimic_candidates = prepared;
                        if let Some(prepared) = &mimic_candidates {
                            log.trace.source(0, "mimic_helper");
                            log.mimic = Some((prepared.control.clone(), target.endpoint, true));
                        }
                        log.watch_mimic(&self.components, observed.local, target.endpoint);
                        log.stun_lease = Some(lease.status());
                        stun_lease = Some(lease);
                        log.trace.stage("stun_ready_checked");
                    }

                    if raw_prediction || raw_roles {
                        None
                    } else {
                        Some(
                            observed
                                .prepare_raw(
                                    self,
                                    &code.mode,
                                    target.endpoint,
                                    assistance.is_some(),
                                    carrier_stop,
                                )
                                .await?,
                        )
                    }
                };
                observation = Some(observed);
                let observed = observation.as_mut().unwrap();
                if let Some(plan) = &probe {
                    ensure!(observed.observer == plan.observer, "从机 TCP STUN 与协调计划不符");
                    let _ = self.events.try_send(Event::Log { level: "INFO".into(), text: format!(
                        "{} 配对观测器 {}，公网端点 {}，探测配置 {}", code.mode, observed.observer, observed.mapped, plan.hash()?
                    ) });
                }
                // Use the scheduling and ordinary connect window to collect
                // the guest profile on the pinned observer.
                let _prewarm = if probe.is_some()
                    && (raw_roles || stream_pair && assistance.is_some_and(|(_, state)| state["TcpPrediction"] == true))
                    && observed.mapped.ip() != target.endpoint.ip()
                    && let Some(path) = tcp_prediction::ObservedPath::new(observed.local, observed.mapped, observed.observer)
                {
                    let warmup = stop.child_token();
                    let cancel = warmup.clone();
                    let engine = self.clone();
                    self.tracker.spawn(async move { engine.prewarm_pair_prediction(path, &cancel).await; });
                    Some(warmup.drop_guard())
                } else {
                    None
                };
                let accept = if assistance.is_some() && stream_mode(&code.mode) {
                    transport::listener_on(observed.local).ok()
                } else {
                    None
                };
                let mut scheduled = None;
                if let Some((client, state)) = assistance {
                    let trace = candidate_log.as_ref().map(|log| log.trace.clone());
                    let endpoint = observed.mapped.to_string();
                    path_summary["localIpv4"] = json!(1);
                    let room = state["Room"].as_str().unwrap();
                    let mut retry = String::new();
                    let await_host = Instant::now();
                    let negotiate = async {
                        client.refresh_preparation(state).await?;
                        loop {
                            let input = json!({"Token":state["Token"],"Endpoint":endpoint,"Ready":true,"RetryRound":retry,"ProbeHash":state["ProbeHash"]});
                            let input = &input;
                            let (mut update, round_trip) = retry_pair_step("同步双向探测", transient_signal, |_| async move {
                                let sent = Instant::now();
                                Ok((client.room(room, input).await?, sent.elapsed()))
                            }).await?;
                            if state["HostAckV1"] == 1 {
                                ensure!(update["GuestGeneration"] == state["GuestGeneration"], "协调申请代次已改变");
                                if update["HostEndpointChanging"] == true { return Err(FirstContact::HostPortChanged.into()); }
                                if update["HostConfirmed"] == false {
                                    let seen = update["HostSeen"] == true;
                                    let budget = Duration::from_secs(if seen { 35 } else { 12 });
                                    if await_host.elapsed() >= budget {
                                        let reason = if seen { "host_prepare_timeout" } else { "host_ack_timeout" };
                                        self.pair_log("WARN", format!("首配加入端 generation={generation} reason={reason}"));
                                        if seen { anyhow::bail!("建网端在线，但未在等待期限内准备好入口"); }
                                        anyhow::bail!("建网端未在预算内确认本次加入申请");
                                    }
                                }
                            }
                            ensure!(
                                [
                                    "Room",
                                    "Token",
                                    "HostRoom",
                                    "Commitment",
                                    "HostEndpoint",
                                    "Mode",
                                    "RawMultiCandidate",
                                    "RawPairRoles",
                                    crate::assistance::raw_collision::CAPABILITY,
                                    crate::assistance::raw_collision::EXTENDED_CAPABILITY,
                                    crate::assistance::raw_collision::RECOVERY_CAPABILITY,
                                    "ProbePlan",
                                    "ProbeHash"
                                ]
                                .iter()
                                .all(|k| update[*k] == state[*k]),
                                "协调辅助绑定已改变"
                            );
                            match crate::assistance::Schedule::read(&update, round_trip)? {
                                crate::assistance::Schedule::Ready(round, delay) => {
                                    if let Some(trace) = &trace {
                                        trace.set_round(round);
                                        if probe.is_some() { trace.stage("plan_confirmed"); }
                                    }
                                    tokio::select! {
                                        _=stop.cancelled()=>anyhow::bail!("加入已取消"),
                                        _=tokio::time::sleep(delay)=>{}
                                    }
                                    path_summary["attemptedIpv4"] = json!(1);
                                    path_summary["registeredIpv4"] = json!(1);
                                    path_summary["ipv4Reason"] = json!("coordinated_probe");
                                    update["LocalPathSummary"] = path_summary.clone();
                                    if let Some(trace) = &trace { trace.paths(Some(&path_summary)); }
                                    self.pair_log("INFO", format!("首配加入端 round={round} generation={generation} {}",
                                        direct_paths::summary_fields(&path_summary)));
                                    let phase = if raw_prediction { format!("已同步，正在等待 {} 主机端口预测", code.mode) }
                                        else { format!("已同步双向探测，正在尝试 {} 握手", code.mode) };
                                    self.guest_state(id,json!({"active":true,"owner":false,
                                        "state":phase,
                                        "expires":unix_seconds()+crate::assistance::prediction_window_limit(&update).as_secs() as i64})).await;
                                    return Ok((round, update));
                                }
                                crate::assistance::Schedule::Expired(round) => {
                                    retry = round.to_string();
                                    self.guest_state(id,json!({"active":true,"owner":false,"state":"协调探测时间已过，正在重新同步","expires":unix_seconds()+45})).await;
                                }
                                crate::assistance::Schedule::Waiting => {}
                            }
                            tokio::select! {
                                _=stop.cancelled()=>anyhow::bail!("加入已取消"),
                                _=tokio::time::sleep(Duration::from_millis(350))=>{}
                            }
                        }
                    };
                    scheduled = Some(tokio::select! {
                        result = tokio::time::timeout(Duration::from_secs(45), negotiate) =>
                            result.context("本轮协调探测超时，未授予成员权限")??,
                        error = discovery::StunLease::lost(&mut stun_lease) => {
                            if let Some(trace) = &trace {
                                trace.error(&error);
                                trace.close("stun_lease_lost");
                            }
                            return Err(error);
                        }
                    });
                } else {
                    let seed = c::hash(
                        format!("conwu-mimic-first-contact-v1/{}", code.issue()?).as_bytes(),
                    );
                    let announcement = pkarr::Announcement {
                        version: 1,
                        mode: "mimic".into(),
                        expires: unix_seconds() + 90,
                        endpoints: vec![observed.mapped.to_string()],
                        state: Some("conwu-mimic-first-contact-v1".into()),
                    };
                    self.pkarr
                        .publish(
                            &seed,
                            unix_seconds() * 1_000_000,
                            &announcement,
                            &crate::model::PKARR
                                .iter()
                                .map(|s| s.to_string())
                                .collect::<Vec<_>>(),
                        )
                        .await?;
                }
                let mut carrier_target = target.endpoint;
                if raw_roles {
                    let (client, _) = assistance.context("原始承载首配缺少协调服务")?;
                    let (round, state) = scheduled.as_ref().context("原始承载首配缺少协调轮次")?;
                    let ((selected_pipe, ticket, peer), handoff) = self
                        .raw_first_pair_guest(
                            id,
                            observed,
                            &request,
                            crate::runtime::tcp_prediction::PairRound {
                                client,
                                state,
                                round: *round,
                                peer: target.endpoint,
                                stun_servers: exchange.stun_servers,
                                stop,
                            },
                        )
                        .await?;
                    target.endpoint = peer;
                    collision = handoff;
                    break 'coordinated (selected_pipe, ticket);
                }
                if raw_prediction
                    && let Some((client, _)) = assistance
                    && let Some((round, state)) = scheduled.as_ref()
                    && state["RawMultiCandidate"] == true
                {
                    if let Some(mut prepared) = mimic_candidates {
                        let mut log = candidate_log.take().context("Mimic 配对诊断状态缺失")?;
                        let mut round = *round;
                        let mut state = state.clone();
                        let mut retries = 0;
                        let mut used_ports = vec![observed.local.port()];
                        let (pipe, ticket, selected) = loop {
                            match self
                                .join_mimic_candidates(
                                    &mut prepared,
                                    log,
                                    &mut stun_lease,
                                    PairRegistration {
                                        client,
                                        state: &state,
                                        round,
                                        registered: target.endpoint,
                                    },
                                    &request,
                                    stop,
                                )
                                .await
                            {
                                Ok(selected) => break selected,
                                Err(error) if retries < PAIRING_RETRIES && state["MimicRoundRetry"] == true
                                    && (error.is::<FirstContact>() || error.is::<crate::assistance::RawRoundExpired>()) =>
                                {
                                    let rotate = state["MimicEndpointRotation"] == true;
                                    let trace = tcp_prediction::diagnostics::Trace::new(uuid::Uuid::nil(), "first_pair", "dial", "mimic").for_network(id);
                                    trace.attempt(0, "dial");
                                    if rotate {
                                        prepared.finish().await;
                                        drop(stun_lease.take());
                                        trace.stage("rotate_stun_path");
                                        let local = observed.local;
                                        let observer = observed.observer;
                                        *observed = retry_pair_step("轮换 Mimic 从机映射", discovery::transient_observer,
                                            |_| crate::raw::ClientObservation::rotated(local, observer, &used_ports, local_port_range)).await?;
                                        used_ports.push(observed.local.port());
                                        prepared = observed.prepare_mimic_candidates(self, target.endpoint).await?;
                                        stun_lease = Some(observed.retain_stun().await?);
                                    }
                                    (round, state) = client.retry_mimic_round(&state, round, rotate.then_some(observed.mapped), stop).await?;
                                    retries += 1;
                                    trace.set_round(round);
                                    trace.source(0, "mimic_helper");
                                    trace.stage("plan_confirmed");
                                    log = tcp_prediction::diagnostics::RoundLog::new(trace, &self.events);
                                    log.mimic = Some((prepared.control.clone(), target.endpoint, true));
                                    log.watch_mimic(&self.components, observed.local, target.endpoint);
                                    log.stun_lease = stun_lease.as_ref().map(discovery::StunLease::status);
                                }
                                Err(error) if retries == PAIRING_RETRIES && error.is::<FirstContact>() => {
                                    anyhow::bail!("{error}（已自动重试 {retries} 次）");
                                }
                                Err(error) => return Err(error),
                            }
                        };
                        target.endpoint = selected;
                        break 'coordinated (pipe, ticket);
                    }
                    let log = candidate_log.take().context("原始 TCP 配对诊断状态缺失")?;
                    let trace = &log.trace;
                    trace.stage("await_candidates");
                    let observe = discovery::TcpAddresses { local: observed.local, mapped: observed.mapped, observer: observed.observer };
                    let candidates = async {
                        client.raw_pair_candidates(state, *round).await
                            .inspect_err(|e| {
                                trace.close("signal_failed"); trace.error(e);
                            })
                    };
                    let attempt = discovery::StunLease::during(observed.tcp_observation(), observe,
                        tokio::time::Instant::now() + Duration::from_secs(3), |status| trace.stun_lease(status), candidates,
                        |candidates| async {
                        self.guest_state(id,json!({"active":true,"owner":false,
                            "state":format!("正在用 {} 验证 {} 个主机入口", code.mode, candidates.len()),"expires":unix_seconds()+60})).await;
                        let ports: Vec<_> = candidates.iter().map(SocketAddr::port).collect();
                        trace.ports(0, &ports);
                        trace.stage("candidate_connect");
                        let _watch = if !cfg!(windows) && code.mode == "mimic" {
                            tcp_prediction::watch_fallback(&self.components, observed.local, target.endpoint, &ports, trace)
                        } else { None };
                        self.join_raw_candidates(
                            observed, &code.mode,
                            ReceiverRequest {state, registered:target.endpoint, request:&request, stop},
                            candidates, (trace, 0),
                        ).await.inspect_err(|e| {
                            trace.error(e); trace.close("no_valid_ticket");
                        })
                    });
                    let (pipe, ticket, selected) = tokio::select! {
                        _ = stop.cancelled() => anyhow::bail!("加入已取消"),
                        result = attempt => result?,
                        error = discovery::StunLease::lost(&mut stun_lease) => {
                            trace.error(&error);
                            trace.close("stun_lease_lost");
                            return Err(error);
                        }
                    };
                    trace.stage("bridge_selected");
                    trace.outer_path(OuterPath::read(selected));
                    trace.close("success");
                    target.endpoint = selected;
                    break 'coordinated (pipe, ticket);
                }
                let raw_round = if raw_prediction {
                    let (client, _) = assistance.context("原始 TCP 预测缺少协调服务")?;
                    let (round, state) = scheduled.as_ref().context("原始 TCP 预测缺少协调轮次")?;
                    carrier_target = client.raw_pair_target(state, *round).await?;
                    tracing::debug!(mode = %code.mode, changed = carrier_target != target.endpoint, "已选择原始 TCP 主机候选");
                    self.guest_state(id,json!({"active":true,"owner":false,
                        "state":format!("正在用 {} 验证主机入口", code.mode),"expires":unix_seconds()+60})).await;
                    pipe = Some(observed.prepare_raw(self, &code.mode, carrier_target, true, stop).await?);
                    Some((client, *round, state))
                } else { None };
                if pipe.is_none() {
                    let incoming = || accept_pair_source(accept.as_ref(), target.endpoint.ip());
                    let deadline = tokio::time::Instant::now() + scheduled.as_ref().map_or(FIRST_CONTACT_TCP_WINDOW, |(_, state)| coordinated_first_contact(state));
                    let regular = if accept.is_some() {
                        tokio::select! {
                            Ok(socket) = transport::tcp_open_from(target.endpoint, observed.local) => Ok(socket),
                            Ok(socket) = incoming() => Ok(socket),
                            _ = tokio::time::sleep_until(deadline) => Err(anyhow::anyhow!("首次配对同端口建连超时")),
                        }
                    } else {
                        transport::tcp_open_from(target.endpoint, observed.local).await
                    };
                    let socket = match regular {
                        Ok(socket) => socket,
                        Err(error) => {
                            let (Some((client, _)), Some((round, state))) = (assistance, &scheduled) else {
                                return Err(error);
                            };
                            if state["TcpPrediction"] != true {
                                return Err(error.context(FirstContact::NativeNoReply));
                            }
                            let window = if crate::assistance::raw_collision::enabled(state) {
                                crate::assistance::prediction_window_limit(state).as_secs() as i64
                            } else { 30 };
                            self.guest_state(id,json!({
                                "active":true,"owner":false,"state":"正在由协调服务器同步 TCP 端口预测",
                                "expires":unix_seconds()+window
                            })).await;
                            let path = tcp_prediction::ObservedPath::new(observed.local, observed.mapped, observed.observer)
                                .context("首次配对预测需要公网 IPv4")?;
                            let prediction = async {
                                tokio::time::sleep_until(deadline).await;
                                self.predict_room_path(
                                    id,
                                    client,
                                    state,
                                    crate::runtime::tcp_prediction::RoomPath {
                                        owner: false,
                                        path,
                                        observation: observed.tcp_observation(),
                                        target: target.endpoint,
                                        round: *round,
                                        stun_servers: exchange.stun_servers,
                                    },
                                    stop,
                                )
                                .await
                            };
                            tokio::select! {
                                result = prediction => {
                                    let (socket, path) = result.map_err(native_prediction_contact_error)?.context(FirstContact::NativeNoReply)?;
                                    collision = path;
                                    socket
                                },
                                Ok(socket) = incoming() => socket,
                            }
                        }
                    };
                    stream_peer = Some(socket.peer_addr()?);
                    pipe = Some(transport::socket_pipe(socket, &self.cancel)?);
                }
                let mut pipe = pipe.unwrap();
                let rpc = rpc(&mut pipe, &mut request, stop);
                let reply = if let Some((client, round, state)) = raw_round {
                    // Queue the first carrier write before declaring readiness. The
                    // Mimic helper needs its initial flow to learn a changed peer port.
                    let announce = async {
                        client.raw_pair_update(state, round, None, true).await.map(|_| ())
                    };
                    tokio::try_join!(biased; rpc, announce).map(|(reply, ())| reply)
                } else {
                    rpc.await
                };
                let ticket = reply.map_err(|e| {
                        if scheduled.is_some() && raw_tcp_mode(&code.mode) &&
                            e.downcast_ref::<std::io::Error>().is_some_and(|e| matches!(e.kind(),
                                std::io::ErrorKind::TimedOut | std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::BrokenPipe)) {
                            e.context(FirstContact::NoReply { mode: code.mode.clone(), prediction: raw_prediction })
                        } else {
                            anyhow::anyhow!("{}{}首次配对未取得主机会话：{e}",
                                if scheduled.is_some() { "协调已同步，" } else { "" }, code.mode)
                        }
                    })?
                    .ticket
                    .context("主机尚未回应同步探测")?;
                target.endpoint = carrier_target;
                (pipe, ticket)
            }
        };
        validate_pair_ticket(&ticket, assistance.map(|(_, state)| state))?;
        self.finish_guest_pair(GuestPair {
            id, target: &target, key, node_private, rejoin_digest, coordinated: assistance.is_some(),
            collision, stream_peer, observation,
            stop,
        }, pipe, ticket).await
    }

    async fn finish_guest_pair(
        self: &Arc<Self>, pair: GuestPair<'_>, mut pipe: Pipe, ticket: pairing::Ticket,
    ) -> Result<()> {
        let GuestPair { id, target, key, node_private, rejoin_digest, coordinated, collision, stream_peer, observation, stop } = pair;
        let mode = &target.mode;
        let stream_pair = stream_mode(mode);
        let carrier = conwu_core::id();
        let log = RpcLog { events: &self.events, mode, carrier: &carrier, side: "guest", collision };
        let rpc_wait = if collision.is_some() { COLLISION_RPC_WAIT } else { PAIR_RPC_WAIT };
        let handshake_attempts = if collision.is_some() { COLLISION_RPC_ATTEMPTS } else { PAIR_RPC_ATTEMPTS };
        let mut request = Request {
            method: "poll".into(),
            entry_admission: target.room == pairing::ENTRY_LOCATOR,
            room: ticket.room.clone(),
            token: ticket.token.clone(),
            ..Default::default()
        };
        let initial = rpc_with_attempts(&mut pipe, &mut request, stop, rpc_wait, handshake_attempts, Some(&log))
            .await?
            .state
            .context("主机配对状态缺失")?;
        ensure!(
            initial.guest_commitment == key.commitment && initial.candidate == ticket.candidate,
            "申请绑定不符"
        );
        let shared = key.derive(
            &initial.host_public,
            &ticket.host_commitment,
            &ticket.room,
            &ticket.candidate,
            false,
        )?;
        request.method = "reveal".into();
        request.public_key = key.public.clone();
        rpc_with_attempts(&mut pipe, &mut request, stop, rpc_wait, handshake_attempts, Some(&log)).await?;
        request.public_key.clear();
        request.method = "poll".into();
        let verification = KeyExchange::sas(&shared);
        self.guest_state(id,json!({"active":true,"owner":false,"code":"","verification":verification,"candidate":ticket.candidate,"peerName":ticket.host_name,"expires":ticket.expires,"state":"等待目标主机核对校验码并批准","format":"compact","method":"direct","direct":true})).await;
        let approval_attempts = if collision.is_some() {
            COLLISION_RPC_ATTEMPTS
        } else if coordinated && raw_tcp_mode(mode) {
            RAW_APPROVAL_RPC_ATTEMPTS
        } else {
            PAIR_RPC_ATTEMPTS
        };
        loop {
            ensure!(
                ticket.expires > unix_seconds(),
                "本次直连码已过期，请主机重新生成"
            );
            let reply = rpc_with_attempts(&mut pipe, &mut request, stop, rpc_wait, approval_attempts, Some(&log)).await?;
            let state = reply.state.context("缺少配对状态")?;
            ensure!(
                state.rejoin_digest == rejoin_digest,
                "重新加入证明摘要已改变"
            );
            ensure!(
                state.candidate == ticket.candidate
                    && state.guest_commitment == key.commitment
                    && state.host_public == initial.host_public,
                "主机配对状态已改变"
            );
            ensure!(
                state.outcome.is_empty(),
                "主机已结束申请：{}",
                state.outcome
            );
            if state.approved {
                ensure!((40..=44000).contains(&reply.total), "批准数据长度无效");
                let total = reply.total;
                let mut ciphertext = String::with_capacity(total);
                while ciphertext.len() < total {
                    ensure!(ticket.expires > unix_seconds(), "本次直连码已过期，请主机重新生成");
                    request.method = "chunk".into();
                    request.offset = ciphertext.len();
                    let part = rpc_with_attempts(&mut pipe, &mut request, stop, rpc_wait, approval_attempts, Some(&log)).await?;
                    ensure!(
                        part.total == total
                            && !part.part.is_empty()
                            && part.part.len() <= 800
                            && ciphertext.len() + part.part.len() <= total,
                        "批准分片无效"
                    );
                    ciphertext.push_str(&part.part);
                }
                let plaintext =
                    KeyExchange::decrypt(&shared, &ciphertext, &ticket.room, &ticket.candidate)?;
                let (profile, _, approved) = identity::import_bundle(&plaintext)?;
                ensure!(&profile.pair.mode == mode, "批准的承载与直连码不符");
                ensure!(
                    profile.member.device == identity::network_id(&c::public(node_private)?)?,
                    "批准身份未绑定本机"
                );
                if let Some(host) = &ticket.identity {
                    ensure!(
                        profile
                            .directory
                            .as_ref()
                            .unwrap()
                            .members
                            .iter()
                            .any(|m| m.slot == profile.introducer_slot
                                && m.device
                                    == identity::network_id(&host.public_key).unwrap_or_default()),
                        "批准配置与主机身份不符"
                    );
                }
                let approved = approved.context("主机没有交付独立网络设置")?;
                let mut settings = Settings::default();
                settings.inherit(&profile, &approved)?;
                let (send, recv) = oneshot::channel();
                let keep_carrier = stream_pair || mode == "conwutun" || (coordinated && raw_tcp_mode(mode));
                let (installed, wait_install) = oneshot::channel();
                self.events
                    .send(Event::Joined(Box::new(JoinedNetwork {
                        id: id.into(),
                        profile,
                        settings,
                        approved,
                        peer_name: ticket.host_name.clone(),
                        bootstrap: target.endpoint,
                        installed: keep_carrier.then_some(installed),
                        reply: send,
                    })))
                    .await?;
                recv.await??;
                request.method = "received".into();
                request.offset = 0;
                let ack_wait = if stream_pair && collision.is_none() { Duration::from_millis(400) } else { rpc_wait };
                let _ = rpc_with_attempts(&mut pipe, &mut request, stop, ack_wait, PAIR_RPC_ATTEMPTS, Some(&log)).await;
                self.guest_state(id,json!({"active":false,"owner":false,"state":"已加入网络","expires":ticket.expires})).await;
                if keep_carrier {
                    let engine = self.clone();
                    let id = id.to_owned();
                    let mode = mode.clone();
                    let peer = stream_peer.unwrap_or(target.endpoint);
                    let observation = observation.filter(|_| !stream_pair);
                    self.tracker.spawn(async move {
                        let _lease = observation;
                        tokio::select! {
                            _ = pipe.cancel.cancelled() => return,
                            ready = wait_install => if ready.is_err() { return; },
                        }
                        let Some(running) = engine.current(&id) else { return };
                        let closed = pipe.cancel.clone();
                        let serve = engine.serve(pipe, mode, peer, Some(id));
                        tokio::pin!(serve);
                        tokio::select! {
                            _ = running.cancel.cancelled() => { closed.cancel(); serve.await; }
                            _ = &mut serve => {}
                        }
                    });
                }
                return Ok(());
            }
            let poll_interval = if collision.is_some() { COLLISION_APPROVAL_POLL } else { Duration::from_millis(250) };
            tokio::select! {_=stop.cancelled()=>anyhow::bail!("申请已取消"),_=tokio::time::sleep(poll_interval)=>{}}
        }
    }
    pub async fn shutdown(&self) -> Result<()> {
        self.cancel.cancel();
        self.tracker.close();
        if tokio::time::timeout(Duration::from_secs(65), self.tracker.wait())
            .await
            .is_err()
        {
            tracing::error!("后台关闭等待超时，仍持有的网络资源不会被新代次复用");
            anyhow::bail!("后台关闭等待超时；进程退出前不能复用旧网络资源");
        }
        // Closing tasks alone leaves adapters alive in these registries. Close
        // their OS handles before the service reports STOPPED or an MSI starts.
        self.networks.write().unwrap().clear();
        self.flow_groups.lock().unwrap().clear();
        self.rooms.lock().unwrap().clear();
        self.raw_controls.lock().unwrap().clear();
        Ok(())
    }
}
impl Running {
    pub(crate) fn punch_diagnostics(&self) -> Value {
        let port = self.config.read().unwrap().settings.listen_port;
        let local_ipv6 = discovery::ipv6_candidate(port);
        let mapping = self.observed_tcp.read().unwrap().map(|path| json!({
            "local":path.local, "mapped":path.mapped, "observer":path.observer,
            "observedPortPreserved":path.local.port() == path.mapped.port(),
        }));
        let metrics = self.metrics.read().unwrap();
        let peer_ipv6 = metrics.connected.then(|| metrics.endpoint.parse::<SocketAddr>().ok())
            .flatten().filter(SocketAddr::is_ipv6);
        let ipv6 = if peer_ipv6.is_some() { "authenticated" }
            else if local_ipv6.is_some() { "local_candidate" } else { "unknown" };
        json!({"tcpMapping":mapping,"ipv6":{"state":ipv6,"localCandidate":local_ipv6,"authenticatedPeer":peer_ipv6}})
    }

    fn member_greeting(&self, profile: &Profile) -> Result<Vec<u8>> {
        let mut peer = self.peer.lock().unwrap();
        let peer = peer.as_mut().context("尚无已批准成员")?;
        link::wrap(&profile.pair.network, &peer.link.hello()?)
    }

    #[cfg(windows)]
    pub(crate) fn projection_route(
        &self,
        network: &Network,
    ) -> Option<crate::projection::ProjectionRoute> {
        if self.cancel.is_cancelled()
            || !network.enabled || network.paused || !network.projection.allowed
            || self.metrics.read().unwrap().peer_paused
        {
            return None;
        }
        let profile = network.profile.as_ref().filter(|profile| profile.pair.direct)?;
        let current = self.config.read().unwrap();
        let local = current.profile.as_ref()?;
        let remote = remote_member(profile)?;
        if profile.pair.network != local.pair.network || profile.member != local.member
            || remote_member(local).as_ref() != Some(&remote)
        {
            return None;
        }
        let interface = {
            let guard = self.adapter.read().unwrap();
            let adapter = guard.as_ref()?;
            if adapter.provider() != "Official.Wintun" { return None; }
            adapter.route_interface(profile.local_ip().ok()?, member_ip(profile, &remote).ok()?)?
        };
        let guard = self.peer.lock().unwrap();
        let peer = guard.as_ref()?;
        let route = peer.routes.get(peer.chosen.as_ref()?)?;
        if !peer.link.connected() || !route.verified || route.cancel.is_cancelled()
            || network.settings.ct_mesh && !peer.ct.ready() {
            return None;
        }
        let remote_port = peer.projection.as_ref().map_or(0, |ad| ad.port(peer.link.remote_epoch()));
        Some(crate::projection::ProjectionRoute {
            carrier: route.carrier.clone(),
            remote_port,
            sunshine_port: peer.sunshine.as_ref().map_or(0, |ad| ad.port(peer.link.remote_epoch())),
            companion_port: peer.projection_companion.as_ref().map_or(0, |ad| ad.port(peer.link.remote_epoch())),
            interface,
            video_datagrams: crate::projection::supports_video_datagrams(&local.pair.mode),
        })
    }

    #[cfg(windows)]
    pub(crate) fn routes_to_peer(&self, local: Ipv4Addr, peer: Ipv4Addr) -> bool {
        self.adapter.read().unwrap().as_ref().is_some_and(|adapter| adapter.routes_to_peer(local, peer))
    }

    pub(crate) fn receive(
        &self,
        body: &[u8],
        route_id: &str,
        events: &mpsc::Sender<Event>,
    ) -> bool {
        let n = self.config.read().unwrap();
        let profile = n.profile.as_ref().unwrap();
        let mut guard = self.peer.lock().unwrap();
        let Some(peer) = guard.as_mut() else {
            return false;
        };
        let allow_lanes = peer
            .routes
            .get(route_id)
            .and_then(|r| r.flow.as_ref())
            .is_some_and(|f| f.negotiated());
        let received = if n.settings.ct_mesh && !body.starts_with(b"SLM4") {
            if !peer.link.connected() || !peer.routes.get(route_id).is_some_and(|r| r.verified) {
                return false;
            }
            let Some(packet) = peer.ct.open(body) else {return false};
            packet
        } else {
            let received = peer.link.receive(body, allow_lanes);
            if n.settings.ct_mesh {
                if received.packet.is_some() { return false; }
                if received.authenticated { peer.ct.bind(&peer.link); }
            }
            received
        };
        if !received.authenticated {
            return false;
        }
        let Some(route) = peer.routes.get_mut(route_id) else {
            return false;
        };
        route.seen = Instant::now();
        if let Some(reply) = received.reply {
            let _ = route
                .tx
                .try_send(link::wrap(&profile.pair.network, &reply).unwrap());
        }
        if received.pong == Some(route.challenge) {
            let newly_verified = !route.verified;
            route.resume_probe_pending = false;
            if route.nomination.as_ref().is_none_or(|nomination| nomination.switch_requested()) {
                route.verified = true;
            }
            // The same nonce is retried for five seconds. Only its first pong
            // measures a round trip; retries must not include idle heartbeat time.
            if !route.rtt_recorded {
                let rtt = route.challenged.elapsed().as_secs_f64() * 1000.0;
                self.metrics.write().unwrap().rtt = Some(rtt);
                if route.baseline_rtt_ms.is_some_and(|base| rtt > (base * 3.0).max(base + 160.0)) {
                    route.slow_pongs = route.slow_pongs.saturating_add(1);
                } else {
                    route.baseline_rtt_ms = Some(route.baseline_rtt_ms.map_or(rtt, |base| base * 0.85 + rtt * 0.15));
                    route.slow_pongs = 0;
                }
                route.rtt_recorded = true;
            }
            route.missed_pongs = 0;
            if peer.chosen.is_none() && route.verified {
                peer.chosen = Some(route_id.into());
            }
            if newly_verified && route.verified && n.settings.ct_mesh
                && let Some(offer) = peer.ct.tick(&peer.link, &n.settings, !profile.owner_private.is_empty())
                && let Ok(Some(frame)) = peer.link.synchronize(&offer)
            {
                let _ = route.tx.try_send(link::wrap(&profile.pair.network, &frame).unwrap());
            }
            if newly_verified && route.verified && n.settings.tcp_peer_reflexive
                && self.reconnect.lock().unwrap().authenticated_endpoint(route.endpoint, &n.bootstrap)
            {
                let _ = events.try_send(Event::PathDiagnostic(json!({"event":"prflx_promoted",
                    "network_id":n.id,"flow":"member","carrier":route_id,"endpoint":route.endpoint})));
            }
        }
        if let Some(control) = received.control {
            if self.warmup_control(peer, profile, &n.id, route_id, &control, events) { return true; }
            let route = peer.routes.get_mut(route_id).unwrap();
            if let Some(nomination) = route.nomination.as_mut() {
                let responses = nomination.receive(route.path, &control);
                if nomination.switch_requested() && !route.resume_probe_pending {
                    route.verified = true;
                    if peer.chosen.is_none() {
                        peer.chosen = Some(route_id.into());
                    }
                }
                if nomination.stage == conwu_core::path::Stage::Selected {
                    self.metrics.write().unwrap().managed = json!({"phase":"Selected","attempt":nomination.attempt(),"selected":true,"fullMtuQualified":true});
                }
                // Switch locally before Commit is emitted.
                for response in responses {
                    if let Ok(Some(frame)) = peer.link.control(&response) {
                        let _ = route
                            .tx
                            .try_send(link::wrap(&profile.pair.network, &frame).unwrap());
                    }
                }
                if nomination.stage == conwu_core::path::Stage::Cancelled {
                    route.cancel.cancel();
                }
            }
        }
        let route = peer.routes.get_mut(route_id).unwrap();
        if let Some(packet) = received.packet {
            let Some(remote) = remote_member(profile) else {
                return true;
            };
            if route.verified
                && !n.paused
                && n.enabled
                && link::valid_packet(&packet)
                && packet[12..16] == member_ip(profile, &remote).unwrap().octets()
                && packet[16..20] == profile.local_ip().unwrap().octets()
            {
                if self.adapter.read().unwrap().as_ref().is_some_and(|adapter| adapter.write(&packet).unwrap_or(false)) {
                    self.mobility.lock().unwrap().data();
                    crate::uu::observe(&n.id, &packet, false);
                    self.metrics.write().unwrap().received += packet.len() as u64;
                } else {
                    self.metrics.write().unwrap().dropped += 1;
                }
            }
        }
        if let Some(payload) = received.synchronization
            && route.verified {
                if n.settings.ct_mesh && payload.starts_with(ct_mesh::PREFIX) {
                    if let Some(answer) = peer.ct.control(&peer.link, profile, &payload)
                        && let Ok(Some(frame)) = peer.link.synchronize(&answer)
                    {
                        let _ = route.tx.try_send(link::wrap(&profile.pair.network, &frame).unwrap());
                    }
                } else if let Some(endpoint) = crate::projection::parse(&payload) {
                    use crate::projection::{Advertisement, Endpoint};
                    match endpoint {
                        Endpoint::Legacy(port) => Advertisement::receive(&mut peer.projection, port, body),
                        Endpoint::Sunshine(port) => Advertisement::receive(&mut peer.sunshine, port, body),
                        Endpoint::Companion(port) => Advertisement::receive(&mut peer.projection_companion, port, body),
                    }
                } else if let Ok(Some(snapshot)) =
                    conwu_core::metadata::receive(&mut peer.assembly, &payload)
                {
                    let _ = events.try_send(Event::Snapshot {
                        id: n.id.clone(),
                        snapshot,
                    });
                }
            }
        true
    }
}
pub fn remote_member(profile: &Profile) -> Option<Member> {
    profile
        .directory
        .as_ref()?
        .members
        .iter()
        .find(|m| m.slot != profile.member.slot)
        .cloned()
}
pub fn member_ip(profile: &Profile, member: &Member) -> Result<Ipv4Addr> {
    if let Some(ip) = &member.virtual_ip {
        return Ok(ip.parse()?);
    }
    let p = identity::prefix(&profile.pair.network)?;
    Ok(Ipv4Addr::new(p[0], p[1], p[2], member.slot))
}
pub async fn rpc(
    pipe: &mut Pipe,
    request: &mut Request,
    stop: &CancellationToken,
) -> Result<Reply> {
    rpc_with_wait(pipe, request, stop, PAIR_RPC_WAIT).await
}

async fn rpc_with_wait(
    pipe: &mut Pipe,
    request: &mut Request,
    stop: &CancellationToken,
    interval: Duration,
) -> Result<Reply> {
    rpc_with_attempts(pipe, request, stop, interval, PAIR_RPC_ATTEMPTS, None).await
}

async fn rpc_with_attempts(
    pipe: &mut Pipe,
    request: &mut Request,
    stop: &CancellationToken,
    interval: Duration,
    attempts: u8,
    log: Option<&RpcLog<'_>>,
) -> Result<Reply> {
    request.id = conwu_core::id();
    let frame = pairing::encode(request)?;
    for attempt in 1..=attempts {
        let started = tokio::time::Instant::now();
        let mut queued = false;
        let exchange = async {
            pipe.tx.send(frame.clone()).await.map_err(|_| std::io::Error::new(std::io::ErrorKind::BrokenPipe, "配对承载已关闭"))?;
            queued = true;
            while let Some(bytes) = pipe.rx.recv().await {
                if let Ok(reply) = pairing::decode::<Reply>(&bytes) && reply.id == request.id {
                    return Ok(reply);
                }
            }
            Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "配对承载已关闭，未收到对机回复"))
        };
        let record = |status, reason| {
            if let Some(log) = log { log.record(request, started, Some(attempt), status, reason); }
        };
        match tokio::select! {
            biased;
            _ = stop.cancelled() => {
                record("cancelled", Some("cancelled"));
                anyhow::bail!("配对已取消");
            }
            result = tokio::time::timeout(interval, exchange) => result,
        } {
            Ok(Ok(reply)) => {
                let (status, reason) = reply_status(request, &reply);
                record(status, reason);
                ensure!(reply.error.is_empty(), "{}", reply.error);
                return Ok(reply);
            }
            Ok(Err(error)) => {
                record(if queued { "no_reply" } else { "send_failed" }, Some("carrier_closed"));
                return Err(error.into());
            }
            Err(_) => record("timeout", Some(if queued { "reply_timeout" } else { "send_timeout" })),
        }
    }
    let stage = match request.method.as_str() {
        "join" => "申请加入",
        "poll" => "查询配对状态",
        "reveal" => "交换校验信息",
        "chunk" => "接收已批准的网络配置",
        "received" => "确认配置已收到",
        _ => "配对请求",
    };
    Err(std::io::Error::new(std::io::ErrorKind::TimedOut, format!("等待主机回应超时（{stage}）")).into())
}

#[cfg(test)]
#[tokio::test]
async fn raw_approval_retries_the_same_chunk_after_dropped_replies() -> Result<()> {
    let (tx, mut to_host) = mpsc::channel(1);
    let (from_host, rx) = mpsc::channel(1);
    let stop = CancellationToken::new();
    let mut pipe = Pipe { tx, rx, cancel: stop.child_token() };
    let mut request = Request { method: "chunk".into(), offset: 800, ..Default::default() };
    let host = async {
        let first = to_host.recv().await.context("配对分片请求没有发出")?;
        let received: Request = pairing::decode(&first)?;
        assert_eq!((received.method.as_str(), received.offset), ("chunk", 800));
        for _ in 1..RAW_APPROVAL_RPC_ATTEMPTS {
            assert_eq!(to_host.recv().await.as_ref(), Some(&first));
        }
        let reply = Reply { id: received.id, part: "fragment".into(), total: 808, ..Default::default() };
        from_host.send(pairing::encode(&reply)?).await?;
        Ok::<_, anyhow::Error>(())
    };
    let guest = rpc_with_attempts(&mut pipe, &mut request, &stop, Duration::from_millis(35), RAW_APPROVAL_RPC_ATTEMPTS, None);
    let (reply, replied) = tokio::time::timeout(Duration::from_secs(2), async { tokio::join!(guest, host) }).await?;
    replied?;
    assert_eq!(reply?.part, "fragment");
    Ok(())
}
