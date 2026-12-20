pub(crate) mod diagnostics;
mod hops;
mod native_collision;
pub(super) mod wire;
mod raw_member;
mod raw_first_pair;
pub(super) use crate::assistance::raw_pair_roles;
pub(super) use raw_member::RawMemberReconnect;
use diagnostics::{RoundLog, Trace};
use crate::discovery::tcp_nat::{DualIpCheck, DualIpMapping};
use conwu_core::nat_tcp_punch::collision::{self, NatMappingKind, PortHint};
use super::{Engine, OuterPath, Route, Running, remote_member};
use crate::{
    assistance::{Client, DualForecast, DualPrediction, PredictionOffer, PredictionRole, PredictionUpdate, ProbePlan, RoomPredictionReply,
        retry_pair_step, transient_signal},
    discovery::{self, StunLease, StunLeaseLost, TcpAddresses, TcpObservation},
    transport,
};
use anyhow::{Context, Result, ensure};
use serde_json::Value;
use conwu_core::{
    code::stream_mode,
    identity::{Member, Profile},
    nat_tcp_punch::{
        burst::{AnchorSockets, Burst, BurstOptions, ConnectAttempt, PreparedAnchor, PreparedBurst},
        estimator::{
            BurstTiming, LocalPortPools, MappingObservation, NatPortEstimator, NatRegime, PortDomain, bracket_stride_span,
            discontinuous_bracket, has_anchor_phase_shift, rank_candidates_with_timing, rank_live_anchors, short_bracket_candidates,
        },
        handover::{DialOptions, dial_candidates_observed, handover},
    },
};
use std::{
    collections::{HashMap, VecDeque},
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{net::TcpStream, time};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

pub(in crate::runtime) struct PairRound<'a> {
    pub(in crate::runtime) client: &'a Client,
    pub(in crate::runtime) state: &'a Value,
    pub(in crate::runtime) round: Uuid,
    pub(in crate::runtime) peer: SocketAddr,
    pub(in crate::runtime) stun_servers: &'a [String],
    pub(in crate::runtime) stop: &'a CancellationToken,
}

struct MemberPath<'a> {
    engine: &'a Arc<Engine>,
    running: &'a Arc<Running>,
    network: &'a crate::model::Network,
    entry: &'a CachedEgress,
}

pub(in crate::runtime) struct MemberPrediction<'a> {
    pub(in crate::runtime) target: SocketAddr,
    pub(in crate::runtime) trace: &'a Trace,
    pub(in crate::runtime) prediction: bool,
    pub(in crate::runtime) state: &'a Value,
    pub(in crate::runtime) collision_deadline: Option<time::Instant>,
    pub(in crate::runtime) request: &'a CancellationToken,
    pub(in crate::runtime) prewarm_after: Option<std::time::Instant>,
}

struct MemberDial {
    attempt: usize,
    ports: Vec<u16>,
    round_deadline: time::Instant,
    mesh_wait: Duration,
}

pub(in crate::runtime) struct RoomPath<'a> {
    pub(in crate::runtime) owner: bool,
    pub(in crate::runtime) path: ObservedPath,
    pub(in crate::runtime) observation: &'a tokio::sync::Mutex<Option<TcpObservation>>,
    pub(in crate::runtime) target: SocketAddr,
    pub(in crate::runtime) round: Uuid,
    pub(in crate::runtime) stun_servers: &'a [String],
}

pub(in crate::runtime) struct RemotePath<'a> {
    pub(in crate::runtime) target: SocketAddr,
    pub(in crate::runtime) trace: &'a Trace,
    pub(in crate::runtime) state: &'a Value,
    pub(in crate::runtime) collision_deadline: Option<time::Instant>,
    pub(in crate::runtime) request: &'a CancellationToken,
    pub(in crate::runtime) warmup: Option<&'a raw_member::RawMemberObservation>,
    pub(in crate::runtime) prewarm_after: Option<std::time::Instant>,
}

const MAX_WARMUP_ROUNDS: usize = 10;
const STABLE_WARMUP_PAIRS: usize = 6;
const WARMUP_WAIT: Duration = Duration::from_secs(12);
const RESAMPLE_WAIT: Duration = Duration::from_secs(2);
const ANCHOR_GRACE: Duration = Duration::from_millis(150);
const OPEN_WAIT: Duration = crate::assistance::NATIVE_OPEN_WAIT;
const ATTEMPT_WINDOW: Duration = crate::assistance::NATIVE_ATTEMPT_WINDOW;
const ROOM_SIGNAL_GRACE: Duration = Duration::from_secs(8);
const PLAN_WAIT: Duration = Duration::from_secs(15);
const OFFER_WAIT: Duration = crate::assistance::NATIVE_OFFER_WAIT;
const SIGNAL_POLL: Duration = Duration::from_millis(250);
const ROOM_ROLE_POLL: Duration = Duration::from_millis(500);
const PUBLISH_WAIT: Duration = Duration::from_millis(1500);
const RAW_SAMPLE_WAIT: Duration = Duration::from_secs(20);
const ANCHOR_REUSE_DELAY: Duration = Duration::from_secs(120);
const TARGET_POOL_RECHECK: Duration = Duration::from_secs(120);
const SYMMETRIC_SAMPLE_WAIT: Duration = Duration::from_millis(2200);
const RAW_TAIL_DELAY: Duration = Duration::from_millis(4);
const RAW_MEMBER_OFFER_WAIT: Duration = Duration::from_secs(6);
const RAW_MEMBER_WINDOW: Duration = Duration::from_secs(8);
const MIMIC_NO_PROGRESS: Duration = Duration::from_secs(7);
const DUAL_FORECAST_WAIT: Duration = Duration::from_millis(3500);
const DUAL_DRIFT_INTERVAL: Duration = Duration::from_millis(150);

struct RawMemberTiming {
    round: Duration,
    offer: Duration,
    publish: Duration,
    mesh: Duration,
}

#[derive(Default)]
pub(super) struct SenderRecovery(Mutex<Option<SocketAddr>>);

impl SenderRecovery {
    async fn replacement(&self, path: ObservedPath, peer: SocketAddr) -> Result<Option<crate::raw::ClientObservation>> {
        if *self.0.lock().unwrap() != Some(peer) { return Ok(None); }
        let observation = crate::raw::ClientObservation::rotated(path.local.into(), path.observer.into(), &[], None).await?;
        if observation.mapped.ip() != IpAddr::V4(*path.mapped.ip()) { return Err(ExitChanged.into()); }
        Ok(Some(observation))
    }

    fn missing_receipt(&self, peer: SocketAddr) { *self.0.lock().unwrap() = Some(peer); }

    fn authenticated(&self, peer: SocketAddr) {
        let mut failed = self.0.lock().unwrap();
        if *failed == Some(peer) { *failed = None; }
    }
}

impl RawMemberTiming {
    fn for_mode(mode: &str) -> Self {
        match mode {
            "mimic" => Self {
                round: Duration::from_secs(20), offer: Duration::from_secs(12),
                publish: Duration::from_secs(4), mesh: Duration::from_secs(4),
            },
            _ => Self {
                round: RAW_MEMBER_WINDOW,
                offer: RAW_MEMBER_OFFER_WAIT, publish: PUBLISH_WAIT,
                mesh: super::RAW_CANDIDATE_WAIT,
            },
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct ObservedPath {
    local: SocketAddrV4,
    mapped: SocketAddrV4,
    observer: SocketAddrV4,
}

impl ObservedPath {
    pub(super) fn for_report(
        observation: TcpAddresses,
        endpoint: SocketAddr,
    ) -> Option<Self> {
        if observation.mapped != endpoint {
            return None;
        }
        Self::new(observation.local, observation.mapped, observation.observer)
    }

    pub(super) fn new(local: SocketAddr, mapped: SocketAddr, observer: SocketAddr) -> Option<Self> {
        let (SocketAddr::V4(local), SocketAddr::V4(mapped), SocketAddr::V4(observer)) =
            (local, mapped, observer)
        else {
            return None;
        };
        Some(Self { local, mapped, observer })
    }

    fn addresses(self) -> TcpAddresses {
        TcpAddresses {
            local: self.local.into(),
            mapped: self.mapped.into(),
            observer: self.observer.into(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct Egress {
    observer: SocketAddrV4,
    interface: u32,
    local: Ipv4Addr,
    gateway: Option<Ipv4Addr>,
    public: Ipv4Addr,
}

impl Egress {
    async fn read(path: ObservedPath) -> Result<Self> {
        let local = *path.local.ip();
        let route = discovery::tcp_ipv4_route(path.observer).await?;
        ensure!(route.source == local, "TCP STUN 出口已改变");
        Ok(Self {
            observer: path.observer,
            interface: route.interface,
            local,
            gateway: route.gateway,
            public: *path.mapped.ip(),
        })
    }

    fn matches(&self, path: ObservedPath) -> bool {
        self.observer == path.observer && self.local == *path.local.ip() && self.public == *path.mapped.ip()
    }
}

#[derive(Clone)]
struct Estimate {
    // Clones from one warmup share invalidation. A later warmup owns a new flag.
    stale: Arc<std::sync::atomic::AtomicBool>,
    samples: usize,
    preserves_ports: bool,
    domain: PortDomain,
    alternate_domain: Option<PortDomain>,
    regime: NatRegime,
    pools: Option<LocalPortPools>,
    rechecked_random: bool,
}

impl Estimate {
    fn supports_dual(&self) -> bool {
        use conwu_core::nat_tcp_punch::estimator::PortCoupling;
        !self.preserves_ports && self.pools.is_none() && match &self.regime {
            NatRegime::Sequential { beta: PortCoupling::Independent } => true,
            NatRegime::Strided { beta: PortCoupling::Independent, stride, residuals } => *stride <= 16 && residuals == &[0],
            _ => false,
        }
    }

    fn raw_pair_sender(&self, path: ObservedPath) -> bool {
        self.budget().is_some() && !(self.preserves_ports && path.local.port() == path.mapped.port())
    }
    fn role_hint(&self) -> Option<PredictionRole> {
        match self.regime {
            NatRegime::Strided { .. } => Some(PredictionRole::Strided),
            NatRegime::Sequential { .. } => Some(PredictionRole::Sequential),
            _ => None,
        }
    }

    fn budget(&self) -> Option<usize> {
        match self.regime {
            NatRegime::Sequential { .. } | NatRegime::Strided { .. } => Some(4),
            NatRegime::BoundedRandom { min, max } if u32::from(max) - u32::from(min) < 128 => {
                Some(16)
            }
            NatRegime::BoundedRandom { .. } | NatRegime::Random => None,
        }
    }

    fn candidates(&self, observation: MappingObservation) -> Vec<u16> {
        self.ranked(observation, None)
    }

    fn burst_candidates(&self, observation: MappingObservation, timing: BurstTiming, synchronized: bool) -> Vec<u16> {
        let mut ports = self.ranked(observation, Some(timing));
        if synchronized && self.supports_dual() && !ports.is_empty()
            && timing.alpha().is_some_and(|a| (0.0..=1.0).contains(&a))
            && let Some(tail) = observation.p2
        {
            // Both peers measured a quiet, independent counter. There is one
            // middle allocation. Helper submission latency does not move it
            // towards the trailing anchor when only one offer can be sent.
            let stride = match self.regime {
                NatRegime::Strided { stride, .. } => stride.max(1),
                _ => 1,
            };
            let gap = tail.abs_diff(observation.p1);
            if (2..=32).contains(&gap) && gap % (2 * stride) == 0 {
                let middle = observation.p1.midpoint(tail);
                let budget = ports.len();
                ports.retain(|&port| port != middle);
                ports.insert(0, middle);
                ports.truncate(budget);
            }
        }
        ports
    }

    fn ranked(&self, mut observation: MappingObservation, timing: Option<BurstTiming>) -> Vec<u16> {
        // A rule may be learned after reservation. A legacy single-anchor
        // forecast may also have used an ephemeral port from the other pool.
        if let Some(pools) = self.pools {
            let group = pools.group(observation.l_mid);
            if pools.group(observation.l2) != group { observation.p2 = None; }
            if pools.group(observation.l1) != group {
                let Some(tail) = observation.p2.take() else { return Vec::new(); };
                observation.p1 = tail;
                observation.l1 = observation.l2;
            }
            // A new split between two supposedly aligned anchors contradicts
            // the cached grouping. Recheck within the existing resample budget.
            if discontinuous_bracket(self.domain, observation, &self.regime)
                && self.alternate_domain.is_none_or(|d| !d.contains(observation.p1)
                    || observation.p2.is_some_and(|p| !d.contains(p))
                    || discontinuous_bracket(d, observation, &self.regime)) {
                self.stale.store(true, std::sync::atomic::Ordering::Release);
            }
        }
        if let NatRegime::BoundedRandom { min, max } = self.regime {
            let block = min..=max;
            if !block.contains(&observation.p1) || observation.p2.is_some_and(|p| !block.contains(&p)) {
                self.stale.store(true, std::sync::atomic::Ordering::Release);
            }
            if self.stale.load(std::sync::atomic::Ordering::Acquire) {
                return rank_live_anchors(self.domain, observation, crate::assistance::MAX_PORTS, timing);
            }
        }
        let Some(limit) = self.budget() else {
            return Vec::new();
        };
        let rank = |domain| {
            let limit = if has_anchor_phase_shift(domain, observation, &self.regime)
                || timing.is_some() && bracket_stride_span(domain, observation, &self.regime).is_some_and(|span| span > 12)
            {
                limit.max(8)
            } else {
                limit
            };
            let limit = limit.max(short_bracket_candidates(domain, observation, &self.regime))
                .min(crate::assistance::MAX_PORTS);
            rank_candidates_with_timing(domain, observation, &self.regime, limit, timing)
        };
        let primary = rank(self.domain);
        let Some(domain) = self.alternate_domain.filter(|domain| {
            domain.contains(observation.p1)
                && observation.p2.is_none_or(|port| domain.contains(port))
        }) else {
            return primary;
        };
        let alternate = rank(domain);
        if alternate == primary {
            return primary;
        }

        // A fixed carrier port can cross the allocator boundary even when
        // neither anchor did. Preserve the ordering within each hypothesis.
        let mut ports = Vec::new();
        for i in 0..primary.len().max(alternate.len()) {
            for &port in [primary.get(i), alternate.get(i)].into_iter().flatten() {
                if !ports.contains(&port) {
                    ports.push(port);
                    if ports.len() == crate::assistance::MAX_PORTS {
                        return ports;
                    }
                }
            }
        }
        ports
    }
}

#[derive(Default)]
pub(super) struct Cache(Mutex<EgressCache>);

#[derive(Default)]
struct EgressCache {
    active: HashMap<SocketAddrV4, Arc<CachedEgress>>,
    recent: HashMap<Egress, (time::Instant, Arc<Observations>)>,
}

struct CachedEgress {
    key: Egress,
    data: Arc<Observations>,
    retired: CancellationToken,
}

type PoolSample = (time::Instant, [(u16, u16); 2]);

#[derive(Default)]
struct Observations {
    profile: tokio::sync::Mutex<Option<Estimate>>,
    raw_anchor_ports: Mutex<HashMap<u16, time::Instant>>,
    raw_pool_samples: Mutex<VecDeque<PoolSample>>,
    target_pools: tokio::sync::Mutex<Option<TargetPools>>,
    dual_ip: tokio::sync::Mutex<Option<CachedDualIp>>,
    symmetric_ports: tokio::sync::Mutex<Option<CachedPortHint>>,
    // A completed low-TTL subround without a handoff is weak evidence.
    // Reuse the existing profile recheck window and forget it on expiry.
    missed_openings: Mutex<VecDeque<(Ipv4Addr, time::Instant)>>,
}

impl std::ops::Deref for CachedEgress {
    type Target = Observations;
    fn deref(&self) -> &Observations {
        &self.data
    }
}

#[derive(Clone, Copy)]
struct TargetPools {
    alternate: SocketAddrV4,
    measured: time::Instant,
    classification: &'static str,
    samples: usize,
}

impl CachedEgress {
    fn allow_opening_probe(&self, directed: bool, peer: Ipv4Addr) -> bool {
        directed && self.key.public != peer && !self.missed_openings.lock().unwrap().iter()
            .any(|&(ip, at)| ip == peer && at.elapsed() < TARGET_POOL_RECHECK)
    }

    fn opening_probe_missed(&self, peer: Ipv4Addr) {
        let mut recent = self.missed_openings.lock().unwrap();
        recent.retain(|&(ip, at)| ip != peer && at.elapsed() < TARGET_POOL_RECHECK);
        if recent.len() >= 32 { recent.pop_front(); }
        recent.push_back((peer, time::Instant::now()));
    }
}

struct CachedDualIp {
    servers: Vec<String>,
    measured: time::Instant,
    result: Option<DualIpCheck>,
}

struct CachedPortHint {
    alternate: SocketAddrV4,
    measured: time::Instant,
    hint: Option<PortHint>,
}

impl Cache {
    pub(super) fn keepalive_profile(&self, observation: TcpAddresses) -> Option<(super::mobility::Fingerprint, bool)> {
        let path = ObservedPath::for_report(observation, observation.mapped)?;
        let entry = self.0.lock().unwrap().active.get(&path.observer).cloned()?;
        let key = entry.key;
        if !key.matches(path) { return None; }
        let mapping = entry.dual_ip.try_lock().ok().and_then(|saved| {
            saved.as_ref().and_then(|saved| saved.result.as_ref()).map(|check| check.mapping)
        });
        let edm = match mapping {
            Some(DualIpMapping::Same) => false,
            Some(DualIpMapping::DifferentPort | DualIpMapping::DifferentPublicIp) => true,
            _ => key.local != key.public,
        };
        Some((super::mobility::Fingerprint { interface: key.interface, gateway: key.gateway, local: key.local, public: key.public }, edm))
    }

    pub(super) async fn link_changed(&self, observation: TcpAddresses, resumed: bool) -> bool {
        let Some(path) = ObservedPath::for_report(observation, observation.mapped) else { return true; };
        let active = self.0.lock().unwrap().active.get(&path.observer)
            .filter(|entry| entry.key.matches(path))
            .cloned();
        let changed = resumed || match Egress::read(path).await {
            // Another network may have already removed the shared profile.
            // Its removal must not prevent this network from dropping its own lease.
            Ok(current) => active.as_ref().is_none_or(|entry| current != entry.key),
            Err(_) => true,
        };
        if changed && let Some(entry) = active {
            let mut cache = self.0.lock().unwrap();
            if cache.active.get(&path.observer).is_some_and(|current| Arc::ptr_eq(current, &entry)) {
                cache.active.remove(&path.observer);
                entry.retired.cancel();
                if resumed { cache.recent.remove(&entry.key); }
                else { cache.recent.insert(entry.key, (time::Instant::now(), entry.data.clone())); }
            }
        }
        changed
    }

    pub(super) async fn refresh(&self, observation: TcpAddresses) {
        let Some(path) =
            ObservedPath::for_report(observation, observation.mapped)
        else {
            return;
        };
        let observed = self.0.lock().unwrap().active.get(&path.observer)
            .filter(|entry| entry.key.matches(path)).cloned();
        match Egress::read(path).await {
            Ok(key) => { self.entry(key); }
            Err(_) => {
                let Some(observed) = observed else { return; };
                let mut entries = self.0.lock().unwrap();
                if entries.active.get(&path.observer).is_some_and(|entry| Arc::ptr_eq(entry, &observed)) {
                    let entry = entries.active.remove(&path.observer).unwrap();
                    entry.retired.cancel();
                    entries.recent.insert(entry.key, (time::Instant::now(), entry.data.clone()));
                }
            }
        }
    }

    fn member_entry(&self, key: Egress, prewarm: bool) -> Arc<CachedEgress> {
        if !prewarm { return self.entry(key); }
        let entries = self.0.lock().unwrap();
        let data = entries.active.get(&key.observer).filter(|entry| entry.key == key)
            .map(|entry| entry.data.clone())
            .or_else(|| entries.recent.get(&key).filter(|(at, _)| at.elapsed() < TARGET_POOL_RECHECK)
                .map(|(_, data)| data.clone()))
            .unwrap_or_default();
        // The replacement has its own verified source and a network-scoped
        // cancellation token. Listener refreshes may replace their generation
        // while the replacement is still using this same fingerprint.
        Arc::new(CachedEgress { key, data, retired: CancellationToken::new() })
    }

    fn entry(&self, key: Egress) -> Arc<CachedEgress> {
        let mut entries = self.0.lock().unwrap();
        if let Some(existing) = entries.active.get(&key.observer).cloned() {
            if existing.key == key {
                return existing;
            }
            existing.retired.cancel();
            entries.recent.insert(existing.key, (time::Instant::now(), existing.data.clone()));
        }
        entries.recent.retain(|_, (at, _)| at.elapsed() < TARGET_POOL_RECHECK);
        if entries.recent.len() > 32
            && let Some(oldest) = entries.recent.iter().min_by_key(|(_, (at, _))| *at).map(|(key, _)| *key)
        {
            entries.recent.remove(&oldest);
        }
        let data = entries.recent.remove(&key).map(|(_, data)| data).unwrap_or_default();
        let entry = Arc::new(CachedEgress {
            key,
            data,
            retired: CancellationToken::new(),
        });
        entries.active.insert(key.observer, entry.clone());
        entry
    }

    fn retire(&self, entry: &Arc<CachedEgress>) {
        let mut entries = self.0.lock().unwrap();
        if entries.active
            .get(&entry.key.observer)
            .is_some_and(|current| Arc::ptr_eq(current, entry))
        {
            entries.active.remove(&entry.key.observer);
        }
        // A stale worker must not invalidate a revived generation of the same key.
        if !entries.active.get(&entry.key.observer).is_some_and(|current| current.key == entry.key) {
            entries.recent.remove(&entry.key);
        }
        entry.retired.cancel();
    }
}

impl CachedEgress {
    // An existing single-counter profile may have missed a split at warmup.
    // Reuse completed STUN pairs on this egress without delaying the offer.
    fn learn_raw_pools(&self, observation: MappingObservation, snapshot: Option<&Estimate>, now: time::Instant) -> Option<Estimate> {
        let snapshot = snapshot?;
        let tail = observation.p2?;
        if snapshot.pools.is_some() || !matches!(snapshot.regime, NatRegime::Sequential { .. } | NatRegime::Strided { .. }) {
            return None;
        }
        let mut profile = self.profile.try_lock().ok()?;
        let current = profile.as_mut()?;
        if !Arc::ptr_eq(&current.stale, &snapshot.stale) { return None; }
        if current.stale.load(std::sync::atomic::Ordering::Acquire) { return None; }
        if current.pools.is_some() { return Some(current.clone()); }
        let mut history = self.raw_pool_samples.lock().unwrap();
        history.retain(|(at, _)| now.duration_since(*at) < ANCHOR_REUSE_DELAY);
        if history.len() == 16 { history.pop_front(); }
        history.push_back((now, [(observation.l1, observation.p1), (observation.l2, tail)]));
        let samples: Vec<_> = history.iter().flat_map(|(_, pair)| *pair).collect();
        let (rule, model) = fit_local_pools(&samples)?;
        current.regime = model.regime()?.clone();
        current.pools = Some(rule);
        current.domain = model.domain();
        current.alternate_domain = model.alternate_domain();
        current.preserves_ports = false;
        current.samples = history.len();
        history.clear();
        Some(current.clone())
    }

    fn reserve_raw_anchors(&self, middle: SocketAddrV4, pools: Option<LocalPortPools>) -> std::io::Result<[PreparedAnchor; 2]> {
        let now = time::Instant::now();
        let mut recent = self.raw_anchor_ports.lock().unwrap();
        recent.retain(|_, used| now.duration_since(*used) < ANCHOR_REUSE_DELAY);
        let available = |port| !recent.contains_key(&port);
        let anchors = if let Some(pools) = pools {
            PreparedAnchor::around(middle, |port| available(port) && pools.group(port) == pools.group(middle.port()))
                .or_else(|_| PreparedAnchor::around(middle, available))?
        } else {
            PreparedAnchor::around(middle, available)?
        };
        for anchor in &anchors {
            recent.insert(anchor.port(), now);
        }
        Ok(anchors)
    }

    async fn observe_dual_ip(
        &self,
        primary: SocketAddrV4,
        servers: &[String],
        deadline: time::Instant,
        measure_pools: bool,
        range: Option<crate::model::LocalPortRange>,
    ) -> std::result::Result<Option<DualIpCheck>, time::error::Elapsed> {
        if servers.len() < 2 {
            return Ok(None);
        }
        let mut cached = time::timeout_at(deadline, self.dual_ip.lock()).await?;
        if cached.as_ref().is_none_or(|saved| {
            let ttl = if saved.result.as_ref().is_some_and(|result| result.mapping != DualIpMapping::Unknown) {
                TARGET_POOL_RECHECK
            } else {
                WARMUP_WAIT
            };
            saved.servers != servers || saved.measured.elapsed() >= ttl
        }) {
            let observed = discovery::tcp_nat::dual_ip_from_stun_list(primary, servers, deadline, range).await;
            *cached = Some(CachedDualIp {
                servers: servers.to_vec(),
                measured: time::Instant::now(),
                result: observed.as_ref().ok().cloned().flatten(),
            });
            observed?;
        }
        let result = &mut cached.as_mut().expect("initialized observation cache").result;
        if measure_pools && let Some(result) = result {
            let alternate = result.alternate();
            result.supplement_pools(self.key.interface, self.key.local, self.key.public, deadline, async {
                let pools = self.measure_target_pools(primary, alternate).await;
                (pools.classification, pools.samples)
            }).await;
        }
        Ok(result.clone())
    }

    async fn triage_profile(
        &self,
        path: ObservedPath,
        servers: &[String],
        stop: &CancellationToken,
        trace: &Trace,
        sample_ports: bool,
        range: Option<crate::model::LocalPortRange>,
    ) -> (NatMappingKind, Option<PortHint>) {
        if path.local == path.mapped {
            trace.stage("dual_ip_direct_public");
            return (NatMappingKind::Eim, None);
        }
        let deadline = time::Instant::now() + WARMUP_WAIT / 2;
        let check = self.observe_dual_ip(path.observer, servers, deadline, false, range);
        let observed = tokio::select! {
            _ = stop.cancelled() => return (NatMappingKind::Unknown, None),
            _ = self.retired.cancelled() => return (NatMappingKind::Unknown, None),
            result = check => result,
        };
        match observed {
            Ok(Some(mut result)) => {
                let current = result.confirms_egress(self.key.interface, self.key.local, self.key.public);
                let raw = if current {
                    match result.mapping {
                        DualIpMapping::Same => NatMappingKind::Eim,
                        DualIpMapping::DifferentPort => NatMappingKind::EdmSameIp,
                        DualIpMapping::DifferentPublicIp => NatMappingKind::EdmDifferentIp,
                        DualIpMapping::Unknown => NatMappingKind::Unknown,
                    }
                } else {
                    NatMappingKind::Unknown
                };
                let hint = if raw == NatMappingKind::EdmSameIp && sample_ports {
                    let profile = tokio::select! {
                        _ = stop.cancelled() => return (NatMappingKind::Unknown, None),
                        _ = self.retired.cancelled() => return (NatMappingKind::Unknown, None),
                        profile = self.symmetric_port_profile(path.observer, result.alternate()) => profile,
                    };
                    profile.or_else(|| result.port_hint.clone())
                } else {
                    None
                };
                let mapping = hint.as_ref().map_or(raw, |hint| hint.kind);
                result.symmetric_kind = (mapping.coarse() == NatMappingKind::EdmSameIp).then_some(mapping);
                result.port_hint = hint.clone();
                trace.dual_ip(result);
                (mapping, hint)
            }
            Ok(None) => {
                trace.stage("dual_ip_observer_unavailable");
                (NatMappingKind::Unknown, None)
            }
            Err(_) => {
                trace.stage("dual_ip_check_timeout");
                (NatMappingKind::Unknown, None)
            }
        }
    }

    #[cfg(test)]
    async fn triage_mapping(&self, path: ObservedPath, servers: &[String], stop: &CancellationToken, trace: &Trace) -> NatMappingKind {
        self.triage_profile(path, servers, stop, trace, false, None).await.0
    }

    async fn symmetric_port_profile(&self, primary: SocketAddrV4, alternate: SocketAddrV4) -> Option<PortHint> {
        let deadline = time::Instant::now() + SYMMETRIC_SAMPLE_WAIT;
        let mut cached = time::timeout_at(deadline, self.symmetric_ports.lock()).await.ok()?;
        if let Some(previous) = &*cached
            && previous.alternate == alternate && previous.measured.elapsed() < TARGET_POOL_RECHECK
        {
            return previous.hint.clone();
        }
        let hint = discovery::tcp_nat::symmetric_port_hint(primary, alternate, self.key.public, deadline).await;
        *cached = Some(CachedPortHint { alternate, measured: time::Instant::now(), hint: hint.clone() });
        hint
    }

    async fn measure_target_pools(&self, primary: SocketAddrV4, alternate: SocketAddrV4) -> TargetPools {
        let mut cache = self.target_pools.lock().await;
        if let Some(saved) = *cache
            && saved.alternate == alternate && saved.measured.elapsed() < TARGET_POOL_RECHECK
        {
            return saved;
        }
        let (classification, samples) = discovery::tcp_nat::target_pool_classification(primary, alternate).await;
        let measured = TargetPools { alternate, measured: time::Instant::now(), classification, samples };
        *cache = Some(measured);
        measured
    }

    async fn estimate(
        &self,
        path: ObservedPath,
        stop: &CancellationToken,
        trace: Option<&Trace>,
        stun_servers: &[String],
        peer: Option<SocketAddrV4>,
    ) -> Result<Option<Estimate>> {
        // A directly addressable source can participate as the active dialer.
        if path.local == path.mapped {
            if let Some(t) = trace { t.profile(None, 0, "public_endpoint"); }
            return Ok(None);
        }
        let began = time::Instant::now();
        let mut deadline = began + WARMUP_WAIT;
        if stun_servers.len() >= 2 {
            // Basic and optional observations share the first half of the existing budget.
            let check_deadline = began + WARMUP_WAIT / 2;
            let check = self.observe_dual_ip(path.observer, stun_servers, check_deadline, true, None);
            let observation = tokio::select! {
                _ = stop.cancelled() => return Ok(None),
                _ = self.retired.cancelled() => return Ok(None),
                result = check => result,
            };
            match observation {
                Ok(Some(result)) => {
                    let current = result.confirms_egress(self.key.interface, self.key.local, self.key.public);
                    let changed = current && result.recommend_ipv6;
                    let peer_pools = result.classified_pool()
                        .filter(|_| current && peer == Some(result.alternate()));
                    if let Some(trace) = trace { trace.dual_ip(result); }
                    if changed {
                        // The observation invalidates reuse of A's public address as
                        // a universal prediction. The registered peer path is still tried.
                        if let Some(trace) = trace { trace.block_prediction("observer_public_ip_changed", 2); }
                        return Ok(None);
                    }
                    if let Some((classification, samples)) = peer_pools {
                        if let Some(trace) = trace { trace.block_prediction(classification, samples); }
                        return Ok(None);
                    }
                }
                Ok(None) => if let Some(trace) = trace { trace.stage("dual_ip_observer_unavailable"); },
                Err(_) => if let Some(trace) = trace { trace.stage("dual_ip_check_timeout"); },
            }
        }
        let Ok(mut profile) = time::timeout_at(deadline, self.profile.lock()).await else {
            if let Some(t) = trace { t.profile(None, 0, "profile_lock_timeout"); }
            return Ok(None);
        };
        let mut source = if profile.is_none() { "warmup" } else { "cached" };
        if profile.as_ref().is_some_and(|p| p.stale.load(std::sync::atomic::Ordering::Acquire)) {
            deadline = began + RESAMPLE_WAIT;
            if time::Instant::now() >= deadline {
                if let (Some(t), Some(p)) = (trace, profile.as_ref()) {
                    t.profile(Some(p), p.samples, "resample_pending_live_anchors");
                }
                return Ok(profile.clone());
            }
            match warmup(path, deadline, stop, trace).await {
                Ok(Some(fresh)) => {
                    self.raw_pool_samples.lock().unwrap().clear();
                    *profile = Some(fresh);
                    source = "resampled";
                }
                Err(error) if error.is::<ExitChanged>() => return Err(error),
                _ if stop.is_cancelled() => return Ok(None),
                _ => source = "resample_pending_live_anchors",
            }
        }
        if profile.is_none() {
            *profile = warmup(path, deadline, stop, trace).await?;
        }
        if let (Some(trace), Some(current)) = (trace, profile.as_ref()) {
            if matches!(current.regime, NatRegime::Random) && !current.rechecked_random {
                let samples = current.samples;
                let check = async {
                    time::sleep(DUAL_DRIFT_INTERVAL).await;
                    warmup(path, deadline, stop, None).await
                };
                let repeated = tokio::select! {
                    _ = stop.cancelled() => return Ok(None),
                    result = time::timeout_at(deadline, check) => result.unwrap_or(Ok(None)),
                };
                match repeated {
                    Ok(Some(mut observed)) => {
                        if matches!(observed.regime, NatRegime::Random) {
                            observed.rechecked_random = true;
                            observed.samples += samples;
                        }
                        *profile = Some(observed);
                        source = "warmup";
                    }
                    Err(error) if error.is::<ExitChanged>() => return Err(error),
                    _ => {}
                }
            }
            if let Some(value) = profile.as_ref() {
                trace.profile(Some(value), value.samples, if value.rechecked_random { "rechecked_random" } else { source });
            }
        }
        Ok(profile.clone())
    }
}

#[derive(Debug)]
struct ExitChanged;

impl std::fmt::Display for ExitChanged {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TCP STUN 公网出口已改变")
    }
}

impl std::error::Error for ExitChanged {}

/// The bind, active open or handover of a single native candidate failed.
/// Room control and ticket/authentication errors do not carry this marker.
#[derive(Debug)]
pub(super) struct NativeAttemptSocket;

impl std::fmt::Display for NativeAttemptSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("原生 TCP 候选套接字失败")
    }
}

async fn start_burst(
    path: ObservedPath,
    peer: SocketAddrV4,
    options: BurstOptions,
    initial_ttl: Option<u8>,
    watch: Option<(std::path::PathBuf, Trace, usize)>,
    stop: &CancellationToken,
) -> Result<(Burst, Option<wire::Watch>)> {
    let stop = stop.clone();
    let burst = tokio::task::spawn_blocking(move || {
        ensure!(!stop.is_cancelled(), "TCP 预测已取消");
        let warmup = watch.is_none();
        let prepared = PreparedBurst::bind(options).map_err(|error| {
            if let Some((_, trace, _)) = &watch {
                trace.stage("adjacent_ports_unavailable");
                anyhow::Error::new(error).context(NativeAttemptSocket)
            } else {
                error.into()
            }
        })?;
        prepared.bind_interface(discovery::source_interface((*path.local.ip()).into())?)?;
        ensure!(!stop.is_cancelled(), "TCP 预测已取消");
        let watch = watch.and_then(|(components, trace, attempt)| {
            trace.local_ports(attempt, prepared.local_ports());
            let source = SocketAddrV4::new(*path.local.ip(), prepared.local_ports().1);
            let watch = wire::Watch::open(
                &components, source, *peer.ip(), wire::PeerPorts::Burst(peer.port()), &trace, attempt,
            );
            trace.socket(attempt, source.into(), peer.into(), "connect", None);
            watch
        });
        let burst = prepared.connect_initial_ttl([path.observer, peer, path.observer], initial_ttl);
        if warmup {
            // The middle open also goes to the observer during warmup.
            // Its tuple must be reusable if it becomes a formal anchor.
            burst.middle.socket.set_linger(Some(Duration::ZERO))?;
        }
        Ok::<_, anyhow::Error>((burst, watch))
    })
    .await??;
    tracing::debug!(elapsed = ?burst.0.connect_elapsed, "TCP 预测三连发");
    Ok(burst)
}

async fn reflect(
    attempt: ConnectAttempt,
    stop: &CancellationToken,
) -> Result<SocketAddr> {
    let began = time::Instant::now();
    let budget = discovery::TCP_OBSERVER_ATTEMPT;
    time::timeout(budget, async {
        let socket = attempt.into_socket()?;
        // Reusing the port against the same STUN listener can fail on Windows
        // while an earlier anchor's gracefully closed tuple is in TIME_WAIT.
        socket.set_linger(Some(Duration::ZERO))?;
        let mut stream = handover(socket, budget, stop).await?;
        let reply = discovery::stun_tcp(&mut stream).await;
        time::sleep_until(began + ANCHOR_GRACE).await;
        reply
    })
    .await?
}

async fn observe_anchors(
    anchors: AnchorSockets,
    ports: (u16, u16, u16),
    expected: Ipv4Addr,
    stop: &CancellationToken,
) -> Result<MappingObservation> {
    observe_anchor_pair(anchors.first, anchors.last, ports, expected, stop, |_, _| {}).await
}

async fn observe_anchor_pair(
    first: ConnectAttempt,
    last: ConnectAttempt,
    ports: (u16, u16, u16),
    expected: Ipv4Addr,
    stop: &CancellationToken,
    report: impl Fn(u16, &Result<SocketAddr>),
) -> Result<MappingObservation> {
    let (head, tail) = tokio::join!(reflect(first, stop), reflect(last, stop));
    report(ports.0, &head);
    report(ports.2, &tail);
    let p1 = head.context(MissingFirstAnchor)?;
    let p2 = tail.ok();
    if p1.ip() != expected || p2.is_some_and(|address| address.ip() != expected) {
        return Err(ExitChanged.into());
    }
    let (l1, l_mid, l2) = ports;
    Ok(MappingObservation {
        l1,
        l_mid,
        l2,
        p1: p1.port(),
        p2: p2.map(|address| address.port()),
    })
}

#[derive(Debug)]
struct MissingFirstAnchor;

impl std::fmt::Display for MissingFirstAnchor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TCP STUN 首锚点未收到有效回复")
    }
}

impl std::error::Error for MissingFirstAnchor {}

fn fit_local_pools(samples: &[(u16, u16)]) -> Option<(LocalPortPools, NatPortEstimator)> {
    let pools = LocalPortPools::infer(samples)?;
    let mut previous = [None; 2];
    let mut estimator = NatPortEstimator::default();
    for &(local, mapped) in samples {
        if let Some((l1, p1)) = previous[pools.group(local)].replace((local, mapped))
            && l1 != local
        {
            estimator.observe(MappingObservation { l1, l_mid: l1, l2: local, p1, p2: Some(mapped) });
        }
    }
    matches!(estimator.regime(), Some(NatRegime::Sequential { .. } | NatRegime::Strided { .. }))
        .then_some((pools, estimator))
}

async fn warmup(
    path: ObservedPath,
    deadline: time::Instant,
    stop: &CancellationToken,
    trace: Option<&Trace>,
) -> Result<Option<Estimate>> {
    let mut samples = 0;
    let mut estimator = NatPortEstimator::default();
    let mut pairs = 0;
    let mut preserves_ports = true;
    let mut mappings = Vec::with_capacity(3 * MAX_WARMUP_ROUNDS);
    mappings.push((path.local.port(), path.mapped.port()));
    let mut confirming_pools = false;
    let mut fitted_pools = None;
    for index in 0..MAX_WARMUP_ROUNDS {
        let sample = async {
            let options = BurstOptions {
                local_ip: *path.local.ip(), prefer_wide_delta_l: !confirming_pools && index % 3 != 2,
                excluded_ports: [Some(path.local.port()), None], ..Default::default()
            };
            let (burst, _) = start_burst(path, path.observer, options, None, None, stop).await?;
            let anchors = observe_anchors(burst.anchors, burst.local_ports, *path.mapped.ip(), stop);
            if confirming_pools {
                let (observation, middle) = tokio::join!(anchors, reflect(burst.middle, stop));
                Ok::<_, anyhow::Error>((observation, middle.ok()))
            } else {
                Ok((anchors.await, None))
            }
        };
        let Ok(sample) = time::timeout_at(deadline, sample).await else { break };
        let (anchors, middle) = sample?;
        if middle.is_some_and(|value| value.ip() != *path.mapped.ip()) {
            return Err(ExitChanged.into());
        }
        match anchors {
            Ok(observation) => {
                samples += 1;
                preserves_ports &= observation.p1 == observation.l1
                    && observation.p2.is_none_or(|port| port == observation.l2);
                pairs += usize::from(observation.p2.is_some());
                estimator.observe(observation);
                mappings.push((observation.l1, observation.p1));
                if let Some(value) = middle { mappings.push((observation.l_mid, value.port())); }
                if let Some(p2) = observation.p2 { mappings.push((observation.l2, p2)); }
            }
            Err(error) if error.is::<ExitChanged>() => return Err(error),
            Err(_) => continue,
        }
        if pairs >= STABLE_WARMUP_PAIRS {
            if confirming_pools {
                fitted_pools = fit_local_pools(&mappings);
                if fitted_pools.is_some() { break; }
            } else if LocalPortPools::needs_confirmation(&mappings) {
                confirming_pools = true;
            } else if estimator.regime().is_some() {
                break;
            }
        }
    }
    tracing::debug!(complete_pairs = pairs, "TCP STUN 热身结束");
    let (pools, estimator) = fitted_pools.map_or((None, estimator), |(pools, fitted)| (Some(pools), fitted));
    let profile = estimator.regime().cloned().map(|regime| Estimate {
        stale: Default::default(),
        samples,
        preserves_ports: pairs >= 2 && preserves_ports,
        domain: estimator.domain(),
        alternate_domain: estimator.alternate_domain(),
        regime,
        pools,
        rechecked_random: false,
    });
    if let Some(t) = trace { t.profile(profile.as_ref(), samples, "warmup"); }
    Ok(profile)
}

#[derive(Default)]
struct PortForecast {
    ports: Vec<u16>,
    leases: Vec<TcpObservation>,
    drift: Option<[i32; 2]>,
}

async fn forecast_ports(path: ObservedPath, stop: &CancellationToken) -> Option<PortForecast> {
    let route = Egress::read(path).await.ok()?;
    let source = SocketAddrV4::new(*path.local.ip(), 0);
    let observe = || async {
        let lease = tokio::select! {
            _ = stop.cancelled() => return None,
            sample = discovery::observe_tcp_from(source.into(), path.observer.into()) => sample.ok()?,
        };
        (lease.mapped.ip() == IpAddr::V4(*path.mapped.ip()) && lease.local.port() != lease.mapped.port())
            .then_some(lease)
    };
    let mut leases = vec![observe().await?, observe().await?];
    tokio::select! {
        _ = stop.cancelled() => return None,
        _ = time::sleep(DUAL_DRIFT_INTERVAL) => {},
    }
    leases.push(observe().await?);

    let mapped_port = |lease: &TcpObservation| i32::from(lease.mapped.port());
    let step = mapped_port(&leases[1]) - mapped_port(&leases[0]);
    let delayed = mapped_port(&leases[2]) - mapped_port(&leases[1]);
    let drift = if DualForecast::has_drift([step, delayed]) {
        Some([step, delayed])
    } else {
        if !(1..=16).contains(&step.abs()) || delayed != step {
            return None;
        }
        // Background allocations can enlarge both gaps by the same amount.
        let confirmation = observe().await?;
        let trailing = mapped_port(&confirmation) - mapped_port(&leases[2]);
        let drift = [[step, trailing], [trailing, step]]
            .into_iter()
            .find(|&gaps| DualForecast::has_drift(gaps));
        if trailing != step && drift.is_none() {
            return None;
        }
        leases.push(confirmation);
        drift
    };
    if Egress::read(path).await.ok()? != route {
        return None;
    }
    if drift.is_some() {
        return Some(PortForecast { drift, ..Default::default() });
    }
    let latest = mapped_port(leases.last()?);
    let ports: Vec<_> = (1..=3).map(|offset| u16::try_from(latest + step * offset).ok().filter(|&port| port >= 1024))
        .collect::<Option<_>>()?;
    Some(PortForecast { ports, leases, drift: None })
}

#[derive(Clone, Copy)]
enum Signal<'a> {
    Member { profile: &'a Profile, peer: &'a Member, boot: Uuid, supports_dual: bool },
    Room { state: &'a serde_json::Value, slot: u8, supports_dual: bool },
}

impl Signal<'_> {
    fn native_role_wait(self) -> Duration {
        let Self::Room { state, .. } = self else { return PLAN_WAIT };
        let Some(remaining) = state["PredictionWindowMilliseconds"].as_u64().map(Duration::from_millis)
            .filter(|remaining| *remaining <= crate::assistance::TCP_PREDICTION_TTL) else { return PLAN_WAIT };
        // A late role response still needs time for a native connection attempt.
        let reserve = ATTEMPT_WINDOW.min(remaining / 2);
        (PLAN_WAIT + ROOM_SIGNAL_GRACE).min(remaining - reserve)
    }

    fn native_wait(self, base: Duration, dual: bool) -> Duration {
        if matches!(self, Self::Room { .. }) && !dual {
            // A role response can reach the dialer after the sender has opened its socket.
            base + ROOM_SIGNAL_GRACE
        } else {
            base
        }
    }
}

struct Feedback {
    senders: Option<Vec<u8>>,
    offer: Option<PredictionOffer>,
    dual: bool,
    forecast: Option<DualForecast>,
    forecast_barrier: Option<crate::assistance::ForecastBarrierReply>,
    peer_mapping: Option<NatMappingKind>,
    peer_port_hint: Option<PortHint>,
    round_trip: Duration,
}

struct SenderPlan {
    senders: Vec<u8>,
    local_slot: u8,
    can_burst: bool,
    role_hint: Option<PredictionRole>,
    dual: bool,
}

enum DualAttempt {
    Normal,
    Deferred,
    Dial { _leases: Vec<TcpObservation> },
    Burst(SocketAddrV4),
}

pub(super) fn member_link_verified(running: &Running, endpoint: Option<SocketAddr>) -> bool {
    member_link_verified_since(running, endpoint, None)
}

pub(super) fn member_link_verified_since(
    running: &Running, endpoint: Option<SocketAddr>, after: Option<std::time::Instant>,
) -> bool {
    running.peer.lock().unwrap().as_ref().is_some_and(|peer| {
        peer.link.connected() && peer.routes.values().any(|route| {
            route.verified && !route.cancel.is_cancelled() && endpoint.is_none_or(|value| route.endpoint == value)
                && after.is_none_or(|start| route.opened >= start)
        })
    })
}

fn authenticated_outer_path(running: &Running) -> Option<OuterPath> {
    let guard = running.peer.lock().unwrap();
    let peer = guard.as_ref()?;
    let usable = |route: &&Route| route.verified && !route.cancel.is_cancelled();
    peer.chosen.as_ref().and_then(|id| peer.routes.get(id)).filter(usable)
        .or_else(|| peer.routes.values().find(usable)).and_then(|route| route.outer_path)
}

pub(super) async fn wait_for_member_link(running: &Running, deadline: time::Instant, endpoint: Option<SocketAddr>) -> bool {
    wait_for_member_link_since(running, deadline, endpoint, None).await
}

pub(super) async fn wait_for_member_link_since(
    running: &Running, deadline: time::Instant, endpoint: Option<SocketAddr>, after: Option<std::time::Instant>,
) -> bool {
    loop {
        if member_link_verified_since(running, endpoint, after) { return true; }
        let now = time::Instant::now();
        if now >= deadline { return false; }
        tokio::select! {
            _ = running.cancel.cancelled() => return false,
            _ = time::sleep_until((now + Duration::from_millis(35)).min(deadline)) => {}
        }
    }
}

#[derive(Clone)]
struct Session<'a> {
    trace: Trace,
    components: &'a std::path::Path,
    client: &'a Client,
    signal: Signal<'a>,
    round: Uuid,
    plan_hash: Option<String>,
    mapping_kind: Option<NatMappingKind>,
    local_port_hint: Option<PortHint>,
    local_port_range: Option<crate::model::LocalPortRange>,
    collision_opening: bool,
    prewarm_after: Option<std::time::Instant>,
    path: ObservedPath,
    observation: &'a tokio::sync::Mutex<Option<TcpObservation>>,
    target: SocketAddrV4,
    stop: &'a CancellationToken,
}

impl Session<'_> {
    fn verified(&self, running: &Running, endpoint: Option<SocketAddr>) -> bool {
        member_link_verified_since(running, endpoint, self.prewarm_after)
    }

    async fn wait_verified(&self, running: &Running, deadline: time::Instant, endpoint: Option<SocketAddr>) -> bool {
        wait_for_member_link_since(running, deadline, endpoint, self.prewarm_after).await
    }
    fn enable_dual(mut self, estimate: Option<&Estimate>) -> Self {
        let eligible = self.plan_hash.is_some() && estimate.is_some_and(Estimate::supports_dual);
        match &mut self.signal {
            Signal::Room { supports_dual, .. } => *supports_dual = eligible,
            Signal::Member { supports_dual, .. } => *supports_dual &= eligible,
        }
        self
    }

    async fn signal(
        &self,
        can_burst: bool,
        role_hint: Option<PredictionRole>,
        offer: Option<PredictionOffer>,
        peer_attempt: Option<usize>,
    ) -> Result<Feedback> {
        self.signal_update(can_burst, role_hint, offer, peer_attempt, None, None).await
    }

    async fn signal_update(
        &self, can_burst: bool, role_hint: Option<PredictionRole>, offer: Option<PredictionOffer>,
        peer_attempt: Option<usize>, forecast: Option<DualForecast>, forecast_attempt: Option<usize>,
    ) -> Result<Feedback> {
        let supports_dual = can_burst && matches!(self.signal,
            Signal::Room { supports_dual: true, .. } | Signal::Member { supports_dual: true, .. });
        let update = PredictionUpdate { round: self.round, can_burst, offer, role_hint, plan_hash: self.plan_hash.clone(),
            dual: supports_dual.then_some(DualPrediction { forecast }), mapping_kind: self.mapping_kind.map(NatMappingKind::coarse),
            collision_port_hint: self.local_port_hint.clone() };
        match &self.signal {
            Signal::Member { profile, peer, boot, .. } => {
                let reply = self.client.prediction(profile, *boot, self.path.mapped.into(), update).await?;
                let offer = if let Some(attempt) = peer_attempt {
                    reply.peer_offer(&profile.pair.network, peer, self.target.into(), &profile.pair.mode, attempt)?
                        .cloned()
                } else {
                    None
                };
                let forecast = if let Some(attempt) = peer_attempt {
                    reply.peer_forecast(&profile.pair.network, peer, self.target.into(), &profile.pair.mode, attempt)?.cloned()
                } else { None };
                let dual = supports_dual && reply.supports_dual();
                Ok(Feedback { senders: reply.senders, offer, dual, forecast, forecast_barrier: None,
                    peer_mapping: reply.peer_mapping, peer_port_hint: None, round_trip: Duration::ZERO })
            }
            Signal::Room { state, slot, .. } => {
                let room = state["Room"].as_str().context("配对房间编号缺失")?;
                let mut message = update.room_message(state);
                if let Some(attempt) = forecast_attempt {
                    message["ForecastAttempt"] = serde_json::json!(attempt);
                }
                let request = || async {
                    let sent = time::Instant::now();
                    let response = self.client.room(room, &message).await?;
                    Ok((response, sent.elapsed()))
                };
                let (response, round_trip) = if raw_pair_roles(state) {
                    retry_pair_step("同步原始承载首配轮次", transient_signal, |_| request()).await?
                } else if state["Mode"].as_str().is_some_and(stream_mode) {
                    retry_pair_step("同步 TCP 首配轮次", transient_signal, |_| request()).await?
                } else {
                    request().await?
                };
                let reply = RoomPredictionReply::read(state, &response, self.round, *slot)?;
                let mut offer = peer_attempt.and_then(|attempt| reply.offers.get(attempt)?.clone());
                let hint = reply.peer_port_hint.filter(|hint| hint.valid_for(*self.target.ip()));
                if self.mapping_kind.is_some_and(|kind| kind.coarse() == NatMappingKind::EdmSameIp)
                    && let (Some(hint), Some(offer)) = (&hint, &mut offer)
                {
                    hint.rank_prediction(&mut offer.ports);
                }
                let forecast = peer_attempt.and_then(|attempt| reply.forecasts.as_ref()?.get(attempt)?.clone());
                Ok(Feedback { senders: reply.senders, offer, dual: supports_dual && reply.forecasts.is_some(),
                    forecast, forecast_barrier: reply.forecast_barrier, peer_mapping: reply.peer_mapping, peer_port_hint: hint, round_trip })
            }
        }
    }

    async fn poll<T>(
        &self,
        can_burst: bool,
        role_hint: Option<PredictionRole>,
        wait: Duration,
        peer_attempt: Option<usize>,
        read: impl Fn(Feedback) -> Option<T>,
    ) -> Result<Option<T>> {
        let interval = match self.signal {
            Signal::Room { state, .. } if peer_attempt.is_none() && (raw_pair_roles(state)
                || state["Mode"].as_str().is_some_and(stream_mode)) => ROOM_ROLE_POLL,
            _ => SIGNAL_POLL,
        };
        let responses = async {
            loop {
                if let Some(value) = read(self.signal(can_burst, role_hint, None, peer_attempt).await?) {
                    return Ok(Some(value));
                }
                time::sleep(interval).await;
            }
        };
        time::timeout(wait, responses).await.unwrap_or(Ok(None))
    }

    async fn plan(&self, estimate: Option<&Estimate>, wait: Duration) -> Result<Option<SenderPlan>> {
        Ok(self.plan_with_mapping(estimate, wait).await?.map(|(plan, _, _)| plan))
    }

    async fn plan_with_mapping(
        &self, estimate: Option<&Estimate>, wait: Duration,
    ) -> Result<Option<(SenderPlan, Option<NatMappingKind>, Option<PortHint>)>> {
        let raw_pair = matches!(self.signal, Signal::Room { state, .. } if raw_pair_roles(state));
        let estimate = estimate.filter(|e| !raw_pair || e.raw_pair_sender(self.path));
        let can_burst = estimate.is_some_and(|e| e.budget().is_some());
        let role_hint = estimate.and_then(Estimate::role_hint);
        self.trace.stage(if can_burst { "offer_sender_role" } else { "offer_dial_only" });
        let interval = match self.signal {
            Signal::Room { state, .. } if raw_pair_roles(state) || state["Mode"].as_str().is_some_and(stream_mode) => ROOM_ROLE_POLL,
            _ => SIGNAL_POLL,
        };
        let responses = async {
            loop {
                let reply = self.signal(can_burst, role_hint, None, None).await?;
                if let Some(senders) = reply.senders {
                    return Ok::<_, anyhow::Error>(Some((senders, reply.dual, reply.peer_mapping, reply.peer_port_hint)));
                }
                time::sleep(interval).await;
            }
        };
        let Some((senders, dual, peer_mapping, peer_port_hint)) = time::timeout(wait, responses).await.unwrap_or(Ok(None))?
        else {
            self.trace.close("plan_timeout");
            if raw_pair { return Err(crate::assistance::RawRoundExpired.into()); }
            return Ok(None);
        };
        let (local_slot, peer_slot) = match self.signal {
            Signal::Member { profile, peer, .. } => (profile.member.slot, peer.slot),
            Signal::Room { slot, .. } => (slot, 1 - slot),
        };
        ensure!(
            senders.len() <= 2
                && senders
                    .iter()
                    .all(|slot| *slot == local_slot || *slot == peer_slot),
            "TCP 预测调度无效"
        );
        ensure!(!can_burst || !senders.is_empty(), "协调器遗漏了可用预测发送端");
        ensure!(can_burst || !senders.contains(&local_slot), "协调器分配了本端无法执行的发送角色");
        self.trace.stage("plan_confirmed");
        if senders.is_empty() {
            if estimate.is_some_and(|estimate| matches!(estimate.regime, NatRegime::Random | NatRegime::BoundedRandom { .. })) {
                self.trace.ipv4_guidance();
            }
            self.trace.close("neither_can_burst");
        }
        Ok(Some((SenderPlan { senders, local_slot, can_burst, role_hint, dual }, peer_mapping, peer_port_hint)))
    }

    fn synchronized_forecast(&self, plan: &SenderPlan) -> bool {
        plan.dual && matches!(self.signal, Signal::Room { state, .. }
            if state[crate::assistance::FORECAST_CAPABILITY] == 1)
    }

    async fn prepare_room_forecast(&self, plan: &SenderPlan, sender: bool, attempt: usize) -> Result<DualAttempt> {
        use crate::assistance::ForecastDecision;
        let operation = async {
            let mut sample = None;
            let mut report = None;
            loop {
                let reply = self.signal_update(plan.can_burst, plan.role_hint, None, Some(attempt),
                    report.take(), Some(attempt)).await?;
                let barrier = reply.forecast_barrier.context("协调器未返回预报同步状态")?;
                ensure!(usize::from(barrier.attempt) == attempt, "预报同步方向不符");
                if matches!(barrier.decision, ForecastDecision::Predict | ForecastDecision::Ordinary) {
                    time::sleep(barrier.start_delay(reply.round_trip)).await;
                }
                match barrier.decision {
                    ForecastDecision::AwaitRoles => {}
                    ForecastDecision::Sample if !sender && sample.is_none() => {
                        let remaining = Duration::from_millis(barrier.remaining_milliseconds);
                        let limit = (DUAL_FORECAST_WAIT / 2).min(remaining);
                        let observed = time::timeout(limit, forecast_ports(self.path, self.stop))
                            .await.ok().flatten().unwrap_or_default();
                        report = Some(DualForecast { attempt: attempt as u8,
                            ports: observed.ports.clone(), drift: observed.drift });
                        sample = Some(observed);
                        continue;
                    }
                    ForecastDecision::Sample => {}
                    ForecastDecision::Predict if sender => {
                        let port = reply.forecast.and_then(|forecast| forecast.ports.first().copied())
                            .context("同步预报未提供候选端口")?;
                        self.trace.stage("dual_forecast_used");
                        return Ok(DualAttempt::Burst(SocketAddrV4::new(*self.target.ip(), port)));
                    }
                    ForecastDecision::Predict => {
                        let observed = sample.context("本端尚未提交同步预报")?;
                        self.trace.stage("dual_forecast_sent");
                        return Ok(DualAttempt::Dial { _leases: observed.leases });
                    }
                    ForecastDecision::Ordinary => {
                        self.trace.stage("dual_forecast_declined");
                        return Ok(DualAttempt::Normal);
                    }
                    ForecastDecision::Drift(gaps) => {
                        self.trace.dual_drift(attempt, gaps);
                        return Ok(DualAttempt::Deferred);
                    }
                    ForecastDecision::End => {
                        self.trace.stage("forecast_budget_exhausted");
                        return Err(crate::assistance::RawRoundExpired.into());
                    }
                }
                time::sleep(SIGNAL_POLL).await;
            }
        };
        tokio::select! {
            _ = self.stop.cancelled() => anyhow::bail!("同步预报已取消"),
            result = time::timeout(crate::assistance::TCP_PREDICTION_TTL, operation) =>
                result.unwrap_or_else(|_| Err(crate::assistance::RawRoundExpired.into())),
        }
    }

    async fn prepare_dual(&self, plan: &SenderPlan, sender: bool, attempt: usize) -> Result<DualAttempt> {
        if !plan.dual {
            return Ok(DualAttempt::Normal);
        }
        if self.synchronized_forecast(plan) {
            return self.prepare_room_forecast(plan, sender, attempt).await;
        }
        if sender {
            let forecast = self.poll(plan.can_burst, plan.role_hint, DUAL_FORECAST_WAIT, Some(attempt), |reply| reply.forecast)
                .await?.context("等待对端双端预测预报超时")?;
            if let Some(drift) = forecast.drift {
                self.trace.dual_drift(attempt, drift);
                return Ok(DualAttempt::Deferred);
            }
            let Some(port) = forecast.ports.first().copied() else {
                self.trace.stage("dual_forecast_declined");
                return Ok(DualAttempt::Normal);
            };
            self.trace.stage("dual_forecast_used");
            return Ok(DualAttempt::Burst(SocketAddrV4::new(*self.target.ip(), port)));
        }
        let PortForecast { ports, leases, drift } = time::timeout(DUAL_FORECAST_WAIT / 2, forecast_ports(self.path, self.stop))
            .await.ok().flatten().unwrap_or_default();
        let enabled = !ports.is_empty();
        self.signal_update(plan.can_burst, plan.role_hint, None, None,
                           Some(DualForecast { attempt: attempt as u8, ports, drift }), None).await?;
        if let Some(drift) = drift {
            self.trace.dual_drift(attempt, drift);
            Ok(DualAttempt::Deferred)
        } else if enabled {
            self.trace.stage("dual_forecast_sent");
            Ok(DualAttempt::Dial { _leases: leases })
        } else {
            self.trace.stage("dual_forecast_declined");
            Ok(DualAttempt::Normal)
        }
    }

    async fn run(&self, estimate: Option<Estimate>) -> Result<Option<TcpStream>> {
        let Some(plan) = self.plan(estimate.as_ref(), self.signal.native_role_wait()).await? else { return Ok(None); };
        self.run_native_plan(estimate, &plan).await
    }

    async fn run_native_plan(&self, estimate: Option<Estimate>, plan: &SenderPlan) -> Result<Option<TcpStream>> {
        if plan.senders.is_empty() && self.trace.random_rechecked() && matches!(self.signal, Signal::Room { .. }) {
            // Native first contact already tried the coordinated registered endpoints before prediction.
            self.trace.stage("ipv4_no_reliable_model");
            anyhow::bail!("重复观测的 IPv4 端口映射没有可用预测候选。可启用双方公网 IPv6 或在一端配置端口转发");
        }
        let mut last_error = None;
        let mut previous_middle = None;
        let attempts = plan.senders.len();
        let mut deferred = 0;
        let open_wait = self.signal.native_wait(OPEN_WAIT, plan.dual);
        let attempt_window = self.signal.native_wait(ATTEMPT_WINDOW, plan.dual);
        for (attempt, &sender) in plan.senders.iter().enumerate() {
            let sending = sender == plan.local_slot;
            self.trace.attempt(attempt, if sending { "burst" } else { "dial" });
            let synchronized = if self.synchronized_forecast(plan) {
                Some(self.prepare_dual(plan, sending, attempt).await?)
            } else { None };
            let next = time::Instant::now() + attempt_window;
            let operation = async {
                let dual = match synchronized {
                    Some(result) => result,
                    None => self.prepare_dual(plan, sending, attempt).await?,
                };
                if matches!(&dual, DualAttempt::Deferred) {
                    deferred += 1;
                    return Ok(None);
                }
                if sending {
                    let estimate = estimate.as_ref().context("TCP 预测没有本机画像")?;
                    if let DualAttempt::Burst(target) = dual {
                        let scoped = Self { target, ..self.clone() };
                        scoped.burst(estimate, attempt as u8, &mut previous_middle, true, open_wait).await
                    } else {
                        self.burst(estimate, attempt as u8, &mut previous_middle, false, open_wait).await
                    }
                } else {
                    let aligned = matches!(&dual, DualAttempt::Dial { .. });
                    self.dial(plan, attempt, aligned).await
                }
            };
            let result = if plan.dual {
                time::timeout_at(next, operation).await.unwrap_or_else(|_| Err(anyhow::anyhow!("双端预测尝试超时")))
            } else {
                operation.await
            };
            match result {
                Ok(Some(stream)) => return Ok(Some(stream)),
                Ok(None) => {}
                Err(error) if error.is::<ExitChanged>() || error.is::<StunLeaseLost>() => {
                    return Err(error);
                }
                Err(error) => {
                    self.trace.error(&error);
                    self.trace.close("attempt_failed");
                    if last_error.is_none() || error.chain().any(|e| e.downcast_ref::<std::io::Error>().is_some_and(|e| e.raw_os_error().is_some())) {
                        last_error = Some(error);
                    }
                }
            }
            if attempt + 1 < attempts && !self.trace.dual_attempt_deferred(attempt) {
                time::sleep_until(next).await;
            }
        }
        if deferred != 0 && deferred == attempts {
            self.trace.stop_dual_prediction();
            if matches!(self.signal, Signal::Room { .. }) {
                anyhow::bail!("双端 IPv4 出口端口分配漂移，已停止本轮候选探测。可启用双方公网 IPv6 或在一端配置端口转发");
            }
        }
        if let Some(error) = last_error { return Err(error); }
        Ok(None)
    }

    async fn run_raw(&self, MemberPath { engine, running, network: n, entry }: MemberPath<'_>, estimate: Option<&Estimate>, isolated: Option<&crate::raw::MemberReceiver>,
        hint: Option<&PortHint>,
    ) -> Result<bool> {
        let mode = n.settings.mode()?;
        let plan = tokio::select! {
            _ = self.stop.cancelled() => return Ok(false),
            plan = self.plan(estimate, PLAN_WAIT) => plan?,
        };
        let Some(plan) = plan else { return Ok(false); };
        let (can_burst, role_hint) = (plan.can_burst, plan.role_hint);
        let timing = RawMemberTiming::for_mode(mode);
        if plan.senders.is_empty() {
            return self.dial_registered_peer(engine, running, n, timing.round, isolated).await;
        }
        let mut result = Ok(false);
        let attempts = plan.senders.len();
        let mut deferred = 0;
        for (attempt, &sender) in plan.senders.iter().enumerate() {
            let next = time::Instant::now() + timing.round;
            let sending = sender == plan.local_slot;
            self.trace.attempt(attempt, if sending { "burst" } else { "dial" });
            let _mimic_events = isolated.filter(|_| mode == "mimic").map(|receiver| raw_member::AttemptLog::new(
                &receiver.control, self.target.into(), &self.trace, attempt,
            ));
            let mut target = self.target;
            let operation = async {
                let dual = self.prepare_dual(&plan, sending, attempt).await?;
                if matches!(&dual, DualAttempt::Deferred) {
                    deferred += 1;
                    return Ok(false);
                }
                let aligned = !matches!(&dual, DualAttempt::Normal);
                if let DualAttempt::Burst(anticipated) = &dual { target = *anticipated; }
                if sending {
                // A failed helper receipt can require a new same-source lease.
                let mut recovery = if isolated.is_none() && let Some(observed) =
                    running.raw_sender_recovery.replacement(self.path, self.target.into()).await? {
                    self.trace.stage("prepare_fresh_sender");
                    let path = ObservedPath::new(observed.local, observed.mapped, observed.observer).context("无有效的恢复发送端映射")?;
                    let receiver = observed.recovery_receiver(engine, mode, target.into()).await?;
                    Some((path, observed, receiver))
                } else { None };
                let (replacement, receiver) = match &mut recovery {
                    Some((path, observed, receiver)) => (Some((*path, observed.tcp_observation())), Some(receiver)),
                    None => (None, None),
                };
                let (path, observation) = replacement.unwrap_or((self.path, self.observation));
                let control = isolated.map(|receiver| &receiver.control)
                    .or_else(|| receiver.as_ref().map(|receiver| &receiver.control)).cloned();
                if isolated.is_some() {
                    self.trace.stage("prepare_fresh_sender");
                }
                let punch = RawPunch { mode, path, peer: target.into(),
                    control: control.as_ref(), dual: aligned, trace: &self.trace, attempt, stop: self.stop };
                StunLease::during(observation, path.addresses(), next,
                    |status| self.trace.stun_lease(status), async { Ok(()) }, |_| async {
                        let sampled = time::timeout(RAW_MEMBER_OFFER_WAIT,
                            punch.candidates(engine, entry, estimate, path.mapped.port())).await;
                        let mut ports = match sampled {
                            Ok(Ok((ports, true))) => ports,
                            Ok(Ok((_, false))) => { self.trace.stage("anchors_incomplete"); Vec::new() },
                            Ok(Err(error)) if error.is::<ExitChanged>() => return Err(error),
                            Ok(Err(error)) if error.is::<MissingSynReceipt>() => {
                                if isolated.is_none() {
                                    running.raw_sender_recovery.missing_receipt(self.target.into());
                                }
                                self.trace.stage("helper_receipt_missing");
                                self.trace.error(&error);
                                Vec::new()
                            }
                            Ok(Err(error)) => { self.trace.stage("anchors_failed"); self.trace.error(&error); Vec::new() },
                            Err(_) => { self.trace.stage("anchor_sample_timeout"); Vec::new() },
                        };
                        if aligned { ports.truncate(1); }
                        let sampled = !ports.is_empty();
                        self.trace.ports(attempt, &ports);
                        let offer = PredictionOffer { attempt: attempt as u8, ports };
                        time::timeout(timing.publish, self.signal(can_burst, role_hint, Some(offer), None)).await??;
                        self.trace.stage("offer_published");
                        if !sampled { return Ok(false); }
                        if let Some(receiver) = receiver {
                            loop {
                                if let Some((bridge, peer)) = receiver.bridges().into_iter().find_map(|bridge|
                                    receiver.peer(bridge).filter(|peer| peer.ip() == IpAddr::V4(*self.target.ip())).map(|peer| (bridge, peer)))
                                {
                                    let pipe = receiver.select(bridge, engine, &running.cancel).await?;
                                    let lifetime = pipe.cancel.clone().drop_guard();
                                    engine.tracker.spawn(engine.clone().serve(pipe, mode.to_owned(), peer, None));
                                    if self.wait_verified(running, next, Some(peer)).await {
                                        lifetime.disarm();
                                        running.raw_sender_recovery.authenticated(self.target.into());
                                        return Ok(true);
                                    }
                                    return Ok(false);
                                }
                                receiver.wait_bridge().await;
                            }
                        }
                        if let Some(receiver) = isolated {
                            receiver.control.punch(target.into(), &running.member_greeting(n.profile.as_ref().unwrap())?).await?;
                            if mode == "mimic" && attempt + 1 == attempts {
                                return Ok(tokio::select! {
                                    result = self.wait_verified(running, next, None) => result,
                                    _ = self.wait_for_mimic_retirement(can_burst, role_hint) => {
                                        self.trace.stage("peer_round_retired");
                                        false
                                    }
                                });
                            }
                        } else if let Ok(Some(dial)) = engine.dial_reserved(&n.id, target.into(), running).await
                        {
                            let authenticated = dial.authenticate_until(running, self.stop, next).await;
                            return Ok(authenticated || self.verified(running, None));
                        }
                        Ok(self.wait_verified(running, next, None).await)
                    }).await
            } else {
                if isolated.is_some() {
                    self.trace.stage("prepare_fresh_dialer");
                }
                self.trace.stage("await_candidates");
                let offer = async {
                    let ports = self.poll(can_burst, role_hint, timing.offer, Some(attempt), |r| r.offer.map(|o| o.ports)).await?;
                    if mode == "mimic" && ports.is_some() { self.trace.stage("offer_received"); }
                    Ok(ports)
                };
                StunLease::during(self.observation, self.path.addresses(), next,
                    |status| self.trace.stun_lease(status), offer, |ports| async {
                        let Some(mut ports) = ports else { self.trace.close("offer_timeout"); return Ok(false); };
                        if ports.is_empty() { self.trace.close("empty_offer"); return Ok(false); }
                        if let Some(hint) = hint { hint.rank_prediction(&mut ports); }
                        if aligned {
                            ports.truncate(1);
                            if attempt > 0 { time::sleep(Duration::from_millis(45)).await; }
                        }
                        self.trace.ports(attempt, &ports);
                        self.trace.stage("candidate_connect");
                        self.dial_raw(engine, running, n, MemberDial { attempt, ports, round_deadline: next, mesh_wait: timing.mesh }, isolated, attempt + 1 == attempts).await
                    }).await
            }};
            let outcome = tokio::select! {
                biased;
                _ = self.stop.cancelled() => Ok(false),
                result = time::timeout_at(next, operation) => result.unwrap_or_else(|_| {
                    self.trace.close("round_deadline");
                    Ok(false)
                }),
            };
            if self.stop.is_cancelled() { return Ok(false); }
            match outcome {
                Ok(true) => return Ok(true),
                Err(error) if error.is::<ExitChanged>() || error.is::<StunLeaseLost>() => return Err(error),
                Err(error) => { self.trace.error(&error); result = Err(error); },
                Ok(false) => {},
            }
            if attempt + 1 < attempts && !self.trace.dual_attempt_deferred(attempt) {
                tokio::select! {
                    _ = self.stop.cancelled() => return Ok(false),
                    linked = self.wait_verified(running, next, None) => if linked { return Ok(true); },
                }
            }
        }
        if deferred != 0 && deferred == attempts { self.trace.stop_dual_prediction(); }
        result
    }

    async fn dial_registered_peer(
        &self,
        engine: &Arc<Engine>,
        running: &Arc<Running>,
        network: &crate::model::Network,
        window: Duration,
        isolated: Option<&crate::raw::MemberReceiver>,
    ) -> Result<bool> {
        let peer = SocketAddr::V4(self.target);
        ensure!(discovery::local_route(peer)? == IpAddr::V4(*self.path.local.ip()),
            "对端与 TCP STUN 使用不同的本机出口");
        self.trace.attempt(0, "dial");
        let deadline = time::Instant::now() + window;
        let attempt = StunLease::during(self.observation, self.path.addresses(), deadline,
            |status| self.trace.stun_lease(status), async { Ok(()) }, |_| async {
                self.trace.stage("dial_registered_endpoint");
                self.trace.socket(0, self.path.local.into(), peer, "registered_endpoint", None);
                if self.verified(running, Some(peer)) { return Ok(true); }
                let profile = network.profile.as_ref().context("原始承载成员身份缺失")?;
                if let Some(receiver) = isolated {
                    let greeting = running.member_greeting(profile)?;
                    receiver.control.punch(peer, &greeting).await?;
                } else if let Some(after) = self.prewarm_after {
                    let goal = running.mobility.lock().unwrap().goal().filter(|goal| goal.began == after);
                    if let Some(goal) = goal {
                        return engine.dial_replacement(running, network.settings.mode()?, peer, goal, self.stop,
                            Some(self.path.local.into())).await;
                    }
                    return Ok(false);
                } else if let Some(dial) = engine.dial_reserved(&network.id, peer, running).await? {
                    return Ok(dial.authenticate_until(running, self.stop, deadline).await);
                }
                Ok(self.wait_verified(running, deadline, Some(peer)).await)
            });
        tokio::select! {
            _ = self.stop.cancelled() => Ok(false),
            result = time::timeout_at(deadline, attempt) => result.unwrap_or(Ok(false)),
        }
    }

    async fn wait_for_mimic_retirement(&self, can_burst: bool, role_hint: Option<PredictionRole>) {
        time::sleep(MIMIC_NO_PROGRESS).await;
        loop {
            if let Err(error) = self.signal(can_burst, role_hint, None, None).await
                && error.chain().any(|cause| {
                    let reason = cause.to_string();
                    reason.ends_with("端口预测轮次无效或过期") || reason.ends_with("端口预测的成员或出口已改变")
                })
            {
                return;
            }
            time::sleep(Duration::from_secs(1)).await;
        }
    }

    async fn dial_raw(&self, engine: &Arc<Engine>, running: &Arc<Running>, network: &crate::model::Network,
        MemberDial { attempt, ports, round_deadline, mesh_wait }: MemberDial,
        isolated: Option<&crate::raw::MemberReceiver>, final_attempt: bool,
    ) -> Result<bool> {
        use futures_util::StreamExt;

        let mode = network.settings.mode()?;
        let last_mimic_candidate = Mutex::new(None);
        let last_mimic_start = &last_mimic_candidate;
        let candidates = ports.into_iter().map(|port| SocketAddrV4::new(*self.target.ip(), port).into());
        let sweep = super::raw_candidate_attempts(futures_util::stream::iter(candidates), |_, target| async move {
            if self.verified(running, Some(target)) { return true; }
            self.trace.socket(attempt, self.path.local.into(), target, "candidate_started", None);
            if mode == "mimic" && isolated.is_some() && final_attempt {
                *last_mimic_start.lock().unwrap() = Some(time::Instant::now());
            }
            let deadline = time::Instant::now() + super::RAW_CANDIDATE_HELPER_WAIT;
            let open = async {
                if let Some(receiver) = isolated {
                    let control = &receiver.control;
                    // A peer's first SYN can establish this tuple before its candidate is scheduled.
                    // In that case still enqueue the member greeting, even if the probe is rejected.
                    if mode == "mimic" {
                        match control.probe(target, Duration::from_millis(750), Some(self.round)).await {
                            Ok(_) => self.trace.socket(attempt, self.path.local.into(), target, "syn_confirmed_by_helper", None),
                            Err(error) => {
                                let io = error.chain().find_map(|cause| cause.downcast_ref::<std::io::Error>());
                                self.trace.socket(attempt, self.path.local.into(), target, "syn_unconfirmed", io);
                            }
                        }
                    }
                    let greeting = running.member_greeting(network.profile.as_ref().unwrap())?;
                    control.punch(target, &greeting).await?;
                    return Ok(None);
                }
                engine.dial_reserved(&network.id, target, running).await
            };
            match time::timeout_at(deadline, open).await {
                Ok(Ok(dial)) => {
                    let started = dial.is_some();
                    if started {
                        self.trace.socket(attempt, self.path.local.into(), target, "bridge_ready", None);
                    }
                    let deadline = (time::Instant::now() + mesh_wait).min(round_deadline);
                    let ready = if let Some(dial) = dial {
                        dial.authenticate_until(running, self.stop, deadline).await
                    } else {
                        self.wait_verified(running, deadline, Some(target)).await
                    };
                    if started {
                        let stage = if ready { "mesh_verified" } else { "mesh_deadline" };
                        self.trace.socket(attempt, self.path.local.into(), target, stage, None);
                    }
                    ready
                }
                Ok(Err(error)) => {
                    let io = error.chain().find_map(|cause| cause.downcast_ref::<std::io::Error>());
                    self.trace.socket(attempt, self.path.local.into(), target, "candidate_failed", io);
                    false
                }
                Err(_) => {
                    self.trace.socket(attempt, self.path.local.into(), target, "deadline", None);
                    false
                }
            }
        });
        tokio::pin!(sweep);
        while let Some(ready) = sweep.next().await {
            if ready { return Ok(true); }
        }
        if mode == "mimic" {
            let started = *last_mimic_candidate.lock().unwrap();
            if let (Some(receiver), Some(last)) = (isolated, started) {
                let check = (last + MIMIC_NO_PROGRESS).min(round_deadline);
                if self.wait_verified(running, check, None).await {
                    return Ok(true);
                }
                if !raw_member::mimic_handshake_progress(&receiver.control, IpAddr::V4(*self.target.ip()), self.trace.started_unix_ms()) {
                    self.trace.stage("mimic_candidates_exhausted");
                    return Ok(false);
                }
            }
            // A launched pipe can still authenticate after its candidate wait.
            return Ok(self.wait_verified(running, round_deadline, None).await);
        }
        Ok(false)
    }

    async fn burst(&self, estimate: &Estimate, attempt: u8, previous_middle: &mut Option<u16>,
                   dual: bool, open_wait: Duration) -> Result<Option<TcpStream>> {
        let n = usize::from(attempt);
        let publish = |ports| async move {
            time::timeout(PUBLISH_WAIT, self.signal(true, estimate.role_hint(), Some(PredictionOffer { attempt, ports }), None)).await??;
            Ok::<_, anyhow::Error>(())
        };
        self.trace.stage("burst");
        let options = BurstOptions {
            local_ip: *self.path.local.ip(), align_pool: estimate.pools,
            excluded_ports: [Some(self.path.local.port()), *previous_middle], ..Default::default()
        };
        let retry_preopen = !cfg!(windows) && attempt > 0 && !dual && !self.target.ip().is_loopback();
        let exit_hint = if retry_preopen {
            hops::estimate(*self.path.local.ip(), *self.path.observer.ip(), self.stop).await
        } else { None };
        let initial_ttl = retry_preopen.then_some(exit_hint.unwrap_or(hops::UNKNOWN_HOPS_TTL));
        let (burst, _watch) = match start_burst(self.path, self.target, options, initial_ttl,
            Some((self.components.to_owned(), self.trace.clone(), n)), self.stop).await {
            Ok(burst) => burst,
            Err(error) => {
                if !self.stop.is_cancelled() {
                    let _ = publish(Vec::new()).await;
                }
                return Err(error);
            }
        };
        if let Some(initial) = burst.initial_middle_ttl { self.trace.preopen(n, exit_hint, initial); }
        self.trace.native_submit(n, &burst.middle);
        let timing = BurstTiming {
            first_us: burst.anchors.first.submitted_us,
            middle_us: burst.middle.submitted_us,
            last_us: burst.anchors.last.submitted_us,
        };
        *previous_middle = Some(burst.local_ports.1);
        let local = SocketAddrV4::new(*self.path.local.ip(), burst.local_ports.1).into();
        let mut handoff = std::pin::pin!(Some(async {
            let result = match burst.middle.into_socket() {
                Ok(socket) => {
                    self.trace.native_wait(n, "waiting", None);
                    let result = handover(socket, open_wait, self.stop).await;
                    self.trace.native_wait(n, if result.is_ok() { "established" } else { "failed" }, result.as_ref().err());
                    result
                }
                Err(error) => Err(error),
            };
            self.trace.socket(n, local, self.target.into(),
                if result.is_ok() { "established" } else { "middle_failed" }, result.as_ref().err());
            result
        }));
        let mut middle = handoff.as_mut().as_pin_mut().expect("middle connection was prepared");
        let anchors = observe_anchors(burst.anchors, burst.local_ports, *self.path.mapped.ip(), self.stop);
        tokio::pin!(anchors);
        let mut connected = None;
        let observation = tokio::select! {
            biased;
            result = &mut middle => match result {
                Err(error) => {
                    self.trace.stage("middle_failed_before_offer");
                    // Empty offers are terminal for this attempt and wake the dialer.
                    let _ = publish(Vec::new()).await;
                    return Err(anyhow::Error::new(error).context(NativeAttemptSocket));
                }
                Ok(stream) => { connected = Some(stream); anchors.await }
            },
            observation = &mut anchors => observation,
        };
        let mut failed_member_anchors = false;
        let mut ports = match observation {
            Ok(o) => {
                self.trace.anchors(n, o);
                if matches!(self.signal, Signal::Member { .. }) && o.p2.is_none() {
                    self.trace.stage("anchors_incomplete");
                    failed_member_anchors = true;
                    Vec::new()
                } else {
                    estimate.burst_candidates(o, timing, dual)
                }
            }
            Err(e) if e.is::<ExitChanged>() => return Err(e),
            Err(e) => {
                self.trace.stage("anchors_failed");
                self.trace.error(&e);
                failed_member_anchors = matches!(self.signal, Signal::Member { .. });
                Vec::new()
            }
        };
        if dual { ports.truncate(1); }
        self.trace.ports(n, &ports);
        if let Some(stream) = connected {
            self.trace.stage(if publish(ports).await.is_ok() { "offer_published" } else { "offer_signal_failed" });
            return Ok(Some(stream));
        }
        // The anchors and socket may have become ready on the same scheduler tick.
        // Poll once more before committing an immutable offer to the coordinator.
        use futures_util::FutureExt;
        if let Some(result) = middle.as_mut().now_or_never() {
            match result {
                Ok(stream) => {
                    self.trace.stage(if publish(ports).await.is_ok() { "offer_published" } else { "offer_signal_failed" });
                    return Ok(Some(stream));
                }
                Err(error) => {
                    self.trace.stage("middle_failed_before_offer");
                    if failed_member_anchors {
                        self.trace.stage("middle_finished_with_failed_anchors");
                    }
                    let _ = publish(Vec::new()).await;
                    return Err(anyhow::Error::new(error).context(NativeAttemptSocket));
                }
            }
        }
        // Once submission begins, its acknowledgement may race a refusal. Never
        // overwrite an in-flight offer, and always prefer the native socket error.
        finish_native_offer(handoff, failed_member_anchors, &self.trace, publish(ports)).await.context(NativeAttemptSocket)
    }

    async fn dial(&self, plan: &SenderPlan, attempt: usize, dual: bool) -> Result<Option<TcpStream>> {
        self.trace.stage("await_candidates");
        let offer_wait = self.signal.native_wait(OFFER_WAIT, plan.dual);
        let ready_by = time::Instant::now() + offer_wait;
        let offer = self.poll(plan.can_burst, plan.role_hint, offer_wait, Some(attempt), |r| r.offer.map(|o| o.ports));
        StunLease::during(
            self.observation,
            self.path.addresses(),
            ready_by,
            |status| self.trace.stun_lease(status),
            offer,
            |ports| self.dial_offer(attempt, ports, dual),
        ).await
    }

    async fn dial_offer(
        &self, attempt: usize, ports: Option<Vec<u16>>, dual: bool,
    ) -> Result<Option<TcpStream>> {
        let Some(ports) = ports else {
            self.trace.close("offer_timeout");
            return Ok(None);
        };
        self.trace.ports(attempt, &ports);
        if ports.is_empty() {
            self.trace.close("empty_offer");
            return Ok(None);
        }
        self.trace.stage("candidate_connect");
        let local = if dual { SocketAddrV4::new(*self.path.local.ip(), 0) } else { self.path.local };
        let ports = if dual { &ports[..1] } else { &ports };
        for &port in ports {
            self.trace.socket(attempt, local.into(), SocketAddrV4::new(*self.target.ip(), port).into(), "listed", None);
        }
        let _watch = if dual { None } else { wire::Watch::open(
            self.components, local, *self.target.ip(),
            wire::PeerPorts::Candidates(ports), &self.trace, attempt,
        ) };
        let trace = self.trace.clone();
        let mut options = DialOptions {
            reuse_address: !dual, interface: discovery::source_interface((*self.path.local.ip()).into())?,
            ..Default::default()
        };
        if dual && attempt > 0 { options.initial_delay += Duration::from_millis(45); }
        let stream = dial_candidates_observed(ports, (*self.target.ip()).into(), local.into(),
            options, self.stop,
            move |src, dst, stage, err| trace.socket(attempt, src, dst, stage, err)).await.context(NativeAttemptSocket)?;
        Ok(Some(stream))
    }
}

async fn finish_native_offer<T>(
    mut middle: std::pin::Pin<&mut Option<impl Future<Output = std::io::Result<T>>>>,
    failed_member_anchors: bool,
    trace: &Trace,
    publish: impl Future<Output = Result<()>>,
) -> Result<Option<T>> {
    let post = async {
        trace.stage(if publish.await.is_ok() { "offer_published" } else { "offer_signal_failed" });
    };
    if failed_member_anchors {
        middle.set(None);
        trace.stage("middle_abandoned_after_anchors");
        post.await;
        trace.close("anchors_failed");
        return Ok(None);
    }
    let (_, connected) = tokio::join!(biased; post, middle.as_mut().as_pin_mut().expect("middle connection was prepared"));
    Ok(Some(connected?))
}

impl Engine {
    pub(super) async fn prewarm_pair_prediction(&self, path: ObservedPath, stop: &CancellationToken) {
        let Ok(egress) = Egress::read(path).await else { return };
        let entry = self.tcp_prediction.entry(egress);
        let result = tokio::select! {
            _ = stop.cancelled() => return,
            _ = entry.retired.cancelled() => return,
            result = entry.estimate(path, stop, None, &[], None) => result,
        };
        if result.is_err_and(|error| error.is::<ExitChanged>()) {
            self.tcp_prediction.retire(&entry);
        }
    }

    pub(super) async fn raw_pair_probe(
        self: &Arc<Self>,
        id: &str,
        peer: SocketAddr,
        (client, state): (&Client, &serde_json::Value),
        round: Uuid,
        observation: Option<discovery::TcpAddresses>,
        stop: &CancellationToken,
    ) -> Result<()> {
        let running = self.current(id).context("网络已删除")?;
        let n = running.config.read().unwrap().clone();
        let mode = n.settings.mode()?;
        ensure!(conwu_core::code::raw_tcp_mode(mode) && state["Mode"] == mode, "承载已改变");
        let agreed = ProbePlan::read(state, mode)?;
        let report = crate::assistance::candidate(state["HostEndpoint"].as_str().context("主机端点缺失")?)?;
        let for_listener = |local: SocketAddr, mapped: SocketAddr, observer| {
            (local.port() == n.settings.listen_port && mapped.ip() == report.ip()
                && agreed.as_ref().is_none_or(|plan| plan.observer == observer))
                .then(|| ObservedPath::new(local, mapped, observer))
                .flatten()
        };
        let path = (*running.observed_tcp.read().unwrap()).into_iter().chain(observation.filter(|_| state["HostAckV1"] != 1))
            .find_map(|p| for_listener(p.local, p.mapped, p.observer));
        if raw_pair_roles(state) {
            let Some(path) = path.filter(|p| SocketAddr::V4(p.mapped) == report) else {
                self.pair_log("WARN", format!("首配主机 round={round} stage=host_endpoint_drift registered_port={} observed_port={:?}",
                    report.port(), path.map(|p| p.mapped.port())));
                running.refresh.notify_one();
                anyhow::bail!("主机同源端点漂移，已请求刷新观测并重新协调");
            };
            let observation = &running.tcp_observation;
            self.raw_first_pair_host(id, mode, path, observation, PairRound { client, state, round, peer, stun_servers: &n.settings.tcp_stun, stop }).await?;
            return Ok(());
        }
        if agreed.is_some() && path.is_none() {
            if state["RawMultiCandidate"] == true {
                let log = RoundLog::new(Trace::new(round, "first_pair", "burst", mode).for_network(id), &self.events);
                log.trace.paths(state.get("LocalPathSummary"));
                log.trace.attempt(0, "burst");
                log.trace.stage("check_stun_path");
                log.trace.close("host_observation_changed");
            }
            anyhow::bail!("主机 TCP STUN 已改变，请重新生成配对码");
        }
        if state["RawMultiCandidate"] == true {
            let mut log = RoundLog::new(Trace::new(round, "first_pair", "burst", mode).for_network(id), &self.events);
            log.trace.paths(state.get("LocalPathSummary"));
            log.trace.attempt(0, "burst");
            log.trace.stage("plan_confirmed");
            log.trace.stage("warmup");
            if mode == "mimic" {
                log.trace.source(0, "mimic_helper");
                let control = self.raw_controls.lock().unwrap().get(&(mode.to_owned(), n.settings.listen_port)).cloned();
                if let Some(c) = control {
                    log.watch_mimic(&self.components, c.source, peer);
                    log.mimic = Some((c, peer, false));
                }
            }
            let trace = &log.trace;
            let prediction = match path {
                Some(path) => {
                    let observation = &running.tcp_observation;
                    StunLease::during(observation, path.addresses(), time::Instant::now() + Duration::from_secs(3),
                        |status| trace.stun_lease(status), async { Ok(()) }, |_| self.raw_host_candidates(RawPunch {
                            mode, path, peer, control: None, dual: false, trace, attempt: 0, stop,
                        }, report.port())).await
                }
                None => Err(anyhow::anyhow!("当前监听端口缺少同源 TCP STUN 观测")),
            };
            ensure!(!stop.is_cancelled(), "原始 TCP 预测已取消");
            let (ports, text) = match prediction {
                Ok((ports, tail)) => {
                    let anchors = if tail { "首尾锚点齐全" } else { "仅收到首锚点" };
                    let text = format!("{mode} 首次配对已排序 {} 个主机端口候选（{anchors}）", ports.len());
                    (ports, text)
                }
                Err(error) => {
                    trace.stage(if path.is_none() { "missing_stun_path" } else { "candidate_fallback" });
                    trace.error(&error);
                    let reason = crate::logging::redact(&format!("{error:#}"));
                    (Vec::new(), format!("{mode} 首次配对预测候选为 0，使用已登记的主机入口（{reason}）"))
                }
            };
            let _ = self.events.try_send(super::Event::Log {
                level: "INFO".into(),
                text,
            });
            let publish = client.publish_raw_candidates(state, round, &ports);
            trace.ports(0, &ports);
            trace.stage("publish_candidates");
            let published = if ports.is_empty() {
                let fallback = async {
                    if let Some((control, _, _)) = &log.mimic {
                        control.probe(peer, Duration::from_millis(750), Some(round)).await.map(drop)
                    } else {
                        self.punch_unpaired(id, peer, None).await
                    }
                };
                let (probe, published) = tokio::join!(fallback, publish);
                if let Err(error) = probe {
                    tracing::debug!(mode, reason = %crate::logging::redact(&error.to_string()), "原始 TCP 普通探测未完成");
                }
                published
            } else { publish.await };
            published.inspect_err(|e| { trace.error(e); trace.close("signal_failed"); })?;
            trace.stage("candidates_published");
            if mode == "mimic" {
                // The room poller cancels this token when a new round is scheduled.
                // Keep the observation open for the guest's ticket window and transit.
                tokio::select! {
                    _ = stop.cancelled() => {}
                    _ = time::sleep(crate::assistance::MIMIC_REPLY_WINDOW + Duration::from_millis(1500)) =>
                        trace.close("ticket_not_observed"),
                }
            } else {
                trace.close("offer_delivered");
            }
            return Ok(());
        }
        let sample = if let Some(path) = path {
            match self.raw_host_candidate(path, stop).await {
                Ok(sample) => sample,
                Err(error) => {
                    tracing::debug!(mode, reason = %crate::logging::redact(&error.to_string()), "原始 TCP 预测缺少有效观察，沿用登记入口");
                    None
                }
            }
        } else { None };
        let port = sample.as_ref().map_or(0, |(port, _)| *port);
        let _ = self.events.try_send(super::Event::Log {
            level: "INFO".into(),
            text: if port == 0 {
                format!("{mode} 首次配对预测未产生可信端口，本轮使用已登记的主机入口")
            } else {
                format!("{mode} 首次配对已选定主机预测端口")
            },
        });
        let ready = async {
            let mut reply = client.raw_pair_update(state, round, Some(port), false).await?;
            while reply["RawGuestReady"] != true {
                time::sleep(SIGNAL_POLL).await;
                reply = client.raw_pair_update(state, round, None, false).await?;
            }
            Ok::<_, anyhow::Error>(())
        };
        let wait = if mode == "mimic" { 55 } else { 16 };
        time::timeout(Duration::from_secs(wait), ready).await.context("等待从机承载就绪超时")??;
        self.punch_unpaired(id, peer, None).await?;
        tracing::debug!(mode, %round, predicted = port != 0, "已执行原始 TCP 配对重试");
        drop(sample);
        Ok(())
    }

    async fn raw_host_candidates(
        &self,
        punch: RawPunch<'_>,
        registered: u16,
    ) -> Result<(Vec<u16>, bool)> {
        let RawPunch { path, stop, trace, .. } = punch;
        let entry = self.tcp_prediction.entry(Egress::read(path).await?);
        let sample = async {
            let estimate = entry.estimate(path, stop, Some(trace), &[], None).await?;
            let (ports, tail) = punch.candidates(self, &entry, estimate.as_ref(), registered).await?;
            ensure!(!ports.is_empty(), "{}", if estimate.is_none() {
                "TCP STUN 热身缺少足够的有效锚点样本"
            } else {
                "当前 TCP 端口分配规律未产生可信候选"
            });
            Ok((ports, tail))
        };
        let result = tokio::select! {
            _ = stop.cancelled() => anyhow::bail!("原始 TCP 预测已取消"),
            _ = entry.retired.cancelled() => anyhow::bail!("原始 TCP 出口已改变"),
            result = time::timeout(RAW_SAMPLE_WAIT, sample) => result.context("原始 TCP 预测阶段超时")?,
        };
        if result.as_ref().is_err_and(|e| e.is::<ExitChanged>()) {
            self.tcp_prediction.retire(&entry);
        }
        result
    }

    /// Raw carriers start their own TCP flow on the listener port. The kernel
    /// sockets used to train the estimator must never replace that flow.
    async fn raw_host_candidate(
        &self, path: ObservedPath, stop: &CancellationToken,
    ) -> Result<Option<(u16, TcpObservation)>> {
        let entry = self.tcp_prediction.entry(Egress::read(path).await?);
        let sample = async {
            if path.local == path.mapped { return Ok(None); }
            let estimate = entry.estimate(path, stop, None, &[], None).await?;
            // Only the head observation is ordered with respect to the native SYN.
            // The helper's control acknowledgement alone cannot timestamp a tail anchor.
            let local = SocketAddrV4::new(*path.local.ip(), 0);
            let head = time::timeout(discovery::TCP_OBSERVER_ATTEMPT,
                discovery::observe_tcp_from(local.into(), path.observer.into())).await??;
            if head.mapped.ip() != *path.mapped.ip() { return Err(ExitChanged.into()); }
            if head.local.port() == head.mapped.port() && path.local.port() >= 1024 {
                let preserved = if path.local.port() == path.mapped.port() {
                    true
                } else {
                    let other = time::timeout(discovery::TCP_OBSERVER_ATTEMPT,
                        discovery::observe_tcp_from(local.into(), path.observer.into())).await;
                    match other {
                        Ok(Ok(other)) if other.mapped.ip() != head.mapped.ip() => return Err(ExitChanged.into()),
                        Ok(Ok(other)) => other.local.port() != head.local.port() && other.local.port() == other.mapped.port(),
                        _ => false,
                    }
                };
                if preserved { return Ok(Some((path.local.port(), head))); }
            }
            let Some(estimate) = estimate else { return Ok(None) };
            if !matches!(estimate.regime, NatRegime::Sequential { .. } | NatRegime::Strided { .. }) {
                return Ok(None);
            }
            let observation = MappingObservation {
                l1: head.local.port(), l_mid: path.local.port(), l2: head.local.port(),
                p1: head.mapped.port(), p2: None,
            };
            let candidate = estimate.candidates(observation).into_iter()
                .find(|&port| port >= 1024);
            Ok(candidate.map(|port| (port, head)))
        };
        let result: Result<_> = tokio::select! {
            _ = stop.cancelled() => Ok(None),
            _ = entry.retired.cancelled() => Ok(None),
            result = time::timeout(Duration::from_secs(11), sample) => result.unwrap_or(Ok(None)),
        };
        if result.as_ref().is_err_and(|e| e.is::<ExitChanged>()) { self.tcp_prediction.retire(&entry); }
        result
    }

    pub(super) async fn predict_room_path(
        &self,
        id: &str,
        client: &Client,
        state: &serde_json::Value,
        RoomPath { owner, path, observation, target, round, stun_servers }: RoomPath<'_>,
        stop: &CancellationToken,
    ) -> Result<Option<native_collision::StreamMatch>> {
        let SocketAddr::V4(target) = target else { return Ok(None) };
        let trace = Trace::new(round, "first_pair", "member", state["Mode"].as_str().unwrap_or("tcp")).for_network(id);
        trace.paths(state.get("LocalPathSummary"));
        let _log = RoundLog::new(trace.clone(), &self.events);
        let probe = ProbePlan::read(state, state["Mode"].as_str().unwrap_or("tcp"))?;
        ensure!(probe.is_none_or(|plan| plan.observer == SocketAddr::V4(path.observer)), "TCP STUN 与配对探测配置不符");
        let egress = Egress::read(path).await.inspect_err(|error| {
            trace.error(error);
            trace.close("egress_failed");
        })?;
        let entry = self.tcp_prediction.entry(egress);
        let session = Session {
            trace: trace.clone(),
            components: &self.components,
            client,
            signal: Signal::Room { state, slot: if owner { 0 } else { 1 }, supports_dual: false },
            round,
            plan_hash: state["ProbeHash"].as_str().map(str::to_owned),
            mapping_kind: None, local_port_hint: None,
            local_port_range: self.local_port_range(id),
            collision_opening: state[crate::assistance::raw_collision::OPENING_CAPABILITY] == 1,
            prewarm_after: None,
            path,
            observation,
            target,
            stop,
        };
        let collision = crate::assistance::raw_collision::enabled(state).then(|| {
            if owner {
                self.current(id).filter(|running| !running.config.read().unwrap().settings.disable_symmetric_collision)
                    .map(|running| running.collision_backoff.clone())
            } else {
                self.guests.lock().unwrap().get(id).filter(|attempt| !attempt.disable_collision)
                    .map(|attempt| attempt.collision_backoff.clone())
            }
        }).flatten();
        let result = tokio::select! {
            _ = stop.cancelled() => return Ok(None),
            _ = entry.retired.cancelled() => { trace.close("egress_changed"); return Ok(None); },
            result = async {
                if let Some(backoff) = &collision {
                    return session.collide_stream_pair(&entry, state, stun_servers, backoff).await;
                }
                trace.stage("warmup");
                let estimate = entry.estimate(path, stop, Some(&trace), stun_servers, Some(target)).await?;
                session.enable_dual(estimate.as_ref()).run(estimate).await.map(|stream| stream.map(|stream| (stream, None)))
            } => result,
        };
        if result.as_ref().is_err_and(|error| error.is::<ExitChanged>()) {
            self.tcp_prediction.retire(&entry);
        }
        result.inspect(|stream| {
            if stream.is_some() {
                trace.stage("tcp_established");
                trace.close("socket_handoff");
            }
        }).inspect_err(|error| {
            trace.error(error);
            trace.close(if error.is::<StunLeaseLost>() {
                "stun_lease_lost"
            } else {
                "prediction_failed"
            });
        })
    }

    pub(super) async fn predict_member_path(
        self: &Arc<Self>,
        running: &Arc<Running>,
        client: &Client,
        path: ObservedPath,
        RemotePath { target, trace, state, collision_deadline, request, warmup, prewarm_after }: RemotePath<'_>,
    ) -> Result<bool> {
        let network = running.config.read().unwrap().clone();
        let round = trace.round();
        let log = RoundLog::new(trace.clone(), &self.events);
        let SocketAddr::V4(target) = target else {
            trace.close("ipv6");
            return Ok(false);
        };
        let profile = network.profile.as_ref().context("TCP 预测成员身份缺失")?;
        let supports_dual = state["TcpDual"].as_u64() == Some(1);
        let peer = remote_member(profile).context("TCP 预测对端成员已移除")?;
        if running.metrics.read().unwrap().connected && prewarm_after.is_none()
            || network.paused || !network.enabled || network.settings.existing_only()
            || network.settings.discovery_mode != "coordinator"
        {
            trace.close("connection_or_settings_changed");
            return Ok(false);
        }
        let mode = network.settings.mode()?;
        trace.stage("check_egress");
        let egress = match warmup {
            Some(prepared) => prepared.egress().await,
            None => Egress::read(path).await,
        }.inspect_err(|error| {
            trace.error(error);
            trace.close(if error.is::<ExitChanged>() { "egress_changed" } else { "egress_failed" });
        })?;
        let entry = self.tcp_prediction.member_entry(egress, prewarm_after.is_some());
        let stop = request.child_token();
        let _guard = stop.clone().drop_guard();
        let session = Session {
            trace: trace.clone(),
            components: &self.components,
            client,
            signal: Signal::Member { profile, peer: &peer, boot: running.boot, supports_dual },
            round,
            plan_hash: (network.settings.tcp_stun.len() == 1).then(|| ProbePlan::new(&profile.pair.mode, path.observer.into()).hash()).transpose()?,
            mapping_kind: None, local_port_hint: None,
            local_port_range: network.settings.local_port_range,
            collision_opening: state[crate::assistance::raw_collision::OPENING_CAPABILITY] == 1,
            prewarm_after,
            path,
            observation: warmup.map_or(&running.tcp_observation, |prepared| prepared.observation.tcp_observation()),
            target,
            stop: &stop,
        };
        let operation = async {
            if conwu_core::code::raw_tcp_mode(mode) {
                let connected = session.reconnect_raw(MemberPath { engine: self, running, network: &network, entry: &entry }, None, collision_deadline,
                    state[crate::assistance::raw_collision::PORT_HINT_CAPABILITY] == 1).await?;
                if connected {
                    trace.outer_path(authenticated_outer_path(running));
                    trace.stage("mesh_authenticated");
                    trace.close("success");
                } else {
                    if trace.used_candidates() { trace.stream_fallback_guidance(); }
                    trace.close(if request.is_cancelled() { "round_cancelled" }
                        else if trace.tried_collision() { "collision_exhausted" }
                        else if trace.dialed_registered_endpoint() { "registered_endpoint_timeout" }
                        else if trace.used_candidates() { "raw_reconnect_timeout" } else { "no_valid_candidates" });
                }
                return Ok(connected);
            }
            let stream = if let Some(deadline) = collision_deadline {
                session.collide_stream_member(&entry, &network, running, deadline,
                    state[crate::assistance::raw_collision::PORT_HINT_CAPABILITY] == 1).await?
            } else {
                trace.stage("warmup");
                let estimate = tokio::select! {
                    _ = stop.cancelled() => return Ok(false),
                    result = entry.estimate(path, &stop, Some(trace), &network.settings.tcp_stun, Some(target)) => result?,
                };
                session.clone().enable_dual(estimate.as_ref()).run(estimate).await?
            };
            if let Some(stream) = stream {
                trace.stage("tcp_established");
                let endpoint = stream.peer_addr()?;
                self.serve_predicted_socket(running, &network, &peer, stream, Some(log)).await?;
                let wait = if trace.tried_collision() { crate::assistance::raw_collision::AUTH_GRACE } else { Duration::from_secs(2) };
                return Ok(session.wait_verified(running, time::Instant::now() + wait, Some(endpoint)).await);
            }
            if trace.tried_collision() { trace.close("collision_exhausted"); return Ok(false); }
            if trace.neither_can_burst() {
                let connected = session.dial_registered_peer(self, running, &network, OPEN_WAIT + Duration::from_secs(2), None).await?;
                if connected {
                    trace.outer_path(authenticated_outer_path(running));
                    trace.stage("mesh_authenticated");
                }
                trace.close(if connected { "success" } else { "registered_endpoint_timeout" });
                return Ok(connected);
            }
            Ok(false)
        };
        let cancelled = async {
            tokio::select! {
                _ = running.cancel.cancelled() => "round_cancelled",
                _ = request.cancelled(), if collision_deadline.is_none() => "round_cancelled",
                _ = entry.retired.cancelled() => "egress_changed",
            }
        };
        tokio::pin!(operation);
        let result = tokio::select! {
            biased;
            reason = cancelled => {
                stop.cancel();
                trace.close(reason);
                return Ok(false);
            }
            result = &mut operation => result,
        };
        if prewarm_after.is_none() && result.as_ref().is_err_and(|error: &anyhow::Error| error.is::<ExitChanged>()) {
            self.tcp_prediction.retire(&entry);
        }
        result.inspect_err(|error| {
            trace.error(error);
            trace.close(raw_member::reconnect_failure(error));
        })
    }

    async fn serve_predicted_socket(
        self: &Arc<Self>,
        running: &Arc<Running>,
        network: &crate::model::Network,
        peer: &Member,
        stream: TcpStream,
        log: Option<RoundLog>,
    ) -> Result<()> {
        let current = running.config.read().unwrap().clone();
        ensure!(
            current.enabled
                && !current.paused
                && !current.settings.existing_only()
                && current.settings.discovery_mode == "coordinator"
                && current.settings.service == network.settings.service
                && current.settings.listen_port == network.settings.listen_port
                && current.profile.as_ref().and_then(remote_member).as_ref() == Some(peer),
            "TCP 预测期间网络设置已改变"
        );
        let mode = current.settings.mode()?.to_owned();
        let endpoint = stream.peer_addr()?;
        if let Some(l) = &log { l.trace.stage("tcp_transport"); }
        let pipe = tokio::select! {
            _ = running.cancel.cancelled() => return Ok(()),
            result = async { transport::socket_pipe(stream, &running.cancel) } => result.inspect_err(|e| if let Some(l) = &log { l.trace.error(e); l.trace.close("transport_failed"); })?,
        };
        let engine = self.clone();
        // Both sides attach a simultaneously opened stream, but only one
        // may offer CWF1 lanes on it. Member slots give both peers the same choice.
        let outbound = super::OutboundPath {
            network: current.id.clone(),
            offer_flow_lanes: current.profile.as_ref().is_some_and(|profile| profile.member.slot < peer.slot),
        };
        if let Some(l) = &log { l.trace.stage("mesh_handoff"); l.trace.close("closed_before_mesh_auth"); }
        self.tracker.spawn(async move { engine.serve_inner(pipe, mode, endpoint, crate::runtime::IncomingPath { outbound: Some(outbound), nomination: None, punch_log: log, collision: None, raw_bridge: None }).await });
        Ok(())
    }
}

pub(super) fn watch_fallback(components: &std::path::Path, local: SocketAddr, peer: SocketAddr, ports: &[u16], trace: &Trace) -> Option<wire::Watch> {
    let (SocketAddr::V4(local), SocketAddr::V4(peer)) = (local, peer) else { return None };
    wire::Watch::open(components, local, *peer.ip(), wire::PeerPorts::Candidates(ports), trace, 0)
}


#[derive(Debug)]
struct MissingSynReceipt;

impl std::fmt::Display for MissingSynReceipt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("双锚点已确认，但本轮 helper 未确认中间 SYN")
    }
}

impl std::error::Error for MissingSynReceipt {}

#[derive(Clone, Copy)]
struct RawPunch<'a> {
    mode: &'a str,
    path: ObservedPath,
    peer: SocketAddr,
    control: Option<&'a crate::raw::Control>,
    dual: bool,
    trace: &'a Trace,
    attempt: usize,
    stop: &'a CancellationToken,
}

impl RawPunch<'_> {
    async fn candidates(&self, engine: &Engine, egress: &CachedEgress,
        estimate: Option<&Estimate>, registered: u16,
    ) -> Result<(Vec<u16>, bool)> {
        let Self { mode, path, peer, trace, attempt, stop, .. } = *self;
        ensure!(discovery::local_route(peer)? == IpAddr::V4(*path.local.ip()),
            "对端与 TCP STUN 使用不同的本机出口");
        let control = self.control.cloned().or_else(|| engine.raw_controls.lock().unwrap()
            .get(&(mode.to_owned(), path.local.port())).cloned())
            .filter(|control| control.source == SocketAddr::V4(path.local) && control.confirms_syn)
            .context("未取得支持 SYN 确认的同源承载")?;
        trace.stage("anchor_burst");
        let [first, last] = egress.reserve_raw_anchors(path.local, estimate.and_then(|estimate| estimate.pools))
            .inspect_err(|_| trace.stage("adjacent_ports_unavailable"))?;
        let interface = discovery::source_interface((*path.local.ip()).into())?;
        first.bind_interface(interface)?;
        last.bind_interface(interface)?;
        let ports = (first.port(), path.local.port(), last.port());
        trace.local_ports(attempt, ports);
        ensure!(!stop.is_cancelled(), "原始 TCP 三连发已取消");
        let first = || first.connect(path.observer);
        let last = || last.connect(path.observer);
        let report_anchor = |port, result: &Result<SocketAddr>| {
            let source = SocketAddrV4::new(*path.local.ip(), port);
            let (stage, io) = match result {
                Ok(_) => ("anchor_binding_ok", None),
                Err(error) if error.is::<time::error::Elapsed>() => ("anchor_deadline", None),
                Err(error) => ("anchor_failed", error.chain().find_map(|e| e.downcast_ref::<std::io::Error>())),
            };
            trace.socket(attempt, source.into(), path.observer.into(), stage, io);
        };
        let first = first();
        let wait = Duration::from_millis(750);
        let middle = control.round_probe(peer, wait, trace.round(), mode == "mimic");
        tokio::pin!(middle);
        let sent = tokio::select! {
            biased;
            result = &mut middle => Some(result),
            _ = time::sleep(RAW_TAIL_DELAY) => None,
        };
        let last = last();
        let (first_us, last_us) = (first.submitted_us, last.submitted_us);
        let middle = async {
            match sent { Some(result) => result, None => middle.await }
                .context("未确认同源承载发出 TCP SYN")
        };
        let (observation, middle_us) = tokio::join!(
            observe_anchor_pair(first, last, ports, *path.mapped.ip(), stop, report_anchor), middle,
        );
        let observation = observation?;
        trace.anchors(attempt, observation);
        let middle_us = if observation.p2.is_some() {
            middle_us.context(MissingSynReceipt)?
        } else { middle_us? };
        let timing = BurstTiming { first_us, middle_us, last_us };
        let span = estimate.and_then(|e| bracket_stride_span(e.domain, observation, &e.regime));
        trace.anchors(attempt, observation);
        trace.burst_timing(attempt, timing, span);
        trace.socket(attempt, path.local.into(), peer, "syn_confirmed_by_helper", None);
        let learned = egress.learn_raw_pools(observation, estimate, time::Instant::now());
        if let Some(model) = &learned { trace.profile(Some(model), model.samples, "live_anchor_pools"); }
        let ports = rank_raw_candidates(path, observation, learned.as_ref().or(estimate), registered, timing, self.dual);
        Ok((ports, observation.p2.is_some()))
    }
}

fn rank_raw_candidates(
    path: ObservedPath,
    observation: MappingObservation,
    estimate: Option<&Estimate>,
    registered: u16,
    timing: BurstTiming,
    synchronized: bool,
) -> Vec<u16> {
    let aligned = estimate.and_then(|e| e.pools).is_none_or(|rule| {
        [observation.l1, observation.l2].iter().all(|&p| rule.group(p) == rule.group(observation.l_mid))
    });
    let preserve = path.local.port() == path.mapped.port()
        || aligned && observation.p1 == observation.l1 && observation.p2 == Some(observation.l2);
    let mut ports = estimate.map(|estimate| estimate.burst_candidates(observation, timing, synchronized)).unwrap_or_default();
    if preserve && path.local.port() >= 1024 && !ports.contains(&path.local.port()) {
        let bracket_first = observation.p2.is_some_and(|p| p.abs_diff(observation.p1) <= 16) && !ports.is_empty();
        ports.insert(usize::from(bracket_first), path.local.port());
    }
    ports.retain(|p| *p >= 1024);
    ports.truncate(crate::assistance::MAX_PORTS);
    if (!ports.is_empty() || estimate.is_some_and(|e| e.pools.is_some())) && registered >= 1024 && !ports.contains(&registered) {
        ports.truncate(crate::assistance::MAX_PORTS - 1);
        ports.push(registered);
    }
    ports.truncate(crate::assistance::MAX_PORTS);
    ports
}

#[cfg(test)]
pub(super) mod tests;
