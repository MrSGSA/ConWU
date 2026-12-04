//! A round only accepts typed addresses, numeric observations and source-defined labels.
//! The journal stores this object separately from its short human-readable message.
use super::{BurstTiming, Estimate, MappingObservation};
use crate::assistance::raw_collision;
use crate::{discovery::StunLeaseStatus, runtime::Event};
use conwu_core::nat_tcp_punch::burst::{ConnectAttempt, TtlChange};
use serde::Serialize;
use std::{
    collections::BTreeMap,
    io,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::{Instant, SystemTime, UNIX_EPOCH},
};
use tokio::sync::{mpsc, watch};
use uuid::Uuid;

pub(crate) fn unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

#[derive(Default, Serialize)]
pub(crate) struct Attempt {
    role: &'static str,
    stages_ms: BTreeMap<&'static str, i64>,
    outcome: Option<&'static str>,
    l1: Option<u16>,
    l_mid: Option<u16>,
    l2: Option<u16>,
    p1: Option<u16>,
    p2: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ttl_preopen: Option<TtlPreopen>,
    #[serde(skip_serializing_if = "Option::is_none")]
    native_socket: Option<NativeSocket>,
    #[serde(skip_serializing_if = "Option::is_none")]
    egress_drift: Option<[i32; 2]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    burst_times_us: Option<[i64; 3]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    burst_alpha: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    k_span: Option<usize>,
    ordered_ports: Vec<u16>,
    packets_from: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    network_capture: Option<NetworkCapture>,
    pub(super) sockets: Vec<Tuple>,
}

#[derive(Serialize)]
struct TtlPreopen {
    exit_hint: Option<u8>,
    initial_syn: u8,
}

#[derive(Serialize)]
struct NativeSocket {
    connect_submit: SocketStep,
    set_ttl: SocketStep,
    wait: SocketStep,
}

#[derive(Serialize)]
struct SocketStep {
    status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    errno: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error_kind: Option<String>,
}

impl SocketStep {
    fn new(status: &'static str, error: Option<&io::Error>) -> Self {
        Self { status, errno: error.and_then(io::Error::raw_os_error),
            error_kind: error.map(|err| format!("{:?}", err.kind())) }
    }
}

#[derive(Serialize)]
struct NetworkCapture {
    layer: &'static str,
    ingress_open: bool,
    egress_open: bool,
    packets: Vec<ObservedPacket>,
}

#[derive(Serialize)]
struct ObservedPacket {
    local: SocketAddr,
    remote: SocketAddr,
    stage: &'static str,
    elapsed_ms: i64,
    interface: Option<u32>,
    expected_ip: bool,
}

#[derive(Serialize)]
pub(super) struct Tuple {
    local: SocketAddr,
    remote: SocketAddr,
    protocol: &'static str,
    times_ms: BTreeMap<&'static str, i64>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    driver_injected_bytes: BTreeMap<&'static str, u32>,
    errno: Option<i32>,
    error_kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error_source: Option<&'static str>,
}

#[derive(Serialize)]
pub(crate) struct Summary {
    #[serde(skip_serializing_if = "Option::is_none")]
    paths: Option<serde_json::Value>,
    pub(crate) round: Uuid,
    #[serde(skip_serializing_if = "Option::is_none")]
    network_id: Option<String>,
    pub(crate) flow: &'static str,
    transport: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    outer_path: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    outer_remote_endpoint: Option<SocketAddr>,
    role: &'static str,
    regime: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    preserves_ports: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    local_port_pools: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ipv4_recommendation: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dual_ip_observation: Option<crate::discovery::tcp_nat::DualIpCheck>,
    valid_samples: usize,
    profile_source: &'static str,
    start_unix_ms: i64,
    elapsed_ms: i64,
    stages_ms: BTreeMap<&'static str, i64>,
    pub(crate) last_stage: &'static str,
    pub(crate) close_reason: &'static str,
    errno: Option<i32>,
    error_kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error_source: Option<&'static str>,
    attempts: BTreeMap<usize, Attempt>,
    stun_lease: Option<StunLeaseStatus>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty", serialize_with = "collision_timings")]
    collision_sync: BTreeMap<usize, raw_collision::Timing>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    collision_workers: Vec<serde_json::Value>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    collision_budgets: Vec<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    collision_backoff: Option<crate::collision_feedback::Level>,
}

fn collision_timings<S: serde::Serializer>(
    timings: &BTreeMap<usize, raw_collision::Timing>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.collect_seq(timings.values().map(raw_collision::Timing::log_fields))
}

#[derive(Clone)]
pub(crate) struct Trace {
    start: Instant,
    inner: Arc<Mutex<Summary>>,
}

impl Trace {
    pub(crate) fn new(round: Uuid, flow: &'static str, role: &'static str, mode: &str) -> Self {
        Self {
            start: Instant::now(),
            inner: Arc::new(Mutex::new(Summary {
                paths: None,
                round,
                network_id: None,
                flow,
                role,
                transport: mode.to_owned(),
                outer_path: None,
                outer_remote_endpoint: None,
                regime: None,
                preserves_ports: None,
                local_port_pools: None,
                ipv4_recommendation: None,
                dual_ip_observation: None,
                valid_samples: 0,
                profile_source: "not_sampled",
                start_unix_ms: unix_ms(),
                elapsed_ms: 0,
                stages_ms: Default::default(),
                last_stage: "start",
                close_reason: "cancelled",
                errno: None,
                error_kind: None,
                error_source: None,
                attempts: Default::default(),
                stun_lease: None,
                collision_sync: Default::default(),
                collision_workers: Vec::new(),
                collision_budgets: Vec::new(),
                collision_backoff: None,
            })),
        }
    }
    pub(crate) fn for_network(self, id: &str) -> Self {
        self.inner.lock().unwrap().network_id = Some(id.to_owned());
        self
    }
    pub(crate) fn elapsed(&self) -> i64 {
        self.start.elapsed().as_millis() as i64
    }
    pub(in crate::runtime) fn outer_path(&self, path: Option<crate::runtime::OuterPath>) {
        if let Some(path) = path {
            let mut data = self.inner.lock().unwrap();
            data.outer_path = Some(path.kind);
            data.outer_remote_endpoint = Some(path.endpoint);
        }
    }
    pub(in crate::runtime) fn paths(&self, paths: Option<&serde_json::Value>) {
        self.inner.lock().unwrap().paths = paths.cloned();
    }
    #[cfg(test)]
    pub(in crate::runtime) fn snapshot(&self) -> serde_json::Value {
        serde_json::to_value(&*self.inner.lock().unwrap()).expect("serializable round")
    }
    pub(crate) fn set_round(&self, round: Uuid) {
        self.inner.lock().unwrap().round = round;
    }
    pub(in crate::runtime) fn round(&self) -> Uuid {
        self.inner.lock().unwrap().round
    }
    pub(super) fn started_unix_ms(&self) -> i64 {
        self.inner.lock().unwrap().start_unix_ms
    }
    pub(crate) fn stage(&self, stage: &'static str) {
        let mut data = self.inner.lock().unwrap();
        let ms = self.elapsed();
        data.stages_ms.entry(stage).or_insert(ms);
        if let Some(attempt) = data.attempts.values_mut().next_back() {
            attempt.stages_ms.entry(stage).or_insert(ms);
        }
        data.last_stage = stage;
    }
    pub(crate) fn close(&self, reason: &'static str) {
        let mut data = self.inner.lock().unwrap();
        data.close_reason = reason;
        if let Some(a) = data.attempts.values_mut().next_back() {
            a.outcome = Some(reason);
        }
    }
    pub(crate) fn error(&self, err: &anyhow::Error) {
        if let Some(e) = err.chain().find_map(|e| e.downcast_ref::<io::Error>()) {
            let mut data = self.inner.lock().unwrap();
            data.errno = e.raw_os_error();
            data.error_kind = Some(format!("{:?}", e.kind()));
            data.error_source = Some(error_source(e));
        }
    }
    pub(crate) fn stun_lease(&self, status: StunLeaseStatus) {
        self.inner.lock().unwrap().stun_lease = Some(status);
    }
    pub(super) fn collision_timing(&self, timing: raw_collision::Timing) {
        self.inner.lock().unwrap().collision_sync.insert(timing.index, timing);
    }
    pub(super) fn collision_worker(&self, index: usize, collision: Uuid, sprayer: bool, commands: usize) {
        self.inner.lock().unwrap().collision_workers.push(serde_json::json!({
            "index":index + 1, "collision":collision, "role":if sprayer { "sprayer" } else { "opener" },
            "commands_queued":commands,
        }));
    }
    pub(super) fn collision_backoff(&self, level: crate::collision_feedback::Level) {
        self.inner.lock().unwrap().collision_backoff = Some(level);
    }
    pub(super) fn collision_budget(&self, index: usize, (open, spray, pacing): (usize, usize, std::time::Duration)) {
        self.inner.lock().unwrap().collision_budgets.push(serde_json::json!({
            "index":index + 1,"opener_ports":open,"spray_ports":spray,"pacing_interval_ms":pacing.as_millis(),
        }));
    }

    pub(super) fn socket_collision_worker(
        &self, path: crate::runtime::pair_delivery::CollisionPath, sprayer: bool,
        commands: usize, response: usize, cancelled: usize, timeout: usize,
    ) {
        self.inner.lock().unwrap().collision_workers.push(serde_json::json!({
            "index":path.index + 1,"collision":path.subround,"role":if sprayer { "sprayer" } else { "opener" },
            "basis":"kernel_connect_submission","commands":commands,"response":response,
            "cancelled":cancelled,"timeout":timeout,
        }));
    }
    pub(in crate::runtime) fn tried_collision(&self) -> bool {
        let data = self.inner.lock().unwrap();
        data.stages_ms.contains_key("collision_wait_peer")
    }
    pub(super) fn abort_collision(&self, reason: raw_collision::Reason) -> Option<raw_collision::Timing> {
        let mut data = self.inner.lock().unwrap();
        let (_, timing) = data.collision_sync.iter_mut().next_back()?;
        if !timing.reason.pending() { return None; }
        timing.reason = reason;
        Some(*timing)
    }
    pub(super) fn profile(
        &self,
        estimate: Option<&Estimate>,
        samples: usize,
        source: &'static str,
    ) {
        let mut data = self.inner.lock().unwrap();
        data.regime = estimate.map(|e| format!("{:?}", e.regime));
        data.preserves_ports = estimate.map(|e| e.preserves_ports);
        data.local_port_pools = estimate.and_then(|e| e.pools).map(|pools| format!("{pools:?}"));
        data.valid_samples = samples;
        data.profile_source = source;
    }
    pub(super) fn block_prediction(&self, classification: &'static str, samples: usize) {
        self.profile(None, samples, classification);
        self.ipv4_guidance();
        self.stage("target_pool_prediction_stopped");
    }
    pub(super) fn dual_ip(&self, check: crate::discovery::tcp_nat::DualIpCheck) {
        self.inner.lock().unwrap().dual_ip_observation = Some(check);
    }
    pub(super) fn ipv4_guidance(&self) {
        self.inner.lock().unwrap().ipv4_recommendation = Some("启用双方公网 IPv6，或在一端使用 UPnP 或静态端口转发");
    }
    pub(super) fn stream_fallback_guidance(&self) {
        self.inner.lock().unwrap().ipv4_recommendation
            .get_or_insert("原始承载未完成连接，可用纯 TCP 配置复测相同入口");
    }
    pub(super) fn dual_drift(&self, attempt: usize, gaps: [i32; 2]) {
        self.inner.lock().unwrap().attempts.entry(attempt).or_default().egress_drift = Some(gaps);
        self.stage("dual_attempt_drift");
    }
    pub(super) fn dual_attempt_deferred(&self, attempt: usize) -> bool {
        self.inner.lock().unwrap().attempts.get(&attempt).is_some_and(|entry| entry.egress_drift.is_some())
    }
    pub(super) fn stop_dual_prediction(&self) {
        self.ipv4_guidance();
        self.stage("both_egresses_drifted");
        self.close("both_egresses_drifted");
    }
    pub(in crate::runtime) fn dual_prediction_stopped(&self) -> bool {
        self.inner.lock().unwrap().stages_ms.contains_key("both_egresses_drifted")
    }
    pub(in crate::runtime) fn repeated_resets(&self) -> bool {
        self.inner.lock().unwrap().attempts.values().flat_map(|attempt| &attempt.sockets)
            .filter(|socket| socket.times_ms.contains_key("rx_rst")
                || socket.error_kind.as_deref() == Some("ConnectionRefused"))
            .take(3).count() == 3
    }
    pub(in crate::runtime) fn random_rechecked(&self) -> bool {
        self.inner.lock().unwrap().profile_source == "rechecked_random"
    }
    pub(crate) fn attempt(&self, n: usize, role: &'static str) {
        self.inner
            .lock()
            .unwrap()
            .attempts
            .entry(n)
            .or_default()
            .role = role;
    }
    pub(super) fn anchors(&self, n: usize, o: MappingObservation) {
        let mut data = self.inner.lock().unwrap();
        let a = data.attempts.entry(n).or_default();
        a.p1 = Some(o.p1);
        a.p2 = o.p2;
    }
    pub(super) fn preopen(&self, n: usize, exit_hint: Option<u8>, initial_syn: u8) {
        self.inner.lock().unwrap().attempts.entry(n).or_default().ttl_preopen = Some(TtlPreopen { exit_hint, initial_syn });
    }
    pub(super) fn native_submit(&self, n: usize, middle: &ConnectAttempt) {
        let set_ttl = match &middle.ttl_change {
            TtlChange::Unchanged => SocketStep::new("system_default", None),
            TtlChange::Restored => SocketStep::new("restored", None),
            TtlChange::ReadFailed(e) => SocketStep::new("read_failed", Some(e)),
            TtlChange::SetFailed(e) => SocketStep::new("set_failed", Some(e)),
            TtlChange::RestoreFailed(e) => SocketStep::new("restore_failed", Some(e)),
        };
        let error = middle.start_error.as_ref();
        self.inner.lock().unwrap().attempts.entry(n).or_default().native_socket = Some(NativeSocket {
            connect_submit: SocketStep::new(if error.is_some() { "failed" } else { "submitted" }, error),
            set_ttl,
            wait: SocketStep::new("not_started", None),
        });
    }
    pub(super) fn native_wait(&self, n: usize, status: &'static str, error: Option<&io::Error>) {
        if let Some(native) = self.inner.lock().unwrap().attempts.get_mut(&n).and_then(|a| a.native_socket.as_mut()) {
            native.wait = SocketStep::new(status, error);
        }
    }
    pub(super) fn burst_timing(&self, n: usize, timing: BurstTiming, span: Option<usize>) {
        let mut data = self.inner.lock().unwrap();
        let a = data.attempts.entry(n).or_default();
        let first = timing.first_us as i64;
        a.burst_times_us = Some([0, timing.middle_us as i64 - first, timing.last_us as i64 - first]);
        a.burst_alpha = timing.alpha();
        a.k_span = span;
    }
    pub(super) fn local_ports(&self, n: usize, (l1, l_mid, l2): (u16, u16, u16)) {
        let mut data = self.inner.lock().unwrap();
        let a = data.attempts.entry(n).or_default();
        a.l1 = Some(l1);
        a.l_mid = Some(l_mid);
        a.l2 = Some(l2);
    }
    pub(crate) fn ports(&self, n: usize, ports: &[u16]) {
        self.inner
            .lock()
            .unwrap()
            .attempts
            .entry(n)
            .or_default()
            .ordered_ports = ports.to_vec();
    }

    pub(in crate::runtime) fn used_candidates(&self) -> bool {
        self.inner.lock().unwrap().attempts.values().any(|attempt|
            !attempt.ordered_ports.is_empty()
                && (attempt.stages_ms.contains_key("offer_published") || attempt.stages_ms.contains_key("candidate_connect")))
    }
    pub(in crate::runtime) fn dialed_registered_endpoint(&self) -> bool {
        self.inner.lock().unwrap().stages_ms.contains_key("dial_registered_endpoint")
    }
    pub(super) fn neither_can_burst(&self) -> bool {
        self.inner.lock().unwrap().close_reason == "neither_can_burst"
    }
    pub(in crate::runtime) fn native_sampling_failed(&self) -> bool {
        let data = self.inner.lock().unwrap();
        data.flow == "reconnect" && data.transport == "tcp"
            && (data.stages_ms.contains_key("middle_abandoned_after_anchors")
                || data.stages_ms.contains_key("middle_finished_with_failed_anchors") || data.close_reason == "empty_offer")
            && data.attempts.values().all(|attempt| attempt.ordered_ports.is_empty())
    }

    pub(in crate::runtime) fn raw_reconnect_timed_out(&self) -> bool {
        self.inner.lock().unwrap().close_reason == "raw_reconnect_timeout"
    }
    pub(crate) fn source(&self, n: usize, source: &'static str) {
        self.inner
            .lock()
            .unwrap()
            .attempts
            .entry(n)
            .or_default()
            .packets_from = Some(source);
    }
    pub(crate) fn socket(
        &self,
        n: usize,
        local: SocketAddr,
        remote: SocketAddr,
        stage: &'static str,
        err: Option<&io::Error>,
    ) {
        self.at(n, local, remote, stage, self.elapsed(), err, None)
    }
    pub(crate) fn at(
        &self,
        n: usize,
        local: SocketAddr,
        remote: SocketAddr,
        stage: &'static str,
        ms: i64,
        err: Option<&io::Error>,
        injected: Option<u32>,
    ) {
        let mut data = self.inner.lock().unwrap();
        let sockets = &mut data.attempts.entry(n).or_default().sockets;
        let i = match sockets
            .iter()
            .position(|s| s.local == local && s.remote == remote)
        {
            Some(i) => i,
            None if sockets.len() < 32 => {
                sockets.push(Tuple {
                    local,
                    remote,
                    protocol: "tcp",
                    times_ms: Default::default(),
                    driver_injected_bytes: Default::default(),
                    errno: None,
                    error_kind: None,
                    error_source: None,
                });
                sockets.len() - 1
            }
            None => return,
        };
        let t = &mut sockets[i];
        t.times_ms.entry(stage).or_insert(ms);
        if let Some(bytes) = injected {
            t.driver_injected_bytes.entry(stage).or_insert(bytes);
        }
        if matches!(
            stage,
            "tx_syn"
                | "rx_syn"
                | "tx_syn_ack"
                | "rx_syn_ack"
                | "rx_rst"
                | "tx_rst"
                | "rx_fin"
                | "rx_tcp"
                | "rx_first"
                | "tx_first"
        ) {
            let first = t.times_ms.entry("first_packet").or_insert(ms);
            *first = (*first).min(ms);
        }
        if let Some(e) = err {
            t.errno = e.raw_os_error();
            t.error_kind = Some(format!("{:?}", e.kind()));
            t.error_source = Some(error_source(e));
        } else if matches!(stage, "deadline" | "anchor_deadline" | "mesh_deadline") && t.error_source.is_none() {
            t.error_kind = Some("TimedOut".to_owned());
            t.error_source = Some("application_deadline");
        }
    }

    #[cfg(windows)]
    pub(super) fn begin_network_capture(&self) {
        let mut data = self.inner.lock().unwrap();
        data.attempts.entry(0).or_default().network_capture = Some(NetworkCapture {
            layer: "windivert_network_sniff",
            ingress_open: false,
            egress_open: false,
            packets: Vec::new(),
        });
    }

    #[cfg(windows)]
    pub(super) fn capture_opened(&self, ingress: bool, egress: bool) {
        let mut data = self.inner.lock().unwrap();
        if let Some(capture) = data.attempts.get_mut(&0).and_then(|a| a.network_capture.as_mut()) {
            capture.ingress_open = ingress;
            capture.egress_open = egress;
        }
    }

    #[cfg(windows)]
    pub(super) fn observe_packet(
        &self,
        local: SocketAddr,
        remote: SocketAddr,
        stage: &'static str,
        interface: Option<u32>,
        expected_ip: bool,
    ) {
        let mut data = self.inner.lock().unwrap();
        let Some(capture) = data.attempts.get_mut(&0).and_then(|a| a.network_capture.as_mut()) else { return };
        let packets = &mut capture.packets;
        if packets.len() >= 64
            || (!expected_ip && packets.iter().filter(|p| !p.expected_ip).count() >= 8)
            || packets.iter().any(|p| p.remote == remote && p.stage == stage && p.interface == interface)
        {
            return;
        }
        packets.push(ObservedPacket { local, remote, stage, elapsed_ms: self.elapsed(), interface, expected_ip });
    }
}

fn error_source(error: &io::Error) -> &'static str {
    if error.raw_os_error().is_some() {
        "os"
    } else if error.kind() == io::ErrorKind::TimedOut {
        "application_deadline"
    } else {
        "io"
    }
}

/// The owner emits exactly once, including when the surrounding task is cancelled.
pub(crate) struct RoundLog {
    pub trace: Trace,
    events: mpsc::Sender<Event>,
    pub(crate) mimic: Option<(crate::raw::Control, SocketAddr, bool)>,
    pub(crate) stun_lease: Option<watch::Receiver<StunLeaseStatus>>,
    #[cfg(windows)]
    mimic_watch: Option<super::wire::MimicWatch>,
}
impl RoundLog {
    pub(crate) fn new(trace: Trace, events: &mpsc::Sender<Event>) -> Self {
        Self {
            trace,
            events: events.clone(),
            mimic: None,
            stun_lease: None,
            #[cfg(windows)]
            mimic_watch: None,
        }
    }

    pub(crate) fn watch_mimic(
        &mut self, components: &std::path::Path, local: SocketAddr, peer: SocketAddr,
    ) {
        #[cfg(windows)]
        if let (SocketAddr::V4(local), SocketAddr::V4(peer)) = (local, peer) {
            self.mimic_watch = Some(super::wire::MimicWatch::open(components, local, *peer.ip(), &self.trace));
        }
        #[cfg(not(windows))]
        let _ = (components, local, peer);
    }
}
impl Drop for RoundLog {
    fn drop(&mut self) {
        #[cfg(windows)]
        drop(self.mimic_watch.take());
        let t = &self.trace;
        if t.inner.lock().unwrap().round.is_nil() {
            return;
        }
        if let Some((control, target, include_prepared)) = &self.mimic {
            let start = t.inner.lock().unwrap().start_unix_ms;
            control.visit_handshakes(target.ip(), start, |peer, stage, at, injected| {
                if *include_prepared || peer == *target {
                    t.at(0, control.source, peer, stage, at - start, None, injected);
                    if stage == "ticket_queued" && !include_prepared {
                        t.stage("ticket_queued");
                        t.close("ticket_handoff");
                    }
                }
            });
        }
        let mut data = t.inner.lock().unwrap();
        data.elapsed_ms = t.elapsed();
        for socket in data.attempts.values_mut().filter_map(|a| a.native_socket.as_mut()) {
            if socket.wait.status == "waiting" {
                socket.wait = SocketStep::new("ended_before_result", None);
            }
        }
        if let Some(status) = &self.stun_lease {
            data.stun_lease = Some(*status.borrow());
        }
        let event = Event::PunchSummary(serde_json::to_value(&*data).expect("serializable round"));
        if let Err(mpsc::error::TrySendError::Full(event)) = self.events.try_send(event) {
            let events = self.events.clone();
            tokio::spawn(async move {
                let _ = events.send(event).await;
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_steps_retain_submit_ttl_and_wait_errors_independently() -> io::Result<()> {
        use socket2::{Domain, Socket, Type};
        let trace = Trace::new(Uuid::new_v4(), "first_pair", "member", "tcp");
        let attempt = ConnectAttempt {
            socket: Socket::new(Domain::IPV4, Type::STREAM, None)?,
            start_error: Some(io::Error::from_raw_os_error(10061)),
            ttl_change: TtlChange::RestoreFailed(io::Error::from_raw_os_error(10022)),
            submitted_us: 0,
        };
        trace.native_submit(0, &attempt);
        let first = &trace.snapshot()["attempts"]["0"]["native_socket"];
        assert_eq!(first["connect_submit"]["errno"], 10061);
        assert_eq!(first["set_ttl"]["errno"], 10022);
        assert_eq!(first["wait"]["status"], "not_started");
        assert_eq!(attempt.into_socket().unwrap_err().raw_os_error(), Some(10061));
        let retry = ConnectAttempt { socket: Socket::new(Domain::IPV4, Type::STREAM, None)?,
            start_error: None, ttl_change: TtlChange::Unchanged, submitted_us: 0 };
        trace.native_submit(1, &retry);
        trace.native_wait(1, "failed", Some(&io::Error::from(io::ErrorKind::TimedOut)));
        let next = &trace.snapshot()["attempts"]["1"]["native_socket"];
        assert_eq!(next["connect_submit"]["status"], "submitted");
        assert_eq!(next["set_ttl"]["status"], "system_default");
        assert_eq!(next["wait"]["error_kind"], "TimedOut");
        Ok(())
    }

    #[test]
    fn candidate_reports_os_errors_and_application_deadlines_separately() {
        let local = "192.0.2.1:63432".parse().unwrap();
        let refused = "198.51.100.1:50001".parse().unwrap();
        let pending = "198.51.100.1:50002".parse().unwrap();
        let trace = Trace::new(Uuid::new_v4(), "first_pair", "member", "tcp");
        trace.attempt(0, "dial");
        trace.socket(0, local, refused, "socket_failed", Some(&io::Error::from_raw_os_error(10060)));
        trace.socket(0, local, pending, "deadline", None);
        let data = trace.snapshot();
        let sockets = data["attempts"]["0"]["sockets"].as_array().unwrap();
        assert_eq!(sockets[0]["error_source"], "os");
        assert_eq!(sockets[0]["errno"], 10060);
        assert_eq!(sockets[1]["error_source"], "application_deadline");
        assert_eq!(sockets[1]["error_kind"], "TimedOut");
        assert!(sockets[1]["errno"].is_null());
    }

    #[cfg(windows)]
    #[test]
    fn mimic_summary_separates_injection_and_passive_packets() {
        let local = "192.0.2.1:63432".parse().unwrap();
        let known = "198.51.100.1:50001".parse().unwrap();
        let other_port = "198.51.100.1:50002".parse().unwrap();
        let other_ip = "198.51.100.2:50002".parse().unwrap();
        let trace = Trace::new(Uuid::new_v4(), "first_pair", "dial", "mimic");
        let (sender, mut receiver) = mpsc::channel(1);
        let log = RoundLog::new(trace.clone(), &sender);
        trace.begin_network_capture();
        trace.capture_opened(true, true);
        trace.at(0, local, known, "tx_syn", 1, None, Some(48));
        trace.observe_packet(local, other_port, "rx_syn", Some(7), true);
        trace.observe_packet(local, other_ip, "rx_syn", Some(7), false);
        trace.observe_packet(local, known, "tx_syn", Some(7), true);
        drop(log);

        let Event::PunchSummary(data) = receiver.try_recv().unwrap() else { panic!("missing summary") };
        let attempt = &data["attempts"]["0"];
        assert_eq!(attempt["sockets"][0]["driver_injected_bytes"]["tx_syn"], 48);
        let packets = attempt["network_capture"]["packets"].as_array().unwrap();
        assert_eq!(packets.len(), 3);
        assert_eq!(packets[0]["remote"], other_port.to_string());
        assert_eq!(packets[1]["remote"], other_ip.to_string());
        assert_eq!(packets[1]["expected_ip"], false);
        assert_eq!(packets[2]["interface"], 7);
        assert!(packets[2].get("driver_injected_bytes").is_none());
    }
}
