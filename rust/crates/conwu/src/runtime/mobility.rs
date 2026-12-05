use super::{Event, Peer, Running};
use conwu_core::{identity::Profile, link};
use serde_json::json;
use std::{
    collections::HashMap,
    net::Ipv4Addr,
    time::{Duration, Instant},
};
use tokio::sync::mpsc;
use uuid::Uuid;

const DRAIN: Duration = Duration::from_millis(750);
const WARMUP_WINDOW: Duration = Duration::from_secs(102);
const COLLISION_GRACE: Duration = Duration::from_secs(15);
const WARMUP_RETRY: Duration = Duration::from_secs(30);
const HANDOFF_ACK: Duration = Duration::from_secs(4);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) struct Fingerprint {
    pub interface: u32,
    pub gateway: Option<Ipv4Addr>,
    pub local: Ipv4Addr,
    pub public: Ipv4Addr,
}

#[derive(Clone, Copy)]
pub(super) struct Goal {
    pub(super) id: Uuid,
    pub(super) began: Instant,
}

impl Goal {
    pub(super) fn deadline(self) -> tokio::time::Instant {
        (self.began + WARMUP_WINDOW).into()
    }
}

struct Warmup {
    id: Uuid,
    reason: &'static str,
    previous: String,
    began: Instant,
    candidate: Option<String>,
    committed: Option<Instant>,
    confirmed: Option<Instant>,
    flight: Option<Uuid>,
    grace: Option<Uuid>,
    direct_attempted: bool,
    last_stage: &'static str,
}

impl Warmup {
    fn within_window(&self) -> bool {
        self.began.elapsed() < WARMUP_WINDOW || self.flight.is_some()
            && self.grace.is_none_or(|id| self.flight == Some(id))
            && self.began.elapsed() < WARMUP_WINDOW + COLLISION_GRACE
    }
}

// Only an armed subround can borrow time from the handoff grace window.
pub(super) struct CollisionFlight<'a> {
    running: Option<&'a Running>,
    id: Uuid,
}

impl<'a> CollisionFlight<'a> {
    pub(super) fn begin(running: Option<&'a Running>, began: Option<Instant>, id: Uuid) -> anyhow::Result<Self> {
        let running = running.filter(|_| began.is_some());
        if let Some(running) = running
            && let Some(warm) = running.mobility.lock().unwrap().warmup.as_mut()
                .filter(|warm| Some(warm.began) == began)
        {
            anyhow::ensure!(warm.began.elapsed() < WARMUP_WINDOW, "预热截止后不能启动新碰撞子轮");
            warm.flight = Some(id);
        }
        Ok(Self { running, id })
    }

    pub(super) fn handoff(mut self) {
        self.running = None;
    }
}

impl Drop for CollisionFlight<'_> {
    fn drop(&mut self) {
        if let Some(running) = self.running
            && let Some(warm) = running.mobility.lock().unwrap().warmup.as_mut()
            && warm.flight == Some(self.id)
        {
            warm.flight = None;
        }
    }
}

pub(super) struct Mobility {
    fingerprint: Option<Fingerprint>,
    edm: bool,
    tighter: HashMap<Fingerprint, u8>,
    warmup: Option<Warmup>,
    last_remote: Option<Uuid>,
    cooldown: Instant,
    last_data: Instant,
}

impl Default for Mobility {
    fn default() -> Self {
        let now = Instant::now();
        Self {
            fingerprint: None,
            edm: false,
            tighter: HashMap::new(),
            warmup: None,
            last_remote: None,
            cooldown: now,
            last_data: now,
        }
    }
}

impl Mobility {
    pub(super) fn observed(&mut self, fingerprint: Fingerprint, edm: bool) {
        self.fingerprint = Some(fingerprint);
        self.edm = edm;
    }

    pub(super) fn interval(&self, mode: &str, path: Option<&str>) -> Duration {
        let base = if self.edm && path != Some("lan") && path != Some("ipv6") {
            12
        } else {
            20
        };
        // Mimic uses a 15 second idle boundary when accepting replacement SYNs.
        let base = if mode == "mimic" { base.min(12) } else { base };
        let reduction = self
            .fingerprint
            .and_then(|key| self.tighter.get(&key))
            .copied()
            .unwrap_or(0);
        Duration::from_secs((base - i64::from(reduction) * 4).max(5) as u64)
    }

    pub(super) fn data(&mut self) {
        self.last_data = Instant::now();
    }

    pub(super) fn idle_disconnected(&mut self, interval: Duration) -> bool {
        let Some(key) = self.fingerprint else {
            return false;
        };
        if self.last_data.elapsed() < interval {
            return false;
        }
        if self.tighter.len() >= 32
            && !self.tighter.contains_key(&key)
            && let Some(old) = self.tighter.keys().next().copied()
        {
            self.tighter.remove(&old);
        }
        let level = self.tighter.entry(key).or_default();
        let raised = *level < 3;
        *level = (*level + 1).min(3);
        raised
    }

    pub(super) fn goal(&self) -> Option<Goal> {
        self.warmup
            .as_ref()
            .filter(|warmup| warmup.confirmed.is_none() && warmup.within_window())
            .map(|warm| Goal { id: warm.id, began: warm.began })
    }

    #[cfg(test)]
    pub(super) fn expire_with_flight(&mut self, subround: Uuid) {
        let warm = self.warmup.as_mut().unwrap();
        assert_eq!(warm.flight, Some(subround));
        warm.began = Instant::now() - WARMUP_WINDOW;
    }

    pub(super) fn failed_round(&mut self, goal: Goal) {
        if let Some(warm) = self.warmup.as_mut().filter(|warm| warm.id == goal.id) { warm.flight = None; }
    }

    pub(super) fn try_direct_prewarm(&mut self) -> Option<Goal> {
        let warm = self.warmup.as_mut().filter(|warm| {
            warm.confirmed.is_none()
                && warm.began.elapsed() < WARMUP_WINDOW
                && !warm.direct_attempted
        })?;
        warm.direct_attempted = true;
        Some(Goal { id: warm.id, began: warm.began })
    }

    fn start(&mut self, id: Uuid, previous: String, reason: &'static str, remote: bool) -> bool {
        if remote {
            if self.last_remote == Some(id) {
                return false;
            }
            self.last_remote = Some(id);
        }
        if !remote && (Instant::now() < self.cooldown || self.warmup.is_some()) {
            return false;
        }
        if self
            .warmup
            .as_ref()
            .is_some_and(|warm| warm.id <= id || warm.committed.is_some())
        {
            return false;
        }
        self.warmup = Some(Warmup {
            id,
            previous,
            reason,
            began: Instant::now(),
            candidate: None,
            committed: None,
            confirmed: None,
            flight: None,
            grace: None,
            direct_attempted: false,
            last_stage: "started",
        });
        true
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Message {
    Prepare,
    Select,
    Ready,
    Commit,
    Committed,
}

impl Message {
    fn decode(bytes: &[u8]) -> Option<(Self, Uuid)> {
        let values: &[u8; 21] = bytes.try_into().ok()?;
        if &values[..4] != b"CWH1" {
            return None;
        }
        let kind = match values[4] {
            0 => Self::Prepare,
            1 => Self::Select,
            2 => Self::Ready,
            3 => Self::Commit,
            4 => Self::Committed,
            _ => return None,
        };
        let id = Uuid::from_bytes(values[5..].try_into().ok()?);
        (!id.is_nil()).then_some((kind, id))
    }

    fn send(self, peer: &mut Peer, profile: &Profile, route: &str, id: Uuid) {
        let Some(route) = peer
            .routes
            .get(route)
            .filter(|route| route.verified && !route.cancel.is_cancelled())
        else {
            return;
        };
        let mut bytes = [0; 21];
        bytes[..4].copy_from_slice(b"CWH1");
        bytes[4] = self as u8;
        bytes[5..].copy_from_slice(id.as_bytes());
        if let Ok(Some(frame)) = peer.link.control(&bytes)
            && let Ok(frame) = link::wrap(&profile.pair.network, &frame)
        {
            let _ = route.tx.try_send(frame);
        }
    }
}

fn initiator(profile: &Profile) -> bool {
    super::remote_member(profile).is_some_and(|peer| profile.member.slot < peer.slot)
}

fn record(events: &mpsc::Sender<Event>, network: &str, warm: &Warmup, status: &str) {
    record_status(events, network, warm, status, None);
}

fn record_status(events: &mpsc::Sender<Event>, network: &str, warm: &Warmup, status: &str, failure: Option<&str>) {
    let _ = events.try_send(Event::PathDiagnostic(json!({"event":"path_prewarm","network_id":network,
        "attempt":warm.id,"reason":warm.reason,"status":status,"elapsed_ms":warm.began.elapsed().as_millis(),
        "carrier":warm.candidate,"last_stage":warm.last_stage,"failure":failure,
        "grace_subround":warm.grace,"grace_ms":warm.grace.map(|_| warm.confirmed.unwrap_or_else(Instant::now)
            .saturating_duration_since(warm.began + WARMUP_WINDOW).as_millis())})));
}

fn available(peer: &Peer, route: &str) -> bool {
    peer.routes
        .get(route)
        .is_some_and(|route| route.verified && !route.cancel.is_cancelled())
}

pub(super) struct RouteDrain {
    attempt: Uuid,
    previous: String,
    replacement: String,
    deadline: Instant,
}

fn switch_route(peer: &mut Peer, warm: &mut Warmup, replacement: &str) {
    let now = Instant::now();
    warm.confirmed = Some(now);
    peer.chosen = Some(replacement.into());
    peer.drain = Some(RouteDrain {
        attempt: warm.id,
        previous: warm.previous.clone(),
        replacement: replacement.into(),
        deadline: now + DRAIN,
    });
}

pub(super) fn finish_drain(peer: &mut Peer, network: &str, events: &mpsc::Sender<Event>) {
    if peer
        .drain
        .as_ref()
        .is_some_and(|drain| drain.deadline <= Instant::now())
        && let Some(drain) = peer.drain.take()
    {
        let (status, reason) = if peer.chosen.as_deref() != Some(drain.replacement.as_str())
            || !available(peer, &drain.replacement)
        {
            ("drain_skipped", Some("replacement_no_longer_active"))
        } else if let Some(old) = peer.routes.get(&drain.previous).filter(|old| !old.cancel.is_cancelled()) {
            old.cancel.cancel();
            ("drain_finished", None)
        } else {
            ("drain_finished", Some("old_carrier_already_closed"))
        };
        let _ = events.try_send(Event::PathDiagnostic(json!({"event":"path_prewarm","network_id":network,
            "attempt":drain.attempt,"status":status,"reason":reason,"old_carrier":drain.previous,
            "carrier":drain.replacement,"elapsed_ms":(drain.deadline - DRAIN).elapsed().as_millis()})));
    }
}

impl Running {
    pub(super) fn prewarm_progress(&self, goal: Goal, events: &mpsc::Sender<Event>, status: &'static str, mut detail: serde_json::Value) {
        if let Some(warm) = self.mobility.lock().unwrap().warmup.as_mut().filter(|warm| warm.id == goal.id && warm.confirmed.is_none()) {
            warm.last_stage = status;
        }
        detail["event"] = json!("path_prewarm");
        detail["network_id"] = json!(self.config.read().unwrap().id);
        detail["attempt"] = json!(goal.id);
        detail["status"] = json!(status);
        detail["elapsed_ms"] = json!(goal.began.elapsed().as_millis());
        let _ = events.try_send(Event::PathDiagnostic(detail));
    }

    pub(super) fn accept_peer_prewarm(&self, id: Uuid, events: &mpsc::Sender<Event>) {
        let network = self.config.read().unwrap().clone();
        if network.paused || !network.enabled || self.pair_delivery_pending() {
            return;
        }
        let mut guard = self.peer.lock().unwrap();
        let Some(peer) = guard.as_mut() else {
            return;
        };
        let Some(old) = peer.chosen.clone().filter(|route| peer.link.connected() && available(peer, route)) else {
            return;
        };
        let mut mobility = self.mobility.lock().unwrap();
        if mobility.start(id, old, "peer_requested", true) {
            record(
                events,
                &network.id,
                mobility.warmup.as_ref().unwrap(),
                "started",
            );
            self.reconnect.lock().unwrap().reset();
            self.refresh.notify_one();
        }
    }

    pub(super) fn request_prewarm(&self, reason: &'static str, events: &mpsc::Sender<Event>) {
        let network = self.config.read().unwrap().clone();
        if network.paused || !network.enabled || self.pair_delivery_pending() {
            return;
        }
        let Some(profile) = &network.profile else {
            return;
        };
        let mut guard = self.peer.lock().unwrap();
        let Some(peer) = guard.as_mut() else {
            return;
        };
        self.request_prewarm_on(peer, profile, &network.id, reason, events);
    }

    pub(super) fn request_prewarm_on(
        &self,
        peer: &mut Peer,
        profile: &Profile,
        network: &str,
        reason: &'static str,
        events: &mpsc::Sender<Event>,
    ) {
        let Some(prior) = peer.chosen.clone().filter(|route| peer.link.connected() && available(peer, route)) else {
            return;
        };
        let mut mobility = self.mobility.lock().unwrap();
        let id = Uuid::new_v4();
        if mobility.start(id, prior.clone(), reason, false) {
            record(
                events,
                network,
                mobility.warmup.as_ref().unwrap(),
                "started",
            );
            Message::Prepare.send(peer, profile, &prior, id);
            self.reconnect.lock().unwrap().reset();
            self.refresh.notify_one();
        }
    }

    pub(super) fn warmup_control(
        &self,
        peer: &mut Peer,
        profile: &Profile,
        network: &str,
        route: &str,
        data: &[u8],
        events: &mpsc::Sender<Event>,
    ) -> bool {
        let Some((message, id)) = Message::decode(data) else {
            return false;
        };
        if !available(peer, route) {
            return true;
        }
        let mut mobility = self.mobility.lock().unwrap();
        if message == Message::Prepare {
            if peer.chosen.as_deref() == Some(route)
                && mobility.start(id, route.into(), "peer_requested", true)
            {
                record(
                    events,
                    network,
                    mobility.warmup.as_ref().unwrap(),
                    "started",
                );
                self.reconnect.lock().unwrap().reset();
                self.refresh.notify_one();
            }
            return true;
        }
        let Some(warm) = mobility.warmup.as_mut().filter(|warm| {
            warm.id == id && (warm.confirmed.is_some() || warm.within_window())
                && warm.previous != route
                && peer
                    .routes
                    .get(route)
                    .is_some_and(|route| route.opened >= warm.began)
        }) else {
            return true;
        };
        let leader = initiator(profile);
        match message {
            Message::Select if !leader && warm.committed.is_none() => {
                if warm.candidate.as_deref() != Some(route) {
                    warm.candidate = Some(route.into());
                    warm.last_stage = "replacement_authenticated";
                    record(events, network, warm, warm.last_stage);
                }
                Message::Ready.send(peer, profile, route, id);
            }
            Message::Ready if leader && warm.candidate.as_deref() == Some(route) => {
                if warm.committed.is_none() {
                    warm.committed = Some(Instant::now());
                }
                Message::Commit.send(peer, profile, route, id);
            }
            Message::Commit if !leader && warm.candidate.as_deref() == Some(route) => {
                Message::Committed.send(peer, profile, route, id);
                if warm.confirmed.is_none() {
                    warm.committed = Some(Instant::now());
                    switch_route(peer, warm, route);
                    record(events, network, warm, "switched");
                }
            }
            Message::Committed
                if leader
                    && warm.candidate.as_deref() == Some(route)
                    && warm.committed.is_some()
                    && warm.confirmed.is_none() =>
            {
                switch_route(peer, warm, route);
                record(events, network, warm, "switched");
            }
            _ => {}
        }
        true
    }

    pub(super) fn service_prewarm(
        &self,
        peer: &mut Peer,
        profile: &Profile,
        network: &str,
        events: &mpsc::Sender<Event>,
    ) {
        let mut mobility = self.mobility.lock().unwrap();
        let Some(warm) = mobility.warmup.as_mut() else {
            return;
        };
        let selected = warm
            .candidate
            .as_deref()
            .filter(|route| available(peer, route));
        if warm.confirmed.is_none() && selected.is_none()
            && (!peer.link.connected() || !available(peer, &warm.previous))
        {
            // With the active path gone, let the next discovery pass run
            // ordinary recovery. An admitted round can still authenticate.
            record_status(events, network, warm, "recovering", Some("active_path_lost"));
            mobility.warmup = None;
            mobility.cooldown = Instant::now() + WARMUP_RETRY;
            self.reconnect.lock().unwrap().resume_after_prewarm();
            self.refresh.notify_one();
            return;
        }
        if warm.confirmed.is_none() && warm.began.elapsed() >= WARMUP_WINDOW
            && warm.grace.is_none() && warm.flight.is_some() && warm.within_window()
        {
            warm.grace = warm.flight;
            record(events, network, warm, "inflight_collision_grace");
        }
        if warm.committed.is_some() && selected.is_none()
            || warm.confirmed.is_none()
                && (!warm.within_window()
                    || warm.committed.is_some_and(|at| at.elapsed() >= HANDOFF_ACK))
        {
            if available(peer, &warm.previous) {
                peer.chosen = Some(warm.previous.clone());
            }
            if let Some(route) = selected.and_then(|id| peer.routes.get(id)) {
                route.cancel.cancel();
            }
            let failure = if selected.is_none() && warm.committed.is_some() { "replacement_closed" }
                else if warm.committed.is_some_and(|at| at.elapsed() >= HANDOFF_ACK) { "handoff_ack_timeout" }
                else if warm.grace.is_some() { "collision_grace_ended" } else { "warmup_deadline" };
            record_status(events, network, warm, "failed", Some(failure));
            mobility.warmup = None;
            mobility.cooldown = Instant::now() + WARMUP_RETRY;
            self.reconnect.lock().unwrap().reset();
            self.refresh.notify_one();
            return;
        }
        if let Some(confirmed) = warm.confirmed {
            if confirmed.elapsed() >= HANDOFF_ACK {
                mobility.warmup = None;
                mobility.cooldown = Instant::now() + WARMUP_RETRY;
            }
            return;
        }
        if let Some(route) = selected.filter(|_| warm.committed.is_some()) {
            Message::Commit.send(peer, profile, route, warm.id);
            return;
        }
        Message::Prepare.send(peer, profile, &warm.previous, warm.id);
        if initiator(profile) {
            if selected.is_none() {
                warm.candidate = peer
                    .routes
                    .iter()
                    .find(|(id, route)| {
                        **id != warm.previous
                            && route.opened >= warm.began
                            && route.verified
                            && !route.cancel.is_cancelled()
                    })
                    .map(|(id, _)| id.clone());
                if warm.candidate.is_some() {
                    warm.last_stage = "replacement_authenticated";
                    record(events, network, warm, warm.last_stage);
                }
            }
            if let Some(route) = &warm.candidate {
                Message::Select.send(peer, profile, route, warm.id);
            }
        }
    }
}

#[cfg(test)]
#[test]
fn grace_requires_the_same_armed_subround_and_ends_at_the_absolute_deadline() {
    let mut mobility = Mobility::default();
    assert!(mobility.start(Uuid::new_v4(), "old".into(), "test", false));
    let flight = Uuid::new_v4();
    let warm = mobility.warmup.as_mut().unwrap();
    warm.began -= WARMUP_WINDOW;
    assert!(!warm.within_window());
    warm.flight = Some(flight);
    assert!(warm.within_window());
    warm.grace = Some(flight);
    warm.flight = Some(Uuid::new_v4());
    assert!(!warm.within_window());
    warm.flight = Some(flight);
    warm.began -= COLLISION_GRACE;
    assert!(!warm.within_window());
}

#[cfg(test)]
#[test]
fn idle_failures_tighten_only_the_current_fingerprint() {
    let base = Fingerprint {
        interface: 2,
        gateway: Some(Ipv4Addr::new(10, 0, 0, 1)),
        local: Ipv4Addr::new(10, 0, 0, 4),
        public: Ipv4Addr::new(198, 51, 100, 8),
    };
    let hotspot = Fingerprint {
        interface: 3,
        ..base
    };
    let mut state = Mobility::default();
    state.observed(base, false);
    assert_eq!(state.interval("tcp", Some("ipv4")), Duration::from_secs(20));
    state.observed(hotspot, true);
    assert_eq!(state.interval("tcp", Some("ipv4")), Duration::from_secs(12));
    assert!(!state.idle_disconnected(Duration::from_secs(12)));
    state.last_data -= Duration::from_secs(20);
    assert!(state.idle_disconnected(Duration::from_secs(12)));
    assert_eq!(state.interval("tcp", Some("ipv4")), Duration::from_secs(8));
    state.observed(base, false);
    assert_eq!(state.interval("tcp", Some("ipv4")), Duration::from_secs(20));
    state.observed(hotspot, true);
    assert_eq!(state.interval("tcp", Some("ipv4")), Duration::from_secs(8));
}

#[cfg(test)]
#[tokio::test]
async fn expired_collision_grace_keeps_the_authenticated_tcp_path_carrying_data() -> anyhow::Result<()> {
    use super::tcp_prediction::{tests::install_peer_with_listener, wait_for_member_link};
    use std::net::SocketAddr;

    let host = crate::tests::app().await?;
    let guest = crate::tests::app().await?;
    let mut owner = Profile::create("tcp")?;
    let member = Profile::import(&owner.issue(None)?.export()?)?;
    let a = install_peer_with_listener(&host, owner.clone(), true, "tcp").await?;
    let b = install_peer_with_listener(&guest, member.clone(), false, "tcp").await?;
    let network = a.config.read().unwrap().id.clone();
    let endpoint = SocketAddr::from((Ipv4Addr::LOCALHOST, b.config.read().unwrap().settings.listen_port));
    let pipe = crate::transport::connect(endpoint, &a.cancel).await?;
    host.engine.tracker.spawn(host.engine.clone().serve(pipe, "tcp".into(), endpoint, Some(network.clone())));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    assert!(wait_for_member_link(&a, deadline, None).await && wait_for_member_link(&b, deadline, None).await);
    let (events, mut records) = mpsc::channel(4);
    let subround = Uuid::new_v4();
    {
        let mut peer = a.peer.lock().unwrap();
        let peer = peer.as_mut().unwrap();
        let old = peer.chosen.clone().unwrap();
        let request = a.reconnect.lock().unwrap().report().0;
        {
            let mut mobility = a.mobility.lock().unwrap();
            assert!(mobility.start(Uuid::new_v4(), old.clone(), "fixture_changed", false));
            let warm = mobility.warmup.as_mut().unwrap();
            warm.flight = Some(subround);
            warm.began -= WARMUP_WINDOW;
        }
        a.service_prewarm(peer, &owner, &network, &events);
        assert!(!request.is_cancelled());
        a.mobility.lock().unwrap().warmup.as_mut().unwrap().began -= COLLISION_GRACE;
        a.service_prewarm(peer, &owner, &network, &events);
        assert!(request.is_cancelled());
        assert!(a.mobility.lock().unwrap().goal().is_none());
        assert_eq!(peer.chosen.as_ref(), Some(&old));
        assert!(available(peer, &old));
    }
    let Event::PathDiagnostic(extended) = records.try_recv()? else { unreachable!() };
    let Event::PathDiagnostic(expired) = records.try_recv()? else { unreachable!() };
    assert_eq!(extended["status"], "inflight_collision_grace");
    assert_eq!(expired["failure"], "collision_grace_ended");
    assert_eq!(expired["grace_subround"], subround.to_string());
    assert!(expired["grace_ms"].as_u64().unwrap() >= 15_000);

    let packet = crate::tests::packet(owner.local_ip()?, member.local_ip()?, 7);
    a.memory.as_ref().unwrap().inject(packet.clone())?;
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let received = b.memory.as_ref().unwrap().drain();
            if !received.is_empty() { assert_eq!(received, [packet]); break; }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }).await?;
    tokio::try_join!(host.engine.shutdown(), guest.engine.shutdown())?;
    Ok(())
}

#[cfg(test)]
#[tokio::test]
async fn phantun_path_loss_restarts_waiting_reports_and_keeps_an_admitted_round() -> anyhow::Result<()> {
    use super::{reconnect::RoundOutcome, tcp_prediction::tests::install_peer_with_listener};

    let app = crate::tests::app().await?;
    let mut profile = Profile::create("phantun")?;
    profile.issue(None)?;
    let running = install_peer_with_listener(&app, profile.clone(), true, "tcp").await?;
    let network = running.config.read().unwrap().id.clone();
    let (events, mut received) = mpsc::channel(4);

    for admitted in [false, true] {
        let attempt = Uuid::new_v4();
        let round = Uuid::new_v4();
        assert!(running.mobility.lock().unwrap().start(attempt, "closed-carrier".into(), "keepalive_loss", true));
        let (request, _) = running.reconnect.lock().unwrap().report();
        if admitted {
            let mut reconnect = running.reconnect.lock().unwrap();
            let peer_boot = Some(Uuid::new_v4());
            assert!(reconnect.begin(round, peer_boot, &request).is_ok());
            reconnect.preserve_collision_round(peer_boot);
        }
        {
            let mut peer = running.peer.lock().unwrap();
            running.service_prewarm(peer.as_mut().unwrap(), &profile, &network, &events);
        }
        assert!(running.mobility.lock().unwrap().goal().is_none());
        assert_eq!(request.is_cancelled(), !admitted);
        let Event::PathDiagnostic(fields) = received.try_recv()? else { unreachable!() };
        assert_eq!(fields["status"], "recovering");
        assert_eq!(fields["failure"], "active_path_lost");
        if admitted {
            let mut reconnect = running.reconnect.lock().unwrap();
            reconnect.complete(round, &request, RoundOutcome::Connected);
            assert_eq!(reconnect.report().1, Some(round));
        }
    }
    app.engine.shutdown().await
}
