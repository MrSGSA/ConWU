use crate::{discovery::direct_paths::{DirectPaths, normalize_endpoint}, model::Settings, runtime::remote_member};
use conwu_core::{identity::Profile, metadata::Snapshot};
use std::{net::SocketAddr, time::Duration};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

const RETRY_DELAYS: [u64; 5] = [2, 4, 8, 16, 32];
const RESAMPLE_DELAY: u64 = 2;
const BACKGROUND_RETRY_DELAY: u64 = 15;
const NATIVE_RESAMPLE_DELAYS: [u64; 5] = [2, 4, 4, 8, 15];
const ABSENT_PEER_SLOWDOWN: Duration = Duration::from_secs(60);
const LONG_OUTAGE: Duration = Duration::from_secs(300);
const LONG_RETRY_DELAY: Duration = Duration::from_secs(60);
const PRESENCE_POLL: Duration = Duration::from_secs(5);
const RECENT_PHANTUN_SOURCE_PORTS: usize = 8;
const FRESH_PHANTUN_ATTEMPTS: u8 = 3;

pub(super) fn worker_retry_delay(failures: &mut usize) -> Duration {
    let delay = RETRY_DELAYS.get(*failures).map_or(LONG_RETRY_DELAY, |&seconds| Duration::from_secs(seconds));
    *failures = (*failures + 1).min(RETRY_DELAYS.len());
    delay
}

pub(super) struct ListenerRetry {
    failures: usize,
    due: Instant,
    starting: bool,
}

impl Default for ListenerRetry {
    fn default() -> Self { Self { failures: 0, due: Instant::now(), starting: false } }
}

impl ListenerRetry {
    pub(super) fn begin(&mut self, now: Instant) -> bool {
        if self.starting || now < self.due { return false; }
        self.due = now + worker_retry_delay(&mut self.failures);
        self.starting = true;
        true
    }

    pub(super) fn finished(&mut self) { self.starting = false; }
    pub(super) fn wake(&mut self) { self.due = Instant::now(); }
    pub(super) fn authenticated(&mut self) {
        self.failures = 0;
        self.wake();
    }
}

pub(super) fn same_local_settings(previous: &Settings, next: &Settings) -> bool {
    let mut previous = previous.clone();
    // Received announcements update these fields even when the local path
    // and the peer's transport endpoints have not changed.
    for key in ["peerMetadataRevision", "coordinatorEndpoints"] {
        if let Some(value) = next.extra.get(key) {
            previous.extra.insert(key.into(), value.clone());
        } else {
            previous.extra.remove(key);
        }
    }
    &previous == next
}

#[derive(Clone, Copy, Debug)]
pub(super) enum RoundOutcome {
    Connected,
    CandidatesTried,
    Resample,
    NativeResample,
    NativeCollisionMiss,
    RawTimedOut,
    Cooldown,
}

#[derive(PartialEq, Eq)]
pub(super) struct PeerPresence {
    revision: i64,
    device: String,
    boot: Option<Uuid>,
    endpoints: Vec<SocketAddr>,
    paused: bool,
    direct_paths: Option<DirectPaths>,
    gateway: Option<SocketAddr>,
    expires: i64,
    pub(super) prewarm: Option<Uuid>,
}

impl PeerPresence {
    pub(super) fn read(profile: &Profile, snapshot: &Snapshot) -> Option<Self> {
        conwu_core::metadata::successor(&snapshot.directory, profile.directory.as_ref()?).ok()?;
        let peer = remote_member(profile)?;
        if !snapshot.directory.members.contains(&peer) {
            return None;
        }
        let envelope = snapshot.nodes.iter().find(|node| node.slot == peer.slot && node.device == peer.device)?;
        let announcement = envelope.open(profile, &peer).ok()?;
        let endpoints = effective_endpoints(announcement.existing_endpoints.into_iter().flatten()
            .chain([announcement.endpoint]).filter_map(|endpoint| endpoint.parse().ok()));
        let direct_paths = announcement.direct_paths.and_then(|value| serde_json::from_value::<DirectPaths>(value).ok())
            .filter(DirectPaths::valid).map(|mut paths| {
                paths.lan.sort_unstable();
                paths.lan.dedup();
                paths
            });
        let gateway = announcement.gateway_endpoint.and_then(|text| text.parse::<SocketAddr>().ok())
            .filter(|endpoint| endpoint.is_ipv4() && crate::discovery::public(endpoint.ip()));
        let prewarm = announcement.traversal.as_ref().and_then(|value| value["Prewarm"].as_str()?.parse::<Uuid>().ok())
            .filter(|id| !id.is_nil() && announcement.expires > conwu_core::unix_seconds());
        Some(Self { revision: envelope.revision, device: peer.device, boot: announcement.boot_id,
            endpoints, paused: announcement.connection_paused, direct_paths, gateway, expires: announcement.expires, prewarm })
    }
}

fn effective_endpoints(endpoints: impl IntoIterator<Item = SocketAddr>) -> Vec<SocketAddr> {
    let mut endpoints: Vec<_> = endpoints.into_iter().map(normalize_endpoint)
        .filter(|endpoint| !endpoint.ip().is_unspecified() && endpoint.port() != 0).collect();
    endpoints.sort_unstable();
    endpoints.dedup();
    endpoints
}

struct PhantunEntrySources {
    configured: u16,
    recent: Vec<u16>,
    fresh_attempts: u8,
}

pub(super) struct Reconnect {
    peer: Option<PeerPresence>,
    fallback_endpoints: Vec<SocketAddr>,
    fallback_boot: Option<Uuid>,
    epoch: CancellationToken,
    failures: usize,
    due: Instant,
    standalone_due: Instant,
    standalone_failures: usize,
    peer_ready: Instant,
    failure_started: Option<Instant>,
    presence_only: bool,
    round: Option<Uuid>,
    finished: Option<Uuid>,
    collision_peer_boot: Option<Uuid>,
    native_resamples: usize,
    native_collision_misses: u8,
    fast_native_poll: bool,
    direct_paths_exhausted: bool,
    private_raw: bool,
    retire_raw_listener: bool,
    phantun_entry_sources: Option<PhantunEntrySources>,
    reflexive: Option<(SocketAddr, Instant)>,
    last_ipv6_open: Option<Instant>,
}

impl Default for Reconnect {
    fn default() -> Self {
        let now = Instant::now();
        Self { peer: None, fallback_endpoints: Vec::new(), fallback_boot: None,
            epoch: CancellationToken::new(), failures: 0,
            due: now, standalone_due: now, standalone_failures: 0, peer_ready: now, failure_started: None, presence_only: false,
            round: None, finished: None, collision_peer_boot: None, native_resamples: 0, native_collision_misses: 0,
            fast_native_poll: false, direct_paths_exhausted: false, private_raw: false, retire_raw_listener: false,
            phantun_entry_sources: None, reflexive: None, last_ipv6_open: None }
    }
}

impl Reconnect {
    pub(super) fn reset(&mut self) {
        self.epoch.cancel();
        self.epoch = CancellationToken::new();
        let now = Instant::now();
        self.due = now;
        self.standalone_due = now;
        self.standalone_failures = 0;
        self.peer_ready = now;
        self.presence_only = false;
        self.round = None;
        self.finished = None;
        self.collision_peer_boot = None;
        self.native_collision_misses = 0;
        self.native_resamples = 0;
        self.fast_native_poll = false;
        self.direct_paths_exhausted = false;
        self.private_raw = false;
        self.retire_raw_listener = false;
    }

    pub(super) fn resume_after_prewarm(&mut self) {
        // A ready member round already has signed endpoints and its own deadline.
        if self.round.is_some() && self.round != self.finished { return; }
        let finished = self.finished;
        self.reset();
        self.finished = finished;
    }

    /// Return whether to wake discovery and whether the prior link is stale.
    pub(super) fn update_peer(&mut self, next: PeerPresence, prewarming: bool) -> (bool, bool) {
        if self.peer.as_ref().is_some_and(|peer| peer.device == next.device && next.revision <= peer.revision) {
            return (false, false);
        }
        let restarted = self.peer.as_ref().is_some_and(|peer| peer.device == next.device
            && peer.boot.is_some() && next.boot.is_some() && peer.boot != next.boot);
        let changed = self.peer.as_ref().is_none_or(|peer| peer.device != next.device || peer.boot != next.boot
            || peer.endpoints != next.endpoints || peer.paused != next.paused
            || peer.direct_paths != next.direct_paths || peer.gateway != next.gateway);
        // Announcements refresh the primary STUN port independently of
        // an active collision's signed endpoints and temporary opener ports.
        let collision_active = self.collision_peer_boot.is_some() && self.collision_peer_boot == next.boot;
        let prewarm_active = prewarming && self.peer.as_ref().is_some_and(|peer| peer.boot == next.boot);
        let preserve = (collision_active || prewarm_active)
            && !next.paused && self.peer.as_ref().is_none_or(|peer| peer.device == next.device && !peer.paused)
            && !restarted;
        let new_prewarm = next.prewarm.is_some() && self.peer.as_ref().is_none_or(|peer| peer.prewarm != next.prewarm);
        self.peer = Some(next);
        if restarted { self.reflexive = None; }
        if changed && !preserve { self.reset(); }
        (changed || new_prewarm, restarted)
    }

    pub(super) fn update_fallback(&mut self, endpoints: &[SocketAddr], boot: Option<Uuid>) -> bool {
        let endpoints = effective_endpoints(endpoints.iter().copied());
        let endpoint_changed = !endpoints.is_empty() && endpoints != self.fallback_endpoints;
        let boot_changed = boot.is_some() && boot != self.fallback_boot;
        if endpoint_changed { self.fallback_endpoints = endpoints; }
        if boot_changed { self.fallback_boot = boot; }
        if endpoint_changed || boot_changed { self.reset(); }
        endpoint_changed || boot_changed
    }

    pub(super) fn delay(&self) -> Duration {
        self.due.saturating_duration_since(Instant::now())
    }

    pub(super) fn standalone_ready(&self) -> bool {
        self.delay().is_zero() && Instant::now() >= self.standalone_due
    }

    pub(super) fn standalone_failed(&mut self, request: &CancellationToken, coordinated: bool) {
        if request.is_cancelled() { return; }
        if coordinated {
            // A stale direct endpoint says nothing about the signed rendezvous service.
            self.standalone_due = Instant::now() + worker_retry_delay(&mut self.standalone_failures);
        } else {
            self.worker_failed(request);
        }
    }

    pub(super) fn worker_failed(&mut self, request: &CancellationToken) {
        if request.is_cancelled() { return; }
        let delay = worker_retry_delay(&mut self.failures);
        self.schedule(delay, false);
    }

    pub(super) fn raw_source_port(
        &mut self,
        settings: &Settings,
        mode: &str,
        endpoint: SocketAddr,
    ) -> anyhow::Result<u16> {
        let configured = settings.source_port;
        if !matches!(mode, "phantun" | "conwutun") || !settings.existing_only() || !endpoint.is_ipv4()
            || !crate::discovery::public(endpoint.ip())
        {
            return Ok(configured);
        }

        // The public receiver can accept a fresh tuple while the old one is
        // still active and the NAT is no longer returning its traffic.
        let Some(sources) = self.phantun_entry_sources.as_mut().filter(|sources| sources.configured == configured) else {
            self.phantun_entry_sources = Some(PhantunEntrySources { configured, recent: Vec::new(), fresh_attempts: 0 });
            return Ok(configured);
        };
        if sources.fresh_attempts == FRESH_PHANTUN_ATTEMPTS {
            // Keep retrying entries that require the configured source port.
            sources.fresh_attempts = 0;
            return Ok(configured);
        }
        let mut excluded = vec![configured, settings.listen_port];
        excluded.extend_from_slice(&sources.recent);
        let port = crate::raw::free_tcp_excluding(&excluded)?;
        if sources.recent.len() == RECENT_PHANTUN_SOURCE_PORTS {
            sources.recent.remove(0);
        }
        sources.recent.push(port);
        sources.fresh_attempts += 1;
        Ok(port)
    }

    pub(super) fn direct_paths(&self) -> Option<DirectPaths> {
        self.peer.as_ref().filter(|peer| !peer.paused && peer.expires > conwu_core::unix_seconds())?
            .direct_paths.clone().filter(|paths| !paths.is_empty())
    }

    pub(super) fn gateway_endpoint(&self) -> Option<SocketAddr> {
        let peer = self.peer.as_ref().filter(|peer| !peer.paused && peer.expires > conwu_core::unix_seconds())?;
        peer.gateway
    }

    pub(super) fn shared_public_ipv4(&self, local: Option<SocketAddr>) -> bool {
        let Some(local) = local.filter(|endpoint| endpoint.is_ipv4() && crate::discovery::public(endpoint.ip()))
        else { return false; };
        self.peer.as_ref().is_some_and(|peer| !peer.paused && peer.expires > conwu_core::unix_seconds()
            && peer.endpoints.iter().any(|endpoint| endpoint.ip() == local.ip()))
    }

    pub(super) fn reflexive_endpoint(&self) -> Option<SocketAddr> {
        self.reflexive.filter(|(_, expires)| *expires > Instant::now()).map(|(endpoint, _)| endpoint)
    }
    pub(super) fn begin_ipv6_open(&mut self) -> bool {
        if self.last_ipv6_open.is_some_and(|at| at.elapsed() < Duration::from_secs(30)) { return false; }
        self.last_ipv6_open = Some(Instant::now());
        true
    }

    pub(super) fn authenticated_endpoint(&mut self, endpoint: SocketAddr, known: &[String]) -> bool {
        let endpoint = normalize_endpoint(endpoint);
        if !conwu_core::code::valid_endpoint(&endpoint)
            || known.iter().any(|text| text.parse::<SocketAddr>().ok() == Some(endpoint))
            || self.peer.as_ref().is_some_and(|peer| peer.endpoints.contains(&endpoint)
                || peer.gateway == Some(endpoint)
                || peer.direct_paths.as_ref().is_some_and(|paths| paths.lan.contains(&endpoint) || paths.ipv6 == Some(endpoint)))
        {
            return false;
        }
        let changed = self.reflexive_endpoint() != Some(endpoint);
        self.reflexive = Some((endpoint, Instant::now() + Duration::from_secs(120)));
        changed
    }

    #[cfg(test)]
    pub(super) fn untried_direct_paths(&self) -> Option<DirectPaths> {
        if self.direct_paths_exhausted { None } else { self.direct_paths() }
    }

    pub(super) fn allow_ipv4_after_direct_paths(&mut self, request: &CancellationToken) {
        if !request.is_cancelled() {
            self.direct_paths_exhausted = true;
        }
    }

    pub(super) fn presence_delay(&self) -> Option<Duration> {
        let delay = self.delay();
        (self.presence_only && !delay.is_zero()).then(|| delay.min(PRESENCE_POLL))
    }

    pub(super) fn waiting_for_peer(&mut self, request: &CancellationToken) {
        if request.is_cancelled() { return; }
        let absent = self.peer_ready.elapsed();
        let delay = if absent >= LONG_OUTAGE { LONG_RETRY_DELAY }
            else if absent >= ABSENT_PEER_SLOWDOWN { Duration::from_secs(BACKGROUND_RETRY_DELAY) }
            else { return; };
        self.due = Instant::now() + delay;
        self.presence_only = true;
    }

    pub(super) fn disconnected(&mut self) {
        self.peer_ready = Instant::now();
        self.direct_paths_exhausted = false;
    }

    pub(super) fn report(&self) -> (CancellationToken, Option<Uuid>) {
        (self.epoch.child_token(), self.finished)
    }

    pub(super) fn fast_native_poll(&self) -> Option<Duration> {
        self.fast_native_poll.then(|| self.delay())
    }

    pub(super) fn retry_native_collision(&self) -> bool { self.fast_native_poll && self.native_collision_misses > 0 }

    pub(super) fn take_fast_native_poll(&mut self) -> bool {
        self.delay().is_zero() && std::mem::take(&mut self.fast_native_poll)
    }

    pub(super) fn private_raw(&self) -> bool { self.private_raw }
    pub(super) fn retiring_raw_listener(&self) -> bool { self.retire_raw_listener }
    pub(super) fn retire_raw_listener(&mut self, needed: bool) { self.retire_raw_listener = needed; }

    pub(super) fn begin(&mut self, round: Uuid, peer_boot: Option<Uuid>, request: &CancellationToken) -> Result<(), &'static str> {
        if request.is_cancelled() { return Err("report_cancelled"); }
        if !self.delay().is_zero() { return Err("retry_backoff"); }
        if self.round == Some(round) { return Err("round_already_seen"); }
        if let Some(peer) = &self.peer {
            if peer.paused { return Err("peer_paused"); }
            if peer.boot.is_some() && peer_boot.is_some() && peer.boot != peer_boot { return Err("peer_boot_changed"); }
        }
        self.round = Some(round);
        self.collision_peer_boot = None;
        self.peer_ready = Instant::now();
        Ok(())
    }

    pub(super) fn preserve_collision_round(&mut self, peer_boot: Option<Uuid>) {
        self.collision_peer_boot = peer_boot;
    }

    pub(super) fn complete(&mut self, round: Uuid, request: &CancellationToken, outcome: RoundOutcome) {
        if request.is_cancelled() || self.round != Some(round) { return; }
        self.finished = Some(round);
        self.collision_peer_boot = None;
        self.fast_native_poll = false;
        if !matches!(outcome, RoundOutcome::NativeCollisionMiss) { self.native_collision_misses = 0; }
        if !matches!(outcome, RoundOutcome::NativeResample) {
            self.native_resamples = 0;
        }
        if matches!(outcome, RoundOutcome::RawTimedOut) && !self.private_raw {
            self.private_raw = true;
            self.retire_raw_listener = true;
        }
        let delay = match outcome {
            RoundOutcome::Connected => { self.connected(); return; }
            RoundOutcome::NativeCollisionMiss => {
                self.native_collision_misses = self.native_collision_misses.saturating_add(1);
                self.fast_native_poll = self.native_collision_misses < 3;
                if self.fast_native_poll { Duration::from_secs(1) } else { worker_retry_delay(&mut self.failures) }
            }
            RoundOutcome::NativeResample => {
                let delay = NATIVE_RESAMPLE_DELAYS.get(self.native_resamples).copied().unwrap_or(BACKGROUND_RETRY_DELAY);
                self.native_resamples = (self.native_resamples + 1).min(NATIVE_RESAMPLE_DELAYS.len());
                self.fast_native_poll = delay <= 4;
                Duration::from_secs(delay)
            }
            RoundOutcome::Cooldown => {
                self.failures = RETRY_DELAYS.len();
                Duration::from_secs(BACKGROUND_RETRY_DELAY)
            }
            RoundOutcome::CandidatesTried | RoundOutcome::RawTimedOut => worker_retry_delay(&mut self.failures),
            RoundOutcome::Resample if self.failures >= RETRY_DELAYS.len() => LONG_RETRY_DELAY,
            RoundOutcome::Resample => Duration::from_secs(RESAMPLE_DELAY),
        };
        self.schedule(delay, matches!(outcome, RoundOutcome::Cooldown));
        tracing::debug!(%round, ?outcome, effective_rounds = self.failures,
            delay = self.delay().as_secs_f64(), "成员重连轮次结束");
    }

    fn schedule(&mut self, delay: Duration, presence_only: bool) {
        let now = Instant::now();
        let long_failure = now.duration_since(*self.failure_started.get_or_insert(now)) >= LONG_OUTAGE;
        let delay = if long_failure { LONG_RETRY_DELAY } else { delay };
        self.due = now + delay;
        self.presence_only = delay == LONG_RETRY_DELAY || presence_only;
        self.fast_native_poll &= !long_failure;
    }

    pub(super) fn connected(&mut self) {
        self.failures = 0;
        if let Some(sources) = &mut self.phantun_entry_sources {
            sources.fresh_attempts = 0;
        }
        self.native_resamples = 0;
        self.native_collision_misses = 0;
        self.fast_native_poll = false;
        self.private_raw = false;
        self.retire_raw_listener = false;
        let now = Instant::now();
        self.due = now;
        self.standalone_due = now;
        self.standalone_failures = 0;
        self.peer_ready = now;
        self.failure_started = None;
        self.presence_only = false;
        if self.round.is_some() { self.finished = self.round; }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::tcp_prediction::diagnostics::Trace;

    fn presence(revision: i64, boot: Uuid, port: u16) -> PeerPresence {
        PeerPresence { revision, device: "peer".into(), boot: Some(boot),
            endpoints: vec![SocketAddr::from(([127,0,0,1], port))], paused: false,
            direct_paths: None, gateway: None, expires: conwu_core::unix_seconds() + 120, prewarm: None }
    }

    #[test]
    fn active_collision_ignores_endpoint_refresh_but_stops_for_a_new_peer_boot() {
        let mut state = Reconnect::default();
        let boot = Uuid::new_v4();
        state.update_peer(presence(1, boot, 44000), false);
        let (request, _) = state.report();
        assert!(state.begin(Uuid::new_v4(), Some(boot), &request).is_ok());
        state.preserve_collision_round(Some(boot));
        assert_eq!(state.update_peer(presence(2, boot, 45000), false), (true, false));
        assert!(!request.is_cancelled());
        assert_eq!(state.update_peer(presence(3, Uuid::new_v4(), 45000), false), (true, true));
        assert!(request.is_cancelled());
    }

    #[test]
    fn prewarm_readiness_survives_a_peer_address_update_but_respects_pause() {
        let mut state = Reconnect::default();
        let boot = Uuid::new_v4();
        state.update_peer(presence(1, boot, 44000), false);
        let (request, _) = state.report();
        assert_eq!(state.update_peer(presence(2, boot, 45000), true), (true, false));
        assert!(!request.is_cancelled());
        let mut paused = presence(3, boot, 45000);
        paused.paused = true;
        assert_eq!(state.update_peer(paused, true), (true, false));
        assert!(request.is_cancelled());
        assert_eq!(state.begin(Uuid::new_v4(), Some(boot), &state.report().0), Err("peer_paused"));
    }

    #[test]
    fn only_the_current_direct_path_attempt_can_release_ipv4_fallback() {
        let mut state = Reconnect::default();
        let mut peer = presence(1, Uuid::new_v4(), 40000);
        peer.direct_paths = Some(DirectPaths {
            lan: vec![SocketAddr::from(([10, 61, 0, 2], 40000))],
            ipv6: None,
        });
        state.update_peer(peer, false);
        let (expired, _) = state.report();
        state.reset();
        state.allow_ipv4_after_direct_paths(&expired);
        assert!(state.untried_direct_paths().is_some());

        let (current, _) = state.report();
        state.allow_ipv4_after_direct_paths(&current);
        assert!(state.untried_direct_paths().is_none());
        state.disconnected();
        assert!(state.untried_direct_paths().is_some());
    }

    #[test]
    fn existing_public_phantun_reconnect_avoids_the_established_and_failed_tuples() -> anyhow::Result<()> {
        let mut state = Reconnect::default();
        let mut settings = Settings::new_network();
        settings.connection_source = "existing".into();
        let endpoint = "192.0.2.1:23924".parse()?;

        let fixed = state.raw_source_port(&settings, "phantun", endpoint)?;
        assert_eq!(fixed, settings.source_port);
        state.connected();
        state.disconnected();

        let fresh = state.raw_source_port(&settings, "phantun", endpoint)?;
        assert_ne!(fresh, fixed);
        assert_ne!(fresh, settings.listen_port);
        let (request, _) = state.report();
        state.worker_failed(&request);
        // Re-resolving an entry resets retry timing while the old tuples can still be occupied.
        state.reset();
        let retry = state.raw_source_port(&settings, "phantun", endpoint)?;
        assert!(![fixed, fresh, settings.listen_port].contains(&retry));
        let third = state.raw_source_port(&settings, "phantun", endpoint)?;
        assert!(![fixed, fresh, retry, settings.listen_port].contains(&third));
        assert_eq!(state.raw_source_port(&settings, "phantun", endpoint)?, fixed);
        assert!(![fixed, fresh, retry, third].contains(&state.raw_source_port(&settings, "phantun", endpoint)?));

        settings.source_port = 41956;
        assert_eq!(state.raw_source_port(&settings, "phantun", endpoint)?, 41956);
        Ok(())
    }

    #[test]
    fn phantun_port_rotation_only_applies_to_public_ipv4_existing_entries() -> anyhow::Result<()> {
        let mut state = Reconnect::default();
        let mut settings = Settings::new_network();
        let public = "192.0.2.1:23924".parse()?;
        assert_eq!(state.raw_source_port(&settings, "phantun", public)?, settings.source_port);
        settings.connection_source = "existing".into();
        for endpoint in ["192.168.5.3:44680", "[2001:470::2]:44680"] {
            for _ in 0..2 {
                assert_eq!(state.raw_source_port(&settings, "phantun", endpoint.parse()?)?, settings.source_port);
            }
        }
        {
            let mode = "mimic";
            for _ in 0..2 {
                assert_eq!(state.raw_source_port(&settings, mode, public)?, settings.source_port);
            }
        }
        assert!(state.phantun_entry_sources.is_none());
        Ok(())
    }

    #[test]
    fn peer_metadata_updates_preserve_local_reconnect_settings() {
        let previous = Settings::new_network();
        let mut next = previous.clone();
        next.extra.insert("peerMetadataRevision".into(), serde_json::json!(42));
        next.extra.insert("coordinatorEndpoints".into(), serde_json::json!(["192.0.2.1:48000"]));
        assert!(same_local_settings(&previous, &next));
        next.listen_port += 1;
        assert!(!same_local_settings(&previous, &next));
    }

    #[test]
    fn failed_standalone_dials_cannot_delay_a_coordinated_member_report() {
        let mut state = Reconnect::default();
        let (request, _) = state.report();
        state.standalone_failed(&request, true);
        assert!(!state.standalone_ready());
        assert!(state.begin(Uuid::new_v4(), None, &request).is_ok());
        state.reset();
        state.standalone_failed(&request, true);
        assert!(state.standalone_ready());
        let (current, _) = state.report();
        state.standalone_failed(&current, false);
        assert!(!state.delay().is_zero());
    }

    #[test]
    fn missing_peer_slows_probes_and_presence_changes_wake_them() {
        let mut reconnect = Reconnect::default();
        let boot = Uuid::new_v4();
        reconnect.update_peer(presence(1, boot, 41000), false);
        let (request, _) = reconnect.report();
        reconnect.waiting_for_peer(&request);
        assert_eq!(reconnect.delay(), Duration::ZERO);

        reconnect.peer_ready = Instant::now() - ABSENT_PEER_SLOWDOWN;
        reconnect.waiting_for_peer(&request);
        assert!(reconnect.delay() > Duration::from_secs(14));
        assert_eq!(reconnect.presence_delay(), Some(PRESENCE_POLL));

        reconnect.peer_ready = Instant::now() - LONG_OUTAGE;
        reconnect.waiting_for_peer(&request);
        assert!(reconnect.delay() > Duration::from_secs(59));
        assert!(reconnect.delay() <= LONG_RETRY_DELAY);
        assert_eq!(reconnect.presence_delay(), Some(PRESENCE_POLL));
        assert_eq!(reconnect.update_peer(presence(2, boot, 41000), false), (false, false));
        assert_eq!(reconnect.update_peer(presence(3, boot, 41001), false), (true, false));
        assert_eq!(reconnect.delay(), Duration::ZERO);
        assert!(reconnect.presence_delay().is_none() && request.is_cancelled());
        reconnect.waiting_for_peer(&request);
        assert_eq!(reconnect.delay(), Duration::ZERO);
    }

    #[test]
    fn native_cold_recovery_fast_tracks_the_next_two_parents_then_resumes_backoff() {
        let mut state = Reconnect::default();
        for miss in 1..=3 {
            let (token, _) = state.report();
            let round = Uuid::new_v4();
            state.begin(round, None, &token).unwrap();
            state.complete(round, &token, RoundOutcome::NativeCollisionMiss);
            assert_eq!(state.retry_native_collision(), miss < 3);
            assert_eq!(state.report().1, Some(round));
            state.due = Instant::now();
            assert_eq!(state.take_fast_native_poll(), miss < 3);
        }
        state.connected();
        assert_eq!(state.native_collision_misses, 0);
    }

    #[test]
    fn five_minutes_of_failed_rounds_caps_resampling_at_sixty_seconds() {
        let mut reconnect = Reconnect::default();
        let boot = Uuid::new_v4();
        reconnect.update_peer(presence(1, boot, 41000), false);
        reconnect.failure_started = Some(Instant::now() - LONG_OUTAGE);
        let (request, _) = reconnect.report();
        let round = Uuid::new_v4();
        assert!(reconnect.begin(round, Some(boot), &request).is_ok());
        reconnect.complete(round, &request, RoundOutcome::NativeResample);
        assert!(reconnect.delay() > Duration::from_secs(59));
        assert!(reconnect.delay() <= LONG_RETRY_DELAY);
        assert_eq!(reconnect.presence_delay(), Some(PRESENCE_POLL));
        assert!(reconnect.fast_native_poll().is_none());
        assert_eq!(reconnect.update_peer(presence(2, Uuid::new_v4(), 41000), false), (true, true));
        assert_eq!(reconnect.delay(), Duration::ZERO);
        assert!(reconnect.failure_started.is_some());
    }

    #[test]
    fn cooldown_waits_for_the_deadline_and_wakes_on_a_changed_endpoint() {
        let mut reconnect = Reconnect::default();
        let boot = Uuid::new_v4();
        reconnect.update_peer(presence(1, boot, 41000), false);
        let (request, _) = reconnect.report();
        let round = Uuid::new_v4();
        assert!(reconnect.begin(round, Some(boot), &request).is_ok());
        reconnect.complete(round, &request, RoundOutcome::Cooldown);
        assert!(reconnect.delay() > Duration::from_secs(14));
        assert_eq!(reconnect.presence_delay(), Some(PRESENCE_POLL));
        assert!(reconnect.begin(Uuid::new_v4(), Some(boot), &request).is_err());
        assert_eq!(reconnect.update_peer(presence(2, boot, 41001), false), (true, false));
        assert!(request.is_cancelled() && reconnect.delay().is_zero());
    }

    #[tokio::test]
    async fn resumes_immediately_on_endpoint_or_boot_change() {
        let mut reconnect = Reconnect::default();
        let boot = Uuid::new_v4();
        assert_eq!(reconnect.update_peer(presence(1, boot, 41000), false), (true, false));
        for (index, delay) in [2, 4, 8, 16, 32, 60].into_iter().enumerate() {
            let round = Uuid::new_v4();
            let (request, _) = reconnect.report();
            assert!(reconnect.begin(round, Some(boot), &request).is_ok());
            reconnect.complete(round, &request, RoundOutcome::CandidatesTried);
            assert_eq!(reconnect.failures, (index + 1).min(5));
            assert_eq!(reconnect.report().1, Some(round));
            assert!(reconnect.delay().as_secs_f64() > delay as f64 - 0.1);
            assert!(reconnect.begin(Uuid::new_v4(), Some(boot), &request).is_err());
            reconnect.due = Instant::now();
        }
        let (prior, _) = reconnect.report();
        assert_eq!(reconnect.update_peer(presence(2, boot, 41001), false), (true, false));
        assert!(prior.is_cancelled());
        assert_eq!(reconnect.failures, 5);
        assert!(reconnect.report().1.is_none());
        assert_eq!(reconnect.update_peer(presence(1, boot, 41000), false), (false, false));
        let next = Uuid::new_v4();
        assert_eq!(reconnect.update_peer(presence(3, next, 41001), false), (true, true));
        let (request, _) = reconnect.report();
        assert!(reconnect.begin(Uuid::new_v4(), Some(boot), &request).is_err());
        assert!(reconnect.begin(Uuid::new_v4(), Some(next), &request).is_ok());
        reconnect.connected();
        assert_eq!(reconnect.failures, 0);
        assert!(reconnect.failure_started.is_none());
    }

    #[test]
    fn discovery_notifications_wake_backoff_only_for_changed_effective_values() {
        let mut reconnect = Reconnect::default();
        let boot = Uuid::new_v4();
        let a: SocketAddr = "192.0.2.3:41000".parse().unwrap();
        let b: SocketAddr = "192.0.2.4:41000".parse().unwrap();
        assert!(reconnect.update_fallback(&[a, b], Some(boot)));
        let (request, _) = reconnect.report();
        reconnect.worker_failed(&request);
        let mapped = "[::ffff:192.0.2.3]:41000".parse().unwrap();
        assert!(!reconnect.update_fallback(&[b, a, mapped, "0.0.0.0:0".parse().unwrap()], Some(boot)));
        assert!(!reconnect.update_fallback(&[], None));
        assert!(!request.is_cancelled());
        assert!(!reconnect.delay().is_zero());
        assert!(reconnect.update_fallback(&[a], Some(boot)));
        assert!(request.is_cancelled());
        assert_eq!(reconnect.delay(), Duration::ZERO);
        assert_eq!(reconnect.failures, 1);
        let (request, _) = reconnect.report();
        reconnect.worker_failed(&request);
        assert!(reconnect.update_fallback(&[a], Some(Uuid::new_v4())));
        assert!(request.is_cancelled());
        assert_eq!(reconnect.delay(), Duration::ZERO);
        assert_eq!(reconnect.failures, 2);
    }

    #[test]
    fn raw_worker_failures_and_listener_rebuilds_share_the_capped_schedule() {
        let mut reconnect = Reconnect::default();
        let mut listener = ListenerRetry::default();
        let boot = Uuid::new_v4();
        let mut now = Instant::now();
        reconnect.update_peer(presence(1, boot, 41000), false);
        let (request, _) = reconnect.report();
        for seconds in [2, 4, 8, 16, 32, 60, 60] {
            assert!(listener.begin(now));
            assert!(!listener.begin(now + Duration::from_secs(seconds)));
            listener.finished();
            assert!(!listener.begin(now + Duration::from_secs(seconds) - Duration::from_millis(1)));
            reconnect.worker_failed(&request);
            assert!(reconnect.delay() <= Duration::from_secs(seconds));
            assert!(reconnect.delay() > Duration::from_millis(seconds * 1000 - 200));
            assert!(reconnect.begin(Uuid::new_v4(), Some(boot), &request).is_err());
            now += Duration::from_secs(seconds);
            reconnect.due = Instant::now();
        }
        reconnect.worker_failed(&request);
        assert!(reconnect.delay() >= Duration::from_secs(59));
        assert_eq!(reconnect.update_peer(presence(2, boot, 41000), false), (false, false));
        assert!(!request.is_cancelled());
        assert!(reconnect.delay() >= Duration::from_secs(59));
        assert_eq!(reconnect.update_peer(presence(3, boot, 41001), false), (true, false));
        assert!(request.is_cancelled());
        assert_eq!(reconnect.delay(), Duration::ZERO);
        assert_eq!(reconnect.failures, 5);
        reconnect.worker_failed(&request);
        assert_eq!(reconnect.delay(), Duration::ZERO);
    }

    #[tokio::test]
    async fn missing_anchors_do_not_spend_the_five_effective_rounds() {
        let mut reconnect = Reconnect::default();
        for round_number in 0..5 {
            let missing = Uuid::new_v4();
            let (request, _) = reconnect.report();
            assert!(reconnect.begin(missing, None, &request).is_ok());
            reconnect.complete(missing, &request, RoundOutcome::Resample);
            assert_eq!(reconnect.report().1, Some(missing));
            assert_eq!(reconnect.failures, round_number);
            assert!(reconnect.delay().as_secs_f64() > 1.9);
            assert!(reconnect.delay() <= Duration::from_secs(2));
            reconnect.due = Instant::now();
            let effective = Uuid::new_v4();
            assert!(reconnect.begin(effective, None, &request).is_ok());
            reconnect.complete(effective, &request, RoundOutcome::CandidatesTried);
            assert_eq!(reconnect.failures, round_number + 1);
            reconnect.due = Instant::now();
        }
    }

    #[tokio::test]
    async fn native_anchor_failure_and_empty_offer_use_the_same_short_then_capped_backoff() {
        let mode = "tcp";
        let (mut sender, mut dialer) = (Reconnect::default(), Reconnect::default());
        for expected in [2, 4, 4, 8, 15, 15] {
            let round = Uuid::new_v4();
            for (side, role, reason) in [
                (&mut sender, "burst", "anchors_failed"), (&mut dialer, "dial", "empty_offer"),
            ] {
                let (request, _) = side.report();
                assert!(side.begin(round, None, &request).is_ok());
                let trace = Trace::new(round, "reconnect", role, mode);
                trace.attempt(0, role);
                if role == "burst" { trace.stage("middle_abandoned_after_anchors"); }
                trace.close(reason);
                assert!(trace.native_sampling_failed());
                side.complete(round, &request, RoundOutcome::NativeResample);
                assert_eq!(side.report().1, Some(round));
                assert_eq!(side.failures, 0);
                assert!(side.delay() <= Duration::from_secs(expected));
                assert!(side.delay() >= Duration::from_millis(expected * 1000 - 250));
                assert_eq!(side.fast_native_poll().is_some(), expected <= 4);
                assert!(side.begin(Uuid::new_v4(), None, &request).is_err());
                side.due = Instant::now();
                assert_eq!(side.take_fast_native_poll(), expected <= 4);
                assert!(!side.take_fast_native_poll());
            }
        }
    }
}
