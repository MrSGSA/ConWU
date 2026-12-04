use super::{
    EndpointLookup, ObserverStage, ObserverTimeout, TCP_OBSERVER_ATTEMPT, TcpObservation, ipv4_route::TcpIpv4Route,
    observe_tcp_before, public, resolve_endpoint, stun_tcp, tcp_ipv4_route,
};
use anyhow::{Context, Result, ensure};
use conwu_core::nat_tcp_punch::collision::{NatMappingKind, PortHint};
use futures_util::{FutureExt, StreamExt, stream};
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::{sync::{LazyLock, Mutex}, time::Duration};
use tokio::time::{Instant, error::Elapsed, timeout_at};

pub(crate) mod filter;
mod pools;

#[derive(Default)]
struct ObserverHealth {
    rtt: Option<Duration>,
    cooling_until: Option<Instant>,
}

static HEALTH: LazyLock<Mutex<HashMap<SocketAddr, ObserverHealth>>> = LazyLock::new(Mutex::default);
const OBSERVER_COOLDOWN: Duration = Duration::from_secs(300);

pub(super) fn observer_rank(endpoint: SocketAddr) -> (bool, Duration) {
    HEALTH.lock().unwrap().get(&endpoint)
        .map(|health| (health.cooling_until.is_some_and(|until| until > Instant::now()),
            health.rtt.unwrap_or(Duration::from_millis(350))))
        .unwrap_or((false, Duration::from_millis(350)))
}

pub(super) fn reset_if_all_cooling(endpoints: impl IntoIterator<Item = SocketAddr>) {
    let mut table = HEALTH.lock().unwrap();
    let endpoints: Vec<_> = endpoints.into_iter().collect();
    let now = Instant::now();
    if endpoints.iter().all(|endpoint| table.get(endpoint)
        .and_then(|health| health.cooling_until).is_some_and(|until| until > now))
    {
        for endpoint in endpoints {
            if let Some(health) = table.get_mut(&endpoint) { health.cooling_until = None; }
        }
    }
}

pub(super) fn note_observer(endpoint: SocketAddr, elapsed: Duration, error: Option<&anyhow::Error>) {
    if error.is_some_and(|error| !matches!(error.downcast_ref::<ObserverTimeout>().map(|e| e.stage),
        Some(ObserverStage::Connect | ObserverStage::Binding)))
    {
        return;
    }
    let mut table = HEALTH.lock().unwrap();
    if table.len() >= 1024 && !table.contains_key(&endpoint)
        && let Some(old) = table.keys().next().copied()
    {
        table.remove(&old);
    }
    let health = table.entry(endpoint).or_default();
    if error.is_none() {
        health.rtt = Some(health.rtt.map_or(elapsed, |rtt| rtt * 3 / 4 + elapsed / 4));
        health.cooling_until = None;
    } else {
        health.cooling_until = Some(Instant::now() + OBSERVER_COOLDOWN);
    }
}

#[derive(Clone, Copy)]
struct Observers {
    primary: SocketAddrV4,
    same_ip: Option<SocketAddrV4>,
    different_ip: Option<SocketAddrV4>,
}

impl Observers {
    fn parse(args: &[String]) -> Result<Self> {
        let [first, others @ ..] = args else {
            anyhow::bail!("TCP NAT 诊断需要至少一个 TCP STUN IPv4:端口");
        };
        ensure!(others.len() <= 2, "TCP NAT 诊断最多使用三个观测端点");
        let primary = observer(first)?;
        let mut same_ip = None;
        let mut different_ip = None;
        for text in others {
            let other = observer(text)?;
            if other.ip() == primary.ip() && other.port() != primary.port() && same_ip.is_none() {
                same_ip = Some(other);
            } else if other.ip() != primary.ip()
                && other.port() == primary.port()
                && different_ip.is_none()
            {
                different_ip = Some(other);
            } else {
                anyhow::bail!("与首个观测端点相比，后续端点只能各改变一次 IP 或端口");
            }
        }
        Ok(Self {
            primary,
            same_ip,
            different_ip,
        })
    }
}

fn observer(text: &str) -> Result<SocketAddrV4> {
    let address = text.parse().context("TCP STUN 观测端点需要 IPv4:端口")?;
    ensure!(valid(address), "TCP STUN 观测端点无效");
    Ok(address)
}

pub(crate) fn different_observer_subnets(primary: Ipv4Addr, alternate: Ipv4Addr) -> bool {
    primary.octets()[..3] != alternate.octets()[..3]
}

pub(crate) async fn target_pool_classification(primary: SocketAddrV4, alternate: SocketAddrV4) -> (&'static str, usize) {
    let evidence = pools::measure(primary, alternate).await;
    (evidence.verdict(), evidence.sample_count())
}

pub(crate) async fn symmetric_port_hint(
    primary: SocketAddrV4, alternate: SocketAddrV4, public: Ipv4Addr, deadline: Instant,
) -> Option<PortHint> {
    pools::measure_before(primary, alternate, deadline).await.port_hint(public)
}

fn valid(address: SocketAddrV4) -> bool {
    address.port() != 0 && (1..224).contains(&address.ip().octets()[0])
}

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
enum State {
    Observed,
    PrimaryUnavailable,
    BudgetExhausted,
    RouteUnavailable,
    RouteTimeout,
    RouteChanged,
    ConnectTimeout,
    ConnectRefused,
    BindingTimeout,
    ObserverUnavailable,
    InvalidMapping,
    InvalidObserverPair,
}

#[derive(Clone, Copy, Debug, Serialize)]
struct Sample {
    observer: SocketAddrV4,
    mapped: Option<SocketAddrV4>,
    state: State,
}

impl Sample {
    fn unavailable(observer: SocketAddrV4, state: State) -> Self {
        Self {
            observer,
            mapped: None,
            state,
        }
    }

    fn observed(observer: SocketAddrV4, mapped: SocketAddr) -> Self {
        match mapped {
            SocketAddr::V4(mapped) if valid(mapped) => Self {
                observer,
                mapped: Some(mapped),
                state: State::Observed,
            },
            _ => Self::unavailable(observer, State::InvalidMapping),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum DualIpMapping {
    Unknown,
    Same,
    DifferentPort,
    DifferentPublicIp,
}

impl DualIpMapping {
    fn classify(
        primary: Option<SocketAddrV4>,
        checked: Option<SocketAddrV4>,
        other: Option<Sample>,
    ) -> Self {
        let (Some(primary), Some(checked), Some(other)) =
            (primary, checked, other.and_then(|sample| sample.mapped))
        else {
            return Self::Unknown;
        };
        if primary != checked {
            Self::Unknown
        } else if primary.ip() != other.ip() {
            Self::DifferentPublicIp
        } else if primary.port() != other.port() {
            Self::DifferentPort
        } else {
            Self::Same
        }
    }
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DualIpCheck {
    scope: &'static str,
    local: Option<SocketAddrV4>,
    interface: Option<u32>,
    primary: Sample,
    alternate: Sample,
    primary_check: Option<Sample>,
    pub(crate) mapping: DualIpMapping,
    pub(crate) recommend_ipv6: bool,
    pub(crate) symmetric_kind: Option<NatMappingKind>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) port_hint: Option<PortHint>,
    pool_classification: &'static str,
    pool_check_status: &'static str,
    pool_samples: Option<usize>,
}

impl DualIpCheck {
    pub(crate) fn alternate(&self) -> SocketAddrV4 {
        self.alternate.observer
    }

    pub(crate) fn confirms_egress(&self, interface: u32, local: Ipv4Addr, public: Ipv4Addr) -> bool {
        let Some(mapped) = self.primary.mapped else { return false };
        self.interface == Some(interface)
            && self.local.is_some_and(|source| *source.ip() == local)
            && *mapped.ip() == public
            && self.primary_check.and_then(|sample| sample.mapped) == Some(mapped)
    }

    pub(crate) async fn supplement_pools(
        &mut self, interface: u32, local: Ipv4Addr, public: Ipv4Addr, deadline: Instant,
        measure: impl std::future::Future<Output = (&'static str, usize)>,
    ) {
        if self.mapping != DualIpMapping::DifferentPort || self.pool_check_status != "not_sampled"
            || !self.confirms_egress(interface, local, public)
        {
            return;
        }
        if Instant::now() < deadline
            && let Ok((verdict, samples)) = tokio::time::timeout_at(deadline, measure).await
        {
            self.pool_classification = verdict;
            self.pool_check_status = if verdict == "unknown" { "inconclusive" } else { "classified" };
            self.pool_samples = Some(samples);
        } else {
            self.pool_check_status = "deadline";
        }
    }

    pub(crate) fn classified_pool(&self) -> Option<(&'static str, usize)> {
        self.pool_samples.filter(|_| self.pool_check_status == "classified")
            .map(|count| (self.pool_classification, count))
    }
}

struct Report {
    local: Option<SocketAddrV4>,
    interface: Option<u32>,
    primary: Sample,
    primary_check: Option<Sample>,
    same_ip: Option<Sample>,
    different_ip: Option<Sample>,
}

impl Report {
    fn new(targets: Observers) -> Self {
        let unavailable = |observer| Sample::unavailable(observer, State::PrimaryUnavailable);
        Self {
            local: None,
            interface: None,
            primary: unavailable(targets.primary),
            primary_check: None,
            same_ip: targets.same_ip.map(unavailable),
            different_ip: targets.different_ip.map(unavailable),
        }
    }

    async fn open_primary(&mut self, deadline: Instant, range: Option<crate::model::LocalPortRange>)
        -> Option<(TcpIpv4Route, SocketAddrV4, TcpObservation)>
    {
        let target = self.primary.observer;
        let route = match route_before(target, deadline).await {
            Ok(route) => route,
            Err(state) => {
                self.primary.state = state;
                return None;
            }
        };
        let port = range.and_then(|range| crate::raw::free_tcp_in(Some(range), &[]).ok()).unwrap_or(0);
        let primary = match open(SocketAddrV4::new(route.source, port), target, deadline).await {
            Ok(primary) => primary,
            Err(state) => {
                self.primary.state = state;
                return None;
            }
        };
        let SocketAddr::V4(local) = primary.local else {
            self.primary.state = State::RouteChanged;
            return None;
        };
        self.local = Some(local);
        self.interface = Some(route.interface);
        self.primary = Sample::observed(target, primary.mapped);
        self.primary.mapped.map(|_| (route, local, primary))
    }

    fn triage(&self, alternate: Sample) -> DualIpCheck {
        let checked = self.primary_check.and_then(|sample| sample.mapped);
        let mapping = DualIpMapping::classify(self.primary.mapped, checked, Some(alternate));
        DualIpCheck {
            scope: "observer_pair",
            local: self.local,
            interface: self.interface,
            primary: self.primary,
            alternate,
            primary_check: self.primary_check,
            mapping,
            recommend_ipv6: mapping == DualIpMapping::DifferentPublicIp,
            symmetric_kind: (mapping == DualIpMapping::DifferentPort).then_some(NatMappingKind::EdmSameIp),
            port_hint: self.primary.mapped.zip(alternate.mapped).and_then(|(primary, peer)| {
                let hint = PortHint {
                    public_ip: *primary.ip(), kind: NatMappingKind::EdmSameIp,
                    ports: vec![primary.port(), peer.port()],
                };
                (mapping == DualIpMapping::DifferentPort && hint.valid_for(*peer.ip())).then_some(hint)
            }),
            pool_classification: "unknown",
            pool_check_status: "not_sampled",
            pool_samples: None,
        }
    }

    fn json(&self) -> Value {
        let primary = self.primary.mapped;
        let checked = self.primary_check.and_then(|sample| sample.mapped);
        let mut value = json!({
            "ok": true, "schema": 1, "platform": std::env::consts::OS,
            "local": self.local, "interface": self.interface,
            "observations": {
                "primary": self.primary, "primaryCheck": self.primary_check,
                "sameIpDifferentPort": self.same_ip, "differentIpSamePort": self.different_ip,
            },
            "mapping": {
                "sameIpDifferentPort": compare(primary, checked, self.same_ip),
                "differentIpSamePort": compare(primary, checked, self.different_ip),
            },
            "filtering": {"sameIpDifferentPort": "unknown", "differentIpSamePort": "unknown"},
            "ecmp": "unknown",
        });
        if let Some(alternate) = self.different_ip {
            value["mappingTriage"] = json!(self.triage(alternate));
        }
        value
    }
}

fn compare(
    primary: Option<SocketAddrV4>,
    checked: Option<SocketAddrV4>,
    other: Option<Sample>,
) -> &'static str {
    match DualIpMapping::classify(primary, checked, other) {
        DualIpMapping::Unknown => "unknown",
        DualIpMapping::Same => "same",
        DualIpMapping::DifferentPort | DualIpMapping::DifferentPublicIp => "different",
    }
}

async fn route_before(observer: SocketAddrV4, deadline: Instant) -> Result<TcpIpv4Route, State> {
    timeout_at(deadline, tcp_ipv4_route(observer))
        .await.map_err(|_| State::RouteTimeout)?
        .map_err(|_| State::RouteUnavailable)
}

async fn check_route(observer: SocketAddrV4, route: TcpIpv4Route) -> Result<(), State> {
    if tcp_ipv4_route(observer).await.map_err(|_| State::RouteUnavailable)? == route {
        Ok(())
    } else {
        Err(State::RouteChanged)
    }
}

async fn check_route_before(observer: SocketAddrV4, route: TcpIpv4Route, deadline: Instant) -> Result<(), State> {
    timeout_at(deadline, check_route(observer, route)).await.map_err(|_| State::RouteTimeout)?
}

fn observer_failure(error: anyhow::Error) -> State {
    match error.downcast_ref::<ObserverTimeout>().map(|timeout| timeout.stage) {
        Some(ObserverStage::Connect) => State::ConnectTimeout,
        Some(ObserverStage::Binding) => State::BindingTimeout,
        _ if error.downcast_ref::<io::Error>().is_some_and(|io| io.kind() == io::ErrorKind::ConnectionRefused) => State::ConnectRefused,
        _ => State::ObserverUnavailable,
    }
}

async fn open(local: SocketAddrV4, observer: SocketAddrV4, deadline: Instant) -> Result<TcpObservation, State> {
    let started = Instant::now();
    let result = observe_tcp_before(local.into(), observer.into(), Some(deadline)).await;
    note_observer(observer.into(), started.elapsed(), result.as_ref().err());
    let observation = result.map_err(observer_failure)?;
    if observation.local.ip() != IpAddr::V4(*local.ip())
        || local.port() != 0 && observation.local.port() != local.port()
    {
        return Err(State::RouteChanged);
    }
    Ok(observation)
}

async fn measure_other(local: SocketAddrV4, observer: SocketAddrV4, route: TcpIpv4Route, deadline: Instant) -> Sample {
    let measured = async {
        if Instant::now() >= deadline {
            return Err(State::BudgetExhausted);
        }
        check_route_before(observer, route, deadline).await?;
        let observation = open(local, observer, deadline).await?;
        check_route_before(observer, route, deadline).await?;
        Ok(observation.mapped)
    }
    .await;
    match measured {
        Ok(mapped) => Sample::observed(observer, mapped),
        Err(state) => Sample::unavailable(observer, state),
    }
}

async fn recheck_primary(
    mut primary: TcpObservation,
    local: SocketAddrV4,
    observer: SocketAddrV4,
    route: TcpIpv4Route,
    deadline: Instant,
) -> Sample {
    let checked = async {
        check_route_before(observer, route, deadline).await?;
        let mapped = match timeout_at(deadline, stun_tcp(&mut primary.stream)).await {
            Ok(Ok(mapped)) => mapped,
            Ok(Err(error)) if error.downcast_ref::<io::Error>().is_some_and(|io| matches!(
                io.kind(), io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::ConnectionAborted | io::ErrorKind::BrokenPipe | io::ErrorKind::NotConnected
            )) => {
                // Some public observers answer one Binding per TCP connection.
                drop(primary);
                open(local, observer, deadline).await?.mapped
            }
            Ok(Err(error)) => return Err(observer_failure(error)),
            Err(_) => return Err(State::BindingTimeout),
        };
        check_route_before(observer, route, deadline).await?;
        Ok(mapped)
    }
    .await;
    match checked {
        Ok(mapped) => Sample::observed(observer, mapped),
        Err(state) => Sample::unavailable(observer, state),
    }
}

async fn measure(targets: Observers) -> Report {
    let mut report = Report::new(targets);
    if let Some(other) = targets.different_ip
        && (!valid(targets.primary)
            || !valid(other)
            || targets.primary.ip() == other.ip()
            || targets.primary.port() != other.port())
    {
        report.primary.state = State::InvalidObserverPair;
        report.different_ip = Some(Sample::unavailable(other, State::InvalidObserverPair));
        return report;
    }
    let Some((route, local, primary)) = report.open_primary(Instant::now() + TCP_OBSERVER_ATTEMPT, None).await else {
        return report;
    };
    for sample in [&mut report.same_ip, &mut report.different_ip]
        .into_iter()
        .flatten()
    {
        *sample = measure_other(local, sample.observer, route, Instant::now() + TCP_OBSERVER_ATTEMPT).await;
    }
    if [report.same_ip, report.different_ip]
        .into_iter()
        .flatten()
        .any(|sample| sample.mapped.is_some())
    {
        // Keep the primary TCP lease live across the comparisons and verify it again.
        report.primary_check = Some(recheck_primary(primary, local, targets.primary, route, Instant::now() + TCP_OBSERVER_ATTEMPT).await);
    }
    report
}

fn alternate_addresses(primary: SocketAddrV4, resolved: Vec<SocketAddr>) -> Vec<SocketAddrV4> {
    // Multiple addresses for the primary hostname are still one list entry.
    if resolved.contains(&SocketAddr::V4(primary)) {
        return vec![];
    }
    let allowed = |address: SocketAddrV4| {
        let ip = *address.ip();
        if primary.ip().is_loopback() {
            ip.is_loopback()
        } else {
            public(ip.into()) || (primary.ip().is_private() && ip.is_private())
        }
    };
    resolved.into_iter().filter_map(|address| match address {
        SocketAddr::V4(address) if address.port() == primary.port()
            && different_observer_subnets(*primary.ip(), *address.ip())
            && valid(address) && allowed(address) => Some(address),
        _ => None,
    }).collect()
}

pub(crate) async fn dual_ip_from_stun_list(
    primary: SocketAddrV4,
    servers: &[String],
    deadline: Instant,
    range: Option<crate::model::LocalPortRange>,
) -> Result<Option<DualIpCheck>, Elapsed> {
    // Treat different spellings of the same configured server as one entry.
    let mut seen = HashSet::new();
    let servers: Vec<_> = servers.iter().map(|value| value.trim())
        .map(|value| value.strip_prefix("tcp://").or_else(|| value.strip_prefix("udp://")).unwrap_or(value))
        .filter(|value| {
            value.rsplit_once(':').is_some_and(|(host, port)| {
                seen.insert((host.trim_end_matches('.').to_ascii_lowercase(), port.parse::<u16>().ok()))
            })
        })
        .collect();
    if servers.len() < 2 {
        return Ok(None);
    }
    let mut tried = HashSet::new();
    let mut candidates = stream::iter(servers)
        .map(|server| async move {
            let addresses = resolve_endpoint(server, EndpointLookup::StunFirstIpv4).await.unwrap_or_default();
            alternate_addresses(primary, addresses)
        })
        .buffer_unordered(8)
        .flat_map(stream::iter)
        .filter(move |candidate| std::future::ready(tried.insert(*candidate)))
        .take(8)
        .fuse()
        .boxed();
    let mut report = Report::new(Observers { primary, same_ip: None, different_ip: None });
    let (first, lease) = tokio::join!(
        timeout_at(deadline, candidates.next()),
        report.open_primary(deadline.min(Instant::now() + TCP_OBSERVER_ATTEMPT), range),
    );
    let Some(first) = first? else {
        return Ok(None);
    };
    report.different_ip = Some(Sample::unavailable(first, State::PrimaryUnavailable));
    if let Some((route, local, lease)) = lease {
        // A dead list entry must not consume all of the observation window.
        // Save enough time to recheck A on the same TCP connection after B replies.
        let recheck_budget = TCP_OBSERVER_ATTEMPT.min(deadline.saturating_duration_since(Instant::now()) / 2);
        let alternate_deadline = deadline - recheck_budget;
        let mut available = vec![first];
        loop {
            while let Some(Some(next)) = candidates.next().now_or_never() {
                available.push(next);
            }
            if available.iter().all(|candidate| observer_rank((*candidate).into()).0) {
                // Give in-flight DNS a chance to return a healthy observer.
                let until = alternate_deadline.min(Instant::now() + Duration::from_millis(150));
                if let Ok(Some(next)) = timeout_at(until, candidates.next()).await {
                    available.push(next);
                    continue;
                }
                reset_if_all_cooling(available.iter().copied().map(SocketAddr::V4));
            }
            let Some((index, _)) = available.iter().enumerate()
                .min_by_key(|(_, candidate)| observer_rank((**candidate).into())) else { break; };
            let candidate = available.swap_remove(index);
            let attempt_end = alternate_deadline.min(Instant::now() + TCP_OBSERVER_ATTEMPT);
            let sample = measure_other(local, candidate, route, attempt_end).await;
            report.different_ip = Some(sample);
            if sample.mapped.is_some() {
                report.primary_check = Some(recheck_primary(lease, local, primary, route, deadline).await);
                break;
            }
            if Instant::now() >= alternate_deadline { break; }
            if available.is_empty() {
                let Ok(Some(next)) = timeout_at(alternate_deadline, candidates.next()).await else { break; };
                available.push(next);
            }
        }
    }
    Ok(report.different_ip.map(|alternate| report.triage(alternate)))
}

pub(crate) async fn diagnose(args: &[String]) -> Result<Value> {
    let (args, check_pools) = match args.split_last() {
        Some((flag, args)) if flag == "--ecmp" => (args, true),
        _ => (args, false),
    };
    let split = args.iter().position(|arg| arg == "--filter");
    let (mapping, filtering) = match split {
        Some(index) => (&args[..index], Some(filter::Settings::parse_args(&args[index + 1..])?)),
        None => (args, None),
    };
    let observers = Observers::parse(mapping)?;
    let report = measure(observers).await;
    let mut output = report.json();
    if let Some(settings) = filtering {
        let (results, details) = filter::diagnose(settings, report.local).await;
        output["filtering"] = results;
        output["filteringDetails"] = details;
    }
    if check_pools && output["mapping"]["differentIpSamePort"] == "different"
        && let Some(alternate) = observers.different_ip
    {
        let evidence = pools::measure(observers.primary, alternate).await;
        let verdict = evidence.verdict();
        output["ecmp"] = json!(verdict);
        output["mappingTriage"]["poolClassification"] = json!(verdict);
        output["mappingTriage"]["poolCheckStatus"] = json!(if verdict == "unknown" { "inconclusive" } else { "classified" });
        output["mappingTriage"]["poolSamples"] = json!(evidence.sample_count());
        output["ecmpDetails"] = serde_json::to_value(evidence)?;
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stun_ranking_smooths_latency_and_retries_after_all_observers_cool() -> Result<()> {
        let first = "198.51.100.17:54321".parse()?;
        let second = "203.0.113.17:54321".parse()?;
        let error = anyhow::Error::from(ObserverTimeout {
            stage: ObserverStage::Binding, local: "127.0.0.1:50000".parse()?, remote: first,
        });
        note_observer(first, Duration::from_millis(100), None);
        note_observer(first, Duration::from_millis(300), None);
        assert_eq!(observer_rank(first), (false, Duration::from_millis(150)));
        note_observer(first, Duration::from_secs(1), Some(&error));
        reset_if_all_cooling([first, second]);
        assert!(observer_rank(first) > observer_rank(second));
        note_observer(second, Duration::from_secs(1), Some(&error));
        reset_if_all_cooling([first, second]);
        assert_eq!(observer_rank(first), (false, Duration::from_millis(150)));
        assert!(!observer_rank(second).0);
        Ok(())
    }

    fn endpoints(values: &[&str]) -> Result<Observers> {
        Observers::parse(
            &values
                .iter()
                .map(|value| value.to_string())
                .collect::<Vec<_>>(),
        )
    }

    #[test]
    fn observers_compare_one_target_dimension_at_a_time() -> Result<()> {
        let one_ip = endpoints(&["192.0.2.2:3478", "192.0.2.2:1145"])?;
        assert_eq!(one_ip.same_ip, Some("192.0.2.2:1145".parse()?));
        assert_eq!(one_ip.different_ip, None);
        let two_ips = endpoints(&["192.0.2.2:3478", "203.0.113.2:3478", "192.0.2.2:1145"])?;
        assert_eq!(two_ips.same_ip, one_ip.same_ip);
        assert_eq!(two_ips.different_ip, Some("203.0.113.2:3478".parse()?));
        assert!(endpoints(&["192.0.2.2:3478", "203.0.113.2:1145"]).is_err());
        assert!(endpoints(&["192.0.2.2:3478", "192.0.2.2:1145", "192.0.2.2:1145"]).is_err());
        assert!(endpoints(&["192.0.2.2:0"]).is_err());
        Ok(())
    }

    #[test]
    fn missing_or_unstable_evidence_leaves_mapping_unknown() -> Result<()> {
        let observer = "192.0.2.2:1145".parse()?;
        let primary = "198.51.100.1:41200".parse()?;
        let different = "198.51.100.1:41203".parse()?;
        let same = Some(Sample::observed(observer, SocketAddr::V4(primary)));
        let changed = Some(Sample::observed(observer, SocketAddr::V4(different)));
        assert_eq!(compare(Some(primary), Some(primary), same), "same");
        assert_eq!(compare(Some(primary), Some(primary), changed), "different");
        assert_eq!(compare(Some(primary), Some(different), changed), "unknown");
        assert_eq!(compare(Some(primary), None, same), "unknown");
        assert_eq!(compare(Some(primary), Some(primary), None), "unknown");
        Ok(())
    }

    #[test]
    fn observer_pair_triage_keeps_scope_and_does_not_infer_pools() -> Result<()> {
        let a = "192.0.2.1:3478".parse()?;
        let b = "192.0.2.2:3478".parse()?;
        let mapped = "198.51.100.1:41001".parse()?;
        let primary = Sample::observed(a, mapped);
        let mut report = Report {
            local: Some("10.0.0.2:60001".parse()?),
            interface: Some(7),
            primary,
            primary_check: Some(primary),
            same_ip: None,
            different_ip: None,
        };
        assert!(report.json().get("mappingTriage").is_none());
        for (outer, expected, recommend_ipv6, legacy) in [
            ("198.51.100.1:41001", "same", false, "same"),
            ("198.51.100.1:54321", "different_port", false, "different"),
            ("203.0.113.9:41001", "different_public_ip", true, "different"),
        ] {
            report.different_ip = Some(Sample::observed(b, outer.parse()?));
            let json = report.json();
            let check = &json["mappingTriage"];
            assert_eq!(check["scope"], "observer_pair");
            assert_eq!(check["mapping"], expected);
            assert_eq!(check["poolClassification"], "unknown");
            assert_eq!(check["recommendIpv6"], recommend_ipv6);
            assert_eq!(check["alternate"]["mapped"], outer);
            assert_eq!(json["mapping"]["differentIpSamePort"], legacy);
        }
        let check = report.triage(report.different_ip.unwrap());
        let local = "10.0.0.2".parse()?;
        let public = "198.51.100.1".parse()?;
        assert!(check.confirms_egress(7, local, public));
        assert!(!check.confirms_egress(9, local, public));
        assert!(!check.confirms_egress(7, "10.0.0.3".parse()?, public));
        assert!(!check.confirms_egress(7, local, "198.51.100.2".parse()?));
        report.primary_check = Some(Sample::observed(a, "198.51.100.1:41002".parse()?));
        assert!(!report.triage(report.different_ip.unwrap()).confirms_egress(7, local, public));
        assert_eq!(report.json()["mappingTriage"]["mapping"], "unknown");
        report.different_ip = Some(Sample::unavailable(b, State::ObserverUnavailable));
        report.primary_check = None;
        let triage = report.json()["mappingTriage"].clone();
        assert_eq!(triage["mapping"], "unknown");
        assert_eq!(triage["alternate"]["state"], "observer_unavailable");
        assert!(triage["primaryCheck"].is_null());
        assert_eq!(triage["recommendIpv6"], false);
        Ok(())
    }

    #[tokio::test]
    async fn optional_pool_check_is_scoped_bounded_and_preserves_basic_evidence() -> Result<()> {
        let a = "192.0.2.1:3478".parse()?;
        let b = "192.0.2.2:3478".parse()?;
        let primary = Sample::observed(a, "198.51.100.1:41001".parse()?);
        let alternate = Sample::observed(b, "198.51.100.1:45001".parse()?);
        let local = "10.0.0.2".parse()?;
        let public = "198.51.100.1".parse()?;
        let report = Report { local: Some(SocketAddrV4::new(local, 50001)), interface: Some(7),
            primary, primary_check: Some(primary), same_ip: None, different_ip: Some(alternate) };
        let end = Instant::now() + std::time::Duration::from_secs(1);
        let mut different = report.triage(alternate);
        let mut wrong_route = different.clone();
        wrong_route.supplement_pools(8, local, public, end, async { panic!("stale route") }).await;
        assert_eq!(wrong_route.pool_check_status, "not_sampled");
        for address in ["198.51.100.1:41001", "203.0.113.1:41001"] {
            let mut other = report.triage(Sample::observed(b, address.parse()?));
            other.supplement_pools(7, local, public, end, async { panic!("not a port change") }).await;
            assert_eq!(other.pool_check_status, "not_sampled");
        }
        let mut expired = different.clone();
        expired.supplement_pools(7, local, public, Instant::now(), async { panic!("no remaining budget") }).await;
        let mut timed_out = different.clone();
        timed_out.supplement_pools(7, local, public, Instant::now() + std::time::Duration::from_millis(10),
            std::future::pending()).await;
        for result in [expired, timed_out] {
            assert_eq!(result.mapping, DualIpMapping::DifferentPort);
            assert_eq!(result.alternate.mapped, alternate.mapped);
            assert_eq!(result.pool_check_status, "deadline");
            assert_eq!(result.classified_pool(), None);
        }
        let mut partial = different.clone();
        partial.supplement_pools(7, local, public, end, async { ("unknown", 4) }).await;
        assert_eq!(partial.pool_samples, Some(4));
        assert_eq!(partial.pool_check_status, "inconclusive");
        assert_eq!(partial.classified_pool(), None);
        different.supplement_pools(7, local, public, end, async { ("independent_pools", 12) }).await;
        assert_eq!(different.classified_pool(), Some(("independent_pools", 12)));
        different.supplement_pools(7, local, public, end, async { panic!("duplicate supplementary check") }).await;
        Ok(())
    }

    #[tokio::test]
    async fn invalid_observer_pair_is_unknown_before_network_io() -> Result<()> {
        let a = "192.0.2.1:3478".parse()?;
        for b in [a, "203.0.113.2:3479".parse()?, "0.0.0.0:3478".parse()?] {
            let report = measure(Observers { primary: a, same_ip: None, different_ip: Some(b) }).await;
            let check = report.triage(report.different_ip.unwrap());
            assert_eq!(check.mapping, DualIpMapping::Unknown);
            assert!(check.local.is_none());
            assert_eq!(json!(check.alternate.state), "invalid_observer_pair");
        }
        Ok(())
    }

    #[test]
    fn tcp_stun_candidates_keep_one_address_dimension_and_skip_the_primary_dns_entry() -> Result<()> {
        let primary = "64.83.0.81:3478".parse()?;
        let candidates = vec![
            "64.83.0.167:3478".parse()?,
            "51.83.201.84:3479".parse()?,
            "[2001:db8::1]:3478".parse()?,
            "127.0.1.2:3478".parse()?,
            "51.83.201.84:3478".parse()?,
        ];
        assert_eq!(alternate_addresses(primary, candidates.clone()), ["51.83.201.84:3478".parse::<SocketAddrV4>()?]);
        let mut primary_dns = vec![SocketAddr::V4(primary)];
        primary_dns.extend(candidates);
        assert!(alternate_addresses(primary, primary_dns).is_empty());
        Ok(())
    }
}
