use anyhow::{Context, Result, ensure};
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{net::UdpSocket, sync::mpsc, time};
use tokio_util::{sync::CancellationToken, task::TaskTracker};

const PROBE_WINDOW: Duration = Duration::from_millis(800);
const RETRY: Duration = Duration::from_secs(60);

pub struct Lease {
    pub endpoint: SocketAddr,
    pub renew: Instant,
    pub expires: Instant,
    kind: Kind,
    local: IpAddr,
    gateway: SocketAddr,
    port: u16,
}
enum Kind {
    Pcp([u8; 12]),
    Pmp,
    Upnp {
        client: reqwest::Client,
        url: url::Url,
        service: String,
        description: String,
    },
}
impl Lease {
    fn ipv4_gateway(&self) -> Result<(Ipv4Addr, Ipv4Addr)> {
        match (self.local, self.gateway.ip()) {
            (IpAddr::V4(local), IpAddr::V4(gateway)) => Ok((local, gateway)),
            _ => anyhow::bail!("该网关协议需要 IPv4"),
        }
    }

    fn protocol(&self) -> &'static str {
        match self.kind {
            Kind::Pcp(_) => "pcp",
            Kind::Pmp => "nat_pmp",
            Kind::Upnp { .. } => "upnp_igd",
        }
    }

    /// Extend the owned mapping in place: closing it first would interrupt an
    /// otherwise healthy connection and may allocate a different external port.
    pub async fn extend(&mut self) -> Result<()> {
        let (ip, external, lifetime) = match &self.kind {
            Kind::Pcp(nonce) => {
                pcp_exchange(
                    self.local,
                    self.gateway,
                    self.port,
                    self.endpoint,
                    *nonce,
                    3600,
                )
                .await?
            }
            Kind::Pmp => {
                let (local, gateway) = self.ipv4_gateway()?;
                let ip = pmp_public(local, gateway).await?;
                let (port, lifetime) = pmp_exchange(
                    local,
                    gateway,
                    self.port,
                    self.endpoint.port(),
                    3600,
                )
                .await?;
                (ip.into(), port, lifetime)
            }
            Kind::Upnp {
                client,
                url,
                service,
                description,
            } => {
                let query = query(self.endpoint.port());
                let response =
                    soap(client, url, service, "GetSpecificPortMappingEntry", &query).await?;
                ensure!(
                    upnp_owned(&response, self.ipv4_gateway()?.0, self.port, description)?,
                    "UPnP 映射已不属于本机，拒绝覆盖"
                );
                let ip = upnp_ip(client, url, service).await?;
                public_endpoint(ip, self.endpoint.port())?;
                let args = format!(
                    "{query}<NewInternalPort>{}</NewInternalPort><NewInternalClient>{}</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>{description}</NewPortMappingDescription><NewLeaseDuration>3600</NewLeaseDuration>",
                    self.port, self.local
                );
                soap(client, url, service, "AddPortMapping", &args).await?;
                (ip.into(), self.endpoint.port(), 3600)
            }
        };
        ensure!(lifetime >= 30, "映射续租的租期过短");
        self.endpoint = mapped_endpoint(self.local, ip, external)?;
        self.renew = Instant::now() + Duration::from_secs(lifetime as u64 / 2);
        self.expires = Instant::now() + Duration::from_secs(lifetime as u64);
        Ok(())
    }
    pub async fn close(&self) -> Result<()> {
        match &self.kind {
            Kind::Pcp(nonce) => {
                pcp_exchange(
                    self.local,
                    self.gateway,
                    self.port,
                    self.endpoint,
                    *nonce,
                    0,
                )
                .await?;
            }
            Kind::Pmp => {
                let (local, gateway) = self.ipv4_gateway()?;
                pmp_exchange(local, gateway, self.port, 0, 0).await?;
            }
            Kind::Upnp {
                client,
                url,
                service,
                description,
            } => {
                let query = query(self.endpoint.port());
                let lookup = || soap(client, url, service, "GetSpecificPortMappingEntry", &query);
                let mut result = lookup().await;
                if result.as_ref().is_err_and(|error| error.downcast_ref::<UpnpFault>().is_none()) {
                    result = lookup().await;
                }
                let response = match result {
                    Err(error) if error.downcast_ref::<UpnpFault>().is_some_and(|fault| fault.0 == 714) => return Ok(()),
                    result => result?,
                };
                if upnp_owned(&response, self.ipv4_gateway()?.0, self.port, description)? {
                    soap(client, url, service, "DeletePortMapping", &query).await?;
                }
            }
        }
        Ok(())
    }
}

struct UpnpGateway {
    client: reqwest::Client,
    url: url::Url,
    service: String,
}

enum Gateway {
    Upnp(UpnpGateway),
    Pmp(Ipv4Addr),
    Pcp,
}

impl Gateway {
    fn protocol(&self) -> &'static str {
        match self {
            Self::Upnp(_) => "upnp_igd",
            Self::Pmp(_) => "nat_pmp",
            Self::Pcp => "pcp",
        }
    }

    async fn map(self, local: Ipv4Addr, gateway: Ipv4Addr, port: u16) -> Result<Lease> {
        match self {
            Self::Upnp(igd) => upnp_lease(igd.client, igd.url, igd.service, local, gateway, port).await,
            Self::Pmp(ip) => pmp(local, gateway, port, ip).await,
            Self::Pcp => pcp(local.into(), SocketAddr::new(gateway.into(), 5351), port).await,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum ProbeFailure {
    NoGateway,
    Unsupported,
    Timeout,
}

impl ProbeFailure {
    fn reason(&self) -> &'static str {
        match self {
            Self::NoGateway => "no_default_gateway",
            Self::Unsupported => "no_gateway_with_public_ipv4",
            Self::Timeout => "probe_timeout",
        }
    }
}

async fn probe_within<T>(
    probe: impl std::future::Future<Output = Result<T, ProbeFailure>>,
) -> Result<T, ProbeFailure> {
    time::timeout(PROBE_WINDOW, probe).await.unwrap_or(Err(ProbeFailure::Timeout))
}

const IPV4_PROTOCOLS: [&str; 3] = ["upnp_igd", "nat_pmp", "pcp"];

async fn probe_gateway(
    port: u16,
    mut record: impl FnMut(&'static str, &'static str, Option<&str>, Instant),
) -> Result<(Ipv4Addr, Ipv4Addr, Gateway), ProbeFailure> {
    use futures_util::FutureExt;
    let began = Instant::now();
    let end = time::Instant::now() + PROBE_WINDOW;
    let route = probe_within(async {
        tokio::task::spawn_blocking(route).await.ok().and_then(Result::ok).ok_or(ProbeFailure::NoGateway)
    }).await;
    let (local, gateway) = match route {
        Ok(route) => route,
        Err(error) => {
            for name in IPV4_PROTOCOLS {
                record(name, "probe_skipped", Some(error.reason()), began);
            }
            return Err(error);
        }
    };
    let upnp = async move {
        let igd = upnp(local, gateway).await?;
        public_endpoint(upnp_ip(&igd.client, &igd.url, &igd.service).await?, port)?;
        Ok::<_, anyhow::Error>(Gateway::Upnp(igd))
    };
    let nat_pmp = async move {
        let ip = pmp_public(local, gateway).await?;
        public_endpoint(ip, port)?;
        Ok(Gateway::Pmp(ip))
    };
    let pcp = async move {
        let mut request = pcp_wire(local.into(), port, (Ipv4Addr::UNSPECIFIED, port).into(), [0; 12], 0);
        request[1] = 0; // ANNOUNCE
        let reply = exchange(local.into(), (gateway, 5351).into(), &request[..24], 24).await?;
        ensure!(reply[..4] == [2, 128, 0, 0], "PCP ANNOUNCE 应答无效");
        Ok(Gateway::Pcp)
    };
    select_gateway(end, [upnp.boxed(), nat_pmp.boxed(), pcp.boxed()], |name, status, reason| {
        record(name, status, reason, began);
    }).await.map(|protocol| (local, gateway, protocol))
}

async fn select_gateway(
    end: time::Instant,
    probes: [futures_util::future::BoxFuture<'_, Result<Gateway>>; 3],
    mut record: impl FnMut(&'static str, &'static str, Option<&str>),
) -> Result<Gateway, ProbeFailure> {
    use futures_util::{StreamExt, stream::FuturesUnordered};
    // Prefer a confirmed public IPv4 over PCP ANNOUNCE, which only proves support.
    let mut probes: FuturesUnordered<_> = probes.into_iter().enumerate()
        .map(|(index, probe)| async move { (index, probe.await) }).collect();
    let mut pending = [true; 3];
    let mut fallback = None;
    let (result, pending_status, pending_reason) = loop {
        match time::timeout_at(end, probes.next()).await {
            Ok(Some((index, result))) => {
                pending[index] = false;
                let name = IPV4_PROTOCOLS[index];
                match result {
                    Ok(Gateway::Pcp) => {
                        record(name, "probe_ready", None);
                        fallback = Some(Gateway::Pcp);
                    }
                    Ok(protocol) => {
                        record(name, "probe_ready", None);
                        break (Ok(protocol), "probe_cancelled", "other_protocol_selected");
                    }
                    Err(error) => record(name, "probe_failed", Some(&crate::logging::redact(&error.to_string()))),
                }
            }
            Ok(None) => break (fallback.ok_or(ProbeFailure::Unsupported), "probe_failed", "no_gateway_with_public_ipv4"),
            Err(_) => break (fallback.ok_or(ProbeFailure::Timeout), "probe_timeout", "probe_timeout"),
        }
    };
    for name in IPV4_PROTOCOLS.into_iter().zip(pending).filter_map(|(name, pending)| pending.then_some(name)) {
        record(name, pending_status, Some(pending_reason));
    }
    result
}

async fn probe_ipv6(port: u16, cleanup: &TaskTracker) -> Result<Lease, ProbeFailure> {
    let end = time::Instant::now() + PROBE_WINDOW;
    let (local, gateway) = probe_within(async {
        let route = tokio::task::spawn_blocking(|| crate::discovery::physical_route(
            "[2606:4700:4700::1111]:3478".parse().unwrap(),
        )).await.ok().and_then(Result::ok).ok_or(ProbeFailure::NoGateway)?;
        let mut gateway = route.gateway.filter(SocketAddr::is_ipv6).ok_or(ProbeFailure::NoGateway)?;
        if !crate::discovery::public(route.source) { return Err(ProbeFailure::NoGateway); }
        gateway.set_port(5351);
        Ok((route.source, gateway))
    }).await?;
    pcp_before(local, gateway, port, end, cleanup).await
}

async fn pcp_before(local: IpAddr, gateway: SocketAddr, port: u16, end: time::Instant, cleanup: &TaskTracker)
    -> Result<Lease, ProbeFailure>
{
    if time::Instant::now() >= end { return Err(ProbeFailure::Timeout); }
    let mut mapping = Box::pin(pcp(local, gateway, port));
    match time::timeout_at(end, &mut mapping).await {
        Ok(result) => result.map_err(|_| ProbeFailure::Unsupported),
        Err(_) => {
            // MAP changes gateway state. A delayed success still owns a lease.
            cleanup.spawn(async move {
                if let Ok(lease) = mapping.await && let Err(error) = lease.close().await {
                    tracing::warn!(%error, port, "迟到的 PCP 租约释放失败");
                }
            });
            Err(ProbeFailure::Timeout)
        }
    }
}

type EndpointState = Arc<Mutex<[Option<(SocketAddr, IpAddr, Instant)>; 2]>>;

pub(crate) struct Mapping {
    endpoint: EndpointState,
    pub(crate) stop: CancellationToken,
    pub(crate) finished: CancellationToken,
}

impl Mapping {
    pub(crate) fn start(port: u16, ipv4: bool, ipv6: bool, parent: &CancellationToken, tracker: &TaskTracker,
        events: mpsc::Sender<crate::runtime::Event>) -> Self
    {
        let mapping = Self { endpoint: Arc::default(), stop: parent.child_token(), finished: CancellationToken::new() };
        let (endpoint, stop, finished) = (mapping.endpoint.clone(), mapping.stop.clone(), mapping.finished.clone());
        tracker.spawn(async move {
            let _finished = finished.drop_guard();
            let cleanup = TaskTracker::new();
            tokio::join!(
                Self::maintain(false, ipv4, port, &endpoint, &stop, &events, &cleanup),
                Self::maintain(true, ipv6, port, &endpoint, &stop, &events, &cleanup),
            );
            cleanup.close();
            cleanup.wait().await;
        });
        mapping
    }

    async fn maintain(
        ipv6: bool, enabled: bool, port: u16, endpoint: &EndpointState,
        stop: &CancellationToken, events: &mpsc::Sender<crate::runtime::Event>, cleanup: &TaskTracker,
    ) {
            if !enabled { return; }
            let family = usize::from(ipv6);
            let mut lease: Option<Lease> = None;
            let mut delay = Duration::ZERO;
            let record = |protocol, status, reason: Option<&str>, endpoint, began: Instant| {
                let _ = events.try_send(crate::runtime::Event::GatewayMapping(serde_json::json!({
                    "port":port, "protocol":protocol, "status":status, "reason":reason, "endpoint":endpoint,
                    "family":if ipv6 { "ipv6" } else { "ipv4" }, "elapsed_ms":began.elapsed().as_millis(),
                })));
            };
            loop {
                tokio::select! {
                    biased;
                    _ = stop.cancelled() => break,
                    _ = time::sleep(delay) => {}
                }
                let began = Instant::now();
                if let Some(current) = lease.as_mut() {
                    if current.expires <= Instant::now() {
                        lease = None;
                    } else if current.extend().await.is_ok() {
                        endpoint.lock().unwrap()[family] = Some((current.endpoint, current.local, current.expires));
                        record(Some(current.protocol()), "renewed", None, Some(current.endpoint), began);
                        delay = current.renew.saturating_duration_since(Instant::now());
                        continue;
                    } else {
                        record(Some(current.protocol()), "renew_failed", Some("lease_renewal_failed"), Some(current.endpoint), began);
                        delay = RETRY.min(current.expires.saturating_duration_since(Instant::now()));
                        continue;
                    }
                }
                endpoint.lock().unwrap()[family] = None;
                delay = RETRY;
                let selected = if ipv6 {
                    probe_ipv6(port, cleanup).await.map(|lease| ("pcp", Ok(lease)))
                } else {
                    match probe_gateway(port, |name, status, reason, began| {
                        record(Some(name), status, reason, None, began);
                    }).await {
                        Ok((local, gateway, protocol)) if !stop.is_cancelled() => {
                            let name = protocol.protocol();
                            Ok((name, protocol.map(local, gateway, port).await))
                        }
                        Ok(_) => break,
                        Err(error) => Err(error),
                    }
                };
                match selected {
                    Ok((name, result)) => match result {
                            Ok(current) => {
                                endpoint.lock().unwrap()[family] = Some((current.endpoint, current.local, current.expires));
                                record(Some(name), "mapped", None, Some(current.endpoint), began);
                                delay = current.renew.saturating_duration_since(Instant::now());
                                lease = Some(current);
                            }
                            Err(error) => {
                                let reason = crate::logging::redact(&error.to_string());
                                record(Some(name), "mapping_failed", Some(&reason), None, began);
                            }
                    },
                    Err(error) if ipv6 => record(Some("pcp"), "unavailable", Some(error.reason()), None, began),
                    Err(_) => {}
                }
            }
            endpoint.lock().unwrap()[family] = None;
            if let Some(lease) = lease {
                let began = Instant::now();
                let result = lease.close().await;
                record(Some(lease.protocol()), if result.is_ok() { "released" } else { "release_failed" },
                    result.is_err().then_some("lease_cleanup_failed"), Some(lease.endpoint), began);
            }
    }

    pub(crate) fn endpoint(&self, ipv6: bool) -> Option<(SocketAddr, IpAddr)> {
        if self.stop.is_cancelled() { return None; }
        self.endpoint.lock().unwrap()[usize::from(ipv6)].filter(|(_, _, expires)| *expires > Instant::now())
            .map(|(endpoint, local, _)| (endpoint, local))
    }
}
fn public_endpoint(ip: Ipv4Addr, port: u16) -> Result<SocketAddr> {
    mapped_endpoint(ip.into(), ip.into(), port)
}
fn mapped_endpoint(local: IpAddr, ip: IpAddr, port: u16) -> Result<SocketAddr> {
    ensure!(
        local.is_ipv6() == ip.is_ipv6() && crate::discovery::public(ip) && port > 0,
        "网关仍位于上游 NAT 内，未取得公网入口"
    );
    Ok(SocketAddr::new(ip, port))
}
async fn exchange(
    local: IpAddr,
    gateway: SocketAddr,
    request: &[u8],
    minimum: usize,
) -> Result<Vec<u8>> {
    let socket = socket2::Socket::new(socket2::Domain::for_address(gateway),
        socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
    crate::discovery::bind_source(&socket, local)?;
    socket.set_nonblocking(true)?;
    socket.bind(&SocketAddr::new(local, 0).into())?;
    let socket = UdpSocket::from_std(socket.into())?;
    socket.connect(gateway).await?;
    socket.send(request).await?;
    let mut response = vec![0; 1100];
    let n = tokio::time::timeout(Duration::from_secs(2), socket.recv(&mut response)).await??;
    ensure!(n >= minimum, "网关应答截断");
    response.truncate(n);
    Ok(response)
}
fn pcp_ip(ip: IpAddr) -> [u8; 16] {
    match ip {
        IpAddr::V4(ip) if ip.is_unspecified() => [0; 16],
        IpAddr::V4(ip) => ip.to_ipv6_mapped().octets(),
        IpAddr::V6(ip) => ip.octets(),
    }
}
fn pcp_wire(local: IpAddr, port: u16, external: SocketAddr, nonce: [u8; 12], lifetime: u32) -> [u8; 60] {
    let mut request = [0; 60];
    request[0] = 2;
    request[1] = 1;
    request[4..8].copy_from_slice(&lifetime.to_be_bytes());
    request[8..24].copy_from_slice(&pcp_ip(local));
    request[24..36].copy_from_slice(&nonce);
    request[36] = 6;
    request[40..42].copy_from_slice(&port.to_be_bytes());
    request[42..44].copy_from_slice(&external.port().to_be_bytes());
    request[44..60].copy_from_slice(&pcp_ip(external.ip()));
    request
}
async fn pcp_exchange(
    local: IpAddr,
    gateway: SocketAddr,
    port: u16,
    external: SocketAddr,
    nonce: [u8; 12],
    lifetime: u32,
) -> Result<(IpAddr, u16, u32)> {
    let response = exchange(
        local,
        gateway,
        &pcp_wire(local, port, external, nonce, lifetime),
        60,
    )
    .await?;
    let result = pcp_reply(&response, port, nonce)?;
    ensure!(lifetime != 0 || result.2 == 0, "PCP 未确认释放映射");
    Ok(result)
}
fn pcp_reply(response: &[u8], port: u16, nonce: [u8; 12]) -> Result<(IpAddr, u16, u32)> {
    ensure!(
        response.len() >= 60 && response[0] == 2
            && response[1] == 0x81
            && response[3] == 0
            && response[24..36] == nonce
            && response[36] == 6
            && response[40..42] == port.to_be_bytes(),
        "PCP 映射身份或结果无效"
    );
    Ok((
        IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&response[44..60])?)).to_canonical(),
        u16::from_be_bytes(response[42..44].try_into()?),
        u32::from_be_bytes(response[4..8].try_into()?),
    ))
}
async fn pcp(local: IpAddr, gateway: SocketAddr, port: u16) -> Result<Lease> {
    let nonce = conwu_core::crypto::random();
    let suggested = SocketAddr::new(if local.is_ipv6() { local } else { Ipv4Addr::UNSPECIFIED.into() }, port);
    let (ip, external, lifetime) = match pcp_exchange(local, gateway, port, suggested, nonce, 3600).await {
        Err(error) if error.is::<time::error::Elapsed>() => {
            // The gateway may have installed MAP even if its reply was lost.
            let _ = pcp_exchange(local, gateway, port, suggested, nonce, 0).await;
            return Err(error);
        }
        result => result?,
    };
    let endpoint = (|| {
        ensure!(lifetime >= 30, "PCP 租期过短");
        mapped_endpoint(local, ip, external)
    })();
    if endpoint.is_err() && external != 0 && lifetime > 0 {
        let _ = pcp_exchange(local, gateway, port, SocketAddr::new(ip, external), nonce, 0).await;
    }
    Ok(Lease {
        endpoint: endpoint?,
        renew: Instant::now() + Duration::from_secs(lifetime as u64 / 2),
        expires: Instant::now() + Duration::from_secs(lifetime as u64),
        kind: Kind::Pcp(nonce),
        local,
        gateway,
        port,
    })
}
async fn pmp_exchange(
    local: Ipv4Addr,
    gateway: Ipv4Addr,
    internal: u16,
    external: u16,
    lifetime: u32,
) -> Result<(u16, u32)> {
    let mut request = [0; 12];
    request[1] = 2;
    request[4..6].copy_from_slice(&internal.to_be_bytes());
    request[6..8].copy_from_slice(&external.to_be_bytes());
    request[8..12].copy_from_slice(&lifetime.to_be_bytes());
    let response = exchange(local.into(), (gateway, 5351).into(), &request, 16).await?;
    pmp_mapping(&response, internal)
}
fn pmp_mapping(response: &[u8], internal: u16) -> Result<(u16, u32)> {
    ensure!(response.len() >= 16 && response[..4] == [0, 130, 0, 0]
        && response[8..10] == internal.to_be_bytes(), "NAT-PMP 映射无效");
    Ok((
        u16::from_be_bytes(response[10..12].try_into()?),
        u32::from_be_bytes(response[12..16].try_into()?),
    ))
}
async fn pmp_public(local: Ipv4Addr, gateway: Ipv4Addr) -> Result<Ipv4Addr> {
    let response = exchange(local.into(), (gateway, 5351).into(), &[0, 0], 12).await?;
    pmp_address(&response)
}
fn pmp_address(response: &[u8]) -> Result<Ipv4Addr> {
    ensure!(response.len() >= 12 && response[..4] == [0, 128, 0, 0], "NAT-PMP 公网地址应答无效");
    Ok(Ipv4Addr::from(<[u8; 4]>::try_from(&response[8..12])?))
}
async fn pmp(local: Ipv4Addr, gateway: Ipv4Addr, port: u16, ip: Ipv4Addr) -> Result<Lease> {
    public_endpoint(ip, port)?;
    let (external, lifetime) = pmp_exchange(local, gateway, port, port, 3600).await?;
    let endpoint = public_endpoint(ip, external).and_then(|endpoint| {
        ensure!(lifetime >= 30, "NAT-PMP 租期过短");
        Ok(endpoint)
    });
    if endpoint.is_err() && lifetime > 0 {
        let _ = pmp_exchange(local, gateway, port, 0, 0).await;
    }
    Ok(Lease {
        endpoint: endpoint?,
        renew: Instant::now() + Duration::from_secs(lifetime as u64 / 2),
        expires: Instant::now() + Duration::from_secs(lifetime as u64),
        kind: Kind::Pmp,
        local: local.into(),
        gateway: (gateway, 5351).into(),
        port,
    })
}
fn gateway_url(s: &str, gateway: Ipv4Addr) -> Result<url::Url> {
    let u = url::Url::parse(s)?;
    ensure!(
        u.scheme() == "http"
            && u.host_str()
                .is_some_and(|s| s.parse::<Ipv4Addr>().ok() == Some(gateway))
            && u.username().is_empty()
            && u.password().is_none()
            && u.fragment().is_none(),
        "UPnP 仅访问实际网关"
    );
    Ok(u)
}
async fn bounded(response: reqwest::Response) -> Result<String> {
    use futures_util::StreamExt;
    ensure!(
        response.content_length().is_none_or(|n| n <= 65536),
        "UPnP 应答过大"
    );
    let mut stream = response.bytes_stream();
    let mut result = vec![];
    while let Some(chunk) = stream.next().await {
        result.extend_from_slice(&chunk?);
        ensure!(result.len() <= 65536, "UPnP 应答过大");
    }
    Ok(String::from_utf8(result)?)
}
async fn soap(
    client: &reqwest::Client,
    url: &url::Url,
    service: &str,
    action: &str,
    args: &str,
) -> Result<String> {
    ensure!(
        service
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b":-._".contains(&b)),
        "UPnP 服务名无效"
    );
    let body = format!(
        "<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body><u:{action} xmlns:u=\"{service}\">{args}</u:{action}></s:Body></s:Envelope>"
    );
    let response = client
        .post(url.clone())
        .header("Content-Type", "text/xml; charset=utf-8")
        .header("SOAPAction", format!("\"{service}#{action}\""))
        .body(body)
        .send()
        .await?;
    let status = response.status();
    let body = bounded(response).await?;
    if !status.is_success() {
        if let Ok(doc) = roxmltree::Document::parse(&body) {
            if let Some(code) = doc
                .descendants()
                .find(|n| n.tag_name().name() == "UPnPError")
                .and_then(|n| n.children().find(|c| c.tag_name().name() == "errorCode"))
                .and_then(|n| n.text())
                .and_then(|s| s.trim().parse::<u16>().ok())
            {
                return Err(UpnpFault(code).into());
            }
        }
        anyhow::bail!("UPnP {action} 返回 {status}");
    }
    Ok(body)
}
#[derive(Debug)]
struct UpnpFault(u16);
impl std::fmt::Display for UpnpFault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "UPnP 网关错误 {}", self.0)
    }
}
impl std::error::Error for UpnpFault {}
fn arbitrary_port(service: &str) -> bool {
    service
        .strip_prefix("urn:schemas-upnp-org:service:WANIPConnection:")
        .and_then(|s| s.parse::<u16>().ok())
        .is_some_and(|v| v >= 2)
}
fn query(port: u16) -> String {
    format!(
        "<NewRemoteHost></NewRemoteHost><NewExternalPort>{port}</NewExternalPort><NewProtocol>TCP</NewProtocol>"
    )
}
fn upnp_owned(response: &str, local: Ipv4Addr, port: u16, description: &str) -> Result<bool> {
    let doc = roxmltree::Document::parse(response)?;
    let field = |name| {
        doc.descendants()
            .find(|n| n.tag_name().name() == name)
            .and_then(|n| n.text())
            .unwrap_or("")
    };
    Ok(field("NewInternalClient") == local.to_string()
        && field("NewInternalPort") == port.to_string()
        && field("NewPortMappingDescription") == description)
}
async fn upnp_ip(client: &reqwest::Client, url: &url::Url, service: &str) -> Result<Ipv4Addr> {
    let xml = soap(client, url, service, "GetExternalIPAddress", "").await?;
    let doc = roxmltree::Document::parse(&xml)?;
    Ok(doc
        .descendants()
        .find(|n| n.tag_name().name() == "NewExternalIPAddress")
        .and_then(|n| n.text())
        .context("网关无公网地址")?
        .parse()?)
}
async fn upnp(local: Ipv4Addr, gateway: Ipv4Addr) -> Result<UpnpGateway> {
    let socket = UdpSocket::bind((local, 0)).await?;
    let search = b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n";
    let _ = socket.send_to(search, (gateway, 1900)).await;
    socket.send_to(search, "239.255.255.250:1900").await?;
    let location = tokio::time::timeout(Duration::from_secs(2), async {
        let mut bytes = [0; 8192];
        loop {
            let (n, from) = socket.recv_from(&mut bytes).await?;
            if from.ip() != IpAddr::V4(gateway) {
                continue;
            }
            for line in std::str::from_utf8(&bytes[..n])?.lines() {
                if let Some((k, v)) = line.split_once(':') {
                    if k.eq_ignore_ascii_case("location") {
                        return gateway_url(v.trim(), gateway);
                    }
                }
            }
        }
    })
    .await??;
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .local_address(IpAddr::V4(local))
        .timeout(Duration::from_secs(3))
        .build()?;
    let xml = bounded(client.get(location.clone()).send().await?.error_for_status()?).await?;
    let (url, service) = {
        let doc = roxmltree::Document::parse(&xml)?;
        let (control, service) = doc
            .descendants()
            .filter(|n| n.tag_name().name() == "service")
            .filter_map(|node| {
                let kind = node
                    .children()
                    .find(|n| n.tag_name().name() == "serviceType")?
                    .text()?;
                let control = node
                    .children()
                    .find(|n| n.tag_name().name() == "controlURL")?
                    .text()?;
                if kind.starts_with("urn:schemas-upnp-org:service:WANIPConnection:")
                    || kind.starts_with("urn:schemas-upnp-org:service:WANPPPConnection:")
                {
                    Some((control, kind))
                } else {
                    None
                }
            })
            .max_by_key(|(_, service)| arbitrary_port(service))
            .context("网关不提供 UPnP 映射")?;
        (
            gateway_url(location.join(control)?.as_str(), gateway)?,
            service.to_string(),
        )
    };
    Ok(UpnpGateway { client, url, service })
}
async fn upnp_lease(
    client: reqwest::Client,
    url: url::Url,
    service: String,
    local: Ipv4Addr,
    gateway: Ipv4Addr,
    port: u16,
) -> Result<Lease> {
    let ip = upnp_ip(&client, &url, &service).await?;
    public_endpoint(ip, port)?;
    let available = match soap(
        &client,
        &url,
        &service,
        "GetSpecificPortMappingEntry",
        &query(port),
    )
    .await
    {
        Ok(_) => false,
        Err(e) if e.downcast_ref::<UpnpFault>().is_some_and(|f| f.0 == 714) => true,
        Err(e) => return Err(e),
    };
    let any = arbitrary_port(&service);
    ensure!(available || any, "此外部端口已被使用，网关不支持另分端口");
    let description = format!("ConWU Rust {}", conwu_core::id());
    let args = |external| {
        format!(
            "{}<NewInternalPort>{port}</NewInternalPort><NewInternalClient>{local}</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>{description}</NewPortMappingDescription><NewLeaseDuration>3600</NewLeaseDuration>",
            query(external)
        )
    };
    let alternate = if available {
        match soap(&client, &url, &service, "AddPortMapping", &args(port)).await {
            Ok(_) => false,
            // A different client may have claimed the port since the query.
            Err(e) if any && e.downcast_ref::<UpnpFault>().is_some_and(|f| f.0 == 718) => true,
            Err(e) => return Err(e),
        }
    } else {
        true
    };
    let external = if alternate {
        let reply = soap(&client, &url, &service, "AddAnyPortMapping", &args(0)).await?;
        let doc = roxmltree::Document::parse(&reply)?;
        doc.descendants()
            .find(|n| n.tag_name().name() == "AddAnyPortMappingResponse")
            .and_then(|n| {
                n.children()
                    .find(|c| c.tag_name().name() == "NewReservedPort")
            })
            .and_then(|n| n.text())
            .context("网关未返回实际分配的外部端口")?
            .trim()
            .parse()?
    } else {
        port
    };
    Ok(Lease {
        endpoint: public_endpoint(ip, external)?,
        renew: Instant::now() + Duration::from_secs(1800),
        expires: Instant::now() + Duration::from_secs(3600),
        kind: Kind::Upnp {
            client,
            url,
            service,
            description,
        },
        local: local.into(),
        gateway: (gateway, 5351).into(),
        port,
    })
}
fn route() -> Result<(Ipv4Addr, Ipv4Addr)> {
    let route = crate::discovery::physical_route(([1, 1, 1, 1], 5351).into())?;
    let (IpAddr::V4(local), Some(SocketAddr::V4(gateway))) = (route.source, route.gateway) else {
        anyhow::bail!("出口无 IPv4 网关");
    };
    Ok((local, *gateway.ip()))
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pmp_replies_are_bound_to_the_requested_port_and_require_a_success_result() -> Result<()> {
        assert_eq!(pmp_address(&[0, 128, 0, 0, 0, 0, 0, 1, 198, 51, 100, 4])?, Ipv4Addr::new(198, 51, 100, 4));
        let mut mapping = [0, 130, 0, 0, 0, 0, 0, 2, 0xa0, 0x28, 0xc3, 0x50, 0, 0, 14, 16];
        assert_eq!(pmp_mapping(&mapping, 41000)?, (50000, 3600));
        assert!(pmp_mapping(&mapping, 41001).is_err());
        assert!(pmp_mapping(&mapping[..12], 41000).is_err());
        mapping[3] = 2;
        assert!(pmp_mapping(&mapping, 41000).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn a_silent_gateway_probe_returns_no_mapping_at_the_800_ms_budget() {
        assert_eq!(PROBE_WINDOW, Duration::from_millis(800));
        let began = time::Instant::now();
        let result = time::timeout(Duration::from_millis(1300),
            probe_within(std::future::pending::<Result<Gateway, ProbeFailure>>())).await;
        assert!(matches!(result, Ok(Err(ProbeFailure::Timeout))));
        assert!(began.elapsed() >= PROBE_WINDOW);
    }

    #[tokio::test]
    async fn ipv4_probes_record_failures_timeouts_and_cancelled_losers() {
        use futures_util::{FutureExt, future::{pending, ready}};
        let mut records = Vec::new();
        let mut record = |protocol, status, reason: Option<&str>| {
            records.push((protocol, status, reason.map(str::to_owned)));
        };
        let deadline = || time::Instant::now() + Duration::from_millis(30);
        let result = select_gateway(deadline(), [
            ready(Err(anyhow::anyhow!("no IGD device"))).boxed(),
            pending().boxed(),
            ready(Ok(Gateway::Pcp)).boxed(),
        ], &mut record).await;
        assert!(matches!(result, Ok(Gateway::Pcp)));
        assert_eq!(records, [
            ("upnp_igd", "probe_failed", Some("no IGD device".into())),
            ("pcp", "probe_ready", None),
            ("nat_pmp", "probe_timeout", Some("probe_timeout".into())),
        ]);
        let mut records = Vec::new();
        let result = select_gateway(deadline(), [
            pending().boxed(),
            ready(Ok(Gateway::Pmp(Ipv4Addr::new(203, 0, 113, 1)))).boxed(),
            pending().boxed(),
        ], |protocol, status, _| records.push((protocol, status))).await;
        assert!(matches!(result, Ok(Gateway::Pmp(_))));
        assert_eq!(records, [("nat_pmp", "probe_ready"), ("upnp_igd", "probe_cancelled"), ("pcp", "probe_cancelled")]);
    }
    #[tokio::test]
    async fn gateway_lookup_faults_distinguish_a_free_port_from_a_failed_query() -> Result<()> {
        use axum::{
            http::{HeaderMap, StatusCode},
            routing::post,
        };
        use std::sync::{Arc, Mutex};
        for (lookup, add, expected) in [
            (714, 0, Some(40000)),
            (714, 718, Some(51000)),
            (501, 0, None),
        ] {
            let changes = Arc::new(Mutex::new(Vec::new()));
            let recorded = changes.clone();
            let router = axum::Router::new().route("/", post(move |headers: HeaderMap| {
                let changes = recorded.clone();
                async move {
                    let fault = |code| (StatusCode::INTERNAL_SERVER_ERROR, format!("<Fault><UPnPError><errorCode>{code}</errorCode></UPnPError></Fault>"));
                    let header = headers["SOAPAction"].to_str().unwrap().trim_matches('"');
                    match header.split_once('#').unwrap().1 {
                        "GetExternalIPAddress" => (StatusCode::OK, "<r><NewExternalIPAddress>203.0.113.9</NewExternalIPAddress></r>".into()),
                        "GetSpecificPortMappingEntry" => fault(lookup),
                        "AddPortMapping" => {
                            changes.lock().unwrap().push("fixed");
                            if add == 0 { (StatusCode::OK, "<r/>".into()) } else { fault(add) }
                        }
                        "AddAnyPortMapping" => {
                            changes.lock().unwrap().push("alternate");
                            (StatusCode::OK, "<AddAnyPortMappingResponse><NewReservedPort>51000</NewReservedPort></AddAnyPortMappingResponse>".into())
                        }
                        action => panic!("unexpected SOAP action {action}"),
                    }
                }
            }));
            let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
            let url = url::Url::parse(&format!("http://{}/", listener.local_addr()?))?;
            let server = tokio::spawn(async move { axum::serve(listener, router).await });
            let result = upnp_lease(
                crate::discovery::http_client()?,
                url,
                "urn:schemas-upnp-org:service:WANIPConnection:2".into(),
                Ipv4Addr::LOCALHOST,
                Ipv4Addr::LOCALHOST,
                40000,
            )
            .await;
            assert_eq!(result.ok().map(|l| l.endpoint.port()), expected);
            assert_eq!(
                changes.lock().unwrap().as_slice(),
                match expected {
                    None => &[][..],
                    Some(40000) => &["fixed"][..],
                    _ => &["fixed", "alternate"][..],
                }
            );
            server.abort();
        }
        Ok(())
    }
    #[tokio::test]
    async fn gateway_assigns_an_alternate_port_and_only_that_lease_is_renewed_or_removed()
    -> Result<()> {
        use axum::{http::HeaderMap, routing::post};
        use std::sync::{Arc, Mutex};
        let calls = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
        let recorded = calls.clone();
        let router = axum::Router::new().route("/control", post(move |headers: HeaderMap, body: String| {
            let recorded = recorded.clone();
            async move {
                let header = headers["SOAPAction"].to_str().unwrap().trim_matches('"');
                let action = header.split_once('#').unwrap().1;
                let doc = roxmltree::Document::parse(&body).unwrap();
                let field = |name| doc.descendants().find(|n| n.tag_name().name() == name)
                    .and_then(|n| n.text()).unwrap_or("");
                let external = field("NewExternalPort");
                let mut calls = recorded.lock().unwrap();
                calls.push((action.into(), external.into()));
                match action {
                    "GetExternalIPAddress" => "<r><NewExternalIPAddress>203.0.113.9</NewExternalIPAddress></r>".into(),
                    "GetSpecificPortMappingEntry" if external == "40000" =>
                        "<r><NewPortMappingDescription>other application</NewPortMappingDescription></r>".into(),
                    "GetSpecificPortMappingEntry" => {
                        let description = calls.iter().find(|(k, _)| k == "description").unwrap().1.as_str();
                        format!("<r><NewInternalClient>127.0.0.1</NewInternalClient><NewInternalPort>40000</NewInternalPort><NewPortMappingDescription>{description}</NewPortMappingDescription></r>")
                    }
                    "AddAnyPortMapping" => {
                        assert_eq!(field("NewInternalPort"), "40000");
                        assert_eq!(external, "0");
                        calls.push(("description".into(), field("NewPortMappingDescription").into()));
                        "<AddAnyPortMappingResponse><NewReservedPort>51000</NewReservedPort></AddAnyPortMappingResponse>".into()
                    }
                    _ => "<r/>".into(),
                }
            }
        }));
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let url = url::Url::parse(&format!("http://{}/control", listener.local_addr()?))?;
        let server = tokio::spawn(async move { axum::serve(listener, router).await });
        let mut lease = upnp_lease(
            crate::discovery::http_client()?,
            url.clone(),
            "urn:schemas-upnp-org:service:WANIPConnection:2".into(),
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::LOCALHOST,
            40000,
        )
        .await?;
        assert_eq!(lease.port, 40000);
        assert_eq!(lease.endpoint, "203.0.113.9:51000".parse()?);
        lease.extend().await?;
        lease.close().await?;
        assert!(
            upnp_lease(
                crate::discovery::http_client()?,
                url,
                "urn:schemas-upnp-org:service:WANIPConnection:1".into(),
                Ipv4Addr::LOCALHOST,
                Ipv4Addr::LOCALHOST,
                40000
            )
            .await
            .is_err()
        );
        let calls = calls.lock().unwrap();
        let changed: Vec<_> = calls
            .iter()
            .filter(|(k, _)| {
                matches!(
                    k.as_str(),
                    "AddAnyPortMapping" | "AddPortMapping" | "DeletePortMapping"
                )
            })
            .map(|(k, p)| (k.as_str(), p.as_str()))
            .collect();
        assert_eq!(
            changed,
            [
                ("AddAnyPortMapping", "0"),
                ("AddPortMapping", "51000"),
                ("DeletePortMapping", "51000")
            ]
        );
        server.abort();
        Ok(())
    }
    #[test]
    fn pcp_nonce_and_ports() {
        let request = pcp_wire(Ipv4Addr::new(192, 168, 1, 2).into(), 40000, (Ipv4Addr::UNSPECIFIED, 50000).into(), [7; 12], 3600);
        assert_eq!(&request[24..36], &[7; 12]);
        assert_eq!(&request[40..42], &40000u16.to_be_bytes());
        assert_eq!(&request[42..44], &50000u16.to_be_bytes());
        assert_eq!(request[36], 6);
    }

    #[tokio::test]
    async fn pcp_ipv6_map_reuses_the_nonce_to_renew_and_release() -> Result<()> {
        let socket = UdpSocket::bind("[::1]:0").await?;
        let gateway = socket.local_addr()?;
        let external: SocketAddr = "[2606:4700:4700::1112]:41000".parse()?;
        let gateway_task = tokio::spawn(async move {
            let mut input = [0; 60];
            let mut nonce = None;
            for lifetime in [3600u32, 3600, 0] {
                let (size, from) = socket.recv_from(&mut input).await?;
                assert_eq!(size, 60);
                assert_eq!(input[..2], [2, 1]);
                assert_eq!(input[4..8], lifetime.to_be_bytes());
                assert_eq!(input[8..24], Ipv6Addr::LOCALHOST.octets());
                let current: [u8; 12] = input[24..36].try_into()?;
                assert_eq!(*nonce.get_or_insert(current), current);
                assert_eq!(input[36], 6);
                assert_eq!(input[40..42], 41000u16.to_be_bytes());
                if lifetime == 0 { assert_eq!(input[44..60], pcp_ip(external.ip())); }
                input[1] = 0x81;
                input[44..60].copy_from_slice(&pcp_ip(external.ip()));
                socket.send_to(&input, from).await?;
            }
            Ok::<_, anyhow::Error>(())
        });
        let mut lease = pcp(Ipv6Addr::LOCALHOST.into(), gateway, 41000).await?;
        assert_eq!(lease.endpoint, external);
        lease.extend().await?;
        lease.close().await?;
        gateway_task.await??;
        Ok(())
    }
    #[tokio::test]
    async fn late_ipv6_map_is_released_after_the_discovery_budget() -> Result<()> {
        let socket = UdpSocket::bind("[::1]:0").await?;
        let gateway = socket.local_addr()?;
        let task = tokio::spawn(async move {
            let mut buf = [0; 60];
            let (_, caller) = socket.recv_from(&mut buf).await?;
            let nonce = buf[24..36].to_vec();
            assert_eq!(buf[4..8], 3600u32.to_be_bytes());
            time::sleep(Duration::from_millis(160)).await;
            buf[1] = 0x81;
            let external: IpAddr = "2606:4700:4700::1112".parse()?;
            buf[44..60].copy_from_slice(&pcp_ip(external));
            socket.send_to(&buf, caller).await?;
            let (_, caller) = socket.recv_from(&mut buf).await?;
            assert_eq!(buf[4..8], [0;4]);
            assert_eq!(buf[24..36], nonce);
            buf[1] = 0x81;
            socket.send_to(&buf, caller).await?;
            Ok::<_, anyhow::Error>(())
        });
        let cleanup = TaskTracker::new();
        let outcome = pcp_before(Ipv6Addr::LOCALHOST.into(), gateway, 41000,
            time::Instant::now() + Duration::from_millis(80), &cleanup).await;
        assert!(matches!(outcome, Err(ProbeFailure::Timeout)));
        cleanup.close();
        time::timeout(Duration::from_secs(3), cleanup.wait()).await?;
        time::timeout(Duration::from_secs(1), task).await???;
        Ok(())
    }

    #[test]
    fn upnp_urls_stay_on_gateway() {
        assert!(
            gateway_url(
                "http://192.168.1.1:80/control",
                Ipv4Addr::new(192, 168, 1, 1)
            )
            .is_ok()
        );
        assert!(gateway_url("http://example.com/control", Ipv4Addr::new(192, 168, 1, 1)).is_err());
    }
    #[tokio::test]
    async fn upnp_extends_without_deleting_and_checks_ownership() -> Result<()> {
        use std::sync::{
            Arc,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        };
        let owned = Arc::new(AtomicBool::new(true));
        let adds = Arc::new(AtomicUsize::new(0));
        let deletes = Arc::new(AtomicUsize::new(0));
        let (o, a, d) = (owned.clone(), adds.clone(), deletes.clone());
        let router = axum::Router::new().fallback(move |headers: axum::http::HeaderMap| {
            let (owned, adds, deletes) = (o.clone(), a.clone(), d.clone());
            async move {
                let action = headers.get("SOAPAction").unwrap().to_str().unwrap();
                if action.contains("GetSpecificPortMappingEntry") {
                    return format!("<reply><NewInternalClient>127.0.0.1</NewInternalClient><NewInternalPort>40000</NewInternalPort><NewPortMappingDescription>{}</NewPortMappingDescription></reply>", if owned.load(Ordering::Relaxed) { "fixture" } else { "another-application" });
                }
                if action.contains("GetExternalIPAddress") {
                    return "<reply><NewExternalIPAddress>203.0.113.1</NewExternalIPAddress></reply>".into();
                }
                if action.contains("AddPortMapping") { adds.fetch_add(1, Ordering::Relaxed); }
                if action.contains("DeletePortMapping") { deletes.fetch_add(1, Ordering::Relaxed); }
                "<reply/>".into()
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let url = url::Url::parse(&format!("http://{}/control", listener.local_addr()?))?;
        let server = tokio::spawn(async move { axum::serve(listener, router).await });
        let mut lease = Lease {
            endpoint: "203.0.113.1:40000".parse()?,
            renew: Instant::now(),
            expires: Instant::now(),
            local: Ipv4Addr::LOCALHOST.into(),
            gateway: (Ipv4Addr::LOCALHOST, 5351).into(),
            port: 40000,
            kind: Kind::Upnp {
                client: crate::discovery::http_client()?,
                url,
                service: "urn:schemas-upnp-org:service:WANIPConnection:1".into(),
                description: "fixture".into(),
            },
        };
        lease.extend().await?;
        ensure!(
            adds.load(Ordering::Relaxed) == 1 && deletes.load(Ordering::Relaxed) == 0,
            "续租不能先删映射"
        );
        ensure!(
            lease.expires > Instant::now() && lease.renew > Instant::now(),
            "续租应更新到期时间"
        );
        owned.store(false, Ordering::Relaxed);
        ensure!(lease.extend().await.is_err(), "归属变化时不能覆盖映射");
        lease.close().await?;
        ensure!(
            adds.load(Ordering::Relaxed) == 1 && deletes.load(Ordering::Relaxed) == 0,
            "不能修改或删除其他应用的映射"
        );
        server.abort();
        let _ = server.await;
        assert!(lease.close().await.is_err(), "无法核实租约时不能报告已释放");
        Ok(())
    }
}
