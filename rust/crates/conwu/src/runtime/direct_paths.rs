use super::*;
use futures_util::{StreamExt, stream::FuturesUnordered};

const PAIR_PATH_WINDOW: Duration = Duration::from_secs(1);
// Member routes become verified after the periodic one-second challenge.
const MEMBER_PATH_WINDOW: Duration = Duration::from_secs(2);
const FAKETCP_MEMBER_PATH_WINDOW: Duration = Duration::from_secs(3);

pub(super) fn summary_fields(summary: &Value) -> String {
    summary.as_object().into_iter().flatten()
        .map(|(key, value)| format!("{key}={value}"))
        .collect::<Vec<_>>().join(" ")
}

pub(super) async fn coordinator_ipv6_route(service: &str) -> Option<IpAddr> {
    let endpoint = url::Url::parse(service).ok()?;
    let host = endpoint.host_str()?.trim_matches(['[', ']']);
    let port = endpoint.port_or_known_default()?;
    let addresses = tokio::time::timeout(Duration::from_secs(1), crate::dns::addresses(host)).await.ok()?.ok()?;
    addresses.into_iter().filter(IpAddr::is_ipv6).find_map(|ip| {
        discovery::local_route(SocketAddr::new(ip, port)).ok().filter(|ip| discovery::public(*ip))
    })
}

type DialTiers = [Vec<(SocketAddr, SocketAddr)>; 2];

async fn connect<T, F>(
    tiers: DialTiers,
    window: Duration,
    stop: &CancellationToken,
    attempt: impl Fn(SocketAddr, SocketAddr) -> F,
) -> Option<T>
where
    F: std::future::Future<Output = Result<T>>,
{
    for candidates in tiers {
        let tier = async {
            let mut pending = candidates
                .into_iter()
                .map(|(peer, source)| attempt(peer, source))
                .collect::<FuturesUnordered<_>>();
            while let Some(result) = pending.next().await {
                if let Ok(value) = result {
                    return Some(value);
                }
            }
            None
        };
        tokio::select! {
            biased;
            _ = stop.cancelled() => return None,
            outcome = tokio::time::timeout(window, tier) => {
                if let Ok(Some(value)) = outcome { return Some(value); }
            }
        }
    }
    None
}

impl Running {
    pub(crate) fn preferred_paths_pending(&self) -> bool {
        let paths = self.reconnect.lock().unwrap().untried_direct_paths();
        paths.is_some_and(|paths| paths.dial_tiers(true).iter().any(|tier| !tier.is_empty()))
    }
}

impl Engine {
    pub(super) fn local_direct_paths(
        &self,
        network: &Network,
        preferred: Option<IpAddr>,
    ) -> DirectPaths {
        let Ok(mode) = network.settings.mode() else {
            return DirectPaths::default();
        };
        let port = network.settings.listen_port;
        let ipv6 = {
            let listeners = self.listeners.lock().unwrap();
            let Some(listener) = listeners.get(&(mode.to_owned(), port)).filter(|listener| {
                !listener.cancel.is_cancelled() && !listener.finished.is_cancelled()
            }) else {
                return DirectPaths::default();
            };
            listener.ipv6
        };
        let virtual_ip = network
            .profile
            .as_ref()
            .and_then(|profile| profile.local_ip().ok())
            .map(IpAddr::from);
        let mut paths = DirectPaths::local(port, preferred, virtual_ip);
        if raw_tcp_mode(mode) {
            let ipv4_source = if mode == "faketcp" {
                self.fake_mappings.read().unwrap().get(&port)
                    .filter(|mapping| !mapping.cancel.is_cancelled())
                    .map(|mapping| mapping.local.ip())
            } else {
                self.raw_controls.lock().unwrap().get(&(mode.to_owned(), port))
                    .map(|control| control.source.ip())
            };
            paths.lan.retain(|endpoint| {
                endpoint.is_ipv6()
                    || ipv4_source
                        .is_some_and(|source| source.is_unspecified() || source == endpoint.ip())
            });
        }
        match ipv6 {
            None => {
                paths.ipv6 = None;
                paths.lan.retain(SocketAddr::is_ipv4);
            }
            Some(address) if !address.is_unspecified() => {
                paths.ipv6 = discovery::public(address).then(|| SocketAddr::new(address, port));
                paths.lan.retain(|endpoint| endpoint.is_ipv4() || endpoint.ip() == address);
            }
            _ => {}
        }
        paths
    }

    pub(super) async fn pair_direct_paths(
        &self,
        mode: &str,
        state: &Value,
        paths: &DirectPaths,
        tiers: DialTiers,
        request: &Request,
        stop: &CancellationToken,
        attempted: &[std::sync::atomic::AtomicUsize; 2],
    ) -> Option<(SocketAddr, Pipe, pairing::Ticket)> {
        connect(
            tiers,
            if stream_mode(mode) {
                PAIR_PATH_WINDOW
            } else {
                MEMBER_PATH_WINDOW
            },
            stop,
            |peer, source| async move {
                let tier = usize::from(paths.ipv6 == Some(peer));
                attempted[tier].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let mut pipe = if stream_mode(mode) {
                    let socket = transport::tcp_open_from(peer, source).await?;
                    transport::client_socket(mode, socket, "", true, &self.cancel).await?
                } else {
                    crate::raw::connect_direct_from(
                        self,
                        mode,
                        peer,
                        source,
                        &self.cancel,
                        "LAN／IPv6 首配",
                    )
                    .await?
                };
                let mut request = request.clone();
                let reply = if matches!(mode, "faketcp" | "tcpraw") {
                    // A native worker may still be installing the outer connection
                    // when the first datagram arrives. Retry inside this tier's window.
                    rpc_with_wait(&mut pipe, &mut request, stop, RAW_CANDIDATE_RPC_WAIT).await?
                } else {
                    rpc(&mut pipe, &mut request, stop).await?
                };
                let ticket = reply
                    .ticket
                    .context("主机未返回配对票据")?;
                validate_pair_ticket(&ticket, Some(state))?;
                Ok((peer, pipe, ticket))
            },
        )
        .await
    }

    pub(super) async fn reconnect_direct_paths(
        self: &Arc<Self>,
        running: &Arc<Running>,
        network: &Network,
        profile: &Profile,
    ) -> bool {
        if network.paused {
            return false;
        }
        if tcp_prediction::member_link_verified(running, None) {
            return true;
        }
        let (paths, request) = {
            let state = running.reconnect.lock().unwrap();
            if !state.delay().is_zero() {
                return false;
            }
            (state.direct_paths(), state.report().0)
        };
        let Some(paths) = paths else {
            return false;
        };
        let Ok(reservation) = running.dialing.try_lock() else {
            return false;
        };
        let Ok(mode) = network.settings.mode() else {
            return false;
        };
        let window = if mode == "faketcp" { FAKETCP_MEMBER_PATH_WINDOW } else { MEMBER_PATH_WINDOW };
        let attempt = connect(
            paths.dial_tiers(true),
            window,
            &request,
            |peer, source| async move {
                if tcp_prediction::member_link_verified(running, None) {
                    return Ok(());
                }
                let stop = running.cancel.child_token();
                let cleanup = stop.clone().drop_guard();
                let pin = profile.pair.transport_key_pin.as_deref().unwrap_or("");
                let pipe = if stream_mode(mode) {
                    transport::connect_role_from(
                        mode,
                        peer,
                        pin,
                        source,
                        !network.created_here,
                        &self.identity,
                        &stop,
                    )
                    .await?
                } else {
                    crate::raw::connect_direct_from(self, mode, peer, source, &stop, "LAN／IPv6 成员重连")
                        .await?
                };
                let pipe_closed = pipe.cancel.clone();
                self.tracker.spawn(self.clone().serve(
                    pipe,
                    mode.to_owned(),
                    peer,
                    Some(network.id.clone()),
                ));
                while !tcp_prediction::member_link_verified(running, Some(peer)) {
                    tokio::select! {
                        _ = pipe_closed.cancelled() => anyhow::bail!("成员连接已关闭"),
                        _ = tokio::time::sleep(Duration::from_millis(25)) => {}
                    }
                }
                cleanup.disarm();
                Ok(())
            },
        );
        let authenticated = tokio::select! {
            _ = running.cancel.cancelled() => false,
            result = attempt => result.is_some(),
        };
        let connected = authenticated || tcp_prediction::member_link_verified(running, None);
        if !connected {
            running.reconnect.lock().unwrap().allow_ipv4_after_direct_paths(&request);
        }
        drop(reservation);
        connected
    }
}
