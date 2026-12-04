use super::*;
use futures_util::{StreamExt, stream::FuturesUnordered};

const PAIR_PATH_WINDOW: Duration = Duration::from_secs(1);
// Member routes become verified after the periodic one-second challenge.
const MEMBER_PATH_WINDOW: Duration = Duration::from_secs(2);
pub(super) const FAST_PATH_LEAD: Duration = Duration::from_millis(200);

pub(super) fn summary_fields(summary: &Value) -> String {
    summary.as_object().into_iter().flatten()
        .map(|(key, value)| format!("{key}={value}"))
        .collect::<Vec<_>>().join(" ")
}

type DialTiers = [Vec<(SocketAddr, SocketAddr)>; 2];

async fn connect<T, F, const N: usize>(
    tiers: [Vec<(SocketAddr, SocketAddr)>; N],
    window: Duration,
    stop: &CancellationToken,
    pacing: Duration,
    attempt: impl Fn(SocketAddr, SocketAddr) -> F,
) -> Option<T>
where
    F: std::future::Future<Output = Result<T>>,
{
    let clocks: [_; N] = std::array::from_fn(|_| tokio::sync::Mutex::new(None::<tokio::time::Instant>));
    let has_fast = tiers.iter().take(2).any(|tier| !tier.is_empty());
    let started = tokio::time::Instant::now();
    let attempt = &attempt;
    let mut pending = FuturesUnordered::new();
    for (index, candidates) in tiers.into_iter().enumerate() {
        let first = started + if index == 2 && has_fast { FAST_PATH_LEAD } else { Duration::ZERO };
        let clock = &clocks[index];
        for (peer, source) in candidates {
            pending.push(async move {
                tokio::time::sleep_until(first).await;
                if !pacing.is_zero() {
                    let mut last = clock.lock().await;
                    if let Some(previous) = *last {
                        tokio::time::sleep_until(previous + pacing).await;
                    }
                    *last = Some(tokio::time::Instant::now());
                }
                attempt(peer, source).await
            });
        }
    }
    let winner = async {
        while let Some(result) = pending.next().await {
            if let Ok(value) = result {
                return Some(value);
            }
        }
        None
    };
    tokio::select! {
        biased;
        _ = stop.cancelled() => None,
        outcome = tokio::time::timeout(window + if has_fast { FAST_PATH_LEAD } else { Duration::ZERO }, winner) =>
            outcome.ok().flatten(),
    }
}

impl Engine {
    async fn ipv6_open_pipe(
        &self, mode: &str, reserved: std::net::TcpListener,
        offer: crate::assistance::ipv6_open::Offer, at: tokio::time::Instant, parent: &CancellationToken,
    ) -> Result<Pipe> {
        ensure!(reserved.local_addr()? == offer.local, "协调 IPv6 探测地址与本机端点不一致");
        drop(reserved);
        let open = async {
            if stream_mode(mode) {
                tokio::time::sleep_until(at).await;
                transport::connect_from(offer.peer, offer.local, parent).await
            } else {
                let pipe = crate::raw::connect_direct_from(self, mode, offer.peer, offer.local, parent, "IPv6 双向探测").await?;
                tokio::time::sleep_until(at).await;
                // A user-space carrier opens the tuple when the local bridge gets its first datagram.
                pipe.tx.send(b"CW6".to_vec()).await?;
                Ok(pipe)
            }
        };
        tokio::time::timeout_at(at + MEMBER_PATH_WINDOW, open).await?
    }

    pub(super) async fn pair_ipv6_open(
        &self, client: &crate::assistance::Client, state: &Value, mode: &str, parent: &CancellationToken,
    ) -> Result<(SocketAddr, Pipe)> {
        let source = client.ipv6_local_ip().context("本机无可用公网 IPv6")?;
        let reserved = std::net::TcpListener::bind((source, 0))?;
        let (offer, at) = client.room_ipv6_open(state, reserved.local_addr()?.port()).await?;
        let pipe = self.ipv6_open_pipe(mode, reserved, offer, at, parent).await?;
        Ok((offer.peer, pipe))
    }

    pub(super) fn local_direct_paths(
        &self,
        network: &Network,
        preferred: Option<IpAddr>,
    ) -> DirectPaths {
        let Ok(mode) = network.settings.mode() else {
            return DirectPaths::default();
        };
        let port = network.settings.listen_port;
        let (ipv6, mapped_ipv6) = {
            let listeners = self.listeners.lock().unwrap();
            let Some(listener) = listeners.get(&(mode.to_owned(), port)).filter(|listener| {
                !listener.cancel.is_cancelled() && !listener.finished.is_cancelled()
            }) else {
                return DirectPaths::default();
            };
            (listener.ipv6, listener.gateway.as_ref().and_then(|mapping| mapping.endpoint(true)))
        };
        let virtual_ip = network
            .profile
            .as_ref()
            .and_then(|profile| profile.local_ip().ok())
            .map(IpAddr::from);
        let mut paths = DirectPaths::local(port, preferred, virtual_ip);
        if raw_tcp_mode(mode) {
            let ipv4_source = self.raw_controls.lock().unwrap().get(&(mode.to_owned(), port))
                .map(|control| control.source.ip());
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
        if let (Some(address), Some((endpoint, local))) = (ipv6, mapped_ipv6)
            && (address.is_unspecified() || address == local)
        {
            paths.ipv6 = Some(endpoint);
        }
        paths
    }

    pub(super) async fn pair_direct_paths(
        &self,
        mode: &str,
        state: &Value,
        paths: &DirectPaths,
        tiers: DialTiers,
        public: Vec<(SocketAddr, SocketAddr)>,
        request: &Request,
        stop: &CancellationToken,
        attempted: &[std::sync::atomic::AtomicUsize; 3],
    ) -> Option<(SocketAddr, Pipe, pairing::Ticket)> {
        let [lan, ipv6] = tiers;
        let public_peers: Vec<_> = public.iter().map(|(peer, _)| *peer).collect();
        let public_peers = &public_peers;
        connect(
            [lan, ipv6, public],
            if stream_mode(mode) {
                PAIR_PATH_WINDOW
            } else {
                MEMBER_PATH_WINDOW
            },
            stop,
            Duration::ZERO,
            |peer, source| async move {
                let tier = if public_peers.contains(&peer) { 2 } else { usize::from(paths.ipv6 == Some(peer)) };
                attempted[tier].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let mut pipe = if stream_mode(mode) {
                    let socket = transport::tcp_open_from(peer, source).await?;
                    transport::socket_pipe(socket, &self.cancel)?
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
                let reply = rpc(&mut pipe, &mut request, stop).await?;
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
    ) -> bool {
        if network.paused {
            return false;
        }
        if tcp_prediction::member_link_verified(running, None) {
            return true;
        }
        let (paths, request, shared, gateway, reflexive) = {
            let state = running.reconnect.lock().unwrap();
            if !state.delay().is_zero() {
                return false;
            }
            (state.direct_paths(), state.report().0,
                state.shared_public_ipv4(running.observed_tcp.read().unwrap().map(|path| path.mapped)),
                state.gateway_endpoint(), state.reflexive_endpoint())
        };
        if paths.is_none() && gateway.is_none() && reflexive.is_none() { return false; }
        let paths = paths.unwrap_or_default();
        let Ok(reservation) = running.dialing.try_lock() else {
            return false;
        };
        let Ok(mode) = network.settings.mode() else {
            return false;
        };
        let window = MEMBER_PATH_WINDOW;
        let pacing = if stream_mode(mode) {
            Duration::from_millis(u64::from(network.settings.pacing_interval_ms.unwrap_or(0)))
        } else {
            Duration::ZERO
        };
        let [mut lan, ipv6] = paths.dial_tiers_with_shared_ipv4(true, shared);
        let routed = |peer| discovery::local_route(peer).ok().map(|source| (peer, SocketAddr::new(source, 0)));
        if let Some(candidate) = reflexive.and_then(routed)
            && !lan.contains(&candidate) && !ipv6.contains(&candidate)
        {
            lan.insert(0, candidate);
        }
        let ipv4 = gateway.filter(|peer| Some(*peer) != reflexive).and_then(routed).into_iter().collect();
        let attempt = connect(
            [lan, ipv6, ipv4],
            window,
            &request,
            pacing,
            |peer, source| async move {
                if tcp_prediction::member_link_verified(running, None) {
                    return Ok(());
                }
                let stop = running.cancel.child_token();
                let cleanup = stop.clone().drop_guard();

                let pipe = if stream_mode(mode) {
                    transport::connect_from(peer, source, &stop)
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
            if paths.ipv6.is_some() && running.reconnect.lock().unwrap().begin_ipv6_open() {
                let engine = self.clone();
                let running = running.clone();
                let network = network.clone();
                self.tracker.spawn(async move {
                    let work = engine.open_member_ipv6(&running, &network, None);
                    tokio::select! {
                        _ = request.cancelled() => {}
                        _ = running.cancel.cancelled() => {}
                        _ = work => {}
                    }
                });
            }
        }
        drop(reservation);
        connected
    }

    pub(super) async fn open_member_ipv6(self: &Arc<Self>, running: &Arc<Running>, network: &Network,
        prewarm_after: Option<Instant>,
    ) -> Result<()> {
        let profile = network.profile.as_ref().context("IPv6 双向探测缺少成员身份")?;
        let client = crate::assistance::Client::open(&network.settings.service, &network.settings.certificate_pin, false).await?;
        let source = client.ipv6_local_ip().context("本机无可用公网 IPv6")?;
        let reserved = std::net::TcpListener::bind((source, 0))?;
        let (offer, at) = client.member_ipv6_open(profile, running.boot, reserved.local_addr()?).await?;
        if tcp_prediction::member_link_verified_since(running, None, prewarm_after) { return Ok(()); }
        let scope = running.cancel.child_token();
        let cleanup = scope.clone().drop_guard();
        let mode = network.settings.mode()?;
        let pipe = self.ipv6_open_pipe(mode, reserved, offer, at, &scope).await?;
        self.tracker.spawn(self.clone().serve(pipe, mode.into(), offer.peer, Some(network.id.clone())));
        if tcp_prediction::wait_for_member_link_since(running, tokio::time::Instant::now() + MEMBER_PATH_WINDOW,
            Some(offer.peer), prewarm_after).await
        {
            cleanup.disarm();
            let _ = self.events.try_send(Event::PathDiagnostic(json!({"event":"ipv6_simultaneous_authenticated",
                "network_id":network.id,"endpoint":offer.peer})));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{io::AsyncReadExt, net::TcpListener, time};

    #[tokio::test]
    async fn late_ipv4_can_win_without_waiting_for_an_ipv6_blackhole() -> Result<()> {
        let lan: SocketAddr = "10.0.0.10:44000".parse()?;
        let ipv6: SocketAddr = "[2606:4700:4700::1111]:44000".parse()?;
        let ipv4: SocketAddr = "198.51.100.9:44000".parse()?;
        let started = time::Instant::now();
        let stopped = CancellationToken::new();
        let task = |peer, _| {
            let stopped = stopped.clone();
            async move {
                if peer != ipv4 {
                    let _guard = stopped.drop_guard();
                    std::future::pending::<()>().await;
                }
                Ok(peer)
            }
        };
        let result = connect([vec![(lan, lan)], vec![(ipv6, ipv6)], vec![(ipv4, ipv4)]],
            Duration::from_secs(2), &CancellationToken::new(), Duration::ZERO, task).await;
        assert_eq!(result, Some(ipv4));
        assert!(started.elapsed() >= FAST_PATH_LEAD && started.elapsed() < Duration::from_secs(1));
        assert!(stopped.is_cancelled());
        Ok(())
    }

    #[tokio::test]
    async fn native_direct_path_pacing_closes_losers_after_a_verified_result() -> Result<()> {
        let app = crate::tests::app().await?;
        let settings: crate::model::Settings = serde_json::from_value(json!({"pacing_interval_ms": 250}))?;
        assert!(serde_json::to_value(crate::model::Settings::default())?.get("pacingIntervalMs").is_none());
        let pacing = Duration::from_millis(u64::from(settings.pacing_interval_ms.context("missing pacing")?));
        let source: SocketAddr = "127.0.0.1:0".parse()?;
        let stop = CancellationToken::new();
        let _stop_guard = stop.clone().drop_guard();
        let message = [0x52; 256];
        let reply = [0x76; 256];

        for mode in ["tcp"] {
            let listeners = [
                TcpListener::bind(source).await?,
                TcpListener::bind(source).await?,
                TcpListener::bind(source).await?,
                TcpListener::bind(source).await?,
            ];
            let peers = listeners.iter().map(TcpListener::local_addr).collect::<std::io::Result<Vec<_>>>()?;
            println!("direct path fixture {}", json!({"mode": mode, "targets": peers, "intervalMs": pacing.as_millis()}));
            let tiers = [peers.iter().map(|&peer| (peer, source)).collect(), Vec::new()];
            let starts = std::sync::Mutex::new(Vec::new());
            let connect_to_peer = connect(tiers, MEMBER_PATH_WINDOW, &stop, pacing, |peer, local| {
                let stop = &stop;
                let starts = &starts;
                async move {
                    starts.lock().unwrap().push((peer, time::Instant::now()));
                    let stream = transport::tcp_open_from(peer, local).await?;
                    let mut pipe = transport::socket_pipe(stream, stop)?;
                    pipe.tx.send(message.to_vec()).await?;
                    ensure!(pipe.rx.recv().await.as_deref() == Some(reply.as_slice()), "peer reply invalid");
                    Ok((peer, pipe))
                }
            });
            let stalled = async {
                let (mut socket, _) = listeners[0].accept().await?;
                let mut buf = [0; 512];
                loop {
                    match socket.read(&mut buf).await {
                        Ok(0) => return Ok::<_, anyhow::Error>(()),
                        Ok(_) => {}
                        Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => return Ok(()),
                        Err(error) => return Err(error.into()),
                    }
                }
            };
            let success = async {
                let (socket, _) = listeners[1].accept().await?;
                let mut pipe = transport::socket_pipe(socket, &stop)?;
                ensure!(pipe.rx.recv().await.as_deref() == Some(message.as_slice()), "peer message invalid");
                pipe.tx.send(reply.to_vec()).await?;
                ensure!(pipe.rx.recv().await.as_deref() == Some(b"received"), "winner closed prematurely");
                Ok::<_, anyhow::Error>(())
            };
            let client = async {
                let (peer, pipe) = connect_to_peer.await.context("registered peer did not connect")?;
                ensure!(peer == peers[1], "unexpected winner");
                pipe.tx.send(b"received".to_vec()).await?;
                Ok::<_, anyhow::Error>(pipe)
            };
            let (_, _, _winner) = time::timeout(Duration::from_secs(5), async {
                tokio::try_join!(stalled, success, client)
            }).await??;

            let launched = starts.into_inner().unwrap();
            assert_eq!(launched.iter().map(|&(peer, _)| peer).collect::<Vec<_>>(), peers[..2]);
            let gap = launched[1].1 - launched[0].1;
            assert!(gap >= pacing, "{mode}: {gap:?}");
        }
        app.engine.shutdown().await?;
        Ok(())
    }
}
