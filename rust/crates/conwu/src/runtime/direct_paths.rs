use super::*;
use futures_util::{StreamExt, stream::FuturesUnordered};

const PAIR_PATH_WINDOW: Duration = Duration::from_secs(1);
// Member routes become verified after the periodic one-second challenge.
const MEMBER_PATH_WINDOW: Duration = Duration::from_secs(2);

async fn connect<T, F>(
    paths: &DirectPaths,
    allow_lan: bool,
    window: Duration,
    stop: &CancellationToken,
    attempt: impl Fn(SocketAddr, SocketAddr) -> F,
) -> Option<T>
where
    F: std::future::Future<Output = Result<T>>,
{
    for candidates in paths.dial_tiers(allow_lan) {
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
        if mode == "phantun" {
            let ipv4_source = self
                .raw_controls
                .lock()
                .unwrap()
                .get(&(mode.to_owned(), port))
                .map(|control| control.source.ip());
            paths.lan.retain(|endpoint| {
                endpoint.is_ipv6()
                    || ipv4_source
                        .is_some_and(|source| source.is_unspecified() || source == endpoint.ip())
            });
        }
        if !ipv6 {
            paths.ipv6 = None;
            paths.lan.retain(SocketAddr::is_ipv4);
        }
        paths
    }

    pub(super) async fn pair_direct_paths(
        &self,
        mode: &str,
        state: &Value,
        paths: &DirectPaths,
        request: &Request,
        stop: &CancellationToken,
    ) -> Option<(SocketAddr, Pipe, pairing::Ticket)> {
        connect(
            paths,
            state["SharedLan"] == true,
            if stream_mode(mode) {
                PAIR_PATH_WINDOW
            } else {
                MEMBER_PATH_WINDOW
            },
            stop,
            |peer, source| async move {
                let mut pipe = if stream_mode(mode) {
                    let socket = transport::tcp_open_from(peer, source).await?;
                    transport::client_socket(mode, socket, "", true, &self.cancel).await?
                } else {
                    crate::raw::connect_from(
                        self,
                        mode,
                        peer,
                        source,
                        &self.cancel,
                        "LAN／IPv6 首配",
                    )
                    .await?
                };
                let ticket = rpc(&mut pipe, &mut request.clone(), stop)
                    .await?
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
        let attempt = connect(
            &paths,
            true,
            MEMBER_PATH_WINDOW,
            &request,
            |peer, source| async move {
                if tcp_prediction::member_link_verified(running, None) {
                    return Ok(());
                }
                let mode = network.settings.mode()?;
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
                    crate::raw::connect_from(self, mode, peer, source, &stop, "LAN／IPv6 成员重连")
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
        drop(reservation);
        authenticated || tcp_prediction::member_link_verified(running, None)
    }
}
