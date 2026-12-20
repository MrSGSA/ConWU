use super::{Event, Reply, Request};
use conwu_core::{
    crypto,
    pairing::{Host, Ticket},
    unix_seconds,
};
use serde_json::json;
use std::time::Duration;
use tokio::{
    sync::{mpsc, watch},
    time::Instant,
};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;
use zeroize::Zeroizing;

#[cfg(test)]
mod tests;

struct RequestWindow {
    started: Instant,
    requests: u8,
}

impl RequestWindow {
    fn new() -> Self {
        Self {
            started: Instant::now(),
            requests: 0,
        }
    }

    fn allow(&mut self, limit: u8) -> bool {
        if self.started.elapsed() >= Duration::from_secs(1) {
            *self = Self::new();
        }
        if self.requests >= limit {
            return false;
        }
        self.requests += 1;
        true
    }
}

pub(crate) struct PairRoom {
    pub(crate) host: Host,
    pub(super) code: String,
    guest_token: Option<Zeroizing<String>>,
    unauthenticated: RequestWindow,
    authenticated: RequestWindow,
}

impl PairRoom {
    pub(super) fn new(host: Host, code: String) -> Self {
        Self {
            host,
            code,
            guest_token: None,
            unauthenticated: RequestWindow::new(),
            authenticated: RequestWindow::new(),
        }
    }

    pub(super) fn reply(&mut self, request: &Request, network: &str) -> Result<Reply, &'static str> {
        if self.host.ticket.expires <= unix_seconds() {
            return Err("room_expired");
        }
        if request.entry_admission != self.host.entry_admission
            || !request.target_network.is_empty() && request.target_network != network
        {
            return Err("room_scope_mismatch");
        }
        let authenticated = request.method != "join"
            && request.room == self.host.ticket.room
            && self.guest_token.as_ref().is_some_and(|token| {
                crypto::eq(request.token.as_bytes(), token.as_bytes())
            });
        // A maximum-size bundle uses 55 chunks. Allow the handshake, receipt and retries.
        let (window, limit, reason) = if authenticated {
            (&mut self.authenticated, 64, "delivery_rate_limited")
        } else {
            (&mut self.unauthenticated, 5, "unauthenticated_rate_limited")
        };
        if !window.allow(limit) {
            return Err(reason);
        }
        // Host::request still validates the ticket and pairing state for every operation.
        let reply = self.host.request(request).unwrap_or_else(|_| Reply {
            id: request.id.clone(),
            error: "配对请求无效、已过期或状态已改变".into(),
            ..Default::default()
        });
        if let Some(ticket) = &reply.ticket {
            self.guest_token = Some(Zeroizing::new(ticket.token.clone()));
        }
        Ok(reply)
    }
}

#[derive(Clone, Copy)]
pub(crate) struct CollisionPath {
    pub round: Uuid,
    pub subround: Uuid,
    pub index: usize,
}

struct Winner {
    carrier: String,
    closed: CancellationToken,
    socket: Option<std::net::SocketAddr>,
}

pub(crate) struct CollisionListener {
    pub network: String,
    pub path: CollisionPath,
    winner: watch::Sender<Option<Winner>>,
    socket: Option<std::net::SocketAddr>,
}

impl CollisionListener {
    pub fn new(network: &str, path: CollisionPath) -> Self {
        Self {
            network: network.into(),
            path,
            winner: watch::channel(None).0,
            socket: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn for_socket(&self, socket: std::net::SocketAddr) -> Self {
        Self { network: self.network.clone(), path: self.path, winner: self.winner.clone(), socket: Some(socket) }
    }

    #[cfg(test)]
    pub(crate) fn selected(&self) -> bool {
        self.winner.borrow().as_ref().is_some_and(|winner| winner.socket == self.socket)
    }

    pub(super) fn claim(&self, carrier: &str, closed: &CancellationToken) -> bool {
        let mut accepted = false;
        self.winner.send_if_modified(|winner| {
            if closed.is_cancelled() {
                return false;
            }
            accepted = winner
                .as_ref()
                .is_none_or(|winner| winner.carrier == carrier);
            if winner.is_some() {
                return false;
            }
            *winner = Some(Winner {
                carrier: carrier.into(),
                closed: closed.clone(),
                socket: self.socket,
            });
            true
        });
        accepted
    }

    pub(crate) fn stop_unless_claimed(&self, stop: &CancellationToken) -> bool {
        // Serialize retirement with the reply path claiming the same listener.
        let winner = self.winner.borrow();
        if winner.as_ref().is_some_and(|winner| self.socket.is_none() || self.socket == winner.socket) {
            return true;
        }
        stop.cancel();
        false
    }

    pub(crate) async fn claimed(&self) -> CancellationToken {
        let mut winner = self.winner.subscribe();
        let winner = winner
            .wait_for(Option::is_some)
            .await
            .expect("collision listener owns the sender");
        winner.as_ref().unwrap().closed.clone()
    }
}

#[tokio::test]
async fn only_the_claimed_socket_survives_candidate_retirement() {
    let path = CollisionPath { round: Uuid::new_v4(), subround: Uuid::new_v4(), index: 0 };
    let listener = CollisionListener::new("network", path);
    let selected = listener.for_socket("127.0.0.1:24500".parse().unwrap());
    let other = listener.for_socket("127.0.0.1:24501".parse().unwrap());
    let winner = CancellationToken::new();
    let loser = CancellationToken::new();
    assert!(selected.claim("winner", &winner));
    assert!(!other.claim("other candidate", &loser));
    assert!(selected.selected());
    assert!(selected.stop_unless_claimed(&winner));
    assert!(!other.stop_unless_claimed(&loser));
    assert!(loser.is_cancelled());
    assert!(!winner.is_cancelled());
    winner.cancel();
    assert!(listener.claimed().await.is_cancelled());
}

pub(super) struct PendingDelivery {
    pub carrier: String,
    room: String,
    expires: i64,
    closed: CancellationToken,
    complete: bool,
}

impl PendingDelivery {
    pub fn new(carrier: &str, ticket: &Ticket, closed: &CancellationToken) -> Self {
        Self {
            carrier: carrier.into(),
            room: ticket.room.clone(),
            expires: ticket.expires,
            closed: closed.clone(),
            complete: false,
        }
    }

    pub fn active(&self) -> bool {
        !self.complete && self.live()
    }

    fn live(&self) -> bool {
        self.expires > conwu_core::unix_seconds() && !self.closed.is_cancelled()
    }

    pub fn matches(&self, carrier: &str, ticket: &Ticket) -> bool {
        self.carrier == carrier && self.room == ticket.room && self.live()
    }

    pub fn finish(&mut self) {
        self.complete = true;
    }
}

pub(super) struct RpcLog<'a> {
    pub events: &'a mpsc::Sender<Event>,
    pub mode: &'a str,
    pub carrier: &'a str,
    pub side: &'static str,
    pub collision: Option<CollisionPath>,
}

pub(super) fn reply_status(
    request: &Request,
    reply: &Reply,
) -> (&'static str, Option<&'static str>) {
    if !reply.error.is_empty() {
        return ("rejected", Some("peer_rejected_request"));
    }
    if reply.ticket.is_some() {
        return ("ticket", None);
    }
    if request.method == "chunk" {
        return ("chunk", None);
    }
    if request.method == "received" {
        return ("received", None);
    }
    if let Some(state) = &reply.state {
        if !state.outcome.is_empty() {
            return ("terminal", Some("application_closed"));
        }
        if state.approved {
            return ("approved", None);
        }
        return ("pending", None);
    }
    ("reply", None)
}

impl RpcLog<'_> {
    pub fn record(
        &self,
        request: &Request,
        started: Instant,
        attempt: Option<u8>,
        status: &str,
        reason: Option<&str>,
    ) {
        if !matches!(
            request.method.as_str(),
            "join" | "poll" | "reveal" | "chunk" | "received" | "cancel"
        ) {
            return;
        }
        let fields = json!({
            "role": self.side, "mode": self.mode, "carrier_id": self.carrier,
            "round": self.collision.map(|path| path.round),
            "collision": self.collision.map(|path| path.subround),
            "subround": self.collision.map(|path| path.index + 1),
            "method": request.method, "request_id": request.id, "attempt": attempt,
            "status": status, "elapsed_ms": started.elapsed().as_millis() as u64, "reason": reason,
        });
        let _ = self.events.try_send(Event::PairRpc(fields));
    }
}
