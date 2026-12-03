use super::{Event, Reply, Request};
use serde_json::json;
use tokio::{
    sync::{mpsc, watch},
    time::Instant,
};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

#[derive(Clone, Copy)]
pub(crate) struct CollisionPath {
    pub round: Uuid,
    pub subround: Uuid,
    pub index: usize,
}

struct Winner {
    carrier: String,
    closed: CancellationToken,
}

pub(crate) struct CollisionListener {
    pub network: String,
    pub path: CollisionPath,
    winner: watch::Sender<Option<Winner>>,
}

impl CollisionListener {
    pub fn new(network: &str, path: CollisionPath) -> Self {
        Self {
            network: network.into(),
            path,
            winner: watch::channel(None).0,
        }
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
            });
            true
        });
        accepted
    }

    pub(crate) fn stop_unless_claimed(&self, stop: &CancellationToken) -> bool {
        // Serialize retirement with the reply path claiming the same listener.
        let winner = self.winner.borrow();
        if winner.is_some() {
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

pub(super) struct PendingDelivery {
    pub carrier: String,
    pub expires: i64,
    pub closed: CancellationToken,
}

impl PendingDelivery {
    pub fn active(&self) -> bool {
        self.expires > conwu_core::unix_seconds() && !self.closed.is_cancelled()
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
