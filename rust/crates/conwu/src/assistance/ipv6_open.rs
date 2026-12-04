use super::{Assist, Client, MemberRequest};
use anyhow::{Context, Result, ensure};
use conwu_core::identity::{Member, Profile};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{net::SocketAddr, time::{Duration, Instant}};
use tokio::time;
use uuid::Uuid;

const LEAD: Duration = Duration::from_millis(2100);
const LIVE: Duration = Duration::from_secs(6);
pub(crate) const CAPABILITY: &str = "Ipv6OpenV1";

#[derive(Default)]
pub(super) struct Barrier {
    endpoints: [Option<SocketAddr>; 2],
    start: Option<Instant>,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub(crate) struct Offer {
    pub local: SocketAddr,
    pub peer: SocketAddr,
    pub start_after_ms: i64,
}

impl Barrier {
    pub(super) fn guest_ready(&self) -> bool {
        self.endpoints[1].is_some()
    }

    pub(super) fn expired(&self, now: Instant) -> bool {
        self.start.is_some_and(|at| now > at + LIVE)
    }

    pub(super) fn ready(&mut self, slot: usize, endpoint: SocketAddr, now: Instant) -> Result<Option<Offer>> {
        ensure!(endpoint.is_ipv6() && crate::discovery::public(endpoint.ip()) && endpoint.port() >= 1024,
            "IPv6 双向探测需要公网单播端点");
        ensure!(!self.expired(now), "IPv6 双向探测窗口已过期");
        ensure!(*self.endpoints[slot].get_or_insert(endpoint) == endpoint, "IPv6 双向探测端点已改变");
        let Some(peer) = self.endpoints[1 - slot].filter(|peer| *peer != endpoint) else { return Ok(None); };
        let start = *self.start.get_or_insert(now + LEAD);
        let delay = if start >= now { (start - now).as_millis() as i64 } else { -((now - start).as_millis() as i64) };
        Ok(Some(Offer { local: endpoint, peer, start_after_ms: delay }))
    }
}

pub(super) struct MemberOpen {
    pub touched: Instant,
    pub boots: [Option<Uuid>; 2],
    pub barrier: Barrier,
}

impl Assist {
    pub(crate) fn open_member_ipv6(&self, network: &str, input: &MemberRequest, peer: &Member) -> Result<Value> {
        let endpoint: SocketAddr = input.endpoint.parse()?;
        ensure!(input.ready && input.prediction.is_none() && !input.has_member_collision_update(),
            "无效的 IPv6 成员探测");
        let now = Instant::now();
        let slot = usize::from(input.slot > peer.slot);
        let mut rooms = self.member_ipv6.lock().unwrap();
        rooms.retain(|_, room| now.duration_since(room.touched) <= LIVE * 2 && !room.barrier.expired(now));
        ensure!(rooms.len() < 4096 || rooms.contains_key(network), "IPv6 探测房间已满");
        let room = rooms.entry(network.into()).or_insert_with(|| MemberOpen {
            touched: now, boots: [None; 2], barrier: Barrier::default(),
        });
        if room.boots[slot].is_some_and(|boot| boot != input.boot) {
            room.boots = [None; 2];
            room.barrier = Barrier::default();
        }
        room.boots[slot] = Some(input.boot);
        room.touched = now;
        Ok(json!({"Ipv6Open":room.barrier.ready(slot, endpoint, now)?}))
    }
}

impl Client {
    fn ipv6_client(&self) -> Option<Self> {
        if self.endpoint.is_ipv6() { return Some(self.clone()); }
        let (endpoint, http) = self.ipv6.as_ref()?;
        Some(Self { endpoint: *endpoint, http: http.clone(), base: self.base.clone(), ipv6: None })
    }

    pub(crate) fn ipv6_local_ip(&self) -> Option<std::net::IpAddr> {
        let ip = crate::discovery::local_route(self.ipv6_client()?.endpoint).ok()?;
        crate::discovery::public(ip).then_some(ip)
    }

    pub(crate) async fn room_ipv6_open(&self, state: &Value, port: u16) -> Result<(Offer, time::Instant)> {
        let client = self.ipv6_client().context("协调器无 IPv6 HTTPS 入口")?;
        let room = state["Room"].as_str().context("协调房间编号缺失")?;
        let body = json!({"Token":state["Token"],"RegisterIpv6OpenPort":port});
        poll_offer(|| client.room(room, &body)).await
    }

    pub(crate) async fn member_ipv6_open(&self, profile: &Profile, boot: Uuid, endpoint: SocketAddr) -> Result<(Offer, time::Instant)> {
        let client = self.ipv6_client().context("协调器无 IPv6 HTTPS 入口")?;
        let path = format!("v3/mesh/{}/ipv6-open", profile.pair.network);
        let auth = hex::encode_upper(profile.pair.key("discovery-auth"));
        let (client, path, auth) = (&client, &path, &auth);
        poll_offer(move || async move {
            let request = MemberRequest::create(profile, boot, endpoint)?;
            let input = serde_json::to_value(&request)?;
            client.post(path, &input, Some(auth)).await
        }).await
    }
}

async fn poll_offer<F>(mut post: impl FnMut() -> F) -> Result<(Offer, time::Instant)>
where F: std::future::Future<Output = Result<Value>> {
    time::timeout(LIVE + LEAD, async {
        loop {
            let sent = time::Instant::now();
            let response = post().await?;
            let received = time::Instant::now();
            if !response["Ipv6Open"].is_null() {
                let offer: Offer = serde_json::from_value(response["Ipv6Open"].clone())?;
                ensure!(offer.local.is_ipv6() && offer.peer.is_ipv6()
                    && crate::discovery::public(offer.local.ip()) && crate::discovery::public(offer.peer.ip())
                    && (-1500..=2100).contains(&offer.start_after_ms), "IPv6 探测排程无效");
                let delay = Duration::from_millis(offer.start_after_ms.max(0) as u64);
                return Ok((offer, received + delay.saturating_sub((received - sent) / 2)));
            }
            time::sleep(Duration::from_millis(150)).await;
        }
    }).await?
}

#[cfg(test)]
#[test]
fn ipv6_open_waits_for_the_second_endpoint_and_uses_the_same_start() -> Result<()> {
    let mut barrier = Barrier::default();
    let now = Instant::now();
    let first: SocketAddr = "[2606:4700:4700::1111]:45001".parse()?;
    let second: SocketAddr = "[2606:4700:4700::1112]:45002".parse()?;
    assert!(barrier.ready(0, first, now)?.is_none());
    let peer = barrier.ready(1, second, now + Duration::from_millis(620))?.unwrap();
    let local = barrier.ready(0, first, now + Duration::from_millis(720))?.unwrap();
    assert_eq!(peer.peer, local.local);
    assert_eq!(peer.local, local.peer);
    assert_eq!(peer.start_after_ms - local.start_after_ms, 100);
    assert!(barrier.ready(0, second, now + Duration::from_millis(760)).is_err());
    Ok(())
}
