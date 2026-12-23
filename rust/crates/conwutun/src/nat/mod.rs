//! Signed, point-to-point TCP mapping observations. Diagnostics are evidence,
//! not a permission to probe an address or to assume a NAT filtering policy.
use crate::coord::{Envelope, codec::*, identity::Directory};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;

mod profile;
pub use conwutun_platform::admission::batch::{Batch, Block, MAX_PENDING, Mode, Round, STEP_MS};
pub use profile::{COUNT, Mapping, PerIpMapping, WIDTHS, classify};
#[cfg(any(target_os = "linux", windows))]
pub(crate) mod gateway;
pub(crate) mod history;
mod policy;
pub(crate) mod probe;
pub(crate) mod routes;
pub(crate) mod udp;
use conwutun_platform::admission::motion;
pub use policy::Decision;
pub use udp::FilteringKind;
#[cfg(test)]
pub(crate) mod tests;

pub(crate) const OBS_DOMAIN: &[u8] = b"ConWU-CT1-observation-v2";
pub const TTL_MS: u64 = 20_000;
pub const BATCH_MS: u64 = 300;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Authority {
    pub service: String,
    pub base: String,
    pub tls_digest: String,
    pub observers: [SocketAddr; COUNT],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_observers: Option<[SocketAddr; COUNT]>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub local_pair: bool,
    pub fixture: bool,
    /// Signed by the directory owner. Old observation-only directories never opt in.
    #[serde(default)]
    pub candidate_authority: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observer_v6: Option<SocketAddr>,
}
pub use conwutun_platform::admission::{
    fixture_observers, fixture_pair, fixture_source, media_port, unicast,
};
impl Authority {
    pub fn check(&self, dir: &Directory) -> Result<()> {
        vk(&self.service)?;
        bytes::<32>(&self.tls_digest)?;
        let a = self.observers[0].ip();
        let b = self.observers[1].ip();
        ensure!(
            a != b && a.is_ipv4() == b.is_ipv4() && unicast(a) && unicast(b),
            "two observer addresses required"
        );
        ensure!(
            !(self.fixture && self.candidate_authority),
            "conflicting authority"
        );
        if let Some(v6) = self.observer_v6 {
            ensure!(
                self.candidate_authority
                    && a.is_ipv4()
                    && v6.is_ipv6()
                    && unicast(v6.ip())
                    && v6 == SocketAddr::new(v6.ip(), self.observers[0].port())
                    && dir
                        .members
                        .iter()
                        .all(|m| m.sources.len() == 2 && m.sources[1] != v6.ip())
                    && dir.members[0].sources[1] != dir.members[1].sources[1],
                "invalid IPv6 observer or signed members"
            );
        }
        let p = self.observers[0].port();
        ensure!(
            media_port(dir.base_port) && (1025..=65532).contains(&p),
            "invalid observation or media port"
        );
        for (i, ep) in self.observers.iter().enumerate() {
            ensure!(
                *ep == SocketAddr::new(if i % 2 == 0 { a } else { b }, p + (i / 2) as u16)
                    && ep.port() != dir.base_port
                    && media_port(ep.port()),
                "invalid observation endpoint"
            )
        }
        ensure!(
            !self.local_pair || self.udp_observers.is_some(),
            "local candidates need UDP evidence"
        );
        if let Some(list) = self.udp_observers {
            ensure!(a.is_ipv4() && self.candidate_authority && !self.fixture);
            ensure!(udp::alternates(&list)?[0].port() != dir.base_port);
            for (i, addr) in list.iter().enumerate() {
                ensure!(
                    addr.ip() == self.observers[i].ip()
                        && media_port(addr.port())
                        && addr.port() != dir.base_port
                        && list[0].port().checked_add((i / 2) as u16) == Some(addr.port()),
                    "invalid UDP observer"
                );
            }
        }
        for (i, m) in dir.members.iter().enumerate() {
            ensure!(
                (m.sources.len() == 1
                    || (self.observer_v6.is_some()
                        && m.sources.len() == 2
                        && m.sources[1].is_ipv6()
                        && unicast(m.sources[1]))
                    || (self.fixture
                        && a.is_ipv4()
                        && m.sources.len() == 2
                        && m.sources[1] == fixture_source(i, true)))
                    && m.sources[0].is_ipv4() == a.is_ipv4()
                    && unicast(m.sources[0]),
                "source"
            );
            if self.fixture {
                ensure!(
                    m.sources[0] == fixture_source(i, a.is_ipv6()),
                    "not the isolated fixture"
                )
            }
        }
        if self.fixture {
            ensure!([a, b] == fixture_observers(a.is_ipv6()), "wrong observers")
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Receipt {
    pub instance: String,
    pub network: String,
    pub revision: String,
    pub slot: u8,
    pub boot: String,
    pub generation: String,
    pub batch: String,
    pub index: u8,
    pub nonce: String,
    pub destination: SocketAddr,
    pub observed: SocketAddr,
    pub source_port: u16,
    pub seen_us: String,
    pub expires_ms: String,
    pub sig: String,
}
impl Receipt {
    pub(crate) fn data(&self) -> Result<Vec<u8>> {
        Ok(unsigned(&serde_json::to_value(self)?, "sig")?.0)
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Evidence {
    #[serde(default)]
    pub round: Round,
    #[serde(default)]
    pub ipv6: Option<SocketAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv6_receipt: Option<Receipt>,
    #[serde(default)]
    pub candidate_authority: bool,
    /// The primary flight is TCP unless udp_only is explicitly set. In that
    /// case it must exactly match the independently verified UDP receipts.
    pub receipts: [Receipt; COUNT],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp: Option<Box<udp::Flight>>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub udp_only: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub local_pair: bool,
    pub mapping: Mapping,
    pub nat_exit_hops: Option<u8>,
    pub cached: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prior_strategy: Option<String>,
    pub mtu: u16,
    pub service_base: u16,
    pub vip: [std::net::Ipv4Addr; 2],
    pub probe_only: bool,
    pub fixture: bool,
    pub pace_mbps: u16,
}
impl Evidence {
    pub(crate) fn times(&self) -> motion::Times {
        self.receipts
            .each_ref()
            .map(|r| r.seen_us.parse().unwrap_or_default())
    }
    pub(crate) fn movement(&self) -> Option<motion::Motion> {
        motion::fit(self.receipts.each_ref().map(|r| r.observed), self.times()).1
    }
    pub fn expiry(&self) -> Result<u64> {
        self.receipts
            .iter()
            .chain(&self.ipv6_receipt)
            .chain(self.udp.iter().flat_map(|u| u.receipts.iter()))
            .map(|r| dec(&r.expires_ms))
            .collect::<Result<Vec<_>>>()?
            .into_iter()
            .min()
            .context("no sample")
    }
    pub fn check(&self, dir: &Directory, e: &Envelope, ms: u64) -> Result<()> {
        dir.live(ms)?;
        let authority = dir.nat.as_ref().context("unsigned NAT scope")?;
        let pk = vk(&authority.service)?;
        let member = dir.members.get(e.slot as usize).context("unknown slot")?;
        ensure!(
            self.round.valid()
                && (!self.round.is_recheck()
                    || (authority.candidate_authority && !self.probe_only))
                && (self.round.mode != Mode::FixtureShort || authority.fixture)
                && self.candidate_authority == authority.candidate_authority
                && self.local_pair == authority.local_pair,
            "round or authority mismatch"
        );
        if !authority.fixture {
            ensure!(
                self.ipv6.is_some() == self.ipv6_receipt.is_some(),
                "missing IPv6 observation"
            );
        }
        if let Some(r) = &self.ipv6_receipt {
            let first = &self.receipts[0];
            ensure!(
                authority.candidate_authority
                    && r.index as usize == COUNT
                    && Some(r.destination) == authority.observer_v6
                    && Some(r.observed) == self.ipv6
                    && r.observed.is_ipv6()
                    && r.source_port == dir.base_port
                    && r.network == dir.network
                    && r.revision == dir.revision
                    && r.instance == e.body["instance"]
                    && r.slot == e.slot
                    && r.boot == e.boot
                    && r.generation == e.generation
                    && r.batch == first.batch
                    && self.receipts.iter().all(|a| a.nonce != r.nonce)
                    && dec(&r.expires_ms)? > ms
                    && dec(&r.expires_ms)? <= ms + TTL_MS + 1000,
                "IPv6 receipt scope"
            );
            bytes::<16>(&r.nonce)?;
            verify(&pk, OBS_DOMAIN, &r.data()?, &r.sig)?;
        }
        if let Some(ip) = self.ipv6 {
            ensure!(
                (authority.fixture || authority.candidate_authority)
                    && member.sources.get(1) == Some(&ip.ip())
                    && unicast(ip.ip())
                    && ip == SocketAddr::new(ip.ip(), dir.base_port),
                "unapproved v6 path"
            );
        }
        ensure!(
            self.fixture == authority.fixture
                && self.cached == self.prior_strategy.is_some()
                && self
                    .prior_strategy
                    .as_ref()
                    .is_none_or(|s| !s.is_empty() && s.len() <= 160)
                && (1..=1000).contains(&self.pace_mbps)
                && (1280..=1500).contains(&self.mtu)
                && matches!(self.service_base, 47989 | 48289)
                && self.nat_exit_hops.is_none_or(|n| {
                    (2..=5).contains(&n)
                        || (!self.fixture
                            && (1..=8).contains(&n)
                            && self.udp.as_ref().and_then(|u| u.hops()) == Some(n))
                })
                && self.vip[0] != self.vip[1]
                && self.vip.iter().all(|ip| ip.is_private()),
            "invalid media scope"
        );
        if let Some(u) = &self.udp {
            u.validate(dir, e, ms)?;
            if self.udp_only {
                ensure!(
                    self.ipv6.is_none()
                        && self.receipts == u.receipts
                        && self.mapping == u.mapping(),
                    "invalid UDP primary"
                );
                return Ok(());
            }
            ensure!(
                self.receipts[0].batch != u.receipts[0].batch,
                "reused observation batch"
            );
        }
        ensure!(!self.udp_only, "UDP primary lacks evidence");
        let first = &self.receipts[0];
        bytes::<16>(&first.batch)?;
        let mut seen = [false; COUNT];
        let mut nonces = std::collections::HashSet::new();
        for r in &self.receipts {
            let i = usize::from(r.index);
            ensure!(
                i < COUNT
                    && !seen[i]
                    && r.destination == authority.observers[i]
                    && r.batch == first.batch
                    && nonces.insert(bytes::<16>(&r.nonce)?)
                    && r.network == dir.network
                    && r.revision == dir.revision
                    && r.instance == e.body["instance"]
                    && r.boot == e.boot
                    && r.slot == e.slot
                    && r.generation == e.generation
                    && r.source_port == dir.base_port
                    && r.observed.ip().is_ipv4() == r.destination.ip().is_ipv4()
                    && unicast(r.observed.ip())
                    && r.observed.port() > 0
                    && r.observed == SocketAddr::new(r.observed.ip(), r.observed.port())
                    && dec(&r.expires_ms)? > ms
                    && dec(&r.expires_ms)? <= ms + TTL_MS + 1000,
                "receipt scope/expiry"
            );
            seen[i] = true;
            verify(&pk, OBS_DOMAIN, &r.data()?, &r.sig)?;
        }
        for pair in self.receipts.windows(2) {
            ensure!(
                (dec(&pair[0].seen_us)?, pair[0].index) < (dec(&pair[1].seen_us)?, pair[1].index),
                "receipt order"
            );
        }
        ensure!(
            dec(&self.receipts[COUNT - 1].seen_us)? - dec(&first.seen_us)? <= BATCH_MS * 1000,
            "mixed observation windows"
        );
        ensure!(
            motion::fit(self.receipts.each_ref().map(|r| r.observed), self.times()).0
                == self.mapping,
            "forged mapping"
        );
        Ok(())
    }
}
