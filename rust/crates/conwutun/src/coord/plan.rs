//! Deterministic, independently recomputed authorization for one lane.
use super::{codec::*, identity::Directory, *};
use crate::{
    Digest,
    budget::{Pressure, Scope, Slots, Topology},
    hash,
    plan::{Lane, Policy, select},
    wire::Profile,
};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

pub(super) const READY: &[u8] = b"ConWU-CT1-ready";
pub fn name(p: Profile) -> &'static str {
    match p {
        Profile::DFast => "D-Fast",
        Profile::DStealth => "D-Stealth",
        Profile::TF => "T-F",
        Profile::TS => "T-S",
    }
}
pub fn profile(s: &str) -> Result<Profile> {
    Profile::ALL
        .into_iter()
        .find(|p| name(*p) == s)
        .context("profile")
}
pub fn digest(plan: &Value) -> Result<Digest> {
    Ok(hash(&[b"ConWU-CT1-plan\0", &canon(plan)?]))
}
pub fn fallback(reason: &str) -> bool {
    matches!(
        reason,
        "unavailable" | "path_timeout" | "mtu" | "incompatible"
    )
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Intent {
    pub tag: String,
    pub intent: String,
    pub mode: String,
    pub lane: u8,
    pub expected_epoch: String,
    pub sid: Option<String>,
    pub cid: Option<[String; 2]>,
    pub prev: Option<String>,
}
impl Intent {
    pub fn open(tag: &str) -> Self {
        Self {
            tag: tag.to_string(),
            intent: "open".into(),
            mode: "conwutun".into(),
            lane: 0,
            expected_epoch: "0".into(),
            sid: None,
            cid: None,
            prev: None,
        }
    }
    pub fn check(&self) -> Result<()> {
        ensure!(
            !self.tag.is_empty()
                && self.tag.len() <= 128
                && self
                    .tag
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"-_/.".contains(&c))
        );
        ensure!(self.mode == "conwutun" && self.lane <= 1 && dec(&self.expected_epoch)? < u64::MAX);
        match self.intent.as_str() {
            "open" | "recover" => ensure!(
                self.lane == 0
                    && self.expected_epoch == "0"
                    && self.sid.is_none()
                    && self.prev.is_none()
                    && self.cid.is_none()
            ),
            "migrate" | "addLane" | "rotate" => {
                ensure!(
                    (self.lane == 1) == (self.intent == "addLane") && self.expected_epoch != "0"
                );
                let cid = self.cid.as_ref().context("CID")?;
                for v in [
                    &cid[0],
                    &cid[1],
                    self.sid.as_ref().context("SID")?,
                    self.prev.as_ref().context("previous")?,
                ] {
                    ensure!(bytes::<16>(v)? != [0; 16]);
                }
            }
            _ => bail!("intent"),
        }
        Ok(())
    }
}
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Candidate {
    pub id: u8,
    pub family: u8,
    pub address: String,
    pub port: u16,
    pub kind: String,
    pub valid_until_ms: String,
}
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Caps {
    pub sim_open: bool,
    pub second_lane: bool,
    pub udp: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Offer {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nat: Option<crate::nat::Evidence>,
    pub instance: String,
    pub plan_version: u32,
    pub member_slot: u8,
    pub boot: String,
    pub generation: String,
    pub spec: Intent,
    pub policy: String,
    pub profiles: u8,
    pub required_security: String,
    pub rx_cid: String,
    pub sid_part: String,
    pub credential: String,
    pub tls_credential: String,
    pub expires_ms: String,
    pub candidates: Vec<Candidate>,
    pub mapping: String,
    pub filtering: String,
    pub capabilities: Caps,
    pub clock_error_us: String,
    pub rtt_us: String,
    pub proof: Option<String>,
    pub pressure: String,
}
impl Offer {
    pub fn policy(&self) -> Result<Policy> {
        ensure!(
            self.profiles > 0
                && self.profiles < 16
                && matches!(self.required_security.as_str(), "mutual" | "tls13")
        );
        let fixed = if self.policy == "auto" {
            None
        } else {
            Some(profile(&self.policy)?)
        };
        ensure!(fixed.is_none_or(|p| self.profiles & p.bit() != 0));
        Ok(Policy {
            fixed,
            profiles: self.profiles,
            require_tls: self.required_security == "tls13",
        })
    }
    pub fn validate(
        e: &Envelope,
        dir: &Directory,
        version: u32,
        ms: u64,
        spec: &Intent,
    ) -> Result<Self> {
        let o: Self = decode(&e.body)?;
        ensure!(
            e.op == "offer"
                && o.member_slot == e.slot
                && o.member_slot < 2
                && o.boot == e.boot
                && o.generation == e.generation
                && o.plan_version == version
                && o.spec == *spec,
            "scope"
        );
        o.spec.check()?;
        o.policy()?;
        for s in [&o.rx_cid, &o.sid_part] {
            ensure!(bytes::<16>(s)? != [0; 16]);
        }
        for k in [&o.credential, &o.tls_credential] {
            ensure!(bytes::<32>(k)? != [0; 32]);
        }
        if let Some(ref c) = o.spec.cid {
            ensure!(o.rx_cid == c[e.slot as usize], "CID changed")
        }
        ensure!(o.nat.is_some() == dir.nat.is_some(), "wrong directory type");
        if let Some(n) = &o.nat {
            let policy = o.policy()?;
            ensure!(
                policy
                    .fixed
                    .is_some_and(|p| p.datagram() && policy.profiles == p.bit())
                    && !o.capabilities.udp
                    && o.capabilities.sim_open
                    && o.spec.lane == 0
                    && version == 1
                    && matches!(o.spec.intent.as_str(), "open" | "recover")
                    && o.candidates.len() == 1 + usize::from(n.ipv6.is_some())
                    && o.candidates[0].id == 1
                    && o.candidates[0].address
                        == dir.members[e.slot as usize].sources[0].to_string()
                    && n.ipv6.is_none_or(|a| o.candidates[1].id == 2
                        && o.candidates[1].address == a.ip().to_string()
                        && o.candidates[1].port == a.port())
                    && o.mapping == n.mapping.coarse()
                    && o.filtering == "unknown"
                    && o.proof.is_none()
                    && dec(&o.expires_ms)? <= n.expiry()?,
                "raw offer"
            );
            n.check(dir, e, ms)?;
        } else {
            ensure!(
                o.profiles & 3 == 0 || o.capabilities.udp,
                "missing datagram permission"
            );
        }
        ensure!(o.spec.lane == 0 || o.capabilities.second_lane);
        ensure!(
            matches!(o.mapping.as_str(), "unknown" | "likely_eim" | "dependent")
                && matches!(
                    o.filtering.as_str(),
                    "unknown" | "independent" | "address" | "address_port"
                )
        );
        ensure!(matches!(o.pressure.as_str(), "normal" | "busy"));
        if let Some(proof) = &o.proof {
            ensure!(bytes::<32>(proof)? != [0; 32]);
        }
        ensure!(dec(&o.clock_error_us)? <= 1_000_000 && dec(&o.rtt_us)? <= 2_000_000);
        ensure!(
            (1..=8).contains(&o.candidates.len())
                && dec(&o.expires_ms)? > ms
                && dec(&o.expires_ms)? <= ms + 60000,
            "expired offer"
        );
        for (i, c) in o.candidates.iter().enumerate() {
            let ip = c.address.parse::<IpAddr>()?;
            ensure!(
                c.address == ip.to_string()
                    && dir.members[e.slot as usize].sources.contains(&ip)
                    && c.family == if ip.is_ipv4() { 4 } else { 6 }
                    && c.kind == "direct"
                    && c.port == dir.base_port
                    && dec(&c.valid_until_ms)? > ms
                    && dec(&c.valid_until_ms)? <= dec(&o.expires_ms)?
                    && o.candidates[..i]
                        .iter()
                        .all(|a| a.id != c.id && a.address != c.address),
                "unapproved candidate"
            );
        }
        Ok(o)
    }
    pub(super) fn compatible(&self, old: &Self) -> bool {
        self.policy == "auto"
            && old.policy == "auto"
            && self.required_security == old.required_security
            && self.spec == old.spec
            && self.profiles & 12 == old.profiles & 12
            && self.profiles & 3 == 0
            && self.credential != old.credential
            && self.tls_credential != old.tls_credential
            && self.sid_part != old.sid_part
            && self.boot == old.boot
            && self.generation == old.generation
    }
    pub fn pin(&self, p: Profile) -> Result<Digest> {
        bytes::<32>(if p == Profile::TS {
            &self.tls_credential
        } else {
            &self.credential
        })
    }
}

pub(super) fn scope(a: &Offer, b: &Offer) -> Result<(String, Slots)> {
    if a.mapping == b.mapping && a.mapping == "dependent" {
        bail!("no direct evidence")
    }
    if matches!(
        (a.mapping.as_str(), b.mapping.as_str()),
        ("likely_eim", "dependent") | ("dependent", "likely_eim")
    ) {
        let x = bytes::<32>(a.proof.as_ref().context("proof")?)?;
        let y = bytes::<32>(b.proof.as_ref().context("proof")?)?;
        ensure!(
            x != [0; 32] && y != [0; 32] && x != y,
            "distinct transport observations"
        );
        ensure!(
            a.candidates
                .iter()
                .chain(&b.candidates)
                .all(|c| c.family == 4),
            "TCP IPv4 model"
        );
        let pressure = if a.pressure == "busy" || b.pressure == "busy" {
            Pressure::Busy
        } else {
            Pressure::Normal
        };
        // This is a TCP budget. A UDP path requires separate validation.
        return Ok((
            "tcp-1d-model".into(),
            Scope {
                topology: Topology::Asymmetric,
                pressure,
                observation: hash(&[&x, &y]),
            }
            .slots(Profile::TF)?,
        ));
    }
    Ok(("direct".into(), Scope::default().slots(Profile::TF)?))
}

#[derive(Clone, Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Window {
    pub start_us: String,
    pub end_us: String,
    pub version: u32,
    pub previous_h: Option<String>,
    pub fallback_reason: Option<String>,
}
pub(super) fn timing(offers: &[Offer; 2]) -> Result<(u64, u64)> {
    let err = dec(&offers[0].clock_error_us)?.max(dec(&offers[1].clock_error_us)?);
    let rtt = dec(&offers[0].rtt_us)?.max(dec(&offers[1].rtt_us)?);
    let short = if let [Some(a), Some(b)] = offers.each_ref().map(|o| o.nat.as_ref()) {
        crate::nat::Decision::derive([a, b])?.cached == [true; 2]
    } else {
        false
    };
    let floor = if short { 125000 } else { 200000 };
    Ok(((4 * rtt + 2 * err + 50000).max(floor), err))
}
pub(super) fn last_ms(offers: &[Offer; 2], dir: &Directory) -> Result<u64> {
    let mut end = dec(&dir.expires_ms)?;
    for o in offers {
        end = end.min(dec(&o.expires_ms)?);
        for c in &o.candidates {
            end = end.min(dec(&c.valid_until_ms)?)
        }
    }
    Ok(end)
}
pub(super) fn window_us(offers: &[Offer; 2]) -> Result<u64> {
    if let [Some(a), Some(b)] = offers.each_ref().map(|o| o.nat.as_ref())
        && crate::nat::Decision::derive([a, b])?.batch.is_some()
    {
        return Ok(conwutun_platform::admission::batch::WINDOW_US);
    }
    Ok(8_000_000)
}
pub(super) fn build(env: &[Envelope; 2], offers: &[Offer; 2], w: &Window) -> Result<Value> {
    let [a, b] = offers;
    ensure!(
        a.instance == b.instance
            && env[0].attempt == env[1].attempt
            && a.member_slot == 0
            && b.member_slot == 1
            && a.spec == b.spec
            && a.plan_version == w.version
            && b.plan_version == w.version
    );
    ensure!(
        bytes::<16>(&a.rx_cid)?[..8] != bytes::<16>(&b.rx_cid)?[..8]
            && a.credential != b.credential
            && a.tls_credential != b.tls_credential,
        "reflection"
    );
    ensure!(matches!(
        (
            w.version,
            w.previous_h.as_ref(),
            w.fallback_reason.as_deref()
        ),
        (1, None, None)
            | (
                2,
                Some(_),
                Some("mtu" | "unavailable" | "path_timeout" | "incompatible")
            )
    ));
    let spec = &a.spec;
    let lane = if spec.lane == 0 { Lane::L0 } else { Lane::L1 };
    let selected = select([a.policy()?, b.policy()?], w.previous_h.is_some(), lane)?;
    let decision = match (&a.nat, &b.nat) {
        (Some(i), Some(r)) => Some(crate::nat::Decision::derive([i, r])?),
        (None, None) => None,
        _ => bail!("carrier mismatch"),
    };
    let (tier, budget) = if let Some(n) = &decision {
        ensure!(
            selected.datagram() && a.policy == b.policy,
            "no carrier substitution"
        );
        if let Some(b) = &n.batch {
            (
                "raw-signed-batch".into(),
                Slots {
                    first: b.first.total(),
                    second: b.fallback.as_ref().map_or(0, |s| s.total()),
                    interval_ms: b.step_ms.try_into()?,
                    pending: None,
                },
            )
        } else {
            (
                "raw-signed-pair".into(),
                Slots {
                    first: u16::from(n.endpoints.is_some()),
                    second: 0,
                    interval_ms: 0,
                    pending: None,
                },
            )
        }
    } else {
        scope(a, b)?
    };
    ensure!(
        decision.is_some() || tier == "direct" || !selected.datagram(),
        "UDP mapping not authorized by TCP proof"
    );
    let mut pairs = Vec::new();
    for i in &a.candidates {
        for r in &b.candidates {
            if i.family == r.family
                && pairs.len() < 8
                && decision.as_ref().is_none_or(|d| {
                    d.endpoints
                        .is_none_or(|ep| ep[0].is_ipv6() == (i.family == 6))
                })
            {
                let method = if a.capabilities.sim_open && b.capabilities.sim_open {
                    "sim_open"
                } else {
                    "r_listen"
                };
                pairs.push(json!({"i":i.id,"r":r.id,"method":method,"startOffsetUs":if pairs.is_empty(){"0"}else{"200000"}}))
            }
        }
    }
    ensure!(!pairs.is_empty(), "no family");
    let sid = if let Some(ref s) = spec.sid {
        s.clone()
    } else {
        b64(&hash(&[
            b"CT1-SID",
            &bytes::<16>(&env[0].attempt)?,
            &bytes::<16>(&a.sid_part)?,
            &bytes::<16>(&b.sid_part)?,
        ])[..16])
    };
    let start = dec(&w.start_us)?;
    let end = dec(&w.end_us)?;
    ensure!(
        end >= start.checked_add(1_000_000).context("overflow")?
            && end - start <= window_us(offers)?,
        "window"
    );
    let policy = [a.policy()?, b.policy()?];
    let mut plan = json!({"v":1,"instance":a.instance,"network":env[0].network,"revision":env[0].revision,"attempt":env[0].attempt,"planVersion":w.version,
        "intent":spec.intent,"tag":spec.tag,"mode":spec.mode,"policyI":a.policy,"policyR":b.policy,"profilesI":a.profiles,"profilesR":b.profiles,
        "requiredSecurity":if policy.iter().any(|p|p.require_tls){"tls13"}else{"mutual"},"selected":name(selected),
        "carrier":if selected.datagram(){"standard-UDP"}else{"OS-TCP"},"sid":sid,"cidI":a.rx_cid,"cidR":b.rx_cid,
        "lane":spec.lane,"routeEpoch":(dec(&spec.expected_epoch)?+1).to_string(),"prev":spec.prev,
        "offerIHash":b64(hash(&[&env[0].unsigned()?])),"offerRHash":b64(hash(&[&env[1].unsigned()?])),
        "candidates":pairs,"startUs":w.start_us,"endUs":w.end_us,"tier":tier,"budget":budget,"limits":crate::cold::limits(&tier),"previousH":w.previous_h,"fallbackReason":w.fallback_reason});
    if let Some(n) = decision {
        plan["carrier"] = "raw-ct1".into();
        plan["validUntilMs"] = dec(&a.expires_ms)?
            .min(dec(&b.expires_ms)?)
            .to_string()
            .into();
        plan["limits"] = json!({"pairCount":u8::from(n.endpoints.is_some()),
            "probeWindowMs":crate::nat::BATCH_MS,
            "fixtureLeadUs":if n.fixture && n.endpoints.is_some_and(|ep|ep[0].is_ipv4()){25000}else{0},
            "openMs":1500,"retryMs":300,"kkMs":2000,"minLeadUs":if n.cached==[true;2]{125000}else{200000}});
        if n.endpoints.is_none() {
            plan["candidates"] = json!([]);
        }
        if let Some(batch) = &n.batch {
            ensure!(
                end - start >= u64::from(batch.end_ms() + 1_000) * 1000,
                "short batch window"
            );
            plan["limits"]["pairCount"] = batch.counts().iter().sum::<u16>().into();
            plan["limits"]["maxPending"] = batch.max_pending.into();
            plan["limits"]["openMs"] = batch.end_ms().into();
            plan["limits"]["fixtureLeadUs"] = 0.into();
        }
        if n.endpoints.is_some() {
            if n.candidate_authority
                && n.endpoints.is_some_and(|ep| ep[0].is_ipv6())
                && a.candidates.len() == 2
            {
                plan["ipv6Proof"] = json!(
                    offers
                        .each_ref()
                        .map(|o| &o.nat.as_ref().unwrap().ipv6_receipt)
                );
            }
            // Bound to H. The driver verifies the service signatures before
            // constructing any candidate. These proofs stay off the event log.
            plan["mappingProof"] =
                json!(offers.each_ref().map(|o| &o.nat.as_ref().unwrap().receipts));
        }
        plan["nat"] = serde_json::to_value(n)?;
    }
    Ok(plan)
}
