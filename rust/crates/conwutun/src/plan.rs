//! Offline two-member fixture for the signed subset of §6.3.
//! No JSON is accepted from the wire and no production approval is implied.
use crate::{
    Digest, Id,
    budget::{Scope, Slots},
    hash, random_id,
    wire::Profile,
};
use anyhow::{Context, Result, ensure};
use p256::ecdsa::{
    Signature, SigningKey, VerifyingKey,
    signature::{Signer, Verifier},
};
use serde::Serialize;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum Lane {
    L0,
    L1,
}
impl Lane {
    pub fn index(self) -> usize {
        if self == Self::L0 { 0 } else { 1 }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Policy {
    pub profiles: u8,
    pub fixed: Option<Profile>,
    pub require_tls: bool,
}
impl Policy {
    pub const DESKTOP: Self = Self {
        profiles: 15,
        fixed: None,
        require_tls: false,
    };
    pub const MOBILE: Self = Self {
        profiles: 12,
        ..Self::DESKTOP
    };
    pub fn only(p: Profile) -> Self {
        Self {
            fixed: Some(p),
            ..Self::DESKTOP
        }
    }
    fn mask(self) -> Result<u8> {
        ensure!(self.profiles & !15 == 0, "unknown profile");
        Ok(self.profiles
            & self.fixed.map_or(15, Profile::bit)
            & if self.require_tls { 8 } else { 15 })
    }
}
pub fn select(policies: [Policy; 2], fallback: bool, lane: Lane) -> Result<Profile> {
    if fallback {
        ensure!(
            lane == Lane::L0 && policies.iter().all(|p| p.fixed.is_none()),
            "fixed policy"
        )
    }
    let mask = policies[0].mask()?
        & policies[1].mask()?
        & if fallback || lane == Lane::L1 { 12 } else { 15 };
    Profile::ALL
        .into_iter()
        .find(|p| p.bit() & mask != 0)
        .context("no secure profile")
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub enum Failure {
    Unavailable,
    Incompatible,
    PathTimeout,
    Mtu,
    Authentication,
    Revoked,
    Policy,
}
impl Failure {
    fn recoverable(self) -> bool {
        matches!(
            self,
            Self::Unavailable | Self::Incompatible | Self::PathTimeout | Self::Mtu
        )
    }
}
#[derive(Debug, Clone, Copy, Eq, PartialEq, Serialize)]
pub struct ContextId {
    pub instance: Id,
    pub network: Id,
    pub revision: u64,
    pub sid: Id,
    pub cid: [Id; 2],
    pub boot: [Id; 2],
    pub generation: [u64; 2],
    pub attempt: Id,
    pub epoch: u64,
    pub lane: Lane,
    pub scope: Scope,
}
impl ContextId {
    pub fn fresh() -> Self {
        Self {
            instance: random_id(),
            network: random_id(),
            revision: 1,
            sid: random_id(),
            cid: [random_id(), random_id()],
            boot: [random_id(), random_id()],
            generation: [1, 1],
            attempt: random_id(),
            epoch: 1,
            lane: Lane::L0,
            scope: Scope::default(),
        }
    }
    pub fn next(self, lane: Lane) -> Result<Self> {
        Ok(Self {
            epoch: self.epoch.checked_add(1).context("epoch exhausted")?,
            lane,
            attempt: random_id(),
            ..self
        })
    }
}
#[derive(Debug, Clone, Copy, Serialize)]
pub struct Offer {
    pub context: ContextId,
    pub policy: Policy,
    pub slot: u8,
    pub version: u32,
    pub credential: Digest,
    pub expires_us: u64,
}
#[derive(Debug, Clone, Serialize)]
pub struct Plan {
    pub slots: Slots,
    pub offers: [Offer; 2],
    pub selected: Profile,
    pub previous: Option<Digest>,
    pub reason: Option<Failure>,
    pub start_us: u64,
    pub end_us: u64,
}
#[derive(Debug, Clone)]
pub struct Signed {
    pub plan: Plan,
    pub signatures: [Signature; 2],
    pub approvals: [Signature; 2],
}
fn canonical<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    // serde_json's sorted map. ASCII keys only, unsigned integral lab fields.
    Ok(serde_json::to_vec(&serde_json::to_value(value)?)?)
}
fn signing_input(domain: &[u8], bytes: &[u8]) -> Vec<u8> {
    [domain, b"\0", bytes].concat()
}
fn offer_input(o: &Offer) -> Result<Vec<u8>> {
    Ok(signing_input(b"CT1-lab-offer", &canonical(o)?))
}
impl Plan {
    pub fn digest(&self) -> Result<Digest> {
        Ok(hash(&[&canonical(self)?]))
    }
    pub fn context(&self) -> ContextId {
        self.offers[0].context
    }
    pub fn version(&self) -> u32 {
        self.offers[0].version
    }
}
#[derive(Clone)]
pub struct Directory {
    pub network: Id,
    pub revision: u64,
    pub closed: bool,
    pub keys: [VerifyingKey; 2],
}
#[derive(Debug, Clone)]
pub struct Verified {
    pub(crate) permit: Permit,
    plan: Plan,
    h: Digest,
    pub(crate) directory: Digest,
}
#[derive(Clone, Debug, Default)]
pub(crate) struct Permit(std::sync::Arc<std::sync::atomic::AtomicU8>);
impl Permit {
    pub(crate) fn live(&self) -> bool {
        self.0.load(std::sync::atomic::Ordering::Acquire) != 2
    }
    pub(crate) fn commit(&self) -> Result<()> {
        use std::sync::atomic::Ordering::*;
        ensure!(
            matches!(
                self.0.compare_exchange(0, 1, AcqRel, Acquire),
                Ok(_) | Err(1)
            ),
            "plan cancelled"
        );
        Ok(())
    }
    fn invalidate(&self) -> bool {
        use std::sync::atomic::Ordering::*;
        self.0.compare_exchange(0, 2, AcqRel, Acquire).is_ok()
    }
}
impl Directory {
    pub fn binding(&self) -> Digest {
        hash(&[
            &self.network,
            &self.revision.to_be_bytes(),
            self.keys[0].to_encoded_point(true).as_bytes(),
            self.keys[1].to_encoded_point(true).as_bytes(),
        ])
    }
}
impl Verified {
    pub fn plan(&self) -> &Plan {
        &self.plan
    }
    pub fn h(&self) -> Digest {
        self.h
    }
    pub fn profile(&self) -> Profile {
        self.plan.selected
    }
    pub fn context(&self) -> ContextId {
        self.plan.context()
    }
    pub fn credentials(&self) -> [Digest; 2] {
        self.plan.offers.map(|o| o.credential)
    }
    pub fn valid_at(&self, now: u64) -> bool {
        (self.plan.start_us..self.plan.end_us).contains(&now)
    }
}

#[derive(Debug, Clone, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FallbackEvent {
    pub from: Profile,
    pub to: Profile,
    pub reason: Failure,
    pub plan_version: u32,
    pub previous_h: String,
    pub elapsed_us: u64,
}

/// Both the planned policy AND each endpoint's local policy are checked.
pub struct Negotiation {
    pub directory: Directory,
    pub context: ContextId,
    policies: [Policy; 2],
    pub deadline_us: u64,
    active: Option<Verified>,
    prior: Option<(Verified, Failure)>,
    failed: bool,
    pub events: Vec<FallbackEvent>,
}
impl Negotiation {
    pub fn new(
        directory: Directory,
        context: ContextId,
        policies: [Policy; 2],
        deadline_us: u64,
    ) -> Self {
        Self {
            directory,
            context,
            policies,
            deadline_us,
            active: None,
            prior: None,
            failed: false,
            events: vec![],
        }
    }
    pub fn selected(&self) -> Result<Profile> {
        select(self.policies, self.prior.is_some(), self.context.lane)
    }
    pub fn propose(&self, credentials: [Digest; 2], now: u64) -> Result<Plan> {
        ensure!(
            !self.failed && self.active.is_none() && now < self.deadline_us,
            "no live attempt"
        );
        let version = match &self.prior {
            Some((old, _)) => old.plan.version().checked_add(1).context("version")?,
            None => 1,
        };
        Ok(Plan {
            slots: self.context.scope.slots(self.selected()?)?,
            offers: std::array::from_fn(|i| Offer {
                context: self.context,
                slot: i as u8 + 1,
                policy: self.policies[i],
                version,
                credential: credentials[i],
                expires_us: self.deadline_us,
            }),
            selected: self.selected()?,
            previous: self.prior.as_ref().map(|(old, _)| old.h),
            reason: self.prior.as_ref().map(|(_, why)| *why),
            start_us: now,
            end_us: self.deadline_us,
        })
    }
    pub fn accept(&mut self, s: &Signed, now: u64) -> Result<&Verified> {
        ensure!(
            !self.failed && self.active.is_none(),
            "a plan already armed or failed"
        );
        let h = self.check(s, now).inspect_err(|_| {
            self.failed = true;
        })?;
        if let Some((old, reason)) = &self.prior {
            self.events.push(FallbackEvent {
                from: old.profile(),
                to: s.plan.selected,
                reason: *reason,
                plan_version: s.plan.version(),
                previous_h: hex::encode(&old.h[..8]),
                elapsed_us: now - old.plan.start_us,
            });
        }
        Ok(self.active.insert(Verified {
            plan: s.plan.clone(),
            permit: Permit::default(),
            h,
            directory: self.directory.binding(),
        }))
    }
    fn check(&self, s: &Signed, now: u64) -> Result<Digest> {
        let p = &s.plan;
        let ctx = self.context;
        let dir = &self.directory;
        ensure!(
            !dir.closed
                && dir.network == ctx.network
                && dir.revision == ctx.revision
                && dir.keys[0] != dir.keys[1],
            "unapproved directory"
        );
        ensure!(
            ctx.epoch > 0 && !ctx.generation.contains(&0) && ctx.cid[0][..8] != ctx.cid[1][..8],
            "path identity"
        );
        ensure!(
            p.start_us <= now && now < p.end_us && p.end_us <= self.deadline_us,
            "lease"
        );
        ensure!(
            p.slots == ctx.scope.slots(p.selected)?,
            "slot budget mismatch"
        );
        ensure!(
            p.selected == self.selected()? && p.offers[0].credential != p.offers[1].credential,
            "selection"
        );
        let h = p.digest()?;
        let binding = signing_input(b"CT1-lab-plan", &h);
        for (i, o) in p.offers.iter().enumerate() {
            ensure!(
                o.slot == i as u8 + 1
                    && o.context == ctx
                    && o.policy == self.policies[i]
                    && o.version == p.version()
                    && o.expires_us >= p.end_us
                    && o.credential != [0; 32],
                "offer mismatch"
            );
            dir.keys[i].verify(&offer_input(o)?, &s.signatures[i])?;
            dir.keys[i].verify(&binding, &s.approvals[i])?;
        }
        match &self.prior {
            None => ensure!(
                p.version() == 1 && p.reason.is_none() && p.previous.is_none(),
                "unexpected fallback"
            ),
            Some((old, reason)) => {
                ensure!(
                    p.previous == Some(old.h)
                        && Some(*reason) == p.reason
                        && p.version().checked_sub(1) == Some(old.plan.version())
                        && p.start_us >= old.plan.start_us
                        && p.end_us <= old.plan.end_us
                        && old.directory == dir.binding()
                        && old.context() == ctx
                        && !p.selected.datagram()
                        && p.offers
                            .iter()
                            .all(|o| !old.credentials().contains(&o.credential)),
                    "fallback binding"
                )
            }
        }
        Ok(h)
    }
    pub fn active(&self, now: u64) -> Result<&Verified> {
        let a = self.active.as_ref().context("inactive plan")?;
        ensure!(
            !self.failed
                && !self.directory.closed
                && self.directory.revision == self.context.revision
                && self.directory.network == self.context.network
                && a.directory == self.directory.binding()
                && a.permit.live()
                && a.context() == self.context
                && a.valid_at(now),
            "stale"
        );
        Ok(a)
    }
    /// Poison the previous attempt before any replacement can be signed.
    pub fn fail(&mut self, why: Failure, now: u64) -> Result<()> {
        let allowed = self
            .active(now)
            .is_ok_and(|a| a.profile().datagram() && a.context().lane == Lane::L0)
            && self.prior.is_none()
            && why.recoverable()
            && select(self.policies, true, Lane::L0).is_ok();
        let allowed = self
            .active
            .as_ref()
            .is_some_and(|old| old.permit.invalidate())
            && allowed;
        self.failed = !allowed;
        let old = self.active.take().context("no old attempt")?;
        ensure!(allowed, "failure is terminal");
        self.prior = Some((old, why));
        Ok(())
    }
}

/// Generates *local test identities* for the two approved slots.
pub struct Members([SigningKey; 2]);
impl Members {
    pub fn generate() -> Self {
        Self(std::array::from_fn(|_| {
            SigningKey::random(&mut rand::rngs::OsRng)
        }))
    }
    pub fn directory(&self, ctx: ContextId) -> Directory {
        Directory {
            network: ctx.network,
            revision: ctx.revision,
            closed: false,
            keys: self.0.each_ref().map(|k| *k.verifying_key()),
        }
    }
    pub fn sign(&self, plan: Plan) -> Result<Signed> {
        let binding = signing_input(b"CT1-lab-plan", &plan.digest()?);
        let signatures = [
            self.0[0].sign(&offer_input(&plan.offers[0])?),
            self.0[1].sign(&offer_input(&plan.offers[1])?),
        ];
        Ok(Signed {
            plan,
            signatures,
            approvals: self.0.each_ref().map(|k| k.sign(&binding)),
        })
    }
}
