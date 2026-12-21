//! One temporary two-member directory. Holding the service mutex makes
//! compare-and-swap transitions atomic. A rejected operation changes no plan.
use super::{codec::*, identity::Directory, plan::*, *};
use serde::Deserialize;
use std::collections::{HashMap, HashSet};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Lease {
    boot: String,
    generation: u64,
    version: u64,
    began: u64,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Wait,
    Proposed,
    Armed,
    Won,
    Expired,
    Cancelled,
}
use Phase::*;
impl Phase {
    fn active(self) -> bool {
        matches!(self, Wait | Proposed | Armed)
    }
    fn name(self) -> &'static str {
        match self {
            Wait => "WAIT_PEER",
            Proposed => "PROPOSED",
            Armed => "ARMED",
            Won => "WON",
            Expired => "EXPIRED",
            Cancelled => "CANCELLED",
        }
    }
}
#[derive(Clone)]
struct Round {
    id: String,
    spec: Intent,
    leases: [Option<Lease>; 2],
    version: u32,
    cursor: u32,
    phase: Phase,
    reason: String,
    until: u64,
    expires: u64,
    previous: Option<([Offer; 2], String, String)>,
    offers: [Option<Envelope>; 2],
    plan: Value,
    approvals: [Option<String>; 2],
    results: [Option<String>; 2],
    exhausted: [bool; 2],
}
impl Round {
    fn new(spec: Intent, now: u64) -> Self {
        Self {
            id: id(),
            spec,
            leases: [None, None],
            version: 1,
            cursor: 0,
            phase: Wait,
            reason: "absent".into(),
            until: now + 6_000_000,
            expires: now + 45_000_000,
            previous: None,
            offers: [None, None],
            plan: Value::Null,
            approvals: [None, None],
            results: [None, None],
            exhausted: [false; 2],
        }
    }
    fn set(&mut self, state: Phase, reason: &str) {
        self.phase = state;
        self.reason = reason.into();
        self.cursor += 1;
    }
    fn expire(&mut self, now: u64) {
        if self.phase.active() && now >= self.until {
            self.set(
                Expired,
                if self.phase == Wait {
                    "peer_not_ready"
                } else {
                    "plan_expired"
                },
            );
        }
    }
    fn view(&self) -> Value {
        json!({"attempt":self.id,"state":self.phase.name(),"planVersion":self.version,"cursor":self.cursor.to_string(),"reason":self.reason,
           "retryAfterMs":20,"plan":self.plan,"offers":self.offers,"approvals":self.approvals,
           "deadlineUs":self.until.to_string(),"results":self.results,"previousH":self.previous.as_ref().map(|p|&p.1),
           "fallbackReason":self.previous.as_ref().map(|p|&p.2)})
    }
    fn offer(&mut self, e: &Envelope, dir: &Directory, now: u64, ms: u64) -> Result<Reply> {
        if self.phase != Wait || e.body["planVersion"] != self.version {
            return Ok(Reply::err(409, "version_locked"));
        }
        let slot = e.slot as usize;
        let o = match Offer::validate(e, dir, self.version, ms, &self.spec) {
            Ok(o) => o,
            Err(_) => return Ok(Reply::err(422, "candidate_or_scope")),
        };
        if let Some((old, _, _)) = &self.previous
            && !o.compatible(&old[slot])
        {
            return Ok(Reply::err(409, "unsafe_fallback"));
        }
        self.offers[slot] = Some(e.clone());
        self.cursor += 1;
        if let [Some(a), Some(b)] = self.offers.clone() {
            let (Ok(i), Ok(r)) = (
                Offer::validate(&a, dir, self.version, ms, &self.spec),
                Offer::validate(&b, dir, self.version, ms, &self.spec),
            ) else {
                return Ok(Reply::err(410, "candidate_expired"));
            };
            let offers = [i, r];
            let (lead, error) = timing(&offers)?;
            let start = now + lead;
            let end = (now + last_ms(&offers, dir)?.saturating_sub(ms) * 1000)
                .saturating_sub(error + 1000)
                .min(self.expires)
                .min(start + window_us(&offers)?);
            if end < start + 1_000_000 || start >= self.until {
                return Ok(Reply::err(410, "no_window"));
            }
            let w = Window {
                start_us: start.to_string(),
                end_us: end.to_string(),
                version: self.version,
                previous_h: self.previous.as_ref().map(|p| p.1.clone()),
                fallback_reason: self.previous.as_ref().map(|p| p.2.clone()),
            };
            self.plan = match build(dir, &[a, b], &offers, &w) {
                Ok(x) => x,
                Err(_) => return Ok(Reply::err(409, "no_secure_intersection")),
            };
            self.until = start;
            self.set(Proposed, "awaiting_approval");
        }
        let mut body = self.view();
        body["offerHash"] = b64(hash_message(e)?).into();
        Ok(Reply::ok(body))
    }
    fn transition(&mut self, e: &Envelope, dir: &Directory, now: u64, ms: u64) -> Result<Reply> {
        let i = e.slot as usize;
        let b = &e.body;
        if e.op == "watch" {
            fields(b, &["instance", "cursor", "maxWaitMs"])?;
            ensure!(b["maxWaitMs"].as_u64().is_some_and(|n| n <= 15000));
            let cur = number(&b["cursor"])?;
            if cur > self.cursor.into() {
                return Ok(Reply::err(409, "cursor"));
            }
            if cur == u64::from(self.cursor) && self.phase.active() {
                return Ok(Reply {
                    status: 204,
                    value: Value::Null,
                });
            }
            return Ok(Reply::ok(self.view()));
        }
        if self.phase == Expired {
            return Ok(Reply::err(410, "expired"));
        }
        if b["planVersion"] != self.version {
            return Ok(Reply::err(409, "version"));
        }
        if e.op == "cancel" {
            fields(b, &["instance", "planVersion", "reason"])?;
            ensure!(matches!(
                b["reason"].as_str(),
                Some(
                    "paused" | "revoked" | "stop" | "delete" | "expired" | "failed" | "superseded"
                )
            ));
            if self.phase == Won {
                return Ok(Reply::err(409, "committed"));
            }
            if self.phase != Cancelled {
                self.set(Cancelled, b["reason"].as_str().unwrap());
            }
            return Ok(Reply::ok(self.view()));
        }
        if e.op == "offer" {
            return self.offer(e, dir, now, ms);
        }
        if self.plan.is_null() || !self.phase.active() {
            return Ok(Reply::err(409, "not_pending"));
        }
        let h = digest(&self.plan)?;
        if b["planHash"] != b64(h) {
            return Ok(Reply::err(409, "digest"));
        }
        match e.op.as_str() {
            "ready" => {
                fields(
                    b,
                    &[
                        "instance",
                        "planVersion",
                        "planHash",
                        "decision",
                        "reason",
                        "readyUntilUs",
                        "approval",
                    ],
                )?;
                if self.phase != Proposed || self.approvals[i].is_some() {
                    return Ok(Reply::err(409, "already_decided"));
                }
                if b["decision"] == "reject" && b["approval"].is_null() {
                    self.set(Cancelled, "rejected");
                    return Ok(Reply::ok(self.view()));
                }
                if b["decision"] != "accept"
                    || b["reason"] != "ok"
                    || number(&b["readyUntilUs"])? < number(&self.plan["endUs"])?
                {
                    return Ok(Reply::err(410, "readiness"));
                }
                let sig = b["approval"].as_str().context("signature")?;
                if verify(&vk(&dir.members[i].key)?, READY, &h, sig).is_err() {
                    return Ok(Reply::err(401, "approval"));
                }
                self.approvals[i] = Some(sig.into());
                self.cursor += 1;
                if self.approvals.iter().all(Option::is_some) {
                    self.until = number(&self.plan["endUs"])?;
                    if self.plan["carrier"] == "raw-ct1" && self.plan["nat"]["reason"].is_string() {
                        self.set(Cancelled, "no_pair");
                    } else {
                        self.set(Armed, "both_approved");
                    }
                }
            }
            "result" => {
                fields(
                    b,
                    &[
                        "instance",
                        "planVersion",
                        "planHash",
                        "phase",
                        "pid",
                        "elapsedMs",
                        "reason",
                        "counters",
                    ],
                )?;
                if self.phase != Armed || self.results[i].is_some() || self.exhausted[i] {
                    return Ok(Reply::err(409, "not_armed"));
                }
                ensure!(b["elapsedMs"].as_u64().is_some_and(|n| n <= 45000));
                ensure!(b["counters"].as_object().is_some_and(
                    |c| c.len() <= 16 && c.iter().all(|(k, v)| k.len() <= 48 && v.is_u64())
                ));
                let reason = b["reason"].as_str().context("reason")?;
                if b["phase"] == "failed" && b["pid"].is_null() && reason == "prediction_miss" {
                    ensure!(
                        self.plan["limits"]["resample"] == 1
                            && self.plan["recheckOf"].is_null()
                            && self.results == [None, None]
                            && self.plan["nat"]["batch"].is_null()
                            && now.saturating_sub(number(&self.plan["startUs"])?) >= 1_350_000,
                        "premature or conflicting prediction miss"
                    );
                    self.exhausted[i] = true;
                    self.cursor += 1;
                    if self.exhausted == [true; 2] {
                        self.set(Cancelled, "prediction_miss");
                    }
                } else if b["phase"] == "failed"
                    && b["pid"].is_null()
                    && reason == "batch_exhausted"
                {
                    let batch: crate::nat::Batch = decode(&self.plan["nat"]["batch"])?;
                    let elapsed = now.saturating_sub(number(&self.plan["startUs"])?);
                    ensure!(
                        self.results == [None, None]
                            && elapsed + 5_000
                                >= (u64::from(batch.end_ms())
                                    + self.plan["paths"]["rawDelayMs"]
                                        .as_u64()
                                        .unwrap_or_default())
                                    * 1000,
                        "early or conflicting exhaustion"
                    );
                    self.exhausted[i] = true;
                    self.cursor += 1;
                    if self.exhausted == [true; 2] {
                        self.set(Cancelled, "batch_exhausted");
                    }
                } else if b["phase"] == "committed" {
                    ensure!(self.exhausted == [false; 2], "conflicting terminal states");
                    if now < number(&self.plan["startUs"])? {
                        return Ok(Reply::err(409, "early"));
                    }
                    let pid = b["pid"].as_str().context("pid")?;
                    ensure!(bytes::<16>(pid)? != [0; 16] && reason == "ok");
                    self.results[i] = Some(pid.into());
                    self.cursor += 1;
                    if let [Some(a), Some(b)] = &self.results {
                        if a == b {
                            self.set(Won, "committed")
                        } else {
                            self.set(Cancelled, "pid_conflict")
                        }
                    }
                } else if b["phase"] == "failed" && b["pid"].is_null() {
                    let selected = profile(self.plan["selected"].as_str().context("selected")?)?;
                    if fallback(reason)
                        && selected.datagram()
                        && self.spec.lane == 0
                        && self.version == 1
                        && self.results == [None, None]
                        && self.plan["policyI"] == "auto"
                        && self.plan["policyR"] == "auto"
                        && now + 1_200_000 < self.expires
                    {
                        let [Some(a), Some(b)] = &self.offers else {
                            bail!("missing offers")
                        };
                        let old = [decode(&a.body)?, decode(&b.body)?];
                        self.previous = Some((old, b64(h), reason.into()));
                        self.version += 1;
                        self.until = (now + 6_000_000).min(self.expires);
                        self.offers = [None, None];
                        self.approvals = [None, None];
                        self.plan = Value::Null;
                        self.set(Wait, "fallback_resign");
                    } else {
                        self.set(Cancelled, "terminal_failure")
                    }
                } else {
                    bail!("phase")
                }
            }
            _ => bail!("operation"),
        }
        Ok(Reply::ok(self.view()))
    }
}
pub(super) fn hash_message(e: &Envelope) -> Result<crate::Digest> {
    Ok(crate::hash(&[&e.unsigned()?]))
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Create {
    instance: String,
    challenge: String,
    peer_slot: u8,
    lease_version: String,
    spec: Intent,
}
struct Current {
    plan: Value,
    primary: String,
    epoch: String,
    boots: [String; 2],
    auxiliary: bool,
}
#[derive(Default)]
pub(super) struct Book {
    leases: [Lease; 2],
    retired: HashSet<(usize, String)>,
    rounds: HashMap<String, Round>,
    current: Option<Current>,
    // One directory, one pair of subscribers. A new tag or boot cannot
    // evade the recovery interval, replay a parent H or fork a round.
    blocked_until: u64,
    // Two phases, two owner-pinned slots. Only a tag digest and an
    // expiration are retained. There is no peer address or payload here.
    standby: [[Option<(crate::Digest, u64)>; 2]; 2],
    continuation: Option<(crate::nat::Round, Intent, [Lease; 2])>,
    refit_until: u64,
}
impl Book {
    fn parent_matches(&self, s: &Intent) -> bool {
        if s.sid.is_none() {
            return true;
        }
        let Some(current) = &self.current else {
            return false;
        };
        let plan = &current.plan;
        plan["sid"] == s.sid.as_deref().unwrap()
            && current.epoch == s.expected_epoch
            && (s.lane == 0 || !current.auxiliary)
            && s.prev.as_ref() == Some(&current.primary)
            && s.cid
                .as_ref()
                .is_some_and(|v| plan["cidI"] == v[0] && plan["cidR"] == v[1])
    }
    fn create(
        &mut self,
        e: &Envelope,
        challenges: &mut HashMap<String, u64>,
        now: u64,
        ms: u64,
    ) -> Result<Reply> {
        let c: Create = decode(&e.body)?;
        c.spec.check()?;
        let i = e.slot as usize;
        ensure!(c.peer_slot == 1 - e.slot && c.instance == e.body["instance"]);
        let Some(t) = challenges.get(&c.challenge).copied() else {
            return Ok(Reply::err(410, "challenge"));
        };
        if t + 10_000_000 <= now {
            return Ok(Reply::err(410, "challenge_expired"));
        }
        let old = &self.leases[i];
        let generation = dec(&e.generation)?;
        let changed = old.boot != e.boot;
        if self.retired.contains(&(i, e.boot.clone()))
            || t < old.began
            || (!changed && (generation < old.generation || dec(&c.lease_version)? != old.version))
            || (changed && c.lease_version != "0")
        {
            return Ok(Reply::err(409, "lease"));
        }
        if !self.parent_matches(&c.spec)
            || (c.spec.sid.is_some()
                && self
                    .current
                    .as_ref()
                    .is_none_or(|cur| cur.boots[i] != e.boot))
        {
            return Ok(Reply::err(409, "parent"));
        }
        if self.rounds.len() >= 128 || self.retired.len() >= 1024 {
            return Ok(Reply::err(429, "lab_budget"));
        }
        let next = Lease {
            boot: e.boot.clone(),
            generation,
            version: old.version + u64::from(changed || generation > old.generation),
            began: if changed || generation > old.generation {
                now
            } else {
                old.began
            },
        };
        let mut same = None;
        let mut supersede = vec![];
        for r in self.rounds.values() {
            if !r.phase.active() {
                continue;
            }
            if r.leases[i].as_ref().is_some_and(|l| l != &next) {
                supersede.push(r.id.clone());
                continue;
            }
            if r.spec == c.spec {
                same = Some(r.id.clone())
            } else {
                return Ok(Reply::err(409, "intent_busy"));
            }
        }
        for key in supersede {
            self.rounds
                .get_mut(&key)
                .unwrap()
                .set(Cancelled, "superseded");
        }
        if changed && !old.boot.is_empty() {
            self.retired.insert((i, old.boot.clone()));
        }
        self.leases[i] = next.clone();
        challenges.remove(&c.challenge);
        let created = same.is_none();
        let r = if let Some(key) = same {
            self.rounds.get_mut(&key).unwrap()
        } else {
            let r = Round::new(c.spec, now);
            self.rounds.entry(r.id.clone()).or_insert(r)
        };
        if r.leases[i].is_none() {
            r.leases[i] = Some(next.clone());
            r.cursor += 1;
        }
        Ok(Reply {
            status: if created { 201 } else { 200 },
            value: json!({"attempt":r.id,"leaseVersion":next.version.to_string(),"instance":c.instance,
            "expiresMs":(ms+(r.expires-now)/1000).to_string(),"cursor":r.cursor.to_string(),"planVersion":r.version}),
        })
    }
    pub fn dispatch(
        &mut self,
        e: &Envelope,
        dir: &Directory,
        challenges: &mut HashMap<String, u64>,
        now: u64,
        ms: u64,
    ) -> Result<Reply> {
        self.rounds.retain(|_, r| {
            r.expire(now);
            r.expires + 120_000_000 > now
        });
        if e.op == "create" {
            return self.create(e, challenges, now, ms);
        }
        if e.op == "standby" {
            fields(&e.body, &["instance", "tag", "prepared"])?;
            let slot = e.slot as usize;
            let phase = usize::from(e.body["prepared"].as_bool().context("standby phase")?);
            let tag = e.body["tag"].as_str().context("standby tag")?;
            Intent::open(tag).check()?;
            ensure!(
                dir.nat
                    .as_ref()
                    .is_some_and(|n| n.candidate_authority && !n.fixture)
                    && dec(&e.issued_ms)?.abs_diff(ms) <= 1_000
                    && !self.retired.contains(&(slot, e.boot.clone()))
                    && (self.leases[slot].boot != e.boot
                        || dec(&e.generation)? >= self.leases[slot].generation),
                "inactive standby"
            );
            if now < self.blocked_until {
                return Ok(Reply::err(429, "gateway_cooldown"));
            }
            let key = crate::hash(&[tag.as_bytes()]);
            let row = &mut self.standby[phase];
            row[slot] = Some((key, now + 1_000_000));
            let paired = row[1 - slot].is_some_and(|(other, expiry)| key == other && now < expiry);
            return Ok(Reply::ok(json!({"paired":paired})));
        }
        let Some(mut r) = self.rounds.get(&e.attempt).cloned() else {
            return Ok(Reply::err(404, "attempt"));
        };
        let i = e.slot as usize;
        let l = &self.leases[i];
        if l.boot != e.boot
            || l.generation != dec(&e.generation)?
            || r.leases[i].as_ref() != Some(l)
        {
            return Ok(Reply::err(409, "stale_generation"));
        }
        if r.phase.active() && !self.parent_matches(&r.spec) {
            return Ok(Reply::err(409, "parent_changed"));
        }
        if e.op == "offer" && dir.nat.is_some() {
            let o: crate::nat::Evidence = decode(&e.body["nat"])?;
            // A refit is part of a two-flight, 26-tuple reservation.
            // It must match the exhausted H, intent and both live leases
            // below. Keep the cooldown in force for every other attempt.
            if now < self.blocked_until && !o.round.is_recheck() {
                return Ok(Reply::err(429, "gateway_cooldown"));
            }
            if o.round.is_recheck() && now >= self.refit_until {
                return Ok(Reply::err(409, "expired_refit"));
            }
            if o.round.index > 0
                && !self.continuation.as_ref().is_some_and(|(next, s, l)| {
                    next == &o.round && s == &r.spec && l == &self.leases
                })
            {
                return Ok(Reply::err(409, "missing_exhausted_parent"));
            }
        }
        let old_phase = r.phase;
        let reply = r.transition(e, dir, now, ms)?;
        if reply.status == 200 {
            if old_phase != r.phase && r.phase == Armed {
                self.continuation = None;
            }
            if old_phase != r.phase
                && r.phase == Cancelled
                && r.exhausted == [true; 2]
                && r.plan["limits"]["resample"] == 1
                && r.plan["recheckOf"].is_null()
            {
                self.refit_until = now + 6_000_000;
                let next = crate::nat::Round::recheck(b64(digest(&r.plan)?));
                self.continuation = Some((next, r.spec.clone(), self.leases.clone()));
            }
            if old_phase != r.phase && !r.plan["nat"]["batch"].is_null() {
                let batch: crate::nat::Batch = decode(&r.plan["nat"]["batch"])?;
                if r.phase == Armed {
                    self.blocked_until = r.until + 130_000_000;
                } else if r.phase == Cancelled
                    && r.exhausted == [true; 2]
                    && let Some(next) = batch.next(&b64(digest(&r.plan)?))
                {
                    self.continuation = Some((next, r.spec.clone(), self.leases.clone()));
                    self.blocked_until = now + u64::from(batch.cooldown_ms) * 1000;
                }
            }
            if r.phase == Won && e.op == "result" {
                // L1 advances the session-wide epoch but leaves the L0 predecessor intact.
                if r.spec.lane == 0 {
                    self.current = Some(Current {
                        plan: r.plan.clone(),
                        primary: r.results[0].clone().context("L0 pid")?,
                        epoch: number(&r.plan["routeEpoch"])?.to_string(),
                        boots: self.leases.each_ref().map(|l| l.boot.clone()),
                        auxiliary: false,
                    });
                } else {
                    let current = self.current.as_mut().context("no primary")?;
                    current.epoch = number(&r.plan["routeEpoch"])?.to_string();
                    current.auxiliary = true;
                }
            }
            self.rounds.insert(r.id.clone(), r);
        }
        Ok(reply)
    }
}

#[cfg(test)]
mod tests;
