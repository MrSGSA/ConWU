//! Client approval is derived only from independently checked signed offers.
//! Plans never grant routing by themselves; the carrier proves the signed pin.
use super::{codec::*, instance::EMPTY, plan::*, *};
use crate::{Digest, Id, plan::Policy, wire::Profile};
use std::{thread, time::Duration};

#[derive(Clone)]
pub struct Grant {
    pub(super) plan: Value,
    pub(super) offers: [Offer; 2],
    signed_offers: Option<Box<[Envelope; 2]>>,
    hash: Digest,
    selected: Profile,
    approvals: Option<[String; 2]>,
}
impl Grant {
    pub(crate) fn path_permit(&self, c: &Client) -> Result<Option<crate::nat::routes::Paths>> {
        if self.plan["paths"].is_null() {
            return Ok(None);
        }
        c.current(self)?;
        let d = &c.public.directory;
        let ms = c.clock.utc();
        d.check(&c.public.owner, ms)?;
        let signed = self.signed_offers.as_ref().context("missing path offers")?;
        let approvals = self.approvals.as_ref().context("missing signatures")?;
        ensure!(
            digest(&self.plan)? == self.hash && self.version() == 1 && self.selected.datagram()
        );
        for (i, e) in signed.iter().enumerate() {
            e.check(d, &c.clock.instance)?;
            ensure!(e.attempt == self.attempt() && e.slot as usize == i);
            verify(&vk(&d.members[i].key)?, READY, &self.hash, &approvals[i])?;
        }
        let check = |s: usize| Offer::validate(&signed[s], d, 1, ms, &self.offers[s].spec);
        let offers = [check(0)?, check(1)?];
        let w = Window {
            version: 1,
            start_us: self.start().to_string(),
            end_us: self.end().to_string(),
            previous_h: None,
            fallback_reason: None,
        };
        ensure!(
            build(d, signed, &offers, &w)? == self.plan,
            "wrong path itinerary"
        );
        Ok(Some(decode(&self.plan["paths"])?))
    }
    pub(crate) fn raw_permit(&self, c: &Client) -> Result<conwutun_platform::admission::Permit> {
        c.current(self)?;
        let d = &c.public.directory;
        let (dir, sig) = unsigned(&serde_json::to_value(d)?, "sig")?;
        Ok(conwutun_platform::admission::Permit::verify(
            &c.public.owner,
            &dir,
            &sig,
            &canon(self.plan())?,
            self.approvals
                .as_ref()
                .context("missing countersignatures")?,
            c.slot,
        )?)
    }
    pub fn plan(&self) -> &Value {
        &self.plan
    }
    pub fn offers(&self) -> &[Offer; 2] {
        &self.offers
    }
    pub fn hash(&self) -> Digest {
        self.hash
    }
    pub fn selected(&self) -> Profile {
        self.selected
    }
    pub fn attempt(&self) -> &str {
        self.plan["attempt"].as_str().unwrap()
    }
    pub fn version(&self) -> u32 {
        self.offers[0].plan_version
    }
    pub fn epoch(&self) -> u64 {
        number(&self.plan["routeEpoch"]).unwrap()
    }
    pub fn start(&self) -> u64 {
        number(&self.plan["startUs"]).unwrap()
    }
    pub fn end(&self) -> u64 {
        number(&self.plan["endUs"]).unwrap()
    }
    pub fn sid(&self) -> &str {
        self.plan["sid"].as_str().unwrap()
    }
    pub fn prev(&self) -> Result<Id> {
        self.offers[0]
            .spec
            .prev
            .as_deref()
            .map(bytes)
            .transpose()
            .map(|p| p.unwrap_or_default())
    }
    pub fn next(&self, tag: &str, intent: &str, pid: Id) -> Intent {
        Intent {
            intent: intent.into(),
            lane: u8::from(intent == "addLane"),
            sid: Some(self.sid().to_owned()),
            expected_epoch: self.epoch().to_string(),
            cid: Some([self.offers[0].rx_cid.clone(), self.offers[1].rx_cid.clone()]),
            prev: Some(b64(pid)),
            ..Intent::open(tag)
        }
    }
    pub fn signed_event(&self, elapsed_us: u64) -> Value {
        json!({"version":self.version(),"selected":name(self.selected),"epoch":self.epoch().to_string(),
               "attempt":self.attempt(),"hash":b64(self.hash),"reason":self.plan["fallbackReason"],"previousH":self.plan["previousH"],
               "elapsedUs":elapsed_us.to_string(),"carrier":self.plan["carrier"],"lane":self.offers[0].spec.lane})
    }
}
#[derive(Clone)]
pub struct Settings {
    pub nat: Option<crate::nat::Evidence>,
    pub spec: Intent,
    pub policy: Policy,
    pub noise: Digest,
    pub tls: Digest,
    pub mapping: String,
    pub pressure: String,
    pub proof: Option<Digest>,
    pub simultaneous: bool,
}
impl Settings {
    pub fn new(spec: Intent, policy: Policy, pins: [Digest; 2]) -> Self {
        Self {
            nat: None,
            spec,
            policy,
            noise: pins[0],
            tls: pins[1],
            mapping: "unknown".into(),
            pressure: "normal".into(),
            proof: None,
            simultaneous: false,
        }
    }
}
impl Client {
    pub fn change_source(&mut self, source: std::net::IpAddr, generation: u64) -> Result<()> {
        ensure!(
            generation > self.generation
                && self.public.directory.members[self.slot as usize]
                    .sources
                    .contains(&source),
            "generation or source"
        );
        self.rebind(source, generation)
    }
    pub fn create(&mut self, spec: &Intent) -> Result<Value> {
        self.refresh()?;
        let body = json!({"spec":spec,"challenge":self.clock.challenge,"leaseVersion":self.lease.to_string(),"peerSlot":1-self.slot});
        let r = self.post("create", EMPTY, body)?;
        ensure!(r["instance"] == self.clock.instance);
        self.lease = number(&r["leaseVersion"])?;
        Ok(r)
    }
    pub fn make_offer(&self, s: &Settings, attempt: &str, version: u32) -> Result<Envelope> {
        let dir = &self.public.directory;
        let ms = self.clock.utc();
        dir.live(ms)?;
        let mut exp = (ms + 30_000).min(dec(&dir.expires_ms)?);
        if let Some(n) = &s.nat {
            exp = exp.min(n.expiry()?);
        }
        let candidate = Candidate {
            id: 1,
            family: if self.source.is_ipv4() { 4 } else { 6 },
            address: self.source.to_string(),
            port: dir.base_port,
            kind: "direct".into(),
            valid_until_ms: exp.to_string(),
        };
        let mut candidates = vec![candidate];
        if let Some(ip) = s.nat.as_ref().and_then(|e| e.ipv6) {
            candidates.push(Candidate {
                id: 2,
                family: 6,
                address: ip.ip().to_string(),
                port: ip.port(),
                kind: "direct".into(),
                valid_until_ms: exp.to_string(),
            });
        }
        let o = Offer {
            nat: s.nat.clone(),
            instance: self.clock.instance.clone(),
            plan_version: version,
            member_slot: self.slot,
            boot: self.boot.clone(),
            generation: self.generation.to_string(),
            spec: s.spec.clone(),
            policy: s.policy.fixed.map(name).unwrap_or("auto").into(),
            profiles: s.policy.profiles,
            required_security: if s.policy.require_tls {
                "tls13"
            } else {
                "mutual"
            }
            .into(),
            rx_cid: s
                .spec
                .cid
                .as_ref()
                .map_or_else(id, |v| v[self.slot as usize].clone()),
            sid_part: id(),
            credential: b64(s.noise),
            tls_credential: b64(s.tls),
            expires_ms: exp.to_string(),
            candidates,
            mapping: s.mapping.clone(),
            filtering: "unknown".into(),
            capabilities: Caps {
                sim_open: s.simultaneous,
                second_lane: true,
                udp: s
                    .nat
                    .as_ref()
                    .map_or(s.policy.profiles & 3 != 0, |n| n.udp.is_some()),
            },
            clock_error_us: self.clock.uncertainty().to_string(),
            rtt_us: self.clock.rtt_us.to_string(),
            proof: s.proof.map(b64),
            pressure: s.pressure.clone(),
        };
        self.prepare("offer", attempt, serde_json::to_value(o)?)
    }
    pub fn watch(&mut self, attempt: &str, cursor: u64) -> Result<Value> {
        self.post(
            "watch",
            attempt,
            json!({"cursor":cursor.to_string(),"maxWaitMs":0}),
        )
    }
    pub fn cancel(&mut self, attempt: &str, version: u32, reason: &str) -> Result<Value> {
        for p in &mut self.permits {
            if p.as_ref()
                .is_some_and(|(id, v, _)| id == attempt && *v == version)
            {
                *p = None;
            }
        }
        self.post(
            "cancel",
            attempt,
            json!({"planVersion":version,"reason":reason}),
        )
    }
    pub(super) fn check_view(
        &self,
        v: &Value,
        own: &Envelope,
        prev: Option<(&Grant, &str)>,
        armed: bool,
    ) -> Result<Grant> {
        let d = &self.public.directory;
        let ms = self.clock.utc();
        d.live(ms)?;
        let raw = &v["plan"];
        let env: [Envelope; 2] = decode(&v["offers"])?;
        let slot = self.slot as usize;
        let version = if prev.is_some() { 2 } else { 1 };
        let spec: Intent = decode(&own.body["spec"])?;
        ensure!(
            v["attempt"] == own.attempt
                && own.slot == self.slot
                && own.boot == self.boot
                && dec(&own.generation)? == self.generation
                && v["planVersion"] == version
                && env[slot].unsigned()? == own.unsigned()?,
            "local offer changed"
        );
        for (i, e) in env.iter().enumerate() {
            e.check(d, &self.clock.instance)?;
            ensure!(
                e.slot as usize == i
                    && e.attempt == own.attempt
                    && dec(&e.issued_ms)?.abs_diff(ms) <= 30000
            );
        }
        let offers = [
            Offer::validate(&env[0], d, version, ms, &spec)?,
            Offer::validate(&env[1], d, version, ms, &spec)?,
        ];
        let (previous_h, reason) = if let Some((old, reason)) = prev {
            ensure!(
                fallback(reason)
                    && old.version() == 1
                    && old.attempt() == own.attempt
                    && old.selected.datagram()
                    && offers.iter().zip(&old.offers).all(|(n, o)| n.compatible(o)),
                "fallback refused"
            );
            (Some(b64(old.hash)), Some(reason.to_owned()))
        } else {
            (None, None)
        };
        let window = Window {
            start_us: raw["startUs"].as_str().context("start")?.into(),
            end_us: raw["endUs"].as_str().context("end")?.into(),
            version,
            previous_h,
            fallback_reason: reason,
        };
        let recomputed = build(d, &env, &offers, &window)?;
        ensure!(&recomputed == raw, "tampered schedule");
        let h = digest(&recomputed)?;
        let selected = profile(raw["selected"].as_str().context("profile")?)?;
        let mut g = Grant {
            signed_offers: (!recomputed["paths"].is_null()).then(|| Box::new(env)),
            plan: recomputed,
            hash: h,
            offers,
            selected,
            approvals: None,
        };
        let t = self.clock.now();
        let err = self.clock.uncertainty();
        ensure!(
            g.start() <= t + 6_000_000
                && g.end() > t + err
                && last_ms(&g.offers, d)?.saturating_sub(ms) * 1000
                    >= g.end() - t + err.saturating_sub(1000),
            "candidate lifetime"
        );
        if armed {
            let stopped = g.plan["carrier"] == "raw-ct1" && g.plan["nat"]["reason"].is_string();
            ensure!(
                if stopped {
                    v["state"] == "CANCELLED" && v["reason"] == "no_pair"
                } else {
                    v["state"] == "ARMED"
                },
                "not armed"
            );
            let signatures: [String; 2] = decode(&v["approvals"])?;
            for (m, sig) in d.members.iter().zip(&signatures) {
                verify(&vk(&m.key)?, READY, &h, sig)?;
            }
            g.approvals = Some(signatures);
        } else {
            ensure!(v["state"] == "PROPOSED" && g.start() > t, "late proposal")
        }
        Ok(g)
    }
    pub fn ready(&self, g: &Grant) -> Result<Envelope> {
        self.prepare("ready",g.attempt(),json!({"planVersion":g.version(),"planHash":b64(g.hash),"decision":"accept",
            "reason":"ok","readyUntilUs":g.end().to_string(),"approval":sign(&self.key,READY,&g.hash)}))
    }
    /// Two short, authenticated presence signals. Even a positive reply
    /// grants no candidate. A fresh pair of signed offers is still required.
    pub(crate) fn rendezvous(&mut self, tag: &str, prepared: bool) -> Result<()> {
        let deadline = Instant::now() + Duration::from_secs(if prepared { 16 } else { 3 });
        while Instant::now() < deadline {
            ensure!(!conwutun_platform::interrupted(), "standby cancelled");
            let reply = self.post("standby", EMPTY, json!({"tag":tag,"prepared":prepared}))?;
            if reply["paired"] == true {
                return Ok(());
            }
            for _ in 0..8 {
                ensure!(!conwutun_platform::interrupted(), "standby cancelled");
                thread::sleep(Duration::from_millis(50));
            }
        }
        bail!("peer offline");
    }
    pub fn arm(&mut self, s: &Settings) -> Result<Grant> {
        let c = self.create(&s.spec)?;
        let attempt = c["attempt"].as_str().context("attempt")?;
        self.submit_offers(s, attempt, None)
    }
    pub fn retry(&mut self, s: &Settings, g: &Grant, reason: &str) -> Result<Grant> {
        ensure!(
            fallback(reason)
                && g.selected.datagram()
                && g.version() == 1
                && s.policy.fixed.is_none(),
            "not recoverable"
        );
        self.submit_offers(s, g.attempt(), Some((g, reason)))
    }
    fn submit_offers(
        &mut self,
        s: &Settings,
        attempt: &str,
        prev: Option<(&Grant, &str)>,
    ) -> Result<Grant> {
        let version = if prev.is_some() { 2 } else { 1 };
        let own = self.make_offer(s, attempt, version)?;
        self.permits[s.spec.lane as usize] = None;
        let result = (|| -> Result<Grant> {
            let mut view = self.submit(&own)?.accept()?;
            ensure!(view["offerHash"] == b64(super::book::hash_message(&own)?));
            let limit = Instant::now() + Duration::from_secs(6);
            let mut approved = None;
            let mut cursor = 0;
            loop {
                ensure!(
                    Instant::now() < limit && !conwutun_platform::interrupted(),
                    "approval deadline"
                );
                if !view.is_null() {
                    ensure!(view["planVersion"] == version, "plan version changed");
                    cursor = number(&view["cursor"])?;
                    match view["state"].as_str() {
                        Some("WAIT_PEER") => {}
                        Some("PROPOSED") if approved.is_none() => {
                            let g = self.check_view(&view, &own, prev, false)?;
                            view = self.submit(&self.ready(&g)?)?.accept()?;
                            approved = Some(g.hash);
                            continue;
                        }
                        Some("PROPOSED") => {}
                        Some("CANCELLED") if view["reason"] == "no_pair" => {
                            let g = self.check_view(&view, &own, prev, true)?;
                            ensure!(
                                Some(g.hash) == approved && g.plan["nat"]["endpoints"].is_null()
                            );
                            // Signed diagnosis only. Never mint a media permit.
                            return Ok(g);
                        }
                        Some("ARMED") => {
                            let g = self.check_view(&view, &own, prev, true)?;
                            ensure!(Some(g.hash) == approved, "approval changed");
                            self.permits[s.spec.lane as usize] =
                                Some((attempt.to_owned(), version, g.hash));
                            return Ok(g);
                        }
                        _ => bail!("plan stopped: {}", view["reason"]),
                    }
                }
                // Poll less while alone. Two-minute retries must stay below
                // the 4096-entry idempotency window even on a local network.
                let delay_ms = if approved.is_none() { 50 } else { 15 };
                thread::sleep(Duration::from_millis(delay_ms));
                view = self.watch(attempt, cursor)?;
            }
        })();
        if result.is_err() {
            let _ = self.cancel(attempt, version, "failed");
        }
        result
    }
    pub fn current(&self, g: &Grant) -> Result<()> {
        let own = &g.offers[self.slot as usize];
        ensure!(
            self.permits[own.spec.lane as usize]
                .as_ref()
                .is_some_and(|p| p.2 == g.hash),
            "inactive version"
        );
        self.public.directory.live(self.clock.utc())?;
        ensure!(
            g.plan["instance"] == self.clock.instance
                && g.plan["revision"] == self.public.directory.revision
                && g.plan["network"] == self.public.directory.network
                && own.boot == self.boot
                && dec(&own.generation)? == self.generation
                && own.candidates[0].address == self.source.to_string()
                && self.clock.now() + self.clock.uncertainty() < g.end(),
            "inactive permit"
        );
        Ok(())
    }
    pub fn await_start(&self, g: &Grant) -> Result<()> {
        self.current(g)?;
        while self.clock.now() < g.start() {
            ensure!(!conwutun_platform::interrupted(), "cancelled");
            thread::sleep(Duration::from_micros(
                g.start().saturating_sub(self.clock.now()).min(10000),
            ));
        }
        self.current(g)
    }
    pub fn report(&mut self, g: &Grant, pid: Option<Id>, reason: &str) -> Result<Value> {
        if pid.is_none() {
            let p = &mut self.permits[g.offers[0].spec.lane as usize];
            if p.as_ref().is_some_and(|p| p.2 == g.hash) {
                *p = None;
            }
        }
        let elapsed = self.clock.now().saturating_sub(g.start()) / 1000;
        self.post("result",g.attempt(),json!({"planHash":b64(g.hash),"planVersion":g.version(),
            "phase":if pid.is_some(){"committed"}else{"failed"},"pid":pid.map(b64),"reason":reason,"elapsedMs":elapsed,"counters":{}}))
    }
    pub(crate) fn exhausted(&mut self, g: &Grant) -> Result<()> {
        let why = if g.plan["limits"]["resample"] == 1 && g.plan["nat"]["batch"].is_null() {
            "prediction_miss"
        } else {
            "batch_exhausted"
        };
        let mut v = self.report(g, None, why)?;
        loop {
            ensure!(
                v["plan"] == *g.plan() && v["results"] == json!([null, null]),
                "changed exhaustion"
            );
            if v["state"] == "CANCELLED" && v["reason"] == why {
                return Ok(());
            }
            ensure!(
                v["state"] == "ARMED"
                    && self.clock.now() < g.end()
                    && !conwutun_platform::interrupted(),
                "missing peer exhaustion"
            );
            thread::sleep(Duration::from_millis(20));
            v = self.watch(g.attempt(), 0)?;
        }
    }
    pub fn confirm(&mut self, g: &Grant, pid: Id) -> Result<()> {
        self.current(g)?;
        let mut v = self.report(g, Some(pid), "ok")?;
        loop {
            if v["state"] == "WON" {
                ensure!(
                    v["results"] == json!([b64(pid), b64(pid)]) && v["plan"] == g.plan,
                    "confirmation mismatch"
                );
                return Ok(());
            }
            ensure!(
                v["state"] == "ARMED" && v["planVersion"] == g.version(),
                "peer failed"
            );
            self.current(g)?;
            ensure!(!conwutun_platform::interrupted());
            thread::sleep(Duration::from_millis(15));
            v = self.watch(g.attempt(), 0)?;
        }
    }
}
