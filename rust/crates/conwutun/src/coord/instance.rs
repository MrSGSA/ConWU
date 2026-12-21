use super::{codec::*, identity::*, *};
use crate::{Digest, hash};
use p256::ecdsa::SigningKey;
use serde::{Deserialize, Serialize};
use std::{collections::HashMap, net::SocketAddr};
pub(crate) const EMPTY: &str = "AAAAAAAAAAAAAAAAAAAAAA";

#[derive(Clone, Serialize, Deserialize, Debug)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Envelope {
    pub v: u8,
    pub op: String,
    pub network: String,
    pub revision: String,
    pub slot: u8,
    pub boot: String,
    pub generation: String,
    pub request: String,
    pub issued_ms: String,
    pub attempt: String,
    pub body: Value,
    pub sig: String,
}
impl Envelope {
    pub fn unsigned(&self) -> Result<Vec<u8>> {
        Ok(unsigned(&serde_json::to_value(self)?, "sig")?.0)
    }
    pub fn check(&self, dir: &Directory, instance: &str) -> Result<()> {
        ensure!(
            self.v == 1
                && self.network == dir.network
                && self.revision == dir.revision
                && self.slot < 2
                && self.body["instance"] == instance,
            "scope"
        );
        for s in [&self.boot, &self.request, &self.attempt] {
            bytes::<16>(s)?;
        }
        ensure!(
            self.boot != EMPTY && self.request != EMPTY && dec(&self.generation)? > 0,
            "zero ID"
        );
        dec(&self.issued_ms)?;
        verify(
            &vk(&dir.members[self.slot as usize].key)?,
            REQUEST,
            &self.unsigned()?,
            &self.sig,
        )
    }
    pub fn route(&self) -> Result<String> {
        let base = format!("networks/{}/attempts", self.network);
        Ok(match self.op.as_str() {
            "create" if self.attempt == EMPTY => base,
            "standby" if self.attempt == EMPTY => "standby".into(),
            "ticket" | "observe" | "mapping" => self.op.clone(),
            "offer" | "watch" | "ready" | "result" | "cancel" if self.attempt != EMPTY => {
                format!("{base}/{}/{}", self.attempt, self.op)
            }
            _ => bail!("invalid route"),
        })
    }
}
struct Memo {
    digest: Digest,
    until: u64,
    response: Reply,
}
type Key = (u8, String, String);
pub struct Instance {
    pub id: String,
    pub directory: Directory,
    start: Instant,
    base_ms: u64,
    direct: bool,
    signing: SigningKey,
    observer: String,
    book: super::book::Book,
    replies: HashMap<Key, Memo>,
    tickets: HashMap<String, u64>,
    pub(super) challenges: HashMap<String, u64>,
    observations: crate::nat::probe::Budget,
    udp: crate::nat::udp::Reflector,
}
impl Instance {
    pub fn new(cfg: &ServiceFile) -> Result<Self> {
        let base_ms = unix_ms()?;
        cfg.public.validate(base_ms)?;
        let signing = secret(&cfg.signing)?;
        ensure!(pk(&signing) == cfg.public.service, "service identity");
        Ok(Self {
            id: id(),
            directory: cfg.public.directory.clone(),
            start: Instant::now(),
            base_ms,
            direct: cfg.direct,
            signing,
            observer: cfg.public.service.clone(),
            book: Default::default(),
            replies: HashMap::new(),
            tickets: HashMap::new(),
            challenges: HashMap::new(),
            observations: Default::default(),
            udp: Default::default(),
        })
    }
    pub fn replace(&mut self, next: Directory) -> Result<()> {
        self.directory.newer(&next, self.ms(self.now()))?;
        self.book = Default::default();
        self.replies.clear();
        self.tickets.clear();
        self.challenges.clear();
        self.observations = Default::default();
        self.udp = Default::default();
        self.directory = next;
        Ok(())
    }
    pub fn now(&self) -> u64 {
        self.start.elapsed().as_micros() as u64
    }
    fn ms(&self, t: u64) -> u64 {
        self.base_ms + t / 1000
    }
    pub fn handle(&mut self, path: &str, data: Value, peer: SocketAddr, forwarded: bool) -> Reply {
        let now = self.now();
        self.request(path, data, peer, forwarded, now)
            .unwrap_or_else(|_| Reply::err(400, "invalid_request"))
    }
    pub(super) fn udp(
        &mut self,
        input: &[u8],
        peer: SocketAddr,
        dest: SocketAddr,
    ) -> Result<Vec<(usize, Vec<u8>)>> {
        ensure!(self.direct);
        let seen = self.now();
        let obs = crate::nat::probe::Observed {
            peer,
            dest,
            seen,
            now: self.ms(seen),
            instance: &self.id,
            dir: &self.directory,
        };
        self.udp.receive(obs, input, &self.signing)
    }
    pub(super) fn mapping(
        &mut self,
        data: Value,
        peer: SocketAddr,
        dest: SocketAddr,
        accepted: Instant,
    ) -> Reply {
        if !self.direct {
            return Reply::err(403, "not_direct");
        }
        let seen = accepted.saturating_duration_since(self.start).as_micros() as u64;
        let now = self.ms(self.now());
        let req = crate::nat::probe::Observed {
            peer,
            dest,
            seen,
            now,
            instance: &self.id,
            dir: &self.directory,
        };
        match self.observations.receipt(req, data, &self.signing) {
            Ok(v) => Reply::ok(v),
            Err(_) => Reply::err(403, "observation_rejected"),
        }
    }
    pub(super) fn request(
        &mut self,
        path: &str,
        data: Value,
        peer: SocketAddr,
        forwarded: bool,
        now: u64,
    ) -> Result<Reply> {
        let ms = self.ms(now);
        if path == "capabilities" && data.is_null() {
            return Ok(Reply::ok(
                json!({"v":1,"instance":self.id,"profiles":["D-Fast","D-Stealth","T-F","T-S"],"maxLanes":2,
                "watchMs":0,"observers":if self.direct{vec![&self.observer]}else{vec![]},"serverMs":ms.to_string(),
                "natObservers":self.directory.nat.as_ref().filter(|_|self.direct).map(|n|n.observers),
                "udpObservers":self.directory.nat.as_ref().filter(|_|self.direct).and_then(|n|n.udp_observers)}),
            ));
        }
        if path == "time" {
            fields(&data, &["nonce", "t1Us"])?;
            let nonce = bytes::<16>(data["nonce"].as_str().context("nonce")?)?;
            number(&data["t1Us"])?;
            let challenge = id();
            self.challenges.retain(|_, t| *t + 10_000_000 > now);
            if self.challenges.len() >= 256 {
                return Ok(Reply::err(429, "time_busy"));
            }
            self.challenges.insert(challenge.clone(), now);
            let sent = self.now().max(now);
            return Ok(Reply::ok(
                json!({"nonce":b64(nonce),"t2Us":now.to_string(),"t3Us":sent.to_string(),"instance":self.id,
                "serverMs":self.ms(sent).to_string(),"challenge":challenge}),
            ));
        }
        let env: Envelope = decode(&data)?;
        if env.body["instance"] != self.id {
            return Ok(Reply::err(409, "instance_changed"));
        }
        if env.route()? != path {
            return Ok(Reply::err(404, "route"));
        }
        if self.directory.live(ms).is_err() {
            return Ok(Reply::err(403, "revoked"));
        }
        if env.check(&self.directory, &self.id).is_err() {
            return Ok(Reply::err(401, "member"));
        }
        if self.directory.nat.is_some() {
            if forwarded || !self.direct {
                return Ok(Reply::err(403, "not_direct"));
            }
            if env.op == "offer" {
                let ev: crate::nat::Evidence = decode(&env.body["nat"])?;
                // A small pool must include the live control egress. A large pool
                // or inconclusive flight cannot authorize an IPv4 target.
                // A separately signed address family may remain usable.
                if ev
                    .udp
                    .as_ref()
                    .is_some_and(|u| !u.receipts.iter().any(|r| r.observed.ip() == peer.ip()))
                {
                    return Ok(Reply::err(403, "UDP control egress changed"));
                }
                if !matches!(
                    ev.mapping,
                    crate::nat::Mapping::LargePoolMultiIp { .. }
                        | crate::nat::Mapping::Inconclusive
                ) && !ev.receipts.iter().any(|r| r.observed.ip() == peer.ip())
                {
                    return Ok(Reply::err(403, "control_egress_changed"));
                }
            }
        }
        let digest = hash(&[&env.unsigned()?]);
        let key = (env.slot, env.boot.clone(), env.request.clone());
        self.replies.retain(|_, m| m.until > now);
        if let Some(m) = self.replies.get(&key) {
            return Ok(if m.digest != digest {
                Reply::err(409, "request_conflict")
            } else if env.op == "observe" {
                Reply::err(409, "used_ticket")
            } else {
                m.response.clone()
            });
        }
        if dec(&env.issued_ms)?.abs_diff(ms) > 30000 {
            return Ok(Reply::err(410, "time_skew"));
        }
        if self.replies.len() >= 4096 {
            return Ok(Reply::err(429, "request_budget"));
        }
        let mut r = match env.op.as_str() {
            "ticket" | "observe" => self.observe(&env, peer, forwarded, ms)?,
            _ => self
                .book
                .dispatch(&env, &self.directory, &mut self.challenges, now, ms)?,
        };
        if let Some(body) = r.value.as_object_mut() {
            body.insert("request".into(), env.request.clone().into());
        }
        self.replies.insert(
            key,
            Memo {
                digest,
                until: now + 120_000_000,
                response: r.clone(),
            },
        );
        Ok(r)
    }
    fn observe(
        &mut self,
        env: &Envelope,
        peer: SocketAddr,
        forwarded: bool,
        ms: u64,
    ) -> Result<Reply> {
        if !self.direct
            || forwarded
            || !self.directory.members[env.slot as usize]
                .sources
                .contains(&peer.ip())
        {
            return Ok(Reply {
                status: 422,
                value: json!({"reason":"not_direct","observedPort":null}),
            });
        }
        self.tickets.retain(|_, exp| *exp > ms);
        let nonce = env.body["nonce"].as_str().context("nonce")?;
        bytes::<16>(nonce)?;
        let context = json!({"instance":self.id,"network":env.network,"observerId":self.observer,"revision":env.revision,"attempt":env.attempt,"memberSlot":env.slot,
            "boot":env.boot,"generation":env.generation,"nonce":nonce,"ip":peer.ip()});
        if env.op == "ticket" {
            fields(&env.body, &["instance", "nonce"])?;
            if self.tickets.len() >= 128 {
                return Ok(Reply::err(429, "ticket_budget"));
            }
            let expires = (ms + 5000).min(dec(&self.directory.expires_ms)?);
            let mut t = json!({"id":id(),"scope":context,"expiresMs":expires.to_string()});
            t["sig"] = sign(&self.signing, b"ConWU-CT1-ticket", &canon(&t)?).into();
            self.tickets
                .insert(t["id"].as_str().unwrap().to_string(), expires);
            return Ok(Reply::ok(json!({"ticket":t})));
        }
        fields(&env.body, &["instance", "nonce", "ticket"])?;
        let t = &env.body["ticket"];
        let (message, sig) = unsigned(t, "sig")?;
        if t["scope"] != context
            || verify(
                self.signing.verifying_key(),
                b"ConWU-CT1-ticket",
                &message,
                &sig,
            )
            .is_err()
        {
            return Ok(Reply::err(403, "ticket_scope"));
        }
        let Some(exp) = self.tickets.remove(t["id"].as_str().context("ticket")?) else {
            return Ok(Reply::err(410, "ticket_spent"));
        };
        let mut proof = context;
        proof["port"] = peer.port().into();
        proof["seenMs"] = ms.to_string().into();
        proof["expiresMs"] = exp.to_string().into();
        proof["proof"] = sign(&self.signing, OBSERVE, &canon(&proof)?).into();
        Ok(Reply::ok(proof))
    }
}
