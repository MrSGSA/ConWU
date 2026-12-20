use super::{codec::*, http::Transport, identity::*, instance::EMPTY, *};
use p256::ecdsa::SigningKey;
use std::net::{IpAddr, SocketAddr};

#[derive(Debug, Clone)]
pub struct Clock {
    origin: Instant,
    pub offset_us: i64,
    pub rtt_us: u64,
    pub error_us: u64,
    ms_anchor: u64,
    us_anchor: u64,
    pub instance: String,
    pub challenge: String,
}
impl Clock {
    fn sample(t: [u64; 4]) -> Result<(u64, i64)> {
        let [a, b, c, d] = t;
        let remote = c.checked_sub(b).context("negative processing interval")?;
        let delay = d
            .checked_sub(a)
            .and_then(|v| v.checked_sub(remote))
            .context("negative delay")?;
        let delta = (i128::from(b) - i128::from(a) + i128::from(c) - i128::from(d)) / 2;
        Ok((delay, delta.try_into()?))
    }
    pub fn now(&self) -> u64 {
        (self.origin.elapsed().as_micros() as u64).saturating_add_signed(self.offset_us)
    }
    pub fn utc(&self) -> u64 {
        self.ms_anchor + self.now().saturating_sub(self.us_anchor) / 1000
    }
    pub fn uncertainty(&self) -> u64 {
        // Additional 100 ppm drift since the anchor, 1 us timestamp quantization.
        self.error_us + self.now().abs_diff(self.us_anchor).div_ceil(10_000)
    }
}
pub struct Client {
    pub public: Public,
    pub slot: u8,
    pub boot: String,
    pub generation: u64,
    pub source: IpAddr,
    pub(super) key: SigningKey,
    transport: Transport,
    pub clock: Clock,
    pub capabilities: Value,
    pub(super) lease: u64,
    pub(super) permits: [Option<(String, u32, crate::Digest)>; 2],
}
/// A transport retry is not a process restart. Keep only the public lease
/// identity, never the previous member key, evidence, plan or raw permit.
/// A changed directory, service instance, slot or source starts a new boot.
pub(crate) struct ReconnectLease {
    directory_sig: String,
    instance: String,
    slot: u8,
    source: IpAddr,
    generation: u64,
    boot: String,
    version: u64,
}

impl ReconnectLease {
    pub(crate) fn capture(client: &Client) -> Option<Self> {
        (client.lease != 0).then(|| Self {
            directory_sig: client.public.directory.sig.clone(),
            instance: client.clock.instance.clone(),
            slot: client.slot,
            source: client.source,
            generation: client.generation,
            boot: client.boot.clone(),
            version: client.lease,
        })
    }

    pub(crate) fn restore(&self, client: &mut Client) {
        if client.lease == 0
            && self.directory_sig == client.public.directory.sig
            && self.instance == client.clock.instance
            && self.slot == client.slot
            && self.source == client.source
            && self.generation == client.generation
        {
            client.boot.clone_from(&self.boot);
            client.lease = self.version;
        }
    }
}

impl Client {
    pub(super) fn rebind(&mut self, source: IpAddr, generation: u64) -> Result<()> {
        let mut t = Transport::new(&self.public, source)?;
        let (caps, clock) = Self::sync(&mut t)?;
        ensure!(clock.instance == self.clock.instance, "coordinator reboot");
        self.transport = t;
        self.source = source;
        self.generation = generation;
        self.permits = [None, None];
        self.clock = clock;
        self.capabilities = caps;
        Ok(())
    }
    pub fn open(cfg: &MemberFile, generation: u64, source: IpAddr) -> Result<Self> {
        let key = cfg.key()?;
        if cfg.public.directory.nat.is_some() {
            cfg.public.validate(unix_ms()?)?;
        }
        let d = &cfg.public.directory;
        ensure!(
            generation > 0 && d.members[cfg.slot as usize].sources.contains(&source),
            "member source"
        );
        let mut transport = Transport::new(&cfg.public, source)?;
        let (capabilities, clock) = Self::sync(&mut transport)?;
        cfg.public.validate(clock.utc())?;
        Ok(Self {
            public: cfg.public.clone(),
            slot: cfg.slot,
            boot: id(),
            generation,
            key,
            transport,
            source,
            clock,
            capabilities,
            lease: 0,
            permits: [None, None],
        })
    }
    fn sync(transport: &mut Transport) -> Result<(Value, Clock)> {
        let capabilities = transport.call("capabilities", None)?.accept()?;
        let instance = capabilities["instance"]
            .as_str()
            .context("capabilities")?
            .to_owned();
        bytes::<16>(&instance)?;
        ensure!(
            capabilities["v"] == 1 && capabilities["maxLanes"] == 2,
            "CT version"
        );
        let origin = Instant::now();
        let mut best = None;
        for _ in 0..3 {
            let nonce = id();
            let t1 = origin.elapsed().as_micros() as u64;
            let r = transport
                .call("time", Some(&json!({"nonce":nonce,"t1Us":t1.to_string()})))?
                .accept()?;
            let t4 = origin.elapsed().as_micros() as u64;
            ensure!(
                r["nonce"] == nonce && r["instance"] == instance,
                "clock instance"
            );
            let t2 = number(&r["t2Us"])?;
            let t3 = number(&r["t3Us"])?;
            let challenge = r["challenge"].as_str().context("time ticket")?.to_string();
            bytes::<16>(&challenge)?;
            if let Ok((rtt_us, offset_us)) = Clock::sample([t1, t2, t3, t4])
                && best.as_ref().is_none_or(|b: &Clock| b.rtt_us > rtt_us)
            {
                best = Some(Clock {
                    origin,
                    rtt_us,
                    offset_us,
                    error_us: rtt_us.div_ceil(2) + 1,
                    instance: instance.clone(),
                    ms_anchor: number(&r["serverMs"])?,
                    us_anchor: t3,
                    challenge,
                });
            }
        }
        let clock = best.context("no valid sample")?;
        ensure!(clock.uncertainty() < 1_000_000, "clock uncertainty");
        Ok((capabilities, clock))
    }
    pub fn refresh(&mut self) -> Result<()> {
        let (capabilities, clock) = Self::sync(&mut self.transport)?;
        ensure!(
            clock.instance == self.clock.instance,
            "instance changed, reopen"
        );
        self.clock = clock;
        self.capabilities = capabilities;
        Ok(())
    }
    pub fn local(&self) -> Result<SocketAddr> {
        self.transport.local()
    }
    pub(crate) fn control_socket(&self) -> Result<&std::net::TcpStream> {
        self.transport.socket()
    }
    pub fn prepare(&self, op: &str, attempt: &str, mut body: Value) -> Result<Envelope> {
        let dir = &self.public.directory;
        ensure!(body.is_object());
        body["instance"] = self.clock.instance.clone().into();
        let mut env = Envelope {
            v: 1,
            op: op.to_string(),
            network: dir.network.clone(),
            revision: dir.revision.clone(),
            slot: self.slot,
            boot: self.boot.clone(),
            generation: self.generation.to_string(),
            request: id(),
            issued_ms: self.clock.utc().to_string(),
            attempt: attempt.into(),
            body,
            sig: String::new(),
        };
        env.sig = sign(&self.key, REQUEST, &env.unsigned()?);
        Ok(env)
    }
    pub fn submit(&mut self, env: &Envelope) -> Result<Reply> {
        let r = self
            .transport
            .call(&env.route()?, Some(&serde_json::to_value(env)?))?;
        if matches!(r.status, 200 | 201) {
            ensure!(r.value["request"] == env.request, "request mismatch")
        }
        Ok(r)
    }
    pub fn post(&mut self, op: &str, attempt: &str, body: Value) -> Result<Value> {
        let e = self.prepare(op, attempt, body)?;
        self.submit(&e)?.accept()
    }
    pub fn observe(&mut self) -> Result<Value> {
        let nonce = id();
        let t = self.post("ticket", EMPTY, json!({"nonce":nonce}))?;
        let mut v = self.post(
            "observe",
            EMPTY,
            json!({"nonce":nonce,"ticket":t["ticket"]}),
        )?;
        v.as_object_mut().context("response")?.remove("request");
        let (data, sig) = unsigned(&v, "proof")?;
        verify(&vk(&self.public.service)?, OBSERVE, &data, &sig)?;
        ensure!(
            v["observerId"] == self.public.service
                && v["revision"] == self.public.directory.revision
                && v["network"] == self.public.directory.network
                && v["instance"] == self.clock.instance
                && v["memberSlot"] == self.slot
                && v["nonce"] == nonce
                && v["attempt"] == EMPTY
                && v["boot"] == self.boot
                && number(&v["generation"])? == self.generation
                && decode::<IpAddr>(&v["ip"])? == self.source
                && v["port"] == self.local()?.port()
                && number(&v["expiresMs"])?
                    > self.clock.utc() + self.clock.uncertainty().div_ceil(1000),
            "observer scope"
        );
        Ok(v)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn signed_offsets_and_negative_delays() {
        assert_eq!(Clock::sample([2, 102, 105, 15]).unwrap(), (10, 95));
        assert_eq!(Clock::sample([100, 2, 5, 113]).unwrap(), (10, -103));
        for t in [[2, 102, 105, 4], [2, 102, 105, 1], [2, 102, 101, 12]] {
            assert!(Clock::sample(t).is_err());
        }
    }
}
