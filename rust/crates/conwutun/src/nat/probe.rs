use super::*;
use crate::coord::{Client, Transport};
use p256::ecdsa::SigningKey;
use serde_json::{Value, json};
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    collections::HashMap,
    net::{Shutdown, TcpStream},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

#[derive(Default)]
pub(crate) struct Budget {
    spent: HashMap<(u8, String, u8), u64>,
    batches: [Option<(String, u64)>; 2],
}
pub(crate) struct Observed<'a> {
    pub peer: SocketAddr,
    pub dest: SocketAddr,
    pub seen: u64,
    pub now: u64,
    pub instance: &'a str,
    pub dir: &'a Directory,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Request {
    instance: String,
    batch: String,
    nonce: String,
    index: u8,
    source_port: u16,
}
impl Budget {
    pub fn receipt(
        &mut self,
        obs: Observed<'_>,
        data: Value,
        secret: &SigningKey,
    ) -> Result<Value> {
        let Observed {
            peer,
            dest,
            seen,
            now,
            instance,
            dir,
        } = obs;
        dir.live(now)?;
        let authority = dir.nat.as_ref().context("no observers")?;
        let env: Envelope = decode(&data)?;
        ensure!(
            env.op == "mapping"
                && env.attempt == crate::coord::codec::b64([0u8; 16])
                && dec(&env.issued_ms)?.abs_diff(now) <= 5000
                && unicast(peer.ip()),
            "unexpected sample"
        );
        env.check(dir, instance)?;
        let req: Request = decode(&env.body)?;
        bytes::<16>(&req.batch)?;
        bytes::<16>(&req.nonce)?;
        ensure!(
            req.instance == instance
                && authority
                    .observers
                    .iter()
                    .chain(&authority.observer_v6)
                    .nth(req.index as usize)
                    == Some(&dest)
                && req.source_port == dir.base_port
                && peer.ip().is_ipv4() == dest.ip().is_ipv4(),
            "observer scope"
        );
        let slot = env.slot as usize;
        self.spent.retain(|_, t| *t > now);
        let k = (env.slot, req.batch.clone(), req.index);
        ensure!(
            !self.spent.contains_key(&k) && self.spent.len() < 256,
            "observation replay or rate"
        );
        if let Some((batch, t)) = &self.batches[slot] {
            ensure!(batch == &req.batch || *t <= now, "batch rate limit");
        }
        self.batches[slot] = Some((req.batch.clone(), now + 500));
        self.spent.insert(k, now + TTL_MS);
        let mut r = Receipt {
            instance: instance.into(),
            network: env.network,
            revision: env.revision,
            slot: env.slot,
            boot: env.boot,
            generation: env.generation,
            batch: req.batch,
            index: req.index,
            nonce: req.nonce,
            destination: dest,
            observed: peer,
            source_port: req.source_port,
            seen_us: seen.to_string(),
            expires_ms: (now + TTL_MS).min(dec(&dir.expires_ms)?).to_string(),
            sig: String::new(),
        };
        r.sig = sign(secret, OBS_DOMAIN, &r.data()?);
        Ok(serde_json::to_value(r)?)
    }
}
pub struct Sample {
    pub data: Evidence,
    pub window_us: u64,
}
impl Sample {
    pub fn report(&self) -> Value {
        let m = &self.data.mapping;
        let next = if let Mapping::PbaRandom {
            block_base,
            block_width,
            ..
        } = m
        {
            let fitted = Block {
                base: *block_base,
                width: *block_width,
            };
            let expanded = fitted.wider(4096);
            (fitted.valid() && expanded.valid() && fitted != expanded).then_some(expanded)
        } else {
            None
        };
        // Neither human nor JSON output carries an IP, port sequence, pin,
        // tenant id or a stable hash of a subscriber address.
        let mut mapping = json!({"kind":m.family()});
        for (key, value) in json!(m).as_object().expect("tagged mapping") {
            if matches!(
                key.as_str(),
                "step"
                    | "jitter"
                    | "confidence"
                    | "block_width"
                    | "cyclic_step"
                    | "span"
                    | "unique"
            ) {
                mapping[key] = value.clone();
            }
        }
        let mut ips = Vec::new();
        let samples = self.data.receipts.each_ref().map(|r| {
            let ip = r.observed.ip();
            if !ips.contains(&ip) {
                ips.push(ip);
            }
            json!({"index":r.index,"family":if ip.is_ipv4(){4}else{6},
                "egress":ips.iter().position(|x|*x==ip).unwrap()+1})
        });
        json!({"kind":"ct1/nat-probe/1","mapping":mapping,"description":m.caveat(),"filtering":"unknown",
            "aligned_parent_width":next.map(|b|b.width),"candidate_authority":false,
            "nat_exit_hops":self.data.nat_exit_hops,"hops_origin":if self.data.nat_exit_hops.is_some(){"configured"}else{"unknown"},
            "window_us":self.window_us,"window_target_ms":BATCH_MS,"observed_ip_count":ips.len(),
            "ipv6_observed":self.data.ipv6_receipt.is_some() || self.data.receipts[0].observed.is_ipv6(),
            "samples":samples,"authenticated":true})
    }
}
impl Client {
    pub(crate) fn sample_nat(&self, hops: Option<u8>) -> Result<Sample> {
        ensure!(
            hops.is_none_or(|n| (2..=5).contains(&n)),
            "nat_exit_hops must be 2..5"
        );
        let d = &self.public.directory;
        let a = d.nat.as_ref().context("no signed observers")?;
        ensure!(
            self.capabilities["natObservers"] == json!(a.observers),
            "missing or altered endpoint list"
        );
        let source = SocketAddr::new(self.source, d.base_port);
        let batch = id();
        // Prebuild the six TLS clients and signed requests before starting
        // the one flight. Never retry, switch source ports or include a
        // partial/window-crossing result in a decision.
        let mut flights = Vec::with_capacity(COUNT);
        let mut cancel = Vec::with_capacity(COUNT);
        for (i, dest) in a.observers.into_iter().enumerate() {
            let nonce = id();
            let env = self.prepare(
                "mapping",
                &b64([0u8; 16]),
                json!({"batch":batch,"index":i,"nonce":nonce,"sourcePort":d.base_port}),
            )?;
            let socket = Socket::new(
                Domain::for_address(source),
                Type::STREAM,
                Some(Protocol::TCP),
            )?;
            socket.set_reuse_address(true)?;
            socket.bind(&source.into()).context("source_port_busy")?;
            cancel.push(socket.try_clone()?);
            flights.push((
                dest,
                env,
                nonce,
                socket,
                Transport::new(&self.public, self.source)?,
            ));
        }
        let first = flights[0].1.clone();
        let mut receipts = Vec::new();
        let start = Instant::now();
        let end = start + Duration::from_millis(BATCH_MS);
        thread::scope(|scope| -> Result<()> {
            let (tx, rx) = mpsc::channel();
            for (i, (dest, env, nonce, socket, mut transport)) in flights.into_iter().enumerate() {
                let done = tx.clone();
                scope.spawn(move || {
                    let run = || -> Result<Receipt> {
                        let at = start + Duration::from_millis(i as u64 * 6);
                        thread::sleep(at.saturating_duration_since(Instant::now()));
                        let left = end
                            .checked_duration_since(Instant::now())
                            .context("late probe")?;
                        socket.connect_timeout(&dest.into(), left)?;
                        let conn: TcpStream = socket.into();
                        ensure!(
                            conn.local_addr()? == source && conn.peer_addr()? == dest,
                            "source differs"
                        );
                        let v = transport.sample(conn, &serde_json::to_value(env)?, end)?;
                        let r: Receipt = decode(&v)?;
                        ensure!(
                            r.nonce == nonce && r.destination == dest && r.index as usize == i,
                            "wrong receipt"
                        );
                        Ok(r)
                    };
                    let _ = done.send(run().with_context(|| format!("observer {i}")));
                });
            }
            drop(tx);
            let result = (|| -> Result<()> {
                for _ in 0..COUNT {
                    let r = rx
                        .recv_timeout(end.saturating_duration_since(Instant::now()))
                        .context("observation_deadline")??;
                    receipts.push(r);
                }
                Ok(())
            })();
            if result.is_err() {
                for socket in &cancel {
                    let _ = socket.shutdown(Shutdown::Both);
                }
            }
            result
        })?;
        drop(cancel);
        ensure!(!conwutun_platform::interrupted(), "interrupted");
        receipts.sort_unstable_by_key(|r| (r.seen_us.parse::<u64>().unwrap_or(u64::MAX), r.index));
        let receipts: [Receipt; COUNT] = receipts
            .try_into()
            .map_err(|_| anyhow::anyhow!("incomplete_flight"))?;
        let mut data = Evidence {
            round: Round::default(),
            ipv6: None,
            ipv6_receipt: None,
            candidate_authority: a.candidate_authority,
            mapping: classify(receipts.each_ref().map(|r| r.observed)),
            receipts,
            nat_exit_hops: hops,
            cached: false,
            prior_strategy: None,
            mtu: 1280,
            service_base: 47989,
            vip: [[10, 233, 0, 2].into(), [10, 233, 0, 1].into()],
            probe_only: true,
            fixture: a.fixture,
            pace_mbps: 60,
        };
        ensure!(
            data.receipts[0].batch == batch,
            "different observation batch"
        );
        data.check(d, &first, self.clock.utc())?;
        let window_us = start.elapsed().as_micros() as u64;
        ensure!(
            window_us <= BATCH_MS * 1000,
            "observation_deadline: {window_us} us"
        );
        // The additional direct IPv6 TLS flight has a separate deadline. A
        // failed or translated observation cannot create a dual-stack candidate.
        if let (Some(dest), Some(&ip)) =
            (a.observer_v6, d.members[self.slot as usize].sources.get(1))
        {
            let source = SocketAddr::new(ip, d.base_port);
            let observe = || -> Result<Receipt> {
                let nonce = id();
                let env = self.prepare(
                    "mapping",
                    &b64([0u8; 16]),
                    json!({"batch":batch,"index":COUNT,"nonce":nonce,"sourcePort":d.base_port}),
                )?;
                let mut t = Transport::new(&self.public, ip)?;
                let socket = Socket::new(Domain::IPV6, Type::STREAM, Some(Protocol::TCP))?;
                socket.set_only_v6(true)?;
                socket.set_reuse_address(true)?;
                socket.bind(&source.into())?;
                let timeout = Duration::from_millis(BATCH_MS);
                let until = Instant::now() + timeout;
                socket.connect_timeout(&dest.into(), timeout)?;
                let r: Receipt = decode(&t.sample(socket.into(), &json!(env), until)?)?;
                ensure!(r.nonce == nonce && r.observed == source && Instant::now() <= until);
                Ok(r)
            };
            if let Ok(r) = observe() {
                data.ipv6 = Some(source);
                data.ipv6_receipt = Some(r);
                data.check(d, &first, self.clock.utc())?;
            }
        }
        Ok(Sample { data, window_us })
    }
}
