//! UDP has its own owner-pinned destinations, domain, flight and rate budget.
//! A reply never contains request payload. The first signed response is also
//! a return-routability cookie for the two alternate-source filtering checks.
use super::*;
use crate::coord::Client;
use p256::ecdsa::SigningKey;
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    net::UdpSocket,
    time::{Duration, Instant},
};

const PAD: usize = 1080;
pub(crate) const DOMAIN: &[u8] = b"ConWU-CT1-observation-udp-v1";
const CHECK: &[u8] = b"ConWU-CT1-change-source-v2";
const EMPTY: &str = "AAAAAAAAAAAAAAAAAAAAAA";

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq, Copy)]
pub enum FilteringKind {
    Eif,
    Adf,
    Apdf,
    #[default]
    Unknown,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Witness {
    cookie: String,
    source: SocketAddr,
    index: u8,
    ttl: u8,
    nonce: String,
    sig: String,
}
// These two ports are send-only. Using a future observation tuple for an
// unsolicited witness can create an UNREPLIED entry and force the next
// outbound SNAT to change its port even on an endpoint-independent gateway.
pub(super) fn alternates(list: &[SocketAddr; COUNT]) -> Result<[SocketAddr; 2]> {
    let p = list[0]
        .port()
        .checked_add(3)
        .context("UDP witness overflow")?;
    ensure!(media_port(p), "reserved UDP witness port");
    Ok([list[1], list[0]].map(|a| SocketAddr::new(a.ip(), p)))
}
fn origins(list: &[SocketAddr; COUNT]) -> Result<[SocketAddr; 3]> {
    let [other, same] = alternates(list)?;
    Ok([list[0], other, same])
}
impl Witness {
    fn data(&self) -> Result<Vec<u8>> {
        Ok(unsigned(&json!(self), "sig")?.0)
    }
    fn validate(&self, key: &str, first: &Receipt, sources: &[SocketAddr; 3]) -> Result<()> {
        ensure!(
            self.cookie == first.sig
                && sources.get(self.index as usize) == Some(&self.source)
                && self.ttl <= 8
                && (self.ttl == 0 || self.index == 0)
        );
        bytes::<16>(&self.nonce)?;
        verify(&vk(key)?, CHECK, &self.data()?, &self.sig)
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Flight {
    pub receipts: [Receipt; COUNT],
    checks: Vec<Witness>,
    threshold: Option<Witness>,
}

impl Flight {
    pub fn filtering(&self) -> FilteringKind {
        let got = |k| self.checks.iter().any(|w| w.index == k);
        if !got(0) {
            FilteringKind::Unknown
        } else if got(1) {
            FilteringKind::Eif
        } else if got(2) {
            FilteringKind::Adf
        } else {
            FilteringKind::Apdf
        }
    }
    pub fn hops(&self) -> Option<u8> {
        self.threshold.as_ref().map(|w| w.ttl)
    }
    pub fn mapping(&self) -> Mapping {
        classify(self.receipts.each_ref().map(|r| r.observed))
    }
    pub(crate) fn validate(&self, d: &Directory, e: &Envelope, ms: u64) -> Result<()> {
        d.live(ms)?;
        let a = d.nat.as_ref().context("unsigned UDP")?;
        let observers = a.udp_observers.context("UDP not authorized")?;
        let pk = vk(&a.service)?;
        let first = &self.receipts[0];
        bytes::<16>(&first.batch)?;
        ensure!(a.candidate_authority && !a.fixture && first.index == 0);
        let mut ids = BTreeSet::new();
        let mut nonces = BTreeSet::new();
        let mut prev = None;
        for r in &self.receipts {
            let index = usize::from(r.index);
            let t = dec(&r.seen_us)?;
            ensure!(
                index < COUNT
                    && ids.insert(index)
                    && nonces.insert(bytes::<16>(&r.nonce)?)
                    && r.destination == observers[index]
                    && r.batch == first.batch
                    && r.slot == e.slot
                    && r.network == d.network
                    && r.revision == d.revision
                    && r.instance == e.body["instance"]
                    && r.boot == e.boot
                    && r.generation == e.generation
                    && r.source_port == d.base_port
                    && unicast(r.observed.ip())
                    && media_port(r.observed.port())
                    && r.observed.is_ipv4()
                    && !observers.iter().any(|o| o.ip() == r.observed.ip())
                    && dec(&r.expires_ms)? > ms
                    && dec(&r.expires_ms)? <= ms + TTL_MS + 1000
                    && prev.is_none_or(|last| last < (t, index))
                    && t.saturating_sub(dec(&first.seen_us)?) <= BATCH_MS * 1000,
                "wrong UDP flight"
            );
            prev = Some((t, index));
            verify(&pk, DOMAIN, &r.data()?, &r.sig)?;
        }
        ensure!(self.checks.len() <= 3);
        let sources = origins(&observers)?;
        let mut observed = BTreeSet::new();
        for w in &self.checks {
            w.validate(&a.service, first, &sources)?;
            ensure!(w.ttl == 0 && observed.insert(w.index) && w.nonce == self.checks[0].nonce);
        }
        if let Some(w) = &self.threshold {
            w.validate(&a.service, first, &sources)?;
            ensure!((1..=8).contains(&w.ttl));
        }
        Ok(())
    }
    pub(crate) fn report(&self) -> Value {
        let m = self.mapping();
        json!({"mapping":m.family(),"filtering":self.filtering(),
            "samples":self.receipts.len(),"arrival_ttl":self.hops(),
            "window_us":dec(&self.receipts[5].seen_us).unwrap_or_default().saturating_sub(dec(&self.receipts[0].seen_us).unwrap_or_default())})
    }
}

struct Ticket {
    receipt: Receipt,
    used: u16,
}

#[derive(Default)]
pub(crate) struct Reflector {
    budget: probe::Budget,
    tickets: [Option<Ticket>; 2],
    period: u64,
    rate: u16,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Challenge {
    instance: String,
    cookie: String,
    nonce: String,
    ttl: u8,
}

impl Reflector {
    pub(crate) fn receive(
        &mut self,
        obs: probe::Observed<'_>,
        input: &[u8],
        secret: &SigningKey,
    ) -> Result<Vec<(usize, Vec<u8>)>> {
        let now = obs.now;
        // Bound work before any JSON decoding or signature operation.
        if now.saturating_sub(self.period) >= 1000 {
            self.period = now;
            self.rate = 0;
        }
        ensure!(self.rate < 64 && input.len() == PAD);
        self.rate += 1;
        let a = obs.dir.nat.as_ref().context("missing NAT")?;
        let list = a.udp_observers.context("unsigned UDP observer")?;
        let dest = list
            .iter()
            .position(|s| *s == obs.dest)
            .context("not local")?;
        ensure!(
            obs.peer.is_ipv4()
                && unicast(obs.peer.ip())
                && media_port(obs.peer.port())
                && !list.iter().any(|s| s.ip() == obs.peer.ip())
        );
        let data = parse(input)?;
        let replies = if data["op"] == "udp-check" {
            obs.dir.live(now)?;
            let env: Envelope = decode(&data)?;
            env.check(obs.dir, obs.instance)?;
            let c: Challenge = decode(&env.body)?;
            bytes::<16>(&c.nonce)?;
            ensure!(
                dest == 0
                    && c.instance == obs.instance
                    && c.ttl <= 8
                    && env.attempt == EMPTY
                    && dec(&env.issued_ms)?.abs_diff(now) <= 5000
            );
            let t = self.tickets[env.slot as usize]
                .as_mut()
                .context("no active UDP return")?;
            let r = &t.receipt;
            let mask = 1u16 << c.ttl;
            ensure!(
                r.sig == c.cookie
                    && r.observed == obs.peer
                    && r.boot == env.boot
                    && r.generation == env.generation
                    && r.instance == obs.instance
                    && dec(&r.expires_ms)? > now
                    && t.used & mask == 0
            );
            t.used |= mask;
            let mut replies = Vec::new();
            let sources = origins(&list)?;
            for index in 0..if c.ttl == 0 { 3 } else { 1 } {
                let mut w = Witness {
                    cookie: c.cookie.clone(),
                    source: sources[index as usize],
                    index,
                    ttl: c.ttl,
                    nonce: c.nonce.clone(),
                    sig: String::new(),
                };
                w.sig = sign(secret, CHECK, &w.data()?);
                replies.push(([0, COUNT, COUNT + 1][index as usize], canon(&w)?));
            }
            replies
        } else {
            let r: Receipt = decode(&self.budget.udp(obs, data, secret)?)?;
            let reply = canon(&r)?;
            if dest == 0 {
                let slot = r.slot as usize;
                self.tickets[slot] = Some(Ticket {
                    receipt: r,
                    used: 0,
                });
            }
            vec![(dest, reply)]
        };
        ensure!(replies.iter().map(|(_, buf)| buf.len()).sum::<usize>() <= input.len());
        Ok(replies)
    }
}

pub(crate) fn bind(list: Option<[SocketAddr; COUNT]>) -> Result<Vec<UdpSocket>> {
    let mut sockets = Vec::new();
    let Some(list) = list else { return Ok(sockets) };
    for address in list.into_iter().chain(alternates(&list)?) {
        let socket = UdpSocket::bind(address)?;
        socket.set_nonblocking(true)?;
        sockets.push(socket);
    }
    Ok(sockets)
}

fn frame(env: &Envelope) -> Result<Vec<u8>> {
    let mut buf = canon(env)?;
    ensure!(buf.len() <= PAD);
    buf.resize(PAD, b' ');
    Ok(buf)
}
fn receive(s: &UdpSocket, end: Instant) -> Result<Option<(SocketAddr, Value)>> {
    let mut buf = [0u8; PAD + 1];
    while !conwutun_platform::interrupted() {
        let now = Instant::now();
        if end <= now {
            return Ok(None);
        }
        s.set_read_timeout(Some((end - now).min(Duration::from_millis(15))))?;
        match s.recv_from(&mut buf) {
            Ok((n, from)) if n <= PAD => {
                if let Ok(v) = parse(&buf[..n]) {
                    return Ok(Some((from, v)));
                }
            }
            Ok(_) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::Interrupted
                        | std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::ConnectionRefused
                ) => {}
            Err(e) => return Err(e.into()),
        }
    }
    anyhow::bail!("interrupted")
}

struct Survey<'a> {
    client: &'a Client,
    targets: [SocketAddr; COUNT],
    socket: UdpSocket,
    timeout: Duration,
}

impl Survey<'_> {
    fn check(&self, first: &Receipt, ttl: u8, deadline: Instant) -> Result<Vec<Witness>> {
        let nonce = id();
        let env = self.client.prepare(
            "udp-check",
            EMPTY,
            json!({"cookie":first.sig,"nonce":nonce,"ttl":ttl}),
        )?;
        let packet = frame(&env)?;
        let initial = self.socket.ttl()?;
        if ttl != 0 {
            self.socket.set_ttl(u32::from(ttl))?;
        }
        let sent = self.socket.send_to(&packet, self.targets[0]);
        if ttl != 0 {
            self.socket.set_ttl(initial)?;
        }
        ensure!(sent? == packet.len());
        let end = deadline.min(Instant::now() + self.timeout);
        let sources = origins(&self.targets)?;
        let mut got = Vec::<Witness>::new();
        while let Some((from, v)) = receive(&self.socket, end)? {
            let Ok(w) = decode::<Witness>(&v) else {
                continue;
            };
            if w.source != from
                || w.nonce != nonce
                || w.ttl != ttl
                || got.iter().any(|s| s.index == w.index)
                || w.validate(&self.client.public.service, first, &sources)
                    .is_err()
            {
                continue;
            }
            got.push(w);
            if ttl != 0 || got.len() == 3 {
                break;
            }
        }
        Ok(got)
    }
    fn threshold(&self, first: &Receipt) -> Result<Option<Witness>> {
        // This is an upper bound for the last translation, not an assertion
        // about arbitrary middleboxes. Silence at TTL 8 yields no estimate.
        let stop = Instant::now() + Duration::from_millis(650);
        let Some(mut best) = self.check(first, 8, stop)?.pop() else {
            return Ok(None);
        };
        let mut lo = 1;
        while lo < best.ttl && Instant::now() < stop {
            let mid = (lo + best.ttl) / 2;
            if let Some(w) = self.check(first, mid, stop)?.pop() {
                best = w;
            } else {
                lo = mid + 1;
            }
        }
        Ok((lo == best.ttl).then_some(best))
    }
    fn run(
        self,
        pace: &probe::ProbePace,
        launch: std::sync::mpsc::Receiver<Instant>,
    ) -> Result<(Flight, UdpSocket)> {
        let c = self.client;
        let d = &c.public.directory;
        let batch = id();
        let mut requests = Vec::new();
        for i in 0..COUNT {
            let nonce = id();
            let env = c.prepare(
                "udp-map",
                EMPTY,
                json!({"batch":batch,"nonce":nonce,"index":i,"sourcePort":d.base_port}),
            )?;
            requests.push((nonce, frame(&env)?, env));
        }
        // If TCP failed before dispatch, the sender is dropped and UDP proceeds
        // independently. Otherwise visit the first observer in the long gap,
        // then leave room for the second TCP burst before the other five.
        let tcp = launch.recv().ok();
        let first_at = tcp.map_or_else(Instant::now, |t| t + Duration::from_millis(52));
        let start = pace.wait(first_at, first_at + Duration::from_millis(BATCH_MS))?;
        let end = start + Duration::from_millis(BATCH_MS);
        self.socket.send_to(&requests[0].1, self.targets[0])?;
        let first = loop {
            let (from, v) = receive(&self.socket, end)?.context("missing UDP return")?;
            if from != self.targets[0] {
                continue;
            }
            let Ok(r) = decode::<Receipt>(&v) else {
                continue;
            };
            if r.index == 0
                && r.batch == batch
                && r.nonce == requests[0].0
                && verify(&vk(&c.public.service)?, DOMAIN, &r.data()?, &r.sig).is_ok()
            {
                break r;
            }
        };
        let checks = self.check(&first, 0, end)?;
        let mut receipts = vec![first];
        let mut next = tcp.map_or(start, |t| t + Duration::from_millis(186));
        for (k, (_, pkt, _)) in requests.iter().enumerate().skip(1) {
            pace.wait(next, end)?;
            self.socket.send_to(pkt, self.targets[k])?;
            next = Instant::now() + Duration::from_millis(17);
        }
        while receipts.len() < COUNT {
            let (from, v) = receive(&self.socket, end)?.context("incomplete UDP flight")?;
            let Ok(r) = decode::<Receipt>(&v) else {
                continue;
            };
            let k = r.index as usize;
            if self.targets.get(k) == Some(&from)
                && r.batch == batch
                && r.nonce == requests[k].0
                && !receipts.iter().any(|x| x.index == r.index)
            {
                receipts.push(r);
            }
        }
        ensure!(Instant::now() <= end);
        receipts.sort_by_key(|r| (r.seen_us.parse::<u64>().unwrap_or_default(), r.index));
        let mut flight = Flight {
            receipts: receipts
                .try_into()
                .map_err(|_| anyhow::anyhow!("UDP count"))?,
            checks,
            threshold: None,
        };
        flight.validate(d, &requests[0].2, c.clock.utc())?;
        // A TTL measurement is optional. Failure must not turn a good UDP
        // observation into a claimed filtering or hop-count result.
        flight.threshold = self.threshold(&flight.receipts[0]).unwrap_or(None);
        self.socket.set_read_timeout(None)?;
        self.socket.set_nonblocking(true)?;
        Ok((flight, self.socket))
    }
}
impl Client {
    pub(super) fn udp_sample(
        &self,
        targets: [SocketAddr; COUNT],
        pace: &probe::ProbePace,
        launch: std::sync::mpsc::Receiver<Instant>,
    ) -> Result<(Flight, UdpSocket)> {
        ensure!(
            self.capabilities["udpObservers"] == json!(targets),
            "UDP observers differ"
        );
        let source = SocketAddr::new(self.source, self.public.directory.base_port);
        let socket = UdpSocket::bind(source)?;
        let timeout = Duration::from_micros((self.clock.rtt_us * 2 + 8000).clamp(25_000, 90_000));
        Survey {
            client: self,
            targets,
            socket,
            timeout,
        }
        .run(pace, launch)
    }
}

#[cfg(test)]
mod tests;
