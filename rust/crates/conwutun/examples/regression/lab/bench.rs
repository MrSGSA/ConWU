//! Encrypt and authenticate actual bytes. No real v1.6.3 binary is executed.
use super::*;
use conwutun::{
    engine::{Five, checksum},
    plan::{ContextId, Lane, Members},
    route::{Role, Routes},
};
use cpu_time::ProcessTime;
use rand::RngCore;
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use stats_alloc::Region;
use std::hint::black_box;

const NETWORK: &str = "f0cd50bc2010a32477c3a512956bc157";

/// Synthetic isolated record with the reference envelope's byte/allocation
/// costs. Never accepts network identities or loads production keys.
struct Base {
    tx: LessSafeKey,
    rx: LessSafeKey,
    send: u64,
    next: u64,
    bytes: Vec<u8>,
}
fn key(b: &[u8; 32]) -> LessSafeKey {
    LessSafeKey::new(UnboundKey::new(&AES_256_GCM, b).unwrap())
}
fn nonce(n: u64) -> Nonce {
    let mut b = [0; 12];
    b[4..].copy_from_slice(&n.to_be_bytes());
    Nonce::assume_unique_for_key(b)
}
impl Base {
    fn pair() -> [Self; 2] {
        let mut k = [[0; 32]; 2];
        for b in &mut k {
            rand::rngs::OsRng.fill_bytes(b);
        }
        std::array::from_fn(|i| Self {
            tx: key(&k[i]),
            rx: key(&k[1 - i]),
            send: 0,
            next: 0,
            bytes: Vec::with_capacity(2048),
        })
    }
    fn seal(&mut self, ip: &[u8], dst: &mut [u8]) -> Result<usize> {
        self.send = self.send.checked_add(1).context("sequence")?;
        let mut header = [0; 48];
        header[..4].copy_from_slice(b"LAB0");
        header[40..].copy_from_slice(&self.send.to_be_bytes());
        let mut body = Vec::with_capacity(ip.len() + 64);
        body.extend_from_slice(&header);
        body.extend_from_slice(ip);
        let tag = self
            .tx
            .seal_in_place_separate_tag(nonce(self.send), Aad::from(header), &mut body[48..])
            .map_err(|_| anyhow::anyhow!("baseline seal"))?;
        body.extend_from_slice(tag.as_ref());
        let wrapped = [b"LAB1".as_slice(), &hex::decode(NETWORK)?, &body].concat();
        dst[..2].copy_from_slice(&(wrapped.len() as u16).to_be_bytes());
        dst[2..2 + wrapped.len()].copy_from_slice(&wrapped);
        Ok(2 + wrapped.len())
    }
    fn feed(&mut self, mut input: &[u8], mut f: impl FnMut(&[u8]) -> Result<()>) -> Result<()> {
        while !input.is_empty() {
            if self.bytes.len() < 2 {
                let k = input.len().min(2 - self.bytes.len());
                self.bytes.extend_from_slice(&input[..k]);
                input = &input[k..];
                if self.bytes.len() < 2 {
                    break;
                }
            }
            let n = 2 + u16::from_be_bytes(self.bytes[..2].try_into()?) as usize;
            ensure!((106..=1366).contains(&n), "baseline length");
            let len = (n - self.bytes.len()).min(input.len());
            self.bytes.extend_from_slice(&input[..len]);
            input = &input[len..];
            if self.bytes.len() == n {
                let b = self.bytes[2..].to_vec();
                ensure!(&b[..4] == b"LAB1" && hex::encode(&b[4..20]) == NETWORK);
                let h = &b[20..68];
                let pn = be64(&h[40..]);
                ensure!(pn == self.next + 1);
                let mut body = b[68..].to_vec();
                let clear = self
                    .rx
                    .open_in_place(nonce(pn), Aad::from(h), &mut body)
                    .map_err(|_| anyhow::anyhow!("baseline authentication"))?;
                f(clear)?;
                self.next = pn;
                self.bytes.clear();
            }
        }
        Ok(())
    }
}
enum Codec {
    Base(Box<Base>),
    Ct(Box<Channel>),
}
pub struct Endpoint {
    codec: Codec,
    sequence: [u32; 5],
}
pub fn endpoints(v: Variant) -> Result<Vec<[Endpoint; 2]>> {
    let mut paths = vec![];
    let make = |codec| Endpoint {
        codec,
        sequence: [0; 5],
    };
    let Some(profile) = v.profile() else {
        return Ok(vec![Base::pair().map(|x| make(Codec::Base(Box::new(x))))]);
    };
    let m = Members::generate();
    let mut ctx = ContextId::fresh();
    let mut i = Routes::new(Role::I, ctx, &m.directory(ctx))?;
    let mut r = Routes::new(Role::R, ctx, &m.directory(ctx))?;
    for lane in 0..=usize::from(v.dual()) {
        if lane == 1 {
            ctx = ctx.next(Lane::L1)?;
        }
        let mut pair = Pair::at(profile, ctx, &m)?;
        let pid = pair.ready.pid();
        let txn = i.stage(&pair, 0, 1_000)?;
        r.stage(&pair, 0, 1_000)?;
        i.propose(1)?;
        let offset = if profile == Profile::TS { 2 } else { 1 };
        for (step, kind) in [Kind::Commit, Kind::Ack, Kind::Done]
            .into_iter()
            .enumerate()
        {
            let mut b = [0; 41];
            let n = txn.write(kind, &mut b)?;
            let seq = offset + (step / 2) as u32;
            pair.exchange(step % 2, Packet::system(kind, seq, &b[..n]), |body| {
                let target = if step == 1 { &mut i } else { &mut r };
                target.receive(pid, Packet::system(kind, seq, body), 2 + step as u64)?;
                Ok(())
            })?;
        }
        ensure!(i.path(ctx.lane) == Some(pair.ready) && r.path(ctx.lane) == Some(pair.ready));
        paths.push(pair.ends.map(|c| make(Codec::Ct(Box::new(c)))));
    }
    Ok(paths)
}
pub(super) fn packet(u: Unit, peer_time: u64, buf: &mut [u8; 1280]) -> &[u8] {
    let n = u.ip_len();
    let b = &mut buf[..n];
    b[0] = 0x45;
    b[2..4].copy_from_slice(&(n as u16).to_be_bytes());
    b[8] = 64;
    b[9] = 17;
    let a = if peer_time == 0 { 1 } else { 2 };
    b[12..20].copy_from_slice(&[10, 0, 0, a, 10, 0, 0, 3 - a]);
    let host = match u.class {
        Class::Interactive => 48299u16,
        Class::Video => 48298,
        Class::Audio => 48300,
        _ => unreachable!(),
    };
    let (s, d) = if a == 1 {
        (host, 23001u16)
    } else {
        (23001, host)
    };
    b[20..22].copy_from_slice(&s.to_be_bytes());
    b[22..24].copy_from_slice(&d.to_be_bytes());
    b[24..26].copy_from_slice(&((n - 20) as u16).to_be_bytes());
    let c = checksum(&b[..20]);
    b[10..12].copy_from_slice(&c.to_be_bytes());
    b[28] = u.class as u8;
    b[29..33].copy_from_slice(&u.index.to_be_bytes());
    b[33..35].copy_from_slice(&u.part.to_be_bytes());
    b[35..43].copy_from_slice(&u.born.to_be_bytes());
    b[43..51].copy_from_slice(&peer_time.to_be_bytes());
    b
}
pub(super) fn unpack(ip: &[u8]) -> Result<(Unit, u64)> {
    Five::parse(ip)?;
    ensure!(ip.len() >= 51);
    let class = match ip[28] {
        1 => Class::Interactive,
        2 => Class::Audio,
        3 => Class::Video,
        _ => anyhow::bail!("class"),
    };
    let u = Unit {
        class,
        index: be32(&ip[29..]),
        part: u16::from_be_bytes(ip[33..35].try_into()?),
        born: be64(&ip[35..]),
    };
    ensure!(ip.len() == u.ip_len());
    Ok((u, be64(&ip[43..])))
}
impl Endpoint {
    pub(super) fn from_channel(c: Channel) -> Self {
        Self {
            codec: Codec::Ct(Box::new(c)),
            sequence: [0; 5],
        }
    }
    pub fn seal(&mut self, u: Unit, peer_time: u64, out: &mut [u8]) -> Result<usize> {
        let mut raw = [0; 1280];
        let b = packet(u, peer_time, &mut raw);
        Five::parse(b)?;
        match &mut self.codec {
            Codec::Base(c) => c.seal(b, out),
            Codec::Ct(c) => {
                let seq = &mut self.sequence[u.class as usize];
                let n = c.seal(
                    Packet {
                        kind: Kind::Data,
                        class: u.class,
                        flow: u.class as u16,
                        seq: *seq,
                        tick: (u.born / 100) as u32,
                        body: b,
                    },
                    out,
                )?;
                *seq += 1;
                Ok(n)
            }
        }
    }
    pub fn feed(
        &mut self,
        bytes: &[u8],
        mut emit: impl FnMut(Unit, u64) -> Result<()>,
    ) -> Result<()> {
        match &mut self.codec {
            Codec::Base(c) => c.feed(bytes, |ip| {
                let (u, t) = unpack(ip)?;
                emit(u, t)
            }),
            Codec::Ct(c) => c.receive(bytes, |p| {
                let (u, t) = unpack(p.body)?;
                ensure!(p.kind == Kind::Data && p.class == u.class && p.flow == u.class as u16);
                emit(u, t)
            }),
        }
    }
    pub fn close(&mut self, out: &mut [u8]) -> Result<usize> {
        match &mut self.codec {
            Codec::Base(_) => Ok(0),
            Codec::Ct(c) => c.close(out),
        }
    }
    pub fn finish(&mut self) -> Result<()> {
        match &mut self.codec {
            Codec::Base(b) => {
                ensure!(b.bytes.is_empty());
                Ok(())
            }
            Codec::Ct(c) => c.finish(),
        }
    }
}

fn pass(
    v: Variant,
    pairs: &mut [[Endpoint; 2]],
    pool: &Pool,
    seconds: usize,
    seed: u64,
    t: Tuning,
) -> Result<(u64, u64)> {
    let mut source = Source::new(seconds, seed);
    let mut records = 0u64;
    let mut bytes = 0u64;
    let mut out = [0; BUFFER];
    let mut q = model::Queue::new(v, 1_000_000_000, t);
    let mut now = 0;
    while source.time() != u64::MAX || q.len() != 0 {
        let wake = q.next(now).min(source.time());
        now = now.max(wake);
        while source.time() <= now {
            source.emit(|u| assert!(q.push(u, now).is_ok()));
        }
        if q.next(now) > now {
            continue;
        }
        let u = q.pop(now);
        let [tx, rx] = &mut pairs[v.lane(u.class)];
        let n = tx.seal(black_box(u), 0, &mut out)?;
        let lease = pool.copy(u.class, &out[..n]).context("pool")?;
        bytes += n as u64;
        rx.feed(black_box(lease.as_ref()), |item, _| {
            ensure!(item.order_id() == u.order_id() && item.born == u.born);
            records += 1;
            Ok(())
        })?;
    }
    ensure!(pool.used() == 0);
    Ok((records, bytes))
}
pub fn cost(dir: &Path, t: Tuning) -> Result<()> {
    let mut table = Table::new(dir, "cost.csv")?;
    for rep in 0..3 {
        for j in 0..8 {
            let v = Variant::ALL[(j + rep * 3) % 8];
            let mut pairs = endpoints(v)?;
            let pool = Pool::default();
            pass(v, &mut pairs, &pool, 2, 16301, t)?;
            let seconds = 60;
            let window = Region::new(crate::HEAP);
            let clock = ProcessTime::now();
            let start = Instant::now();
            let (n, bytes) = pass(v, &mut pairs, &pool, seconds, 16301, t)?;
            let wall = start.elapsed();
            let cpu = clock.elapsed();
            let stats = window.change();
            ensure!(n > 250_000 && pool.used() == 0);
            table.write(&serde_json::json!({
                "variant":v.label(),"rep":rep,"virtual_s":seconds,"records":n,"bytes":bytes,
                "wall_us":wall.as_micros() as u64,"cpu_us":cpu.as_micros() as u64,
                "cpu_ns_per_record":cpu.as_nanos() as u64/n,
                "allocations":stats.allocations,"reallocations":stats.reallocations,
                "allocated_bytes":stats.bytes_allocated,"deallocated_bytes":stats.bytes_deallocated,
                "outstanding_leases":pool.used()
            }))?;
            eprintln!(
                "cost {} rep={rep}: {} ns/record",
                v.label(),
                cpu.as_nanos() / n as u128
            );
        }
    }
    Ok(())
}
