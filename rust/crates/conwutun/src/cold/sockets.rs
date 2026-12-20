//! OS TCP exercise for a *simulated* NAT. There is no target argument.
//! Every connect destination is the address of a live listener owned here.
//! Only the winner enters CT authentication. Misses model silent NAT state.
use super::*;
use crate::{
    Digest,
    channel::{BUFFER, PeerKeys, network},
    coord::{
        Kit, Server,
        execute::{Grant, Settings},
        plan::Intent,
    },
    live::{Endpoint, Link},
    plan::Policy,
    wire::{Class, Kind, Packet},
};
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    io::{ErrorKind, Read},
    net::{IpAddr, SocketAddr, TcpListener, TcpStream},
    thread,
    time::{Duration, Instant},
};

type Streams = [TcpStream; 2];
type Signers = [(Grant, PeerKeys); 2];
fn dual<T: Send>(
    left: impl FnOnce() -> Result<T>,
    right: impl FnOnce() -> Result<T> + Send,
) -> Result<[T; 2]> {
    thread::scope(|s| {
        let peer = s.spawn(right);
        let l = left();
        let r = peer
            .join()
            .map_err(|_| anyhow::anyhow!("other member stopped"))?;
        Ok([l?, r?])
    })
}

fn owned(ip: IpAddr) -> Result<TcpListener> {
    ensure!(ip.is_loopback());
    Ok(TcpListener::bind((ip, 0))?)
}
fn source(addr: SocketAddr) -> Result<Socket> {
    ensure!(addr.ip().is_loopback());
    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    socket.set_reuse_address(true)?;
    socket.bind(&addr.into())?;
    Ok(socket)
}

fn pair(anchor: &Socket, to: &TcpListener) -> Result<Streams> {
    let target = to.local_addr()?;
    let local = anchor.local_addr()?.as_socket().context("source")?;
    ensure!(target.ip().is_loopback() && target.ip() == local.ip() && target != local);
    let conn = source(local)?;
    conn.connect_timeout(&target.into(), Duration::from_millis(150))?;
    let outgoing = TcpStream::from(conn);
    let (incoming, peer) = to.accept()?;
    ensure!(outgoing.local_addr()? == peer && peer == local && incoming.local_addr()? == target);
    for s in [&outgoing, &incoming] {
        s.set_nonblocking(false)?;
        s.set_nodelay(true)?;
        s.set_read_timeout(Some(Duration::from_secs(1)))?;
        s.set_write_timeout(Some(Duration::from_secs(1)))?;
    }
    Ok([outgoing, incoming])
}

fn bind_signal(ip: IpAddr, injected: bool) -> Result<Signals> {
    let mut obs = Signals::default();
    if injected {
        let busy = owned(ip)?;
        for _ in 0..4 {
            match TcpListener::bind(busy.local_addr()?) {
                Err(e) if e.kind() == ErrorKind::AddrInUse => obs.addr_in_use += 1,
                _ => anyhow::bail!("expected fixture address conflict"),
            }
        }
    }
    Ok(obs)
}
struct Gate {
    anchor: Socket,
    openings: Vec<TcpListener>,
    peak: usize,
    minimum_gap_us: u64,
}
fn until(at: Instant, end: Instant) -> Result<()> {
    loop {
        let now = Instant::now();
        ensure!(
            !conwutun_platform::interrupted() && now < end,
            "cancelled or out of budget"
        );
        if now >= at {
            return Ok(());
        }
        thread::sleep((at - now).min(Duration::from_millis(5)));
    }
}
impl Gate {
    fn fire(&mut self, phase: &Batch, quota: Slots, end: Instant) -> Result<Option<Streams>> {
        let started = Instant::now();
        let ip = self
            .anchor
            .local_addr()?
            .as_socket()
            .context("anchor")?
            .ip();
        let mut held = VecDeque::new();
        let mut open = 0;
        let mut last = [None::<Instant>; 2];
        let step = Duration::from_millis(quota.interval_ms.into());
        let limit = usize::from(quota.pending.context("pending")?);
        let mut chosen = None;
        for &cmd in &phase.commands {
            let lane = usize::from(!matches!(cmd, Command::Open(_)));
            let mut t = started + Duration::from_millis(cmd.at().into());
            if let Some(prev) = last[lane] {
                t = t.max(prev + step);
            }
            if lane == 1 && held.len() == limit {
                let (expires, _, _) = held.front().unwrap();
                t = t.max(*expires);
            }
            until(t, end)?;
            let now = Instant::now();
            while held.front().is_some_and(|&(expiry, _, _)| now >= expiry) {
                held.pop_front();
            }
            if let Some(prev) = last[lane] {
                self.minimum_gap_us = self.minimum_gap_us.min((now - prev).as_micros() as u64);
            }
            last[lane] = Some(now);
            match cmd {
                Command::Open(_) => {
                    if open == self.openings.len() {
                        self.openings.push(owned(ip)?);
                    }
                    open += 1;
                }
                Command::Submit(_, Some(i)) => {
                    ensure!(i < open);
                    chosen = Some(pair(&self.anchor, &self.openings[i])?);
                }
                Command::Submit(_, None) => {
                    // Kernel TCP to a private gate: no response is offered to
                    // CT. Hold the pair for the same lifetime as a pending SYN.
                    let sink = owned(ip)?;
                    let q = pair(&self.anchor, &sink)?;
                    held.push_back((now + Duration::from_millis(CONNECT.into()), sink, q));
                    ensure!(held.len() <= limit);
                    self.peak = self.peak.max(held.len());
                }
                Command::Hit(_, i) => {
                    ensure!(i < open && phase.hit_ms.is_some());
                    chosen = Some(pair(&self.anchor, &self.openings[i])?);
                }
            }
        }
        until(
            started + Duration::from_millis(phase.duration_ms.into()),
            end,
        )?;
        Ok(chosen)
    }
}

fn lease(
    hosts: &mut [Endpoint; 2],
    shape: Shape,
    tag: &str,
    pressure: Pressure,
) -> Result<Signers> {
    let sign = |host: &mut Endpoint| {
        let mut intent = Intent::open(tag);
        intent.intent = "recover".into();
        let key = PeerKeys::generate(host.initiator)?;
        let mut s = Settings::new(intent, Policy::only(Profile::TF), key.pins());
        s.simultaneous = true;
        s.mapping = if shape == Shape::V6Wall {
            "unknown"
        } else if !host.initiator && shape.asymmetric() {
            "dependent"
        } else {
            "likely_eim"
        }
        .into();
        s.pressure = if host.initiator && pressure == Pressure::Busy {
            "busy"
        } else {
            "normal"
        }
        .into();
        s.proof = Some(hash(&[
            b"CT1-local-virtual-NAT",
            tag.as_bytes(),
            &[host.control.slot],
            s.mapping.as_bytes(),
        ]));
        let g = host.control.arm(&s)?;
        host.control.await_start(&g)?;
        Ok((g, key))
    };
    let [a, b] = hosts;
    let signers = dual(|| sign(a), || sign(b))?;
    let g = &signers[0].0;
    let tier = if shape.asymmetric() {
        "tcp-1d-model"
    } else {
        "direct"
    };
    ensure!(
        g.hash() == signers[1].0.hash()
            && g.plan()["tag"] == tag
            && g.plan()["tier"] == tier
            && g.plan()["limits"] == limits(tier)
            && g.plan()["budget"] == serde_json::to_value(shape.quota(pressure)?)?
            && g.plan()["candidates"][0]["method"] == "sim_open",
        "bad arm"
    );
    Ok(signers)
}

fn data(ip: u8) -> [u8; 44] {
    let mut bytes = [0u8; 44];
    bytes[..10].copy_from_slice(&[0x45, 0, 0, 44, 0, 0, 0x40, 0, 64, 17]);
    bytes[12..20].copy_from_slice(&[10, 18, 0, ip, 10, 18, 0, 3 - ip]);
    let sum = bytes[..20]
        .chunks_exact(2)
        .map(|p| u16::from_be_bytes([p[0], p[1]]) as u32)
        .sum::<u32>();
    bytes[10..12].copy_from_slice(&(!((sum >> 16) + (sum & 65535)) as u16).to_be_bytes());
    bytes[20..26].copy_from_slice(&[0x88, 0x91, 0x88, 0x92, 0, 24]);
    bytes[28..].copy_from_slice(&crate::random_id());
    bytes
}
fn forward(l: &mut Link, r: &mut Link, ip: u8) -> Result<()> {
    let b = data(ip);
    let mut buf = [0; BUFFER];
    let n = l.channel.seal(
        Packet {
            kind: Kind::Data,
            class: Class::Interactive,
            flow: 1,
            seq: 1,
            tick: 0,
            body: &b,
        },
        &mut buf,
    )?;
    l.io.write_all(&buf[..n])?;
    ensure!(
        network::recv(&mut r.io, &mut r.channel, Kind::Data, 1)? == b,
        "first IP mismatch"
    );
    Ok(())
}
fn adopt(
    hosts: &mut [Endpoint; 2],
    proofs: Signers,
    streams: Streams,
    parent: Digest,
    cold: usize,
    begin: Instant,
) -> Result<Value> {
    let connect =
        |e: &mut Endpoint, (grant, k): (Grant, PeerKeys), mut io: TcpStream| -> Result<Link> {
            let (_, channel, pid) = e.prove(&grant, k, &mut io, &parent)?;
            let mut link = Link {
                grant,
                io,
                channel,
                pid,
                initiator: e.initiator,
                udp: None,
            };
            link.commit()?;
            e.confirm(&link)?;
            Ok(link)
        };
    let [a, b] = hosts;
    let [x, y] = proofs;
    let [l, r] = streams;
    let [mut left, mut right] = dual(|| connect(a, x, l), || connect(b, y, r))?;
    ensure!(left.pid == right.pid);
    let authenticated = begin.elapsed().as_micros() as u64;
    let (live, returning) = if cold == 0 {
        (&mut right, &mut left)
    } else {
        (&mut left, &mut right)
    };
    forward(live, returning, 2 - cold as u8)?;
    let first_us = begin.elapsed().as_micros() as u64;
    forward(returning, live, 1 + cold as u8)?;
    let roundtrip_us = begin.elapsed().as_micros() as u64;
    // Initiating half closes first, so TIME_WAIT belongs to the client.
    left.io.shutdown(std::net::Shutdown::Write)?;
    ensure!(right.io.read(&mut [0])? == 0);
    right.io.shutdown(std::net::Shutdown::Write)?;
    ensure!(left.io.read(&mut [0])? == 0);
    Ok(
        json!({"pid":hex::encode(left.pid),"hash":hex::encode(left.grant.hash()),"first_ip":true,"reverse_ip":true,"committed_us":authenticated,"first_us":first_us,"roundtrip_us":roundtrip_us}),
    )
}

// The lab firewall models exact endpoint filtering. Actual OS connections
// are made only to owned listeners. A unilateral outbound proof never suffices.
#[derive(Default)]
struct Wall([Option<(SocketAddr, SocketAddr)>; 2]);
impl Wall {
    fn register(&mut self, i: usize, src: SocketAddr, dst: SocketAddr) {
        self.0[i] = Some((src, dst))
    }
    fn allowed(&self) -> bool {
        matches!(self.0,[Some((a,b)),Some((c,d))] if a==d && b==c && a!=b)
    }
}

fn trial(shape: Shape, cold: usize) -> Result<Value> {
    let ip: IpAddr = if shape == Shape::V6Wall {
        "::1"
    } else {
        "127.0.0.1"
    }
    .parse()?;
    let service = owned(ip)?;
    let anchor = source(SocketAddr::new(ip, 0))?;
    let port = anchor.local_addr()?.as_socket().unwrap().port();
    let kit = Kit::issue(
        &format!(
            "https://ct1.invalid:{}/private/cold/",
            service.local_addr()?.port()
        ),
        ip,
        [vec![ip], vec![ip]],
        port,
        true,
    )?;
    let _coordinator = Server::on(&kit.service, service)?;
    let open = |i: usize| Endpoint::open(&kit.members[i], ip, ip, 1 + u64::from(i == cold));
    let survivor = open(1 - cold)?;
    // New client/clock/boot for the returning member. No old session is supplied.
    let begin = Instant::now();
    let deadline = begin + Duration::from_millis(TOTAL.into());
    let new = open(cold)?;
    let mut hosts = if cold == 0 {
        [new, survivor]
    } else {
        [survivor, new]
    };
    let pressure = bind_signal(ip, shape == Shape::Pressure)?;
    let mut feedback = Feedback::default();
    feedback.observe(0, pressure);
    let tier = feedback.at(begin.elapsed().as_micros() as u64);
    let slots = shape.quota(tier)?;
    let mut record = Parent::new(163000 + cold as u64, slots, Outcome::Guided);
    let mut gate = Gate {
        anchor,
        openings: Vec::new(),
        peak: 0,
        minimum_gap_us: u64::MAX,
    };
    let mut prior = [0u8; 32];
    let mut phases = Vec::new();
    let link = loop {
        let tag = format!(
            "ct1/{shape:?}/{cold}/{}/{}",
            record.index,
            hex::encode(prior)
        );
        let signers = lease(&mut hosts, shape, &tag, tier)?;
        let g = &signers[0].0;
        let left = g
            .end()
            .saturating_sub(hosts[0].control.clock.now())
            .saturating_sub(u64::from(RESERVE) * 1000);
        let end = (Instant::now() + Duration::from_micros(left))
            .min(deadline - Duration::from_millis(RESERVE.into()));
        let mut phase = json!({"hash":hex::encode(g.hash()),"previous":hex::encode(prior),
            "start_us":g.start(),"end_us":g.end(),"same_approval":true});
        let streams = if shape.asymmetric() {
            let left = end.saturating_duration_since(Instant::now()).as_millis() as u32;
            let batch = record.batch(left.min(PHASE))?;
            let pair = gate.fire(&batch, slots, end)?;
            phase["batch"] = serde_json::to_value(&batch)?;
            pair
        } else {
            // Model a state wall by admitting only the peer that reciprocated
            // an outbound open. Both real sockets target owned loopback gates.
            let other = source(SocketAddr::new(ip, 0))?;
            let left = owned(ip)?;
            let right = owned(ip)?;
            let mut wall = Wall::default();
            let reverse = pair(&other, &left)?;
            let addr_b = reverse[0].local_addr()?;
            let addr_a = gate.anchor.local_addr()?.as_socket().context("source")?;
            wall.register(1, addr_b, addr_a);
            ensure!(!wall.allowed(), "one-sided admission");
            let selected = pair(&gate.anchor, &right)?;
            wall.register(0, selected[0].local_addr()?, addr_b);
            ensure!(wall.allowed(), "no reciprocal pinhole");
            phase["blocked_before_reciprocal"] = true.into();
            phase["outbound_proofs"] = json!([
                reverse[0].peer_addr()? == left.local_addr()?,
                selected[0].peer_addr()? == right.local_addr()?
            ]);
            Some(selected)
        };
        ensure!(Instant::now() < end, "crossed signed subround");
        phases.push(phase);
        if let Some(winner) = streams {
            break adopt(&mut hosts, signers, winner, prior, cold, begin)?;
        }
        prior = g.hash();
        let failed = hosts[0].control.report(g, None, "no_overlap")?;
        ensure!(failed["state"] == "CANCELLED");
        hosts[1].abort(&signers[1].0);
        ensure!(record.index < SUBS, "no overlap");
    };
    let elapsed = begin.elapsed().as_micros() as u64;
    let peak = gate.peak;
    let gap = shape.asymmetric().then_some(gate.minimum_gap_us);
    ensure!(
        elapsed < u64::from(TOTAL) * 1000
            && gap.is_none_or(|v| v >= u64::from(slots.interval_ms) * 1000)
    );
    let held = gate.openings.len();
    let listeners = gate
        .openings
        .iter()
        .map(|l| l.local_addr())
        .collect::<std::io::Result<Vec<_>>>()?;
    drop(gate);
    for addr in listeners {
        drop(TcpListener::bind(addr)?);
    }
    Ok(
        json!({"shape":shape,"cold":cold,"slots":slots,"bind_conflicts":pressure.addr_in_use,
        "elapsed_us":elapsed,"phases":phases,"commit":link,"source_pinned":true,"peak":peak,
        "minimum_gap_us":gap,"released_openers":held}),
    )
}

pub(super) fn panel() -> Result<Value> {
    // Networking stays inside the disposable loopback namespace. The model
    // remains available without any privilege on other platforms.
    ensure!(
        cfg!(target_os = "linux"),
        "kernel panel uses an anonymous Linux loopback namespace"
    );
    let s = std::fs::read_to_string("/proc/self/net/dev")?;
    ensure!(
        s.lines()
            .filter_map(|s| s.split_once(':').map(|v| v.0.trim()))
            .collect::<Vec<_>>()
            == ["lo"],
        "use tools/cold_lab.py"
    );
    let mut samples = vec![];
    for shape in SHAPES {
        for cold in 0..=1 {
            let row = trial(shape, cold)?;
            eprintln!(
                "{shape:?} cold={cold} first+return={} us",
                row["elapsed_us"]
            );
            samples.push(row)
        }
    }
    Ok(json!({"kind":"guided-NAT-with-OS-loopback","samples":samples}))
}
