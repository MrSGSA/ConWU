use super::*;
#[cfg(target_os = "linux")]
mod tcp;
mod writers;
use bench::Endpoint;
use conwutun::Id;
use ring::hmac::{self, Key};
use std::collections::VecDeque;

struct Overlay {
    tx: Key,
    rx: Key,
}
impl Overlay {
    fn encode(&self, u: Unit, t: u64, out: &mut [u8]) -> usize {
        // Keep the inner IPv4 UDP packet length identical, including on the virtual IP.
        let mut ip = [0; 1280];
        let b = &bench::packet(u, t, &mut ip)[28..];
        let n = b.len() - 32;
        out[..n].copy_from_slice(&b[..n]);
        out[n..n + 32].copy_from_slice(hmac::sign(&self.tx, &b[..n]).as_ref());
        b.len()
    }
    fn parse(&self, p: &[u8]) -> Result<(Unit, u64)> {
        ensure!((55..=1252).contains(&p.len()));
        let n = p.len() - 32;
        hmac::verify(&self.rx, &p[..n], &p[n..]).map_err(|_| anyhow::anyhow!("application tag"))?;
        let class = match p[0] {
            1 => Class::Interactive,
            2 => Class::Audio,
            3 => Class::Video,
            _ => bail!("class"),
        };
        let u = Unit {
            class,
            index: be32(&p[1..]),
            part: u16::from_be_bytes(p[5..7].try_into()?),
            born: be64(&p[7..]),
        };
        ensure!(u.ip_len() == p.len() + 28);
        Ok((u, be64(&p[15..])))
    }
}

pub(super) type Datagram = Box<dyn conwutun::carrier::DatagramCarrier>;
pub(super) fn standard(s: UdpSocket) -> Result<Datagram> {
    Ok(Box::new(conwutun::carrier::StandardUdp::connected(s)?))
}
pub(super) fn isolated(client: bool, v: Variant) -> Result<Datagram> {
    #[cfg(target_os = "linux")]
    {
        ensure!(v.datagram());
        Ok(Box::new(conwutun_platform::FixtureLink::open(
            client,
            v == Variant::DS,
        )?))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (client, v);
        bail!("isolated veth requires Linux")
    }
}
enum Carrier {
    Stream(TcpStream, Arc<Mutex<Endpoint>>),
    Lab(Datagram, Arc<Mutex<Channel>>, Id),
    App(Datagram, Arc<Overlay>),
}
impl Carrier {
    fn counts(&self, rx: bool) -> Result<Option<ledger::LinkStats>> {
        if let Carrier::Lab(s, _, _) = self {
            return Ok(s.counters(rx)?.map(|m| ledger::LinkStats {
                frames: m.frames,
                bytes: m.bytes,
                drops: m.drops,
            }));
        }
        Ok(None)
    }
}
pub(super) struct Path {
    c: Carrier,
    seq: [u32; 5],
}
impl Path {
    pub fn tcp(s: TcpStream, c: Channel) -> Self {
        Self {
            c: Carrier::Stream(s, Arc::new(Mutex::new(Endpoint::from_channel(c)))),
            seq: [0; 5],
        }
    }
    pub fn dgram(s: Datagram, c: Channel, id: Id) -> Self {
        Self {
            c: Carrier::Lab(s, Arc::new(Mutex::new(c)), id),
            seq: [0; 5],
        }
    }
    // Keep the application port owned until both ledgers are exchanged.
    // An inner TCP backlog can deliver packets after the score window. If the
    // receiver unbinds early Linux reflects ICMP port-unreachable and aborts
    // the sender's still-valid echo reader. Never admit late data for scoring.
    pub(super) fn retain_application(&self) -> Result<Option<Datagram>> {
        match &self.c {
            Carrier::App(s, _) => Ok(Some(s.reader()?)),
            _ => Ok(None),
        }
    }
    pub fn overlay(s: Datagram, ctrl: &Session, client: bool) -> Self {
        let p = Overlay {
            tx: ctrl.payload_key(client as u8),
            rx: ctrl.payload_key((!client) as u8),
        };
        Self {
            c: Carrier::App(s, Arc::new(p)),
            seq: [0; 5],
        }
    }

    /// Only this time-bounded proof exercises the actual UDP path. The
    /// reliable enrollment stream alone must never count as D connectivity.
    pub(super) fn probe(&mut self, client: bool, round: u32) -> Result<bool> {
        let Carrier::Lab(s, c, id) = &mut self.c else {
            bail!("D only")
        };
        let mut ch = c.lock().unwrap();
        let mut buf = [0; BUFFER];
        let expected = if client { Kind::Echo } else { Kind::Challenge };
        if client {
            let n = ch.seal(Packet::system(Kind::Challenge, round, id), &mut buf)?;
            ensure!(s.send(&buf[..n])? == n);
        }
        let deadline = Instant::now() + Duration::from_millis(800);
        while Instant::now() < deadline {
            ensure!(!conwutun_platform::interrupted(), "interrupted");
            let n = match s.recv(&mut buf) {
                Ok(n) => n,
                Err(e)
                    if matches!(
                        e.kind(),
                        ErrorKind::TimedOut | ErrorKind::WouldBlock | ErrorKind::Interrupted
                    ) =>
                {
                    continue;
                }
                Err(e) => return Err(e.into()),
            };
            if ch
                .receive(&buf[..n], |p| {
                    ensure!(p == Packet::system(expected, round, id));
                    Ok(())
                })
                .is_ok()
            {
                if !client {
                    let n = ch.seal(Packet::system(Kind::Echo, round, id), &mut buf)?;
                    ensure!(s.send(&buf[..n])? == n);
                }
                return Ok(true);
            }
        }
        Ok(false)
    }
    fn reader(&self) -> Result<Reader> {
        let other = match &self.c {
            Carrier::Stream(s, c) => Carrier::Stream(s.try_clone()?, c.clone()),
            Carrier::Lab(s, c, id) => Carrier::Lab(s.reader()?, c.clone(), *id),
            Carrier::App(s, c) => Carrier::App(s.reader()?, c.clone()),
        };
        Ok(Reader {
            c: other,
            gate: Gate::default(),
            rejected: 0,
        })
    }
    fn close(&mut self) -> Result<()> {
        if let Carrier::Stream(s, c) = &mut self.c {
            let mut buf = [0; BUFFER];
            let n = c.lock().unwrap().close(&mut buf)?;
            s.write_all(&buf[..n])?;
            s.shutdown(Shutdown::Write)?;
        }
        Ok(())
    }
    fn write(&mut self, b: &[u8]) -> Result<()> {
        match &mut self.c {
            Carrier::Stream(s, _) => s.write_all(b)?,
            Carrier::Lab(s, _, _) | Carrier::App(s, _) => {
                ensure!(s.send(b)? == b.len(), "datagram send")
            }
        }
        Ok(())
    }
    fn seal(&mut self, u: Unit, t: u64, b: &mut [u8]) -> Result<usize> {
        match &mut self.c {
            Carrier::Stream(_, c) => c.lock().unwrap().seal(u, t, b),
            Carrier::App(_, o) => Ok(o.encode(u, t, b)),
            Carrier::Lab(_, c, _) => {
                let mut ip = [0; 1280];
                let seq = &mut self.seq[u.class as usize];
                let p = data(u, *seq, bench::packet(u, t, &mut ip));
                let n = c.lock().unwrap().seal(p, b)?;
                *seq += 1;
                Ok(n)
            }
        }
    }
}
fn data(u: Unit, seq: u32, body: &[u8]) -> Packet<'_> {
    Packet {
        kind: Kind::Data,
        class: u.class,
        flow: u.class as u16,
        seq,
        tick: (u.born / 100) as u32,
        body,
    }
}
struct Reader {
    c: Carrier,
    gate: Gate,
    rejected: u64,
}
impl Reader {
    fn run(
        &mut self,
        until: Instant,
        mut f: impl FnMut(Unit, u64) -> Result<()>,
        mut flush: impl FnMut() -> Result<()>,
    ) -> Result<()> {
        let mut buf = [0; 16 * 1024];
        loop {
            ensure!(!conwutun_platform::interrupted(), "interrupted");
            if Instant::now() >= until {
                ensure!(!matches!(self.c, Carrier::Stream(..)), "stream watchdog");
                return Ok(());
            }
            match &mut self.c {
                Carrier::Stream(s, c) => {
                    let n = match s.read(&mut buf) {
                        Ok(n) => n,
                        Err(e)
                            if matches!(
                                e.kind(),
                                ErrorKind::WouldBlock
                                    | ErrorKind::TimedOut
                                    | ErrorKind::Interrupted
                            ) =>
                        {
                            continue;
                        }
                        Err(e) => return Err(e.into()),
                    };
                    if n == 0 {
                        return c.lock().unwrap().finish();
                    }
                    c.lock().unwrap().feed(&buf[..n], &mut f)?;
                }
                Carrier::Lab(s, _, _) | Carrier::App(s, _) => {
                    let n = match s.recv(&mut buf) {
                        Ok(n) => n,
                        Err(e)
                            if matches!(
                                e.kind(),
                                ErrorKind::TimedOut
                                    | ErrorKind::WouldBlock
                                    | ErrorKind::Interrupted
                            ) =>
                        {
                            continue;
                        }
                        Err(e) => return Err(e.into()),
                    };
                    let mut got = None;
                    let r = match &self.c {
                        Carrier::Lab(_, c, _) => c.lock().unwrap().receive(&buf[..n], |p| {
                            let (u, t) = bench::unpack(p.body)?;
                            ensure!(
                                p.kind == Kind::Data
                                    && p.class == u.class
                                    && p.flow == u.class as u16
                            );
                            if self.gate.first(p)? {
                                got = Some((u, t));
                            }
                            Ok(())
                        }),
                        Carrier::App(_, o) => o.parse(&buf[..n]).map(|pair| got = Some(pair)),
                        _ => unreachable!(),
                    };
                    if r.is_err() {
                        self.rejected += 1;
                        continue;
                    }
                    if let Some((u, t)) = got {
                        f(u, t)?;
                    }
                }
            }
            flush()?;
        }
    }
}
fn until(cfg: &Config, case: Case, start: Start, echo: bool) -> Instant {
    let drain = if case.datagram() {
        Duration::from_millis(if echo { 600 } else { 350 })
    } else {
        WAIT
    };
    start.at + cfg.duration() + drain
}
fn cpu(start: ProcessTime) -> u64 {
    start.elapsed().as_micros() as u64
}
pub(super) fn collect(
    cfg: &Config,
    case: Case,
    paths: Vec<Path>,
    trace: Arc<Trace>,
    start: Start,
) -> Result<Arrivals> {
    // A blocked receiver has no pacing timer of its own. Use normal process
    // execution QoS for the same active interval as the sender, without
    // changing any receive-thread priority or adding a polling loop.
    #[cfg(windows)]
    let _rx_scope = conwutun_platform::Scope::enter(conwutun_platform::Options {
        normal: true,
        qos: true,
        ..Default::default()
    })?;
    let done = until(cfg, case, start, false);
    let active = ProcessTime::now();
    let sample = cpu::Sampler::start(start.at, cfg.seconds);
    let mut combined = Arrivals::new(trace.len());
    thread::scope(|scope| -> Result<()> {
        let workers = paths
            .into_iter()
            .enumerate()
            .map(|(lane, mut path)| {
                let trace = trace.clone();
                scope.spawn(move || -> Result<_> {
                    let mut ledger = Arrivals::new(trace.len());
                    let mut reader = path.reader()?;
                    let replies = std::cell::RefCell::new(Vec::with_capacity(128));
                    let mut bytes = [0; BUFFER];
                    reader.run(
                        done,
                        |u, t| {
                            let now = start.now().max(1);
                            ensure!(
                                t == 0 && case.v.lane(u.class) == lane,
                                "wrong lane/direction"
                            );
                            let i = trace.find(u)?;
                            if ledger.mark(i, now)? && u.class == Class::Interactive {
                                replies.borrow_mut().push((u, now));
                            }
                            Ok(())
                        },
                        || {
                            for (u, at) in replies.borrow_mut().drain(..) {
                                let n = path.seal(u, at, &mut bytes)?;
                                path.write(&bytes[..n])?;
                            }
                            Ok(())
                        },
                    )?;
                    path.close()?;
                    ledger.stats.link = reader.c.counts(true)?;
                    ledger.stats.filtered = reader.gate.duplicate();
                    ledger.stats.rejected = reader.rejected;
                    Ok(ledger)
                })
            })
            .collect::<Vec<_>>();
        for worker in workers {
            combined.merge(
                worker
                    .join()
                    .map_err(|_| anyhow::anyhow!("receiver panicked"))??,
            )?;
        }
        Ok(())
    })?;
    combined.stats.steady = sample.finish()?;
    combined.stats.cpu_us = cpu(active);
    Ok(combined)
}

pub(super) fn generate(
    cfg: &Config,
    case: Case,
    mut paths: Vec<Path>,
    trace: Arc<Trace>,
    start: Start,
) -> Result<Sender> {
    let done = until(cfg, case, start, true);
    let active = ProcessTime::now();
    let sample = cpu::Sampler::start(start.at, cfg.seconds);
    let mut out = Sender::new(trace.clone(), cfg, case);
    thread::scope(|scope| -> Result<()> {
        let mut jobs = vec![];
        for (lane, path) in paths.iter().enumerate() {
            let mut reader = path.reader()?;
            let trace = trace.clone();
            jobs.push(scope.spawn(move || -> Result<_> {
                let mut echoes = Vec::with_capacity(trace.ctrl);
                reader.run(
                    done,
                    |u, t| {
                        let now = start.now();
                        ensure!(
                            lane == 0 && t > 0 && u.class == Class::Interactive,
                            "echo direction"
                        );
                        trace.find(u)?;
                        ensure!(echoes.len() < trace.ctrl, "excess replies");
                        echoes.push((u.index, t, now));
                        Ok(())
                    },
                    || Ok(()),
                )?;
                Ok((echoes, reader.rejected))
            }));
        }
        let low = Pacer::new(0, cfg.rate, SESSION.burst_us).unsent_limit();
        #[cfg(target_os = "linux")]
        let tcp = tcp::Probe::new(cfg, &paths)?;
        let mut writers = writers::Writers::new(scope, &paths, &mut out, cfg.lowat.unwrap_or(low))?;
        #[cfg(target_os = "linux")]
        let probe = tcp.map(|t| scope.spawn(move || t.measure(start, cfg.seconds)));
        let tx = send(cfg, case, &mut paths, start, &mut out, &mut writers);
        drop(writers);
        if let Err(error) = tx {
            for path in &paths {
                if let Carrier::Stream(s, _) = &path.c {
                    let _ = s.shutdown(Shutdown::Both);
                }
            }
            return Err(error);
        }
        #[cfg(target_os = "linux")]
        if let Some(task) = probe {
            out.tcp = task
                .join()
                .map_err(|_| anyhow::anyhow!("TCP probe panicked"))??;
        }
        out.link = paths[0].c.counts(false)?;
        paths.iter_mut().try_for_each(Path::close)?;
        for j in jobs {
            let (entries, bad) = j.join().map_err(|_| anyhow::anyhow!("echo panicked"))??;
            out.rejected_echo += bad;
            for (i, peer, end) in entries {
                ensure!(
                    out.echo[i as usize].replace((peer, end)).is_none(),
                    "duplicate response"
                );
            }
        }
        Ok(())
    })?;
    out.steady = sample.finish()?;
    out.cpu_us = cpu(active);
    Ok(out)
}
struct Copies {
    tx: Repeater,
    measured: VecDeque<bool>,
}
impl Copies {
    fn new(paths: &[Path], delay: u64) -> Result<Self> {
        let (id, policy) = match paths[0].c {
            Carrier::Lab(_, _, id) if delay != 0 => (id, Policy::paired(delay)?),
            _ => ([0; 16], Policy::default()),
        };
        Ok(Self {
            tx: Repeater::new(id, policy),
            measured: VecDeque::with_capacity(64),
        })
    }
    fn schedule(&mut self, path: &Path, u: Unit, now: u64, included: bool) -> Result<()> {
        if u.class != Class::Interactive || !matches!(path.c, Carrier::Lab(..)) {
            return Ok(());
        }
        let mut ip = [0; 1280];
        let old = self.tx.held();
        let p = data(
            u,
            path.seq[u.class as usize] - 1,
            bench::packet(u, 0, &mut ip),
        );
        self.tx.submitted(now, now + 20_000, p)?;
        if self.tx.held() > old {
            self.measured.push_back(included);
        }
        Ok(())
    }
    fn copy(
        &mut self,
        path: &mut Path,
        now: u64,
        queue: &mut model::Queue,
        v6: bool,
        out: &mut Sender,
    ) -> Result<()> {
        let Carrier::Lab(_, ch, id) = &path.c else {
            bail!("D only")
        };
        let mut buf = [0; BUFFER];
        let measured = self.measured.pop_front().context("copy ledger")?;
        let before = self.tx.counters().wire_bytes;
        let n = self.tx.take_due(
            now,
            *id,
            &mut ch.lock().unwrap(),
            &mut queue.pacer,
            v6,
            &mut buf,
        )?;
        if let Some(n) = n {
            path.write(&buf[..n])?;
            if measured {
                let added = self.tx.counters().wire_bytes - before;
                out.copies += 1;
                out.extra += added;
                out.stats.bytes += added;
            }
        } else if measured {
            out.skipped += 1;
        }
        Ok(())
    }
}
fn send(
    cfg: &Config,
    case: Case,
    paths: &mut [Path],
    start: Start,
    out: &mut Sender,
    writers: &mut writers::Writers,
) -> Result<()> {
    // A coalesced timer may return a full tick late. Retain one tick of
    // credit on Windows, still capped at 4 MSS by the shared pacer.
    let tune = if cfg!(windows) {
        Tuning { burst_us: 1000 }
    } else {
        SESSION
    };
    let mut guard = cpu::Guard::default();
    let mut queue = model::Queue::new(case.v, cfg.rate, tune);
    if case.udp {
        queue.overhead =
            case.v.profile().unwrap().ct_cost() + if cfg.local.is_ipv6() { 48 } else { 28 };
    } else if case.overlay.is_some() {
        queue.overhead = 0;
    }
    let mut copies = Copies::new(paths, cfg.delay)?;
    let mut batch = Vec::with_capacity(4);
    let mut scratch = [0; 4 * BUFFER];
    let mut idx = 0;
    #[cfg(target_os = "linux")]
    let mut demand = tcp::Demand::default();
    let wait = clock::Deadline::new(clock::Mode::Live, false)?;
    wait.pacing(start.at)?;
    let thread_start = cpu_time::ThreadTime::now();
    loop {
        ensure!(!conwutun_platform::interrupted(), "interrupted");
        let now = start.now();
        ensure!(
            now < cfg.duration().as_micros() as u64 + 5 * SECOND,
            "pacing deadline"
        );
        queue.expire(now, |u| out.dropped(u, metrics::Loss::Deadline));
        while let Some(&u) = out.trace.units.get(idx) {
            if u.born > now {
                break;
            }
            idx += 1;
            #[cfg(target_os = "linux")]
            if cfg.gate == 2 && u.class == Class::Video {
                demand.offer(u.born, u.ip_len() + case.v.profile().unwrap().ct_cost());
            }
            if let Err(why) = queue.push(u, now) {
                out.dropped(u, why);
            }
            if out.trace.included(u) {
                out.stats.max_jobs = out.stats.max_jobs.max(queue.len());
            }
        }
        let due = copies.tx.due().unwrap_or(u64::MAX);
        if due <= now {
            copies.copy(&mut paths[0], now, &mut queue, cfg.local.is_ipv6(), out)?;
            continue;
        }
        queue.writable = writers.mask(case.v, out)?;
        let release = due.min(out.trace.units.get(idx).map_or(u64::MAX, |u| u.born));
        #[cfg(target_os = "linux")]
        let release = if cfg.gate != 0 && queue.has_video() && queue.writable[Class::Video as usize]
        {
            release.min(tcp::video_gate(
                &paths[1],
                &mut queue,
                out,
                now,
                (cfg.gate == 2).then_some(&demand),
            )?)
        } else {
            release
        };
        let next = queue.next(now).min(release);
        if writers.busy() && (next == u64::MAX || (queue.len() > 0 && queue.front().is_none())) {
            let bounded = next.saturating_sub(now).min(SECOND);
            writers.wait(Duration::from_micros(bounded), out)?;
            continue;
        }
        if next == u64::MAX {
            ensure!(queue.len() == 0, "blocked without writer");
            break;
        }
        if next > now {
            let spin = out.timing.spin_us;
            let margin = guard.margin(now, cfg.rate, next == release);
            out.timing
                .block(&wait, start.at + Duration::from_micros(next), margin)?;
            guard.charged(out.timing.spin_us - spin);
            if out.trace.measured.contains(&next) {
                out.wake.push(start.now().saturating_sub(next));
            }
            continue;
        }
        batch.clear();
        queue.batch(now, |u| batch.push(u));
        let path = &mut paths[case.v.lane(batch[0].class)];
        let mut used = 0;
        for &u in &batch {
            let n = path.seal(u, 0, &mut scratch[used..])?;
            used += n;
            let cost = if case.overlay.is_some() {
                u.ip_len()
            } else if case.udp {
                n + if cfg.local.is_ipv6() { 48 } else { 28 }
            } else {
                n + case.v.profile().unwrap().outer_cost(cfg.local.is_ipv6())
            };
            out.submitted(u, start.now(), cost);
        }
        let first = batch[0];
        let included = out.trace.included(first);
        if case.datagram() {
            let writing = Instant::now();
            path.write(&scratch[..used])?;
            if included {
                out.write.push(writing.elapsed().as_micros() as u64);
            }
        } else {
            writers.submit(case.v.lane(first.class), &scratch[..used], included)?;
        }
        if included {
            out.stats.batches += 1;
            out.stats.max_batch = out.stats.max_batch.max(batch.len());
        }
        if case.v.datagram() {
            ensure!(batch.len() == 1);
            copies.schedule(path, first, start.now(), included)?;
        }
    }
    out.thread_us = thread_start.elapsed().as_micros() as u64;
    ensure!(
        copies.measured.is_empty() && copies.tx.held() == 0,
        "pending copies"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn absent_udp_return_path_is_not_a_connection() -> Result<()> {
        let [a, _] = Pair::lab(Profile::DFast)?.ends;
        let sink = conwutun::carrier::PacketPort::new(
            |b| Ok(b.len()),
            |_| {
                thread::sleep(Duration::from_millis(15));
                Err(ErrorKind::TimedOut.into())
            },
        );
        let mut p = Path::dgram(Box::new(sink), a, [9; 16]);
        assert!(!p.probe(true, 0)?);
        Ok(())
    }
    #[test]
    fn late_inner_udp_after_scoring_cannot_abort_ledger_exchange() -> Result<()> {
        let s = UdpSocket::bind(("127.0.0.1", 0))?;
        let t = UdpSocket::bind(("127.0.0.1", 0))?;
        let peer = s.local_addr()?;
        s.connect(t.local_addr()?)?;
        t.connect(peer)?;
        t.set_read_timeout(Some(Duration::from_millis(200)))?;
        let k = |v| Key::new(hmac::HMAC_SHA256, &[v; 32]);
        let path = Path {
            c: Carrier::App(standard(s)?, Arc::new(Overlay { tx: k(1), rx: k(2) })),
            seq: [0; 5],
        };
        let hold = path.retain_application()?;
        drop(path);
        assert!(UdpSocket::bind(peer).is_err());
        t.send(b"late")?;
        let mut data = [0; BUFFER];
        let mut hold = hold.unwrap();
        assert_eq!(hold.recv(&mut data)?, 4);
        drop(hold);
        #[cfg(target_os = "linux")]
        {
            t.send(b"after_close")?;
            assert_eq!(
                t.recv(&mut data).unwrap_err().kind(),
                ErrorKind::ConnectionRefused
            );
        }
        drop(UdpSocket::bind(peer)?);
        Ok(())
    }

    #[test]
    fn overlay_exact_size_authenticated_both_directions() -> Result<()> {
        let k = |v| Key::new(hmac::HMAC_SHA256, &[v; 32]);
        let a = Overlay { tx: k(1), rx: k(2) };
        let b = Overlay { tx: k(2), rx: k(1) };
        let mut buf = [0; 1280];
        for class in [Class::Video, Class::Audio, Class::Interactive] {
            let u = Unit {
                class,
                index: 12,
                part: 0,
                born: 123456,
            };
            let n = a.encode(u, 0, &mut buf);
            assert_eq!(n + 28, u.ip_len());
            assert_eq!(b.parse(&buf[..n])?.0.order_id(), u.order_id());
            assert!(a.parse(&buf[..n]).is_err());
            buf[n - 1] ^= 1;
            assert!(b.parse(&buf[..n]).is_err());
            assert!(b.parse(&buf[..n - 1]).is_err());
        }
        Ok(())
    }
}
