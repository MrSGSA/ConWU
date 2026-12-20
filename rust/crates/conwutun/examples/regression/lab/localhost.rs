//! OS TCP is only ever opened on IPv4 loopback, never a wildcard.
//! No network emulation or global timer/resolution changes here.
use super::*;
use bench::Endpoint;
use cpu_time::ProcessTime;
use metrics::Loss;
use std::{
    io::Read,
    net::{Ipv4Addr, Shutdown, TcpListener, TcpStream},
    sync::{Arc, Mutex},
    thread::{self, JoinHandle},
};
const LOCAL: Ipv4Addr = Ipv4Addr::LOCALHOST;
const WARM: usize = 1;
const MEASURE: usize = 8;
const AFTER: usize = 1;
const ACTIVE: usize = WARM + MEASURE + AFTER;
fn clock(start: Instant) -> u64 {
    start.elapsed().as_micros() as u64
}
fn included(u: Unit) -> bool {
    ((WARM as u64) * SECOND..((WARM + MEASURE) as u64) * SECOND).contains(&u.born)
}
fn sockets() -> Result<[TcpStream; 2]> {
    let listener = TcpListener::bind((LOCAL, 0))?;
    let addr = listener.local_addr()?;
    ensure!(addr.ip() == LOCAL);
    let tx = TcpStream::connect_timeout(&addr, Duration::from_secs(2))?;
    let (rx, who) = listener.accept()?;
    ensure!(who == tx.local_addr()? && who.ip() == LOCAL);
    for s in [&tx, &rx] {
        s.set_nodelay(true)?;
        // Video-only L1 can be silent in the reverse direction until the final FIN.
        s.set_read_timeout(Some(Duration::from_secs(ACTIVE as u64 + 5)))?;
        s.set_write_timeout(Some(Duration::from_secs(5)))?;
    }
    Ok([tx, rx])
}
type Received = Vec<(Unit, u64)>;
type Echoes = Vec<(Unit, u64, u64)>;
fn responder(mut stream: TcpStream, mut end: Endpoint, start: Instant) -> Result<Received> {
    let mut buf = [0; 16 * 1024];
    let mut out = [0; BUFFER];
    let mut got = Vec::with_capacity(50_000);
    let mut reply = Vec::with_capacity(64);
    loop {
        let n = stream.read(&mut buf)?;
        if n == 0 {
            break;
        }
        end.feed(&buf[..n], |u, t| {
            ensure!(t == 0);
            let at = clock(start);
            if included(u) {
                got.push((u, at));
            }
            if u.class == Class::Interactive {
                reply.push((u, at));
            }
            Ok(())
        })?;
        for (u, t) in reply.drain(..) {
            let n = end.seal(u, t.max(1), &mut out)?;
            stream.write_all(&out[..n])?;
        }
    }
    end.finish()?;
    let n = end.close(&mut out)?;
    stream.write_all(&out[..n])?;
    stream.shutdown(Shutdown::Write)?;
    Ok(got)
}
fn listener(mut stream: TcpStream, end: Arc<Mutex<Endpoint>>, start: Instant) -> Result<Echoes> {
    let mut echoes = Vec::with_capacity(1500);
    let mut buf = [0; 8192];
    loop {
        let n = stream.read(&mut buf)?;
        if n == 0 {
            break;
        }
        end.lock().unwrap().feed(&buf[..n], |u, t| {
            ensure!(t > 0 && u.class == Class::Interactive);
            if included(u) {
                echoes.push((u, t, clock(start)));
            }
            Ok(())
        })?;
    }
    end.lock().unwrap().finish()?;
    Ok(echoes)
}
struct Lane {
    stream: TcpStream,
    local: Arc<Mutex<Endpoint>>,
    peer: JoinHandle<Result<Received>>,
    back: JoinHandle<Result<Echoes>>,
}
impl Lane {
    fn open([local, remote]: [Endpoint; 2], start: Instant) -> Result<Self> {
        let [stream, peer] = sockets()?;
        let read = stream.try_clone()?;
        let local = Arc::new(Mutex::new(local));
        let codec = local.clone();
        let peer = thread::spawn(move || responder(peer, remote, start));
        let back = thread::spawn(move || listener(read, codec, start));
        Ok(Self {
            stream,
            local,
            peer,
            back,
        })
    }
    fn close(&mut self) -> Result<()> {
        let mut buf = [0; BUFFER];
        let n = self.local.lock().unwrap().close(&mut buf)?;
        self.stream.write_all(&buf[..n])?;
        self.stream.shutdown(Shutdown::Write)?;
        Ok(())
    }
    fn join(self) -> Result<(Received, Echoes)> {
        let p = self.peer.join();
        let b = self.back.join();
        Ok((
            p.map_err(|_| anyhow::anyhow!("peer thread failed"))??,
            b.map_err(|_| anyhow::anyhow!("echo thread failed"))??,
        ))
    }
}
#[derive(Default)]
struct Diagnostics {
    wake: Histogram,
    lock: Histogram,
    seal: Histogram,
    write: Histogram,
    max_lock: u64,
    max_seal: u64,
    max_write: u64,
    max_wake: u64,
    n_wake: u64,
    n_write: u64,
}
impl Diagnostics {
    fn annotate(&self, row: &mut serde_json::Value, mode: clock::Mode) {
        row["clock"] = mode.name().into();
        row["wake_count"] = self.n_wake.into();
        row["write_count"] = self.n_write.into();
        for (name, h, m) in [
            ("wake", &self.wake, self.max_wake),
            ("lock", &self.lock, self.max_lock),
            ("seal_batch", &self.seal, self.max_seal),
            ("write", &self.write, self.max_write),
        ] {
            row[format!("{name}_p99_us")] = h.q(99).into();
            row[format!("{name}_p50_us")] = h.q(50).into();
            row[format!("{name}_max_us")] = m.into();
        }
    }
}
fn elapsed(start: Instant) -> u64 {
    start.elapsed().as_micros() as u64
}

fn write_trace(
    lanes: &mut [Lane],
    seed: u64,
    t: Tuning,
    start: Instant,
    stats: &mut Summary,
    diag: &mut Diagnostics,
    mode: clock::Mode,
) -> Result<()> {
    let v = stats.v.context("missing profile")?;
    let wait = clock::Deadline::new(mode, false)?;
    let mut src = Source::new(ACTIVE, seed);
    let mut queue = model::Queue::new(v, 1_000_000_000, t);
    let mut scratch = vec![0; 128 * BUFFER];
    let mut batch = Vec::with_capacity(128);
    if let Some(wait) = start.checked_duration_since(Instant::now()) {
        thread::sleep(wait);
    }
    let mut until = 0;
    while src.time() != u64::MAX || queue.len() > 0 {
        let now = clock(start);
        if until > 0 {
            let late = now.saturating_sub(until);
            diag.wake.push(late);
            diag.max_wake = diag.max_wake.max(late);
            diag.n_wake += 1;
            until = 0;
        }
        queue.expire(now, |u| {
            if included(u) {
                stats.lose(u, Loss::Deadline)
            }
        });
        while src.time() <= now {
            src.emit(|u| {
                let res = queue.push(u, now);
                if included(u) {
                    stats.offered(u);
                    stats.max_jobs = stats.max_jobs.max(queue.len());
                    if let Err(reason) = res {
                        stats.lose(u, reason);
                    }
                }
            });
        }
        let next = queue.next(now);
        if next > now {
            let deadline = next.min(src.time());
            if deadline == u64::MAX {
                break;
            }
            until = deadline;
            if mode == clock::Mode::Legacy {
                thread::sleep(Duration::from_micros(deadline - now))
            } else {
                wait.pacing(start + Duration::from_micros(deadline))?;
            }
            continue;
        }
        batch.clear();
        queue.batch(now, |u| batch.push(u));
        let lane = &mut lanes[v.lane(batch[0].class)];
        let mut used = 0;
        {
            let lock = Instant::now();
            let mut end = lane.local.lock().unwrap();
            let dt = elapsed(lock);
            diag.lock.push(dt);
            diag.max_lock = diag.max_lock.max(dt);
            let sealing = Instant::now();
            for &u in &batch {
                let n = end.seal(u, 0, &mut scratch[used..])?;
                used += n;
                if included(u) {
                    stats.sender_wait(u, clock(start));
                    // Modelled bytes at one segment per CT record, not a NIC counter.
                    stats.bytes += n as u64 + 52;
                }
            }
            let dt = elapsed(sealing);
            diag.seal.push(dt);
            diag.max_seal = diag.max_seal.max(dt);
        }
        if included(batch[0]) {
            stats.batches += 1;
            stats.max_batch = stats.max_batch.max(batch.len());
        }
        // One blocking write at a time. Kernel notsent is not inferred from this.
        let submission = Instant::now();
        lane.stream.write_all(&scratch[..used])?;
        let dt = elapsed(submission);
        diag.write.push(dt);
        diag.n_write += 1;
        diag.max_write = diag.max_write.max(dt);
    }
    Ok(())
}

fn trial(
    v: Variant,
    seed: u64,
    t: Tuning,
    diagnostics: Option<clock::Mode>,
) -> Result<serde_json::Value> {
    ensure!(!v.datagram());
    let mut stats = Summary::new(WARM as u64 * SECOND, MEASURE, seed, v);
    let mut diag = Diagnostics::default();
    let pairs = bench::endpoints(v)?;
    let start = Instant::now() + Duration::from_millis(50);
    let mut lanes = pairs
        .into_iter()
        .map(|a| Lane::open(a, start))
        .collect::<Result<Vec<_>>>()?;
    let cpu = ProcessTime::now();
    let result = write_trace(
        &mut lanes,
        seed,
        t,
        start,
        &mut stats,
        &mut diag,
        diagnostics.unwrap_or(clock::Mode::Legacy),
    );
    let close = lanes.iter_mut().map(Lane::close).collect::<Vec<_>>();
    let capture = lanes.into_iter().map(Lane::join).collect::<Vec<_>>();
    let cpu_us = cpu.elapsed().as_micros() as u64;
    let wall_us = clock(start);
    result?;
    for c in close {
        c?;
    }
    let mut ids = std::collections::HashSet::new();
    let mut echoes = std::collections::HashMap::new();
    for lane in capture {
        let (got, replies) = lane?;
        for (u, peer, local) in replies {
            ensure!(
                local >= peer && echoes.insert(u.index, (peer, local)).is_none(),
                "duplicate echo"
            );
        }
        for (u, at) in got {
            ensure!(
                at >= u.born && ids.insert(u.order_id()),
                "duplicate or backward time"
            );
            let back = if u.class == Class::Interactive {
                let (remote, t) = echoes
                    .remove(&u.index)
                    .context("missing authenticated echo")?;
                ensure!(remote == at);
                stats.reverse.push(t - at);
                t - at
            } else {
                0
            };
            stats.finish(u, Some(at - u.born), back);
        }
    }
    ensure!(echoes.is_empty(), "orphan reply");
    let mut row = stats.row("OS-loopback", 0, 0)?;
    row["wake_p99_us"] = diag.wake.q(99).into();
    if let Some(mode) = diagnostics {
        diag.annotate(&mut row, mode);
    }
    row["process_cpu_us"] = cpu_us.into();
    row["wall_us"] = wall_us.into();
    for absent in [
        "link_queue_p99_us",
        "unsent_peak_us",
        "retransmit",
        "physical",
        "target_bps",
        "suggest_video_bps",
        "backpressure",
    ] {
        row[absent] = serde_json::Value::Null;
    }
    Ok(row)
}
pub fn diagnostic(dir: &Path, mode: clock::Mode) -> Result<()> {
    let mut out = Table::new(dir, "loop.csv")?;
    for rep in 0..3 {
        for j in 0..6 {
            let v = Variant::ALL[(j + 2 * rep) % 6];
            let initial = conwutun_platform::snapshot();
            let row = trial(v, 16301 + rep as u64, SESSION, Some(mode))?;
            ensure!(
                initial == conwutun_platform::snapshot(),
                "process state not restored"
            );
            eprintln!(
                "{} {} rtt={} wake={} lock={} seal={} write={}",
                v.label(),
                rep,
                row["rtt_p99_us"],
                row["wake_p99_us"],
                row["lock_p99_us"],
                row["seal_batch_p99_us"],
                row["write_p99_us"]
            );
            out.write(&row)?;
        }
    }
    Ok(())
}
pub fn run(dir: &Path, t: Tuning, resume: bool) -> Result<()> {
    let (mut table, done) = if resume {
        let path = dir.join("loop.csv");
        let raw = fs::read_to_string(&path)?;
        ensure!(raw.ends_with('\n'), "incomplete row");
        let mut lines = raw.lines();
        let fields = lines
            .next()
            .context("header")?
            .split(',')
            .map(str::to_owned)
            .collect::<Vec<_>>();
        let find = |key: &str| {
            fields
                .iter()
                .position(|k| k == key)
                .context("missing column")
        };
        let (v, s) = (find("variant")?, find("seed")?);
        let mut done = 0;
        for (n, line) in lines.enumerate() {
            let row = line.split(',').collect::<Vec<_>>();
            let rep = n / 6;
            ensure!(
                n < 18
                    && row.len() == fields.len()
                    && row[v] == Variant::ALL[(n % 6 + rep * 2) % 6].label()
                    && row[s].parse::<usize>()? == 16301 + rep,
                "invalid trial prefix"
            );
            done += 1;
        }
        ensure!(
            done > 0 && done < 18,
            "only a partial loop file can be resumed"
        );
        (
            Table {
                out: BufWriter::new(OpenOptions::new().append(true).open(path)?),
                fields,
            },
            done,
        )
    } else {
        (Table::new(dir, "loop.csv")?, 0)
    };
    for rep in 0..3 {
        for i in 0..6 {
            if rep * 6 + i < done {
                continue;
            }
            let v = Variant::ALL[(i + rep * 2) % 6];
            let row = trial(v, 16301 + rep as u64, t, None)?;
            table.write(&row)?;
            eprintln!(
                "loop {} rep={rep} control P99={} us, RTT P99={} us",
                v.label(),
                row["control_p99_us"],
                row["rtt_p99_us"]
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reverse_watchdog_outlives_entire_trace() -> Result<()> {
        for s in sockets()? {
            assert!(s.read_timeout()?.unwrap().as_secs() > ACTIVE as u64);
        }
        Ok(())
    }
    #[test]
    fn encrypted_half_closes_and_worker_cleanup() -> Result<()> {
        for i in 0..100 {
            let variant = Variant::ALL[i % 6];
            let mut lanes = Vec::new();
            let start = Instant::now() - Duration::from_secs(1);
            for pair in bench::endpoints(variant)? {
                lanes.push(Lane::open(pair, start)?);
            }
            let u = Unit {
                index: 0,
                class: Class::Interactive,
                born: 1_000_000,
                part: 0,
            };
            let mut buf = [0; BUFFER];
            let n = lanes[0].local.lock().unwrap().seal(u, 0, &mut buf)?;
            lanes[0].stream.write_all(&buf[..n])?;
            for l in &mut lanes {
                l.close()?;
            }
            let mut received = 0;
            for l in lanes {
                let (records, replies) = l.join()?;
                assert_eq!(records.len(), replies.len());
                received += records.len();
            }
            assert_eq!(received, 1);
        }
        Ok(())
    }
}
