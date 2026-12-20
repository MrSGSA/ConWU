//! The host application owns the lease. A stalled process cannot keep it
//! alive by leaving a config file or a stale port announcement behind.
use super::*;
use crate::{
    direct_auth::{Invitation, Session},
    engine::announcement,
    wire::{be16, be64},
};
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    io::ErrorKind,
    net::{SocketAddr, TcpStream},
    sync::mpsc::{self, Receiver, Sender},
    thread,
};

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectionPorts {
    pub base: u16,
    pub companion: u16,
}
impl ProjectionPorts {
    pub(super) fn validate(self) -> Result<()> {
        ensure!(
            self.base == 48289
                && self.companion >= 1024
                && !matches!(
                    self.companion,
                    48284 | 48289 | 48290 | 48298..=48300 | 48310
                ),
            "unapproved PRJ ports"
        );
        Ok(())
    }
    fn valid(self, idx: usize, port: u16) -> bool {
        port == 0 || [self.base, self.companion][idx] == port
    }
}

impl Config {
    pub(super) fn allow(&self, b: &[u8], leases: [Option<u16>; 2]) -> bool {
        if b.len() < 28 || b[0] != 0x45 {
            return false;
        }
        let src = &b[12..16];
        let dst = &b[16..20];
        let host = src == self.vip[1].octets();
        if src != self.vip[usize::from(host)].octets()
            || dst != self.vip[usize::from(!host)].octets()
        {
            return false;
        }
        let port = be16(&b[if host { 20 } else { 22 }..]);
        let Some(p) = self.projection else {
            return matches!((b[9], port), (6, 41001) | (17, 41002..=41004));
        };
        match (b[9], port) {
            (6, 48284 | 48289 | 48310) | (17, 48298..=48300) => leases[0] == Some(p.base),
            (6, v) if v == p.companion && v != 48290 => leases[1] == Some(v),
            _ => false,
        }
    }
}

// This preflight only synchronizes two human launches. It never authorizes a
// path. Every connection (including this one) is bound to a listed address.
pub(super) fn meet(cfg: &Config, m: &MemberFile, out: &Path) -> Result<()> {
    let i = m.slot as usize;
    let d = &m.public.directory;
    let src = d.members[i].sources[0];
    let dst = d.members[1 - i].sources[0];
    let port = d.base_port + 3;
    ensure!(src.is_ipv4() == dst.is_ipv4() && (src != dst || src.is_loopback()));
    let scope = crate::hash(&[
        b"CT1 projection lab preflight",
        d.network.as_bytes(),
        cfg.tag()?.as_bytes(),
    ]);
    rendezvous(
        src,
        SocketAddr::new(dst, port),
        (i == 1).then(|| listener(src, port)).transpose()?,
        &Invitation::from_hex(&m.bootstrap)?,
        &scope,
        &out.join("stop"),
        Instant::now() + Duration::from_secs(120),
    )?;
    Ok(())
}

fn rendezvous(
    src: IpAddr,
    peer: SocketAddr,
    listen: Option<std::net::TcpListener>,
    key: &Invitation,
    scope: &[u8],
    stop: &Path,
    end: Instant,
) -> Result<u32> {
    let mut incomplete = 0u32;
    let mut unavailable = 0u32;
    loop {
        ensure!(
            !conwutun_platform::interrupted() && !stop.exists(),
            "rendezvous cancelled"
        );
        let left = end.saturating_duration_since(Instant::now());
        ensure!(
            !left.is_zero(),
            "rendezvous timeout ({incomplete} incomplete, {unavailable} unavailable)"
        );
        let stream = if let Some(l) = &listen {
            match l.accept() {
                Ok((s, a)) if a.ip() == peer.ip() => Some(s),
                Ok(_) => continue,
                Err(e)
                    if matches!(
                        e.kind(),
                        ErrorKind::WouldBlock | ErrorKind::ConnectionAborted
                    ) =>
                {
                    None
                }
                Err(e) => return Err(e.into()),
            }
        } else {
            let s = Socket::new(Domain::for_address(peer), Type::STREAM, Some(Protocol::TCP))?;
            s.bind(&SocketAddr::new(src, 0).into())?;
            match s.connect_timeout(&peer.into(), left.min(Duration::from_secs(2))) {
                Ok(()) => Some(TcpStream::from(s)),
                Err(e)
                    if matches!(
                        e.kind(),
                        ErrorKind::ConnectionRefused
                            | ErrorKind::TimedOut
                            | ErrorKind::ConnectionReset
                            | ErrorKind::ConnectionAborted
                            | ErrorKind::WouldBlock
                    ) =>
                {
                    unavailable += 1;
                    if unavailable.is_power_of_two() {
                        eprintln!("rendezvous connect {unavailable}: {e}");
                    }
                    None
                }
                Err(e) => return Err(e).context("rendezvous connect"),
            }
        };
        let Some(mut io) = stream else {
            thread::sleep(left.min(Duration::from_millis(80)));
            continue;
        };
        io.set_nonblocking(false)?;
        io.set_nodelay(true)?;
        let budget = left.min(Duration::from_secs(3));
        io.set_read_timeout(Some(budget))?;
        io.set_write_timeout(Some(budget))?;
        let proof = Session::establish(&mut io, key, listen.is_none(), scope);
        // accept() on its own conveys no authority. A TCP client can close
        // before reading our challenge (e.g. its connect deadline expired).
        // Discard that socket only. Do not retry a bad MAC, role or scope.
        if let Err(err) = &proof
            && listen.is_some()
            && let Some(e) = err.downcast_ref::<std::io::Error>()
            && matches!(
                e.kind(),
                ErrorKind::UnexpectedEof
                    | ErrorKind::ConnectionAborted
                    | ErrorKind::ConnectionReset
                    | ErrorKind::BrokenPipe
                    | ErrorKind::TimedOut
                    | ErrorKind::WouldBlock
            )
        {
            incomplete += 1;
            if incomplete.is_power_of_two() {
                eprintln!("rendezvous incomplete {incomplete}: {e}");
            }
            continue;
        }
        proof.context("rendezvous proof")?;
        ensure!(
            Instant::now() < end && !conwutun_platform::interrupted() && !stop.exists(),
            "rendezvous expired or cancelled"
        );
        return Ok(incomplete);
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Lease {
    sid: String,
    seq: u32,
    main: bool,
    pair: bool,
}
// DrvFS and Windows may report a transient sharing error or ENOENT at
// rename. No application I/O error can renew a lease or tear down a path.
struct Source {
    rx: Receiver<(Instant, Lease)>,
    stop: Sender<()>,
    worker: Option<thread::JoinHandle<()>>,
}
impl Source {
    fn read(file: &Path, sid: &str) -> Option<Lease> {
        let meta = file.symlink_metadata().ok()?;
        if !meta.is_file()
            || meta.len() > 512
            || meta
                .modified()
                .ok()?
                .elapsed()
                .is_ok_and(|d| d > Duration::from_secs(2))
        {
            return None;
        }
        let pulse: Lease = identity::read(file).ok()?;
        (pulse.sid == sid && pulse.seq > 0 && pulse.seq < u32::MAX / 2).then_some(pulse)
    }
    fn start(dir: &Path, id: Id) -> Result<Self> {
        let file = dir.join("lease.json");
        let sid = b64(id);
        let (stop, exit) = mpsc::channel();
        let (tx, rx) = mpsc::sync_channel(2);
        let worker = thread::Builder::new()
            .name("prj-lease".into())
            .spawn(move || {
                let mut serial = 0;
                loop {
                    if let Some(p) = Self::read(&file, &sid)
                        && p.seq > serial
                    {
                        let seq = p.seq;
                        if tx.try_send((Instant::now(), p)).is_ok() {
                            serial = seq;
                        }
                    }
                    if !matches!(
                        exit.recv_timeout(Duration::from_millis(100)),
                        Err(mpsc::RecvTimeoutError::Timeout)
                    ) {
                        break;
                    }
                }
            })?;
        Ok(Self {
            rx,
            stop,
            worker: Some(worker),
        })
    }
}
impl Drop for Source {
    fn drop(&mut self) {
        let _ = self.stop.send(());
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}
pub(super) struct Publisher {
    sid: Id,
    source: Option<Source>,
    last: u32,
    fresh_until: u64,
    ports: [Option<u16>; 2],
    pending: [Option<(u32, u16)>; 2],
}
impl Publisher {
    pub(super) fn new(sid: Id, dir: &Path, host: bool) -> Result<Self> {
        Ok(Self {
            sid,
            source: host.then(|| Source::start(dir, sid)).transpose()?,
            last: 0,
            fresh_until: 0,
            ports: [None; 2],
            pending: [None; 2],
        })
    }
    fn refresh(&mut self, p: ProjectionPorts, now: u64) -> Result<()> {
        if let Some((at, pulse)) = self
            .source
            .as_ref()
            .context("publisher")?
            .rx
            .try_iter()
            .last()
            && at.elapsed() < Duration::from_secs(1)
            && pulse.seq > self.last
        {
            self.last = pulse.seq;
            self.fresh_until = now + 1_000_000;
            self.pending = [
                Some((pulse.seq, if pulse.main { p.base } else { 0 })),
                Some((pulse.seq, if pulse.pair { p.companion } else { 0 })),
            ];
        }
        Ok(())
    }
}
pub(super) fn accept(
    session: &mut PeerSession,
    cfg: &Config,
    id: Id,
    p: Packet<'_>,
    now: u64,
) -> Result<(usize, u64, u16)> {
    p.validate()?;
    ensure!(
        p.kind == Kind::Sync && session.routes.path(Lane::L0).is_some_and(|r| r.pid() == id),
        "inactive PRJ path"
    );
    let idx = usize::from(&p.body[24..28] == b"PRJ3");
    let port = be16(&p.body[28..]);
    ensure!(
        cfg.projection.is_some_and(|a| a.valid(idx, port)),
        "wrong projected port"
    );
    session.sync(id, p, now)?;
    Ok((idx, be64(&p.body[16..]), port))
}
impl Bridge {
    pub(super) fn publish(&mut self) -> Result<()> {
        let now = self.now();
        let ports = self.engine.session.projection.ports(now);
        if ports != self.publisher.ports {
            self.publisher.ports = ports;
            self.record_at(now, "ports", json!({"prj2":ports[0],"prj3":ports[1]}))?;
        }
        if self.initiator {
            return Ok(());
        }
        self.publisher
            .refresh(self.cfg.projection.context("ports")?, now)?;
        if now >= self.publisher.fresh_until || self.publisher.pending == [None; 2] {
            return Ok(());
        }
        let Some(r) = self.engine.session.routes.path(Lane::L0) else {
            return Ok(());
        };
        for idx in 0..2 {
            let Some((serial, port)) = self.publisher.pending[idx] else {
                continue;
            };
            let Some(path) = self
                .paths
                .iter_mut()
                .find(|p| p.pid() == r.pid() && p.writable())
            else {
                return Ok(());
            };
            let body = announcement(self.publisher.sid, serial.into(), idx == 1, port);
            let packet = Packet::system(Kind::Sync, 2 * serial + idx as u32, &body);
            self.engine.session.announce(r.pid(), packet, now)?;
            path.send(packet)?;
            self.publisher.pending[idx] = None;
            self.meter.sync_tx[idx] += 1;
            self.record_at(
                now,
                "sync_tx",
                json!({"type":idx+2,"seq":serial,"port":port,"epoch":r.context().epoch}),
            )?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn request() -> Config {
        Config {
            suite: "df".into(),
            vip: [Ipv4Addr::new(10, 0, 1, 1), Ipv4Addr::new(10, 0, 1, 2)],
            seconds: 12,
            switch_ms: None,
            lose_ack: false,
            projection: Some(ProjectionPorts {
                base: 48289,
                companion: 48421,
            }),
        }
    }
    #[test]
    fn accepted_then_reset_does_not_consume_rendezvous_or_relax_scope() -> Result<()> {
        use std::io::Read;
        let ip: IpAddr = Ipv4Addr::LOCALHOST.into();
        let key = Invitation::generate();
        let marker = std::env::temp_dir().join(b64(crate::random_id()));
        for wrong_scope in [false, true] {
            let l = listener(ip, 0)?;
            let peer = l.local_addr()?;
            let end = Instant::now() + Duration::from_secs(5);
            thread::scope(|scope| -> Result<()> {
                let server =
                    scope.spawn(|| rendezvous(ip, peer, Some(l), &key, b"expected", &marker, end));
                for aborted in [false, true] {
                    let mut stale = TcpStream::connect(peer)?;
                    stale.set_read_timeout(Some(Duration::from_secs(1)))?;
                    stale.read_exact(&mut [0; 32])?;
                    if aborted {
                        socket2::SockRef::from(&stale).set_linger(Some(Duration::ZERO))?;
                    } else {
                        stale.shutdown(std::net::Shutdown::Write)?;
                    }
                }
                let domain = if wrong_scope {
                    b"mismatch"
                } else {
                    b"expected"
                };
                let client = rendezvous(ip, peer, None, &key, domain, &marker, end);
                let result = server.join().unwrap();
                if wrong_scope {
                    assert!(client.is_err());
                    assert_eq!(
                        result.unwrap_err().root_cause().to_string(),
                        "direct control authentication"
                    );
                } else {
                    assert_eq!(client?, 0);
                    assert_eq!(result?, 2);
                }
                Ok(())
            })?;
        }
        Ok(())
    }

    #[test]
    fn explicit_lease_is_required_in_both_directions() {
        let cfg = request();
        let active = [Some(48289), Some(48421)];
        for src in [0, 1] {
            let mut packet = [0; 40];
            packet[0] = 0x45;
            packet[12..16].copy_from_slice(&cfg.vip[src].octets());
            packet[16..20].copy_from_slice(&cfg.vip[1 - src].octets());
            for proto in [6, 17] {
                packet[9] = proto;
                for port in 0..=u16::MAX {
                    let at = 22 - 2 * src;
                    packet[at..at + 2].copy_from_slice(&port.to_be_bytes());
                    let main = matches!(
                        (proto, port),
                        (6, 48284 | 48289 | 48310) | (17, 48298..=48300)
                    );
                    let extra = (proto, port) == (6, 48421);
                    assert_eq!(cfg.allow(&packet, active), main || extra);
                    assert_eq!(cfg.allow(&packet, [active[0], None]), main);
                    assert_eq!(cfg.allow(&packet, [None, active[1]]), extra);
                    assert!(!cfg.allow(&packet, [None; 2]));
                }
                let at = 22 - 2 * src;
                packet[at..at + 2].copy_from_slice(&48289u16.to_be_bytes());
                packet[15] ^= 8;
                assert!(!cfg.allow(&packet, active));
                packet[15] ^= 8;
            }
        }
        for p in [0, 443, 48284, 48289, 48290, 48298, 48299, 48300, 48310] {
            assert!(
                ProjectionPorts {
                    base: 48289,
                    companion: p
                }
                .validate()
                .is_err()
            );
        }
    }
    #[test]
    fn lease_file_missing_corrupt_or_wrong_session_does_not_refresh() -> Result<()> {
        let path = std::env::temp_dir().join(b64(crate::random_id()));
        assert!(Source::read(&path, "expected").is_none());
        let mut file = File::create_new(&path)?;
        file.write_all(b"{")?;
        assert!(Source::read(&path, "expected").is_none());
        file.write_all(br#""sid":"expected","main":true,"pair":false,"seq":42}"#)?;
        drop(file);
        let lease = Source::read(&path, "expected").context("new lease")?;
        assert!(lease.main && !lease.pair && lease.seq == 42);
        assert!(Source::read(&path, "other").is_none());
        fs::remove_file(&path)?;
        assert!(Source::read(&path, "expected").is_none());
        Ok(())
    }
}
