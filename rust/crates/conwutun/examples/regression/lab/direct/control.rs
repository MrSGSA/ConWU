use super::*;
use conwutun::Digest;
use sha2::{Digest as _, Sha256};

pub(super) struct Control {
    io: TcpStream,
    auth: Session,
    origin: Instant,
    client: bool,
}
#[derive(Clone, Copy)]
pub(super) struct Start {
    pub at: Instant,
    pub min_us: u64,
    offset: i64,
}
impl Start {
    pub fn now(self) -> u64 {
        self.at.elapsed().as_micros() as u64
    }
}
impl Control {
    pub fn new(cfg: &Config, key: &Invitation, l: Option<&TcpListener>) -> Result<Self> {
        let mut io = cfg.tcp(l)?;
        let auth = Session::establish(&mut io, key, cfg.client, cfg.scope().as_bytes())?;
        io.set_read_timeout(Some(Duration::from_secs(30)))?;
        Ok(Self {
            io,
            auth,
            client: cfg.client,
            origin: Instant::now(),
        })
    }
    pub(super) fn session_id(&self) -> Digest {
        self.auth.id()
    }
    pub fn send(&mut self, b: &[u8]) -> Result<()> {
        self.auth.write(&mut self.io, b)
    }
    pub fn recv(&mut self) -> Result<Vec<u8>> {
        self.auth.read(&mut self.io)
    }
    pub fn expect(&mut self, b: &[u8]) -> Result<()> {
        ensure!(self.recv()? == b, "control phase mismatch");
        Ok(())
    }
    pub fn open(
        &mut self,
        cfg: &Config,
        invite: &Invitation,
        l: Option<&TcpListener>,
        case: Case,
        index: usize,
    ) -> Result<Vec<Path>> {
        let mut paths = Vec::new();
        let mut binding = self.auth.id();
        for lane in 0..=usize::from(case.v.dual()) {
            let mut io = cfg.tcp(l)?;
            let mut scope = format!("{}/{index}/{lane}/", case.name()).into_bytes();
            scope.extend_from_slice(&binding);
            let mut inner = Session::establish(&mut io, invite, cfg.client, &scope)?;
            // Lower lanes also commit to the authenticated session of their parent.
            binding = inner.id();
            if case.overlay.is_some() {
                paths.push(Path::overlay(
                    transport::standard(cfg.udp(index)?)?,
                    &inner,
                    cfg.client,
                ));
            } else {
                let (mut ch, pid) = Channel::direct_connect(
                    &mut io,
                    &mut inner,
                    cfg.client,
                    case.v.profile().context("profile")?,
                    if lane == 0 { Lane::L0 } else { Lane::L1 },
                )?;
                if case.datagram() {
                    let cap = if case.udp {
                        ch.set_udp_budget(cfg.pmtu, cfg.local.is_ipv6())?
                    } else {
                        ch.set_budget(1500, cfg.local.is_ipv6())?
                    };
                    ensure!(cap >= load::VIDEO_IP);
                    let endpoint = if case.link {
                        transport::isolated(cfg.client, case.v)?
                    } else {
                        transport::standard(cfg.udp(index)?)?
                    };
                    paths.push(Path::dgram(endpoint, ch, pid));
                } else {
                    io.set_read_timeout(Some(Duration::from_millis(250)))?;
                    paths.push(Path::tcp(io, ch));
                }
            }
        }
        if self.client {
            self.send(&binding)?;
            self.expect(b"ready")?;
        } else {
            self.expect(&binding)?;
            self.send(b"ready")?;
        }
        if case.udp {
            let mut accepted = false;
            for round in 0..3 {
                let live = paths[0].probe(self.client, round)?;
                self.send(&[u8::from(live)])?;
                let peer = self.recv()?;
                if live && peer == [1] {
                    accepted = true;
                    break;
                }
            }
            ensure!(accepted, "UDP data path not authenticated");
        }
        Ok(paths)
    }
    fn micros(&self) -> u64 {
        self.origin.elapsed().as_micros() as u64
    }
    // NTP-style four timestamps using independent monotonic clocks. The
    // difference of endpoints' absolute clocks never enters the RTT sample.
    fn measure(&mut self, count: u8) -> Result<(u64, i64)> {
        let mut best = (u64::MAX, 0);
        for i in 0..count {
            if self.client {
                let t0 = self.micros();
                self.send(&[0xa1, i])?;
                let b = self.recv()?;
                let t3 = self.micros();
                ensure!(b.len() == 18 && b[..2] == [0xa2, i]);
                let t1 = be64(&b[2..]);
                let t2 = be64(&b[10..]);
                ensure!(t1 <= t2 && t2 < 1_000_000_000_000);
                let rtt = (t3 - t0).saturating_sub(t2 - t1);
                let offset = (t1 as i64 - t0 as i64 + t2 as i64 - t3 as i64) / 2;
                if rtt < best.0 {
                    best = (rtt, offset);
                }
            } else {
                self.expect(&[0xa1, i])?;
                let t1 = self.micros();
                let mut b = [0; 18];
                b[..2].copy_from_slice(&[0xa2, i]);
                b[2..10].copy_from_slice(&t1.to_be_bytes());
                b[10..].copy_from_slice(&self.micros().to_be_bytes());
                self.send(&b)?;
            }
        }
        Ok(best)
    }
    pub fn start(&mut self) -> Result<Start> {
        let (min_us, offset) = self.measure(9)?;
        if self.client {
            ensure!(min_us < 2_000_000, "unusable synchronization path");
            let at = self.micros() + 250_000 + min_us * 2;
            let target = at
                .checked_add_signed(offset)
                .context("clock out of range")?;
            let mut msg = [0; 16];
            msg[..8].copy_from_slice(&target.to_be_bytes());
            msg[8..].copy_from_slice(&min_us.to_be_bytes());
            self.send(&msg)?;
            self.expect(b"start")?;
            ensure!(at > self.micros(), "late start");
            Ok(Start {
                at: self.origin + Duration::from_micros(at),
                min_us,
                offset,
            })
        } else {
            let msg = self.recv()?;
            ensure!(msg.len() == 16);
            let (target, min_us) = (be64(&msg), be64(&msg[8..]));
            ensure!(
                (self.micros()..=self.micros() + 5_000_000).contains(&target) && min_us < 2_000_000
            );
            self.send(b"start")?;
            Ok(Start {
                at: self.origin + Duration::from_micros(target),
                min_us,
                offset: 0,
            })
        }
    }
    pub fn drift(&mut self, start: Start) -> Result<i64> {
        Ok(self.measure(5)?.1 - start.offset)
    }
    // A complete, bounded per-unit arrival ledger is exchanged AFTER the load.
    // It contains no packet data. The client can thus reconcile missing,
    // expired, and unsent items without assuming every absent item was lost.
    pub fn upload(&mut self, r: &Arrivals) -> Result<()> {
        self.send(&serde_json::to_vec(&r.stats)?)?;
        for w in r.at.chunks(8192) {
            let b = w.iter().flat_map(|t| t.to_be_bytes()).collect::<Vec<_>>();
            self.send(&b)?;
        }
        self.send(&fingerprint(&r.at))?;
        Ok(())
    }
    pub fn download(&mut self, n: usize) -> Result<Arrivals> {
        let mut r = Arrivals::new(n);
        r.stats = serde_json::from_slice(&self.recv()?)?;
        for w in r.at.chunks_mut(8192) {
            let b = self.recv()?;
            ensure!(b.len() == w.len() * 4, "short ledger");
            for (t, p) in w.iter_mut().zip(b.chunks_exact(4)) {
                *t = be32(p);
            }
        }
        self.expect(&fingerprint(&r.at))?;
        Ok(r)
    }
}
pub(super) fn fingerprint(times: &[u32]) -> Digest {
    let mut h = Sha256::new();
    for t in times {
        h.update(t.to_be_bytes());
    }
    h.finalize().into()
}
