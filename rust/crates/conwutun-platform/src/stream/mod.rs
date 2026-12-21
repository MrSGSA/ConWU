//! Fixed point-to-point media transport. Only an authenticated direct pair
//! or an independently verified permit may reach the OS driver.
mod converge;
#[cfg(target_os = "linux")]
#[path = "linux.rs"]
mod os;
#[cfg(windows)]
#[path = "windows.rs"]
mod os;
mod packet;
mod state;
pub use converge::PendingBatch;

use super::{Tun, interrupted};
pub use os::{UdpWait, route_mtu};
use packet::*;
use state::{Action, Flow};
use std::{
    io,
    net::{IpAddr, SocketAddr, TcpStream},
    time::{Duration, Instant},
};

/// Direct mode opens precisely one configured LAN/IPv6 pair after mutual
/// consent. Public IPv4 discovery requires a separately verified Permit.
pub fn private_pair(local: SocketAddr, peer: SocketAddr) -> bool {
    local.is_ipv6() == peer.is_ipv6()
        && local.ip() != peer.ip()
        && [local, peer].iter().all(|a| {
            match a.ip() {
                IpAddr::V4(x) if !x.is_private() && !x.is_documentation() => return false,
                _ => (),
            }
            crate::admission::media_port(a.port())
                && crate::admission::unicast(a.ip())
                && !matches!(a,SocketAddr::V6(ip) if ip.scope_id()!=0 || ip.flowinfo()!=0)
        })
}
#[derive(Default, Clone, Copy, Debug)]
pub struct StreamCounters {
    pub tx: u64,
    pub rx: u64,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub syn: u64,
    pub ack: u64,
    pub fin: u64,
    pub discarded: u64,
    pub backend_drop: u32,
    pub peer_fin: bool,
    pub fin_acked: bool,
}
pub struct StreamLink {
    hops: Option<u8>,
    io: os::Driver,
    pair: Pair,
    flow: Flow,
    clock: Instant,
    stats: StreamCounters,
    closing: bool,
}
fn would_block(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
    )
}
impl StreamLink {
    /// Identifiers for authenticated nomination on already opened streams.
    pub const PRIMARY: u8 = 255;
    pub const IPV4_FALLBACK: u8 = 254;
    /// Used only after the coordinator client verifies the two signatures
    /// on one immutable pair. Keep the source bound to the control underlay.
    pub fn signed_pair(
        ctrl: &TcpStream,
        permit: crate::admission::Permit,
        isn: [u32; 2],
    ) -> io::Result<Self> {
        let permit = permit.bind(ctrl.local_addr()?, ctrl.peer_addr()?)?;
        if permit.lane.is_some() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let (local, peer, options, hops) = (permit.local, permit.peer, permit.options, permit.hops);
        let pair = Pair {
            local,
            peer,
            options,
        };
        Ok(Self {
            io: os::Driver::open(pair, ctrl)?,
            pair,
            flow: Flow::new(true, isn[0], isn[1]),
            hops,
            clock: Instant::now(),
            stats: StreamCounters::default(),
            closing: false,
        })
    }
    /// One limited-hop SYN, on the signed pair only. Do not synthesize
    /// a SYN-ACK: Flow must consume the matching peer SYN first.
    fn prime(&mut self) -> io::Result<()> {
        let hops = self
            .hops
            .take()
            .ok_or_else(|| io::Error::other("no signed hop limit"))?;
        if self.flow.retry() != Some(SYN) {
            return Err(io::Error::other("already opened"));
        }
        let mut frame = [0; MAX];
        let n = self
            .pair
            .encode_hops(self.flow.header(SYN, self.now()), &[], &mut frame, hops)
            .ok_or(io::ErrorKind::InvalidData)?;
        self.io.send(&frame[..n])?;
        self.stats.syn += 1;
        self.stats.tx += 1;
        self.stats.tx_bytes += n as u64;
        Ok(())
    }
    #[cfg(target_os = "linux")]
    pub fn fixture_observation(&mut self) -> io::Result<()> {
        self.prime()
    }

    /// The owner has already verified the invitation, scope, and Noise keys.
    /// Both ISNs are independent directions of the authenticated session.
    pub fn authorized(
        ctrl: &TcpStream,
        local: SocketAddr,
        peer: SocketAddr,
        client: bool,
        options: bool,
        isn: [u32; 2],
    ) -> io::Result<Self> {
        let a = ctrl.local_addr()?;
        let b = ctrl.peer_addr()?;
        if !private_pair(local, peer)
            || a.ip() != local.ip()
            || b.ip() != peer.ip()
            || a.port() == local.port()
            || b.port() == peer.port()
            || (if client {
                b.port() != peer.port() + 1
            } else {
                a.port() != local.port() + 1
            })
        {
            return Err(io::Error::other(
                "reserved direct pair does not match authenticated control socket",
            ));
        }
        let pair = Pair {
            local,
            peer,
            options,
        };
        Ok(Self {
            io: os::Driver::open(pair, ctrl)?,
            pair,
            flow: Flow::new(client, isn[0], isn[1]),
            hops: None,
            clock: Instant::now(),
            stats: StreamCounters::default(),
            closing: false,
        })
    }
    fn now(&self) -> u64 {
        self.clock.elapsed().as_micros() as u64
    }
    pub fn counters(&self) -> StreamCounters {
        self.stats
    }
    pub fn wait(&mut self, tun: Option<&Tun>, delay: Duration) -> io::Result<()> {
        let delta = self.flow.ack_due().saturating_sub(self.now());
        self.io.wait(tun, delay.min(Duration::from_micros(delta)))
    }
    fn emit(&mut self, flags: u8, data: &[u8]) -> io::Result<()> {
        let mut frame = [0; MAX];
        let h = self.flow.header(flags, self.now());
        let n = self
            .pair
            .encode(h, data, &mut frame)
            .ok_or(io::ErrorKind::InvalidData)?;
        self.io.send(&frame[..n])?;
        self.flow.sent(flags, data.len());
        self.stats.tx += 1;
        self.stats.tx_bytes += n as u64;
        match flags {
            SYN | SYN_ACK => self.stats.syn += 1,
            ACK => self.stats.ack += 1,
            END => self.stats.fin += 1,
            _ => (),
        }
        Ok(())
    }
    /// Cooperative opening used by the signed path race. Only the owner of
    /// the stream advances it, so cancellation simply drops the losing I/O.
    pub fn poll_open(&mut self, next: &mut Instant, prime: bool) -> io::Result<bool> {
        if self.flow.open() {
            return Ok(true);
        }
        if interrupted() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        if Instant::now() >= *next {
            if prime && self.flow.retry() == Some(SYN) {
                self.prime()?;
            } else if let Some(flags) = self.flow.retry() {
                self.emit(flags, &[])?;
            }
            *next = Instant::now() + Duration::from_millis(300);
        }
        if self.stats.tx != 0 {
            let mut b = [0; MAX];
            match self.pull(&mut b) {
                Err(e) if would_block(&e) => {}
                r => {
                    r?;
                }
            }
        }
        Ok(self.flow.open())
    }
    pub fn establish(&mut self) -> io::Result<()> {
        self.establish_before(Instant::now() + Duration::from_secs(5))
    }
    pub fn establish_before(&mut self, deadline: Instant) -> io::Result<()> {
        self.finish_open(deadline, Instant::now())
    }
    fn finish_open(&mut self, deadline: Instant, mut next: Instant) -> io::Result<()> {
        let mut buf = [0; MAX];
        while !self.flow.open() {
            if interrupted() {
                return Err(io::ErrorKind::Interrupted.into());
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!(
                        "CT1 raw opening handshake tx={} rx={} rejected={}",
                        self.stats.tx, self.stats.rx, self.stats.discarded
                    ),
                ));
            }
            if Instant::now() >= next {
                if let Some(flags) = self.flow.retry() {
                    self.emit(flags, &[])?;
                }
                next = Instant::now() + Duration::from_millis(300);
            }
            match self.pull(&mut buf) {
                Err(e) if would_block(&e) => self.io.wait(None, Duration::from_millis(20))?,
                r => {
                    r?;
                }
            }
        }
        Ok(())
    }
    pub fn send(&mut self, data: &[u8]) -> io::Result<usize> {
        if !self.flow.open() || self.flow.local_fin || self.flow.peer_fin {
            return Err(io::ErrorKind::NotConnected.into());
        }
        self.emit(DATA, data)?;
        Ok(data.len())
    }
    pub fn service(&mut self) -> io::Result<()> {
        if self.flow.ack_due() <= self.now() {
            self.emit(ACK, &[])?;
        }
        Ok(())
    }
    pub fn recv(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        if !self.flow.open() {
            return Err(io::ErrorKind::NotConnected.into());
        }
        if self.flow.peer_fin {
            return Err(io::ErrorKind::ConnectionAborted.into());
        }
        self.pull(dst)
    }
    fn pull(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        let mut buf = [0; MAX];
        let n = self.io.receive(&mut buf)?;
        let Some((h, body)) = self.pair.reverse().parse(&buf[..n]) else {
            if !self.flow.open() && self.stats.discarded == 0 {
                eprintln!(
                    "CT1 opening rejected: {}",
                    self.pair.reverse().diagnose(&buf[..n])
                );
            }
            self.stats.discarded += 1;
            return Ok(0);
        };
        self.stats.rx += 1;
        self.stats.rx_bytes += n as u64;
        match self.flow.ingest(h, body.len()) {
            Action::Reply(f) => self.emit(f, &[])?,
            Action::Payload => {
                dst.get_mut(..body.len())
                    .ok_or(io::ErrorKind::InvalidInput)?
                    .copy_from_slice(body);
                return Ok(body.len());
            }
            Action::Fin => self.emit(ACK, &[])?,
            Action::Ignore => self.stats.discarded += 1,
            Action::None => (),
        }
        Ok(0)
    }
    pub fn confirm(&mut self) {
        self.flow.confirm(self.now());
    }
    pub fn peer_closed(&self) -> bool {
        self.flow.peer_fin
    }
    /// Keep the exclusive port until the FIN exchange finishes or the short
    /// close timer expires. Only control segments can be sent a second time.
    pub fn finish(&mut self) -> io::Result<StreamCounters> {
        self.closing = true;
        if self.flow.open() {
            let end = Instant::now() + Duration::from_millis(500);
            let mut next = Instant::now();
            let mut buf = [0; MAX];
            while Instant::now() < end && !(self.flow.fin_acked && self.flow.peer_fin) {
                if Instant::now() >= next {
                    self.emit(END, &[])?;
                    next = Instant::now() + Duration::from_millis(150);
                }
                match self.pull(&mut buf) {
                    Err(e) if would_block(&e) => self.io.wait(None, Duration::from_millis(10))?,
                    r => {
                        r?;
                    }
                }
            }
        }
        self.stats.backend_drop = self.io.drops()?;
        self.stats.peer_fin = self.flow.peer_fin;
        self.stats.fin_acked = self.flow.fin_acked;
        Ok(self.stats)
    }
}
impl Drop for StreamLink {
    fn drop(&mut self) {
        if !self.closing && self.flow.open() && !self.flow.local_fin {
            let _ = self.emit(END, &[]);
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn never_a_wildcard_or_unidentified_remote() {
        let l = "10.0.9.1:51001".parse().unwrap();
        for ip in [
            "0.0.0.0:51001",
            "10.0.9.1:51001",
            "127.0.0.1:51001",
            "192.168.9.1:443",
            "[::1]:51001",
            "8.8.8.8:51001",
            "224.0.0.1:51001",
        ] {
            assert!(!private_pair(l, ip.parse().unwrap()));
        }
        assert!(private_pair(l, "192.168.9.1:53000".parse().unwrap()));
        for (local, peer) in [
            ("127.0.0.1:51001", "127.0.0.1:51003"),
            ("[::1]:51001", "[::1]:51003"),
            ("[2001:db8::1]:51001", "[fd00:ec2::254]:51003"),
            ("[2001:db8::1]:51001", "[fe80::1%1]:51003"),
            ("10.2.0.1:51001", "10.2.0.255:51003"),
        ] {
            assert!(!private_pair(local.parse().unwrap(), peer.parse().unwrap()));
        }
    }
}
