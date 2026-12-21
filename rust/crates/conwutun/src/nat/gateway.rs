//! Local, finite mappings only. Router replies are never routing evidence.
//! No multicast, wildcard port deletion, permanent leases or third-party MAP.
use super::media_port;
use anyhow::{Context, Result, bail, ensure};
use rand::{RngCore, rngs::OsRng};
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, UdpSocket},
    sync::mpsc::{self, RecvTimeoutError},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
mod igd;

const TIMEOUT: Duration = Duration::from_millis(250);
const RETRY: Duration = Duration::from_millis(500);
const LIFE: u32 = 180;
#[derive(Clone, Copy)]
struct Binding {
    ip: Ipv4Addr,
    router: Ipv4Addr,
    protocol: u8,
    internal: u16,
}
impl Binding {
    fn exchange(&self, port: u16, msg: &[u8], timeout: Duration) -> Result<Vec<u8>> {
        let s = UdpSocket::bind((self.ip, 0))?;
        s.set_ttl(1)?;
        s.connect((self.router, port))?;
        s.set_write_timeout(Some(TIMEOUT))?;
        ensure!(s.send(msg)? == msg.len());
        let mut response = [0u8; 4097];
        let end = std::time::Instant::now() + timeout;
        let n = loop {
            let left = end.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                return Err(std::io::Error::from(std::io::ErrorKind::TimedOut).into());
            }
            s.set_read_timeout(Some(left.min(TIMEOUT)))?;
            match s.recv(&mut response) {
                Ok(n) => break n,
                Err(e)
                    if !conwutun_platform::interrupted()
                        && matches!(
                            e.kind(),
                            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                        ) => {}
                Err(e) => return Err(e.into()),
            }
        };
        if n == response.len() {
            return Err(std::io::Error::from(std::io::ErrorKind::InvalidData).into());
        }
        Ok(response[..n].to_vec())
    }
    fn pcp(
        &self,
        nonce: [u8; 12],
        suggested: SocketAddrV4,
        life: u32,
        timeout: Duration,
    ) -> Result<(SocketAddrV4, u32)> {
        let mut msg = [0u8; 60];
        msg[..2].copy_from_slice(&[2, 1]);
        msg[4..8].copy_from_slice(&life.to_be_bytes());
        msg[8..24].copy_from_slice(&self.ip.to_ipv6_mapped().octets());
        msg[24..36].copy_from_slice(&nonce);
        msg[36] = self.protocol;
        msg[40..42].copy_from_slice(&self.internal.to_be_bytes());
        msg[42..44].copy_from_slice(&suggested.port().to_be_bytes());
        // RFC 6887 section 5: ::ffff:0:0 requests an IPv4 mapping.
        // A 16-byte zero field would request an IPv6 mapping instead.
        msg[44..].copy_from_slice(&suggested.ip().to_ipv6_mapped().octets());
        let r = self.exchange(5351, &msg, timeout)?;
        // A datagram truncated even before the result code is not
        // evidence of a denial. The router may have installed the MAP.
        if r.len() < 4 {
            return Err(std::io::Error::from(std::io::ErrorKind::InvalidData).into());
        }
        ensure!(r.starts_with(&[2, 129, 0, 0]), "PCP denial");
        if r.len() != 60 || r[24..42] != msg[24..42] {
            // A truncated positive reply may have left a live lease.
            return Err(std::io::Error::from(std::io::ErrorKind::InvalidData).into());
        }
        let assigned = u16::from_be_bytes(r[42..44].try_into()?);
        let seconds = u32::from_be_bytes(r[4..8].try_into()?);
        if (life == 0) != (seconds == 0) {
            return Err(std::io::Error::from(std::io::ErrorKind::InvalidData).into());
        }
        let raw: [u8; 16] = r[44..60].try_into()?;
        let ip = Ipv6Addr::from(raw)
            .to_ipv4_mapped()
            .unwrap_or(Ipv4Addr::UNSPECIFIED);
        Ok((SocketAddrV4::new(ip, assigned), seconds))
    }
    fn pmp(&self, external: u16, life: u32, timeout: Duration) -> Result<(u16, u32)> {
        let op = if self.protocol == 6 { 2 } else { 1 };
        let mut msg = [0u8; 12];
        msg[1] = op;
        msg[4..6].copy_from_slice(&self.internal.to_be_bytes());
        if life != 0 {
            msg[6..8].copy_from_slice(&external.to_be_bytes());
        }
        msg[8..].copy_from_slice(&life.to_be_bytes());
        let r = self.exchange(5351, &msg, timeout)?;
        if r.len() < 4 {
            return Err(std::io::Error::from(std::io::ErrorKind::InvalidData).into());
        }
        ensure!(r.starts_with(&[0, 128 + op, 0, 0]), "NAT-PMP denial");
        if r.len() != 16 || r[8..10] != msg[4..6] {
            return Err(std::io::Error::from(std::io::ErrorKind::InvalidData).into());
        }
        let seconds = u32::from_be_bytes(r[12..].try_into()?);
        if (life == 0) != (seconds == 0) {
            return Err(std::io::Error::from(std::io::ErrorKind::InvalidData).into());
        }
        Ok((u16::from_be_bytes(r[10..12].try_into()?), seconds))
    }
}

enum Method {
    Pcp([u8; 12], Ipv4Addr),
    Pmp,
    Igd(Box<igd::Control>),
}

struct Lease {
    binding: Binding,
    method: Method,
    external: u16,
    seconds: u32,
}
impl Lease {
    fn obtain(b: Binding) -> Result<Self> {
        ensure!(
            media_port(b.internal)
                && matches!(b.protocol, 6 | 17)
                && b.router.is_private()
                && b.ip != b.router
        );
        let mut nonce = [0; 12];
        OsRng.fill_bytes(&mut nonce);
        let any = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, b.internal);
        // One bounded retry after the initial RFC 6887 section 8.1 timer.
        let irt = Duration::from_millis(2700 + u64::from(OsRng.next_u32() % 601));
        let mut map = b.pcp(nonce, any, LIFE, irt);
        let uncertain = |err: &anyhow::Error| {
            err.downcast_ref::<std::io::Error>().is_some_and(|e| {
                matches!(
                    e.kind(),
                    std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::Interrupted
                        | std::io::ErrorKind::InvalidData
                )
            })
        };
        if map.as_ref().is_err_and(uncertain) {
            // A lost positive MAP response is indistinguishable from a
            // silent server. Reuse the ownership nonce. If retry also
            // fails, release only this nonce before trying another method.
            if !conwutun_platform::interrupted() {
                map = b.pcp(nonce, any, LIFE, RETRY);
            }
            if map.is_err() {
                Self::discard(b, Method::Pcp(nonce, *any.ip()));
            }
        }
        if let Ok((external, seconds)) = map {
            return Self {
                binding: b,
                method: Method::Pcp(nonce, *external.ip()),
                external: external.port(),
                seconds,
            }
            .checked();
        }
        ensure!(!conwutun_platform::interrupted());
        let mut pmp = b.pmp(b.internal, LIFE, TIMEOUT);
        if pmp.as_ref().is_err_and(uncertain) {
            // RFC 6886 keys the mapping by the internal IP, port and
            // transport. Both remain bound exclusively during acquisition.
            // Keep the same binding if the first acknowledgement was lost.
            if !conwutun_platform::interrupted() {
                pmp = b.pmp(b.internal, LIFE, RETRY);
            }
            if pmp.is_err() {
                // Internal port is nonzero. Never issue a delete-all.
                Self::discard(b, Method::Pmp);
            }
        }
        if let Ok((external, seconds)) = pmp {
            return Self {
                binding: b,
                method: Method::Pmp,
                external,
                seconds,
            }
            .checked();
        }
        ensure!(!conwutun_platform::interrupted());
        let control = igd::Control::discover(b, nonce)?;
        ensure!(control.free()?, "existing mapping");
        let mut lease = Self {
            binding: b,
            method: Method::Igd(Box::new(control)),
            external: b.internal,
            seconds: LIFE,
        };
        // Creating the guard first also handles interrupted verification.
        lease.renew(true)?;
        lease.checked()
    }
    // No mapping assigned to the caller. Give an inconclusive transaction
    // the same bounded two-attempt release as a confirmed lease. Only the
    // original PCP nonce or the still exclusively bound NAT-PMP tuple is
    // eligible. Do not try other addresses, ports or wildcard deletion.
    fn discard(binding: Binding, method: Method) {
        drop(Self {
            binding,
            method,
            external: binding.internal,
            seconds: 0,
        });
    }
    fn checked(self) -> Result<Self> {
        ensure!((30..=86400).contains(&self.seconds) && media_port(self.external));
        if let Method::Pcp(_, ip) = &self.method {
            ensure!(
                conwutun_platform::admission::unicast((*ip).into()),
                "wrong MAP family or address"
            );
        }
        Ok(self)
    }
    fn renew(&mut self, initial: bool) -> Result<()> {
        let b = self.binding;
        let (p, seconds) = match &self.method {
            Method::Pcp(nonce, ip) => {
                let (addr, seconds) =
                    b.pcp(*nonce, SocketAddrV4::new(*ip, self.external), LIFE, RETRY)?;
                ensure!(addr.ip() == ip, "gateway changed mapping address");
                (addr.port(), seconds)
            }
            Method::Pmp => b.pmp(self.external, LIFE, RETRY)?,
            Method::Igd(c) => (b.internal, c.add(initial)?),
        };
        if p != self.external {
            self.external = p;
            bail!("gateway changed mapping");
        }
        ensure!((30..=86400).contains(&seconds));
        self.seconds = seconds;
        Ok(())
    }
    fn close(&self) -> Result<()> {
        match &self.method {
            Method::Pcp(nonce, ip) => {
                self.binding
                    .pcp(*nonce, SocketAddrV4::new(*ip, self.external), 0, TIMEOUT)?;
            }
            Method::Pmp => {
                self.binding.pmp(self.external, 0, TIMEOUT)?;
            }
            Method::Igd(c) => c.remove()?,
        }
        Ok(())
    }
    fn name(&self) -> &'static str {
        match self.method {
            Method::Pcp(..) => "pcp",
            Method::Pmp => "nat_pmp",
            Method::Igd(_) => "upnp_igd",
        }
    }
}
impl Drop for Lease {
    fn drop(&mut self) {
        if self.close().is_err() {
            let _ = self.close();
        }
    }
}

pub(crate) struct Guard {
    local: SocketAddr,
    tx: mpsc::Sender<u8>,
    worker: Option<JoinHandle<()>>,
    pub methods: Vec<&'static str>,
}
impl Guard {
    pub fn retain(&self, local: SocketAddr, udp: bool) {
        // A winning IPv6 path or a different local source from a signed
        // batch no longer owns the port for which this lease was obtained.
        let _ = self.tx.send(if local != self.local {
            0
        } else if udp {
            17
        } else {
            6
        });
    }
    pub fn request(source: IpAddr, observer: IpAddr, port: u16, udp: bool) -> Option<Self> {
        let (IpAddr::V4(ip), IpAddr::V4(dest)) = (source, observer) else {
            return None;
        };
        let router = conwutun_platform::private_gateway(ip, dest)?;
        let addr = SocketAddr::new(ip.into(), port);
        // Never ask a gateway to expose a port already owned by a different
        // process. Binding without listen does not create a TCP service.
        let tcp = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).ok()?;
        tcp.bind(&addr.into()).ok()?;
        let datagram = udp.then(|| UdpSocket::bind(addr).ok()).flatten();
        let mut owned = Vec::new();
        for protocol in [6, 17] {
            if protocol == 17 && datagram.is_none() || conwutun_platform::interrupted() {
                break;
            }
            if let Ok(lease) = Lease::obtain(Binding {
                ip,
                router,
                protocol,
                internal: port,
            }) {
                let due = Instant::now() + Duration::from_secs(u64::from(lease.seconds / 2));
                owned.push((lease, due));
            }
        }
        if owned.is_empty() {
            return None;
        }
        let methods = owned.iter().map(|(l, _)| l.name()).collect();
        let (tx, rx) = mpsc::channel();
        let worker = thread::Builder::new()
            .name("ct-lease".into())
            .spawn(move || {
                // Each grant has its own clock. Selecting a path or waiting
                // for a second router response cannot defer the first renewal.
                while let Some(next) = owned.iter().map(|(_, due)| *due).min() {
                    match rx.recv_timeout(next.saturating_duration_since(Instant::now())) {
                        Ok(0) | Err(RecvTimeoutError::Disconnected) => break,
                        Ok(protocol) => owned.retain(|(l, _)| l.binding.protocol == protocol),
                        Err(RecvTimeoutError::Timeout) => owned.retain_mut(|(l, due)| {
                            if Instant::now() < *due {
                                return true;
                            }
                            if l.renew(false).is_err() {
                                return false;
                            }
                            *due = Instant::now() + Duration::from_secs(u64::from(l.seconds / 2));
                            true
                        }),
                    }
                }
            })
            .ok()?;
        Some(Self {
            local: addr,
            tx,
            worker: Some(worker),
            methods,
        })
    }
}
impl Drop for Guard {
    fn drop(&mut self) {
        let _ = self.tx.send(0);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}
