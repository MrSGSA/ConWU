//! CT data units stay opaque here. A carrier owns one authenticated peer,
//! never selects a new destination from untrusted input, and must bound each
//! receive wait so the session owner can cancel without a helper process.
use std::{io, net::UdpSocket};

#[derive(Clone, Copy, Debug, Default)]
pub struct LinkCounters {
    pub frames: u64,
    pub bytes: u64,
    pub drops: u32,
}

pub trait DatagramCarrier: Send {
    /// One CT record per datagram. No stream emulation or partial sends.
    fn send(&mut self, data: &[u8]) -> io::Result<usize>;
    fn recv(&mut self, buffer: &mut [u8]) -> io::Result<usize>;
    fn reader(&self) -> io::Result<Box<dyn DatagramCarrier>>;
    /// Event-loop mode is opt-in; a carrier that cannot promise it must reject it.
    fn nonblocking(&self) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }
    fn counters(&self, _rx: bool) -> io::Result<Option<LinkCounters>> {
        Ok(None)
    }
}

pub struct StandardUdp(
    UdpSocket,
    Option<(std::net::SocketAddr, std::net::SocketAddr)>,
);
impl StandardUdp {
    /// Only used after the H-bound path check proved both directions.
    /// Receive and transmit endpoints may differ under EDM with EIF/ADF.
    pub(crate) fn pinned(
        socket: UdpSocket,
        tx: std::net::SocketAddr,
        rx: std::net::SocketAddr,
    ) -> io::Result<Self> {
        if tx == rx {
            socket.connect(tx)?;
            return Self::connected(socket);
        }
        if tx.ip() != rx.ip()
            || !crate::nat::unicast(tx.ip())
            || !crate::nat::media_port(tx.port())
            || !crate::nat::media_port(rx.port())
            || socket.local_addr()?.is_ipv4() != rx.is_ipv4()
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(Self(socket, Some((tx, rx))))
    }
    pub fn connected(socket: UdpSocket) -> io::Result<Self> {
        let peer = socket.peer_addr()?;
        let local = socket.local_addr()?;
        if matches!(peer.ip(),std::net::IpAddr::V4(a) if a.is_broadcast() || a.octets()[0]==0 || a.octets()[0]>=224)
            || matches!(peer.ip(),std::net::IpAddr::V6(a) if a.to_ipv4_mapped().is_some())
            || peer.ip().is_multicast()
            || peer.ip().is_unspecified()
            || local.ip().is_unspecified()
            || peer == local
            || peer.port() == 0
            || local.is_ipv6() != peer.is_ipv6()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "fixed unicast UDP peer required",
            ));
        }
        socket.set_read_timeout(Some(std::time::Duration::from_millis(25)))?;
        socket.set_write_timeout(Some(std::time::Duration::from_millis(100)))?;
        Ok(Self(socket, None))
    }
}
impl DatagramCarrier for StandardUdp {
    fn nonblocking(&self) -> io::Result<()> {
        self.0.set_nonblocking(true)
    }
    fn send(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.is_empty() || data.len() > crate::wire::WIRE_MAX {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid CT record size",
            ));
        }
        self.1
            .map_or_else(|| self.0.send(data), |(tx, _)| self.0.send_to(data, tx))
    }
    fn recv(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        // Keep room for a sentinel byte. Truncated records must not validate
        // as a shorter authentic prefix on platforms returning a short read.
        if buffer.len() <= crate::wire::WIRE_MAX {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "short UDP read buffer",
            ));
        }
        let received = if let Some((_, rx)) = self.1 {
            self.0
                .recv_from(buffer)
                .map(|(n, peer)| if peer == rx { n } else { 0 })
        } else {
            self.0.recv(buffer)
        };
        match received {
            Ok(n) if n > crate::wire::WIRE_MAX => Ok(0),
            #[cfg(windows)]
            Err(e) if e.raw_os_error() == Some(10040) => Ok(0),
            r => r,
        }
    }
    fn reader(&self) -> io::Result<Box<dyn DatagramCarrier>> {
        Ok(Box::new(Self(self.0.try_clone()?, self.1)))
    }
}
#[cfg(target_os = "linux")]
impl DatagramCarrier for conwutun_platform::FixtureLink {
    fn send(&mut self, b: &[u8]) -> io::Result<usize> {
        Self::send(self, b)
    }
    fn recv(&mut self, b: &mut [u8]) -> io::Result<usize> {
        Self::recv(self, b)
    }
    fn reader(&self) -> io::Result<Box<dyn DatagramCarrier>> {
        Ok(Box::new(Self::reader(self)?))
    }
    fn counters(&self, rx: bool) -> io::Result<Option<LinkCounters>> {
        Ok(Some(LinkCounters {
            frames: self.frames,
            bytes: self.bytes,
            drops: if rx { self.drops()? } else { 0 },
        }))
    }
}

/// A hosted carrier can supply a pair of bounded callbacks, e.g. queues owned
/// by another in-process transport. Reader clones share a single receive queue.
type Tx = std::sync::Arc<dyn Fn(&[u8]) -> io::Result<usize> + Send + Sync>;
type Rx = std::sync::Arc<dyn Fn(&mut [u8]) -> io::Result<usize> + Send + Sync>;
#[derive(Clone)]
pub struct PacketPort {
    tx: Tx,
    rx: Rx,
}
impl PacketPort {
    pub fn new(
        tx: impl Fn(&[u8]) -> io::Result<usize> + Send + Sync + 'static,
        rx: impl Fn(&mut [u8]) -> io::Result<usize> + Send + Sync + 'static,
    ) -> Self {
        Self {
            tx: std::sync::Arc::new(tx),
            rx: std::sync::Arc::new(rx),
        }
    }
}
impl DatagramCarrier for PacketPort {
    fn send(&mut self, data: &[u8]) -> io::Result<usize> {
        let n = (self.tx)(data)?;
        if n != data.len() {
            return Err(io::ErrorKind::WriteZero.into());
        }
        Ok(n)
    }
    fn recv(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let n = (self.rx)(buffer)?;
        if n > buffer.len() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(n)
    }
    fn reader(&self) -> io::Result<Box<dyn DatagramCarrier>> {
        Ok(Box::new(self.clone()))
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn connected_peer_limits_and_release() -> io::Result<()> {
        for ip in ["127.0.0.1", "::1"] {
            let a = UdpSocket::bind((ip, 0))?;
            let b = UdpSocket::bind((ip, 0))?;
            let other = UdpSocket::bind((ip, 0))?;
            let addr = a.local_addr()?;
            a.connect(b.local_addr()?)?;
            b.connect(addr)?;
            let mut endpoint = StandardUdp::connected(a)?;
            let mut reader = endpoint.reader()?;
            let mut buf = [0; crate::wire::WIRE_MAX + 1];
            assert!(reader.recv(&mut buf[..60]).is_err());
            assert!(endpoint.send(&buf).is_err());
            other.send_to(b"uninvited", addr)?;
            b.send(b"right")?;
            assert_eq!(reader.recv(&mut buf)?, 5);
            assert_eq!(&buf[..5], b"right");
            b.send(&buf)?;
            assert_eq!(reader.recv(&mut buf)?, 0);
            assert!(matches!(
                reader.recv(&mut buf).unwrap_err().kind(),
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
            ));
            drop(reader);
            drop(endpoint);
            drop(UdpSocket::bind(addr)?);
        }
        Ok(())
    }
    #[test]
    fn udp_budget_counts_both_families() -> anyhow::Result<()> {
        use crate::{channel::Pair, wire::Profile};
        for p in [Profile::DFast, Profile::DStealth] {
            let mut pair = Pair::lab(p)?;
            for (v6, outer) in [(false, 28), (true, 48)] {
                let ch = &mut pair.ends[0];
                assert_eq!(ch.set_udp_budget(1280, v6)?, 1280 - outer - p.ct_cost());
                assert_eq!(ch.outer_bytes(v6), outer);
                assert_eq!(ch.set_udp_budget(1500, v6)?, 1280);
            }
        }
        assert!(
            Pair::lab(Profile::TF)?.ends[0]
                .set_udp_budget(1500, false)
                .is_err()
        );
        Ok(())
    }
    #[test]
    fn unconnected_socket_and_broken_callback_contracts_fail() -> io::Result<()> {
        assert!(StandardUdp::connected(UdpSocket::bind("127.0.0.1:0")?).is_err());
        let mut p = PacketPort::new(|_| Ok(1), |s| Ok(s.len() + 1));
        assert!(p.send(b"abc").is_err());
        assert!(p.reader()?.recv(&mut [0; 8]).is_err());
        Ok(())
    }
}
