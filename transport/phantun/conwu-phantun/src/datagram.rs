use fake_tcp::{Socket, datagram::Ipv6Datagrams};
use std::{borrow::Cow, net::SocketAddr, time::Instant};

pub use fake_tcp::datagram::IPV6_MIN_MTU;
pub const MAX_DATAGRAM_IPV4: usize = 1460;
pub const MAX_DATAGRAM_IPV6: usize = 1440;

// The baseline IPv6 and TCP headers use 60 bytes on a Phantun data packet.
const IPV6_TCP_PAYLOAD: usize = IPV6_MIN_MTU - 60;

pub struct Datagrams {
    ipv6: Option<Box<Ipv6Datagrams>>,
}

impl Datagrams {
    pub fn new(peer: SocketAddr) -> Self {
        Self {
            ipv6: peer
                .is_ipv6()
                .then(|| Box::new(Ipv6Datagrams::new(IPV6_TCP_PAYLOAD, MAX_DATAGRAM_IPV6))),
        }
    }

    pub fn limit(&self) -> usize {
        if self.ipv6.is_some() {
            MAX_DATAGRAM_IPV6
        } else {
            MAX_DATAGRAM_IPV4
        }
    }

    pub async fn send(&mut self, socket: &Socket, datagram: &[u8]) -> Option<()> {
        if datagram.is_empty() || datagram.len() > self.limit() {
            return Some(());
        }
        let Some(ipv6) = &mut self.ipv6 else {
            return socket.send(datagram).await;
        };
        let (first, last) = ipv6.encode(datagram)?;
        socket.send(&first).await?;
        if let Some(last) = last {
            socket.send(&last).await?;
        }
        Some(())
    }

    pub fn receive<'a>(&mut self, packet: &'a [u8]) -> Option<Cow<'a, [u8]>> {
        match &mut self.ipv6 {
            Some(ipv6) => ipv6.decode(packet, Instant::now()),
            None => (!packet.is_empty()).then_some(Cow::Borrowed(packet)),
        }
    }
}
