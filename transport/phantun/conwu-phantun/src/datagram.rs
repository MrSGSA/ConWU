use fake_tcp::Socket;
use std::{
    borrow::Cow,
    mem::size_of,
    net::SocketAddr,
    time::{Duration, Instant},
};

pub const MAX_DATAGRAM_IPV4: usize = 1460;
pub const MAX_DATAGRAM_IPV6: usize = 1440;
pub const IPV6_MIN_MTU: usize = 1280;

// The baseline IPv6 and TCP headers use 60 bytes on a Phantun data packet.
const IPV6_TCP_PAYLOAD: usize = IPV6_MIN_MTU - 60;
const WHOLE: u8 = 0;
const FIRST: u8 = 1;
const LAST: u8 = 2;
const WHOLE_LIMIT: usize = IPV6_TCP_PAYLOAD - 1;
const PART_HEADER: usize = 1 + size_of::<u32>();
const PART_LIMIT: usize = IPV6_TCP_PAYLOAD - PART_HEADER;
const LAST_MIN: usize = WHOLE_LIMIT + 1 - PART_LIMIT;
const LAST_MAX: usize = MAX_DATAGRAM_IPV6 - PART_LIMIT;
const SLOTS: usize = 32;
const REASSEMBLY_TIMEOUT: Duration = Duration::from_secs(2);

pub struct Datagrams {
    ipv6: Option<Box<Ipv6>>,
}

impl Datagrams {
    pub fn new(peer: SocketAddr) -> Self {
        Self {
            ipv6: peer.is_ipv6().then(|| Box::new(Ipv6::default())),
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
        let (first, last) = ipv6.encode(datagram);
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

#[derive(Default)]
struct Ipv6 {
    next_id: u32,
    pending: [Option<Assembly>; SLOTS],
}

struct Assembly {
    id: u32,
    deadline: Instant,
    first: Option<Vec<u8>>,
    last: Option<Vec<u8>>,
}

impl Ipv6 {
    fn encode(&mut self, datagram: &[u8]) -> (Vec<u8>, Option<Vec<u8>>) {
        if datagram.len() <= WHOLE_LIMIT {
            return ([&[WHOLE], datagram].concat(), None);
        }
        let id = self.next_id.to_be_bytes();
        self.next_id = self.next_id.wrapping_add(1);
        let (first, last) = datagram.split_at(PART_LIMIT);
        (
            [&[FIRST], &id[..], first].concat(),
            Some([&[LAST], &id[..], last].concat()),
        )
    }

    fn decode<'a>(&mut self, packet: &'a [u8], now: Instant) -> Option<Cow<'a, [u8]>> {
        let (&tag, body) = packet.split_first()?;
        if tag == WHOLE {
            return (1..=WHOLE_LIMIT)
                .contains(&body.len())
                .then_some(Cow::Borrowed(body));
        }
        let (id, data) = body.split_at_checked(size_of::<u32>())?;
        match tag {
            FIRST if data.len() == PART_LIMIT => {}
            LAST if (LAST_MIN..=LAST_MAX).contains(&data.len()) => {}
            _ => return None,
        }
        let id = u32::from_be_bytes(id.try_into().ok()?);
        let slot = &mut self.pending[id as usize % SLOTS];
        if slot
            .as_ref()
            .is_none_or(|assembly| assembly.id != id || assembly.deadline <= now)
        {
            *slot = Some(Assembly {
                id,
                deadline: now + REASSEMBLY_TIMEOUT,
                first: None,
                last: None,
            });
        }
        let assembly = slot.as_mut()?;
        let part = if tag == FIRST {
            &mut assembly.first
        } else {
            &mut assembly.last
        };
        part.get_or_insert_with(|| data.to_vec());
        if assembly.first.is_none() || assembly.last.is_none() {
            return None;
        }
        let assembly = slot.take()?;
        let mut datagram = assembly.first?;
        datagram.extend(assembly.last?);
        Some(Cow::Owned(datagram))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv6_packs_full_datagrams_within_the_minimum_mtu() {
        let mut sender = Ipv6::default();
        let mut receiver = Ipv6::default();
        let now = Instant::now();
        for size in [1, WHOLE_LIMIT, WHOLE_LIMIT + 1, MAX_DATAGRAM_IPV6] {
            let payload: Vec<_> = (0..size).map(|index| index as u8).collect();
            let (first, last) = sender.encode(&payload);
            assert!(first.len() <= IPV6_TCP_PAYLOAD);
            if let Some(last) = last {
                assert!(last.len() <= IPV6_TCP_PAYLOAD);
                assert!(receiver.decode(&last, now).is_none());
            }
            assert_eq!(receiver.decode(&first, now).unwrap().as_ref(), payload);
        }
    }

    #[test]
    fn ipv6_rejects_malformed_and_expires_incomplete_datagrams() {
        let mut sender = Ipv6::default();
        let mut receiver = Ipv6::default();
        let now = Instant::now();
        let (first, last) = sender.encode(&[7; MAX_DATAGRAM_IPV6]);
        let last = last.unwrap();
        assert!(receiver.decode(&first[..first.len() - 1], now).is_none());
        assert!(receiver.pending.iter().all(Option::is_none));
        assert!(receiver.decode(&first, now).is_none());
        assert!(receiver.decode(&last, now + REASSEMBLY_TIMEOUT).is_none());
        assert!(receiver.decode(&first, now + REASSEMBLY_TIMEOUT).is_some());
    }

    #[test]
    fn ipv6_does_not_combine_parts_from_different_datagrams() {
        let mut sender = Ipv6::default();
        let mut receiver = Ipv6::default();
        let now = Instant::now();
        let (first, _) = sender.encode(&[7; MAX_DATAGRAM_IPV6]);
        assert!(receiver.decode(&first, now).is_none());
        sender.next_id = SLOTS as u32;
        let payload = [8; MAX_DATAGRAM_IPV6];
        let (replacement, last) = sender.encode(&payload);
        assert!(receiver.decode(&last.unwrap(), now).is_none());
        assert_eq!(
            receiver.decode(&replacement, now).unwrap().as_ref(),
            payload
        );
    }
}
