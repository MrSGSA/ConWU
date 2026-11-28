//! Datagram framing shared by the IPv6 raw TCP carriers.

use std::{
    borrow::Cow,
    mem::size_of,
    time::{Duration, Instant},
};

pub const IPV6_MIN_MTU: usize = 1280;

const WHOLE: u8 = 0;
const FIRST: u8 = 1;
const LAST: u8 = 2;
const PART_HEADER: usize = 1 + size_of::<u32>();
const SLOTS: usize = 32;
const REASSEMBLY_TIMEOUT: Duration = Duration::from_secs(2);

pub struct Ipv6Datagrams {
    tcp_payload_limit: usize,
    datagram_limit: usize,
    next_id: u32,
    pending: [Option<Assembly>; SLOTS],
}

struct Assembly {
    id: u32,
    deadline: Instant,
    first: Option<Vec<u8>>,
    last: Option<Vec<u8>>,
}

impl Ipv6Datagrams {
    pub fn new(tcp_payload_limit: usize, datagram_limit: usize) -> Self {
        assert!((PART_HEADER + 1..=IPV6_MIN_MTU).contains(&tcp_payload_limit));
        assert!((1..=2 * (tcp_payload_limit - PART_HEADER)).contains(&datagram_limit));
        Self {
            tcp_payload_limit,
            datagram_limit,
            next_id: 0,
            pending: Default::default(),
        }
    }

    pub fn encode(&mut self, datagram: &[u8]) -> Option<(Vec<u8>, Option<Vec<u8>>)> {
        if !(1..=self.datagram_limit).contains(&datagram.len()) {
            return None;
        }
        if datagram.len() < self.tcp_payload_limit {
            return Some(([&[WHOLE], datagram].concat(), None));
        }
        let id = self.next_id.to_be_bytes();
        self.next_id = self.next_id.wrapping_add(1);
        let (first, last) = datagram.split_at(self.tcp_payload_limit - PART_HEADER);
        Some((
            [&[FIRST], &id[..], first].concat(),
            Some([&[LAST], &id[..], last].concat()),
        ))
    }

    pub fn decode<'a>(&mut self, packet: &'a [u8], now: Instant) -> Option<Cow<'a, [u8]>> {
        let (&tag, body) = packet.split_first()?;
        if tag == WHOLE {
            let whole_limit = (self.tcp_payload_limit - 1).min(self.datagram_limit);
            return (1..=whole_limit)
                .contains(&body.len())
                .then_some(Cow::Borrowed(body));
        }
        let part_limit = self.tcp_payload_limit - PART_HEADER;
        let last_limit = self.datagram_limit.saturating_sub(part_limit);
        let (id, data) = body.split_at_checked(size_of::<u32>())?;
        match tag {
            FIRST if last_limit >= PART_HEADER && data.len() == part_limit => {}
            LAST if (PART_HEADER..=last_limit).contains(&data.len()) => {}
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

    const TCP_PAYLOAD: usize = IPV6_MIN_MTU - 60;
    const MAX_DATAGRAM: usize = 1440;

    #[test]
    fn ipv6_packs_full_datagrams_within_the_minimum_mtu() {
        let now = Instant::now();
        for tcp_payload in [TCP_PAYLOAD, IPV6_MIN_MTU - 72] {
            let mut sender = Ipv6Datagrams::new(tcp_payload, MAX_DATAGRAM);
            let mut receiver = Ipv6Datagrams::new(tcp_payload, MAX_DATAGRAM);
            assert!(sender.encode(&[]).is_none());
            assert!(sender.encode(&[0; MAX_DATAGRAM + 1]).is_none());
            for size in [1, tcp_payload - 1, tcp_payload, MAX_DATAGRAM] {
                let payload: Vec<_> = (0..size).map(|index| index as u8).collect();
                let (first, last) = sender.encode(&payload).unwrap();
                assert!(first.len() <= tcp_payload);
                if let Some(last) = last {
                    assert!(last.len() <= tcp_payload);
                    assert!(receiver.decode(&last, now).is_none());
                }
                assert_eq!(receiver.decode(&first, now).unwrap().as_ref(), payload);
            }
        }
    }

    #[test]
    fn ipv6_rejects_malformed_and_expires_incomplete_datagrams() {
        let mut sender = Ipv6Datagrams::new(TCP_PAYLOAD, MAX_DATAGRAM);
        let mut receiver = Ipv6Datagrams::new(TCP_PAYLOAD, MAX_DATAGRAM);
        let now = Instant::now();
        let (first, last) = sender.encode(&[7; MAX_DATAGRAM]).unwrap();
        let last = last.unwrap();
        assert!(receiver.decode(&first[..first.len() - 1], now).is_none());
        assert!(receiver.pending.iter().all(Option::is_none));
        assert!(receiver.decode(&first, now).is_none());
        assert!(receiver.decode(&last, now + REASSEMBLY_TIMEOUT).is_none());
        assert!(receiver.decode(&first, now + REASSEMBLY_TIMEOUT).is_some());
    }

    #[test]
    fn ipv6_does_not_combine_parts_from_different_datagrams() {
        let mut sender = Ipv6Datagrams::new(TCP_PAYLOAD, MAX_DATAGRAM);
        let mut receiver = Ipv6Datagrams::new(TCP_PAYLOAD, MAX_DATAGRAM);
        let now = Instant::now();
        let (first, _) = sender.encode(&[7; MAX_DATAGRAM]).unwrap();
        assert!(receiver.decode(&first, now).is_none());
        sender.next_id = SLOTS as u32;
        let payload = [8; MAX_DATAGRAM];
        let (replacement, last) = sender.encode(&payload).unwrap();
        assert!(receiver.decode(&last.unwrap(), now).is_none());
        assert_eq!(
            receiver.decode(&replacement, now).unwrap().as_ref(),
            payload
        );
    }
}
