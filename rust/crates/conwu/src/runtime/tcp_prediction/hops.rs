use socket2::{Domain, Protocol, Socket, Type};
use std::{
    io,
    mem::MaybeUninit,
    net::{Ipv4Addr, SocketAddrV4},
    time::{Duration, Instant},
};
use tokio_util::sync::CancellationToken;

const MAX_HOPS: u8 = 8;
const HOP_WAIT: Duration = Duration::from_millis(140);
pub(super) const UNKNOWN_HOPS_TTL: u8 = 5;

pub(super) async fn estimate(
    local: Ipv4Addr,
    observer: Ipv4Addr,
    stop: &CancellationToken,
) -> Option<u8> {
    if local.is_loopback() || observer.is_loopback() {
        return None;
    }
    let stop = stop.clone();
    tokio::task::spawn_blocking(move || probe(local, observer, &stop).ok().flatten())
        .await
        .ok()
        .flatten()
}

fn probe(local: Ipv4Addr, observer: Ipv4Addr, stop: &CancellationToken) -> io::Result<Option<u8>> {
    let socket = Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::ICMPV4))?;
    socket.bind(&SocketAddrV4::new(local, 0).into())?;
    let observer_address = SocketAddrV4::new(observer, 0).into();
    let mut request = conwu_core::crypto::random::<16>();
    request[..2].copy_from_slice(&[8, 0]);
    let base = u16::from_be_bytes([request[6], request[7]]);
    for ttl in 1..=MAX_HOPS {
        if stop.is_cancelled() {
            return Ok(None);
        }
        request[2..4].fill(0);
        request[6..8].copy_from_slice(&base.wrapping_add(u16::from(ttl)).to_be_bytes());
        let checksum = checksum(&request);
        request[2..4].copy_from_slice(&checksum.to_be_bytes());
        socket.set_ttl_v4(u32::from(ttl))?;
        socket.send_to(&request, &observer_address)?;
        let deadline = Instant::now() + HOP_WAIT;
        let mut receive = [MaybeUninit::uninit(); 512];
        while let Some(remaining) = deadline.checked_duration_since(Instant::now()) {
            socket.set_read_timeout(Some(remaining.max(Duration::from_millis(1))))?;
            let count = match socket.recv(&mut receive) {
                Ok(count) => count,
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    break;
                }
                Err(error) => return Err(error),
            };
            // recv initialized exactly this many bytes.
            let packet =
                unsafe { std::slice::from_raw_parts(receive.as_ptr().cast::<u8>(), count) };
            if let Some(source) = confirmed_hop(packet, local, observer, &request) {
                if crate::discovery::public(source.into()) {
                    return Ok(Some(if source == observer { ttl } else { ttl + 1 }));
                }
                break;
            }
        }
    }
    Ok(None)
}

fn checksum(bytes: &[u8; 16]) -> u16 {
    let sum: u32 = bytes
        .chunks_exact(2)
        .map(|word| u32::from(u16::from_be_bytes([word[0], word[1]])))
        .sum();
    let folded = (sum & 0xffff) + (sum >> 16);
    !((folded + (folded >> 16)) as u16)
}

fn icmp_v4(packet: &[u8]) -> Option<(Ipv4Addr, Ipv4Addr, &[u8])> {
    let header = packet.get(..20)?;
    let length = usize::from(header[0] & 15) * 4;
    if header[0] >> 4 != 4 || length < 20 || header[9] != 1 {
        return None;
    }
    Some((
        Ipv4Addr::new(header[12], header[13], header[14], header[15]),
        Ipv4Addr::new(header[16], header[17], header[18], header[19]),
        packet.get(length..)?,
    ))
}

fn confirmed_hop(
    packet: &[u8],
    local: Ipv4Addr,
    observer: Ipv4Addr,
    request: &[u8; 16],
) -> Option<Ipv4Addr> {
    let (source, target, message) = icmp_v4(packet)?;
    if target != local {
        return None;
    }
    match message.get(..2)? {
        [0, 0] if source == observer && message.get(4..16)? == &request[4..] => Some(source),
        [11, 0] => {
            let (quoted_source, quoted_target, quoted) = icmp_v4(message.get(8..)?)?;
            (quoted_source == local
                && quoted_target == observer
                && quoted.get(..2)? == [8, 0]
                && quoted.get(4..8)? == &request[4..8])
                .then_some(source)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packet(source: Ipv4Addr, target: Ipv4Addr, body: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0; 20];
        bytes[0] = 0x45;
        bytes[9] = 1;
        bytes[12..16].copy_from_slice(&source.octets());
        bytes[16..20].copy_from_slice(&target.octets());
        bytes.extend_from_slice(body);
        bytes
    }

    #[test]
    fn ttl_exceeded_matches_only_the_active_probe() {
        let local = Ipv4Addr::new(10, 0, 0, 2);
        let observer = Ipv4Addr::new(192, 0, 2, 2);
        let gateway = Ipv4Addr::new(10, 0, 0, 1);
        let probe = [8, 0, 0, 0, 13, 6, 11, 3, 5, 9, 10, 8, 4, 2, 1, 7];
        let mut expired = vec![11, 0, 0, 0, 0, 0, 0, 0];
        expired.extend(packet(local, observer, &probe[..8]));
        assert_eq!(
            confirmed_hop(&packet(gateway, local, &expired), local, observer, &probe),
            Some(gateway)
        );
        expired[35] ^= 1;
        assert_eq!(
            confirmed_hop(&packet(gateway, local, &expired), local, observer, &probe),
            None
        );
    }
}
