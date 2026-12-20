//! Synchronous rtnetlink for a single, nonpersistent TUN. No shell helpers.
//! Successful mutations belong to the TUN fd and disappear on its last close.
use std::{
    io,
    net::Ipv4Addr,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
};

const REQUEST: u16 = 1;
const ACK: u16 = 4;
const CREATE_EXCLUSIVE: u16 = 0x600;
const DUMP: u16 = 0x300;
const DONE: u16 = 3;
const ERROR: u16 = 2;

fn u16at(b: &[u8]) -> u16 {
    u16::from_ne_bytes([b[0], b[1]])
}
fn u32at(b: &[u8]) -> u32 {
    u32::from_ne_bytes(b[..4].try_into().unwrap())
}
fn attr(b: &mut Vec<u8>, ty: u16, value: [u8; 4]) {
    b.extend(8u16.to_ne_bytes());
    b.extend(ty.to_ne_bytes());
    b.extend(value);
}
pub(super) fn transact(
    ty: u16,
    flags: u16,
    body: &[u8],
    mut on: impl FnMut(u16, &[u8]) -> io::Result<()>,
) -> io::Result<()> {
    // SAFETY: new private route socket, one request, kernel destination (pid 0).
    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut req = ((16 + body.len()) as u32).to_ne_bytes().to_vec();
    req.extend(ty.to_ne_bytes());
    req.extend((REQUEST | flags).to_ne_bytes());
    req.extend(1u32.to_ne_bytes());
    req.extend(0u32.to_ne_bytes());
    req.extend(body);
    // SAFETY: kernel copies the initialized datagram synchronously.
    if unsafe { libc::send(fd.as_raw_fd(), req.as_ptr().cast(), req.len(), 0) }
        != req.len() as isize
    {
        return Err(io::Error::last_os_error());
    }
    let mut buf = vec![0u8; 65536];
    loop {
        let mut p = libc::pollfd {
            fd: fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: a single initialized pollfd and a live socket.
        let n = unsafe { libc::poll(&mut p, 1, 1500) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        if n == 0 || super::interrupted() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        // SAFETY: MSG_TRUNC reports excess without writing beyond this slice.
        let n = unsafe {
            libc::recv(
                fd.as_raw_fd(),
                buf.as_mut_ptr().cast(),
                buf.len(),
                libc::MSG_TRUNC,
            )
        };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut rest = buf.get(..n as usize).ok_or(io::ErrorKind::InvalidData)?;
        while rest.len() >= 16 {
            let len = u32at(rest) as usize;
            let msg = rest.get(16..len).ok_or(io::ErrorKind::InvalidData)?;
            if u32at(&rest[8..]) != 1 || u16at(&rest[6..]) & 16 != 0 {
                return Err(io::Error::other("interrupted route dump"));
            }
            match u16at(&rest[4..]) {
                ERROR | DONE => {
                    let code = if msg.len() >= 4 {
                        u32at(msg) as i32
                    } else if u16at(&rest[4..]) == DONE {
                        0
                    } else {
                        -libc::EINVAL
                    };
                    return if code == 0 {
                        Ok(())
                    } else {
                        Err(io::Error::from_raw_os_error(code.saturating_neg()))
                    };
                }
                t => on(t, msg)?,
            }
            rest = rest
                .get(len.next_multiple_of(4)..)
                .ok_or(io::ErrorKind::InvalidData)?;
        }
        if !rest.is_empty() {
            return Err(io::ErrorKind::InvalidData.into());
        }
    }
}
fn clear_route(r: &[u8], pair: [Ipv4Addr; 2]) -> io::Result<()> {
    if r.len() < 12 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    if r[0] != libc::AF_INET as u8 || r[1] == 0 {
        return Ok(());
    }
    if r[1] > 32 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mask = u32::MAX << (32 - r[1]);
    let mut rest = &r[12..];
    while rest.len() >= 4 {
        let n = u16at(rest) as usize;
        let payload = rest.get(4..n).ok_or(io::ErrorKind::InvalidData)?;
        if u16at(&rest[2..]) == libc::RTA_DST {
            let dst =
                u32::from_be_bytes(payload.try_into().map_err(|_| io::ErrorKind::InvalidData)?);
            if pair.iter().any(|ip| u32::from(*ip) & mask == dst & mask) {
                return Err(io::Error::other(
                    "virtual addresses overlap an existing route",
                ));
            }
            return Ok(());
        }
        rest = rest
            .get(n.next_multiple_of(4)..)
            .ok_or(io::ErrorKind::InvalidData)?;
    }
    Err(io::ErrorKind::InvalidData.into())
}
pub(super) fn check(pair: [Ipv4Addr; 2]) -> io::Result<()> {
    let mut msg = [0; 12];
    msg[0] = libc::AF_INET as u8;
    transact(libc::RTM_GETROUTE, DUMP, &msg, |kind, r| {
        if kind != libc::RTM_NEWROUTE {
            return Err(io::ErrorKind::InvalidData.into());
        }
        clear_route(r, pair)
    })
}
pub(super) fn configure(name: &str, local: Ipv4Addr, peer: Ipv4Addr) -> io::Result<()> {
    let name = std::ffi::CString::new(name)?;
    // SAFETY: NUL terminated interface just created by the caller.
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    if index == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut addr = vec![libc::AF_INET as u8, 32, 0, 0];
    addr.extend(index.to_ne_bytes());
    attr(&mut addr, libc::IFA_LOCAL, local.octets());
    attr(&mut addr, libc::IFA_ADDRESS, peer.octets());
    transact(libc::RTM_NEWADDR, ACK | CREATE_EXCLUSIVE, &addr, |_, _| {
        Ok(())
    })?;
    let mut l = vec![0; 4];
    l.extend(index.to_ne_bytes());
    l.extend(libc::IFF_UP.to_ne_bytes());
    l.extend(libc::IFF_UP.to_ne_bytes());
    attr(&mut l, libc::IFLA_MTU, 1280u32.to_ne_bytes());
    transact(libc::RTM_NEWLINK, ACK, &l, |_, _| Ok(()))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn existing_or_malformed_routes_fail_closed() {
        let pair = [Ipv4Addr::new(10, 233, 0, 1), Ipv4Addr::new(10, 233, 0, 2)];
        let mut msg = vec![0; 12];
        msg[0] = 2;
        assert!(clear_route(&msg, pair).is_ok());
        msg[1] = 24;
        assert!(clear_route(&msg, pair).is_err());
        attr(&mut msg, libc::RTA_DST, [10, 233, 0, 0]);
        assert!(clear_route(&msg, pair).is_err());
        msg[18] = 1;
        assert!(clear_route(&msg, pair).is_ok());
        msg[12] = 0;
        assert!(clear_route(&msg, pair).is_err());
    }
}
