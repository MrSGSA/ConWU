//! Receive-only AF_PACKET meter. The socket and byte buffer never leave this
//! module. There is no injection method, arbitrary adapter or promiscuous mode.
use std::{
    fs, io,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
};

pub(super) mod ring;
fn matches_lab(head: &[u8], proto: u8, port: u16) -> bool {
    head.len() >= 24
        && head[0] == 0x45
        && head[9] == proto
        && head[12..20] == [192, 0, 2, 1, 192, 0, 2, 2]
        && head[22..24] == port.to_be_bytes()
}
pub struct PacketMeter {
    ring: Option<ring::Ring>,
    fd: OwnedFd,
    port: u16,
    proto: u8,
}
impl PacketMeter {
    pub fn new(port: u16, is_udp: bool, mmap: bool) -> io::Result<Self> {
        let devices = fs::read_to_string("/proc/net/dev")?;
        let names = devices
            .lines()
            .filter_map(|line| line.split_once(':').map(|p| p.0.trim()))
            .collect::<Vec<_>>();
        let route = fs::read_to_string("/proc/net/route")?;
        if names.len() != 2
            || !names.contains(&"ctsvc0")
            || !names.contains(&"lo")
            || !route
                .lines()
                .any(|s| s.starts_with("ctsvc0") && s.split_whitespace().nth(1) == Some("000200C0"))
            || route
                .lines()
                .any(|s| s.split_whitespace().nth(1) == Some("00000000"))
            || fs::read_link("/proc/1/ns/net")? == fs::read_link("/proc/self/ns/net")?
        {
            return Err(io::Error::other(
                "expected isolated ctsvc0 lab without default route",
            ));
        }
        // SAFETY: constant NUL-terminated adapter name. Protocol 0 receives nothing
        // until the socket is bound to this specific test interface.
        let index = unsafe { libc::if_nametoindex(c"ctsvc0".as_ptr()) };
        if index == 0 {
            return Err(io::Error::last_os_error());
        }
        let raw = unsafe {
            libc::socket(
                libc::AF_PACKET,
                libc::SOCK_DGRAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                0,
            )
        };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: sole owner of a fresh descriptor. A sockaddr_ll consists only
        // of integer fields. bind copies its contents before returning.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let ring = mmap.then(|| ring::Ring::new(&fd)).transpose()?;
        let mut addr: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
        addr.sll_family = libc::AF_PACKET as u16;
        addr.sll_ifindex = index as i32;
        addr.sll_protocol = (libc::ETH_P_IP as u16).to_be();
        let rc = unsafe {
            libc::bind(
                fd.as_raw_fd(),
                (&addr as *const libc::sockaddr_ll).cast(),
                size_of_val(&addr) as _,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            ring,
            fd,
            port,
            proto: if is_udp { 17 } else { 6 },
        })
    }
    /// Drain a bounded batch. Count only generator -> receiver IPv4 traffic.
    pub fn batch(&mut self) -> io::Result<(u64, u64)> {
        let mut poll = libc::pollfd {
            fd: self.fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: the borrowed socket and single poll descriptor outlive poll.
        let rc = unsafe { libc::poll(&mut poll, 1, 10) };
        if rc < 0 {
            let e = io::Error::last_os_error();
            return if e.kind() == io::ErrorKind::Interrupted {
                Ok((0, 0))
            } else {
                Err(e)
            };
        }
        let mut stats = (0, 0);
        if rc == 0 {
            return Ok(stats);
        }
        if let Some(ring) = &mut self.ring {
            return ring.drain(self.port, self.proto);
        }
        let mut head = [0u8; 96];
        for _ in 0..128 {
            // SAFETY: bounded mutable prefix. MSG_TRUNC returns the full size
            // even when only the header is copied. No payload is exported.
            let n = unsafe {
                libc::recv(
                    self.fd.as_raw_fd(),
                    head.as_mut_ptr().cast(),
                    head.len(),
                    libc::MSG_TRUNC,
                )
            };
            if n < 0 {
                let e = io::Error::last_os_error();
                match e.kind() {
                    io::ErrorKind::WouldBlock => break,
                    io::ErrorKind::Interrupted => continue,
                    _ => return Err(e),
                }
            }
            if n >= 28 && matches_lab(&head, self.proto, self.port) {
                stats.0 += 1;
                stats.1 += n as u64;
            }
        }
        Ok(stats)
    }
    pub fn drops(&self) -> io::Result<u32> {
        drops(&self.fd)
    }
}
pub(crate) fn drops(fd: &OwnedFd) -> io::Result<u32> {
    let mut counters = [0u32; 2];
    let mut len = size_of_val(&counters) as libc::socklen_t;
    // SAFETY: PACKET_STATISTICS v1 returns a pair of u32 counters.
    let rc = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_PACKET,
            libc::PACKET_STATISTICS,
            counters.as_mut_ptr().cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    if len != 8 {
        return Err(io::Error::other("unexpected packet statistics"));
    }
    Ok(counters[1])
}
