//! Linux desktop media. Exclusive TCP ports owned by this process, one
//! non-promiscuous ETH_P_IP/IPV6 datagram socket and one TPACKET_V2 RX ring.
//! No changes to nftables/iptables, sysctls, or other processes' sockets.
use super::{Pair, Tun};
use crate::{
    link_linux::transact,
    packet::{drops, ring::Ring},
};
use std::{
    io,
    net::{IpAddr, TcpListener, TcpStream, UdpSocket},
    os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
    time::Duration,
};

fn poll(fd: RawFd, tun: Option<&Tun>, delay: Duration) -> io::Result<()> {
    if delay.is_zero() {
        return Ok(());
    }
    let mut list = [fd, tun.map_or(-1, |t| t.0.as_raw_fd())].map(|fd| libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    });
    let t = libc::timespec {
        tv_sec: delay.as_secs() as _,
        tv_nsec: delay.subsec_nanos() as _,
    };
    // SAFETY: two borrowed live descriptors (-1 is ignored), finite timeout.
    let rc = unsafe { libc::ppoll(list.as_mut_ptr(), 2, &t, std::ptr::null()) };
    if rc < 0 {
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
    if list
        .iter()
        .any(|p| p.revents & (libc::POLLNVAL | libc::POLLHUP) != 0)
    {
        return Err(io::ErrorKind::BrokenPipe.into());
    }
    Ok(())
}
pub struct UdpWait(UdpSocket);
impl UdpWait {
    pub fn new(udp: &UdpSocket) -> io::Result<Self> {
        let (level, opt) = if udp.local_addr()?.is_ipv4() {
            (libc::IPPROTO_IP, libc::IP_MTU_DISCOVER)
        } else {
            (libc::IPPROTO_IPV6, libc::IPV6_MTU_DISCOVER)
        };
        let v = libc::IP_PMTUDISC_DO;
        // SAFETY: an int option on this connected UDP reference socket only.
        if unsafe { libc::setsockopt(udp.as_raw_fd(), level, opt, (&v as *const i32).cast(), 4) }
            != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(udp.try_clone()?))
    }
    pub fn wait(&mut self, tun: Option<&Tun>, d: Duration) -> io::Result<()> {
        poll(self.0.as_raw_fd(), tun, d)
    }
}

fn attribute(mut a: &[u8], kind: u16) -> Option<&[u8]> {
    while a.len() >= 4 {
        let n = u16::from_ne_bytes([a[0], a[1]]) as usize;
        let v = a.get(4..n)?;
        if u16::from_ne_bytes([a[2], a[3]]) == kind {
            return Some(v);
        }
        a = a.get(n.next_multiple_of(4)..)?;
    }
    None
}
fn ip_bytes(ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(v) => v.octets().to_vec(),
        IpAddr::V6(v) => v.octets().to_vec(),
    }
}
pub fn route_mtu(ctrl: &TcpStream) -> io::Result<usize> {
    let v6 = ctrl.local_addr()?.is_ipv6();
    let mtu_opt = if v6 {
        (libc::IPPROTO_IPV6, libc::IPV6_MTU)
    } else {
        (libc::IPPROTO_IP, libc::IP_MTU)
    };
    let mut mtu = 0i32;
    let mut len = 4;
    // SAFETY: read only the route MTU of the already connected TCP socket.
    if unsafe {
        libc::getsockopt(
            ctrl.as_raw_fd(),
            mtu_opt.0,
            mtu_opt.1,
            (&mut mtu as *mut i32).cast(),
            &mut len,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    usize::try_from(mtu).map_err(|_| io::ErrorKind::InvalidData.into())
}
// Resolve a single kernel-selected route after mutual TCP authorization.
// No ARP/NDP generation, no peer-provided interface index or next hop.
fn destination(pair: Pair) -> io::Result<libc::sockaddr_ll> {
    let v6 = pair.local.is_ipv6();
    let family = if v6 { libc::AF_INET6 } else { libc::AF_INET } as u8;
    let mut route = vec![0u8; 12];
    let bits = if v6 { 128 } else { 32 };
    route[..3].copy_from_slice(&[family, bits, bits]);
    for (ty, addr) in [
        (libc::RTA_DST, pair.peer.ip()),
        (libc::RTA_SRC, pair.local.ip()),
    ] {
        let v = ip_bytes(addr);
        route.extend((4 + v.len() as u16).to_ne_bytes());
        route.extend(ty.to_ne_bytes());
        route.extend(v);
    }
    let mut next = ip_bytes(pair.peer.ip());
    let mut index = 0i32;
    transact(libc::RTM_GETROUTE, 4, &route, |ty, r| {
        if ty != libc::RTM_NEWROUTE || r.len() < 12 || r[0] != family || r[7] != libc::RTN_UNICAST {
            return Err(io::Error::other("expected a unicast route"));
        }
        let a = &r[12..];
        let raw = attribute(a, libc::RTA_OIF).ok_or(io::ErrorKind::InvalidData)?;
        index = i32::from_ne_bytes(raw.try_into().map_err(|_| io::ErrorKind::InvalidData)?);
        if let Some(gw) = attribute(a, libc::RTA_GATEWAY) {
            next = gw.to_vec()
        }
        Ok(())
    })?;
    if index <= 0 {
        return Err(io::Error::other("no egress for authenticated peer"));
    }
    // SAFETY: sockaddr_ll consists entirely of integer fields and an array.
    let mut dst: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    dst.sll_family = libc::AF_PACKET as u16;
    dst.sll_ifindex = index;
    dst.sll_protocol = ((if v6 { libc::ETH_P_IPV6 } else { libc::ETH_P_IP }) as u16).to_be();
    dst.sll_halen = 6;
    {
        let mut query = [0; 12];
        query[0] = family;
        query[4..8].copy_from_slice(&index.to_ne_bytes());
        transact(libc::RTM_GETNEIGH, 0x300, &query, |ty, r| {
            if ty == libc::RTM_NEWNEIGH
                && r.len() >= 12
                && r[0] == family
                && r[4..8] == index.to_ne_bytes()
                && u16::from_ne_bytes([r[8], r[9]]) & (libc::NUD_FAILED | libc::NUD_INCOMPLETE) == 0
                && attribute(&r[12..], libc::NDA_DST) == Some(next.as_slice())
                && let Some(mac) = attribute(&r[12..], libc::NDA_LLADDR)
                && mac.len() == 6
                && mac[0] & 1 == 0
            {
                dst.sll_addr[..6].copy_from_slice(mac)
            }
            Ok(())
        })?;
        if dst.sll_addr[..6] == [0; 6] {
            return Err(io::Error::other(
                "no resolved Ethernet neighbour for session",
            ));
        }
    }
    Ok(dst)
}

fn ins(code: u16, jf: u8, k: u32) -> libc::sock_filter {
    libc::sock_filter { code, jt: 0, jf, k }
}
fn attach(fd: RawFd, program: &mut [libc::sock_filter]) -> io::Result<()> {
    let p = libc::sock_fprog {
        len: program.len() as u16,
        filter: program.as_mut_ptr(),
    };
    // SAFETY: the kernel verifies and copies the entire private program before return.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_ATTACH_FILTER,
            (&p as *const libc::sock_fprog).cast(),
            size_of_val(&p) as _,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
fn receive_only(fd: RawFd, pair: Pair) -> io::Result<()> {
    // Fixed match for this session's incoming L3 datagrams, ahead of the RX ring.
    let v6 = pair.local.is_ipv6();
    let mut program = Vec::new();
    let mut test = |load, offset, expected| {
        program.push(ins(load, 0, offset));
        program.push(ins(0x15, 0, expected));
    };
    if v6 {
        test(0x30, 6, 6)
    } else {
        test(0x30, 0, 0x45);
        test(0x30, 9, 6);
    }
    let addresses = [ip_bytes(pair.peer.ip()), ip_bytes(pair.local.ip())].concat();
    for (i, word) in addresses.chunks_exact(4).enumerate() {
        test(
            0x20,
            if v6 { 8 } else { 12 } + 4 * i as u32,
            u32::from_be_bytes(word.try_into().unwrap()),
        );
    }
    test(
        0x20,
        if v6 { 40 } else { 20 },
        ((pair.peer.port() as u32) << 16) | pair.local.port() as u32,
    );
    let count = program.len();
    for i in (1..count).step_by(2) {
        program[i].jf = (count - i) as u8;
    }
    program.push(ins(6, 0, u32::MAX));
    program.push(ins(6, 0, 0));
    attach(fd, &mut program)
}
// Require the header and destination, then an exact peer IP and port pair.
// Each failed check jumps only a few instructions, even with 256 candidates.
fn receive_set(fd: RawFd, pair: Pair, candidates: &[Pair]) -> io::Result<()> {
    let IpAddr::V4(local) = pair.local.ip() else {
        return Err(io::ErrorKind::InvalidInput.into());
    };
    let mut code = Vec::new();
    for (load, offset, k) in [(0x30, 0, 0x45), (0x30, 9, 6), (0x20, 16, u32::from(local))] {
        code.extend([
            ins(load, 0, offset),
            libc::sock_filter {
                code: 0x15,
                jt: 1,
                jf: 0,
                k,
            },
            ins(6, 0, 0),
        ]);
    }
    // During convergence, only SYN or SYN+ACK can advance the state.
    code.extend([
        ins(0x30, 0, 33),
        libc::sock_filter {
            code: 0x45,
            jt: 1,
            jf: 0,
            k: 2,
        },
        ins(6, 0, 0),
    ]);
    // Load the IPv4 source and TCP port word only once per address group.
    // Repeated absolute packet loads expand into many kernel instructions
    // and can exceed a default socket's optmem budget.
    let mut groups = std::collections::BTreeMap::<_, Vec<_>>::new();
    for p in candidates {
        let IpAddr::V4(ip) = p.peer.ip() else {
            return Err(io::ErrorKind::InvalidInput.into());
        };
        let ports = (u32::from(p.peer.port()) << 16) | u32::from(p.local.port());
        groups.entry(ip).or_default().push(ports);
    }
    for (ip, ports) in groups {
        for group in ports.chunks(128) {
            let n = group.len();
            code.extend([
                ins(0x20, 0, 12),
                ins(0x15, (n + 2) as u8, u32::from(ip)),
                ins(0x20, 0, 20),
            ]);
            for (i, &k) in group.iter().enumerate() {
                code.push(libc::sock_filter {
                    code: 0x15,
                    jt: (n - i - 1) as u8,
                    jf: u8::from(i + 1 == n),
                    k,
                });
            }
            code.push(ins(6, 0, u32::MAX));
        }
    }
    code.push(ins(6, 0, 0));
    attach(fd, &mut code).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("candidate filter ({} instructions): {e}", code.len()),
        )
    })
}
pub(super) struct Driver {
    ring: Ring,
    fd: OwnedFd,
    dst: libc::sockaddr_ll,
    ports: Vec<TcpListener>,
}
impl Driver {
    pub(super) fn open(pair: Pair, _ctrl: &TcpStream) -> io::Result<Self> {
        Self::open_set(pair, &[pair])
    }
    pub(super) fn open_set(pair: Pair, candidates: &[Pair]) -> io::Result<Self> {
        let dst = destination(pair)?;
        // This owned port has no kernel TCP clients. Its socket-local receive
        // policy expires with the descriptor, even if this process is killed.
        let mut held = std::collections::BTreeSet::new();
        let mut peers = std::collections::BTreeSet::from([pair.peer.ip()]);
        let mut ports = Vec::new();
        for &p in candidates {
            if p.local.ip() != pair.local.ip() || p.peer.is_ipv6() != p.local.is_ipv6() {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            if peers.insert(p.peer.ip()) {
                let via = destination(p)?;
                if via.sll_ifindex != dst.sll_ifindex || via.sll_addr != dst.sll_addr {
                    return Err(io::Error::other("multiple underlays"));
                }
            }
            if held.insert(p.local) {
                let port = TcpListener::bind(p.local)?;
                attach(port.as_raw_fd(), &mut [ins(6, 0, 0)])?;
                ports.push(port);
            }
        }
        // SAFETY: protocol zero receives no frames until the filtered bind.
        let n = unsafe {
            libc::socket(
                libc::AF_PACKET,
                libc::SOCK_DGRAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                0,
            )
        };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: unique fresh descriptor, RAII on every partial error.
        let fd = unsafe { OwnedFd::from_raw_fd(n) };
        if candidates.len() == 1 {
            receive_only(n, pair)?;
        } else {
            receive_set(n, pair, candidates)?;
        }
        let ring = Ring::new(&fd)?;
        // SAFETY: a single kernel-selected interface, no promiscuous flag.
        if unsafe {
            libc::bind(
                n,
                (&dst as *const libc::sockaddr_ll).cast(),
                size_of_val(&dst) as _,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            ring,
            fd,
            dst,
            ports,
        })
    }
    pub(super) fn commit(&mut self, pair: Pair) -> io::Result<()> {
        receive_only(self.fd.as_raw_fd(), pair)?;
        self.ports
            .retain(|s| s.local_addr().ok() == Some(pair.local));
        if self.ports.len() != 1 {
            return Err(io::Error::other("missing winning port"));
        }
        Ok(())
    }
    pub(super) fn send(&self, b: &[u8]) -> io::Result<()> {
        // SAFETY: synchronous send of one CT segment to the fixed peer's route.
        let n = unsafe {
            libc::sendto(
                self.fd.as_raw_fd(),
                b.as_ptr().cast(),
                b.len(),
                0,
                (&self.dst as *const libc::sockaddr_ll).cast(),
                size_of_val(&self.dst) as _,
            )
        };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        if n as usize != b.len() {
            return Err(io::ErrorKind::WriteZero.into());
        }
        Ok(())
    }
    pub(super) fn receive(&mut self, b: &mut [u8]) -> io::Result<usize> {
        self.ring.frame(b)
    }
    pub(super) fn wait(&mut self, tun: Option<&Tun>, d: Duration) -> io::Result<()> {
        poll(self.fd.as_raw_fd(), tun, d)
    }
    pub(super) fn drops(&self) -> io::Result<u32> {
        drops(&self.fd)
    }
}
