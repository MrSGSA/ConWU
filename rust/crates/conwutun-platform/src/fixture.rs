//! Linux fixture for direct AF_PACKET data-plane accounting.
//! A cooked socket lets Linux supply Ethernet. Only a disposable veth pair,
//! two local experimental EtherTypes and bounded CT datagrams are accepted.
//! No IP transport, caller-supplied destination, forwarding or promiscuity.
use std::{
    fs, io, mem,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
};

const MACS: [[u8; 6]; 2] = [[2, 0x43, 0x54, 1, 0, 1], [2, 0x43, 0x54, 1, 0, 2]];
const LINK: [&std::ffi::CStr; 2] = [c"ctgen0", c"ctsvc0"];
const MTU: usize = 1500;
const LABEL: &[u8; 8] = b"CT1-VETH";

fn check(ok: bool) -> io::Result<()> {
    if ok {
        Ok(())
    } else {
        Err(io::Error::other("invalid isolated CT veth fixture"))
    }
}

fn confined(dev: &str, names: &str, routes: &str, v6: &str) -> bool {
    let mut found = names
        .lines()
        .filter_map(|s| Some(s.split_once(':')?.0.trim()))
        .collect::<Vec<_>>();
    found.sort_unstable();
    let mut rows = routes.lines().skip(1);
    let Some(entry) = rows.next() else {
        return false;
    };
    let cols = entry.split_whitespace().collect::<Vec<_>>();
    found == [dev, "lo"]
        && rows.next().is_none()
        && cols.len() >= 8
        && cols[0] == dev
        && cols[1] == "000200C0"
        && cols[2] == "00000000"
        && cols[7] == "FCFFFFFF"
        && !v6.lines().any(|row| {
            row.starts_with("00000000000000000000000000000000 00 ")
                && row.split_whitespace().last() != Some("lo")
        })
}

fn verify_driver(fd: &OwnedFd, dev: &std::ffi::CStr) -> io::Result<()> {
    // ETHTOOL_GDRVINFO is read-only. Its 196-byte ABI starts with a u32
    // command, then char driver[32]. Keep an aligned, larger output buffer.
    let mut info = [0u32; 128];
    info[0] = 3;
    // SAFETY: zero is valid for the integer / pointer ifreq union. Both the
    // exact, NUL-terminated device name and result buffer live through ioctl.
    let mut req: libc::ifreq = unsafe { mem::zeroed() };
    for (to, from) in req.ifr_name.iter_mut().zip(dev.to_bytes_with_nul()) {
        *to = *from as _;
    }
    req.ifr_ifru.ifru_data = info.as_mut_ptr().cast();
    // SAFETY: read-only Linux network device query using the ABI above.
    if unsafe { libc::ioctl(fd.as_raw_fd(), libc::SIOCETHTOOL as _, &mut req) } != 0 {
        return Err(io::Error::last_os_error());
    }
    check(info[1].to_ne_bytes() == *b"veth" && info[2].to_ne_bytes()[0] == 0)
}

#[derive(Clone, Copy)]
struct Format(bool);
impl Format {
    fn proto(self) -> u16 {
        (0x88b5u16 + u16::from(self.0)).to_be()
    }
    fn cost(self) -> usize {
        if self.0 { 52 } else { 40 }
    }
    fn check(self, record: &[u8]) -> io::Result<()> {
        let cost = if self.0 { 60 } else { 44 };
        check(
            (cost + 20..=cost + 1280).contains(&record.len())
                && record[..2] == [0xc7, 0xd1 + u8::from(self.0)]
                && usize::from(u16::from_be_bytes([record[2], record[3]])) + 16 == record.len(),
        )
    }
    fn prefix(self) -> [u8; 52] {
        let mut b = [0u8; 52];
        b[..8].copy_from_slice(LABEL);
        b[8] = self.cost() as u8;
        b
    }
    fn decode(self, b: &[u8]) -> io::Result<&[u8]> {
        let n = self.cost();
        check((n..=MTU).contains(&b.len()) && b[..n] == self.prefix()[..n])?;
        self.check(&b[n..])?;
        Ok(&b[n..])
    }
}

pub struct FixtureLink {
    fd: OwnedFd,
    peer: libc::sockaddr_ll,
    fmt: Format,
    pub frames: u64,
    pub bytes: u64,
}
impl FixtureLink {
    pub fn open(client: bool, extended: bool) -> io::Result<Self> {
        let slot = usize::from(!client);
        let dev = LINK[slot];
        check(
            fs::read_link("/proc/self/ns/net")? != fs::read_link("/proc/1/ns/net")?
                && confined(
                    dev.to_str().unwrap(),
                    &fs::read_to_string("/proc/net/dev")?,
                    &fs::read_to_string("/proc/net/route")?,
                    &fs::read_to_string("/proc/net/ipv6_route")?,
                ),
        )?;
        // SAFETY: fixed C strings, protocol 0 until a specific device is bound.
        let index = unsafe { libc::if_nametoindex(dev.as_ptr()) };
        check(index != 0)?;
        let raw =
            unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: sole owner of this fresh descriptor; closes on every exit.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        verify_driver(&fd, dev)?;
        let fmt = Format(extended);
        // SAFETY: sockaddr_ll contains only integers. bind and getsockname
        // access a single initialized object with the exact ABI length.
        let mut addr: libc::sockaddr_ll = unsafe { mem::zeroed() };
        addr.sll_family = libc::AF_PACKET as _;
        addr.sll_ifindex = index as i32;
        addr.sll_protocol = fmt.proto();
        let len = size_of_val(&addr) as libc::socklen_t;
        let mut size = len;
        if unsafe {
            libc::bind(raw, (&addr as *const libc::sockaddr_ll).cast(), len) != 0
                || libc::getsockname(raw, (&mut addr as *mut libc::sockaddr_ll).cast(), &mut size)
                    != 0
        } {
            return Err(io::Error::last_os_error());
        }
        check(
            addr.sll_halen == 6
                && addr.sll_addr[..6] == MACS[slot]
                && addr.sll_ifindex == index as i32
                && addr.sll_protocol == fmt.proto(),
        )?;
        addr.sll_addr[..6].copy_from_slice(&MACS[1 - slot]);
        for (opt, us) in [(libc::SO_RCVTIMEO, 25_000), (libc::SO_SNDTIMEO, 100_000)] {
            let t = libc::timeval {
                tv_sec: 0,
                tv_usec: us,
            };
            // SAFETY: the kernel copies the timeval before returning.
            if unsafe {
                libc::setsockopt(
                    raw,
                    libc::SOL_SOCKET,
                    opt,
                    (&t as *const libc::timeval).cast(),
                    size_of_val(&t) as _,
                )
            } != 0
            {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(Self {
            fd,
            peer: addr,
            fmt,
            frames: 0,
            bytes: 0,
        })
    }

    /// One sender and one receiver share the same kernel socket.
    pub fn reader(&self) -> io::Result<Self> {
        Ok(Self {
            fd: self.fd.try_clone()?,
            peer: self.peer,
            fmt: self.fmt,
            frames: 0,
            bytes: 0,
        })
    }

    pub fn send(&mut self, b: &[u8]) -> io::Result<usize> {
        self.fmt.check(b)?;
        let n = self.fmt.cost();
        let mut frame = [0u8; MTU];
        frame[..n].copy_from_slice(&self.fmt.prefix()[..n]);
        frame[n..n + b.len()].copy_from_slice(b);
        // SAFETY: this bounded payload and the fixed veth peer address
        // live for the whole synchronous call. Ethernet is created by Linux.
        let m = unsafe {
            libc::sendto(
                self.fd.as_raw_fd(),
                frame.as_ptr().cast(),
                n + b.len(),
                0,
                (&self.peer as *const libc::sockaddr_ll).cast(),
                size_of_val(&self.peer) as _,
            )
        };
        if m < 0 {
            return Err(io::Error::last_os_error());
        }
        check(m as usize == n + b.len())?;
        self.frames += 1;
        self.bytes += m as u64;
        Ok(b.len())
    }

    pub fn recv(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let mut frame = [0u8; MTU];
        // SAFETY: the two writable buffers have their true ABI sizes. MSG_TRUNC
        // reports excess payload, which is rejected before any slicing.
        let mut src: libc::sockaddr_ll = unsafe { mem::zeroed() };
        let mut size = size_of_val(&src) as libc::socklen_t;
        let m = unsafe {
            libc::recvfrom(
                self.fd.as_raw_fd(),
                frame.as_mut_ptr().cast(),
                frame.len(),
                libc::MSG_TRUNC,
                (&mut src as *mut libc::sockaddr_ll).cast(),
                &mut size,
            )
        };
        if m < 0 {
            return Err(io::Error::last_os_error());
        }
        check(
            m as usize <= frame.len()
                && src.sll_halen == 6
                && src.sll_ifindex == self.peer.sll_ifindex
                && src.sll_protocol == self.fmt.proto()
                && src.sll_pkttype == libc::PACKET_HOST
                && src.sll_addr[..6] == self.peer.sll_addr[..6],
        )?;
        let record = self.fmt.decode(&frame[..m as usize])?;
        check(record.len() <= out.len())?;
        out[..record.len()].copy_from_slice(record);
        self.frames += 1;
        self.bytes += m as u64;
        Ok(record.len())
    }

    pub fn drops(&self) -> io::Result<u32> {
        crate::packet::drops(&self.fd)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn no_physical_interface_or_default_route() {
        let a = "lo: 0\nctsvc0: 1";
        let r = "header\nctsvc0 000200C0 00000000 0001 0 0 0 FCFFFFFF";
        assert!(confined("ctsvc0", a, r, ""));
        assert!(!confined("ctsvc0", &format!("{a}\neth0: 2"), r, ""));
        assert!(!confined(
            "ctsvc0",
            a,
            &format!("{r}\nctsvc0 00000000 00000000"),
            ""
        ));
        assert!(!confined(
            "ctsvc0",
            a,
            r,
            "00000000000000000000000000000000 00 via ctsvc0"
        ));
        assert!(!confined("ctgen0", a, r, ""));
    }

    #[test]
    fn only_local_experimental_ct_envelopes() -> io::Result<()> {
        for (extended, expected) in [(false, 1364), (true, 1392)] {
            let fmt = Format(extended);
            let n = fmt.cost();
            let mut frame = vec![0; expected];
            frame[..n].copy_from_slice(&fmt.prefix()[..n]);
            frame[n..n + 2].copy_from_slice(&[0xc7, 0xd1 + u8::from(extended)]);
            frame[n + 2..n + 4].copy_from_slice(&((expected - n - 16) as u16).to_be_bytes());
            assert_eq!(fmt.decode(&frame)?.len(), expected - n);
            assert!(Format(!extended).decode(&frame).is_err());
            for i in 0..frame.len() {
                assert!(fmt.decode(&frame[..i]).is_err());
            }
            frame.push(0);
            assert!(fmt.decode(&frame).is_err());
            frame.pop();
            frame[0] ^= 1;
            assert!(fmt.decode(&frame).is_err());
        }
        Ok(())
    }
}
