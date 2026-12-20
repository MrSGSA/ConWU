//! One private peer route. The last fd owns the interface and all of its routes.
use std::{
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    net::Ipv4Addr,
    os::{fd::AsRawFd, unix::fs::OpenOptionsExt},
};

pub struct Tun(pub(super) File);
impl Tun {
    pub fn open(name: &str, local: Ipv4Addr, peer: Ipv4Addr) -> io::Result<Self> {
        if !name.starts_with("ct1")
            || !name.bytes().all(|b| b.is_ascii_alphanumeric())
            || name.len() >= libc::IFNAMSIZ
            || !local.is_private()
            || !peer.is_private()
            || local == peer
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        super::link_linux::check([local, peer])?;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open("/dev/net/tun")?;
        // SAFETY: ifreq is plain C storage, all-zero is valid. No existing
        // interface can be attached. No persistence flag or handle escape.
        let mut req: libc::ifreq = unsafe { std::mem::zeroed() };
        for (a, b) in req.ifr_name.iter_mut().zip(name.bytes()) {
            *a = b as _
        }
        req.ifr_ifru.ifru_flags = (libc::IFF_TUN | libc::IFF_NO_PI | libc::IFF_TUN_EXCL) as _;
        // SAFETY: ioctl borrows initialized storage and the live fd for this call.
        if unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNSETIFF, &mut req) } < 0 {
            return Err(io::Error::last_os_error());
        }
        super::link_linux::configure(name, local, peer)?;
        Ok(Self(file))
    }
    pub fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf)
    }
    pub fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write(buf)
    }
}

pub fn monotonic_us() -> io::Result<u64> {
    let mut stamp = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: clock_gettime fills a single valid timespec.
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut stamp) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(stamp.tv_sec as u64 * 1_000_000 + stamp.tv_nsec as u64 / 1000)
}
