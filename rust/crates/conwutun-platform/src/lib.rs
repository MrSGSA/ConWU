//! Small platform boundary. Timers own unnamed process-local handles.
//! Process timer scope, counters, adapters and an authenticated-pair media link.
#![deny(unsafe_op_in_unsafe_fn)]
pub mod admission;
#[cfg(any(target_os = "linux", windows))]
mod gateway;
#[cfg(any(target_os = "linux", windows))]
pub use gateway::private_gateway;
#[cfg(any(target_os = "linux", windows))]
mod stream;
#[cfg(any(target_os = "linux", windows))]
pub use stream::PendingBatch;
#[cfg(any(target_os = "linux", windows))]
pub use stream::{StreamCounters, StreamLink, UdpWait, private_pair, route_mtu};

use std::{io, time::Duration};
mod interrupt;
#[cfg(target_os = "linux")]
mod link_linux;
#[cfg(target_os = "linux")]
mod tun;
pub use interrupt::{Interrupt, interrupted, with_cancel};
#[cfg(target_os = "linux")]
pub use tun::{Tun, monotonic_us};

#[cfg(windows)]
mod windows;
#[cfg(windows)]
fn driver_start_allowed() -> bool {
    std::env::var_os("CONWUTUN_DRIVER_START").is_some_and(|v| v == "1")
}

#[cfg(windows)]
fn component(variable: &str, name: &str) -> io::Result<std::path::PathBuf> {
    if let Some(path) = std::env::var_os(variable) {
        return Ok(path.into());
    }
    let exe = std::env::current_exe()?;
    let root = exe.parent().ok_or(io::ErrorKind::NotFound)?;
    let dir = root.join("components");
    let dir = if dir.is_dir() {
        dir
    } else {
        root.join("app/components")
    };
    Ok(dir.join(name))
}
/// Stable UUIDv8 for the ordered pair. Include the full addresses to keep
/// 10.168.x.y and 192.168.x.y on independent Wintun identities.
#[cfg(any(windows, test))]
fn adapter_identity(local: std::net::Ipv4Addr, peer: std::net::Ipv4Addr) -> u128 {
    use sha2::{Digest, Sha256};
    let digest = Sha256::new()
        .chain_update(b"ConWU-CT1-Wintun/v1")
        .chain_update(local.octets())
        .chain_update(peer.octets())
        .finalize();
    let mut bytes: [u8; 16] = digest[..16].try_into().unwrap();
    bytes[6] = (bytes[6] & 0x0f) | 0x80;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    u128::from_be_bytes(bytes)
}

#[test]
fn adapter_identity_is_stable_and_namespaces_the_complete_pair() {
    let ip = |prefix, n| std::net::Ipv4Addr::new(prefix, 168, 12, n);
    let id = adapter_identity(ip(10, 1), ip(10, 2));
    for _ in 0..1024 {
        assert_eq!(id, adapter_identity(ip(10, 1), ip(10, 2)));
    }
    assert_ne!(id, adapter_identity(ip(10, 2), ip(10, 1)));
    assert_ne!(id, adapter_identity(ip(192, 1), ip(192, 2)));
    assert_ne!(id, adapter_identity(ip(10, 1), ip(192, 2)));
}

#[cfg(windows)]
mod wintun;
#[cfg(windows)]
pub use windows::{Priority, Timer, resolution};
#[cfg(windows)]
pub use wintun::{Tun, monotonic_us};

#[cfg(not(windows))]
pub struct Timer;
#[cfg(not(windows))]
impl Timer {
    pub fn new() -> io::Result<Self> {
        Ok(Self)
    }
    pub fn wait(&self, d: Duration) -> io::Result<()> {
        std::thread::sleep(d);
        Ok(())
    }
}
#[cfg(not(windows))]
pub struct Priority;
#[cfg(not(windows))]
impl Priority {
    pub fn scoped() -> io::Result<Self> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "no priority change on this target",
        ))
    }
}
#[cfg(not(windows))]
pub fn resolution() -> Option<(u32, u32, u32)> {
    None
}

#[derive(Debug, Default, Clone, Copy)]
pub struct Options {
    pub normal: bool,
    pub period: bool,
    pub qos: bool,
    pub mmcss: bool,
}
#[cfg(windows)]
pub use windows::{Scope, snapshot};
#[cfg(not(windows))]
pub fn snapshot() -> (u32, Option<(u32, u32)>) {
    (0, None)
}
#[cfg(not(windows))]
pub struct Scope;
#[cfg(not(windows))]
impl Scope {
    pub fn enter(o: Options) -> io::Result<Self> {
        if o.normal || o.period || o.qos || o.mmcss {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Windows-only condition",
            ));
        }
        Ok(Self)
    }
}

#[cfg(target_os = "linux")]
mod fixture;
#[cfg(target_os = "linux")]
pub use fixture::FixtureLink;
#[cfg(target_os = "linux")]
mod packet;
#[cfg(target_os = "linux")]
pub use packet::PacketMeter;
#[cfg(windows)]
mod sniff;
#[cfg(windows)]
pub use sniff::LocalCapture;

/// Apply only to this connected benchmark TCP socket. Linux counts data that
/// has not been handed to the network yet; SO_SNDBUF would also cap the BDP.
#[cfg(target_os = "linux")]
pub fn notsent_lowat(s: &std::net::TcpStream, bytes: usize) -> io::Result<Option<u32>> {
    use std::os::fd::AsRawFd;
    let v = u32::try_from(bytes).map_err(|_| io::Error::other("invalid notsent limit"))?;
    // SAFETY: OS only copies this u32 and borrows the connected descriptor.
    let rc = unsafe {
        libc::setsockopt(
            s.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_NOTSENT_LOWAT,
            (&v as *const u32).cast(),
            size_of_val(&v) as _,
        )
    };
    if rc != 0 {
        let e = io::Error::last_os_error();
        if e.raw_os_error() == Some(libc::ENOPROTOOPT) {
            return Ok(None);
        }
        return Err(e);
    }
    Ok(Some(v))
}
#[cfg(not(target_os = "linux"))]
pub fn notsent_lowat(_: &std::net::TcpStream, _: usize) -> io::Result<Option<u32>> {
    Ok(None)
}
#[cfg(target_os = "linux")]
pub mod tcp;
