//! Copy-only TCP handshake diagnostics for the Windows carriers.
use anyhow::{Result, ensure};
use std::{net::{IpAddr, SocketAddr}, sync::Arc};

struct Packet {
    source: SocketAddr,
    target: SocketAddr,
    flags: u8,
}
impl Packet {
    fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 40 {
            return None;
        }
        let (at, total, source, target) = match bytes[0] >> 4 {
            4 => {
                let at = (bytes[0] & 15) as usize * 4;
                let total = u16::from_be_bytes(bytes[2..4].try_into().ok()?) as usize;
                if bytes[9] != 6
                    || u16::from_be_bytes(bytes[6..8].try_into().ok()?) & 0x3fff != 0
                    || at < 20
                {
                    return None;
                }
                (
                    at,
                    total,
                    IpAddr::from(<[u8; 4]>::try_from(&bytes[12..16]).ok()?),
                    IpAddr::from(<[u8; 4]>::try_from(&bytes[16..20]).ok()?),
                )
            }
            6 => {
                if bytes.len() < 60 || bytes[6] != 6 {
                    return None;
                }
                (
                    40,
                    40 + u16::from_be_bytes(bytes[4..6].try_into().ok()?) as usize,
                    IpAddr::from(<[u8; 16]>::try_from(&bytes[8..24]).ok()?),
                    IpAddr::from(<[u8; 16]>::try_from(&bytes[24..40]).ok()?),
                )
            }
            _ => return None,
        };
        if total > bytes.len() || total < at + 20 {
            return None;
        }
        let tcp = (bytes[at + 12] >> 4) as usize * 4;
        if tcp < 20 || at + tcp > total {
            return None;
        }
        let mut options = &bytes[at + 20..at + tcp];
        while !options.is_empty() {
            let kind = options[0];
            if kind == 0 {
                break;
            }
            if kind == 1 {
                options = &options[1..];
                continue;
            }
            if options.len() < 2 {
                return None;
            }
            let n = options[1] as usize;
            if n < 2 || n > options.len() || kind == 8 && n != 10 {
                return None;
            }
            options = &options[n..];
        }
        let source = SocketAddr::new(
            source,
            u16::from_be_bytes(bytes[at..at + 2].try_into().ok()?),
        );
        let target = SocketAddr::new(
            target,
            u16::from_be_bytes(bytes[at + 2..at + 4].try_into().ok()?),
        );
        if source.port() == 0 || target.port() == 0 {
            return None;
        }
        Some(Self {
            source,
            target,
            flags: bytes[at + 13],
        })
    }
}
type Handle = *mut std::ffi::c_void;
type Open = unsafe extern "C" fn(*const std::ffi::c_char, i32, i16, u64) -> Handle;
type Recv = unsafe extern "C" fn(Handle, *mut u8, u32, *mut u32, *mut u8) -> i32;
type Close = unsafe extern "C" fn(Handle) -> i32;
type Shutdown = unsafe extern "C" fn(Handle, i32) -> i32;
type Set = unsafe extern "C" fn(Handle, i32, u64) -> i32;
struct WinDivert {
    _library: libloading::Library,
    handle: usize,
    recv: Recv,
    close: Close,
    stop: Shutdown,
}
// WinDivert supports one receive thread and simultaneous injection/shutdown.
unsafe impl std::marker::Send for WinDivert {}
unsafe impl Sync for WinDivert {}
impl WinDivert {
    fn filtered(path: &std::path::Path, filter: std::ffi::CString, priority: i16, flags: u64) -> Result<Self> {
        let library: libloading::Library = unsafe {
            libloading::os::windows::Library::load_with_flags(std::path::absolute(path)?, 0x1100)?
        }
        .into();
        unsafe {
            let open: Open = *library.get(b"WinDivertOpen\0")?;
            let recv = *library.get(b"WinDivertRecv\0")?;
            let close: Close = *library.get(b"WinDivertClose\0")?;
            let stop = *library.get(b"WinDivertShutdown\0")?;
            let set: Set = *library.get(b"WinDivertSetParam\0")?;
            let handle = open(filter.as_ptr(), 0, priority, flags);
            ensure!(
                handle as isize != -1,
                "捕获打开失败：{}",
                std::io::Error::last_os_error()
            );
            if set(handle, 0, 4096) == 0
                || set(handle, 1, 100) == 0
                || set(handle, 2, 4 * 1024 * 1024) == 0
            {
                close(handle);
                anyhow::bail!("无法设置有界捕获队列");
            }
            Ok(Self {
                _library: library,
                handle: handle as usize,
                recv,
                close,
                stop,
            })
        }
    }
    fn receive_raw(&self, bytes: &mut [u8], address: &mut [u8; 80]) -> Result<usize> {
        let mut n = 0;
        ensure!(
            unsafe {
                (self.recv)(
                    self.handle as Handle,
                    bytes.as_mut_ptr(),
                    bytes.len() as u32,
                    &mut n,
                    address.as_mut_ptr(),
                )
            } != 0,
            "捕获接收失败：{}",
            std::io::Error::last_os_error()
        );
        ensure!(n as usize <= bytes.len(), "捕获长度越界");
        Ok(n as usize)
    }
    fn shutdown(&self) {
        unsafe { (self.stop)(self.handle as Handle, 3) };
    }
}
impl Drop for WinDivert {
    fn drop(&mut self) {
        self.shutdown();
        unsafe { (self.close)(self.handle as Handle) };
    }
}

/// A copy-only header observer. NO_INSTALL keeps diagnostics optional.
pub(crate) struct HandshakeWatch {
    io: Arc<WinDivert>,
    reader: Option<std::thread::JoinHandle<()>>,
}
impl HandshakeWatch {
    pub(crate) fn sniff(
        path: &std::path::Path,
        filter: String,
        priority: i16,
        local: std::net::SocketAddrV4,
        mut record: impl FnMut(SocketAddr, bool, u8, Option<u32>) + std::marker::Send + 'static,
    ) -> Result<Self> {
        // SNIFF | RECV_ONLY | NO_INSTALL. No packet injection or diversion.
        let filter = std::ffi::CString::new(filter)?;
        let io = Arc::new(WinDivert::filtered(path, filter, priority, 1 | 4 | 16)?);
        let source = SocketAddr::V4(local);
        let rx = io.clone();
        let reader = std::thread::Builder::new().name("tcp-round-observer".into()).spawn(move || {
            let mut bytes = vec![0u8; 65535];
            let mut address = [0; 80];
            while let Ok(n) = rx.receive_raw(&mut bytes, &mut address) {
                if let Some(p) = Packet::parse(&bytes[..n]) {
                    let outbound = u32::from_le_bytes(address[8..12].try_into().unwrap()) & (1 << 17) != 0;
                    let interface = u32::from_le_bytes(address[16..20].try_into().unwrap());
                    let peer = if outbound && p.source == source {
                        p.target
                    } else if !outbound && p.target == source {
                        p.source
                    } else {
                        continue;
                    };
                    record(peer, outbound, p.flags, (interface != 0).then_some(interface));
                }
            }
        })?;
        Ok(Self { io, reader: Some(reader) })
    }
}
impl Drop for HandshakeWatch {
    fn drop(&mut self) {
        self.io.shutdown();
        if let Some(reader) = self.reader.take() { let _ = reader.join(); }
    }
}
