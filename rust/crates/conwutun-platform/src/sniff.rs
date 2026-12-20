//! Optional, user-selected, SHA-256 pinned x64 WinDivert 2 DLL. Sniff only
//! the two endpoints of a single, already reserved loopback test connection.
//! No service management, interception, filter input, send or injection API.
use sha2::{Digest, Sha256};
use std::{
    ffi::{CString, c_char, c_void},
    fs::{File, OpenOptions},
    io::{self, Read},
    net::SocketAddr,
    os::windows::{ffi::OsStrExt, fs::OpenOptionsExt},
    path::Path,
    ptr,
};
use windows_sys::Win32::{
    Foundation::{FreeLibrary, HANDLE, HMODULE, INVALID_HANDLE_VALUE},
    System::LibraryLoader::{GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW},
};
type Open = unsafe extern "C" fn(*const c_char, i32, i16, u64) -> HANDLE;
type Close = unsafe extern "C" fn(HANDLE) -> i32;
type Shutdown = unsafe extern "C" fn(HANDLE, i32) -> i32;
type Recv = unsafe extern "C" fn(HANDLE, *mut c_void, u32, *mut u32, *mut c_void) -> i32;
const SNIFF_ONLY_NO_INSTALL: u64 = 0x0001 | 0x0004 | 0x0010;
pub(super) const DLL_SHA256: &str =
    "c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2";
pub(super) struct Library {
    pub(super) handle: HMODULE,
    _file: File,
}
impl Drop for Library {
    fn drop(&mut self) {
        // SAFETY: only constructed for a valid handle. Function pointers are
        // used only before this guard drops. The backing file remains open.
        unsafe {
            FreeLibrary(self.handle);
        }
    }
}
pub(super) fn pinned(path: &Path, digest: &str) -> io::Result<File> {
    if !cfg!(target_arch = "x86_64") || !path.is_absolute() {
        return Err(io::Error::other("absolute path to pinned x64 DLL required"));
    }
    let path = path.canonicalize()?;
    let mut file = OpenOptions::new().read(true).share_mode(1).open(&path)?;
    let mut bytes = Vec::new();
    file.by_ref().take(2_000_000).read_to_end(&mut bytes)?;
    if file.metadata()?.len() != bytes.len() as u64 || hex::encode(Sha256::digest(&bytes)) != digest
    {
        return Err(io::Error::other("unexpected driver component SHA-256"));
    }
    Ok(file)
}
impl Library {
    pub(super) fn load(path: &Path, digest: &str) -> io::Result<Self> {
        if !path.is_absolute() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let path = path.canonicalize()?;
        let file = pinned(&path, digest)?;
        let wide = path
            .as_os_str()
            .encode_wide()
            .chain([0])
            .collect::<Vec<u16>>();
        // SAFETY: absolute, hash checked, NUL-terminated path. Only system
        // dependencies are resolved. No current-directory DLL search.
        let h =
            unsafe { LoadLibraryExW(wide.as_ptr(), ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
        if h.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            handle: h,
            _file: file,
        })
    }
}
pub struct LocalCapture {
    h: HANDLE,
    close: Close,
    shutdown: Shutdown,
    receive: Recv,
    _lib: Library,
}
impl LocalCapture {
    pub fn open(path: &Path, client: SocketAddr, server: SocketAddr) -> io::Result<Self> {
        if client.ip() != server.ip()
            || !client.ip().is_loopback()
            || client.port() < 1024
            || server.port() < 1024
            || client.port() == server.port()
        {
            return Err(io::Error::other(
                "only the allocated local fixture endpoints",
            ));
        }
        let lib = Library::load(path, DLL_SHA256)?;
        let a = client.port();
        let b = server.port();
        let family = if client.is_ipv4() {
            "ip and ip.SrcAddr == 127.0.0.1 and ip.DstAddr == 127.0.0.1"
        } else {
            "ipv6 and ipv6.SrcAddr == ::1 and ipv6.DstAddr == ::1"
        };
        let filter=CString::new(format!("loopback and {family} and tcp and ((tcp.SrcPort == {a} and tcp.DstPort == {b}) or (tcp.SrcPort == {b} and tcp.DstPort == {a}))")).unwrap();
        macro_rules! api {
            ($name:expr,$ty:ty) => {{
                // SAFETY: the four signatures match the pinned WinDivert 2 x64 ABI.
                let ptr = unsafe { GetProcAddress(lib.handle, $name.as_ptr().cast()) }
                    .ok_or_else(io::Error::last_os_error)?;
                unsafe { std::mem::transmute::<unsafe extern "system" fn() -> isize, $ty>(ptr) }
            }};
        }
        let open = api!(c"WinDivertOpen", Open);
        let close = api!(c"WinDivertClose", Close);
        let shutdown = api!(c"WinDivertShutdown", Shutdown);
        let receive = api!(c"WinDivertRecv", Recv);
        // SAFETY: receive-only, non-diverting and installation explicitly disabled.
        let h = unsafe { open(filter.as_ptr(), 0, 0, SNIFF_ONLY_NO_INSTALL) };
        if h.is_null() || h == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            h,
            close,
            shutdown,
            receive,
            _lib: lib,
        })
    }
    pub fn drain(mut self, mut consume: impl FnMut(&[u8], bool, bool)) -> io::Result<()> {
        // SAFETY: disable reception first. Queued copies are still readable.
        // Once drained, Recv reports ERROR_NO_DATA and cannot block.
        if unsafe { (self.shutdown)(self.h, 1) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut buffer = vec![0u8; 65575];
        for _ in 0..256 {
            let mut len = 0;
            let mut addr = [0u64; 10];
            // SAFETY: packet and WINDIVERT_ADDRESS (80 bytes) are owned by us.
            let ok = unsafe {
                (self.receive)(
                    self.h,
                    buffer.as_mut_ptr().cast(),
                    buffer.len() as u32,
                    &mut len,
                    addr.as_mut_ptr().cast(),
                )
            };
            if ok == 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(232) {
                    // SAFETY: this unique handle was shut down and drained.
                    // Do not report closure unless the DLL confirms it.
                    if unsafe { (self.close)(self.h) } == 0 {
                        return Err(io::Error::last_os_error());
                    }
                    self.h = ptr::null_mut();
                    return Ok(());
                }
                return Err(err);
            }
            let packet = buffer
                .get(..len as usize)
                .ok_or_else(|| io::Error::other("capture length"))?;
            // WINDIVERT_ADDRESS fields following the timestamp, as in the
            // vendored WinDivert 2 header. Only expose checksum validity bits.
            let flags = addr[1] as u32;
            consume(packet, flags & (1 << 21) != 0, flags & (1 << 22) != 0);
        }
        Err(io::Error::other("fixture capture budget"))
    }
}
impl Drop for LocalCapture {
    fn drop(&mut self) {
        // SAFETY: a single owner closes the capture before Library is dropped.
        if !self.h.is_null() {
            unsafe {
                (self.close)(self.h);
            }
        }
    }
}
