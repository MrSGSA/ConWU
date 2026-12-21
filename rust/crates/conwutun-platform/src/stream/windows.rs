//! Pinned x64 WinDivert. NO_INSTALL by default. Reserve a new non-listening local port.
//! The only inbound filter is the authenticated peer -> owned port, so the
//! OS never processes the raw carrier as an unknown TCP connection.
//! There is no outbound RST filter and no caller-supplied filter or packet.
use super::{Pair, Tun};
use crate::{
    Timer,
    sniff::{DLL_SHA256, Library},
};
use socket2::{Domain, Socket, Type};
use std::{
    cell::UnsafeCell,
    ffi::{CString, c_char, c_void},
    io,
    net::{TcpStream, UdpSocket},
    os::windows::io::{AsRawSocket, RawSocket},
    ptr,
    time::Duration,
};
use windows_sys::Win32::{
    Foundation::{
        CloseHandle, ERROR_INSUFFICIENT_BUFFER, ERROR_IO_INCOMPLETE, ERROR_IO_PENDING, HANDLE,
        INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
    },
    Networking::WinSock::*,
    System::{
        IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED},
        LibraryLoader::GetProcAddress,
        Threading::*,
    },
};
fn wsa() -> io::Error {
    // SAFETY: read calling thread's last Winsock error.
    io::Error::from_raw_os_error(unsafe { WSAGetLastError() })
}
pub fn route_mtu(ctrl: &TcpStream) -> io::Result<usize> {
    let (level, opt) = if ctrl.local_addr()?.is_ipv6() {
        (IPPROTO_IPV6, IPV6_MTU)
    } else {
        (IPPROTO_IP, IP_MTU)
    };
    let mut mtu = 0u32;
    let mut len = 4;
    // SAFETY: connected socket and one writable DWORD. Some stacks lack
    // this query, in which case the actual full-datagram probe is mandatory.
    if unsafe {
        getsockopt(
            ctrl.as_raw_socket() as usize,
            level,
            opt,
            (&mut mtu as *mut u32).cast(),
            &mut len,
        )
    } != 0
    {
        let e = wsa();
        if matches!(
            e.raw_os_error(),
            Some(WSAENOPROTOOPT | WSAEINVAL | WSAEOPNOTSUPP)
        ) {
            return Ok(1500);
        }
        return Err(e);
    }
    Ok(if mtu == 0 { 1500 } else { mtu as usize })
}
fn enable(fd: RawSocket, level: i32, opt: i32) -> io::Result<()> {
    let yes = 1i32;
    // SAFETY: the live socket borrows a four-byte integer option.
    if unsafe { setsockopt(fd as usize, level, opt, (&yes as *const i32).cast(), 4) } != 0 {
        return Err(wsa());
    }
    Ok(())
}
fn wait(timer: &Timer, events: &[HANDLE], tun: Option<&Tun>, d: Duration) -> io::Result<()> {
    if d.is_zero() {
        return Ok(());
    }
    let due = -(d.as_nanos().div_ceil(100).min(i64::MAX as u128) as i64);
    let mut handles = [ptr::null_mut(); 8];
    if events.is_empty() || events.len() > 6 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    handles[..events.len()].copy_from_slice(events);
    handles[events.len()] = timer.0;
    handles[events.len() + 1] = tun.map_or(ptr::null_mut(), Tun::read_event);
    let n = (events.len() + 1 + usize::from(tun.is_some())) as u32;
    // SAFETY: all handles are borrowed only for the wait. No APCs.
    unsafe {
        if SetWaitableTimer(timer.0, &due, 0, None, ptr::null(), 0) == 0 {
            return Err(io::Error::last_os_error());
        }
        let rc = WaitForMultipleObjects(n, handles.as_ptr(), 0, INFINITE);
        if !(WAIT_OBJECT_0..WAIT_OBJECT_0 + n).contains(&rc) {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

pub struct UdpWait {
    timer: Timer,
    event: WSAEVENT,
    udp: UdpSocket,
}
impl UdpWait {
    pub fn new(udp: &UdpSocket) -> io::Result<Self> {
        let (level, opt) = if udp.local_addr()?.is_ipv6() {
            (IPPROTO_IPV6, IPV6_DONTFRAG)
        } else {
            (IPPROTO_IP, IP_DONTFRAGMENT)
        };
        enable(udp.as_raw_socket(), level, opt)?;
        let udp = udp.try_clone()?;
        let timer = Timer::new()?;
        // SAFETY: Winsock is initialized by the open UDP socket. Event is owned.
        let event = unsafe { WSACreateEvent() };
        if event == 0 {
            return Err(wsa());
        }
        let this = Self { timer, event, udp };
        if unsafe { WSAEventSelect(this.udp.as_raw_socket() as usize, event, FD_READ as i32) } != 0
        {
            return Err(wsa());
        }
        Ok(this)
    }
    pub fn wait(&mut self, tun: Option<&Tun>, d: Duration) -> io::Result<()> {
        wait(&self.timer, &[self.event as HANDLE], tun, d)?;
        let mut events = WSANETWORKEVENTS::default();
        // SAFETY: resets this socket's own notification only.
        if unsafe {
            WSAEnumNetworkEvents(self.udp.as_raw_socket() as usize, self.event, &mut events)
        } != 0
        {
            return Err(wsa());
        }
        Ok(())
    }
}
impl Drop for UdpWait {
    fn drop(&mut self) {
        // SAFETY: release only the registration installed by this object.
        unsafe {
            WSAEventSelect(self.udp.as_raw_socket() as usize, 0, 0);
            WSACloseEvent(self.event);
        }
    }
}

type Open = unsafe extern "C" fn(*const c_char, i32, i16, u64) -> HANDLE;
type Close = unsafe extern "C" fn(HANDLE) -> i32;
type Recv = unsafe extern "C" fn(
    HANDLE,
    *mut c_void,
    u32,
    *mut u32,
    u64,
    *mut c_void,
    *mut u32,
    *mut OVERLAPPED,
) -> i32;
type SendPacket = unsafe extern "C" fn(HANDLE, *const c_void, u32, *mut u32, *const c_void) -> i32;
const NO_INSTALL: u64 = 0x10;
const RX_ONLY: u64 = 4;
const TX_ONLY: u64 = 8;
const ADDRESS: usize = 80;
struct Port(HANDLE, Close);
impl Drop for Port {
    fn drop(&mut self) {
        // SAFETY: one successful WinDivertOpen, associated pinned library still held.
        unsafe {
            (self.1)(self.0);
        }
    }
}
struct Event(HANDLE);
impl Drop for Event {
    fn drop(&mut self) {
        // SAFETY: one successful CreateEventW and no pending operation.
        unsafe {
            CloseHandle(self.0);
        }
    }
}
struct Pending {
    overlapped: OVERLAPPED,
    data: [u8; 2048],
    addr: [u64; 10],
    size: u32,
    count: u32,
}
struct Receiver {
    rx: Port,
    receive_fn: Recv,
    pending: bool,
    slot: Box<UnsafeCell<Pending>>,
    event: Event,
}
fn owned(h: HANDLE, close: Close) -> io::Result<Port> {
    if h.is_null() || h == INVALID_HANDLE_VALUE {
        Err(io::Error::last_os_error())
    } else {
        Ok(Port(h, close))
    }
}
const FILTER_TUPLES: usize = 48;
fn inbound_filter(pairs: &[Pair]) -> io::Result<CString> {
    if pairs.len() > FILTER_TUPLES {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let local = pairs.first().ok_or(io::ErrorKind::InvalidInput)?.local;
    let f = if local.is_ipv6() { "ipv6" } else { "ip" };
    let direction = "inbound and !loopback";
    let mut terms = Vec::with_capacity(pairs.len());
    for pair in pairs {
        if pair.local.ip() != local.ip() || pair.peer.is_ipv6() != local.is_ipv6() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        terms.push(format!(
            "({f}.SrcAddr == {} and tcp.SrcPort == {} and tcp.DstPort == {})",
            pair.peer.ip(),
            pair.peer.port(),
            pair.local.port()
        ));
    }
    Ok(CString::new(format!(
        "{direction} and {f} and tcp and {f}.DstAddr == {} and ({})",
        local.ip(),
        terms.join(" or ")
    ))?)
}

impl Receiver {
    fn open(pairs: &[Pair], open: Open, close: Close, receive_fn: Recv) -> io::Result<Self> {
        let filter = inbound_filter(pairs)?;
        // SAFETY: only the signed tuples reach this filter. The library outlives the port.
        let rx = owned(
            unsafe { open(filter.as_ptr(), 0, 0, NO_INSTALL | RX_ONLY) },
            close,
        )?;
        // SAFETY: unnamed manual-reset event owned by this receiver.
        let e = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
        if e.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            rx,
            receive_fn,
            pending: false,
            event: Event(e),
            slot: Box::new(UnsafeCell::new(Pending {
                overlapped: OVERLAPPED::default(),
                data: [0; 2048],
                addr: [0; 10],
                size: 0,
                count: 0,
            })),
        })
    }
}

pub(super) struct Driver {
    receivers: Vec<Receiver>,
    tx: Port,
    open: Open,
    close: Close,
    receive_fn: Recv,
    send_fn: SendPacket,
    timer: Timer,
    addr: [u64; 10],
    ports: Vec<(std::net::SocketAddr, Socket)>,
    _dll: Library,
}
// SAFETY: one owner. Receiver drops cancel and reap all pending operations
// before buffers, handles or the last library reference can be released.
unsafe impl Send for Driver {}
impl Driver {
    pub(super) fn open(pair: Pair, _ctrl: &TcpStream) -> io::Result<Self> {
        Self::open_set(pair, &[pair])
    }
    pub(super) fn open_set(pair: Pair, pairs: &[Pair]) -> io::Result<Self> {
        let local = pair.local;
        if pairs.is_empty() || pairs.len() > usize::from(crate::admission::batch::MAX_PENDING) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut ports = Vec::new();
        for candidate in pairs {
            let addr = candidate.local;
            if ports.iter().any(|(a, _)| *a == addr) {
                continue;
            }
            let port = Socket::new(Domain::for_address(addr), Type::STREAM, None)?;
            if addr.is_ipv6() {
                port.set_only_v6(true)?;
            }
            enable(port.as_raw_socket(), SOL_SOCKET, SO_EXCLUSIVEADDRUSE)?;
            port.bind(&addr.into())?;
            ports.push((addr, port));
        }
        let path = crate::component("CT1_WINDIVERT_DLL", "WinDivert.dll")?;
        let dll = Library::load(&path, DLL_SHA256)?;
        macro_rules! api {
            ($name:expr,$ty:ty) => {{
                // SAFETY: these four signatures are the pinned WinDivert 2 ABI.
                let p = unsafe { GetProcAddress(dll.handle, $name.as_ptr().cast()) }
                    .ok_or_else(io::Error::last_os_error)?;
                unsafe { std::mem::transmute::<unsafe extern "system" fn() -> isize, $ty>(p) }
            }};
        }
        let open = api!(c"WinDivertOpen", Open);
        let close = api!(c"WinDivertClose", Close);
        let receive_fn = api!(c"WinDivertRecvEx", Recv);
        let send_fn = api!(c"WinDivertSend", SendPacket);
        // Load once with a send-only handle. Never install on each filter
        // change. The vendor service unloads with the final handle.
        // SAFETY: constant filter, no inbound interception.
        let initial = owned(
            unsafe { open(c"false".as_ptr(), 0, 1, NO_INSTALL | TX_ONLY) },
            close,
        );
        let tx = match initial {
            Err(e) if e.raw_os_error() == Some(1060) && crate::driver_start_allowed() => {
                const SYS: &str =
                    "8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2";
                let sys = path.canonicalize()?.with_file_name("WinDivert64.sys");
                if sys.symlink_metadata()?.file_type().is_symlink() {
                    return Err(io::ErrorKind::InvalidInput.into());
                }
                // Hold the verified file without write/delete sharing across startup.
                let _verified = crate::sniff::pinned(&sys, SYS)?;
                // SAFETY: same pinned WinDivertOpen, opt-in on-demand driver load.
                owned(unsafe { open(c"false".as_ptr(), 0, 1, TX_ONLY) }, close)?
            }
            other => other?,
        };
        // Bound each compiled filter below WinDivert's instruction budget.
        // At most six pending reads cover all 256 disjoint exact four-tuples.
        let receivers = pairs
            .chunks(FILTER_TUPLES)
            .map(|chunk| Receiver::open(chunk, open, close, receive_fn))
            .collect::<io::Result<Vec<_>>>()?;
        let mut addr = [0u64; 10];
        // WINDIVERT_ADDRESS: outbound, IPv6, valid IP/TCP checksums.
        addr[1] = (1 << 17)
            | ((local.is_ipv6() as u64) << 20)
            | ((local.is_ipv4() as u64) << 21)
            | (1 << 22);
        Ok(Self {
            receivers,
            tx,
            open,
            close,
            receive_fn,
            send_fn,
            timer: Timer::new()?,
            addr,
            ports,
            _dll: dll,
        })
    }
    pub(super) fn commit(&mut self, pair: Pair) -> io::Result<()> {
        let one = Receiver::open(&[pair], self.open, self.close, self.receive_fn)?;
        self.receivers = vec![one];
        self.ports.retain(|(addr, _)| *addr == pair.local);
        if self.ports.len() != 1 {
            return Err(io::Error::other("missing winning port"));
        }
        Ok(())
    }
    pub(super) fn send(&self, b: &[u8]) -> io::Result<()> {
        let mut n = 0;
        // SAFETY: synchronous call, one initialized IP datagram, no borrowed
        // data escapes the call. Driver resolves the outbound route.
        if unsafe {
            (self.send_fn)(
                self.tx.0,
                b.as_ptr().cast(),
                b.len() as u32,
                &mut n,
                self.addr.as_ptr().cast(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        if n as usize != b.len() {
            return Err(io::ErrorKind::WriteZero.into());
        }
        Ok(())
    }
    pub(super) fn receive(&mut self, out: &mut [u8]) -> io::Result<usize> {
        for rx in &mut self.receivers {
            match rx.receive(out) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                r => return r,
            }
        }
        Err(io::ErrorKind::WouldBlock.into())
    }
    pub(super) fn wait(&mut self, tun: Option<&Tun>, d: Duration) -> io::Result<()> {
        let mut events = [ptr::null_mut(); 6];
        for (i, rx) in self.receivers.iter().enumerate() {
            if !rx.pending {
                return Ok(());
            }
            events[i] = rx.event.0;
        }
        wait(&self.timer, &events[..self.receivers.len()], tun, d)
    }
    pub(super) fn drops(&self) -> io::Result<u32> {
        Ok(0)
    }
}
impl Receiver {
    fn receive(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let ptr = self.slot.get();
        let mut count = 0;
        // SAFETY: slot is only accessed when idle or via raw pointers for
        // completion. Every WinDivertRecvEx has its own event until completion.
        unsafe {
            if !self.pending {
                let p = &mut *ptr;
                p.overlapped = OVERLAPPED::default();
                p.overlapped.hEvent = self.event.0;
                p.size = ADDRESS as u32;
                p.count = 0;
                if ResetEvent(self.event.0) == 0 {
                    return Err(io::Error::last_os_error());
                }
                let rc = (self.receive_fn)(
                    self.rx.0,
                    p.data.as_mut_ptr().cast(),
                    p.data.len() as u32,
                    &mut p.count,
                    0,
                    p.addr.as_mut_ptr().cast(),
                    &mut p.size,
                    &mut p.overlapped,
                );
                if rc == 0 {
                    let e = io::Error::last_os_error();
                    match e.raw_os_error().map(|n| n as u32) {
                        Some(ERROR_IO_PENDING) => {
                            self.pending = true;
                            return Err(io::ErrorKind::WouldBlock.into());
                        }
                        Some(ERROR_INSUFFICIENT_BUFFER) => return Ok(0),
                        _ => return Err(e),
                    }
                }
                count = p.count;
            } else {
                let rc =
                    GetOverlappedResult(self.rx.0, &raw const (*ptr).overlapped, &mut count, 0);
                if rc == 0 {
                    let e = io::Error::last_os_error();
                    if e.raw_os_error() == Some(ERROR_IO_INCOMPLETE as i32) {
                        return Err(io::ErrorKind::WouldBlock.into());
                    }
                    self.pending = false;
                    if e.raw_os_error() == Some(ERROR_INSUFFICIENT_BUFFER as i32) {
                        return Ok(0);
                    }
                    return Err(e);
                }
                self.pending = false;
            }
            let n = count as usize;
            let p = &*ptr;
            if n > out.len() || n > p.data.len() {
                return Ok(0);
            }
            out[..n].copy_from_slice(&p.data[..n]);
            if p.addr[1] & (1 << 18) != 0 {
                Pair::normalize_local_ipv4(&mut out[..n]);
            }
            Ok(n)
        }
    }
}
impl Drop for Receiver {
    fn drop(&mut self) {
        if self.pending {
            let mut n = 0;
            // SAFETY: cancel only our request, reap it even if completion won
            // the race. Storage, event, DLL and RX handle outlive this point.
            unsafe {
                let op = &raw const (*self.slot.get()).overlapped;
                CancelIoEx(self.rx.0, op);
                GetOverlappedResult(self.rx.0, op, &mut n, 1);
            }
        }
    }
}

#[test]
fn inbound_filters_are_exact_and_fit_the_pinned_compiler() -> io::Result<()> {
    // This optional vendor ABI check never opens a device. In CI and release
    // verification CT1_WINDIVERT_DLL points to the pinned x64 redistributable.
    type Compile = unsafe extern "C" fn(
        *const c_char,
        i32,
        *mut c_char,
        u32,
        *mut *const c_char,
        *mut u32,
    ) -> i32;
    let dll = std::env::var_os("CT1_WINDIVERT_DLL")
        .map(|p| Library::load(std::path::Path::new(&p), DLL_SHA256))
        .transpose()?;
    assert!(inbound_filter(&[]).is_err());
    for (local, peer) in [
        ("192.0.2.1:30400", "198.51.100.1:32000"),
        ("[2001:db8:1::2]:30400", "[2001:db8:2::2]:32000"),
    ] {
        let first = Pair {
            local: local.parse().unwrap(),
            peer: peer.parse().unwrap(),
            options: false,
        };
        let pairs = (0..crate::admission::batch::MAX_PENDING)
            .map(|i| {
                let mut pair = first;
                pair.peer.set_port(first.peer.port() + i);
                pair
            })
            .collect::<Vec<_>>();
        assert!(inbound_filter(&pairs).is_err());
        for chunk in pairs.chunks(FILTER_TUPLES).chain([&pairs[..1]]) {
            let expression = inbound_filter(chunk)?;
            let text = expression.to_str().unwrap();
            assert!(text.starts_with("inbound and !loopback and "));
            assert_eq!(text.matches("tcp.SrcPort == ").count(), chunk.len());
            assert_eq!(text.matches("tcp.DstPort == 30400").count(), chunk.len());
            for pair in chunk {
                assert!(text.contains(&format!(
                    ".SrcAddr == {} and tcp.SrcPort == {} and ",
                    pair.peer.ip(),
                    pair.peer.port()
                )));
            }
            if let Some(lib) = &dll {
                let mut position = 0;
                // SAFETY: third-party/windivert/windivert.h declares this pure
                // string compiler. Use no output buffer or device entrypoint.
                unsafe {
                    let address =
                        GetProcAddress(lib.handle, c"WinDivertHelperCompileFilter".as_ptr().cast())
                            .ok_or_else(io::Error::last_os_error)?;
                    let compile = std::mem::transmute::<
                        unsafe extern "system" fn() -> isize,
                        Compile,
                    >(address);
                    assert_ne!(
                        compile(
                            expression.as_ptr(),
                            0,
                            ptr::null_mut(),
                            0,
                            ptr::null_mut(),
                            &mut position
                        ),
                        0,
                        "invalid filter at {position}"
                    );
                }
            }
        }
    }
    if dll.is_some() {
        println!("Pinned WinDivert filter compiler verified both families, no device opened");
    }
    Ok(())
}

#[test]
fn udp_notification_owns_only_its_clone_and_releases_the_port() -> io::Result<()> {
    let sender = UdpSocket::bind("127.0.0.1:0")?;
    let mut receiver = UdpSocket::bind("127.0.0.1:0")?;
    let local = receiver.local_addr()?;
    for byte in 0..8 {
        let mut event = UdpWait::new(&receiver)?;
        sender.send_to(&[byte], local)?;
        event.wait(None, Duration::from_millis(500))?;
        let mut read = [0];
        assert_eq!(receiver.recv_from(&mut read)?, (1, sender.local_addr()?));
        assert_eq!(read[0], byte);
        drop(receiver);
        assert!(UdpSocket::bind(local).is_err());
        drop(event);
        receiver = UdpSocket::bind(local)?;
    }
    Ok(())
}

#[test]
fn failed_port_setup_closes_only_the_completed_opens() {
    unsafe extern "C" fn release(h: HANDLE) -> i32 {
        if h.is_null() || h == INVALID_HANDLE_VALUE {
            return 0;
        }
        // SAFETY: successful fake handles point to live, distinct counters.
        unsafe { *h.cast::<u32>() += 1 };
        1
    }
    let mut calls = [0_u32; 2];
    let result = (|| -> io::Result<()> {
        let _one = owned(ptr::from_mut(&mut calls[0]).cast(), release)?;
        let _two = owned(ptr::from_mut(&mut calls[1]).cast(), release)?;
        let _never = owned(INVALID_HANDLE_VALUE, release)?;
        Ok(())
    })();
    assert!(result.is_err());
    assert!(owned(ptr::null_mut(), release).is_err());
    assert_eq!(calls, [1, 1]);
}
