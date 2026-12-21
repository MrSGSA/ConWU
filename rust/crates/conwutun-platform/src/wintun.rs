//! Windows x64 point-to-point adapter. No service, driver upgrade, registry, firewall,
//! default route, forwarding, weak-host or persistent netsh changes.
use super::sniff::Library;
use std::{
    io,
    net::Ipv4Addr,
    ptr, thread,
    time::{Duration, Instant},
};
use windows_sys::{
    Win32::{
        Foundation::{
            ERROR_BUFFER_OVERFLOW, ERROR_NETWORK_UNREACHABLE, ERROR_NO_MORE_ITEMS, ERROR_NOT_FOUND,
            HANDLE,
        },
        NetworkManagement::{IpHelper::*, Ndis::NET_LUID_LH},
        Networking::WinSock::{
            AF_INET, IpDadStatePreferred, MIB_IPPROTO_NETMGMT, RouterDiscoveryDisabled,
            SOCKADDR_INET,
        },
        System::{
            LibraryLoader::GetProcAddress,
            Performance::{QueryPerformanceCounter, QueryPerformanceFrequency},
        },
    },
    core::GUID,
};

const DLL: &str = "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce";
type Version = unsafe extern "system" fn() -> u32;
type Create = unsafe extern "system" fn(*const u16, *const u16, *const GUID) -> HANDLE;
type GetLuid = unsafe extern "system" fn(HANDLE, *mut NET_LUID_LH);
type Start = unsafe extern "system" fn(HANDLE, u32) -> HANDLE;
type Close = unsafe extern "system" fn(HANDLE);
type Receive = unsafe extern "system" fn(HANDLE, *mut u32) -> *mut u8;
type Allocate = unsafe extern "system" fn(HANDLE, u32) -> *mut u8;
type Return = unsafe extern "system" fn(HANDLE, *const u8);

pub fn monotonic_us() -> io::Result<u64> {
    let (mut t, mut freq) = (0, 0);
    // SAFETY: QPC writes to two valid i64 values.
    if unsafe { QueryPerformanceCounter(&mut t) == 0 || QueryPerformanceFrequency(&mut freq) == 0 }
        || freq <= 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok((t as u128 * 1_000_000 / freq as u128) as u64)
}
fn status(rc: u32) -> io::Result<()> {
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(rc as i32))
    }
}
fn address(ip: Ipv4Addr) -> SOCKADDR_INET {
    let mut sa = SOCKADDR_INET::default();
    sa.Ipv4.sin_family = AF_INET;
    sa.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(ip.octets());
    sa
}
fn clear_route(ip: Ipv4Addr) -> io::Result<()> {
    let mut best = MIB_IPFORWARD_ROW2::default();
    let mut src = SOCKADDR_INET::default();
    // SAFETY: no interface constraint, initialized destination, writable results.
    let rc = unsafe {
        GetBestRoute2(
            ptr::null(),
            0,
            ptr::null(),
            &address(ip),
            0,
            &mut best,
            &mut src,
        )
    };
    if rc != ERROR_NOT_FOUND && rc != ERROR_NETWORK_UNREACHABLE {
        status(rc)?;
        if best.DestinationPrefix.PrefixLength != 0 {
            return Err(io::Error::other("virtual address overlaps existing route"));
        }
    }
    Ok(())
}
fn text(value: &str) -> Vec<u16> {
    value.encode_utf16().chain([0]).collect()
}

pub struct Tun {
    session: HANDLE,
    read_event: HANDLE,
    adapter: HANDLE,
    address: Option<MIB_UNICASTIPADDRESS_ROW>,
    route: Option<MIB_IPFORWARD_ROW2>,
    close: Close,
    end: Close,
    recv: Receive,
    release: Return,
    allocate: Allocate,
    send: Return,
    _lib: Library,
}

impl Tun {
    pub fn open(name: &str, local: Ipv4Addr, peer: Ipv4Addr) -> io::Result<Self> {
        if !name.starts_with("ct1")
            || !name.bytes().all(|b| b.is_ascii_alphanumeric())
            || name.len() > 14
            || !local.is_private()
            || !peer.is_private()
            || local == peer
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        clear_route(local)?;
        clear_route(peer)?;
        let mut prior = NET_LUID_LH::default();
        // SAFETY: NUL-terminated alias and one writable LUID. Never adopt or rename a NIC.
        if unsafe { ConvertInterfaceAliasToLuid(text(name).as_ptr(), &mut prior) } == 0 {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "fixed CT1 adapter name is already in use",
            ));
        }
        let path = crate::component("CT1_WINTUN_DLL", "wintun.dll")?;
        let lib = Library::load(&path, DLL)?;
        macro_rules! api {
            ($name:expr,$ty:ty) => {{
                // SAFETY: x64 Wintun 0.14.1 C ABI, byte-pinned DLL retained
                // in the owner until every packet, session and adapter is released.
                let p = unsafe { GetProcAddress(lib.handle, $name.as_ptr().cast()) }
                    .ok_or_else(io::Error::last_os_error)?;
                unsafe { std::mem::transmute::<unsafe extern "system" fn() -> isize, $ty>(p) }
            }};
        }
        let version = api!(c"WintunGetRunningDriverVersion", Version);
        // SAFETY: no parameters. The pinned DLL may bootstrap a missing
        // driver only on explicit cold-start consent. Never replace one.
        match unsafe { version() } {
            14 => (),
            0 if crate::driver_start_allowed() => (),
            _ => {
                return Err(io::Error::other(
                    "Wintun 0.14 required; see the Windows driver setup guide",
                ));
            }
        }
        let create = api!(c"WintunCreateAdapter", Create);
        let get = api!(c"WintunGetAdapterLUID", GetLuid);
        let start = api!(c"WintunStartSession", Start);
        let event = api!(
            c"WintunGetReadWaitEvent",
            unsafe extern "system" fn(HANDLE) -> HANDLE
        );
        let mut this = Self {
            session: ptr::null_mut(),
            read_event: ptr::null_mut(),
            adapter: ptr::null_mut(),
            address: None,
            route: None,
            close: api!(c"WintunCloseAdapter", Close),
            end: api!(c"WintunEndSession", Close),
            recv: api!(c"WintunReceivePacket", Receive),
            release: api!(c"WintunReleaseReceivePacket", Return),
            allocate: api!(c"WintunAllocateSendPacket", Allocate),
            send: api!(c"WintunSendPacket", Return),
            _lib: lib,
        };
        // One stable GUID per private pair, no repeated random profiles.
        let guid = GUID::from_u128(crate::adapter_identity(local, peer));
        // SAFETY: strings and GUID are borrowed only for creation. Never
        // open, enumerate for removal, or adopt a pre-existing adapter.
        this.adapter = unsafe { create(text(name).as_ptr(), text("ConWU").as_ptr(), &guid) };
        if this.adapter.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: recheck after a possible first load, while RAII owns the adapter.
        if unsafe { version() } != 14 {
            return Err(io::Error::other("unexpected Wintun driver version"));
        }
        let mut luid = NET_LUID_LH::default();
        // SAFETY: newly created handle, output storage, valid power-of-two ring.
        unsafe {
            get(this.adapter, &mut luid);
            this.session = start(this.adapter, 4 << 20)
        }
        if this.session.is_null() {
            return Err(io::Error::last_os_error());
        }
        let mut alias = [0u16; 257];
        // SAFETY: this LUID/session belongs to our new adapter. Wintun owns the wait event.
        unsafe {
            let mut actual = GUID::default();
            status(ConvertInterfaceLuidToGuid(&luid, &mut actual))?;
            if luid.Value == 0
                || (actual.data1, actual.data2, actual.data3, actual.data4)
                    != (guid.data1, guid.data2, guid.data3, guid.data4)
            {
                return Err(io::Error::other("Wintun identity mismatch"));
            }
            status(ConvertInterfaceLuidToAlias(
                &luid,
                alias.as_mut_ptr(),
                alias.len(),
            ))?;
            if !alias.starts_with(&text(name)) {
                return Err(io::Error::other("Wintun assigned a different alias"));
            }
        }
        this.read_event = unsafe { event(this.session) };
        if this.read_event.is_null() {
            return Err(io::Error::last_os_error());
        }
        this.configure(luid, local, peer)?;
        Ok(this)
    }
    fn configure(&mut self, luid: NET_LUID_LH, local: Ipv4Addr, peer: Ipv4Addr) -> io::Result<()> {
        let end = Instant::now() + Duration::from_secs(4);
        let mut intf = MIB_IPINTERFACE_ROW::default();
        loop {
            // SAFETY: known owned LUID, this row is exclusively borrowed.
            unsafe { InitializeIpInterfaceEntry(&mut intf) }
            intf.Family = AF_INET;
            intf.InterfaceLuid = luid;
            let rc = unsafe { GetIpInterfaceEntry(&mut intf) };
            if rc == 0 {
                break;
            }
            if Instant::now() >= end || super::interrupted() {
                return status(rc);
            }
            thread::sleep(Duration::from_millis(40));
        }
        intf.NlMtu = 1280;
        intf.SitePrefixLength = 0;
        intf.ForwardingEnabled = false;
        intf.WeakHostSend = false;
        intf.WeakHostReceive = false;
        intf.RouterDiscoveryBehavior = RouterDiscoveryDisabled;
        intf.DadTransmits = 0;
        let mut a = MIB_UNICASTIPADDRESS_ROW::default();
        let mut r = MIB_IPFORWARD_ROW2::default();
        // SAFETY: active-store changes are bound only to this new LUID.
        // Record each successful creation immediately for error unwinding.
        unsafe {
            status(SetIpInterfaceEntry(&mut intf))?;
            InitializeUnicastIpAddressEntry(&mut a);
            a.InterfaceLuid = luid;
            a.Address = address(local);
            a.OnLinkPrefixLength = 32;
            a.DadState = IpDadStatePreferred;
            status(CreateUnicastIpAddressEntry(&a))?;
            self.address = Some(a);
            InitializeIpForwardEntry(&mut r);
            r.InterfaceLuid = luid;
            r.DestinationPrefix.Prefix = address(peer);
            r.DestinationPrefix.PrefixLength = 32;
            r.NextHop = address(Ipv4Addr::UNSPECIFIED);
            r.Protocol = MIB_IPPROTO_NETMGMT;
            r.Metric = 5;
            status(CreateIpForwardEntry2(&r))?;
            self.route = Some(r);
        }
        let mut best = MIB_IPFORWARD_ROW2::default();
        let mut src = SOCKADDR_INET::default();
        loop {
            // SAFETY: GetBestRoute2 selects an IPv4 source for the IPv4 destination.
            let good = unsafe {
                GetBestRoute2(
                    ptr::null(),
                    0,
                    ptr::null(),
                    &address(peer),
                    0,
                    &mut best,
                    &mut src,
                ) == 0
                    && best.InterfaceLuid.Value == luid.Value
                    && best.DestinationPrefix.PrefixLength == 32
                    && src.Ipv4.sin_addr.S_un.S_addr == u32::from_ne_bytes(local.octets())
            };
            if good {
                return Ok(());
            }
            if Instant::now() >= end || super::interrupted() {
                return Err(io::Error::other("private route not selected"));
            }
            thread::sleep(Duration::from_millis(40));
        }
    }
    pub(super) fn read_event(&self) -> HANDLE {
        self.read_event
    }
    pub fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        let mut n = 0;
        // SAFETY: receive returns n initialized bytes until this exact slot
        // is released. Never expose the borrowed ring outside this method.
        let p = unsafe { (self.recv)(self.session, &mut n) };
        if p.is_null() {
            let e = io::Error::last_os_error();
            return if e.raw_os_error() == Some(ERROR_NO_MORE_ITEMS as i32) {
                Err(io::ErrorKind::WouldBlock.into())
            } else {
                Err(e)
            };
        }
        let len = b.len().min(n as usize);
        unsafe {
            ptr::copy_nonoverlapping(p, b.as_mut_ptr(), len);
            (self.release)(self.session, p)
        }
        Ok(len)
    }
    pub fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        if b.is_empty() || b.len() > 1280 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        // SAFETY: successful allocation uniquely owns exactly b.len() bytes
        // until the packet is committed to this session.
        let p = unsafe { (self.allocate)(self.session, b.len() as u32) };
        if p.is_null() {
            let e = io::Error::last_os_error();
            return if e.raw_os_error() == Some(ERROR_BUFFER_OVERFLOW as i32) {
                Err(io::ErrorKind::WouldBlock.into())
            } else {
                Err(e)
            };
        }
        unsafe {
            ptr::copy_nonoverlapping(b.as_ptr(), p, b.len());
            (self.send)(self.session, p)
        }
        Ok(b.len())
    }
}
impl Drop for Tun {
    fn drop(&mut self) {
        // SAFETY: only rows and handles created here, success flags ensure
        // single cleanup even if configuration fails partway.
        unsafe {
            if let Some(r) = self.route.take() {
                let _ = DeleteIpForwardEntry2(&r);
            }
            if let Some(a) = self.address.take() {
                let _ = DeleteUnicastIpAddressEntry(&a);
            }
            if !self.session.is_null() {
                (self.end)(self.session)
            }
            if !self.adapter.is_null() {
                (self.close)(self.adapter)
            }
        }
    }
}

#[cfg(test)]
mod tests;
