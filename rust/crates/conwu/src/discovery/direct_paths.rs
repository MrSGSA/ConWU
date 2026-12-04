use super::{local_route, public};
use conwu_core::code::valid_endpoint;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

const MAX_LAN_ENDPOINTS: usize = 4;

#[derive(Clone, Default, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default, deny_unknown_fields)]
pub(crate) struct DirectPaths {
    pub lan: Vec<SocketAddr>,
    pub ipv6: Option<SocketAddr>,
}

fn lan_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.is_private(),
        IpAddr::V6(ip) => ip.is_unique_local(),
    }
}

pub(crate) fn normalize_endpoint(endpoint: SocketAddr) -> SocketAddr {
    match endpoint {
        SocketAddr::V6(address) => address.ip().to_ipv4_mapped().map_or(endpoint,
            |ip| SocketAddr::new(ip.into(), address.port())),
        SocketAddr::V4(_) => endpoint,
    }
}

pub(crate) fn on_link_lan(peer: SocketAddr) -> bool {
    lan_ip(peer.ip()) && local_route(peer).ok().is_some_and(|source| {
        local_subnets().iter().any(|subnet| subnet.ip == source && subnet.contains_peer(peer.ip()))
    })
}

pub(crate) fn ipv4_available(observers: &[String]) -> bool {
    local_route(SocketAddr::from(([192, 0, 2, 1], 3478))).is_ok()
        || observers
            .iter()
            .filter_map(|server| server.parse::<SocketAddr>().ok())
            .any(|observer| observer.is_ipv4() && local_route(observer).is_ok())
}

impl DirectPaths {
    pub fn valid(&self) -> bool {
        self.lan.len() <= MAX_LAN_ENDPOINTS
            && self
                .lan
                .iter()
                .all(|endpoint| valid_endpoint(endpoint) && lan_ip(endpoint.ip()))
            && self.ipv6.is_none_or(|endpoint| {
                endpoint.is_ipv6() && valid_endpoint(&endpoint) && public(endpoint.ip())
            })
    }

    pub fn is_empty(&self) -> bool {
        self.lan.is_empty() && self.ipv6.is_none()
    }

    pub fn local(port: u16, preferred: Option<IpAddr>, virtual_ip: Option<IpAddr>) -> Self {
        let mut addresses = local_subnets();
        addresses.sort_by_key(|subnet| (Some(subnet.ip) != preferred, subnet.ip, subnet.prefix));
        let ipv6 = preferred
            .filter(|ip| ip.is_ipv6() && public(*ip))
            .map(|ip| SocketAddr::new(ip, port))
            .or_else(|| super::ipv6_candidate(port))
            .or_else(|| {
                addresses.iter().find_map(|subnet| {
                    (subnet.ip.is_ipv6() && public(subnet.ip))
                        .then_some(SocketAddr::new(subnet.ip, port))
                })
            });
        let mut lan = Vec::new();
        for subnet in addresses
            .into_iter()
            .filter(|subnet| Some(subnet.ip) != virtual_ip && lan_ip(subnet.ip))
        {
            let endpoint = SocketAddr::new(subnet.ip, port);
            if valid_endpoint(&endpoint) && !lan.contains(&endpoint) {
                lan.push(endpoint);
                if lan.len() == MAX_LAN_ENDPOINTS {
                    break;
                }
            }
        }
        Self { lan, ipv6 }
    }

    /// Each address must use a real local route. The LAN tier only accepts a
    /// unicast destination on a directly attached subnet on that route.
    pub fn dial_tiers(&self, allow_lan: bool) -> [Vec<(SocketAddr, SocketAddr)>; 2] {
        let subnets = if allow_lan && !self.lan.is_empty() {
            local_subnets()
        } else {
            Vec::new()
        };
        let lan = self
            .lan
            .iter()
            .copied()
            .filter(|_| allow_lan)
            .filter_map(|peer| {
                let source = local_route(peer).ok()?;
                subnets
                    .iter()
                    .any(|subnet| subnet.ip == source && subnet.contains_peer(peer.ip()))
                    .then_some((peer, SocketAddr::new(source, 0)))
            })
            .collect();
        let ipv6 = self
            .ipv6
            .into_iter()
            .filter_map(|peer| {
                let source = local_route(peer).ok()?;
                (source != peer.ip() && public(source))
                    .then_some((peer, SocketAddr::new(source, 0)))
            })
            .collect();
        [lan, ipv6]
    }
}

#[derive(Clone, Copy)]
pub(super) struct Subnet {
    pub(super) ip: IpAddr,
    pub(super) index: u32,
    prefix: u8,
}

impl Subnet {
    fn contains_peer(&self, peer: IpAddr) -> bool {
        if self.ip == peer || self.prefix == 0 {
            return false;
        }
        match (self.ip, peer, self.prefix) {
            (IpAddr::V4(local), IpAddr::V4(peer), 1..=32) => {
                let mask = u32::MAX << (32 - self.prefix);
                let peer = u32::from(peer);
                let host = peer & !mask;
                u32::from(local) & mask == peer & mask
                    && (self.prefix >= 31 || (host != 0 && host != !mask))
            }
            (IpAddr::V6(local), IpAddr::V6(peer), 1..=128) => {
                let mask = u128::MAX << (128 - self.prefix);
                u128::from(local) & mask == u128::from(peer) & mask
            }
            _ => false,
        }
    }
}

#[cfg(target_os = "linux")]
pub(super) fn local_subnets() -> Vec<Subnet> {
    use std::ptr;
    struct Interfaces(*mut libc::ifaddrs);
    impl Drop for Interfaces {
        fn drop(&mut self) {
            unsafe {
                libc::freeifaddrs(self.0);
            }
        }
    }
    unsafe fn address(raw: *const libc::sockaddr) -> Option<IpAddr> {
        match unsafe { raw.as_ref()? }.sa_family as i32 {
            libc::AF_INET => Some(
                Ipv4Addr::from(
                    unsafe { (*raw.cast::<libc::sockaddr_in>()).sin_addr.s_addr }.to_ne_bytes(),
                )
                .into(),
            ),
            libc::AF_INET6 => Some(
                Ipv6Addr::from(unsafe { (*raw.cast::<libc::sockaddr_in6>()).sin6_addr.s6_addr })
                    .into(),
            ),
            _ => None,
        }
    }
    let mut head = ptr::null_mut();
    // getifaddrs owns the nodes and address records until freeifaddrs.
    if unsafe { libc::getifaddrs(&mut head) } != 0 || head.is_null() {
        return Vec::new();
    }
    let guard = Interfaces(head);
    let mut current = guard.0;
    let mut subnets = Vec::new();
    while let Some(row) = unsafe { current.as_ref() } {
        current = row.ifa_next;
        if row.ifa_flags & libc::IFF_UP as u32 == 0
            || row.ifa_flags & (libc::IFF_LOOPBACK | libc::IFF_POINTOPOINT) as u32 != 0
        {
            continue;
        }
        let name = unsafe { std::ffi::CStr::from_ptr(row.ifa_name) }.to_string_lossy();
        if super::ipv4_route::virtual_interface(&name)
            || std::path::Path::new("/sys/class/net").join(name.as_ref()).join("tun_flags").exists()
        {
            continue;
        }
        let index = unsafe { libc::if_nametoindex(row.ifa_name) };
        let Some(ip) = (unsafe { address(row.ifa_addr) }) else {
            continue;
        };
        let prefix = match unsafe { address(row.ifa_netmask) } {
            Some(IpAddr::V4(mask)) if ip.is_ipv4() => {
                let bits = u32::from(mask);
                (bits.leading_ones() == bits.count_ones()).then_some(bits.count_ones())
            }
            Some(IpAddr::V6(mask)) if ip.is_ipv6() => {
                let bits = u128::from(mask);
                (bits.leading_ones() == bits.count_ones()).then_some(bits.count_ones())
            }
            _ => None,
        };
        if let Some(prefix) = prefix {
            subnets.push(Subnet {
                ip,
                index,
                prefix: prefix as u8,
            });
        }
    }
    subnets
}

#[cfg(windows)]
pub(super) fn local_subnets() -> Vec<Subnet> {
    use std::{mem::size_of, ptr};
    use windows_sys::Win32::{
        Foundation::ERROR_BUFFER_OVERFLOW,
        NetworkManagement::{
            IpHelper::{
                GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST,
                GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH,
            },
            Ndis::IfOperStatusUp,
        },
        Networking::WinSock::{
            AF_INET, AF_INET6, AF_UNSPEC, IpDadStatePreferred, SOCKADDR_IN, SOCKADDR_IN6,
        },
    };
    let mut bytes = 16 * 1024;
    for _ in 0..3 {
        if bytes > 1024 * 1024 {
            break;
        }
        let mut buffer = vec![0usize; (bytes as usize).div_ceil(size_of::<usize>())];
        let head = buffer.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        // The native list and all of its address records borrow this aligned buffer.
        let code = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC as u32,
                GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_DNS_SERVER | GAA_FLAG_SKIP_MULTICAST,
                ptr::null(),
                head,
                &mut bytes,
            )
        };
        if code == ERROR_BUFFER_OVERFLOW {
            continue;
        }
        if code != 0 {
            break;
        }
        let mut current = head;
        let mut subnets = Vec::new();
        while let Some(adapter) = unsafe { current.as_ref() } {
            current = adapter.Next;
            const LOOPBACK: u32 = 24;
            const PROPRIETARY_VIRTUAL: u32 = 53;
            const TUNNEL: u32 = 131;
            let description = [adapter.FriendlyName, adapter.Description].map(|value| {
                if value.is_null() { return String::new(); }
                // Both strings belong to the GetAdaptersAddresses buffer.
                unsafe {
                    let mut len = 0;
                    while *value.add(len) != 0 {
                        len += 1;
                    }
                    String::from_utf16_lossy(std::slice::from_raw_parts(value, len))
                }
            });
            if adapter.OperStatus != IfOperStatusUp
                || matches!(adapter.IfType, LOOPBACK | PROPRIETARY_VIRTUAL | TUNNEL)
                || description.iter().any(|name| super::ipv4_route::virtual_interface(name))
            {
                continue;
            }
            let mut unicast = adapter.FirstUnicastAddress;
            while let Some(row) = unsafe { unicast.as_ref() } {
                unicast = row.Next;
                if row.DadState != IpDadStatePreferred {
                    continue;
                }
                let Some(address) = (unsafe { row.Address.lpSockaddr.as_ref() }) else {
                    continue;
                };
                let len = row.Address.iSockaddrLength as usize;
                let ip = match address.sa_family {
                    AF_INET if len >= size_of::<SOCKADDR_IN>() => {
                        let address = unsafe { &*row.Address.lpSockaddr.cast::<SOCKADDR_IN>() };
                        IpAddr::from(Ipv4Addr::from(
                            unsafe { address.sin_addr.S_un.S_addr }.to_ne_bytes(),
                        ))
                    }
                    AF_INET6 if len >= size_of::<SOCKADDR_IN6>() => {
                        let address = unsafe { &*row.Address.lpSockaddr.cast::<SOCKADDR_IN6>() };
                        IpAddr::from(Ipv6Addr::from(unsafe { address.sin6_addr.u.Byte }))
                    }
                    _ => continue,
                };
                subnets.push(Subnet {
                    ip,
                    index: if ip.is_ipv4() {
                        unsafe { adapter.Anonymous1.Anonymous.IfIndex }
                    } else {
                        adapter.Ipv6IfIndex
                    },
                    prefix: row.OnLinkPrefixLength,
                });
            }
        }
        return subnets;
    }
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lan_requires_unicast_in_the_actual_subnet() -> anyhow::Result<()> {
        let local = Subnet {
            ip: "10.2.4.17".parse()?,
            index: 1,
            prefix: 23,
        };
        assert!(local.contains_peer("10.2.5.110".parse()?));
        for peer in ["10.2.4.17", "10.2.5.255", "10.2.4.0", "10.2.6.10"] {
            assert!(!local.contains_peer(peer.parse()?));
        }
        let ula = Subnet {
            ip: "fd45:aa::1".parse()?,
            index: 1,
            prefix: 64,
        };
        assert!(ula.contains_peer("fd45:aa::2".parse()?));
        assert!(!ula.contains_peer("fd45:aa:1::2".parse()?));
        Ok(())
    }
}
