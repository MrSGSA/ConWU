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
        IpAddr::V4(ip) => ip.is_private() || (ip.octets()[0] == 100 && ip.octets()[1] & 0xc0 == 64),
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

    pub fn local(port: u16, preferred: Option<IpAddr>, virtual_ip: Option<IpAddr>,
        listener_v6: Option<IpAddr>, mapped_v6: Option<(SocketAddr, IpAddr)>) -> Self {
        let mut addresses = local_subnets();
        addresses.sort_by_key(|subnet| (subnet.temporary, Some(subnet.ip) != preferred, subnet.ip, subnet.prefix));
        let ipv6 = listener_v6.and_then(|listener| {
            let source = local_route(super::IPV6_ROUTE_TARGET).ok()?;
            routed_ipv6(&addresses, source, listener, port, mapped_v6)
        });
        let mut lan = Vec::new();
        for subnet in addresses
            .into_iter()
            .filter(|subnet| Some(subnet.ip) != virtual_ip && subnet.ip.is_ipv4() && lan_ip(subnet.ip))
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
        self.dial_tiers_with_shared_ipv4(allow_lan, false)
    }

    pub fn dial_tiers_with_shared_ipv4(&self, allow_lan: bool, shared_ipv4: bool) -> [Vec<(SocketAddr, SocketAddr)>; 2] {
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
                    .any(|subnet| subnet.ip == source && (subnet.contains_peer(peer.ip())
                        || shared_ipv4 && peer.is_ipv4() && source != peer.ip() && lan_ip(peer.ip())))
                    .then_some((peer, SocketAddr::new(source, 0)))
            })
            .collect();
        let ipv6 = self
            .ipv6
            .into_iter()
            .filter_map(|peer| {
                let source = ipv6_source(peer)?;
                (source != peer.ip()).then_some((peer, SocketAddr::new(source, 0)))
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
    temporary: bool,
}

pub(super) fn ipv6_source(peer: SocketAddr) -> Option<IpAddr> {
    let source = local_route(peer).ok()?;
    let addresses = local_subnets();
    routed_ipv6(&addresses, source, Ipv6Addr::UNSPECIFIED.into(), peer.port(), None).map(|v| v.ip())
}

fn routed_ipv6(addresses: &[Subnet], source: IpAddr, listener: IpAddr, port: u16,
    mapped: Option<(SocketAddr, IpAddr)>) -> Option<SocketAddr> {
    let index = addresses.iter().find(|address| address.ip == source && source.is_ipv6())?.index;
    let eligible = |address: &Subnet| address.index == index && address.ip.is_ipv6()
        && (listener.is_unspecified() || listener == address.ip);
    if let Some((endpoint, local)) = mapped
        && addresses.iter().any(|address| eligible(address) && address.ip == local)
    {
        return Some(endpoint);
    }
    addresses.iter().filter(|address| eligible(address) && public(address.ip))
        .min_by_key(|address| (address.temporary, address.ip != source))
        .map(|address| SocketAddr::new(address.ip, port))
}

#[cfg(target_os = "linux")]
fn ipv6_address_flags(rows: &str) -> std::collections::HashMap<(u32, Ipv6Addr), u32> {
    rows.lines().filter_map(|line| {
        let mut fields = line.split_whitespace();
        let address = Ipv6Addr::from(u128::from_str_radix(fields.next()?, 16).ok()?);
        let index = u32::from_str_radix(fields.next()?, 16).ok()?;
        let flags = u32::from_str_radix(fields.nth(2)?, 16).ok()?;
        Some(((index, address), flags))
    }).collect()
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
    let ipv6_flags = ipv6_address_flags(&std::fs::read_to_string("/proc/net/if_inet6").unwrap_or_default());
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
        let temporary = if let IpAddr::V6(ip) = ip {
            let flags = ipv6_flags.get(&(index, ip)).copied().unwrap_or(0);
            if flags & 0x68 != 0 { continue; } // tentative, deprecated or DAD failed
            flags & 1 != 0
        } else { false };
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
                temporary,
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
                    temporary: ip.is_ipv6() && unsafe { row.Anonymous.Anonymous.Flags } & 2 != 0,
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
    fn ipv6_advertisement_follows_its_own_route_and_listener() {
        let ethernet: IpAddr = "fe80::1".parse().unwrap();
        let wlan: IpAddr = "2606:4700::2".parse().unwrap();
        let any = Ipv6Addr::UNSPECIFIED.into();
        let addresses = [
            Subnet { ip: ethernet, index: 1, prefix: 64, temporary: false },
            Subnet { ip: wlan, index: 2, prefix: 64, temporary: false },
        ];
        let mapped: SocketAddr = "[2606:4700::4]:44001".parse().unwrap();
        assert_eq!(routed_ipv6(&addresses, ethernet, any, 4000, Some((mapped, wlan))), None);
        assert_eq!(routed_ipv6(&addresses, wlan, ethernet, 4000, None), None);
        assert_eq!(routed_ipv6(&addresses, wlan, any, 4000, None), Some(SocketAddr::new(wlan, 4000)));
        assert_eq!(routed_ipv6(&addresses, wlan, wlan, 4000, Some((mapped, wlan))), Some(mapped));
    }

    #[test]
    fn private_candidates_include_carrier_grade_nat_and_exclude_other_shared_ranges() -> anyhow::Result<()> {
        for text in ["100.64.0.1", "100.127.255.254", "172.16.4.2"] { assert!(lan_ip(text.parse()?)); }
        for text in ["100.63.0.1", "100.128.0.1", "169.254.1.1"] { assert!(!lan_ip(text.parse()?)); }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn ipv6_flags_keep_deprecated_status_alongside_extended_flags() -> anyhow::Result<()> {
        let rows = "26064700470000000000000000001111 02 40 00 1a0 eth0\n26064700470000000000000000001112 02 40 00 81 eth0\n";
        let flags = ipv6_address_flags(rows);
        assert_eq!(flags[&(2, "2606:4700:4700::1111".parse()?)], 0x1a0);
        assert_eq!(flags[&(2, "2606:4700:4700::1112".parse()?)], 0x81);
        Ok(())
    }

    #[test]
    fn lan_requires_unicast_in_the_actual_subnet() -> anyhow::Result<()> {
        let local = Subnet {
            ip: "10.2.4.17".parse()?,
            index: 1,
            temporary: false,
            prefix: 23,
        };
        assert!(local.contains_peer("10.2.5.110".parse()?));
        for peer in ["10.2.4.17", "10.2.5.255", "10.2.4.0", "10.2.6.10"] {
            assert!(!local.contains_peer(peer.parse()?));
        }
        let ula = Subnet {
            ip: "fd45:aa::1".parse()?,
            index: 1,
            temporary: false,
            prefix: 64,
        };
        assert!(ula.contains_peer("fd45:aa::2".parse()?));
        assert!(!ula.contains_peer("fd45:aa:1::2".parse()?));
        Ok(())
    }
}
