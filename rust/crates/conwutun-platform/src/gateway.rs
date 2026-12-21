//! Read-only default-route selection. No multicast discovery or target override.
use std::net::Ipv4Addr;

pub fn private_gateway(local: Ipv4Addr, observer: Ipv4Addr) -> Option<Ipv4Addr> {
    if !local.is_private() || !crate::admission::unicast(local.into()) {
        return None;
    }
    selected(local, observer).filter(|&g| {
        g != local
            && g != observer
            && g.is_private()
            && crate::admission::unicast(g.into())
            && g.octets()[3] != 0
    })
}

#[cfg(target_os = "linux")]
fn selected(local: Ipv4Addr, observer: Ipv4Addr) -> Option<Ipv4Addr> {
    linux_route(
        &std::fs::read_to_string("/proc/net/route").ok()?,
        local,
        observer,
    )
}

#[cfg(target_os = "linux")]
fn linux_route(routes: &str, local: Ipv4Addr, observer: Ipv4Addr) -> Option<Ipv4Addr> {
    struct Route<'a> {
        dev: &'a str,
        net: u32,
        mask: u32,
        gw: u32,
        metric: u32,
    }
    let parse = |s: &str| u32::from_str_radix(s, 16).ok().map(u32::from_be);
    let mut all = Vec::new();
    for row in routes.lines().skip(1) {
        let v: Vec<_> = row.split_whitespace().collect();
        if v.len() < 8 {
            return None;
        }
        let flags = u32::from_str_radix(v[3], 16).ok()?;
        if flags & 1 == 0 || flags & 0x200 != 0 {
            continue;
        }
        let mask = parse(v[7])?;
        if mask.leading_ones() != mask.count_ones() {
            return None;
        }
        let gw = parse(v[2])?;
        if (flags & 2 != 0) != (gw != 0) {
            continue;
        }
        all.push(Route {
            dev: v[0],
            net: parse(v[1])?,
            mask,
            gw,
            metric: v[6].parse().ok()?,
        });
    }
    let best = |ip: u32| {
        all.iter()
            .filter(|r| ip & r.mask == r.net)
            .min_by_key(|r| (r.mask.leading_ones().abs_diff(32), r.metric))
    };
    let route = best(observer.into())?;
    let default = all
        .iter()
        .filter(|r| r.net == 0 && r.mask == 0 && r.gw != 0)
        .min_by_key(|r| r.metric)?;
    let link = best(default.gw)?;
    if route.dev != default.dev
        || route.gw != default.gw
        || link.dev != default.dev
        || link.gw != 0
        || link.mask == 0
        || u32::from(local) & link.mask != link.net
        || default.gw == link.net
        || default.gw == link.net | !link.mask
        || all.iter().any(|r| {
            r.mask == 0
                && r.metric == default.metric
                && (r.dev != default.dev || r.gw != default.gw)
        })
    {
        return None;
    }
    Some(default.gw.into())
}

#[cfg(windows)]
fn selected(local: Ipv4Addr, observer: Ipv4Addr) -> Option<Ipv4Addr> {
    use windows_sys::Win32::{
        NetworkManagement::IpHelper::{GetBestRoute2, MIB_IPFORWARD_ROW2},
        Networking::WinSock::{AF_INET, SOCKADDR_INET},
    };
    let query = |dest: Ipv4Addr| {
        let mut target = SOCKADDR_INET::default();
        target.Ipv4.sin_family = AF_INET;
        target.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(dest.octets());
        let mut row = MIB_IPFORWARD_ROW2::default();
        let mut source = SOCKADDR_INET::default();
        // SAFETY: all output records live through this synchronous query.
        // Read only initialized IPv4 variants after checking the families.
        unsafe {
            if GetBestRoute2(
                std::ptr::null(),
                0,
                std::ptr::null(),
                &target,
                0,
                &mut row,
                &mut source,
            ) != 0
                || source.si_family != AF_INET
                || row.NextHop.si_family != AF_INET
                || source.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes() != local.octets()
            {
                return None;
            }
            let hop = Ipv4Addr::from(row.NextHop.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes());
            Some((row.InterfaceIndex, row.DestinationPrefix.PrefixLength, hop))
        }
    };
    let (index, len, hop) = query(observer)?;
    if len != 0 || index == 0 || !hop.is_private() {
        return None;
    }
    let (nic, prefix, next) = query(hop)?;
    (index == nic && prefix > 0 && next.is_unspecified()).then_some(hop)
}

#[cfg(all(target_os = "linux", test))]
mod tests {
    use super::*;
    #[test]
    fn a_private_neighbour_is_insufficient_without_a_matching_default() {
        let data = "Iface Destination Gateway Flags RefCnt Use Metric Mask\neth0 00000000 0101A8C0 0003 0 0 10 00000000\neth0 0001A8C0 00000000 0001 0 0 0 00FFFFFF\n";
        let route =
            |text: &str| linux_route(text, [192, 168, 1, 3].into(), [203, 0, 113, 2].into());
        assert_eq!(route(data), Some([192, 168, 1, 1].into()));
        for text in [
            data.replace("0101A8C0", "0102A8C0"),
            data.replace("0003", "0001"),
            data.replace("eth0 0001", "eth1 0001"),
            format!("{data}other 00000000 0201A8C0 0003 0 0 10 00000000\n"),
            format!("{data}tun0 00000080 00000000 0001 0 0 1 00000080\n"),
        ] {
            assert_eq!(route(&text), None);
        }
    }
}
