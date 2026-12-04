use anyhow::{Context, Result, ensure};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TcpIpv4Route {
    pub(crate) source: Ipv4Addr,
    pub(crate) interface: u32,
    pub(crate) gateway: Option<Ipv4Addr>,
}

#[derive(Clone, Copy)]
pub(crate) struct Route {
    pub(crate) source: IpAddr,
    pub(crate) interface: u32,
    pub(crate) gateway: Option<SocketAddr>,
    metric: u32,
}

pub(crate) fn virtual_interface(name: &str) -> bool {
    let name = name.trim().to_ascii_lowercase();
    ["et_", "utun", "wg", "tun", "tap", "wintun", "veth", "virbr", "br-", "docker",
        "tailscale", "zerotier", "conwu", "cw_", "vmnet", "vboxnet", "ppp", "vpn", "proxy",
        "clash", "sing-box", "mihomo", "warp", "zt"]
        .iter().any(|prefix| name.starts_with(prefix))
        || ["wintun", "wireguard", "openvpn", "tap-windows", "vpn", "hyper-v",
            "virtualbox", "vmware", "conwu", "docker", "wsl", "tailscale", "zerotier",
            "virtual ethernet", "wireguard tunnel", "loopback"]
            .iter().any(|part| name.contains(part))
}

pub(crate) async fn tcp_ipv4_route(observer: SocketAddrV4) -> Result<TcpIpv4Route> {
    let route = tokio::task::spawn_blocking(move || physical_route(observer.into())).await??;
    let IpAddr::V4(source) = route.source else {
        anyhow::bail!("TCP STUN 出口没有 IPv4 地址");
    };
    Ok(TcpIpv4Route {
        source,
        interface: route.interface,
        gateway: route.gateway.and_then(|endpoint| match endpoint.ip() {
            IpAddr::V4(ip) => Some(ip),
            _ => None,
        }),
    })
}

pub(crate) fn source_interface(source: IpAddr) -> Result<Option<u32>> {
    if source.is_loopback() || source.is_unspecified() {
        return Ok(None);
    }
    let index = super::direct_paths::local_subnets().into_iter()
        .find(|address| address.ip == source)
        .map(|address| address.index)
        .context("源地址不在可用物理接口上")?;
    Ok(Some(index))
}

pub(crate) fn bind_source(socket: &socket2::Socket, source: IpAddr) -> Result<()> {
    conwu_core::nat_tcp_punch::bind_interface(socket, source.is_ipv6(), source_interface(source)?)?;
    Ok(())
}

pub(crate) fn physical_route(remote: SocketAddr) -> Result<Route> {
    if remote.ip().is_loopback() {
        let source = system_source(remote)?;
        return Ok(Route { source, interface: 0, gateway: None, metric: 0 });
    }
    let subnets = super::direct_paths::local_subnets();
    let mut interfaces = subnets.iter()
        .filter(|address| address.ip.is_ipv4() == remote.is_ipv4())
        .map(|address| address.index)
        .filter(|index| *index != 0)
        .collect::<Vec<_>>();
    interfaces.sort_unstable();
    interfaces.dedup();
    let valid = |route: &Route| subnets.iter().any(|address| {
        address.index == route.interface && address.ip == route.source
    });
    if let Ok(best) = query(remote, 0)
        && valid(&best)
    {
        return Ok(best);
    }
    interfaces.into_iter()
        .filter_map(|index| query(remote, index).ok().filter(&valid))
        .min_by_key(|route| route.metric)
        .context("未找到可用的物理出口")
}

pub(crate) fn local_source(remote: SocketAddr) -> Result<IpAddr> {
    if let Ok(source) = system_source(remote)
        && source_interface(source).is_ok()
    {
        return Ok(source);
    }
    Ok(physical_route(remote)?.source)
}

pub(crate) fn system_source(remote: SocketAddr) -> Result<IpAddr> {
    let socket = std::net::UdpSocket::bind(if remote.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" })?;
    socket.connect(remote)?;
    Ok(socket.local_addr()?.ip())
}

#[cfg(windows)]
fn query(remote: SocketAddr, index: u32) -> Result<Route> {
    use windows_sys::Win32::{
        NetworkManagement::IpHelper::{GetBestRoute2, MIB_IPFORWARD_ROW2},
        Networking::WinSock::{AF_INET, AF_INET6, SOCKADDR_INET},
    };
    let mut target = SOCKADDR_INET::default();
    match remote {
        SocketAddr::V4(remote) => {
            target.Ipv4.sin_family = AF_INET;
            target.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(remote.ip().octets());
        }
        SocketAddr::V6(remote) => {
            target.Ipv6.sin6_family = AF_INET6;
            target.Ipv6.sin6_addr.u.Byte = remote.ip().octets();
            target.Ipv6.Anonymous.sin6_scope_id = remote.scope_id();
        }
    }
    let mut row = MIB_IPFORWARD_ROW2::default();
    let mut source = SOCKADDR_INET::default();
    // The output unions can be read after GetBestRoute2 initializes their families.
    unsafe {
        ensure!(GetBestRoute2(std::ptr::null(), index, std::ptr::null(), &target, 0, &mut row, &mut source) == 0,
            "物理出口查询失败");
        let address = |value: SOCKADDR_INET| match value.si_family {
            AF_INET => Some(SocketAddr::new(Ipv4Addr::from(value.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes()).into(), 0)),
            AF_INET6 => Some(SocketAddr::V6(std::net::SocketAddrV6::new(
                value.Ipv6.sin6_addr.u.Byte.into(), 0, 0, value.Ipv6.Anonymous.sin6_scope_id))),
            _ => None,
        };
        let mut gateway = address(row.NextHop).filter(|endpoint| !endpoint.ip().is_unspecified());
        if let Some(SocketAddr::V6(endpoint)) = &mut gateway
            && endpoint.ip().is_unicast_link_local() && endpoint.scope_id() == 0
        {
            endpoint.set_scope_id(row.InterfaceIndex);
        }
        Ok(Route {
            source: address(source).context("物理出口缺少源地址")?.ip(),
            interface: row.InterfaceIndex,
            gateway,
            metric: row.Metric,
        })
    }
}

#[cfg(target_os = "linux")]
fn query(remote: SocketAddr, index: u32) -> Result<Route> {
    use std::ffi::{CStr, CString};
    let mut command = std::process::Command::new("ip");
    command.args(["-j", "route", "get", &remote.ip().to_string()]);
    if index != 0 {
        let mut name = [0; libc::IF_NAMESIZE];
        // The kernel writes at most IF_NAMESIZE bytes including NUL.
        ensure!(!unsafe { libc::if_indextoname(index, name.as_mut_ptr()) }.is_null(), "出口接口已消失");
        command.args(["oif", unsafe { CStr::from_ptr(name.as_ptr()) }.to_str()?]);
    }
    let output = command.output()?;
    ensure!(output.status.success(), "物理出口查询失败");
    let rows: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    let row = &rows[0];
    let name = CString::new(row["dev"].as_str().context("路由缺少接口")?)?;
    let interface = unsafe { libc::if_nametoindex(name.as_ptr()) };
    ensure!(interface != 0, "出口接口已消失");
    let gateway = row["gateway"].as_str().map(str::parse::<IpAddr>).transpose()?.map(|ip| {
        match ip {
            IpAddr::V6(ip) if ip.is_unicast_link_local() => SocketAddr::V6(std::net::SocketAddrV6::new(ip, 0, 0, interface)),
            _ => SocketAddr::new(ip, 0),
        }
    });
    Ok(Route {
        source: row["prefsrc"].as_str().context("出口缺少源地址")?.parse()?,
        interface,
        gateway,
        metric: row["metric"].as_u64().unwrap_or(0) as u32,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overlay_interfaces_are_excluded() {
        for name in ["Wintun Userspace Tunnel", "vEthernet (WSL)", "Hyper-V Network Adapter",
            "TAP-Windows Adapter V9", "et_7", "wg0", "utun4", "DockerNAT", "ConWU-a123", "tailscale0"]
        {
            assert!(virtual_interface(name), "{name}");
        }
        for name in ["Intel(R) Wi-Fi 6E AX211", "Realtek Gaming 2.5GbE", "Ethernet", "eth0", "enp6s0", "wlp3s0"] {
            assert!(!virtual_interface(name), "{name}");
        }
    }

    #[test]
    fn physical_route_reuses_the_loopback_for_local_fixtures() -> Result<()> {
        let route = physical_route("127.0.0.1:3478".parse()?)?;
        assert!(route.source.is_loopback());
        assert_eq!(route.interface, 0);
        Ok(())
    }
}
