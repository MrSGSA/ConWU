#[cfg(target_os = "linux")]
use anyhow::Context;
use anyhow::Result;
#[cfg(any(windows, target_os = "linux"))]
use anyhow::ensure;
use std::net::{Ipv4Addr, SocketAddrV4};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TcpIpv4Route {
    pub(crate) source: Ipv4Addr,
    pub(crate) interface: u32,
    pub(crate) gateway: Option<Ipv4Addr>,
}

pub(crate) async fn tcp_ipv4_route(observer: SocketAddrV4) -> Result<TcpIpv4Route> {
    tokio::task::spawn_blocking(move || query(observer)).await?
}

#[cfg(windows)]
fn query(observer: SocketAddrV4) -> Result<TcpIpv4Route> {
    use windows_sys::Win32::{
        NetworkManagement::IpHelper::{GetBestRoute2, MIB_IPFORWARD_ROW2},
        Networking::WinSock::{AF_INET, SOCKADDR_INET},
    };
    let mut target = SOCKADDR_INET::default();
    target.Ipv4.sin_family = AF_INET;
    target.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(observer.ip().octets());
    let mut route = MIB_IPFORWARD_ROW2::default();
    let mut source = SOCKADDR_INET::default();
    // SAFETY: The output structs and IPv4 destination are valid for GetBestRoute2.
    let source = unsafe {
        let status = GetBestRoute2(
            std::ptr::null(),
            0,
            std::ptr::null(),
            &target,
            0,
            &mut route,
            &mut source,
        );
        ensure!(
            status == 0 && source.si_family == AF_INET,
            "TCP STUN 出口查询失败"
        );
        Ipv4Addr::from(source.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes())
    };
    // SAFETY: GetBestRoute2 initialized the address union and we check its family.
    let gateway = unsafe {
        (route.NextHop.si_family == AF_INET)
            .then(|| Ipv4Addr::from(route.NextHop.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes()))
            .filter(|ip| !ip.is_unspecified())
    };
    Ok(TcpIpv4Route { source, interface: route.InterfaceIndex, gateway })
}

#[cfg(target_os = "linux")]
fn query(observer: SocketAddrV4) -> Result<TcpIpv4Route> {
    let output = std::process::Command::new("ip")
        .args(["-j", "route", "get", &observer.ip().to_string()])
        .output()?;
    ensure!(output.status.success(), "TCP STUN 出口查询失败");
    let routes: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    let row = &routes[0];
    let source = row["prefsrc"]
        .as_str()
        .context("TCP STUN 出口缺少源地址")?
        .parse()?;
    let name = std::ffi::CString::new(row["dev"].as_str().context("TCP STUN 出口缺少接口")?)?;
    // SAFETY: The interface name is NUL terminated for the duration of the call.
    let interface = unsafe { libc::if_nametoindex(name.as_ptr()) };
    ensure!(interface != 0, "TCP STUN 出口接口已消失");
    let gateway = row["gateway"].as_str().map(str::parse).transpose()?;
    Ok(TcpIpv4Route { source, interface, gateway })
}

#[cfg(not(any(windows, target_os = "linux")))]
fn query(_observer: SocketAddrV4) -> Result<TcpIpv4Route> {
    anyhow::bail!("当前平台未提供 TCP STUN 出口识别")
}
