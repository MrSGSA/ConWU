//! Port estimation and socket helpers for TCP simultaneous open.

pub mod burst;
pub mod collision;
pub mod estimator;
pub mod handover;

/// Select the outgoing interface before binding the socket to its source address.
pub fn bind_interface(
    socket: &socket2::Socket,
    ipv6: bool,
    index: Option<u32>,
) -> std::io::Result<()> {
    let Some(index) = index.and_then(std::num::NonZeroU32::new) else {
        return Ok(());
    };
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        use windows_sys::Win32::Networking::WinSock::{
            IP_UNICAST_IF, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, WSAGetLastError, setsockopt,
        };
        let (level, option, value) = if ipv6 {
            (IPPROTO_IPV6, IPV6_UNICAST_IF, index.get())
        } else {
            (IPPROTO_IP, IP_UNICAST_IF, index.get().to_be())
        };
        // Winsock copies the interface index. IPv4 takes network byte order.
        unsafe {
            if setsockopt(socket.as_raw_socket() as _, level, option, (&value as *const u32).cast(), 4) != 0 {
                return Err(std::io::Error::from_raw_os_error(WSAGetLastError()));
            }
        }
    }
    #[cfg(target_os = "linux")]
    {
        let bound = if ipv6 {
            socket.bind_device_by_index_v6(Some(index))
        } else {
            socket.bind_device_by_index_v4(Some(index))
        };
        if let Err(error) = bound
            && !matches!(error.raw_os_error(), Some(libc::EPERM | libc::EACCES | libc::ENOPROTOOPT))
        {
            return Err(error);
        }
        // Older kernels or restricted processes can still bind the physical source address.
    }
    Ok(())
}

#[cfg(test)]
mod tests;
