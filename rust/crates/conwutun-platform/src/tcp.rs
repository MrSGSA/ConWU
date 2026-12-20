//! Per-connected-socket diagnostics. No module loading or sysctl writes.
use std::{io, net::TcpStream, os::fd::AsRawFd};

fn get<const N: usize>(s: &TcpStream, option: libc::c_int, minimum: usize) -> io::Result<[u8; N]> {
    let mut out = [0; N];
    let mut len = N as libc::socklen_t;
    // SAFETY: the buffer covers the entire supplied length; no retained pointers.
    let r = unsafe {
        libc::getsockopt(
            s.as_raw_fd(),
            libc::IPPROTO_TCP,
            option,
            out.as_mut_ptr().cast(),
            &mut len,
        )
    };
    if r != 0 {
        return Err(io::Error::last_os_error());
    }
    if (len as usize) < minimum || len as usize > N {
        return Err(io::Error::other("short TCP_INFO"));
    }
    Ok(out)
}

pub fn congestion(s: &TcpStream, cc: &str) -> io::Result<String> {
    if !matches!(cc, "default" | "cubic" | "reno" | "bbr") {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    if cc != "default" {
        let available =
            std::fs::read_to_string("/proc/sys/net/ipv4/tcp_available_congestion_control")?;
        if !available.split_ascii_whitespace().any(|v| v == cc) {
            return Err(io::Error::other("congestion algorithm unavailable"));
        }
        // SAFETY: Linux consumes this exact-length algorithm name synchronously.
        if unsafe {
            libc::setsockopt(
                s.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_CONGESTION,
                cc.as_ptr().cast(),
                cc.len() as _,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    let raw = get::<32>(s, libc::TCP_CONGESTION, 1)?;
    let selected =
        std::str::from_utf8(raw.split(|v| *v == 0).next().unwrap()).map_err(io::Error::other)?;
    if selected.is_empty() || (cc != "default" && cc != selected) {
        return Err(io::Error::other("unexpected TCP_CONGESTION"));
    }
    Ok(selected.to_owned())
}

#[derive(Default, Debug, Clone, Copy)]
pub struct TcpInfo {
    pub mss: u32,
    pub unacked: u32,
    pub rtt: u32,
    pub cwnd: u32,
    pub retrans: u32,
    pub acked: u64,
    pub notsent: u32,
    pub segments: u32,
    pub bytes_retrans: u64,
}
pub fn tcp_info(s: &TcpStream) -> io::Result<TcpInfo> {
    // Linux UAPI struct tcp_info is append-only. Read the fixed prefix through
    // tcpi_bytes_retrans, including fields absent from libc::tcp_info.
    let raw = get::<216>(s, libc::TCP_INFO, 216)?;
    let v = |i: usize| u32::from_ne_bytes(raw[i..i + 4].try_into().unwrap());
    let w = |i: usize| u64::from_ne_bytes(raw[i..i + 8].try_into().unwrap());
    Ok(TcpInfo {
        mss: v(16),
        unacked: v(24),
        rtt: v(68),
        cwnd: v(80),
        retrans: v(100),
        acked: w(120),
        notsent: v(144),
        segments: v(156),
        bytes_retrans: w(208),
    })
}
