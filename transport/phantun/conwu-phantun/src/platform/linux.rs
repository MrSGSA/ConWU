use crate::Config;
use fake_tcp::tun::TunDevice;
use std::{
    io, mem,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
};
use tokio::io::unix::AsyncFd;

pub struct Device {
    receive: AsyncFd<OwnedFd>,
    transmit: AsyncFd<OwnedFd>,
    control_peer: std::sync::Arc<std::sync::RwLock<Option<std::net::SocketAddrV4>>>,
}

fn fd(value: i32) -> io::Result<OwnedFd> {
    if value < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(unsafe { OwnedFd::from_raw_fd(value) })
    }
}

fn option<T>(socket: i32, level: i32, name: i32, value: &T) -> io::Result<()> {
    if unsafe {
        libc::setsockopt(
            socket,
            level,
            name,
            value as *const T as *const _,
            mem::size_of::<T>() as _,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

impl Device {
    pub fn open(config: &Config, peer_scope: Option<Ipv4Addr>) -> io::Result<Self> {
        let interface = std::env::var("CONWU_OUTBOUND_IF_INDEX").ok()
            .and_then(|value| value.parse::<i32>().ok()).filter(|index| *index > 0);
        let ipv6 = config.source.is_ipv6();
        let ethertype = if ipv6 { libc::ETH_P_IPV6 } else { libc::ETH_P_IP };
        let protocol = (ethertype as u16).to_be();
        // SOCK_DGRAM at AF_PACKET exposes complete IP packets without Ethernet
        // headers, before the parent's owned kernel TCP-drop rule.
        let receive = fd(unsafe {
            libc::socket(
                libc::AF_PACKET,
                libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                protocol as i32,
            )
        })?;
        let address = libc::sockaddr_ll {
            sll_family: libc::AF_PACKET as _,
            sll_protocol: protocol,
            sll_ifindex: interface.unwrap_or(0),
            ..unsafe { mem::zeroed() }
        };
        if unsafe {
            libc::bind(
                receive.as_raw_fd(),
                &address as *const _ as *const _,
                mem::size_of_val(&address) as _,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        option(
            receive.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            &(4i32 << 20),
        )?;
        let mut code = vec![];
        fn instruction(code: &mut Vec<libc::sock_filter>, op: u16, k: u32) {
            code.push(libc::sock_filter {
                code: op,
                jt: 0,
                jf: 0,
                k,
            });
        }
        fn equal(code: &mut Vec<libc::sock_filter>, expected: u32) {
            code.push(libc::sock_filter {
                code: 0x15,
                jt: 1,
                jf: 0,
                k: expected,
            });
            instruction(code, 0x06, 0);
        }
        fn match_ip(code: &mut Vec<libc::sock_filter>, ip: IpAddr, offset: u32) {
            match ip {
                IpAddr::V4(ip) => {
                    instruction(code, 0x20, offset);
                    equal(code, u32::from(ip));
                }
                IpAddr::V6(ip) => {
                    for (index, word) in ip.octets().chunks_exact(4).enumerate() {
                        instruction(code, 0x20, offset + 4 * index as u32);
                        equal(code, u32::from_be_bytes(word.try_into().unwrap()));
                    }
                }
            }
        }
        instruction(&mut code, 0x30, if ipv6 { 6 } else { 9 });
        equal(&mut code, libc::IPPROTO_TCP as u32);
        if ipv6 {
            // Phantun sends TCP directly after the base IPv6 header.
            instruction(&mut code, 0x28, 42);
            equal(&mut code, config.source.port() as u32);
        } else {
            instruction(&mut code, 0x28, 6);
            code.push(libc::sock_filter {
                code: 0x45,
                jt: 0,
                jf: 1,
                k: 0x3fff,
            });
            instruction(&mut code, 0x06, 0);
            instruction(&mut code, 0xb1, 0);
            if let Some(peer_port) = config.peer_port.filter(|_| peer_scope.is_some()) {
                instruction(&mut code, 0x48, 0);
                equal(&mut code, peer_port as u32);
            } else {
                instruction(&mut code, 0x48, 2);
                equal(&mut code, config.source.port() as u32);
            }
        }
        if !config.source.ip().is_unspecified() {
            match_ip(&mut code, config.source.ip(), if ipv6 { 24 } else { 16 });
        }
        if let Some(peer) = peer_scope {
            // A round-scoped IPv4 listener verifies the source address here.
            // Its handshake can learn the actual source port.
            match_ip(&mut code, IpAddr::V4(peer), 12);
        } else if !config.server {
            match_ip(&mut code, config.remote.ip(), if ipv6 { 8 } else { 12 });
            let (load, offset) = if ipv6 { (0x28, 40) } else { (0x48, 0) };
            instruction(&mut code, load, offset);
            equal(&mut code, config.remote.port() as u32);
        }
        instruction(&mut code, 0x06, 65535);
        let program = libc::sock_fprog {
            len: code.len() as _,
            filter: code.as_mut_ptr(),
        };
        option(
            receive.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_ATTACH_FILTER,
            &program,
        )?;
        let (domain, level, header) = if ipv6 {
            (libc::AF_INET6, libc::IPPROTO_IPV6, libc::IPV6_HDRINCL)
        } else {
            (libc::AF_INET, libc::IPPROTO_IP, libc::IP_HDRINCL)
        };
        let transmit = fd(unsafe {
            libc::socket(
                domain,
                libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                libc::IPPROTO_RAW,
            )
        })?;
        option(transmit.as_raw_fd(), level, header, &1i32)?;
        if let Some(index) = interface {
            let mut name = [0; libc::IF_NAMESIZE];
            if unsafe { libc::if_indextoname(index as u32, name.as_mut_ptr()) }.is_null() {
                return Err(io::Error::last_os_error());
            }
            option(transmit.as_raw_fd(), libc::SOL_SOCKET, libc::SO_BINDTODEVICE, &name)?;
        }
        // OwnedFd is never replaced or closed through another handle while
        // registered. This upholds Tokio's explicit I/O lifetime contract.
        let receive = unsafe { AsyncFd::register(receive) }.map_err(io::Error::other)?;
        let transmit = unsafe { AsyncFd::register(transmit) }.map_err(io::Error::other)?;
        Ok(Self { receive, transmit,control_peer:config.control_peer.clone() })
    }

    fn inject(&self, buffer: &[u8]) -> io::Result<()> {
        if buffer.len() > fake_tcp::packet::MAX_PACKET_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Phantun packet too large",
            ));
        }
        let destination = match buffer.first().map(|byte| byte >> 4) {
            Some(4) if buffer.len() >= 40 => {
                IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(&buffer[16..20]).unwrap()))
            }
            Some(6) if buffer.len() >= 60 => {
                IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&buffer[24..40]).unwrap()))
            }
            _ => return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid Phantun IP packet")),
        };
        let address = socket2::SockAddr::from(SocketAddr::new(destination, 0));
        let count = unsafe {
            libc::sendto(
                self.transmit.as_raw_fd(),
                buffer.as_ptr() as *const _,
                buffer.len(),
                libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
                address.as_ptr().cast(),
                address.len(),
            )
        };
        if count < 0 {
            return Err(io::Error::last_os_error());
        }
        if count as usize != buffer.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "partial Phantun raw send",
            ));
        }
        Ok(())
    }
}

#[async_trait::async_trait]
impl TunDevice for Device {
    async fn recv(&self, buffer: &mut [u8]) -> io::Result<usize> {
        loop {
            let mut ready = self.receive.readable().await?;
            let packet = ready.try_io(|socket| {
                let mut source: libc::sockaddr_ll = unsafe { mem::zeroed() };
                let mut length = mem::size_of_val(&source) as libc::socklen_t;
                let count = unsafe {
                    libc::recvfrom(
                        socket.as_raw_fd(),
                        buffer.as_mut_ptr() as *mut _,
                        buffer.len(),
                        libc::MSG_DONTWAIT,
                        &mut source as *mut _ as *mut _,
                        &mut length,
                    )
                };
                if count < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok((count as usize, source.sll_pkttype))
            });
            match packet {
                Ok(Ok((size, kind))) if kind != libc::PACKET_OUTGOING => {
                    let protected=*self.control_peer.read().unwrap();
                    let control=protected.is_some_and(|peer|fake_tcp::packet::parse_ip_packet(&buffer[..size]).is_some_and(|(ip,tcp)|
                        ip.get_source()==std::net::IpAddr::V4(*peer.ip())&&tcp.get_source()==peer.port()));
                    if !control{return Ok(size);}
                },
                Ok(Ok(_)) | Err(_) => continue,
                Ok(Err(error)) => return Err(error),
            }
        }
    }
    async fn send(&self, buffer: &[u8]) -> io::Result<usize> {
        loop {
            match self.inject(buffer) {
                Ok(()) => return Ok(buffer.len()),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    let mut ready = self.transmit.writable().await?;
                    match ready.try_io(|_| self.inject(buffer)) {
                        Ok(result) => {
                            result?;
                            return Ok(buffer.len());
                        }
                        Err(_) => continue,
                    }
                }
                Err(error) => return Err(error),
            }
        }
    }
    fn try_send(&self, buffer: &[u8]) -> io::Result<()> {
        self.inject(buffer)
    }
    fn name(&self) -> String {
        "LinuxRaw".into()
    }
}
