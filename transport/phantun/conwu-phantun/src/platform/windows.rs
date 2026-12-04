use crate::Config;
use fake_tcp::{packet::MAX_PACKET_LEN, tun::TunDevice};
use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use windivert::prelude::*;

pub struct Device {
    handle: Arc<WinDivert<NetworkLayer>>,
    received: flume::Receiver<Vec<u8>>,
    closing: Arc<AtomicBool>,
}

impl Device {
    pub fn open(config: &Config) -> io::Result<Self> {
        let family = if config.source.is_ipv6() { "ipv6" } else { "ip" };
        let filter = if config.server {
            if let (Some(ip), Some(port)) = (config.peer_ip, config.peer_port) {
                format!(
                    "inbound and ip and tcp and ip.DstAddr == {} and ip.SrcAddr == {ip} and tcp.SrcPort == {port}",
                    config.source.ip()
                )
            } else {
                let peer_scope = config.peer_ip.map(|ip| format!(" and ip.SrcAddr == {ip}")).unwrap_or_default();
                format!(
                    "inbound and {family} and tcp and tcp.DstPort == {}{}{peer_scope}",
                    config.source.port(),
                    if config.source.ip().is_unspecified() {
                        String::new()
                    } else {
                        format!(" and {family}.DstAddr == {}", config.source.ip())
                    }
                )
            }
        } else {
            format!(
                "inbound and {family} and tcp and {family}.SrcAddr == {} and {family}.DstAddr == {} and tcp.SrcPort == {} and tcp.DstPort == {}",
                config.remote.ip(),
                config.source.ip(),
                config.remote.port(),
                config.source.port()
            )
        };
        let filter = match std::env::var("CONWU_OUTBOUND_IF_INDEX").ok().and_then(|value| value.parse::<u32>().ok()) {
            Some(index) if index != 0 => format!("({filter}) and ifIdx == {index}"),
            _ => filter,
        };
        let handle = Arc::new(
            WinDivert::network(&filter, 0, WinDivertFlags::default()).map_err(io::Error::other)?,
        );
        handle
            .set_param(WinDivertParam::QueueLength, 4096)
            .map_err(io::Error::other)?;
        handle
            .set_param(WinDivertParam::QueueTime, 100)
            .map_err(io::Error::other)?;
        handle
            .set_param(WinDivertParam::QueueSize, 4 * 1024 * 1024)
            .map_err(io::Error::other)?;
        let (sender, received) = flume::bounded(512);
        let closing = Arc::new(AtomicBool::new(false));
        let capture = handle.clone();
        let quit = closing.clone();
        let protected=config.control_peer.clone();
        std::thread::Builder::new()
            .name("phantun-capture".into())
            .spawn(move || {
                // A full IP buffer keeps oversized/malformed packets from ending
                // the capture worker. The protocol has a separate 1500-byte bound.
                let mut buffer = vec![0u8; 65535];
                while !quit.load(Ordering::Relaxed) {
                    match capture.recv_wait(&mut buffer, 100) {
                        Ok(Some(packet)) => {
                            let peer=*protected.read().unwrap();
                            let control=peer.is_some_and(|peer| {
                                fake_tcp::packet::parse_ip_packet(&packet.data).is_some_and(|(ip,tcp)|
                                    ip.get_source()==std::net::IpAddr::V4(*peer.ip())&&tcp.get_source()==peer.port())
                            });
                            if control {
                                if let Err(error)=capture.send(&packet){eprintln!("STUN control reinjection failed: {}",error);break;}
                                continue;
                            }
                            if packet.data.len()>MAX_PACKET_LEN{continue;}
                            match sender.try_send(packet.data.to_vec()) {
                                Ok(()) | Err(flume::TrySendError::Full(_)) => {}
                                Err(flume::TrySendError::Disconnected(_)) => break,
                            }
                        }
                        Ok(_) => {}
                        Err(error) => {
                            if !quit.load(Ordering::Relaxed) {
                                eprintln!("Phantun capture stopped: {}", error);
                            }
                            break;
                        }
                    }
                }
            })?;
        Ok(Self {
            handle,
            received,
            closing,
        })
    }

    fn inject(&self, bytes: &[u8]) -> io::Result<()> {
        if bytes.len() > MAX_PACKET_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Phantun packet too large",
            ));
        }
        let mut packet = unsafe { WinDivertPacket::<NetworkLayer>::new(bytes.to_vec()) };
        packet.address.set_outbound(true);
        if bytes.first().is_some_and(|byte| byte >> 4 == 6) {
            packet.address.as_mut().set_ipv6(true);
            packet.address.set_tcp_checksum(true);
        }
        self.handle.send(&packet).map_err(io::Error::other)?;
        Ok(())
    }
}

#[async_trait::async_trait]
impl TunDevice for Device {
    async fn recv(&self, buffer: &mut [u8]) -> io::Result<usize> {
        loop {
            let packet = self
                .received
                .recv_async()
                .await
                .map_err(|_| io::Error::other("Phantun capture closed"))?;
            if packet.len() > buffer.len() {
                continue;
            }
            buffer[..packet.len()].copy_from_slice(&packet);
            return Ok(packet.len());
        }
    }
    async fn send(&self, buffer: &[u8]) -> io::Result<usize> {
        self.inject(buffer)?;
        Ok(buffer.len())
    }
    fn try_send(&self, buffer: &[u8]) -> io::Result<()> {
        self.inject(buffer)
    }
    fn name(&self) -> String {
        "WinDivert".into()
    }
}

impl Drop for Device {
    fn drop(&mut self) {
        self.closing.store(true, Ordering::Relaxed);
        let _ = self.handle.shutdown_handle().shutdown();
    }
}
