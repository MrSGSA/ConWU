use super::{check_route, valid};
use crate::discovery::{stun_tcp, tcp_ipv4_route};
use anyhow::{Result, ensure};
use conwu_core::nat_tcp_punch::collision::{NatMappingKind, PortHint, classify_port_samples};
use serde::Serialize;
use std::{
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    time::Duration,
};
use tokio::{net::TcpSocket, time::{Instant, timeout_at}};

// Compare consecutive allocations against interleaved ones on two configured observers.
const ORDER: [usize; 12] = [0, 0, 1, 1, 0, 1, 0, 1, 0, 0, 1, 1];
const BUDGET: Duration = Duration::from_secs(5);
const TRIAL: Duration = Duration::from_millis(800);

#[derive(Serialize)]
pub(super) struct Sample {
    local: SocketAddrV4,
    observer: SocketAddrV4,
    mapped: SocketAddrV4,
}

#[derive(Serialize)]
pub(super) struct Evidence {
    samples: Vec<Sample>,
    route_confirmed: bool,
}

impl Evidence {
    pub(super) fn sample_count(&self) -> usize {
        self.samples.len()
    }

    pub(super) fn verdict(&self) -> &'static str {
        if self.route_confirmed {
            verdict(&self.samples)
        } else {
            "unknown"
        }
    }

    pub(super) fn port_hint(&self, expected: Ipv4Addr) -> Option<PortHint> {
        if !self.route_confirmed || self.samples.iter().any(|sample| *sample.mapped.ip() != expected) {
            return None;
        }
        let ports: Vec<_> = self.samples.iter().map(|sample| sample.mapped.port()).collect();
        let kind = if self.verdict() == "independent_pools" {
            NatMappingKind::EdmSameIp
        } else {
            classify_port_samples(&ports)
        };
        let hint = PortHint { public_ip: expected, kind, ports };
        (hint.kind != NatMappingKind::EdmSameIp && hint.valid_for(expected)).then_some(hint)
    }
}

fn bind_sources(source: Ipv4Addr, interface: u32) -> Result<Vec<TcpSocket>> {
    let seed = TcpSocket::new_v4()?;
    conwu_core::nat_tcp_punch::bind_interface(&socket2::SockRef::from(&seed), false, Some(interface))?;
    seed.bind(SocketAddrV4::new(source, 0).into())?;
    let start = seed.local_addr()?.port();
    let mut sockets = vec![seed];
    // Stay in one local parity and byte-XOR class for both observer addresses.
    for offset in 1..32u16 {
        let port = (start & 0xff00) | (start.wrapping_add(2 * offset) & 0x00ff);
        let socket = TcpSocket::new_v4()?;
        conwu_core::nat_tcp_punch::bind_interface(&socket2::SockRef::from(&socket), false, Some(interface))?;
        if socket.bind(SocketAddrV4::new(source, port).into()).is_ok() {
            sockets.push(socket);
            if sockets.len() == ORDER.len() {
                return Ok(sockets);
            }
        }
    }
    anyhow::bail!("TCP 目标端口池诊断未获得足够的本地端口")
}

fn verdict(samples: &[Sample]) -> &'static str {
    if samples.len() != ORDER.len() {
        return "unknown";
    }
    let mut ports = [Vec::new(), Vec::new()];
    let mut addresses = [None, None];
    for (sample, index) in samples.iter().zip(ORDER) {
        let ip = *sample.mapped.ip();
        if addresses[index]
            .replace(ip)
            .is_some_and(|prior| prior != ip)
        {
            return "unknown";
        }
        ports[index].push(sample.mapped.port());
    }
    if addresses[0] != addresses[1] {
        return "target_dependent_egress";
    }
    let coherent = ports.iter().all(|pool| {
        let step = i32::from(pool[1]) - i32::from(pool[0]);
        (1..=256).contains(&step.abs())
            && pool
                .windows(2)
                .all(|pair| i32::from(pair[1]) - i32::from(pair[0]) == step)
    });
    let mut ranges = ports.map(|pool| (*pool.iter().min().unwrap(), *pool.iter().max().unwrap()));
    ranges.sort_unstable();
    if coherent && ranges[1].0.saturating_sub(ranges[0].1) >= 128 {
        "independent_pools"
    } else {
        "unknown"
    }
}

pub(super) async fn measure(primary: SocketAddrV4, alternate: SocketAddrV4) -> Evidence {
    measure_before(primary, alternate, Instant::now() + BUDGET).await
}

pub(super) async fn measure_before(primary: SocketAddrV4, alternate: SocketAddrV4, deadline: Instant) -> Evidence {
    let mut samples = Vec::with_capacity(ORDER.len());
    let samples_by = deadline - Duration::from_millis(200);
    let measured = timeout_at(deadline, async {
        let route = tcp_ipv4_route(primary).await?;
        ensure!(
            check_route(alternate, route).await.is_ok(),
            "TCP 目标端口池对照需要同一出口"
        );
        let sockets = bind_sources(route.source, route.interface)?;
        let mut leases = Vec::with_capacity(ORDER.len());
        for (socket, index) in sockets.into_iter().zip(ORDER) {
            if Instant::now() >= samples_by { break; }
            let observer = [primary, alternate][index];
            let local = socket.local_addr()?;
            socket2::SockRef::from(&socket).set_linger(Some(Duration::ZERO))?;
            let sample = timeout_at(samples_by.min(Instant::now() + TRIAL), async {
                let mut stream = socket.connect(observer.into()).await?;
                let mapped = stun_tcp(&mut stream).await?;
                Ok::<_, anyhow::Error>((stream, mapped))
            })
            .await;
            let Ok(Ok((stream, mapped))) = sample else { break; };
            let (SocketAddr::V4(local), SocketAddr::V4(mapped)) = (local, mapped) else {
                anyhow::bail!("TCP 目标端口池观测需要 IPv4");
            };
            ensure!(valid(mapped), "TCP 目标端口池映射无效");
            leases.push(stream);
            samples.push(Sample {
                local,
                observer,
                mapped,
            });
        }
        ensure!(
            check_route(primary, route).await.is_ok()
                && check_route(alternate, route).await.is_ok(),
            "TCP 目标端口池观测期间出口改变"
        );
        Ok::<_, anyhow::Error>(())
    })
    .await;
    Evidence {
        samples,
        route_confirmed: matches!(measured, Ok(Ok(()))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn independent_pools_require_the_same_step_across_interleaving() {
        let address = Ipv4Addr::new(192, 0, 2, 1);
        let mut offset = [0u16; 2];
        let mut samples: Vec<_> = ORDER
            .into_iter()
            .enumerate()
            .map(|(index, target)| {
                let port = [42000, 51000][target] + offset[target];
                offset[target] += 3;
                Sample {
                    local: SocketAddrV4::new(address, 40000 + 2 * index as u16),
                    observer: SocketAddrV4::new(
                        [Ipv4Addr::new(192, 0, 2, 2), Ipv4Addr::new(203, 0, 113, 10)][target],
                        3478,
                    ),
                    mapped: SocketAddrV4::new(address, port),
                }
            })
            .collect();
        assert_eq!(verdict(&samples), "independent_pools");
        for (index, (sample, target)) in samples.iter_mut().zip(ORDER).enumerate() {
            sample
                .mapped
                .set_port([42000, 51000][target] + 3 * index as u16);
        }
        assert_eq!(verdict(&samples), "unknown");
        assert_eq!(verdict(&samples[..11]), "unknown");
    }
}
