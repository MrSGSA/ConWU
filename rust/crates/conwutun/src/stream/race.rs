//! One cooperative event loop, one nominating endpoint. A signed path can start later,
//! but once nominated no other path may start or replace the winning socket.
use super::{
    Config,
    path::{Media, RawTcpDatagramCarrier, blocked},
};
use crate::{
    carrier::{DatagramCarrier, StandardUdp},
    channel::BUFFER,
    coord::{Client, execute::Grant},
    nat::routes::Paths,
};
use anyhow::{Context, Result, ensure};
use conwutun_platform::{StreamLink, UdpWait, interrupted};
use ring::hmac::{self, Key};
use std::{
    io::{self, Write},
    net::{SocketAddr, UdpSocket},
    time::{Duration, Instant},
};

const RAW: u8 = StreamLink::PRIMARY;
const TCP4: u8 = StreamLink::IPV4_FALLBACK;
const CALL: u8 = 1;
const READY: u8 = 2;
const SELECT: u8 = 3;
const ACK: u8 = 4;
const RETRY: Duration = Duration::from_millis(90);
const PACE: Duration = Duration::from_millis(17);

fn msg(key: &Key, route: u8, code: u8) -> Vec<u8> {
    let mut packet = b"CT2R".to_vec();
    packet.extend([route, code]);
    packet.extend_from_slice(hmac::sign(key, &packet).as_ref());
    packet
}
fn check(key: &Key, packet: &[u8]) -> Option<(u8, u8)> {
    if packet.len() != 38 || &packet[..4] != b"CT2R" || !(CALL..=ACK).contains(&packet[5]) {
        return None;
    }
    hmac::verify(key, &packet[..6], &packet[6..]).ok()?;
    Some((packet[4], packet[5]))
}

// Keep first-dispatch evidence on cancellation, deadline and error too.
// No endpoint, secret or identifying information is written.
struct Trace {
    choice: &'static str,
    udp_probes: u16,
    new_us: Vec<u64>,
}
impl Drop for Trace {
    fn drop(&mut self) {
        let line = serde_json::json!({
            "choice": self.choice,
            "udp_probes": self.udp_probes,
            "new_us": self.new_us
        });
        let _ = writeln!(io::stdout().lock(), "RACE {line}");
    }
}

pub(super) struct Winner {
    pub media: Media,
    pub method: Option<&'static str>,
    pub retry: Option<(Vec<u8>, Vec<u8>)>,
}

struct UdpLeg {
    next: Instant,
    sent: bool,
    pinned: Option<SocketAddr>,
    peer: SocketAddr,
}
struct TcpLeg {
    id: u8,
    link: StreamLink,
    ready: bool,
    opening: super::opening::Opening,
    call: Instant,
}
pub(super) struct Race {
    pub paths: Paths,
    pub keys: [Key; 2],
    pub socket: Option<UdpSocket>,
    pub raw: Option<StreamLink>,
    pub alternate: Option<StreamLink>,
}
fn soft(err: &io::Error) -> bool {
    blocked(err)
        || matches!(
            err.kind(),
            io::ErrorKind::ConnectionReset
                | io::ErrorKind::ConnectionRefused
                | io::ErrorKind::NetworkUnreachable
                | io::ErrorKind::HostUnreachable
                | io::ErrorKind::AddrNotAvailable
        )
}
fn send(s: &UdpSocket, peer: SocketAddr, pkt: &[u8]) -> Result<()> {
    match s.send_to(pkt, peer) {
        Ok(n) => ensure!(n == pkt.len()),
        Err(e) if soft(&e) => {}
        Err(e) => return Err(e.into()),
    }
    Ok(())
}

impl Race {
    pub fn run(
        mut self,
        c: &mut Config,
        ctl: &Client,
        g: &Grant,
        origin: Instant,
        deadline: Instant,
        batch: bool,
    ) -> Result<Option<Winner>> {
        let slot = usize::from(!c.client);
        let local = SocketAddr::new(ctl.source, ctl.public.directory.base_port);
        let socket = self.socket.as_ref();
        let udp = || socket.context("observed UDP socket lost");
        ensure!(
            (self.paths.legs.is_empty() || udp()?.local_addr()? == local)
                && self.paths.tcp == (batch || self.raw.is_some())
                && self.paths.ipv4.is_some() == self.alternate.is_some()
        );
        let mut legs: Vec<_> = self
            .paths
            .legs
            .iter()
            .map(|leg| UdpLeg {
                next: origin + Duration::from_millis(u64::from(leg.offset_ms)),
                sent: false,
                pinned: None,
                peer: leg.endpoints[1 - slot],
            })
            .collect();
        ensure!((!legs.is_empty() || self.alternate.is_some()) && legs.len() <= 2);
        let opening = &g.plan()["opening"];
        let raw_at = origin + Duration::from_millis(u64::from(self.paths.raw_delay_ms));
        let mut streams = Vec::with_capacity(2);
        for (i, link) in [self.raw.take(), self.alternate.take()]
            .into_iter()
            .enumerate()
        {
            let Some(link) = link else { continue };
            let at = if i == 1 {
                raw_at + Duration::from_millis(230)
            } else {
                raw_at
            };
            streams.push(TcpLeg {
                id: if i == 1 { TCP4 } else { RAW },
                link,
                ready: false,
                call: origin,
                opening: super::opening::Opening::new(
                    opening,
                    slot,
                    i == 1 || c.local.is_ipv4(),
                    at,
                )?,
            });
        }
        let mut nominated = None;
        let mut next_new = origin;
        let mut buf = [0; BUFFER];
        let mut trace = Trace {
            choice: "stopped",
            udp_probes: 0,
            new_us: Vec::with_capacity(6),
        };
        let end = deadline.min(origin + Duration::from_millis(1800));
        let winner = loop {
            ensure!(!interrupted(), "interrupted");
            if Instant::now() >= end && nominated.is_none() && !streams.iter().any(|t| t.ready) {
                return Err(super::admit::OpenDeadline.into());
            }
            ensure!(Instant::now() < end, "signed path race deadline");
            ctl.current(g)?;
            let now = Instant::now();
            if batch && now + PACE >= raw_at && nominated.is_none() {
                // Leave a full pacing interval before the first TCP candidate.
                // A delayed syscall or wakeup must not let the first
                // batch tuple compress the interval after a UDP probe.
                if next_new > raw_at {
                    std::thread::sleep(next_new.saturating_duration_since(Instant::now()));
                }
                trace.choice = "batch";
                return Ok(None);
            }
            for tcp in &mut streams {
                if nominated.is_some_and(|id| id != tcp.id) {
                    continue;
                }
                if !tcp.ready && nominated.is_none() {
                    let first = tcp.link.counters().tx == 0;
                    if first && now < next_new.max(tcp.opening.next) {
                        continue;
                    }
                    let attempt = tcp.opening.poll(&mut tcp.link);
                    if first && tcp.link.counters().tx > 0 {
                        trace
                            .new_us
                            .push(now.duration_since(origin).as_micros() as u64);
                        next_new = Instant::now() + PACE;
                    }
                    match attempt {
                        Ok(ready) => tcp.ready = ready,
                        Err(e) if soft(&e) => continue,
                        Err(e) => return Err(e.into()),
                    }
                }
                if tcp.ready && c.client && now >= tcp.call {
                    tcp.link.send(&msg(
                        &self.keys[0],
                        tcp.id,
                        if nominated.is_some() { SELECT } else { CALL },
                    ))?;
                    tcp.call = Instant::now() + RETRY;
                }
            }
            for (k, leg) in legs.iter_mut().enumerate() {
                if nominated.is_some_and(|id| id != k as u8)
                    || now < leg.next
                    || (!leg.sent
                        && (now < next_new || self.paths.legs[k].passive == Some(slot as u8)))
                {
                    continue;
                }
                send(
                    udp()?,
                    leg.peer,
                    &msg(
                        &self.keys[0],
                        k as u8,
                        if nominated.is_some() { SELECT } else { CALL },
                    ),
                )?;
                trace.udp_probes += 1;
                // Two simultaneous first datagrams may contend for a single
                // shared-gateway conntrack entry. Retry the exact local tuple
                // once before creating a more expensive hairpin mapping.
                let local_retry = !leg.sent
                    && matches!(
                        self.paths.legs[k].kind,
                        crate::nat::routes::Kind::Lan | crate::nat::routes::Kind::Shared
                    );
                if !leg.sent {
                    trace
                        .new_us
                        .push(now.duration_since(origin).as_micros() as u64);
                    next_new = Instant::now() + PACE;
                    leg.sent = true;
                }
                leg.next = Instant::now()
                    + if local_retry {
                        Duration::from_millis(24)
                    } else {
                        RETRY
                    };
            }
            let mut frame = None;
            for tcp in streams.iter_mut().filter(|t| t.ready) {
                tcp.link.service()?;
                match tcp.link.recv(&mut buf) {
                    Ok(n) => {
                        if let Some((route, code)) = check(&self.keys[1], &buf[..n])
                            && route == tcp.id
                        {
                            tcp.link.confirm();
                            frame = Some((route, code));
                            break;
                        }
                    }
                    Err(e) if blocked(&e) => {}
                    Err(e) => return Err(e.into()),
                }
            }
            if frame.is_none() && !legs.is_empty() {
                match udp()?.recv_from(&mut buf) {
                    Ok((n, from)) => {
                        let Some((id, code)) = check(&self.keys[1], &buf[..n]) else {
                            continue;
                        };
                        let k = id as usize;
                        let Some(leg) = legs.get_mut(k) else { continue };
                        let scope = &self.paths.legs[k];
                        if !scope.permits(1 - slot, from)
                            || leg.pinned.is_some_and(|a| a != from)
                            || nominated.is_some_and(|chosen| chosen != id)
                        {
                            continue;
                        }
                        if !leg.sent {
                            let at = Instant::now();
                            if scope.passive != Some(slot as u8)
                                || code != CALL
                                || at < next_new.max(leg.next)
                            {
                                continue;
                            }
                            // Do not send a speculative packet from the
                            // dependent mapping. The first response is to
                            // this H-authenticated, in-scope source only.
                            let answer = if c.client { CALL } else { READY };
                            send(udp()?, from, &msg(&self.keys[0], id, answer))?;
                            trace
                                .new_us
                                .push(at.duration_since(origin).as_micros() as u64);
                            next_new = Instant::now() + PACE;
                            leg.next = Instant::now() + RETRY;
                            leg.pinned = Some(from);
                            leg.peer = from;
                            leg.sent = true;
                            trace.udp_probes += 1;
                            continue;
                        }
                        leg.pinned = Some(from);
                        if scope.reply_to_source[slot] && leg.peer != from {
                            // An authenticated peer's actual source is the sole
                            // extra reply tuple reserved by this signed leg.
                            if Instant::now() < next_new {
                                continue;
                            }
                            // A different TX endpoint needs a real first
                            // dispatch. A later retry cannot spend this slot.
                            leg.peer = from;
                            let at = Instant::now();
                            let answer = if c.client { CALL } else { READY };
                            send(udp()?, from, &msg(&self.keys[0], id, answer))?;
                            trace.udp_probes += 1;
                            trace
                                .new_us
                                .push(at.duration_since(origin).as_micros() as u64);
                            next_new = Instant::now() + PACE;
                            leg.next = Instant::now() + RETRY;
                            continue;
                        }
                        frame = Some((id, code));
                    }
                    Err(e) if soft(&e) => {}
                    Err(e) => return Err(e.into()),
                }
            }
            let Some((route, code)) = frame else {
                std::thread::sleep(Duration::from_millis(1));
                continue;
            };
            if nominated.is_some_and(|id| id != route) {
                continue;
            }
            let answer = match (c.client, code) {
                (false, CALL) => READY,
                (true, READY)
                    if !batch
                        || nominated.is_some()
                        || Instant::now() + Duration::from_millis(175) < raw_at =>
                {
                    nominated = Some(route);
                    SELECT
                }
                (false, SELECT) => ACK,
                (true, ACK) if nominated == Some(route) => break route,
                _ => continue,
            };
            let packet = msg(&self.keys[0], route, answer);
            if let Some(raw) = streams.iter_mut().find(|s| s.id == route) {
                raw.link.send(&packet)?;
                raw.call = Instant::now() + RETRY;
            } else {
                let leg = &mut legs[route as usize];
                send(udp()?, leg.peer, &packet)?;
                leg.next = Instant::now() + RETRY;
            }
            if answer == ACK {
                break route;
            }
        };
        let retry = (!c.client).then(|| {
            (
                msg(&self.keys[1], winner, SELECT),
                msg(&self.keys[0], winner, ACK),
            )
        });
        let (media, method) = if winner == RAW || winner == TCP4 {
            let stream = streams
                .into_iter()
                .find(|s| s.id == winner)
                .context("missing winning stream")?;
            if winner == TCP4 {
                c.local = local;
                c.peer = self.paths.ipv4.context("missing v4 pair")?[1 - slot];
            }
            (
                Media::Raw(Box::new(RawTcpDatagramCarrier(stream.link))),
                (winner == TCP4).then_some("observed_v4"),
            )
        } else {
            let leg = &legs[winner as usize];
            let rx = leg.pinned.context("missing authenticated address")?;
            c.local = local;
            c.peer = leg.peer;
            c.udp = true;
            let socket = self.socket.context("winning UDP socket")?;
            let notify = UdpWait::new(&socket)?;
            let udp = StandardUdp::pinned(socket, leg.peer, rx)?;
            udp.nonblocking()?;
            (
                Media::Udp(udp, notify),
                Some(self.paths.legs[winner as usize].label()),
            )
        };
        trace.choice = method.unwrap_or("tcp");
        Ok(Some(Winner {
            media,
            method,
            retry,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn a_probe_cannot_nominate_another_leg_or_change_direction() {
        let key = Key::new(hmac::HMAC_SHA256, &[7; 32]);
        let other = Key::new(hmac::HMAC_SHA256, &[9; 32]);
        let mut wire = msg(&key, 1, CALL);
        assert_eq!(check(&key, &wire), Some((1, CALL)));
        assert!(check(&other, &wire).is_none());
        wire[4] = 0;
        assert!(check(&key, &wire).is_none());
        wire[4] = 1;
        wire[5] = SELECT;
        assert!(check(&key, &wire).is_none());
    }
}
