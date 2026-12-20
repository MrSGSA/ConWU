//! A TCP connection is used for consent, key setup, readiness and lifetime.
//! All media and RTT probes use the selected DatagramCarrier end to end.
use super::{
    Runtime,
    config::Config,
    dual::{Dual, Primary},
};
use crate::{
    Id,
    carrier::{DatagramCarrier, LinkCounters, StandardUdp},
    channel::{BUFFER, Channel},
    direct_auth::{Invitation, Session},
    plan::Lane,
    wire::{Class, Kind, MTU, Packet, Profile},
};
use anyhow::{Context, Result, ensure};
use conwutun_platform::{StreamLink, Tun, UdpWait, interrupted};
use serde_json::{Value, json};
use socket2::{Domain, Socket, Type};
use std::{
    io::{self, Read, Write},
    net::{TcpListener, TcpStream, UdpSocket},
    thread,
    time::{Duration, Instant},
};

pub(super) fn blocked(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
    )
}
const INTRO: &[u8] = b"ConWU CT1 Stream Lab/1\n";
const IO_TIMEOUT: Duration = Duration::from_secs(8);
const PROBE_FLOW: u16 = u16::MAX;

pub(super) struct RawTcpDatagramCarrier(pub(super) StreamLink);
impl DatagramCarrier for RawTcpDatagramCarrier {
    fn send(&mut self, data: &[u8]) -> io::Result<usize> {
        self.0.send(data)
    }
    fn recv(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.recv(buf)
    }
    fn reader(&self) -> io::Result<Box<dyn DatagramCarrier>> {
        // Only the owning event loop can advance the authenticated receive edge.
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "single-owner CT1 carrier",
        ))
    }
    fn nonblocking(&self) -> io::Result<()> {
        Ok(())
    }
    fn counters(&self, rx: bool) -> io::Result<Option<LinkCounters>> {
        let s = self.0.counters();
        Ok(Some(if rx {
            LinkCounters {
                frames: s.rx,
                bytes: s.rx_bytes,
                drops: s.backend_drop,
            }
        } else {
            LinkCounters {
                frames: s.tx,
                bytes: s.tx_bytes,
                drops: 0,
            }
        }))
    }
}
pub(super) enum Media {
    Raw(Box<RawTcpDatagramCarrier>),
    Udp(StandardUdp, UdpWait),
    Dual(Box<Dual>),
}
impl Media {
    fn open(c: &Config, ctrl: &TcpStream, auth: &Session) -> Result<Self> {
        if c.mode == "udp" {
            let s = UdpSocket::bind(c.local)?;
            s.connect(c.peer)?;
            let notify = UdpWait::new(&s)?;
            let link = StandardUdp::connected(s)?;
            link.nonblocking()?;
            Ok(Self::Udp(link, notify))
        } else {
            let isn = [0, 1].map(|slot| {
                let h = ring::hmac::sign(&auth.payload_key(slot), b"CT1/stream/ISN");
                u32::from_be_bytes(h.as_ref()[..4].try_into().unwrap())
            });
            let raw = StreamLink::authorized(
                ctrl,
                c.local,
                c.peer,
                c.client,
                c.profile == Profile::DStealth,
                c.pair(isn[0], isn[1]),
            )?;
            Ok(Self::Raw(Box::new(RawTcpDatagramCarrier(raw))))
        }
    }
    pub fn transport(&mut self) -> io::Result<&mut dyn DatagramCarrier> {
        match self {
            Self::Raw(r) => Ok(r.as_mut()),
            Self::Udp(u, _) => Ok(u),
            Self::Dual(_) => Err(io::ErrorKind::Unsupported.into()),
        }
    }
    pub fn wait(&mut self, tun: Option<&Tun>, us: u64) -> io::Result<()> {
        let d = Duration::from_micros(us.min(20_000));
        match self {
            Self::Raw(r) => r.0.wait(tun, d),
            Self::Udp(_, u) => u.wait(tun, d),
            Self::Dual(_) => {
                std::thread::sleep(d.min(Duration::from_millis(1)));
                Ok(())
            }
        }
    }
    pub fn service(&mut self) -> io::Result<()> {
        match self {
            Self::Dual(lanes) => lanes.service()?,
            Self::Raw(r) => r.0.service()?,
            Self::Udp(..) => (),
        }
        Ok(())
    }
    pub fn confirm(&mut self) {
        if let Self::Raw(r) = self {
            r.0.confirm()
        }
    }
    pub fn closed(&self) -> bool {
        matches!(self,Self::Raw(r) if r.0.peer_closed())
            || matches!(self,Self::Dual(d) if d.closed())
    }
    pub fn finish(&mut self) -> Result<Value> {
        if let Self::Raw(r) = self {
            let s = r.0.finish()?;
            Ok(
                json!({"tx":s.tx,"rx":s.rx,"tx_bytes":s.tx_bytes,"rx_bytes":s.rx_bytes,
                "syn":s.syn,"ack":s.ack,"fin":s.fin,"peer_fin":s.peer_fin,"fin_acked":s.fin_acked,
                "rejected":s.discarded,"ring_drop":if cfg!(target_os="linux"){Some(s.backend_drop)}else{None}}),
            )
        } else if let Self::Dual(d) = self {
            Ok(d.counters())
        } else {
            Ok(Value::Null)
        }
    }
}

pub(super) fn control(c: &Config, offset: u16, listener: Option<TcpListener>) -> Result<TcpStream> {
    let mut remote = if c.client { c.peer } else { c.local };
    remote.set_port(remote.port() + offset);
    let mut s = if c.client {
        let socket = Socket::new(Domain::for_address(remote), Type::STREAM, None)?;
        socket.bind(&std::net::SocketAddr::new(c.local.ip(), 0).into())?;
        socket.connect_timeout(&remote.into(), IO_TIMEOUT)?;
        TcpStream::from(socket)
    } else {
        let l = if let Some(l) = listener {
            l
        } else {
            TcpListener::bind(remote)?
        };
        l.set_nonblocking(true)?;
        let until = Instant::now() + Duration::from_secs(30);
        println!("LISTENING {remote}");
        io::stdout().flush()?;
        loop {
            ensure!(!interrupted(), "cancelled while waiting for client");
            ensure!(
                c.seconds == 0 || Instant::now() < until,
                "no client during bounded test"
            );
            match l.accept() {
                Ok((s, addr)) if addr.ip() == c.peer.ip() => break s,
                Ok(_) => continue,
                Err(e) if blocked(&e) => thread::sleep(Duration::from_millis(15)),
                Err(e) => return Err(e.into()),
            }
        }
    };
    s.set_nonblocking(false)?;
    s.set_nodelay(true)?;
    s.set_read_timeout(Some(IO_TIMEOUT))?;
    s.set_write_timeout(Some(IO_TIMEOUT))?;
    ensure!(
        s.peer_addr()?.ip() == c.peer.ip() && s.local_addr()?.ip() == c.local.ip(),
        "not the configured peer"
    );
    s.write_all(INTRO)?;
    let mut hello = [0; INTRO.len()];
    s.read_exact(&mut hello)?;
    ensure!(hello == INTRO, "missing ConWU protocol identifier");
    Ok(s)
}
pub(super) fn barrier(ctrl: &mut TcpStream, auth: &mut Session, msg: &[u8]) -> Result<()> {
    auth.write(ctrl, msg)?;
    ensure!(auth.read(ctrl)? == msg, "unexpected control barrier");
    Ok(())
}
pub(super) struct Link {
    pub channel: Channel,
    pub cap: usize,
    pub pid: Id,
    pub media: Media,
    pub(super) ctrl: Option<TcpStream>,
}
impl Link {
    pub fn start(c: &Config, secret: Invitation, runtime: &mut Runtime) -> Result<Self> {
        let mut ctrl = control(c, 1, None).context("TCP consent")?;
        let mut auth = Session::establish(&mut ctrl, &secret, c.client, c.scope().as_bytes())
            .context("key or configuration mismatch")?;
        let (mut channel, pid) =
            Channel::direct_connect(&mut ctrl, &mut auth, c.client, c.profile, Lane::L0)
                .context("Noise KK")?;
        // This exchange is authenticated by the per-invitation session. It
        // cannot add an endpoint or select a different profile.
        let local_mtu = conwutun_platform::route_mtu(&ctrl)?.min(c.ceiling);
        ensure!(local_mtu >= MTU, "underlay below 1280");
        auth.write(&mut ctrl, &(local_mtu as u16).to_be_bytes())?;
        let remote = u16::from_be_bytes(
            auth.read(&mut ctrl)?
                .try_into()
                .ok()
                .context("MTU response")?,
        ) as usize;
        ensure!((MTU..=1500).contains(&remote), "invalid peer path MTU");
        let limit = local_mtu.min(remote);
        let cap = if c.mode == "udp" {
            channel.set_udp_budget(limit, c.local.is_ipv6())?
        } else {
            channel.set_budget(limit, c.local.is_ipv6())?
        };
        ensure!((1148..=MTU).contains(&cap), "underlay MTU");
        ensure!(!interrupted(), "interrupted");
        if c.profile == Profile::TF {
            let link = Dual::establish(
                c,
                Primary {
                    socket: ctrl,
                    auth,
                    channel,
                    pid,
                    cap,
                },
                &secret,
            )?;
            runtime.ensure_tun(c)?;
            return Ok(link);
        }
        drop(secret);
        let mut media =
            Media::open(c, &ctrl, &auth).context("exclusive media port / driver open")?;
        barrier(&mut ctrl, &mut auth, b"CT1 MEDIA PORT")?;
        if let Media::Raw(r) = &mut media {
            r.0.establish().context("raw TCP handshake")?;
        }
        let mut link = Self {
            cap,
            channel,
            pid,
            ctrl: Some(ctrl),
            media,
        };
        link.probe(&mut auth, c).with_context(|| {
            format!(
                "bidirectional MTU probe needs {} B",
                limit.min(c.required())
            )
        })?;
        ensure!(!interrupted(), "interrupted");
        runtime.ensure_tun(c)?;
        let peer = link.ctrl.as_mut().context("direct control")?;
        barrier(peer, &mut auth, b"CT1 STREAM READY")?;
        peer.set_nonblocking(true)?;
        Ok(link)
    }
    pub fn alive(&self) -> io::Result<bool> {
        let Some(peer) = self.ctrl.as_ref() else {
            return Ok(!self.media.closed());
        };
        match peer.peek(&mut [0]) {
            Ok(0) => Ok(false),
            Ok(_) => Err(io::Error::other("unexpected post-setup control data")),
            Err(e) if blocked(&e) => Ok(true),
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted
                ) =>
            {
                Ok(false)
            }
            Err(e) => Err(e),
        }
    }
    fn probe(&mut self, auth: &mut Session, c: &Config) -> Result<()> {
        // A reserved pre-TUN record. It is never eligible for IP delivery.
        let mut block = [0; MTU];
        let body = &mut block[..self.cap];
        body[0] = 0x45;
        body[2..4].copy_from_slice(&(self.cap as u16).to_be_bytes());
        body[20..36].copy_from_slice(&self.pid);
        body[36] = c.client as u8;
        let mut out = [0; BUFFER];
        let mut buf = [0; BUFFER];
        let mut seq = 0u32;
        let mut seen = false;
        let mut received = false;
        let mut next = Instant::now();
        let end = next + Duration::from_secs(5);
        let ctrl = self.ctrl.as_mut().context("direct control")?;
        ctrl.set_nonblocking(true)?;
        while !seen || !received {
            ensure!(
                Instant::now() < end && !interrupted(),
                "full-length peer response missing"
            );
            if !received && Instant::now() >= next {
                let packet = Packet {
                    kind: Kind::Data,
                    class: Class::Other,
                    flow: PROBE_FLOW,
                    seq,
                    tick: 0,
                    body,
                };
                let n = self.channel.seal(packet, &mut out)?;
                ensure!(
                    n + self.channel.outer_bytes(c.local.is_ipv6())
                        == c.required() - MTU + self.cap
                );
                ensure!(self.media.transport()?.send(&out[..n])? == n);
                seq += 1;
                next = Instant::now() + Duration::from_millis(180);
            }
            if !received {
                match ctrl.peek(&mut [0]) {
                    Ok(0) => anyhow::bail!("peer closed during MTU probe"),
                    Ok(_) => {
                        ctrl.set_nonblocking(false)?;
                        ensure!(auth.read(ctrl)? == b"CT1 FULL MTU");
                        ctrl.set_nonblocking(true)?;
                        received = true;
                    }
                    Err(e) if blocked(&e) => (),
                    Err(e) => return Err(e.into()),
                }
            }
            if seen && received {
                break;
            }
            self.media.service()?;
            let n = match self.media.transport()?.recv(&mut buf) {
                Ok(n) => n,
                Err(e) if blocked(&e) => {
                    self.media.wait(None, 5_000)?;
                    continue;
                }
                Err(e) => return Err(e.into()),
            };
            if n == 0 {
                continue;
            }
            let valid = self.channel.receive(&buf[..n], |p| {
                ensure!(
                    p.kind == Kind::Data
                        && p.class == Class::Other
                        && p.flow == PROBE_FLOW
                        && p.body.len() == self.cap
                        && p.body[20..36] == self.pid
                        && p.body[36] == (!c.client) as u8
                );
                Ok(())
            });
            if valid.is_ok() {
                self.media.confirm();
                if !seen {
                    ctrl.set_nonblocking(false)?;
                    auth.write(ctrl, b"CT1 FULL MTU")?;
                    ctrl.set_nonblocking(true)?;
                    seen = true;
                }
            }
        }
        ctrl.set_nonblocking(false)?;
        Ok(())
    }
}
