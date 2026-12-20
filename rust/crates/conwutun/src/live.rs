//! One signed path from a self-hosted instance. This is shared by the load
//! harness, migration exercise and isolated Projection attachment.
use crate::{
    Digest, Id,
    carrier::{DatagramCarrier, StandardUdp},
    channel::{BUFFER, Channel, PeerKeys, network},
    coord::{
        Client, MemberFile,
        codec::b64,
        execute::{Grant, Settings},
        plan::{Intent, name},
    },
    direct_auth::{Invitation, Session},
    plan::{Lane, Policy},
    wire::{Kind, Packet, Profile},
};
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use socket2::{Domain, Protocol, SockRef, Socket, Type};
use std::{
    io::ErrorKind,
    net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket},
    thread,
    time::{Duration, Instant},
};
pub struct Endpoint {
    pub control: Client,
    pub invite: Invitation,
    pub initiator: bool,
    pub remote: IpAddr,
    pub port: u16,
    pub events: Vec<Value>,
}
pub struct Link {
    pub io: TcpStream,
    pub udp: Option<Box<dyn DatagramCarrier>>,
    pub channel: Channel,
    pub grant: Grant,
    pub pid: Id,
    pub initiator: bool,
}
pub struct Request {
    pub intent: Intent,
    pub policy: Policy,
    pub parent: Digest,
    pub mtu: usize,
    pub required: usize,
}
impl Request {
    pub fn new(intent: Intent, policy: Policy) -> Self {
        Self {
            intent,
            policy,
            parent: [0; 32],
            mtu: 1500,
            required: 1280,
        }
    }
}
impl Link {
    pub fn commit(&mut self) -> Result<()> {
        let lane = if self.grant.plan()["lane"] == 1 {
            Lane::L1
        } else {
            Lane::L0
        };
        network::commit(
            &mut self.io,
            &mut self.channel,
            self.initiator,
            lane,
            self.grant.epoch(),
            self.pid,
            self.grant.prev()?,
        )
    }
}
fn exchange(io: &mut TcpStream, s: &mut Session, b: &[u8]) -> Result<Vec<u8>> {
    s.write(io, b)?;
    s.read(io)
}
fn udp_probe(path: &mut Link, session: &mut Session) -> Result<bool> {
    let udp = path.udp.as_mut().context("missing UDP")?;
    for q in 16..19 {
        let mut wire = [0; BUFFER];
        let kind = if path.initiator {
            Kind::Echo
        } else {
            Kind::Challenge
        };
        if path.initiator {
            let n = path
                .channel
                .seal(Packet::system(Kind::Challenge, q, &path.pid), &mut wire)?;
            ensure!(udp.send(&wire[..n])? == n, "incomplete challenge");
        }
        let end = Instant::now() + Duration::from_millis(800);
        let mut ok = false;
        while Instant::now() < end {
            ensure!(!conwutun_platform::interrupted());
            let n = match udp.recv(&mut wire) {
                Ok(n) => n,
                Err(e)
                    if matches!(
                        e.kind(),
                        ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                    ) =>
                {
                    continue;
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        ErrorKind::ConnectionRefused | ErrorKind::ConnectionReset
                    ) =>
                {
                    break;
                }
                Err(e) => return Err(e.into()),
            };
            // A failed authentication must never be reclassified as a D timeout.
            path.channel.receive(&wire[..n], |p| {
                ensure!(p.kind == kind && p.body == path.pid, "unexpected proof");
                ok = p.seq == q;
                Ok(())
            })?;
            if ok {
                if !path.initiator {
                    let n = path
                        .channel
                        .seal(Packet::system(Kind::Echo, q, &path.pid), &mut wire)?;
                    ensure!(udp.send(&wire[..n])? == n);
                }
                break;
            }
        }
        let peer = exchange(&mut path.io, session, &[u8::from(ok)])?;
        if ok && peer == [1] {
            return Ok(true);
        }
    }
    Ok(false)
}
pub fn listener(addr: IpAddr, port: u16) -> Result<TcpListener> {
    let l = TcpListener::bind((addr, port))?;
    l.set_nonblocking(true)?;
    Ok(l)
}
impl Endpoint {
    pub fn open(cfg: &MemberFile, source: IpAddr, remote: IpAddr, generation: u64) -> Result<Self> {
        let key = cfg.key()?;
        drop(key);
        let d = &cfg.public.directory;
        ensure!(
            d.members[1 - cfg.slot as usize].sources.contains(&remote)
                && source.is_ipv4() == remote.is_ipv4()
                && (source != remote || source.is_loopback()),
            "peer not enrolled"
        );
        Ok(Self {
            control: Client::open(cfg, generation, source)?,
            invite: Invitation::from_hex(&cfg.bootstrap)?,
            initiator: cfg.slot == 0,
            remote,
            port: d.base_port,
            events: vec![],
        })
    }
    pub fn source(&self) -> IpAddr {
        self.control.source
    }
    pub fn rebind(&mut self, source: IpAddr, remote: IpAddr, generation: u64) -> Result<()> {
        ensure!(
            self.control.public.directory.members[1 - self.control.slot as usize]
                .sources
                .contains(&remote)
                && source.is_ipv4() == remote.is_ipv4(),
            "peer"
        );
        self.control.change_source(source, generation)?;
        self.remote = remote;
        Ok(())
    }
    fn connection(&self, l: Option<&TcpListener>, g: &Grant) -> Result<TcpStream> {
        self.control.current(g)?;
        let left = Duration::from_micros(g.end().saturating_sub(self.control.clock.now()).max(1));
        let io = if self.initiator {
            let addr = SocketAddr::new(self.remote, self.port);
            let s = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
            s.bind(&SocketAddr::new(self.source(), 0).into())?;
            s.connect_timeout(&addr.into(), left)?;
            TcpStream::from(s)
        } else {
            let listener = l.context("signed listener")?;
            ensure!(listener.local_addr()? == SocketAddr::new(self.source(), self.port));
            loop {
                self.control.current(g)?;
                ensure!(!conwutun_platform::interrupted(), "interrupted");
                match listener.accept() {
                    Ok((io, p)) if p.ip() == self.remote => break io,
                    Ok(_) => continue,
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(1))
                    }
                    Err(e) => return Err(e.into()),
                }
            }
        };
        ensure!(io.peer_addr()?.ip() == self.remote && io.local_addr()?.ip() == self.source());
        io.set_nonblocking(false)?;
        io.set_nodelay(true)?;
        self.control.current(g)?;
        let left = Duration::from_micros(
            g.end()
                .saturating_sub(self.control.clock.now())
                .clamp(1, 3_000_000),
        );
        io.set_read_timeout(Some(left))?;
        io.set_write_timeout(Some(left))?;
        Ok(io)
    }
    fn datagram(&self) -> Result<Box<dyn DatagramCarrier>> {
        let port = self.port + 1;
        let udp = UdpSocket::bind((self.source(), port + u16::from(self.initiator)))?;
        udp.connect((self.remote, port + u16::from(!self.initiator)))?;
        SockRef::from(&udp).set_recv_buffer_size(1 << 20)?;
        SockRef::from(&udp).set_send_buffer_size(1 << 20)?;
        Ok(Box::new(StandardUdp::connected(udp)?))
    }
    // Both the isolated collision winner and a directly selected connection
    // must prove the same credential and same signed plan on the actual socket.
    pub(crate) fn prove(
        &self,
        grant: &Grant,
        keys: PeerKeys,
        io: &mut TcpStream,
        parent: &Digest,
    ) -> Result<(Session, Channel, Id)> {
        self.control.current(grant)?;
        let selected = grant.selected();
        let pin = grant.offers()[usize::from(self.initiator)].pin(selected)?;
        ensure!(
            grant.offers()[self.control.slot as usize].pin(selected)?
                == keys.pins()[usize::from(selected == Profile::TS)],
            "local offer pin"
        );
        ensure!(
            io.local_addr()?.ip() == self.source() && io.peer_addr()?.ip() == self.remote,
            "socket path mismatch"
        );
        let scope = crate::hash(&[b"CT1-lane-binding", &grant.hash(), parent]);
        let mut s = Session::establish(io, &self.invite, self.initiator, &scope)?;
        let (channel, pid) = keys.authenticate(io, &mut s, selected, Some((grant, pin)))?;
        self.control.current(grant)?;
        Ok((s, channel, pid))
    }
    pub fn connect(&mut self, l: Option<&TcpListener>, r: Request) -> Result<Link> {
        let mut path = self.validate(l, r)?;
        if let Err(e) = path.commit().and_then(|()| self.confirm(&path)) {
            self.abort(&path.grant);
            return Err(e);
        }
        Ok(path)
    }
    pub fn abort(&mut self, grant: &Grant) {
        let _ = self
            .control
            .cancel(grant.attempt(), grant.version(), "failed");
    }
    pub fn confirm(&mut self, path: &Link) -> Result<()> {
        self.control.confirm(&path.grant, path.pid)?;
        self.events.push(json!({"event":"WON","pid":b64(path.pid),"planHash":b64(path.grant.hash()),"atUs":self.control.clock.now().to_string()}));
        Ok(())
    }
    pub fn validate(&mut self, l: Option<&TcpListener>, r: Request) -> Result<Link> {
        let mut keys = PeerKeys::generate(self.initiator)?;
        let mut s = Settings::new(r.intent, r.policy, keys.pins());
        let begin = Instant::now();
        let mut g = self.control.arm(&s)?;
        let result = (|| loop {
            let p = g.selected();
            let peer = &g.offers()[usize::from(self.initiator)];
            ensure!(
                peer.candidates.len() == 1
                    && peer.candidates[0].address == self.remote.to_string()
                    && peer.candidates[0].port == self.port,
                "signed source differs"
            );
            ensure!(
                g.plan()["tier"] == "direct",
                "collision requires an owned fixture"
            );
            let mut event = g.signed_event(begin.elapsed().as_micros() as u64);
            event["event"] = "ARMED".into();
            self.events.push(event);
            self.control.await_start(&g)?;
            let submitted = self.control.clock.now();
            let mut io = self.connection(l, &g)?;
            let connected = self.control.clock.now();
            let (mut session, mut channel, pid) = self.prove(&g, keys, &mut io, &r.parent)?;
            let authenticated = self.control.clock.now();
            let cap = if p.datagram() {
                channel.set_udp_budget(r.mtu, self.source().is_ipv6())?
            } else {
                1280
            };
            self.events.push(json!({"event":"authenticated","selected":name(p),"pid":b64(pid),"epoch":g.epoch().to_string(),
                "generation":self.control.generation.to_string(),"startUs":g.start().to_string(),"socketSubmitUs":submitted.to_string(),
                "tcpUs":connected.to_string(),"authUs":authenticated.to_string(),"cap":cap}));
            let mut path = Link {
                io,
                udp: None,
                channel,
                grant: g.clone(),
                pid,
                initiator: self.initiator,
            };
            let mut reason = None;
            if p.datagram() {
                let fit = cap >= r.required;
                if fit {
                    path.udp = Some(self.datagram()?)
                }
                let other = exchange(&mut path.io, &mut session, &[u8::from(fit)])?;
                if !fit || other != [1] {
                    reason = Some("mtu")
                } else if !udp_probe(&mut path, &mut session)? {
                    reason = Some("path_timeout")
                }
            }
            self.control.current(&g)?;
            if let Some(why) = reason {
                drop(path);
                if self.initiator {
                    let v = self.control.report(&g, None, why)?;
                    ensure!(
                        v["state"] == "WAIT_PEER" && v["planVersion"] == 2,
                        "fixed or incompatible D"
                    );
                } else {
                    let deadline = Instant::now() + Duration::from_secs(4);
                    loop {
                        ensure!(
                            !conwutun_platform::interrupted() && Instant::now() < deadline,
                            "fallback deadline"
                        );
                        let v = self.control.watch(g.attempt(), 0)?;
                        if v["planVersion"] == 2 && v["fallbackReason"] == why {
                            break;
                        }
                        ensure!(v["state"] == "ARMED", "D cancelled");
                        thread::sleep(Duration::from_millis(15));
                    }
                }
                keys = PeerKeys::generate(self.initiator)?;
                s.noise = keys.pins()[0];
                s.tls = keys.pins()[1];
                s.policy.profiles &= 12;
                let t = self.control.retry(&s, &g, why)?;
                self.events.push(json!({"event":"fallback","from":name(p),"to":name(t.selected()),"reason":why,
                    "previousH":b64(g.hash()),"planVersion":t.version(),"elapsedUs":begin.elapsed().as_micros().to_string()}));
                g = t;
                continue;
            }
            path.io.set_read_timeout(Some(Duration::from_secs(3)))?;
            path.io.set_write_timeout(Some(Duration::from_secs(3)))?;
            return Ok(path);
        })();
        if result.is_err() {
            self.abort(&g);
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::coord::{Kit, Server};

    type Attempt = (Result<Link>, Vec<Value>);
    fn run(policy: Policy, mtu: usize, wrong_binding: bool) -> Result<[Attempt; 2]> {
        let addr: IpAddr = "127.0.0.1".parse()?;
        let coord = TcpListener::bind((addr, 0))?;
        let (tcp, port) = (0..64)
            .find_map(|_| {
                // Windows can hand out consecutive TCP ephemeral ports in
                // a large UDP exclusion range. Sample triples independently
                // and still verify both adjacent UDP ports by binding them.
                let port = rand::Rng::gen_range(&mut rand::thread_rng(), 16384u16..=65520);
                let l = listener(addr, port).ok()?;
                let _a = UdpSocket::bind((addr, port + 1)).ok()?;
                let _b = UdpSocket::bind((addr, port + 2)).ok()?;
                Some((l, port))
            })
            .context("free test ports")?;
        let kit = Kit::issue(
            &format!("https://ct1.invalid:{}/test", coord.local_addr()?.port()),
            addr,
            [vec![addr], vec![addr]],
            port,
            true,
        )?;
        let _server = Server::on(&kit.service, coord)?;
        let mut hosts = [
            Endpoint::open(&kit.members[0], addr, addr, 1)?,
            Endpoint::open(&kit.members[1], addr, addr, 1)?,
        ];
        ensure!(hosts[0].rebind(addr, addr, 1).is_err());
        let connect = |e: &mut Endpoint| {
            let mut r = Request::new(Intent::open("real-socket"), policy);
            if e.initiator {
                r.mtu = mtu;
                if wrong_binding {
                    r.parent = [9; 32];
                }
            }
            let result = e.connect((!e.initiator).then_some(&tcp), r);
            (result, std::mem::take(&mut e.events))
        };
        let [a, b] = &mut hosts;
        Ok(thread::scope(|s| {
            let h = s.spawn(|| connect(b));
            [connect(a), h.join().unwrap()]
        }))
    }

    #[test]
    fn actual_signed_credentials_and_same_pid_on_both_os_sockets() -> Result<()> {
        for p in Profile::ALL {
            let [(a, _), (b, _)] = run(Policy::only(p), 1500, false)?;
            let (a, b) = (a?, b?);
            assert_eq!((a.grant.hash(), a.pid), (b.grant.hash(), b.pid));
            assert_eq!(a.grant.selected(), p);
            assert_eq!(a.udp.is_some() && b.udp.is_some(), p.datagram());
        }
        Ok(())
    }

    #[test]
    fn only_authorized_mtu_failure_rebinds_never_bad_parent() -> Result<()> {
        for (r, events) in run(Policy::DESKTOP, 1280, false)? {
            let path = r?;
            assert_eq!(path.grant.version(), 2);
            assert_eq!(path.grant.selected(), Profile::TF);
            assert_eq!(path.grant.plan()["previousH"], events[0]["hash"]);
            assert!(events.iter().any(|e| e["reason"] == "mtu"));
        }
        for (policy, mtu, bad) in [
            (Policy::only(Profile::DFast), 1280, false),
            (Policy::DESKTOP, 1500, true),
        ] {
            for (r, events) in run(policy, mtu, bad)? {
                assert!(r.is_err());
                assert!(
                    events
                        .iter()
                        .all(|v| v["event"] != "WON" && v["event"] != "fallback")
                );
            }
        }
        Ok(())
    }
}
