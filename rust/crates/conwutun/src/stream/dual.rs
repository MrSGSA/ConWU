//! T-F over two independently authenticated, nonblocking OS TCP streams.
//! L0 carries system, audio and input. L1 carries video and bulk control.
//! Never skip a sealed stream record, even after a partial TCP write.
use super::{
    Config, Link,
    path::{Media, barrier, blocked, control},
};
use crate::{
    Id,
    channel::{BUFFER, Channel},
    direct_auth::{Invitation, Session},
    plan::Lane,
    wire::{Class, Kind, MTU, Packet, Profile},
};
use anyhow::{Context, Result, ensure};
use std::{
    collections::VecDeque,
    io::{self, Read, Write},
    net::{TcpListener, TcpStream},
};

const BACKLOG: usize = 64 * 1024;
struct Stream {
    socket: TcpStream,
    pending: VecDeque<u8>,
    sent: u64,
    received: u64,
}
impl Stream {
    fn new(socket: TcpStream) -> Result<Self> {
        socket.set_nonblocking(true)?;
        Ok(Self {
            socket,
            pending: VecDeque::with_capacity(BACKLOG),
            sent: 0,
            received: 0,
        })
    }
    fn flush(&mut self) -> io::Result<()> {
        while !self.pending.is_empty() {
            let (data, _) = self.pending.as_slices();
            match self.socket.write(data) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(n) => {
                    self.pending.drain(..n);
                }
                Err(e) if blocked(&e) => break,
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
    fn send(&mut self, channel: &mut Channel, p: Packet<'_>, wire: &mut [u8]) -> Result<bool> {
        self.flush()?;
        // Reject before allocating the next packet number. A full video
        // queue must not block real-time input on the other socket.
        if self.pending.len() + BUFFER > BACKLOG {
            return Ok(false);
        }
        let n = channel.seal(p, wire)?;
        self.pending.extend(&wire[..n]);
        self.sent += 1;
        self.flush()?;
        Ok(true)
    }
}

pub(super) struct Dual {
    streams: [Stream; 2],
    bulk: Channel,
    next: usize,
    closed: bool,
}

pub(super) struct Primary {
    pub socket: TcpStream,
    pub auth: Session,
    pub channel: Channel,
    pub pid: Id,
    pub cap: usize,
}
fn prove(s: &mut TcpStream, ch: &mut Channel, pid: Id, client: bool, cap: usize) -> Result<()> {
    let mut data = [0u8; MTU];
    data[0] = 0x45;
    data[2..4].copy_from_slice(&(cap as u16).to_be_bytes());
    data[20..36].copy_from_slice(&pid);
    data[36] = u8::from(client);
    let mut buf = [0; BUFFER];
    let n = ch.seal(
        Packet {
            kind: Kind::Data,
            class: Class::Other,
            flow: u16::MAX,
            seq: 0,
            tick: 0,
            body: &data[..cap],
        },
        &mut buf,
    )?;
    s.write_all(&buf[..n])?;
    s.read_exact(&mut buf[..n])?;
    data[36] = u8::from(!client);
    let mut valid = false;
    ch.receive(&buf[..n], |p| {
        ensure!(p.kind == Kind::Data && p.flow == u16::MAX && p.body == &data[..cap]);
        valid = true;
        Ok(())
    })?;
    ensure!(valid, "missing T-F full-size proof");
    Ok(())
}
impl Dual {
    pub(super) fn establish(c: &Config, mut primary: Primary, secret: &Invitation) -> Result<Link> {
        let listener = if c.client {
            None
        } else {
            Some(TcpListener::bind(c.local).context("T-F L1 listener")?)
        };
        barrier(
            &mut primary.socket,
            &mut primary.auth,
            b"CT1 T-F L1 listening",
        )?;
        let mut second = control(c, 0, listener)?;
        let scope = format!("{}|L1|{}", c.scope(), hex::encode(primary.pid));
        let mut auth = Session::establish(&mut second, secret, c.client, scope.as_bytes())?;
        let (mut bulk, pid) =
            Channel::direct_connect(&mut second, &mut auth, c.client, Profile::TF, Lane::L1)?;
        ensure!(pid != primary.pid, "repeated T-F path");
        let mtu = conwutun_platform::route_mtu(&second)?.min(c.ceiling);
        let cap = bulk.set_budget(mtu, c.local.is_ipv6())?;
        ensure!(cap >= primary.cap, "T-F paths have different MTU");
        prove(
            &mut primary.socket,
            &mut primary.channel,
            primary.pid,
            c.client,
            primary.cap,
        )?;
        prove(&mut second, &mut bulk, pid, c.client, primary.cap)?;
        barrier(
            &mut primary.socket,
            &mut primary.auth,
            b"CT1 T-F both ready",
        )?;
        let dual = Self {
            streams: [Stream::new(primary.socket)?, Stream::new(second)?],
            bulk,
            next: 0,
            closed: false,
        };
        Ok(Link {
            channel: primary.channel,
            cap: primary.cap,
            pid: primary.pid,
            media: Media::Dual(Box::new(dual)),
            ctrl: None,
        })
    }
    pub(super) fn send(
        &mut self,
        primary: &mut Channel,
        p: Packet<'_>,
        buf: &mut [u8],
    ) -> Result<bool> {
        if matches!(p.class, Class::Video | Class::Other) {
            self.streams[1].send(&mut self.bulk, p, buf)
        } else {
            self.streams[0].send(primary, p, buf)
        }
    }
    pub(super) fn receive(
        &mut self,
        primary: &mut Channel,
        buf: &mut [u8],
        mut emit: impl FnMut(Packet<'_>) -> Result<()>,
    ) -> Result<bool> {
        for _ in 0..2 {
            let i = self.next;
            self.next = 1 - i;
            let stream = &mut self.streams[i];
            match stream.socket.read(buf) {
                Ok(0) => {
                    self.closed = true;
                    return Ok(false);
                }
                Ok(n) => {
                    let channel = if i == 0 {
                        &mut *primary
                    } else {
                        &mut self.bulk
                    };
                    channel.receive(&buf[..n], |p| {
                        ensure!(
                            matches!(p.class, Class::Video | Class::Other) == (i == 1),
                            "incorrect T-F lane"
                        );
                        stream.received += 1;
                        emit(p)
                    })?;
                    return Ok(true);
                }
                Err(e) if blocked(&e) => continue,
                Err(e) => return Err(e.into()),
            }
        }
        Ok(false)
    }
    pub(super) fn service(&mut self) -> io::Result<()> {
        for stream in &mut self.streams {
            stream.flush()?;
        }
        Ok(())
    }
    pub(super) fn closed(&self) -> bool {
        self.closed
    }
    pub(super) fn counters(&self) -> serde_json::Value {
        serde_json::json!({"carrier":"OS-TCP","lanes":self.streams.each_ref().map(|s|serde_json::json!({"tx":s.sent,"rx":s.received}))})
    }
    pub(super) fn check_age(&mut self, now: u64) -> Result<()> {
        ensure!(!self.bulk.check_age(now)?, "T-F L1 renewal required");
        Ok(())
    }
}
