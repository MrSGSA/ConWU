//! Paths are nonblocking after the signed handshake. A partially written
//! record remains on its original stream. No user packet is fetched for a
//! blocked lane and no ciphertext is moved to a different socket.
use super::*;
use crate::{
    budget::Scope,
    channel::{BUFFER, Ready},
    coord::codec::{bytes, dec, vk},
    plan::{ContextId, Directory},
    wire::MTU,
};
use std::io::{self, Read, Write};

pub(super) fn directory(m: &MemberFile) -> Result<Directory> {
    let d = &m.public.directory;
    Ok(Directory {
        network: hex::decode(&d.network)?
            .try_into()
            .ok()
            .context("network")?,
        revision: dec(&d.revision)?,
        closed: d.closed,
        keys: [vk(&d.members[0].key)?, vk(&d.members[1].key)?],
    })
}
pub(super) fn ready(
    path: &Link,
    client: &Endpoint,
    directory: &Directory,
    now: u64,
) -> Result<Ready> {
    let g = &path.grant;
    client.control.current(g)?;
    let p = g.plan();
    let [a, b] = g.offers();
    let identity = ContextId {
        instance: bytes(&a.instance)?,
        network: directory.network,
        revision: directory.revision,
        sid: bytes(g.sid())?,
        cid: [bytes(&a.rx_cid)?, bytes(&b.rx_cid)?],
        boot: [bytes(&a.boot)?, bytes(&b.boot)?],
        generation: [dec(&a.generation)?, dec(&b.generation)?],
        attempt: bytes(g.attempt())?,
        epoch: g.epoch(),
        lane: if a.spec.lane == 0 { Lane::L0 } else { Lane::L1 },
        scope: Scope::default(),
    };
    let clock = &client.control.clock;
    ensure!(
        p["network"] == hex::encode(identity.network)
            && p["tier"] == "direct"
            && path.channel.profile() == g.selected()
            && (path.udp.is_some() == g.selected().datagram())
            && path.initiator == client.initiator
            && clock.now() >= g.start(),
        "wrong carrier"
    );
    let left = g.end().saturating_sub(clock.now() + clock.uncertainty());
    ensure!(left > 0);
    Ok(Ready {
        pid: path.pid,
        ctx: identity,
        profile: g.selected(),
        h: g.hash(),
        directory: directory.binding(),
        version: g.version(),
        at_us: now,
        end_us: now + left,
    })
}

fn incomplete(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted | io::ErrorKind::TimedOut
    )
}

pub(super) struct PathIo {
    pub l: Link,
    pub lane: Lane,
    pub until: Option<u64>,
    pub retired: bool,
    pos: usize,
    end: usize,
    buf: Box<[u8; BUFFER]>,
    pending: VecDeque<(Kind, Txn)>,
    sequence: u32,
    pub completion: Option<Kind>,
    pub stats: PathStats,
    copies: Option<Box<crate::redundancy::Repeater>>,
    v6: bool,
}
#[derive(Default, Serialize)]
pub(super) struct PathStats {
    pub tx: u64,
    pub rx: u64,
    pub user_tx: u64,
    pub class_tx: [u64; 5],
    pub user_rx: u64,
    pub copy_tx: u64,
    pub copy_would_block: u64,
    pub copies: crate::redundancy::Counters,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub rejected_datagrams: u64,
    pub dropped_datagrams: u64,
    pub write_blocked: u64,
    pub errors_after_retire: u64,
    pub eof_after_retire: bool,
}
impl PathIo {
    pub fn new(l: Link, lane: Lane) -> Result<Self> {
        if let Some(d) = &l.udp {
            d.nonblocking()?
        } else {
            conwutun_platform::notsent_lowat(&l.io, 15000)?;
            l.io.set_nonblocking(true)?;
        }
        let v6 = l.io.local_addr()?.is_ipv6();
        let copies = if l.udp.is_some() {
            Some(Box::new(crate::redundancy::Repeater::new(
                l.pid,
                crate::redundancy::Policy::paired(2_000)?,
            )))
        } else {
            None
        };
        Ok(Self {
            copies,
            v6,
            l,
            lane,
            until: None,
            retired: false,
            pos: 0,
            end: 0,
            buf: Box::new([0; BUFFER]),
            pending: VecDeque::new(),
            sequence: 32,
            completion: None,
            stats: PathStats::default(),
        })
    }
    pub fn remaining(&self) -> usize {
        self.end - self.pos
    }
    pub fn pid(&self) -> Id {
        self.l.pid
    }
    pub fn writable(&self) -> bool {
        self.pos == self.end && self.pending.is_empty() && !self.retired
    }
    pub fn control(&mut self, k: Kind, txn: Txn) -> Result<()> {
        ensure!(self.pending.len() < 8, "control queue saturated");
        if !self.pending.contains(&(k, txn)) {
            self.pending.push_back((k, txn))
        }
        Ok(())
    }
    pub fn send(&mut self, p: Packet<'_>) -> Result<()> {
        ensure!(self.end == self.pos && !self.retired);
        self.pos = 0;
        self.end = self.l.channel.seal(p, &mut *self.buf)?;
        self.stats.tx += 1;
        self.stats.user_tx += u64::from(p.kind == Kind::Data);
        if p.kind == Kind::Data {
            self.stats.class_tx[p.class as usize] += 1;
        }
        self.flush()
    }
    pub fn submit_user(&mut self, now: u64, p: Packet<'_>) -> Result<()> {
        self.send(p)?;
        if p.class == Class::Interactive
            && self.remaining() == 0
            && let Some(r) = &mut self.copies
        {
            r.submitted(now, now + 4_000, p)?;
        }
        Ok(())
    }
    pub fn cancel_copies(&mut self) {
        if let Some(r) = &mut self.copies {
            r.cancel();
            self.stats.copies = r.counters();
            debug_assert_eq!(r.held(), 0);
        }
    }
    // Seal with a fresh physical PN. A blocked duplicate cannot occupy the
    // primary write buffer, block a control transaction or cross an epoch.
    pub fn repeat(
        &mut self,
        now: u64,
        active: Option<Id>,
        pacer: &mut crate::schedule::Pacer,
    ) -> Result<()> {
        if self.copies.is_none() {
            return Ok(());
        }
        let id = self.pid();
        if self.retired || active != Some(id) {
            self.cancel_copies();
            return Ok(());
        }
        if !self.writable() {
            return Ok(());
        }
        let r = self.copies.as_mut().context("repeater")?;
        if r.due().is_none_or(|t| t > now) {
            return Ok(());
        }
        if let Some(n) = r.take_due(now, id, &mut self.l.channel, pacer, self.v6, &mut self.buf)? {
            match self
                .l
                .udp
                .as_mut()
                .context("D carrier")?
                .send(&self.buf[..n])
            {
                Ok(bytes) => {
                    ensure!(bytes == n);
                    self.stats.tx_bytes += bytes as u64;
                    self.stats.copy_tx += 1;
                    self.stats.tx += 1;
                }
                Err(e) if incomplete(&e) => self.stats.copy_would_block += 1,
                Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => {
                    self.stats.dropped_datagrams += 1
                }
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }
    fn flush(&mut self) -> Result<()> {
        if self.end == self.pos {
            return Ok(());
        }
        let bytes = &self.buf[self.pos..self.end];
        let sent = if let Some(d) = self.l.udp.as_mut() {
            d.send(bytes)
        } else {
            self.l.io.write(bytes)
        };
        match sent {
            Ok(n) => {
                ensure!(
                    n != 0 && (self.l.udp.is_none() || n == bytes.len()),
                    "partial datagram or closed"
                );
                self.pos += n;
                self.stats.tx_bytes += n as u64;
            }
            Err(e) if incomplete(&e) => self.stats.write_blocked += 1,
            Err(e) if self.l.udp.is_some() && e.kind() == io::ErrorKind::ConnectionRefused => {
                self.stats.dropped_datagrams += 1;
                self.pos = self.end;
            }
            Err(e) => return Err(e.into()),
        }
        Ok(())
    }
    pub fn service(&mut self) -> Result<()> {
        self.flush()?;
        if self.end == self.pos
            && self.completion.is_none()
            && !self.retired
            && let Some((k, t)) = self.pending.pop_front()
        {
            let mut b = [0; 41];
            let n = t.write(k, &mut b)?;
            self.sequence += 1;
            self.send(Packet::system(k, self.sequence, &b[..n]))?;
            self.completion = Some(k);
        }
        Ok(())
    }
    pub fn receive(&mut self, mut emit: impl FnMut(Packet<'_>) -> Result<()>) -> Result<()> {
        let mut buffer = [0; BUFFER * 4];
        for _ in 0..16 {
            let n = match if let Some(d) = self.l.udp.as_mut() {
                d.recv(&mut buffer)
            } else {
                self.l.io.read(&mut buffer)
            } {
                Ok(0) if self.l.udp.is_none() && self.retired => {
                    self.stats.eof_after_retire = true;
                    return Ok(());
                }
                Ok(0) if self.l.udp.is_none() => bail!("outer TCP closed"),
                Ok(n) => n,
                Err(e) if incomplete(&e) => return Ok(()),
                Err(e) => return Err(e.into()),
            };
            self.stats.rx_bytes += n as u64;
            let mut authenticated = false;
            let r = self.l.channel.receive(&buffer[..n], |p| {
                authenticated = true;
                self.stats.rx += 1;
                self.stats.user_rx += u64::from(p.kind == Kind::Data);
                emit(p)
            });
            if let Err(e) = r {
                if self.l.udp.is_none() || authenticated {
                    return Err(e);
                }
                self.stats.rejected_datagrams += 1;
            }
        }
        Ok(())
    }
}

pub(super) trait Interface {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize>;
    fn write(&mut self, buf: &[u8]) -> io::Result<usize>;
}
#[cfg(any(target_os = "linux", windows))]
impl Interface for conwutun_platform::Tun {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.read(buf)
    }
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.write(buf)
    }
}
pub(super) fn ingress(nic: &mut dyn Interface, buf: &mut [u8; MTU + 1]) -> Result<usize> {
    match nic.read(buf) {
        Ok(n) => Ok(n),
        Err(e) if incomplete(&e) => Ok(0),
        Err(e) => Err(e.into()),
    }
}
pub(super) fn egress(nic: &mut dyn Interface, b: &[u8]) -> Result<bool> {
    match nic.write(b) {
        Ok(n) => {
            ensure!(n == b.len());
            Ok(true)
        }
        Err(e) if incomplete(&e) => Ok(false),
        Err(e) => Err(e.into()),
    }
}
