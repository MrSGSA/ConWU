use anyhow::{Result, ensure};
use conwutun::{Id, channel::Pair, engine::*, plan::*, route::*, wire::*};
use std::net::Ipv4Addr;
pub const HOST: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
pub const CLIENT: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
pub struct Fixture {
    pub members: Members,
    pub ctx: ContextId,
    pub i: PeerSession,
    pub r: PeerSession,
    pub pair: Pair,
}
impl Fixture {
    pub fn new(p: Profile) -> Result<Self> {
        let members = Members::generate();
        let ctx = ContextId::fresh();
        let d = members.directory(ctx);
        let peer = |role| PeerSession::new(role, ctx, &d, [HOST, CLIENT], HOST, Some(48289));
        let mut i = peer(Role::I)?;
        let mut r = peer(Role::R)?;
        let mut pair = Pair::at(p, ctx, &members)?;
        commit(&mut i.routes, &mut r.routes, &mut pair, 0)?;
        let advert = announcement(ctx.sid, 1, false, 48289);
        let notice = Packet::system(Kind::Sync, 4, &advert);
        let pid = pair.ready.pid();
        pair.exchange(0, notice, |body| r.sync(pid, Packet { body, ..notice }, 10))?;
        i.announce(pid, notice, 10)?;
        Ok(Self {
            members,
            ctx,
            i,
            r,
            pair,
        })
    }
}
pub fn commit(i: &mut Routes, r: &mut Routes, pair: &mut Pair, now: u64) -> Result<()> {
    let ready = pair.ready;
    let t = i.stage(pair, now, 30_000)?;
    ensure!(t == r.stage(pair, now, 30_000)? && i.propose(now)? == t);
    for (index, k) in [Kind::Commit, Kind::Ack, Kind::Done]
        .into_iter()
        .enumerate()
    {
        let mut b = [0; 41];
        let n = t.write(k, &mut b)?;
        let seq = if ready.profile() == Profile::TS { 2 } else { 1 } + (index / 2) as u32;
        pair.exchange(index % 2, Packet::system(k, seq, &b[..n]), |body| {
            let peer = if index == 1 { &mut *i } else { &mut *r };
            let response = peer.receive(
                ready.pid(),
                Packet::system(k, seq, body),
                now + index as u64,
            )?;
            ensure!(
                response
                    == match k {
                        Kind::Commit => Some((Kind::Ack, t)),
                        Kind::Ack => Some((Kind::Done, t)),
                        _ => None,
                    }
            );
            Ok(())
        })?;
    }
    Ok(())
}
pub fn control(
    peer: &mut Routes,
    path: Id,
    t: Txn,
    k: Kind,
    now: u64,
) -> Result<Option<(Kind, Txn)>> {
    let mut b = [0; 41];
    let n = t.write(k, &mut b)?;
    peer.receive(path, Packet::system(k, 1, &b[..n]), now)
}
pub fn udp(port: u16, opposite: bool, len: usize) -> Vec<u8> {
    let mut b = vec![0u8; len];
    b[0] = 0x45;
    b[2..4].copy_from_slice(&(len as u16).to_be_bytes());
    b[8] = 64;
    b[9] = 17;
    let (src, dst, sp, dp) = if opposite {
        (CLIENT, HOST, 12345u16, port)
    } else {
        (HOST, CLIENT, port, 12345u16)
    };
    b[12..16].copy_from_slice(&src.octets());
    b[16..20].copy_from_slice(&dst.octets());
    b[20..22].copy_from_slice(&sp.to_be_bytes());
    b[22..24].copy_from_slice(&dp.to_be_bytes());
    b[24..26].copy_from_slice(&((len - 20) as u16).to_be_bytes());
    let check = checksum(&b[..20]);
    b[10..12].copy_from_slice(&check.to_be_bytes());
    b
}
