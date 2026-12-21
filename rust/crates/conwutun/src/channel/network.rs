//! Benchmark-only bootstrap for two endpoints with an out-of-band invitation.
//! No use of production membership credentials or storage.
use super::*;
use crate::direct_auth::Session;
use std::{
    io::{Read, Write},
    net::TcpStream,
};

pub(crate) fn send(s: &mut TcpStream, c: &mut Channel, k: Kind, q: u32, b: &[u8]) -> Result<()> {
    let mut out = [0; BUFFER];
    let n = c.seal(Packet::system(k, q, b), &mut out)?;
    s.write_all(&out[..n])?;
    Ok(())
}
pub(crate) fn recv(s: &mut TcpStream, c: &mut Channel, k: Kind, q: u32) -> Result<Vec<u8>> {
    let mut b = [0; BUFFER];
    let h = if c.profile == Profile::TS {
        5
    } else if c.profile.datagram() {
        16
    } else {
        8
    };
    s.read_exact(&mut b[..h])?;
    let n = be16(&b[if h == 5 { 3 } else { 2 }..]) as usize;
    ensure!(n > 0 && n + h <= b.len(), "control size");
    s.read_exact(&mut b[h..h + n])?;
    let mut got = None;
    c.receive(&b[..h + n], |p| {
        ensure!(
            p.kind == k && p.seq == q && got.is_none(),
            "unexpected flight"
        );
        got = Some(p.body.to_vec());
        Ok(())
    })?;
    got.context("incomplete control")
}

fn enroll(
    s: &mut TcpStream,
    auth: &mut Session,
    client: bool,
    local: &[u8],
) -> Result<(Vec<u8>, Digest)> {
    let peer = if client {
        auth.write(s, local)?;
        auth.read(s)?
    } else {
        let b = auth.read(s)?;
        auth.write(s, local)?;
        b
    };
    ensure!(peer != local, "looped identity");
    let (i, r) = if client {
        (local, peer.as_slice())
    } else {
        (peer.as_slice(), local)
    };
    let h = hash(&[b"ct1-lab-binding", &auth.id(), &hash(&[i]), &hash(&[r])]);
    Ok((peer, h))
}
fn tls_bind(
    s: &mut TcpStream,
    c: &mut Channel,
    client: bool,
    e: &Digest,
    h: &Digest,
) -> Result<Id> {
    if client {
        let ni = random_id();
        let tag = tls::proof(e, 1, h, &ni, None)?;
        let b = [h.as_slice(), &ni, &tag].concat();
        send(s, c, Kind::Bind, 0, &b)?;
        let answer = recv(s, c, Kind::Reply, 0)?;
        ensure!(answer[..16] == ni, "reply challenge");
        tls::proof(e, 2, h, &answer[..32], Some(&answer[32..]))?;
        Ok(answer[16..32].try_into()?)
    } else {
        let b = recv(s, c, Kind::Bind, 0)?;
        ensure!(b[..32] == *h, "binding mismatch");
        tls::proof(e, 1, h, &b[32..48], Some(&b[48..]))?;
        let nr = random_id();
        let mut answer = [0; 64];
        answer[..16].copy_from_slice(&b[32..48]);
        answer[16..32].copy_from_slice(&nr);
        let tag = tls::proof(e, 2, h, &answer[..32], None)?;
        answer[32..].copy_from_slice(&tag);
        send(s, c, Kind::Reply, 0, &answer)?;
        Ok(nr)
    }
}

impl Channel {
    /// The authenticated invitation replaces directory enrollment for this
    /// fixture only. The server and client have disjoint ephemeral private keys.
    pub fn direct_connect(
        s: &mut TcpStream,
        auth: &mut Session,
        client: bool,
        profile: Profile,
        lane: Lane,
    ) -> Result<(Self, Id)> {
        let keys = PeerKeys::generate(client)?;
        let (mut c, pid) = keys.authenticate(s, auth, profile, None)?;
        commit(
            s,
            &mut c,
            client,
            lane,
            lane.index() as u64 + 1,
            pid,
            [0; 16],
        )?;
        Ok((c, pid))
    }
}

/// Role-specific key material is generated before signing either offer.
/// Each plan consumes a fresh key set. TLS signs the leaf hash, Noise the KK key.
pub struct PeerKeys {
    noise: noise::Keys,
    tls: tls::LabIdentity,
    client: bool,
}
impl PeerKeys {
    pub fn generate(client: bool) -> Result<Self> {
        Ok(Self {
            client,
            noise: noise::Keys::generate()?,
            tls: tls::LabIdentity::generate(client)?,
        })
    }
    pub fn pins(&self) -> [Digest; 2] {
        [
            self.noise.public(),
            self.tls.public[..32].try_into().unwrap(),
        ]
    }
    /// Both KK statics, the selected profile, CIDs and epoch are covered
    /// by the same independently reconstructed, countersigned H.
    pub(crate) fn on_pair(
        self,
        io: &mut (impl Read + Write),
        g: &crate::coord::execute::Grant,
    ) -> Result<(Channel, Id, Id)> {
        let i = usize::from(!self.client);
        let p = g.selected();
        ensure!(
            matches!(g.plan()["carrier"].as_str(), Some("raw-ct1" | "udp-ct1"))
                && p.datagram()
                && g.offers()[i].pin(p)? == self.noise.public(),
            "missing signed KK binding"
        );
        let (mut c, pid, nonce) =
            self.noise
                .open(io, self.client, &g.offers()[1 - i].pin(p)?, &g.hash(), p)?;
        let Backend::Noise(codec) = &mut c.backend else {
            anyhow::bail!("wrong channel")
        };
        let id = |slot: usize| crate::coord::codec::bytes(&g.offers()[slot].rx_cid);
        codec.signed_route(id(i)?, id(1 - i)?, g.epoch())?;
        Ok((c, pid, nonce))
    }
    pub(crate) fn authenticate(
        self,
        s: &mut TcpStream,
        auth: &mut Session,
        profile: Profile,
        authorization: Option<(&crate::coord::execute::Grant, Digest)>,
    ) -> Result<(Channel, Id)> {
        let client = self.client;
        let public = if profile == Profile::TS {
            self.tls.public.clone()
        } else {
            self.noise.public().to_vec()
        };
        let (peer, mut h) = enroll(s, auth, client, &public)?;
        if let Some((plan, pin)) = authorization {
            ensure!(
                peer.get(..32) == Some(&pin[..]) && (profile == Profile::TS || peer.len() == 32),
                "credential differs from signed offer"
            );
            h = hash(&[b"ConWU-CT1-signed-channel\0", &plan.hash(), &h]);
        }
        let (mut c, pid, challenge, q) = if profile == Profile::TS {
            let (mut c, e) = self.tls.open(s, client, &peer, &h)?;
            let challenge = tls_bind(s, &mut c, client, &e, &h)?;
            let pid: Id = hash(&[b"CT1-S-path", &h, &e[..]])[..16].try_into()?;
            (c, pid, challenge, 1)
        } else {
            let (c, pid, nr) = self.noise.open(s, client, &peer, &h, profile)?;
            (c, pid, nr, 0)
        };
        if profile.datagram()
            && let Some((plan, _)) = authorization
        {
            let i = usize::from(!client);
            let Backend::Noise(codec) = &mut c.backend else {
                anyhow::bail!("datagram channel")
            };
            let id = |slot: usize| crate::coord::codec::bytes(&plan.offers()[slot].rx_cid);
            codec.signed_route(id(i)?, id(1 - i)?, plan.epoch())?;
        }
        if client {
            send(s, &mut c, Kind::Echo, q, &challenge)?;
            ensure!(recv(s, &mut c, Kind::Ready, q)? == pid);
        } else {
            ensure!(recv(s, &mut c, Kind::Echo, q)? == challenge);
            send(s, &mut c, Kind::Ready, q, &pid)?;
        }
        Ok((c, pid))
    }
}
pub(crate) fn commit(
    s: &mut TcpStream,
    c: &mut Channel,
    client: bool,
    lane: Lane,
    epoch: u64,
    pid: Id,
    prev: Id,
) -> Result<()> {
    let q = u32::from(c.profile == Profile::TS);
    let mut txn = [0; 41];
    let t = crate::route::Txn {
        epoch,
        lane,
        pid,
        prev,
    };
    t.write(Kind::Commit, &mut txn)?;
    if client {
        send(s, c, Kind::Commit, q + 1, &txn)?;
        ensure!(recv(s, c, Kind::Ack, q + 1)? == txn[..25]);
        send(s, c, Kind::Done, q + 2, &txn[..25])?;
    } else {
        ensure!(recv(s, c, Kind::Commit, q + 1)? == txn);
        send(s, c, Kind::Ack, q + 1, &txn[..25])?;
        ensure!(recv(s, c, Kind::Done, q + 2)? == txn[..25]);
    }
    Ok(())
}
