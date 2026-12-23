use super::*;
use ring::{agreement, rand::SystemRandom};
use snow::{Builder, StatelessTransportState};
use zeroize::Zeroizing;

const PATTERN: &str = "Noise_KK_25519_ChaChaPoly_SHA256";
pub struct Keys {
    private: Zeroizing<Vec<u8>>,
    public: Digest,
}
impl Keys {
    pub fn generate() -> Result<Self> {
        let kp = Builder::new(PATTERN.parse()?).generate_keypair()?;
        Ok(Self {
            private: Zeroizing::new(kp.private),
            public: kp
                .public
                .try_into()
                .map_err(|_| anyhow::anyhow!("X25519 length"))?,
        })
    }
    pub fn public(&self) -> Digest {
        self.public
    }
}

// ring rejects non-contributory public inputs. No output is used as keying material.
fn validate_public(bytes: &[u8]) -> Result<()> {
    let alg = &agreement::X25519;
    let sk = agreement::EphemeralPrivateKey::generate(alg, &SystemRandom::new())
        .map_err(|_| anyhow::anyhow!("rng"))?;
    let pk = agreement::UnparsedPublicKey::new(alg, bytes);
    agreement::agree_ephemeral(sk, &pk, |_| ()).map_err(|_| anyhow::anyhow!("invalid X25519 key"))
}

pub(super) fn handshake(keys: &[Keys; 2], v: &Verified) -> Result<Pair> {
    let h = v.h();
    let ctx = v.context();
    let profile = v.profile();
    let (domain, tag): (&[u8], &[u8]) = match profile {
        Profile::DFast => (b"ConWU-CT1-D-Fast", b"CDF1"),
        Profile::DStealth => (b"ConWU-CT1-D-Stealth", b"CDS1"),
        Profile::TF => (b"ConWU-CT1-F", b"CTF1"),
        _ => anyhow::bail!("expected Noise"),
    };
    let prologue = [domain, &h].concat();
    let [ki, kr] = keys;
    for k in keys {
        validate_public(&k.public)?;
    }
    let mut i = Builder::new(PATTERN.parse()?)
        .local_private_key(&ki.private)?
        .remote_public_key(&kr.public)?
        .prologue(&prologue)?
        .build_initiator()?;
    let mut r = Builder::new(PATTERN.parse()?)
        .local_private_key(&kr.private)?
        .remote_public_key(&ki.public)?
        .prologue(&prologue)?
        .build_responder()?;
    let (ni, nr) = (random_id(), random_id());
    let mut first = [0; 84];
    first[..4].copy_from_slice(tag);
    first[4..20].copy_from_slice(&h[..16]);
    ensure!(i.write_message(&ni, &mut first[20..])? == 64);
    ensure!(&first[..4] == tag && first[4..20] == h[..16]);
    validate_public(&first[20..52])?;
    let mut clear = [0; 32];
    ensure!(r.read_message(&first[20..], &mut clear)? == 16);
    clear[16..].copy_from_slice(&nr);
    let mut second = [0; 80];
    ensure!(r.write_message(&clear, &mut second)? == 80);
    validate_public(&second[..32])?;
    let mut echoed = [0; 32];
    ensure!(
        i.read_message(&second, &mut echoed)? == 32 && echoed[..16] == ni,
        "bad KK echo"
    );
    ensure!(
        i.get_handshake_hash() == r.get_handshake_hash()
            && i.is_handshake_finished()
            && r.is_handshake_finished()
    );
    let pid: Id = hash(&[b"CT1-F-path", &h, i.get_handshake_hash()])[..16].try_into()?;
    let endpoint = |s: StatelessTransportState, index: usize| -> Result<Channel> {
        let codec = Codec {
            state: s,
            profile,
            epoch: ctx.epoch,
            to: ctx.cid[1 - index][..8].try_into()?,
            local: ctx.cid[index][..8].try_into()?,
            tx: 0,
            next: 0,
            window: Window::default(),
            cap: MTU,
        };
        Channel::new(profile, Backend::Noise(Box::new(codec)), v.plan().start_us)
    };
    let mut pair = Pair::new(
        v,
        pid,
        endpoint(i.into_stateless_transport_mode()?, 0)?,
        endpoint(r.into_stateless_transport_mode()?, 1)?,
    );
    pair.prove(echoed[16..].try_into()?, nr, 0)?;
    Ok(pair)
}
pub(super) struct Codec {
    state: StatelessTransportState,
    profile: Profile,
    epoch: u64,
    to: [u8; 8],
    local: [u8; 8],
    tx: u32,
    next: u32,
    window: Window,
    pub cap: usize,
}
fn descriptor(epoch: u64, pn: u32) -> [u8; 16] {
    let mut m = [0; 16];
    m[..8].copy_from_slice(&epoch.to_be_bytes());
    m[8..12].copy_from_slice(&pn.to_be_bytes());
    m[12..14].copy_from_slice(&[1, 2]);
    m
}
fn header(p: Profile, cid: &[u8; 8], pn: u32, n: usize, out: &mut [u8]) -> usize {
    out[..2].copy_from_slice(&p.magic());
    out[2..4].copy_from_slice(&(n as u16).to_be_bytes());
    out[4..8].copy_from_slice(&pn.to_be_bytes());
    if p.datagram() {
        out[8..16].copy_from_slice(cid);
        16
    } else {
        8
    }
}
impl Codec {
    pub(super) fn signed_route(&mut self, local: Id, peer: Id, epoch: u64) -> Result<()> {
        ensure!(self.tx == 0 && self.next == 0 && epoch > 0 && local[..8] != peer[..8]);
        self.local.copy_from_slice(&local[..8]);
        self.to.copy_from_slice(&peer[..8]);
        self.epoch = epoch;
        Ok(())
    }
    pub fn seal(&mut self, p: Packet<'_>, out: &mut [u8]) -> Result<usize> {
        ensure!(self.tx < HARD_PN && out.len() >= WIRE_MAX, "tx bound");
        ensure!(p.body.len() <= self.cap, "packet_too_big");
        let pn = self.tx;
        let mut clear = [0; P_MAX + 16];
        let offset = if self.profile == Profile::DStealth {
            clear[..16].copy_from_slice(&descriptor(self.epoch, pn));
            16
        } else {
            0
        };
        let n = offset + p.encode(&mut clear[offset..])?;
        let h = header(self.profile, &self.to, pn, n + 16, out);
        self.tx += 1;
        ensure!(
            self.state
                .write_message(pn as u64, &clear[..n], &mut out[h..])?
                == n + 16
        );
        Ok(h + n + 16)
    }
    pub fn open(
        &mut self,
        b: &[u8],
        emit: &mut impl FnMut(Packet<'_>) -> Result<()>,
    ) -> Result<()> {
        let d = self.profile.datagram();
        let h = if d { 16 } else { 8 };
        let m = if self.profile == Profile::DStealth {
            16
        } else {
            0
        };
        ensure!(
            b.len() >= h + m + 16 + P_HEADER
                && b.len() <= h + m + 16 + P_MAX
                && b[..2] == self.profile.magic(),
            "noise envelope"
        );
        ensure!(
            be16(&b[2..]) as usize == b.len() - h && (!d || b[8..16] == self.local),
            "length/cid"
        );
        let pn = be32(&b[4..]);
        ensure!(
            pn < HARD_PN
                && if d {
                    self.window.accepts(pn)
                } else {
                    self.next == pn
                },
            "replay/order"
        );
        let mut plain = [0; P_MAX + 16];
        let n = self.state.read_message(pn as u64, &b[h..], &mut plain)?;
        ensure!(
            m == 0 || plain[..16] == descriptor(self.epoch, pn),
            "metadata"
        );
        let p = Packet::decode(&plain[m..n])?;
        ensure!(p.body.len() <= self.cap, "packet_too_big");
        if d {
            self.window.mark(pn)?;
        } else {
            self.next += 1;
        }
        emit(p)
    }
}
impl Keys {
    pub(super) fn open(
        &self,
        s: &mut (impl std::io::Read + std::io::Write),
        client: bool,
        remote: &[u8],
        h: &Digest,
        profile: Profile,
    ) -> Result<(Channel, Id, Id)> {
        validate_public(remote)?;
        let (domain, tag): (&[u8], &[u8]) = match profile {
            Profile::TF => (b"ConWU-CT1-F", b"CTF1"),
            Profile::DFast => (b"ConWU-CT1-D-Fast", b"CDF1"),
            Profile::DStealth => (b"ConWU-CT1-D-Stealth", b"CDS1"),
            _ => anyhow::bail!("wrong channel"),
        };
        let prologue = [domain, h.as_slice()].concat();
        let b = Builder::new(PATTERN.parse()?)
            .local_private_key(&self.private)?
            .remote_public_key(remote)?
            .prologue(&prologue)?;
        let mut hs = if client {
            b.build_initiator()?
        } else {
            b.build_responder()?
        };
        let mut first = [0; 84];
        let mut second = [0; 80];
        let mut clear = [0; 32];
        if client {
            let ni = random_id();
            first[..4].copy_from_slice(tag);
            first[4..20].copy_from_slice(&h[..16]);
            ensure!(hs.write_message(&ni, &mut first[20..])? == 64);
            s.write_all(&first)?;
            s.read_exact(&mut second)?;
            validate_public(&second[..32])?;
            ensure!(hs.read_message(&second, &mut clear)? == 32 && clear[..16] == ni);
        } else {
            s.read_exact(&mut first)?;
            ensure!(first[..4] == *tag && first[4..20] == h[..16]);
            validate_public(&first[20..52])?;
            ensure!(hs.read_message(&first[20..], &mut clear)? == 16);
            clear[16..].copy_from_slice(&random_id());
            ensure!(hs.write_message(&clear, &mut second)? == 80);
            s.write_all(&second)?;
        }
        ensure!(hs.is_handshake_finished());
        let pid = hash(&[b"CT1-F-path", h, hs.get_handshake_hash()])[..16].try_into()?;
        let cid =
            |c: bool| -> [u8; 8] { hash(&[b"lab-cid", h, &[c as u8]])[..8].try_into().unwrap() };
        let codec = Codec {
            state: hs.into_stateless_transport_mode()?,
            profile,
            epoch: 1,
            to: cid(!client),
            local: cid(client),
            tx: 0,
            next: 0,
            window: Window::default(),
            cap: MTU,
        };
        Ok((
            Channel::new(profile, Backend::Noise(Box::new(codec)), 0)?,
            pid,
            clear[16..].try_into()?,
        ))
    }
}

/// The desktop already has a mutually authenticated link. Split the standard
/// CT/1 Noise KK exchange into flights so that the caller can retransmit
/// control messages without ever retransmitting user datagrams.
pub struct MemberExchange {
    state: snow::HandshakeState,
    profile: Profile,
    local: [u8; 8],
    remote: [u8; 8],
}

impl Keys {
    /// The caller must first verify the peer's signature over both static
    /// pins, the directory, epochs and profile. This does not grant a route.
    pub fn member_exchange(
        &self,
        profile: Profile,
        peer: &Digest,
        binding: &Digest,
        initiator: bool,
    ) -> Result<MemberExchange> {
        ensure!(profile.datagram() && self.public != *peer);
        validate_public(peer)?;
        let domain = hash(&[b"ConWU-CT1-member-v1", binding, &profile.magic()]);
        let builder = Builder::new(PATTERN.parse()?)
            .local_private_key(&self.private)?
            .remote_public_key(peer)?
            .prologue(&domain)?;
        let state = if initiator {
            builder.build_initiator()?
        } else {
            builder.build_responder()?
        };
        let cid = |pin: &Digest| {
            hash(&[b"CT1-member-cid", binding, pin])[..8]
                .try_into()
                .unwrap()
        };
        Ok(MemberExchange {
            state,
            profile,
            local: cid(&self.public),
            remote: cid(peer),
        })
    }
}

impl MemberExchange {
    pub fn write(&mut self) -> Result<Vec<u8>> {
        let mut bytes = vec![0; 48];
        ensure!(self.state.write_message(&[], &mut bytes)? == 48);
        Ok(bytes)
    }

    pub fn read(&mut self, input: &[u8]) -> Result<()> {
        ensure!(input.len() == 48);
        validate_public(&input[..32])?;
        ensure!(self.state.read_message(input, &mut [0; 48])? == 0);
        Ok(())
    }

    pub fn finish(self) -> Result<Channel> {
        ensure!(self.state.is_handshake_finished());
        let epoch = be64(self.state.get_handshake_hash());
        let codec = Codec {
            state: self.state.into_stateless_transport_mode()?,
            profile: self.profile,
            epoch,
            to: self.remote,
            local: self.local,
            tx: 0,
            next: 0,
            window: Window::default(),
            cap: MTU,
        };
        Channel::new(self.profile, Backend::Noise(Box::new(codec)), 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
    #[test]
    fn invalid_public_key_fails_closed() {
        assert!(validate_public(&[0; 32]).is_err());
        assert!(validate_public(&[1; 31]).is_err());
    }
    #[test]
    fn appendix_b_all_four_vectors() -> Result<()> {
        let rfc = include_str!("../../../../../docs/rfcs/conwutun-protocol-design.md");
        let data = std::array::from_fn::<_, 16, _>(|i| i as u8);
        let p = Packet {
            tick: 100_000,
            ..Packet::system(Kind::Challenge, 5, &data)
        };
        for profile in Profile::ALL {
            let mut packet = [0; WIRE_MAX];
            let n = if profile == Profile::TS {
                tls_prefix(p, &mut packet)?
            } else {
                let base = match profile {
                    Profile::DFast => 32,
                    Profile::DStealth => 64,
                    _ => 0,
                };
                let k = std::array::from_fn::<_, 32, _>(|i| base + i as u8);
                let nonce = Nonce::assume_unique_for_key([0, 0, 0, 0, 17, 0, 0, 0, 0, 0, 0, 0]);
                let key = LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, &k).unwrap());
                let mut clear = vec![];
                if profile == Profile::DStealth {
                    clear.extend_from_slice(&descriptor(9, 17));
                }
                let mut buf = [0; P_MAX];
                let n = p.encode(&mut buf)?;
                clear.extend_from_slice(&buf[..n]);
                key.seal_in_place_append_tag(nonce, Aad::empty(), &mut clear)
                    .unwrap();
                let cid = std::array::from_fn(|i| 0xa0 + i as u8);
                let h = header(profile, &cid, 17, clear.len(), &mut packet);
                packet[h..h + clear.len()].copy_from_slice(&clear);
                h + clear.len()
            };
            assert!(
                rfc.contains(&format!(
                    "{}{}{}",
                    char::from(96),
                    hex::encode(&packet[..n]),
                    char::from(96)
                )),
                "{profile:?}"
            );
        }
        Ok(())
    }
}
