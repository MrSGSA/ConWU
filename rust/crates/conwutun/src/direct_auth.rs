//! Bounded, mutually authenticated direct control. A random pair invitation
//! cannot authorize NAT scheduling or replace a signed coordinator directory.
//! Keep the CT1 wire labels stable for protocol interoperability.
use crate::{Digest, hash};
use anyhow::{Result, ensure};
use ring::hmac::{self, HMAC_SHA256, Key};
use std::io::{Read, Write};
use zeroize::Zeroizing;

pub struct Invitation(Zeroizing<Digest>);
impl Invitation {
    pub fn from_hex(s: &str) -> Result<Self> {
        ensure!(s.len() == 64, "expected 32-byte hexadecimal pair secret");
        let mut bytes = Zeroizing::new([0; 32]);
        hex::decode_to_slice(s, &mut bytes[..])?;
        ensure!(bytes.iter().any(|v| *v != 0), "invalid empty secret");
        Ok(Self(bytes))
    }
    pub fn generate() -> Self {
        use rand::RngCore;
        let mut key = Zeroizing::new([0; 32]);
        rand::rngs::OsRng.fill_bytes(&mut key[..]);
        Self(key)
    }
    pub fn export_once(&self) -> Zeroizing<String> {
        Zeroizing::new(hex::encode(&self.0[..]))
    }
}
pub struct Session {
    key: Key,
    tag: Digest,
    client: bool,
    tx: u64,
    rx: u64,
}
const MAX: usize = 65_536;
fn check(k: &Key, data: &[u8], tag: &[u8]) -> Result<()> {
    hmac::verify(k, data, tag).map_err(|_| anyhow::anyhow!("direct control authentication"))
}
impl Session {
    pub fn establish<S: Read + Write>(
        s: &mut S,
        invite: &Invitation,
        client: bool,
        scope: &[u8],
    ) -> Result<Self> {
        use rand::RngCore;
        let mut nonce = [0; 64];
        let key = Key::new(HMAC_SHA256, &invite.0[..]);
        let mut proof = [0; 32];
        if client {
            s.read_exact(&mut nonce[..32])?;
            rand::rngs::OsRng.fill_bytes(&mut nonce[32..]);
            let msg = hash(&[b"ct1-bench-c", scope, &nonce]);
            s.write_all(&nonce[32..])?;
            s.write_all(hmac::sign(&key, &msg).as_ref())?;
            s.read_exact(&mut proof)?;
            check(&key, &hash(&[b"ct1-bench-s", scope, &nonce]), &proof)?;
        } else {
            rand::rngs::OsRng.fill_bytes(&mut nonce[..32]);
            s.write_all(&nonce[..32])?;
            s.read_exact(&mut nonce[32..])?;
            s.read_exact(&mut proof)?;
            check(&key, &hash(&[b"ct1-bench-c", scope, &nonce]), &proof)?;
            s.write_all(hmac::sign(&key, &hash(&[b"ct1-bench-s", scope, &nonce])).as_ref())?;
        }
        let tag = hash(&[b"ct1-bench-v1", scope, &nonce]);
        Ok(Self {
            key: Key::new(HMAC_SHA256, hmac::sign(&key, &tag).as_ref()),
            tag,
            client,
            tx: 0,
            rx: 0,
        })
    }
    pub fn id(&self) -> Digest {
        self.tag
    }
    pub fn payload_key(&self, dir: u8) -> Key {
        Key::new(HMAC_SHA256, hmac::sign(&self.key, &[b'V', dir]).as_ref())
    }
    pub fn write(&mut self, w: &mut impl Write, b: &[u8]) -> Result<()> {
        ensure!(b.len() <= MAX);
        self.tx = self
            .tx
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("end"))?;
        let hash = hash(&[&[self.client as u8], &self.tx.to_be_bytes(), b]);
        let tag = hmac::sign(&self.key, &hash);
        let mut record = Vec::with_capacity(4 + b.len() + 32);
        record.extend_from_slice(&(b.len() as u32).to_be_bytes());
        record.extend_from_slice(b);
        record.extend_from_slice(tag.as_ref());
        w.write_all(&record)?;
        Ok(())
    }
    pub fn read(&mut self, r: &mut impl Read) -> Result<Vec<u8>> {
        let mut size = [0; 4];
        r.read_exact(&mut size)?;
        let n = u32::from_be_bytes(size) as usize;
        ensure!(n <= MAX, "control frame too long");
        let mut b = vec![0; n];
        r.read_exact(&mut b)?;
        let mut tag = [0; 32];
        r.read_exact(&mut tag)?;
        let next = self
            .rx
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("end"))?;
        check(
            &self.key,
            &hash(&[&[!self.client as u8], &next.to_be_bytes(), &b]),
            &tag,
        )?;
        self.rx = next;
        Ok(b)
    }
}
