use super::*;
use rcgen::{
    BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
};
use ring::hmac;
use rustls::{
    ClientConfig, ClientConnection, Connection, RootCertStore, ServerConfig, ServerConnection,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    server::WebPkiClientVerifier,
};
use std::{
    io::{Read, Write},
    sync::Arc,
};
use time::{Duration, OffsetDateTime};
use zeroize::Zeroizing;

const ALPN: &[u8] = b"conwutun/1";
const NAME: &str = "ct1.test";
struct Leaf {
    cert: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
}
pub struct Keys {
    root: RootCertStore,
    leaves: [Leaf; 2],
}
impl Keys {
    pub fn generate() -> Result<Self> {
        let ca_key = KeyPair::generate()?;
        let mut ca = CertificateParams::new(Vec::<String>::new())?;
        ca.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        ca.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        ca.distinguished_name
            .push(rcgen::DnType::CommonName, "offline CT1 CA");
        let ca = ca.self_signed(&ca_key)?;
        let mut root = RootCertStore::empty();
        root.add(ca.der().clone())?;
        let issue = |purpose| -> Result<Leaf> {
            let mut p = CertificateParams::new(vec![NAME.into()])?;
            let now = OffsetDateTime::now_utc();
            p.not_before = now - Duration::minutes(1);
            p.not_after = now + Duration::minutes(15);
            p.extended_key_usages = vec![purpose];
            p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
            let k = KeyPair::generate()?;
            let c = p.signed_by(&k, &ca, &ca_key)?;
            Ok(Leaf {
                cert: c.der().clone(),
                key: PrivatePkcs8KeyDer::from(k.serialize_der()).into(),
            })
        };
        Ok(Self {
            root,
            leaves: [
                issue(ExtendedKeyUsagePurpose::ClientAuth)?,
                issue(ExtendedKeyUsagePurpose::ServerAuth)?,
            ],
        })
    }
    pub fn pins(&self) -> [Digest; 2] {
        self.leaves.each_ref().map(|l| hash(&[l.cert.as_ref()]))
    }
    fn handshake(&self, pins: [Digest; 2]) -> Result<[Connection; 2]> {
        // §5.4 explicitly selects X25519 for this interoperability fixture.
        #[allow(deprecated)]
        let mut provider = rustls::crypto::ring::default_provider();
        provider.cipher_suites = vec![rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256];
        provider.kx_groups = vec![rustls::crypto::ring::kx_group::X25519];
        let provider = Arc::new(provider);
        let [i, r] = &self.leaves;
        let tls13 = &[&rustls::version::TLS13];
        let mut client = ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(tls13)?
            .with_root_certificates(self.root.clone())
            .with_client_auth_cert(vec![i.cert.clone()], i.key.clone_key())?;
        client.alpn_protocols = vec![ALPN.to_vec()];
        client.enable_sni = false;
        client.resumption = rustls::client::Resumption::disabled();
        client.enable_early_data = false;
        let verifier = WebPkiClientVerifier::builder_with_provider(
            Arc::new(self.root.clone()),
            provider.clone(),
        )
        .build()?;
        let mut server = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(tls13)?
            .with_client_cert_verifier(verifier)
            .with_single_cert(vec![r.cert.clone()], r.key.clone_key())?;
        server.alpn_protocols = vec![ALPN.to_vec()];
        server.send_tls13_tickets = 0;
        server.max_early_data_size = 0;
        let mut i = Connection::from(ClientConnection::new(Arc::new(client), NAME.try_into()?)?);
        let mut r = Connection::from(ServerConnection::new(Arc::new(server))?);
        fn flight(src: &mut Connection, dst: &mut Connection) -> Result<()> {
            let mut bytes = Vec::new();
            while src.wants_write() {
                ensure!(src.write_tls(&mut bytes)? > 0);
            }
            let mut input = &bytes[..];
            while !input.is_empty() {
                ensure!(dst.read_tls(&mut input)? > 0);
                dst.process_new_packets()?;
            }
            Ok(())
        }
        for _ in 0..8 {
            flight(&mut i, &mut r)?;
            flight(&mut r, &mut i)?;
            if !i.is_handshaking() && !r.is_handshaking() && !i.wants_write() && !r.wants_write() {
                break;
            }
        }
        for (end, pin) in [(&i, pins[1]), (&r, pins[0])] {
            ensure!(
                !end.is_handshaking()
                    && end.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3)
                    && end.alpn_protocol() == Some(ALPN),
                "TLS version/ALPN"
            );
            let peer = end
                .peer_certificates()
                .and_then(|cs| cs.first())
                .context("peer certificate")?;
            ensure!(hash(&[peer.as_ref()]) == pin, "peer pin");
        }
        Ok([i, r])
    }
}

fn exporter(end: &Connection, h: &Digest) -> Result<Zeroizing<Digest>> {
    Ok(Zeroizing::new(end.export_keying_material(
        [0; 32],
        b"EXPORTER-ConWU-CT1",
        Some(h),
    )?))
}
pub(super) fn proof(
    key: &Digest,
    tag: u8,
    h: &Digest,
    nonces: &[u8],
    check: Option<&[u8]>,
) -> Result<Digest> {
    let k = hmac::Key::new(hmac::HMAC_SHA256, key);
    let data = [&[tag], h.as_slice(), nonces].concat();
    if let Some(mac) = check {
        hmac::verify(&k, &data, mac).map_err(|_| anyhow::anyhow!("exporter mismatch"))?;
    }
    Ok(hmac::sign(&k, &data).as_ref().try_into()?)
}
pub(super) fn handshake(keys: &Keys, v: &Verified) -> Result<Pair> {
    let [i, r] = keys.handshake(v.credentials())?;
    let h = v.h();
    let (ei, er) = (exporter(&i, &h)?, exporter(&r, &h)?);
    let pid = hash(&[b"CT1-S-path", &h, &ei[..]])[..16].try_into()?;
    let make = |end| Channel::new(Profile::TS, Backend::Tls(Box::new(end)), v.plan().start_us);
    let mut pair = Pair::new(v, pid, make(i)?, make(r)?);
    let (ni, nr) = (random_id(), random_id());
    let mut bind = [0; 80];
    bind[..32].copy_from_slice(&h);
    bind[32..48].copy_from_slice(&ni);
    bind[48..].copy_from_slice(&proof(&ei, 1, &h, &ni, None)?);
    let mut reply = [0; 64];
    pair.exchange(0, Packet::system(Kind::Bind, 0, &bind), |b| {
        ensure!(b[..32] == h, "plan mismatch");
        proof(&er, 1, &h, &b[32..48], Some(&b[48..]))?;
        reply[..16].copy_from_slice(&b[32..48]);
        reply[16..32].copy_from_slice(&nr);
        let m = proof(&er, 2, &h, &reply[..32], None)?;
        reply[32..].copy_from_slice(&m);
        Ok(())
    })?;
    let mut echoed = [0; 16];
    pair.exchange(1, Packet::system(Kind::Reply, 0, &reply), |b| {
        ensure!(b[..16] == ni, "nonce mismatch");
        proof(&ei, 2, &h, &b[..32], Some(&b[32..]))?;
        echoed.copy_from_slice(&b[16..32]);
        Ok(())
    })?;
    pair.prove(echoed, nr, 1)?;
    Ok(pair)
}

pub(super) fn flush(end: &mut Connection, out: &mut [u8]) -> Result<usize> {
    let mut n = 0;
    while end.wants_write() {
        let k = end.write_tls(&mut &mut out[n..])?;
        ensure!(k > 0, "TLS buffer too small");
        n += k;
    }
    Ok(n)
}
pub(super) fn seal(end: &mut Connection, p: Packet<'_>, out: &mut [u8]) -> Result<usize> {
    let mut buf = [0; P_MAX + 2];
    let n = tls_prefix(p, &mut buf)?;
    end.writer().write_all(&buf[..n])?;
    flush(end, out)
}
pub(super) fn feed(
    end: &mut Connection,
    mut input: &[u8],
    frames: &mut Frames,
    emit: &mut impl FnMut(Packet<'_>) -> Result<()>,
) -> Result<()> {
    while !input.is_empty() {
        ensure!(end.read_tls(&mut input)? > 0, "TLS read");
        let state = end.process_new_packets()?;
        let mut left = state.plaintext_bytes_to_read();
        let mut buf = [0; 4096];
        while left != 0 {
            let n = end.reader().read(&mut buf)?;
            ensure!(n > 0, "TLS application read");
            left -= n;
            frames.feed(&buf[..n], |p| emit(Packet::decode(p)?))?;
        }
        if state.peer_has_closed() {
            frames.finish()?;
            ensure!(input.is_empty(), "data after close");
        }
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn wrong_pin_and_wrong_plan_rejected() -> Result<()> {
        let k = Keys::generate()?;
        let mut p = k.pins();
        p[0][0] ^= 1;
        assert!(k.handshake(p).is_err());
        let [c, s] = k.handshake(k.pins())?;
        let i = exporter(&c, &[1; 32])?;
        let r = exporter(&s, &[2; 32])?;
        let m = proof(&i, 1, &[1; 32], &[8; 16], None)?;
        assert!(proof(&r, 1, &[1; 32], &[8; 16], Some(&m)).is_err());
        Ok(())
    }
}

/// CT/1 permits only TLSCiphertext application envelopes after Finished.
/// The TLS library remains the sole owner of authentication and sequencing.
#[derive(Default)]
pub(super) struct Envelope {
    header: [u8; 5],
    used: usize,
    left: usize,
    closed: bool,
}
impl Envelope {
    pub fn check(&mut self, mut input: &[u8]) -> Result<()> {
        ensure!(!self.closed, "TLS after close");
        while !input.is_empty() {
            if self.left > 0 {
                let take = self.left.min(input.len());
                self.left -= take;
                input = &input[take..];
            } else {
                let take = (5 - self.used).min(input.len());
                self.header[self.used..self.used + take].copy_from_slice(&input[..take]);
                self.used += take;
                input = &input[take..];
                if self.used == 5 {
                    self.left = be16(&self.header[3..]) as usize;
                    ensure!(
                        self.header[..3] == [0x17, 3, 3] && (17..=16640).contains(&self.left),
                        "TLSCiphertext header"
                    );
                    self.used = 0;
                }
            }
        }
        Ok(())
    }
    pub fn close(&mut self) -> Result<()> {
        ensure!(self.used == 0 && self.left == 0, "truncated TLS envelope");
        self.closed = true;
        Ok(())
    }
}

// Independent endpoint for a directly paired two-process lab. Exchange only
// the temporary public root and a pin for the short-lived role-specific leaf.
pub(super) struct LabIdentity {
    leaf: Leaf,
    pub(super) public: Vec<u8>,
}
impl LabIdentity {
    pub(super) fn generate(client: bool) -> Result<Self> {
        let ca_key = KeyPair::generate()?;
        let mut ca = CertificateParams::new(Vec::<String>::new())?;
        ca.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        ca.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        ca.distinguished_name
            .push(rcgen::DnType::CommonName, "CT-001 private session lab root");
        let ca = ca.self_signed(&ca_key)?;
        let key = KeyPair::generate()?;
        let mut params = CertificateParams::new(vec![NAME.into()])?;
        let now = OffsetDateTime::now_utc();
        params.not_before = now - Duration::minutes(2);
        params.not_after = now + Duration::minutes(20);
        params.extended_key_usages = vec![if client {
            ExtendedKeyUsagePurpose::ClientAuth
        } else {
            ExtendedKeyUsagePurpose::ServerAuth
        }];
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        let cert = params.signed_by(&key, &ca, &ca_key)?;
        let pin = hash(&[cert.der().as_ref()]);
        Ok(Self {
            public: [pin.as_slice(), ca.der().as_ref()].concat(),
            leaf: Leaf {
                cert: cert.der().clone(),
                key: PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
            },
        })
    }
    pub(super) fn open(
        self,
        s: &mut std::net::TcpStream,
        client: bool,
        remote: &[u8],
        h: &Digest,
    ) -> Result<(Channel, Zeroizing<Digest>)> {
        ensure!(
            (64..=4096).contains(&remote.len()),
            "certificate enrollment"
        );
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from(remote[32..].to_vec()))?;
        // Match §5.4's X25519-only TLS interoperability fixture.
        #[allow(deprecated)]
        let mut provider = rustls::crypto::ring::default_provider();
        provider.cipher_suites = vec![rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256];
        provider.kx_groups = vec![rustls::crypto::ring::kx_group::X25519];
        let provider = Arc::new(provider);
        let tls13 = &[&rustls::version::TLS13];
        let mut c = if client {
            let mut config = ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(tls13)?
                .with_root_certificates(roots)
                .with_client_auth_cert(vec![self.leaf.cert], self.leaf.key)?;
            config.alpn_protocols = vec![ALPN.to_vec()];
            config.enable_sni = false;
            config.resumption = rustls::client::Resumption::disabled();
            config.enable_early_data = false;
            Connection::from(ClientConnection::new(Arc::new(config), NAME.try_into()?)?)
        } else {
            let verifier =
                WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
                    .build()?;
            let mut config = ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(tls13)?
                .with_client_cert_verifier(verifier)
                .with_single_cert(vec![self.leaf.cert], self.leaf.key)?;
            config.alpn_protocols = vec![ALPN.to_vec()];
            config.send_tls13_tickets = 0;
            config.max_early_data_size = 0;
            Connection::from(ServerConnection::new(Arc::new(config))?)
        };
        // Read exactly one record each turn. The first BIND must stay with
        // the application framer even if the OS coalesces it with Finished.
        for _ in 0..32 {
            while c.wants_write() {
                ensure!(c.write_tls(s)? > 0);
            }
            if !c.is_handshaking() {
                break;
            }
            let mut header = [0; 5];
            s.read_exact(&mut header)?;
            let n = be16(&header[3..]) as usize;
            ensure!((1..=16640).contains(&n), "handshake record");
            let mut body = vec![0; n];
            s.read_exact(&mut body)?;
            let one = [header.as_slice(), body.as_slice()].concat();
            let mut input = &one[..];
            while !input.is_empty() {
                ensure!(c.read_tls(&mut input)? > 0);
            }
            c.process_new_packets()?;
        }
        ensure!(
            !c.is_handshaking()
                && !c.wants_write()
                && c.alpn_protocol() == Some(ALPN)
                && c.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3),
            "TLS handshake"
        );
        let leaf = c
            .peer_certificates()
            .and_then(|v| v.first())
            .context("missing peer certificate")?;
        ensure!(
            hash(&[leaf.as_ref()]) == remote[..32],
            "wrong peer certificate"
        );
        let exporter = exporter(&c, h)?;
        Ok((
            Channel::new(Profile::TS, Backend::Tls(Box::new(c)), 0)?,
            exporter,
        ))
    }
}
