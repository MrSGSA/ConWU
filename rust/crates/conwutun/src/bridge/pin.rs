//! One isolated pairing request, no desktop or file operations. The caller
//! pipes one PIN or an approval decision. Neither is a CLI argument or a log.
use super::*;
use crate::coord::codec::{bytes, unb64};
use ring::{hkdf, hmac};
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned,
    pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName},
};
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    io::{self, IsTerminal, Read},
    net::{SocketAddr, TcpListener, TcpStream},
    thread,
};
use zeroize::Zeroizing;

const LABEL: &[u8] = b"EXPORTER-ConWU-Projection-v1";
const ROLES: [&[u8]; 2] = [
    b"ConWU Projection client proof v1",
    b"ConWU Projection server proof v1",
];
type Secret = Zeroizing<[u8; 32]>;
fn expand(key: &[u8], salt: &[u8], info: &[u8]) -> Secret {
    let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, salt).extract(key);
    let mut b = Zeroizing::new([0; 32]);
    prk.expand(&[info], hkdf::HKDF_SHA256)
        .expect("fixed 32")
        .fill(&mut *b)
        .expect("32");
    b
}
fn verify(stream: &mut (impl Read + Write), key: &Secret, binding: Secret, i: usize) -> Result<()> {
    for j in [1, 0] {
        let derived = expand(&key[..], &binding[..], ROLES[j]);
        let k = hmac::Key::new(hmac::HMAC_SHA256, &derived[..]);
        if i == j {
            stream.write_all(hmac::sign(&k, LABEL).as_ref())?;
            stream.flush()?;
        } else {
            let mut proof = Zeroizing::new([0; 32]);
            stream.read_exact(&mut *proof)?;
            hmac::verify(&k, LABEL, &proof[..]).map_err(|_| anyhow::anyhow!("Projection proof"))?;
        }
    }
    Ok(())
}
fn send(w: &mut impl Write, b: &[u8]) -> Result<()> {
    ensure!((1..=128).contains(&b.len()));
    w.write_all(&(b.len() as u32).to_be_bytes())?;
    w.write_all(b)?;
    w.flush()?;
    Ok(())
}
fn read(s: &mut impl Read) -> Result<Zeroizing<Vec<u8>>> {
    let mut n = [0; 4];
    s.read_exact(&mut n)?;
    let size = u32::from_be_bytes(n) as usize;
    ensure!((1..=128).contains(&size), "PRJ3 size");
    let mut b = Zeroizing::new(vec![0; size]);
    s.read_exact(&mut b)?;
    Ok(b)
}
// Only the pairing arm of the desktop grammar is available in this lab.
fn pair_digits(req: &[u8]) -> Result<&[u8]> {
    let digits = req
        .strip_prefix(b"{\"Pair\":\"")
        .and_then(|b| b.strip_suffix(b"\"}"))
        .context("only Pair")?;
    ensure!(
        digits.len() == 4 && digits.iter().all(u8::is_ascii_digit),
        "invalid PIN"
    );
    Ok(digits)
}
fn host(s: &mut (impl Read + Write)) -> Result<()> {
    let req = read(s)?;
    let digits = pair_digits(&req)?;
    let mut out = io::stdout().lock();
    out.write_all(digits)?;
    out.write_all(b"\n")?;
    out.flush()?;
    let mut approved = [0; 1];
    io::stdin().read_exact(&mut approved)?;
    if approved != *b"Y" {
        send(s, br#"{"Error":"denied"}"#)?;
        bail!("application did not approve")
    }
    send(s, br#""Accepted""#)
}
fn viewer(s: &mut (impl Read + Write)) -> Result<()> {
    let mut pin = Zeroizing::new([0; 4]);
    io::stdin().read_exact(&mut *pin)?;
    ensure!(pin.iter().all(u8::is_ascii_digit), "PIN");
    let msg = Zeroizing::new(format!(
        "{{\"Pair\":\"{}\"}}",
        std::str::from_utf8(&pin[..])?
    ));
    send(s, msg.as_bytes())?;
    ensure!(&read(s)?[..] == br#""Accepted""#, "pair denied");
    println!("accepted");
    Ok(())
}

pub fn pin(mode: &str, member: &Path, config: &Path, sid: &str) -> Result<()> {
    ensure!(
        !io::stdin().is_terminal() && !io::stdout().is_terminal(),
        "use private pipes"
    );
    let m: MemberFile = identity::read(member)?;
    let cfg: Config = identity::read(config)?;
    m.key()?;
    m.public.validate(crate::coord::unix_ms()?)?;
    cfg.validate(&m)?;
    let sid: Id = bytes(sid)?;
    ensure!(sid != [0; 16]);
    let salt = crate::hash(&[
        b"CT1 projection lab v1",
        &sid,
        cfg.tag()?.as_bytes(),
        m.public.directory.network.as_bytes(),
    ]);
    let boot = Zeroizing::new(hex::decode(&m.bootstrap)?);
    ensure!(boot.len() == 32);
    let key = expand(&boot, &salt, b"Projection session");
    let i = m.slot as usize;
    let addr = SocketAddr::new(
        cfg.vip[1].into(),
        cfg.projection.context("projection missing")?.companion,
    );
    let cert = CertificateDer::from(unb64(&m.companion_cert)?);
    let limit = Some(Duration::from_secs(8));
    let setup = |io: &TcpStream| -> Result<()> {
        ensure!(io.local_addr()?.ip() == cfg.vip[i] && io.peer_addr()?.ip() == cfg.vip[1 - i]);
        io.set_nonblocking(false)?;
        io.set_nodelay(true)?;
        io.set_read_timeout(limit)?;
        io.set_write_timeout(limit)?;
        Ok(())
    };
    let versions = &[&rustls::version::TLS13];
    match (i, mode) {
        (1, "listen") => {
            let pk =
                PrivatePkcs8KeyDer::from(unb64(m.companion_key.as_deref().context("host key")?)?);
            let tls = ServerConfig::builder_with_provider(crate::coord::provider())
                .with_protocol_versions(versions)?
                .with_no_client_auth()
                .with_single_cert(vec![cert], pk.into())?;
            let l = TcpListener::bind(addr)?;
            l.set_nonblocking(true)?;
            println!("listening");
            io::stdout().flush()?;
            let end = Instant::now() + Duration::from_secs(90);
            let mut io = loop {
                ensure!(
                    Instant::now() < end && !conwutun_platform::interrupted(),
                    "pairing cancelled"
                );
                match l.accept() {
                    Ok((s, p)) if p.ip() == cfg.vip[0] => break s,
                    Ok(_) => continue,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5))
                    }
                    Err(e) => return Err(e.into()),
                }
            };
            setup(&io)?;
            let mut c = ServerConnection::new(tls.into())?;
            c.complete_io(&mut io)?;
            let binding = Zeroizing::new(c.export_keying_material([0; 32], LABEL, None)?);
            let mut s = StreamOwned::new(c, io);
            verify(&mut s, &key, binding, i)?;
            host(&mut s)
        }
        (0, "send") => {
            ensure!(m.companion_key.is_none());
            let mut roots = RootCertStore::empty();
            roots.add(cert)?;
            let tls = ClientConfig::builder_with_provider(crate::coord::provider())
                .with_protocol_versions(versions)?
                .with_root_certificates(roots)
                .with_no_client_auth();
            let mut c =
                ClientConnection::new(tls.into(), ServerName::try_from("projection.conwu")?)?;
            let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
            socket.bind(&SocketAddr::new(cfg.vip[0].into(), 0).into())?;
            socket.connect_timeout(&addr.into(), Duration::from_secs(4))?;
            let mut io = TcpStream::from(socket);
            setup(&io)?;
            c.complete_io(&mut io)?;
            let binding = Zeroizing::new(c.export_keying_material([0; 32], LABEL, None)?);
            let mut s = StreamOwned::new(c, io);
            verify(&mut s, &key, binding, i)?;
            // After proving the peer, allow the host's pending-request
            // lookup plus its 15 s GameStream approval. Do not extend the
            // deadline for an unauthenticated connection.
            s.sock.set_read_timeout(Some(Duration::from_secs(25)))?;
            viewer(&mut s)
        }
        _ => bail!("expected matching role listen/send"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_bounded_pair_only() -> Result<()> {
        let input = br#"{"Pair":"0123"}"#;
        let mut wire = Vec::new();
        send(&mut wire, input)?;
        assert_eq!(pair_digits(&read(&mut &wire[..])?)?, b"0123");
        for len in 0..wire.len() {
            assert!(read(&mut &wire[..len]).is_err());
        }
        for bad in [
            b"".as_slice(),
            br#"{"Pair":"123"}"#,
            br#"{"Pair":"12345"}"#,
            br#"{"Pair":"xyzw"}"#,
            br#"{"Pair":1234}"#,
            br#"{"Pair":"1234","Pair":"0123"}"#,
            br#"{"Pair":"1234"}{}"#,
            br#""Display""#,
            br#"{"File":"name"}"#,
        ] {
            assert!(pair_digits(bad).is_err());
        }
        for len in [0_u32, 129, u32::MAX] {
            assert!(read(&mut &len.to_be_bytes()[..]).is_err());
        }
        assert!(send(&mut Vec::new(), &[0; 129]).is_err());
        Ok(())
    }
}
