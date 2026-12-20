use anyhow::{Context, Result, ensure};
use conwu_core::crypto as c;
use rustls::{
    ClientConfig, DigitallySignedStruct, ServerConfig, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName, UnixTime},
};
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::mpsc,
};
use tokio_util::sync::CancellationToken;
use x509_parser::prelude::{FromDer, X509Certificate};

pub(crate) const PINNED_HTTP_TIMEOUT: Duration = Duration::from_secs(8);

const MAX: usize = 2048;
pub fn pinned_http(pin: &str) -> Result<reqwest::Client> {
    pinned_http_bootstrap(pin, false, None)
}
pub fn pinned_http_bootstrap(
    pin: &str,
    bootstrap: bool,
    resolve: Option<(&str, &[SocketAddr])>,
) -> Result<reqwest::Client> {
    build_coordinator_http(pin, bootstrap, resolve, None, None)
}

pub(crate) fn coordinator_http(pin: &str, url: &url::Url) -> Result<reqwest::Client> {
    build_coordinator_http(pin, false, None, url.port_or_known_default(), None)
}

pub(crate) fn coordinator_http_from(pin: &str, host: &str, addresses: &[SocketAddr], source: Ipv4Addr) -> Result<reqwest::Client> {
    build_coordinator_http(pin, false, Some((host, addresses)), None, Some(source))
}

fn build_coordinator_http(
    pin: &str,
    bootstrap: bool,
    resolve: Option<(&str, &[SocketAddr])>,
    coordinator_port: Option<u16>,
    source: Option<Ipv4Addr>,
) -> Result<reqwest::Client> {
    if pin.is_empty() && !bootstrap && resolve.is_none() && coordinator_port.is_none() && source.is_none() {
        return crate::discovery::http_client();
    }
    ensure!(
        pin.is_empty() || pin.len() == 64 && pin.bytes().all(|b| b.is_ascii_hexdigit()),
        "协调服务器证书指纹无效"
    );
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinVerifier {
            pin: pin.into(),
            bootstrap,
            whole_certificate: true,
            provider,
            first_pin: bootstrap.then(|| std::sync::Mutex::new(None)),
        }))
        .with_no_client_auth();
    let mut builder = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(4))
        .timeout(PINNED_HTTP_TIMEOUT);
    if !pin.is_empty() || bootstrap {
        builder = builder.use_preconfigured_tls(config);
    }
    if let Some((host, addresses)) = resolve {
        builder = builder.resolve_to_addrs(host, addresses);
    }
    if let Some(port) = coordinator_port {
        builder = builder.dns_resolver(Arc::new(crate::dns::CoordinatorResolver(port)));
    }
    if let Some(source) = source {
        builder = builder.local_address(IpAddr::V4(source));
    }
    Ok(builder.build()?)
}
pub struct Pipe {
    pub tx: mpsc::Sender<Vec<u8>>,
    pub rx: mpsc::Receiver<Vec<u8>>,
    pub cancel: CancellationToken,
}
impl Drop for Pipe {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}
#[derive(Clone)]
pub struct TlsIdentity {
    pub server: Arc<ServerConfig>,
    #[cfg(test)]
    pub pin: String,
    pub certificate_pin: String,
}
impl TlsIdentity {
    #[cfg(windows)]
    pub(crate) fn for_projection() -> Result<Self> {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
        let cert = rcgen::CertificateParams::new(vec!["projection.conwu".into()])?
            .self_signed(&key)?;
        let der = cert.der().clone();
        let _pin = certificate_pin(&der)?;
        let certificate_pin = hex::encode_upper(c::hash(&der));
        let server = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![der], PrivatePkcs8KeyDer::from(key.serialize_der()).into())?;
        Ok(Self { server: Arc::new(server), #[cfg(test)] pin: _pin, certificate_pin })
    }

    pub fn load(store: &crate::store::Store) -> Result<Self> {
        let key_path = store.root.join("stream-private.pem");
        let key = if key_path.exists() {
            let bytes = store.read_secret("stream-private.pem")?;
            rcgen::KeyPair::from_pem(std::str::from_utf8(&bytes)?)?
        } else {
            let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
            store.write_secret("stream-private.pem", key.serialize_pem().as_bytes(), false)?;
            key
        };
        let certificate_path = store.checked_file("stream-certificate.der")?;
        let der = if certificate_path.exists() {
            ensure!(
                std::fs::metadata(&certificate_path)?.len() <= 32768,
                "本机证书过大"
            );
            let bytes = std::fs::read(&certificate_path)?;
            let (_, cert) =
                X509Certificate::from_der(&bytes).map_err(|_| anyhow::anyhow!("本机证书损坏"))?;
            ensure!(
                cert.public_key().raw == key.public_key_der(),
                "本机证书与私钥不符"
            );
            let now = conwu_core::unix_seconds();
            if cert.validity().not_after.timestamp() > now + 30 * 86400
                && cert.validity().not_before.timestamp() <= now
            {
                bytes
            } else {
                let der = rcgen::CertificateParams::new(vec!["ConWU".into(), "localhost".into()])?
                    .self_signed(&key)?
                    .der()
                    .to_vec();
                store.write("stream-certificate.der", &der, true)?;
                der
            }
        } else {
            let der = rcgen::CertificateParams::new(vec!["ConWU".into(), "localhost".into()])?
                .self_signed(&key)?
                .der()
                .to_vec();
            store.write("stream-certificate.der", &der, false)?;
            der
        };
        let _pin = certificate_pin(der.as_ref())?;
        let whole_pin = hex::encode_upper(c::hash(&der));
        let config = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(der)],
                PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
            )?;
        Ok(Self {
            server: Arc::new(config),
            #[cfg(test)]
            pin: _pin,
            certificate_pin: whole_pin,
        })
    }
}

/// The connection is only returned after mutual authentication using the
/// paired network key and a proof bound to this particular TLS session.
#[cfg(windows)]
pub(crate) async fn projection_stream(
    socket: TcpStream,
    key: &[u8; 32],
    server: Option<&TlsIdentity>,
) -> Result<tokio_rustls::TlsStream<TcpStream>> {
    use tokio_rustls::{TlsAcceptor, TlsConnector, TlsStream};

    socket.set_nodelay(true)?;
    let responder = server.is_some();
    let label = b"EXPORTER-ConWU-Projection-v1";
    let (mut stream, binding) = if let Some(identity) = server {
        let stream = TlsAcceptor::from(identity.server.clone()).accept(socket).await?;
        let binding = stream.get_ref().1.export_keying_material([0; 32], label, None)?;
        (TlsStream::Server(stream), binding)
    } else {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinVerifier {
                pin: String::new(), bootstrap: true, whole_certificate: false,
                provider, first_pin: None,
            }))
            .with_no_client_auth();
        let stream = TlsConnector::from(Arc::new(config))
            .connect(ServerName::try_from("projection.conwu")?, socket).await?;
        let binding = stream.get_ref().1.export_keying_material([0; 32], label, None)?;
        (TlsStream::Client(stream), binding)
    };
    let proof = |role: &[u8]| c::mac(&*c::hkdf(key, &binding, role), label);
    let client_proof = proof(b"ConWU Projection client proof v1");
    let server_proof = proof(b"ConWU Projection server proof v1");
    let mut received = [0u8; 32];
    if responder {
        stream.write_all(&server_proof).await?;
        stream.flush().await?;
        stream.read_exact(&mut received).await?;
        ensure!(c::eq(&received, &client_proof), "Projection 对端身份核验失败");
    } else {
        stream.read_exact(&mut received).await?;
        ensure!(c::eq(&received, &server_proof), "Projection 对端身份核验失败");
        stream.write_all(&client_proof).await?;
        stream.flush().await?;
    }
    Ok(stream)
}
fn certificate_pin(der: &[u8]) -> Result<String> {
    let (_, cert) =
        X509Certificate::from_der(der).map_err(|_| anyhow::anyhow!("invalid X.509 certificate"))?;
    Ok(hex::encode_upper(c::hash(cert.public_key().raw)))
}
#[derive(Debug)]
struct PinVerifier {
    pin: String,
    bootstrap: bool,
    whole_certificate: bool,
    provider: Arc<rustls::crypto::CryptoProvider>,
    first_pin: Option<std::sync::Mutex<Option<String>>>,
}
impl ServerCertVerifier for PinVerifier {
    fn verify_server_cert(
        &self,
        end: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        let (_, cert) = X509Certificate::from_der(end.as_ref())
            .map_err(|_| rustls::Error::General("invalid certificate".into()))?;
        let now = now.as_secs() as i64;
        if now < cert.validity().not_before.timestamp()
            || now > cert.validity().not_after.timestamp()
        {
            return Err(rustls::Error::General(
                "certificate expired/not yet valid".into(),
            ));
        }
        let pin = (if self.whole_certificate {
            Ok(hex::encode_upper(c::hash(end.as_ref())))
        } else {
            certificate_pin(end.as_ref())
        })
        .map_err(|_| rustls::Error::General("invalid public key".into()))?;
        if self.pin.len() == 64 {
            if !c::eq(pin.as_bytes(), self.pin.to_ascii_uppercase().as_bytes()) {
                return Err(rustls::Error::General(
                    "paired TLS identity mismatch".into(),
                ));
            }
        } else {
            if !self.bootstrap {
                return Err(rustls::Error::General("unpaired TLS identity".into()));
            }
            if let Some(first) = &self.first_pin {
                let mut first = first.lock().unwrap();
                if first.as_ref().is_some_and(|saved| saved != &pin) {
                    return Err(rustls::Error::General(
                        "bootstrap TLS identity changed".into(),
                    ));
                }
                *first = Some(pin);
            }
        }
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        cert: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            m,
            cert,
            d,
            &self.provider.signature_verification_algorithms,
        )
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        cert: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            m,
            cert,
            d,
            &self.provider.signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}
pub async fn connect(endpoint: SocketAddr, parent: &CancellationToken) -> Result<Pipe> {
    connect_on_port(endpoint, 0, parent).await
}

pub async fn connect_on_port(endpoint: SocketAddr, port: u16, parent: &CancellationToken) -> Result<Pipe> {
    let local = SocketAddr::new(crate::discovery::local_route(endpoint)?, port);
    connect_from(endpoint, local, parent).await
}

pub async fn connect_from(endpoint: SocketAddr, local: SocketAddr, parent: &CancellationToken) -> Result<Pipe> {
    let socket = tcp_open_from(endpoint, local).await.map_err(TcpOpenError)?;
    socket_pipe(socket, parent)
}

#[derive(Debug)]
pub(crate) struct TcpOpenError(anyhow::Error);

impl std::fmt::Display for TcpOpenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.0, f)
    }
}

impl std::error::Error for TcpOpenError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.0.as_ref())
    }
}

pub async fn tcp_open_from(endpoint: SocketAddr, local: SocketAddr) -> Result<TcpStream> {
    ensure!(endpoint.is_ipv4() == local.is_ipv4() && !local.ip().is_unspecified(), "同源 TCP 地址族或源地址无效");
    let socket = socket2::Socket::new(
        if endpoint.is_ipv4() {
            socket2::Domain::IPV4
        } else {
            socket2::Domain::IPV6
        },
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )?;
    socket.set_reuse_address(true)?;
    #[cfg(target_os = "linux")]
    socket.set_reuse_port(true)?;
    socket.set_nonblocking(true)?;
    crate::discovery::bind_source(&socket, local.ip())?;
    socket.bind(&local.into())?;
    let socket: std::net::TcpStream = socket.into();
    let future = tokio::net::TcpSocket::from_std_stream(socket).connect(endpoint);
    Ok(tokio::time::timeout(Duration::from_secs(6), future)
        .await
        .context("同端口 TCP 建连超时")??)
}
pub(crate) fn socket_pipe(socket: TcpStream, parent: &CancellationToken) -> Result<Pipe> {
    socket.set_nodelay(true)?;
    Ok(tcp_pipe(socket, parent))
}

pub async fn listener(port: u16, ipv6: bool) -> Result<TcpListener> {
    let ip = if ipv6 {
        IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)
    } else {
        IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)
    };
    listener_on(SocketAddr::new(ip, port))
}

pub(crate) fn listener_on(address: SocketAddr) -> Result<TcpListener> {
    let domain = if address.is_ipv6() {
        socket2::Domain::IPV6
    } else {
        socket2::Domain::IPV4
    };
    let socket = socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
    if address.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    socket.set_nonblocking(true)?;
    socket.set_reuse_address(true)?;
    #[cfg(target_os = "linux")]
    socket.set_reuse_port(true)?;
    socket.bind(&address.into())?;
    socket.listen(80)?;
    Ok(TcpListener::from_std(socket.into())?)
}
type PipeChannels = (
    mpsc::Sender<Vec<u8>>,
    mpsc::Receiver<Vec<u8>>,
    mpsc::Sender<Vec<u8>>,
    mpsc::Receiver<Vec<u8>>,
    CancellationToken,
);

fn channels(parent: &CancellationToken) -> PipeChannels {
    let (tx, outgoing) = mpsc::channel(128);
    let (incoming, rx) = mpsc::channel(128);
    (tx, outgoing, incoming, rx, parent.child_token())
}
fn tcp_pipe(socket: TcpStream, parent: &CancellationToken) -> Pipe {
    let (tx, mut outgoing, incoming, rx, cancel) = channels(parent);
    let stop = cancel.clone();
    let (reader, mut writer) = socket.into_split();
    let mut reader = tokio::io::BufReader::with_capacity(16384, reader);
    let reader_stop = stop.clone();
    tokio::spawn(async move {
        let _guard = reader_stop.clone().drop_guard();
        loop {
            let read = async {
                let n = reader.read_u16().await? as usize;
                if !(1..=MAX).contains(&n) {
                    return Err(std::io::Error::other("invalid datagram length"));
                }
                let mut bytes = vec![0; n];
                reader.read_exact(&mut bytes).await?;
                Ok(bytes)
            };
            let bytes = tokio::select! {_=reader_stop.cancelled()=>break,r=read=>match r{Ok(b)=>b,Err(_)=>break}};
            tokio::select! {
                biased;
                _ = reader_stop.cancelled() => break,
                result = incoming.send(bytes) => {
                    if result.is_err() {
                        break;
                    }
                }
            }
        }
    });
    tokio::spawn(async move {
        let _guard = stop.clone().drop_guard();
        let mut buffer = Vec::with_capacity(16384);
        loop {
            tokio::select! {biased;_ = stop.cancelled()=>break,frame=outgoing.recv()=>{
                let Some(frame)=frame else{break};if frame.is_empty()||frame.len()>MAX{break}buffer.clear();push_frame(&mut buffer,&frame);
                for _ in 1..16{if buffer.len()+MAX+2>16384{break}match outgoing.try_recv(){Ok(frame)if !frame.is_empty()&&frame.len()<=MAX=>push_frame(&mut buffer,&frame),_=>break}}
                if tokio::select!{_=stop.cancelled()=>true,r=tokio::time::timeout(Duration::from_secs(4),writer.write_all(&buffer))=>!matches!(r,Ok(Ok(())))}{break}
            }}
        }
        stop.cancel();
        let _ = tokio::time::timeout(Duration::from_millis(100), writer.shutdown()).await;
    });
    Pipe {
        tx,
        rx,
        cancel,
    }
}
fn push_frame(out: &mut Vec<u8>, frame: &[u8]) {
    out.extend_from_slice(&(frame.len() as u16).to_be_bytes());
    out.extend_from_slice(frame);
}
#[cfg(test)]
mod tests {
    use super::*;

    async fn verify_receive_backpressure(mut sender: Pipe, mut receiver: Pipe) -> Result<()> {
        tokio::time::timeout(Duration::from_secs(6), async {
            let capacity = receiver.rx.max_capacity();
            let count = capacity + 32;
            for sequence in 0..count {
                sender.tx.send(sequence.to_be_bytes().to_vec()).await?;
            }
            while receiver.rx.len() < capacity {
                tokio::task::yield_now().await;
            }

            // The receive side is still full. The reverse direction must be usable.
            let reply = b"reverse direction".to_vec();
            receiver.tx.send(reply.clone()).await?;
            assert_eq!(sender.rx.recv().await, Some(reply));

            for sequence in 0..count {
                assert_eq!(receiver.rx.recv().await, Some(sequence.to_be_bytes().to_vec()));
            }
            assert!(!receiver.cancel.is_cancelled());
            Ok::<_, anyhow::Error>(())
        })
        .await.context("收包积压时无法继续双向传输")??;
        Ok(())
    }

    #[tokio::test]
    async fn tcp_keeps_order_and_reverse_traffic_when_receive_queue_fills() -> Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let (client, (server, _)) =
            tokio::try_join!(TcpStream::connect(listener.local_addr()?), listener.accept())?;
        let stop = CancellationToken::new();
        verify_receive_backpressure(tcp_pipe(client, &stop), tcp_pipe(server, &stop)).await
    }
}
