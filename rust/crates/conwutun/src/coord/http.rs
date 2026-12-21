//! Small, bounded HTTP/1.1 transport. One request at a time per established
//! TLS 1.3 connection. No proxy discovery, redirects, DNS fallback or cookies.
use super::{codec::*, identity::*, *};
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned,
    pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName},
};
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    io::{ErrorKind, Read, Write},
    net::{IpAddr, SocketAddr, TcpListener, TcpStream},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};

type ClientStream = StreamOwned<ClientConnection, TcpStream>;
type ServerStream = StreamOwned<ServerConnection, TcpStream>;
const HEAD: usize = 4096;
const REQUEST_MAX: usize = 16384;
const RESPONSE_MAX: usize = 65536;
// Retain the existing CT ring TLS provider and TLS 1.3 only.
#[allow(deprecated)]
pub(crate) fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}
fn header(io: &mut impl Read) -> Result<Vec<u8>> {
    let until = Instant::now() + Duration::from_secs(4);
    let mut b = Vec::with_capacity(256);
    while !b.ends_with(b"\r\n\r\n") {
        ensure!(b.len() < HEAD && Instant::now() < until, "header limit");
        let mut c = [0];
        io.read_exact(&mut c)?;
        b.push(c[0]);
    }
    Ok(b)
}
fn length(h: &[httparse::Header<'_>]) -> Result<usize> {
    let mut n = None;
    for f in h {
        ensure!(
            !f.name.eq_ignore_ascii_case("transfer-encoding")
                && !f.name.eq_ignore_ascii_case("content-encoding"),
            "unsupported framing"
        );
        if f.name.eq_ignore_ascii_case("content-length") {
            ensure!(n.is_none(), "ambiguous length");
            n = Some(usize::try_from(dec(std::str::from_utf8(f.value)?)?)?);
        }
    }
    Ok(n.unwrap_or(0))
}
fn payload(io: &mut impl Read, n: usize) -> Result<Value> {
    let mut buf = vec![0; n];
    let until = Instant::now() + Duration::from_secs(4);
    let mut offset = 0;
    while offset < n {
        ensure!(Instant::now() < until, "slow body");
        let count = io.read(&mut buf[offset..])?;
        ensure!(count != 0, "short HTTP body");
        offset += count;
    }
    if n == 0 { Ok(Value::Null) } else { parse(&buf) }
}
fn response(io: &mut impl Write, r: Reply) -> Result<()> {
    let data = if r.status == 204 {
        vec![]
    } else {
        canon(&r.value)?
    };
    ensure!(data.len() <= RESPONSE_MAX);
    let retry = if r.status == 429 || r.status == 503 {
        "Retry-After: 1\r\n"
    } else {
        ""
    };
    write!(
        io,
        "HTTP/1.1 {} CT1\r\nContent-Length: {}\r\nContent-Type: application/json\r\nCache-Control: no-store\r\n{retry}\r\n",
        r.status,
        data.len()
    )?;
    io.write_all(&data)?;
    io.flush()?;
    Ok(())
}
fn timeout(s: &TcpStream, seconds: u64) -> Result<()> {
    s.set_nonblocking(false)?;
    s.set_read_timeout(Some(Duration::from_secs(seconds)))?;
    s.set_write_timeout(Some(Duration::from_secs(3)))?;
    s.set_nodelay(true)?;
    Ok(())
}
pub(crate) struct Transport {
    ep: Endpoint,
    source: IpAddr,
    config: Arc<ClientConfig>,
    cert: Vec<u8>,
    conn: Option<ClientStream>,
}
impl Transport {
    pub fn new(p: &Public, source: IpAddr) -> Result<Self> {
        let ep = p.endpoint()?;
        ensure!(
            allowed(source)
                && (source.is_ipv4() == ep.addr.is_ipv4()
                    || (source.is_ipv6()
                        && p.directory
                            .nat
                            .as_ref()
                            .is_some_and(|n| n.observer_v6.is_some()))),
            "explicit HTTPS source family"
        );
        let mut roots = RootCertStore::empty();
        let cert = unb64(&p.tls)?;
        roots.add(CertificateDer::from(cert.clone()))?;
        let mut cfg = ClientConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_root_certificates(roots)
            .with_no_client_auth();
        cfg.resumption = rustls::client::Resumption::disabled();
        Ok(Self {
            ep,
            source,
            config: Arc::new(cfg),
            cert,
            conn: None,
        })
    }
    fn connect(&self) -> Result<ClientStream> {
        let sock = Socket::new(
            Domain::for_address(self.ep.addr),
            Type::STREAM,
            Some(Protocol::TCP),
        )?;
        sock.bind(&SocketAddr::new(self.source, 0).into())?;
        sock.connect_timeout(&self.ep.addr.into(), Duration::from_secs(3))?;
        let mut stream: TcpStream = sock.into();
        timeout(&stream, 4)?;
        self.secure(&mut stream)
            .map(|tls| StreamOwned::new(tls, stream))
    }
    fn secure(&self, stream: &mut TcpStream) -> Result<ClientConnection> {
        ensure!(stream.local_addr()?.ip() == self.source && stream.peer_addr()? == self.ep.addr);
        let mut tls = ClientConnection::new(
            self.config.clone(),
            ServerName::try_from(self.ep.name.clone())?,
        )?;
        tls.complete_io(stream)?;
        ensure!(
            tls.peer_certificates()
                .and_then(|c| c.first())
                .is_some_and(|c| c.as_ref() == self.cert),
            "certificate pin"
        );
        Ok(tls)
    }
    pub(crate) fn socket(&self) -> Result<&TcpStream> {
        Ok(&self.conn.as_ref().context("not connected")?.sock)
    }
    // The caller owns the deadline and can cancel the socket while TLS reads.
    // Observation ports are signed in the directory, never supplied by an HTTP response.
    pub(crate) fn sample(
        &mut self,
        mut s: TcpStream,
        body: &Value,
        until: Instant,
    ) -> Result<Value> {
        let left = until
            .checked_duration_since(Instant::now())
            .context("sample timeout")?;
        s.set_nonblocking(false)?;
        s.set_nodelay(true)?;
        s.set_read_timeout(Some(left))?;
        s.set_write_timeout(Some(left))?;
        self.ep.addr = s.peer_addr()?;
        let tls = self.secure(&mut s)?;
        self.conn = Some(StreamOwned::new(tls, s));
        let v = self.call("mapping", Some(body))?.accept()?;
        let mut io = self.conn.take().context("observation connection")?;
        // The observer is the active closer. Do not enter local TIME_WAIT
        // on the port that will be handed to the single media owner.
        ensure!(io.read(&mut [0u8])? == 0, "unexpected observation data");
        let mut buf = [0; 512];
        while io.sock.read(&mut buf)? != 0 {
            ensure!(Instant::now() < until, "delayed close");
        }
        Ok(v)
    }
    pub fn local(&self) -> Result<SocketAddr> {
        Ok(self
            .conn
            .as_ref()
            .context("not connected")?
            .sock
            .local_addr()?)
    }
    pub fn call(&mut self, path: &str, body: Option<&Value>) -> Result<Reply> {
        ensure!(
            path.bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"/-_".contains(&c))
                && !path.starts_with('/'),
            "relative route"
        );
        let data = match body {
            Some(b) => canon(b)?,
            None => Vec::new(),
        };
        ensure!(data.len() <= REQUEST_MAX, "oversize request");
        let method = if body.is_some() { "POST" } else { "GET" };
        let head = format!(
            "{method} {}{path} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            self.ep.prefix,
            self.ep.authority,
            data.len()
        );
        // An idle peer may have closed. Retry only the exact same signed bytes.
        let was_open = self.conn.is_some() && path != "mapping";
        for i in 0..=u8::from(was_open) {
            let mut io = if let Some(s) = self.conn.take() {
                s
            } else {
                self.connect()?
            };
            let result = (|| -> Result<Reply> {
                io.write_all(&[head.as_bytes(), &data].concat())?;
                io.flush()?;
                let raw = header(&mut io)?;
                let mut fields = [httparse::EMPTY_HEADER; 32];
                let mut reply = httparse::Response::new(&mut fields);
                ensure!(
                    reply.parse(&raw)?.is_complete() && reply.version == Some(1),
                    "HTTP status"
                );
                let status = reply.code.context("HTTP code")?;
                ensure!(
                    status == 204 || !(300..400).contains(&status),
                    "redirect denied"
                );
                let n = length(reply.headers)?;
                ensure!(
                    n <= RESPONSE_MAX && ((status == 204) == (n == 0)),
                    "invalid response size"
                );
                Ok(Reply {
                    status,
                    value: payload(&mut io, n)?,
                })
            })();
            match result {
                Ok(r) => {
                    self.conn = Some(io);
                    return Ok(r);
                }
                Err(e)
                    if was_open
                        && i == 0
                        && e.downcast_ref::<std::io::Error>().is_some_and(|e| {
                            matches!(
                                e.kind(),
                                ErrorKind::UnexpectedEof
                                    | ErrorKind::BrokenPipe
                                    | ErrorKind::ConnectionReset
                                    | ErrorKind::ConnectionAborted
                            )
                        }) =>
                {
                    continue;
                }
                Err(e) => return Err(e),
            }
        }
        bail!("connection closed")
    }
}

fn serve_one(
    io: &mut ServerStream,
    ep: &Endpoint,
    service: &Mutex<Instance>,
    addr: SocketAddr,
    stop: &AtomicBool,
    observer: Option<(SocketAddr, Instant)>,
) -> Result<()> {
    // One source connection per direct observation. Never consume forwarded
    // metadata, even from a client with a valid member signature.
    for _ in 0..128 {
        if stop.load(Ordering::Acquire) || conwutun_platform::interrupted() {
            break;
        }
        let raw = header(io)?;
        let mut h = [httparse::EMPTY_HEADER; 32];
        let mut req = httparse::Request::new(&mut h);
        ensure!(req.parse(&raw)?.is_complete() && req.version == Some(1));
        let mut hosts = req
            .headers
            .iter()
            .filter(|f| f.name.eq_ignore_ascii_case("host"));
        ensure!(
            hosts
                .next()
                .is_some_and(|h| h.value == ep.authority.as_bytes())
                && hosts.next().is_none(),
            "authority"
        );
        let Some(path) = req.path.and_then(|path| path.strip_prefix(&ep.prefix)) else {
            return response(io, Reply::err(404, "route"));
        };
        if (path == "capabilities") != (req.method == Some("GET")) {
            return response(io, Reply::err(400, "method"));
        }
        let n = length(req.headers)?;
        if n > REQUEST_MAX {
            return response(io, Reply::err(413, "limit"));
        }
        if !matches!((req.method, n), (Some("POST"), 1..) | (Some("GET"), 0)) {
            return response(io, Reply::err(400, "method"));
        }
        let Ok(data) = payload(io, n) else {
            return response(io, Reply::err(400, "json"));
        };
        let forwarded = req.headers.iter().any(|h| {
            matches!(
                h.name.to_ascii_lowercase().as_str(),
                "forwarded" | "x-forwarded-for" | "x-real-ip" | "cf-connecting-ip"
            )
        });
        if let Some((dest, accepted)) = observer {
            if path != "mapping" || forwarded {
                return response(io, Reply::err(403, "not_direct"));
            }
            let result = service
                .lock()
                .map_err(|_| anyhow::anyhow!("service closed"))?
                .mapping(data, addr, dest, accepted);
            return response(io, result);
        }
        if path == "mapping" {
            return response(io, Reply::err(404, "not_observer"));
        }
        let result = service
            .lock()
            .map_err(|_| anyhow::anyhow!("service closed"))?
            .handle(path, data, addr, forwarded);
        response(io, result)?;
    }
    Ok(())
}
pub struct Server {
    pub state: Arc<Mutex<Instance>>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<Result<()>>>,
}
impl Server {
    fn tls(cfg: &ServiceFile) -> Result<Arc<ServerConfig>> {
        let tls = Arc::new(
            ServerConfig::builder_with_provider(provider())
                .with_protocol_versions(&[&rustls::version::TLS13])?
                .with_no_client_auth()
                .with_single_cert(
                    vec![CertificateDer::from(unb64(&cfg.public.tls)?)],
                    PrivatePkcs8KeyDer::from(unb64(&cfg.tls_key)?).into(),
                )?,
        );
        Ok(tls)
    }
    /// Offline verification. No listener, observation or address lookup.
    pub fn check(cfg: &ServiceFile) -> Result<()> {
        Instance::new(cfg)?;
        Self::tls(cfg)?;
        Ok(())
    }
    pub fn launch(cfg: &ServiceFile) -> Result<Self> {
        let listener = TcpListener::bind(cfg.public.endpoint()?.addr)?;
        Self::on(cfg, listener)
    }
    pub fn on(cfg: &ServiceFile, listener: TcpListener) -> Result<Self> {
        let ep = cfg.public.validate(unix_ms()?)?;
        ensure!(ep.addr == listener.local_addr()?, "bind address");
        let tls = Self::tls(cfg)?;
        let state = Arc::new(Mutex::new(Instance::new(cfg)?));
        let stop = Arc::new(AtomicBool::new(false));
        let udp = crate::nat::udp::bind(
            cfg.public
                .directory
                .nat
                .as_ref()
                .and_then(|n| n.udp_observers),
        )?;
        let mut listeners = vec![(listener, None)];
        if let Some(nat) = &cfg.public.directory.nat {
            ensure!(cfg.direct, "no observations through proxies");
            for addr in nat.observers.into_iter().chain(nat.observer_v6) {
                listeners.push((TcpListener::bind(addr)?, Some(addr)));
            }
        }
        for (listener, _) in &listeners {
            listener.set_nonblocking(true)?;
        }
        let (done, service, ep) = (stop.clone(), state.clone(), Arc::new(ep));
        let handle = thread::spawn(move || {
            thread::scope(|scope| -> Result<()> {
                let mut tasks = Vec::<thread::ScopedJoinHandle<'_, ()>>::new();
                while !done.load(Ordering::Acquire) && !conwutun_platform::interrupted() {
                    tasks.retain(|h| !h.is_finished());
                    let mut busy = false;
                    // At most one bounded request per socket per turn. Invalid
                    // packets receive no reply, and cannot starve TLS accepts.
                    for socket in udp.iter().take(crate::nat::COUNT) {
                        let mut buf = [0u8; 1200];
                        if let Ok((n, peer)) = socket.recv_from(&mut buf) {
                            let replies = service
                                .lock()
                                .map_err(|_| anyhow::anyhow!("service state"))?
                                .udp(&buf[..n], peer, socket.local_addr()?);
                            if let Ok(replies) = replies {
                                busy = true;
                                for (index, reply) in replies {
                                    if let Some(sender) = udp.get(index) {
                                        let _ = sender.send_to(&reply, peer);
                                    }
                                }
                            }
                        }
                    }
                    for (listener, addr) in &listeners {
                        match listener.accept() {
                            Ok((s, remote)) => {
                                let observer = addr.map(|a| (a, Instant::now()));
                                busy = true;
                                if tasks.len() >= if listeners.len() == 1 { 16 } else { 32 } {
                                    continue;
                                }
                                let (config, endpoint, app, exit) =
                                    (tls.clone(), ep.clone(), service.clone(), done.clone());
                                timeout(&s, 2)?;
                                tasks.push(scope.spawn(move || {
                                    if let Ok(c) = ServerConnection::new(config) {
                                        let mut io = StreamOwned::new(c, s);
                                        let _ = serve_one(
                                            &mut io, &endpoint, &app, remote, &exit, observer,
                                        );
                                        io.conn.send_close_notify();
                                        let _ = io.flush();
                                    }
                                }));
                            }
                            Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                            Err(e) => return Err(e.into()),
                        }
                    }
                    if !busy {
                        thread::sleep(Duration::from_millis(2))
                    }
                }
                Ok(())
            })
        });
        Ok(Self {
            state,
            stop,
            handle: Some(handle),
        })
    }
    pub fn running(&self) -> bool {
        self.handle.as_ref().is_some_and(|t| !t.is_finished())
    }
    pub fn shutdown(&mut self) -> Result<()> {
        self.stop.store(true, Ordering::Release);
        if let Some(t) = self.handle.take() {
            t.join()
                .map_err(|_| anyhow::anyhow!("listener panicked"))??;
        }
        Ok(())
    }
}
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}
