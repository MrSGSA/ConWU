//! Process-owned Phantun carrier. The ConWU parent owns authorization and keys;
//! this child sees only already protected datagrams and public endpoint tuples.
mod datagram;
#[cfg(test)]
mod accept_tests;
mod parent;
mod punch;
mod round_counts;
mod platform;

use datagram::{Datagrams, IPV6_MIN_MTU, MAX_DATAGRAM_IPV4, MAX_DATAGRAM_IPV6};
use fake_tcp::{HandshakeObservation, Socket, Stack};
use punch::{Command, PeerKey};
use serde_json::json;
use std::{
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4},
    time::Duration,
};
use tokio::net::UdpSocket;

struct PeerTask {
    greetings: tokio::sync::mpsc::Sender<Vec<u8>>,
    accepted: Option<tokio::sync::oneshot::Sender<Socket>>,
}

const ABI: u32 = 1;
const IDLE: Duration = Duration::from_secs(180);

fn udp_endpoint() -> io::Result<UdpSocket> {
    let socket = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )?;
    socket.set_recv_buffer_size(1 << 20)?;
    socket.set_send_buffer_size(1 << 20)?;
    socket.set_nonblocking(true)?;
    socket.bind(&SocketAddr::from(([127, 0, 0, 1], 0)).into())?;
    UdpSocket::from_std(socket.into())
}

#[derive(Clone, Debug)]
pub struct Config {
    pub ct: bool,
    pub server: bool,
    pub source: SocketAddr,
    pub remote: SocketAddr,
    pub parent: u32,
    pub peer_ip: Option<Ipv4Addr>,
    pub peer_port: Option<u16>,
    pub protected_tcp_peer: Option<SocketAddrV4>,
    pub control_peer: std::sync::Arc<std::sync::RwLock<Option<SocketAddrV4>>>,
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn invalid_address(endpoint: SocketAddr) -> bool {
    endpoint.ip().is_multicast()
        || match endpoint {
            SocketAddr::V4(endpoint) => endpoint.ip().is_broadcast(),
            SocketAddr::V6(endpoint) => {
                endpoint.scope_id() != 0
                    || endpoint.ip().is_unicast_link_local()
                    || endpoint.ip().to_ipv4_mapped().is_some()
            }
        }
}

fn arguments() -> io::Result<Config> {
    let mut args = std::env::args().skip(1);
    let mut role = None;
    let mut ct = false;
    let mut peer_ip = None;
    let mut peer_port = None;
    let mut protected_tcp_peer = None;
    let (mut source, mut remote, mut owner) = (None, None, None);
    while let Some(flag) = args.next() {
        match flag.as_str() {
            "--carrier" if !ct && args.next().as_deref() == Some("conwutun") => ct = true,
            "--server" | "--client" => {
                if role.replace(flag == "--server").is_some() {
                    return Err(invalid("role specified twice"));
                }
            }
            "--protected-tcp-peer" => {
                if protected_tcp_peer.is_some() { return Err(invalid("duplicate protected TCP peer")); }
                protected_tcp_peer = Some(args.next().ok_or_else(||invalid("missing protected TCP peer"))?.parse::<SocketAddrV4>().map_err(|_|invalid("invalid protected TCP peer"))?);
            }
            "--peer-ip" => {
                if peer_ip.is_some() {
                    return Err(invalid("duplicate coordinated peer IP"));
                }
                peer_ip = Some(args.next().ok_or_else(|| invalid("missing coordinated peer IP"))?
                    .parse::<Ipv4Addr>().map_err(|_| invalid("invalid coordinated peer IP"))?);
            }
            "--peer-port" => {
                if peer_port.is_some() {
                    return Err(invalid("duplicate coordinated peer port"));
                }
                peer_port = Some(args.next().ok_or_else(|| invalid("missing coordinated peer port"))?
                    .parse::<u16>().map_err(|_| invalid("invalid coordinated peer port"))?);
            }
            "--source" => {
                if source.is_some() {
                    return Err(invalid("source specified twice"));
                }
                source = Some(
                    args.next()
                        .ok_or_else(|| invalid("missing source"))?
                        .parse::<SocketAddr>()
                        .map_err(|_| invalid("invalid source endpoint"))?,
                );
            }
            "--remote" => {
                if remote.is_some() {
                    return Err(invalid("remote specified twice"));
                }
                remote = Some(
                    args.next()
                        .ok_or_else(|| invalid("missing remote"))?
                        .parse::<SocketAddr>()
                        .map_err(|_| invalid("invalid remote endpoint"))?,
                );
            }
            "--parent" => {
                if owner.is_some() {
                    return Err(invalid("parent specified twice"));
                }
                owner = Some(
                    args.next()
                        .ok_or_else(|| invalid("missing parent"))?
                        .parse::<u32>()
                        .map_err(|_| invalid("invalid parent"))?,
                );
            }
            _ => return Err(invalid("unknown argument")),
        }
    }
    let result = Config {
        ct,
        server: role.ok_or_else(|| invalid("missing role"))?,
        source: source.ok_or_else(|| invalid("missing source"))?,
        remote: remote.ok_or_else(|| invalid("missing remote"))?,
        parent: owner.ok_or_else(|| invalid("missing parent"))?,
        peer_ip,
        peer_port,
        protected_tcp_peer,
        control_peer: std::sync::Arc::new(std::sync::RwLock::new(protected_tcp_peer)),
    };
    if result.parent == 0
        || result.parent == std::process::id()
        || result.source.port() < 1024
        || invalid_address(result.source)
        || result.remote.port() == 0
        || result.remote.ip().is_unspecified()
        || invalid_address(result.remote)
        || result.server && (!result.remote.is_ipv4() || !result.remote.ip().is_loopback())
        || !result.server
            && (result.source.ip().is_unspecified() || result.source.ip().is_loopback()
                || result.source.is_ipv4() != result.remote.is_ipv4())
    {
        return Err(invalid("invalid owned carrier endpoint"));
    }
    if result.peer_ip.is_some_and(|ip| {
        !result.server || !result.source.is_ipv4() || result.source.ip().is_unspecified()
            || ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() || ip.is_broadcast()
    }) {
        return Err(invalid("peer IP scope requires an IPv4 Phantun listener"));
    }
    if result.peer_port.is_some_and(|port| port == 0 || result.peer_ip.is_none()) {
        return Err(invalid("peer port scope requires --peer-ip"));
    }
    if result.protected_tcp_peer.is_some_and(|peer| !result.source.is_ipv4()
        || result.source.ip().is_unspecified() || peer.port()==0 || peer.ip().is_unspecified()
        || peer.ip().is_multicast() || peer.ip().is_broadcast()) {
        return Err(invalid("invalid protected TCP tuple"));
    }
    Ok(result)
}

fn event(value: serde_json::Value) {
    use std::io::Write;
    println!("CONWU_PHANTUN {}", value);
    let _ = io::stdout().flush();
}

fn info() -> serde_json::Value {
    json!({"component":"ConWU.Phantun", "abi":ABI, "wire":"phantun-0.8", "maxDatagram":MAX_DATAGRAM_IPV4,
        "platform":std::env::consts::OS, "fixedSourcePort":true, "boundedConnections":true, "parentWatchdog":true, "inputStop":true, "routeCloseEvents":true, "routeOpenEvents":true,"samePortPhantun":true,"tcpControlGuard":1,"assistedPunch":1,"punchOptions":1,"multiSourcePort":1,"openingTtl":1,
        "ipv6":true,"ipv6MaxDatagram":MAX_DATAGRAM_IPV6,"ipv6MinMtu":IPV6_MIN_MTU,"ipv6Framing":1})
}

struct PeerLifetime(SocketAddr);
impl Drop for PeerLifetime {
    fn drop(&mut self) {
        event(json!({"event":"peer-closed", "abi":ABI, "udp":self.0.to_string()}));
    }
}

async fn forward_server(
    socket: Socket,
    target: SocketAddr,
    mut hello: tokio::sync::mpsc::Receiver<Vec<u8>>,
) -> io::Result<()> {
    let udp = udp_endpoint()?;
    udp.connect(target).await?;
    let _lifetime = PeerLifetime(udp.local_addr()?);
    event(json!({"event":"peer-opened", "abi":ABI, "udp":udp.local_addr()?.to_string(), "peer":socket.remote_addr().to_string()}));
    let mut datagrams = Datagrams::new(socket.remote_addr());
    let mut from_udp = [0u8; 2048];
    let mut from_tcp = [0u8; 1500];
    let mut last_received = tokio::time::Instant::now();
    let mut timer = tokio::time::interval(Duration::from_secs(5));
    loop {
        tokio::select! {
            Some(greeting) = hello.recv() => {
                if datagrams.send(&socket, &greeting).await.is_none() { return Ok(()); }
            },
            _ = timer.tick() => {
                if last_received.elapsed() > Duration::from_secs(30) { return Ok(()); }
            },
            res = udp.recv(&mut from_udp) => {
                let size = res?;
                if datagrams.send(&socket, &from_udp[..size]).await.is_none() { return Ok(()); }
            },
            res = socket.recv(&mut from_tcp) => {
                let Some(size) = res else { return Ok(()); };
                if let Some(datagram) = datagrams.receive(&from_tcp[..size]) {
                    last_received = tokio::time::Instant::now();
                    udp.send(&datagram).await?;
                }
            },
            _ = tokio::time::sleep(IDLE) => return Ok(()),
        }
    }
}

fn reject_probe(peer: SocketAddr, id: Option<String>, reason: &str) {
    if let Some(id) = id {
        event(json!({"event":"probe-rejected","abi":ABI,"peer":peer,"id":id,"reason":reason}));
    }
}

async fn run(config: Config) -> io::Result<()> {
    // Validate parent before acquiring any packet capture or UDP endpoint.
    let parent_gone = parent::watch(config.parent)?;
    let (commands,input_stop) = input_commands()?;
    let device = platform::open(&config)?;
    let (ipv4, ipv6) = match config.source.ip() {
        IpAddr::V4(address) => (address, None),
        IpAddr::V6(address) => (Ipv4Addr::UNSPECIFIED, Some(address)),
    };
    let stack = Stack::with_datagrams(vec![device], ipv4, ipv6, config.ct);
    run_stack(config, stack, commands, parent_gone, input_stop).await
}

async fn run_stack(config: Config, mut stack: Stack, mut commands: tokio::sync::mpsc::Receiver<Command>,
    parent_gone: tokio::sync::oneshot::Receiver<()>, input_stop: tokio::sync::oneshot::Receiver<()>) -> io::Result<()> {
    let mut capture_failure = stack.failures();
    if config.server {
        let port = config.source.port();
        stack.listen(port);
        event(
            json!({"event":"ready", "abi":ABI, "ctDatagrams":config.ct, "role":"server", "pid":std::process::id(), "source":config.source.to_string(), "synConfirmation":config.source.is_ipv4(),"roundSummary":1,"punchOptions":1,"multiSourcePort":1,"openingTtl":1}),
        );
        let connector=stack.connector();
        let mut peers=std::collections::HashMap::<PeerKey, PeerTask>::new();
        let mut tasks=tokio::task::JoinSet::new();
        let mut counts = round_counts::RoundCounts::for_attempts(event);
        let mut rounds = punch::Rounds::default();
        let mut flush = tokio::time::interval(Duration::from_secs(2));
        tokio::select! {
            _ = parent_gone => Ok(()),
            _ = input_stop => Ok(()),
            _ = tokio::signal::ctrl_c() => Ok(()),
            reason = capture_failure.wait_for(Option::is_some) => Err(io::Error::other(reason.ok().and_then(|value|value.as_ref().cloned()).unwrap_or_else(||"Phantun capture stopped".into()))),
            res = async {
                loop {
                    tokio::select! {
                        Some(Ok(peer))=tasks.join_next(),if !tasks.is_empty()=>{
                            if peers.get(&peer).is_some_and(|task| task.greetings.is_closed()) {
                                peers.remove(&peer);
                            }
                        },
                        _=flush.tick()=>{
                            counts.flush(false);
                            rounds.expire();
                        },
                        command=commands.recv()=>{
                            let Some(command)=command else{return Ok(());};
                            if config.source.is_ipv6() { continue; }
                            match command {
                                Command::Protect(peer,id)=>{
                                    *config.control_peer.write().unwrap()=Some(peer);
                                    event(json!({"event":"protected","abi":ABI,"peer":peer.to_string(),"id":id}));
                                },
                                Command::Punch(punch::Punch { peer, greeting, mut probe, round, options }) => {
                                    let remote = SocketAddr::V4(peer);
                                    let local_port = options.local_port.unwrap_or(port);
                                    let key = (local_port, remote);
                                    let reused = peers.contains_key(&key);
                                    let blocked = Some(peer) == *config.control_peer.read().unwrap()
                                        || config.peer_ip.is_some_and(|ip| *peer.ip() != ip)
                                        || config.peer_port.is_some_and(|p| peer.port() != p)
                                        || (local_port != port && config.peer_port.is_none());
                                    let mut schedule = round.as_deref().filter(|_| !blocked).map(|id| {
                                        let row = rounds.get(id);
                                        row.configure(options);
                                        row
                                    });
                                    let cancelled = schedule.as_ref().is_some_and(|row| row.cancelled(key, reused));
                                    let limit = if options.is_controlled_batch() { 512 } else { 64 };
                                    let skipped = blocked || !reused && !cancelled
                                        && (peers.len() >= limit || options.max_syn_attempts == Some(0));
                                    let stats = round.as_deref().map(|id| counts.command(id, remote,
                                        reused && !blocked && !cancelled, skipped)).unwrap_or_default();
                                    if cancelled {
                                        stats.mark(round_counts::CANCELLED);
                                        reject_probe(remote, probe, "Phantun round already established");
                                        continue;
                                    }
                                    if skipped {
                                        if !blocked && options.max_syn_attempts == Some(0) {
                                            reject_probe(remote, probe, "Phantun SYN limit is zero");
                                        }
                                        continue;
                                    }
                                    if let Some(tx) = peers.get(&key) {
                                        let _ = tx.greetings.try_send(greeting);
                                        continue;
                                    }
                                    let schedule = schedule.take().map(punch::Round::schedule).unwrap_or_default();
                                    let (tx, rx) = tokio::sync::mpsc::channel(8);
                                    let _ = tx.try_send(greeting);
                                    let (accept, incoming) = tokio::sync::oneshot::channel();
                                    peers.insert(key, PeerTask { greetings: tx, accepted: Some(accept) });
                                    let active = connector.clone();
                                    let local = SocketAddr::new(config.source.ip(), local_port);
                                    let target = config.remote;
                                    tasks.spawn(async move {
                                        let mut observe = |observation| {
                                            let flag = match observation {
                                                HandshakeObservation::FirstSyn => {
                                                    schedule.submitted();
                                                    if let Some(id) = probe.take() {
                                                        let submitted = std::time::SystemTime::now()
                                                            .duration_since(std::time::UNIX_EPOCH)
                                                            .unwrap_or_default().as_micros() as u64;
                                                        event(json!({"event":"syn-sent","abi":ABI,"peer":remote,
                                                            "id":id,"submittedUs":submitted}));
                                                    }
                                                    round_counts::SYN
                                                }
                                                HandshakeObservation::Response => round_counts::RESPONSE,
                                                HandshakeObservation::Reset => round_counts::RESPONSE | round_counts::RESET,
                                                HandshakeObservation::ResetSent => round_counts::RESET_SENT,
                                                HandshakeObservation::Timeout => round_counts::TIMEOUT,
                                                HandshakeObservation::Cancelled => {
                                                    reject_probe(remote, probe.take(), "Phantun candidate cancelled");
                                                    round_counts::CANCELLED
                                                }
                                            };
                                            stats.mark(flag);
                                        };
                                        let opened = tokio::select! {
                                            biased;
                                            () = schedule.cancelled() => {
                                                observe(HandshakeObservation::Cancelled);
                                                None
                                            }
                                            Ok(accepted) = async {
                                                // Only a cancel-on-hit batch may finish ahead of its pacing ticket.
                                                if !options.is_controlled_batch() { schedule.ready().await; }
                                                incoming.await
                                            } => {
                                                stats.mark(round_counts::PASSIVE_HANDOFF);
                                                Some(accepted)
                                            }
                                            result = async {
                                                schedule.ready().await;
                                                let handshake = fake_tcp::HandshakeOptions::from(options);
                                                let deadline = tokio::time::Instant::now() + handshake.deadline()?;
                                                let opened = active.connect_candidate(remote, local_port, handshake, schedule.cancelled(), &mut observe).await;
                                                if opened.is_none() && active.has_passive_tuple(local, remote) {
                                                    // A SYN can reserve the tuple before accept() delivers the final ACK.
                                                    // Keep the greeting available without holding up the next SYN.
                                                    schedule.release_turn();
                                                    tokio::time::sleep_until(deadline).await;
                                                }
                                                opened
                                            } => result,
                                        };
                                        schedule.release_turn();
                                        if opened.is_some() {
                                            schedule.established(key);
                                        }
                                        drop(schedule);
                                        drop(stats);
                                        if let Some(socket) = opened
                                            && let Err(error) = forward_server(socket, target, rx).await
                                        {
                                            event(json!({"event":"peer-failed","abi":ABI,"reason":error.to_string()}));
                                        }
                                        key
                                    });
                                }
                            }
                        },
                        socket=stack.accept()=>{
                            let key = (port, socket.remote_addr());
                            // A queued active open may not have submitted its SYN yet.
                            // Hand the accepted socket to that task, including its greeting.
                            let socket = match peers.get_mut(&key).and_then(|task| task.accepted.take()) {
                                Some(accept) => match accept.send(socket) {
                                    Ok(()) => continue,
                                    Err(socket) => socket,
                                },
                                None => socket,
                            };
                            let (tx,rx)=tokio::sync::mpsc::channel(8);
                            peers.insert(key, PeerTask { greetings: tx, accepted: None });
                            let target=config.remote;
                            tasks.spawn(async move{if let Err(error)=forward_server(socket,target,rx).await{event(json!({"event":"peer-failed","abi":ABI,"reason":error.to_string()}));}key});
                        }
                    }
                }
                #[allow(unreachable_code)]
                Ok::<(),io::Error>(())
            } => res,
        }
    } else {
        let udp = udp_endpoint()?;
        event(
            json!({"event":"ready", "abi":ABI, "ctDatagrams":config.ct, "role":"client", "pid":std::process::id(), "source":config.source.to_string(), "udp":udp.local_addr()?.to_string()}),
        );
        let client = async {
            let mut datagrams = Datagrams::new(config.remote);
            let max_datagram = datagrams.limit();
            let mut from_udp = [0u8; 2048];
            let (size, application) = loop {
                let (size, application) = udp.recv_from(&mut from_udp).await?;
                if application.ip().is_loopback() && size > 0 && size <= max_datagram {
                    break (size, application);
                }
            };
            let socket = tokio::time::timeout(
                Duration::from_secs(8),
                stack.connect_from(config.remote, config.source.port()),
            )
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Phantun handshake deadline"))?
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    "Phantun handshake not completed",
                )
            })?;
            if datagrams.send(&socket, &from_udp[..size]).await.is_none() {
                return Err(io::Error::other("Phantun initial send failed"));
            }
            let mut from_tcp = [0u8; 1500];
            loop {
                tokio::select! {
                    res = udp.recv_from(&mut from_udp) => {
                        let (size, source) = res?;
                        if source != application { continue; }
                        if datagrams.send(&socket, &from_udp[..size]).await.is_none() { return Ok(()); }
                    },
                    res = socket.recv(&mut from_tcp) => {
                        let Some(size) = res else { return Ok(()); };
                        if let Some(datagram) = datagrams.receive(&from_tcp[..size]) {
                            udp.send_to(&datagram, application).await?;
                        }
                    },
                    _ = tokio::time::sleep(IDLE) => return Ok(()),
                }
            }
        };
        tokio::select! {
            _ = parent_gone => Ok(()),
            _ = input_stop => Ok(()),
            _ = tokio::signal::ctrl_c() => Ok(()),
            reason = capture_failure.wait_for(Option::is_some) => Err(io::Error::other(reason.ok().and_then(|value|value.as_ref().cloned()).unwrap_or_else(||"Phantun capture stopped".into()))),
            result = client => result,
            _ = async { while let Some(command)=commands.recv().await {
                if config.source.is_ipv4() && let Command::Protect(peer,id)=command {
                    *config.control_peer.write().unwrap()=Some(peer);
                    event(json!({"event":"protected","abi":ABI,"peer":peer.to_string(),"id":id}));
                }
            }} => Ok(()),
        }
    }
}

fn main() {
    if std::env::args().skip(1).collect::<Vec<_>>() == ["--conwu-info"] {
        println!("{}", info());
        return;
    }
    let result = arguments().and_then(|config| {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()?;
        runtime.block_on(run(config))
    });
    if let Err(error) = result {
        event(json!({"event":"failed", "abi":ABI, "reason":error.to_string()}));
        std::process::exit(1);
    }
    // Capture workers must not outlive their owning component process.
    std::process::exit(0);
}

fn input_commands()->io::Result<(tokio::sync::mpsc::Receiver<Command>,tokio::sync::oneshot::Receiver<()>)>{
    let(tx,rx)=tokio::sync::mpsc::channel(512);let(stop,stopped)=tokio::sync::oneshot::channel();
    std::thread::Builder::new().name("phantun-control".into()).spawn(move||{
        use std::io::{BufRead,Read};let stdin=std::io::stdin();let mut reader=stdin.lock();
        loop {
            let mut line=Vec::with_capacity(128);
            if !matches!(reader.by_ref().take(513).read_until(b'\n',&mut line),Ok(1..=512))||!line.ends_with(b"\n"){break;}
            let Some(command) = punch::parse(&line) else { break; };
            if tx.blocking_send(command).is_err(){break;}
        }let _=stop.send(());
    })?;Ok((rx,stopped))
}
