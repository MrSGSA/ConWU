use crate::{Carrier, Config, event, packet::*, udp_endpoint};
use fake_tcp::{
    datagram::{IPV6_MIN_MTU, Ipv6Datagrams},
    tun::TunDevice,
};
use serde_json::json;
use std::{
    borrow::Cow,
    collections::{HashMap, VecDeque},
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    io::AsyncReadExt,
    net::{TcpListener, TcpSocket, TcpStream, UdpSocket},
    sync::mpsc,
    task::JoinHandle,
};

const LIMIT: usize = 128;
const BATCH_LIMIT: usize = 512;
const MIMIC_RECONNECT_IDLE: Duration = Duration::from_secs(15);
type FlowKey = (u16, SocketAddr);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct MimicPunchOptions {
    max_syn_attempts: Option<u8>,
    suppress_timeout_rst: bool,
    cancel_pending_on_established: bool,
    pacing_interval_ms: u64,
    timeout_ms: Option<u64>,
    retry_interval_ms: Option<u64>,
    local_port: Option<u16>,
}

impl MimicPunchOptions {
    fn is_controlled_batch(self) -> bool {
        self.suppress_timeout_rst
            && self.cancel_pending_on_established
            && self.max_syn_attempts.is_some_and(|n| (1..=2).contains(&n))
    }

    fn valid(self) -> bool {
        self.local_port.is_none_or(|p| p >= 1024)
            && self.timeout_ms.is_none_or(|ms| (1..=10_000).contains(&ms))
            && self.retry_interval_ms.is_none_or(|ms| (1..=10_000).contains(&ms))
    }

    fn parse(fields: &mut serde_json::Map<String, serde_json::Value>) -> Option<Self> {
        let mut options = Self::default();
        if let Some(v) = fields.remove("max_syn_attempts") {
            options.max_syn_attempts = Some(u8::try_from(v.as_u64()?).ok()?);
        }
        if let Some(v) = fields.remove("suppress_timeout_rst") {
            options.suppress_timeout_rst = v.as_bool()?;
        }
        if let Some(v) = fields.remove("cancel_pending_on_established") {
            options.cancel_pending_on_established = v.as_bool()?;
        }
        if let Some(v) = fields.remove("pacing_interval_ms") {
            options.pacing_interval_ms = v.as_u64()?;
        }
        if let Some(v) = fields.remove("timeout_ms") {
            options.timeout_ms = Some(v.as_u64()?);
        }
        if let Some(v) = fields.remove("retry_interval_ms") {
            options.retry_interval_ms = Some(v.as_u64()?);
        }
        if let Some(v) = fields.remove("local_port") {
            options.local_port = Some(u16::try_from(v.as_u64()?).ok()?);
        }
        if !fields.is_empty() || !options.valid() {
            return None;
        }
        Some(options)
    }
}

struct QueuedPunch {
    peer: SocketAddr,
    hello: Vec<u8>,
    round: Option<String>,
    probe: Option<String>,
    options: MimicPunchOptions,
}

struct MimicRound {
    cancel_pending: bool,
    established: bool,
    winner: Option<FlowKey>,
    last_command: Instant,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    SynSent,
    SynReceived,
    Kernel,
    Established,
}
struct Flow {
    stats: crate::round_counts::Observations,
    round_id: Option<String>,
    max_syn_attempts: Option<u8>,
    retry_interval: Duration,
    deadline: Option<Duration>,
    generation:u64,
    local: SocketAddr,
    remote: SocketAddr,
    phase: Phase,
    seq: u32,
    ack: u32,
    isn: u32,
    peer_scale: u8,
    peer_window: u32,
    received_since_window: u32,
    timestamp: Option<(u32, u32)>,
    timestamp_at: Instant,
    last_received: Instant,
    last_payload_received: Instant,
    last_sent: Instant,
    created: Instant,
    retry_at: Instant,
    retries: u8,
    udp: Option<Arc<UdpSocket>>,
    application: Option<SocketAddr>,
    pending: Option<Vec<u8>>,
    ipv6_datagrams: Option<Box<Ipv6Datagrams>>,
    dial: Option<tokio::task::AbortHandle>,
    reader: Option<JoinHandle<()>>,
    writer: Option<tokio::net::tcp::OwnedWriteHalf>,
    pump: Option<JoinHandle<()>>,
    opened: bool,
    prediction: bool,
    probe_owner: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    struct Wire(Mutex<Vec<Vec<u8>>>);
    #[async_trait::async_trait]
    impl TunDevice for Wire {
        async fn recv(&self, _: &mut [u8]) -> io::Result<usize> {
            std::future::pending().await
        }
        async fn send(&self, data: &[u8]) -> io::Result<usize> {
            self.try_send(data)?;
            Ok(data.len())
        }
        fn try_send(&self, data: &[u8]) -> io::Result<()> {
            self.0.lock().unwrap().push(data.to_vec());
            Ok(())
        }
        fn name(&self) -> String {
            "isolated-memory-wire".into()
        }
    }
    impl Wire {
        fn packets(&self) -> Vec<Vec<u8>> {
            std::mem::take(&mut *self.0.lock().unwrap())
        }
    }
    struct ErrorOnce {
        code: i32,
        calls: std::sync::atomic::AtomicU32,
    }
    #[async_trait::async_trait]
    impl TunDevice for ErrorOnce {
        async fn recv(&self, _: &mut [u8]) -> io::Result<usize> {
            std::future::pending().await
        }
        async fn send(&self, data: &[u8]) -> io::Result<usize> {
            self.try_send(data)?;
            Ok(data.len())
        }
        fn try_send(&self, _: &[u8]) -> io::Result<()> {
            if self
                .calls
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                == 0
            {
                Err(io::Error::from_raw_os_error(self.code))
            } else {
                Ok(())
            }
        }
        fn name(&self) -> String {
            "isolated-error-wire".into()
        }
    }
    #[tokio::test]
    async fn failed_active_tcpraw_probe_does_not_retire_the_listener_or_healthy_flow() {
        let (mut engine,_)=fixture(true,"127.0.0.1:12345".parse().unwrap());
        engine.config.carrier=Carrier::TcpRaw;
        let failed="198.18.0.2:42200".parse().unwrap();
        let live="198.18.0.3:42201".parse().unwrap();
        let failed_key = engine.flow_key(failed);
        let live_key = engine.flow_key(live);
        engine.flows.insert(failed_key,Flow::new(engine.config.source,failed,Phase::Kernel));
        engine.flows.insert(live_key,Flow::new(engine.config.source,live,Phase::Established));
        engine.message(Message::ConnectFailed(failed_key,engine.flows[&failed_key].generation,"probe timeout".into())).await.unwrap();
        assert!(!engine.flows.contains_key(&failed_key));
        assert!(engine.flows[&live_key].phase==Phase::Established);
    }

    #[tokio::test]
    async fn tcpraw_observation_uses_the_configured_local_port() {
        let (mut engine, _) = fixture(true, "127.0.0.1:12345".parse().unwrap());
        engine.config.carrier = Carrier::TcpRaw;
        let peer = "198.18.0.2:42200".parse().unwrap();
        let local = engine.config.source;
        let other_port = SocketAddr::new(local.ip(), local.port() + 1);
        let wrong = build(peer, other_port, 40, 0, SYN, 65535, &[], &[]);
        engine.incoming(parse(&wrong).unwrap()).await.unwrap();
        assert!(engine.observations.is_empty());

        let matching = build(peer, local, 41, 0, SYN, 65535, &[], &[]);
        engine.incoming(parse(&matching).unwrap()).await.unwrap();
        assert_eq!(engine.observations[&(local.port(), peer)].syn, Some(41));
        assert!(!engine.observations.contains_key(&(other_port.port(), peer)));
    }

    async fn tcp_pair() -> (TcpStream,TcpStream) {
        let listener=TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (a,b)=tokio::join!(TcpStream::connect(listener.local_addr().unwrap()),listener.accept());
        (a.unwrap(),b.unwrap().0)
    }
    #[tokio::test]
    async fn scoped_tcpraw_listener_closes_foreign_streams_before_the_bridge() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local = listener.local_addr().unwrap();
        let (tx, mut messages) = mpsc::channel(1);
        let task = tokio::spawn(accept(listener, Some(Ipv4Addr::new(192, 0, 2, 1)), tx));
        let mut stream = TcpStream::connect(local).await.unwrap();
        let mut byte = [0];
        let size = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut byte)).await.unwrap().unwrap();
        assert_eq!(size, 0);
        assert!(matches!(messages.try_recv(), Err(mpsc::error::TryRecvError::Empty)));
        task.abort();
        let _ = task.await;
    }
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn assisted_listener_and_active_handshake_share_the_observed_source_port() {
        let reflector = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let helper = tcp_socket("127.0.0.1:0".parse().unwrap(), true).unwrap();
        let local = helper.local_addr().unwrap();
        let helper = helper.connect(reflector.local_addr().unwrap()).await.unwrap();
        let _reflection = reflector.accept().await.unwrap();
        let listener = tcp_socket(local, true).unwrap();
        let _listener = listener.listen(8).unwrap();
        let peer = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let active = tcp_socket(local, true).unwrap();
        let active = tokio::time::timeout(Duration::from_secs(1), active.connect(peer.local_addr().unwrap())).await.unwrap().unwrap();
        let _accepted = peer.accept().await.unwrap();
        assert_eq!(active.local_addr().unwrap(), helper.local_addr().unwrap());
        let result = tcp_socket(local, false).and_then(|unrelated| unrelated.listen(8));
        assert_eq!(result.err().expect("ordinary listener stole the assisted port").kind(), io::ErrorKind::AddrInUse);
    }
    #[tokio::test]
    async fn ipv6_tcpraw_socket_uses_hop_limit_after_handshake() {
        let listener = tcp_socket("[::1]:0".parse().unwrap(), false).unwrap().listen(8).unwrap();
        let client = tcp_socket("[::1]:0".parse().unwrap(), false).unwrap();
        assert!(socket2::SockRef::from(&client).only_v6().unwrap());
        let stream = client.connect(listener.local_addr().unwrap()).await.unwrap();
        let (accepted, _) = listener.accept().await.unwrap();
        for stream in [&stream, &accepted] {
            prepare_system(stream).unwrap();
            assert_eq!(socket2::SockRef::from(stream).unicast_hops_v6().unwrap(), 1);
        }
    }
    #[tokio::test]
    async fn duplicate_kernel_completion_keeps_the_existing_writer_alive() {
        use tokio::io::AsyncWriteExt;
        let (mut engine,_)=fixture(true,"127.0.0.1:12345".parse().unwrap());
        engine.config.carrier=Carrier::TcpRaw;
        let peer="198.18.0.2:42200".parse().unwrap();
        let (duplicate,_unused)=tcp_pair().await;
        let local = duplicate.local_addr().unwrap();
        let key = (local.port(), peer);
        let (stream,mut application)=tcp_pair().await;
        let (_read,write)=stream.into_split();
        let mut flow=Flow::new(local,peer,Phase::Established);
        let generation=flow.generation;flow.writer=Some(write);engine.flows.insert(key,flow);
        engine.message(Message::Connected(peer,None,duplicate)).await.unwrap();
        let flow=engine.flows.get_mut(&key).expect("duplicate completion removed the live peer");
        assert_eq!(flow.generation,generation);
        flow.writer.as_mut().unwrap().write_all(b"retained").await.unwrap();
        let mut bytes=[0;8];
        tokio::time::timeout(Duration::from_secs(1),application.read_exact(&mut bytes)).await.unwrap().unwrap();
        assert_eq!(&bytes,b"retained");
    }
    #[tokio::test]
    async fn late_kernel_callbacks_cannot_retire_a_reused_tuple() {
        let (mut engine,_)=fixture(true,"127.0.0.1:12345".parse().unwrap());
        engine.config.carrier=Carrier::TcpRaw;
        let peer="198.18.0.2:42200".parse().unwrap();
        let (late,_unused)=tcp_pair().await;
        let local = late.local_addr().unwrap();
        let key = (local.port(), peer);
        let old=Flow::new(local,peer,Phase::Kernel).generation;
        let mut replacement=Flow::new(local,peer,Phase::Kernel);
        replacement.generation=old.wrapping_add(1);let current=replacement.generation;
        engine.flows.insert(key,replacement);
        engine.message(Message::Closed(key,old)).await.unwrap();
        engine.message(Message::ConnectFailed(key,old,"old connect timed out".into())).await.unwrap();
        engine.message(Message::Connected(peer,Some(old),late)).await.unwrap();
        let flow=&engine.flows[&key];
        assert_eq!(flow.generation,current);assert!(flow.writer.is_none());
    }

    #[tokio::test]
    async fn tcpraw_collision_retains_the_winning_temporary_socket() -> io::Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let peer = listener.local_addr()?;
        let reserve = std::net::TcpListener::bind("127.0.0.1:0")?;
        let local = reserve.local_addr()?;
        drop(reserve);
        let (mut engine, _) = fixture(true, "127.0.0.1:12345".parse().unwrap());
        engine.config.carrier = Carrier::TcpRaw;
        engine.config.source = SocketAddr::from((Ipv4Addr::LOCALHOST, 11111));
        engine.config.peer_ip = Some(Ipv4Addr::LOCALHOST);
        engine.config.peer_port = Some(peer.port());
        let round = "a".repeat(32);
        engine.start_controlled_punch(QueuedPunch {
            peer, round: Some(round.clone()), hello: Vec::new(), probe: None,
            options: MimicPunchOptions { max_syn_attempts: Some(1), suppress_timeout_rst: true,
                cancel_pending_on_established: true, pacing_interval_ms: 20,
                timeout_ms: Some(1400), local_port: Some(local.port()), ..Default::default() },
        })?;
        let key = (local.port(), peer);
        assert!(engine.flows.contains_key(&key));
        let (_remote, from) = tokio::time::timeout(Duration::from_secs(2), listener.accept()).await??;
        assert_eq!(from, local);
        let mut other = Flow::new(engine.config.source, peer, Phase::Kernel);
        other.track_round(&round, engine.round_counts.command(&round, peer, false, false));
        let pending = tokio::spawn(std::future::pending::<()>());
        other.dial = Some(pending.abort_handle());
        let losing_key = (engine.config.source.port(), peer);
        engine.flows.insert(losing_key, other);
        engine.observations.insert(key, Observation { seq: Some(100), ack: 200, ..Default::default() });
        let connected = tokio::time::timeout(Duration::from_secs(2), engine.rx.recv()).await?.unwrap();
        engine.message(connected).await?;
        assert_eq!(engine.flows[&key].phase, Phase::Established);
        assert!(engine.flows[&key].writer.is_some());
        assert!(!engine.flows.contains_key(&losing_key));
        assert!(pending.await.unwrap_err().is_cancelled());
        Ok(())
    }
    #[tokio::test]
    async fn packet_send_rejection_does_not_retire_the_shared_carrier() {
        let access_denied = if cfg!(windows) { 5 } else { 1 };
        for code in [access_denied, 90, 105, 10040, 10055] {
            let (mut engine, _) = fixture(true, "127.0.0.1:12345".parse().unwrap());
            engine.device = Arc::new(ErrorOnce {
                code,
                calls: std::sync::atomic::AtomicU32::new(0),
            });
            let mut flow = Flow::new(
                engine.config.source,
                "198.18.0.2:41421".parse().unwrap(),
                Phase::Established,
            );
            engine.output(&mut flow, &[3; 1280]).unwrap();
            assert_eq!(engine.dropped, 1);
            engine.output(&mut flow, &[4; 128]).unwrap();
            assert_eq!(engine.dropped, 1);
            assert!(flow.phase == Phase::Established);
        }
    }

    #[tokio::test]
    async fn ipv6_raw_carriers_reassemble_full_datagrams_at_the_minimum_mtu() {
        let local = "[2001:db8::1]:41421".parse().unwrap();
        let remote = "[2001:db8::2]:41420".parse().unwrap();
        let datagram: Vec<_> = (0..1344).map(|index| index as u8).collect();
        for carrier in [Carrier::Mimic, Carrier::TcpRaw] {
            let (mut sender, wire) = fixture(false, remote);
            sender.config.source = local;
            sender.config.carrier = carrier;
            let mut flow = Flow::new(local, remote, Phase::Established);
            flow.timestamp = Some((17, 42));
            sender.output(&mut flow, &datagram).unwrap();

            let packets = wire.packets();
            assert_eq!(packets.len(), 2);
            assert_eq!(packets[0].len(), IPV6_MIN_MTU);
            assert!(packets[1].len() <= IPV6_MIN_MTU);
            let first = parse(&packets[0]).unwrap();
            let last = parse(&packets[1]).unwrap();
            assert_eq!(first.timestamp.is_some(), carrier == Carrier::TcpRaw);
            assert_eq!(last.seq, first.seq.wrapping_add(first.payload.len() as u32));

            let application = udp_endpoint().unwrap();
            let udp = udp_endpoint().unwrap();
            udp.connect(application.local_addr().unwrap()).await.unwrap();
            let (mut receiver, _) = fixture(true, application.local_addr().unwrap());
            receiver.config.source = remote;
            receiver.config.carrier = carrier;
            let mut flow = Flow::new(remote, local, Phase::Established);
            flow.udp = Some(Arc::new(udp));
            let key = receiver.flow_key(local);
            receiver.flows.insert(key, flow);
            receiver.incoming(last).await.unwrap();
            assert_eq!(
                application.try_recv(&mut [0; 2048]).unwrap_err().kind(),
                io::ErrorKind::WouldBlock,
            );
            receiver.incoming(first).await.unwrap();
            assert_eq!(receive(&application).await, datagram);
        }
    }

    fn fixture(server: bool, target: SocketAddr) -> (Engine, Arc<Wire>) {
        let config = Config {
            server,
            source: if server {
                "198.18.0.1:41420"
            } else {
                "198.18.0.2:41421"
            }
            .parse()
            .unwrap(),
            remote: if server {
                target
            } else {
                "198.18.0.1:41420".parse().unwrap()
            },
            parent: 1,
            carrier: Carrier::Mimic,
            protected_tcp_peer: None,
            control_peer: Arc::new(std::sync::RwLock::new(None)),
            peer_reflexive: false,
            peer_ip: None,
            peer_port: None,
        };
        let (tx, rx) = mpsc::channel(512);
        let wire = Arc::new(Wire(Mutex::new(vec![])));
        let engine = Engine {
            config,
            device: wire.clone(),
            flows: HashMap::new(),
            observations: HashMap::new(),
            tx,
            rx,
            udp: None,
            application: None,
            tasks: vec![],
            admission_at: Instant::now(),
            admissions: 0,
            handshake_stages: HashMap::new(),
            round_counts: crate::round_counts::RoundCounts::new(event),
            rounds: HashMap::new(),
            pending_punches: VecDeque::new(),
            last_paced_syn: None,
            recent_isns: HashMap::new(),
            dropped: 0,
            send_warning_at: None,
        };
        (engine, wire)
    }
    async fn receive(socket: &UdpSocket) -> Vec<u8> {
        let mut bytes = [0; 2048];
        let size = tokio::time::timeout(Duration::from_secs(1), socket.recv(&mut bytes))
            .await
            .unwrap()
            .unwrap();
        bytes[..size].to_vec()
    }
    #[tokio::test]
    async fn mimic_scoped_listener_accepts_the_hosts_first_syn_on_a_new_port() {
        let target = udp_endpoint().unwrap();
        let (mut guest, wire) = fixture(true, target.local_addr().unwrap());
        let expected: SocketAddr = "198.18.0.2:41421".parse().unwrap();
        let actual = SocketAddr::new(expected.ip(), expected.port() + 1);
        let unrelated = "198.18.0.3:41422".parse().unwrap();
        guest.config.peer_ip = Some("198.18.0.2".parse().unwrap());
        let local = guest.config.source;
        let actual_key = guest.flow_key(actual);
        let expected_key = guest.flow_key(expected);

        let wrong_syn = build(unrelated, local, 41, 0, SYN, 65535, &[], &[]);
        guest.incoming(parse(&wrong_syn).unwrap()).await.unwrap();
        guest.punch(unrelated, Vec::new(), None).unwrap();
        assert!(guest.flows.is_empty());
        assert!(wire.packets().is_empty());

        guest.punch(expected, Vec::new(), None).unwrap();
        let registered_probe = wire.packets();
        assert_eq!(registered_probe.len(), 1);
        assert_eq!(parse(&registered_probe[0]).unwrap().local, expected);
        let first_syn = build(actual, local, 41, 0, SYN, 65535, &[], &[]);
        guest.incoming(parse(&first_syn).unwrap()).await.unwrap();
        let responses = wire.packets();
        // A TCP-aware gateway only accepts the reply after this outbound SYN.
        let [active_open, response] = responses.as_slice() else { panic!("missing active open on the observed tuple") };
        let active_open = parse(active_open).unwrap();
        let syn_ack = parse(response).unwrap();
        assert_eq!((active_open.flags, active_open.local, active_open.seq), (SYN, actual, syn_ack.seq));
        assert_eq!(syn_ack.flags & (SYN | ACK), SYN | ACK);
        assert_eq!(syn_ack.ack, 42);
        let refused = build(actual, local, 0, syn_ack.seq.wrapping_add(1), RST | ACK, 0, &[], &[]);
        guest.incoming(parse(&refused).unwrap()).await.unwrap();
        // The offer can arrive after the ordinary listener's ten-second cutoff.
        guest.flows.get_mut(&actual_key).unwrap().created -= Duration::from_secs(12);
        guest.tick().unwrap();
        assert_eq!(guest.flows[&actual_key].phase, Phase::SynReceived);
        let ack = build(actual, local, 42, syn_ack.seq.wrapping_add(1), ACK, 65535, &[], &[]);
        guest.incoming(parse(&ack).unwrap()).await.unwrap();
        assert!(guest.flows[&actual_key].phase == Phase::Established);
        assert!(guest.flows[&actual_key].udp.is_some());
        let payload = mimic_encode(&[31; 64]);
        let data = build(actual, local, 42, syn_ack.seq.wrapping_add(1), ACK | PSH, 65535, &[], &payload);
        guest.incoming(parse(&data).unwrap()).await.unwrap();
        assert_eq!(receive(&target).await, vec![31; 64]);
        assert!(guest.flows[&expected_key].phase == Phase::SynSent);
    }

    #[tokio::test]
    async fn retiring_mimic_round_stops_its_retries_and_preserves_other_sessions() {
        let target = udp_endpoint().unwrap();
        let (mut host, wire) = fixture(true, target.local_addr().unwrap());
        let stale = "198.18.0.2:45431".parse().unwrap();
        let healthy = "198.18.0.2:45432".parse().unwrap();
        let stale_key = host.flow_key(stale);
        let healthy_key = host.flow_key(healthy);
        host.message(Message::PairProbe(stale, "old".into(), "receipt-1".into())).await.unwrap();
        host.punch(healthy, vec![], Some("other".into())).unwrap();
        wire.packets();
        host.message(Message::DiscardPairProbe(stale, "other".into(), "1".into())).await.unwrap();
        assert!(host.flows.contains_key(&stale_key));
        host.flows.get_mut(&stale_key).unwrap().phase = Phase::Established;
        host.message(Message::DiscardPairProbe(stale, "old".into(), "2".into())).await.unwrap();
        assert!(!host.flows.contains_key(&stale_key));
        assert!(!host.handshake_stages.contains_key(&stale_key));
        host.flows.get_mut(&healthy_key).unwrap().retry_at -= Duration::from_secs(3);
        host.tick().unwrap();
        let packets = wire.packets();
        assert_eq!(packets.len(), 1);
        // Parsing the outgoing packet reports its destination as local.
        assert_eq!(parse(&packets[0]).unwrap().local, healthy);
        let live = host.flows.get_mut(&healthy_key).unwrap();
        live.phase = Phase::Established;
        live.last_payload_received = live.created + Duration::from_millis(1);
        host.message(Message::DiscardPairProbe(healthy, "other".into(), "3".into())).await.unwrap();
        assert!(host.flows.contains_key(&healthy_key));
    }

    #[tokio::test]
    async fn reused_mimic_flow_keeps_observations_in_its_original_round() {
        let (mut host, wire) = fixture(true, "127.0.0.1:12345".parse().unwrap());
        let emitted = Arc::new(Mutex::new(Vec::new()));
        let summaries = emitted.clone();
        host.round_counts = crate::round_counts::RoundCounts::new(move |summary| {
            summaries.lock().unwrap().push(summary);
        });
        let peer = "198.18.0.2:45431".parse().unwrap();
        let initial = "1".repeat(32);
        let later = "2".repeat(32);
        host.message(Message::RoundPunch(peer, initial.clone(), None)).await.unwrap();
        host.message(Message::RoundPunch(peer, later.clone(), None)).await.unwrap();
        let key = (host.config.source.port(), peer);
        assert_eq!(host.flows[&key].round_id.as_deref(), Some(initial.as_str()));
        assert_eq!(wire.packets().len(), 1);

        host.round_counts.flush(true);
        let rows = emitted.lock().unwrap();
        assert_eq!(rows.len(), 2);
        let initial_summary = rows.iter().find(|row| row["round"] == initial).unwrap();
        let later_summary = rows.iter().find(|row| row["round"] == later).unwrap();
        assert_eq!(initial_summary["firstSyn"], 1);
        assert_eq!(later_summary["firstSyn"], 0);
        assert_eq!(later_summary["reused"], 1);
    }

    #[tokio::test]
    async fn confirmed_mimic_probe_keeps_only_its_pending_tuple_alive() {
        let target = udp_endpoint().unwrap();
        let (mut host, wire) = fixture(true, target.local_addr().unwrap());
        let peer = "198.18.0.2:49401".parse().unwrap();
        let ordinary = "198.18.0.2:49402".parse().unwrap();
        host.punch(peer, vec![], None).unwrap();
        host.punch(ordinary, vec![], None).unwrap();
        let key = host.flow_key(peer);
        let isn = host.flows[&key].isn;
        wire.packets();
        host.punch(peer, vec![], Some("test".into())).unwrap();
        let retry = wire.packets();
        assert_eq!(retry.len(), 1);
        assert_eq!(parse(&retry[0]).unwrap().seq, isn);
        let reset = build(peer, host.config.source, 0, isn.wrapping_add(1), RST | ACK, 0, &[], &[]);
        host.incoming(parse(&reset).unwrap()).await.unwrap();
        for flow in host.flows.values_mut() {
            flow.created -= Duration::from_secs(30);
            flow.retry_at -= Duration::from_secs(3);
            flow.retries = 9;
        }
        host.tick().unwrap();
        assert_eq!(host.flows[&key].phase, Phase::SynSent);
        assert!(!host.flows.contains_key(&host.flow_key(ordinary)));
    }

    #[tokio::test]
    async fn mimic_handshake_loss_reordering_bidirectional() {
        let target = udp_endpoint().unwrap();
        let application = Arc::new(udp_endpoint().unwrap());
        let bridge = Arc::new(udp_endpoint().unwrap());
        let (mut host, hostwire) = fixture(true, target.local_addr().unwrap());
        let (mut guest, guestwire) = fixture(false, target.local_addr().unwrap());
        guest.udp = Some(bridge);
        guest
            .message(Message::Client(
                application.local_addr().unwrap(),
                vec![42; 37],
            ))
            .await
            .unwrap();
        let syn = guestwire.packets().pop().unwrap();
        host.incoming(parse(&syn).unwrap()).await.unwrap();
        let synack = hostwire.packets().pop().unwrap();
        host.incoming(parse(&syn).unwrap()).await.unwrap();
        assert_eq!(
            hostwire.packets().pop().unwrap(),
            synack,
            "duplicate SYN must reuse sequence state"
        );
        guest.incoming(parse(&synack).unwrap()).await.unwrap();
        let packets = guestwire.packets();
        assert_eq!(packets.len(), 2);
        for packet in packets {
            host.incoming(parse(&packet).unwrap()).await.unwrap();
        }
        assert_eq!(receive(&target).await, vec![42; 37]);
        let remote = guest.config.source;
        for data in [vec![10; 100], vec![11; 100], vec![12; 100]] {
            guest
                .message(Message::Client(application.local_addr().unwrap(), data))
                .await
                .unwrap();
        }
        let packets = guestwire.packets();
        assert_eq!(packets.len(), 3);
        // Drop one complete packet and deliver the next two in reverse order.
        host.incoming(parse(&packets[2]).unwrap()).await.unwrap();
        host.incoming(parse(&packets[1]).unwrap()).await.unwrap();
        assert_eq!(receive(&target).await, vec![12; 100]);
        assert_eq!(receive(&target).await, vec![11; 100]);
        let key = host.flow_key(remote);
        host.message(Message::Output(key, host.flows[&key].generation, vec![33; 79]))
            .await
            .unwrap();
        let reply = hostwire.packets().pop().unwrap();
        guest.incoming(parse(&reply).unwrap()).await.unwrap();
        assert_eq!(receive(&application).await, vec![33; 79]);
        guest.tick().unwrap();
        assert!(
            guestwire.packets().is_empty(),
            "lost data is never retransmitted by the carrier"
        );
    }
    #[tokio::test]
    async fn mimic_simultaneous_open_preserves_both_sequence_spaces() {
        let target = udp_endpoint().unwrap();
        let application = Arc::new(udp_endpoint().unwrap());
        let (mut host, hostwire) = fixture(true, target.local_addr().unwrap());
        let (mut guest, guestwire) = fixture(false, target.local_addr().unwrap());
        guest.udp = Some(Arc::new(udp_endpoint().unwrap()));
        host.message(Message::Punch(guest.config.source, vec![])).await.unwrap();
        let host_syn = hostwire.packets().pop().unwrap();
        guest.message(Message::Client(application.local_addr().unwrap(), vec![57; 91])).await.unwrap();
        let guest_syn = guestwire.packets().pop().unwrap();
        host.incoming(parse(&guest_syn).unwrap()).await.unwrap();
        guest.incoming(parse(&host_syn).unwrap()).await.unwrap();
        let host_synack = hostwire.packets().pop().unwrap();
        let guest_synack = guestwire.packets().pop().unwrap();
        assert_eq!(parse(&host_syn).unwrap().seq, parse(&host_synack).unwrap().seq);
        assert_eq!(parse(&guest_syn).unwrap().seq, parse(&guest_synack).unwrap().seq);
        host.incoming(parse(&guest_synack).unwrap()).await.unwrap();
        guest.incoming(parse(&host_synack).unwrap()).await.unwrap();
        for packet in guestwire.packets() { host.incoming(parse(&packet).unwrap()).await.unwrap(); }
        for packet in hostwire.packets() { guest.incoming(parse(&packet).unwrap()).await.unwrap(); }
        assert_eq!(receive(&target).await, vec![57; 91]);
        let peer = guest.config.source;
        let key = host.flow_key(peer);
        host.message(Message::Output(key, host.flows[&key].generation, vec![71; 83])).await.unwrap();
        guest.incoming(parse(&hostwire.packets().pop().unwrap()).unwrap()).await.unwrap();
        assert_eq!(receive(&application).await, vec![71; 83]);
    }
    #[tokio::test]
    async fn punch_does_not_replace_established_or_protected_flows() {
        let target = udp_endpoint().unwrap();
        let (mut host, wire) = fixture(true, target.local_addr().unwrap());
        let observer: SocketAddrV4 = "198.18.0.2:41421".parse().unwrap();
        let peer = SocketAddr::V4(observer);
        *host.config.control_peer.write().unwrap() = Some(observer);
        host.message(Message::Punch(peer, vec![])).await.unwrap();
        assert!(host.flows.is_empty() && wire.packets().is_empty());
        *host.config.control_peer.write().unwrap() = None;
        let key = host.flow_key(peer);
        host.flows.insert(key, Flow::new(host.config.source, peer, Phase::Established));
        host.message(Message::Punch(peer, vec![])).await.unwrap();
        assert!(host.flows[&key].phase == Phase::Established);
        assert!(wire.packets().is_empty());
    }
    #[tokio::test]
    async fn mimic_rebuilds_a_stale_tuple_after_peer_restart() {
        let target = udp_endpoint().unwrap();
        let target_addr = target.local_addr().unwrap();
        for simultaneous in [false, true] {
            let (mut host, host_wire) = fixture(true, target_addr);
            let (mut guest, guest_wire) = fixture(true, target_addr);
            guest.config.source = "198.18.0.2:41421".parse().unwrap();
            let peer = guest.config.source;
            let key = host.flow_key(peer);
            let mut stale = Flow::new(host.config.source, peer, Phase::Established);
            stale.last_payload_received = Instant::now() - MIMIC_RECONNECT_IDLE;
            let old_generation = stale.generation;
            host.flows.insert(key, stale);

            if simultaneous {
                host.message(Message::Punch(peer, Vec::new())).await.unwrap();
                assert_eq!(host.flows[&key].phase, Phase::SynSent);
            }
            let greeting = vec![57; 91];
            guest.message(Message::Punch(host.config.source, greeting.clone())).await.unwrap();
            for _ in 0..4 {
                for packet in guest_wire.packets() {
                    host.incoming(parse(&packet).unwrap()).await.unwrap();
                }
                for packet in host_wire.packets() {
                    guest.incoming(parse(&packet).unwrap()).await.unwrap();
                }
            }
            assert_ne!(host.flows[&key].generation, old_generation);
            assert_eq!(host.flows[&key].phase, Phase::Established);
            assert_eq!(receive(&target).await, greeting);
            host.message(Message::Output(key, old_generation, vec![77; 91])).await.unwrap();
            assert!(host_wire.packets().is_empty());
        }
    }
    #[tokio::test]
    async fn assisted_two_listeners_send_greetings_only_after_handshake() {
        let target_a=udp_endpoint().unwrap();
        let target_b=udp_endpoint().unwrap();
        let (mut a,wire_a)=fixture(true,target_a.local_addr().unwrap());
        let (mut b,wire_b)=fixture(true,target_b.local_addr().unwrap());
        b.config.source="198.18.0.2:41421".parse().unwrap();
        a.message(Message::Punch(b.config.source,vec![31;84])).await.unwrap();
        b.message(Message::Punch(a.config.source,vec![47;84])).await.unwrap();
        let syn_a=wire_a.packets().pop().unwrap();
        let syn_b=wire_b.packets().pop().unwrap();
        assert!(parse(&syn_a).unwrap().payload.is_empty()&&parse(&syn_b).unwrap().payload.is_empty());
        a.incoming(parse(&syn_b).unwrap()).await.unwrap();
        b.incoming(parse(&syn_a).unwrap()).await.unwrap();
        for _ in 0..4 {
            for packet in wire_a.packets(){b.incoming(parse(&packet).unwrap()).await.unwrap();}
            for packet in wire_b.packets(){a.incoming(parse(&packet).unwrap()).await.unwrap();}
        }
        assert_eq!(receive(&target_a).await,vec![47;84]);
        assert_eq!(receive(&target_b).await,vec![31;84]);
        let key = a.flow_key(b.config.source);
        let before=a.flows[&key].isn;
        a.message(Message::Punch(b.config.source,vec![59;84])).await.unwrap();
        assert_eq!(a.flows[&key].isn,before);
        for packet in wire_a.packets(){b.incoming(parse(&packet).unwrap()).await.unwrap();}
        assert_eq!(receive(&target_b).await,vec![59;84]);
    }
    #[tokio::test]
    async fn reflexive_port_learning_requires_handshake_and_freezes_after_establishment() {
        let application = Arc::new(udp_endpoint().unwrap());
        let (mut guest, wire) = fixture(false, "127.0.0.1:12345".parse().unwrap());
        guest.config.peer_reflexive = true;
        guest.udp = Some(Arc::new(udp_endpoint().unwrap()));
        guest.message(Message::Client(application.local_addr().unwrap(), vec![5; 80])).await.unwrap();
        let syn = wire.packets().pop().unwrap();
        let expected_ack = parse(&syn).unwrap().seq.wrapping_add(1);
        let refused = build(guest.config.remote,guest.config.source,0,expected_ack,RST|ACK,0,&[],&[]);
        guest.incoming(parse(&refused).unwrap()).await.unwrap();
        assert!(guest.flows.contains_key(&guest.flow_key(guest.config.remote)));
        let alternate = SocketAddr::new(guest.config.remote.ip(), 49921);
        let alternate_key = guest.flow_key(alternate);
        let invalid = build(alternate,guest.config.source,77,expected_ack.wrapping_add(1),SYN|ACK,65535,&[],&[]);
        guest.incoming(parse(&invalid).unwrap()).await.unwrap();
        assert_eq!(guest.flows.len(),1);
        let wrong_ip = build("198.18.0.9:49921".parse().unwrap(),guest.config.source,77,0,SYN,65535,&[],&[]);
        guest.incoming(parse(&wrong_ip).unwrap()).await.unwrap();
        assert_eq!(guest.flows.len(),1);
        let inbound = build(alternate,guest.config.source,77,0,SYN,65535,&[],&[]);
        guest.incoming(parse(&inbound).unwrap()).await.unwrap();
        let packets = wire.packets();
        assert_eq!(packets.len(), 2);
        let reverse = parse(&packets[0]).unwrap();
        let syn_ack = parse(&packets[1]).unwrap();
        assert_eq!((reverse.local, reverse.flags), (alternate, SYN));
        assert_eq!((syn_ack.local, syn_ack.flags, syn_ack.seq), (alternate, SYN|ACK, reverse.seq));
        assert!(guest.flows[&alternate_key].phase == Phase::SynReceived);
        assert_ne!(guest.config.remote,alternate,"a SYN alone cannot select the peer");
        let rejected = guest.config.remote;
        let rejected_key = guest.flow_key(rejected);
        guest.flows.get_mut(&rejected_key).unwrap().created -= Duration::from_secs(41);
        guest.tick().unwrap();
        assert!(!guest.flows.contains_key(&rejected_key));
        let ack = build(alternate,guest.config.source,78,reverse.seq.wrapping_add(1),ACK,65535,&[],&[]);
        guest.incoming(parse(&ack).unwrap()).await.unwrap();
        assert_eq!(guest.config.remote,alternate);
        assert_eq!(guest.flows.len(),1,"obsolete candidates are removed");
        assert!(guest.flows[&alternate_key].phase == Phase::Established);
        let other = SocketAddr::new(alternate.ip(),49922);
        let late = build(other,guest.config.source,91,0,SYN,65535,&[],&[]);
        guest.incoming(parse(&late).unwrap()).await.unwrap();
        assert_eq!(guest.config.remote,alternate);
        assert_eq!(guest.flows.len(),1,"an established peer cannot be moved by another SYN");
    }
    #[tokio::test]
    async fn pending_admission_and_unowned_packets() {
        let (mut host, wire) = fixture(true, "127.0.0.1:12345".parse().unwrap());
        for index in 0..200 {
            let remote = SocketAddr::new("198.18.0.2".parse().unwrap(), 42000 + index);
            let syn = build(
                remote,
                host.config.source,
                index as u32,
                0,
                SYN,
                65535,
                &syn_options(remote),
                &[],
            );
            host.incoming(parse(&syn).unwrap()).await.unwrap();
        }
        assert_eq!(host.flows.len(), 16);
        assert_eq!(wire.packets().len(), 16);
        assert!(host.flows.values().all(|flow| flow.udp.is_none()));
        let wrong = build(
            "198.18.0.3:42001".parse().unwrap(),
            "198.18.0.1:9999".parse().unwrap(),
            0,
            0,
            SYN,
            65535,
            &[],
            &[],
        );
        host.incoming(parse(&wrong).unwrap()).await.unwrap();
        assert_eq!(host.flows.len(), 16);
        for flow in host.flows.values_mut() {
            flow.created = Instant::now() - Duration::from_secs(11);
        }
        host.tick().unwrap();
        assert!(host.flows.is_empty());
    }

    #[tokio::test]
    async fn mimic_controlled_batch_cancels_pending_and_supports_multi_source_port() {
        let target = udp_endpoint().unwrap();
        let (mut opener, wire) = fixture(true, target.local_addr().unwrap());
        let remote: SocketAddr = "198.18.0.2:46100".parse().unwrap();
        opener.config.peer_ip = Some("198.18.0.2".parse().unwrap());
        opener.config.peer_port = Some(46100);
        let round = "a".repeat(32);
        for offset in 0..4u16 {
            opener.start_controlled_punch(QueuedPunch {
                peer: remote,
                hello: Vec::new(),
                round: Some(round.clone()),
                probe: None,
                options: MimicPunchOptions {
                    max_syn_attempts: Some(1),
                    suppress_timeout_rst: true,
                    cancel_pending_on_established: true,
                    pacing_interval_ms: 0,
                    timeout_ms: Some(1500),
                    retry_interval_ms: None,
                    local_port: Some(40000 + offset),
                },
            }).unwrap();
        }
        assert_eq!(opener.flows.len(), 4);
        let syns = wire.packets();
        assert_eq!(syns.len(), 4);
        let winning_local = SocketAddr::new(opener.config.source.ip(), 40002);
        let seq2 = opener.flows[&(40002, remote)].seq;
        let synack = build(remote, winning_local, 900, seq2, SYN | ACK, 65535, &[], &[]);
        opener.incoming(parse(&synack).unwrap()).await.unwrap();
        assert_eq!(opener.flows.len(), 1);
        assert_eq!(opener.flows[&(40002, remote)].phase, Phase::Established);
        let out = wire.packets();
        assert!(out.iter().all(|pkt| parse(pkt).unwrap().flags & RST == 0));
    }

    #[tokio::test]
    async fn mimic_reuses_recent_isn_and_cancels_round_on_passive_hit() {
        let target = udp_endpoint().unwrap();
        let (mut sprayer, wire) = fixture(true, target.local_addr().unwrap());
        sprayer.config.peer_ip = Some("198.18.0.2".parse().unwrap());
        let peer: SocketAddr = "198.18.0.2:60743".parse().unwrap();
        let other: SocketAddr = "198.18.0.2:60744".parse().unwrap();
        let r1 = "1".repeat(32);
        let r2 = "2".repeat(32);
        let opts = MimicPunchOptions {
            max_syn_attempts: Some(1),
            suppress_timeout_rst: true,
            cancel_pending_on_established: true,
            pacing_interval_ms: 0,
            timeout_ms: Some(100),
            retry_interval_ms: Some(100),
            local_port: None,
        };
        sprayer.start_controlled_punch(QueuedPunch {
            peer, hello: Vec::new(), round: Some(r1), probe: None, options: opts,
        }).unwrap();
        let r1_isn = parse(&wire.packets()[0]).unwrap().seq;
        sprayer.flows.clear();

        let inbound_syn = build(peer, sprayer.config.source, 700, 0, SYN, 65535, &[], &[]);
        sprayer.incoming(parse(&inbound_syn).unwrap()).await.unwrap();
        let replies = wire.packets();
        assert_eq!(replies.len(), 2);
        assert_eq!(parse(&replies[0]).unwrap().seq, r1_isn);
        assert_eq!(parse(&replies[1]).unwrap().seq, r1_isn);

        let ack = build(peer, sprayer.config.source, 701, r1_isn.wrapping_add(1), ACK, 65535, &[], &[]);
        sprayer.incoming(parse(&ack).unwrap()).await.unwrap();
        assert_eq!(sprayer.flows[&sprayer.flow_key(peer)].phase, Phase::Established);

        sprayer.start_controlled_punch(QueuedPunch {
            peer: other, hello: Vec::new(), round: Some(r2), probe: None, options: opts,
        }).unwrap();
        assert!(wire.packets().is_empty());
        assert!(!sprayer.flows.contains_key(&sprayer.flow_key(other)));
    }
}
impl Flow {
    fn new(local: SocketAddr, remote: SocketAddr, phase: Phase) -> Self {
        let now = Instant::now();
        let isn = rand::random();
        Self {
            generation:rand::random(),
            stats: Default::default(),
            round_id: None,
            max_syn_attempts: None,
            retry_interval: Duration::from_secs(2),
            deadline: None,
            local,
            remote,
            phase,
            seq: isn,
            ack: 0,
            isn,
            peer_scale: 0,
            peer_window: 65535,
            received_since_window: 0,
            timestamp: None,
            timestamp_at: now,
            last_received: now,
            last_payload_received: now,
            last_sent: now,
            created: now,
            retry_at: now,
            retries: 0,
            udp: None,
            application: None,
            pending: None,
            ipv6_datagrams: None,
            dial: None,
            reader: None,
            writer: None,
            pump: None,
            opened: false,
            prediction: false,
            probe_owner: None,
        }
    }

    fn track_round(&mut self, round_id: &str, stats: crate::round_counts::Observations) {
        if self.round_id.is_none() && stats.tracked() {
            self.stats = stats;
            self.round_id = Some(round_id.to_owned());
        }
    }

    fn ipv6_datagrams(&mut self, carrier: Carrier) -> Option<&mut Ipv6Datagrams> {
        if self.local.is_ipv4() {
            return None;
        }
        let local = self.local;
        let datagrams = self.ipv6_datagrams.get_or_insert_with(|| {
            // TCPRAW may append 12 bytes of timestamp options to a data segment.
            let tcp_header = if carrier == Carrier::TcpRaw { 32 } else { 20 };
            Box::new(Ipv6Datagrams::new(
                IPV6_MIN_MTU - 40 - tcp_header,
                max_datagram(local, carrier),
            ))
        });
        Some(datagrams.as_mut())
    }
}
impl Drop for Flow {
    fn drop(&mut self) {
        if let Some(task) = self.dial.take() {
            task.abort();
        }
        if let Some(task) = self.reader.take() {
            task.abort();
        }
        if let Some(task) = self.pump.take() {
            task.abort();
        }
        if self.opened {
            if let Some(udp) = &self.udp {
                if let Ok(endpoint) = udp.local_addr() {
                    event(json!({"event":"peer-closed","abi":1,"udp":endpoint.to_string()}));
                }
            }
        }
    }
}
#[derive(Default)]
struct Observation {
    seq: Option<u32>,
    ack: u32,
    syn: Option<u32>,
    timestamp: Option<(u32, u32)>,
    at: Option<Instant>,
}
enum Message {
    RoundPunch(SocketAddr, String, Option<String>),
    ControlledPunch(QueuedPunch),
    Punch(SocketAddr, Vec<u8>),
    Probe(SocketAddr, String),
    PairProbe(SocketAddr, String, String),
    DiscardPairProbe(SocketAddr, String, String),
    Protect(SocketAddrV4, String),
    Client(SocketAddr, Vec<u8>),
    Output(FlowKey, u64, Vec<u8>),
    Connected(SocketAddr, Option<u64>, TcpStream),
    ConnectFailed(FlowKey,u64,String),
    Closed(FlowKey,u64),
}
struct Engine {
    round_counts: crate::round_counts::RoundCounts,
    rounds: HashMap<String, MimicRound>,
    pending_punches: VecDeque<QueuedPunch>,
    last_paced_syn: Option<Instant>,
    recent_isns: HashMap<FlowKey, (u32, Instant)>,
    config: Config,
    device: Arc<dyn TunDevice>,
    flows: HashMap<FlowKey, Flow>,
    observations: HashMap<FlowKey, Observation>,
    tx: mpsc::Sender<Message>,
    rx: mpsc::Receiver<Message>,
    udp: Option<Arc<UdpSocket>>,
    application: Option<SocketAddr>,
    tasks: Vec<JoinHandle<()>>,
    admission_at: Instant,
    admissions: u8,
    handshake_stages: HashMap<FlowKey, (Instant, u16)>,
    dropped: u64,
    send_warning_at: Option<Instant>,
}
impl Drop for Engine {
    fn drop(&mut self) {
        for flow in self.flows.values() {
            if flow.phase == Phase::Established {
                let packet = build(
                    flow.local,
                    flow.remote,
                    flow.seq,
                    flow.ack,
                    RST | ACK,
                    0,
                    &[],
                    &[],
                );
                let _ = self.device.try_send(&packet);
            }
        }
        for task in &self.tasks {
            task.abort();
        }
    }
}
fn tcp_socket(local: SocketAddr, assisted: bool) -> io::Result<TcpSocket> {
    let socket = if local.is_ipv6() {
        let socket = TcpSocket::new_v6()?;
        socket2::SockRef::from(&socket).set_only_v6(true)?;
        socket
    } else {
        TcpSocket::new_v4()?
    };
    socket.set_reuseaddr(cfg!(target_os = "linux") || assisted)?;
    // The retained reflector, listener and active handshake belong to one
    // source-port lease. Linux needs REUSEPORT on all three; REUSEADDR alone
    // cannot bind an active socket beside the listener. Ordinary entry
    // listeners must not join that group or admit independent port owners.
    #[cfg(target_os = "linux")]
    if assisted { socket.set_reuseport(true)?; }
    socket.bind(local)?;
    Ok(socket)
}

pub async fn run(config: Config) -> io::Result<()> {
    let gone = crate::parent::watch(config.parent)?;
    let (mut commands, input) = input_commands()?;
    let device = crate::platform::open(&config)?;
    let (tx, rx) = mpsc::channel(512);
    let mut engine = Engine {
        config: config.clone(),
        device: device.clone(),
        flows: HashMap::new(),
        observations: HashMap::new(),
        tx: tx.clone(),
        rx,
        udp: None,
        application: None,
        tasks: vec![],
        admission_at: Instant::now(),
        admissions: 0,
        handshake_stages: HashMap::new(),
        round_counts: crate::round_counts::RoundCounts::for_attempts(event),
        rounds: HashMap::new(),
        pending_punches: VecDeque::new(),
        last_paced_syn: None,
        recent_isns: HashMap::new(),
        dropped: 0,
        send_warning_at: None,
    };
    if config.server && config.carrier == Carrier::TcpRaw && config.peer_port.is_none() {
        let listener = tcp_socket(config.source, config.protected_tcp_peer.is_some())?.listen(128)?;
        engine
            .tasks
            .push(tokio::spawn(accept(listener, config.peer_ip, tx.clone())));
    }
    if !config.server {
        let udp = Arc::new(udp_endpoint()?);
        let pump = udp.clone();
        let limit = max_datagram(config.source, config.carrier);
        engine.udp = Some(udp.clone());
        engine.tasks.push(tokio::spawn(async move {
            let mut bytes = [0u8; 2048];
            while let Ok((size, source)) = pump.recv_from(&mut bytes).await {
                if source.ip().is_loopback() && size > 0 && size <= limit {
                    let _ = tx.try_send(Message::Client(source, bytes[..size].to_vec()));
                }
            }
        }));
    }
    event(
        json!({"event":"ready","abi":1,"carrier":config.carrier.name(),"backend":device.name(),"role":if config.server{"server"}else{"client"},"pid":std::process::id(),"source":config.source.to_string(),"udp":engine.udp.as_ref().and_then(|s|s.local_addr().ok()).map(|s|s.to_string()),"synConfirmation":true,"roundSummary":1,"punchOptions":true,"multiSourcePort":true}),
    );
    let work = async {
        let mut buffer = [0u8; 65535];
        let mut timer = tokio::time::interval(Duration::from_millis(200));
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            let next_pace = engine.next_pace_deadline();
            tokio::select! {
                packet=device.recv(&mut buffer)=>{let size=packet?;if let Some(segment)=parse(&buffer[..size]){engine.incoming(segment).await?;}},
                message=engine.rx.recv()=>{if let Some(message)=message{engine.message(message).await?;}else{return Err(io::Error::other("carrier bridge closed"));}},
                _=timer.tick()=>engine.tick()?,
                _=async {
                    match next_pace {
                        Some(at) => tokio::time::sleep_until(at.into()).await,
                        None => std::future::pending::<()>().await,
                    }
                }, if next_pace.is_some() => engine.pump_paced_punch()?,
                command=commands.recv()=>{if let Some(command)=command{engine.message(command).await?;}},
            }
        }
    };
    tokio::select! {result=work=>result,_=gone=>Ok(()),_=input=>Ok(()),_=tokio::signal::ctrl_c()=>Ok(())}
}

fn input_commands() -> io::Result<(mpsc::Receiver<Message>, tokio::sync::oneshot::Receiver<()>)> {
    let (tx, rx) = mpsc::channel(512);
    let (stop, stopped) = tokio::sync::oneshot::channel();
    std::thread::Builder::new().name("raw-control".into()).spawn(move || {
        use std::io::{BufRead, Read};
        let stdin = std::io::stdin();
        let mut reader = stdin.lock();
        loop {
            let mut line = Vec::with_capacity(128);
            let size = reader.by_ref().take(513).read_until(b'\n', &mut line);
            if !matches!(size, Ok(1..=512)) || !line.ends_with(b"\n") { break; }
            let Ok(mut command) = serde_json::from_slice::<serde_json::Value>(&line) else { break; };
            let Some(mut fields) = command.as_object().cloned() else { break; };
            let Some(kind_val) = fields.remove("command") else { break; };
            let Some(kind) = kind_val.as_str() else { break; };
            let Some(peer) = fields.remove("peer").and_then(|v| v.as_str()?.parse::<SocketAddrV4>().ok()) else { break; };
            if peer.port() == 0 || peer.ip().is_unspecified()
                || peer.ip().is_loopback() || peer.ip().is_multicast() || peer.ip().is_broadcast()
                { break; }
            let message = if matches!(kind, "round-punch" | "round-probe") {
                let Some(round) = fields.remove("round").and_then(|v| v.as_str().filter(|id| crate::round_counts::valid_id(id)).map(str::to_owned)) else { break; };
                let probe = if kind == "round-probe" {
                    let Some(id) = fields.remove("id").and_then(|v| v.as_str().filter(|id| crate::round_counts::valid_id(id)).map(str::to_owned)) else { break; };
                    Some(id)
                } else { None };
                let Some(options) = MimicPunchOptions::parse(&mut fields) else { break; };
                if options == MimicPunchOptions::default() {
                    Message::RoundPunch(peer.into(), round, probe)
                } else {
                    Message::ControlledPunch(QueuedPunch { peer: peer.into(), hello: Vec::new(), round: Some(round), probe, options })
                }
            } else if kind == "punch" {
                let hello = if let Some(h) = fields.remove("hello") {
                    let Some(text) = h.as_str().filter(|s| !s.is_empty()&&s.len()<=256&&s.len()%2==0&&s.bytes().all(|b| b.is_ascii_hexdigit())) else { break; };
                    (0..text.len()).step_by(2).map(|i|u8::from_str_radix(&text[i..i+2],16).unwrap()).collect()
                } else { vec![] };
                let Some(options) = MimicPunchOptions::parse(&mut fields) else { break; };
                if options == MimicPunchOptions::default() {
                    Message::Punch(peer.into(), hello)
                } else {
                    Message::ControlledPunch(QueuedPunch { peer: peer.into(), hello, round: None, probe: None, options })
                }
            } else if matches!(kind, "probe" | "protect" | "pair-probe" | "discard-pair-probe") {
                let expected = if matches!(kind, "discard-pair-probe" | "pair-probe") { 2 } else { 1 };
                if fields.len() != expected { break; }
                let kind = Some(kind);
                let _ = &mut command;
                let Some(id) = command["id"].as_str().filter(|id| id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit())) else {break;};
                if matches!(kind, Some("discard-pair-probe" | "pair-probe")) {
                    let Some(round) = command["round"].as_str().filter(|s| s.len()==32 && s.bytes().all(|b| b.is_ascii_hexdigit())) else {break;};
                    if kind == Some("pair-probe") { Message::PairProbe(peer.into(), round.into(), id.into()) }
                    else { Message::DiscardPairProbe(peer.into(), round.into(), id.into()) }
                } else if kind == Some("probe") { Message::Probe(peer.into(), id.to_owned()) }
                else { Message::Protect(peer, id.to_owned()) }
            } else { break; };
            if tx.blocking_send(message).is_err() { break; }
        }
        let _ = stop.send(());
    })?;
    Ok((rx, stopped))
}
async fn accept(listener: TcpListener, peer_ip: Option<Ipv4Addr>, tx: mpsc::Sender<Message>) {
    loop {
        match listener.accept().await {
            Ok((stream, remote)) => {
                if peer_ip.is_some_and(|ip| remote.ip() != IpAddr::V4(ip)) {
                    continue;
                }
                // The output filter suppresses kernel packets only after the
                // complete three-way handshake.
                if prepare_system(&stream).is_err() {
                    continue;
                }
                if tx.try_send(Message::Connected(remote, None, stream)).is_err() {
                    continue;
                }
            }
            Err(_) => break,
        }
    }
}
fn prepare_system(stream: &TcpStream) -> io::Result<()> {
    let socket = socket2::SockRef::from(stream);
    socket.set_linger(Some(Duration::ZERO))?;
    socket.set_recv_buffer_size(65536)?;
    if stream.local_addr()?.is_ipv6() {
        socket.set_unicast_hops_v6(1)?;
    } else {
        stream.set_ttl(1)?;
    }
    stream.set_nodelay(true)
}
impl Engine {
    fn flow_key(&self, peer: SocketAddr) -> FlowKey {
        (self.config.source.port(), peer)
    }

    fn remember_isn(&mut self, key: FlowKey, isn: u32) {
        let now = Instant::now();
        if self.recent_isns.len() >= 1024 && !self.recent_isns.contains_key(&key) {
            self.recent_isns.retain(|_, (_, at)| now.duration_since(*at) < Duration::from_secs(120));
            if self.recent_isns.len() >= 1024
                && let Some(oldest) = self.recent_isns.iter().min_by_key(|(_, (_, at))| *at).map(|(&k, _)| k)
            {
                self.recent_isns.remove(&oldest);
            }
        }
        self.recent_isns.insert(key, (isn, now));
    }

    fn recent_isn(&self, key: FlowKey) -> Option<u32> {
        self.recent_isns
            .get(&key)
            .filter(|(_, at)| at.elapsed() < Duration::from_secs(120))
            .map(|(isn, _)| *isn)
    }

    fn cancel_round_pending(&mut self, round_id: &str, winner: FlowKey) {
        let mut kept = VecDeque::with_capacity(self.pending_punches.len());
        while let Some(item) = self.pending_punches.pop_front() {
            if item.round.as_deref() == Some(round_id) {
                let stats = self.round_counts.command(round_id, item.peer, false, false);
                stats.mark(crate::round_counts::CANCELLED);
                reject_probe(item.peer, item.probe, "round_established", None);
            } else {
                kept.push_back(item);
            }
        }
        self.pending_punches = kept;
        self.flows.retain(|&k, other| {
            let drop_it = k != winner
                && other.phase != Phase::Established
                && other.round_id.as_deref() == Some(round_id);
            if drop_it {
                other.stats.mark(crate::round_counts::CANCELLED);
            }
            !drop_it
        });
    }

    fn next_pace_deadline(&self) -> Option<Instant> {
        let next = self.pending_punches.front()?;
        let interval = Duration::from_millis(next.options.pacing_interval_ms);
        Some(match self.last_paced_syn {
            Some(last) => last + interval,
            None => Instant::now(),
        })
    }

    fn pump_paced_punch(&mut self) -> io::Result<()> {
        const MAX_BURST_PER_WAKE: usize = 6;
        let mut sent = 0usize;
        while sent < MAX_BURST_PER_WAKE {
            let Some(deadline) = self.next_pace_deadline() else { break; };
            if deadline > Instant::now() {
                break;
            }
            let Some(req) = self.pending_punches.pop_front() else { break; };
            let before = self.last_paced_syn;
            self.start_controlled_punch(req)?;
            if self.last_paced_syn != before {
                sent += 1;
            }
        }
        Ok(())
    }

    fn start_controlled_punch(&mut self, req: QueuedPunch) -> io::Result<()> {
        let QueuedPunch { peer, hello, round, probe, options } = req;
        let port = options.local_port.unwrap_or(self.config.source.port());
        let key = (port, peer);
        let kernel = self.config.carrier == Carrier::TcpRaw;
        let blocked = !self.config.server
            || kernel && (!options.is_controlled_batch() || round.is_none()
                || !peer.is_ipv4() || options.pacing_interval_ms < 15)
            || peer.is_ipv4() != self.config.source.is_ipv4()
            || self.config.source.ip().is_unspecified()
            || self.config.peer_ip.is_some_and(|ip| peer.ip() != IpAddr::V4(ip))
            || self.config.peer_port.is_some_and(|p| peer.port() != p)
            || (port != self.config.source.port() && self.config.peer_port.is_none())
            || self.config.control_peer.read().unwrap().map(SocketAddr::V4) == Some(peer)
            || hello.len() > 128;
        let reused = self.flows.contains_key(&key);
        let existing_winner = if options.cancel_pending_on_established && self.config.peer_ip.is_some() {
            self.flows.iter().find_map(|(&k, f)| {
                (f.phase == Phase::Established
                    && f.remote.ip() == peer.ip()
                    && f.last_received.elapsed() < MIMIC_RECONNECT_IDLE)
                    .then_some(k)
            })
        } else {
            None
        };
        let mut cancelled = false;
        if !blocked && let Some(id) = round.as_deref() {
            let entry = self.rounds.entry(id.to_owned()).or_insert_with(|| MimicRound {
                cancel_pending: false, established: false, winner: None, last_command: Instant::now(),
            });
            entry.last_command = Instant::now();
            if options.cancel_pending_on_established {
                entry.cancel_pending = true;
            }
            if let Some(winner) = existing_winner {
                entry.established = true;
                entry.winner.get_or_insert(winner);
            }
            cancelled = entry.cancel_pending && entry.established && !(reused && entry.winner == Some(key));
        }
        let limit = if kernel { 96 } else if options.is_controlled_batch() { BATCH_LIMIT } else { LIMIT };
        let skipped = blocked || (!reused && !cancelled && (self.flows.len() >= limit || options.max_syn_attempts == Some(0)));
        let stats = round.as_deref().map(|id| self.round_counts.command(id, peer, reused && !blocked && !cancelled, skipped)).unwrap_or_default();
        if cancelled {
            stats.mark(crate::round_counts::CANCELLED);
            reject_probe(peer, probe, "round_established", None);
            return Ok(());
        }
        if skipped {
            reject_probe(peer, probe, if blocked { "invalid_or_protected_target" } else { "flow_limit" }, None);
            return Ok(());
        }
        if let Some(mut flow) = self.flows.remove(&key) {
            if !hello.is_empty() {
                self.output(&mut flow, &hello)?;
            }
            self.flows.insert(key, flow);
            return Ok(());
        }
        if !options.is_controlled_batch() && !self.admit() {
            reject_probe(peer, probe, "flow_limit", None);
            return Ok(());
        }
        let local = SocketAddr::new(self.config.source.ip(), port);
        let mut flow = Flow::new(local, peer, if kernel { Phase::Kernel } else { Phase::SynSent });
        if let Some(id) = round.as_deref() {
            flow.track_round(id, stats);
        }
        flow.max_syn_attempts = options.max_syn_attempts;
        if let Some(ms) = options.retry_interval_ms {
            flow.retry_interval = Duration::from_millis(ms);
        } else if options.max_syn_attempts == Some(1) && let Some(ms) = options.timeout_ms {
            flow.retry_interval = Duration::from_millis(ms);
        }
        flow.deadline = options.timeout_ms.map(Duration::from_millis);
        flow.pending = (!hello.is_empty()).then_some(hello);
        if kernel {
            // A busy receiver can run out of diagnostic rows. Kernel socket
            // ownership still follows the collision round in that case.
            flow.round_id = round;
            let wait = Duration::from_millis(options.timeout_ms.unwrap_or(1450).min(1600));
            flow.deadline = Some(wait + Duration::from_millis(250));
            flow.dial = Some(self.kernel_connect(local, peer, flow.generation, probe, flow.stats.clone(), wait));
            self.last_paced_syn = Some(Instant::now());
            self.flows.insert(key, flow);
            return Ok(());
        }
        if let Some(prior_isn) = self.recent_isn(key) {
            flow.isn = prior_isn;
        }
        let isn = flow.isn;
        flow.seq = isn.wrapping_add(1);
        self.remember_isn(key, isn);
        if self.control(&mut flow, SYN, isn)? {
            let now = Instant::now();
            let interval = Duration::from_millis(options.pacing_interval_ms);
            self.last_paced_syn = Some(if !interval.is_zero() {
                match self.last_paced_syn {
                    Some(prev) if now.saturating_duration_since(prev) <= Duration::from_millis(250) => {
                        let floor = now.checked_sub(interval.saturating_mul(6)).unwrap_or(now);
                        (prev + interval).max(floor)
                    }
                    _ => now,
                }
            } else {
                now
            });
            if let Some(id) = probe { report_syn(peer, id); }
        } else {
            reject_probe(peer, probe, "submission_failed", None);
        }
        self.flows.insert(key, flow);
        Ok(())
    }

    // Only the short-lived, peer-scoped pairing receiver reports these transitions.
    // Emit each observation once across candidates, never per received packet.
    fn report_handshake(&mut self, peer: SocketAddr, bit: u16, name: &'static str, injected: Option<usize>) {
        let key = self.flow_key(peer);
        if self.config.peer_ip.is_some() && self.handshake_stages.len() < 32 {
            self.handshake_stages.entry(key).or_insert_with(|| (Instant::now(), 0));
        }
        let Some((since, mask)) = self.handshake_stages.get_mut(&key) else { return };
        if since.elapsed() < Duration::from_secs(45) && *mask & bit == 0 {
            *mask |= bit;
            let at = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default().as_millis() as u64;
            event(json!({"event":"candidate-handshake","peer":peer,"stage":name,"at":at,
                "driverInjectedBytes":injected}));
        }
    }

    fn stale_mimic_flow(&self, key: FlowKey) -> bool {
        self.config.carrier == Carrier::Mimic
            && self.flows.get(&key).is_some_and(|flow| {
                flow.phase == Phase::Established
                    && flow.last_payload_received.elapsed() >= MIMIC_RECONNECT_IDLE
            })
    }

    fn admit(&mut self) -> bool {
        if self.admission_at.elapsed() >= Duration::from_secs(1) {
            self.admissions = 0;
            self.admission_at = Instant::now();
        }
        if self.flows.len() >= LIMIT || self.admissions >= 16 {
            return false;
        }
        self.admissions += 1;
        true
    }
    fn send(
        &mut self,
        flow: &mut Flow,
        flags: u8,
        seq: u32,
        options: &[u8],
        data: &[u8],
    ) -> io::Result<(bool, Option<usize>)> {
        let window = if flags & SYN != 0 {
            65535
        } else if self.config.carrier == Carrier::Mimic {
            (MIMIC_WINDOW >> MIMIC_SCALE) as u16
        } else {
            65535
        };
        let packet = build(
            flow.local,
            flow.remote,
            seq,
            flow.ack,
            flags,
            window,
            options,
            data,
        );
        let send = if flags & SYN != 0 {
            self.device.try_send_count(&packet)
        } else {
            self.device.try_send(&packet).map(|()| None)
        };
        let receipt = match send {
            Ok(bytes) => (true, bytes),
            Err(ex)
                if matches!(ex.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::PermissionDenied)
                    || matches!(
                        ex.raw_os_error(),
                        Some(90 | 105 | 101 | 113 | 10040 | 10055 | 10050 | 10051 | 10052 | 10065)
                    ) =>
            {
                self.dropped += 1;
                if self
                    .send_warning_at
                    .is_none_or(|at| at.elapsed() > Duration::from_secs(30))
                {
                    eprintln!(
                        "Failed to send a {}-byte raw packet ({ex}). Keeping the shared listener active.",
                        packet.len(),
                    );
                    self.send_warning_at = Some(Instant::now());
                }
                (false, None)
            }
            Err(ex) => return Err(ex),
        };
        flow.last_sent = Instant::now();
        Ok(receipt)
    }
    fn control(&mut self, flow: &mut Flow, flags: u8, seq: u32) -> io::Result<bool> {
        let options = if flags & SYN != 0 {
            syn_options(flow.local).to_vec()
        } else {
            vec![]
        };
        let (sent, injected) = self.send(flow, flags, seq, &options, &[])?;
        if sent && flow.phase != Phase::Established {
            if flags == SYN {
                flow.stats.mark(crate::round_counts::SYN);
                self.report_handshake(flow.remote, 1, "sent-syn", injected);
            }
            else if flags == SYN | ACK { self.report_handshake(flow.remote, 2, "sent-syn-ack", injected); }
            else if flags == ACK { self.report_handshake(flow.remote, 4, "sent-ack", None); }
        }
        Ok(sent)
    }
    fn output(&mut self, flow: &mut Flow, data: &[u8]) -> io::Result<()> {
        if data.is_empty() || data.len() > max_datagram(flow.local, self.config.carrier) {
            return Ok(());
        }
        if flow.phase != Phase::Established {
            if flow.pending.is_none() {
                flow.pending = Some(data.to_vec());
            }
            return Ok(());
        }
        let carrier = self.config.carrier;
        let (first, last) = if let Some(datagrams) = flow.ipv6_datagrams(carrier) {
            let Some((first, last)) = datagrams.encode(data) else {
                return Ok(());
            };
            (Cow::Owned(first), last)
        } else {
            (Cow::Borrowed(data), None)
        };
        let wire_len = (first.len() + last.as_ref().map_or(0, Vec::len)) as u32;
        if carrier == Carrier::Mimic && flow.peer_window < wire_len {
            // Probe the window and discard the datagram without queuing a partial send.
            self.dropped += 1;
            let seq = flow.seq.wrapping_sub(1);
            return self.send(flow, ACK, seq, &[], &[0]).map(|_| ());
        }
        let mut options = vec![];
        if let (Carrier::TcpRaw, Some((peer, own))) = (carrier, flow.timestamp) {
            options.extend_from_slice(&[1, 1, 8, 10]);
            options.extend_from_slice(
                &own.wrapping_add(flow.timestamp_at.elapsed().as_millis() as u32)
                    .to_be_bytes(),
            );
            options.extend_from_slice(&peer.to_be_bytes());
        }
        for part in std::iter::once(first.as_ref()).chain(last.as_deref()) {
            let payload = if carrier == Carrier::Mimic {
                Cow::Owned(mimic_encode(part))
            } else {
                Cow::Borrowed(part)
            };
            // PSH preserves data segment boundaries through virtual-NIC offloads.
            let seq = flow.seq;
            self.send(flow, ACK | PSH, seq, &options, &payload)?;
            flow.seq = seq.wrapping_add(payload.len() as u32);
        }
        if carrier == Carrier::Mimic {
            flow.peer_window -= wire_len;
        }
        Ok(())
    }
    async fn establish(&mut self, flow: &mut Flow) -> io::Result<()> {
        if self.config.carrier==Carrier::TcpRaw {
            event(json!({"event":"kernel-established","peer":flow.remote.to_string(),"seq":flow.seq,"ack":flow.ack}));
        }
        if flow.phase == Phase::Established {
            return Ok(());
        }
        flow.phase = Phase::Established;
        if !self.config.server && self.config.peer_reflexive {
            // Choose the observed tuple only after its handshake acknowledges
            // our original random ISN. MeshLink / pairing still authenticate it.
            self.config.remote = flow.remote;
            self.flows.clear();
        }
        if self.config.server {
            let udp = Arc::new(udp_endpoint()?);
            udp.connect(self.config.remote).await?;
            let pump = udp.clone();
            let tx = self.tx.clone();
            let out_key = (flow.local.port(), flow.remote);
            let generation = flow.generation;
            let limit = max_datagram(flow.local, self.config.carrier);
            flow.pump = Some(tokio::spawn(async move {
                let mut bytes = [0u8; 2048];
                while let Ok(size) = pump.recv(&mut bytes).await {
                    if size > 0 && size <= limit {
                        let _ = tx.try_send(Message::Output(out_key, generation, bytes[..size].to_vec()));
                    }
                }
            }));
            event(json!({"event":"peer-opened","abi":1,"udp":udp.local_addr()?.to_string(),"peer":flow.remote.to_string()}));
            flow.udp = Some(udp);
            flow.opened = true;
        }
        let winner = (flow.local.port(), flow.remote);
        let rounds_to_cancel: Vec<String> = if let Some(round_id) = flow.round_id.clone() {
            self.rounds
                .get(&round_id)
                .is_some_and(|r| r.cancel_pending)
                .then_some(round_id)
                .into_iter()
                .collect()
        } else if self.config.carrier == Carrier::Mimic
            && self.config.peer_ip.is_some_and(|ip| flow.remote.ip() == IpAddr::V4(ip))
        {
            self.rounds
                .iter()
                .filter(|(_, r)| r.cancel_pending && !r.established)
                .map(|(id, _)| id.clone())
                .collect()
        } else {
            Vec::new()
        };
        for round_id in rounds_to_cancel {
            if let Some(round) = self.rounds.get_mut(&round_id) {
                round.established = true;
                round.winner.get_or_insert(winner);
            }
            self.cancel_round_pending(&round_id, winner);
        }
        if let Some(pending) = flow.pending.take() {
            self.output(flow, &pending)?;
        }
        Ok(())
    }
    async fn incoming(&mut self, segment: Segment<'_>) -> io::Result<()> {
        if self.config.control_peer.read().unwrap().map(SocketAddr::V4) == Some(segment.remote) { return Ok(()); }
        let multi_source = self.config.server && self.config.peer_port.is_some();
        let port_ok = if let Some(peer_port) = self.config.peer_port.filter(|_| multi_source) {
            segment.remote.port() == peer_port && segment.local.port() >= 1024
        } else {
            segment.local.port() == self.config.source.port()
        };
        if segment.local.is_ipv4() != self.config.source.is_ipv4()
            || self.config.peer_ip.is_some_and(|ip| segment.remote.ip() != IpAddr::V4(ip))
            || !port_ok
            || (!self.config.source.ip().is_unspecified()
                && segment.local.ip() != self.config.source.ip())
            || (!self.config.server && segment.remote != self.config.remote
                && !(self.config.peer_reflexive && segment.remote.ip() == self.config.remote.ip()
                    && !self.flows.values().any(|flow| flow.phase == Phase::Established)))
        {
            return Ok(());
        }
        let peer = segment.remote;
        let key = (segment.local.port(), peer);
        if let Some(flow) = self.flows.get(&key).filter(|f| f.phase != Phase::Established) {
            let flags = if segment.flags & RST != 0 { crate::round_counts::RESPONSE | crate::round_counts::RESET }
                else { crate::round_counts::RESPONSE };
            flow.stats.mark(flags);
        }
        if self.config.peer_ip.is_some() || self.handshake_stages.contains_key(&key) {
            self.report_handshake(peer, 128, "received-first", None);
            if segment.flags & RST != 0 { self.report_handshake(peer, 8, "received-rst", None); }
            else if segment.flags & (SYN | ACK) == SYN { self.report_handshake(peer, 16, "received-syn", None); }
            else if segment.flags & (SYN | ACK) == SYN | ACK { self.report_handshake(peer, 32, "received-syn-ack", None); }
        }
        if !self.config.server && self.config.peer_reflexive && !self.flows.contains_key(&key) {
            if self.flows.len() >= 8 || segment.flags & (SYN | RST | FIN) != SYN { return Ok(()); }
            let Some(original) = self.flows.get(&self.flow_key(self.config.remote)) else { return Ok(()); };
            if original.phase != Phase::SynSent { return Ok(()); }
            if segment.flags & ACK != 0 && segment.ack != original.seq { return Ok(()); }
            let mut candidate = Flow::new(self.config.source, peer, Phase::SynSent);
            candidate.udp = original.udp.clone();
            candidate.application = original.application;
            candidate.pending = original.pending.clone();
            if segment.flags & ACK == 0 {
                // The original SYN used a different destination port. Open this
                // observed tuple with its own SYN before sending the SYN-ACK.
                candidate.seq = candidate.isn.wrapping_add(1);
                let isn = candidate.isn;
                self.control(&mut candidate, SYN, isn)?;
            } else {
                candidate.isn = original.isn;
                candidate.seq = original.seq;
            }
            self.flows.insert(key, candidate);
        }
        if self.config.carrier == Carrier::TcpRaw && !self.flows.contains_key(&key) {
            if !self.config.server && peer != self.config.remote {
                return Ok(());
            }
            if self.observations.len() >= LIMIT && !self.observations.contains_key(&key) {
                return Ok(());
            }
            let observation = self.observations.entry(key).or_default();
            observation.at = Some(Instant::now());
            if segment.flags & SYN != 0 {
                observation.syn = Some(segment.seq);
                observation.ack = segment.seq.wrapping_add(1);
                if segment.flags & ACK != 0 {
                    observation.seq = Some(segment.ack);
                }
            } else if segment.flags & ACK != 0
                && observation
                    .syn
                    .is_some_and(|seq| segment.seq == seq.wrapping_add(1))
            {
                observation.seq = Some(segment.ack);
            }
            if segment.timestamp.is_some() {
                observation.timestamp = segment.timestamp;
            }
            return Ok(());
        }
        if self.config.server && segment.flags & (SYN | ACK | RST | FIN) == SYN
            && self.stale_mimic_flow(key)
        {
            self.flows.remove(&key);
        }
        if !self.flows.contains_key(&key) {
            if !self.config.server
                || multi_source
                || segment.flags & (SYN | ACK | RST | FIN) != SYN
                || !self.admit()
            {
                return Ok(());
            }
            let mut flow = Flow::new(segment.local, peer, Phase::SynReceived);
            if self.config.carrier == Carrier::Mimic
                && let Some(prior_isn) = self.recent_isn(key)
            {
                flow.isn = prior_isn;
            }
            flow.seq = flow.isn.wrapping_add(1);
            flow.ack = segment.seq.wrapping_add(1);
            flow.peer_scale = segment.scale;
            flow.peer_window = segment.window as u32;
            let isn = flow.isn;
            // A SYN can arrive from the actual mapped port before the offer
            // lists it. Give this tuple an outbound active open as well.
            if self.config.peer_ip.is_some() {
                self.control(&mut flow, SYN, isn)?;
            }
            self.control(&mut flow, SYN | ACK, isn)?;
            self.flows.insert(key, flow);
            return Ok(());
        }
        let mut flow = self.flows.remove(&key).unwrap();
        if segment.flags & (RST | FIN) != 0 {
            if (flow.prediction || self.config.peer_reflexive || self.config.peer_ip.is_some()) && flow.phase != Phase::Established {
                // A closed prediction candidate can reply before the agreed
                // peer's real SYN arrives. Keep the connection attempt alive.
                self.flows.insert(key, flow);
                return Ok(());
            }
            if !self.config.server {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "raw carrier peer closed",
                ));
            }
            return Ok(());
        }
        flow.last_received = Instant::now();
        if segment.flags & SYN != 0 {
            flow.peer_scale = segment.scale;
        }
        if self.config.carrier == Carrier::Mimic {
            flow.peer_window = (segment.window as u32) << flow.peer_scale;
        }
        if let Some((peer, echo)) = segment.timestamp {
            let own = flow
                .timestamp
                .map(|(_, own)| own.wrapping_add(flow.timestamp_at.elapsed().as_millis() as u32))
                .unwrap_or(echo);
            flow.timestamp = Some((peer, own));
            flow.timestamp_at = Instant::now();
        }
        match flow.phase {
            Phase::SynSent if segment.flags & (SYN | ACK) == SYN => {
                // Simultaneous open: both NATs may require an outbound SYN.
                // Keep our original ISN, so each NAT sees the expected ACK.
                flow.ack = segment.seq.wrapping_add(1);
                flow.phase = Phase::SynReceived;
                let isn = flow.isn;
                self.control(&mut flow, SYN | ACK, isn)?;
            }
            Phase::SynSent
                if segment.flags & (SYN | ACK) == SYN | ACK && segment.ack == flow.seq =>
            {
                flow.ack = segment.seq.wrapping_add(1);
                let seq = flow.seq;
                self.control(&mut flow, ACK, seq)?;
                self.establish(&mut flow).await?;
            }
            Phase::SynReceived
                if segment.flags & (SYN | ACK) == SYN | ACK
                    && segment.ack == flow.seq && segment.seq.wrapping_add(1) == flow.ack =>
            {
                let seq = flow.seq;
                self.control(&mut flow, ACK, seq)?;
                self.establish(&mut flow).await?;
            }
            Phase::SynReceived
                if segment.flags & SYN != 0 && segment.seq.wrapping_add(1) == flow.ack =>
            {
                let isn = flow.isn;
                self.control(&mut flow, SYN | ACK, isn)?;
            }
            Phase::SynReceived if (flow.prediction || self.config.peer_reflexive || self.config.peer_ip.is_some()) && segment.flags & (SYN | ACK) == SYN => {
                flow.ack = segment.seq.wrapping_add(1);
                let isn = flow.isn;
                self.control(&mut flow, SYN | ACK, isn)?;
            }
            Phase::SynReceived
                if segment.flags & ACK != 0
                    && segment.ack == flow.seq
                    && segment.seq == flow.ack =>
            {
                self.report_handshake(peer, 64, "received-final-ack", None);
                self.establish(&mut flow).await?;
            }
            Phase::Kernel if segment.flags & ACK != 0 => {
                if segment.flags & SYN != 0 {
                    flow.seq = segment.ack;
                    flow.ack = segment.seq.wrapping_add(1);
                } else {
                    flow.seq = segment.ack;
                    flow.ack = segment.seq;
                }
                if flow.writer.is_some() {
                    self.establish(&mut flow).await?;
                }
            }
            Phase::Established
                if self.config.carrier == Carrier::Mimic
                    && segment.flags & (SYN | ACK) == SYN | ACK
                    && segment.seq.wrapping_add(1) == flow.ack =>
            {
                // Retransmitted SYN-ACK after a lost final ACK. Reuse the
                // original handshake sequence even if business data was sent.
                let seq = flow.isn.wrapping_add(1);
                self.control(&mut flow, ACK, seq)?;
            }
            _ => {}
        }
        if flow.phase == Phase::Established && segment.flags & SYN == 0 && segment.flags & ACK != 0
        {
            let consumed = segment.seq.wrapping_add(segment.payload.len() as u32);
            let deliver = if self.config.carrier == Carrier::Mimic {
                if segment.seq == flow.ack.wrapping_sub(1) && segment.payload.len() < 2 {
                    let seq = flow.seq;
                    self.control(&mut flow, ACK, seq)?;
                    false
                } else if segment.payload.len() == 1 && segment.flags & PSH == 0 {
                    flow.ack = consumed;
                    let seq = flow.seq;
                    self.control(&mut flow, ACK, seq)?;
                    false
                } else {
                    segment.payload.len() >= 2 || segment.flags & PSH != 0
                }
            } else {
                segment.flags & PSH != 0 && !segment.payload.is_empty()
            };
            if deliver && segment.payload.len() <= MAX_DATAGRAM {
                flow.last_payload_received = flow.last_received;
                if after(consumed, flow.ack) || consumed == flow.ack {
                    flow.ack = consumed;
                }
                let carrier = self.config.carrier;
                let payload = if carrier == Carrier::Mimic {
                    Cow::Owned(mimic_decode(segment.payload))
                } else {
                    Cow::Borrowed(segment.payload)
                };
                let data = match flow.ipv6_datagrams(carrier) {
                    Some(datagrams) => datagrams.decode(&payload, Instant::now()),
                    None => Some(Cow::Borrowed(payload.as_ref())),
                };
                if let (Some(data), Some(udp)) = (data, &flow.udp) {
                    let send = async {
                        if self.config.server {
                            udp.send(&data).await
                        } else {
                            udp.send_to(&data, flow.application.unwrap()).await
                        }
                    };
                    if !matches!(
                        tokio::time::timeout(Duration::from_millis(20), send).await,
                        Ok(Ok(_))
                    ) {
                        self.dropped += 1;
                    }
                }
                // Always refresh the advertised window, even when the reverse
                // direction has no business data. Never wait for missing bytes.
                flow.received_since_window =
                    flow.received_since_window.saturating_add(segment.payload.len() as u32);
                if self.config.carrier == Carrier::Mimic && flow.received_since_window >= 65536 {
                    let seq = flow.seq;
                    self.control(&mut flow, ACK, seq)?;
                    flow.received_since_window = 0;
                }
            }
        }
        self.flows.insert(key, flow);
        Ok(())
    }
    fn punch(&mut self, peer: SocketAddr, hello: Vec<u8>, probe: Option<String>) -> io::Result<()> {
        self.punch_for_round(peer,hello,probe,None)
    }
    fn punch_for_round(&mut self, peer: SocketAddr, hello: Vec<u8>, probe: Option<String>, round: Option<&str>) -> io::Result<()> {
        if !self.config.server
            || peer.is_ipv4() != self.config.source.is_ipv4()
            || self.config.source.ip().is_unspecified()
            || self.config.peer_ip.is_some_and(|ip| peer.ip() != IpAddr::V4(ip))
            || self.config.control_peer.read().unwrap().map(SocketAddr::V4) == Some(peer)
            || hello.len() > 128
        {
            reject_probe(peer, probe, "invalid_or_protected_target", None);
            if let Some(id) = round { self.round_counts.command(id,peer,false,true); }
            return Ok(());
        }
        let key = self.flow_key(peer);
        // Empty TCP ACKs can outlive the old encrypted path across a restart.
        if self.stale_mimic_flow(key) {
            self.flows.remove(&key);
        }
        if probe.is_some() && self.config.carrier == Carrier::Mimic {
            self.handshake_stages.retain(|_, (at, _)| at.elapsed() < Duration::from_secs(45));
            if self.handshake_stages.len() < 32 || self.handshake_stages.contains_key(&key) {
                self.handshake_stages.insert(key, (Instant::now(), 0));
            }
        }
        if let Some(mut flow) = self.flows.remove(&key) {
            if let Some(id) = round {
                let stats = self.round_counts.command(id,peer,true,false);
                flow.track_round(id, stats);
            }
            if self.config.carrier == Carrier::Mimic && flow.phase != Phase::Established
                && let Some(id) = probe.as_ref() {
                flow.prediction = true;
                flow.probe_owner = Some(id.clone());
                flow.created = Instant::now();
                flow.retries = 0;
                let isn = flow.isn;
                if self.control(&mut flow, SYN, isn)? { report_syn(peer, id.clone()); }
                else { reject_probe(peer, probe, "submission_failed", None); }
            } else {
                reject_probe(peer, probe, "existing_flow", None);
            }
            if !hello.is_empty() {
                self.output(&mut flow, &hello)?;
            }
            self.flows.insert(key, flow);
            return Ok(());
        }
        if !self.admit() {
            reject_probe(peer, probe, "flow_limit", None);
            if let Some(id) = round { self.round_counts.command(id,peer,false,true); }
            return Ok(());
        }
        let mimic = self.config.carrier == Carrier::Mimic;
        let phase = if mimic { Phase::SynSent } else { Phase::Kernel };
        let mut flow = Flow::new(self.config.source, peer, phase);
        if let Some(id) = round {
            flow.track_round(id, self.round_counts.command(id, peer, false, false));
        }
        flow.pending = (!hello.is_empty()).then_some(hello);
        if mimic {
            flow.prediction = probe.is_some();
            flow.probe_owner = probe.clone();
            let isn = flow.isn;
            flow.seq = isn.wrapping_add(1);
            if self.control(&mut flow, SYN, isn)? {
                if let Some(id) = probe { report_syn(peer, id); }
            } else {
                reject_probe(peer, probe, "submission_failed", None);
            }
        } else {
            self.kernel_connect(flow.local, peer, flow.generation, probe, flow.stats.clone(), Duration::from_secs(8));
        }
        self.flows.insert(key, flow);
        Ok(())
    }

    async fn message(&mut self, message: Message) -> io::Result<()> {
        match message {
            Message::RoundPunch(peer, round, probe) => self.punch_for_round(peer, Vec::new(), probe, Some(&round))?,
            Message::ControlledPunch(req) => {
                if req.options.pacing_interval_ms > 0 {
                    if self.pending_punches.len() < BATCH_LIMIT {
                        self.pending_punches.push_back(req);
                    }
                } else {
                    self.start_controlled_punch(req)?;
                }
            }
            Message::PairProbe(peer, round, id) => {
                self.punch_for_round(peer, Vec::new(), Some(id.clone()),Some(&round))?;
                let key = self.flow_key(peer);
                if let Some(flow) = self.flows.get_mut(&key)
                    && flow.probe_owner.as_deref() == Some(&id) {
                    flow.probe_owner = Some(round);
                }
            }
            Message::DiscardPairProbe(peer, round, id) => {
                let key = self.flow_key(peer);
                // An ACK alone can create a bridge. Preserve a flow already delivering
                // application payload, even if a delayed pairing retry arrives.
                if self.config.carrier == Carrier::Mimic && self.flows.get(&key).is_none_or(|flow|
                    flow.probe_owner.as_deref() == Some(&round) &&
                        (flow.phase != Phase::Established || flow.last_payload_received <= flow.created)) {
                    self.flows.remove(&key);
                    self.observations.remove(&key);
                    self.handshake_stages.remove(&key);
                }
                event(json!({"event":"pair-probe-discarded","abi":1,"peer":peer,"id":id}));
            }
            Message::Protect(peer, id) => {
                self.device.protect_tcp_peer(peer)?;
                *self.config.control_peer.write().unwrap() = Some(peer);
                event(json!({"event":"protected","abi":1,"peer":peer.to_string(),"id":id}));
            }
            Message::Punch(peer, hello) => self.punch(peer, hello, None)?,
            Message::Probe(peer, id) => self.punch(peer, Vec::new(), Some(id))?,
            Message::Client(source, data) => {
                if self.application.is_some_and(|app| app != source) {
                    return Ok(());
                }
                self.application = Some(source);
                let peer = self.config.remote;
                let key = self.flow_key(peer);
                if let Some(mut flow) = self.flows.remove(&key) {
                    self.output(&mut flow, &data)?;
                    self.flows.insert(key, flow);
                } else {
                    let phase = if self.config.carrier == Carrier::Mimic {
                        Phase::SynSent
                    } else {
                        Phase::Kernel
                    };
                    let mut flow = Flow::new(self.config.source, peer, phase);
                    flow.udp = self.udp.clone();
                    flow.application = Some(source);
                    flow.pending = Some(data);
                    if self.config.carrier == Carrier::Mimic {
                        flow.seq = flow.isn.wrapping_add(1);
                        let isn = flow.isn;
                        self.control(&mut flow, SYN, isn)?;
                    } else {
                        self.kernel_connect(flow.local, peer, flow.generation, None, flow.stats.clone(), Duration::from_secs(8));
                    }
                    self.flows.insert(key, flow);
                }
            }
            Message::Output(key, generation, data) => {
                if let Some(mut flow) = self.flows.remove(&key) {
                    if flow.generation == generation {
                        self.output(&mut flow, &data)?;
                    }
                    self.flows.insert(key, flow);
                }
            }
            Message::ConnectFailed(key,generation,reason) => {
                let (_, peer) = key;
                event(json!({"event":"kernel-connect-failed","peer":peer.to_string(),"reason":reason}));
                if self.flows.get(&key).is_some_and(|f|f.generation==generation&&f.writer.is_none()) {
                    self.flows.remove(&key);self.observations.remove(&key);
                    if !self.config.server{return Err(io::Error::other(reason));}
                }
            },
            Message::Closed(key,generation) => {
                let (_, peer) = key;
                if !self.flows.get(&key).is_some_and(|flow|flow.generation==generation){return Ok(());}
                event(json!({"event":"kernel-stream-closed","peer":peer.to_string()}));
                self.flows.remove(&key);
                if !self.config.server {
                    return Err(io::Error::other("kernel TCP association closed"));
                }
            }
            Message::Connected(peer, generation, stream) => {
                let local = stream.local_addr()?;
                let key = (local.port(), peer);
                if generation.is_some_and(|expected|!self.flows.get(&key).is_some_and(|flow|flow.generation==expected)) {return Ok(());}

                // No kernel application data is sent. Abortive close avoids a
                // suppressed FIN lingering on the shared listening port after
                // a carrier restart; raw RST notification is handled separately.
                socket2::SockRef::from(&stream).set_linger(Some(Duration::ZERO))?;
                socket2::SockRef::from(&stream).set_recv_buffer_size(65536)?;
                if self.config.server && !self.flows.contains_key(&key) && !self.admit() {
                    return Ok(());
                }
                let mut flow = self
                    .flows
                    .remove(&key)
                    .unwrap_or_else(|| Flow::new(local, peer, Phase::Kernel));
                if flow.writer.is_some() {
                    self.flows.insert(key,flow);
                    return Ok(());
                }
                flow.local = local;
                event(json!({"event":"kernel-connected","peer":peer.to_string(),"phase":format!("{:?}",flow.phase),"seq":flow.seq,"ack":flow.ack,"active":generation.is_some()}));
                let generation=flow.generation;
                let (read, write) = stream.into_split();
                flow.writer = Some(write);
                let tx = self.tx.clone();
                flow.reader = Some(tokio::spawn(async move {
                    let mut read = read;
                    let mut sink = [0u8; 8192];
                    while let Ok(size) = read.read(&mut sink).await {
                        if size == 0 {
                            break;
                        }
                    }
                    let _ = tx.send(Message::Closed(key,generation)).await;
                }));
                if let Some(observation) = self.observations.remove(&key) {
                    if let Some(seq) = observation.seq {
                        flow.seq = seq;
                        flow.ack = observation.ack;
                        flow.timestamp = observation.timestamp;
                        self.establish(&mut flow).await?;
                    }
                }
                // The inbound SYN-ACK can be captured before the connect task
                // completes; a client flow records it in Phase::Kernel above.
                if flow.phase == Phase::Kernel && flow.ack != 0 {
                    self.establish(&mut flow).await?;
                }
                self.flows.insert(key, flow);
            }
        }
        Ok(())
    }
    fn kernel_connect(&mut self, local: SocketAddr, peer: SocketAddr, generation: u64, mut probe: Option<String>,
        stats: crate::round_counts::Observations, wait: Duration,
    ) -> tokio::task::AbortHandle {
        let tx = self.tx.clone();
        let assisted = local == self.config.source && self.config.protected_tcp_peer.is_some();
        let task = tokio::spawn(async move {
            let result=async {
                let socket=tcp_socket(local, assisted)?;
                // Tokio calls the nonblocking system connect on the first poll.
                // Report that submission only when the kernel accepted the open.
                let mut connect = std::pin::pin!(socket.connect(peer));
                let connect = std::future::poll_fn(|cx| {
                    let result = std::future::Future::poll(connect.as_mut(), cx);
                    if !matches!(&result, std::task::Poll::Ready(Err(_))) { stats.mark(crate::round_counts::SYN); }
                    if !matches!(&result, std::task::Poll::Ready(Err(_)))
                        && let Some(id) = probe.take()
                    {
                        report_syn(peer, id);
                    }
                    result
                });
                let stream=tokio::time::timeout(wait,connect).await
                    .map_err(|_|io::Error::new(io::ErrorKind::TimedOut,"kernel TCP handshake deadline"))??;
                prepare_system(&stream)?;Ok::<_,io::Error>(stream)
            }.await;
            let message=match result{Ok(stream)=>{
                stats.mark(crate::round_counts::RESPONSE);
                Message::Connected(peer,Some(generation),stream)
            },Err(error)=>{
                if error.kind() == io::ErrorKind::TimedOut { stats.mark(crate::round_counts::TIMEOUT); }
                reject_probe(peer, probe, "kernel_connect", error.raw_os_error());
                Message::ConnectFailed((local.port(), peer),generation,error.to_string())
            }};
            let _=tx.send(message).await;
        });
        let abort = task.abort_handle();
        self.tasks.push(task);
        abort
    }
    fn tick(&mut self) -> io::Result<()> {
        self.round_counts.flush(false);
        self.rounds.retain(|_, r| r.last_command.elapsed() < Duration::from_secs(45));
        self.tasks.retain(|task|!task.is_finished());
        let now = Instant::now();
        let coordinated = self.config.peer_reflexive || self.config.peer_ip.is_some();
        self.observations.retain(|_, o| {
            o.at.is_some_and(|at| now.duration_since(at) < Duration::from_secs(10))
        });
        let keys = self.flows.keys().copied().collect::<Vec<_>>();
        for key in keys {
            let mut flow = self.flows.remove(&key).unwrap();
            let coordinated = coordinated || flow.prediction;
            let expired = if flow.phase == Phase::Established {
                flow.last_received.elapsed() > Duration::from_secs(180)
            } else if let Some(deadline) = flow.deadline {
                flow.created.elapsed() >= deadline
            } else {
                flow.created.elapsed() > Duration::from_secs(if coordinated {40} else {10})
            };
            if expired {
                if flow.phase != Phase::Established { flow.stats.mark(crate::round_counts::TIMEOUT); }
                if !self.config.server
                    && (!self.config.peer_reflexive || flow.phase == Phase::Established || self.flows.is_empty())
                {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "raw carrier peer deadline",
                    ));
                }
                continue;
            }
            if matches!(flow.phase, Phase::SynSent | Phase::SynReceived)
                && flow.retry_at.elapsed() >= flow.retry_interval
            {
                let exhausted = match flow.max_syn_attempts {
                    Some(limit) if flow.phase == Phase::SynSent => usize::from(flow.retries) + 1 >= usize::from(limit),
                    _ => flow.retries >= if coordinated { 18 } else { 3 },
                };
                if exhausted {
                    flow.stats.mark(crate::round_counts::TIMEOUT);
                    if !self.config.server && (!self.config.peer_reflexive || self.flows.is_empty()) {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "Mimic handshake deadline",
                        ));
                    }
                    continue;
                }
                let flags = if flow.phase == Phase::SynSent {
                    SYN
                } else {
                    SYN | ACK
                };
                let isn = flow.isn;
                self.control(&mut flow, flags, isn)?;
                flow.retries += 1;
                flow.retry_at = now;
            } else if flow.phase == Phase::Established
                && self.config.carrier == Carrier::Mimic
                && flow.last_sent.elapsed() > Duration::from_secs(20)
            {
                let seq = flow.seq.wrapping_sub(1);
                self.control(&mut flow, ACK, seq)?;
            }
            self.flows.insert(key, flow);
        }
        Ok(())
    }
}

fn reject_probe(peer: SocketAddr, id: Option<String>, reason: &str, errno: Option<i32>) {
    if let Some(id) = id {
        event(json!({"event":"probe-rejected","abi":1,"peer":peer,"id":id,"reason":reason,"errno":errno}));
    }
}

fn report_syn(peer: SocketAddr, id: String) {
    let submitted = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_micros() as u64;
    event(json!({"event":"syn-sent","abi":1,"peer":peer,"id":id,"submittedUs":submitted}));
}
