use crate::{Config, event, packet::*, udp_endpoint};
use fake_tcp::{
    datagram::{IPV6_MIN_MTU, Ipv6Datagrams},
    tun::TunDevice,
};
use serde_json::json;
use std::{
    borrow::Cow,
    collections::{HashMap, VecDeque},
    io,
    net::{IpAddr, SocketAddr, SocketAddrV4},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    net::UdpSocket,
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
    opening_ttl: Option<u8>,
}

impl MimicPunchOptions {
    fn is_controlled_batch(self) -> bool {
        self.suppress_timeout_rst
            && self.cancel_pending_on_established
            && self.max_syn_attempts.is_some_and(|n| (1..=2).contains(&n))
    }

    fn valid(self) -> bool {
        self.local_port.is_none_or(|p| p >= 1024)
            && self.opening_ttl.is_none_or(|ttl| (1..=8).contains(&ttl))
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
        if let Some(v) = fields.remove("opening_ttl") {
            options.opening_ttl = Some(u8::try_from(v.as_u64()?).ok()?);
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
    Established,
}
struct Flow {
    opening_ttl: Option<u8>,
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
    pump: Option<JoinHandle<()>>,
    opened: bool,
    prediction: bool,
    probe_owner: Option<String>,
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
            opening_ttl: None,
            pump: None,
            opened: false,
            prediction: false,
            probe_owner: None,
        }
    }

    fn track_round(&mut self, round_id: &str, stats: crate::round_counts::Observations) {
        if self.round_id.is_none()
            && let crate::round_counts::Observations::Tracked(..) = stats
        {
            self.stats = stats;
            self.round_id = Some(round_id.to_owned());
        }
    }

    fn ipv6_datagrams(&mut self) -> Option<&mut Ipv6Datagrams> {
        if self.local.is_ipv4() {
            return None;
        }
        let local = self.local;
        let datagrams = self.ipv6_datagrams.get_or_insert_with(|| {
            Box::new(Ipv6Datagrams::new(IPV6_MIN_MTU - 60, max_datagram(local)))
        });
        Some(datagrams.as_mut())
    }
}
impl Drop for Flow {
    fn drop(&mut self) {
        if let Some(task) = self.pump.take() {
            task.abort();
        }
        if self.opened
            && let Some(udp) = &self.udp
            && let Ok(endpoint) = udp.local_addr()
        {
            event(json!({"event":"peer-closed","abi":1,"udp":endpoint.to_string()}));
        }
    }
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
                    (flow.local, flow.remote),
                    (flow.seq, flow.ack),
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
pub async fn run(config: Config) -> io::Result<()> {
    let gone = crate::parent::watch(config.parent)?;
    let (mut commands, input) = input_commands()?;
    let device = crate::platform::open(&config)?;
    let (tx, rx) = mpsc::channel(512);
    let mut engine = Engine {
        config: config.clone(),
        device: device.clone(),
        flows: HashMap::new(),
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
    if !config.server {
        let udp = Arc::new(udp_endpoint()?);
        let pump = udp.clone();
        let limit = max_datagram(config.source);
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
        json!({"event":"ready","abi":1,"carrier":"mimic","backend":device.name(),"role":if config.server{"server"}else{"client"},"pid":std::process::id(),"source":config.source.to_string(),"udp":engine.udp.as_ref().and_then(|s|s.local_addr().ok()).map(|s|s.to_string()),"synConfirmation":true,"roundSummary":1,"punchOptions":true,"multiSourcePort":true,"openingTtl":1}),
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
        let blocked = !self.config.server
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
        let limit = if options.is_controlled_batch() { BATCH_LIMIT } else { LIMIT };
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
        let mut flow = Flow::new(local, peer, Phase::SynSent);
        flow.opening_ttl = options.opening_ttl;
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
        self.flows.get(&key).is_some_and(|flow| {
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
        } else {
            (MIMIC_WINDOW >> MIMIC_SCALE) as u16
        };
        let opening_ttl = if flags == SYN { flow.opening_ttl.take() } else { None };
        let packet = build_with_ttl(
            (flow.local, flow.remote),
            (seq, flow.ack),
            flags,
            window,
            options,
            data,
            opening_ttl,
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
        if data.is_empty() || data.len() > max_datagram(flow.local) {
            return Ok(());
        }
        if flow.phase != Phase::Established {
            if flow.pending.is_none() {
                flow.pending = Some(data.to_vec());
            }
            return Ok(());
        }
        let (first, last) = if let Some(datagrams) = flow.ipv6_datagrams() {
            let Some((first, last)) = datagrams.encode(data) else {
                return Ok(());
            };
            (Cow::Owned(first), last)
        } else {
            (Cow::Borrowed(data), None)
        };
        let wire_len = (first.len() + last.as_ref().map_or(0, Vec::len)) as u32;
        if flow.peer_window < wire_len {
            // Probe the window and discard the datagram without queuing a partial send.
            self.dropped += 1;
            let seq = flow.seq.wrapping_sub(1);
            return self.send(flow, ACK, seq, &[], &[0]).map(|_| ());
        }
        for part in std::iter::once(first.as_ref()).chain(last.as_deref()) {
            let payload = mimic_encode(part);
            // PSH preserves data segment boundaries through virtual-NIC offloads.
            let seq = flow.seq;
            self.send(flow, ACK | PSH, seq, &[], &payload)?;
            flow.seq = seq.wrapping_add(payload.len() as u32);
        }
        flow.peer_window -= wire_len;
        Ok(())
    }
    async fn establish(&mut self, flow: &mut Flow) -> io::Result<()> {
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
            let limit = max_datagram(flow.local);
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
        } else if self.config.peer_ip.is_some_and(|ip| flow.remote.ip() == IpAddr::V4(ip))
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
            if let Some(prior_isn) = self.recent_isn(key) {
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
        flow.peer_window = (segment.window as u32) << flow.peer_scale;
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
            Phase::Established
                if segment.flags & (SYN | ACK) == SYN | ACK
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
            let deliver = if segment.seq == flow.ack.wrapping_sub(1) && segment.payload.len() < 2 {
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
            };
            if deliver && segment.payload.len() <= MAX_DATAGRAM {
                flow.last_payload_received = flow.last_received;
                if after(consumed, flow.ack) || consumed == flow.ack {
                    flow.ack = consumed;
                }
                let payload = mimic_decode(segment.payload);
                let data = match flow.ipv6_datagrams() {
                    Some(datagrams) => datagrams.decode(&payload, Instant::now()),
                    None => Some(Cow::Borrowed(payload.as_slice())),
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
                if flow.received_since_window >= 65536 {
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
        if probe.is_some() {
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
            if flow.phase != Phase::Established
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
        let mut flow = Flow::new(self.config.source, peer, Phase::SynSent);
        if let Some(id) = round {
            flow.track_round(id, self.round_counts.command(id, peer, false, false));
        }
        flow.pending = (!hello.is_empty()).then_some(hello);
        flow.prediction = probe.is_some();
        flow.probe_owner = probe.clone();
        let isn = flow.isn;
        flow.seq = isn.wrapping_add(1);
        if self.control(&mut flow, SYN, isn)? {
            if let Some(id) = probe { report_syn(peer, id); }
        } else {
            reject_probe(peer, probe, "submission_failed", None);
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
                if self.flows.get(&key).is_none_or(|flow|
                    flow.probe_owner.as_deref() == Some(&round) &&
                        (flow.phase != Phase::Established || flow.last_payload_received <= flow.created)) {
                    self.flows.remove(&key);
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
                    let mut flow = Flow::new(self.config.source, peer, Phase::SynSent);
                    flow.udp = self.udp.clone();
                    flow.application = Some(source);
                    flow.pending = Some(data);
                    flow.seq = flow.isn.wrapping_add(1);
                    let isn = flow.isn;
                    self.control(&mut flow, SYN, isn)?;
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
        }
        Ok(())
    }
    fn tick(&mut self) -> io::Result<()> {
        self.round_counts.flush(false);
        self.rounds.retain(|_, r| r.last_command.elapsed() < Duration::from_secs(45));
        self.tasks.retain(|task|!task.is_finished());
        let now = Instant::now();
        let coordinated = self.config.peer_reflexive || self.config.peer_ip.is_some();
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

#[cfg(test)]
mod tests;
