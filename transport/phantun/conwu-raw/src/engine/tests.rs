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
async fn ipv6_mimic_reassembles_full_datagrams_at_the_minimum_mtu() {
    let local = "[2001:db8::1]:41421".parse().unwrap();
    let remote = "[2001:db8::2]:41420".parse().unwrap();
    let datagram: Vec<_> = (0..1344).map(|index| index as u8).collect();
    let (mut sender, wire) = fixture(false, remote);
    sender.config.source = local;
    let mut flow = Flow::new(local, remote, Phase::Established);
    sender.output(&mut flow, &datagram).unwrap();

    let packets = wire.packets();
    assert_eq!(packets.len(), 2);
    assert_eq!(packets[0].len(), IPV6_MIN_MTU);
    assert!(packets[1].len() <= IPV6_MIN_MTU);
    let first = parse(&packets[0]).unwrap();
    let last = parse(&packets[1]).unwrap();
    assert_eq!(last.seq, first.seq.wrapping_add(first.payload.len() as u32));

    let application = udp_endpoint().unwrap();
    let udp = udp_endpoint().unwrap();
    udp.connect(application.local_addr().unwrap())
        .await
        .unwrap();
    let (mut receiver, _) = fixture(true, application.local_addr().unwrap());
    receiver.config.source = remote;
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

    let wrong_syn = build((unrelated, local), (41, 0), SYN, 65535, &[], &[]);
    guest.incoming(parse(&wrong_syn).unwrap()).await.unwrap();
    guest.punch(unrelated, Vec::new(), None).unwrap();
    assert!(guest.flows.is_empty());
    assert!(wire.packets().is_empty());

    guest.punch(expected, Vec::new(), None).unwrap();
    let registered_probe = wire.packets();
    assert_eq!(registered_probe.len(), 1);
    assert_eq!(parse(&registered_probe[0]).unwrap().local, expected);
    let first_syn = build((actual, local), (41, 0), SYN, 65535, &[], &[]);
    guest.incoming(parse(&first_syn).unwrap()).await.unwrap();
    let responses = wire.packets();
    // A TCP-aware gateway only accepts the reply after this outbound SYN.
    let [active_open, response] = responses.as_slice() else {
        panic!("missing active open on the observed tuple")
    };
    let active_open = parse(active_open).unwrap();
    let syn_ack = parse(response).unwrap();
    assert_eq!(
        (active_open.flags, active_open.local, active_open.seq),
        (SYN, actual, syn_ack.seq)
    );
    assert_eq!(syn_ack.flags & (SYN | ACK), SYN | ACK);
    assert_eq!(syn_ack.ack, 42);
    let refused = build(
        (actual, local),
        (0, syn_ack.seq.wrapping_add(1)),
        RST | ACK,
        0,
        &[],
        &[],
    );
    guest.incoming(parse(&refused).unwrap()).await.unwrap();
    // The offer can arrive after the ordinary listener's ten-second cutoff.
    guest.flows.get_mut(&actual_key).unwrap().created -= Duration::from_secs(12);
    guest.tick().unwrap();
    assert_eq!(guest.flows[&actual_key].phase, Phase::SynReceived);
    let ack = build(
        (actual, local),
        (42, syn_ack.seq.wrapping_add(1)),
        ACK,
        65535,
        &[],
        &[],
    );
    guest.incoming(parse(&ack).unwrap()).await.unwrap();
    assert!(guest.flows[&actual_key].phase == Phase::Established);
    assert!(guest.flows[&actual_key].udp.is_some());
    let payload = mimic_encode(&[31; 64]);
    let data = build(
        (actual, local),
        (42, syn_ack.seq.wrapping_add(1)),
        ACK | PSH,
        65535,
        &[],
        &payload,
    );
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
    host.message(Message::PairProbe(stale, "old".into(), "receipt-1".into()))
        .await
        .unwrap();
    host.punch(healthy, vec![], Some("other".into())).unwrap();
    wire.packets();
    host.message(Message::DiscardPairProbe(stale, "other".into(), "1".into()))
        .await
        .unwrap();
    assert!(host.flows.contains_key(&stale_key));
    host.flows.get_mut(&stale_key).unwrap().phase = Phase::Established;
    host.message(Message::DiscardPairProbe(stale, "old".into(), "2".into()))
        .await
        .unwrap();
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
    host.message(Message::DiscardPairProbe(
        healthy,
        "other".into(),
        "3".into(),
    ))
    .await
    .unwrap();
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
    host.message(Message::RoundPunch(peer, initial.clone(), None))
        .await
        .unwrap();
    host.message(Message::RoundPunch(peer, later.clone(), None))
        .await
        .unwrap();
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
    let reset = build(
        (peer, host.config.source),
        (0, isn.wrapping_add(1)),
        RST | ACK,
        0,
        &[],
        &[],
    );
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
    host.message(Message::Output(
        key,
        host.flows[&key].generation,
        vec![33; 79],
    ))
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
    host.message(Message::Punch(guest.config.source, vec![]))
        .await
        .unwrap();
    let host_syn = hostwire.packets().pop().unwrap();
    guest
        .message(Message::Client(
            application.local_addr().unwrap(),
            vec![57; 91],
        ))
        .await
        .unwrap();
    let guest_syn = guestwire.packets().pop().unwrap();
    host.incoming(parse(&guest_syn).unwrap()).await.unwrap();
    guest.incoming(parse(&host_syn).unwrap()).await.unwrap();
    let host_synack = hostwire.packets().pop().unwrap();
    let guest_synack = guestwire.packets().pop().unwrap();
    assert_eq!(
        parse(&host_syn).unwrap().seq,
        parse(&host_synack).unwrap().seq
    );
    assert_eq!(
        parse(&guest_syn).unwrap().seq,
        parse(&guest_synack).unwrap().seq
    );
    host.incoming(parse(&guest_synack).unwrap()).await.unwrap();
    guest.incoming(parse(&host_synack).unwrap()).await.unwrap();
    for packet in guestwire.packets() {
        host.incoming(parse(&packet).unwrap()).await.unwrap();
    }
    for packet in hostwire.packets() {
        guest.incoming(parse(&packet).unwrap()).await.unwrap();
    }
    assert_eq!(receive(&target).await, vec![57; 91]);
    let peer = guest.config.source;
    let key = host.flow_key(peer);
    host.message(Message::Output(
        key,
        host.flows[&key].generation,
        vec![71; 83],
    ))
    .await
    .unwrap();
    guest
        .incoming(parse(&hostwire.packets().pop().unwrap()).unwrap())
        .await
        .unwrap();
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
    host.flows
        .insert(key, Flow::new(host.config.source, peer, Phase::Established));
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
            host.message(Message::Punch(peer, Vec::new()))
                .await
                .unwrap();
            assert_eq!(host.flows[&key].phase, Phase::SynSent);
        }
        let greeting = vec![57; 91];
        guest
            .message(Message::Punch(host.config.source, greeting.clone()))
            .await
            .unwrap();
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
        host.message(Message::Output(key, old_generation, vec![77; 91]))
            .await
            .unwrap();
        assert!(host_wire.packets().is_empty());
    }
}
#[tokio::test]
async fn assisted_two_listeners_send_greetings_only_after_handshake() {
    let target_a = udp_endpoint().unwrap();
    let target_b = udp_endpoint().unwrap();
    let (mut a, wire_a) = fixture(true, target_a.local_addr().unwrap());
    let (mut b, wire_b) = fixture(true, target_b.local_addr().unwrap());
    b.config.source = "198.18.0.2:41421".parse().unwrap();
    a.message(Message::Punch(b.config.source, vec![31; 84]))
        .await
        .unwrap();
    b.message(Message::Punch(a.config.source, vec![47; 84]))
        .await
        .unwrap();
    let syn_a = wire_a.packets().pop().unwrap();
    let syn_b = wire_b.packets().pop().unwrap();
    assert!(parse(&syn_a).unwrap().payload.is_empty() && parse(&syn_b).unwrap().payload.is_empty());
    a.incoming(parse(&syn_b).unwrap()).await.unwrap();
    b.incoming(parse(&syn_a).unwrap()).await.unwrap();
    for _ in 0..4 {
        for packet in wire_a.packets() {
            b.incoming(parse(&packet).unwrap()).await.unwrap();
        }
        for packet in wire_b.packets() {
            a.incoming(parse(&packet).unwrap()).await.unwrap();
        }
    }
    assert_eq!(receive(&target_a).await, vec![47; 84]);
    assert_eq!(receive(&target_b).await, vec![31; 84]);
    let key = a.flow_key(b.config.source);
    let before = a.flows[&key].isn;
    a.message(Message::Punch(b.config.source, vec![59; 84]))
        .await
        .unwrap();
    assert_eq!(a.flows[&key].isn, before);
    for packet in wire_a.packets() {
        b.incoming(parse(&packet).unwrap()).await.unwrap();
    }
    assert_eq!(receive(&target_b).await, vec![59; 84]);
}
#[tokio::test]
async fn reflexive_port_learning_requires_handshake_and_freezes_after_establishment() {
    let application = Arc::new(udp_endpoint().unwrap());
    let (mut guest, wire) = fixture(false, "127.0.0.1:12345".parse().unwrap());
    guest.config.peer_reflexive = true;
    guest.udp = Some(Arc::new(udp_endpoint().unwrap()));
    guest
        .message(Message::Client(
            application.local_addr().unwrap(),
            vec![5; 80],
        ))
        .await
        .unwrap();
    let syn = wire.packets().pop().unwrap();
    let expected_ack = parse(&syn).unwrap().seq.wrapping_add(1);
    let refused = build(
        (guest.config.remote, guest.config.source),
        (0, expected_ack),
        RST | ACK,
        0,
        &[],
        &[],
    );
    guest.incoming(parse(&refused).unwrap()).await.unwrap();
    assert!(
        guest
            .flows
            .contains_key(&guest.flow_key(guest.config.remote))
    );
    let alternate = SocketAddr::new(guest.config.remote.ip(), 49921);
    let alternate_key = guest.flow_key(alternate);
    let invalid = build(
        (alternate, guest.config.source),
        (77, expected_ack.wrapping_add(1)),
        SYN | ACK,
        65535,
        &[],
        &[],
    );
    guest.incoming(parse(&invalid).unwrap()).await.unwrap();
    assert_eq!(guest.flows.len(), 1);
    let wrong_ip = build(
        ("198.18.0.9:49921".parse().unwrap(), guest.config.source),
        (77, 0),
        SYN,
        65535,
        &[],
        &[],
    );
    guest.incoming(parse(&wrong_ip).unwrap()).await.unwrap();
    assert_eq!(guest.flows.len(), 1);
    let inbound = build(
        (alternate, guest.config.source),
        (77, 0),
        SYN,
        65535,
        &[],
        &[],
    );
    guest.incoming(parse(&inbound).unwrap()).await.unwrap();
    let packets = wire.packets();
    assert_eq!(packets.len(), 2);
    let reverse = parse(&packets[0]).unwrap();
    let syn_ack = parse(&packets[1]).unwrap();
    assert_eq!((reverse.local, reverse.flags), (alternate, SYN));
    assert_eq!(
        (syn_ack.local, syn_ack.flags, syn_ack.seq),
        (alternate, SYN | ACK, reverse.seq)
    );
    assert!(guest.flows[&alternate_key].phase == Phase::SynReceived);
    assert_ne!(
        guest.config.remote, alternate,
        "a SYN alone cannot select the peer"
    );
    let rejected = guest.config.remote;
    let rejected_key = guest.flow_key(rejected);
    guest.flows.get_mut(&rejected_key).unwrap().created -= Duration::from_secs(41);
    guest.tick().unwrap();
    assert!(!guest.flows.contains_key(&rejected_key));
    let ack = build(
        (alternate, guest.config.source),
        (78, reverse.seq.wrapping_add(1)),
        ACK,
        65535,
        &[],
        &[],
    );
    guest.incoming(parse(&ack).unwrap()).await.unwrap();
    assert_eq!(guest.config.remote, alternate);
    assert_eq!(guest.flows.len(), 1, "obsolete candidates are removed");
    assert!(guest.flows[&alternate_key].phase == Phase::Established);
    let other = SocketAddr::new(alternate.ip(), 49922);
    let late = build((other, guest.config.source), (91, 0), SYN, 65535, &[], &[]);
    guest.incoming(parse(&late).unwrap()).await.unwrap();
    assert_eq!(guest.config.remote, alternate);
    assert_eq!(
        guest.flows.len(),
        1,
        "an established peer cannot be moved by another SYN"
    );
}
#[tokio::test]
async fn pending_admission_and_unowned_packets() {
    let (mut host, wire) = fixture(true, "127.0.0.1:12345".parse().unwrap());
    for index in 0..200 {
        let remote = SocketAddr::new("198.18.0.2".parse().unwrap(), 42000 + index);
        let syn = build(
            (remote, host.config.source),
            (index as u32, 0),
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
        (
            "198.18.0.3:42001".parse().unwrap(),
            "198.18.0.1:9999".parse().unwrap(),
        ),
        (0, 0),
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
        opener
            .start_controlled_punch(QueuedPunch {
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
                    opening_ttl: Some(3),
                },
            })
            .unwrap();
    }
    assert_eq!(opener.flows.len(), 4);
    let syns = wire.packets();
    assert_eq!(syns.len(), 4);
    assert!(syns.iter().all(|syn| syn[8] == 3));
    let winning_local = SocketAddr::new(opener.config.source.ip(), 40002);
    let seq2 = opener.flows[&(40002, remote)].seq;
    let synack = build(
        (remote, winning_local),
        (900, seq2),
        SYN | ACK,
        65535,
        &[],
        &[],
    );
    opener.incoming(parse(&synack).unwrap()).await.unwrap();
    assert_eq!(opener.flows.len(), 1);
    assert_eq!(opener.flows[&(40002, remote)].phase, Phase::Established);
    let out = wire.packets();
    assert!(out.iter().all(|pkt| parse(pkt).unwrap().flags & RST == 0));
    assert!(
        out.iter()
            .filter(|pkt| parse(pkt).unwrap().flags != SYN)
            .all(|pkt| pkt[8] == 64)
    );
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
        opening_ttl: None,
    };
    sprayer
        .start_controlled_punch(QueuedPunch {
            peer,
            hello: Vec::new(),
            round: Some(r1),
            probe: None,
            options: opts,
        })
        .unwrap();
    let r1_isn = parse(&wire.packets()[0]).unwrap().seq;
    sprayer.flows.clear();

    let inbound_syn = build(
        (peer, sprayer.config.source),
        (700, 0),
        SYN,
        65535,
        &[],
        &[],
    );
    sprayer
        .incoming(parse(&inbound_syn).unwrap())
        .await
        .unwrap();
    let replies = wire.packets();
    assert_eq!(replies.len(), 2);
    assert_eq!(parse(&replies[0]).unwrap().seq, r1_isn);
    assert_eq!(parse(&replies[1]).unwrap().seq, r1_isn);

    let ack = build(
        (peer, sprayer.config.source),
        (701, r1_isn.wrapping_add(1)),
        ACK,
        65535,
        &[],
        &[],
    );
    sprayer.incoming(parse(&ack).unwrap()).await.unwrap();
    assert_eq!(
        sprayer.flows[&sprayer.flow_key(peer)].phase,
        Phase::Established
    );

    sprayer
        .start_controlled_punch(QueuedPunch {
            peer: other,
            hello: Vec::new(),
            round: Some(r2),
            probe: None,
            options: opts,
        })
        .unwrap();
    assert!(wire.packets().is_empty());
    assert!(!sprayer.flows.contains_key(&sprayer.flow_key(other)));
}
