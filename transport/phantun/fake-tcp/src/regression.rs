use super::*;
use std::io;

struct Memory {
    send: flume::Sender<Vec<u8>>,
    receive: flume::Receiver<Vec<u8>>,
    fail_send: std::sync::atomic::AtomicBool,
    fail_try_send: std::sync::atomic::AtomicBool,
}
#[async_trait::async_trait]
impl TunDevice for Memory {
    async fn recv(&self, buffer: &mut [u8]) -> io::Result<usize> {
        let packet = self.receive.recv_async().await.map_err(io::Error::other)?;
        buffer[..packet.len()].copy_from_slice(&packet);
        Ok(packet.len())
    }
    async fn send(&self, buffer: &[u8]) -> io::Result<usize> {
        if self.fail_send.swap(false, Ordering::Relaxed) {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        self.send
            .send_async(buffer.to_vec())
            .await
            .map_err(io::Error::other)?;
        Ok(buffer.len())
    }
    fn try_send(&self, buffer: &[u8]) -> io::Result<()> {
        if self.fail_try_send.swap(false, Ordering::Relaxed) {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        self.send
            .try_send(buffer.to_vec())
            .map_err(io::Error::other)
    }
    fn name(&self) -> String {
        "isolated-memory".into()
    }
}

fn pair() -> (Stack, Stack, flume::Sender<Vec<u8>>) {
    let (client, server, inject, _) = pair_with_device();
    (client, server, inject)
}

fn pair_with_device() -> (Stack, Stack, flume::Sender<Vec<u8>>, Arc<Memory>) {
    let (to_server, server_rx) = flume::bounded(2048);
    let (to_client, client_rx) = flume::bounded(2048);
    let client = Arc::new(Memory {
        send: to_server.clone(),
        receive: client_rx,
        fail_send: false.into(),
        fail_try_send: false.into(),
    });
    let server = Arc::new(Memory {
        send: to_client,
        receive: server_rx,
        fail_send: false.into(),
        fail_try_send: false.into(),
    });
    (
        Stack::new(vec![client], "192.0.2.1".parse().unwrap(), None),
        Stack::new(vec![server.clone()], "192.0.2.2".parse().unwrap(), None),
        to_server,
        server,
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_full_peer_queue_does_not_block_another_peer() {
    let (mut client, mut server, _) = pair();
    server.listen(40002);
    let (busy, _unread) = connect(&mut client, &mut server, 42000).await;
    for _ in 0..512 {
        busy.send(b"unread").await.unwrap();
    }
    let (healthy, receiver) = connect(&mut client, &mut server, 42001).await;
    healthy.send(b"independent").await.unwrap();
    let mut buffer = [0u8; 1500];
    assert_eq!(
        time::timeout(time::Duration::from_secs(1), receiver.recv(&mut buffer))
            .await
            .unwrap(),
        Some(11)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn capture_failure_is_reported_instead_of_leaving_a_silent_listener() {
    let (send, _receiver) = flume::unbounded();
    let (inject, receive) = flume::unbounded();
    drop(inject);
    let device = Arc::new(Memory {
        send,
        receive,
        fail_send: false.into(),
        fail_try_send: false.into(),
    });
    let stack = Stack::new(vec![device], "192.0.2.2".parse().unwrap(), None);
    // Subscribe after capture has had an opportunity to fail. The reason must
    // remain observable even when it preceded the component's select loop.
    time::sleep(time::Duration::from_millis(10)).await;
    let mut failures = stack.failures();
    let reason = time::timeout(
        time::Duration::from_secs(1),
        failures.wait_for(Option::is_some),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(reason.as_ref().is_some_and(|message| !message.is_empty()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn temporary_send_failures_do_not_kill_the_shared_listener() {
    let (mut client, mut server, inject, device) = pair_with_device();
    server.listen(40002);
    device.fail_try_send.store(true, Ordering::Relaxed);
    let unknown = build_tcp_packet(
        "192.0.2.1:43000".parse().unwrap(),
        "192.0.2.2:40002".parse().unwrap(),
        u32::MAX,
        0,
        tcp::TcpFlags::ACK,
        Some(b"wrap"),
    );
    inject.send_async(unknown.to_vec()).await.unwrap();
    time::sleep(time::Duration::from_millis(20)).await;
    device.fail_send.store(true, Ordering::Relaxed);
    assert!(
        time::timeout(
            time::Duration::from_secs(3),
            client.connect_from("192.0.2.2:40002".parse().unwrap(), 43001)
        )
        .await
        .unwrap()
        .is_none()
    );
    let (client, server) = connect(&mut client, &mut server, 43002).await;
    client.send(b"recovered").await.unwrap();
    let mut buffer = [0u8; 1500];
    assert_eq!(
        time::timeout(time::Duration::from_secs(1), server.recv(&mut buffer))
            .await
            .unwrap(),
        Some(9)
    );
}

async fn connect(client: &mut Stack, server: &mut Stack, port: u16) -> (Socket, Socket) {
    let result = time::timeout(time::Duration::from_secs(5), async {
        tokio::join!(
            client.connect_from("192.0.2.2:40002".parse().unwrap(), port),
            server.accept()
        )
    })
    .await
    .unwrap();
    (result.0.expect("fixed-port handshake"), result.1)
}

#[tokio::test]
async fn ipv6_fixed_source_port_exchanges_full_datagrams() {
    let (mut client, mut server, _) = pair();
    let from: std::net::SocketAddrV6 = "[2001:db8::1]:40001".parse().unwrap();
    let to: SocketAddr = "[2001:db8::2]:40002".parse().unwrap();
    client.local_ip6 = Some(*from.ip());
    server.listen(to.port());

    time::timeout(time::Duration::from_secs(5), async {
        let (client, server) = tokio::join!(client.connect_from(to, from.port()), server.accept());
        let client = client.expect("fixed-port IPv6 handshake");
        assert_eq!(client.remote_addr(), to);
        assert_eq!(server.remote_addr(), SocketAddr::V6(from));
        let payload = [0x5a; 1440];
        let mut buffer = [0; 1500];
        for (sender, receiver) in [(&client, &server), (&server, &client)] {
            sender.send(&payload).await.unwrap();
            let size = receiver.recv(&mut buffer).await.unwrap();
            assert_eq!(&buffer[..size], &payload);
        }
    })
    .await
    .expect("IPv6 exchange deadline");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn malformed_input_does_not_stop_stack_and_payload_remains_datagram_oriented() {
    let (mut client, mut server, inject) = pair();
    server.listen(40002);
    for len in 0..40 {
        inject.send_async(vec![0x45; len]).await.unwrap();
    }
    let (client, server) = connect(&mut client, &mut server, 40001).await;
    let mut buffer = [0u8; 1500];
    for size in [1, 1152, 1280, 1460] {
        let payload: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
        client.send(&payload).await.unwrap();
        let size = time::timeout(time::Duration::from_secs(1), server.recv(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buffer[..size], payload);
        server.send(&payload).await.unwrap();
        let size = time::timeout(time::Duration::from_secs(1), client.recv(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buffer[..size], payload);
    }
    assert!(client.send(&[1; 1461]).await.is_none());
    client.send(b"after-rejection").await.unwrap();
    assert_eq!(server.recv(&mut buffer).await, Some(15));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn simultaneous_closes_do_not_panic_purge_cache_or_prevent_tuple_reuse() {
    let (mut client, mut server, _) = pair();
    server.listen(40002);
    let mut sockets = vec![];
    for port in 41000..41024 {
        sockets.push(connect(&mut client, &mut server, port).await);
    }
    assert_eq!(client.shared.tuples.read().unwrap().active.len(), 24);
    drop(sockets);
    time::sleep(time::Duration::from_millis(30)).await;
    assert!(client.shared.tuples.read().unwrap().active.is_empty());
    assert!(server.shared.tuples.read().unwrap().active.is_empty());
    let (client, server) = connect(&mut client, &mut server, 41000).await;
    client.send(b"rejoined").await.unwrap();
    let mut buffer = [0u8; 1500];
    assert_eq!(
        time::timeout(time::Duration::from_secs(1), server.recv(&mut buffer))
            .await
            .unwrap(),
        Some(8)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pending_active_candidates_do_not_starve_bounded_passive_accepts() {
    let (mut client, mut server, _) = pair();
    server.listen(40002);
    let connector = server.connector();
    let pending: Vec<_> = (45000..45128).map(|port| connector.open_with_limit(
        SocketAddr::new(client.local_ip.into(), port), 40002, MAX_CANDIDATE_CONNECTIONS).unwrap()).collect();
    let mut live = Vec::new();
    for i in 0..MAX_CONNECTIONS_PER_IP {
        live.push(connect(&mut client, &mut server, 41000 + i as u16).await);
    }
    let (outgoing, incoming) = &live[0];
    outgoing.send(b"retained").await.unwrap();
    let mut buffer = [0; 32];
    let size = time::timeout(time::Duration::from_secs(1), incoming.recv(&mut buffer)).await.unwrap().unwrap();
    assert_eq!(&buffer[..size], b"retained");
    assert!(time::timeout(time::Duration::from_millis(100),
        client.connect_from("192.0.2.2:40002".parse().unwrap(), 42000)).await.is_err());
    live.pop();
    let _reused = connect(&mut client, &mut server, 42001).await;
    drop(pending);
}

#[test]
fn parser_rejects_truncated_fragmented_and_oversized_packets_without_panics() {
    let valid = build_tcp_packet(
        "192.0.2.1:41000".parse().unwrap(),
        "192.0.2.2:40002".parse().unwrap(),
        1,
        1,
        tcp::TcpFlags::ACK,
        Some(b"payload"),
    );
    assert_eq!(parse_ip_packet(&valid).unwrap().1.payload(), b"payload");
    for end in 0..valid.len() {
        assert!(parse_ip_packet(&valid.slice(..end)).is_none());
    }
    let mut fragmented = valid.to_vec();
    fragmented[6] |= 0x20;
    assert!(parse_ip_packet(&Bytes::from(fragmented)).is_none());
    let mut options = valid[..20].to_vec();
    options[0] = 0x46;
    options[2..4].copy_from_slice(&((valid.len() + 4) as u16).to_be_bytes());
    options.extend_from_slice(&[1, 1, 1, 1]);
    options.extend_from_slice(&valid[20..]);
    let options = Bytes::from(options);
    assert_eq!(parse_ip_packet(&options).unwrap().1.payload(), b"payload");
    let mut seed = 17u64;
    for length in 0..1800 {
        let bytes = Bytes::from(
            (0..length)
                .map(|_| {
                    seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                    (seed >> 32) as u8
                })
                .collect::<Vec<_>>(),
        );
        if let Some((_, packet)) = parse_ip_packet(&bytes) {
            assert!(packet.payload().len() <= 1460);
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn simultaneous_open_keeps_original_sequences_and_delivers_datagrams() {
    let (left,right,_)=pair();
    let a:SocketAddr="192.0.2.1:44001".parse().unwrap();
    let b:SocketAddr="192.0.2.2:44002".parse().unwrap();
    let (mut sa,txa)=Socket::new(left.shared.clone(),left.shared.tun[0].clone(),a,b,None,State::Idle);
    let (mut sb,txb)=Socket::new(right.shared.clone(),right.shared.tun[0].clone(),b,a,None,State::Idle);
    left.shared.tuples.write().unwrap().insert(AddrTuple::new(a,b),txa);
    right.shared.tuples.write().unwrap().insert(AddrTuple::new(b,a),txb);
    let (mut sent_a, mut sent_b) = (false, false);
    let (mut response_a, mut response_b) = (false, false);
    let (a, b) = time::timeout(time::Duration::from_secs(5), async {
        tokio::join!(
            sa.connect(HandshakeOptions::default(), |event| {
                sent_a |= matches!(event, HandshakeObservation::FirstSyn);
                response_a |= matches!(event, HandshakeObservation::Response);
            }),
            sb.connect(HandshakeOptions::default(), |event| {
                sent_b |= matches!(event, HandshakeObservation::FirstSyn);
                response_b |= matches!(event, HandshakeObservation::Response);
            }),
        )
    }).await.unwrap();
    assert!(sent_a && sent_b);
    assert!(response_a && response_b);
    assert!(a.is_some()&&b.is_some());
    assert_eq!(sa.seq.load(Ordering::Relaxed),1);assert_eq!(sb.seq.load(Ordering::Relaxed),1);
    sa.send(b"left").await.unwrap();sb.send(b"right").await.unwrap();
    let mut buffer=[0;1500];
    async fn data(socket:&Socket,buffer:&mut[u8])->usize{
        loop {if let Some(n)=socket.recv(buffer).await {if n>0{return n;}}else{panic!("socket closed");}}
    }
    let n=time::timeout(time::Duration::from_secs(1),data(&sa,&mut buffer)).await.unwrap();assert_eq!(&buffer[..n],b"right");
    let n=time::timeout(time::Duration::from_secs(1),data(&sb,&mut buffer)).await.unwrap();assert_eq!(&buffer[..n],b"left");
}

#[tokio::test]
async fn quiet_timeout_and_cancellation_release_a_tuple_without_late_resets() {
    let local: SocketAddr = "192.0.2.1:43000".parse().unwrap();
    let remote = "192.0.2.2:40002".parse().unwrap();
    for cancel in [false, true] {
        let (sent, packets) = flume::unbounded();
        let (inject, receive) = flume::unbounded();
        let device = Arc::new(Memory {
            send: sent,
            receive,
            fail_send: false.into(),
            fail_try_send: false.into(),
        });
        let stack = Stack::new(vec![device], "192.0.2.1".parse().unwrap(), None);
        stack.shared.listening.write().unwrap().insert(local.port());
        let connector = stack.connector();
        let (stop, cancelled) = tokio::sync::oneshot::channel();
        let mut observations = Vec::new();
        let options = HandshakeOptions {
            max_syn_attempts: Some(1),
            suppress_timeout_rst: !cancel,
            opening_ttl: Some(3),
            ..Default::default()
        };
        let probe = connector.connect_candidate(remote, local.port(), options, async {
            let _ = cancelled.await;
        }, |observation| observations.push(observation));
        let (opened, _stop) = tokio::join!(probe, async {
            let syn = packets.recv_async().await.unwrap();
            assert_eq!(parse_ip_packet(&syn).unwrap().1.get_flags(), tcp::TcpFlags::SYN);
            assert_eq!(syn[8], 3);
            if cancel { let _ = stop.send(()); None } else { Some(stop) }
        });
        assert!(opened.is_none());
        assert_eq!(observations.len(), 2);
        assert!(matches!(observations[0], HandshakeObservation::FirstSyn));
        assert!(matches!(observations[1], HandshakeObservation::Cancelled) == cancel);
        assert!(matches!(observations[1], HandshakeObservation::Timeout) != cancel);
        assert!(stack.shared.tuples.read().unwrap().active.is_empty());
        let late = build_tcp_packet(remote, local, 0, 1, tcp::TcpFlags::SYN | tcp::TcpFlags::ACK, None);
        inject.send(late.to_vec()).unwrap();
        assert!(time::timeout(time::Duration::from_millis(50), packets.recv_async()).await.is_err());

        let reopened = connector.open(remote, local.port()).expect("quiet tuple is reusable");
        assert!(stack.shared.tuples.read().unwrap().quiet.is_empty());
        drop(reopened);
    }
}

#[tokio::test]
async fn dropping_a_racing_candidate_after_its_syn_does_not_send_a_reset() {
    let (sent, packets) = flume::unbounded();
    let (_inject, receive) = flume::unbounded();
    let device = Arc::new(Memory { send: sent, receive, fail_send: false.into(), fail_try_send: false.into() });
    let stack = Stack::new(vec![device], "192.0.2.1".parse().unwrap(), None);
    let connector = stack.connector();
    let remote = "192.0.2.2:40002".parse().unwrap();
    let options = HandshakeOptions { max_syn_attempts: Some(1), suppress_timeout_rst: true, ..Default::default() };
    let mut probe = Box::pin(connector.connect_candidate(remote, 43000, options, std::future::pending(), |_| {}));
    tokio::select! {
        _ = &mut probe => panic!("candidate completed without a peer"),
        syn = packets.recv_async() => assert_eq!(parse_ip_packet(&syn.unwrap()).unwrap().1.get_flags(), tcp::TcpFlags::SYN),
    }
    drop(probe);
    assert!(packets.try_recv().is_err());
    let tuples = stack.shared.tuples.read().unwrap();
    assert!(tuples.active.is_empty());
    assert_eq!(tuples.quiet.len(), 1);
}

#[tokio::test]
async fn candidate_deadline_bounds_handshake_and_releases_the_tuple() {
    let local: SocketAddr = "192.0.2.1:43000".parse().unwrap();
    let remote = "192.0.2.2:40002".parse().unwrap();
    let (sent, packets) = flume::unbounded();
    let (_inject, receive) = flume::unbounded();
    let device = Arc::new(Memory {
        send: sent,
        receive,
        fail_send: false.into(),
        fail_try_send: false.into(),
    });
    let stack = Stack::new(vec![device], "192.0.2.1".parse().unwrap(), None);
    let connector = stack.connector();
    let options = HandshakeOptions { timeout_ms: Some(25), ..Default::default() };
    let mut observations = Vec::new();
    let started = time::Instant::now();
    let opened = time::timeout(
        time::Duration::from_millis(800),
        connector.connect_candidate(remote, local.port(), options, std::future::pending(), |event| {
            observations.push(event);
        }),
    ).await.expect("candidate exceeded the configured deadline");
    assert!(opened.is_none());
    assert!(started.elapsed() >= time::Duration::from_millis(25));
    assert!(matches!(observations.as_slice(), [
        HandshakeObservation::FirstSyn,
        HandshakeObservation::Timeout,
        HandshakeObservation::ResetSent,
    ]));
    assert!(stack.shared.tuples.read().unwrap().active.is_empty());
    let flags: Vec<_> = packets.try_iter().map(|buf| parse_ip_packet(&buf).unwrap().1.get_flags()).collect();
    assert_eq!(flags, [tcp::TcpFlags::SYN, tcp::TcpFlags::RST]);
}
