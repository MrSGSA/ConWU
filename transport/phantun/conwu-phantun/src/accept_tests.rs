use super::*;
use fake_tcp::tun::TunDevice;
use std::sync::Arc;

struct Wire {
    rx: flume::Receiver<Vec<u8>>,
    tx: flume::Sender<Vec<u8>>,
}

#[async_trait::async_trait]
impl TunDevice for Wire {
    async fn recv(&self, dst: &mut [u8]) -> io::Result<usize> {
        let bytes = self.rx.recv_async().await.map_err(io::Error::other)?;
        dst[..bytes.len()].copy_from_slice(&bytes);
        Ok(bytes.len())
    }
    async fn send(&self, packet: &[u8]) -> io::Result<usize> {
        self.tx
            .send_async(packet.to_vec())
            .await
            .map_err(io::Error::other)?;
        Ok(packet.len())
    }
    fn try_send(&self, packet: &[u8]) -> io::Result<()> {
        self.tx.try_send(packet.to_vec()).map_err(io::Error::other)
    }
    fn name(&self) -> String {
        "test-wire".into()
    }
}

#[tokio::test]
async fn passive_winner_keeps_its_queued_greeting_and_udp_bridge() -> io::Result<()> {
    let (s_tx, c_rx) = flume::unbounded();
    let (c_tx, s_rx) = flume::unbounded();
    let local = Ipv4Addr::new(192, 0, 2, 1);
    let peer = Ipv4Addr::new(192, 0, 2, 2);
    let server = Stack::new(vec![Arc::new(Wire { rx: s_rx, tx: s_tx })], local, None);
    let client = Stack::new(vec![Arc::new(Wire { rx: c_rx, tx: c_tx })], peer, None);
    let application = udp_endpoint()?;
    let listen = SocketAddr::from((local, 41000));
    let config = Config {
        ct: false,
        server: true,
        source: listen,
        remote: application.local_addr()?,
        parent: 0,
        peer_ip: Some(peer),
        peer_port: None,
        protected_tcp_peer: None,
        control_peer: Arc::default(),
    };
    let barrier = config.control_peer.clone();
    let (tx, commands) = tokio::sync::mpsc::channel(128);
    let (_parent, parent_gone) = tokio::sync::oneshot::channel();
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let worker = tokio::spawn(run_stack(config, server, commands, parent_gone, stopped));
    tokio::time::timeout(Duration::from_secs(5), async {
        for port in 46000..46080 {
            let options = punch::PunchOptions {
                max_syn_attempts: Some(1),
                suppress_timeout_rst: true,
                cancel_pending_on_established: true,
                pacing_interval_ms: 100,
                ..Default::default()
            };
            tx.send(Command::Punch(punch::Punch {
                peer: SocketAddrV4::new(peer, port),
                round: Some("a".repeat(32)),
                greeting: b"greeting".to_vec(),
                probe: None,
                options,
            }))
            .await
            .unwrap();
        }
        let observer = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 3), 3478);
        tx.send(Command::Protect(observer, "b".repeat(32)))
            .await
            .unwrap();
        while *barrier.read().unwrap() != Some(observer) {
            tokio::task::yield_now().await;
        }
        let socket = client
            .connect_from(listen, 46079)
            .await
            .expect("passive handshake");
        let mut data = [0; 64];
        assert_eq!(socket.recv(&mut data).await, Some(8));
        assert_eq!(&data[..8], b"greeting");
        socket.send(b"request").await.unwrap();
        let (len, bridge) = application.recv_from(&mut data).await?;
        assert_eq!(&data[..len], b"request");
        application.send_to(b"reply", bridge).await?;
        assert_eq!(socket.recv(&mut data).await, Some(5));
        assert_eq!(&data[..5], b"reply");
        Ok::<_, io::Error>(())
    })
    .await??;
    let _ = stop.send(());
    worker.await??;
    Ok(())
}

#[tokio::test]
async fn passive_syn_before_queued_open_keeps_the_greeting_until_final_ack() -> io::Result<()> {
    let (s_tx, captured) = flume::unbounded();
    let (to_client, c_rx) = flume::unbounded();
    let (c_tx, s_rx) = flume::unbounded();
    let local = Ipv4Addr::new(192, 0, 2, 1);
    let peer = Ipv4Addr::new(192, 0, 2, 2);
    let server = Stack::new(vec![Arc::new(Wire { rx: s_rx, tx: s_tx })], local, None);
    let client = Stack::new(vec![Arc::new(Wire { rx: c_rx, tx: c_tx })], peer, None);
    let application = udp_endpoint()?;
    let listen = SocketAddr::from((local, 41000));
    let config = Config {
        ct: false,
        server: true,
        source: listen,
        remote: application.local_addr()?,
        parent: 0,
        peer_ip: Some(peer),
        peer_port: None,
        protected_tcp_peer: None,
        control_peer: Arc::default(),
    };
    let ready = config.control_peer.clone();
    let (tx, commands) = tokio::sync::mpsc::channel(8);
    let (_parent, parent_gone) = tokio::sync::oneshot::channel();
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let worker = tokio::spawn(run_stack(config, server, commands, parent_gone, stopped));
    tokio::time::timeout(Duration::from_secs(5), async {
        let observer = SocketAddrV4::new(peer, 3478);
        tx.send(Command::Protect(observer, "b".repeat(32)))
            .await
            .unwrap();
        while *ready.read().unwrap() != Some(observer) {
            tokio::task::yield_now().await;
        }
        let dialing =
            tokio::spawn(async move { client.connector().connect_from(listen, 46000).await });
        let synack = captured.recv_async().await.unwrap();
        for port in [46000, 46001] {
            tx.send(Command::Punch(punch::Punch {
                peer: SocketAddrV4::new(peer, port),
                round: Some("a".repeat(32)),
                greeting: b"queued".to_vec(),
                probe: None,
                options: punch::PunchOptions {
                    max_syn_attempts: Some(1),
                    suppress_timeout_rst: true,
                    cancel_pending_on_established: true,
                    pacing_interval_ms: 1,
                    ..Default::default()
                },
            }))
            .await
            .unwrap();
        }
        // The next SYN proves the active open for the incoming tuple already had its turn.
        let next = captured.recv_async().await.unwrap();
        assert_eq!(
            fake_tcp::packet::parse_ip_packet(&next)
                .unwrap()
                .1
                .get_destination(),
            46001
        );
        to_client.send(synack).unwrap();
        let socket = dialing.await.unwrap().unwrap();
        let greeting = captured.recv_async().await.unwrap();
        to_client.send(greeting).unwrap();
        let mut data = [0; 32];
        assert_eq!(socket.recv(&mut data).await, Some(6));
        assert_eq!(&data[..6], b"queued");
    })
    .await?;
    let _ = stop.send(());
    worker.await??;
    Ok(())
}
