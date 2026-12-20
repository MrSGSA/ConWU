use super::*;

use crate::model::{Network, Settings};
use conwu_core::nat_tcp_punch::estimator::PortCoupling;
use std::sync::atomic::Ordering;
use tokio::{net::TcpListener, sync::oneshot};

const LOCAL: Ipv4Addr = Ipv4Addr::LOCALHOST;
const TEST_WAIT: Duration = Duration::from_secs(10);

async fn reflect(listener: &TcpListener, mapped: SocketAddrV4, replies: usize) -> Result<SocketAddr> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (mut stream, source) = listener.accept().await?;
    for _ in 0..replies {
        let mut request = [0; 20];
        stream.read_exact(&mut request).await?;
        let mut response = request.to_vec();
        response[..4].copy_from_slice(&[1, 1, 0, 12]);
        response.extend_from_slice(&[0, 1, 0, 8, 0, 1]);
        response.extend_from_slice(&mapped.port().to_be_bytes());
        response.extend_from_slice(&mapped.ip().octets());
        stream.write_all(&response).await?;
    }
    Ok(source)
}

#[tokio::test]
async fn first_pair_selects_a_live_alternate_from_the_configured_stun_list() -> Result<()> {
    let primary = TcpListener::bind((LOCAL, 0)).await?;
    let alternate_address = SocketAddrV4::new(Ipv4Addr::new(127, 0, 1, 2), primary.local_addr()?.port());
    let alternate = TcpListener::bind(alternate_address).await?;
    let broken_address = SocketAddrV4::new(Ipv4Addr::new(127, 0, 2, 2), primary.local_addr()?.port());
    let broken = TcpListener::bind(broken_address).await?;
    let first_mapping: SocketAddrV4 = "198.51.100.10:43000".parse()?;
    let second_mapping: SocketAddrV4 = "198.51.100.10:43001".parse()?;
    let path = ObservedPath::new((LOCAL, 44000).into(), first_mapping.into(), primary.local_addr()?).unwrap();
    let entry = Cache::default().entry(Egress::read(path).await?);
    let stop = CancellationToken::new();
    let trace = Trace::new(Uuid::new_v4(), "first_pair", "guest", "mimic");
    let primary_only = [path.observer.to_string()];
    assert_eq!(entry.triage_mapping(path, &primary_only, &stop, &trace).await, NatMappingKind::Unknown);
    assert!(trace.snapshot()["stages_ms"]["dual_ip_observer_unavailable"].is_number());

    let servers = [path.observer.to_string(), broken_address.to_string(), alternate_address.to_string()];
    let trace = Trace::new(Uuid::new_v4(), "first_pair", "guest", "mimic");
    let (first_source, second_source, (), mapping) = time::timeout(TEST_WAIT, async {
        tokio::try_join!(
            reflect(&primary, first_mapping, 2),
            reflect(&alternate, second_mapping, 1),
            async {
                drop(broken.accept().await?);
                Ok(())
            },
            async { Ok(entry.triage_mapping(path, &servers, &stop, &trace).await) },
        )
    }).await??;
    assert_eq!(first_source, second_source);
    assert_eq!(mapping, NatMappingKind::EdmSameIp);
    let summary = trace.snapshot();
    let observation = &summary["dual_ip_observation"];
    assert_eq!(observation["mapping"], "different_port");
    for sample in ["primary", "alternate", "primaryCheck"] {
        assert_eq!(observation[sample]["state"], "observed");
    }
    assert_eq!(observation["alternate"]["observer"], alternate_address.to_string());
    assert_eq!(observation["primaryCheck"]["mapped"], first_mapping.to_string());
    assert_eq!(entry.triage_mapping(path, &primary_only, &stop, &trace).await, NatMappingKind::Unknown);
    Ok(())
}

#[tokio::test]
async fn stun_list_rechecks_the_primary_on_the_same_local_port_after_eof() -> Result<()> {
    let primary = TcpListener::bind((LOCAL, 0)).await?;
    let SocketAddr::V4(primary_address) = primary.local_addr()? else { unreachable!() };
    let alternate = TcpListener::bind((Ipv4Addr::new(127, 0, 1, 2), primary_address.port())).await?;
    let servers = [primary_address.to_string(), alternate.local_addr()?.to_string()];
    let mapped = "198.51.100.10:43000".parse()?;
    let free = std::net::TcpListener::bind((LOCAL, 0))?;
    let port = free.local_addr()?.port();
    let range = crate::model::LocalPortRange { min: port, max: port };
    drop(free);
    let ((first, checked), second, observation) = time::timeout(TEST_WAIT, async {
        tokio::try_join!(
            async {
                let first = reflect(&primary, mapped, 1).await?;
                let checked = reflect(&primary, mapped, 1).await?;
                Ok((first, checked))
            },
            reflect(&alternate, mapped, 1),
            async { Ok(discovery::tcp_nat::dual_ip_from_stun_list(
                primary_address, &servers, time::Instant::now() + WARMUP_WAIT / 2, Some(range),
            ).await?) },
        )
    }).await??;
    assert_eq!(first, second);
    assert_eq!(first, checked);
    assert_eq!(first.port(), port);
    assert_eq!(observation.context("缺少双 IP 观测")?.mapping, DualIpMapping::Same);
    Ok(())
}

#[tokio::test]
async fn stun_list_keeps_the_alternate_binding_timeout_at_the_shared_deadline() -> Result<()> {
    use tokio::io::AsyncReadExt;

    let primary = TcpListener::bind((LOCAL, 0)).await?;
    let SocketAddr::V4(primary_address) = primary.local_addr()? else { unreachable!() };
    let alternate = TcpListener::bind((Ipv4Addr::new(127, 0, 1, 2), primary_address.port())).await?;
    let servers = [primary_address.to_string(), alternate.local_addr()?.to_string()];
    let mapped: SocketAddrV4 = "198.51.100.10:43000".parse()?;
    let (source, alternate_source, observation) = time::timeout(TEST_WAIT, async {
        tokio::try_join!(
            reflect(&primary, mapped, 1),
            async {
                let (mut socket, source) = alternate.accept().await?;
                let mut request = [0; 20];
                socket.read_exact(&mut request).await?;
                let mut drained = Vec::new();
                let _ = socket.read_to_end(&mut drained).await;
                Ok(source)
            },
            async { Ok(discovery::tcp_nat::dual_ip_from_stun_list(primary_address, &servers,
                time::Instant::now() + discovery::TCP_OBSERVER_ATTEMPT + Duration::from_millis(800), None).await?) },
        )
    }).await??;
    assert_eq!(source, alternate_source);
    let evidence = serde_json::to_value(observation.context("缺少双 IP 观测")?)?;
    assert_eq!(evidence["primary"]["state"], "observed");
    assert_eq!(evidence["alternate"]["state"], "binding_timeout");
    assert!(evidence["primaryCheck"].is_null());
    Ok(())
}

#[test]
fn native_room_keeps_the_socket_after_a_slow_role_reply() {
    let state = serde_json::json!({});
    let signal = Signal::Room { state: &state, slot: 0, supports_dual: false };
    let role_delay = Duration::from_millis(7800);
    let candidate_reply = Duration::from_millis(600);
    let handshake = DialOptions::default().timeout;
    let open_wait = signal.native_wait(OPEN_WAIT, false);
    assert!(open_wait >= role_delay + candidate_reply + handshake);
    assert!(signal.native_wait(OFFER_WAIT, false) >= role_delay);
    assert!(signal.native_wait(ATTEMPT_WINDOW, false) > open_wait);
    assert_eq!(signal.native_wait(OPEN_WAIT, true), OPEN_WAIT);
    assert_eq!(signal.native_wait(OFFER_WAIT, true), OFFER_WAIT);
    assert_eq!(signal.native_role_wait(), PLAN_WAIT);

    let state = serde_json::json!({"PredictionWindowMilliseconds": 40_000});
    let signal = Signal::Room { state: &state, slot: 0, supports_dual: false };
    let late_participant = Duration::from_millis(9217);
    assert!(signal.native_role_wait() >= late_participant + transport::PINNED_HTTP_TIMEOUT + ROOM_ROLE_POLL);
    let state = serde_json::json!({"PredictionWindowMilliseconds": 6_000});
    let signal = Signal::Room { state: &state, slot: 0, supports_dual: false };
    assert_eq!(signal.native_role_wait(), Duration::from_secs(3));
}

#[tokio::test]
async fn native_first_pair_retries_the_same_role_declaration() -> Result<()> {
    use axum::{Json, Router, http::StatusCode, response::IntoResponse, routing::post};
    use serde_json::{Value, json};

    let round = Uuid::new_v4();
    let local = SocketAddrV4::new(LOCAL, 44000);
    let target = SocketAddrV4::new(LOCAL, 44001);
    let state = json!({"Room":"123456","HostRoom":"234567","Token":"A".repeat(64),
        "Commitment":"B".repeat(64),"Mode":"tcp","HostEndpoint":local,"GuestEndpoint":target,
        "Expires":conwu_core::unix_seconds() + 120,"TcpPrediction":true,"PredictionWindowMilliseconds":40_000});
    let mut reply = state.clone();
    reply["Prediction"] = json!({"Round":round,"Senders":[],"Offers":[null,null]});
    let calls = Arc::new(Mutex::new(Vec::new()));
    let router = Router::new().route("/v1/punch-assist/123456", post({
        let calls = calls.clone();
        move |Json(request): Json<Value>| {
            let mut calls = calls.lock().unwrap();
            calls.push(request);
            let first = calls.len() == 1;
            let reply = reply.clone();
            async move {
                if first { StatusCode::BAD_GATEWAY.into_response() } else { Json(reply).into_response() }
            }
        }
    }));
    let listener = TcpListener::bind((LOCAL, 0)).await?;
    let endpoint = listener.local_addr()?;
    let client = Client::open(&format!("http://{endpoint}/"), "", false).await?;
    let server = tokio::spawn(async move { axum::serve(listener, router).await });
    let observation = tokio::sync::Mutex::new(None);
    let stop = CancellationToken::new();
    let signal = Signal::Room { state: &state, slot: 0, supports_dual: false };
    let session = Session {
        trace: Trace::new(round, "first_pair", "host", "tcp"), components: std::path::Path::new("."),
        client: &client, signal, round, plan_hash: None, mapping_kind: None, local_port_hint: None, local_port_range: None, collision_opening: false, prewarm_after: None, stop: &stop,
        path: ObservedPath { local, mapped: local, observer: SocketAddrV4::new(LOCAL, 3478) },
        observation: &observation, target,
    };
    let result = session.plan(None, signal.native_role_wait()).await;
    server.abort();
    assert!(result?.context("未收到同一轮的角色回应")?.senders.is_empty());
    let calls = calls.lock().unwrap();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0], calls[1]);
    assert_eq!(calls[0]["PredictionUpdate"]["Round"], round.to_string());
    Ok(())
}

#[tokio::test]
async fn dual_forecast_confirms_the_stride_before_predicting_ports() -> Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let public = Ipv4Addr::new(203, 0, 113, 5);
    for (observed, expected_drift, expected_ports) in [
        ([22000u16, 22006, 22012, 22015], Some([3, 6]), vec![]),
        ([22000, 21994, 21988, 21985], Some([-3, -6]), vec![]),
        ([22000, 22003, 22006, 22009], None, vec![22012, 22015, 22018]),
    ] {
        let observer = TcpListener::bind((LOCAL, 0)).await?;
        let path = ObservedPath::new((LOCAL, 0).into(), (public, 22000).into(), observer.local_addr()?)
            .context("IPv4 forecast fixture requires IPv4 endpoints")?;
        let stop = CancellationToken::new();
        let reflect = async move {
            for port in observed {
                let (mut stream, _) = observer.accept().await?;
                let mut request = [0; 20];
                stream.read_exact(&mut request).await?;
                let mut reply = request.to_vec();
                reply[..4].copy_from_slice(&[1, 1, 0, 12]);
                reply.extend_from_slice(&[0, 1, 0, 8, 0, 1]);
                reply.extend_from_slice(&port.to_be_bytes());
                reply.extend_from_slice(&public.octets());
                stream.write_all(&reply).await?;
            }
            Ok::<_, anyhow::Error>(())
        };
        let verify = async {
            let forecast = forecast_ports(path, &stop).await.context("missing forecast")?;
            assert_eq!(forecast.drift, expected_drift);
            assert_eq!(forecast.ports, expected_ports);
            let retained_leases = if expected_drift.is_some() { 0 } else { observed.len() };
            assert_eq!(forecast.leases.len(), retained_leases);
            Ok::<_, anyhow::Error>(())
        };
        time::timeout(TEST_WAIT, async { tokio::try_join!(reflect, verify) }).await??;
    }
    Ok(())
}

#[tokio::test]
async fn first_pair_burst_guest_keeps_the_bridge_that_returned_the_bound_ticket() -> Result<()> {
    use conwu_core::pairing::{Reply, Request, Ticket, decode, encode};
    let app = crate::tests::app().await?;
    let peer = SocketAddr::from((LOCAL, 42072));
    let (mut prepared, bridge) = crate::raw::CandidateReceiver::test_member_bridge((LOCAL, 45000).into(), peer).await?;
    let source = prepared.socket.local_addr()?;
    let commitment = "A".repeat(64);
    let state = serde_json::json!({"Mode":"phantun","Commitment":commitment,"RawPairRoles":1,"ProbeHash":"B".repeat(64)});
    let trace = Trace::new(Uuid::new_v4(), "first_pair", "guest", "phantun");
    let request = Request { method: "join".into(), ..Default::default() };
    let stop = CancellationToken::new();
    let mut lease = None;
    let receive = app.engine.join_receiver_candidates(&mut prepared, &trace, &mut lease, crate::runtime::ReceiverRequest { state: &state, registered: peer, request: &request, stop: &stop }, (0, false), async { Ok(vec![peer]) });
    let host = async {
        let mut packet = [0; 2049];
        let (size, remote) = bridge.recv_from(&mut packet).await?;
        assert_eq!(remote, source);
        let received: Request = decode(&packet[..size])?;
        assert_eq!(received.method, "join");
        for bound in ["C".repeat(64), commitment] {
            let ticket = Ticket {
                room: conwu_core::id(), candidate: conwu_core::id(), code: String::new(), token: conwu_core::id(),
                host_commitment: bound, host_name: "host".into(), expires: conwu_core::unix_seconds() + 60, identity: None,
            };
            let reply = Reply { id: received.id.clone(), ticket: Some(ticket), ..Default::default() };
            bridge.send_to(&encode(&reply)?, remote).await?;
        }
        Ok::<_, anyhow::Error>(())
    };
    let ((mut pipe, ticket, selected), ()) = time::timeout(TEST_WAIT, async { tokio::try_join!(receive, host) }).await??;
    assert_eq!(ticket.host_commitment, state["Commitment"]);
    assert_eq!(selected, peer);
    prepared.finish().await;
    pipe.tx.send(vec![1, 2, 3]).await?;
    let mut bytes = [0; 8];
    let (size, remote) = time::timeout(TEST_WAIT, bridge.recv_from(&mut bytes)).await??;
    assert_eq!((&bytes[..size], remote), (&[1, 2, 3][..], source));
    bridge.send_to(&[4, 5], source).await?;
    assert_eq!(time::timeout(TEST_WAIT, pipe.rx.recv()).await?, Some(vec![4,5]));
    drop(pipe);
    app.engine.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn mimic_first_pair_learns_an_unlisted_port_from_the_current_ticket() -> Result<()> {
    first_pair_learns_current_ticket("mimic").await
}

#[tokio::test]
async fn phantun_first_pair_learns_an_unlisted_port_from_the_current_ticket() -> Result<()> {
    first_pair_learns_current_ticket("phantun").await
}

async fn first_pair_learns_current_ticket(mode: &str) -> Result<()> {
    use conwu_core::pairing::{Reply, Request, Ticket, decode, encode};
    let app = crate::tests::app().await?;
    let registered = SocketAddr::from((LOCAL, 42072));
    let actual = SocketAddr::from((LOCAL, 39101));
    let (mut prepared, bridge) = crate::raw::CandidateReceiver::test_member_bridge((LOCAL, 45000).into(), actual).await?;
    prepared.scope_test_bridge(LOCAL);
    let unrelated = tokio::net::UdpSocket::bind((LOCAL, 0)).await?;
    let source = prepared.socket.local_addr()?;
    let commitment = "A".repeat(64);
    let state = serde_json::json!({"Mode":mode,"Commitment":commitment,"RawPairRoles":1,"ProbeHash":"B".repeat(64)});
    let trace = Trace::new(Uuid::new_v4(), "first_pair", "guest", mode);
    let request = Request { method: "join".into(), ..Default::default() };
    let stop = CancellationToken::new();
    let mut lease = None;
    let (release_offer, offer) = oneshot::channel();
    let receive = app.engine.join_receiver_candidates(&mut prepared, &trace, &mut lease, crate::runtime::ReceiverRequest { state: &state, registered, request: &request, stop: &stop }, (0, false), async { Ok(offer.await?) });
    let current_candidate = conwu_core::id();

    let host = async {
        let mut packet = [0; 2049];
        assert!(time::timeout(Duration::from_millis(100), bridge.recv_from(&mut packet)).await.is_err());
        release_offer.send(vec![registered]).unwrap();
        let (size, remote) = bridge.recv_from(&mut packet).await?;
        assert_eq!(remote, source);
        let received: Request = decode(&packet[..size])?;
        let ticket = |bound, candidate| Ticket {
            room: conwu_core::id(), candidate, code: String::new(), token: conwu_core::id(),
            host_commitment: bound, host_name: "host".into(), expires: conwu_core::unix_seconds() + 60, identity: None,
        };
        let previous = Reply { id: conwu_core::id(), ticket: Some(ticket(commitment.clone(), conwu_core::id())), ..Default::default() };
        let wrong_host = Reply { id: received.id.clone(), ticket: Some(ticket("C".repeat(64), conwu_core::id())), ..Default::default() };
        let foreign = Reply { id: received.id.clone(), ticket: Some(ticket(commitment.clone(), conwu_core::id())), ..Default::default() };
        let current = Reply { id: received.id, ticket: Some(ticket(commitment, current_candidate.clone())), ..Default::default() };
        bridge.send_to(&encode(&previous)?, source).await?;
        bridge.send_to(&encode(&wrong_host)?, source).await?;
        unrelated.send_to(&encode(&foreign)?, source).await?;
        bridge.send_to(&encode(&current)?, source).await?;
        Ok::<_, anyhow::Error>(())
    };
    let ((pipe, ticket, selected), ()) = time::timeout(TEST_WAIT, async { tokio::try_join!(receive, host) }).await??;
    assert_eq!(selected, actual);
    assert_eq!(ticket.candidate, current_candidate);
    assert!(trace.snapshot()["stages_ms"]["reflexive_ticket_validated"].is_number());
    prepared.finish().await;
    drop(pipe);
    app.engine.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn native_member_anchor_failure_drops_live_middle_before_publishing_empty_offer() -> Result<()> {
    use tokio::io::AsyncReadExt;
    let mode = "tcp";
    let listener = TcpListener::bind((LOCAL, 0)).await?;
    let (connection, (mut peer, _)) = tokio::try_join!(
        TcpStream::connect(listener.local_addr()?), listener.accept(),
    )?;
    let mut middle = std::pin::pin!(Some(async move {
        let _connection = connection;
        std::future::pending::<std::io::Result<TcpStream>>().await
    }));
    let trace = Trace::new(Uuid::new_v4(), "reconnect", "burst", mode);
    trace.attempt(0, "burst");
    trace.stage("anchors_failed");
    let mut signalled = false;
    let offer = async {
        let mut byte = [0];
        assert_eq!(time::timeout(Duration::from_secs(1), peer.read(&mut byte)).await??, 0);
        signalled = true;
        Ok(())
    };
    let started = time::Instant::now();
    assert!(finish_native_offer(middle.as_mut(), true, &trace, offer).await?.is_none());
    assert!(signalled && middle.is_none() && started.elapsed() < OPEN_WAIT);
    assert!(trace.native_sampling_failed());
    assert!(trace.snapshot()["attempts"]["0"]["ordered_ports"].as_array().unwrap().is_empty());
    Ok(())
}

#[tokio::test]
async fn phantun_missing_receipt_keeps_anchors_and_recovers_on_a_new_sender() -> Result<()> {
    let app = crate::tests::app().await?;
    let profile = Profile::create("phantun")?;
    let (_, observer, stop, task, _) =
        crate::coordinator::prediction_fixture(app.clone(), &profile, |source| async move { Some(source) }).await?;
    let _stop = stop.clone().drop_guard();
    let observer = ipv4(observer);
    let local = SocketAddrV4::new(LOCAL, socket_port()?);
    let peer = SocketAddr::from((LOCAL, socket_port()?));
    let original = ObservedPath { local, mapped: local, observer };
    let entry = Cache::default().entry(Egress { local: LOCAL, public: LOCAL, interface: 1, gateway: None, observer });
    let trace = Trace::new(Uuid::new_v4(), "reconnect", "burst", "phantun");
    let policy = SenderRecovery::default();
    assert!(policy.replacement(original, peer).await?.is_none());
    let old_control = crate::raw::Control::test_probe_control(local.into(), false);
    let punch = RawPunch { mode: "phantun", path: original, peer,
        control: Some(&old_control), dual: false, trace: &trace, attempt: 0, stop: &stop };
    let failure = punch.candidates(&app.engine, &entry, None, local.port()).await.unwrap_err();
    assert!(failure.is::<MissingSynReceipt>());
    let data = trace.snapshot();
    assert!(data["attempts"]["0"]["p1"].is_number() && data["attempts"]["0"]["p2"].is_number());
    policy.missing_receipt(peer);
    let fresh = policy.replacement(original, peer).await?.unwrap();
    assert_ne!(fresh.local.port(), local.port());
    assert_eq!(fresh.local, fresh.mapped);
    let path = ObservedPath::new(fresh.local, fresh.mapped, fresh.observer).unwrap();
    let control = crate::raw::Control::test_probe_control(fresh.local, true);
    let second = RawPunch { control: Some(&control), path, attempt: 1, ..punch };
    let (ports, complete) = second.candidates(&app.engine, &entry, None, fresh.mapped.port()).await?;
    assert!(complete && ports.contains(&fresh.mapped.port()));
    policy.authenticated(peer);
    assert!(policy.replacement(original, peer).await?.is_none());
    stop.cancel();
    task.await?;
    Ok(())
}

#[tokio::test]
async fn mimic_first_pair_retries_observe_distinct_ports_on_the_same_reflector() -> Result<()> {
    let app = crate::tests::app().await?;
    let profile = Profile::create("mimic")?;
    let (_, observer, stop, task, _) =
        crate::coordinator::prediction_fixture(app, &profile, |source| async move { Some(source) }).await?;
    let _stop = stop.clone().drop_guard();
    let mut local = SocketAddr::from((LOCAL, socket_port()?));
    let mut used = vec![local.port()];
    for _ in 0..5 {
        let observed = crate::raw::ClientObservation::rotated(local, observer, &used, None).await?;
        assert!(!used.contains(&observed.local.port()));
        assert_eq!(observed.observer, observer);
        assert_eq!(observed.mapped, observed.local);
        let lease = observed.retain_stun().await?;
        assert_eq!(serde_json::to_value(*lease.status().borrow())?["state"], "binding_ok");
        local = observed.local;
        used.push(local.port());
    }
    stop.cancel();
    task.await?;
    Ok(())
}

fn ipv4(address: SocketAddr) -> SocketAddrV4 {
    match address {
        SocketAddr::V4(address) => address,
        SocketAddr::V6(_) => panic!("expected IPv4 loopback"),
    }
}

fn socket_port() -> Result<u16> {
    Ok(std::net::TcpListener::bind((LOCAL, 0))?
        .local_addr()?
        .port())
}

#[test]
fn mimic_member_allows_delayed_candidates_and_mesh_authentication() {
    let mimic = RawMemberTiming::for_mode("mimic");
    let lag = Duration::from_millis(3500);
    assert!(mimic.offer >= RAW_MEMBER_OFFER_WAIT + lag);
    assert!(mimic.publish > lag && mimic.mesh > lag);
    assert!(mimic.round >= mimic.offer + super::super::RAW_CANDIDATE_HELPER_WAIT + mimic.mesh);
    let phantun = RawMemberTiming::for_mode("phantun");
    assert_eq!(phantun.offer, RAW_MEMBER_OFFER_WAIT);
    assert_eq!(phantun.publish, PUBLISH_WAIT);
    assert_eq!(phantun.round, RAW_MEMBER_WINDOW);
}

#[test]
fn reconnect_counts_only_a_published_or_dialed_candidate_list() {
    let trace = Trace::new(Uuid::new_v4(), "reconnect", "member", "phantun");
    trace.attempt(0, "burst");
    trace.ports(0, &[]);
    trace.stage("offer_published");
    assert!(!trace.used_candidates());

    trace.attempt(1, "dial");
    trace.ports(1, &[42300, 42301]);
    assert!(!trace.used_candidates());
    trace.stage("candidate_connect");
    assert!(trace.used_candidates());
}

#[test]
fn raw_anchor_rounds_keep_the_middle_and_change_both_neighbors() -> Result<()> {
    let middle = SocketAddrV4::new(LOCAL, socket_port()?);
    let egress = Cache::default().entry(Egress {
        observer: SocketAddrV4::new(LOCAL, 3478),
        interface: 1, gateway: None,
        local: LOCAL,
        public: LOCAL,
    });
    let first = egress.reserve_raw_anchors(middle, None)?.map(|a| a.port());
    let second = egress.reserve_raw_anchors(middle, None)?.map(|a| a.port());
    assert!(second.iter().all(|p| !first.contains(p) && p.abs_diff(middle.port()) <= 16));
    Ok(())
}

#[tokio::test]
async fn hotspot_pairs_replay_live_cache_offers_and_anchor_reservations() -> Result<()> {
    // Two independent applications on the same egress. Ports and relative
    // submission times only. The carrier's actual public port was unobserved.
    let field = [
        (44679,44681,56119,50945,2823,3232), (44678,44682,56121,56122,3193,3631),
        (44677,44683,50946,56123,562,706),   (44676,44684,50948,50947,708,1077),
        (44675,44685,56124,50949,604,939),   (44679,44681,56125,50950,450,612),
        (44678,44682,56126,56127,524,668),   (44677,44683,50951,56128,515,715),
        (44676,44684,50953,50954,563,711),   (44679,44681,56129,50955,832,1013),
        (44675,44685,56130,50956,693,838),   (44678,44682,56132,56131,588,924),
    ];
    let path = ObservedPath {
        local: SocketAddrV4::new(LOCAL, 44680), mapped: SocketAddrV4::new(LOCAL, 50590),
        observer: SocketAddrV4::new(LOCAL, 3478),
    };
    let key = Egress { observer: path.observer, interface: 1, gateway: None, local: LOCAL, public: LOCAL };
    let entry = Cache::default().entry(key);
    let initial = Estimate {
        stale: Default::default(), samples: 8, preserves_ports: false, domain: PortDomain::default(),
        alternate_domain: None, pools: None, rechecked_random: false,
        regime: NatRegime::Sequential { beta: PortCoupling::Coupled },
    };
    *entry.profile.lock().await = Some(initial.clone());
    let mut wide = 0;
    let mut foreign = 0;
    // Relative offer publication times include the gap between applications.
    let elapsed_ms = [0, 25933, 52811, 78096, 103764, 129308, 178967, 206117, 231574, 257682, 282512, 309404];
    let start = time::Instant::now();
    for (index, (l1,l2,p1,p2,middle_us,last_us)) in field.into_iter().enumerate() {
        let o = MappingObservation { l1, l_mid: 44680, l2, p1, p2: Some(p2) };
        let timing = BurstTiming { first_us: 0, middle_us, last_us };
        let snapshot = entry.profile.lock().await.clone().unwrap();
        let learned = entry.learn_raw_pools(o, Some(&snapshot), start + Duration::from_millis(elapsed_ms[index]));
        let model = learned.as_ref().unwrap_or(&snapshot);
        assert_eq!(model.pools, (index >= 3).then_some(LocalPortPools::PortPairParity));
        for (l, p) in [(l1,p1), (l2,p2)] {
            assert_eq!(LocalPortPools::PortPairParity.group(l), usize::from(p > 53500));
        }
        if p1.abs_diff(p2) > 5000 {
            wide += 1;
            for synchronized in [false,true] {
                let cold = rank_raw_candidates(path, o, Some(&initial), 50590, timing, synchronized);
                assert_eq!(cold.last(), Some(&50590));
                assert_eq!(cold.len(), 5);
                assert_eq!(cold.iter().collect::<std::collections::BTreeSet<_>>().len(), 5);
                for candidates in [&cold[..4], &initial.candidates(o)[..]] {
                    assert!(candidates.iter().all(|p| p.abs_diff(p1).min(p.abs_diff(p2)) == 1));
                    assert!(candidates.iter().any(|p| p.abs_diff(p1) == 1));
                    assert!(candidates.iter().any(|p| p.abs_diff(p2) == 1));
                }
            }
        }
        if l1 == 44678 && l2 == 44682 { foreign += 1; }
    }
    assert_eq!((wide,foreign), (7,3));
    let fitted = entry.profile.lock().await.clone().unwrap();
    let pools = fitted.pools.unwrap();
    // Replay all three historical foreign-pool pairs with a confirmed rule;
    // no fresh anchor from the correct group exists in their original data.
    for (l1,l2,p1,p2,middle_us,last_us) in field {
        let o = MappingObservation { l1, l_mid: 44680, l2, p1, p2: Some(p2) };
        let ports = rank_raw_candidates(path, o, Some(&fitted), 50590, BurstTiming { first_us: 0, middle_us, last_us }, false);
        if l1 == 44678 && l2 == 44682 {
            assert_eq!(ports, [50590]);
        } else {
            assert!(ports.len() >= 2);
            assert_eq!(ports.last(), Some(&50590));
        }
        assert!(ports.iter().all(|p| *p == 50590 || p.abs_diff(50950) < 32));
    }
    for _ in 0..6 {
        let pair = entry.reserve_raw_anchors(path.local, Some(pools))?;
        assert!(pair.iter().all(|a| pools.group(a.port()) == pools.group(44680)));
        assert_ne!(pair[0].port(), pair[1].port());
    }
    // Exhaust only our same-group reservations; the registered endpoint
    // remains usable without promoting a peer from the unrelated group.
    for port in 44664..=44696 {
        if pools.group(port) == pools.group(44680) {
            entry.raw_anchor_ports.lock().unwrap().insert(port, time::Instant::now());
        }
    }
    let [head, tail] = entry.reserve_raw_anchors(path.local, Some(pools))?;
    assert!([head.port(), tail.port()].iter().all(|&p| pools.group(p) != pools.group(44680)));
    assert!(!fitted.stale.load(Ordering::Acquire));
    let contradiction = MappingObservation { l1:44677, l_mid:44680, l2:44681, p1:50945, p2:Some(56119) };
    assert!(!fitted.candidates(contradiction).is_empty());
    assert!(fitted.stale.load(Ordering::Acquire));
    Ok(())
}

#[test]
fn earlier_hotspot_block_jump_does_not_infer_a_local_partition() {
    let pairs = [
        (44679,38188,44681,38189), (44678,38191,44682,38190),
        (44677,38193,44683,38535), (44676,38536,44684,38537),
        (44675,38539,44685,38538), (44679,38540,44681,38541),
    ];
    let mut samples = Vec::new();
    for (l1,p1,l2,p2) in pairs {
        samples.extend([(l1,p1),(l2,p2)]);
        assert!(LocalPortPools::infer(&samples).is_none());
    }
    let model = Estimate {
        stale: Default::default(), samples: 8, preserves_ports: false, domain: PortDomain::default(),
        alternate_domain: None, pools: None, rechecked_random: false,
        regime: NatRegime::Sequential { beta: PortCoupling::Coupled },
    };
    let path = ObservedPath { local: SocketAddrV4::new(LOCAL,44680), mapped: SocketAddrV4::new(LOCAL,38169),
        observer: SocketAddrV4::new(LOCAL,3478) };
    let o = MappingObservation { l1:44677, l_mid:44680, l2:44683, p1:38193, p2:Some(38535) };
    let timing = BurstTiming { first_us:0, middle_us:509, last_us:896 };
    assert_eq!(rank_raw_candidates(path,o,Some(&model),38169,timing,false), [38387,38531,38197,38386,38169]);
}

async fn install_peer(
    app: &Arc<crate::backend::App>,
    profile: Profile,
    owner: bool,
) -> Result<Arc<Running>> {
    let mode = profile.pair.mode.clone();
    install_peer_with_listener(app, profile, owner, &mode).await
}

pub(in crate::runtime) async fn install_peer_with_listener(
    app: &Arc<crate::backend::App>, profile: Profile, owner: bool, listener_mode: &str,
) -> Result<Arc<Running>> {
    let mut settings = Settings {
        path_selection: format!("{listener_mode}-only"),
        discovery_mode: "direct".into(),
        listen_port: socket_port()?,
        source_port: socket_port()?,
        ..Default::default()
    };
    while settings.source_port == settings.listen_port {
        settings.source_port = socket_port()?;
    }
    settings.tcp_stun.clear();
    settings.extra.insert(
        "disableGatewayMapping".into(),
        serde_json::Value::Bool(true),
    );
    let network = Network {
        projection: Default::default(),
        legacy_adapter: None,
        id: conwu_core::id(),
        name: "TCP 预测回环".into(),
        configuration_id: conwu_core::id(),
        settings,
        profile: Some(profile),
        enabled: true,
        paused: false,
        created_here: owner,
        created_at: conwu_core::unix_seconds(),
        approved_settings: None,
        peer_name: String::new(),
        pkarr_seed: String::new(),
        pkarr_sequence: 0,
        peer_pkarr: String::new(),
        bootstrap: vec![],
        creation_operation: String::new(),
        creation_digest: String::new(),
    };
    let id = network.id.clone();
    app.engine.install(network).await?;
    app.engine.current(&id).context("回环网络未启动")
}

fn coordinated_config(running: &Running, service: &str) -> Arc<Network> {
    let mut current = running.config.write().unwrap();
    let mut next = current.as_ref().clone();
    next.settings.discovery_mode = "coordinator".into();
    next.settings.service = service.into();
    *current = Arc::new(next);
    current.clone()
}

#[tokio::test]
async fn resumed_route_requires_a_fresh_pong_before_it_can_carry_payload() -> Result<()> {
    let host = crate::tests::app().await?;
    let guest = crate::tests::app().await?;
    let mut owner = Profile::create("tcp")?;
    let member = Profile::import(&owner.issue(None)?.export()?)?;
    let a = install_peer_with_listener(&host, owner.clone(), true, "tcp").await?;
    let b = install_peer_with_listener(&guest, member.clone(), false, "tcp").await?;
    let address = (LOCAL, b.config.read().unwrap().settings.listen_port).into();
    let pipe = transport::connect(address, &a.cancel).await?;
    let id = a.config.read().unwrap().id.clone();
    host.engine.tracker.spawn(host.engine.clone().serve(pipe, "tcp".into(), address, Some(id)));
    let deadline = time::Instant::now() + TEST_WAIT;
    assert!(wait_for_member_link(&a, deadline, None).await && wait_for_member_link(&b, deadline, None).await);

    for remote in [false, true] {
        let (sink, _silent) = tokio::sync::mpsc::channel(32);
        let (id, original, old_nonce) = {
            let mut guard = a.peer.lock().unwrap();
            let peer = guard.as_mut().unwrap();
            let id = peer.chosen.clone().unwrap();
            let route = peer.routes.get_mut(&id).unwrap();
            (id, std::mem::replace(&mut route.tx, sink), route.challenge)
        };
        if remote {
            a.resume_routes(Some(true));
            a.resume_routes(Some(false));
        } else {
            let mut config = a.config.read().unwrap().as_ref().clone();
            config.paused = true;
            host.engine.install(config.clone()).await?;
            config.paused = false;
            host.engine.install(config).await?;
        }
        // A valid protected reply carrying the pre-pause nonce must not restore the route.
        let stale = a.peer.lock().unwrap().as_mut().unwrap().link.probe(old_nonce)?.unwrap();
        let reply = b.peer.lock().unwrap().as_mut().unwrap().link.receive(&stale, false).reply.unwrap();
        assert!(a.receive(&reply, &id, &host.engine.events));
        assert!(!member_link_verified(&a, None));
        assert!(!a.metrics.read().unwrap().connected);
        a.peer.lock().unwrap().as_mut().unwrap().routes.get_mut(&id).unwrap().tx = original;
        assert!(wait_for_member_link(&a, time::Instant::now() + TEST_WAIT, None).await);
        assert_eq!(a.peer.lock().unwrap().as_ref().unwrap().chosen.as_ref(), Some(&id));
        let packet = crate::tests::packet(owner.local_ip()?, member.local_ip()?, u8::from(remote));
        a.memory.as_ref().unwrap().inject(packet.clone())?;
        time::timeout(TEST_WAIT, async {
            loop {
                if b.memory.as_ref().unwrap().drain().contains(&packet) { break; }
                time::sleep(Duration::from_millis(10)).await;
            }
        }).await?;
    }
    host.engine.shutdown().await?;
    guest.engine.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn prewarm_keeps_the_old_path_until_the_new_route_is_mutually_authenticated() -> Result<()> {
    for lanes in [false, true] {
        let host = crate::tests::app().await?;
        let guest = crate::tests::app().await?;
        let mut a_profile = Profile::create("tcp")?;
        let b_profile = Profile::import(&a_profile.issue(None)?.export()?)?;
        let a = install_peer_with_listener(&host, a_profile.clone(), true, "tcp").await?;
        let b = install_peer_with_listener(&guest, b_profile.clone(), false, "tcp").await?;
        for running in [&a, &b] {
            Arc::make_mut(&mut running.config.write().unwrap()).settings.stream_flow_lanes = lanes;
        }
        let b_listen = SocketAddr::from((LOCAL, b.config.read().unwrap().settings.listen_port));
        let a_id = a.config.read().unwrap().id.clone();
        let endpoint: SocketAddr = "203.0.113.45:44123".parse()?;
        let pipe = transport::connect(b_listen, &a.cancel).await?;
        host.engine.tracker.spawn(host.engine.clone().serve(pipe, "tcp".into(), endpoint, Some(a_id)));
        let deadline = time::Instant::now() + TEST_WAIT;
        assert!(wait_for_member_link(&a, deadline, Some(endpoint)).await);
        assert!(wait_for_member_link(&b, deadline, None).await);
        assert_eq!(a.reconnect.lock().unwrap().reflexive_endpoint(), Some(endpoint));
        let active = |running: &Running| {
            let guard = running.peer.lock().unwrap();
            let peer = guard.as_ref().unwrap();
            let id = peer.chosen.as_ref().unwrap();
            (id.clone(), peer.routes[id].cancel.clone())
        };
        let (a_old, a_cancel) = active(&a);
        let (b_old, b_cancel) = active(&b);
        a.request_prewarm("fixture_link_changed", &host.engine.events);
        let goal = a.mobility.lock().unwrap().goal().context("主机预热未启动")?;
        let began = goal.began;
        time::timeout(TEST_WAIT, async {
            loop {
                if b.mobility.lock().unwrap().goal().is_some() { break; }
                time::sleep(Duration::from_millis(20)).await;
            }
        }).await?;
        assert!(!member_link_verified_since(&a, None, Some(began)));

        // A TCP handshake without an authenticated ConWU member never displaces the live route.
        let invalid_listener = TcpListener::bind((LOCAL, 0)).await?;
        let invalid_endpoint = invalid_listener.local_addr()?;
        let request = CancellationToken::new();
        let (failed, _) = tokio::join!(
            host.engine.dial_replacement(&a, "tcp", invalid_endpoint, goal, &request, None),
            async {
                let (foreign, _) = invalid_listener.accept().await?;
                drop(foreign);
                Ok::<_, anyhow::Error>(())
            },
        );
        assert!(!failed?);
        assert_eq!(active(&a).0, a_old);
        assert_eq!(active(&b).0, b_old);
        assert!(!a_cancel.is_cancelled() && !b_cancel.is_cancelled());

        let send = async {
            for marker in 1..=20 {
                let packet = crate::tests::packet(a_profile.local_ip()?, b_profile.local_ip()?, marker);
                a.memory.as_ref().unwrap().inject(packet.clone())?;
                let delivered = time::timeout(Duration::from_secs(2), async {
                    loop {
                        let packets = b.memory.as_ref().unwrap().drain();
                        if !packets.is_empty() { return packets; }
                        time::sleep(Duration::from_millis(10)).await;
                    }
                }).await?;
                assert_eq!(delivered, [packet]);
                time::sleep(Duration::from_millis(100)).await;
            }
            Ok::<_, anyhow::Error>(())
        };
        let new_path = async {
            assert!(host.engine.dial_replacement(&a, "tcp", b_listen, goal, &request, None).await?);
            time::timeout(TEST_WAIT, async {
                loop {
                    if active(&a).0 != a_old && active(&b).0 != b_old { break; }
                    time::sleep(Duration::from_millis(10)).await;
                }
            }).await?;
            assert!(!a_cancel.is_cancelled() && !b_cancel.is_cancelled());
            time::timeout(Duration::from_millis(1100), async {
                tokio::join!(a_cancel.cancelled(), b_cancel.cancelled());
            }).await?;
            Ok::<_, anyhow::Error>(())
        };
        tokio::try_join!(send, new_path)?;
        host.engine.shutdown().await?;
        guest.engine.shutdown().await?;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn moved_exit_prewarm_reaches_member_coordination_after_direct_dial_fails() -> Result<()> {
    use crate::model::LocalPortRange;

    let host = crate::tests::app().await?;
    let guest = crate::tests::app().await?;
    let mut owner = Profile::create("tcp")?;
    let member = Profile::import(&owner.issue(None)?.export()?)?;
    let a = install_peer(&host, owner.clone(), true).await?;
    let b = install_peer(&guest, member.clone(), false).await?;
    let listen = |running: &Running| (LOCAL, running.config.read().unwrap().settings.listen_port).into();
    let (a_listen, b_listen): (SocketAddr, SocketAddr) = (listen(&a), listen(&b));
    for running in [&a, &b] {
        Arc::make_mut(&mut running.config.write().unwrap()).settings.stream_flow_lanes = true;
    }

    let pipe = transport::connect(b_listen, &a.cancel).await?;
    let old_pipe = pipe.cancel.clone();
    let id = a.config.read().unwrap().id.clone();
    host.engine.tracker.spawn(host.engine.clone().serve(pipe, "tcp".into(), b_listen, Some(id)));
    let deadline = time::Instant::now() + TEST_WAIT;
    assert!(wait_for_member_link(&a, deadline, None).await && wait_for_member_link(&b, deadline, None).await);
    time::timeout_at(deadline, async {
        while !a.metrics.read().unwrap().connected || !b.metrics.read().unwrap().connected {
            time::sleep(Duration::from_millis(10)).await;
        }
    }).await?;
    let active = |running: &Running| running.peer.lock().unwrap().as_ref().and_then(|peer| peer.chosen.clone());
    let a_old = active(&a).context("主机缺少活跃路径")?;
    let b_old = active(&b).context("从机缺少活跃路径")?;

    // The test NAT forwards the new mapping to the listener. Its old listener
    // source addresses cannot take a Binding measurement after moving exits.
    let a_port = crate::raw::free_tcp_in(None, &[a_listen.port(), b_listen.port()])?;
    let b_port = crate::raw::free_tcp_in(None, &[a_listen.port(), b_listen.port(), a_port])?;
    let (coordinator, observer, stop, server, requests) = crate::coordinator::prediction_fixture(host.clone(), &owner, move |source| async move {
        match source.port() {
            port if port == a_port => Some(a_listen),
            port if port == b_port => Some(b_listen),
            _ => None,
        }
    }).await?;
    let _stop_guard = stop.clone().drop_guard();
    let refused = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None)?;
    refused.bind(&SocketAddr::from((LOCAL, 0)).into())?;
    let refused = (refused.local_addr()?.as_socket().context("缺少拒绝连接的回环地址")?, refused);
    for (running, port) in [(&a, a_port), (&b, b_port)] {
        let mut config = running.config.write().unwrap();
        let network = Arc::make_mut(&mut config);
        network.settings.discovery_mode = "coordinator".into();
        network.settings.service = format!("http://{coordinator}/");
        network.settings.tcp_stun = vec![observer.to_string()];
        network.settings.local_port_range = Some(LocalPortRange { min: port, max: port });
        // Exercise the synchronized member fallback without relying on
        // simultaneous open or random NAT port collisions on loopback.
        network.settings.disable_symmetric_collision = true;
        network.bootstrap = vec![refused.0.to_string()];
    }
    *a.observed_tcp.write().unwrap() = Some(TcpAddresses {
        local: SocketAddr::from(([10, 2, 0, 12], a_listen.port())),
        mapped: a_listen,
        observer,
    });
    host.engine.physical_link_changed(false).await;
    let goal = a.mobility.lock().unwrap().goal().context("出口切换未启动预热")?;

    let receive = async |running: &Running, packet: Vec<u8>| -> Result<()> {
        time::timeout(Duration::from_secs(2), async {
            loop {
                let packets = running.memory.as_ref().unwrap().drain();
                if !packets.is_empty() { assert_eq!(packets, [packet]); break; }
                time::sleep(Duration::from_millis(10)).await;
            }
        }).await?;
        Ok(())
    };
    let run = async {
        let mut saw_old = false;
        for marker in 1u16.. {
            // Use TCP-shaped IP frames with opposite directions and keep the
            // same pair of virtual endpoints across the carrier switch.
            let packet = |from, to| {
                let mut p = crate::tests::packet(from, to, marker as u8);
                p[9] = 6;
                let checksum = u32::from(u16::from_be_bytes([p[10], p[11]])) + 11;
                p[10..12].copy_from_slice(&(((checksum & 0xffff) + (checksum >> 16)) as u16).to_be_bytes());
                p[32] = 5 << 4;
                p
            };
            let left = packet(owner.local_ip()?, member.local_ip()?);
            let right = packet(member.local_ip()?, owner.local_ip()?);
            a.memory.as_ref().unwrap().inject(left.clone())?;
            b.memory.as_ref().unwrap().inject(right.clone())?;
            tokio::try_join!(receive(&b, left), receive(&a, right))?;
            assert!(a.metrics.read().unwrap().connected && b.metrics.read().unwrap().connected);
            let (ta, tb) = (active(&a), active(&b));
            saw_old |= ta.as_ref() == Some(&a_old) && tb.as_ref() == Some(&b_old);
            let drained = |running: &Running, old: &str| running.peer.lock().unwrap().as_ref()
                .is_some_and(|peer| peer.drain.is_none() && !peer.routes.contains_key(old));
            if old_pipe.is_cancelled() && ta.is_some() && tb.is_some()
                && drained(&a, &a_old) && drained(&b, &b_old)
            {
                assert!(saw_old);
                assert!(member_link_verified_since(&a, None, Some(goal.began)));
                break;
            }
            time::sleep(Duration::from_millis(30)).await;
        }
        Ok::<_, anyhow::Error>(())
    };
    time::timeout(Duration::from_secs(25), run).await.context("成员预热未在预算内认证、切换并关闭旧 TCP 承载")??;
    assert!(requests.load(Ordering::Relaxed) >= 2);
    for (app, source) in [(&host, a_port), (&guest, b_port)] {
        let path = time::timeout(Duration::from_secs(1), async {
            loop {
                let journal = std::fs::read_to_string(app.store.root.join("conwu.log.jsonl"))?;
                let path: Vec<Value> = journal.lines().filter_map(|line| serde_json::from_str(line).ok())
                    .map(|entry: Value| entry["path"].clone()).filter(|entry| entry["attempt"] == goal.id.to_string()).collect();
                if path.iter().any(|entry| entry["status"] == "drain_finished") { return Ok::<_, anyhow::Error>(path); }
                time::sleep(Duration::from_millis(10)).await;
            }
        }).await??;
        for stage in ["direct_dial_failed", "egress_resolved", "member_scheduled", "replacement_authenticated", "switched", "drain_finished"] {
            assert!(path.iter().any(|entry| entry["status"] == stage), "缺少 {stage}：{path:?}");
        }
        assert!(path.iter().any(|entry| entry["local"] == format!("{LOCAL}:{source}")));
        assert!(path.iter().any(|entry| entry["status"] == "drain_finished" && entry["elapsed_ms"].as_u64().is_some_and(|ms| ms >= 750)));
    }
    stop.cancel();
    server.await?;
    host.engine.shutdown().await?;
    guest.engine.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn first_managed_watch_waits_for_the_directory_and_local_publication() -> Result<()> {
    use axum::{Json, Router, extract::State, http::StatusCode, response::IntoResponse, routing::{get, post, put}};
    use conwu_core::{identity::Directory, metadata::{Envelope, Snapshot}};
    use std::sync::atomic::AtomicUsize;
    use tokio::sync::Notify;

    struct Registry {
        before: Directory,
        after: Directory,
        node: Mutex<Option<Envelope>>,
        phase: AtomicUsize,
        read: [Notify; 3],
        watched: Notify,
        premature: AtomicUsize,
    }

    impl Registry {
        fn snapshot(&self, phase: usize) -> Snapshot {
            Snapshot {
                directory: if phase == 0 { &self.before } else { &self.after }.clone(),
                nodes: if phase == 2 { self.node.lock().unwrap().clone().into_iter().collect() } else { vec![] },
                traversal: vec![],
                capabilities: Default::default(),
            }
        }
    }

    let app = crate::tests::app().await?;
    let mut owner = Profile::create("tcp")?;
    let before = owner.directory.clone().unwrap();
    let guest = Profile::import(&owner.issue(None)?.export()?)?;
    let running = install_peer(&app, guest, false).await?;
    let registry = Arc::new(Registry {
        before,
        after: owner.directory.unwrap(),
        node: Mutex::new(None),
        phase: AtomicUsize::new(0),
        read: Default::default(),
        watched: Notify::new(),
        premature: AtomicUsize::new(0),
    });
    let router = Router::new()
        .route("/v3/mesh/{network}/directory", put(|| async { StatusCode::OK }))
        .route("/v3/mesh/{network}/nodes/{slot}", put(
            |State(registry): State<Arc<Registry>>, Json(node): Json<Envelope>| async move {
                *registry.node.lock().unwrap() = Some(node);
                StatusCode::OK
            },
        ))
        .route("/v3/mesh/{network}", get(|State(registry): State<Arc<Registry>>| async move {
            let phase = registry.phase.load(Ordering::Relaxed);
            let snapshot = registry.snapshot(phase);
            registry.read[phase].notify_one();
            Json(snapshot)
        }))
        .route("/v3/mesh/{network}/watch", post(|State(registry): State<Arc<Registry>>| async move {
            let phase = registry.phase.load(Ordering::Relaxed);
            if phase < 2 {
                registry.premature.fetch_add(1, Ordering::Relaxed);
                return StatusCode::FORBIDDEN.into_response();
            }
            registry.watched.notify_one();
            Json(crate::coordinator::WatchResponse {
                server_epoch: Uuid::new_v4(), cursor: 1, reset: true,
                changes: vec![], snapshot: registry.snapshot(phase),
            }).into_response()
        }))
        .with_state(registry.clone());
    let listener = TcpListener::bind((LOCAL, 0)).await?;
    let service = format!("http://{}/", listener.local_addr()?);
    let stop = app.engine.cancel.clone();
    let server = tokio::spawn(async move {
        axum::serve(listener, router).with_graceful_shutdown(stop.cancelled_owned()).await
    });
    let config = coordinated_config(&running, &service);

    for phase in 0..registry.read.len() {
        registry.phase.store(phase, Ordering::Relaxed);
        running.refresh.notify_one();
        time::timeout(TEST_WAIT, registry.read[phase].notified()).await?;
        if phase < 2 {
            time::sleep(Duration::from_millis(700)).await;
            assert!(!running.managed_discovery_ready(&config));
            assert_eq!(registry.premature.load(Ordering::Relaxed), 0, "目录或成员公告尚未同步便发起了 watch");
        }
    }
    time::timeout(TEST_WAIT, registry.watched.notified()).await?;
    assert!(running.managed_discovery_ready(&config));
    assert_eq!(registry.premature.load(Ordering::Relaxed), 0);
    app.engine.shutdown().await?;
    server.await??;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn coordinated_tcp_prediction_delivers_authenticated_loopback_traffic() -> Result<()> {
    let mode = "tcp";
    verify_later_stream_candidate(mode).await
        .with_context(|| format!("{mode} 未完成后续候选验证"))?;
    Ok(())
}

async fn verify_later_stream_candidate(mode: &str) -> Result<()> {
    // Reserve the first candidate before either application binds a listener.
    let unavailable = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None)?;
    unavailable.bind(&SocketAddr::from((LOCAL, 0)).into())?;
    let center = unavailable.local_addr()?.as_socket().context("缺少测试端口")?.port();
    let correct = center.checked_add(2).context("测试端口超出范围")?;
    let predicted = TcpListener::bind((LOCAL, correct)).await?;
    let target = TcpListener::bind((LOCAL, 0)).await?;

    let host = crate::tests::app().await?;
    let client_app = crate::tests::app().await?;
    let mut owner = Profile::create(mode)?;
    let guest = Profile::import(&owner.issue(None)?.export()?)?;
    let a = install_peer(&host, owner.clone(), true).await?;
    let b = install_peer(&client_app, guest.clone(), false).await?;

    // The two listener halves simulate NAT port forwarding on loopback.
    let b_mapped = ipv4(target.local_addr()?);
    let a_mapped = SocketAddrV4::new(LOCAL, correct);
    let b_local = SocketAddrV4::new(LOCAL, socket_port()?);
    let forward_stop = CancellationToken::new();
    let _forward_guard = forward_stop.clone().drop_guard();
    let stop = forward_stop.clone();
    let forward = tokio::spawn(async move {
        let ((mut left, _), (mut right, source)) =
            tokio::try_join!(target.accept(), predicted.accept())?;
        let result = tokio::select! {
            _ = stop.cancelled() => Ok(()),
            result = tokio::io::copy_bidirectional(&mut left, &mut right) => result.map(|_| ()),
        };
        result.map(|_| source)
    });

    let pending = Arc::new(Mutex::new(
        None::<(SocketAddr, oneshot::Sender<SocketAddr>)>,
    ));
    let stall_anchors = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stall = stall_anchors.clone();
    let (coordinator, observer, stop, server, requests) =
        crate::coordinator::prediction_fixture(host.clone(), &owner, move |remote| {
            let pending = pending.clone();
            let stall = stall.load(Ordering::Relaxed);
            async move {
                if remote == SocketAddr::V4(b_local) {
                    return Some(b_mapped.into());
                }
                if stall { time::sleep(Duration::from_secs(3)).await; return None; }
                // Both anchor replies arrive later than the previous warmup
                // and tail deadlines, even after a successful TCP open.
                time::sleep(Duration::from_millis(470)).await;
                // Wide warmup prebinds the two anchors in local port order.
                // Both orders rank the unavailable candidate ahead of the listener.
                let rx = {
                    let mut pending = pending.lock().unwrap();
                    if let Some((other, tx)) = pending.take() {
                        let (first, second) = if other.port() < remote.port() {
                            (center - 1, center + 1)
                        } else {
                            (center + 1, center - 1)
                        };
                        let _ = tx.send(SocketAddr::new(LOCAL.into(), first));
                        return Some(SocketAddr::new(LOCAL.into(), second));
                    }
                    let (tx, rx) = oneshot::channel();
                    *pending = Some((remote, tx));
                    rx
                };
                rx.await.ok()
            }
        })
        .await?;
    let _stop_guard = stop.clone().drop_guard();
    let address = format!("http://{coordinator}/");
    let client = Client::open(&address, "", false).await?;
    assert_ne!(client.endpoint, observer, "STUN must work on a separate service");
    let observer = ipv4(observer);
    let receiver_observation = discovery::observe_tcp_from(b_local.into(), observer.into()).await?;
    let receiver_observation = tokio::sync::Mutex::new(Some(receiver_observation));
    let a_path = ObservedPath {
        local: SocketAddrV4::new(LOCAL, socket_port()?),
        mapped: a_mapped,
        observer,
    };
    let b_path = ObservedPath {
        local: b_local,
        mapped: b_mapped,
        observer,
    };

    let (x, y) = tokio::try_join!(
        client.member(&owner, a.boot, a_path.mapped.into(), crate::assistance::MemberPoll { wait: true, prediction: true, finished: None, collision: true }),
        client.member(&guest, b.boot, b_path.mapped.into(), crate::assistance::MemberPoll { wait: true, prediction: true, finished: None, collision: true }),
    )?;
    let (
        crate::assistance::Schedule::Ready(round, delay),
        crate::assistance::Schedule::Ready(peer_round, _),
    ) = (
        crate::assistance::Schedule::read(&x.0, x.1)?,
        crate::assistance::Schedule::read(&y.0, y.1)?,
    )
    else {
        anyhow::bail!("回环协调未安排双端轮次")
    };
    ensure!(round == peer_round && x.0["TcpPrediction"] == true && y.0["TcpPrediction"] == true);
    time::sleep(delay).await;

    let cache = Cache::default();
    let egress = cache.entry(Egress::read(a_path).await?);
    let estimate = egress
        .estimate(a_path, &stop, None, &[], None)
        .await?
        .context("回环热身未识别画像")?;
    assert_eq!(
        estimate.regime,
        NatRegime::Sequential {
            beta: PortCoupling::Independent
        }
    );
    let expected = estimate.candidates(MappingObservation {
        l1: 51000, l_mid: 51001, l2: 51002, p1: center - 1, p2: Some(center + 1),
    });
    assert_eq!(&expected[..2], &[center, correct]);
    let sender_observation = tokio::sync::Mutex::new(None);
    let sender = Session {
        trace: Trace::new(round, "reconnect", "test", mode), components: &host.engine.components,
        client: &client,
        signal: Signal::Member {
            profile: &owner,
            peer: &guest.member,
            boot: a.boot,
            supports_dual: false,
        },
        round,
        plan_hash: None,
        mapping_kind: None, local_port_hint: None, local_port_range: None, collision_opening: false, prewarm_after: None,
        path: a_path,
        observation: &sender_observation,
        target: b_mapped,
        stop: &stop,
    };
    let receiver = Session {
        trace: Trace::new(round, "reconnect", "test", mode), components: &client_app.engine.components,
        client: &client,
        signal: Signal::Member {
            profile: &guest,
            peer: &owner.member,
            boot: b.boot,
            supports_dual: false,
        },
        round,
        plan_hash: None,
        mapping_kind: None, local_port_hint: None, local_port_range: None, collision_opening: false, prewarm_after: None,
        path: b_path,
        observation: &receiver_observation,
        target: a_mapped,
        stop: &stop,
    };

    let dial_only = Estimate {
        preserves_ports: false,
        pools: None,
        stale: Default::default(),
        rechecked_random: false,
        samples: 6, domain: PortDomain::default(), alternate_domain: None,
        regime: if mode == "tcp" { NatRegime::Random }
            else { NatRegime::BoundedRandom { min: 30080, max: 30208 } },
    };
    // A rejected obsolete round cannot contaminate the active role declarations.
    let mut stale = Session { round: Uuid::new_v4(), ..receiver };
    assert!(stale.run(Some(dial_only.clone())).await.is_err());
    stale.round = round;
    let receiver = stale;
    let before = requests.load(Ordering::Relaxed);
    let (left, right) = time::timeout(TEST_WAIT, async {
        tokio::try_join!(sender.run(Some(estimate.clone())), receiver.run(Some(dial_only)))
    })
    .await.with_context(|| format!("未完成预测建连。发送端 {}，回连端 {}", sender.trace.snapshot(), receiver.trace.snapshot()))?
    .context("建立预测 TCP 套接字")?;
    assert!(sender.trace.snapshot()["stages_ms"]["plan_confirmed"].is_number());
    assert!(receiver.trace.snapshot()["stages_ms"]["plan_confirmed"].is_number());
    assert!(requests.load(Ordering::Relaxed) > before);
    let left = left.context("中包套接字未完成接管")?;
    let right = right.context("对端未命中预测候选")?;
    assert_eq!(right.local_addr()?, b_path.local.into());
    assert_eq!(right.peer_addr()?, a_mapped.into());
    let lease = receiver.trace.snapshot()["stun_lease"].clone();
    assert_eq!(lease["state"], "binding_ok");
    // The lease can also complete a keepalive while the candidate is connecting.
    assert!(lease["successful_checks"].as_u64().is_some_and(|count| count >= 1));
    assert_eq!(lease["local"], b_local.to_string());

    let a_config = coordinated_config(&a, &address);
    let b_config = coordinated_config(&b, &address);
    tokio::try_join!(
        host.engine
            .serve_predicted_socket(&a, &a_config, &guest.member, left, None),
        client_app
            .engine
            .serve_predicted_socket(&b, &b_config, &owner.member, right, None),
    )
    .context("把命中候选交给承载层")?;
    time::timeout(TEST_WAIT, async {
        while !a.metrics.read().unwrap().connected || !b.metrics.read().unwrap().connected {
            time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .context("回环预测尚未完成 MeshLink 路径验证")?;
    let left = crate::tests::packet(owner.local_ip()?, guest.local_ip()?, 0x37);
    let right = crate::tests::packet(guest.local_ip()?, owner.local_ip()?, 0x53);
    a.memory.as_ref().unwrap().inject(left.clone())?;
    b.memory.as_ref().unwrap().inject(right.clone())?;
    time::timeout(TEST_WAIT, async {
        while a.metrics.read().unwrap().received == 0 || b.metrics.read().unwrap().received == 0 {
            time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .context("回环预测未在两个方向交付业务报文")?;
    assert_eq!(a.memory.as_ref().unwrap().drain(), [right]);
    assert_eq!(b.memory.as_ref().unwrap().drain(), [left]);

    forward_stop.cancel();
    assert_eq!(forward.await?.context("关闭回环转发")?, b_path.local.into());
    // Use the remaining agreed sender slot against a bound, non-listening port.
    stall_anchors.store(true, Ordering::Relaxed);
    let trace = Trace::new(round, "reconnect", "burst", mode);
    trace.attempt(1, "burst");
    let dead = Session { target: SocketAddrV4::new(LOCAL, center), trace: trace.clone(), ..sender };
    match dead.burst(&estimate, 1, &mut None, false, OPEN_WAIT).await {
        Err(error) => {
            let refused = error.downcast_ref::<std::io::Error>().context("s_mid lost its OS error")?;
            assert_eq!(refused.kind(), std::io::ErrorKind::ConnectionRefused);
            assert!(refused.raw_os_error().is_some());
        }
        Ok(None) => {
            // Some kernels report refusal only after the anchor deadline.
            // That pending connect must have been abandoned before signaling.
            assert!(trace.native_sampling_failed());
            assert!(trace.snapshot()["stages_ms"]["middle_abandoned_after_anchors"].is_number());
        }
        Ok(Some(_)) => panic!("middle unexpectedly connected to a non-listening port"),
    }
    let offer = receiver.signal(false, None, None, Some(1)).await?.offer.context("missing terminal offer")?;
    assert!(offer.ports.is_empty(), "early failure published live candidates");
    host.engine.shutdown().await?;
    client_app.engine.shutdown().await?;
    stop.cancel();
    server.await?;
    Ok(())
}

#[test]
fn missed_low_ttl_is_scoped_to_the_egress_and_peer_and_expires() {
    let cache = Cache::default();
    let key = Egress { observer: SocketAddrV4::new(LOCAL, 3478), local: LOCAL,
        public: Ipv4Addr::new(203, 0, 113, 4), interface: 1, gateway: None };
    let remote = Ipv4Addr::new(198, 51, 100, 7);
    let entry = cache.entry(key);
    assert!(!entry.allow_opening_probe(false, remote));
    assert!(!entry.allow_opening_probe(true, key.public));
    assert!(entry.allow_opening_probe(true, remote));
    entry.opening_probe_missed(remote);
    assert!(!entry.allow_opening_probe(true, remote));
    assert!(entry.allow_opening_probe(true, Ipv4Addr::new(198, 51, 100, 8)));
    assert!(cache.entry(Egress { interface: 2, ..key }).allow_opening_probe(true, remote));
    assert!(!cache.entry(key).allow_opening_probe(true, remote));
    entry.missed_openings.lock().unwrap().front_mut().unwrap().1 = time::Instant::now() - TARGET_POOL_RECHECK;
    assert!(cache.entry(key).allow_opening_probe(true, remote));
}

#[tokio::test]
async fn egress_changes_isolate_and_reuse_the_cached_nat_profile() -> Result<()> {
    let cache = Cache::default();
    let first = Egress {
        observer: SocketAddrV4::new(LOCAL, 3478),
        local: LOCAL,
        public: Ipv4Addr::new(203, 0, 113, 11),
        interface: 1, gateway: None,
    };
    let original = cache.entry(first);
    *original.profile.lock().await = Some(Estimate {
        preserves_ports: false,
        pools: None,
        stale: Default::default(),
        rechecked_random: false,
        samples: 6,
        domain: PortDomain::default(),
        alternate_domain: None,
        regime: NatRegime::Random,
    });
    assert!(Arc::ptr_eq(&original, &cache.entry(first)));
    let moved = cache.entry(Egress {
        interface: 2,
        ..first
    });
    assert!(original.retired.is_cancelled());
    assert!(moved.profile.lock().await.is_none());
    let remapped = cache.entry(Egress {
        interface: 2,
        public: Ipv4Addr::new(203, 0, 113, 12),
        ..first
    });
    assert!(moved.retired.is_cancelled());
    assert!(remapped.profile.lock().await.is_none());
    let moved_gateway = cache.entry(Egress {
        gateway: Some(Ipv4Addr::new(192, 168, 0, 1)),
        ..first
    });
    assert!(moved_gateway.profile.lock().await.is_none());
    let returned = cache.entry(first);
    assert!(!returned.retired.is_cancelled());
    assert!(original.retired.is_cancelled());
    assert!(Arc::ptr_eq(&original.data, &returned.data));
    assert_eq!(returned.profile.lock().await.as_ref().unwrap().samples, 6);
    Ok(())
}

#[tokio::test]
async fn link_change_retires_both_leases_using_the_same_observer() -> Result<()> {
    let cache = Cache::default();
    let first = ObservedPath {
        local: SocketAddrV4::new(LOCAL, 45000),
        mapped: "198.51.100.10:43000".parse()?,
        observer: SocketAddrV4::new(LOCAL, 3478),
    };
    let second = ObservedPath {
        local: SocketAddrV4::new(LOCAL, 45001),
        mapped: "198.51.100.10:43001".parse()?,
        ..first
    };
    let current = Egress::read(first).await?;
    let retired = cache.entry(Egress { interface: 3, ..current });
    assert!(cache.link_changed(first.addresses(), false).await);
    assert!(retired.retired.is_cancelled());
    assert!(cache.link_changed(second.addresses(), false).await);
    cache.entry(current);
    assert!(!cache.link_changed(second.addresses(), false).await);
    Ok(())
}

#[test]
fn invalidated_warmup_uses_live_anchors_for_all_in_flight_snapshots() {
    let model = Estimate {
        stale: Default::default(), preserves_ports: false, samples: 6, pools: None,
        domain: PortDomain::default(), alternate_domain: None, rechecked_random: false,
        regime: NatRegime::BoundedRandom { min: 23788, max: 23830 },
    };
    let pending = model.clone();
    let fresh = Estimate { stale: Default::default(), ..model.clone() };
    let observation = MappingObservation { l1: 47999, l_mid: 48000, l2: 48001, p1: 23810, p2: Some(23812) };
    let path = ObservedPath { local: SocketAddrV4::new(LOCAL, 48000),
        mapped: SocketAddrV4::new(LOCAL, 47900), observer: SocketAddrV4::new(LOCAL, 3478) };
    let timing = BurstTiming { first_us: 0, middle_us: 530, last_us: 1000 };
    for synchronized in [false, true] {
        let ports = rank_raw_candidates(path, observation, Some(&model), 47900, timing, synchronized);
        assert_eq!(ports[0], 23811);
        assert_eq!(ports.len(), 16);
        assert_eq!(ports.last(), Some(&47900));
    }
    let moved = MappingObservation { p1: 23710, p2: Some(23600), ..observation };
    assert_eq!(&model.candidates(moved)[..4], &[23709, 23711, 23599, 23601]);
    assert_eq!(pending.candidates(observation),
        rank_live_anchors(model.domain, observation, 16, None));
    assert!(!fresh.stale.load(std::sync::atomic::Ordering::Acquire));
    assert_ne!(fresh.candidates(observation), pending.candidates(observation));
}

#[test]
fn synchronized_quiet_counter_uses_the_middle_allocation_despite_late_helper_submission() {
    let anchors = MappingObservation { l1: 47999, l_mid: 48000, l2: 48001, p1: 42069, p2: Some(42075) };
    let timing = BurstTiming { first_us: 0, middle_us: 955, last_us: 1000 };
    let estimate = Estimate {
        stale: Default::default(), samples: 6, preserves_ports: false, domain: PortDomain::default(),
        alternate_domain: None, pools: None, rechecked_random: false,
        regime: NatRegime::Sequential { beta: PortCoupling::Independent },
    };
    assert_eq!(estimate.burst_candidates(anchors, timing, true)[0], 42072);
    let reverse = MappingObservation { p1: 42075, p2: Some(42069), ..anchors };
    assert_eq!(estimate.burst_candidates(reverse, timing, true)[0], 42072);
    assert_eq!(estimate.burst_candidates(anchors, timing, false)[0], 42074);
    let block = Estimate { regime: NatRegime::BoundedRandom { min: 42048, max: 42110 }, ..estimate };
    assert_eq!(block.burst_candidates(anchors, timing, true)[0], 42074);
}

#[tokio::test]
async fn a_silent_resample_leaves_live_anchors_available_and_the_next_sample_replaces_them() -> Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = TcpListener::bind((LOCAL, 0)).await?;
    let observer = ipv4(listener.local_addr()?);
    let public = Ipv4Addr::new(203, 0, 113, 5);
    let cache = Cache::default();
    let entry = cache.entry(Egress { observer, local: LOCAL, public, interface: 1, gateway: None, });
    let path = ObservedPath { local: SocketAddrV4::new(LOCAL, 48000),
        mapped: SocketAddrV4::new(public, 23820), observer };
    let stale = Arc::new(std::sync::atomic::AtomicBool::new(true));
    *entry.profile.lock().await = Some(Estimate { stale: stale.clone(), samples: 6, preserves_ports: false,
        domain: PortDomain::default(), alternate_domain: None, pools: None, rechecked_random: false,
        regime: NatRegime::BoundedRandom { min: 23788, max: 23830 } });
    let stop = CancellationToken::new();
    let _cleanup = stop.clone().drop_guard();
    let prior = time::timeout(RESAMPLE_WAIT + Duration::from_secs(1), entry.estimate(path, &stop, None, &[], None))
        .await??.context("silent warmup should retain the live-anchor snapshot")?;
    assert!(Arc::ptr_eq(&prior.stale, &stale));
    let responder = stop.clone();
    let server = tokio::spawn(async move {
        let mut next = 32000u16;
        let mut clients = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                _ = responder.cancelled() => break,
                Some(_) = clients.join_next(), if !clients.is_empty() => {},
                socket = listener.accept() => {
                    let (mut stream, _) = socket?;
                    let port = next;
                    next += 1;
                    clients.spawn(async move {
                        let mut request = [0; 20];
                        stream.read_exact(&mut request).await?;
                        let mut reply = request.to_vec();
                        reply[..4].copy_from_slice(&[1,1,0,12]);
                        reply.extend_from_slice(&[0,1,0,8,0,1]);
                        reply.extend_from_slice(&port.to_be_bytes());
                        reply.extend_from_slice(&public.octets());
                        stream.write_all(&reply).await
                    });
                }
            }
        }
        Ok::<_, std::io::Error>(())
    });
    let fresh = entry.estimate(path, &stop, None, &[], None).await?.context("new warmup missing")?;
    assert!(!Arc::ptr_eq(&fresh.stale, &stale));
    assert!(!fresh.stale.load(std::sync::atomic::Ordering::Acquire));
    stop.cancel();
    server.await??;
    Ok(())
}

#[test]
fn prediction_budget_distinguishes_regular_phase_shift_and_pba() {
    let observation = MappingObservation {
        l1: 52731,
        l_mid: 52737,
        l2: 52738,
        p1: 25468,
        p2: Some(25476),
    };
    let model = Estimate {
        preserves_ports: false,
        pools: None,
        stale: Default::default(),
        rechecked_random: false,
        samples: 6,
        domain: PortDomain::default(),
        alternate_domain: None,
        regime: NatRegime::Strided {
            beta: PortCoupling::Coupled,
            stride: 129,
            residuals: vec![0],
        },
    };
    assert_eq!(model.candidates(observation)[5], 25217);
    assert_eq!(model.candidates(observation).len(), 8);
    assert_eq!(
        model
            .candidates(MappingObservation {
                p2: None,
                ..observation
            })
            .len(),
        4
    );
    let block = Estimate {
        regime: NatRegime::BoundedRandom {
            min: 25472,
            max: 25599,
        },
        ..model
    };
    assert_eq!(block.candidates(observation).len(), 16);
}

#[test]
fn fixed_carrier_port_tests_both_wrap_domains_after_campus_warmup() {
    let mut estimator = NatPortEstimator::default();
    for (l1, l2, p1, p2) in [
        (54031, 54034, 5146, 5536),
        (64142, 64144, 21384, 21515),
        (61689, 61691, 21410, 21799),
        (61693, 61695, 10742, 10873),
        (61708, 61710, 12859, 12990),
        (64530, 64532, 17225, 17098),
    ] {
        estimator.observe(MappingObservation { l1, l_mid: l1 + 1, l2, p1, p2: Some(p2) });
    }
    let regime = estimator.regime().unwrap().clone();
    assert_eq!(regime, NatRegime::Strided {
        beta: PortCoupling::Coupled,
        stride: 129,
        residuals: vec![0],
    });
    let estimate = Estimate {
        preserves_ports: false,
        pools: None,
        stale: Default::default(),
        rechecked_random: false,
        samples: 6,
        domain: estimator.domain(),
        alternate_domain: estimator.alternate_domain(),
        regime,
    };
    let candidates = estimate.candidates(MappingObservation {
        l1: 54031, l_mid: 44680, l2: 54034, p1: 5146, p2: Some(5536),
    });
    assert_eq!(&candidates[..4], &[60436, 27668, 60565, 27797]);
    assert_eq!(candidates.len(), 8);
}

#[test]
fn matching_neighbors_remove_false_wrap_candidates_in_the_campus_example() {
    let model = Estimate {
        preserves_ports: false,
        pools: None,
        stale: Default::default(),
        rechecked_random: false,
        samples: 6,
        domain: PortDomain::default(),
        alternate_domain: PortDomain::new(1024, 32767),
        regime: NatRegime::Strided {
            beta: PortCoupling::Coupled,
            stride: 129,
            residuals: vec![0, 1],
        },
    };
    let far = MappingObservation { l1: 57241, l_mid: 44680, l2: 57242, p1: 3564, p2: Some(3952) };
    assert_eq!(model.candidates(far), [55644, 22876, 55645, 22877, 55773, 23005, 55774, 23006]);
    let near = MappingObservation { l1: 44679, l_mid: 44680, l2: 44681, p1: 3564, p2: Some(3953) };
    assert_eq!(model.candidates(near), [3694, 3695, 3823, 3824]);
}

#[test]
fn mimic_campus_round_covers_all_five_internal_stride_points_and_their_residuals() {
    let model = Estimate {
        preserves_ports: false,
        pools: None,
        stale: Default::default(),
        rechecked_random: false,
        samples: 6, domain: PortDomain::default(), alternate_domain: None,
        regime: NatRegime::Strided { beta: PortCoupling::Coupled, stride: 129, residuals: vec![0, 1] },
    };
    let anchors = MappingObservation { l1: 44679, l_mid: 44680, l2: 44681, p1: 16035, p2: Some(16811) };
    let candidates = model.candidates(anchors);
    assert_eq!(candidates, [16423, 16424, 16552, 16553, 16294, 16295, 16681, 16682, 16165, 16166]);
}
