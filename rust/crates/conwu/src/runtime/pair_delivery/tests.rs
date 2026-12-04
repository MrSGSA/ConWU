use super::{
    super::{PAIR_RPC_ATTEMPTS, PAIR_RPC_WAIT, rpc_with_attempts},
    Event, PairRoom, Request, RpcLog,
};
use crate::{backend::App, store::Store, transport};
use anyhow::{Context, Result};
use conwu_core::{
    crypto,
    identity::{self, Profile},
    pairing::{Host, KeyExchange},
};
use serde_json::json;
use std::{net::Ipv4Addr, sync::Arc, time::Duration};
use tokio::{net::TcpListener, time::Instant};

#[tokio::test]
async fn ordinary_tcp_pair_delivers_fourteen_chunks_and_receipt_in_one_burst() -> Result<()> {
    const CHUNK_SIZE: usize = 800;
    const CHUNKS: usize = 14;

    let root = std::env::temp_dir().join(format!("conwu-pair-rpc-{}", conwu_core::id()));
    let (app, mut events) =
        App::open(Arc::new(Store::open(&root)?), root.join("components"), true)?;
    let engine = &app.engine;
    let id = conwu_core::id();
    let room = Host::new("首配主机", None)?;
    let key = KeyExchange::new(None)?;
    let mut profile = Profile::create("tcp")?;
    let sample = identity::enrollment_bundle(
        &profile.clone().issue(None)?,
        &[],
        Some(json!({"Padding": ""})),
    )?;
    let empty_size =
        KeyExchange::encrypt(&crypto::random(), &sample, &room.ticket.room, &id)?.len();
    // The bundle and its ciphertext are both base64 encoded. Aim for the middle of chunk 14.
    let padding = ((CHUNKS * CHUNK_SIZE - CHUNK_SIZE / 2) - empty_size) * 9 / 16;
    let approved = json!({"Padding": "x".repeat(padding)});
    let mut request = Request {
        method: "join".into(),
        code: room.ticket.code.clone(),
        commitment: key.commitment.clone(),
        name: "首配加入端".into(),
        network_settings_version: 1,
        ..Default::default()
    };
    engine
        .rooms
        .lock()
        .unwrap()
        .insert(id.clone(), PairRoom::new(room, String::new()));

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let stop = engine.cancel.child_token();
    let mut pipe = transport::connect("tcp", listener.local_addr()?, "", true, &stop).await?;
    let (socket, peer) = listener.accept().await?;
    let host = transport::accept("tcp", socket, &engine.identity, &engine.cancel).await?;
    engine
        .tracker
        .spawn(engine.clone().serve(host, "tcp".into(), peer, None));

    let log = RpcLog {
        events: &engine.events,
        mode: "tcp",
        carrier: "guest",
        side: "guest",
        collision: None,
    };
    let mut rpc = async |request: &mut Request| {
        let wait = if request.method == "received" {
            Duration::from_millis(400)
        } else {
            PAIR_RPC_WAIT
        };
        rpc_with_attempts(
            &mut pipe,
            request,
            &stop,
            wait,
            PAIR_RPC_ATTEMPTS,
            Some(&log),
        )
        .await
    };
    let started = Instant::now();
    let transfer: Result<String> = async {
        let ticket = rpc(&mut request).await?.ticket.context("主机未返回票据")?;
        request = Request {
            method: "reveal".into(),
            room: ticket.room.clone(),
            token: ticket.token,
            public_key: key.public.clone(),
            ..Default::default()
        };
        let revealed = rpc(&mut request)
            .await?
            .state
            .context("主机未返回配对状态")?;
        let shared = key.derive(
            &revealed.host_public,
            &ticket.host_commitment,
            &ticket.room,
            &ticket.candidate,
            false,
        )?;
        {
            let mut rooms = engine.rooms.lock().unwrap();
            let room = rooms.get_mut(&id).unwrap();
            let mut trial = room.host.clone();
            trial.approve(
                &mut profile,
                &KeyExchange::sas(&shared),
                &[],
                Some(approved.clone()),
            )?;
            room.host = trial;
        }

        request.method = "poll".into();
        request.public_key.clear();
        let poll = rpc(&mut request).await?;
        assert!(poll.state.is_some_and(|state| state.approved));
        assert_eq!(poll.total.div_ceil(CHUNK_SIZE), CHUNKS);
        let mut ciphertext = String::with_capacity(poll.total);
        request.method = "chunk".into();
        for offset in (0..poll.total).step_by(CHUNK_SIZE) {
            request.offset = offset;
            let part = rpc(&mut request).await?;
            assert_eq!(part.total, poll.total);
            assert_eq!(part.part.len(), (poll.total - offset).min(CHUNK_SIZE));
            ciphertext.push_str(&part.part);
        }
        let plaintext =
            KeyExchange::decrypt(&shared, &ciphertext, &ticket.room, &ticket.candidate)?;
        request.method = "received".into();
        request.offset = 0;
        rpc(&mut request).await?;
        Ok(plaintext)
    }
    .await;
    let elapsed = started.elapsed();
    let delivered = engine.rooms.lock().unwrap()[&id].host.delivered;
    engine.shutdown().await?;

    let logs: Vec<_> = std::iter::from_fn(|| events.try_recv().ok())
        .filter_map(|event| match event {
            Event::PairRpc(fields) => Some(fields),
            _ => None,
        })
        .collect();
    let failures: Vec<_> = logs
        .iter()
        .filter(|log| log["status"] == "ignored" || log["reason"] == "reply_timeout")
        .collect();
    assert!(failures.is_empty(), "首配请求缺少回复：{failures:?}");
    let (member, _, settings) = identity::import_bundle(&transfer?)?;
    assert_eq!(member.pair.network, profile.pair.network);
    assert_eq!(settings.as_ref(), Some(&approved));
    assert!(delivered, "主机未收到签收");
    assert_eq!(logs.len(), 2 * (CHUNKS + 4));
    assert!(
        logs.iter()
            .all(|log| log["round"].is_null() && log["collision"].is_null())
    );
    assert!(
        elapsed <= Duration::from_millis(200),
        "首配 RPC 耗时 {elapsed:?}"
    );
    Ok(())
}

#[test]
fn invalid_tokens_exhaust_only_the_unauthenticated_budget() -> Result<()> {
    let host = Host::new("首配主机", None)?;
    let key = KeyExchange::new(None)?;
    let join = Request {
        id: conwu_core::id(),
        method: "join".into(),
        code: host.ticket.code.clone(),
        name: "首配加入端".into(),
        commitment: key.commitment,
        ..Default::default()
    };
    let mut room = PairRoom::new(host, String::new());
    let ticket = room
        .reply(&join, "")
        .ok()
        .and_then(|reply| reply.ticket)
        .context("缺少票据")?;
    let mut poll = Request {
        id: conwu_core::id(),
        method: "poll".into(),
        room: ticket.room,
        token: "invalid".into(),
        ..Default::default()
    };
    // The join used the first of five unauthenticated requests.
    for _ in 0..4 {
        assert!(
            room.reply(&poll, "")
                .is_ok_and(|reply| !reply.error.is_empty())
        );
    }
    assert_eq!(
        room.reply(&poll, "").err(),
        Some("unauthenticated_rate_limited")
    );

    poll.token = ticket.token;
    for _ in 0..64 {
        assert!(
            room.reply(&poll, "")
                .is_ok_and(|reply| reply.state.is_some())
        );
    }
    assert_eq!(room.reply(&poll, "").err(), Some("delivery_rate_limited"));
    room.authenticated.started -= Duration::from_secs(1);
    assert!(
        room.reply(&poll, "")
            .is_ok_and(|reply| reply.state.is_some())
    );
    Ok(())
}
