use super::*;

#[test]
fn six_attempts_require_fresh_host_ack_for_every_carrier() -> Result<()> {
    for mode in ["faketcp", "phantun", "mimic", "tcpraw", "tcp", "https"] {
        let service = Assist::default();
        let owner = "192.0.2.1".parse()?;
        let peer = "198.51.100.1".parse()?;
        let plan = ProbePlan::new(mode, "192.0.2.2:3478".parse()?);
        let hash = plan.hash()?;
        let mut events = Vec::new();
        let host = service.request_logged("create", &json!({"HostAckV1":1,"Endpoint":"192.0.2.1:48000",
            "HostRoom":"123456","Mode":mode,"Commitment":"A".repeat(64),"ProbePlan":plan,"ProbeHash":hash}),
            owner, &mut events)?;
        let key = host["Room"].as_str().unwrap();
        let address = "198.51.100.1:48484";
        let mut prior = String::new();
        let mut rounds = std::collections::HashSet::new();
        for attempt in 0..6 {
            let guest = service.request_logged("join", &json!({"Code":key,"Mode":mode,"HostAckV1":1,
                "RequestId":conwu_core::id(),"Commitment":"B".repeat(64)}),peer,&mut events)?;
            let ready = json!({"Token":guest["Token"],"Ready":true,"Endpoint":address,"ProbeHash":hash});
            let ack = |g: &str| json!({"Token":host["Token"],"Ready":true,"ReadyFor":address,"HostAckFor":g,"AckEndpoint":address});
            let pending = service.request_logged(key, &ready, peer, &mut events)?;
            assert_eq!(pending["HostConfirmed"], false);
            let stale = service.request_logged(key,&ack(&prior),owner,&mut events)?;
            assert_eq!(stale["Round"], uuid::Uuid::nil().to_string());
            prior = guest["GuestGeneration"].as_str().unwrap().into();
            let confirmed = service.request_logged(key,&ack(&prior),owner,&mut events)?;
            let from_guest = service.request_logged(key,&ready,peer,&mut events)?;
            assert_eq!(confirmed["Round"],from_guest["Round"]);
            assert_eq!(confirmed["HostConfirmed"],true);
            assert!(rounds.insert(confirmed["Round"].as_str().unwrap().to_owned()));
            if attempt < 5 {
                service.rooms.lock().unwrap().get_mut(key).unwrap().start = Some(Instant::now() - Duration::from_secs(70));
            }
            service.request_logged(key,&json!({"Token":guest["Token"],"Withdraw":true}),peer,&mut events)?;
        }
        assert_eq!(events.iter().filter(|event| event.text.ends_with("stage=round_expired")).count(),5);
        assert_eq!(events.iter().filter(|event| event.text.ends_with("stage=round_started")).count(),6);
        assert_eq!(events.iter().filter(|event| event.text.ends_with("stage=host_confirmed")).count(),6);
        assert!(events.iter().all(|event| !event.text.contains(host["Token"].as_str().unwrap())
            && !event.text.contains(&format!("room={key} "))));
        let absent = service.request_logged("join", &json!({"Code":key,"Mode":mode,"HostAckV1":1,
            "RequestId":conwu_core::id(),"Commitment":"C".repeat(64)}),peer,&mut events)?;
        let pending = service.request_logged(key,&json!({"Token":absent["Token"],"Endpoint":address,
            "Ready":true,"ProbeHash":hash}),peer,&mut events)?;
        assert_eq!(pending["Round"], uuid::Uuid::nil().to_string());
        let _ = service.request_logged(key,&json!({"Token":absent["Token"],"Withdraw":true}),peer,&mut events)?;
        assert_eq!(events.iter().filter(|event| event.text.ends_with("stage=withdraw_before_host_ack")).count(), 1);
        service.rooms.lock().unwrap().get_mut(key).unwrap().expires = unix_seconds() - 1;
        assert_eq!(service.status()["waiting"], 0);
        assert_eq!(service.expire_rooms().len(), 1);
        assert!(service.expire_rooms().is_empty());
    }
    Ok(())
}

#[test]
fn hosts_without_a_negotiated_generation_keep_legacy_scheduling() -> Result<()> {
    for mode in ["tcp","https","phantun","mimic","tcpraw","faketcp"] {
        for (host_support,guest_support) in [(false,true),(true,false),(false,false)] {
            let service = Assist::default();
            let owner = "192.0.2.1".parse()?;
            let peer = "198.51.100.1".parse()?;
            let mut create = json!({"Endpoint":"192.0.2.1:48000","HostRoom":"123456",
                "Mode":mode,"Commitment":"A".repeat(64),"Ready":false});
            if host_support { create["HostAckV1"] = json!(1); }
            let host = service.request("create", &create, owner)?;
            let room = host["Room"].as_str().unwrap();
            let mut join = json!({"Code":room,"Mode":mode,"Commitment":"B".repeat(64),"RequestId":conwu_core::id()});
            if guest_support { join["HostAckV1"] = json!(1); }
            let guest = service.request("join",&join,peer)?;
            assert!(guest.get("HostAckV1").is_none() && guest.get("GuestGeneration").is_none());
            let peer_endpoint = "198.51.100.1:48484";
            service.request(room,&json!({"Token":guest["Token"],"Endpoint":peer_endpoint,"Ready":true}),peer)?;
            let scheduled = service.request(room,&json!({"Token":host["Token"],"ReadyFor":peer_endpoint,"Ready":true}),owner)?;
            assert_ne!(scheduled["Round"],uuid::Uuid::nil().to_string());
        }
    }
    Ok(())
}

#[test]
fn late_endpoint_refresh_cannot_change_a_new_guest_or_exhaust_its_budget() -> Result<()> {
    let service = Assist::default();
    let owner = "192.0.2.1".parse()?;
    let peer = "198.51.100.1".parse()?;
    let host = service.request("create", &json!({"HostAckV1":1,"Endpoint":"192.0.2.1:48000",
        "HostRoom":"123456","Mode":"phantun","Commitment":"A".repeat(64)}),owner)?;
    let room = host["Room"].as_str().unwrap();
    let join = || service.request("join",&json!({"Code":room,"Mode":"phantun","Commitment":"B".repeat(64),
        "RequestId":conwu_core::id(),"HostAckV1":1}),peer);
    let address = "198.51.100.1:48484";
    let register = |g: &Value| service.request(room,&json!({"Token":g["Token"],"Endpoint":address}),peer);
    let change = |g: &Value, port| service.request(room,&json!({"Token":host["Token"],"Ready":false,
        "HostAckFor":g["GuestGeneration"],"AckEndpoint":address,"NextHostEndpoint":format!("192.0.2.1:{port}")}),owner);
    let withdraw = |g: &Value| service.request(room,&json!({"Token":g["Token"],"Withdraw":true}),peer);
    let old = join()?;
    register(&old)?;
    assert_eq!(change(&old,48101)?["HostEndpointChanging"],true);
    assert_eq!(change(&old,48101)?["HostEndpointChanging"],true);
    assert_eq!(withdraw(&old)?["HostEndpoint"],"192.0.2.1:48101");
    change(&old,48102)?;
    let new = join()?;
    register(&new)?;
    assert_eq!(change(&old,48102)?["HostEndpointChanging"],false);
    change(&new,48102)?;
    assert!(change(&new,48103).is_err());
    assert_eq!(withdraw(&new)?["HostEndpoint"],"192.0.2.1:48102");
    Ok(())
}

#[test]
fn probe_hashes_match_the_160n_wire_format() -> Result<()> {
    let observer = "192.0.2.2:3478".parse()?;
    for (mode, hash) in [
        ("faketcp", "3de2e50464c73713597c448becc2a214f1555f520047e38e21bdebe68f1c20de"),
        ("phantun", "8e722e64eb6103df2dd4a8dfc06927b9437bd968373ab8586987ceaa9d616fca"),
        ("mimic", "d309cfa28fffbfd1b8cc084596f2a7acc764f7bd79e76981f69afc4e4706c49e"),
        ("tcpraw", "0d8a93c77e6f295a075dd58ed2af007fc5dfd13ac9c3c06cd093ad9e5f3d289c"),
        ("tcp", "52079f2e40ac4026aab043e340130bf76f320c0021a417adffdc61f42b4bdfa9"),
        ("https", "5feba603d64b86e44580d17ca4422a13b75bde914da97edf0e3577ed3e3faa32"),
    ] {
        let plan = ProbePlan::new(mode, observer);
        assert_eq!(plan.hash()?, hash, "{mode}");
        assert_eq!(ProbePlan::read(&json!({"ProbePlan":plan,"ProbeHash":hash}), mode)?, Some(plan));
    }
    Ok(())
}

struct Pair {
    service: Assist,
    room: String,
    host: Value,
    guest: Value,
    round: uuid::Uuid,
    addresses: [IpAddr; 2],
}

#[test]
fn product_room_messages_and_offers_match_both_first_pair_directions() -> Result<()> {
    for mode in ["faketcp", "phantun", "mimic", "tcpraw"] {
        for burst_slot in 0..2 {
            let pair = Pair::open(mode, [Some(1); 2])?;
            let peers = [&pair.host, &pair.guest];
            let exchange = |slot: usize, offer: Option<PredictionOffer>| {
                let state = peers[slot];
                let declaration = PredictionUpdate {
                    round: pair.round, can_burst: slot == burst_slot, offer,
                    plan_hash: state["ProbeHash"].as_str().map(str::to_owned), ..Default::default()
                };
                let message = declaration.room_message(state);
                assert!(message.get("RawPairRoleUpdate").is_some() && message.get("PredictionUpdate").is_none());
                pair.service.request(&pair.room, &message, pair.addresses[slot])
            };
            let dial_slot = 1 - burst_slot;
            exchange(dial_slot, None)?;
            exchange(burst_slot, None)?;
            exchange(burst_slot, Some(PredictionOffer { attempt: 0, ports: vec![42072] }))?;
            let reply = exchange(dial_slot, None)?;
            let read = |response: &Value| RoomPredictionReply::read(peers[dial_slot], response, pair.round, dial_slot as u8);
            assert_eq!(read(&reply)?.offers[0].as_ref().unwrap().ports, [42072]);
            for key in ["Token", "GuestEndpoint", "HostEndpoint", "ProbeHash", "Commitment", "RawPairRoles", "Round"] {
                let mut changed = reply.clone();
                changed[key] = Value::Null;
                assert!(read(&changed).is_err(), "{mode} accepted a changed {key}");
            }
            let mut changed = reply;
            changed["Prediction"]["Senders"][0] = json!(dial_slot);
            assert!(read(&changed).is_err());
        }
    }
    for version in [Value::Null, json!(2)] {
        let state = json!({"Mode":"tcp","RawPairRoles":version,"Token":"test"});
        assert!(PredictionUpdate::default().room_message(&state).get("PredictionUpdate").is_some());
    }
    Ok(())
}

impl Pair {
    fn open(mode: &str, capabilities: [Option<u8>; 2]) -> Result<Self> {
        Self::open_with_collision(mode, capabilities, [false; 2])
    }

    fn open_with_collision(mode: &str, capabilities: [Option<u8>; 2], collision: [bool; 2]) -> Result<Self> {
        Self::open_with_opt_out(mode, capabilities, collision, [false; 2])
    }

    fn open_with_opt_out(mode: &str, capabilities: [Option<u8>; 2], collision: [bool; 2], disabled: [bool; 2]) -> Result<Self> {
        let service = Assist::default();
        let addresses = ["192.0.2.1".parse()?, "198.51.100.1".parse()?];
        let plan = ProbePlan::new(mode, "192.0.2.2:3478".parse()?);
        let hash = plan.hash()?;
        let mut create = json!({"Endpoint":"192.0.2.1:48000","HostRoom":"123456","Mode":mode,
            "Commitment":"A".repeat(64),"ProbePlan":plan,"ProbeHash":hash,
            "RawHostPrediction":true,"RawMultiCandidate":true,"RawRoundSync":true,
            "TcpPrediction":conwu_core::code::stream_mode(mode)});
        if let Some(version) = capabilities[0] { create["RawPairRoles"] = json!(version); }
        if collision[0] {
            create[raw_collision::CAPABILITY] = json!(1);
            create[raw_collision::EXTENDED_CAPABILITY] = json!(1);
            create[raw_collision::RECOVERY_CAPABILITY] = json!(1);
        }
        if disabled[0] { create[raw_collision::DISABLED] = json!(true); }
        let host = service.request("create", &create, addresses[0])?;
        let room = host["Room"].as_str().unwrap().to_owned();
        let mut join = json!({"Code":room,"Mode":mode,"RequestId":conwu_core::id(),
            "Commitment":"B".repeat(64),"RawHostPrediction":true,"RawMultiCandidate":true,"RawRoundSync":true,
            "TcpPrediction":conwu_core::code::stream_mode(mode)});
        if let Some(version) = capabilities[1] { join["RawPairRoles"] = json!(version); }
        if collision[1] {
            join[raw_collision::CAPABILITY] = json!(1);
            join[raw_collision::EXTENDED_CAPABILITY] = json!(1);
            join[raw_collision::RECOVERY_CAPABILITY] = json!(1);
        }
        if disabled[1] { join[raw_collision::DISABLED] = json!(true); }
        let guest = service.request("join", &join, addresses[1])?;
        let guest = service.request(&room, &json!({"Token":guest["Token"],"ProbeHash":hash,
            "Endpoint":"198.51.100.1:48001","Ready":true}), addresses[1])?;
        let host = service.request(&room, &json!({"Token":host["Token"],"Ready":true}), addresses[0])?;
        let round = serde_json::from_value(guest["Round"].clone())?;
        assert_eq!(host["Round"], guest["Round"]);
        Ok(Self { service, room, host, guest, round, addresses })
    }

    fn update(&self, slot: usize, value: &Value) -> Result<Value> {
        let participant = [&self.host, &self.guest][slot];
        let key = if raw_pair_roles(participant) { "RawPairRoleUpdate" } else { "PredictionUpdate" };
        self.service.request(&self.room, &json!({"Token":participant["Token"],(key):value}),
            self.addresses[slot])
    }
}

#[test]
fn either_first_pair_participant_can_disable_collision_for_older_peers() -> Result<()> {
    use conwu_core::nat_tcp_punch::collision::NatMappingKind::{EdmSameIp, Eim};
    for (mode, disabled) in [("phantun", [true, false]), ("mimic", [false, true])] {
        let pair = Pair::open_with_opt_out(mode, [Some(1); 2], [true; 2], disabled)?;
        for side in [&pair.host, &pair.guest] {
            assert_eq!(side[raw_collision::DISABLED], true);
            assert!(!raw_collision::enabled(side));
        }
        for (slot, mapping) in [EdmSameIp, Eim, EdmSameIp].into_iter().enumerate() {
            let response = pair.update(slot % 2, &json!(PredictionUpdate {
                round: pair.round, plan_hash: pair.host["ProbeHash"].as_str().map(str::to_owned),
                mapping_kind: Some(mapping), ..Default::default()
            }))?;
            assert!(response["Prediction"]["PeerMapping"].is_null());
        }
    }
    Ok(())
}

#[test]
fn collision_samples_are_bound_to_the_sender_address_and_remain_optional() -> Result<()> {
    use conwu_core::nat_tcp_punch::collision::{NatMappingKind::EdmSameIp, PortHint};
    let pair = Pair::open_with_collision("mimic", [Some(1); 2], [true; 2])?;
    let public_ip = "192.0.2.1".parse()?;
    let hint = PortHint { public_ip, kind: EdmSameIp, ports: vec![48000, 48100] };
    let same = PredictionUpdate {
        round: pair.round, plan_hash: pair.host["ProbeHash"].as_str().map(str::to_owned), mapping_kind: Some(EdmSameIp),
        collision_port_hint: Some(hint.clone()), ..Default::default()
    };
    pair.update(0, &json!(same))?;
    let wrong = PredictionUpdate {
        collision_port_hint: Some(PortHint { public_ip: "192.0.2.9".parse()?, ..hint.clone() }), ..same.clone()
    };
    assert!(pair.update(0, &json!(wrong)).is_err());
    let legacy = PredictionUpdate { collision_port_hint: None, ..same };
    pair.update(0, &json!(legacy))?;
    let response = pair.update(1, &json!(legacy))?;
    assert_eq!(response["Prediction"]["PeerPortHint"], json!(hint));
    assert_eq!(response["Prediction"]["PeerMapping"], json!(EdmSameIp));
    Ok(())
}

#[test]
fn a_gateway_candidate_is_advertised_independently_of_the_stun_endpoint() -> Result<()> {
    let service = Assist::default();
    let source = "192.0.2.1".parse()?;
    let create = json!({"Endpoint":"192.0.2.1:48000","GatewayEndpoint":"192.0.2.1:49000",
        "HostRoom":"123456","Mode":"phantun","Commitment":"A".repeat(64)});
    let state = service.request("create", &create, source)?;
    assert_eq!(state["HostEndpoint"], "192.0.2.1:48000");
    assert_eq!(state["GatewayEndpoint"], "192.0.2.1:49000");
    assert_eq!(state["ShortCode"], true);
    let room = state["Room"].as_str().unwrap();
    let update = |gateway| service.request(room, &json!({
        "Token":state["Token"], "GatewayEndpoint":gateway,
    }), source);
    assert!(update(Value::Null)?["GatewayEndpoint"].is_null());
    let restored = update(json!("192.0.2.1:49001"))?;
    assert_eq!(restored["HostEndpoint"], state["HostEndpoint"]);
    assert_eq!(restored["Round"], state["Round"]);
    let guest_source = "192.0.2.2".parse()?;
    let guest = service.request("join", &json!({
        "Code":room,"Mode":"phantun","Commitment":"B".repeat(64),"RequestId":conwu_core::id(),
    }), guest_source)?;
    assert_eq!(guest["GatewayEndpoint"], "192.0.2.1:49001");
    let guest_poll = service.request(room, &json!({
        "Token":guest["Token"],"GatewayEndpoint":"192.0.2.2:49002",
    }), guest_source)?;
    assert_eq!(guest_poll["GatewayEndpoint"], "192.0.2.1:49001");
    let mut spoofed = create;
    spoofed["GatewayEndpoint"] = json!("192.0.2.4:49000");
    let state = service.request("create", &spoofed, source)?;
    assert!(state["GatewayEndpoint"].is_null());
    Ok(())
}

#[test]
fn collision_schedule_is_bound_to_the_negotiated_room_and_survives_prediction_expiry() -> Result<()> {
    use conwu_core::nat_tcp_punch::collision::NatMappingKind::{EdmSameIp, Unknown};

    for (mode, mapping) in [
        ("mimic", Unknown), ("phantun", Unknown),
        ("mimic", EdmSameIp), ("phantun", EdmSameIp),
        ("tcp", Unknown), ("https", Unknown), ("faketcp", Unknown), ("tcpraw", Unknown),
        ("tcp", EdmSameIp), ("https", EdmSameIp), ("faketcp", EdmSameIp), ("tcpraw", EdmSameIp),
    ] {
        let pair = Pair::open_with_collision(mode, [Some(1); 2], [true; 2])?;
        assert!(raw_collision::enabled(&pair.host) && raw_collision::enabled(&pair.guest));
        let peers = [&pair.host, &pair.guest];
        let invoke = |slot: usize, round, ack| {
            let update = raw_collision::Update { round, index: 0, ack, timing: None };
            let input = json!({"Token":peers[slot]["Token"],"ProbeHash":peers[slot]["ProbeHash"],
                (raw_collision::UPDATE):update});
            pair.service.request(&pair.room, &input, pair.addresses[slot])
        };
        assert!(invoke(0, pair.round, None).is_err());
        for slot in 0..2 {
            pair.update(slot, &json!(PredictionUpdate {
                round: pair.round, plan_hash: pair.host["ProbeHash"].as_str().map(str::to_owned),
                mapping_kind: Some(mapping), ..Default::default()
            }))?;
        }
        let mut delayed = pair.host.clone();
        delayed["StartAfterMilliseconds"] = json!(-3000);
        assert!(matches!(Schedule::read(&delayed, Duration::ZERO)?, Schedule::Ready(round, _) if round == pair.round));
        pair.service.rooms.lock().unwrap().get_mut(&pair.room).unwrap().start =
            Some(Instant::now() - TCP_PREDICTION_TTL - Duration::from_secs(1));
        assert!(invoke(0, uuid::Uuid::new_v4(), None).unwrap_err().is::<RawRoundExpired>());
        assert!(invoke(0, pair.round, None)?["RawCollision"].is_null());
        let offer: raw_collision::Start = serde_json::from_value(invoke(1, pair.round, None)?["RawCollision"].clone())?;
        assert!(!offer.armed);
        assert_eq!(invoke(0, pair.round, Some(offer.id))?["RawCollision"]["Armed"], false);
        assert_eq!(invoke(1, pair.round, Some(offer.id))?["RawCollision"]["Armed"], true);
        let mut timing = raw_collision::Timing::new(0);
        timing.collision = Some(offer.id);
        timing.rtt_ms = Some(600);
        timing.clock_offset_ms = Some(-34);
        timing.wakeup_late_ms = Some(120);
        timing.reason = raw_collision::Reason::Started;
        let report = json!({"Token":pair.host["Token"], "ProbeHash":pair.host["ProbeHash"],
            (raw_collision::REPORT):raw_collision::Report { round:pair.round, timing }});
        let mut events = Vec::new();
        pair.service.request_logged(&pair.room, &report, pair.addresses[0], &mut events)?;
        pair.service.request_logged(&pair.room, &report, pair.addresses[0], &mut events)?;
        assert_eq!(events.len(), 1);
        assert!(events[0].text.contains("stage=collision_client_report"));
        let fields = events[0].collision_sync.as_ref().unwrap();
        assert_eq!(fields["rtt_ms"], 600);
        assert_eq!(fields["clock_offset_ms"], -34);
        assert_eq!(fields["wakeup_late_ms"], 120);
        assert_eq!(fields["reason"], "started");
        assert!(fields["ack_lead_ms"].as_i64().is_some_and(|ms| ms >= 100));
        let withdraw = json!({"Token":pair.guest["Token"],"Withdraw":true});
        pair.service.request(&pair.room, &withdraw, pair.addresses[1])?;
        assert!(invoke(0, pair.round, Some(offer.id)).unwrap_err().is::<RawRoundExpired>());
    }

    for mode in ["mimic", "phantun", "tcp", "https", "faketcp", "tcpraw"] {
        let pair = Pair::open_with_collision(mode, [Some(1); 2], [true, false])?;
        assert!(!raw_collision::enabled(&pair.host) && !raw_collision::enabled(&pair.guest));
        assert_eq!(prediction_window_limit(&pair.host), TCP_PREDICTION_TTL);
    }
    Ok(())
}

#[test]
fn second_collision_opener_can_ack_after_the_old_host_port_changes() -> Result<()> {
    use conwu_core::nat_tcp_punch::collision::NatMappingKind;
    use raw_collision::{Reason, Start, Update};

    for mode in ["phantun", "mimic"] {
        let pair = Pair::open_with_collision(mode, [Some(1); 2], [true; 2])?;
        let declaration = PredictionUpdate {
            round: pair.round, plan_hash: pair.host["ProbeHash"].as_str().map(str::to_owned),
            mapping_kind: Some(NatMappingKind::Unknown), ..Default::default()
        };
        for slot in 0..2 { pair.update(slot, &json!(declaration))?; }
        let previous_id;
        let generation;
        {
            let mut rooms = pair.service.rooms.lock().unwrap();
            let room = rooms.get_mut(&pair.room).unwrap();
            room.owner.host_ack_v1 = true;
            room.guest.as_mut().unwrap().host_ack_v1 = true;
            generation = room.generation.clone();
            let now = Instant::now();
            room.start = Some(now - Duration::from_secs(45));
            let end = room.round_deadline().unwrap();
            let previous = now - Duration::from_secs(12);
            let request = |ack| Update { round: pair.round, index: 0, ack, timing: None };
            room.collision.update(0, request(None), previous, end)?;
            let (start, _) = room.collision.update(1, request(None), previous, end)?;
            previous_id = start.unwrap().id;
            for slot in 0..2 { room.collision.update(slot, request(Some(previous_id)), previous, end)?; }
        }
        let invoke = |slot: usize, index, ack| {
            let participant = [&pair.host, &pair.guest][slot];
            pair.service.request(&pair.room, &json!({"Token":participant["Token"],"ProbeHash":participant["ProbeHash"],
                (raw_collision::UPDATE):Update { round: pair.round, index, ack, timing: None }}), pair.addresses[slot])
        };
        assert!(invoke(0, 1, None)?["RawCollision"].is_null());
        let offer: Start = serde_json::from_value(invoke(1, 1, None)?["RawCollision"].clone())?;
        let mut events = Vec::new();
        pair.service.request_logged(&pair.room, &json!({"Token":pair.host["Token"],"Ready":false,
            "HostAckFor":generation,"AckEndpoint":pair.guest["GuestEndpoint"],"NextHostEndpoint":"192.0.2.1:48100"}),
            pair.addresses[0], &mut events)?;
        assert!(events.iter().any(|event| event.text.ends_with("stage=host_endpoint_refresh_pending")));
        assert_eq!(invoke(0, 0, Some(previous_id)).unwrap_err().downcast_ref::<Reason>(), Some(&Reason::EndpointChanging));
        assert!(pair.update(0, &json!(declaration)).unwrap_err().is::<RawRoundExpired>());
        assert_eq!(invoke(0, 1, Some(offer.id))?["RawCollision"]["Armed"], false);
        let armed = invoke(1, 1, Some(offer.id))?;
        assert_eq!(armed["RawCollision"]["Armed"], true);
        assert_eq!(armed["RawCollision"]["Id"], json!(offer.id));
        assert_eq!(armed["HostEndpoint"], pair.host["HostEndpoint"]);
        assert_eq!(armed["HostEndpointChanging"], true);
        let withdrawn = pair.service.request(&pair.room, &json!({"Token":pair.guest["Token"],"Withdraw":true}), pair.addresses[1])?;
        assert_eq!(withdrawn["HostEndpoint"], "192.0.2.1:48100");
    }
    Ok(())
}

#[test]
fn first_collision_skips_to_host_opening_after_a_pending_endpoint_change() -> Result<()> {
    use conwu_core::nat_tcp_punch::collision::NatMappingKind::{EdmSameIp, Eim};
    use raw_collision::{Plan, Reason, Start, Update};

    let pair = Pair::open_with_collision("phantun", [Some(1); 2], [true; 2])?;
    assert!(raw_collision::recovery_enabled(&pair.host) && raw_collision::recovery_enabled(&pair.guest));
    for (slot, mapping) in [Eim, EdmSameIp].into_iter().enumerate() {
        pair.update(slot, &json!(PredictionUpdate {
            round: pair.round, plan_hash: pair.host["ProbeHash"].as_str().map(str::to_owned),
            mapping_kind: Some(mapping), ..Default::default()
        }))?;
    }
    {
        let mut rooms = pair.service.rooms.lock().unwrap();
        let room = rooms.get_mut(&pair.room).unwrap();
        room.start = Some(Instant::now() - Duration::from_secs(45));
        room.next_host_endpoint = Some("192.0.2.1:48100".into());
        assert!(room.round_deadline().unwrap() - Instant::now() >= raw_collision::RECOVERY_BUDGET);
    }
    let invoke = |slot: usize, index, ack| {
        let participant = [&pair.host, &pair.guest][slot];
        pair.service.request(&pair.room, &json!({"Token":participant["Token"],"ProbeHash":participant["ProbeHash"],
            (raw_collision::UPDATE):Update { round:pair.round, index, ack, timing:None }}), pair.addresses[slot])
    };
    for slot in 0..2 {
        let first = invoke(slot, 0, None).unwrap_err();
        assert_eq!(first.downcast_ref::<Reason>(), Some(&Reason::EndpointChanging));
        let (local, peer) = if slot == 0 { (Eim, EdmSameIp) } else { (EdmSameIp, Eim) };
        let plan = Plan::first_pair(slot as u8, local, peer).unwrap();
        assert_eq!(plan.round(1, false).unwrap().opener, 1);
        assert_eq!(plan.round(1, true).unwrap().opener, 0);
    }
    assert!(invoke(0, 1, None)?["RawCollision"].is_null());
    let offer: Start = serde_json::from_value(invoke(1, 1, None)?["RawCollision"].clone())?;
    assert!(!offer.armed);
    assert_eq!(invoke(0, 1, Some(offer.id))?["RawCollision"]["Armed"], false);
    let armed = invoke(1, 1, Some(offer.id))?;
    assert_eq!(armed["RawCollision"]["Armed"], true);
    assert_eq!(armed["Round"], json!(pair.round));
    assert_eq!(armed["HostEndpoint"], pair.host["HostEndpoint"]);
    Ok(())
}

#[test]
fn active_collision_keeps_its_round_budget_after_invitation_expiry() -> Result<()> {
    use conwu_core::nat_tcp_punch::collision::NatMappingKind;

    let pair = Pair::open_with_collision("phantun", [Some(1); 2], [true; 2])?;
    for (slot, mapping) in [NatMappingKind::Eim, NatMappingKind::EdmSameIp].into_iter().enumerate() {
        pair.update(slot, &json!(PredictionUpdate {
            round: pair.round, plan_hash: pair.host["ProbeHash"].as_str().map(str::to_owned),
            mapping_kind: Some(mapping), ..Default::default()
        }))?;
    }
    {
        let mut rooms = pair.service.rooms.lock().unwrap();
        let room = rooms.get_mut(&pair.room).unwrap();
        room.guest.as_mut().unwrap().raw_collision_extended = false;
        let legacy = room_state(&pair.room, room, &room.owner);
        assert!(raw_collision::enabled(&legacy));
        assert!(legacy[raw_collision::EXTENDED_CAPABILITY].is_null());
        assert_eq!(prediction_window_limit(&legacy), raw_collision::LEGACY_ROUND_LIFETIME);
        room.guest.as_mut().unwrap().raw_collision_extended = true;
        let now = Instant::now();
        room.began = now - ROOM_LIFETIME - Duration::from_secs(1);
        room.expires = unix_seconds() - 1;
        room.start = Some(now - Duration::from_secs(23));
        assert!(room.live() && !room.invitation_live());
    }
    assert!(pair.service.request("describe", &json!({"Code":pair.room}), pair.addresses[1]).is_err());
    for (slot, peer) in [&pair.host, &pair.guest].into_iter().enumerate() {
        let update = raw_collision::Update { round: pair.round, index: 0, ack: None, timing: None };
        let state = pair.service.request(&pair.room, &json!({
            "Token":peer["Token"], "ProbeHash":peer["ProbeHash"], (raw_collision::UPDATE):update
        }), pair.addresses[slot])?;
        assert!(state["PredictionWindowMilliseconds"].as_u64().unwrap() > 50_000);
        assert!(state["Expires"].as_i64().unwrap() > unix_seconds() + 50);
        assert_eq!(state["RawCollision"].is_object(), slot == 1);
    }
    Ok(())
}

#[test]
fn raw_pair_polling_can_omit_the_mapping_but_cannot_change_the_declaration() -> Result<()> {
    use conwu_core::nat_tcp_punch::collision::NatMappingKind;

    for mode in ["phantun", "mimic"] {
        let pair = Pair::open(mode, [Some(1); 2])?;
        let update = |can_burst, mapping_kind| PredictionUpdate {
            round: pair.round, plan_hash: pair.host["ProbeHash"].as_str().map(str::to_owned),
            can_burst, mapping_kind, ..Default::default()
        };
        let host = update(true, Some(NatMappingKind::Eim));
        let guest = update(false, Some(NatMappingKind::EdmSameIp));
        pair.update(0, &json!(host))?;
        let reply = pair.update(1, &json!(guest))?;
        assert_eq!(RoomPredictionReply::read(&pair.guest, &reply, pair.round, 1)?.peer_mapping, host.mapping_kind);

        let mut offer = update(true, None);
        offer.offer = Some(PredictionOffer { attempt: 0, ports: vec![42072] });
        assert_eq!(pair.update(0, &json!(offer))?["Prediction"]["PeerMapping"], json!(guest.mapping_kind));
        let reply = pair.update(1, &json!(update(false, None)))?;
        let read = |reply| RoomPredictionReply::read(&pair.guest, reply, pair.round, 1);
        let prediction = read(&reply)?;
        assert_eq!(prediction.peer_mapping, host.mapping_kind);
        assert_eq!(prediction.offers[0].as_ref().unwrap().ports, [42072]);

        for changed in [update(false, Some(NatMappingKind::Eim)), update(true, None)] {
            let error = pair.update(1, &json!(changed)).unwrap_err();
            assert_eq!(error.to_string(), "端口预测配置或角色已改变");
        }
        assert_eq!(read(&pair.update(1, &json!(guest))?)?.peer_mapping, host.mapping_kind);
    }
    Ok(())
}

#[test]
fn mixed_peers_keep_the_160n_room_and_legacy_offer() -> Result<()> {
    for versions in [[None, None], [None, Some(1)], [Some(1), None], [Some(1), Some(2)]] {
        let pair = Pair::open("faketcp", versions)?;
        assert!(pair.host.get("RawPairRoles").is_none());
        assert!(pair.guest.get("RawPairRoles").is_none());
        assert_eq!(pair.guest["RawHostPrediction"], true);
        let legacy = json!({"Token":pair.host["Token"],"RawPredictionRound":pair.round,
            "ProbeHash":pair.host["ProbeHash"],"RawHostPorts":[42072]});
        assert_eq!(pair.service.request(&pair.room, &legacy, pair.addresses[0])?["RawHostPorts"], json!([42072]));
        let update = json!({"Round":pair.round,"CanBurst":true,"PlanHash":pair.host["ProbeHash"]});
        assert!(pair.update(0, &update).is_err());
    }
    Ok(())
}

#[test]
fn raw_roles_are_scoped_to_the_authenticated_room_participants() -> Result<()> {
    let pair = Pair::open("mimic", [Some(1), Some(1)])?;
    let declaration = json!({"Round":pair.round,"CanBurst":false,"PlanHash":pair.host["ProbeHash"]});
    let message = json!({"Token":pair.guest["Token"],"RawPairRoleUpdate":declaration});
    assert!(pair.service.request(&pair.room, &message, pair.addresses[0]).is_err());
    let withdraw = json!({"Token":pair.guest["Token"],"Withdraw":true});
    pair.service.request(&pair.room, &withdraw, pair.addresses[1])?;
    let legacy_guest = pair.service.request("join", &json!({"Mode":"mimic","Code":pair.room,
        "RequestId":conwu_core::id(),"Commitment":"C".repeat(64),"RawHostPrediction":true,
        "RawMultiCandidate":true,"RawRoundSync":true}), pair.addresses[1])?;
    assert!(legacy_guest.get("RawPairRoles").is_none());
    assert_eq!(legacy_guest["RawMultiCandidate"], true);
    assert!(pair.service.request(&pair.room, &message, pair.addresses[1]).is_err());
    for mode in ["tcp", "https"] {
        let native = Pair::open(mode, [Some(1), Some(1)])?;
        assert!(native.host.get("RawPairRoles").is_none());
    }
    Ok(())
}

#[test]
fn raw_roles_bind_the_sender_offer_and_retries_to_the_current_room_round() -> Result<()> {
    for mode in ["faketcp", "phantun", "mimic", "tcpraw"] {
        for sender in 0..2 {
            let pair = Pair::open(mode, [Some(1), Some(1)])?;
            assert_eq!(pair.host["RawPairRoles"], 1);
            assert_eq!(pair.guest["RawPairRoles"], 1);
            assert_eq!(pair.guest["TcpPrediction"], false);
            assert_eq!(pair.guest["RawHostPrediction"], false);
            let mut burst = json!({"Round":pair.round,"CanBurst":true,"PlanHash":pair.host["ProbeHash"]});
            let dial = json!({"Round":pair.round,"CanBurst":false,"PlanHash":pair.host["ProbeHash"]});
            let mut premature = burst.clone();
            premature["Offer"] = json!({"Attempt":0,"Ports":[42072]});
            assert!(pair.update(1 - sender, &premature).is_err());
            let mut wrong = burst.clone();
            wrong["PlanHash"] = json!("0".repeat(64));
            assert!(pair.update(sender, &wrong).is_err());
            assert!(pair.update(sender, &burst)?["Prediction"]["Senders"].is_null());
            let reply = pair.update(1 - sender, &dial)?;
            assert_eq!(reply["Prediction"]["Senders"], json!([sender,sender]));
            burst["Offer"] = json!({"Attempt":0,"Ports":[42072]});
            assert!(pair.update(1 - sender, &burst).is_err());
            pair.update(sender, &burst)?;
            pair.update(sender, &burst)?;
            assert_eq!(pair.update(1 - sender, &dial)?["Prediction"]["Offers"][0], burst["Offer"]);
            let legacy = json!({"Token":pair.host["Token"],"RawPredictionRound":pair.round,
                "ProbeHash":pair.host["ProbeHash"],"RawHostPorts":[42072]});
            assert!(pair.service.request(&pair.room, &legacy, pair.addresses[0]).is_err());
            pair.service.rooms.lock().unwrap().get_mut(&pair.room).unwrap().start =
                Some(Instant::now() - TCP_PREDICTION_TTL - Duration::from_secs(1));
            assert!(pair.update(sender, &burst).unwrap_err().is::<RawRoundExpired>());
            let stale = pair.service.request(&pair.room, &json!({"Token":pair.host["Token"],"Ready":true}), pair.addresses[0])?;
            assert!(matches!(Schedule::read(&stale, Duration::ZERO)?, Schedule::Expired(id) if id == pair.round));
            let retry = json!({"Token":pair.host["Token"],"RetryRound":pair.round});
            let next = pair.service.request(&pair.room, &retry, pair.addresses[0])?;
            assert_ne!(next["Round"], json!(pair.round));
            let peer_retry = json!({"Token":pair.guest["Token"],"RetryRound":pair.round,"Ready":true,"ProbeHash":pair.guest["ProbeHash"]});
            let next_guest = pair.service.request(&pair.room, &peer_retry, pair.addresses[1])?;
            assert_eq!(next_guest["Round"], next["Round"]);
            assert_eq!(pair.service.request(&pair.room, &retry, pair.addresses[0])?["Round"], next["Round"]);
            assert!(pair.update(sender, &burst).unwrap_err().is::<RawRoundExpired>());
            let mut fresh = dial.clone();
            fresh["Round"] = next["Round"].clone();
            let ready = pair.update(1 - sender, &fresh)?;
            assert!(ready["Prediction"]["Senders"].is_null());
            assert_eq!(ready["Prediction"]["Offers"], json!([null,null]));
            let stale_state = [&pair.host, &pair.guest][1 - sender];
            assert!(RoomPredictionReply::read(stale_state, &ready, pair.round, (1 - sender) as u8)
                .is_err_and(|error| error.is::<RawRoundExpired>()));
            let mut declaration = burst.clone();
            declaration["Round"] = next["Round"].clone();
            declaration.as_object_mut().unwrap().remove("Offer");
            pair.update(sender, &declaration)?;
            declaration["Offer"] = json!({"Attempt":0,"Ports":[42075]});
            pair.update(sender, &declaration)?;
            let reply = pair.update(1 - sender, &fresh)?;
            let next_round = serde_json::from_value(next["Round"].clone())?;
            let current = [&next, &next_guest][1 - sender];
            let resumed = RoomPredictionReply::read(current, &reply, next_round, (1 - sender) as u8)?;
            assert_eq!(resumed.offers[0].as_ref().unwrap().ports, vec![42075]);
        }
    }
    Ok(())
}
