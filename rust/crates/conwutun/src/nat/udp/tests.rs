use super::*;
use crate::coord::{
    Kit,
    identity::{self, NatScope},
    unix_ms,
};

#[test]
fn signed_returns_are_origin_bound_non_amplifying_and_protocol_specific() -> Result<()> {
    let k = Kit::provision(
        "https://ct1.invalid:24443/lab",
        fixture_observers(false),
        24501,
        [0, 1].map(|i| vec![fixture_source(i, false)]),
        30400,
        NatScope {
            udp_port: Some(24511),
            local_pair: false,
            fixture: false,
            observer_v6: None,
            lifetime_hours: 1,
        },
    )?;
    let (mut e, mut tcp) = crate::nat::tests::flight(&k, 0, [30400; 6])?;
    let m = &k.members[0];
    let d = &m.public.directory;
    let service = identity::secret(&k.service.signing)?;
    let mut reflector = Reflector::default();
    let now = unix_ms()?;
    let instance = e.body["instance"].as_str().unwrap().to_owned();
    let targets = d.nat.as_ref().unwrap().udp_observers.unwrap();
    let obs = |i: usize, p: u16| probe::Observed {
        peer: SocketAddr::from(([192, 0, 2, 1], p)),
        dest: targets[i],
        seen: 1000 + i as u64 * 17_000,
        now,
        instance: &instance,
        dir: d,
    };
    let packet = |e: &mut Envelope| -> Result<Vec<u8>> {
        e.request = id();
        e.sig = sign(&m.key()?, identity::REQUEST, &e.unsigned()?);
        frame(e)
    };
    let batch = id();
    let mut receipts = Vec::<Receipt>::new();
    assert!(
        reflector
            .receive(obs(0, 30400), &packet(&mut e)?, &service)
            .is_err()
    );
    for i in 0..COUNT {
        e.op = "udp-map".into();
        e.body =
            json!({"instance":instance,"sourcePort":30400,"index":i,"batch":batch,"nonce":id()});
        let wire = packet(&mut e)?;
        assert!(
            reflector
                .receive(obs(i, 30400), &wire[..PAD - 1], &service)
                .is_err()
        );
        assert!(reflector.receive(obs(i, 3389), &wire, &service).is_err());
        let replies = reflector.receive(obs(i, 30400), &wire, &service)?;
        assert_eq!(replies.len(), 1);
        assert_eq!(replies[0].0, i);
        assert!(replies[0].1.len() <= wire.len());
        receipts.push(decode(&parse(&replies[0].1)?)?);
        assert!(reflector.receive(obs(i, 30400), &wire, &service).is_err());
    }
    let mut u = Flight {
        receipts: receipts.try_into().unwrap(),
        checks: Vec::new(),
        threshold: None,
    };
    assert_eq!(u.filtering(), FilteringKind::Unknown);
    e.op = "udp-check".into();
    e.body = json!({"instance":instance,"cookie":u.receipts[0].sig,"ttl":0,"nonce":id()});
    let wire = packet(&mut e)?;
    assert!(reflector.receive(obs(0, 30401), &wire, &service).is_err());
    assert!(reflector.receive(obs(1, 30400), &wire, &service).is_err());
    let replies = reflector.receive(obs(0, 30400), &wire, &service)?;
    assert_eq!(replies.len(), 3);
    let sources = origins(&targets)?;
    assert!(
        sources[1..]
            .iter()
            .all(|a| a.port() == 24514 && !targets.contains(a))
    );
    assert_eq!(
        replies.iter().map(|p| p.0).collect::<Vec<_>>(),
        [0, COUNT, COUNT + 1]
    );
    assert!(alternates(&[SocketAddr::from(([192, 0, 2, 1], 65533)); COUNT]).is_err());
    assert!(alternates(&[SocketAddr::from(([192, 0, 2, 1], 3386)); COUNT]).is_err());
    assert!(replies.iter().map(|(_, b)| b.len()).sum::<usize>() <= wire.len());
    assert!(reflector.receive(obs(0, 30400), &wire, &service).is_err());
    for (index, want) in [
        (0, FilteringKind::Apdf),
        (2, FilteringKind::Adf),
        (1, FilteringKind::Eif),
    ] {
        let w: Witness = decode(&parse(&replies[index].1)?)?;
        assert_eq!(w.index as usize, index);
        assert_eq!(w.source, sources[index]);
        u.checks.push(w);
        u.validate(d, &e, now)?;
        assert_eq!(u.filtering(), want);
    }
    e.body["ttl"] = 8.into();
    let (_, bytes) = reflector
        .receive(obs(0, 30400), &packet(&mut e)?, &service)?
        .pop()
        .unwrap();
    u.threshold = Some(decode(&parse(&bytes)?)?);
    assert_eq!(u.hops(), Some(8));
    tcp.udp = Some(Box::new(u.clone()));
    tcp.check(d, &e, now)?;
    tcp.nat_exit_hops = Some(8);
    tcp.check(d, &e, now)?;
    for i in 0..9 {
        let mut mixed = tcp.clone();
        let f = mixed.udp.as_mut().unwrap();
        match i {
            0 => f.receipts[0] = tcp.receipts[0].clone(),
            1 => mixed.receipts[0] = u.receipts[0].clone(),
            2 => f.checks[0].cookie = tcp.receipts[0].sig.clone(),
            3 => f.threshold.as_mut().unwrap().ttl = 3,
            4 => f.receipts[2].observed.set_port(3389),
            5 => f.checks[1].source = targets[2],
            6 => mixed.nat_exit_hops = Some(7),
            7 => mixed.udp = None,
            _ => mixed.udp_only = true,
        }
        assert!(mixed.check(d, &e, now).is_err());
    }
    assert!(tcp.check(d, &e, now + TTL_MS).is_err());
    Ok(())
}

/// Derive plans from two authenticated timed TCP flights and independent
/// UDP receipts. Only the second TCP lane becomes stale after the head start.
#[test]
fn stale_delayed_lane_keeps_only_independently_observed_udp() -> Result<()> {
    use crate::coord::plan::{Candidate, Caps, Intent, Offer};
    let k = Kit::provision(
        "https://ct1.invalid:24443/lab",
        fixture_observers(false),
        24501,
        [0, 1].map(|i| vec![fixture_source(i, false)]),
        30400,
        NatScope {
            udp_port: Some(24511),
            local_pair: false,
            fixture: false,
            observer_v6: None,
            lifetime_hours: 1,
        },
    )?;
    let d = &k.service.public.directory;
    let sk = identity::secret(&k.service.signing)?;
    let alt = d.nat.as_ref().unwrap().udp_observers.unwrap();
    let member = |slot: usize| -> Result<Offer> {
        let (env, mut ev) =
            crate::nat::tests::flight(&k, slot, [41000, 41001, 41002, 41005, 41006, 41007])?;
        let mut other = ev.receipts.clone();
        let batch = id();
        for (i, r) in ev.receipts.iter_mut().enumerate() {
            r.seen_us = [0, 17_000, 34_000, 134_000, 151_000, 168_000][i].to_string();
            r.sig = sign(&sk, OBS_DOMAIN, &r.data()?);
            let u = &mut other[i];
            u.nonce = id();
            u.batch.clone_from(&batch);
            u.destination = alt[i];
            u.observed.set_port(30400);
            u.sig = sign(&sk, DOMAIN, &u.data()?);
        }
        ev.mapping = motion::fit(ev.receipts.each_ref().map(|r| r.observed), ev.times()).0;
        ev.udp = Some(Box::new(Flight {
            receipts: other,
            checks: vec![],
            threshold: None,
        }));
        ev.check(d, &env, unix_ms()?)?;
        let valid = ev.expiry()?.to_string();
        Ok(Offer {
            instance: ev.receipts[0].instance.clone(),
            mapping: ev.mapping.coarse().into(),
            nat: Some(ev),
            plan_version: 1,
            member_slot: slot as u8,
            boot: env.boot,
            generation: env.generation,
            spec: Intent::open("shelf"),
            policy: "D-Fast".into(),
            profiles: crate::wire::Profile::DFast.bit(),
            required_security: "mutual".into(),
            rx_cid: id(),
            sid_part: id(),
            credential: b64([1; 32]),
            tls_credential: b64([2; 32]),
            expires_ms: valid.clone(),
            candidates: vec![Candidate {
                id: 1,
                family: 4,
                address: fixture_source(slot, false).to_string(),
                port: d.base_port,
                kind: "direct".into(),
                valid_until_ms: valid,
            }],
            filtering: "unknown".into(),
            capabilities: Caps {
                sim_open: true,
                second_lane: false,
                udp: true,
            },
            clock_error_us: "500".into(),
            rtt_us: "1000".into(),
            proof: None,
            pressure: "normal".into(),
        })
    };
    let mut offers = [member(0)?, member(1)?];
    let derive = |offers: &[Offer; 2], start| {
        Decision::derive_at(
            offers.each_ref().map(|o| o.nat.as_ref().unwrap()),
            start,
            None,
        )
    };
    let mut early = derive(&offers, 520_000)?;
    let race = routes::Paths::resolve(&offers, &mut early, 520_000)?.unwrap();
    assert!(race.tcp && early.batch.is_some());
    let start = 1_100_000;
    let mut late = derive(&offers, start)?;
    assert!(late.batch.is_some());
    assert_eq!(
        derive(&offers, start + 460_000)?.reason.as_deref(),
        Some("stale_prediction")
    );
    let udp = routes::Paths::resolve(&offers, &mut late, start)?.unwrap();
    assert!(!udp.tcp && late.batch.is_none() && late.method == "udp_pair");
    assert!(late.endpoints.unwrap().iter().all(|e| e.port() == 30400));
    offers[1].nat.as_mut().unwrap().udp = None;
    let mut only_tcp = derive(&offers, start)?;
    assert!(routes::Paths::resolve(&offers, &mut only_tcp, start)?.is_none());
    assert!(only_tcp.batch.is_some());
    Ok(())
}
