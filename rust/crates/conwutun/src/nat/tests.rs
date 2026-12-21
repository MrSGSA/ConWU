use super::*;
use crate::coord::{Kit, identity, unix_ms};
use serde_json::json;

fn kit() -> Result<Kit> {
    Kit::issue_nat(
        "https://ct1.invalid:24443/lab",
        fixture_observers(false),
        24501,
        [fixture_source(0, false), fixture_source(1, false)],
        39400,
        true,
    )
}
pub(crate) fn flight(k: &Kit, slot: usize, ps: [u16; 6]) -> Result<(Envelope, Evidence)> {
    let m = &k.members[slot];
    let d = &m.public.directory;
    let key = identity::secret(&k.service.signing)?;
    let t = unix_ms()?;
    let mut b = probe::Budget::default();
    let batch = id();
    let instance = id();
    let mut env = Envelope {
        v: 1,
        op: "mapping".into(),
        network: d.network.clone(),
        revision: d.revision.clone(),
        slot: slot as u8,
        boot: id(),
        generation: "1".into(),
        request: id(),
        issued_ms: t.to_string(),
        attempt: b64([0; 16]),
        body: json!(null),
        sig: String::new(),
    };
    let mut rs = Vec::new();
    for (i, port) in ps.into_iter().enumerate() {
        env.body = json!({"instance":instance,"batch":batch,"nonce":id(),"index":i,"sourcePort":d.base_port});
        env.request = id();
        env.sig = sign(&m.key()?, identity::REQUEST, &env.unsigned()?);
        let make = || probe::Observed {
            peer: SocketAddr::new(["192.0.2.1", "198.51.100.1"][slot].parse().unwrap(), port),
            dest: d.nat.as_ref().unwrap().observers[i],
            seen: 10_000 + i as u64 * 6000,
            now: t,
            instance: &instance,
            dir: d,
        };
        let r: Receipt = decode(&b.receipt(make(), json!(env), &key)?)?;
        assert!(b.receipt(make(), json!(env), &key).is_err());
        rs.push(r);
    }
    let receipts: [Receipt; 6] = rs.try_into().unwrap();
    let e = Evidence {
        round: Round::default(),
        ipv6: None,
        ipv6_receipt: None,
        candidate_authority: d.nat.as_ref().unwrap().candidate_authority,
        mapping: classify(receipts.each_ref().map(|r| r.observed)),
        receipts,
        udp: None,
        udp_only: false,
        local_pair: false,
        nat_exit_hops: Some(3),
        cached: false,
        prior_strategy: None,
        mtu: 1500,
        service_base: 48289,
        vip: [[10, 233, 0, 2].into(), [10, 233, 0, 1].into()],
        probe_only: false,
        fixture: d.nat.as_ref().unwrap().fixture,
        pace_mbps: 60,
    };
    e.check(d, &env, t)?;
    Ok((env, e))
}
#[test]
fn all_receipts_have_bound_network_boot_slot_instance_and_time() -> Result<()> {
    let k = kit()?;
    let (env, e) = flight(&k, 0, [39400; 6])?;
    let p = &k.service.public;
    let t = unix_ms()?;
    for i in 0..9 {
        let mut alt = e.clone();
        let mut m = env.clone();
        match i {
            0 => alt.receipts[0].observed.set_port(42223),
            1 => alt.receipts.swap(0, 1),
            2 => alt.mapping = Mapping::Inconclusive,
            3 => alt.receipts[2] = alt.receipts[3].clone(),
            4 => m.body["instance"] = id().into(),
            5 => m.boot = id(),
            6 => m.slot = 1,
            7 => m.generation = "2".into(),
            _ => alt.nat_exit_hops = Some(6),
        }
        assert!(alt.check(&p.directory, &m, t).is_err());
    }
    assert!(e.check(&p.directory, &env, e.expiry()?).is_err());
    for i in 0..4 {
        let mut q = p.clone();
        match i {
            0 => q.base.push_str("/extra"),
            1 => q.tls = b64([1u8; 32]),
            2 => q.directory.nat.as_mut().unwrap().observers[1].set_port(1234),
            _ => q.service = q.owner.clone(),
        }
        assert!(q.validate(t).is_err());
    }
    Ok(())
}
#[test]
fn one_pair_only_and_negative_evidence_yields_no_candidate() -> Result<()> {
    let k = kit()?;
    let (_, mut a) = flight(&k, 0, [39400; 6])?;
    let (_, mut b) = flight(&k, 1, [52000, 52002, 52004, 52006, 52008, 52010])?;
    let endpoints = Decision::derive([&a, &b])?.endpoints.unwrap();
    assert_eq!(endpoints.map(|s| s.port()), [39400, 52012]);
    let (_, c) = flight(&k, 1, [49390, 49205, 49276, 49347, 49418 - 256, 49233])?;
    assert_eq!(
        Decision::derive([&a, &c])?.endpoints.unwrap()[1].port(),
        49304
    );
    a.fixture = false;
    b.fixture = false;
    assert_eq!(
        Decision::derive([&a, &b])?.reason.as_deref(),
        Some("unverified_port_ownership")
    );
    b.mapping = Mapping::WideRandomEdm {
        span: 50000,
        unique: 6,
    };
    a.mapping = b.mapping.clone();
    assert_eq!(
        Decision::derive([&a, &b])?.reason.as_deref(),
        Some("both_dispersed")
    );
    a.mapping = Mapping::LargePoolMultiIp {
        observed_ips: vec![],
    };
    assert_eq!(
        Decision::derive([&a, &b])?.reason.as_deref(),
        Some("large_pool_multi_ip")
    );
    Ok(())
}
#[test]
fn special_destinations_never_become_media_targets() {
    for ip in [
        "127.0.0.1",
        "0.0.0.0",
        "169.254.169.254",
        "100.100.100.200",
        "224.0.0.1",
        "255.255.255.255",
        "::",
        "::1",
        "fe80::1",
        "ff02::2",
        "fd00:ec2::254",
        "::ffff:127.0.0.1",
    ] {
        assert!(!unicast(ip.parse().unwrap()), "{ip}");
    }
    for port in [0, 22, 80, 443, 1145, 2375, 3389, 6443, 8443, 48290, 65535] {
        assert!(!media_port(port));
    }
}

#[test]
fn driver_rechecks_owner_both_signatures_time_and_scope() -> Result<()> {
    use conwutun_platform::admission::Permit;
    let k = kit()?;
    let d = &k.service.public.directory;
    let (directory, signature) = unsigned(&json!(d), "sig")?;
    let v = json!({"v":1,"network":d.network,"revision":d.revision,"planVersion":1,
        "carrier":"raw-ct1","selected":"D-Fast","policyI":"D-Fast","policyR":"D-Fast","lane":0,
        "budget":{"first":1,"second":0},"limits":{"pairCount":1},"requiredSecurity":"mutual",
        "validUntilMs":(unix_ms()?+16000).to_string(),"candidates":[{"method":"sim_open","i":1,"r":1}],
        "nat":{"fixture":true,"natExitHops":[2,2],"endpoints":["192.0.2.1:39400","198.51.100.1:52200"],
           "mappings":[Mapping::Eim{port:39400}, Mapping::Eim{port:52200}]}});
    let approve = |v: &serde_json::Value| -> Result<[String; 2]> {
        let h = crate::coord::plan::digest(v)?;
        Ok(k.members
            .each_ref()
            .map(|m| sign(&m.key().unwrap(), b"ConWU-CT1-ready", &h)))
    };
    let valid = approve(&v)?;
    let verify = |p: &serde_json::Value, s: &[String; 2]| {
        Permit::verify(&d.owner, &directory, &signature, &canon(p).unwrap(), s, 0)
    };
    verify(&v, &valid)?;
    Permit::verify(&d.owner, &directory, &signature, &canon(&v)?, &valid, 1)?;
    assert!(verify(&v, &[valid[0].clone(), valid[0].clone()]).is_err());
    assert!(
        Permit::verify(
            &k.service.public.service,
            &directory,
            &signature,
            &canon(&v)?,
            &valid,
            0
        )
        .is_err()
    );
    let mut forged = v.clone();
    forged["nat"]["endpoints"][1] = "198.51.100.1:52201".into();
    assert!(verify(&forged, &valid).is_err());
    for i in 0..15 {
        let mut bad = v.clone();
        match i {
            0 => bad["nat"]["endpoints"][1] = "198.51.100.1:48290".into(),
            1 => bad["nat"]["endpoints"][0] = "169.254.169.254:39400".into(),
            2 => bad["nat"]["reason"] = "no_stable_target".into(),
            3 => bad["budget"]["second"] = 1.into(),
            4 => bad["selected"] = "T-F".into(),
            5 => bad["validUntilMs"] = "1".into(),
            6 => bad["nat"]["fixture"] = false.into(),
            7 => bad["revision"] = "2".into(),
            8 => bad["nat"]["endpoints"][0] = "192.0.2.3:39400".into(),
            9 => bad["nat"]["endpoints"][1] = "[2001:db8:2::2]:52200".into(),
            10 => bad["nat"]["natExitHops"][1] = 6.into(),
            11 => bad["nat"]["mappings"][0]["port"] = 39401.into(),
            12 => bad["nat"]["mappings"] = json!([]),
            13 => bad["candidates"] = json!([{"method":"sim_open"},{"method":"sim_open"}]),
            _ => bad["candidates"][0]["method"] = "r_listen".into(),
        }
        assert!(verify(&bad, &approve(&bad)?).is_err(), "case {i}");
    }
    Ok(())
}

#[test]
fn signed_samples_reject_mixed_flights_and_crossed_windows() -> Result<()> {
    let k = kit()?;
    let d = &k.service.public.directory;
    let key = identity::secret(&k.service.signing)?;
    let (m, original) = flight(&k, 0, [39400; 6])?;
    let t = unix_ms()?;
    // Keep every receipt individually authentic, including the malformed ones.
    for i in 0..8 {
        let mut e = original.clone();
        let last = &mut e.receipts[5];
        match i {
            0 => last.nonce = original.receipts[0].nonce.clone(),
            1 => last.batch = id(),
            2 => last.source_port += 1,
            3 => last.destination = original.receipts[0].destination,
            4 => last.seen_us = (10_000 + BATCH_MS * 1000 + 1).to_string(),
            5 => last.expires_ms = t.to_string(),
            6 => last.observed.set_port(0),
            _ => last.seen_us = (10_000 + BATCH_MS * 1000).to_string(),
        }
        last.sig = sign(&key, OBS_DOMAIN, &last.data()?);
        assert_eq!(e.check(d, &m, t).is_ok(), i == 7, "case {i}");
    }
    Ok(())
}

#[test]
fn refusal_preserves_no_pair_and_cannot_be_overridden_by_history() -> Result<()> {
    let k = kit()?;
    let (_, a) = flight(&k, 0, [39400; 6])?;
    for (ports, expected) in [
        ([65525, 65527, 65529, 65531, 65533, 65535], "port_wrap"),
        ([48289; 6], "reserved_endpoint"),
        (
            [55001, 55002, 55001, 55001, 55002, 55002],
            "insufficient_evidence",
        ),
        (
            [12000, 41000, 55242, 62001, 8420, 29234],
            "no_stable_target",
        ),
    ] {
        let (_, mut b) = flight(&k, 1, ports)?;
        b.cached = true;
        b.prior_strategy = Some("fixture_stride_pair/Eim/delta2".into());
        let outcome = Decision::derive([&a, &b])?;
        assert_eq!(outcome.reason.as_deref(), Some(expected));
        assert_eq!(outcome.method, "stop");
        assert_eq!(outcome.endpoints, None);
        assert_eq!(outcome.cached, [false; 2]);
    }
    Ok(())
}

#[test]
fn cached_lead_requires_the_same_winning_strategy_on_both_ends() -> Result<()> {
    let k = kit()?;
    let (_, mut a) = flight(&k, 0, [39400; 6])?;
    let (_, mut b) = flight(&k, 1, [53001, 53002, 53003, 53004, 53005, 53006])?;
    let strategy = Decision::derive([&a, &b])?.strategy();
    for e in [&mut a, &mut b] {
        e.prior_strategy = Some(strategy.clone());
        e.cached = true;
    }
    assert_eq!(Decision::derive([&a, &b])?.cached, [true, true]);
    b.mapping = Mapping::DeltaEdm {
        step: 2,
        jitter: 0,
        last_port: 52020,
        confidence: 1000,
    };
    assert_eq!(Decision::derive([&a, &b])?.cached, [false, false]);
    b.mapping = Mapping::DeltaEdm {
        step: 2,
        jitter: 1,
        last_port: 52021,
        confidence: 900,
    };
    assert_eq!(
        Decision::derive([&a, &b])?.reason.as_deref(),
        Some("unstable_stride")
    );
    Ok(())
}
#[test]
fn hint_is_local_expiring_and_not_an_endpoint_cache() -> Result<()> {
    let k = kit()?;
    let (_, mut a) = flight(&k, 0, [39400; 6])?;
    let m = &k.members[0];
    let t = unix_ms()?;
    let root = std::env::temp_dir().join(id());
    std::fs::create_dir(&root)?;
    let h = history::History::new(&root, "wifi-a", m, &a, "d-fast")?;
    h.save(m, t, &a, "observed_pair")?;
    a.nat_exit_hops = None;
    history::History::new(&root, "wifi-b", m, &a, "d-fast")?.recall(m, t, &mut a);
    assert!(!a.cached);
    h.recall(m, t + 601000, &mut a);
    assert!(!a.cached);
    h.recall(m, t, &mut a);
    assert!(a.cached && a.nat_exit_hops == Some(3));
    let file = std::fs::read_dir(&root)?.next().unwrap()?.path();
    let data = std::fs::read_to_string(&file)?;
    assert!(!data.contains("192.0.2.1") && !data.contains("wifi-a"));
    std::fs::remove_file(file)?;
    std::fs::remove_dir(root)?;
    Ok(())
}

#[test]
fn recompile_program_from_twelve_authentic_receipts_before_binding() -> Result<()> {
    verify_batch(kit()?)
}

#[test]
fn production_authority_needs_owner_pin_twelve_receipts_and_both_ready_signatures() -> Result<()> {
    let k = Kit::provision(
        "https://ct1.invalid:24443/prefix/direct",
        ["203.0.113.72".parse()?, "203.0.113.73".parse()?],
        25501,
        [vec!["10.1.0.7".parse()?], vec!["172.16.1.3".parse()?]],
        39400,
        identity::NatScope {
            udp_port: None,
            local_pair: false,
            fixture: false,
            observer_v6: None,
            lifetime_hours: 1,
        },
    )?;
    let public = &k.service.public;
    public.validate(unix_ms()?)?;
    let mut forged = public.clone();
    forged.directory.nat.as_mut().unwrap().candidate_authority = false;
    assert!(forged.validate(unix_ms()?).is_err());
    assert!(public.directory.check(&public.service, unix_ms()?).is_err());
    verify_batch(k)
}

fn verify_batch(k: Kit) -> Result<()> {
    use conwutun_platform::admission::Permit;
    let d = &k.service.public.directory;
    let (dir, sig) = unsigned(&json!(d), "sig")?;
    let (_, mut a) = flight(&k, 0, [39400; 6])?;
    let (_, mut b) = flight(&k, 1, [53248, 53258, 53319, 53401, 53312, 53488])?;
    a.nat_exit_hops = Some(2);
    b.nat_exit_hops = Some(2);
    let service = identity::secret(&k.service.signing)?;
    for r in &mut b.receipts {
        r.instance.clone_from(&a.receipts[0].instance);
        r.sig = sign(&service, OBS_DOMAIN, &r.data()?);
    }
    let decision = Decision::derive([&a, &b])?;
    let batch = decision.batch.as_ref().unwrap();
    let production = !d.nat.as_ref().unwrap().fixture;
    assert_eq!(decision.candidate_authority, production);
    assert_eq!(batch.max_pending, 256);
    assert_eq!(batch.step_ms, 17);
    let v = json!({"v":1,"network":d.network,"revision":d.revision,"planVersion":1,
        "instance":a.receipts[0].instance,"mappingProof":[a.receipts,b.receipts],
        "startUs":"200000","endUs":"12200000","tier":"raw-signed-batch",
        "carrier":"raw-ct1","selected":"D-Fast","policyI":"D-Fast","policyR":"D-Fast","lane":0,
        "budget":{"first":64,"second":96,"interval_ms":17,"pending":null},
        "limits":{"pairCount":160,"maxPending":256,"openMs":batch.end_ms(),"fixtureLeadUs":0,
        "probeWindowMs":300},"requiredSecurity":"mutual",
        "validUntilMs":a.expiry()?.min(b.expiry()?).to_string(),
        "candidates":[{"method":"sim_open","i":1,"r":1,"startOffsetUs":"0"}],"nat":decision});
    let approve = |plan: &serde_json::Value| -> Result<[String; 2]> {
        let h = crate::coord::plan::digest(plan)?;
        Ok(k.members
            .each_ref()
            .map(|m| sign(&m.key().unwrap(), b"ConWU-CT1-ready", &h)))
    };
    let verify = |plan: &serde_json::Value, approvals: &[String; 2], slot: u8| {
        Permit::verify(&d.owner, &dir, &sig, &canon(plan).unwrap(), approvals, slot)
    };
    let ok = approve(&v)?;
    verify(&v, &ok, 0)?;
    verify(&v, &ok, 1)?;
    assert!(verify(&v, &[ok[1].clone(), ok[1].clone()], 1).is_err());
    // Both members can sign bad input. That must never override a service
    // receipt, set an extra destination or relax an execution limit.
    assert!(Permit::verify(&k.service.public.service, &dir, &sig, &canon(&v)?, &ok, 0).is_err());
    assert!(Permit::verify(&d.owner, &dir, &b64([0; 64]), &canon(&v)?, &ok, 0).is_err());
    for i in 0..if production { 25 } else { 17 } {
        let mut bad = v.clone();
        match i {
            0 => bad["nat"]["batch"]["stepMs"] = 1.into(),
            1 => bad["nat"]["batch"]["fallback"]["counts"][1] = 255.into(),
            2 => bad["nat"]["batch"]["maxPending"] = 1000.into(),
            3 => bad["nat"]["batch"]["round"]["index"] = 1.into(),
            4 => bad["nat"]["endpoints"][1] = "198.51.100.77:53300".into(),
            5 => bad["mappingProof"][1][0]["observed"] = "198.51.100.1:53300".into(),
            6 => bad["mappingProof"][1][0] = bad["mappingProof"][1][1].clone(),
            7 => bad["limits"]["pairCount"] = 1.into(),
            8 => bad["mappingProof"][1][0]["sig"] = b64([0; 64]).into(),
            9 => bad["nat"]["mappings"][1]["block_width"] = 512.into(),
            10 => bad["budget"]["interval_ms"] = 1.into(),
            11 => bad["nat"]["batch"]["fallback"]["blocks"][1]["base"] = 512.into(),
            12 => bad["nat"]["batch"] = json!(null),
            13 => bad["endUs"] = "13000000".into(),
            14 => bad["instance"] = id().into(),
            15 => bad["nat"]["method"] = "fixture_pool".into(),
            16 => bad["nat"]["batch"]["maxRounds"] = 100.into(),
            17 => bad["nat"]["candidateAuthority"] = false.into(),
            18 => bad["nat"]["fixture"] = true.into(),
            19 => bad["mappingProof"] = json!(null),
            20 => bad["nat"]["endpoints"][0] = "169.254.169.254:39400".into(),
            21 => bad["nat"]["endpoints"][1] = "198.51.100.1:3389".into(),
            22 => bad["limits"]["maxPending"] = 257.into(),
            23 => bad["validUntilMs"] = "0".into(),
            _ => bad["mappingProof"][1][0]["nonce"] = id().into(),
        }
        assert!(verify(&bad, &ok, 0).is_err());
        assert!(verify(&bad, &approve(&bad)?, 1).is_err(), "mutation {i}");
    }
    Ok(())
}

#[test]
fn compact_program_is_checked_against_the_pinned_directory() -> Result<()> {
    use conwutun_platform::admission::Permit;
    for (udp_port, observer_v6) in [
        (None, None),
        (Some(24511), None),
        (None, Some(fixture_observers(true)[0])),
    ] {
        let sources = [0, 1].map(|i| {
            let mut s = vec![fixture_source(i, false)];
            if observer_v6.is_some() {
                s.push(fixture_source(i, true));
            }
            s
        });
        let k = Kit::provision(
            "https://ct1.invalid:24443/lab",
            fixture_observers(false),
            24501,
            sources,
            39400,
            identity::NatScope {
                udp_port,
                local_pair: false,
                fixture: false,
                observer_v6,
                lifetime_hours: 1,
            },
        )?;
        let d = &k.service.public.directory;
        let (dir, sig) = unsigned(&json!(d), "sig")?;
        let (_, mut a) = flight(&k, 0, [49152, 49162, 49223, 49305, 49216, 49392])?;
        let (_, mut b) = flight(&k, 1, [53248, 53258, 53319, 53401, 53312, 53488])?;
        let service = identity::secret(&k.service.signing)?;
        for r in &mut b.receipts {
            r.instance.clone_from(&a.receipts[0].instance);
            r.sig = sign(&service, OBS_DOMAIN, &r.data()?);
        }
        let compact = udp_port.is_none() && observer_v6.is_none();
        let scope = d.nat.as_ref().unwrap();
        let derive = |a: &Evidence, b: &Evidence, scope: &Authority| {
            Decision::derive_at([a, b], 200_000, Some(scope))
        };
        let plan = |decision: Decision| -> Result<_> {
            let batch = decision.batch.as_ref().unwrap();
            let total = batch.first.total();
            Ok(
                json!({"v":1,"network":d.network,"revision":d.revision,"planVersion":1,
                "instance":a.receipts[0].instance,"mappingProof":[a.receipts,b.receipts],
                "startUs":"200000","endUs":"12200000","tier":"raw-signed-batch",
                "carrier":"raw-ct1","selected":"D-Fast","policyI":"D-Fast","policyR":"D-Fast","lane":0,
                "budget":{"first":total,"second":0,"interval_ms":17,"pending":null},
                "limits":{"pairCount":total,"maxPending":256,"openMs":batch.end_ms(),"fixtureLeadUs":0,
                "probeWindowMs":300},"requiredSecurity":"mutual",
                "validUntilMs":a.expiry()?.min(b.expiry()?).to_string(),
                "candidates":[{"method":"sim_open","i":1,"r":1,"startOffsetUs":"0"}],"nat":decision}),
            )
        };
        let verify = |p: &serde_json::Value| -> Result<()> {
            let h = crate::coord::plan::digest(p)?;
            let approvals = k
                .members
                .each_ref()
                .map(|m| sign(&m.key().unwrap(), b"ConWU-CT1-ready", &h));
            for i in 0..2 {
                Permit::verify(&d.owner, &dir, &sig, &canon(p)?, &approvals, i)?;
            }
            Ok(())
        };
        // Even without either optional receipt, the configured observers
        // keep their reservations. Both endpoints re-sign each mutation.
        let actual = derive(&a, &b, scope)?;
        assert_eq!(
            actual.batch.as_ref().unwrap().counts(),
            [if compact { 249 } else { 240 }; 2]
        );
        let v = plan(actual)?;
        verify(&v)?;
        let mut bad = v.clone();
        bad["nat"]["batch"]["first"]["counts"][0] = 250.into();
        bad["nat"]["batch"]["totalPerGateway"] = 250.into();
        bad["limits"]["pairCount"] = (v["limits"]["pairCount"].as_u64().unwrap() + 1).into();
        bad["budget"]["first"] = bad["limits"]["pairCount"].clone();
        assert!(verify(&bad).is_err());
        if !compact {
            let mut wrong = scope.clone();
            wrong.udp_observers = None;
            wrong.observer_v6 = None;
            let full = plan(derive(&a, &b, &wrong)?)?;
            assert_eq!(full["limits"]["pairCount"], 498);
            assert!(verify(&full).is_err());
        }
        a.round.mode = Mode::PrePunch;
        b.round.mode = Mode::PrePunch;
        let demoted = derive(&a, &b, scope)?.batch.unwrap();
        assert_eq!(demoted.round, Round::default());
        assert_eq!(demoted.counts(), [240; 2]);
    }
    Ok(())
}

#[test]
fn batch_policy_requires_two_consents_and_no_ip_expansion() -> Result<()> {
    let k = kit()?;
    let (_, mut a) = flight(&k, 0, [49152, 49163, 49154, 50002, 49555, 49520])?;
    let (_, mut b) = flight(&k, 1, [53248, 53259, 53319, 53901, 53312, 53488])?;
    for e in [&mut a, &mut b] {
        e.nat_exit_hops = Some(2);
    }
    let reason = |x: &Evidence, y: &Evidence| Decision::derive([x, y]).unwrap().reason;
    assert_eq!(reason(&a, &b).as_deref(), Some("background_required"));
    a.round.mode = Mode::Background;
    assert_eq!(reason(&a, &b).as_deref(), Some("round_policy_mismatch"));
    b.round.mode = Mode::Background;
    assert!(Decision::derive([&a, &b])?.batch.is_some());
    a.fixture = false;
    b.fixture = false;
    assert_eq!(reason(&a, &b).as_deref(), Some("unverified_port_ownership"));

    let (_, mut a) = flight(&k, 0, [39400; 6])?;
    let (_, mut b) = flight(&k, 1, [39400; 6])?;
    for r in a.receipts.iter_mut().step_by(2) {
        r.observed.set_ip([192, 0, 2, 5].into());
    }
    a.mapping = classify(a.receipts.each_ref().map(|r| r.observed));
    a.nat_exit_hops = Some(2);
    b.nat_exit_hops = Some(2);
    a.ipv6 = Some(SocketAddr::new(fixture_source(0, true), 39400));
    assert_eq!(Decision::derive([&a, &b])?.method, "fixture_pool");
    b.ipv6 = Some(SocketAddr::new(fixture_source(1, true), 39400));
    assert_eq!(Decision::derive([&a, &b])?.method, "v6_simultaneous");
    a.mapping = Mapping::LargePoolMultiIp {
        observed_ips: vec![],
    };
    assert_eq!(reason(&a, &b).as_deref(), Some("large_pool_multi_ip"));
    Ok(())
}

#[test]
fn dual_pool_requires_both_owner_addresses_and_the_exact_signed_ip_partition() -> Result<()> {
    verify_dual_pool(true)?;
    verify_dual_pool(false)
}
fn verify_dual_pool(fixture: bool) -> Result<()> {
    use conwutun_platform::admission::Permit;
    let k = Kit::provision(
        "https://ct1.invalid:24443/lab",
        fixture_observers(false),
        24501,
        [0, 1].map(|i| vec![fixture_source(i, false), fixture_source(i, true)]),
        39400,
        identity::NatScope {
            udp_port: (!fixture).then_some(24511),
            local_pair: false,
            fixture,
            observer_v6: (!fixture).then_some(fixture_observers(true)[0]),
            lifetime_hours: 1,
        },
    )?;
    let d = &k.service.public.directory;
    let (directory, signature) = unsigned(&json!(d), "sig")?;
    let service = identity::secret(&k.service.signing)?;
    let (ma, mut a) = flight(&k, 0, [39400; 6])?;
    let (mut mb, mut b) = flight(&k, 1, [39400; 6])?;
    let instance = &ma.body["instance"];
    mb.body["instance"] = instance.clone();
    for (r, last) in a.receipts.iter_mut().zip([1, 5, 9, 13, 1, 5]) {
        r.observed.set_ip([192, 0, 2, last].into());
        r.sig = sign(&service, OBS_DOMAIN, &r.data()?);
    }
    a.mapping = classify(a.receipts.each_ref().map(|r| r.observed));
    for r in &mut b.receipts {
        r.instance = instance.as_str().unwrap().into();
        r.sig = sign(&service, OBS_DOMAIN, &r.data()?);
    }
    for (i, (ev, m)) in [(&mut a, &ma), (&mut b, &mb)].into_iter().enumerate() {
        ev.ipv6 = Some(SocketAddr::new(fixture_source(i, true), 39400));
        if !fixture {
            // An owner address alone is not a path observation.
            assert!(ev.check(d, m, unix_ms()?).is_err());
            let mut v6 = ev.receipts[0].clone();
            v6.index = 6;
            v6.nonce = id();
            v6.destination = d.nat.as_ref().unwrap().observer_v6.unwrap();
            v6.observed = ev.ipv6.unwrap();
            v6.sig = sign(&service, OBS_DOMAIN, &v6.data()?);
            ev.ipv6_receipt = Some(v6);
        }
        ev.check(d, m, unix_ms()?)?;
        let mut wrong = ev.clone();
        wrong.ipv6 = Some(SocketAddr::new(fixture_source(1 - i, true), 39400));
        assert!(wrong.check(d, m, unix_ms()?).is_err());
    }
    let decision = Decision::derive([&a, &b])?;
    assert_eq!(decision.method, "v6_simultaneous");
    assert!(decision.batch.is_none());
    let plan = json!({"v":1,"network":d.network,"revision":d.revision,"planVersion":1,
        "instance":instance,"mappingProof":[a.receipts,b.receipts],
        "ipv6Proof":[a.ipv6_receipt,b.ipv6_receipt],
        "startUs":"200000","endUs":"8200000","tier":"raw-signed-pair",
        "carrier":"raw-ct1","selected":"D-Fast","policyI":"D-Fast","policyR":"D-Fast","lane":0,
        "budget":{"first":1,"second":0,"interval_ms":0,"pending":null},
        "limits":{"pairCount":1,"openMs":1500,"fixtureLeadUs":0,"probeWindowMs":300},
        "requiredSecurity":"mutual","validUntilMs":a.expiry()?.min(b.expiry()?).to_string(),
        "candidates":[{"method":"sim_open","i":2,"r":2,"startOffsetUs":"0"}],"nat":decision});
    let verify = |p: &serde_json::Value| -> Result<()> {
        let h = crate::coord::plan::digest(p)?;
        let approvals = k
            .members
            .each_ref()
            .map(|m| sign(&m.key().unwrap(), b"ConWU-CT1-ready", &h));
        for i in 0..2 {
            Permit::verify(&d.owner, &directory, &signature, &canon(p)?, &approvals, i)?;
        }
        Ok(())
    };
    verify(&plan)?;
    if !fixture {
        let mut unsigned_hop = plan.clone();
        unsigned_hop["nat"]["natExitHops"][0] = 8.into();
        assert!(
            verify(&unsigned_hop).is_err(),
            "unsigned TTL outside manual range"
        );
        // Re-sign H after every mutation to exercise the last raw I/O
        // boundary, independently of the two endpoint approvals.
        let mut first = a.receipts[0].clone();
        first.batch = id();
        first.nonce = id();
        first.destination = d.nat.as_ref().unwrap().udp_observers.unwrap()[0];
        first.sig = sign(&service, udp::DOMAIN, &first.data()?);
        let mut witness =
            json!({"cookie":first.sig,"nonce":id(),"ttl":8,"source":first.destination,"index":0});
        witness["sig"] = sign(&service, b"ConWU-CT1-change-source-v2", &canon(&witness)?).into();
        let mut proved = unsigned_hop.clone();
        proved["udpProof"] = json!([{"receipts":[first],"threshold":witness},null]);
        verify(&proved)?;
        for field in ["ttl", "source", "nonce", "cookie", "sig"] {
            let mut changed = proved.clone();
            changed["udpProof"][0]["threshold"][field] = json!(null);
            assert!(verify(&changed).is_err(), "tampered TTL {field}");
        }
        let mut changed = proved.clone();
        changed["udpProof"][0]["receipts"][0]["sig"] =
            sign(&service, OBS_DOMAIN, &first.data()?).into();
        assert!(verify(&changed).is_err(), "cross-protocol signature");
        let mut isolated = a.clone();
        for (i, r) in isolated.receipts.iter_mut().enumerate() {
            r.observed.set_ip([192, 0, 2, 1 + 4 * i as u8].into());
            r.sig = sign(&service, OBS_DOMAIN, &r.data()?);
        }
        isolated.mapping = classify(isolated.receipts.each_ref().map(|r| r.observed));
        assert!(matches!(isolated.mapping, Mapping::LargePoolMultiIp { .. }));
        isolated.check(d, &ma, unix_ms()?)?;
        let mut independent = plan.clone();
        independent["mappingProof"][0] = json!(isolated.receipts);
        independent["nat"] = json!(Decision::derive([&isolated, &b])?);
        assert_eq!(independent["nat"]["method"], "v6_simultaneous");
        verify(&independent)?;
        let mut missing = b.clone();
        missing.ipv6 = None;
        missing.ipv6_receipt = None;
        assert_eq!(
            Decision::derive([&isolated, &missing])?.reason.as_deref(),
            Some("large_pool_multi_ip")
        );
        for key in ["mappingProof", "ipv6Proof"] {
            let mut bad = independent.clone();
            bad[key][0] = json!(null);
            assert!(
                verify(&bad).is_err(),
                "a signed decision must retain both proofs"
            );
        }
        let mut exact = plan.clone();
        for r in &mut a.receipts {
            r.observed = SocketAddr::from(([192, 0, 2, 1], 39400));
            r.sig = sign(&service, OBS_DOMAIN, &r.data()?);
        }
        a.mapping = classify(a.receipts.each_ref().map(|r| r.observed));
        exact["mappingProof"][0] = json!(a.receipts);
        exact["nat"] = json!(Decision::derive([&a, &b])?);
        exact["paths"] = json!({"tcp":true,"rawDelayMs":0,"legs":[],
            "ipv4":[a.receipts[0].observed,b.receipts[0].observed]});
        verify(&exact)?;
        for wrong in [
            "192.0.2.1:3389",
            "192.0.2.1:39401",
            "192.0.2.9:39400",
            "203.0.113.2:24501",
            "10.233.0.1:39400",
            "[2001:db8:1::2]:39400",
        ] {
            let mut bad = exact.clone();
            bad["paths"]["ipv4"][0] = wrong.into();
            assert!(verify(&bad).is_err(), "arbitrary signed alternate");
        }
        let mut pool = plan.clone();
        pool["paths"] = exact["paths"].clone();
        assert!(verify(&pool).is_err());
    }
    for i in 0..if fixture { 7 } else { 11 } {
        let mut bad = plan.clone();
        match i {
            0 => bad["nat"]["mappings"][0]["observed_ips"][3] = "192.0.2.17".into(),
            1 => bad["nat"]["mappings"][0]["per_ip_mapping"][2]["observed_ports"][0] = 39401.into(),
            2 => bad["mappingProof"][0][2]["observed"] = "192.0.2.13:39400".into(),
            3 => bad["nat"]["endpoints"][0] = "[2001:db8:1::3]:39400".into(),
            4 => bad["candidates"][0]["i"] = 1.into(),
            5 => bad["mappingProof"] = json!(null),
            6 => bad["nat"]["method"] = "fixture_pool".into(),
            7 => bad["ipv6Proof"] = json!(null),
            8 => bad["ipv6Proof"][1]["observed"] = "[2001:db8:2::3]:39400".into(),
            9 => bad["ipv6Proof"][0]["sig"] = b64([0; 64]).into(),
            _ => bad["ipv6Proof"][0] = bad["ipv6Proof"][1].clone(),
        }
        assert!(verify(&bad).is_err(), "signed pool mutation {i}");
    }
    Ok(())
}
