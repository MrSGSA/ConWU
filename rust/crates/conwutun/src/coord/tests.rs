use super::{codec::*, identity::*, instance::EMPTY, *};
use std::net::TcpListener;

fn listener(direct: bool, ipv6: bool) -> Result<(Kit, Server)> {
    let ip = if ipv6 { "::1" } else { "127.0.0.1" }.parse()?;
    let l = TcpListener::bind((ip, 0))?;
    let kit = Kit::issue(
        &format!(
            "https://ct1.invalid:{}/owner/edge/v2/",
            l.local_addr()?.port()
        ),
        ip,
        [vec![ip], vec![ip]],
        42100,
        direct,
    )?;
    let server = Server::on(&kit.service, l)?;
    Ok((kit, server))
}
#[test]
fn standby_does_not_carry_endpoints_or_bypass_membership() -> Result<()> {
    use crate::nat::{fixture_observers, fixture_source};
    let kit = Kit::provision(
        "https://ct1.invalid:24443/lab",
        fixture_observers(false),
        24501,
        [0, 1].map(|i| vec![fixture_source(i, false)]),
        30400,
        NatScope {
            udp_port: None,
            local_pair: false,
            fixture: false,
            observer_v6: None,
            lifetime_hours: 1,
        },
    )?;
    let mut app = Instance::new(&kit.service)?;
    let mut e = crate::nat::tests::flight(&kit, 0, [30400; 6])?.0;
    let instance = app.id.clone();
    e.op = "standby".to_owned();
    e.body = json!({"instance":instance,"tag":"pre","prepared":false});
    let peer = "192.0.2.1:35000".parse()?;
    let call = |app: &mut Instance, e: &mut Envelope| -> Result<Reply> {
        e.issued_ms = unix_ms()?.to_string();
        e.request = id();
        e.sig = sign(
            &kit.members[e.slot as usize].key()?,
            REQUEST,
            &e.unsigned()?,
        );
        Ok(app.handle("standby", json!(e), peer, false))
    };
    let first = call(&mut app, &mut e)?.accept()?;
    assert_eq!(first["paired"], false);
    assert_eq!(first.as_object().unwrap().len(), 2);
    assert_eq!(app.handle("standby", json!(e), peer, true).status, 403);
    e.slot = 1;
    assert_eq!(app.handle("standby", json!(e), peer, false).status, 401);
    e.body["tag"] = "other".into();
    assert_eq!(call(&mut app, &mut e)?.accept()?["paired"], false);
    e.body["tag"] = "pre".into();
    e.body["prepared"] = true.into();
    assert_eq!(call(&mut app, &mut e)?.accept()?["paired"], false);
    e.body["prepared"] = false.into();
    e.body["endpoint"] = "198.51.100.99:41200".into();
    assert_eq!(call(&mut app, &mut e)?.status, 400);
    e.body.as_object_mut().unwrap().remove("endpoint");
    let paired = call(&mut app, &mut e)?.accept()?;
    assert_eq!(paired["paired"], true);
    assert_eq!(paired.as_object().unwrap().len(), 2);
    e.attempt = id();
    assert!(e.route().is_err());
    Ok(())
}

#[test]
fn two_tls_instances_ticket_replay_proxy_and_restart() -> Result<()> {
    let (mut a, mut server) = listener(true, false)?;
    let (b, proxy) = listener(false, true)?;
    let mut x = Client::open(&a.members[0], 1, a.service.public.address)?;
    let mut y = Client::open(&b.members[1], 2, b.service.public.address)?;
    assert_ne!(x.clock.instance, y.clock.instance);
    let proof = x.observe()?;
    assert_eq!(proof["port"], x.local()?.port());
    let bad = y.prepare("ticket", EMPTY, json!({"nonce":id()}))?;
    let reply = y.submit(&bad)?;
    assert_eq!(reply.status, 422);
    assert_eq!(reply.value.get("observedPort"), Some(&Value::Null));
    let nonce = id();
    let t = x.post("ticket", EMPTY, json!({"nonce":nonce}))?;
    let env = x.prepare(
        "observe",
        EMPTY,
        json!({"nonce":nonce,"ticket":t["ticket"]}),
    )?;
    assert_eq!(x.submit(&env)?.status, 200);
    assert_eq!(x.submit(&env)?.status, 409);
    let again = x.prepare("observe", EMPTY, env.body.clone())?;
    assert_eq!(x.submit(&again)?.status, 410);
    let mut forged = x.prepare("ticket", EMPTY, json!({"nonce":id()}))?;
    forged.body["nonce"] = id().into();
    assert_eq!(x.submit(&forged)?.status, 401);
    let replay = x.prepare("ticket", EMPTY, json!({"nonce":id()}))?;
    assert_eq!(
        server
            .state
            .lock()
            .unwrap()
            .handle("ticket", serde_json::to_value(&replay)?, x.local()?, true)
            .status,
        422
    );
    assert_eq!(x.submit(&bad)?.status, 409);
    drop(x);
    drop(y);
    drop(proxy);
    server.shutdown()?;
    let l = TcpListener::bind(("127.0.0.1", 0))?;
    a.service.public.base = format!("https://ct1.invalid:{}/new", l.local_addr()?.port());
    a.members[0].public = a.service.public.clone();
    let _restarted = Server::on(&a.service, l)?;
    let mut re = Client::open(&a.members[0], 1, a.service.public.address)?;
    assert_eq!(re.submit(&env)?.status, 409);
    a.members[0].public.tls = b.service.public.tls.clone();
    assert!(Client::open(&a.members[0], 1, a.service.public.address).is_err());
    Ok(())
}
#[test]
fn owner_pin_member_slot_prefix_and_revocation() -> Result<()> {
    let (mut k, s) = listener(true, false)?;
    let public = &mut k.members[0].public;
    assert_eq!(public.endpoint()?.prefix, "/owner/edge/v2/ct/v1/");
    for bad in [
        "http://ct1.invalid/",
        "https://ignored@ct1.invalid/",
        "https://ct1.invalid/?key=1",
        "https://ct1.invalid/#a",
    ] {
        public.base = bad.into();
        assert!(public.endpoint().is_err());
    }
    let d = k.service.public.directory.clone();
    let mut rollback = d.clone();
    rollback.revision = "2".to_string();
    rollback.members[1].revoked = true;
    assert!(s.state.lock().unwrap().replace(rollback.clone()).is_err());
    resign(&mut rollback, &k.owner)?;
    let mut client = Client::open(&k.members[1], 1, k.service.public.address)?;
    let e = client.prepare("ticket", EMPTY, json!({"nonce":id()}))?;
    assert_eq!(client.submit(&e)?.status, 200);
    s.state.lock().unwrap().replace(rollback)?;
    assert_eq!(client.submit(&e)?.status, 403);
    assert!(s.state.lock().unwrap().replace(d).is_err());
    k.members[1].slot = 0;
    assert!(k.members[1].key().is_err());
    Ok(())
}

#[test]
fn http_parser_is_bounded_relative_and_rejects_confused_deputy() -> Result<()> {
    use std::net::SocketAddr;
    let (kit, svc) = listener(true, false)?;
    let mut invalid = kit.service.public.clone();
    invalid.base = invalid.base.replace("/owner/", "/bad/");
    assert!(
        Client::open(
            &MemberFile {
                public: invalid,
                slot: 0,
                private: kit.members[0].private.clone(),
                bootstrap: String::new(),
                companion_cert: String::new(),
                companion_key: None,
            },
            1,
            kit.service.public.address
        )
        .is_err()
    );
    let mut t = super::http::Transport::new(&kit.service.public, kit.service.public.address)?;
    assert!(t.call("/absolute", None).is_err());
    assert!(t.call("../time", None).is_err());
    assert!(
        t.call("time", Some(&json!({"nonce":"x".repeat(16_384)})))
            .is_err()
    );
    assert_eq!(t.call("capabilities", Some(&json!({})))?.status, 400);
    let mut member = Client::open(&kit.members[0], 1, kit.service.public.address)?;
    let e = member.prepare("ticket", EMPTY, json!({"nonce":id()}))?;
    let mut s = svc.state.lock().unwrap();
    let data = serde_json::to_value(&e)?;
    let bad: SocketAddr = "127.0.0.2:42222".parse()?;
    assert_eq!(s.handle("ticket", data.clone(), bad, false).status, 422);
    assert_eq!(s.handle("observe", data, bad, false).status, 404);
    let mut stale = member.prepare("ticket", EMPTY, json!({"nonce":id()}))?;
    stale.issued_ms = (member.clock.utc() + 60_000).to_string();
    stale.sig = sign(&member.key, REQUEST, &stale.unsigned()?);
    assert_eq!(
        s.handle(
            "ticket",
            serde_json::to_value(stale)?,
            member.local()?,
            false
        )
        .status,
        410
    );
    drop(s);
    member.refresh()?;
    Ok(())
}
use super::{
    execute::{Grant, Settings},
    plan::{Intent, digest},
};
use crate::{plan::Policy, random_id, wire::Profile};
fn clients(k: &Kit) -> Result<[Client; 2]> {
    Ok([
        Client::open(&k.members[0], 1, k.service.public.address)?,
        Client::open(&k.members[1], 1, k.service.public.address)?,
    ])
}
fn options(tag: &str, p: Policy) -> Settings {
    Settings::new(
        Intent::open(tag),
        p,
        [crate::hash(&[&random_id()]), crate::hash(&[&random_id()])],
    )
}
fn arm(c: &mut [Client; 2], s: &[Settings; 2]) -> Result<[Grant; 2]> {
    let [a, b] = c;
    let [x, y] = s;
    let grants = std::thread::scope(|scope| -> Result<[Grant; 2]> {
        let task = scope.spawn(|| a.arm(x));
        let right = b.arm(y);
        Ok([task.join().unwrap()?, right?])
    })?;
    ensure!(grants[0].hash() == grants[1].hash());
    Ok(grants)
}
fn sign_again(c: &Client, e: &mut Envelope) -> Result<()> {
    e.sig = sign(&c.key, REQUEST, &e.unsigned()?);
    Ok(())
}
#[test]
fn two_signed_halves_commit_same_pid_mobile_intersection_and_auxiliary() -> Result<()> {
    let (k, _server) = listener(false, false)?;
    let mut c = clients(&k)?;
    let s = [
        options("initial", Policy::DESKTOP),
        options("initial", Policy::MOBILE),
    ];
    let g = arm(&mut c, &s)?;
    assert_eq!(g[0].selected(), Profile::TF);
    assert_eq!(g[0].version(), 1);
    let pid = random_id();
    c[0].await_start(&g[0])?;
    assert_eq!(c[0].report(&g[0], Some(pid), "ok")?["state"], "ARMED");
    assert_eq!(c[1].report(&g[1], Some(pid), "ok")?["state"], "WON");
    assert!(c[0].cancel(g[0].attempt(), 1, "paused").is_err());
    let mut s = [
        options("aux", Policy::MOBILE),
        options("aux", Policy::MOBILE),
    ];
    for item in &mut s {
        item.spec = g[0].next("aux", "addLane", pid);
    }
    let a = arm(&mut c, &s)?;
    assert_eq!(a[0].sid(), g[0].sid());
    assert_eq!(a[0].epoch(), 2);
    assert_eq!(a[0].prev()?, pid);
    assert_eq!(
        c[1].cancel(a[1].attempt(), 1, "paused")?["state"],
        "CANCELLED"
    );
    assert!(c[1].current(&a[1]).is_err());
    Ok(())
}
#[test]
fn resigned_fallback_requires_fresh_pins_and_forbids_stale_cancel() -> Result<()> {
    let (k, _server) = listener(true, false)?;
    let mut c = clients(&k)?;
    let desktop = Policy::DESKTOP;
    let mut settings = [options("f", desktop), options("f", desktop)];
    let [a, b] = arm(&mut c, &settings)?;
    assert_eq!(a.selected(), Profile::DFast);
    assert!(c[0].retry(&settings[0], &a, "authentication").is_err());
    let v = c[0].report(&a, None, "path_timeout")?;
    assert_eq!(v["planVersion"], 2);
    assert!(c[0].current(&a).is_err());
    let mut bad = settings[0].clone();
    bad.policy = Policy::MOBILE;
    let stale = c[0].make_offer(&bad, a.attempt(), 2)?;
    assert_eq!(c[0].submit(&stale)?.status, 409);
    let old_ready = c[1].ready(&b)?;
    assert_eq!(c[1].submit(&old_ready)?.status, 409);
    settings = [options("f", Policy::MOBILE), options("f", Policy::MOBILE)];
    let [x, y] = &mut c;
    let (ga, gb) = std::thread::scope(|scope| -> Result<_> {
        let t = scope.spawn(|| x.retry(&settings[0], &a, "path_timeout"));
        let g = y.retry(&settings[1], &b, "path_timeout");
        Ok((t.join().unwrap()?, g?))
    })?;
    assert_eq!(ga.selected(), Profile::TF);
    assert_eq!(ga.hash(), gb.hash());
    assert_eq!(ga.plan()["previousH"], b64(a.hash()));
    assert_ne!(ga.hash(), a.hash());
    assert!(c[0].cancel(a.attempt(), 1, "paused").is_err());
    c[0].current(&ga)?;
    assert!(c[1].current(&b).is_err());
    assert_eq!(c[0].report(&ga, None, "unavailable")?["state"], "CANCELLED");
    Ok(())
}
#[test]
fn old_generation_old_boot_stale_challenge_and_idempotent_submission() -> Result<()> {
    let (k, s) = listener(false, false)?;
    let [mut a, mut b] = clients(&k)?;
    let spec = Intent::open("old");
    let old = a.create(&spec)?;
    let attempt = old["attempt"].as_str().unwrap();
    assert_eq!(b.create(&spec)?["attempt"], attempt);
    let offer = a.make_offer(&options("old", Policy::MOBILE), attempt, 1)?;
    let first = a.submit(&offer)?;
    assert_eq!(a.submit(&offer)?.value, first.value);
    let cursor = number(&first.value["cursor"])?;
    assert!(a.watch(attempt, cursor)?.is_null());
    let mut conflict = offer.clone();
    conflict.body["rxCid"] = id().into();
    sign_again(&a, &mut conflict)?;
    assert_eq!(a.submit(&conflict)?.status, 409);
    let cancel = a.prepare(
        "cancel",
        attempt,
        json!({"planVersion":1,"reason":"paused"}),
    )?;
    a.change_source(a.source, 2)?;
    let new = a.create(&Intent::open("new"))?;
    assert_ne!(new["attempt"], attempt);
    assert_eq!(a.submit(&cancel)?.status, 409);
    assert_eq!(b.watch(attempt, 0)?["state"], "CANCELLED");
    let mut fresh = Client::open(&k.members[0], 1, a.source)?;
    assert!(fresh.create(&Intent::open("reboot")).is_ok());
    assert!(a.create(&Intent::open("late")).is_err());
    let mut d = k.service.public.directory.clone();
    d.revision = "2".into();
    d.closed = true;
    resign(&mut d, &k.owner)?;
    s.state.lock().unwrap().replace(d)?;
    assert_eq!(a.submit(&offer)?.status, 403);
    Ok(())
}
#[test]
fn expired_candidates_six_second_wait_deadline_and_stale_version() -> Result<()> {
    let (k, s) = listener(false, false)?;
    let [mut a, _] = clients(&k)?;
    let spec = Intent::open("wait");
    let init = a.create(&spec)?;
    let attempt = init["attempt"].as_str().unwrap();
    let mut o = a.make_offer(&options("wait", Policy::DESKTOP), attempt, 1)?;
    o.body["candidates"][0]["validUntilMs"] = "0".into();
    sign_again(&a, &mut o)?;
    assert_eq!(a.submit(&o)?.status, 422);
    let wrong = a.make_offer(&options("wait", Policy::DESKTOP), attempt, 2)?;
    assert_eq!(a.submit(&wrong)?.status, 409);
    let env = a.prepare("watch", attempt, json!({"cursor":"0","maxWaitMs":0}))?;
    let mut state = s.state.lock().unwrap();
    let later = state.now() + 6_000_000;
    let r = state.request(
        &env.route()?,
        serde_json::to_value(env)?,
        a.local()?,
        false,
        later,
    )?;
    assert_eq!(r.value["state"], "EXPIRED");
    assert_eq!(r.value["reason"], "peer_not_ready");
    Ok(())
}
#[test]
fn tampered_plan_ready_lifetime_and_two_member_signatures() -> Result<()> {
    verify_ready_boundary(false)
}

#[test]
fn a_second_signature_at_the_exact_start_cannot_revive_a_proposal() -> Result<()> {
    verify_ready_boundary(true)
}

fn verify_ready_boundary(at_deadline: bool) -> Result<()> {
    let (k, server) = listener(false, false)?;
    let [mut a, mut b] = clients(&k)?;
    let spec = Intent::open("forged");
    let init = a.create(&spec)?;
    b.create(&spec)?;
    let attempt = init["attempt"].as_str().unwrap();
    let offer = a.make_offer(&options("forged", Policy::DESKTOP), attempt, 1)?;
    let other = b.make_offer(
        &options(
            "forged",
            Policy {
                require_tls: true,
                ..Policy::MOBILE
            },
        ),
        attempt,
        1,
    )?;
    a.submit(&offer)?.accept()?;
    let mut v = b.submit(&other)?.accept()?;
    let g = a.check_view(&v, &offer, None, false)?;
    assert_eq!(g.selected(), Profile::TS);
    v["plan"]["selected"] = "T-F".into();
    assert_ne!(g.hash(), digest(&v["plan"])?);
    assert!(a.check_view(&v, &offer, None, false).is_err());
    // The offers above travel over TLS. Deliver the independently signed READY
    // requests to the same instance at explicit receive times. Otherwise the
    // cost of constructing the negative cases can expire the proposal before
    // the duplicate is checked, especially in unoptimized builds.
    let submit = |client: &Client, e: Envelope, now: u64| -> Result<Reply> {
        let reply = server.state.lock().unwrap().request(
            &e.route()?,
            serde_json::to_value(&e)?,
            client.local()?,
            false,
            now,
        )?;
        assert_eq!(reply.value["request"], e.request);
        Ok(reply)
    };
    let start = g.start();
    let mut short = a.ready(&g)?;
    short.body["readyUntilUs"] = "0".into();
    sign_again(&a, &mut short)?;
    let rejected = submit(&a, short, start - 5)?;
    assert_eq!(rejected.status, 410);
    assert_eq!(rejected.value["reason"], "readiness");
    let r = a.ready(&g)?;
    let mut forged = b.ready(&g)?;
    forged.body["approval"] = r.body["approval"].clone();
    sign_again(&b, &mut forged)?;
    let rejected = submit(&b, forged, start - 4)?;
    assert_eq!(rejected.status, 401);
    assert_eq!(rejected.value["reason"], "approval");
    assert_eq!(submit(&a, r, start - 3)?.accept()?["state"], "PROPOSED");
    let duplicate = submit(&a, a.ready(&g)?, start - 2)?;
    assert_eq!(duplicate.status, 409);
    assert_eq!(duplicate.value["reason"], "already_decided");
    let now = if at_deadline { start } else { start - 1 };
    let reply = submit(&b, b.ready(&g)?, now)?;
    if at_deadline {
        assert_eq!(reply.status, 410);
        assert_eq!(reply.value["reason"], "expired");
        return Ok(());
    }
    let mut armed = reply.accept()?;
    a.check_view(&armed, &offer, None, true)?;
    armed["approvals"][1] = armed["approvals"][0].clone();
    assert!(a.check_view(&armed, &offer, None, true).is_err());
    Ok(())
}
#[test]
fn terminal_failures_and_disagreeing_winners_never_rearm() -> Result<()> {
    let (k, _s) = listener(false, false)?;
    let mut c = clients(&k)?;
    for (tag, policy, why) in [
        ("auth", Policy::DESKTOP, "authentication"),
        ("fixed", Policy::only(Profile::DFast), "mtu"),
    ] {
        let g = arm(&mut c, &[options(tag, policy), options(tag, policy)])?;
        assert_eq!(c[0].report(&g[0], None, why)?["state"], "CANCELLED");
    }
    let g = arm(
        &mut c,
        &[
            options("pid", Policy::DESKTOP),
            options("pid", Policy::DESKTOP),
        ],
    )?;
    c[0].await_start(&g[0])?;
    c[0].report(&g[0], Some(random_id()), "ok")?;
    assert_eq!(
        c[1].report(&g[1], Some(random_id()), "ok")?["state"],
        "CANCELLED"
    );
    Ok(())
}

#[test]
fn migration_shares_one_epoch_with_auxiliary_and_rejects_races() -> Result<()> {
    let (kit, _svc) = listener(false, false)?;
    let mut hosts = clients(&kit)?;
    let signed = |name: &str| [options(name, Policy::MOBILE), options(name, Policy::MOBILE)];
    let confirm = |c: &mut [Client; 2], a: &[Grant; 2], pid| -> Result<()> {
        c[0].await_start(&a[0])?;
        c[0].report(&a[0], Some(pid), "ok")?;
        assert_eq!(c[1].report(&a[1], Some(pid), "ok")?["state"], "WON");
        Ok(())
    };
    let main = arm(&mut hosts, &signed("first"))?;
    let p = random_id();
    confirm(&mut hosts, &main, p)?;
    let mut next = main[0].next("move", "migrate", p);
    let mut add = signed("aux");
    for s in &mut add {
        s.spec = main[0].next("aux", "addLane", p);
    }
    let aux = arm(&mut hosts, &add)?;
    assert!(hosts[1].create(&next).is_err(), "one writer for both lanes");
    confirm(&mut hosts, &aux, random_id())?;
    assert!(hosts[0].create(&next).is_err(), "cannot reuse epoch 2");
    next.expected_epoch = "2".into();
    let mut restarted = clients(&kit)?;
    assert!(
        restarted[0].create(&next).is_err(),
        "different boot must reopen"
    );
    let mut migration = signed("move");
    for s in &mut migration {
        s.spec = next.clone();
    }
    let winner = arm(&mut hosts, &migration)?;
    assert_eq!(winner[0].epoch(), 3);
    assert_eq!(winner[0].prev()?, p);
    confirm(&mut hosts, &winner, random_id())?;
    assert!(hosts[1].create(&next).is_err());
    Ok(())
}

#[test]
fn reconnect_reuses_only_the_same_live_member_lease() -> Result<()> {
    let (kit, _server) = listener(true, false)?;
    let open = |i: usize, generation| {
        Client::open(&kit.members[i], generation, kit.service.public.address)
    };
    let mut client = open(0, 1)?;
    assert!(ReconnectLease::capture(&client).is_none());
    let intent = plan::Intent::open("retry");
    let initial = client.create(&intent)?;
    let lease = ReconnectLease::capture(&client).unwrap();
    for _ in 0..3 {
        let mut retry = open(0, 1)?;
        lease.restore(&mut retry);
        assert_eq!(client.boot, retry.boot);
        assert!(retry.permits.iter().all(Option::is_none));
        let reply = retry.create(&intent)?;
        assert_eq!(reply["leaseVersion"], initial["leaseVersion"]);
        assert_eq!(reply["attempt"], initial["attempt"]);
    }
    let mut changed = open(0, 1)?;
    changed.clock.instance = id();
    let mut rotated = open(0, 1)?;
    rotated.public.directory.sig = id();
    for mut other in [open(1, 1)?, open(0, 2)?, changed, rotated] {
        lease.restore(&mut other);
        assert_ne!(client.boot, other.boot);
        assert_eq!(other.lease, 0);
    }
    Ok(())
}
