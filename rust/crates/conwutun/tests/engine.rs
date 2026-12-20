mod common;
use anyhow::Result;
use common::*;
use conwutun::{channel::Pair, engine::*, plan::*, route::*, schedule::*, wire::*};

#[test]
fn authenticated_sync_expiry_direction_and_forbidden_management() -> Result<()> {
    let mut f = Fixture::new(Profile::TF)?;
    let pid = f.pair.ready.pid();
    for (port, class) in [
        (48298, Class::Video),
        (48299, Class::Interactive),
        (48300, Class::Audio),
        (48310, Class::Other),
    ] {
        assert_eq!(f.i.classify(true, &udp(port, false, 80), 100)?.0, class);
    }
    assert_eq!(
        f.r.classify(true, &udp(48298, true, 80), 100)?.0,
        Class::Interactive
    );
    assert!(f.i.classify(true, &udp(48298, true, 80), 100).is_err());
    assert!(f.i.classify(true, &udp(48290, false, 80), 100).is_err());
    assert_eq!(
        f.i.classify(true, &udp(48298, false, 80), 4_000_010)?.0,
        Class::Other
    );
    let mut update = |path, sid, serial, companion, port| {
        f.i.announce(
            path,
            Packet::system(Kind::Sync, 5, &announcement(sid, serial, companion, port)),
            4_000_100,
        )
    };
    assert!(update([0; 16], f.ctx.sid, 3, false, 48289).is_err());
    assert!(update(pid, [1; 16], 3, false, 48289).is_err());
    assert!(update(pid, f.ctx.sid, 1, false, 48289).is_err());
    assert!(update(pid, f.ctx.sid, 2, false, 47989).is_err());
    assert!(update(pid, f.ctx.sid, 2, true, 48290).is_err());
    update(pid, f.ctx.sid, 2, false, 48289)?;
    update(pid, f.ctx.sid, 1, true, 60000)?;
    update(pid, f.ctx.sid, 3, false, 0)?;
    assert_eq!(f.i.projection.ports(4_000_110), [None, Some(60000)]);
    assert_eq!(f.i.projection.ports(8_000_110), [None, None]);
    Ok(())
}
#[test]
fn ipv4_validation_flow_binding_and_logical_duplicates() -> Result<()> {
    let mut f = Fixture::new(Profile::DFast)?;
    let b = udp(48298, false, 120);
    for (idx, mask) in [
        (0, 0x10),
        (2, 1),
        (6, 0x20),
        (7, 1),
        (8, 64),
        (9, 1),
        (10, 1),
        (12, 1),
        (25, 1),
    ] {
        let mut wrong = b.clone();
        wrong[idx] ^= mask;
        if idx != 10 {
            wrong[10..12].fill(0);
            let c = checksum(&wrong[..20]);
            wrong[10..12].copy_from_slice(&c.to_be_bytes());
        }
        assert!(f.r.classify(false, &wrong, 100).is_err());
    }
    let p = Packet {
        kind: Kind::Data,
        class: Class::Interactive,
        flow: 5,
        seq: 1,
        tick: 0,
        body: &b,
    };
    let pid = f.pair.ready.pid();
    assert_eq!(f.r.accept_data(pid, p, 100)?, Class::Video);
    assert!(f.r.accept_data(pid, p, 102).is_err());
    let different = udp(48299, false, 120);
    assert!(
        f.r.accept_data(
            pid,
            Packet {
                body: &different,
                seq: 2,
                ..p
            },
            103
        )
        .is_err()
    );
    f.r.close_flow(false, 5);
    assert!(f.r.accept_data(pid, Packet { seq: 3, ..p }, 104).is_err());
    Ok(())
}
#[test]
fn l1_is_video_only_and_loss_falls_back_without_l0_rebuild() -> Result<()> {
    let mut f = Fixture::new(Profile::TS)?;
    let ctx = f.ctx.next(Lane::L1)?;
    let mut video = Pair::at(Profile::TS, ctx, &f.members)?;
    let wrong = Pair::at(Profile::TF, ctx, &f.members)?;
    assert!(f.i.routes.stage(&wrong, 100, 100).is_err());
    commit(&mut f.i.routes, &mut f.r.routes, &mut video, 101)?;
    let r = &mut f.i.routes;
    assert_eq!(r.outgoing(Class::Video), Some(video.ready));
    assert_eq!(r.outgoing(Class::Interactive), Some(f.pair.ready));
    assert!(!r.accepts(video.ready.pid(), Class::Audio, 120));
    r.lost(video.ready.pid());
    assert_eq!(r.outgoing(Class::Video), Some(f.pair.ready));
    let extra = Pair::at(Profile::TS, ctx.next(Lane::L1)?, &f.members)?;
    assert!(r.stage(&extra, 200, 100).is_err());
    Ok(())
}
#[test]
fn commit_is_idempotent_wrong_path_and_old_deadlines_rejected() -> Result<()> {
    let mut f = Fixture::new(Profile::TF)?;
    let ctx = f.ctx.next(Lane::L0)?;
    let pair_a = Pair::at(Profile::TF, ctx, &f.members)?;
    let a = pair_a.ready;
    let pair_b = Pair::at(Profile::TF, ctx, &f.members)?;
    let b = pair_b.ready;
    let old = f.pair.ready.pid();
    let (i, r) = (&mut f.i.routes, &mut f.r.routes);
    let t = i.stage(&pair_a, 100, 10_000)?;
    r.stage(&pair_a, 100, 10_000)?;
    assert!(i.stage(&pair_b, 101, 10_000).is_err());
    assert!(control(i, a.pid(), t, Kind::Ack, 102).is_err());
    assert!(!i.accepts(a.pid(), Class::Video, 103));
    i.propose(110)?;
    assert!(i.accepts(a.pid(), Class::Video, 111));
    assert!(control(r, a.pid(), Txn { prev: [0; 16], ..t }, Kind::Commit, 114).is_err());
    for time in [115, 117] {
        assert_eq!(
            control(r, a.pid(), t, Kind::Commit, time)?,
            Some((Kind::Ack, t))
        );
    }
    assert_eq!(i.outgoing(Class::Video).unwrap().pid(), old);
    assert_eq!(r.outgoing(Class::Video).unwrap().pid(), a.pid());
    assert!(control(i, old, t, Kind::Ack, 119).is_err());
    assert!(control(i, b.pid(), Txn { pid: b.pid(), ..t }, Kind::Ack, 119).is_err());
    for time in [120, 125] {
        assert_eq!(
            control(i, a.pid(), t, Kind::Ack, time)?,
            Some((Kind::Done, t))
        );
    }
    for time in [130, 135] {
        control(r, a.pid(), t, Kind::Done, time)?;
    }
    assert!(i.accepts(old, Class::Audio, DRAIN_US + 119));
    assert!(!i.accepts(old, Class::Audio, DRAIN_US + 120));
    assert!(r.accepts(old, Class::Audio, DRAIN_US + 129));
    assert!(!r.accepts(old, Class::Audio, DRAIN_US + 130));
    assert!(i.stage(&pair_b, 800_000, 10_000).is_err());
    Ok(())
}
#[test]
fn underlay_generation_old_token_loss_of_ack_and_revocation() -> Result<()> {
    let mut f = Fixture::new(Profile::DFast)?;
    let ctx = f.ctx.next(Lane::L0)?;
    let pair_old = Pair::at(Profile::DFast, ctx, &f.members)?;
    let old = pair_old.ready;
    let (i, r) = (&mut f.i.routes, &mut f.r.routes);
    i.stage(&pair_old, 100, 10_000)?;
    i.update_generation([2, 1])?;
    r.update_generation([2, 1])?;
    assert!(i.stage(&pair_old, 110, 10_000).is_err());
    let ctx = ContextId {
        generation: [2, 1],
        ..ctx
    };
    let pair_new = Pair::at(Profile::TF, ctx, &f.members)?;
    let new = pair_new.ready;
    let t = i.stage(&pair_new, 130, 10_000)?;
    r.stage(&pair_new, 130, 10_000)?;
    i.cancel(old.digest());
    assert_eq!(i.state(), State::Warming);
    assert_eq!(i.outgoing(Class::Interactive), Some(f.pair.ready));
    i.propose(131)?;
    control(r, new.pid(), t, Kind::Commit, 132)?;
    i.tick(2_000_131);
    r.tick(2_000_131);
    for v in [i, r] {
        assert_eq!(v.state(), State::Recovering);
        assert_eq!(v.highest(), 2);
        assert!(v.outgoing(Class::Interactive).is_none());
        v.retire();
        assert!(v.stage(&pair_new, 2_000_150, 100).is_err());
        assert!(control(v, new.pid(), t, Kind::Ack, 2_000_160).is_err());
        assert!(!v.accepts(new.pid(), Class::System, 2_000_160));
    }
    Ok(())
}
#[test]
fn bounded_pool_deadline_fifo_and_fairness() {
    let pool = Pool::new(3, 1);
    let mut blocks = Vec::new();
    for _ in 0..3 {
        blocks.push(pool.copy(Class::Video, &[1; 100]).unwrap());
    }
    assert!(pool.copy(Class::Interactive, &[1]).is_none());
    let reserved = pool.copy(Class::System, &[1]).unwrap();
    assert!(pool.copy(Class::System, &[1]).is_none());
    drop((reserved, blocks));
    assert_eq!(pool.used(), 0);
    let mut q = Scheduler::default();
    for (class, flow) in [
        (Class::Video, 1),
        (Class::Other, 2),
        (Class::Other, 3),
        (Class::Audio, 4),
        (Class::System, 5),
    ] {
        q.push(
            Job {
                value: 0,
                class,
                flow,
                cost: 1200,
                born: 0,
            },
            0,
            60_000_000,
        )
        .unwrap();
    }
    for v in 0..25 {
        q.push(
            Job {
                value: v,
                class: Class::Interactive,
                flow: 6,
                cost: 1200,
                born: 0,
            },
            0,
            60_000_000,
        )
        .unwrap();
    }
    assert_eq!(q.take([true; 5]).unwrap().class, Class::System);
    let mut normal = vec![];
    let mut prev = None;
    for index in 1..=16 {
        let j = q.take([true; 5]).unwrap();
        if j.class == Class::Other {
            normal.push((index, j.flow));
        }
        if j.class == Class::Interactive {
            assert!(prev.is_none_or(|x| j.value == x + 1));
            prev = Some(j.value);
        }
    }
    assert_eq!(normal, [(8, 2), (16, 3)]);
    q.drain(|_| {});
    for class in [Class::Video, Class::Audio] {
        q.push(
            Job {
                value: 1,
                class,
                flow: 3,
                cost: 1200,
                born: 0,
            },
            0,
            60_000_000,
        )
        .unwrap();
    }
    let mut expired = vec![];
    q.expire(20_000, |j| expired.push(j.class));
    assert_eq!(expired, [Class::Audio]);
    q.expire(25_000, |j| expired.push(j.class));
    assert!(q.is_empty());
    assert_eq!(expired, [Class::Audio, Class::Video]);
}
#[test]
fn pacer_does_not_mint_credit_on_identical_wakes() {
    let mut p = Pacer::new(10, 8_000_000, 800);
    assert_eq!(p.burst_bytes(), 1500);
    assert!(p.pay(10, 1500, Class::Video));
    for _ in 0..500 {
        assert_eq!(p.wait(10, 1500, Class::Video), 1500);
    }
    assert!(p.pay(10, 1500, Class::Interactive));
    assert!(!p.pay(10, 1, Class::Interactive));
    assert_eq!(p.wait(10, 1500, Class::Video), 3000);
    assert!(p.pay(3010, 1500, Class::Video));
    assert!(p.pay(5_000_000, 1500, Class::Video));
    assert!(!p.pay(5_000_000, 1500, Class::Video));
    p.retune(5_000_001, 60_000_000);
    assert_eq!(p.batch_limit(1200), 4);
    assert_eq!(p.unsent_limit(), 15_000);
}

#[test]
fn million_records_real_seal_delivery_expiry_and_pool_conservation() -> Result<()> {
    let mut total = 0;
    for p in Profile::ALL {
        let f = Fixture::new(p)?;
        let mut tx = PeerEngine::new(f.i, 60_000_000);
        let mut peer = f.r;
        let mut pair = f.pair;
        let mut video = udp(48298, false, 240);
        let mut delivered = 0u64;
        let mut now = 100;
        let mut serial = 1;
        for n in 0u32..250_000 {
            now += 100;
            if n.is_multiple_of(10_000) {
                serial += 1;
                let notice = announcement(f.ctx.sid, serial, false, 48289);
                let sync = Packet::system(Kind::Sync, serial as u32 + 5, &notice);
                tx.session.announce(pair.ready.pid(), sync, now)?;
                peer.sync(pair.ready.pid(), sync, now)?;
            }
            video[28..32].copy_from_slice(&n.to_be_bytes());
            if n.is_multiple_of(5003) {
                assert!(!tx.submit(now, 0, &video));
                continue;
            }
            assert!(tx.submit(now, 1, &video));
            if n.is_multiple_of(997) {
                now += 25_001;
            }
            if n >= 249_990 {
                continue;
            }
            tx.step(now, [true; 5], |pid, pkt| {
                assert_eq!(pkt.seq as u64, delivered);
                transfer(&mut pair.ends, pid, pkt, &mut peer, now)?;
                delivered += 1;
                Ok(())
            })?;
        }
        assert_eq!(tx.used(), 10);
        tx.stop();
        assert_eq!(tx.counts.delivered, delivered);
        assert!(
            delivered > 249_500
                && tx.counts.invalid > 0
                && tx.counts.expired > 0
                && tx.counts.stopped == 10
        );
        assert_eq!(tx.counts.accounted(), 250_000);
        assert_eq!(tx.counts.accounted(), tx.counts.input);
        assert_eq!((tx.used(), tx.pending()), (0, 0));
        total += tx.counts.input;
        println!("{p:?} {:?}, leases={}", tx.counts, tx.used());
    }
    assert_eq!(total, 1_000_000);
    Ok(())
}

#[test]
fn each_profile_one_million_normal_records_delivered_once() -> Result<()> {
    for p in Profile::ALL {
        let mut f = Fixture::new(p)?;
        let mut tx = PeerEngine::new(f.i, 60_000_000);
        let mut ip = udp(48310, false, 128);
        let mut deliveries = 0u32;
        for seq in 0u32..1_000_000 {
            let now = 100 + u64::from(seq) * 50;
            ip[28..32].copy_from_slice(&seq.to_be_bytes());
            assert!(tx.submit(now, 1, &ip));
            assert_eq!(
                tx.step(now, [true; 5], |pid, pkt| {
                    assert_eq!(pkt.seq, deliveries);
                    assert_eq!(be32(&pkt.body[28..]), deliveries);
                    transfer(&mut f.pair.ends, pid, pkt, &mut f.r, now)?;
                    deliveries += 1;
                    Ok(())
                })?,
                Step::Sent
            );
        }
        tx.stop();
        assert_eq!(tx.counts.delivered, 1_000_000);
        assert_eq!(tx.counts.accounted(), tx.counts.input);
        assert_eq!(deliveries, 1_000_000);
        assert_eq!(tx.used(), 0);
        println!("{p:?} normal {deliveries} delivered once, 0 live leases");
    }
    Ok(())
}
#[test]
fn unavailable_route_and_saturated_queue_leave_no_leases() -> Result<()> {
    let f = Fixture::new(Profile::DFast)?;
    let mut tx = PeerEngine::new(f.i, 60_000_000);
    let b = udp(48123, false, 100);
    for _ in 0..DATA {
        assert!(tx.submit(100, 5, &b));
    }
    assert!(!tx.submit(100, 5, &b));
    assert_eq!(tx.counts.pool, 1);
    assert_eq!(tx.step(100, [false; 5], |_, _| panic!())?, Step::Idle);
    tx.session.routes.lost(f.pair.ready.pid());
    assert!(!tx.submit(101, 5, &b));
    tx.stop();
    tx.stop();
    assert_eq!(tx.used(), 0);
    assert_eq!(tx.counts.input, tx.counts.accounted());
    assert_eq!(tx.counts.stopped, DATA as u64);
    assert_eq!(tx.counts.no_route, 1);
    Ok(())
}

#[test]
fn auxiliary_confirmation_timeout_never_stops_verified_main() -> Result<()> {
    let mut f = Fixture::new(Profile::TF)?;
    let ctx = f.ctx.next(Lane::L1)?;
    let v = Pair::at(Profile::TF, ctx, &f.members)?;
    let (i, r) = (&mut f.i.routes, &mut f.r.routes);
    let t = i.stage(&v, 100, 15_000)?;
    r.stage(&v, 100, 15_000)?;
    i.propose(101)?;
    control(r, v.ready.pid(), t, Kind::Commit, 102)?;
    for end in [i, r] {
        end.tick(2_000_101);
        assert_eq!(end.highest(), 2);
        assert_eq!(end.state(), State::Active);
        assert_eq!(end.outgoing(Class::Interactive), Some(f.pair.ready));
        assert_eq!(end.outgoing(Class::Video), Some(f.pair.ready));
        assert!(!end.accepts(v.ready.pid(), Class::Video, 2_000_102));
        let repeated = Pair::at(Profile::TF, ctx.next(Lane::L1)?, &f.members)?;
        assert!(end.stage(&repeated, 2_000_120, 15_000).is_err());
    }
    Ok(())
}
#[test]
fn staging_after_uncertain_main_commit_cannot_revive_unproven_routes() -> Result<()> {
    let mut f = Fixture::new(Profile::TF)?;
    let ctx = f.ctx.next(Lane::L0)?;
    let a = Pair::at(Profile::TF, ctx, &f.members)?;
    let b = Pair::at(Profile::TF, ctx.next(Lane::L0)?, &f.members)?;
    let (i, r) = (&mut f.i.routes, &mut f.r.routes);
    let txn = i.stage(&a, 100, 15_000)?;
    r.stage(&a, 100, 15_000)?;
    i.propose(101)?;
    control(r, a.ready.pid(), txn, Kind::Commit, 102)?;
    for end in [i, r] {
        end.tick(2_000_101);
        assert_eq!(end.state(), State::Recovering);
        let t = end.stage(&b, 2_000_110, 15_000)?;
        assert_eq!(t.prev, [0; 16]);
        assert!(end.outgoing(Class::Interactive).is_none());
        assert!(!end.accepts(a.ready.pid(), Class::Interactive, 2_000_111));
        assert!(!end.accepts(f.pair.ready.pid(), Class::Interactive, 2_000_111));
    }
    Ok(())
}
#[test]
fn withdrawn_advertisement_does_not_leak_queued_priority_or_admin_access() -> Result<()> {
    let f = Fixture::new(Profile::TF)?;
    let mut tx = PeerEngine::new(f.i, 60_000_000);
    let stream = udp(48298, false, 200);
    assert!(tx.submit(4_000_001, 3, &stream));
    assert_eq!(
        tx.step(4_000_010, [true; 5], |_, _| panic!("expired mapping"))?,
        Step::Dropped
    );
    assert_eq!(tx.counts.stale, 1);
    tx.stop();
    assert_eq!(tx.used(), 0);
    let custom = ContextId::fresh();
    let m = Members::generate();
    let mut s = PeerSession::new(
        Role::I,
        custom,
        &m.directory(custom),
        [HOST, CLIENT],
        HOST,
        Some(50000),
    )?;
    s.projection.stop_instance();
    assert!(s.classify(true, &udp(50001, false, 108), 500).is_err());
    Ok(())
}
#[test]
fn projection_advertisement_direction_is_not_peer_selected() -> Result<()> {
    let mut f = Fixture::new(Profile::DFast)?;
    let body = announcement(f.ctx.sid, 2, true, 55000);
    let p = Packet::system(Kind::Sync, 5, &body);
    let pid = f.pair.ready.pid();
    assert!(f.i.sync(pid, p, 100).is_err());
    assert!(f.r.announce(pid, p, 100).is_err());
    f.i.announce(pid, p, 101)?;
    f.r.sync(pid, p, 101)?;
    assert_eq!(f.i.projection.ports(102), f.r.projection.ports(102));
    Ok(())
}

#[test]
fn overload_hysteresis_preserves_control_and_resumes_without_frame_hints() {
    let mut q = Scheduler::default();
    let job = |class| Job {
        value: (),
        class,
        flow: 1,
        cost: 1250,
        born: 0,
    };
    // 8 Mbit/s x 25 ms = 25,000 bytes. Fill exactly 20 records.
    for _ in 0..20 {
        q.push(job(Class::Video), 0, 8_000_000).unwrap();
    }
    assert_eq!(
        q.push(job(Class::Video), 0, 8_000_000),
        Err(DropReason::Full)
    );
    for _ in 0..13 {
        q.take([true; 5]).unwrap();
    }
    assert_eq!(q.video_bytes(), 8750);
    assert_eq!(
        q.push(job(Class::Video), 100, 8_000_000),
        Err(DropReason::Full)
    );
    q.push(job(Class::Interactive), 100, 8_000_000).unwrap();
    assert_eq!(q.take([true; 5]).unwrap().class, Class::Interactive);
    q.take([true; 5]).unwrap();
    q.push(job(Class::Video), 101, 8_000_000).unwrap();
    q.expire(25_001, |_| {});
    assert!(q.is_empty());
    let mut p = Pacer::new(0, 60_000_000, BURST_US);
    assert!(p.pay(0, 1284, Class::Video));
    assert!(!p.pay(0, 1284, Class::Video));
    assert!(p.pay(0, 180, Class::Interactive));
    assert_eq!(p.batch_limit(1284), 1);
    p.retune(500, 1_000_000_000);
    assert_eq!(p.batch_limit(1284), 4);
}

#[test]
fn auto_replans_once_then_commits_and_delivers_over_the_new_identity() -> Result<()> {
    use conwutun::channel::PathEvidence;
    let strict = PathEvidence {
        pmtu: 1500,
        ipv6: true,
        required_inner: 1280,
        requires_byte_stream: true,
    };
    for (profiles, from, to, why, evidence) in [
        (
            15,
            Profile::DFast,
            Profile::TF,
            Failure::Mtu,
            PathEvidence {
                pmtu: 1280,
                requires_byte_stream: false,
                ..strict
            },
        ),
        (
            10,
            Profile::DStealth,
            Profile::TS,
            Failure::Incompatible,
            strict,
        ),
    ] {
        let m = Members::generate();
        let c = ContextId::fresh();
        let dir = m.directory(c);
        let peer = |role| PeerSession::new(role, c, &dir, [HOST, CLIENT], HOST, Some(48289));
        let (mut i, mut r) = (peer(Role::I)?, peer(Role::R)?);
        let policies = [
            Policy {
                profiles,
                ..Policy::DESKTOP
            },
            Policy::DESKTOP,
        ];
        let mut n = Negotiation::new(dir, c, policies, 5000);
        let mut attempts = vec![];
        let mut pair = Pair::negotiate_lab(&mut n, &m, 100, |a| {
            attempts.push((a.profile(), a.h(), a.credentials()));
            (100 + 100 * attempts.len() as u64, Ok(evidence))
        })?;
        assert_eq!(attempts.len(), 2);
        assert_eq!((attempts[0].0, attempts[1].0), (from, to));
        assert_ne!(attempts[0].1, attempts[1].1);
        assert!(attempts[1].2.iter().all(|key| !attempts[0].2.contains(key)));
        assert_eq!(n.active(300)?.plan().previous, Some(attempts[0].1));
        assert_eq!(pair.ready.digest(), attempts[1].1);
        assert_eq!(pair.ready.version(), 2);
        assert_eq!(pair.ready.ready_at(), 300);
        assert_eq!(n.events.len(), 1);
        assert_eq!(
            (n.events[0].from, n.events[0].to, n.events[0].reason),
            (from, to, why)
        );
        println!("{}", serde_json::to_string(&n.events[0])?);
        assert!(i.routes.stage(&pair, 299, 1_000).is_err());
        assert!(i.routes.outgoing(Class::Interactive).is_none());
        commit(&mut i.routes, &mut r.routes, &mut pair, 301)?;
        assert_eq!(i.routes.path(Lane::L0), r.routes.path(Lane::L0));
        let mut engine = PeerEngine::new(i, 60_000_000);
        assert!(engine.submit(305, 1, &udp(47999, false, 1280)));
        let pid = pair.ready.pid();
        assert_eq!(
            engine.step(306, [true; 5], |id, p| {
                assert_eq!(id, pid);
                transfer(&mut pair.ends, id, p, &mut r, 306)
            })?,
            Step::Sent
        );
        engine.stop();
        assert_eq!((engine.counts.delivered, engine.used()), (1, 0));
    }
    Ok(())
}
