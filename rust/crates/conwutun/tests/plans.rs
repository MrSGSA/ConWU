use anyhow::Result;
use conwutun::{budget::*, channel::Credentials, plan::*, wire::Profile};
use std::collections::BTreeSet;

#[test]
fn intersection_and_no_security_downgrade() -> Result<()> {
    let d = Policy::DESKTOP;
    let m = Policy::MOBILE;
    assert_eq!(select([d, m], false, Lane::L0)?, Profile::TF);
    assert_eq!(select([m, d], false, Lane::L0)?, Profile::TF);
    assert_eq!(select([d, d], false, Lane::L0)?, Profile::DFast);
    assert_eq!(
        select(
            [
                Policy {
                    require_tls: true,
                    ..d
                },
                d
            ],
            false,
            Lane::L0
        )?,
        Profile::TS
    );
    assert!(select([Policy::only(Profile::DFast), m], false, Lane::L0).is_err());
    assert!(
        select(
            [
                Policy::only(Profile::TF),
                Policy {
                    require_tls: true,
                    ..d
                }
            ],
            false,
            Lane::L0
        )
        .is_err()
    );
    assert!(select([Policy { profiles: 16, ..d }, d], false, Lane::L0).is_err());
    assert!(select([Policy::only(Profile::DFast), d], true, Lane::L0).is_err());
    Ok(())
}
fn armed(p: Policy) -> Result<(Negotiation, Members, Credentials, Signed)> {
    let m = Members::generate();
    let c = ContextId::fresh();
    let mut n = Negotiation::new(m.directory(c), c, [p, Policy::DESKTOP], 1_000_000);
    let keys = Credentials::generate(n.selected()?)?;
    let s = m.sign(n.propose(keys.pins(), 100)?)?;
    n.accept(&s, 110)?;
    Ok((n, m, keys, s))
}
#[test]
fn signed_auto_fallback_keeps_audit_and_uses_fresh_kk() -> Result<()> {
    for reason in [
        Failure::Incompatible,
        Failure::Mtu,
        Failure::PathTimeout,
        Failure::Unavailable,
    ] {
        let (mut n, m, old, s) = armed(Policy {
            profiles: 14,
            ..Policy::DESKTOP
        })?;
        let h = n.active(150)?.h();
        assert_eq!(s.plan.selected, Profile::DStealth);
        n.fail(reason, 200)?;
        assert!(old.connect(&n, 210).is_err());
        let k = Credentials::generate(n.selected()?)?;
        n.accept(&m.sign(n.propose(k.pins(), 220)?)?, 230)?;
        assert_eq!(n.active(230)?.plan().previous, Some(h));
        assert_ne!(k.pins(), old.pins());
        assert!(old.connect(&n, 230).is_err());
        let a = k.connect(&n, 230)?;
        let b = k.connect(&n, 230)?;
        assert_ne!(a.ready.pid(), b.ready.pid());
        assert_eq!(a.ready.profile(), Profile::TF);
        assert_eq!(n.events.len(), 1);
        assert_eq!(n.events[0].plan_version, 2);
        assert_eq!(n.events[0].elapsed_us, 130);
        println!("{}", serde_json::to_string(&n.events[0])?);
        assert!(n.fail(reason, 300).is_err());
    }
    Ok(())
}
#[test]
fn never_fallback_on_auth_revocation_or_fixed_policy() -> Result<()> {
    for reason in [Failure::Authentication, Failure::Revoked, Failure::Policy] {
        let (mut n, _, _, _) = armed(Policy::DESKTOP)?;
        assert!(n.fail(reason, 120).is_err());
        assert!(n.propose([[3; 32], [4; 32]], 130).is_err());
        assert!(n.events.is_empty());
    }
    let (mut n, _, _, _) = armed(Policy::only(Profile::DFast))?;
    assert!(n.fail(Failure::Incompatible, 120).is_err());
    Ok(())
}
#[test]
fn reject_even_cosigned_plan_outside_local_policy() -> Result<()> {
    for i in 0..13 {
        let (mut n, m, old, stale) = armed(Policy::DESKTOP)?;
        n.fail(Failure::PathTimeout, 200)?;
        let mut p = n.propose([[1; 32], [2; 32]], 210)?;
        match i {
            0 => p.offers[0].version = 3,
            1 => p.previous = None,
            2 => p.reason = Some(Failure::Authentication),
            3 => p.offers[1].credential = old.pins()[1],
            4 => p.offers[1].context.generation[1] += 1,
            5 => p.selected = Profile::TS,
            6 => p.offers[1].policy.profiles = 1,
            7 => p.slots.first = 1,
            8 => n.directory.closed = true,
            9 => p.end_us = 230,
            10 => p.offers[0].expires_us = 220,
            _ => {}
        }
        let mut signed = m.sign(p)?;
        if i == 11 {
            signed.approvals[0] = stale.approvals[0];
        }
        if i == 12 {
            signed.signatures[1] = stale.signatures[1];
        }
        assert!(n.accept(&signed, 230).is_err(), "case {i}");
        assert!(n.active(230).is_err());
        assert!(n.events.is_empty());
    }
    Ok(())
}
#[test]
fn reject_closed_directory_changed_generation_and_credentials() -> Result<()> {
    let (mut n, _, k, _) = armed(Policy::DESKTOP)?;
    assert!(
        Credentials::generate(Profile::DFast)?
            .connect(&n, 150)
            .is_err()
    );
    n.context.generation[0] += 1;
    assert!(k.connect(&n, 200).is_err());
    let (mut n, _, k, _) = armed(Policy::DESKTOP)?;
    n.directory.closed = true;
    assert!(k.connect(&n, 200).is_err());
    Ok(())
}
#[test]
fn quotas_not_light_cap_and_pressure_expires() -> Result<()> {
    let mut s = Scope {
        topology: Topology::Asymmetric,
        pressure: Pressure::Normal,
        observation: [1; 32],
    };
    let mut feedback = Feedback::default();
    feedback.observe(
        0,
        Signals {
            unanswered: 100,
            local_timeout: 100,
            resets: 7,
            commands: 20,
            ..Default::default()
        },
    );
    assert_eq!(feedback.at(1), Pressure::Normal);
    for (p, level, a, b, ms, max) in [
        (Profile::TF, Pressure::Normal, 128, 192, 12, Some(96)),
        (Profile::TS, Pressure::Busy, 96, 192, 18, Some(72)),
        (Profile::DFast, Pressure::Normal, 256, 384, 3, None),
        (Profile::DStealth, Pressure::Busy, 128, 512, 3, None),
        (Profile::DFast, Pressure::Gentle, 96, 384, 8, None),
    ] {
        s.pressure = level;
        let q = s.slots(p)?;
        assert_eq!(
            (q.first, q.second, q.interval_ms, q.pending),
            (a, b, ms, max)
        );
        for quota in [q.first, q.second] {
            let mut ledger = Ledger::default();
            let ids = (0..u32::from(quota) * 2 + 10).collect::<Vec<u32>>();
            let t = ledger.subround(quota, &ids, &ids, &BTreeSet::from([0, 2, 4]));
            assert_eq!(t.accepted.len(), quota as usize);
            assert_eq!(t.conflicts, 3);
            let u = ledger.subround(quota, &ids, &ids, &BTreeSet::from([3, 5, 7]));
            assert!(u.reused > 0 && u.duplicate > 0 && u.exhausted == 0);
            let used = t.accepted.iter().map(|x| x.1).collect::<BTreeSet<_>>();
            assert!(u.accepted.iter().all(|i| !used.contains(&i.1)));
            assert_eq!(
                ledger.subround(quota, &[], &[], &BTreeSet::new()).exhausted,
                quota as usize
            );
        }
    }
    for signal in [
        Signals {
            addr_in_use: 4,
            ..Default::default()
        },
        Signals {
            no_buffers: 1,
            ..Default::default()
        },
        Signals {
            resets: 8,
            commands: 32,
            ..Default::default()
        },
    ] {
        feedback.observe(100, signal);
        assert_eq!(feedback.at(60_000_099), Pressure::Busy);
        assert_eq!(feedback.at(60_000_100), Pressure::Normal);
    }
    s.topology = Topology::Unknown;
    assert!(s.slots(Profile::TF).is_err());
    Ok(())
}

#[test]
fn old_ready_invalidated_and_committing_plan_cannot_fallback() -> Result<()> {
    use conwutun::route::{Role, Routes};
    let (mut n, m, k, _) = armed(Policy::DESKTOP)?;
    let mut i = Routes::new(Role::I, n.context, &n.directory)?;
    let d = k.connect(&n, 120)?;
    i.stage(&d, 125, 10_000)?;
    n.fail(Failure::Mtu, 130)?;
    assert!(i.propose(140).is_err());
    assert!(i.stage(&d, 145, 10_000).is_err());
    let k = Credentials::generate(Profile::TF)?;
    n.accept(&m.sign(n.propose(k.pins(), 150)?)?, 160)?;
    let t = k.connect(&n, 170)?;
    assert_eq!(i.stage(&t, 180, 10_000)?.pid, t.ready.pid());
    i.propose(190)?;
    let (mut n, _, k, _) = armed(Policy::DESKTOP)?;
    let d = k.connect(&n, 120)?;
    let mut i = Routes::new(Role::I, n.context, &n.directory)?;
    i.stage(&d, 130, 1_000)?;
    i.propose(140)?;
    assert!(n.fail(Failure::PathTimeout, 150).is_err());
    assert!(n.propose([[1; 32], [2; 32]], 160).is_err());
    Ok(())
}

#[test]
fn changing_local_slot_never_reuses_an_old_target_id() {
    let mut ledger = Ledger::default();
    let a = ledger.subround(2, &[1, 2], &[11, 11, 12], &BTreeSet::new());
    assert_eq!(a.accepted, [(1, 11), (2, 12)]);
    let b = ledger.subround(2, &[3, 4], &[11, 12, 13], &BTreeSet::from([1, 2]));
    assert_eq!(b.accepted, [(3, 13)]);
    assert_eq!((b.exhausted, b.conflicts, b.duplicate), (1, 2, 2));
}

#[test]
fn admission_uses_the_intersection_and_never_retries_a_terminal_failure() -> Result<()> {
    use conwutun::channel::{Pair, PathEvidence};
    let path = PathEvidence {
        pmtu: 1500,
        ipv6: false,
        required_inner: 1280,
        requires_byte_stream: false,
    };
    let m = Members::generate();
    let c = ContextId::fresh();
    for (policy, expected) in [
        (Policy::MOBILE, Profile::TF),
        (Policy::DESKTOP, Profile::DFast),
        (
            Policy {
                require_tls: true,
                ..Policy::MOBILE
            },
            Profile::TS,
        ),
    ] {
        let mut n = Negotiation::new(m.directory(c), c, [Policy::DESKTOP, policy], 1000);
        let mut observed = vec![];
        let p = Pair::negotiate_lab(&mut n, &m, 100, |v| {
            observed.push(v.profile());
            (200, Ok(path))
        })?;
        assert_eq!(observed, [expected]);
        assert_eq!((p.ready.profile(), p.ready.version()), (expected, 1));
        assert!(n.events.is_empty());
    }
    for (at, reason) in [
        (100, Failure::Authentication),
        (110, Failure::Revoked),
        (99, Failure::Unavailable),
        (1000, Failure::PathTimeout),
    ] {
        let mut n = Negotiation::new(m.directory(c), c, [Policy::DESKTOP; 2], 1000);
        let mut calls = 0;
        assert!(
            Pair::negotiate_lab(&mut n, &m, 100, |_| {
                calls += 1;
                (at, Err(reason))
            })
            .is_err()
        );
        assert!(n.events.is_empty() && n.active(150).is_err());
        assert_eq!(calls, 1);
    }
    let mut n = Negotiation::new(m.directory(c), c, [Policy::DESKTOP; 2], 1000);
    let mut calls = 0;
    assert!(
        Pair::negotiate_lab(&mut n, &m, 100, |_| {
            calls += 1;
            (100 + calls, Err(Failure::PathTimeout))
        })
        .is_err()
    );
    assert_eq!((calls, n.events.len()), (2, 1));
    assert!(n.active(150).is_err());
    Ok(())
}
