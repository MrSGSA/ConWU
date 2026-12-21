//! Advance the coordinator's monotonic clock without sleeping or opening sockets.
use super::*;
use crate::nat::{self, Mode, fixture_observers, fixture_source, tests::flight};
use conwutun_platform::admission::batch::compile;

#[test]
fn long_round_needs_both_exhaustions_a_full_cooldown_and_the_same_parent() -> Result<()> {
    let kit = Kit::issue_nat(
        "https://ct1.invalid:24443/lab",
        fixture_observers(false),
        24501,
        [0, 1].map(|i| fixture_source(i, false)),
        39400,
        true,
    )?;
    let dir = &kit.service.public.directory;
    let (a, mut fresh) = flight(&kit, 0, [49152, 49163, 49154, 50002, 49555, 49520])?;
    let (b, right) = flight(&kit, 1, [53248, 53259, 53319, 53901, 53312, 53488])?;
    let samples = [&fresh, &right].map(|e| e.receipts.each_ref().map(|r| r.observed));
    let policy = nat::Round {
        mode: Mode::Background,
        ..Default::default()
    };
    let batch = compile(samples, &policy, dir.base_port, [7; 32])
        .unwrap()
        .batch;
    let mut members = [a, b];
    let mut book = Book {
        leases: members.each_ref().map(|m| Lease {
            boot: m.boot.clone(),
            generation: 1,
            version: 1,
            began: 1,
        }),
        ..Book::default()
    };
    let spec = Intent::open("slow");
    let mut first = Round::new(spec.clone(), 0);
    first.leases = book.leases.clone().map(Some);
    first.plan =
        json!({"carrier":"raw-ct1","nat":{"batch":batch},"startUs":"1000000","endUs":"13000000"});
    first.phase = Proposed;
    first.until = 1_000_000;
    let h = digest(&first.plan)?;
    let attempt = first.id.clone();
    book.rounds.insert(attempt.clone(), first);
    let now_ms = unix_ms()?;
    // Signed result envelopes are checked by Instance before entering Book.
    // Exercise the state machine directly, including both approvals over H.
    let send = |state: &mut Book, e: &Envelope, us: u64| {
        state.dispatch(e, dir, &mut HashMap::new(), us, now_ms)
    };
    for (i, m) in members.iter_mut().enumerate() {
        m.attempt.clone_from(&attempt);
        m.op = "ready".into();
        m.body = json!({"instance":fresh.receipts[0].instance,"planVersion":1,"planHash":b64(h),
            "decision":"accept","reason":"ok","readyUntilUs":"13000000",
            "approval":sign(&kit.members[i].key()?,READY,&h)});
        assert_eq!(send(&mut book, m, 500000)?.status, 200);
        m.op = "result".into();
        m.body = json!({"instance":fresh.receipts[0].instance,"planVersion":1,"planHash":b64(h),
            "phase":"failed","pid":null,"elapsedMs":batch.end_ms(),"reason":"batch_exhausted","counters":{}});
    }
    let done = 1_000_000 + u64::from(batch.end_ms()) * 1000;
    assert_eq!(book.blocked_until, 143_000_000);
    assert!(send(&mut book, &members[0], done - 6000).is_err());
    assert_eq!(send(&mut book, &members[0], done)?.status, 200);
    assert_eq!(send(&mut book, &members[0], done)?.status, 409);
    assert!(book.continuation.is_none());
    assert_eq!(
        send(&mut book, &members[1], done)?.value["state"],
        "CANCELLED"
    );
    let resume = done + 130_000_000;
    assert_eq!(book.blocked_until, resume);
    let expected = batch.next(&b64(h)).unwrap();
    assert_eq!(book.continuation.as_ref().unwrap().0, expected);

    let mut child = Round::new(spec.clone(), resume - 1000);
    child.leases = book.leases.clone().map(Some);
    let mut m = members[0].clone();
    m.attempt.clone_from(&child.id);
    book.rounds.insert(child.id.clone(), child);
    fresh.round = expected;
    fresh.nat_exit_hops = Some(2);
    let valid = fresh.expiry()?.to_string();
    m.op = "offer".into();
    m.body = json!(Offer {
        instance: fresh.receipts[0].instance.clone(),
        mapping: fresh.mapping.coarse().into(),
        nat: Some(fresh),
        plan_version: 1,
        member_slot: 0,
        boot: m.boot.clone(),
        generation: m.generation.clone(),
        spec,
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
            address: fixture_source(0, false).to_string(),
            port: dir.base_port,
            kind: "direct".into(),
            valid_until_ms: valid
        }],
        filtering: "unknown".into(),
        capabilities: Caps {
            sim_open: true,
            second_lane: true,
            udp: false
        },
        clock_error_us: "500".into(),
        rtt_us: "1000".into(),
        proof: None,
        pressure: "normal".into(),
    });
    assert_eq!(
        send(&mut book, &m, resume - 1)?.value["reason"],
        "gateway_cooldown"
    );
    // A forged short refit must not bypass a live block cooldown.
    let mut forged = m.clone();
    forged.body["nat"]["round"] = json!(nat::Round::recheck(b64(h)));
    assert_eq!(
        send(&mut book, &forged, resume - 1)?.value["reason"],
        "expired_refit"
    );
    book.refit_until = resume + 1000;
    assert_eq!(
        send(&mut book, &forged, resume - 1)?.value["reason"],
        "missing_exhausted_parent"
    );
    let mut altered = m.clone();
    altered.body["nat"]["round"]["previousH"] = b64([5; 32]).into();
    assert_eq!(
        send(&mut book, &altered, resume)?.value["reason"],
        "missing_exhausted_parent"
    );
    book.leases[1].version += 1;
    assert_eq!(
        send(&mut book, &m, resume)?.value["reason"],
        "missing_exhausted_parent"
    );
    book.leases[1].version -= 1;
    assert_eq!(send(&mut book, &m, resume)?.status, 200);
    Ok(())
}
