//! No sockets or observations outside these fixed documentation prefixes.
use conwutun_platform::admission::{
    batch::*,
    profile::{Mapping, WIDTHS, classify},
};
use std::{collections::HashSet, net::SocketAddr};

fn samples(i: usize, p: [u16; 6]) -> [SocketAddr; 6] {
    p.map(|k| SocketAddr::from(([[192, 0, 2, 1], [198, 51, 100, 1]][i], k)))
}
fn block(i: usize, w: u16) -> [SocketAddr; 6] {
    let base = 49152 + 4096 * i as u16;
    samples(i, [w - 3, 11, w / 2, 0, w - 1, 22].map(|v| v + base))
}
fn stable(i: usize, delta: bool) -> [SocketAddr; 6] {
    samples(
        i,
        if delta {
            [31000, 31003, 31006, 31009, 31012, 31015]
        } else {
            [30400; 6]
        },
    )
}
fn pool(i: usize, n: usize) -> [SocketAddr; 6] {
    std::array::from_fn(|j| {
        let mut ip = [[192, 0, 2, 1], [198, 51, 100, 1]][i];
        ip[3] += 4 * (j % n) as u8;
        SocketAddr::from((ip, 30400))
    })
}

#[test]
fn unilateral_program_is_symmetric_bounded_and_deduplicated() {
    for (w, n) in WIDTHS.into_iter().zip([16, 24, 32, 48, 64, 96, 128]) {
        for anchor in 0..2 {
            for delta in [false, true] {
                let samples = [0, 1].map(|i| {
                    if i == anchor {
                        stable(i, delta)
                    } else {
                        block(i, w)
                    }
                });
                let plan = compile(samples, &Round::default(), 30400, [42; 32]).unwrap();
                let b = &plan.batch;
                assert_eq!(b.first.counts, [n; 2]);
                assert_eq!(b.anchor as usize, anchor);
                assert_eq!(b.step_ms, 17);
                assert_eq!(b.fallback.is_some(), w < 4096);
                assert!(b.end_ms() + 1000 <= 12000);
                assert_eq!(
                    plan.lanes,
                    compile(samples, &Round::default(), 30400, [42; 32])
                        .unwrap()
                        .lanes
                );
                for lane in &plan.lanes {
                    assert!(lane.len() <= 256);
                    assert_eq!(
                        lane.len(),
                        lane.iter()
                            .map(|c| (c.source_port, c.peer))
                            .collect::<HashSet<_>>()
                            .len()
                    );
                }
                for c in &plan.lanes[anchor] {
                    let width = w << c.phase;
                    let port = c.peer.port();
                    let base = samples[1 - anchor][0].port() / width * width;
                    assert!((base..base + width).contains(&port));
                    assert_eq!(c.peer.ip(), samples[1 - anchor][0].ip());
                    assert_eq!(c.source_port, 30400);
                }
                for (k, c) in plan.lanes[1 - anchor].iter().enumerate() {
                    let k = k as u16;
                    if delta {
                        assert_eq!((c.source_port, c.peer.port()), (30400, 31018 + 3 * k))
                    } else {
                        assert_eq!((c.source_port, c.peer.port()), (30400 + k, 30400))
                    }
                }
            }
        }
    }
}

#[test]
fn two_sided_modes_and_cooldown_are_explicit() {
    for a in WIDTHS {
        for b in WIDTHS {
            let v = [block(0, a), block(1, b)];
            let plan = compile(v, &Round::default(), 30400, [19; 32]);
            if a.max(b) <= 512 {
                let p = plan.unwrap();
                assert!(p.batch.next("unused").is_none());
                assert!(p.batch.counts().iter().all(|x| *x <= 256));
                assert_eq!(p.batch.fallback.is_some(), a.min(b) < 512);
            } else {
                assert_eq!(
                    plan.unwrap_err(),
                    if a.max(b) > 1024 {
                        "pair_budget_exceeded"
                    } else {
                        "background_required"
                    }
                );
            }
            let long = Round {
                mode: Mode::Background,
                ..Default::default()
            };
            let plan = compile(v, &long, 30400, [19; 32]);
            assert_eq!(plan.is_ok(), a.max(b) <= 1024);
        }
    }
    let mut r = Round {
        mode: Mode::Background,
        ..Default::default()
    };
    for i in 0..6 {
        let p = compile([block(0, 1024), block(1, 1024)], &r, 30400, [i; 32]).unwrap();
        assert_eq!(p.batch.round.index, i);
        assert_eq!(p.batch.cooldown_ms, 130000);
        assert_eq!(p.batch.counts(), [240, 240]);
        assert_eq!(p.batch.total_per_gateway, 1440);
        let next = p.batch.next("AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE");
        assert_eq!(next.is_some(), i < 5);
        if let Some(n) = next {
            r = n;
        }
    }
    assert_eq!(Mode::FixtureShort.cooldown_ms(), 11000);
    r.index = 6;
    assert!(!r.valid());
    r.index = 1;
    r.previous_h = None;
    assert!(!r.valid());
}

#[test]
fn parent_is_aligned_once_and_new_flights_cannot_escape() {
    let r = Round {
        mode: Mode::Background,
        ..Default::default()
    };
    let mut a = block(0, 256);
    for ep in &mut a {
        ep.set_port(ep.port() + 256);
    }
    let p = compile([a, block(1, 512)], &r, 30400, [1; 32]).unwrap();
    let next = p
        .batch
        .next("AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE")
        .unwrap();
    let p = compile([block(0, 512), block(1, 1024)], &next, 30400, [2; 32]).unwrap();
    assert_eq!(
        p.batch.first.blocks[0],
        Some(Block {
            base: 49152,
            width: 512
        })
    );
    let next = p
        .batch
        .next("AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI")
        .unwrap();
    assert_eq!(
        compile([block(0, 1024), block(1, 1024)], &next, 30400, [3; 32]).unwrap_err(),
        "allocation_changed"
    );
    let top = Block {
        base: 61440,
        width: 4096,
    };
    assert!(top.valid() && top.contains(65535) && top == top.wider(4096));
}

#[test]
fn observed_pool_only_and_reuse_boundaries() {
    for i in [0, 1] {
        for n in 2..=6 {
            let set = pool(i, n);
            match classify(set) {
                Mapping::SmallPoolMultiIp {
                    observed_ips,
                    per_ip_mapping,
                } => {
                    assert!(n <= 4);
                    assert_eq!(n, observed_ips.len());
                    assert_eq!(n, per_ip_mapping.len());
                }
                Mapping::LargePoolMultiIp { observed_ips } => {
                    assert!(n > 4 && observed_ips.len() == n)
                }
                m => panic!("unexpected {m:?}"),
            }
            for delta in [false, true] {
                let mut both = [stable(0, delta), stable(1, delta)];
                both[i] = set;
                let program = compile(both, &Round::default(), 30400, [0; 32]);
                assert_eq!(program.is_ok(), n <= 4);
                if let Ok(p) = program {
                    assert_eq!(p.lanes[1 - i].len(), n);
                    assert_eq!(p.lanes[i].len(), if delta { n } else { 1 });
                    assert!(p.lanes[1 - i].iter().all(|c| set.contains(&c.peer)));
                }
            }
        }
    }
    let mut changed = pool(1, 3);
    changed[3].set_port(30500);
    assert!(
        compile(
            [stable(0, false), changed],
            &Round::default(),
            30400,
            [0; 32]
        )
        .is_err()
    );
    let mut foreign = pool(1, 3);
    for e in [1, 4] {
        foreign[e].set_ip([198, 51, 100, 99].into());
    }
    assert!(
        compile(
            [stable(0, true), foreign],
            &Round::default(),
            30400,
            [0; 32]
        )
        .is_err()
    );
}

#[test]
fn unsafe_ports_and_unstable_evidence_fail_closed() {
    for bad in [
        [65525, 65527, 65529, 65531, 65533, 65535],
        [48289; 6],
        [1; 6],
        [9000, 10001, 30000, 50000, 19001, 19113],
        [30000, 30001, 30000, 30000, 30000, 30000],
    ] {
        assert!(
            compile(
                [samples(0, bad), block(1, 512)],
                &Round::default(),
                30400,
                [8; 32]
            )
            .is_err()
        );
    }
    assert!(
        compile(
            [stable(0, false), block(1, 4096)],
            &Round::default(),
            65500,
            [8; 32]
        )
        .is_err()
    );
    assert!(
        compile(
            [stable(0, false), block(1, 4096)],
            &Round::default(),
            47980,
            [8; 32]
        )
        .is_err()
    );
}
