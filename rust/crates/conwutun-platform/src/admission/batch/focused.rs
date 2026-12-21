//! Spending many *source* tuples on one admissible destination exploits the
//! uniqueness of an active NAT reply tuple. It never depends on the allocator
//! revealing its state or on sending a list of guesses to unobserved hosts.
use super::*;
use crate::admission::{
    motion::{self, Times, Window},
    unicast,
};

/// Allocation context obtained from the owner-signed directory. A lost UDP
/// flight does not free its reservation.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ObserverSet {
    Shared,
    TcpV4Only,
}

pub fn compile_timed(
    samples: [[SocketAddr; COUNT]; 2],
    seen: [Times; 2],
    start_us: u64,
    round: &Round,
    port: u16,
    seed: [u8; 32],
    observers: ObserverSet,
) -> Checked<Schedule> {
    if !round.valid() || round.mode == Mode::FixtureShort || !media_port(port) {
        return Err("invalid_round");
    }
    let ip = samples.map(|s| s[0].ip());
    let fits = [0, 1].map(|i| motion::fit(samples[i], seen[i]));
    let maps = fits.each_ref().map(|(m, _)| m);
    let mut blocks = maps.map(block);
    let pre = round.mode == Mode::PrePunch;
    let long = round.mode != Mode::Interactive;
    let bound = if pre { 2048 } else { 1024 };
    let mut windows: [Option<Window>; 2] = [None, None];
    for i in 0..2 {
        if let Some(m) = fits[i].1.filter(|m| m.rate_milli > 0) {
            let elapsed = start_us
                .checked_sub(seen[i][COUNT - 1])
                .ok_or("invalid_time")?;
            windows[i] = Some(
                m.window(samples[i][COUNT - 1].port(), elapsed)
                    .ok_or("stale_prediction")?,
            );
        }
    }
    // A fresh short flight can repair an abruptly changed consumption
    // rate. It may never authorize another block search or a pool.
    if round.is_recheck()
        && !(windows.iter().any(Option::is_some)
            && maps.iter().all(|m| {
                matches!(
                    m,
                    Mapping::Eim { .. } | Mapping::DeltaEdm { .. } | Mapping::PbaSequential { .. }
                )
            }))
    {
        return Err("changed_allocation_class");
    }
    let (anchor, strategy) = match blocks {
        [Some(a), Some(b)] => {
            let width = a.width.max(b.width);
            if width > bound {
                return Err("pair_budget_exceeded");
            }
            if !long && width > 512 {
                return Err("background_required");
            }
            if let Some(initial) = round.initial {
                for i in 0..2 {
                    let allowed = initial[i].wider(bound);
                    if samples[i].iter().any(|s| !allowed.contains(s.port())) {
                        return Err("allocation_changed");
                    }
                    // Keep a verified original block when new samples fit it.
                    // Widen only on evidence, never just because a round elapsed.
                    blocks[i] = Some(
                        if samples[i].iter().all(|s| initial[i].contains(s.port())) {
                            initial[i]
                        } else {
                            allowed
                        },
                    );
                }
            }
            (
                usize::from(blocks[0].unwrap().width > blocks[1].unwrap().width),
                Strategy::FixedPair,
            )
        }
        _ if long => return Err("background_pair_required"),
        _ if blocks.iter().any(Option::is_some) => {
            let i = usize::from(blocks[0].is_some());
            if !matches!(
                maps[i],
                Mapping::DeltaEdm { .. } | Mapping::PbaSequential { .. }
            ) {
                return compile_observed(samples, round, port, seed);
            }
            (i, Strategy::FixedPair)
        }
        _ if windows.iter().any(Option::is_some)
            && maps.iter().any(|m| matches!(m, Mapping::Eim { .. })) =>
        {
            (usize::from(windows[1].is_some()), Strategy::MovingWindow)
        }
        _ if windows.iter().any(Option::is_some)
            && maps
                .iter()
                .all(|m| matches!(m, Mapping::DeltaEdm { .. } | Mapping::PbaSequential { .. })) =>
        {
            let speeds = fits.each_ref().map(|(_, m)| m.map_or(0, |v| v.rate_milli));
            (usize::from(speeds[1] > speeds[0]), Strategy::FixedPair)
        }
        _ => return compile_observed(samples, round, port, seed),
    };
    if ip[0] == ip[1]
        || (0..2).any(|i| {
            !ip[i].is_ipv4() || !unicast(ip[i]) || samples[i].iter().any(|e| e.ip() != ip[i])
        })
    {
        return Err("outside_authority");
    }
    // A compact, stationary, single-protocol flight has no delayed
    // secondary path. Preserve the shared schedule in its entirety if
    // any additional *local* port is unusable. No destination is added.
    let capacity = if pre {
        112
    } else if observers == ObserverSet::TcpV4Only
        && *round == Round::default()
        && strategy == Strategy::FixedPair
        && windows.iter().all(Option::is_none)
        && blocks.iter().flatten().all(|b| b.width <= 256)
        && (LONG_COUNT..COMPACT_COUNT).all(|i| port.checked_add(i).is_some_and(media_port))
    {
        COMPACT_COUNT
    } else {
        LONG_COUNT
    };
    let mut target = [port; 2];
    let mut counts = [1; 2];
    for i in 0..2 {
        if let Some(b) = blocks[i] {
            let mut used = samples[i].map(|e| e.port()).into_iter().collect();
            target[i] = draw(b, 1, &seed, i, 0, &mut used)?[0];
            counts[i] = b.width.saturating_sub(7).min(capacity);
        } else if let Some(w) = windows[i] {
            target[i] = w.center;
            if strategy == Strategy::MovingWindow {
                counts[1 - i] = 1 + 2 * w.radius;
            } else {
                // Spend uncertainty on local sockets instead of cycling
                // destinations. The faster side goes first. The second
                // side's estimate is shifted to its actual signed start.
                counts[i] = 1 + 2 * w.radius;
            }
        } else {
            target[i] = match *maps[i] {
                Mapping::PbaSequential {
                    block_base,
                    block_width,
                    cyclic_step,
                    observed_ports,
                    ..
                } => block_base + (observed_ports[5] - block_base + cyclic_step) % block_width,
                _ => predict(maps[i], 0)?,
            };
        }
    }
    if !target.iter().all(|&p| media_port(p)) {
        return Err("reserved_endpoint");
    }
    let step_ms = if pre { 41 } else { STEP_MS };
    if strategy == Strategy::FixedPair {
        let reply = Stage::paced(blocks, counts, 0, anchor, step_ms).reply_ms;
        for i in 0..2 {
            let Some(m) = fits[i].1.filter(|v| v.rate_milli > 0) else {
                continue;
            };
            let delay = if i == anchor {
                0
            } else {
                u64::from(reply) * 1000
            };
            let age = start_us
                .checked_add(delay)
                .and_then(|t| t.checked_sub(seen[i][COUNT - 1]))
                .ok_or("invalid_time")?;
            let w = m
                .window(samples[i][COUNT - 1].port(), age)
                .ok_or("stale_prediction")?;
            counts[i] = 1 + 2 * w.radius;
            // Rank 2r−1 is the far positive end of the same authorized
            // interval. No remote address or range is added here.
            target[i] = w
                .port((2 * w.radius).saturating_sub(1))
                .ok_or("reserved_endpoint")?;
        }
    }
    let first = Stage::paced(blocks, counts, 0, anchor, step_ms);
    if first.end_ms > 10_800 || counts.iter().any(|&n| n == 0 || n > MAX_PENDING) {
        return Err("pair_budget_exceeded");
    }
    let short = blocks == [None; 2];
    if short && counts.iter().any(|&n| n > 13) {
        return Err("pair_budget_exceeded");
    }
    let mut lanes = [vec![], vec![]];
    for i in 0..2 {
        let j = 1 - i;
        let (start_ms, stop_ms) = if i == anchor {
            (0, first.reply_ms)
        } else {
            (first.reply_ms, first.end_ms - SETTLE_MS)
        };
        for k in 0..counts[i] {
            let source_port =
                if strategy == Strategy::FixedPair || (round.is_recheck() && i == anchor) {
                    // Old dependent tuples may still be live. Each short flight
                    // owns at most 13 disjoint local ports. EIM keeps its binding.
                    let offset = if round.is_recheck() { 13 } else { 0 };
                    port.checked_add(offset + k)
                        .filter(|p| media_port(*p))
                        .ok_or("reserved_endpoint")?
                } else {
                    port
                };
            let dest = if strategy == Strategy::MovingWindow
                && let Some(w) = windows[j]
            {
                w.port(k).ok_or("reserved_endpoint")?
            } else {
                target[j]
            };
            let peer = SocketAddr::new(ip[j], dest);
            if lanes[i]
                .iter()
                .any(|c: &Candidate| c.source_port == source_port && c.peer == peer)
            {
                return Err("duplicate_tuple");
            }
            lanes[i].push(Candidate {
                source_port,
                peer,
                start_ms,
                stop_ms,
                phase: 0,
            });
        }
    }
    let max_rounds = if long {
        LONG_ROUNDS
    } else if short {
        2
    } else {
        1
    };
    let continuation_blocks = if long && round.index + 1 < max_rounds {
        Some([0, 1].map(|i| {
            round
                .initial
                .map_or(blocks[i].unwrap(), |v| v[i])
                .wider(bound)
        }))
    } else {
        None
    };
    Ok(Schedule {
        lanes,
        batch: Batch {
            strategy,
            anchor: anchor as u8,
            round: round.clone(),
            step_ms,
            max_pending: MAX_PENDING,
            max_rounds,
            cooldown_ms: round.mode.cooldown_ms(),
            total_per_gateway: u16::from(max_rounds)
                * if long {
                    capacity
                } else if short {
                    13
                } else {
                    counts[0].max(counts[1])
                },
            continuation_blocks,
            first,
            fallback: None,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn row(i: u8, p: [u16; 6]) -> [SocketAddr; 6] {
        p.map(|p| SocketAddr::from(([192, 0, 2, i], p)))
    }
    fn block_row(i: u8, w: u16) -> [SocketAddr; 6] {
        row(i, [1, 12, 5, w - 1, 8, w / 2].map(|p| p + 49152))
    }
    const T: [Times; 2] = [[0, 17000, 34000, 134000, 151000, 168000]; 2];
    #[test]
    fn compact_interactive_does_not_add_any_destination() {
        let d = row(1, [22000, 22002, 22004, 22006, 22008, 22010]);
        let r = block_row(2, 256);
        for inputs in [[d, r], [r, d], [block_row(1, 256), r]] {
            let run = |observers| {
                compile_timed(
                    inputs,
                    T,
                    400000,
                    &Round::default(),
                    30400,
                    [2; 32],
                    observers,
                )
                .unwrap()
            };
            let shared = run(ObserverSet::Shared);
            let compact = run(ObserverSet::TcpV4Only);
            assert_eq!(compact.batch.total_per_gateway, 249);
            assert!(compact.batch.end_ms() + 1_000 <= WINDOW_US as u32 / 1_000);
            assert_eq!(compact.batch.max_rounds, 1);
            assert_eq!(compact.batch.step_ms, STEP_MS);
            for (i, lane) in compact.lanes.iter().enumerate() {
                let old = &shared.lanes[i];
                assert_eq!(lane.len(), if old.len() == 240 { 249 } else { 1 });
                for (j, c) in lane.iter().enumerate() {
                    assert_eq!(c.peer, old[0].peer);
                    assert_eq!(c.source_port, 30400 + j as u16);
                }
            }
        }
    }

    #[test]
    fn compact_falls_back_before_overflow_motion_or_shared_capacity() {
        let r = block_row(2, 256);
        let pair = [block_row(1, 256), r];
        let run = |samples, port, mode| {
            compile_timed(
                samples,
                T,
                418000,
                &Round {
                    mode,
                    ..Round::default()
                },
                port,
                [3; 32],
                ObserverSet::TcpV4Only,
            )
            .unwrap()
            .batch
            .counts()
        };
        // Additional ports would cross 47984 or 65535. All 240 original
        // ports remain permitted.
        for p in [47744, 65295] {
            assert_eq!(run(pair, p, Mode::Interactive), [240, 240]);
        }
        assert_eq!(run(pair, 30400, Mode::Background), [240, 240]);
        assert_eq!(run(pair, 30400, Mode::PrePunch), [112, 112]);
        assert_eq!(
            run([block_row(1, 512), r], 30400, Mode::Interactive),
            [240, 240]
        );
        let moving = row(1, [30000, 30001, 30002, 30005, 30006, 30007]);
        assert_eq!(run([moving, r], 30400, Mode::Interactive)[1], 240);
        assert_eq!(
            run(
                [block_row(1, 64), block_row(2, 128)],
                30400,
                Mode::Interactive
            ),
            [57, 121]
        );
    }

    #[test]
    fn source_budget_and_egress_are_recomputed() {
        let a = row(1, [22000, 22002, 22004, 22006, 22008, 22010]);
        for width in WIDTHS {
            let b = block_row(2, width);
            for v in [[a, b], [b, a]] {
                let q = compile_timed(
                    v,
                    T,
                    400000,
                    &Round::default(),
                    30400,
                    [2; 32],
                    ObserverSet::Shared,
                )
                .unwrap();
                let i = q.batch.anchor as usize;
                assert_eq!(q.lanes[i].len(), 1);
                assert!(!b.contains(&q.lanes[i][0].peer));
                assert!(q.lanes[1 - i].iter().all(|c| c.peer.port() == 22012));
                assert!(q.lanes[1 - i].len() <= 240);
                assert_eq!(
                    q.lanes[1 - i].len(),
                    q.lanes[1 - i]
                        .iter()
                        .map(|c| c.source_port)
                        .collect::<BTreeSet<_>>()
                        .len()
                );
            }
        }
    }
    #[test]
    fn pre_punch_requires_opt_in_and_a_fresh_bounded_parent() {
        let v = [block_row(1, 2048), block_row(2, 2048)];
        let r = Round {
            mode: Mode::PrePunch,
            ..Default::default()
        };
        for mode in [Mode::Interactive, Mode::Background, Mode::FixtureShort] {
            assert!(
                compile_timed(
                    v,
                    T,
                    400000,
                    &Round {
                        mode,
                        ..Default::default()
                    },
                    30400,
                    [3; 32],
                    ObserverSet::Shared
                )
                .is_err()
            );
        }
        let b = compile_timed(v, T, 400000, &r, 30400, [3; 32], ObserverSet::Shared)
            .unwrap()
            .batch;
        assert_eq!(b.counts(), [112, 112]);
        assert!(b.step_ms >= 40 && b.cooldown_ms >= 130000 && b.end_ms() <= 10800);
        let next = b.next(&B64.encode([7; 32])).unwrap();
        assert!(next.valid());
        assert!(compile_timed(v, T, 400000, &next, 30400, [4; 32], ObserverSet::Shared).is_ok());
        let mut other = v;
        other[1]
            .iter_mut()
            .for_each(|p| p.set_port(p.port() + 2048));
        assert_eq!(
            compile_timed(other, T, 400000, &next, 30400, [4; 32], ObserverSet::Shared)
                .unwrap_err(),
            "allocation_changed"
        );
    }
    #[test]
    fn a_signed_refit_never_rearms_a_random_block() {
        let d = row(1, [30000, 30001, 30002, 30005, 30006, 30007]);
        let e = row(2, [41200; 6]);
        let repair = Round::recheck(B64.encode([5u8; 32]));
        for samples in [[d, e], [e, d]] {
            let q = compile_timed(
                samples,
                T,
                418000,
                &repair,
                30400,
                [2; 32],
                ObserverSet::Shared,
            )
            .unwrap();
            let i = usize::from(q.batch.anchor);
            assert_eq!(q.batch.total_per_gateway, 26);
            assert_eq!(q.lanes[i].len(), 1);
            assert_eq!(q.lanes[i][0].source_port, 30413);
            assert!(q.lanes[1 - i].iter().all(|c| c.source_port == 30400));
            assert!(q.lanes[1 - i].len() <= 13);
            assert!(q.batch.next("ignored").is_none());
        }
        for samples in [[d, block_row(2, 256)], [d, d], [block_row(1, 512), e]] {
            assert!(
                compile_timed(
                    samples,
                    T,
                    418000,
                    &repair,
                    30400,
                    [2; 32],
                    ObserverSet::Shared
                )
                .is_err()
            );
        }
    }
    #[test]
    fn two_moving_sides_refit_once_with_disjoint_local_endpoints() {
        let a = row(1, [30000, 30001, 30002, 30005, 30006, 30007]);
        let b = row(2, [42000, 42001, 42002, 42005, 42006, 42007]);
        let repair = Round::recheck(B64.encode([8u8; 32]));
        for samples in [[a, b], [b, a]] {
            let mut used = [BTreeSet::new(), BTreeSet::new()];
            for r in [Round::default(), repair.clone()] {
                let q = compile_timed(samples, T, 418000, &r, 30400, [3; 32], ObserverSet::Shared)
                    .unwrap();
                assert_eq!(q.batch.strategy, Strategy::FixedPair);
                assert_eq!(q.batch.total_per_gateway, 26);
                assert!(q.batch.next("ignored").is_none());
                for (ports, lane) in used.iter_mut().zip(q.lanes) {
                    assert!(lane.len() <= 13);
                    for c in lane {
                        assert!(ports.insert(c.source_port));
                        assert!((30400..30426).contains(&c.source_port));
                    }
                }
            }
        }
        assert!(
            compile_timed(
                [a, b],
                T,
                418000,
                &repair,
                65530,
                [2; 32],
                ObserverSet::Shared
            )
            .is_err()
        );
    }
    #[test]
    fn moving_with_dependent_peers_never_changes_remote_port() {
        let a = row(1, [30000, 30001, 30002, 30005, 30006, 30007]);
        let b = row(2, [42000, 42001, 42002, 42005, 42006, 42007]);
        for inputs in [[a, b], [a, block_row(2, 256)], [block_row(2, 256), a]] {
            let q = compile_timed(
                inputs,
                T,
                418000,
                &Round::default(),
                30400,
                [5; 32],
                ObserverSet::Shared,
            )
            .unwrap();
            assert_eq!(q.batch.strategy, Strategy::FixedPair);
            for (i, lane) in q.lanes.iter().enumerate() {
                assert!((3..=240).contains(&lane.len()));
                assert!(lane.iter().all(|c| c.peer == lane[0].peer));
                assert_eq!(
                    lane.iter()
                        .map(|c| c.source_port)
                        .collect::<BTreeSet<_>>()
                        .len(),
                    lane.len()
                );
                if let Some(m) = motion::fit(inputs[i], T[i]).1 {
                    let age = 250000 + u64::from(lane[0].start_ms) * 1000;
                    let w = m.window(inputs[i][5].port(), age).unwrap();
                    assert_eq!(lane.len(), usize::from(2 * w.radius + 1));
                    assert_eq!(
                        Some(q.lanes[1 - i][0].peer.port()),
                        w.port(2 * w.radius - 1)
                    );
                }
            }
        }
        assert!(
            compile_timed(
                [a, b],
                T,
                1_640_000,
                &Round::default(),
                30400,
                [5; 32],
                ObserverSet::Shared
            )
            .is_err()
        );
    }
    #[test]
    fn a_moving_anchor_opens_once_and_only_the_static_side_explores() {
        let v = [
            row(1, [30000, 30001, 30002, 30005, 30006, 30007]),
            row(2, [41000; 6]),
        ];
        let q = compile_timed(
            v,
            T,
            418000,
            &Round::default(),
            30400,
            [3; 32],
            ObserverSet::Shared,
        )
        .unwrap();
        assert_eq!(q.batch.strategy, Strategy::MovingWindow);
        assert_eq!(q.lanes[0].len(), 1);
        assert_eq!(q.lanes[1][0].peer.port(), 30011);
        assert!((3..=13).contains(&q.lanes[1].len()));
        assert!(
            compile_timed(
                v,
                T,
                2000000,
                &Round::default(),
                30400,
                [3; 32],
                ObserverSet::Shared
            )
            .is_err()
        );
    }
}
