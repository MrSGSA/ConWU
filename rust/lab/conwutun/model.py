"""Fixed-seed M2 independent allocator models. No sockets and no network input."""

import argparse
from collections import Counter
from fractions import Fraction
import json
import math
import random
from statistics import fmean

SEED = 0x4354314D32
LIMIT = 240  # reserve room for short-lived observations and direct paths


def spread_probability(a, b, n, m):
    """Exact probability of an inverse tuple with distinct destinations.

    Each side draws a permutation from its support. Both x and y endpoints
    of distinct intersections must have distinct indices. The kth term is
    the number of k-matchings divided by the two falling factorials.
    """
    assert 1 <= a and 1 <= b and 0 <= min(n, m) <= max(n, m) <= min(a, b)
    term = Fraction(1)
    result = Fraction(0)
    for k in range(min(n, m)):
        term *= Fraction((n - k) * (m - k), (k + 1) * (a - k) * (b - k))
        result += term if k % 2 == 0 else -term
    return result


def spread_limits():
    # Correctly fitted, fully usable aligned blocks. Only one phase.
    # Distinguish the benefit of concentrating targets from that of
    # excluding the six observed ports in a non-recycling allocator.
    return [
        dict(
            width=w,
            count=n,
            spread_full=float(spread_probability(w, w, n, n)),
            spread_excluding_six=float(spread_probability(w - 6, w - 6, n, n)),
            fixed_excluding_six=(n / (w - 6)) ** 2,
        )
        for w, n in ((256, 192), (256, 240), (512, 240), (1024, 240), (2048, 112))
    ]


def pressure(width, count):
    # Exchanging one trial for another has zero value under uniform sampling
    # with replacement. On a single destination NAT cannot reuse a live tuple.
    unique = min(count, width) / width
    iid = -math.expm1(count * math.log1p(-1 / width))
    return dict(
        per_side=count,
        union_bound=min(1, (count / width) ** 2),
        delta_unique=unique,
        delta_iid=iid,
        both_unique=unique**2,
        both_iid=iid**2,
        six_unique=1 - (1 - unique**2) ** 6,
        iid_mean_crossings=(count / width) ** 2,
    )


def paired_limits():
    # A public maximum, not a prior on routers or an assumption of
    # successful admission after opening.
    return [
        dict(
            left=a,
            right=b,
            budget=n,
            upper=min(1, n / a) * min(1, n / b),
            conditional_fresh=(n / (a - 6)) * (n / (b - 6)),
        )
        for a, b, n in (
            (256, 512, 240),
            (512, 256, 240),
            (1024, 1024, 240),
            (1024, 1024, 112),
            (2048, 2048, 112),
        )
    ]


def cold_rounds():
    # Conditional on a correctly fitted block with the six measurements
    # excluded. The number of rounds for 95% is a counterfactual bound,
    # never a retry setting or a promise of delivery.
    rows = []
    for width, n in (
        (256, 240),
        (512, 240),
        (1024, 240),
        (512, 112),
        (1024, 112),
        (2048, 112),
    ):
        p = (n / (width - 6)) ** 2
        rows.append(
            dict(
                width=width,
                n=n,
                one=p,
                six=1 - (1 - p) ** 6,
                for_95=math.ceil(math.log(0.05) / math.log1p(-p)),
            )
        )
    return rows


def hidden_count(mean, guesses):
    """Top-k mass for a stationary, non-wrapping Poisson offset.

    The mode is floor(mean). On each iteration take the larger of the
    remaining adjacent probabilities. No truncated infinite sum is used.
    """
    assert 0 < mean <= 96 and 1 <= guesses <= 13
    left = right = math.floor(mean)
    head = math.exp(-mean + left * math.log(mean) - math.lgamma(left + 1))
    total = lower = upper = head
    for _ in range(guesses - 1):
        before = lower * left / mean
        after = upper * mean / (right + 1)
        if before > after:
            left -= 1
            lower = before
            total += lower
        else:
            right += 1
            upper = after
            total += upper
    return dict(
        mean=mean, guesses=guesses, mass=min(1.0, total), first=left, last=right
    )


def collision(rng, width, trials):
    # The first six samples and control consume permutation entries. This
    # models allocation, not a port range in the operating system.
    assert width in (256, 512, 1024, 2048)
    hits = Counter()
    hits.update(
        dict.fromkeys(("delta_indexed", "delta_fixed", "pair_spread", "pair_fixed"), 0)
    )
    initial = (32, 48, 64, 96)[width.bit_length() - 9]
    spread = 192 if width == 256 else LIMIT
    for _ in range(trials):
        a, b = list(range(width)), list(range(width))
        rng.shuffle(a)
        rng.shuffle(b)
        x = a[7 : 7 + LIMIT]
        y = b[7 : 7 + LIMIT]
        target = [next(t for t in range(width) if t not in v[1:7]) for v in (a, b)]
        hits["delta_fixed"] += target[1] in y
        hits["pair_fixed"] += target[0] in x and target[1] in y
        # A permutation relabels any independent order of the target ports.
        hits["pair_spread"] += any(
            u < spread and y[u] == j for j, u in enumerate(x[:spread])
        )
        # M1's optional second flight uses unused draws from a 2W parent.
        ok = any(j == u for j, u in enumerate(y[:initial]))
        if not ok:
            n = {256: 48, 512: 64, 1024: 96, 2048: 128}[width]
            ok = any(
                r + initial == u
                for r, u in zip(rng.sample(range(2 * width - initial), n), y[initial:])
            )
        hits["delta_indexed"] += ok
    return dict(width=width, n=trials, hits=dict(hits), limits=pressure(width, LIMIT))


def phase(rng, trials):
    # Constant background tick with unknown phase. Keep the two short bursts
    # identical to the measurement design. Do not infer Poisson stationarity.
    rows = []
    for rate in (0, 10, 25, 50):
        gaps = []
        for _ in range(trials):
            phase = rng.random()
            t = [0, 0.017, 0.034, 0.134, 0.151, 0.168]
            p = [j + int(phase + rate * x) for j, x in enumerate(t)]
            arrival = t[-1] + rng.uniform(0.20, 0.40)
            distance = int(phase + rate * arrival) - int(phase + rate * t[-1])
            estimate = (p[-1] - 5) / t[-1]
            delta = round(estimate * (arrival - t[-1]))
            gaps.append((distance, abs(distance - delta)))
        rows.append(
            dict(
                ports_s=rate,
                n=trials,
                static_mae=fmean(d for d, _ in gaps),
                moving_mae=fmean(d for _, d in gaps),
                within_two=sum(e <= 2 for _, e in gaps),
            )
        )
    return rows


def rendezvous(rng, trials):
    # Independent leg asymmetry gives identical observer RTTs for two
    # different optimum offsets. Compare clock zero with an RTT/2 correction.
    out = {}
    for shape in ("symmetric", "different_access", "different_backbone"):
        hit = [0, 0, 0]
        for _ in range(trials):
            a, b = (1, 1) if shape != "different_access" else (1, 18)
            aa, bb = (22, 1) if shape == "different_backbone" else (2, 2)
            jitter = rng.uniform(-3, 3)
            fits = [abs(a - b + jitter - c) < 9 for c in (0, (a + aa) - (b + bb))]
            for j, ok in enumerate((*fits, any(fits))):
                hit[j] += ok
        out[shape] = dict(
            simultaneous=hit[0],
            half_rtt=hit[1],
            retry_if_reset_reopens=hit[2],
            trials=trials,
        )
    return out


def ordered():
    # A legitimate SYN-ACK requires receiving an actual peer SYN. Try
    # alternating the responder on a single signed tuple if the first
    # direction did not reach the peer. A gateway that remembers a closed
    # tuple indefinitely invalidates the model.
    return [
        dict(a_allows=a, b_allows=b, first=b, swapped=(a or b))
        for a in (False, True)
        for b in (False, True)
    ]


def filtering():
    # R has an unpredictable new mapping to a known EIM peer. The latter
    # either admits its authenticated packet or requires the exact source.
    # These are conditional predictions, before drops or block spillover.
    return {
        f"R{w}": dict(
            apdf_to_eim_apdf=1 / w,
            apdf_to_eim_adf=1,
            apdf_to_eim_eif=1,
            both_random_apdf=1 / (w * w),
            both_random_eif=1,
            both_random_adf=1,
            both_random_adf_per_mapping=0,
            six_fit_within_half=1 / 32,
            pre_punch_single=(112 / (w - 6)) ** 2,
            six_pre_punch=1 - (1 - (112 / (w - 6)) ** 2) ** 6,
        )
        for w in (256, 512, 1024, 2048)
    }


def return_path(rng, trials):
    # A strict client contacts an existing, verified EIF allocation.
    # A reply on that exact incoming flow can retain the EIF port. A new
    # translation initiated from the EIF side need not preserve the port.
    # Count the loss caused by the signed block being narrower than reality.
    out = []
    for width in (256, 512, 1024, 2048):
        covered = 0
        for _ in range(trials):
            first, *rest = rng.sample(range(width), 7)
            prefix = next(
                w
                for w in (64, 128, 256, 512, 1024, 2048)
                if all(p // w == first // w for p in rest[:5])
            )
            covered += rest[5] // prefix == first // prefix
        out.append(
            dict(
                width=width,
                n=trials,
                covered=covered,
                ordinary_strict_to_dependent_iid=1 / width,
                eim_to_eif_return_pinned=1,
                random_to_eif_return_pinned=covered / trials,
                eif_without_return_binding=0,
                adf_without_prior_contact=0,
            )
        )
    return out


def spillover(rng, trials):
    # The first six samples are identical for every branch. The first
    # prediction fails when a hidden jump occurs next. A second flight can
    # recover only if the allocator stabilises through the next allocation.
    out = []
    for q in (0, 0.5, 1):
        stable = sum(rng.random() < q for _ in range(trials))
        out.append(
            dict(
                conditional_stability=q,
                misses=trials,
                original=0,
                one_fresh_signed_flight=stable,
                extra_legs=1,
            )
        )
    return out


def cadence(trials):
    # Same subscribers with a periodic background and a random phase.
    # A one-sided timestamp error stands for modest scheduling/accept jitter.
    out = []
    for mid, late, last in (
        (134, 151, 168),
        (115, 140, 168),
        (120, 140, 170),
        (122, 142, 169),
        (134, 158, 176),
    ):
        for base in (10, 25, 50):
            rng = random.Random(SEED + base)
            old = alias = usable = 0
            for _ in range(trials):
                rate = base * rng.uniform(0.97, 1)
                phase = rng.random()
                ticks = [v + rng.uniform(0, 0.7) for v in (0, 17, 34, mid, late, last)]
                ports = [i + int(phase + t * rate / 1000) for i, t in enumerate(ticks)]
                gaps = [b - a for a, b in zip(ports, ports[1:])]
                old += min(gaps) == 1 and gaps.count(1) >= 2
                step = math.gcd(*gaps)
                alias += step != 1
                observed = [t + rng.uniform(0, 1) for t in ticks]
                estimate = (ports[-1] - 5) / (observed[-1] - observed[0])
                err = [
                    abs(gap - 1 - estimate * (b - a))
                    for gap, a, b in zip(gaps, observed, observed[1:])
                ]
                usable += (
                    step == 1
                    and (gaps[2] > 1 or (max(gaps[:2]) > 1 and max(gaps[3:]) > 1))
                    and max(err) <= 1.6
                    and fmean(x * x for x in err) <= 0.95**2
                )
            out.append(
                dict(
                    ports_s=base,
                    schedule_ms=(mid, late, last),
                    trials=trials,
                    old_step=old,
                    ambiguous=alias,
                    gcd_usable=usable,
                )
            )
    return out


def load_changes(trials):
    """Monotonic one-step allocator. No scheduling or network success is assumed."""
    import bisect

    rng = random.Random(SEED + 5)
    rows = []
    for mode in ("periodic", "jitter", "surge", "decay"):
        hits = Counter()
        for _ in range(trials):
            # A fresh second flight starts after the first search has expired.
            t = [0, 0.017, 0.034, 0.115, 0.140, 0.168]
            start = rng.uniform(0.30, 0.65)
            changes = [rng.random() * 0.020]
            while changes[-1] < 3.5:
                before = changes[-1] < 0.230
                interval = {
                    "periodic": 0.04,
                    "jitter": rng.uniform(0.020, 0.060),
                    "surge": 0.100 if before else 0.020,
                    "decay": 0.020 if before else 0.100,
                }[mode]
                changes.append(changes[-1] + interval)

            def window(origin):
                counts = [bisect.bisect(changes, origin + x) for x in t]
                increments = [b - a for a, b in zip(counts, counts[1:])]
                rate = sum(increments) / t[-1]
                err = [abs(v - rate * (b - a)) for v, a, b in zip(increments, t, t[1:])]
                rms = math.sqrt(fmean(e * e for e in err))
                if (
                    math.gcd(*(v + 1 for v in increments)) != 1
                    or rms > 0.95
                    or max(err) > 1.6
                    or (
                        not increments[2]
                        and (not sum(increments[:2]) or not sum(increments[3:]))
                    )
                ):
                    return None
                radius = min(6, 1 + math.ceil(2 * rms + 5 * start))
                actual = bisect.bisect(changes, origin + t[-1] + start) - counts[-1]
                return abs(round(rate * start) - actual) <= radius

            first = window(0)
            hits["unsupported"] += first is None
            hits["covered"] += first is True
            hits["recoverable"] += first is False and window(2.0) is True
        rows.append(dict(mode=mode, trials=trials, **hits))
    return rows


def moving_targets(trials):
    # A specific remote source can match at most one entry in a random
    # permutation. Cycling through K destinations thins each chance by K.
    # Instead let the moving side occupy a short run of its *own* sources
    # around one future translation. Other applications can still take it.
    rng = random.Random(SEED + 1)
    rows = []
    for rate in (10, 25, 50):
        hits = Counter()
        for _ in range(trials):
            t = [0, 0.017, 0.034, 0.115, 0.140, 0.168]
            age = rng.uniform(0.30, 0.65)
            r = rate * rng.uniform(0.97, 1)

            def sample(age):
                phase = rng.random()
                seen = [int(phase + r * x) for x in t]
                estimate = seen[-1] / t[-1]
                center = round(estimate * age)
                true = [
                    int(phase + r * (t[-1] + age + i * 0.0173)) - seen[-1] + i
                    for i in range(13)
                ]
                return center, true

            center, true = sample(age)
            draw = rng.randrange(256 - 6)
            offset = (0, 1, -1, 2, -2, 3, -3, 4, -4, 5, -5, 6, -6)[draw % 13]
            hits["cycle"] += draw < LIMIT and center + offset == true[0]
            hits["single"] += draw < LIMIT and center == true[0]
            hits["occupy"] += draw < LIMIT and center + 6 in true
            other, old = sample(age)
            hits["two_next"] += center == true[0] and other == old[0]
            later, second = sample(age + 0.324)
            hits["two_occupy"] += center + 6 in true and later + 6 in second
        rows.append(dict(rate=rate, trials=trials, hits=dict(hits)))
    return rows


def phase_policy(trials):
    """Ablations for changing both sources and for ranking a fixed window."""
    rows = []
    for base in (10, 25, 50):
        rng = random.Random(SEED + base)
        hits = Counter()
        for _ in range(trials):
            params = [(base * rng.uniform(0.97, 1), rng.random()) for _ in range(2)]

            def flight(start, side, later):
                rate, phase = params[side]
                t = [
                    v / 1000 + rng.uniform(0, 0.001) for v in (0, 17, 34, 115, 140, 168)
                ]
                q = [int(phase + rate * (start + v)) for v in t]
                dev = [x - q[0] for x in q]
                seen = [v + rng.uniform(0, 0.002) for v in t]
                mean = dev[-1] / (seen[-1] - seen[0])
                age = rng.uniform(0.30, 0.65) + later
                real = [
                    i + int(phase + rate * (start + t[-1] + age + 0.0173 * i)) - q[-1]
                    for i in range(13)
                ]
                center = round(mean * age)
                low, high = 0, float("inf")
                for j in range(1, 6):
                    for i in range(j):
                        duration = seen[j] - seen[i]
                        low = max(low, (dev[j] - dev[i] - 1) / duration)
                        high = min(high, (dev[j] - dev[i] + 1) / duration)
                if low < high:
                    target = round(age * (low + high) / 2)
                else:
                    target = center
                normal = [0, 1, -1, 2, -2, 3, -3, 4, -4, 5, -5, 6, -6]
                ordered = sorted(normal, key=lambda k: abs(center + k - target))
                if side == 0 and not start and real[0] - center in normal:
                    hits["in_window"] += 1
                    old, new = (
                        lane.index(real[0] - center) for lane in (normal, ordered)
                    )
                    hits["old_rank"] += old
                    hits["new_rank"] += new
                    hits["earlier"] += new < old
                    hits["later"] += new > old
                return center + 6 in real

            first = flight(0, 0, 0) & flight(0, 1, 0.324)
            # Fixed subscriber phases. An independent trial formula would
            # be optimistic if the delay locks onto a periodic background.
            next_start = rng.uniform(1.75, 2.40)
            refit = flight(next_start, 0, 0) & flight(next_start, 1, 0.324)
            hits["once"] += first
            hits["twice"] += first or refit
            hits["miss_twice"] += not first and not refit
        rows.append(dict(rate=base, trials=trials, **hits))
    return rows


def moving_lane(rng, hz, phase, age, start):
    # Nonperiodic host jitter is modelled by 0..3ms time error at
    # observation and at launch. Each diagnostic consumes an allocation.
    t = [v / 1000 + rng.uniform(0, 0.002) for v in (0, 17, 34, 115, 140, 168)]
    seen = [v + rng.uniform(0, 0.003) for v in t]
    q = [int(phase + hz * (start + v)) for v in t]
    measured = (q[-1] - q[0]) / (seen[-1] - seen[0])
    rms = math.sqrt(
        sum(
            (q[i] - q[i - 1] - measured * (seen[i] - seen[i - 1])) ** 2
            for i in range(1, 6)
        )
        / 5
    )
    radius = min(6, 1 + math.ceil(2 * rms + age * 5))
    center = round(measured * age)
    error = rng.uniform(-0.002, 0.003)
    actual = [-1] * 7
    for k in range(2 * radius + 1):
        v = start + t[-1] + age + error + k * rng.uniform(0.0171, 0.0176)
        emitted = k + int(phase + hz * v) - q[-1] - center
        if 0 <= emitted <= radius:
            actual[emitted] = k
    return radius, actual


def intersects(a, b, cut, first):
    # Each side transmits to the same early target before the cut,
    # and to the positive end of the same window afterwards.
    # A and B are independent allocations. A compatible inverse
    # pair may be formed within one tier or across tiers.
    ra, ta = a
    rb, tb = b
    a1, a2 = ta[first], ta[ra]
    b1, b2 = tb[first], tb[rb]
    return (
        (0 <= a1 < cut and 0 <= b1 < cut)
        or (a2 >= cut and b2 >= cut)
        or (0 <= a2 < cut and b1 >= cut)
        or (0 <= b2 < cut and a1 >= cut)
    )


def split_targets(n):
    """Compare early subwindows. The candidate count and pacing stay unchanged."""
    candidates = [(cut, first) for cut in (1, 2, 3, 4) for first in (0, 1, 2, 3)]
    result = []
    for base in (10, 25, 50):
        rng = random.Random(582343 + base)
        totals = Counter()
        for _ in range(n):
            rates = [(base * rng.uniform(0.95, 1.01), rng.random()) for i in (0, 1)]
            arms = [[], []]
            for i, start in enumerate((0, rng.uniform(1.75, 2.4))):
                age = rng.uniform(0.35, 0.60)
                a = moving_lane(rng, *rates[0], age, start)
                b = moving_lane(
                    rng, *rates[1], age + 0.09 + 0.018 * (2 * a[0] + 1), start
                )
                for cut, first in [(0, 0)] + candidates:
                    arms[i].append(intersects(a, b, cut, first))
            for i, (first, again) in enumerate(zip(*arms)):
                totals[i, "once"] += first
                totals[i, "twice"] += first or again
                totals[i, "lost"] += (arms[0][0] or arms[1][0]) and not (first or again)
                totals[i, "new"] += (first or again) and not (arms[0][0] or arms[1][0])
        rows = []
        for i, (cut, first) in enumerate([(0, 0)] + candidates):
            rows.append(
                dict(
                    cut=cut,
                    offset=first,
                    **{k: totals[i, k] for k in ("once", "twice", "new", "lost")},
                )
            )
        result.append(dict(rate=base, trials=n, rows=rows))
    return result


def parent_recheck():
    # Same media permutations in all three conditions. In the unseen
    # high half an initial inverse mapping is impossible. On the second
    # flight only one side can supply evidence for the aligned parent.
    return dict(
        before=0, same=(57 / 122) * (57 / 58), parent=(121 / 122) * (57 / 58), outside=0
    )


def motion_expiry():
    # The independent UDP path can be eligible at t0 even if the second
    # timed TCP lane would start beyond the 1.5-second prediction horizon.
    return [
        dict(
            age_ms=age,
            reply_ms=reply,
            tcp_initial=age + reply <= 1500,
            tcp_delayed=age + reply + 460 <= 1500,
            lost_udp=age + reply <= 1500 < age + reply + 460,
        )
        for age in (450, 800, 1000, 1200, 1600)
        for reply in (0, 288, 324)
    ]


def limited_asymmetric():
    # Six observations and an unobserved control tuple. Choose at most
    # W-7 local sources, reserving 112 as the absolute pre-punch cap.
    return [
        dict(
            left=64,
            right=w,
            budget=[57, 112],
            ideal_unique=(57 / 58) * (112 / (w - 6)),
            p_zero=(1 - (57 / 58) * (112 / (w - 6))) ** count,
            trials=count,
        )
        for w, count in [(512, 16), (1024, 24), (2048, 56)]
    ]


def standby():
    # A six-second wait followed by a fifteen-second sleep is periodic.
    # With phase offset in (6,15) two otherwise healthy peers never meet.
    # A failed first rendezvous wakes on a shared 20s clock boundary.
    rows = []
    for lag in (0, 4, 8, 10, 13, 16):
        old = min(lag, 21 - lag) < 6
        rows.append(
            dict(
                lag_seconds=lag,
                fixed_period=old,
                aligned_retry=True,
                max_offline_candidate_count=0,
            )
        )
    return rows


def lease_ownership():
    # A response can be lost after the gateway commits. Only a finite,
    # tagged, enabled mapping may be used, but even an unusable mapping
    # must be revoked when the exact owner can still be identified.
    return [
        dict(
            owned=owned,
            enabled=enabled,
            lifetime=life,
            use=owned and enabled and 30 <= life <= 86400,
            release=owned,
        )
        for owned in (False, True)
        for enabled in (False, True)
        for life in (0, 10, 30, 180, 86401)
    ]


def family_isolation():
    # Conditioning on an unusable IPv4 plan, no UDP and two valid v6
    # witnesses leaves exactly one candidate. Signing it cannot allocate
    # any IPv4 tuple. A v6 black hole still has zero success probability.
    return [
        dict(
            witnesses=w,
            v6_reachable=r,
            old=0,
            isolated=int(w == 2 and r),
            candidate_count=int(w == 2),
            extra_v4=0,
        )
        for w in range(3)
        for r in (False, True)
    ]


def model(trials=10000):
    rng = random.Random(SEED)
    return dict(
        seed=SEED,
        filtering=filtering(),
        ordered=ordered(),
        isolated_v6=family_isolation(),
        igd=lease_ownership(),
        standby=standby(),
        cadence=cadence(trials),
        moving_targets=moving_targets(trials),
        phase_policy=phase_policy(trials),
        split_targets=split_targets(trials),
        motion_expiry=motion_expiry(),
        parent_recheck=parent_recheck(),
        limited_asymmetric=limited_asymmetric(),
        load_changes=load_changes(trials),
        paired_limits=paired_limits(),
        distinct_destinations=spread_limits(),
        conditional_rounds=cold_rounds(),
        hidden_count=[
            hidden_count(mean, k) for mean in (3, 10, 25, 50, 75) for k in (1, 13)
        ],
        prior_same_half=2 * (1 / 2) ** 6,
        permutations=[collision(rng, w, trials) for w in (256, 512, 1024, 2048)],
        phase=phase(rng, trials),
        crossing=rendezvous(rng, trials),
        spillover=spillover(rng, trials),
        reverse_flow=return_path(rng, trials),
    )


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--trials", type=int, choices=(1000, 10000, 100000), default=10000)
    print(json.dumps(model(ap.parse_args().trials), sort_keys=True, indent=2))
