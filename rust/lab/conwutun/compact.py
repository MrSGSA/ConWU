"""Predeclared R256 source budgets. No network I/O and no live endpoints."""

import argparse
from collections import Counter
from functools import lru_cache
import json
from math import comb
from pathlib import Path
import random
from statistics import median

from scope import require
import smoke
import summary

FAMILIES = [
    dict(
        name="compact-stride",
        start=6400,
        trials=336,
        rounds=1,
        cases=["delta", "reverse"],
    ),
    dict(name="compact-dual", start=6800, trials=368, rounds=1, cases=["r256"]),
]
COST_MS = 450
THRESHOLDS = {"compact-stride": 0.02, "compact-dual": 0.04}
LIMITS = {"A": 240, "B": 249}


def joint(width, old, new):
    """Average A, B, AB probabilities over the smallest fitted block.

    The hidden control allocation and the 249 draws form a permutation
    of the 250 values outside the six receipts. Two independent signed
    nonces pick independently in the same fitted support. Neither arm
    can see the control port. Conditional on selecting the same target,
    A matching implies B matches it too. Conditional on different targets,
    the second draw loses the rank already occupied by the first one.
    """
    require(width == 256 and 0 < old <= new <= 249, "compact model scope")
    total = width - 6
    prev = a = b = both = 0.0
    for w in (64, 128, width):
        cdf = (width // w) * comb(w, 6) / comb(width, 6)
        weight = cdf - prev
        prev = cdf
        n, m = min(w - 7, old), min(w - 7, new)
        same = 1 / (w - 6)
        a += weight * n / total
        b += weight * m / total
        both += weight * n / total * (same + (1 - same) * (m - 1) / (total - 1))
    return a, b, both


@lru_cache(maxsize=None)
def probability(ones, twos, observed):
    # Exact sign test for a sum of blocks of sizes one and two.
    ways = 0
    for i in range(ones + 1):
        for j in range(twos + 1):
            if abs(2 * i - ones + 4 * j - 2 * twos) >= observed:
                ways += comb(ones, i) * comb(twos, j)
    return ways / 2 ** (ones + twos)


def simulate(seed=0x43543249, trials=10000):
    a, b, both = joint(256, *LIMITS.values())
    rng = random.Random(seed)
    out = {}
    raw = []
    for family, exponent in zip(FAMILIES, (1, 2), strict=True):
        key = family["name"]
        x, y, z = a**exponent, b**exponent, both**exponent
        probs = [x - z, 1 - x - y + 2 * z, y - z]
        block = len(family["cases"])
        n = family["trials"] * block
        results = []
        for _ in range(trials):
            changes = rng.choices((-1, 0, 1), weights=probs, k=n)
            scores = (
                changes
                if block == 1
                else [l + r for l, r in zip(changes[::2], changes[1::2], strict=True)]
            )
            observed = sum(scores)
            counts = Counter(map(abs, scores))
            p = probability(counts[1], counts[2], abs(observed))
            gain = observed / n
            results.append((p, gain >= THRESHOLDS[key]))
        raw.append(results)
        out[key] = dict(
            pairs=n,
            A=x,
            B=y,
            AB=z,
            gain=y - x,
            threshold=THRESHOLDS[key],
            ideal=[(limit / 250) ** exponent for limit in LIMITS.values()],
        )
    both_pass = 0
    for (p, u), (q, v) in zip(*raw, strict=True):
        both_pass += u and v and min(p, q) < 0.025 and max(p, q) < 0.05
    return dict(
        seed=seed,
        repetitions=trials,
        design=FAMILIES,
        limits=LIMITS,
        model=out,
        max_common_median_cost_ms=COST_MS,
        joint_power_for_sign_and_gain=both_pass / trials,
    )


def read(path):
    return json.loads(path.read_bytes())


def validate_side(row, home, cap):
    """Reconcile signed programs, real sends and NAT counters, including failures."""
    summary.audit(row, home, formal=True)
    require(
        max(row["unreplied_peak"]) <= 256 and len(row["unreplied_peak"]) == 2,
        "all gateway pending tuples",
    )
    if not any(row.get("authorization", [])):
        require(
            not row["ready"]
            and not any(row["peak"])
            and not any(
                any(
                    smoke.events(home / f"{name}.log", tag)
                    for tag in ("AUTHORIZED", "BATCH", "RACE")
                )
                for name in smoke.SIDES
            ),
            "unsigned opening",
        )
        return
    crossing = row["crossing"]
    require(
        row["authorization"] == [1, 1]
        and max(row["peak"]) <= cap
        and max(row["target_ports"]) <= 1
        and crossing["inverse"] <= 1
        and not any(row["gateways"])
        and not any(row["race"]),
        "not a single, authorized TCP-only flight",
    )
    armed = []
    for i, side in enumerate(smoke.SIDES):
        log = home / f"{side}.log"
        (plan,) = smoke.events(log, "ARMED")
        (proof,) = smoke.events(log, "AUTHORIZED")
        (batch,) = smoke.events(log, "BATCH")
        require(plan["hash"] == proof["hash"], "plan hash")
        program = plan["decision"]["batch"]
        require(
            program["strategy"] == "FixedPair"
            and program["stepMs"] >= 17
            and program["round"]["mode"] == "Interactive"
            and program["maxRounds"] == 1
            and program["maxPending"] == 256
            and program["fallback"] is None,
            "unexpected strategy",
        )
        first = program["first"]
        width = first["blocks"][i]
        allowed = min(width["width"] - 7, cap) if width else 1
        times = batch["sent_us"]
        require(
            first["counts"][i] == allowed
            and program["totalPerGateway"] == max(first["counts"])
            and len(times) == row["new_tuples"][i] <= allowed
            and all(t - prev >= 17000 for prev, t in zip(times, times[1:]))
            and crossing["unique"][i] <= len(times)
            and not row["nat"][i]["cap"],
            "actual sends outside budget",
        )
        armed.append((plan["hash"], program))
    require(armed[0] == armed[1], "asymmetric program")
    if row["ready"]:
        data = row["media"]
        require(
            row["carrier"] == "raw-ct1"
            and row["profile"] == "d-fast"
            and data["tcp_stream_bytes"] == 1280
            and data["udp_payload_bytes"] == 1252,
            "incomplete Profile D handoff",
        )


def audit(root):
    folders = sorted(p for p in root.iterdir() if p.is_dir())
    report = summary.aggregate(folders)
    build = report["build"]
    require(
        build["profile"] == "d-fast"
        and build["control"] == "earlier-M2"
        and build["binaries"]["A"] != build["binaries"]["B"]
        and report["rows_with_process_ledger"] == report["trials"],
        "separate production builds required",
    )
    rows = {c: {} for f in FAMILIES for c in f["cases"]}
    for folder in folders:
        design = read(folder / "design.json")
        require(
            design["rounds"] == 1 and design["trials"] * len(design["cases"]) <= 16,
            "batch size",
        )
        for path in folder.glob("*/result.json"):
            r = read(path)
            c, k, s = r["case"], r["arm"], r["seed"]
            require(c in rows and (k, s) not in rows[c], "changed design")
            validate_side(r, path.parent, LIMITS[k])
            rows[c][k, s] = r
    actual = {(c, k, s) for c, group in rows.items() for k, s in group}
    require(actual == summary.campaign_keys(FAMILIES), "incomplete compact experiment")
    blocks = summary.by_seed(rows, FAMILIES)
    for family in FAMILIES:
        key = family["name"]
        stats = blocks[key]
        delta = []
        by_case = {}
        for case in family["cases"]:
            group = rows[case]
            diffs = [
                (group["B", s]["open_us"] - r["open_us"]) / 1000
                for (k, s), r in group.items()
                if k == "A" and r["ready"] and group["B", s]["ready"]
            ]
            delta.extend(diffs)
            by_case[case] = (
                report["cases"][case]["B"]["ready"]
                - report["cases"][case]["A"]["ready"]
            )
        gain = (stats["B"] - stats["A"]) / stats["pairs"]
        stats.update(
            by_case=by_case,
            common=len(delta),
            median_cost_ms=round(median(delta), 3) if delta else None,
            gain=gain,
            threshold=THRESHOLDS[key],
            passes=bool(
                delta
                and stats["holm_p"] < 0.05
                and gain >= THRESHOLDS[key]
                and min(by_case.values()) >= 0
                and median(delta) <= COST_MS
            ),
        )
        for arm in LIMITS:
            group = [
                r for c in family["cases"] for (k, _), r in rows[c].items() if k == arm
            ]
            stats[f"trace_{arm}"] = dict(
                unreplied=max(max(r["unreplied_peak"]) for r in group),
                candidates=max(max(r["peak"]) for r in group),
                cumulative=max(max(n["flows"] for n in r["nat"]) for r in group),
                inverse=sum(r.get("crossing", {}).get("inverse", 0) for r in group),
                no_authority=sum(not any(r.get("authorization", [])) for r in group),
                min_step_us=min(
                    t for r in group for t in r.get("min_step_us", []) if t is not None
                ),
                over_240=sum(max(r.get("counts") or [0]) > 240 for r in group),
            )
    report.update(
        seed_blocks=blocks,
        complete_ablation=True,
        retain=all(x["passes"] for x in blocks.values()),
    )
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--audit", type=Path, help="complete collection of paired runs")
    args = parser.parse_args()
    print(json.dumps(audit(args.audit) if args.audit else simulate(), indent=2))
