"""Fixed admission budget for a separate, continuously loaded D/D comparison.

The aggregate 64/s burst-64 rate limit and the binaries are unchanged. These
seeds are disjoint from the four original tables. Never pool the results.
"""

import argparse
import json
import math
from pathlib import Path
from statistics import median

from scope import require
import summary


def spare_milli(slots):
    """Worst token margin for a window starting with a coincident burst.

    At most one competing SYN every 20 ms, one candidate every 17 ms,
    and 16 other requests. After the last candidate, the first subsequent
    background request is sufficient as each following interval refills
    more than one credit. Include both endpoints in each closed window.
    """
    last = 17 * (slots - 1)
    return min(
        64000 + 64 * t - 1000 * (16 + (1 + t // 20) + min(slots, 1 + t // 17))
        for t in range(last + 21)
    )


def significant(new, lost):
    n = new + lost
    tail = sum(math.comb(n, k) for k in range(min(new, lost) + 1))
    return new - lost >= 8 and 40 * tail < 2**n


def power(n, a, b):
    # Explicitly a design assumption, not an estimate of production success.
    gain, loss = b * (1 - a), a * (1 - b)
    return sum(
        math.comb(n, x)
        * math.comb(n - x, y)
        * gain**x
        * loss**y
        * (1 - gain - loss) ** (n - x - y)
        for x in range(n + 1)
        for y in range(n - x + 1)
        if significant(x, y)
    )


def design():
    candidates = list(range(8, 249, 8))
    quota = max(q for q in candidates if spare_milli(q) >= 4000)
    return dict(
        name="continuous",
        cases=["moving-equal"],
        start=7300,
        trials=48,
        rounds=1,
        minimum_margin_milli=4000,
        headroom_milli=spare_milli(quota),
        next_headroom_milli=spare_milli(quota + 8),
        quota=quota,
        other_connections=16,
        min_net_pairs=8,
        predictions=[
            dict(A=a, B=b, power=round(power(48, a, b), 6))
            for a, b in [(0.05, 0.25), (0.05, 0.35), (0.1, 0.35)]
        ],
        required_median_hz=[45, 50.01],
        max_median_gap_hz=1.0,
    )


def audit(root):
    spec = design()
    roots = sorted(p for p in root.iterdir() if p.is_dir())
    data = summary.aggregate(roots, [spec])
    case = data["cases"]["moving-equal"]
    require(case["binary"] == ["M1", "M2"], "comparison arms")
    require(data["build"]["profile"] == "d-fast", "unexpected profile")
    require(data["rows_with_process_ledger"] == data["trials"] == 96, "missing trials")
    by_arm = {"A": [], "B": []}
    for folder in roots:
        for path in folder.glob("*/result.json"):
            row = json.loads(path.read_bytes())
            require(
                row["case"] == "moving-equal" and len(row["nat"]) == 2,
                "different topology",
            )
            require(max(row["unreplied_peak"]) <= 256, "gateway saturation")
            for n in row["nat"]:
                require(
                    n["reserve_pass"] == min(spec["quota"], n["open"])
                    and n["cap"] == 0
                    and n["translated_open"] <= n["reserve_pass"],
                    "foreground budget",
                )
            for i in (0, 1):
                # The producer writes monotonic timestamps. Stop at the
                # measurement snapshot when supplied. An observation timeout
                # is still a failed trial with its original producer log.
                raw = (path.parent / f"load-{i}.log").read_text().splitlines()
                require(
                    3 <= len(raw) <= 300 and all(v.isdecimal() for v in raw),
                    "paused or failed competing producer",
                )
                stamps = list(map(int, raw))
                require(
                    min(b - a for a, b in zip(stamps, stamps[1:])) >= 17000,
                    "competing pacing",
                )
                samples = [v for v in row.get("loads", []) if v["slot"] == i]
                if samples:
                    require(
                        len(samples) == 1 and samples[0]["paused"] == 0, "paused load"
                    )
                    sample = samples[0]
                    stamps = stamps[: sample["offered"]]
                    require(len(stamps) == sample["offered"], "missing allocation")
                else:
                    require(row["outcome"] == "observation_deadline", "missing rate")
                hz = round(1e6 * (len(stamps) - 1) / (stamps[-1] - stamps[0]), 3)
                require(not samples or samples[0]["actual_hz"] == hz, "competing rate")
                by_arm[row["arm"]].append(hz)
    rates = {}
    for k, values in by_arm.items():
        require(len(values) == 2 * spec["trials"], "missing endpoint")
        rates[k] = dict(minimum=min(values), median=median(values), maximum=max(values))
    low, high = spec["required_median_hz"]
    matched = (
        all(low <= v["median"] <= high for v in rates.values())
        and abs(rates["A"]["median"] - rates["B"]["median"])
        <= spec["max_median_gap_hz"]
    )
    data["continuous"] = dict(
        design=spec,
        rates=rates,
        matched=matched,
        gain_supported=matched and significant(case["new"], case["lost"]),
    )
    return data


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--audit", type=Path)
    args = parser.parse_args()
    print(
        json.dumps(
            audit(args.audit) if args.audit else design(), indent=2, sort_keys=True
        )
    )
