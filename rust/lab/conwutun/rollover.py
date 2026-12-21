"""Counterfactual re-observations after the real 130-second recovery interval.

Two 64-port pools share the same aligned 128-port parent. On one side
the first observations lie in the low half while all subsequent initial
traffic uses the high half. Only the second flight of six changes across
the three cases. The allocator never reads H or any candidate port.
"""

from random import Random

from scope import require

CASES = {"spill-same", "spill-parent", "spill-outside"}


def pools(case, seed, slot):
    require(case in CASES and slot in (0, 1), "invalid pool")
    rng = Random(0xC71000 + 1009 * seed + slot)
    base = 49152 + slot * 4096
    # An unordered, non-periodic flight in the initial block.
    first = [base + n for n in (51, 6, 40, 30, 13, 46)]
    delta = (
        0 if slot else {"spill-same": 0, "spill-parent": 64, "spill-outside": 256}[case]
    )
    next_flight = [p + delta for p in first]
    lower = list(range(base, base + 64))
    steady = [p for p in lower if p not in first]
    if slot:
        old, new = steady.copy(), steady.copy()
    else:
        old = [p + 64 for p in lower]
        new = lower + [p + 64 for p in steady]
    rng.shuffle(old)
    rng.shuffle(new)
    return first + next_flight, old[:57] + new


def allocation(case, seed, slot, wan, peer):
    obs, media = pools(case, seed, slot)

    def assign(ports):
        table = ", ".join(f"{k} : {p}" for k, p in enumerate(ports))
        return f"snat to {wan} : numgen inc mod {len(ports)} map {{ {table} }}"

    return (
        f'tcp dport 24501-24503 counter {assign(obs)} comment "flight_count"\n  '
        f'ip daddr {peer} tcp sport 1-65535 counter {assign(media)} comment "media_count"\n  '
        f"snat to {wan}"
    )


def verify(case, logs, result, events):
    require(len(result["cleared"]) == 1, "first round did not drain")
    expected = {"spill-same": 64, "spill-parent": 128, "spill-outside": None}[case]
    gaps = []
    for log in logs:
        offers = events(log, "ARMED") + events(log, "DECLINED")
        require(len(offers) == len(events(log, "OBSERVED")) == 2, "second measurement")
        old, fresh = offers
        require(old["hash"] != fresh["hash"], "reused H")
        before = old["decision"]["batch"]["first"]
        require(
            [b["width"] for b in before["blocks"]] == [64, 64], "wrong first blocks"
        )
        require(before["counts"] == [57, 57], "wrong first counts")
        gap = fresh["elapsed_us"] - events(log, "EXHAUSTED")[0]["elapsed_us"]
        require(gap >= 130000000, "short recovery interval")
        gaps.append(gap)
        if expected is None:
            require(
                fresh["decision"]["reason"] == "allocation_changed"
                and len(events(log, "AUTHORIZED")) == 1
                and events(log, "STOP")[-1]["syn"] == 0
                and not result["ready"],
                "unobserved parent accepted",
            )
        else:
            after = fresh["decision"]["batch"]["first"]
            require(
                [b["width"] for b in after["blocks"]] == [expected, 64],
                "unjustified widening",
            )
            require(after["counts"] == [expected - 7, 57], "unexpected count")
    for i, row in enumerate(result["nat"]):
        require(row["flight_count"] == 12, "wrong number of gateway observations")
        total = row["media_count"]
        if expected is None:
            require(total == 57, "traffic after rejection")
        else:
            require(
                57 < total <= 57 + ([expected, 64][i] - 7), "incorrect media budget"
            )
    result["after_width"] = expected
    result["retire_to_decision_us"] = gaps
