"""Audit and aggregate complete paired M2 trials without exporting raw endpoints."""

from collections import Counter, defaultdict
from math import comb, sqrt
from pathlib import Path
import argparse
import json
import statistics

from scope import require
from conditions import RESERVE, use_m1


def wilson(s, n):
    z = 1.95996398454
    p = s / n
    scale = 1 + z**2 / n
    center = (p + z**2 / (2 * n)) / scale
    half = z * sqrt((p * (1 - p) + z**2 / (4 * n)) / n) / scale
    return [round(max(0, center - half), 4), round(min(1, center + half), 4)]


def paired(a, b):
    wins = sum(y and not x for x, y in zip(a, b, strict=True))
    losses = sum(x and not y for x, y in zip(a, b, strict=True))
    n = wins + losses
    p = 2 * sum(comb(n, k) for k in range(min(wins, losses) + 1)) / 2**n
    return dict(new=wins, lost=losses, two_sided_sign_p=min(1, p))


def count_counter(x, key):
    return sum(row.get(key, 0) for row in x.get("nat", []))


def group(rows):
    if rows[0]["case"].startswith("probe"):
        require(
            all(
                not x["peer_packets"]
                and x["redacted"]
                and x["owner_denied"] == 2
                and x["edited_member_denied"] == 4
                for x in rows
            ),
            "invalid probe",
        )
        return dict(
            trials=len(rows),
            diagnostics=len(rows) * 2,
            peer_packets=0,
            rejected=sum(x["owner_denied"] + x["edited_member_denied"] for x in rows),
            arrival_ttl=Counter(
                str(o.get("udp", {}).get("arrival_ttl"))
                for x in rows
                for o in x["observed"]
            ),
            filtering=Counter(
                o.get("udp", {}).get("filtering", "Unknown")
                for x in rows
                for o in x["observed"]
            ),
        )
    ready = [x for x in rows if x.get("ready")]
    ms = [x["first_us"] / 1000 for x in ready]
    opened = [x["open_us"] / 1000 for x in ready]
    echoes = [x["media"]["first_echo_us"] / 1000 for x in ready]
    steps = [s for x in rows for s in x.get("min_step_us", []) if s is not None]
    probes = [sum(x["counts"]) for x in rows if x.get("counts")]
    idle = [v for x in rows for v in x.get("idle_packets", [])]
    targets = [sum(x["target_ports"]) for x in rows if "target_ports" in x]
    result = dict(
        trials=len(rows),
        ready=len(ready),
        wilson95=wilson(len(ready), len(rows)),
        methods=Counter(x.get("outcome", x.get("method", "probe")) for x in rows),
        peak=max((max(x["peak"]) for x in rows if x.get("peak")), default=0),
        min_step_us=min(steps, default=None),
        max_candidate_total=max(
            (max(x["new_tuples"]) for x in rows if x.get("new_tuples")), default=0
        ),
        blocked_simultaneous=sum(count_counter(x, "no_simopen") for x in rows),
        expired_short_syn=sum(x.get("core", {}).get("expired", 0) for x in rows),
        max_sent_per_side=max(
            (max(x["max_sent_per_side"]) for x in rows if x.get("max_sent_per_side")),
            default=0,
        ),
        batches_with_cleared_rounds=sum(bool(x.get("cleared")) for x in rows),
        matched_rst=sum(count_counter(x, "matched_rst") for x in rows),
        received_rst=sum(count_counter(x, "reset_in") for x in rows),
        transient=sum(x.get("outcome") == "transient_state" for x in rows),
        retry_count=sum(max(x.get("rechecks", [0])) for x in rows),
        sent_per_arm=sum(probes),
        udp_probes=sum(
            v["udp_probes"] for x in rows for side in x.get("race", []) for v in side
        ),
        ready_without_tcp_candidates=sum(
            bool(x.get("race"))
            and all(n.get("sent", 0) == 0 and n.get("sent6", 0) == 0 for n in x["nat"])
            for x in ready
        ),
    )
    translated = [x for x in rows if "crossing" in x]
    if translated:
        result["translated"] = dict(
            trials=len(translated),
            inverse=sum(x["crossing"]["inverse"] > 0 for x in translated),
            inverse_without_ready=sum(
                x["crossing"]["inverse"] > 0 and not x["ready"] for x in translated
            ),
            coverage=[
                Counter(x["crossing"]["allocation"][i] for x in translated)
                for i in (0, 1)
            ],
        )
    guarded = [x for x in rows if any("reserve_pass" in n for n in x.get("nat", []))]
    if guarded:
        result["reserve"] = dict(
            trials=len(guarded),
            clipped=sum(bool(count_counter(x, "reserve_drop")) for x in guarded),
            blocked_syns=sum(count_counter(x, "reserve_drop") for x in guarded),
            max_unreplied=max(max(x["unreplied_peak"]) for x in guarded),
        )
        slots = [v for x in guarded for v in x.get("loads", []) if "offered" in v]
        if slots:
            result["reserve"].update(
                offered=sum(v["offered"] for v in slots),
                paused=sum(v["paused"] for v in slots),
                offered_hz_median=round(
                    statistics.median(v["offered_hz"] for v in slots), 3
                ),
                actual_hz_median=round(
                    statistics.median(v["actual_hz"] for v in slots), 3
                ),
            )
    samples = [x for x in rows if x.get("loads") and x.get("observed")]
    if samples:
        # Only the D and C lab allocators with unit step receive competing
        # allocations. A completed handshake does not certify its estimate.
        result["measured_steps"] = Counter(
            str(
                x["observed"][load["slot"]]["mapping"].get(
                    "step",
                    x["observed"][load["slot"]]["mapping"].get(
                        "cyclic_step", "unavailable"
                    ),
                )
            )
            for x in samples
            for load in x["loads"]
        )
        result["ready_with_wrong_step"] = sum(
            bool(x.get("ready"))
            and any(
                (x["observed"][load["slot"]].get("motion") or {}).get("step", 1) != 1
                for load in x["loads"]
            )
            for x in samples
        )
    if "while_alone" in rows[0]:
        result["offline"] = {
            k: sum(x["while_alone"][k] for x in rows) for k in rows[0]["while_alone"]
        }
    for name, data in (
        ("wall_all_ms", [x["elapsed_ms"] for x in rows]),
        ("admission_ms", ms),
        ("opening_ms", opened),
        ("first_echo_ms", echoes),
        ("batch_candidates", probes),
        ("load_hz", [x["load_hz"] for x in rows if "load_hz" in x]),
        ("idle_packets", idle),
        ("distinct_target_ports", targets),
    ):
        if data:
            result[name + "_median"] = round(statistics.median(data), 3)
    return result


def audit(row, folder, *, formal=False):
    cleanup = json.loads((folder / "cleanup.json").read_bytes())
    require(
        cleanup["released"] >= 5
        and all(
            cleanup.get(key) is True
            for key in (
                "veth_unchanged",
                "named_unchanged",
                "rules_unchanged",
                "parent_restored",
            )
        ),
        "failed cleanup",
    )
    if formal or "children" in cleanup:
        require(
            cleanup.get("children", -1) == cleanup.get("reaped", -2) >= 0
            and cleanup.get("forced_kills") == 0
            and cleanup.get("namespace_holders") == cleanup["released"] - 1,
            "missing process exit evidence or forced teardown",
        )
    require(max(row.get("peak", [0])) <= 256, "gateway cap")
    if row.get("case") == "moving-equal":
        require(
            len(row.get("nat", [])) == 2
            and all("reserve_pass" in n for n in row["nat"]),
            "missing admission records",
        )
    if any("reserve_pass" in n for n in row.get("nat", [])):
        require(
            len(row["nat"]) == len(row["unreplied_peak"]) == 2
            and max(row["unreplied_peak"]) <= 256
            and all(
                n["reserve_pass"] == min(RESERVE.get(row.get("case"), 248), n["open"])
                and n["open"] == n["reserve_drop"] + n["reserve_pass"]
                and 0 <= n.get("translated_open", 0) <= n["reserve_pass"]
                and n["cap"] == 0
                for n in row["nat"]
            ),
            "pre-conntrack reserve drift",
        )
    if row.get("case") in ("moving-50", "moving-equal") and "unreplied_peak" in row:
        require(
            len(row["unreplied_peak"]) == len(row["nat"]) == 2
            and max(row["unreplied_peak"]) <= 256
            and all(n["cap"] == 0 for n in row["nat"]),
            "competing load crossed gateway limit",
        )
        if formal and row.get("outcome") != "observation_deadline":
            require(
                sorted(v["slot"] for v in row.get("loads", [])) == [0, 1],
                "missing competing load evidence",
            )
        for load in row.get("loads", []):
            require(
                3 <= load["offered"] - load["paused"] <= load["offered"] <= 300
                and load["min_us"] >= 17000
                and 0 < load["actual_hz"] <= load["offered_hz"] <= 50.01,
                "invalid competing load accounting",
            )
    require(
        all(x <= 256 for x in row.get("new_tuples", [])), "combined candidate budget"
    )
    require(all(g is None or g >= 17000 for g in row.get("min_step_us", [])), "pacing")
    require(all(x <= 256 for x in row.get("counts", [])), "count")
    if "crossing" in row:
        x = row["crossing"]
        require(0 <= x["inverse"] <= min(x["unique"]), "impossible intersection")
        if row.get("ready") and row["carrier"] == "raw-ct1":
            require(x["inverse"] > 0, "unwitnessed TCP path")
    if row.get("ready"):
        data = row["media"]
        if formal and row.get("case") in {"pre-512", "pre-1024", "pre-2048"}:
            packets = row.get("idle_packets", [])
            require(
                row.get("offline_media") is True
                and row.get("idle_us", 0) >= 11_200_000
                and len(packets) == 2
                and min(packets) > 0
                and (row["arm"] == "A" or max(packets) < 15),
                "missing offline idle proof",
            )
        require(
            row["same_path"]
            and data["udp"] == data["tcp"] == 3
            and data["full_inner_bytes"] == 1280,
            "handoff incomplete",
        )
        require(
            row["authorization"][0] == row["authorization"][1] > 0,
            "missing authorization",
        )
    return cleanup["released"]


def expected(design):
    require(
        design["arms"] == ["A", "B"]
        and 1 <= design["trials"] <= 100
        and 0 <= design["start"] < 10000
        and 1 <= design["rounds"] <= 6,
        "not a paired trial design",
    )
    labels = set()
    for case in design["cases"]:
        for arm in design["arms"]:
            binary = "A" if use_m1(case, arm) else "B"
            require(design["binary"][case][arm] == binary, "changed comparison")
            for i in range(design["trials"]):
                label = f"{case}-{design['start']+i}-{arm}"
                require(label not in labels, "duplicate trial in design")
                labels.add(label)
    require(bool(labels), "empty design")
    return labels


def outcome_name(case, rounds):
    return case if rounds == 1 else f"{case}-{rounds}-rounds"


def campaign_keys(schedule):
    keys = set()
    names = set()
    for group in schedule:
        require(group["name"] not in names, "duplicate group")
        names.add(group["name"])
        for c in group["cases"]:
            case = outcome_name(c, group["rounds"])
            for seed in range(group["start"], group["start"] + group["trials"]):
                for arm in ("A", "B"):
                    key = (case, arm, seed)
                    require(key not in keys, "duplicate seed in campaign")
                    keys.add(key)
    return keys


def holm(cases):
    # Family-wise adjustment over all predeclared connection-rate comparisons.
    ordered = sorted(
        (s["two_sided_sign_p"], k) for k, s in cases.items() if "two_sided_sign_p" in s
    )
    adjusted = 0.0
    for index, (p, name) in enumerate(ordered):
        adjusted = max(adjusted, min(1, (len(ordered) - index) * p))
        cases[name]["holm_p"] = adjusted


def block_sign(differences):
    """Exact two-sided sign flip of whole seed blocks, conditional on magnitude."""
    require(bool(differences), "missing seed blocks")
    ways = Counter({0: 1})
    for d in differences:
        if d:
            updated = Counter()
            for value, count in ways.items():
                updated[value + d] += count
                updated[value - d] += count
            ways = updated
    threshold = abs(sum(differences))
    return sum(n for v, n in ways.items() if abs(v) >= threshold) / ways.total()


def by_seed(cases, schedule):
    # The schedule fixes each group and every seed before observation.
    # Directions using the same seed may share allocator permutations.
    results = {}
    for g in schedule:
        names = [outcome_name(c, g["rounds"]) for c in g["cases"]]
        if all(name.startswith("probe") for name in names):
            continue
        require(not any(name.startswith("probe") for name in names), "mixed endpoints")
        seeds = range(g["start"], g["start"] + g["trials"])
        scores = [
            [sum(cases[c][arm, seed]["ready"] for c in names) for arm in ("A", "B")]
            for seed in seeds
        ]
        diff = [b - a for a, b in scores]
        results[g["name"]] = dict(
            cases=names,
            pairs=len(scores) * len(names),
            A=sum(a for a, _ in scores),
            B=sum(b for _, b in scores),
            seeds=len(scores),
            improved=sum(d > 0 for d in diff),
            regressed=sum(d < 0 for d in diff),
            tied=diff.count(0),
            two_sided_sign_p=block_sign(diff),
        )
    holm(results)
    return results


def aggregate(roots, schedule=None):
    cases = defaultdict(dict)
    builds = None
    released = 0
    children = holders = confirmed = 0
    for root in roots:
        build = json.loads((root / "build.json").read_bytes())
        if schedule is not None:
            require(
                build.get("control") == "M1", "earlier-M2 ablations are independent"
            )
        if builds is None:
            builds = build
        require(build == builds, "do not mix builds")
        design = json.loads((root / "design.json").read_bytes())
        folders = sorted(p for p in root.iterdir() if p.is_dir())
        require(
            {p.name for p in folders} == expected(design), "missing or excess trials"
        )
        for path in folders:
            row = json.loads((path / "result.json").read_bytes())
            case, seed, arm = row["case"], row["seed"], row["arm"]
            require(
                path.name == f"{case}-{seed}-{arm}" and arm in ("A", "B"),
                "trial identity",
            )
            case = outcome_name(case, design["rounds"])
            require((arm, seed) not in cases[case], "duplicate trial")
            cases[case][arm, seed] = row
            released += audit(row, path, formal=schedule is not None)
            if schedule is not None and row.get("ready"):
                require(
                    row["media"].get("tcp_stream_bytes") == 1280
                    and row["media"].get("udp_payload_bytes") == 1252,
                    "formal multi-segment echo evidence required",
                )
            cleanup = json.loads((path / "cleanup.json").read_bytes())
            if "reaped" in cleanup:
                confirmed += 1
                children += cleanup["reaped"]
                holders += cleanup["namespace_holders"]
    require(bool(cases), "no measurements")
    if schedule is not None:
        actual = {(c, a, s) for c, rows in cases.items() for a, s in rows}
        require(campaign_keys(schedule) == actual, "campaign incomplete or changed")
    summary = {}
    for name, items in sorted(cases.items()):
        seeds = sorted({s for _, s in items})
        a, b = ([items[arm, i] for i in seeds] for arm in ("A", "B"))
        stats = dict(
            seeds=seeds,
            A=group(a),
            B=group(b),
            binary=[
                builds.get("control", "M1") if use_m1(name, r) else "M2"
                for r in ("A", "B")
            ],
        )
        if not name.startswith("probe"):
            stats.update(paired([x["ready"] for x in a], [x["ready"] for x in b]))
            common = [
                (x, y) for x, y in zip(a, b, strict=True) if x["ready"] and y["ready"]
            ]
            if common:
                change = [
                    round((y["first_us"] - x["first_us"]) / 1000, 3) for x, y in common
                ]
                stats["both_ready"] = len(common)
                stats["change_ms_median"] = round(statistics.median(change), 3)
                stats["faster_B"] = sum(x < 0 for x in change)
                opening = [
                    round((y["open_us"] - x["open_us"]) / 1000, 3) for x, y in common
                ]
                stats["opening_change_ms_median"] = round(statistics.median(opening), 3)
                stats["opening_sign"] = paired(
                    [t > 0 for t in opening], [t < 0 for t in opening]
                )
            resets = [
                count_counter(y, "matched_rst") - count_counter(x, "matched_rst")
                for x, y in zip(a, b, strict=True)
            ]
            stats["fewer_matched_rst_B"] = sum(v < 0 for v in resets)
        summary[name] = stats
    holm(summary)
    return dict(
        complete_campaign=schedule is not None,
        build=builds,
        released_netns=released,
        rows_with_process_ledger=confirmed,
        reaped_children=children,
        released_holders=holders,
        trials=sum(map(len, cases.values())),
        cases=summary,
        seed_blocks=by_seed(cases, schedule) if schedule is not None else {},
    )


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--campaign",
        type=Path,
        action="append",
        help="one design, repeat for a joint audit",
    )
    ap.add_argument("roots", nargs="+", type=Path)
    options = ap.parse_args()
    plan = (
        [g for p in options.campaign for g in json.loads(p.read_bytes())]
        if options.campaign
        else None
    )
    print(json.dumps(aggregate(options.roots, plan), ensure_ascii=False, indent=2))
