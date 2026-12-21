"""Exercise repeated use of one authenticated D path after its observer exits.

These supplementary pairs have their own seeds, never enter the main campaign,
and use the very same production-mode release binaries for both endpoints.
Outage injection is limited to the disposable graph's two forwarding edges.
"""

import argparse
from contextlib import ExitStack, contextmanager
import hashlib
import json
from pathlib import Path
import tempfile
import time

import matrix
import smoke
import topology as net
from scope import in_ns as run, require

TARGETS = ("warm", "warm-udp")
ARM = ("ordinary", "pre")
# Fixed at design time. Exercise both D profiles with and without blackouts.
GAPS = {**dict.fromkeys(range(6200, 6206), 16), 6206: 0, 6207: 44}
OFFSET = 6
FIRST = 44


def model(idle, gap):
    """Ideal timestamps in ms. Use the last acknowledged send, allowing 40 ms RTT."""
    period, expiry = (10000, 35000) if idle else (100, 8000)
    last = drops = 0
    for at in range(0, 70001, period):
        if at - last >= expiry:
            return dict(expired_ms=at, missed=drops)
        if OFFSET * 1000 <= at < (OFFSET + gap) * 1000:
            drops += 1
        else:
            last = at + 40
    return dict(expired_ms=None, missed=drops)


def design():
    return {
        "cases": TARGETS,
        "outage_at_s": OFFSET,
        "first_quiet_s": FIRST,
        "pairs": [
            {
                "seed": seed,
                "gap_s": gap,
                "profile": "d-fast" if seed % 2 == 0 else "d-stealth",
                "arms": ARM if seed % 2 == 0 else ARM[::-1],
                "predicted": {arm: model(arm == "pre", gap) for arm in ARM},
            }
            for seed, gap in GAPS.items()
        ],
    }


@contextmanager
def interruption(g):
    """Drop only peer traffic, with a separate counter for each private gateway."""
    g.check()
    drops = []
    with ExitStack() as stack:
        for i, gw in enumerate(g.gws):
            require(
                run(gw, "readlink", "/proc/self/ns/net").strip() in g.scope.ids,
                "not a disposable edge",
            )
            net.install(
                gw,
                f"""
table inet m2_gap {{
 chain cut {{
  type filter hook forward priority -40; policy accept;
  iifname "inside" ip daddr {g.wan[1-i]} counter drop
 }}
}}
""",
            )
            stack.callback(run, gw, "nft", "delete", "table", "inet", "m2_gap")
        yield drops
        for gw in g.gws:
            body = json.loads(run(gw, "nft", "-j", "list", "table", "inet", "m2_gap"))
            (count,) = [
                expr["counter"]["packets"]
                for entry in body["nftables"]
                if "rule" in entry
                for expr in entry["rule"]["expr"]
                if "counter" in expr
            ]
            require(count > 0, "outage not exercised")
            drops.append(count)


def evidence(logs, tcp, profile):
    for kind in ("ARMED", "AUTHORIZED", "ADMITTED", "READY"):
        require(all(len(smoke.events(p, kind)) == 1 for p in logs), "replaced session")
    require(
        len(
            {
                v["hash"]
                for k in ("ARMED", "AUTHORIZED")
                for v in smoke.process_events(logs, k)
            }
        )
        == 1,
        "unequal plan hashes",
    )
    a = smoke.process_events(logs, "ADMITTED")
    r = smoke.process_events(logs, "READY")
    require(
        all(
            m["auth"] == "KK" and m["carrier"] == ("raw-ct1" if tcp else "udp-ct1")
            for m in a
        ),
        "wrong carrier",
    )
    require(all(m["profile"] == profile for m in r), "profile changed")
    ids = {m["pid"] for m in a} | {m["sid"] for m in r}
    require(len(ids) == 1, "path changed")
    return ids.pop()


def reuse(g, out, home, owner, folder, observer, arm, plan):
    tcp = g.case == "warm"
    low = arm == "pre"
    profile = plan["profile"]
    jobs = []
    logs = [out / (s + ".log") for s in smoke.SIDES]
    for i, log in enumerate(logs):
        args = smoke.peer_args(folder / "conwu", g, home, owner, i, "nat-connect")
        args += ["--tag", "m2-resume", "--seconds", "150", "--profile", profile]
        if low:
            args += ["--rounds", "pre-punch"]
        jobs.append(smoke.launch(g.scope, log, args))
    smoke.wait_for(
        lambda: all(smoke.events(log, "READY") for log in logs), jobs, timeout=16
    )
    sid = evidence(logs, tcp, profile)
    links = smoke.tun(g.ends)
    _, keys = matrix.media_state(g, tcp)
    require(all(len(state) == 1 for state in keys), "missing original mapping")
    stamp = time.monotonic()
    smoke.stop([observer])
    require(observer.returncode == 0, "observer active")
    result = dict(
        case=g.case, seed=g.seed, profile=profile, arm=arm, observer_offline=True
    )
    matrix.verify_pacing(logs, result)
    require(
        0 < min(result["new_tuples"]) <= max(result["new_tuples"]) <= 2,
        "unexpected scope",
    )

    def sent():
        require(all(p.poll() is None for p in jobs), "premature exit")
        return [r["sent" if tcp else "sent_udp"] for r in g.read()["nat"]]

    def later(seconds):
        time.sleep(seconds)
        return sent()

    def diff(before, after):
        return [b - a for a, b in zip(before, after, strict=True)]

    def echo(index):
        record = smoke.traffic(g.scope, g.ends, out, f"media-{index}")
        require(
            evidence(logs, tcp, profile) == sid and smoke.tun(g.ends) == links,
            "new path on reuse",
        )
        require(matrix.media_state(g, tcp)[1] == keys, "mapping replaced")
        require(
            not any(g.read()["core"][k] for k in ("oversize", "frag4", "frag6")), "MTU"
        )
        return record

    begin = sent()
    at = stamp + OFFSET
    require(time.monotonic() < at, "observer shutdown was too slow")
    time.sleep(max(0, at - time.monotonic()))
    start = time.monotonic()
    gap = plan["gap_s"]
    exit_times = [None, None]
    if gap:
        with interruption(g) as drops:
            cut = time.monotonic()
            while time.monotonic() - cut < gap:
                for i, p in enumerate(jobs):
                    if exit_times[i] is None and p.poll() is not None:
                        exit_times[i] = round((time.monotonic() - start) * 1000)
                time.sleep(0.05)
        result.update(drops=drops, cut_ms=round((time.monotonic() - start) * 1000))
    predicted = plan["predicted"][arm]
    if any(p.poll() is not None for p in jobs):
        require(all(p.poll() in (1, 2) for p in jobs), "asymmetric exit")
        require(
            all(
                "no authenticated echo" in p.read_text()
                and "panicked" not in p.read_text()
                for p in logs
            ),
            "unexpected exit cause",
        )
        require(
            all(v is not None for v in exit_times)
            and evidence(logs, tcp, profile) == sid,
            "missing expiry evidence",
        )
        result.update(resumed=False, expiry_ms=exit_times)
    else:
        time.sleep(max(0, stamp + FIRST - time.monotonic()))
        end = sent()
        result["first_quiet_packets"] = diff(begin, end)
        one = echo(1)
        a = sent()
        b = later(12)
        c = later(11.2)
        result.update(after_activity=diff(a, b), second_quiet_packets=diff(b, c))
        two = echo(2)
        smoke.stop(jobs)
        summary = smoke.summaries(logs)
        require(
            all(s["sid"] == sid and s["profile"] == profile for s in summary),
            "different final session",
        )
        require(
            min(result["after_activity"]) > 100,
            "activity did not restore fast liveness",
        )
        require(
            all(0 < n < 16 if low else n > 100 for n in result["second_quiet_packets"]),
            "wrong idle cadence",
        )
        result.update(resumed=True, echoes=[one, two])
    require(
        result["resumed"] == (predicted["expired_ms"] is None),
        "unexpected liveness result",
    )
    result["elapsed_ms"] = round((time.monotonic() - stamp) * 1000)
    return result


def run_pair(folder, root, case, plan):
    for arm in plan["arms"]:
        seed = plan["seed"]
        graph = matrix.Graph(case, seed, arm == "ordinary")
        out = root / f"{case}-{seed}-{arm}"
        out.mkdir()
        try:
            with graph.network():
                with tempfile.TemporaryDirectory(dir=out) as tmp, smoke.coordinator(
                    graph,
                    out,
                    Path(tmp),
                    folder / "conwutun-coordinator",
                    udp=case == "warm-udp",
                ) as (home, owner, observer):
                    result = reuse(graph, out, home, owner, folder, observer, arm, plan)
                    smoke.clean(graph.ends)
        finally:
            if graph.scope.audit:
                smoke.dump(out / "cleanup.json", graph.scope.audit)
        require(
            graph.scope.audit and not graph.scope.audit["forced_kills"], "unclean trial"
        )
        smoke.dump(out / "result.json", result)
        print(case, seed, arm, result["resumed"], result["elapsed_ms"], flush=True)


def audit(root):
    from statistics import median
    import summary

    def read(path):
        require(path.is_file() and not path.is_symlink(), "missing evidence")
        return json.loads(path.read_bytes())

    pins = None
    totals = dict(ns=0, children=0, holders=0, trials=0)
    rows = []
    expected = {f"{case}-{seed}" for case in TARGETS for seed in GAPS}
    require(
        {d.name for d in root.iterdir() if d.is_dir()} == expected,
        "missing or additional blackout pairs",
    )
    for case in TARGETS:
        for plan in json.loads(json.dumps(design()))["pairs"]:
            prefix = f"{case}-{plan['seed']}"
            batch = root / prefix
            require(read(batch / "design.json") == plan, "changed design")
            build = read(batch / "build.json")
            if pins is None:
                pins = build
            require(
                build == pins and set(pins) == {"conwu", "conwutun-coordinator"},
                "mixed builds",
            )
            require(
                {p.name for p in batch.iterdir() if p.is_dir()}
                == {f"{prefix}-{a}" for a in ARM},
                "unexpected arm",
            )
            for arm in ARM:
                folder = batch / f"{prefix}-{arm}"
                row = read(folder / "result.json")
                clean = read(folder / "cleanup.json")
                totals["ns"] += summary.audit(row, folder, formal=True)
                totals["children"] += clean["reaped"]
                totals["holders"] += clean["namespace_holders"]
                totals["trials"] += 1
                require(
                    row["case"] == case
                    and row["arm"] == arm
                    and row["seed"] == plan["seed"]
                    and row["profile"] == plan["profile"]
                    and row["observer_offline"],
                    "trial identity",
                )
                require(
                    row["resumed"] == (plan["predicted"][arm]["expired_ms"] is None),
                    "model mismatch",
                )
                if plan["gap_s"]:
                    require(
                        0 <= row["cut_ms"] - plan["gap_s"] * 1000 < 2000
                        and min(row["drops"]) > 0,
                        "missing timed disruption",
                    )
                if row["resumed"]:
                    require(
                        len(row["echoes"]) == 2
                        and all(
                            d["udp"] == d["tcp"] == 3
                            and d["full_inner_bytes"] == d["tcp_stream_bytes"] == 1280
                            and d["udp_payload_bytes"] == 1252
                            for d in row["echoes"]
                        ),
                        "incomplete bursts",
                    )
                    require(
                        min(row["after_activity"]) > 100 and row["elapsed_ms"] >= 67000,
                        "missing active/quiet transition",
                    )
                    require(
                        all(
                            0 < n < 16 if arm == "pre" else n > 100
                            for n in row["second_quiet_packets"]
                        ),
                        "unexpected quiet period",
                    )
                else:
                    require(
                        len(row["expiry_ms"]) == 2
                        and all(0 < v < row["cut_ms"] for v in row["expiry_ms"]),
                        "missing liveness expiry",
                    )
                rows.append(row)
    by_case = {}
    for case in TARGETS:
        subset = [r for r in rows if r["case"] == case and GAPS[r["seed"]] == 16]
        by_case[case] = summary.paired(
            *[[r["resumed"] for r in subset if r["arm"] == a] for a in ARM]
        )
    summary.holm(by_case)

    def stats(values):
        return dict(
            n=len(values), low=min(values), median=median(values), high=max(values)
        )

    return dict(
        binaries=pins,
        totals=totals,
        recovery=by_case,
        closed_ms={
            a: stats(
                [
                    v
                    for r in rows
                    if not r["resumed"] and r["arm"] == a
                    for v in r["expiry_ms"]
                ]
            )
            for a in ARM
        },
        quiet={
            a: stats(
                [
                    v
                    for r in rows
                    if r["resumed"] and r["arm"] == a
                    for v in r["second_quiet_packets"]
                ]
            )
            for a in ARM
        },
        resumed_us=[
            stats(
                [
                    r["echoes"][index]["first_echo_us"]
                    for r in rows
                    if r["resumed"] and r["arm"] == "pre"
                ]
            )
            for index in range(2)
        ],
        trials=rows,
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path)
    parser.add_argument("--case", choices=TARGETS)
    parser.add_argument("--seed", type=int, choices=GAPS)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--audit", type=Path)
    args = parser.parse_args()
    if args.audit:
        require(
            sum(bool(v) for v in vars(args).values()) == 1,
            "audit takes only the results directory",
        )
        print(json.dumps(audit(args.audit), indent=2))
        return
    spec = design()
    if not any(vars(args).values()):
        print(json.dumps(spec, indent=2))
        return
    require(
        args.output and args.seed and args.bin and args.case,
        "supply a complete pair specification",
    )
    folder = args.bin.resolve(strict=True)
    info = json.loads(run([], folder / "conwu", "build-info"))
    require(
        info["production"] and not info["labApi"] and info["conwutun"],
        "production M2 only",
    )
    root = args.output.resolve()
    root.mkdir(mode=0o700)
    smoke.dump(
        root / "build.json",
        {
            name: hashlib.sha256((folder / name).read_bytes()).hexdigest()
            for name in ("conwu", "conwutun-coordinator")
        },
    )
    plan = next(v for v in spec["pairs"] if v["seed"] == args.seed)
    smoke.dump(root / "design.json", plan)
    run_pair(folder, root, args.case, plan)


if __name__ == "__main__":
    main()
