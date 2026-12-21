"""Interrupt the isolated lab and production endpoints at owned resource boundaries."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import signal
import sys
import tempfile

import matrix
import smoke
from scope import in_ns as run, require


def cancelled(root):
    g = matrix.Graph("probe", 460)
    child = None
    caught = False
    try:
        with g.network():
            child = g.spawn(
                [*g.core, sys.executable, "-B", "-c", "import time;time.sleep(20)"]
            )
            os.kill(os.getpid(), signal.SIGINT)
    except KeyboardInterrupt:
        caught = True
    require(caught and child.poll() is not None, "orphan after SIGINT")
    require(g.scope.audit and g.scope.audit["parent_restored"], "lab restore")
    smoke.dump(root / "interrupt-lab.json", g.scope.audit)
    return g.scope.audit


def abort(root, binaries, case):
    g = matrix.Graph(case, 461)
    out = root / ("interrupt-" + case)
    out.mkdir()
    arm = case == "pre"
    result = {}
    try:
        with g.network():
            with tempfile.TemporaryDirectory(dir=out) as tmp, smoke.coordinator(
                g, out, Path(tmp), binaries / "conwutun-coordinator"
            ) as (home, pin, _):
                g.background(out, fault_lookup=case == "igd")
                logs = [out / (s + ".log") for s in smoke.SIDES]
                jobs = []
                for i, log in enumerate(logs):
                    args = smoke.peer_args(
                        binaries / "conwu", g, home, pin, i, "nat-connect"
                    )
                    args += ["--tag", "m2-interrupt"]
                    args += ["--rounds", "pre-punch"] if arm else ["--auto-map"]
                    jobs.append(smoke.launch(g.scope, log, args))
                if arm:
                    smoke.wait_for(
                        lambda: all(smoke.events(log, "AUTHORIZED") for log in logs)
                        and max(matrix.counts(g)) >= 12,
                        jobs,
                    )
                    result["in_progress"] = matrix.counts(g)
                    require(
                        12 <= max(result["in_progress"]) <= 112,
                        "not an active pre-punch batch",
                    )
                elif case in ("pcp-no-ack", "pmp-no-ack"):
                    smoke.wait_for(
                        lambda: all(
                            "drop-reply"
                            in (out / f"gw{i}.log").read_text().splitlines()
                            for i in range(2)
                        ),
                        jobs,
                    )
                    require(
                        not any(smoke.events(log, "GATEWAY") for log in logs),
                        "lost reply unexpectedly trusted",
                    )
                    result["in_flight"] = True
                else:
                    smoke.wait_for(
                        lambda: all(smoke.events(log, "GATEWAY") for log in logs), jobs
                    )
                require(
                    not any(smoke.events(log, "READY") for log in logs),
                    "late interrupt",
                )
                smoke.stop(jobs)
                smoke.clean(g.ends)
                result["exit"] = [p.returncode for p in jobs]
                result["reclaimed"] = []
                for i, inner in enumerate(g.inner):
                    entries = run(
                        inner, "nft", "list", "set", "ip", "ct_alloc", "leases"
                    )
                    events = (out / f"gw{i}.log").read_text().splitlines()
                    require(
                        "30400" not in entries
                        and events.count("acquire") == events.count("revoke") == 1,
                        "leaked mapping",
                    )
                    if case == "igd":
                        require(
                            events.count("transient-lookup-fault") == 1
                            and events.count("GetSpecificPortMappingEntry") == 4
                            and events.count("DeletePortMapping") == 1,
                            "failed IGD retry",
                        )
                        result["lookup_retried"] = True
                    result["reclaimed"].append(1)
                require(
                    all(not smoke.events(p, "READY") for p in logs), "unexpected media"
                )
    finally:
        if g.scope.audit:
            result["cleanup"] = g.scope.audit
            smoke.dump(out / "cleanup.json", g.scope.audit)
    require(g.scope.audit and g.scope.audit["parent_restored"], "fixture cleanup")
    smoke.dump(out / "result.json", result)
    return result


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--bin", type=Path, required=True)
    ap.add_argument("--output", type=Path, required=True)
    opts = ap.parse_args()
    opts.output.mkdir(mode=0o700)
    files = [opts.bin / name for name in ("conwu", "conwutun-coordinator")]
    info = json.loads(run([], files[0], "build-info"))
    require(info["production"] and info["conwutun"] and not info["labApi"], "build")
    results = {
        "binaries": {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in files}
    }
    results["lab"] = cancelled(opts.output)
    for case in ("pcp", "pmp", "igd", "pcp-no-ack", "pmp-no-ack", "pre"):
        results[case] = abort(opts.output, opts.bin, case)
        print(case, results[case], flush=True)
    smoke.dump(opts.output / "summary.json", results)


if __name__ == "__main__":
    main()
