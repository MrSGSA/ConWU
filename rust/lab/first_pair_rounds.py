"""Controlled first-pair failures inside nat_first_pair's private namespaces."""
import json
import re
import time


def records(trial, side):
    data = trial.data / str(side)
    rows = []
    for name in ["conwu.log.jsonl.previous", "conwu.log.jsonl"]:
        path = data / name
        if path.exists():
            for line in path.read_text(encoding="utf-8").splitlines():
                try:
                    rows.append(json.loads(line))
                except json.JSONDecodeError:
                    continue  # The last record may still be in flight.
    return rows


def events(trial, side, marker):
    output = []
    for row in records(trial, side):
        text = row.get("text", "")
        if marker in text:
            fields = dict(re.findall(r"\b([A-Za-z][A-Za-z0-9]*)=(\S*)", text))
            fields["timestamp"] = row["timestamp"]
            output.append(fields)
    return output


def verify(lab, release, run, absent):
    class RoundTrial(lab.Trial):
        def network(self, side, identifier, action, **settings):
            if side == 1 and action == "join-compact" and absent:
                # The local API, guest and coordinator all stay available.
                lab.command(*self.ns(0, "nft", "-f", "-"), input=(
                    "table ip missing_host {\n chain control {\n type filter hook output priority -100;\n"
                    f" ip daddr {lab.HUB} tcp dport 1145 counter drop\n }}\n}}\n"))
            return super().network(side, identifier, action, **settings)

    name = "absent-host" if absent else "six-rounds"
    trial = RoundTrial(name, (3, 4), release, run)
    result = {"fixture": name, "passed": False, "first": {}}
    try:
        trial.setup()
        pin = trial.launch()
        blocked = not absent
        if blocked:
            rules = ("table ip pair_gap {\n chain peers {\n type filter hook forward priority -50;\n"
                     f" ip saddr {lab.WAN[0]} ip daddr {lab.WAN[1]} counter drop\n"
                     f" ip saddr {lab.WAN[1]} ip daddr {lab.WAN[0]} counter drop\n }}\n}}\n")
            lab.command(*trial.ns(2, "nft", "-f", "-"), input=rules)

        def advance():
            nonlocal blocked
            if blocked:
                transitions = events(trial, 2, "首配协调 ")
                if sum(row["stage"] == "guest_withdrawn" for row in transitions) == 5:
                    lab.command(*trial.ns(2, "nft", "delete", "table", "ip", "pair_gap"))
                    blocked = False

        started = time.monotonic()
        try:
            trial.pair("phantun", pin, result["first"], timeline=advance)
        except RuntimeError as error:
            if not absent or "未在预算内确认" not in str(error):
                raise
        if absent:
            failures = events(trial, 1, "reason=host_ack_timeout")
            if len(failures) != 1 or time.monotonic() - started > 65:
                raise RuntimeError("missing host did not exit within the first-pair budget")
            states = events(trial, 2, "首配协调 ")
            if any(x["stage"] == "round_started" for x in states) or not any(
                    x["stage"] == "withdraw_before_host_ack" for x in states):
                raise RuntimeError("missing host produced an unexplained or scheduled round")
            result["generation"] = failures[0]["generation"]
        else:
            transitions = events(trial, 2, "首配协调 ")
            scheduled = [x for x in transitions if x["stage"] == "round_started"]
            if len(scheduled) != 6 or len({r["round"] for r in scheduled}) != 6 or blocked:
                raise RuntimeError("expected six distinct scheduled rounds")
            if len({r["generation"] for r in scheduled}) != 6:
                raise RuntimeError("each guest retry must receive its own generation")
            def timeline():
                hosts = events(trial, 0, "首配主机启动 ")
                guests = events(trial, 1, "首配加入端 round=")
                workers = [events(trial, side, "首配工作器 carrier=phantun") for side in (0, 1)]
                rows = []
                for item in scheduled:
                    rid = item["round"]
                    def participant(entries):
                        return next((row for row in entries if row.get("round") == rid and
                                     row.get("generation") == item["generation"]), None)
                    acknowledgments = [e for e in transitions if e["stage"] == "host_confirmed"
                                       and e.get("generation") == item["generation"]]
                    summaries = [[e for e in side if e.get("round") == rid] for side in workers]
                    if not acknowledgments or not all((participant(hosts), participant(guests))) or not all(summaries):
                        return None
                    required = {"commands","reused","skipped","firstSyn","response","rst","timeout"}
                    if any(not required.issubset(s) or int(s["commands"]) == 0 for side in summaries for s in side):
                        raise RuntimeError("incomplete worker counters")
                    rows.append(dict(round=rid, generation=item["generation"], coordinator=item,
                                     host=participant(hosts), guest=participant(guests), workerSummaries=summaries))
                return rows
            result["timeline"] = lab.wait("three-party timeline and worker summaries", timeline, 58)
            if not result["first"].get("data"):
                raise RuntimeError("round six lacked bidirectional authenticated traffic")
        result["passed"] = True
    except Exception as error:
        result["error"] = lab.explain(error)
    finally:
        try:
            result["coordinatorTransitions"] = events(trial, 2, "首配协调 ")
            for side, label in enumerate(("host", "guest")):
                result[label + "Events"] = events(trial, side, "首配主机" if side == 0 else "首配加入端")
                result[label + "Workers"] = events(trial, side, "首配工作器 carrier=phantun")
            trial.collect("phantun", result)
        finally:
            result["namespacesCleaned"] = trial.close()
            result["passed"] &= result["namespacesCleaned"]
            lab.write_json(trial.evidence / "result.json", result)
    return result
