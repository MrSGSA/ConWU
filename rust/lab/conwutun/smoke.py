"""Exercise release binaries in an anonymous Linux network graph.

Run with Python 3.12+, iproute2, nft, CAP_SYS_ADMIN, CAP_NET_ADMIN and CAP_NET_RAW.
No target, local interface name or extra binary arguments can be supplied.
"""

import argparse
from contextlib import ExitStack, contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import sys
import tempfile
import time

import topology as net
from scope import Scope, in_ns as run, require

BASE = "https://private.invalid:24443/owner/stream"
SIDES = ("client", "server")
VIP = ("10.233.0.2", "10.233.0.1")
DIRECT = ("d-fast", "d-stealth", "udp", "t-dual")
UDP = (47998, 47999, 48000)
TCP = (47984, 47989, 48010)


def template(name):
    directory = Path(__file__).resolve().parents[2] / "deploy" / "conwutun"
    return json.loads((directory / (name + ".example.json")).read_bytes())


def dump(path, obj):
    with path.open("x", encoding="utf-8") as file:
        json.dump(obj, file, ensure_ascii=False, indent=2)
        file.write("\n")


def events(path, kind):
    return [
        json.loads(line.split(" ", 1)[1])
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.startswith(kind + " ") and line.endswith("}")
    ]


def wait_for(check, jobs, timeout=12):
    deadline = time.monotonic() + timeout
    while not check():
        require(time.monotonic() < deadline, "watchdog expired")
        require(
            all(p.poll() is None for p in jobs),
            "process exited early, check individual logs",
        )
        time.sleep(0.025)


def launch(scope, path, args, *, pass_fds=()):
    with path.open("xb") as log:
        return scope.spawn(args, stdout=log, stderr=log, pass_fds=pass_fds)


def stop(jobs):
    for p in jobs:
        if p.poll() is None:
            p.send_signal(signal.SIGINT)
    for p in jobs:
        require(p.wait(timeout=9) == 0, "unclean exit")


# Real IP packets go through TUN. Cover all three host TCP ports and video,
# control and audio. 1252 UDP payload + 28 header bytes fills the inner MTU.
# For TCP transfer 1280 stream bytes, forcing multiple segments. A single
# recv is not guaranteed to return the whole application write.
ECHO = """
import socket,sys
from contextlib import ExitStack
with ExitStack() as stack:
 servers=[]
 for port in (47998,47999,48000,47984,47989,48010):
    s=stack.enter_context(socket.socket(type=socket.SOCK_DGRAM if port in (47998,47999,48000) else socket.SOCK_STREAM))
    s.settimeout(10)
    s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
    s.bind(("10.233.0.1",port))
    if s.type==socket.SOCK_STREAM:s.listen(1)
    servers.append(s)
 print("echo",flush=True)
 for s in servers:
    if s.type==socket.SOCK_DGRAM:
        data,peer=s.recvfrom(2048)
        assert len(data)==1252 and peer[0]=="10.233.0.2"
        s.sendto(data,peer)
    else:
        c,peer=s.accept()
        with c:
            c.settimeout(4)
            assert peer[0]=="10.233.0.2"
            with c.makefile("rb") as stream:
                payload=stream.read(1280)
            assert len(payload)==1280
            c.sendall(payload)
"""


@contextmanager
def guest_socket(udp):
    # Linux can assign either protected management port on bind(0). Keep a
    # rejected socket bound until a legal source is chosen. No packet has
    # been sent at this point. Never retry a lost application echo.
    with ExitStack() as held:
        for _ in range(3):
            kind = socket.SOCK_DGRAM if udp else socket.SOCK_STREAM
            sock = held.enter_context(socket.socket(type=kind))
            sock.bind((VIP[0], 0))
            port = sock.getsockname()[1]
            if port >= 1024 and port not in (47990, 48290):
                yield sock
                return
        raise RuntimeError("no permitted ephemeral media port")


def traffic(scope, ends, out, label="media"):
    log = out / (label + ".log")
    echo = launch(scope, log, [*ends[1], sys.executable, "-B", "-c", ECHO])
    wait_for(lambda: "echo" in log.read_text(), [echo])
    first_echo_us = None
    for port in UDP + TCP:
        udp = port in UDP
        with guest_socket(udp) as s:
            s.settimeout(4)
            s.connect((VIP[1], port))
            payload = os.urandom(1252 if udp else 1280)
            start = time.monotonic_ns()
            s.sendall(payload)
            if udp:
                received = s.recv(2048)
            else:
                with s.makefile("rb") as stream:
                    received = stream.read(len(payload))
            require(received == payload, "echo mismatch")
            if first_echo_us is None:
                first_echo_us = (time.monotonic_ns() - start) // 1000
    require(echo.wait(timeout=2) == 0, "media verification failed")
    return dict(
        udp=len(UDP),
        tcp=len(TCP),
        full_inner_bytes=1280,
        first_echo_us=first_echo_us,
        udp_payload_bytes=1252,
        tcp_stream_bytes=1280,
    )


def tun(ends):
    links = []
    for i, end in enumerate(ends):
        devices = json.loads(run(end, "ip", "-j", "link"))
        (nic,) = [r for r in devices if r["ifname"].startswith("ct1")]
        (route,) = json.loads(run(end, "ip", "-j", "route", "get", VIP[1 - i]))
        require(
            nic["mtu"] == 1280
            and route["dev"] == nic["ifname"]
            and route["prefsrc"] == VIP[i],
            "wrong TUN",
        )
        links.append((nic["ifname"], nic["ifindex"]))
    return links


def clean(ends):
    for end in ends:
        require(
            not any(
                n["ifname"].startswith("ct1")
                for n in json.loads(run(end, "ip", "-j", "link"))
            ),
            "TUN left behind",
        )
        require(
            not run(end, "nft", "list", "ruleset").strip(), "endpoint rule left behind"
        )
        require(
            len(run(end, "cat", "/proc/net/packet").splitlines()) == 1,
            "AF_PACKET socket left behind",
        )


def process_events(logs, kind):
    return [events(log, kind)[-1] for log in logs]


def summaries(logs):
    items = process_events(logs, "SUMMARY")
    require(all(s["leases"] == 0 for s in items), "unreturned buffer lease")
    return items


@contextmanager
def coordinator(g, out, cfg, service, *, udp=False):
    g.check()
    provisioning = template("provision")
    require(
        provisioning["observerPort"] == 24501 and provisioning["port"] == net.PORT,
        "template ports",
    )
    provisioning.update(
        coordinator=BASE, observers=g.obs, sources=g.local, lifetimeHours=1
    )
    provisioning.pop("udpObserverPort", None)
    provisioning.pop("localPair", None)
    if getattr(g, "allow_local", False):
        provisioning["localPair"] = True
    if udp:
        provisioning["udpObserverPort"] = 24511
    if g.dual:
        provisioning["ipv6"] = dict(
            observer=net.OBSERVER6, client=net.V6[0], server=net.V6[1]
        )
    path = cfg / "provision.json"
    dump(path, provisioning)
    home = cfg / "roles"
    issued = run([], service, "issue", "--config", path, "--dir", home)
    pin = json.loads(issued.removeprefix("ISSUED "))["owner"]
    check_args = [service, "check", "--service", home / "service.json", "--owner"]
    require(
        run([], *check_args, pin).startswith("VALID "), "offline service check failed"
    )
    wrong = subprocess.run([*check_args, "invalid"], capture_output=True, timeout=3)
    require(wrong.returncode != 0, "offline check accepted incorrect pin")
    log = out / "coordinator.log"
    p = launch(
        g.scope,
        log,
        [*g.core, service, "serve", "--service", home / "service.json", "--owner", pin],
    )
    wait_for(lambda: "LISTENING " in log.read_text(), [p])
    try:
        yield home, pin, p
    finally:
        stop([p])


def peer_args(exe, g, home, pin, i, action):
    return [
        *g.ends[i],
        exe,
        action,
        "--coordinator",
        BASE,
        "--member",
        home / (SIDES[i] + ".json"),
        "--owner",
        pin,
    ]


def probe(g, home, pin, exe, out):
    reports = []
    # A valid owner string alone cannot authorize an edited directory, a
    # substituted member key, or a different role. Use no trial packets.
    original = (home / "client.json").read_bytes()
    other = json.loads((home / "server.json").read_bytes())
    for change in ("authority", "directory", "member_key", "role"):
        cfg = json.loads(original)
        directory = cfg["public"]["directory"]
        if change == "authority":
            directory["nat"]["candidateAuthority"] = False
        elif change == "directory":
            directory["revision"] = str(int(directory["revision"]) + 1)
        elif change == "member_key":
            cfg["private"] = other["private"]
        edited = home / ("bad-" + change + ".json")
        dump(edited, cfg)
        args = peer_args(exe, g, home, pin, 0, "nat-probe")
        args[args.index("--member") + 1] = edited
        bad = subprocess.run(
            [*args, "--role", "server" if change == "role" else "client", "--json"],
            text=True,
            timeout=4,
            capture_output=True,
        )
        report = json.loads(bad.stdout)
        require(
            bad.returncode != 0
            and not report["authenticated"]
            and report["mapping"] is None
            and all(
                v not in bad.stdout + bad.stderr
                for v in (pin, cfg["private"], *g.local, *g.obs)
            ),
            "altered member admitted or exposed",
        )

    for i in range(2):
        args = peer_args(exe, g, home, pin, i, "nat-probe")
        wrong = subprocess.run(
            [*args[:-1], "wrong"], capture_output=True, text=True, timeout=5
        )
        require(
            wrong.returncode != 0 and not json.loads(wrong.stdout)["authenticated"],
            "owner bypass",
        )
        p = subprocess.run(
            [*args, *(["--json"] if i else [])],
            capture_output=True,
            text=True,
            timeout=9,
        )
        require(p.returncode == 0, "nat-probe failed: " + p.stderr)
        data = json.loads(p.stdout)
        if i:
            require(not p.stderr, "unexpected text in JSON-only mode")
        else:
            # M1 printed NAT for the sole TCP flight. M2 identifies the
            # protocol and reports the independent UDP witness separately.
            name = "NAT"
            if "tcp_available" in data:
                name = "TCP" if data["tcp_available"] else "UDP"
            require(
                p.stderr.startswith(f"{name} {data['mapping']['kind']}，六点观测 ")
                and "双向签名调度未启动。" in p.stderr,
                "human probe report and mapping disagree",
            )
            if "udp" in data:
                udp = data["udp"]
                require(
                    f"UDP {udp['mapping']}，过滤 {udp['filtering']}，" in p.stderr,
                    "missing UDP witness in human report",
                )
        require(
            not any(
                s in p.stdout + p.stderr
                for s in (
                    *g.local,
                    *g.obs,
                    *g.public[0],
                    *g.public[1],
                    *net.V6,
                    pin,
                    BASE,
                )
            ),
            "probe exposed identity",
        )
        require(
            data["authenticated"]
            and not data["candidate_authority"]
            and len(data["samples"]) == 6,
            "not read-only",
        )
        reports.append(data)
    counts = g.read()["nat"]
    require(not any(row["sent"] for row in counts), "diagnostic sent a peer packet")
    dump(out / "reports.json", reports)
    return dict(
        mappings=[d["mapping"]["kind"] for d in reports],
        peer_packets=0,
        owner_denied=2,
        edited_member_denied=4,
        redacted=True,
    )


def tracked(g):
    result = []
    for rows in net.established(g):
        require(len(rows) == 1, "expected a single established peer tuple")
        result.append(re.findall(r"(?:src|dst|sport|dport)=\S+", rows[0]))
    return result


def authorized(g, home, pin, exe, out):
    logs = [out / (s + ".log") for s in SIDES]
    jobs = []
    start = time.monotonic()
    for i, log in enumerate(logs):
        if i == 1:
            args = peer_args(exe, g, home, pin, i, "nat-connect") + [
                "--tag",
                "m1-smoke",
                "--seconds",
                "40",
            ]
        else:
            conf = home / "desktop.json"
            dump(
                conf,
                dict(
                    pathSelection="conwutun-only",
                    conwutun=dict(
                        role=SIDES[i],
                        credential="client.json",
                        connection=dict(
                            mode="coordinator", owner=pin, baseUrl=BASE, tag="m1-smoke"
                        ),
                        seconds=40,
                    ),
                ),
            )
            args = [*g.ends[i], exe, "conwutun", "--config", conf]
        jobs.append(launch(g.scope, log, args))
    peaks = [0, 0]
    while True:
        elapsed = time.monotonic() - start
        require(elapsed < 24, "peer deadline")
        peaks = list(map(max, peaks, map(len, net.peer_entries(g))))
        require(max(peaks) <= 256, "gateway cap")
        if all(events(p, "READY") for p in logs) or all(
            p.poll() is not None for p in jobs
        ):
            break
        time.sleep(0.10)
    first = g.read()
    gateways = first["nat"]
    require(not any(r["cap"] for r in gateways), "gateway rate limit hit")
    observation = process_events(logs, "OBSERVED")
    verdict = dict(
        elapsed_ms=round(elapsed * 1000),
        peak=peaks,
        mappings=[o["mapping"]["kind"] for o in observation],
        syn=[r["open"] for r in gateways],
        syn6=[r.get("open6", 0) for r in gateways],
    )
    if g.case in net.NEGATIVE:
        require(all(p.returncode != 0 for p in jobs), "negative exit")
        require(elapsed < 6, "refusal exceeded the peer-wait window")
        require(
            not any(
                events(p, k)
                for p in logs
                for k in ("ARMED", "AUTHORIZED", "READY", "BATCH")
            ),
            "negative was scheduled",
        )
        declined = process_events(logs, "DECLINED")
        require(declined[0]["hash"] == declined[1]["hash"], "refusal hash mismatch")
        reason = net.NEGATIVE[g.case]
        require(
            all(
                item["reason"] == reason and item["syn"] == 0
                for item in process_events(logs, "STOP")
            ),
            "signed refusal",
        )
        require(
            max(peaks) == 0
            and not any(r["sent"] or r.get("sent6", 0) for r in gateways),
            "negative peer packet",
        )
        return dict(**verdict, reason=reason, peer_packets=0)
    plans = process_events(logs, "ARMED")
    permits = process_events(logs, "AUTHORIZED")
    require(len({p["hash"] for p in plans + permits}) == 1, "H mismatch")
    require(
        all(p["candidate_authority"] and p["max_pending"] == 256 for p in permits),
        "authority not verified",
    )
    require(all(p["decision"]["fixture"] is False for p in plans), "fixture grant")
    prefer_v6 = g.case == "dual"
    admitted = process_events(logs, "ADMITTED")
    ready = process_events(logs, "READY")
    require(
        len({a["pid"] for a in admitted} | {r["sid"] for r in ready}) == 1,
        "handoff reopened path",
    )
    require(
        all(
            a["auth"] == "KK" and a["family"] == (6 if prefer_v6 else 4)
            for a in admitted
        ),
        "path authentication",
    )
    require(
        all(r["profile"] == "d-fast" and r["max_inner_record"] == 1280 for r in ready),
        "profile or MTU",
    )
    if g.dual:
        verdict["ipv6_observed"] = [o["ipv6_observed"] for o in observation]
        require(verdict["ipv6_observed"] == [True, prefer_v6], "invalid IPv6 evidence")
    if g.case == "v6-missing":
        require(
            not any(r["sent6"] for r in gateways) and all(r["open"] for r in gateways),
            "missing IPv6 receipt allowed peer traffic",
        )
    if prefer_v6:
        require(
            verdict["mappings"] == ["SmallPoolMultiIp", "Eim"]
            and all(r["sent"] == 0 and r["open6"] for r in gateways),
            "dual stack preference",
        )
    if g.case == "e512":
        require(
            verdict["mappings"] == ["Eim", "PbaRandom"]
            and observation[1]["mapping"]["block_width"] == 512,
            "wrong allocation",
        )
    if plans[0]["decision"].get("batch"):
        verdict["candidate_counts"] = []
        verdict["minimum_step_us"] = []
        for batch in process_events(logs, "BATCH"):
            times = batch["sent_us"]
            gaps = [b - a for a, b in zip(times, times[1:])]
            require(
                0 < len(times) <= 256 and all(gap >= 17000 for gap in gaps), "pacing"
            )
            verdict["candidate_counts"].append(len(times))
            verdict["minimum_step_us"].append(min(gaps, default=None))
    for i, end in enumerate(g.ends):
        for ip in [*g.public[1 - i], *([net.V6[1 - i]] if g.dual else [])]:
            require(
                not run(
                    end,
                    "ss",
                    "-Hnt",
                    "state",
                    "established",
                    "dst",
                    f"[{ip}]" if ":" in ip else ip,
                ).strip(),
                "parallel TCP path",
            )
    links = tun(g.ends)
    pair = tracked(g)
    data = traffic(g.scope, g.ends, out)
    require(pair == tracked(g) and links == tun(g.ends), "tuple or adapter changed")
    require(
        not any(g.read()["core"][key] for key in ("oversize", "frag4", "frag6")),
        "fragmented or oversized",
    )
    stop(jobs)
    require(
        all(s["sid"] == ready[0]["sid"] for s in summaries(logs)),
        "mismatched closing path",
    )
    return dict(
        **verdict,
        authority=True,
        method=admitted[0]["method"],
        family=admitted[0]["family"],
        same_path=True,
        profile="d-fast",
        media=data,
    )


def signed(case, seed, exe, service, out):
    graph = net.Graph("dual" if case == "probe" else case, seed)
    try:
        with graph.network() as g:
            with tempfile.TemporaryDirectory(dir=out) as tmp, coordinator(
                g, out, Path(tmp), service
            ) as (home, pin, _):
                result = (probe if case == "probe" else authorized)(
                    g, home, pin, exe, out
                )
                clean(g.ends)
    finally:
        if graph.scope.audit:
            dump(out / "cleanup.json", graph.scope.audit)
    return result


def direct(profile, exe, out):
    scope = Scope()
    try:
        with scope.network(), tempfile.TemporaryDirectory(dir=out) as tmp:
            ends = ([], scope.fresh())
            v6 = profile == "d-stealth"
            pair = (
                ("2001:db8:aa::1", "2001:db8:aa::2")
                if v6
                else ("10.99.1.1", "10.99.1.2")
            )
            for end in ends:
                require(
                    len(json.loads(run(end, "ip", "-j", "link"))) == 1,
                    "unexpected link",
                )
                run(end, "ip", "link", "set", "lo", "up")
            net.wire([], "ctleft", pair[0], ends[1], "ctright", pair[1], v6)
            for end in ends:
                for fam in ("-4", "-6"):
                    require(
                        not run(end, "ip", fam, "route", "list", "default").strip(),
                        "unexpected route",
                    )
            credential = Path(tmp) / "ct-pair.key"
            credential.write_text(run([], exe, "conwutun", "keygen"))
            logs = [out / (s + ".log") for s in SIDES]
            jobs = []

            def addr(i):
                return ("[" + pair[i] + "]" if v6 else pair[i]) + ":30400"

            for i in (1, 0):
                cfg = Path(tmp) / (SIDES[i] + ".json")
                settings = template("direct-" + SIDES[i])
                spec = settings["conwutun"]
                require(
                    spec["credential"] == credential.name
                    and spec["role"] == SIDES[i]
                    and spec["profile"] == "d-fast",
                    "direct template",
                )
                spec["connection"].update(local=addr(i), peer=addr(1 - i))
                if profile != "d-fast":
                    spec["profile"] = profile
                dump(cfg, settings)
                jobs.append(
                    launch(scope, logs[i], [*ends[i], exe, "conwutun", "--config", cfg])
                )
                if i:
                    wait_for(lambda: "LISTENING " in logs[i].read_text(), jobs)
            wait_for(lambda: all(events(p, "READY") for p in logs), jobs)
            ready = process_events(logs, "READY")
            require(all(r["profile"] == profile for r in ready), "unexpected profile")
            links = tun(ends)
            data = traffic(scope, ends, out)
            require(links == tun(ends), "unstable TUN")
            if profile == "d-fast":
                # Only the client exits. The server must retain the same kernel
                # device throughout the outage and the next authenticated path.
                stop([jobs.pop()])
                clean([ends[0]])
                wait_for(lambda: logs[1].read_text().count("LISTENING ") >= 2, jobs)
                original = links[1]
                waiting = json.loads(
                    run(ends[1], "ip", "-j", "link", "show", "dev", original[0])
                )
                require(
                    waiting[0]["ifindex"] == original[1], "TUN recreated during outage"
                )
                logs[0] = out / "client-new.log"
                jobs.append(
                    launch(
                        scope,
                        logs[0],
                        [exe, "conwutun", "--config", Path(tmp) / "client.json"],
                    )
                )
                wait_for(
                    lambda: events(logs[0], "READY")
                    and len(events(logs[1], "READY")) == 2,
                    jobs,
                )
                second = process_events(logs, "READY")
                require(
                    second[0]["sid"] == second[1]["sid"] != ready[0]["sid"],
                    "stale path during retry",
                )
                require(tun(ends)[1] == original, "TUN changed during reconnection")
                traffic(scope, ends, out, "reconnect")
                data["reconnected_same_ifindex"] = True
            stop(jobs)
            end = summaries(logs)
            if profile == "t-dual":
                require(
                    all(
                        len(s["raw"]["lanes"]) == 2
                        and all(l["rx"] and l["tx"] for l in s["raw"]["lanes"])
                        for s in end
                    ),
                    "inactive lane",
                )
            clean(ends)
    finally:
        if scope.audit:
            dump(out / "cleanup.json", scope.audit)
    return dict(profile=profile, family=6 if v6 else 4, media=data)


def blacklist(exe, service, out):
    """Exercise parsing before key access and signing in an empty namespace."""
    scope = Scope()
    try:
        with scope.network(), tempfile.TemporaryDirectory(dir=out) as tmp:
            require(
                len(json.loads(run([], "ip", "-j", "link"))) == 1,
                "unexpected interface",
            )
            forbidden = [
                "127.0.0.1:30400",
                "169.254.169.254:30400",
                "169.254.1.1:30400",
                "10.5.6.255:30400",
                "255.255.255.255:30400",
                "239.1.2.3:30400",
                "10.5.6.1:22",
                "10.5.6.1:3388",
                "10.5.6.1:3389",
                "10.5.6.1:47990",
                "[::1]:30400",
                "[fe80::2]:30400",
                "[ff02::1]:30400",
                "[fd00:ec2::254]:30400",
                "[fd20:ce::254]:30400",
                "[::ffff:127.0.0.1]:30400",
            ]
            for dst in forbidden:
                local = (
                    "[2001:db8:aa::10]:30400"
                    if dst.startswith("[")
                    else "10.5.6.2:30400"
                )
                result = subprocess.run(
                    [
                        exe,
                        "conwutun",
                        "client",
                        "--probe",
                        "--local",
                        local,
                        "--peer",
                        dst,
                    ],
                    text=True,
                    capture_output=True,
                    timeout=3,
                )
                require(
                    result.returncode != 0
                    and not result.stdout
                    and any(
                        msg in result.stderr
                        for msg in ("non-reserved ports", "reserved control port")
                    ),
                    "unsafe direct endpoint escaped validation",
                )
            invalid = [
                dict(observers=["168.63.129.16", "203.0.113.3"]),
                dict(observers=["100.100.100.200", "203.0.113.3"]),
                dict(observers=["203.0.113.2", "203.0.113.2"]),
                dict(observerPort=3387),
                dict(port=5985),
                dict(coordinator="https://private.invalid:8080/owner/stream"),
                dict(coordinator="http://private.invalid:24443/owner/stream"),
                dict(sources=["127.0.0.1", "10.5.6.2"]),
            ]
            for idx, patch in enumerate(invalid):
                cfg = dict(
                    coordinator=BASE,
                    observers=["203.0.113.2", "203.0.113.3"],
                    observerPort=24501,
                    sources=["10.5.6.1", "10.5.6.2"],
                    port=30400,
                    lifetimeHours=1,
                )
                path = Path(tmp) / (str(idx) + ".json")
                dump(path, {**cfg, **patch})
                home = Path(tmp) / "roles"
                result = subprocess.run(
                    [service, "issue", "--config", path, "--dir", home],
                    capture_output=True,
                    timeout=3,
                )
                require(
                    result.returncode != 0 and not home.exists(),
                    "unsafe credentials issued",
                )
            clean([[]])
    finally:
        if scope.audit:
            dump(out / "cleanup.json", scope.audit)
    return dict(
        direct_denied=len(forbidden), provision_denied=len(invalid), interfaces=0
    )


def desktop(exe, service, out):
    """Drive the persistent registry and both CLI clients in the real NAT graph."""
    graph = net.Graph("eim")
    try:
        with graph.network() as g, tempfile.TemporaryDirectory(
            dir=out
        ) as tmp, coordinator(g, out, Path(tmp), service) as (home, pin, _):
            roots = [Path(tmp) / role for role in SIDES]
            jobs = []
            ids = []

            def cli(i, *args):
                return json.loads(run(g.ends[i], exe, *args, "--data", roots[i]))

            # The panel allows 150 requests per 10 s, including mutations.
            # Match the CLI's own operation poll instead of polling the HTTP
            # backend at the 25 ms used for local file and process checks.
            next_status = [0.0] * len(roots)

            def state(i):
                time.sleep(max(0.0, next_status[i] - time.monotonic()))
                next_status[i] = time.monotonic() + 0.2
                return cli(i, "status")

            def connected():
                return all(state(i)["directPeers"] == 1 for i in range(2))

            for i, end in enumerate(g.ends):
                backend = g.scope.spawn(
                    [*end, exe, "run", "--data", roots[i], "--no-open", "--no-tray"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                jobs.append(backend)
                file = roots[i] / "panel.private.json"
                wait_for(file.is_file, jobs)
                require(
                    json.loads(file.read_bytes())["pid"] == backend.pid,
                    "foreign backend",
                )
                for mode in ("tcp", "phantun", "mimic"):
                    legacy = roots[i] / (mode + ".json")
                    dump(legacy, {"pathSelection": mode + "-only"})
                    cid = cli(i, "profile", "create", mode, legacy)["configurationId"]
                    settings = cli(i, "profile", "export", cid)
                    require(
                        settings["pathSelection"] == mode + "-only"
                        and "conwutun" not in settings,
                        "legacy profile changed",
                    )
                name = "ct-" + SIDES[i] + ".json"
                (roots[i] / name).write_bytes(
                    (home / (SIDES[i] + ".json")).read_bytes()
                )
                spec = roots[i] / "desktop.json"
                settings = template(SIDES[i])
                ct = settings["conwutun"]
                require(
                    ct["credential"] == name
                    and ct["role"] == SIDES[i]
                    and ct["profile"] == "d-fast",
                    "coordinator template",
                )
                ct["connection"].update(owner=pin, baseUrl=BASE, tag="m1-registry")
                dump(spec, settings)
                ids.append(
                    cli(i, "profile", "create", "desktop", spec)["configurationId"]
                )
            networks = [
                cli(i, "network", "create", cid, "m1")["status"]["selectedNetworkId"]
                for i, cid in enumerate(ids)
            ]
            wait_for(connected, jobs, 25)
            links = tun(g.ends)
            traffic(g.scope, g.ends, out)

            def accounted():
                for i in range(2):
                    st = state(i)
                    p = st["peers"][0]
                    if not (
                        st["isOwner"] == bool(i)
                        and st["adapter"]["ready"]
                        and p["sentBytes"]
                        and p["receivedBytes"]
                        and p["rttMs"]
                        and p["connection"]["phase"] == "Connected"
                    ):
                        return False
                return True

            wait_for(accounted, jobs)
            cli(0, "stop", networks[0])
            wait_for(lambda: state(1)["directPeers"] == 0, jobs)
            require(
                tun(g.ends) == links and state(0)["networkPaused"],
                "pause replaced the adapter",
            )
            cli(0, "start", networks[0])
            wait_for(connected, jobs, 25)
            require(tun(g.ends) == links, "new NIC on restart")
            traffic(g.scope, g.ends, out, "after-resume")
            # Change a live pair's profile through ordinary saved settings.
            # Both parties must explicitly agree before another path can win.
            for i, network in enumerate(networks):
                cli(i, "stop", network)
                require(state(i)["networkPaused"], "pair was not paused")
            for i, cid in enumerate(ids):
                changed = cli(i, "profile", "export", cid)
                changed["conwutun"]["profile"] = "d-stealth"
                changed["conwutun"]["connection"]["tag"] = "m1-stealth"
                spec = roots[i] / "stealth.json"
                dump(spec, changed)
                cli(i, "profile", "update", cid, spec, "--reconnect")
            for i, network in enumerate(networks):
                cli(i, "start", network)
            wait_for(connected, jobs, 25)
            require(
                tun(g.ends) == links
                and all(
                    state(i)["peers"][0]["profile"] == "d-stealth" for i in range(2)
                ),
                "switch changed device or failed to apply profile",
            )
            traffic(g.scope, g.ends, out, "after-switch")
            cli(0, "stop", networks[0], "--cold")
            require(not state(0)["adapter"]["ready"], "cold stop kept adapter")
            clean([g.ends[0]])
            for i in range(2):
                root = roots[i]
                record = json.loads((root / "panel.private.json").read_bytes())
                require(
                    jobs[i].poll() is None and record["pid"] == jobs[i].pid,
                    "stale backend",
                )
                run(g.ends[i], exe, "stop", "--data", root)
                require(jobs[i].wait(timeout=14) == 0, "service did not exit")
            clean(g.ends)
    finally:
        if graph.scope.audit:
            dump(out / "cleanup.json", graph.scope.audit)
    return {
        "old_profiles": 3,
        "services": 2,
        "live_metrics": True,
        "resume_same_adapter": True,
        "switch_same_adapter": ["d-fast", "d-stealth"],
        "cold_released": True,
        "cleanup": True,
    }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument(
        "--bin",
        type=Path,
        required=True,
        help="directory with conwu and conwutun-coordinator",
    )
    p.add_argument("--output", type=Path, required=True, help="new directory")
    p.add_argument("--seed", type=int, default=0)
    p.add_argument("cases", nargs="*")
    args = p.parse_args()
    require(
        sys.platform == "linux" and os.geteuid() == 0 and sys.version_info >= (3, 12),
        "Linux root and Python 3.12+",
    )
    cases = args.cases or [
        "blacklist",
        "probe",
        "e512",
        "dual",
        "v6-missing",
        "large",
        "wide",
        "over",
        "pool",
        "eim",
        "desktop",
        *DIRECT,
    ]
    require(
        len(set(cases)) == len(cases)
        and set(cases) <= {*DIRECT, *net.CASES, "probe", "desktop", "blacklist"},
        "invalid cases",
    )
    exe = (args.bin / "conwu").resolve(strict=True)
    service = (args.bin / "conwutun-coordinator").resolve(strict=True)
    out = args.output.resolve()
    out.mkdir(mode=0o700)
    digest = {
        x.name: hashlib.sha256(x.read_bytes()).hexdigest() for x in (exe, service)
    }
    info = json.loads(run([], exe, "build-info"))
    require(
        info["production"]
        and not info["labApi"]
        and info["localInstall"]
        and info["conwutun"]
        and info["platform"] == "linux"
        and info["architecture"] == "x86_64",
        "production desktop binaries required",
    )
    coordinator_info = json.loads(run([], service, "build-info"))
    require(
        coordinator_info
        == {
            "package": "conwutun-coordinator",
            "version": info["version"],
            "architecture": info["architecture"],
            "platform": info["platform"],
        },
        "mismatched coordinator",
    )
    dump(
        out / "build.json",
        dict(build=info, coordinator=coordinator_info, binaries=digest, seed=args.seed),
    )
    for case in cases:
        folder = out / case
        folder.mkdir()
        if case == "blacklist":
            result = blacklist(exe, service, folder)
        elif case == "desktop":
            result = desktop(exe, service, folder)
        elif case in DIRECT:
            result = direct(case, exe, folder)
        else:
            result = signed(case, args.seed, exe, service, folder)
        dump(folder / "result.json", result)
        print(case, json.dumps(result), flush=True)


if __name__ == "__main__":
    main()
