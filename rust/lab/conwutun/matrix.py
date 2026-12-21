"""Paired CT-001 M2 trials, exclusively in newly unshared namespaces.

The CLI accepts a binary directory, named scenarios, and allocator seeds.
There is no way to pass arbitrary destinations, NAT points or firewall rules.
"""

import argparse
import base64
import hashlib
import json
import os
import re
from collections import Counter
from pathlib import Path
import sys
import tempfile
import time

import conditions
from conditions import RESERVE
import leases
import rollover
import smoke
import topology as net
from scope import in_ns as run, require

COMPACT = {"delta", "reverse", "r256"}
DEPTH = {"probe-double", "probe-router"}
THRESHOLD = {"ttl-media", "ttl-one"}
PROBES = {"probe", "probe-far", "probe-unknown", *DEPTH}
ISOLATED_V6 = {
    "dual-wide": ("W", "W"),
    "dual-over": ("R2048", "R2048"),
    "dual-large": ("P6", "E"),
    "dual-closed": ("W", "W"),
    "dual-missing": ("W", "W"),
}
EQUAL_BUDGET = {
    "r256-r512": ("R256", "R512"),
    "r512-r256": ("R512", "R256"),
    "long-r1024": ("R1024", "R1024"),
}
VARIATIONS = {"jitter": 25, "surge": 10, "decay": 50}
MOVING = {
    "moving-r256": ("D", "R256"),
    "moving-pair": ("D", "D"),
    "moving-25": ("D", "D"),
    "moving-50": ("D", "D"),
    "moving-equal": ("D", "D"),
    "moving-race": ("D", "D"),
    "moving-closed": ("D", "D"),
    "moving-reverse": ("R256", "D"),
}
UNEVEN_PRE = {f"pre-{w}": ("R64", f"R{w}") for w in (512, 1024, 2048)}
SHAPES = {
    **dict.fromkeys(rollover.CASES, ("R64", "R64")),
    **UNEVEN_PRE,
    **MOVING,
    **EQUAL_BUDGET,
    **{name: ("D", "E") for name in VARIATIONS},
    **ISOLATED_V6,
    "delta": ("D", "R256"),
    "reverse": ("R256", "D"),
    "r256": ("R256", "R256"),
    "r512": ("R512", "R512"),
    "r1024": ("R1024", "R1024"),
    "r2048": ("R2048", "R2048"),
    "noise": ("D", "E"),
    "noise-25": ("D", "E"),
    "noise-50": ("D", "E"),
    "wrap-noise": ("C", "E"),
    "warm": ("E", "E"),
    "warm-udp": ("E", "E"),
    "wrap": ("C", "E"),
    "overflow": ("J", "E"),
    "unstable": ("U", "E"),
    "strict": ("E", "E"),
    "symmetric": ("E", "E"),
    "blackhole": ("E", "E"),
    "v6-tcp-only": ("E", "E"),
    "v6-udp-lost": ("E", "E"),
    "lost-select": ("E", "E"),
    "lost-ack": ("E", "E"),
    "mixed": ("R256", "R256"),
    "udp": ("E", "E"),
    "udp-blocked": ("E", "E"),
    **{name: ("E", "E") for name in PROBES},
    "tcp-blocked": ("E", "E"),
    "tcp-preferred": ("E", "E"),
    **{name: ("E", "E") for name in THRESHOLD},
    "strict-reverse": ("E", "E"),
    "dual-ok": ("E", "E"),
    "rst": ("E", "E"),
    "access": ("E", "E"),
    "backbone": ("E", "E"),
    "pre": ("R512", "R512"),
}
SHAPES.update({case: ("E", "E") for case in leases.CASES})
SHAPES.update(
    {
        case: ("E", "E")
        for case in (
            *conditions.FILTERS,
            *conditions.CLOCKS,
            *conditions.RETRIES,
            *conditions.COMMON,
        )
    }
)
PRE = {"pre", "r1024", "r2048", *UNEVEN_PRE}
COLLISIONS = {
    *rollover.CASES,
    *EQUAL_BUDGET,
    *MOVING,
    "delta",
    "reverse",
    "r256",
    "r512",
    "mixed",
    *PRE,
}
UDP = {
    "udp",
    "warm-udp",
    "moving-race",
    "moving-closed",
    *PROBES,
    "udp-blocked",
    "v6-udp-lost",
    "lost-select",
    "lost-ack",
    "mixed",
    "pcp-dual",
    "blackhole",
    "tcp-preferred",
    *THRESHOLD,
    "tcp-blocked",
    "dual-ok",
    *conditions.FILTERS,
    *conditions.COMMON,
}

# All competing allocations terminate at a dedicated lab sink on the core.
SINK = """
import socket
with socket.socket() as s:
    s.bind(('203.0.113.2',24601))
    s.listen(16)
    print('listening',flush=True)
    while True:
        c,_=s.accept()
        c.close()
"""
# Background runs where a competing TCP burst can overlap the user's
# last allocation or the control connection used to report exhaustion.
BACKGROUND = {
    **dict.fromkeys(MOVING, 10),
    "moving-25": 25,
    "moving-50": 50,
    "moving-equal": 50,
    **VARIATIONS,
    "noise": 10,
    "wrap-noise": 10,
    "noise-25": 25,
    "noise-50": 50,
}
LOAD = """
import errno, os, random, selectors, socket, sys, time
rate=int(sys.argv[1])
mode,salt,event,*gates=sys.argv[2:]
assert len(gates)==int(mode=="moving-50")
gate=int(gates[0]) if gates else None
rng=random.Random(int(salt))
changed=False
assert rate in (10,25,50)
with selectors.DefaultSelector() as active:
    # Limit both outstanding connects and actual launch rate. Even if
    # the RTT exceeds a slot do not quietly throttle 50/s down to 33/s.
    for i in range(188 if mode in ("surge","decay") else rate*6):
        assert len(active.get_map()) < 6
        if mode in ("surge","decay") and not changed and os.path.isfile(event):
            rate=50 if mode=="surge" else 10
            changed=True
        # Keep the offered cadence and skip a slot under pressure. No
        # backlog may be released as a burst when credit returns.
        if gate is not None and int.from_bytes(os.pread(gate,8,0),"little") <= time.monotonic_ns():
            now=time.monotonic()
            print("paused",round(now*1e6),flush=True)
        else:
            s=socket.socket()
            s.setblocking(False)
            rc=s.connect_ex(('203.0.113.2',24601))
            assert rc in (0,errno.EINPROGRESS)
            now=time.monotonic()
            print(round(now*1e6),flush=True)
            active.register(s, selectors.EVENT_WRITE)
        until=now+(rng.uniform(0.020,0.060) if mode=="jitter" else 1/rate)
        while (left:=until-time.monotonic())>0:
            for key,_ in active.select(left):
                conn=key.fileobj
                assert conn.getsockopt(socket.SOL_SOCKET,socket.SO_ERROR)==0
                active.unregister(conn)
                conn.close()
"""


class BackgroundGate:
    """Pause only the competing producer, never the gateway or the client.

    The nftables 64/s burst-64 drop rule remains the hard stop. A 50/s
    offered load plus 17 ms client slots can empty it in under 1.5 s.
    Leave 32 allocations in reserve, including during observer reads.
    """

    def __init__(self, now_ns):
        self.last = now_ns
        self.total = 0
        self.credit = 64.0

    def deadline(self, now_ns, total, peak):
        require(now_ns >= self.last and total >= self.total, "load counter reset")
        refill = (now_ns - self.last) * 64 / 1_000_000_000
        self.credit = min(64.0, self.credit + refill) - (total - self.total)
        self.total = total
        self.last = now_ns
        # A delayed monitor cannot grant unbounded work. Once near the
        # pending limit, do not resume competing work in this trial.
        return now_ns + 200_000_000 if self.credit >= 32 and peak < 216 else 0


def grant_load(fd, deadline):
    require(os.pwrite(fd, deadline.to_bytes(8, "little"), 0) == 8, "load grant")


class Graph(net.Graph):
    def __init__(self, case, seed, control=False):
        super().__init__("eim", seed)
        self.case = case
        self.load_gates = {}
        self.shapes = SHAPES[case]
        self.public = [net.addresses(s, i) for i, s in enumerate(self.shapes)]
        self.dual = case in (
            "blackhole",
            "dual-ok",
            "v6-tcp-only",
            "v6-udp-lost",
            *ISOLATED_V6,
        )
        self.control = control
        self.allow_local = case in ("lan", "shared", "hairpin") and not control
        if case in conditions.COMMON:
            self.wan = (net.WAN4[0], net.WAN4[0])
            self.public = [[self.wan[0]]] * 2
            prefix = "100.64.1" if case == "shared" else "10.223.1"
            self.local = (prefix + ".2", prefix + ".6")
        self.inner = []

    def inside_address(self, i):
        return f"10.222.{i+1}.2" if self.case in leases.CASES | DEPTH else self.local[i]

    def edge(self, i, node, gw, router, near):
        if self.case not in leases.CASES | DEPTH:
            return super().edge(i, node, gw, router, near)
        self.check()
        inner = self.scope.fresh()
        self.inner.append(inner)
        require(len(json.loads(run(inner, "ip", "-j", "link"))) == 1, "fresh layer")
        run(inner, "ip", "link", "set", "lo", "up")
        net.forwarding(inner, False)
        net.wire(node, "ctedge", self.local[i], inner, "ctinner", router, False)
        net.route(node, near, router)
        hop = f"10.222.{i+1}.1"
        source = self.inside_address(i)
        net.wire(inner, "ctup", source, gw, "inside", hop, False)
        net.route(inner, near, hop)
        peer = self.wan[1 - i]
        seq = net.sequence("W", self.seed, i)[:128]
        table = ", ".join(f"{j} : {p}" for j, p in enumerate(seq))
        net.install(
            inner,
            f"""
table inet ct1 {{
 chain before {{
  type filter hook prerouting priority -450; policy accept;
  iifname "ctinner" ip daddr {peer} meta l4proto tcp counter comment "sent"
 }}
 chain state {{
  type filter hook forward priority 0; policy drop;
  ct state invalid drop
  iifname "ctinner" oifname "ctup" ct state {{new,established,related}} accept
  iifname "ctup" oifname "ctinner" ct state {{established,related}} accept
 }}
}}
table ip ct_alloc {{
 set leases {{ type inet_service; }}
 set udp_leases {{ type inet_service; }}
 chain out {{
  type nat hook postrouting priority srcnat; policy accept;
  oifname != "ctup" return
  ip saddr != {self.local[i]} return
  tcp flags & syn == syn limit rate over 64/second burst 64 packets counter drop comment "cap"
  udp sport @udp_leases counter snat to {source}:30400 comment "udp_mapped"
  udp sport 1-65535 snat to {source}
  tcp sport @leases counter snat to {source}:30400 comment "mapped"
  tcp sport 1-65535 snat to {source} : numgen inc mod 128 map {{ {table} }}
 }}
 chain inbound {{
  type nat hook prerouting priority dstnat; policy accept;
  iifname "ctup" tcp dport @leases dnat to {self.local[i]}:30400
  iifname "ctup" udp dport @udp_leases dnat to {self.local[i]}:30400
 }}
}}
""",
        )
        self.nats.append((inner, False))

    def allocation(self, i, dev, kind, wan):
        if self.case in rollover.CASES:
            self.check()
            return rollover.allocation(self.case, self.seed, i, wan, self.wan[1 - i])
        if self.case == "probe-router":
            # Identical hop count to probe-double, different last translator.
            net.route(self.core, [self.inside_address(i)], wan)
            return "counter return"
        udp_map = f"udp sport 1-65535 snat to {wan}\n  " if self.case in UDP else ""
        if kind in ("D", "C", "J", "U"):
            ports = list(range(41000, 43048))
            if kind == "C":
                ports = [49152 + (58 + k) % 64 for k in range(64)]
            if kind == "U":
                ports = [49152 + ((j // 7) % 4) * 2048 + j for j in range(128)]
            if kind == "J":
                ports = [49152 + k if k < 7 else 54272 + k for k in range(128)]
            table = ", ".join(f"{j} : {p}" for j, p in enumerate(ports))
            return (
                udp_map
                + f"tcp sport 1-65535 snat to {wan} : numgen inc mod {len(ports)} map {{ {table} }}"
            )
        return udp_map + super().allocation(i, dev, kind, wan)

    def setup(self):
        if self.case in conditions.COMMON:
            conditions.common(self)
            return
        super().setup()
        self.check()
        if self.case in conditions.CLOCKS | conditions.RETRIES:
            conditions.timing(self)
        if self.inner:
            # Isolated RFC1918 next hop only. Neither upstream NAT has a default.
            for i, end in enumerate(self.ends):
                net.route(end, ["default"], self.local[i][:-1] + "1")
        net.install(
            self.core,
            """
insert rule inet ct1 transit meta l4proto udp counter accept comment "udp"
""",
        )
        for i, gw in enumerate(self.gws):
            peer = self.wan[1 - i]
            net.install(
                gw,
                f"""
add rule inet ct1 before iifname "inside" ip daddr {peer} meta l4proto udp counter comment "sent_udp"
""",
            )
            if self.case in RESERVE:
                # Earlier than conntrack. Both arms leave six competing
                # slots plus two for control after the six signed replies.
                # Count retransmissions too, so this bounds distinct tuples
                # even when an old mapping is immediately re-created.
                syn = f'iifname "inside" ip daddr {peer} tcp flags & (syn|ack) == syn'
                net.install(
                    gw,
                    f"""
add chain inet ct1 reserve {{ type filter hook prerouting priority -440; policy accept; }}
add rule inet ct1 reserve {syn} numgen inc mod 2147483647 >= {RESERVE[self.case]} counter drop comment "reserve_drop"
add rule inet ct1 reserve {syn} counter comment "reserve_pass"
""",
                )
            if self.case in COLLISIONS:
                # Count distinct targets on the wire, even after a quick
                # reset has removed a translation from the live snapshot.
                net.install(
                    gw,
                    f"""
add set inet ct1 target_ports {{ type inet_service; flags dynamic,timeout; timeout 1h; size 2048; }}
add rule inet ct1 before iifname "inside" ip daddr {peer} tcp flags & (syn|ack) == syn update @target_ports {{ tcp dport timeout 1h }} counter comment "targets"
add set inet ct1 translated {{ type inet_service . inet_service; flags dynamic,timeout; timeout 1h; size 2048; }}
add chain inet ct1 translated_out {{ type filter hook postrouting priority 115; policy accept; }}
add rule inet ct1 translated_out oifname "outside" ip daddr {peer} tcp flags & (syn|ack) == syn update @translated {{ tcp sport . tcp dport timeout 1h }} counter comment "translated_open"
""",
                )
            if self.case in conditions.FILTERS:
                conditions.filters(self, i)
            if self.case in (
                "probe-far",
                "probe-unknown",
                "moving-race",
                "moving-closed",
                *THRESHOLD,
            ):
                # Restrict the input TTL seen at the first hop. Emulate the
                # upper bin and the case where no safe upper bound exists.
                floor = 9 if self.case == "probe-unknown" else 8
                net.install(
                    gw,
                    f"""
insert rule inet ct1 before iifname "inside" udp dport 24511 ip ttl < {floor} counter drop comment "limited"
""",
                )
            if self.case == "ttl-one" and i == 1:
                # Only one signed UDP flight is available. TCP still has two
                # complete flights, but no peer UDP leg may be authorized.
                net.install(
                    gw,
                    """
insert rule inet ct1 state iifname "inside" udp dport 24511-24513 counter drop comment "block_observer_udp"
""",
                )
            if self.case == "moving-closed":
                net.install(
                    gw,
                    f"""
insert rule inet ct1 state iifname "inside" ip daddr {peer} meta l4proto udp counter drop comment "drop_peer_udp"
""",
                )
            if self.case == "tcp-blocked":
                net.install(
                    gw,
                    """
insert rule inet ct1 state iifname "inside" tcp dport 24501-24503 counter drop comment "block_mapping_tcp"
""",
                )
            if self.case in ("rst", "access", "backbone"):
                # Equal observer RTT deltas for access and backbone. The
                # former delays creation of a mapping, the latter only adds
                # transit time beyond the subscriber gateway.
                delay = "20ms" if self.case == "backbone" and i == 0 else "2ms"
                run(
                    self.core,
                    "tc",
                    "qdisc",
                    "change",
                    "dev",
                    f"ctcore{i}",
                    "root",
                    "netem",
                    "delay",
                    delay,
                )
                if i == 0 and self.case != "rst":
                    loc, dev = (
                        (gw, "outside")
                        if self.case == "backbone"
                        else (self.ends[i], "ctedge")
                    )
                    run(
                        loc,
                        "tc",
                        "qdisc",
                        "add",
                        "dev",
                        dev,
                        "root",
                        "netem",
                        "delay",
                        "18ms",
                    )
            if self.case in ("rst", "access") and i == 0:
                run(
                    gw,
                    "tc",
                    "qdisc",
                    "add",
                    "dev",
                    "inside",
                    "root",
                    "netem",
                    "delay",
                    "18ms",
                )
            if (
                self.case
                in (
                    "udp",
                    "warm-udp",
                    "udp-blocked",
                    "lost-select",
                    "lost-ack",
                    *conditions.FILTERS,
                )
                or self.case == "pcp-dual"
                or self.case == "strict"
                and i == 0
                or self.case == "strict-reverse"
                and i == 1
            ):
                net.install(
                    gw,
                    f"""
insert rule inet ct1 state iifname "outside" ip saddr {peer} tcp flags & (syn|ack) == syn counter reject with tcp reset comment "no_simopen"
""",
                )
            if self.case in ("blackhole", "v6-tcp-only", "v6-udp-lost", "dual-closed"):
                net.install(
                    gw,
                    f"""
insert rule inet ct1 state ip6 daddr {net.V6[1-i]} meta l4proto tcp counter drop comment "v6_blackhole"
""",
                )
            if (self.case, i) in (("lost-select", 0), ("lost-ack", 1)):
                # Drop exactly the first authenticated nomination or its ACK.
                code = 3 if i == 0 else 4
                net.install(
                    gw,
                    f"""
insert rule inet ct1 before iifname "inside" ip daddr {peer} udp length 46 @th,64,32 0x43543252 @th,104,8 {code} numgen inc mod 1024 0 counter drop comment "lost_nomination"
""",
                )
            if self.case in ("udp-blocked", "v6-udp-lost"):
                net.install(
                    gw,
                    """
insert rule inet ct1 state meta l4proto udp counter drop comment "block_udp"
""",
                )
            if self.case == "symmetric":
                net.install(
                    gw,
                    f"""
insert rule inet ct1 state iifname "outside" ip saddr {peer} tcp flags & (syn|ack) == syn counter drop comment "no_simopen"
""",
                )

    def tables(self):
        rows = super().tables()
        # Gateway-local HTTP never crosses the two test NATs. Do not count
        # it as a peer candidate or suppress any WAN/forwarded connection.
        for i in range(len(self.inner)):
            addr = self.local[i][:-1] + "1"
            pattern = f"src={self.local[i]} dst={addr} "
            rows[i * 2] = "\n".join(
                l
                for l in rows[2 * i].splitlines()
                if not (pattern in l and "dport=5011 " in l and "sport=5011 " in l)
            )
        return rows

    def background(self, out, *, fault_lookup=False):
        self.routers = []
        for i, inner in enumerate(self.inner):
            log = out / f"gw{i}.log"
            p = smoke.launch(
                self.scope,
                log,
                [
                    *inner,
                    sys.executable,
                    "-B",
                    Path(leases.__file__).resolve(),
                    str(i + 1),
                    self.case,
                    *(["fault-lookup"] if fault_lookup else []),
                ],
            )
            smoke.wait_for(lambda: "serving" in log.read_text(), [p])
            self.routers.append(p)
        if self.case in leases.STANDBY:
            net.install(
                self.gws[0],
                """
add rule inet ct1 before iifname "inside" tcp dport 24443 counter comment "control_tx"
add rule inet ct1 before iifname "inside" tcp dport 24501-24503 tcp flags & (syn|ack) == syn counter comment "observe_tx"
""",
            )
        if self.case in BACKGROUND:
            rate = BACKGROUND[self.case]
            log = out / "sink.log"
            p = smoke.launch(
                self.scope, log, [*self.core, sys.executable, "-B", "-c", SINK]
            )
            smoke.wait_for(lambda: "listening" in log.read_text(), [p])
            self.loads = {}
            for i, (end, kind) in enumerate(zip(self.ends, self.shapes, strict=True)):
                if kind not in ("C", "D"):
                    continue
                net.install(
                    self.gws[i],
                    'insert rule ip ct_alloc allocate ip daddr 203.0.113.2 tcp dport 24601 counter comment "background"',
                )
                fds = ()
                if self.case == "moving-50":
                    with self.scope.registering():
                        fd = os.memfd_create("ct1-load")
                        self.scope.stack.callback(os.close, fd)
                    now = time.monotonic_ns()
                    gate = BackgroundGate(now)
                    grant_load(fd, gate.deadline(now, 0, 0))
                    self.load_gates[i] = fd, gate
                    fds = (fd,)
                self.loads[i] = smoke.launch(
                    self.scope,
                    out / f"load-{i}.log",
                    [
                        *end,
                        sys.executable,
                        "-B",
                        "-c",
                        LOAD,
                        str(rate),
                        self.case,
                        str(self.seed),
                        out / "load-change",
                        *map(str, fds),
                    ],
                    pass_fds=fds,
                )


def postnat_flows(table):
    """Decode nft's short-lived translated SYN tuples, without exporting ports."""
    (entry,) = [obj["set"] for obj in table["nftables"] if "set" in obj]
    pairs = set()
    for raw in entry.get("elem", []):
        value = raw["elem"]["val"] if "elem" in raw else raw
        a, b = value["concat"]
        require(
            type(a) is int and type(b) is int and 1 <= a <= 65535 and 1 <= b <= 65535,
            "invalid NAT port telemetry",
        )
        pairs.add((a, b))
    return pairs


def intersections(flows, single):
    # A pair of inverse tuples is necessary, but may be separated in time,
    # reset after a first SYN, or fail authentication. Never infer READY here.
    a, b = flows
    common = len(a.intersection((p, q) for q, p in b))
    failure = []
    for i in (0, 1):
        emitted = {src for src, _ in flows[i]}
        targets = {dst for _, dst in flows[1 - i]}
        if not single or len(targets) != 1 or not emitted:
            gap = "unknown"
        else:
            p = next(iter(targets))
            gap = (
                "covered"
                if p in emitted
                else (
                    "lower"
                    if p < min(emitted)
                    else "higher" if p > max(emitted) else "hole"
                )
            )
        failure.append(gap)
    return dict(unique=[len(a), len(b)], inverse=common, allocation=failure)


def pending_tcp(table):
    """Include control and observation tuples in the UNREPLIED sample."""
    pending = set()
    for line in table.splitlines():
        if "tcp" not in line or "[UNREPLIED]" not in line:
            continue
        fields = re.findall(r"(?:src|dst|sport|dport)=(\S+)", line)
        require(len(fields) == 8, "partial pending TCP entry")
        pending.add(tuple(fields))
    return len(pending)


def counts(g, unreplied=None):
    tables = g.tables()
    if unreplied is not None:
        require(len(tables) == len(unreplied) == 2, "two monitored gateways")
        for i, table in enumerate(tables):
            unreplied[i] = max(unreplied[i], pending_tcp(table))
            require(
                unreplied[i] <= 256,
                f"gateway UNREPLIED cap at slot {i}, sample {unreplied[i]}",
            )
    result = []
    for group, rows in zip(net.peer_entries(g, tables), tables, strict=True):
        udp = {
            l.split("src=", 1)[1].split("[")[0]
            for l in rows.splitlines()
            if "udp" in l
            and not any(ip in l for ip in g.obs)
            and any(ip in l for ip in (*g.wan, *g.local))
            and "dport=5351 " not in l
            and "dport=1900 " not in l
        }
        result.append(len(group) + len(udp))
    return result


def verify_rounds(logs, result):
    delays = []
    for log in logs:
        armed = smoke.events(log, "ARMED")
        complete = smoke.events(log, "EXHAUSTED")
        measurements = smoke.events(log, "OBSERVED")
        require(
            len(armed) <= 6 and len(measurements) >= len(armed), "reused measurement"
        )
        for index, current in enumerate(armed):
            b = current["decision"].get("batch")
            if not b:
                continue
            require(
                b["maxPending"] == 256 and b["round"]["index"] == index, "round scope"
            )
            if b["round"]["mode"] == "PrePunch":
                require(
                    b["stepMs"] >= 41
                    and b["cooldownMs"] >= 130000
                    and max(b["first"]["counts"]) <= 112
                    and b["maxRounds"] <= 6,
                    "pre-punch budget",
                )
            if not index:
                continue
            old = armed[index - 1]
            encoded = (
                base64.urlsafe_b64encode(bytes.fromhex(old["hash"]))
                .decode()
                .rstrip("=")
            )
            if b["round"]["mode"] == "Interactive":
                rechecks = smoke.events(log, "RESAMPLE")
                require(
                    index == 1
                    and len(armed) == 2
                    and len(rechecks) == 1
                    and b["strategy"] in ("MovingWindow", "FixedPair")
                    and b["first"]["blocks"] == [None, None]
                    and b["totalPerGateway"] == 26
                    and max(b["first"]["counts"]) <= 13
                    and rechecks[0]["hash"] == old["hash"] != current["hash"]
                    and b["round"]["previousH"] == encoded,
                    "unbounded moving refit",
                )
                continue
            prev = complete[index - 1]
            delay = current["elapsed_us"] - prev["elapsed_us"]
            require(
                old["hash"] != current["hash"]
                and prev["next"] == b["round"]
                and b["round"]["previousH"] == encoded
                and delay >= 130000000
                and len(result["cleared"]) >= index,
                "cooldown or H chain",
            )
            delays.append(delay)
    result["cold_gap_us"] = delays


def verify_pacing(logs, result):
    batches = [smoke.events(p, "BATCH") for p in logs]
    result["counts"] = []
    result["round_counts"] = [len(side) for side in batches]
    result["min_step_us"] = []
    result["max_sent_per_side"] = [
        max((len(i["sent_us"]) for i in side), default=0) for side in batches
    ]
    result["new_tuples"] = []
    for log, side in zip(logs, batches, strict=True):
        race = smoke.events(log, "RACE")
        times = [row.get("new_us", []) for row in race]
        for launches in times:
            require(len(launches) <= 6, "path budget")
            gaps = [b - a for a, b in zip(launches, launches[1:])]
            require(all(g >= 17000 for g in gaps), "path pacing")
            if gaps:
                result["min_step_us"].append(min(gaps))
        for flight in side:
            index = flight.get("index", 0)
            if index < len(times) and times[index] and flight["sent_us"]:
                gap = 460000 + flight["sent_us"][0] - times[index][-1]
                require(gap >= 17000, "race to batch pacing")
                result["min_step_us"].append(gap)
        # An exact TCP-only opening does not have BATCH or RACE telemetry.
        # Reserve one tuple for it. Retried SYNs reuse that tuple.
        approved = len(smoke.events(log, "AUTHORIZED"))
        n = max((len(t) for t in times), default=0) + max(
            (len(row["sent_us"]) for row in side), default=0
        )
        if smoke.events(log, "RESAMPLE"):
            actual = sum(len(v["sent_us"]) for v in side)
            require(actual <= 26, "two-flight prediction budget")
            n = actual + sum(map(len, times)) + max(0, approved - len(side) - len(race))
        elif not side and not race:
            n = approved
        require(n <= 256, "shared candidate budget")
        result["new_tuples"].append(n)
        schedules = smoke.events(log, "ARMED")
        for item in side:
            t = item["sent_us"]
            index = item.get("index", 0)
            if schedules:
                b = schedules[index]["decision"]["batch"]
                require(b["round"]["index"] == index, "batch identity")
                if b["round"]["mode"] == "PrePunch":
                    require(
                        len(t) <= 112 and all(v - u >= 41000 for u, v in zip(t, t[1:])),
                        "pre-punch pacing",
                    )
                if item["winner"] is not None:
                    require(0 <= item["winner"] < len(t), "unsent winner")
            gaps = [b - a for a, b in zip(t, t[1:])]
            require(len(t) <= 256 and all(gap >= 17000 for gap in gaps), "pacing")
            result["counts"].append(len(t))
            result["min_step_us"].append(min(gaps, default=None))


def media_state(g, tcp):
    # Even a connection that has reached application READY may be in
    # conntrack CLOSE following a matched RST. Count that as transient.
    tables = g.tables()
    rows = (
        net.peer_entries(g, tables)
        if tcp
        else [
            [
                line
                for line in table.splitlines()
                if "udp" in line
                and not any(ip in line for ip in g.obs)
                and not any(p in line for p in ("dport=5351 ", "dport=1900 "))
                and any(ip in line for ip in (*g.wan, *g.local))
            ]
            for table in tables
        ]
    )
    states = [Counter(l.split()[5] for l in group) for group in rows] if tcp else []
    keys = []
    for group in rows:
        keys.append(
            {
                tuple(re.findall(r"(?:src|dst|sport|dport)=\S+", l))
                for l in group
                if not tcp or "ESTABLISHED" in l
            }
        )
    return states, keys


def media(g, out, jobs, logs, result, profile):
    admitted = smoke.process_events(logs, "ADMITTED")
    ready = smoke.process_events(logs, "READY")
    require(
        len({a["pid"] for a in admitted} | {r["sid"] for r in ready}) == 1,
        "new path during D handoff",
    )
    require(all(a["auth"] == "KK" for a in admitted), "path not authenticated")
    require(all(r["profile"] == profile for r in ready), "wrong profile")
    result["profile"] = profile
    require(admitted[0]["carrier"] == admitted[1]["carrier"], "different carriers")
    tcp = admitted[0]["carrier"] == "raw-ct1"
    links = smoke.tun(g.ends)
    before_table, pair = media_state(g, tcp)
    if g.case in ("pcp-renew", "igd-renew") and not g.control:
        smoke.wait_for(
            lambda: all(
                "renew" in (out / f"gw{i}.log").read_text().splitlines()
                for i in range(2)
            ),
            jobs,
            timeout=18,
        )
    if g.case == "pcp-dual" and not g.control:
        for inner in g.inner:
            require(
                "30400"
                not in run(inner, "nft", "list", "set", "ip", "ct_alloc", "leases"),
                "unused TCP mapping retained",
            )
            require(
                "30400"
                in run(inner, "nft", "list", "set", "ip", "ct_alloc", "udp_leases"),
                "UDP lease dropped",
            )
    if g.case in PRE | conditions.WARM | set(leases.STANDBY):
        before = g.read()["nat"]
        started = time.monotonic_ns()
        time.sleep(11.2)
        result["idle_us"] = (time.monotonic_ns() - started) // 1000
        after = g.read()["nat"]
        sent = "sent" if tcp else "sent_udp"
        result["idle_packets"] = [
            b[sent] - a[sent] for a, b in zip(before, after, strict=True)
        ]
        require(min(result["idle_packets"]) > 0, "no warm path refresh")
        if not g.control:
            require(max(result["idle_packets"]) < 15, "busy idle heartbeat")
    start = time.monotonic()
    data = smoke.traffic(g.scope, g.ends, out)
    require(links == smoke.tun(g.ends), "adapter changed")
    after_table, final = media_state(g, tcp)
    stable = all(
        (len(a) == 1 and a == b) if tcp else bool(a.intersection(b))
        for a, b in zip(pair, final, strict=True)
    )
    result["states"] = [before_table, after_table]
    if not stable:
        result.update(ready=False, outcome="transient_state", app_ready=True)
    require(
        not any(g.read()["core"][k] for k in ("oversize", "frag4", "frag6")), "PMTU"
    )
    result.update(
        media=data,
        method=admitted[0]["method"],
        carrier=admitted[0]["carrier"],
        first_us=max(a["first_us"] for a in admitted),
        open_us=max(a["established_us"] - a["start_us"] for a in admitted),
        echo_ms=round((time.monotonic() - start) * 1000),
        same_path=stable,
    )
    smoke.stop(jobs)
    require(
        all(s["sid"] == ready[0]["sid"] for s in smoke.summaries(logs)), "closing PID"
    )


def exercise(
    g,
    out,
    home,
    pin,
    exe,
    baseline,
    rounds,
    earlier_m2=False,
    profile="d-fast",
    coordinator_job=None,
):
    if g.case in PROBES:
        result = smoke.probe(g, home, pin, exe, out)
        result["observed"] = json.loads((out / "reports.json").read_bytes())
        if not baseline:
            expected = {"probe-far": 8, "probe-unknown": None, "probe": 2}.get(
                g.case, 3
            )
            require(
                all(
                    o["udp"]["arrival_ttl"] == expected
                    and o["nat_exit_hops"] == expected
                    and o["udp"]["filtering"] == "Apdf"
                    and o["udp"]["mapping"] == "Eim"
                    for o in result["observed"]
                ),
                "wrong TTL bound, filtering or mapping",
            )
        return result
    g.background(out)
    automatic = profile == "d-stealth" and g.case in ("strict", "strict-reverse")
    if automatic:
        # Keep the UDP measurements but block peer UDP media. No manual
        # hop hint is allowed in the standalone signed D-Stealth check.
        for i, gw in enumerate(g.gws):
            net.install(
                gw,
                f'insert rule inet ct1 state iifname "inside" ip daddr {g.wan[1-i]} meta l4proto udp counter drop comment "no_peer_udp"\n',
            )
    logs = [out / (s + ".log") for s in smoke.SIDES]
    start = time.monotonic()
    jobs = []
    alone = None
    for i, log in enumerate(logs):
        args = smoke.peer_args(exe, g, home, pin, i, "nat-connect")
        args += ["--tag", "m2-paired"]
        if profile != "d-fast":
            args += ["--profile", profile]
        if g.case in leases.STANDBY:
            args += ["--rounds", "pre-punch", "--auto-map"]
            if i:
                time.sleep(leases.STANDBY[g.case])
                before = net.counters(g.gws[0])
                prior = (out / "gw0.log").read_text().splitlines()
                alone = dict(
                    observation_syn=before["observe_tx"],
                    control=before["control_tx"],
                    leases=prior.count("acquire"),
                    peer_packets=before["sent"],
                )
                require(
                    jobs[0].poll() is None
                    and alone["control"]
                    and not alone["peer_packets"],
                    "offline client or early peer packet",
                )
                if not baseline:
                    require(
                        not alone["leases"] and not alone["observation_syn"],
                        "mapping while offline",
                    )
        else:
            args += ["--seconds", "55"]
        if g.inner and not baseline and g.case not in leases.STANDBY:
            args += ["--auto-map"]
        if g.case == "long-r1024" or g.case in rollover.CASES:
            args += ["--rounds", "background"]
        if g.case in PRE or g.case in conditions.WARM and not baseline:
            args += ["--rounds", "background" if baseline else "pre-punch"]
        if not automatic and g.case in (
            "strict",
            "strict-reverse",
            "symmetric",
            "rst",
            "access",
            "backbone",
        ):
            args += ["--nat-exit-hops", "2"]
        jobs.append(smoke.launch(g.scope, log, args))
    if alone is not None:
        start = time.monotonic()
    peak = [0] * len(g.nats)
    monitor = g.case in RESERVE or (earlier_m2 and g.case in COMPACT)
    unreplied = [0, 0] if monitor else None
    cleared = []
    cancelled = False
    changed_us = None
    while True:
        elapsed = time.monotonic() - start
        if (
            g.case in ("surge", "decay")
            and changed_us is None
            and smoke.events(logs[0], "OBSERVED")
        ):
            changed_us = time.monotonic_ns() // 1000
            (out / "load-change").touch(exist_ok=False)
        if alone is not None:
            if elapsed >= 36:
                smoke.stop(jobs)
                break
        else:
            require(elapsed < 23 + (rounds - 1) * 149, "deadline")
        now = counts(g, unreplied)
        peak = list(map(max, peak, now))
        require(max(peak) <= 256, "gateway cap")
        if g.load_gates:
            observed = g.read()["nat"]
            for i, (fd, gate) in g.load_gates.items():
                grant_load(
                    fd,
                    gate.deadline(
                        time.monotonic_ns(), observed[i]["flows"], unreplied[i]
                    ),
                )
        if all(smoke.events(log, "READY") for log in logs):
            break
        if all(p.poll() is not None for p in jobs):
            break
        exhausted = min(len(smoke.events(log, "EXHAUSTED")) for log in logs)
        if (
            g.case in PRE or g.case == "long-r1024" or g.case in rollover.CASES
        ) and exhausted:
            # In the six-round boundary run, both production processes
            # must reach a terminal result without a lab-generated SIGINT.
            if exhausted == rounds and rounds < 6:
                smoke.stop(jobs)
                cancelled = True
                break
            if len(cleared) < exhausted and not any(now):
                cleared.append(round(elapsed, 3))
            require(
                max(len(smoke.events(l, "AUTHORIZED")) for l in logs)
                <= len(cleared) + 1,
                "live tuples carried to next round",
            )
        time.sleep(0.035 if not exhausted else 0.40)
    # The first READY can race a short final burst. Keep the sampled peak
    # separate from the count of actual sends recorded by each driver.
    peak = list(map(max, peak, counts(g, unreplied)))
    require(max(peak) <= 256, "end-of-open cap")
    snapshot = g.read()
    result = dict(
        ready=all(smoke.events(l, "READY") for l in logs),
        elapsed_ms=round(elapsed * 1000),
        peak=peak,
        cleared=cleared,
        stopped_in_cooldown=cancelled,
        nat=snapshot["nat"],
        core=snapshot["core"],
    )
    if unreplied is not None:
        result["unreplied_peak"] = unreplied
    if alone is not None:
        result["while_alone"] = alone
        result["lag_s"] = leases.STANDBY[g.case]
    if g.case in RESERVE:
        for n in result["nat"]:
            require(
                n["reserve_pass"] == min(RESERVE[g.case], n["open"])
                and n["reserve_drop"] + n["reserve_pass"] == n["open"],
                "pre-conntrack accounting",
            )
    if any(r["cap"] for r in snapshot["nat"]):
        smoke.dump(out / "opening.json", result)
        raise RuntimeError("gateway limiter")
    # A real 300 ms sampling deadline is an outcome, even in the control
    # arm. Reject an unexplained exit, a crash or any unmeasured peer send.
    if alone is None and not all(smoke.events(p, "OBSERVED") for p in logs):
        if any("observation_deadline" in p.read_text() for p in logs):
            require(
                not result["ready"]
                and all(
                    job.returncode in (1, 2)
                    and "panicked" not in p.read_text()
                    and not any(
                        smoke.events(p, k)
                        for k in ("ARMED", "AUTHORIZED", "ADMITTED", "BATCH", "RACE")
                    )
                    for p, job in zip(logs, jobs, strict=True)
                )
                and not any(
                    n.get(k, 0)
                    for n in snapshot["nat"]
                    for k in ("sent", "sent6", "sent_udp", "local")
                ),
                "unexplained exit or peer send after incomplete observation",
            )
            result.update(
                outcome="observation_deadline",
                authorization=[0, 0],
                gateways=[smoke.events(p, "GATEWAY") for p in logs],
                observed=[smoke.events(p, "OBSERVED") for p in logs],
            )
            verify_pacing(logs, result)
            return result
    if g.case in BACKGROUND:
        rates = []
        for i, job in g.loads.items():
            lines = (out / f"load-{i}.log").read_text().splitlines()
            stamps = [int(s) for s in lines if not s.startswith("paused ")]
            if i in g.load_gates or g.case == "moving-equal":
                slots = [int(s.removeprefix("paused ")) for s in lines]
                require(
                    len(slots) <= 300
                    and all(b - a >= 17000 for a, b in zip(slots, slots[1:])),
                    "competing load slot budget",
                )
            else:
                require(len(stamps) == len(lines), "unexpected load pause")
            require(
                job.poll() in (None, 0) and len(stamps) >= 3, "background interrupted"
            )
            rate = round(1e6 * (len(stamps) - 1) / (stamps[-1] - stamps[0]), 3)
            min_us = min(b - a for a, b in zip(stamps, stamps[1:]))
            require(min_us >= 17000, "background pacing")
            allocations = snapshot["nat"][i]["background"]
            require(3 <= allocations <= len(stamps) + 1, "background translation count")
            values = dict(slot=i, actual_hz=rate, min_us=min_us, mappings=allocations)
            if i in g.load_gates or g.case == "moving-equal":
                duration = slots[-1] - slots[0]
                values.update(
                    offered=len(slots),
                    paused=len(slots) - len(stamps),
                    offered_hz=round(1e6 * (len(slots) - 1) / duration, 3),
                    actual_hz=round(1e6 * (len(stamps) - 1) / duration, 3),
                )
            if g.case in VARIATIONS:
                import statistics

                values["interval_std_us"] = round(
                    statistics.pstdev(b - a for a, b in zip(stamps, stamps[1:])), 1
                )
                if g.case == "jitter":
                    require(values["interval_std_us"] > 1500, "no effective jitter")
                else:
                    require(changed_us is not None, "load phase not activated")
                    for key, stage in [
                        ("before", [s for s in stamps if s < changed_us]),
                        ("after", [s for s in stamps if s >= changed_us]),
                    ]:
                        require(len(stage) >= 2, "insufficient background samples")
                        values[key] = round(
                            (len(stage) - 1) * 1e6 / (stage[-1] - stage[0]), 3
                        )
                    fast, slow = (
                        (values["after"], values["before"])
                        if g.case == "surge"
                        else (values["before"], values["after"])
                    )
                    require(fast >= 3 * slow, "no effective change in rate")
            rates.append(values)
        result["loads"] = rates
        result["load_hz"] = min(r["actual_hz"] for r in rates)
    if g.case in COLLISIONS:
        result["target_ports"] = []
        flows = []
        for gw, row in zip(g.gws, snapshot["nat"], strict=True):
            table = json.loads(
                run(gw, "nft", "-j", "list", "set", "inet", "ct1", "target_ports")
            )
            (ports,) = [e["set"] for e in table["nftables"] if "set" in e]
            total = len(ports.get("elem", []))
            require(bool(total) == bool(row["targets"]), "missing target count")
            result["target_ports"].append(total)
            flows.append(
                postnat_flows(
                    json.loads(
                        run(gw, "nft", "-j", "list", "set", "inet", "ct1", "translated")
                    )
                )
            )
            require(
                len(flows[-1]) <= row["translated_open"] <= row["targets"],
                "post-SNAT telemetry",
            )
        single = all(len(smoke.events(log, "AUTHORIZED")) == 1 for log in logs)
        result["crossing"] = intersections(flows, single)
        if not baseline:
            for log, n in zip(logs, result["target_ports"], strict=True):
                batch = smoke.events(log, "BATCH")
                modes = [
                    (x["decision"].get("batch") or {}).get("strategy")
                    for x in smoke.events(log, "ARMED")
                ]
                if "FixedPair" in modes or g.case not in MOVING:
                    require(n <= len(batch), "too many peer targets")
    if baseline and g.case == "tcp-blocked":
        require(
            not result["ready"]
            and all(
                row["block_mapping_tcp"] > 0 and row["sent"] == 0
                for row in snapshot["nat"]
            )
            and not any(smoke.events(log, "AUTHORIZED") for log in logs),
            "TCP negative control",
        )
        result["outcome"] = "tcp_unavailable"
        return result
    if alone is not None and not all(smoke.events(log, "OBSERVED") for log in logs):
        require(
            not result["ready"]
            and not any(smoke.events(log, "ADMITTED") for log in logs),
            "incomplete pair",
        )
        result["outcome"] = "standby_timeout"
        return result
    observed = smoke.process_events(logs, "OBSERVED")
    result["observed"] = observed
    if g.case in ("moving-race", "moving-closed") and (not baseline or earlier_m2):
        require(
            all(
                o["tcp_available"]
                and o.get("udp", {}).get("mapping") == "Eim"
                and o["udp"]["arrival_ttl"] == 8
                for o in observed
            ),
            "missing simultaneous TCP motion and UDP evidence",
        )
        if g.case == "moving-closed":
            require(
                not any(
                    smoke.events(p, "READY")
                    and smoke.events(p, "ADMITTED")[-1]["carrier"] == "udp-ct1"
                    for p in logs
                ),
                "black hole admitted",
            )
    if automatic:
        require(
            all(
                row.get("udp", {}).get("arrival_ttl") == row["nat_exit_hops"] == 2
                and row["hops_origin"] == "observer_ttl_bound"
                for row in observed
            ),
            "missing automatic TTL evidence",
        )
        require(snapshot["core"]["expired"] > 0, "missing ordered SYN")
    if g.case in THRESHOLD and not baseline:
        require(all(row["tcp_available"] for row in observed), "missing TCP evidence")
        for i, row in enumerate(observed):
            if g.case == "ttl-one" and i == 1:
                require(
                    "udp" not in row
                    and row["nat_exit_hops"] is None
                    and snapshot["nat"][i]["block_observer_udp"] > 0,
                    "missing blocked flight",
                )
            else:
                require(
                    row["udp"]["arrival_ttl"] == row["nat_exit_hops"] == 8
                    and row["hops_origin"] == "observer_ttl_bound"
                    and snapshot["nat"][i]["limited"] > 0,
                    "threshold proof",
                )
        if g.case == "ttl-one":
            require(
                not any(r["sent_udp"] for r in snapshot["nat"]),
                "incomplete UDP proof authorized a peer datagram",
            )
    if (
        g.case in UDP
        and not baseline
        and g.case not in ("udp-blocked", "v6-udp-lost", "ttl-one")
    ):
        require(
            all("udp" in row and row["udp"]["samples"] == 6 for row in observed),
            "missing UDP evidence",
        )
    if g.case in ISOLATED_V6:
        require(
            [o["ipv6_observed"] for o in observed] == [True, g.case != "dual-missing"],
            "v6 evidence",
        )
        require(
            not any(n["sent"] or n["sent_udp"] for n in snapshot["nat"]),
            "unexpected IPv4 peer attempt",
        )
        if g.case == "dual-missing":
            require(
                not any(n["sent6"] for n in snapshot["nat"]),
                "v6 requires both receipts",
            )
        if g.case == "dual-closed" and not baseline:
            require(
                all(n["v6_blackhole"] > 0 for n in snapshot["nat"]),
                "missing black hole",
            )
    elif g.dual:
        require(all(o["ipv6_observed"] for o in observed), "incomplete v6 evidence")
        if g.case != "dual-ok":
            require(
                sum(r["v6_blackhole"] for r in snapshot["nat"]) > 0, "no IPv6 attempt"
            )
    result["authorization"] = [len(smoke.events(l, "AUTHORIZED")) for l in logs]
    result["race"] = [smoke.events(p, "RACE") for p in logs]
    if g.case in ("overflow", "unstable") or any(
        smoke.events(l, "RESAMPLE") for l in logs
    ):
        again = [smoke.events(p, "RESAMPLE") for p in logs]
        result["rechecks"] = [len(v) for v in again]
        require(
            result["rechecks"][0] == result["rechecks"][1] <= 1,
            "extra prediction retries",
        )
        for log, events in zip(logs, again, strict=True):
            if events:
                armed = smoke.events(log, "ARMED")
                declined = smoke.events(log, "DECLINED")
                # Resampling can prove that a second attempt is unsafe.
                # Both a fresh signed refusal and a rearmed pair retire H1.
                decisions = armed + declined
                require(
                    len(decisions) == 2
                    and len(armed) > 0
                    and armed[0]["hash"] == events[0]["hash"] != decisions[1]["hash"]
                    and len(smoke.events(log, "OBSERVED")) == 2
                    and (
                        not declined
                        or (
                            len(smoke.events(log, "AUTHORIZED")) == 1
                            and smoke.events(log, "STOP")[-1]["syn"] == 0
                        )
                    ),
                    "missing recheck proof",
                )
    result["gateways"] = [smoke.events(p, "GATEWAY") for p in logs]
    result["clock_error_us"] = [
        [a["uncertainty_us"] for a in smoke.events(p, "ARMED")] for p in logs
    ]
    if g.case in ("lost-select", "lost-ack") and not baseline:
        require(
            sum(r.get("lost_nomination", 0) for r in snapshot["nat"]) == 1,
            "missing nomination loss",
        )
    if g.case in conditions.FILTERS:
        for item, (_, want) in zip(observed, conditions.FILTERS[g.case], strict=True):
            if g.control and want in ("Adf", "Eif"):
                want = "Apdf"
            require(
                item.get("udp", {}).get("filtering") == want,
                "filtering witness mismatch",
            )
    if g.case.startswith("return-") and not baseline:
        for i, (_, f) in enumerate(conditions.FILTERS[g.case]):
            if f == "Eif":
                require(
                    snapshot["nat"][i]["random_udp"] == 6,
                    "listener allocated an outbound translation",
                )
    if g.case in conditions.COMMON and not g.allow_local:
        require(snapshot["nat"][0]["local"] == 0, "local scope leaked")
    verify_rounds(logs, result)
    verify_pacing(logs, result)
    if rounds == 6 and g.case in PRE:
        for log, job in zip(logs, jobs, strict=True):
            attempts = smoke.events(log, "ARMED")
            exhausted = smoke.events(log, "EXHAUSTED")
            require(len(attempts) <= 6 and len(exhausted) <= len(attempts), "round cap")
            if len(exhausted) == 6:
                require(
                    exhausted[-1]["next"] is None
                    and exhausted[-1]["index"] == 5
                    and job.poll() in (1, 2)
                    and "panicked" not in log.read_text()
                    and not result["ready"]
                    and not result["stopped_in_cooldown"],
                    "not a terminal exhaustion",
                )
        result["exhaustions"] = [len(smoke.events(p, "EXHAUSTED")) for p in logs]
    if g.case in rollover.CASES:
        rollover.verify(g.case, logs, result, smoke.events)
    for event in ("ARMED", "AUTHORIZED", "DECLINED"):
        both = [[x["hash"] for x in smoke.events(log, event)] for log in logs]
        require(both[0] == both[1], "H mismatch: " + event)
    if result["ready"]:
        require(
            all(
                smoke.events(l, "ARMED") and smoke.events(l, "AUTHORIZED") for l in logs
            ),
            "missing two-party authorization",
        )
        if profile == "d-stealth" or g.case in UNEVEN_PRE:
            # Both arms of every unequal-width pre-punch trial also lose
            # this lab-only control connection before the idle interval.
            # Only our isolated child, launched by this trial's Scope.
            # Confirm process exit before sending the first application bytes.
            require(
                coordinator_job is not None and coordinator_job.poll() is None,
                "coordinator already absent",
            )
            smoke.stop([coordinator_job])
            require(coordinator_job.returncode == 0, "observer still running")
            result["offline_media"] = True
        try:
            media(g, out, jobs, logs, result, profile)
        except Exception:
            # A failed application probe must never appear as a completed
            # sample. Preserve pre-media NAT counters for incident analysis.
            smoke.dump(out / "opening.json", dict(result, ready=False, app_ready=True))
            raise
        if g.case in COLLISIONS and result["carrier"] == "raw-ct1":
            require(
                result["crossing"]["inverse"] >= 1, "no inverse pair for TCP success"
            )
    else:
        require(
            not any(smoke.events(l, "ADMITTED") for l in logs), "one-sided admission"
        )
        result["outcome"] = (
            "declined"
            if smoke.events(logs[0], "STOP")
            else "exhausted" if smoke.events(logs[0], "EXHAUSTED") else "open_failed"
        )
    return result


def valid_compact_comparison(cases, rounds):
    return rounds == 1 and bool(cases) and set(cases) <= COMPACT


def udp_observers(case, baseline, earlier_m2=False, profile="d-fast"):
    # The A arm is not always M1. Both arms of the filter and idle
    # comparisons use M2, even though only B enables the option under test.
    if profile == "d-stealth" and case in ("strict", "strict-reverse"):
        return True
    return case in UDP and (
        not baseline
        or earlier_m2
        or case in conditions.FILTERS
        or case in conditions.WARM
    )


def trial(
    case, seed, bin_dir, out, baseline, rounds, earlier_m2=False, profile="d-fast"
):
    g = Graph(case, seed, baseline)
    out.mkdir()
    try:
        with g.network():
            with tempfile.TemporaryDirectory(dir=out) as tmp, smoke.coordinator(
                g,
                out,
                Path(tmp),
                bin_dir / "conwutun-coordinator",
                udp=udp_observers(case, baseline, earlier_m2, profile),
            ) as (home, pin, coordinator_job):
                result = exercise(
                    g,
                    out,
                    home,
                    pin,
                    bin_dir / "conwu",
                    baseline,
                    rounds,
                    earlier_m2,
                    profile,
                    coordinator_job,
                )
                smoke.clean(g.ends)
                if g.case in leases.CASES:
                    result["leases"] = []
                    for i, inner in enumerate(g.inner):
                        entries = run(
                            inner, "nft", "list", "set", "ip", "ct_alloc", "leases"
                        )
                        log = (out / f"gw{i}.log").read_text().splitlines()
                        require(
                            g.routers[i].poll() is None and "30400" not in entries,
                            "lease residue",
                        )
                        expected = int(
                            not baseline
                            and case in leases.PCP | leases.PMP | leases.IGD
                        )
                        udp_lease = int(not baseline and case == "pcp-dual")
                        require(
                            "30400"
                            not in run(
                                inner,
                                "nft",
                                "list",
                                "set",
                                "ip",
                                "ct_alloc",
                                "udp_leases",
                            )
                            and log.count("udp-acquire")
                            == log.count("udp-revoke")
                            == udp_lease,
                            "UDP lease count",
                        )
                        if case in leases.LOST and not baseline:
                            require("drop-reply" in log, "no lost lease response")
                        if case in leases.STANDBY:
                            expected = log.count("acquire")
                            require(
                                expected <= 4
                                and (not result["ready"] or expected >= 1),
                                "unexpected standby leases",
                            )
                        require(
                            log.count("acquire") == log.count("revoke") == expected,
                            "lease count",
                        )
                        require(
                            "DeletePortMapping" not in log or case in leases.IGD,
                            "foreign deletion",
                        )
                        if not baseline and case in leases.UNCONFIRMED:
                            require(
                                log.count("drop-reply") == 2
                                and not any(result["gateways"]),
                                "unconfirmed mapping trusted",
                            )
                        if not baseline and case in ("pcp-malformed", "pmp-malformed"):
                            require(
                                log.count("truncate") == 2
                                and not any(result["gateways"]),
                                "malformed reply trusted",
                            )
                        if not baseline and case in leases.SHORT:
                            require(
                                log.count("short-header") == 2
                                and log.count("drop-close") == i
                                and not any(result["gateways"])
                                and not any(result["authorization"])
                                and not result["ready"],
                                "unconfirmed short mapping used or close loss not exercised",
                            )
                        if not baseline and case == "igd-permanent":
                            require(
                                not any(result["gateways"])
                                and log.count("DeletePortMapping") == 1,
                                "permanent mapping retained",
                            )
                        result["leases"].append(log)
    finally:
        if g.scope.audit:
            smoke.dump(out / "cleanup.json", g.scope.audit)
    require(g.scope.audit and g.scope.audit["parent_restored"], "no cleanup audit")
    result.update(case=case, seed=seed, arm="A" if baseline else "B")
    smoke.dump(out / "result.json", result)
    return result


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--bin", type=Path, required=True)
    control = ap.add_mutually_exclusive_group()
    control.add_argument("--m1", type=Path)
    control.add_argument(
        "--stealth",
        action="store_true",
        help="standalone signed D-Stealth handoff check, separate from paired trials",
    )
    control.add_argument(
        "--prior-m2",
        type=Path,
        help="earlier production M2 build for a separately reported ablation",
    )
    ap.add_argument("--output", type=Path, required=True)
    ap.add_argument("--seed", type=int, default=300)
    ap.add_argument("--trials", type=int, default=1)
    ap.add_argument("--rounds", type=int, choices=range(1, 7), default=1)
    ap.add_argument("cases", nargs="+", choices=SHAPES)
    opts = ap.parse_args()
    require(
        0 <= opts.seed < 10000
        and 1 <= opts.trials <= 100
        and opts.trials + opts.seed <= 10000,
        "trial bounds",
    )
    require(
        not set(opts.cases).intersection(conditions.CLOCKS) or opts.m1,
        "clock controls require the same M1 binary on both arms",
    )
    require(len(set(opts.cases)) == len(opts.cases), "duplicate case")
    if "moving-equal" in opts.cases:
        require(
            opts.m1
            and len(opts.cases) == opts.rounds == 1
            and 7300 <= opts.seed
            and opts.seed + opts.trials <= 7348,
            "standalone fixed-budget comparison",
        )
    require(
        not opts.prior_m2
        or set(opts.cases) <= set(BACKGROUND) | set(leases.STANDBY)
        or valid_compact_comparison(opts.cases, opts.rounds),
        "prior-M2 comparisons need a fixed ablation design",
    )
    require(
        not opts.m1 or not set(opts.cases).intersection(leases.STANDBY),
        "standby requires two M2 builds",
    )
    require(
        not opts.stealth
        or set(opts.cases)
        <= {
            "tcp-blocked",
            "adf",
            "return-large",
            "strict",
            "strict-reverse",
            "lan",
            "v6-tcp-only",
            "dual-ok",
            "warm",
            "warm-udp",
        },
        "D-Stealth smoke requires a positive case",
    )
    profile = "d-stealth" if opts.stealth else "d-fast"
    baseline = opts.prior_m2 or opts.m1
    require(
        not set(opts.cases).intersection(rollover.CASES)
        or (
            baseline is None and opts.rounds == 2 and set(opts.cases) <= rollover.CASES
        ),
        "spillover compares three fresh observation conditions of the same executable",
    )
    root = opts.output.resolve()
    root.mkdir(mode=0o700)
    builds = {}
    for label, folder in (("A", baseline), ("B", opts.bin)):
        if folder is None:
            continue
        binaries = [folder / "conwu", folder / "conwutun-coordinator"]
        info = json.loads(run([], binaries[0], "build-info"))
        require(
            info["production"] and info["conwutun"] and not info["labApi"],
            "production binaries",
        )
        builds[label] = {
            x.name: hashlib.sha256(x.read_bytes()).hexdigest() for x in binaries
        }
    smoke.dump(
        root / "build.json",
        {
            "binaries": builds,
            "profile": profile,
            "control": "earlier-M2" if opts.prior_m2 else "M1" if opts.m1 else None,
            "suppress_witness_A": sorted(conditions.FILTERS),
            "fixed_delay_m1_pair": sorted(conditions.CLOCKS),
            "idle_control_m2_pair": sorted(conditions.WARM),
        },
    )
    smoke.dump(
        root / "design.json",
        {
            "cases": opts.cases,
            "start": opts.seed,
            "trials": opts.trials,
            "arms": list(builds),
            "rounds": opts.rounds,
            "binary": {
                case: {
                    arm: "A" if conditions.use_m1(case, arm) else "B" for arm in builds
                }
                for case in opts.cases
            },
        },
    )
    for case in opts.cases:
        for seed in range(opts.seed, opts.seed + opts.trials):
            for arm in sorted(builds, reverse=(seed % 2 == 1)):
                r = trial(
                    case,
                    seed,
                    (baseline if conditions.use_m1(case, arm) else opts.bin),
                    root / f"{case}-{seed}-{arm}",
                    arm == "A",
                    opts.rounds,
                    earlier_m2=bool(opts.prior_m2),
                    profile=profile,
                )
                if opts.stealth:
                    expected = (
                        "udp-ct1"
                        if case
                        in {"tcp-blocked", "adf", "return-large", "lan", "warm-udp"}
                        else "raw-ct1"
                    )
                    require(
                        r.get("ready")
                        and r["carrier"] == expected
                        and r["profile"] == profile
                        and r.get("offline_media") is True,
                        "D-Stealth handoff",
                    )
                print(
                    case,
                    seed,
                    arm,
                    r.get("ready"),
                    r.get("outcome", r.get("method")),
                    r.get("peak"),
                    r.get("elapsed_ms"),
                    flush=True,
                )


if __name__ == "__main__":
    main()
