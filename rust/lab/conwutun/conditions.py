"""Optional translation/filter combinations inside the disposable CT-001 graph.

The experiment exposes no general destination or rule injection interface.
Only deterministic document addresses are reachable. NAT state is created by
the same six observations as in the client, before the first candidate.
"""

import json

from scope import in_ns as run, require
import topology as net

# Each entry describes independent UDP mapping and filtering policies.
# ADF in 'adf-pair' tracks contacts per inside endpoint. 'per-map' keeps the
# same history per allocated external mapping and is an intentional counterexample.
LARGE_FILTERS = {
    "large-adf": (("R512", "Adf"), ("R512", "Adf")),
    "large-eif": (("R1024", "Eif"), ("R1024", "Eif")),
    "return-large": (("R2048", "Eif"), ("R2048", "Apdf")),
}
FILTERS = {
    **LARGE_FILTERS,
    "eif": (("E", "Eif"), ("R256", "Apdf")),
    "adf": (("E", "Adf"), ("R256", "Apdf")),
    "apdf": (("E", "Apdf"), ("R256", "Apdf")),
    "eif-pair": (("R256", "Eif"), ("R256", "Eif")),
    "adf-pair": (("R256", "Adf"), ("R256", "Adf")),
    "per-map": (("R256", "Adf"), ("R256", "Adf")),
    "return-strict": (("R256", "Eif"), ("E", "Apdf")),
    "return-reverse": (("E", "Apdf"), ("R256", "Eif")),
    "return-pair": (("R256", "Eif"), ("R256", "Apdf")),
    "return-step": (("D", "Eif"), ("R256", "Apdf")),
    "return-closed": (("R256", "Eif"), ("R256", "Apdf")),
    "adf-strict": (("R256", "Adf"), ("E", "Apdf")),
    "delta-adf": (("D", "Adf"), ("R256", "Adf")),
    "unknown": (("E", "Unknown"), ("E", "Unknown")),
}
# Per-gateway, before connection tracking. The separate continuous-load
# experiment has a tighter quota, derived independently in continuous.py.
RESERVE = {
    "moving-25": 248,
    "moving-50": 248,
    "moving-race": 248,
    "moving-closed": 248,
    "moving-equal": 56,
}
COMMON = {"lan", "shared", "hairpin", "local-denied"}
WARM = {"warm", "warm-udp"}
CLOCKS = {"clock-access", "clock-backbone", "clock-zero"}
RETRIES = {"retry-access", "retry-backbone", "retry-zero"}


def use_m1(case, arm):
    # The clock experiment isolates one fixed external delay, so use M1
    # on both arms. The retry comparison then uses the actual two clients.
    return case in CLOCKS or (arm == "A" and case not in FILTERS and case not in WARM)


def timing(g):
    """In the clock controls B delays only the fast side's peer egress.
    One path delays A before NAT. Another delays only traffic to/from the
    observers. Both have the same nominal difference in clock RTTs.
    """
    g.check()

    def selective(node, dev, direction, network, ms, ordinary):
        # No selector accepts CLI input. The extra qdisc is owned exclusively
        # by the graph and uses addresses fixed before the experiment.
        run(
            node,
            "tc",
            "qdisc",
            "replace",
            "dev",
            dev,
            "root",
            "handle",
            "1:",
            "prio",
            "bands",
            "2",
            "priomap",
            *(["0"] * 16),
        )
        for k, delay in [(1, ordinary), (2, ms)]:
            if delay:
                run(
                    node,
                    "tc",
                    "qdisc",
                    "add",
                    "dev",
                    dev,
                    "parent",
                    f"1:{k}",
                    "handle",
                    f"{10*k}:",
                    "netem",
                    "delay",
                    f"{delay}ms",
                )
        run(
            node,
            "tc",
            "filter",
            "add",
            "dev",
            dev,
            "protocol",
            "ip",
            "parent",
            "1:",
            "prio",
            "1",
            "u32",
            "match",
            "ip",
            direction,
            network,
            "flowid",
            "1:2",
        )

    for i in range(2):
        run(
            g.core,
            "tc",
            "qdisc",
            "change",
            "dev",
            f"ctcore{i}",
            "root",
            "netem",
            "delay",
            "4ms",
        )
    if g.case.endswith("-access"):
        for node, dev in [(g.ends[0], "ctedge"), (g.gws[0], "inside")]:
            run(
                node, "tc", "qdisc", "add", "dev", dev, "root", "netem", "delay", "18ms"
            )
    elif g.case.endswith("-backbone"):
        selective(g.gws[0], "outside", "dst", "203.0.113.0/24", 18, 0)
        selective(g.core, "ctcore0", "src", "203.0.113.0/24", 22, 4)
    if g.case in CLOCKS and not g.control and g.case != "clock-zero":
        selective(g.ends[1], "ctedge", "dst", g.wan[0] + "/32", 18, 0)


def filters(g, index):
    g.check()
    mapping, behavior = FILTERS[g.case][index]
    node = g.gws[index]
    local, wan = g.local[index], g.wan[index]
    # Only model the first allocation as a live alternative-source binding.
    # Other allocations are subject to normal conntrack return checks.
    first = net.PORT
    if mapping != "E":
        seq = (
            list(range(41500, 41564))
            if mapping == "D"
            else net.sequence(mapping, g.seed, index)
        )
        first = seq[0]
        table = ", ".join(f"{k} : {p}" for k, p in enumerate(seq))
        net.install(
            node,
            f"""
insert rule ip ct_alloc allocate iifname "inside" udp sport {net.PORT} counter snat to {wan} : numgen inc mod {len(seq)} map {{ {table} }} comment "random_udp"
""",
        )
    if behavior == "Unknown":
        # The return-check response is much smaller than a six-point receipt.
        net.install(
            node,
            f"""
insert rule inet ct1 before iifname "outside" ip saddr {{ {g.obs[0]}, {g.obs[1]} }} udp sport 24511-24514 udp length < 370 counter drop comment "lost_control"
""",
        )
    if behavior not in ("Eif", "Adf"):
        return
    if behavior == "Eif":
        admission = ""
    elif g.case == "per-map":
        admission = f"ip saddr {g.obs[0]}"
    else:
        admission = "ip saddr @contacts"
    # Contacts and lifetime are local to this test, never learned from input
    # at the public side. Only the exact peer and two reflectors are present.
    net.install(
        node,
        f"""
add set ip ct_alloc contacts {{ type ipv4_addr; flags dynamic,timeout; timeout 45s; size 8; }}
add set inet ct1 active {{ type inet_service; flags dynamic,timeout; timeout 45s; size 4; }}
add chain ip ct_alloc outbound {{ type filter hook forward priority -20; policy accept; }}
add rule ip ct_alloc outbound iifname "inside" ip saddr {local} udp sport {net.PORT} update @contacts {{ ip daddr timeout 45s }}
insert rule inet ct1 state iifname "inside" ip daddr {g.obs[0]} udp dport 24511 update @active {{ udp sport timeout 45s }}
add chain ip ct_alloc inbound {{ type nat hook prerouting priority dstnat; policy accept; }}
add rule ip ct_alloc inbound iifname "outside" ip daddr {wan} udp dport {first} {admission} counter dnat to {local}:{net.PORT} comment "relaxed"
insert rule inet ct1 state iifname "outside" ip daddr {local} udp dport @active ct status dnat counter accept comment "filtered_in"
""",
    )
    if g.case == "return-closed":
        # The first incoming datagram can arrive but responses on this
        # reverse binding cannot leave the translator.
        net.install(
            node,
            f"""
insert rule inet ct1 state iifname "inside" ip daddr {g.wan[1-index]} meta l4proto udp ct direction reply counter drop comment "no_return"
""",
        )
    if g.control:
        # Same binaries and stateful data plane. Suppress only the signed
        # change-source witnesses. Preserve the control and all TTL replies.
        net.install(
            node,
            f"""
insert rule inet ct1 before iifname "outside" ip saddr {{ {g.obs[0]}, {g.obs[1]} }} udp sport 24514 udp length < 370 counter drop comment "lost_witness"
""",
        )


def common(g):
    """Two internal links, one translator, a shared WAN and no default route."""
    g.check()
    gw, unused = g.gws
    require(not json.loads(run(unused, "ip", "-j", "route")), "extra router")
    g.nats = [(gw, True)]
    net.forwarding(gw, False)
    for ip in g.obs:
        run(g.core, "ip", "addr", "add", ip + "/32", "dev", "lo")
    for i, node in enumerate(g.ends):
        router = g.local[i][:-1] + str(1 + 4 * i)
        net.wire(node, "ctedge", g.local[i], gw, f"ctlan{i}", router, False)
        net.route(node, [*g.obs, g.local[1 - i], g.wan[0]], router)
    net.wire(gw, "outside", g.wan[0], g.core, "ctcore0", "192.0.2.2", False)
    net.route(gw, g.obs, "192.0.2.2")
    for node in g.all:
        require(
            not run(node, "ip", "route", "list", "default").strip(),
            "unexpected gateway",
        )
    # A hairpin trial blocks direct local forwarding, although both members
    # have consented to a local attempt. Shared egress alone grants no such
    # permission in local-denied.
    allow = "drop" if g.case == "hairpin" else "accept"
    wan = g.wan[0]
    a, b = g.local
    net.install(
        gw,
        f"""
table inet ct1 {{
 chain before {{
  type filter hook prerouting priority -450; policy accept;
  iifname "ctlan*" ip daddr {wan} meta l4proto tcp counter comment "sent"
  iifname "ctlan*" ip daddr {wan} meta l4proto udp counter comment "sent_udp"
  iifname "ctlan*" ip daddr {{ {a}, {b} }} meta l4proto udp counter comment "local"
 }}
 chain state {{
  type filter hook forward priority 0; policy drop;
  ct state invalid drop
  oifname "outside" accept
  ct state established,related accept
  iifname "ctlan*" oifname "ctlan*" ct status dnat counter accept comment "hairpin"
  iifname "ctlan*" oifname "ctlan*" meta l4proto udp {allow}
 }}
}}
table ip ct_alloc {{
 chain allocate {{
  type nat hook postrouting priority srcnat; policy accept;
  tcp flags & syn == syn limit rate over 64/second burst 64 packets counter drop comment "cap"
  ip saddr {a} udp sport 30400 oifname "outside" snat to {wan}:30401
  ip saddr {b} udp sport 30400 oifname "outside" snat to {wan}:30402
  ip saddr {a} udp sport 30400 ct status dnat snat to {wan}:30401
  ip saddr {b} udp sport 30400 ct status dnat snat to {wan}:30402
  oifname "outside" snat to {wan}
 }}
 chain loop {{
  type nat hook prerouting priority dstnat; policy accept;
  iifname "ctlan0" ip daddr {wan} udp dport 30402 dnat to {b}:30400
  iifname "ctlan1" ip daddr {wan} udp dport 30401 dnat to {a}:30400
 }}
}}
""",
    )
    net.install(
        g.core,
        """
table inet ct1 {
 chain inspect {
  type filter hook prerouting priority -450; policy accept;
  ip frag-off & 0x3fff != 0 counter comment "frag4"
  exthdr frag exists counter comment "frag6"
  meta length > 1500 counter comment "oversize"
 }
}
""",
    )
