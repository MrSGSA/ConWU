"""Five private namespaces. Only the core can see both NAT gateways.

All external addresses are documentation prefixes. We install no DNAT or
default routes. Each gateway allocates only on a real outgoing new flow.
"""

from contextlib import contextmanager
from ipaddress import ip_address
import json
import random
import re
import sys

from scope import Scope, current, invoke, in_ns as run, no_offloads, require

SRC4 = ("10.221.1.2", "10.221.2.2")
WAN4 = ("192.0.2.1", "198.51.100.1")
CTRL4 = ("203.0.113.2", "203.0.113.3")
OBSERVER6 = "2001:db8:9::2"
CASES = {
    "e512": ("E", "R512"),
    "eim": ("E", "E"),
    "pool": ("P2", "E"),
    "dual": ("P3", "E"),
    "v6-missing": ("P2", "E"),
    "large": ("P6", "E"),
    "wide": ("W", "W"),
    "over": ("R2048", "R2048"),
}
NEGATIVE = {
    "large": "large_pool_multi_ip",
    "wide": "both_dispersed",
    "over": "pair_budget_exceeded",
}
V6 = ("2001:db8:1::2", "2001:db8:2::2")
PORT = 30400


def addresses(shape, i):
    base = ip_address(WAN4[i])
    n = int(shape[1:]) if shape.startswith("P") else 1
    return [str(base + 4 * j) for j in range(n)]


def sequence(shape, seed, i):
    if not shape.startswith("R"):
        return random.Random(0x43543100 + 997 * seed + i).sample(
            range(16384, 65535), 1024
        )
    width = int(shape[1:])
    rng = random.Random(0x43543100 + 997 * seed + i)
    base = 49152 + 4096 * i + width * rng.randrange(4096 // width)
    return rng.sample(range(base, base + width), width)


def peer_entries(g, tables=None):
    """Count distinct TCP translations per gateway, including both directions.

    A live /proc seq_file walk can repeat entries while the hash table changes.
    Timers and counters may change between reads of the same translation.
    """
    groups = []
    for table in g.tables() if tables is None else tables:
        rows = {}
        for line in table.splitlines():
            if "tcp" not in line:
                continue
            fields = re.findall(r"(src|dst|sport|dport)=(\S+)", line)
            require(
                [k for k, _ in fields] == ["src", "dst", "sport", "dport"] * 2,
                "incomplete bidirectional conntrack tuple",
            )
            family = line.split()[0]
            require(family in ("ipv4", "ipv6"), "conntrack family")
            ips = {str(ip_address(v)) for k, v in fields if k in ("src", "dst")}
            if ips.intersection((*g.obs, OBSERVER6)):
                continue
            require(
                ips.intersection({*g.public[0], *g.public[1], *V6}),
                "foreign conntrack entry",
            )
            zone = re.search(r"\bzone=(\d+)\b", line)
            key = (family, int(zone[1]) if zone else 0, tuple(v for _, v in fields))
            if key not in rows or "ESTABLISHED" in line:
                rows[key] = line
        groups.append(list(rows.values()))
    return groups


def established(g):
    return [[l for l in group if "ESTABLISHED" in l] for group in peer_entries(g)]


def install(node, text):
    invoke([*node, "nft", "-f", "-"], data=text.strip() + "\n")


def counters(where):
    blob = json.loads(run(where, "nft", "-j", "list", "table", "inet", "ct1"))
    return {
        r["comment"]: x["counter"]["packets"]
        for entry in blob["nftables"]
        if (r := entry.get("rule")) and r.get("comment")
        for x in r["expr"]
        if "counter" in x
    }


def wire(a, dev, ip, b, other, addr, v6):
    run(
        a,
        "ip",
        "link",
        "add",
        dev,
        "type",
        "veth",
        "peer",
        "name",
        other,
        "netns",
        b[2],
    )
    for who, name, address in ((a, dev, ip), (b, other, addr)):
        (link,) = json.loads(run(who, "ip", "-j", "-d", "link", "show", "dev", name))
        require(
            link["linkinfo"]["info_kind"] == "veth" and link["mtu"] == 1500,
            "unexpected lab device",
        )
        no_offloads(who, name)
        run(who, "ip", "link", "set", "dev", name, "up")
        run(
            who,
            "ip",
            "addr",
            "add",
            address + ("/64" if v6 else "/30"),
            "dev",
            name,
            *(["nodad"] if v6 else []),
        )


def route(who, destinations, gateway):
    for dst in destinations:
        run(who, "ip", "route", "add", dst, "via", gateway)


def forwarding(node, v6):
    # Only after proving that this is an empty newly created namespace.
    name = "ipv6/conf/all/forwarding" if v6 else "ipv4/ip_forward"
    run(
        node,
        sys.executable,
        "-B",
        "-c",
        "from pathlib import Path;Path('/proc/sys/net/" + name + "').write_text('1')",
    )


class Graph:
    def __init__(self, case, seed=0):
        require(case in CASES and 0 <= seed < 10000, "case/seed")
        self.case, self.seed = case, seed
        self.local = SRC4
        self.wan = WAN4
        self.obs = CTRL4
        self.core = None
        self.shapes = CASES[case]
        self.dual = case in ("dual", "v6-missing")
        self.public = [addresses(s, i) for i, s in enumerate(self.shapes)]
        self.scope = Scope()

    def check(self):
        require(
            self.core and self.host != current() == self.ns, "not in disposable graph"
        )

    def spawn(self, args, **kwargs):
        self.check()
        return self.scope.spawn(args, **kwargs)

    def peers(self, i):
        return self.public[1 - i]

    def allocation(self, i, dev, kind, wan):
        self.check()
        if kind.startswith("P"):
            for ip in self.public[i][1:]:
                run(dev, "ip", "addr", "add", ip + "/32", "dev", "outside")
                route(self.core, [ip], wan)
            table = ", ".join(f"{j} : {ip}" for j, ip in enumerate(self.public[i]))
            return f"snat to numgen inc mod {len(self.public[i])} map {{ {table} }}"
        if kind.startswith("R") or kind == "W":
            seq = sequence(kind, self.seed, i)
            table = ", ".join(f"{j} : {p}" for j, p in enumerate(seq))
            return f"tcp sport 1-65535 snat to {wan} : numgen inc mod {len(seq)} map {{ {table} }}"
        return f"snat to {wan}"

    def translator(self, i, dev, kind, wan, outer):
        self.check()
        tag = "ip"
        peers = self.peers(i)
        peer = peers[0] if len(peers) == 1 else "{ " + ", ".join(peers) + " }"
        assign = self.allocation(i, dev, kind, wan)
        # Admission is conntrack reply-only. If a SYN reaches a public IP
        # before matching egress, this namespace sends a real RST.
        install(
            dev,
            f"""
table inet ct1 {{
 chain before {{
  type filter hook prerouting priority -450; policy accept;
  iifname "inside" {tag} daddr {peer} meta l4proto tcp counter comment "sent"
  iifname "inside" {tag} daddr {peer} tcp flags & (syn|ack) == syn counter comment "open"
  iifname "outside" {tag} saddr {peer} tcp flags & rst == rst counter comment "reset_in"
  iifname "inside" {tag} daddr {peer} tcp flags & rst == rst counter comment "reset_out"
  iifname "inside" meta l4proto tcp counter comment "all_tcp"
 }}
 chain ingress {{
  type filter hook input priority 0; policy accept;
  iifname "outside" {tag} saddr {peer} tcp flags & (syn|ack) == syn counter reject with tcp reset comment "early"
 }}
 chain state {{
  type filter hook forward priority 0; policy drop;
  iifname "outside" {tag} saddr {peer} tcp flags & rst == rst ct direction reply ct state established counter comment "matched_rst"
  ct state invalid counter drop comment "invalid"
  iifname "inside" oifname "outside" ct state {{new,established,related}} accept
  iifname "outside" oifname "inside" ct state {{established,related}} counter accept comment "passed"
  iifname "outside" {tag} saddr {peer} tcp flags & (syn|ack) == syn counter reject with tcp reset comment "stray"
 }}
}}
""",
        )
        # The NAT chain runs for a new original tuple only, not per segment or
        # retransmission. Count all TCP connections, including the observers.
        assignment = (
            f'tcp flags & syn == syn limit rate over 64/second burst 64 packets counter drop comment "cap"\n'
            'tcp flags & syn == syn counter comment "flows"\n'
        )
        install(
            dev,
            f"""
table {tag} ct_alloc {{
 chain allocate {{
  type nat hook postrouting priority srcnat; policy accept;
  oifname != "outside" return
  ip saddr != {self.inside_address(i)} return
  {assignment}
  {assign}
 }}
}}
""",
        )
        self.nats.append((dev, outer))

    def inside_address(self, i):
        return self.local[i]

    def edge(self, i, node, gw, router, near):
        wire(node, "ctedge", self.local[i], gw, "inside", router, False)
        route(node, near, router)

    def setup(self):
        self.check()
        for ip in self.obs:
            run(self.core, "ip", "addr", "add", ip + "/32", "dev", "lo")
        forwarding(self.core, False)
        self.nats = []
        for i, (node, gw) in enumerate(zip(self.ends, self.gws, strict=True)):
            forwarding(gw, False)
            router = self.local[i][:-1] + "1"
            near = [*self.obs, *self.peers(i)]
            self.edge(i, node, gw, router, near)
            wan = self.wan[i]
            middle = wan[:-1] + "2"
            port = f"ctcore{i}"
            wire(gw, "outside", wan, self.core, port, middle, False)
            route(gw, near, middle)
            self.translator(i, gw, self.shapes[i], wan, True)
            run(
                self.core,
                "tc",
                "qdisc",
                "add",
                "dev",
                port,
                "root",
                "netem",
                "limit",
                "2000",
                "delay",
                "30ms",
            )
        install(
            self.core,
            """
table inet ct1 {
 chain inspect {
  type filter hook prerouting priority -450; policy accept;
  ip frag-off & 0x3fff != 0 counter comment "frag4"
  exthdr frag exists counter comment "frag6"
  meta length > 1500 counter comment "oversize_all"
  ip ttl 1 tcp flags & syn == syn counter comment "expired"
 }
 chain transit {
  type filter hook forward priority 0; policy drop;
  meta length > 1500 counter comment "oversize"
  tcp flags & rst == rst counter comment "rst"
  meta l4proto tcp ct state established counter comment "established"
  meta l4proto tcp counter comment "wire"
  meta l4proto tcp accept
  meta l4proto { icmp,ipv6-icmp } accept
 }
}
""",
        )
        if self.dual:
            self.add_v6()
        for node in self.all:
            for family in ("-4", "-6"):
                require(
                    not run(node, "ip", family, "route", "list", "default").strip(),
                    "unexpected default route",
                )

    @contextmanager
    def network(self):
        require(sys.platform == "linux" and self.core is None, "Linux only")
        with self.scope.network() as scope:
            self.host, self.ns = scope.host, scope.ns
            try:
                self.ends = ([], scope.fresh())
                self.core = scope.fresh()
                self.gws = (scope.fresh(), scope.fresh())
                self.all = [*self.ends, self.core, *self.gws]
                for node in self.all:
                    rows = json.loads(run(node, "ip", "-j", "link"))
                    require([r["ifname"] for r in rows] == ["lo"], "not empty")
                    run(node, "ip", "link", "set", "lo", "up")
                self.setup()
                yield self
            finally:
                self.core = None

    def read(self):
        self.check()
        rows = []
        for node, outer in self.nats:
            d = counters(node)
            table = json.loads(
                run(node, "nft", "-j", "list", "table", "ip", "ct_alloc")
            )
            d.update(
                {
                    r["comment"]: x["counter"]["packets"]
                    for entry in table["nftables"]
                    if (r := entry.get("rule")) and "comment" in r
                    for x in r["expr"]
                    if "counter" in x
                }
            )
            d["outer"] = outer
            rows.append(d)
        return dict(nat=rows, core=counters(self.core))

    def tables(self):
        self.check()
        return [run(p, "cat", "/proc/net/nf_conntrack") for p, _ in self.nats]

    def add_v6(self):
        forwarding(self.core, True)
        run(self.core, "ip", "addr", "add", OBSERVER6 + "/128", "dev", "lo", "nodad")
        for i, (node, gw) in enumerate(zip(self.ends, self.gws)):
            forwarding(gw, True)
            local, peer = V6[i], V6[1 - i]
            router = local[:-1] + "1"
            wan = f"2001:db8:1{i+1}::1"
            middle = wan[:-1] + "2"
            for who, dev, ip in (
                (node, "ctedge", local),
                (gw, "inside", router),
                (gw, "outside", wan),
                (self.core, f"ctcore{i}", middle),
            ):
                run(who, "ip", "addr", "add", ip + "/64", "dev", dev, "nodad")
            # Keep a usable v6 peer route even when one side cannot observe
            # its address. Both parties must then decline that path.
            destinations = (
                [peer]
                if self.case in ("v6-missing", "dual-missing") and i
                else [peer, OBSERVER6]
            )
            route(node, destinations, router)
            route(gw, [peer, OBSERVER6], middle)
            route(self.core, [local], wan)
            # Keep the isolated link deterministic. First-use neighbour
            # discovery jitter is outside the measured translation policy.
            for left, dev, addr, right, other in [
                (gw, "outside", middle, self.core, f"ctcore{i}"),
                (self.core, f"ctcore{i}", wan, gw, "outside"),
                (gw, "inside", local, node, "ctedge"),
            ]:
                (row,) = json.loads(run(right, "ip", "-j", "link", "show", other))
                run(
                    left,
                    "ip",
                    "-6",
                    "neigh",
                    "replace",
                    addr,
                    "lladdr",
                    row["address"],
                    "dev",
                    dev,
                    "nud",
                    "permanent",
                )
            # The raw driver only reads the neighbour for its *local* router.
            (row,) = json.loads(run(gw, "ip", "-j", "link", "show", "inside"))
            run(
                node,
                "ip",
                "-6",
                "neigh",
                "replace",
                router,
                "lladdr",
                row["address"],
                "dev",
                "ctedge",
                "nud",
                "permanent",
            )
            install(
                gw,
                f"""
add rule inet ct1 before iifname "inside" ip6 daddr {peer} meta l4proto tcp counter comment "sent6"
add rule inet ct1 before iifname "inside" ip6 daddr {peer} tcp flags & (syn|ack) == syn counter comment "open6"
""",
            )
