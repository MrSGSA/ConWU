"""Measure independent desktop CT/1 datagrams in the native-lab namespaces."""
import json
import os
import re
import select
import subprocess

RECV = """
import json, socket, sys, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind((sys.argv[1], 45739))
print("ready", flush=True)
end = time.monotonic() + 3
packets = []
while time.monotonic() < end:
    s.settimeout(max(.001, end - time.monotonic()))
    try:
        data, address = s.recvfrom(2048)
    except socket.timeout:
        break
    assert address[0] == sys.argv[2] and data == bytes([data[0]]) * (900 + data[0])
    packets.append([data[0], time.monotonic_ns()])
    if data[0] == 4:
        end = time.monotonic() + 1.3
print(json.dumps(packets))
"""
SEND = """
import json, socket, sys, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind((sys.argv[1], 0))
sent = {}
for n in (1, 2, 3, 4):
    sent[n] = time.monotonic_ns()
    s.sendto(bytes([n]) * (900 + n), (sys.argv[2], 45739))
    time.sleep(.005)
print(json.dumps(sent))
"""


TCP_ECHO = """
import socket, sys, time
payload = bytes(range(256)) * 128

def receive(conn):
    # settimeout uses a non-blocking fd. Even MSG_WAITALL can return a
    # single TCP segment, so keep a single deadline across all reads.
    deadline = time.monotonic() + 8
    data = bytearray()
    while len(data) < len(payload):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError(f"TCP echo stalled at {len(data)} bytes")
        conn.settimeout(remaining)
        part = conn.recv(len(payload) - len(data))
        if not part:
            raise EOFError(f"TCP echo stopped at {len(data)} bytes")
        data.extend(part)
    return bytes(data)

if sys.argv[1] == "listen":
    server = socket.socket()
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.settimeout(8)
    server.bind((sys.argv[2], 45740))
    server.listen(1)
    print("ready", flush=True)
    conn, addr = server.accept()
    assert addr[0] == sys.argv[3]
    data = receive(conn)
    assert data == payload
    conn.settimeout(8)
    conn.sendall(data[::-1])
else:
    conn = socket.create_connection((sys.argv[2], 45740), 8, (sys.argv[3], 0))
    conn.sendall(payload)
    assert receive(conn) == payload[::-1]
conn.close()
"""


def tcp_echo(names, vip, sender):
    host = 1 - sender
    argv = [vip[host], vip[sender]]
    with subprocess.Popen(
        ["ip", "netns", "exec", names[host], "python3", "-B", "-c", TCP_ECHO, "listen", *argv],
        stdout=subprocess.PIPE, text=True,
    ) as server:
        try:
            if not select.select([server.stdout], [], [], 5)[0] or server.stdout.readline().strip() != "ready":
                raise RuntimeError("TCP listener not ready")
            subprocess.run(
                ["ip", "netns", "exec", names[sender], "python3", "-B", "-c", TCP_ECHO, "connect", *argv],
                timeout=12, check=True,
            )
            assert server.wait(timeout=4) == 0
        finally:
            if server.poll() is None:
                server.terminate()


def routed_path(names, peers, ipv6, links):
    """Two single-stack endpoints and a loss router with no external route."""
    if os.readlink("/proc/self/ns/net") == os.readlink("/proc/1/ns/net"):
        raise RuntimeError("requires a private outer network namespace")

    def run(*args):
        subprocess.run(args, check=True, stdout=subprocess.DEVNULL)

    router = names[2]
    knob = "net.ipv6.conf.all.forwarding" if ipv6 else "net.ipv4.ip_forward"
    run("ip", "netns", "exec", router, "sysctl", "-q", "-w", knob + "=1")
    family = "-6" if ipv6 else "-4"
    for i in (0, 1):
        edge = peers[i]
        inner = edge + "r"
        run("ip", "link", "add", edge, "type", "veth", "peer", "name", inner)
        links.append(edge)
        subnet = ("fd42:7465:7374::" if not i else "fd42:7465:7374:1::") if ipv6 else ("192.0.2." if not i else "198.51.100.")
        prefix = "/64" if ipv6 else "/30"
        for space, device, host in ((names[i], edge, "1"), (router, inner, "2")):
            run("ip", "link", "set", device, "netns", space)
            run("ip", "-n", space, family, "addr", "add", subnet + host + prefix,
                "dev", device, *(["nodad"] if ipv6 else []))
            run("ip", "-n", space, "link", "set", device, "up")
        run("ip", "-n", names[i], family, "route", "add", "default", "via", subnet + "2")


def verify(names, vip, profile, ipv6, nat):
    """Two normal packets, a deliberate one-packet gap, then a valid packet."""
    if os.readlink("/proc/self/ns/net") == os.readlink("/proc/1/ns/net"):
        raise RuntimeError("requires a private outer network namespace")
    token = names[0].removeprefix("cwru-a-")
    roles = ("a", "b", "c" if nat else "r")
    if not re.fullmatch(r"[0-9a-f]{8}", token) or names != [f"cwru-{role}-{token}" for role in roles]:
        raise ValueError("unexpected lab endpoints")
    magic, header = {"d-fast": ("0xc7d1", 44), "d-stealth": ("0xc7d2", 60)}[profile]
    addresses = ["192.0.2.1", "198.51.100.1"]
    if ipv6:
        addresses = ["fd42:7465:7374::1", "fd42:7465:7374:1::1"]
    result = []
    for i in (0, 1):
        def endpoint(n):
            return ["ip", "netns", "exec", names[n]]

        nft = [*endpoint(2), "nft"]
        match = ("ip6" if ipv6 else "ip") + " daddr " + addresses[1 - i]
        # TCP (20 B), CNW1 + network ID (20 B), then authenticated CT/1.
        # An unfragmented IPv6 record has one extra WHOLE byte.
        frame = 1 if ipv6 else 0
        pattern = (f"{match} meta l4proto tcp @th,{160 + frame*8},32 0x434e5731 "
                   f"@th,{320 + frame*8},16 {magic}")
        lost = 903 + 28 + 20 + header + 20 + (40 if ipv6 else 20) + frame
        rules = f"""table inet ct_sample {{
 chain out {{
  type filter hook forward priority -5; policy accept;
  {match} meta l4proto udp counter comment "external_udp"
  {pattern} meta length {lost} counter drop comment "lost"
  {pattern} meta length {lost + 1} counter comment "next"
  {pattern} counter comment "passed"
 }}
}}
"""
        subprocess.run([*nft, "-f", "-"], input=rules, text=True, check=True)
        try:
            with subprocess.Popen(
                [*endpoint(1 - i), "python3", "-B", "-c", RECV, vip[1 - i], vip[i]],
                stdout=subprocess.PIPE, text=True,
            ) as rx:
                try:
                    if not select.select([rx.stdout], [], [], 5)[0] or rx.stdout.readline().strip() != "ready":
                        raise RuntimeError("TUN receiver not ready")
                    sent = json.loads(subprocess.check_output(
                        [*endpoint(i), "python3", "-B", "-c", SEND, vip[i], vip[1 - i]],
                        timeout=5,
                    ))
                    received = json.loads(rx.communicate(timeout=6)[0])
                    assert rx.returncode == 0
                finally:
                    if rx.poll() is None:
                        rx.terminate()
            table = json.loads(subprocess.check_output([*nft, "-j", "list", "table", "inet", "ct_sample"]))
            counts = {rule["comment"]: exp["counter"]["packets"]
                      for item in table["nftables"] if (rule := item.get("rule"))
                      for exp in rule["expr"] if "counter" in exp}
            order = [n for n, _ in received]
            assert order == [1, 2, 4], (order, counts)
            assert counts["lost"] == counts["next"] == 1 and counts["passed"] >= 3, counts
            assert counts["external_udp"] == 0
            delays = [round((t - sent[str(n)]) / 1e6, 3) for n, t in received]
            tcp_echo(names, vip, i)
            result.append(dict(sender=i, received=order, ms=delays, magic=magic, counters=counts,
                               innerTcpEchoBytes=32768))
        finally:
            subprocess.run([*nft, "delete", "table", "inet", "ct_sample"], check=True)
    return result
