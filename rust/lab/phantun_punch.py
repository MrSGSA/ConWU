"""Linux veth capture for Phantun round-punch defaults and opt-in controls."""

import argparse
from collections import Counter
from contextlib import contextmanager
from hashlib import sha256
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import time


LEFT, RIGHT = "192.0.2.1", "192.0.2.2"
PEER_NS = "phantun-peer"
PORTS = list(range(46001, 46009))
LISTENER = PORTS[3]
DEAD = [port for port in PORTS if port != LISTENER]
UDP_PORT = 47200
PAYLOAD = bytes(range(256))
REPLY = PAYLOAD[::-1]
OPTIONS = dict(max_syn_attempts=1, suppress_timeout_rst=True,
               cancel_pending_on_established=True, pacing_interval_ms=20)


def command(*args, **kwargs):
    return subprocess.check_output(args, text=True, timeout=5, **kwargs)


def in_peer(*args):
    return ("ip", "netns", "exec", PEER_NS, *args)


def netns():
    assert os.path.ismount("/run") and not command("ip", "netns", "list").strip()
    assert [link["ifname"] for link in json.loads(command("ip", "-j", "link", "show"))] == ["lo"]
    command("ip", "netns", "add", PEER_NS)
    command("ip", "link", "add", "left", "type", "veth", "peer", "name", "right")
    command("ip", "link", "set", "right", "netns", PEER_NS)
    for prefix, interface, address, ports in (
        ((), "left", LEFT, "46101-46103"),
        (in_peer(), "right", RIGHT, "46001-46008"),
    ):
        command(*prefix, "ip", "address", "add", address + "/24", "dev", interface)
        command(*prefix, "ip", "link", "set", "lo", "up")
        command(*prefix, "ip", "link", "set", interface, "up")
        # AF_PACKET sees inbound frames before this rule. Only the Phantun
        # worker can answer on its port. The other ports remain silent.
        command(*prefix, "nft", "-f", "-", input=(
            "table inet fixture {\n"
            "chain local_tcp {\n"
            "type filter hook input priority filter; policy accept;\n"
            f"tcp dport {ports} drop\n"
            "}\n}\n"
        ))
    command("ip", "neigh", "replace", RIGHT, "lladdr", interface_mac(in_peer(), "right"),
            "nud", "permanent", "dev", "left")
    command(*in_peer(), "ip", "neigh", "replace", LEFT, "lladdr", interface_mac((), "left"),
            "nud", "permanent", "dev", "right")


def interface_mac(prefix, interface):
    return json.loads(command(*prefix, "ip", "-j", "link", "show", interface))[0]["address"]


@contextmanager
def child(path, *args, graceful=True):
    with path.open("w", encoding="utf-8") as log, subprocess.Popen(
        args, stdin=subprocess.PIPE, stdout=log, stderr=subprocess.STDOUT, text=True,
    ) as process:
        try:
            yield process
        finally:
            process.stdin.close()
            if not graceful:
                process.terminate()
            try:
                code = process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=3)
                raise
            if graceful and sys.exc_info()[0] is None:
                assert code == 0, path.read_text()


def events(path):
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.startswith("CONWU_PHANTUN ") and line.endswith("}"):
            rows.append(json.loads(line.removeprefix("CONWU_PHANTUN ")))
    return rows


def wait_for(test, path):
    end = time.monotonic() + 5
    while time.monotonic() < end:
        if result := test(path):
            return result
        time.sleep(0.005)
    raise TimeoutError(path.read_text(encoding="utf-8"))


def worker_event(path, name):
    return next((row for row in events(path) if row["event"] == name), None)


def echo():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.bind(("127.0.0.1", UDP_PORT))
        print("ready", flush=True)
        while True:
            data, peer = udp.recvfrom(4096)
            assert data == PAYLOAD
            udp.sendto(REPLY, peer)
            print("verified 256 bytes in each direction", flush=True)


def capture_frames(sniffer, path, timestamp_type):
    # Linux SO_TIMESTAMPNS packet timestamps and a nanosecond-resolution pcap.
    layout = struct.Struct("@ll")
    frames = []
    with path.open("wb") as pcap:
        pcap.write(struct.pack("<IHHIIII", 0xA1B23C4D, 2, 4, 0, 0, 65535, 1))
        while True:
            try:
                frame, ancillary, _, _ = sniffer.recvmsg(65535, socket.CMSG_SPACE(layout.size))
            except BlockingIOError:
                break
            timestamp = next(data for level, kind, data in ancillary
                             if level == socket.SOL_SOCKET and kind == timestamp_type)
            seconds, nanos = layout.unpack(timestamp)
            pcap.write(struct.pack("<IIII", seconds, nanos, len(frame), len(frame)))
            pcap.write(frame)
            frames.append((seconds * 10**9 + nanos, frame))
    return frames


def tcp_packets(frames, source_port):
    forward = (socket.inet_aton(LEFT), socket.inet_aton(RIGHT))
    for nanos, frame in frames:
        if len(frame) < 54 or frame[12:14] != b"\x08\x00" or frame[23] != socket.IPPROTO_TCP:
            continue
        src, dst = frame[26:30], frame[30:34]
        if (src, dst) not in (forward, forward[::-1]):
            continue
        offset = 14 + (frame[14] & 15) * 4
        sport, dport = struct.unpack_from("!HH", frame, offset)
        outgoing = (src, dst) == forward
        local, remote = (sport, dport) if outgoing else (dport, sport)
        if local != source_port or remote not in PORTS:
            continue
        end = 14 + struct.unpack_from("!H", frame, 16)[0]
        payload_start = offset + (frame[offset + 12] >> 4) * 4
        yield nanos, outgoing, remote, frame[offset + 13], frame[payload_start:end]


def probe(binary, output, name, local_port, targets, enabled, hits, wait_seconds):
    worker_log = output / (name + ".log")
    round_id = f"{local_port:032x}"
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as application:
        application.bind(("127.0.0.1", 0))
        application.settimeout(3)
        with child(worker_log, binary, "--server", "--source", f"{LEFT}:{local_port}",
                   "--remote", f"127.0.0.1:{application.getsockname()[1]}", "--parent", str(os.getpid())) as worker:
            wait_for(lambda path: worker_event(path, "ready"), worker_log)
            with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)) as sniffer:
                timestamp_type = getattr(socket, "SO_TIMESTAMPNS", 35)
                sniffer.setsockopt(socket.SOL_SOCKET, timestamp_type, 1)
                sniffer.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
                sniffer.bind(("left", 0))
                sniffer.setblocking(False)
                for port in targets:
                    data = dict(command="round-punch", peer=f"{RIGHT}:{port}", round=round_id)
                    if enabled:
                        data.update(OPTIONS)
                    worker.stdin.write(json.dumps(data) + "\n")
                worker.stdin.flush()
                if hits:
                    route = wait_for(lambda path: worker_event(path, "peer-opened"), worker_log)
                    assert route["peer"] == f"{RIGHT}:{LISTENER}"
                    address, port = route["udp"].split(":")
                    application.sendto(PAYLOAD, (address, int(port)))
                    reply, sender = application.recvfrom(4096)
                    assert reply == REPLY and sender == (address, int(port))
                time.sleep(wait_seconds)
                frames = capture_frames(sniffer, output / (name + ".pcap"), timestamp_type)
    round_stats, = [row for row in events(worker_log) if row["event"] == "round-summary"]
    assert round_stats["round"] == round_id

    packets = list(tcp_packets(frames, local_port))
    syns = Counter(port for _, outgoing, port, flags, _ in packets if outgoing and flags == 2)
    resets = Counter(port for _, outgoing, port, flags, _ in packets if outgoing and flags & 4)
    assert not any(flags & 4 for _, outgoing, _, flags, _ in packets if not outgoing)
    if not enabled:
        assert syns == {port: 1 if port == LISTENER else 6 for port in targets}, syns
        assert resets == {port: 1 for port in DEAD}, resets
        expected_cancelled, expected_timeout = 0, len(DEAD)
    elif hits:
        submitted = targets[:targets.index(LISTENER) + 1]
        assert syns == {port: 1 for port in submitted}, syns
        assert all(port in submitted for _, outgoing, port, _, _ in packets if outgoing)
        assert not resets, resets
        expected_cancelled, expected_timeout = len(targets) - 1, 0
    else:
        assert syns == {port: 1 for port in targets}, syns
        assert not resets, resets
        expected_cancelled, expected_timeout = 0, len(targets)

    first = {}
    for nanos, outgoing, port, flags, _ in packets:
        if flags == 2 and outgoing:
            first.setdefault(port, nanos)
    gaps = [r - l for l, r in zip(first.values(), list(first.values())[1:])]
    if enabled:
        assert list(first) == targets[:len(first)], first
        assert all(20_000_000 <= gap <= 100_000_000 for gap in gaps), gaps
    if hits:
        handshake = [(outgoing, flags) for _, outgoing, port, flags, payload in packets
                     if port == LISTENER and not payload]
        assert handshake[:3] == [(True, 2), (False, 18), (True, 16)], handshake
        assert any(outgoing and payload == PAYLOAD for _, outgoing, _, _, payload in packets)
        assert any(not outgoing and payload == REPLY for _, outgoing, _, _, payload in packets)
    for key, expected in dict(commands=len(targets), firstSyn=len(syns), response=int(hits),
                              timeout=expected_timeout, cancelled=expected_cancelled,
                              rst=0, rstSent=sum(resets.values()), reused=0, skipped=0).items():
        assert round_stats[key] == expected, (key, expected, round_stats)
    return dict(synByPort=dict(syns), rstSentByPort=dict(resets), firstSynMs={
        port: (nanos - min(first.values())) / 1e6 for port, nanos in first.items()},
        gapsMs=[gap / 1e6 for gap in gaps], payloadBytesEachDirection=256 if hits else 0,
        worker=round_stats)


def trial(binary, listener_binary, output):
    netns()
    echo_log = output / "echo.log"
    with child(echo_log, *in_peer(sys.executable, "-B", __file__, "--echo"), graceful=False):
        wait_for(lambda path: "ready" in path.read_text(), echo_log)
        listener_log = output / "listener.log"
        with child(listener_log, *in_peer(listener_binary, "--server", "--source", f"{RIGHT}:{LISTENER}",
                   "--remote", f"127.0.0.1:{UDP_PORT}", "--parent", str(os.getpid()))):
            wait_for(lambda path: worker_event(path, "ready"), listener_log)
            results = {}
            results["default_hit"] = probe(binary, output, "default_hit", 46101, PORTS, False, True, 6.5)
            results["controlled_timeout"] = probe(binary, output, "controlled_timeout", 46102, DEAD, True, False, 1.4)
            results["controlled_hit"] = probe(binary, output, "controlled_hit", 46103, PORTS, True, True, 1.4)
    assert echo_log.read_text().count("verified 256 bytes in each direction") == 2
    command("ip", "netns", "delete", PEER_NS)
    assert not command("ip", "netns", "list").strip()
    result = dict(binarySha256=sha256(Path(binary).read_bytes()).hexdigest(),
                  listenerSha256=sha256(Path(listener_binary).read_bytes()).hexdigest(), options=OPTIONS,
                  listenerPort=LISTENER, deadPorts=DEAD, peerNamespaceRemoved=True, results=results)
    report = json.dumps(result, indent=2) + "\n"
    (output / "summary.json").write_text(report, encoding="utf-8")
    print(report, end="")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, type=Path)
    parser.add_argument("--listener-binary", type=Path, help="use a released Phantun worker on the peer")
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--isolated", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    binary, output = args.binary.resolve(strict=True), args.output.resolve()
    listener = (args.listener_binary or binary).resolve(strict=True)
    if args.isolated:
        trial(str(binary), str(listener), output)
        return
    output.mkdir(parents=True)
    os.execvp("unshare", ("unshare", "--mount", "--net", "--propagation", "private", "bash", "-ceu",
        'mount -t tmpfs -o mode=0700,size=16m conwu-run /run; mkdir /run/netns; exec "$@"',
        "phantun-punch", sys.executable, "-B", str(Path(__file__).resolve()),
        "--binary", str(binary), "--listener-binary", str(listener), "--output", str(output), "--isolated"))


if __name__ == "__main__":
    if sys.argv[1:] == ["--echo"]:
        echo()
    else:
        main()
