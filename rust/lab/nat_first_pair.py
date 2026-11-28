"""Isolated, two-direction NAT3 / step-3 NAT4 first pairing. Run via nat-first-pair.sh."""
import argparse
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import select
import signal
import sys
import subprocess
import tarfile
import time


REPO = Path(__file__).resolve().parents[2]
RAW_MODES = ("faketcp", "phantun", "mimic", "tcpraw")
MODES = (*RAW_MODES, "tcp", "https")
TOPOLOGIES = {"3-4": (3, 4), "4-3": (4, 3)}
PACKAGE_SHA = "0f90ae1341ecd649a1c72bfd38fb70344b253b5bbdc7664d5036dc2d073c1cd6"
WAN = ("192.0.2.1", "198.51.100.1")
LAN = ("10.220.1.2", "10.220.2.2")
HUB = "192.0.2.2"
STUN = f"{HUB}:3478"
COORDINATOR = f"https://{HUB}:1145"
STRIDE = 3
JOIN = 105
RECOVERY = 90
PROBE_OBSERVER = """
import select, socket
listeners=[]
for address in [('192.0.2.2',40101),('203.0.113.10',40102)]:
    sock=socket.socket()
    sock.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
    sock.bind(address)
    sock.listen()
    listeners.append(sock)
print('ready',flush=True)
while True:
    readable,_,_=select.select(listeners,[],[])
    for sock in readable:
        peer,address=sock.accept()
        with peer:
            peer.sendall(str(address[1]).encode())
"""
PROBE_HOLDER = """
import json, socket, sys
local=(sys.argv[1],int(sys.argv[2]))
def shared():
    sock=socket.socket()
    sock.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
    sock.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEPORT,1)
    sock.settimeout(2)
    sock.bind(local)
    return sock
listener=shared()
listener.listen()
ports=[]
for observer in [('192.0.2.2',40101),('203.0.113.10',40102)]:
    with shared() as flow:
        flow.connect(observer)
        ports.append(int(flow.recv(16)))
print(json.dumps(ports),flush=True)
listener.settimeout(None)
while True:
    peer,_=listener.accept()
    with peer:
        peer.sendall(b'allow')
"""
PROBE_FILTER = """
import socket, sys
with socket.socket() as client:
    client.settimeout(0.45)
    client.bind((sys.argv[1],0))
    try:
        client.connect((sys.argv[2],int(sys.argv[3])))
        print(client.recv(16)==b'allow')
    except OSError:
        print(False)
"""
ECHO = """
import socket, sys
with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
    sock.settimeout(5)
    sock.bind((sys.argv[1],47998))
    print('ready',flush=True)
    payload,source=sock.recvfrom(2048)
    if source[0]!=sys.argv[2] or len(payload)!=1024:
        raise SystemExit(2)
    sock.sendto(payload,source)
"""
SEND = """
import socket, sys
payload=(b'ConWU isolated NAT data '+b'x'*1024)[:1024]
with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
    sock.settimeout(4)
    sock.bind((sys.argv[1],0))
    sock.sendto(payload,(sys.argv[2],47998))
    data,source=sock.recvfrom(2048)
    if data!=payload or source!=(sys.argv[2],47998):
        raise SystemExit(2)
"""
WAN_HEADERS = """
import json, socket, struct, sys, time
interface=sys.argv[1]
peers={socket.inet_aton(ip) for ip in sys.argv[2:]}
with socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(0x0003)) as sniffer:
    sniffer.bind((interface,0))
    print(json.dumps({"ready":True}),flush=True)
    recorded=0
    while recorded<512:
        frame=sniffer.recv(128)
        if len(frame)<54 or frame[12:14]!=b'\\x08\\x00' or frame[23]!=6:
            continue
        source,target=frame[26:30],frame[30:34]
        header=14+(frame[14]&15)*4
        if {source,target}!=peers or len(frame)<header+14:
            continue
        flags=frame[header+13]
        if flags&6:
            sport,dport=struct.unpack('!HH',frame[header:header+4])
            print(json.dumps({"unixNs":time.time_ns(),"source":socket.inet_ntoa(source),
                              "sport":sport,"target":socket.inet_ntoa(target),"dport":dport,
                              "syn":bool(flags&2),"ack":bool(flags&16),"rst":bool(flags&4)}),flush=True)
            recorded+=1
"""


def command(*argv, timeout=12, **options):
    return subprocess.run(argv, text=True, capture_output=True, check=True, timeout=timeout, **options).stdout


def wait(label, condition, seconds):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        value = condition()
        if value:
            return value
        time.sleep(0.25)
    raise TimeoutError(label)


def elapsed(start):
    return round(time.monotonic() - start, 3)


def write_json(path, value):
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    temporary.replace(path)


def explain(error):
    if isinstance(error, subprocess.CalledProcessError):
        text = (error.stderr or error.stdout or f"command exit {error.returncode}").strip()
        text = " | ".join(text.splitlines()[-3:])
    elif isinstance(error, subprocess.TimeoutExpired):
        text = f"subprocess timeout after {error.timeout}s"
    else:
        text = str(error) or type(error).__name__
    text = re.sub(r"(?i)[a-f0-9]{32,}|[0-9A-Z]{4}(?:-[0-9A-Z]{4}){3}@\S+", "<hidden>", text)
    return text[:360]


def release_build(archive, expected_sha, live):
    with archive.open("rb") as source:
        if hashlib.file_digest(source, "sha256").hexdigest() != expected_sha:
            raise RuntimeError("release archive digest mismatch")
    release = live / "release"
    release.mkdir()
    with tarfile.open(archive) as bundle:
        binaries = ["conwu", "components/conwu-raw", "components/conwu-phantun", "components/udp2raw-native"]
        bundle.extractall(release, members=[bundle.getmember(name) for name in binaries], filter="data")
    build = json.loads(command(str(release / "conwu"), "build-info"))
    if not build["production"] or build["labApi"]:
        raise RuntimeError(f"expected the production pairing entry points: {build}")
    if expected_sha == PACKAGE_SHA and build["version"] != "1.6.0":
        raise RuntimeError(f"unexpected baseline version: {build['version']}")
    return release, build


def nat_rules(kind, local, public, lan, wan, stride):
    snat = f'ip saddr {local} oifname "{wan}" counter snat to {public}'
    sets = learn = incoming = ""
    if kind == 4:
        ports = ", ".join(f"{index} : {42000 + index * stride}" for index in range(512))
        snat = (f'ip saddr {local} oifname "{wan}" meta l4proto tcp counter '
                f'snat to {public} : numgen inc mod 512 map {{ {ports} }}\n {snat}')
    else:
        kind2 = kind == 2
        types = "ipv4_addr . inet_service" if kind2 else "ipv4_addr . inet_service . inet_service"
        outbound = "ip daddr . tcp sport" if kind2 else "ip daddr . tcp dport . tcp sport"
        inbound = "ip saddr . tcp dport" if kind2 else "ip saddr . tcp sport . tcp dport"
        sets = f"""
            set permitted {{
                type {types}
                flags dynamic,timeout
                timeout 120s
                size 8192
            }}
            chain reverse {{
                type nat hook prerouting priority dstnat; policy accept;
                iifname "{wan}" ip daddr {public} {inbound} @permitted counter dnat to {local}
            }}
        """
        learn = f'iifname "{lan}" oifname "{wan}" update @permitted {{ {outbound} }} counter accept'
        incoming = f'iifname "{wan}" oifname "{lan}" ct status dnat ip daddr {local} counter accept'
    return f"""table ip conwu_nat {{
        {sets}
        chain source {{
            type nat hook postrouting priority srcnat; policy accept;
            {snat}
        }}
        chain filtering {{
            type filter hook forward priority filter; policy drop;
            {learn}
            iifname "{lan}" oifname "{wan}" counter accept
            iifname "{wan}" oifname "{lan}" ct state established,related counter accept
            {incoming}
            counter drop
        }}
        chain local_input {{
            type filter hook input priority filter; policy drop;
            iifname "lo" accept
            ct state established,related accept
            counter drop
        }}
    }}"""


class Trial:
    def __init__(self, identifier, kinds, release, run, *, coordinator_release=None):
        self.identifier = identifier
        self.kinds = kinds
        self.stride = STRIDE
        self.release = release
        self.coordinator_release = coordinator_release or release
        self.data = run / "live" / identifier
        self.evidence = run / identifier
        self.data.mkdir()
        self.evidence.mkdir()
        self.token = secrets.token_hex(4)
        self.names = [f"cwn-{self.token}-{i}" for i in range(5)]
        self.created = []
        self.links = []
        self.backends = []
        self.observers = []

    def ns(self, index, *argv):
        return ["ip", "netns", "exec", self.names[index], *argv]

    def ip(self, index, *argv):
        return command("ip", "-n", self.names[index], *argv)

    def setup(self):
        for index, name in enumerate(self.names):
            command("ip", "netns", "add", name)
            self.created.append(index)
            self.ip(index, "link", "set", "lo", "up")
        links = ((0, "10.220.1.2/30", 3, "10.220.1.1/30"),
                 (3, "192.0.2.1/30", 2, "192.0.2.2/30"),
                 (1, "10.220.2.2/30", 4, "10.220.2.1/30"),
                 (4, "198.51.100.1/30", 2, "198.51.100.2/30"))
        for i, (left, left_address, right, right_address) in enumerate(links):
            a, b = (f"n{self.token}{i}{side}" for side in ("a", "b"))
            command("ip", "link", "add", a, "type", "veth", "peer", "name", b)
            self.links.append(a)
            for index, address, interface in ((left, left_address, a), (right, right_address, b)):
                command("ip", "link", "set", interface, "netns", self.names[index])
                self.ip(index, "address", "add", address, "dev", interface)
                self.ip(index, "link", "set", interface, "up")
        for index, gateway in ((0, "10.220.1.1"), (1, "10.220.2.1"), (3, HUB), (4, "198.51.100.2")):
            self.ip(index, "route", "add", "default", "via", gateway)
        for index in (2, 3, 4):
            command(*self.ns(index, "sysctl", "-q", "-w", "net.ipv4.ip_forward=1"))
        for address in ("203.0.113.10/32", "203.0.113.11/32"):
            self.ip(2, "address", "add", address, "dev", "lo")
        for side, kind in enumerate(self.kinds):
            rules = nat_rules(kind, LAN[side], WAN[side],
                              f"n{self.token}{side * 2}b", f"n{self.token}{side * 2 + 1}a", self.stride)
            (self.evidence / f"router-{side}.nft").write_text(rules, encoding="utf-8")
            command(*self.ns(side + 3, "nft", "-f", "-"), input=rules)

    @staticmethod
    def stop(process):
        if process.poll() is not None:
            return
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)

    @staticmethod
    def ready(process):
        if not select.select([process.stdout], [], [], 8)[0]:
            raise TimeoutError("probe startup")
        line = process.stdout.readline().strip()
        if not line:
            raise RuntimeError(process.stderr.read(2000).strip() or "probe ended before ready")
        return line

    def python_process(self, cleanup, index, code, *args):
        process = subprocess.Popen(self.ns(index, "python3", "-B", "-c", code, *args),
                                   text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        cleanup.callback(process.stderr.close)
        cleanup.callback(process.stdout.close)
        cleanup.callback(self.stop, process)
        return process

    def check_nat(self, base_port=37200):
        records = []
        with ExitStack() as cleanup:
            if self.ready(self.python_process(cleanup, 2, PROBE_OBSERVER)) != "ready":
                raise RuntimeError("observer not ready")
            for side, kind in enumerate(self.kinds):
                port = base_port + side
                holder = self.python_process(cleanup, side, PROBE_HOLDER, LAN[side], str(port))
                observed = json.loads(self.ready(holder))

                def inbound(address):
                    return command(*self.ns(2, "python3", "-B", "-c", PROBE_FILTER, address,
                                            WAN[side], str(observed[0]))).strip() == "True"

                same_ip, unknown_ip = inbound(HUB), inbound("203.0.113.11")
                row = {"side": ("host", "guest")[side], "nat": kind, "localPort": port,
                       "observedPorts": observed, "sameIPDifferentPortAccepted": same_ip,
                       "unseenIPAccepted": unknown_ip}
                records.append(row)
                ports_ok = observed[1] - observed[0] == self.stride if kind == 4 else observed == [port, port]
                if not ports_ok or same_ip != (kind == 2) or unknown_ip:
                    raise RuntimeError(f"NAT behavior self-check failed: {row}")
        return records

    def capture_headers(self):
        for side in range(2):
            wan = f"n{self.token}{side * 2 + 1}a"
            path = self.evidence / f"wan-{side}.jsonl"
            with path.open("wb") as log:
                self.observers.append(subprocess.Popen(
                    self.ns(side + 3, "python3", "-B", "-c", WAN_HEADERS, wan, *WAN),
                    stdout=log, stderr=log))
            wait("WAN capture ready", lambda: path.read_bytes().startswith(b'{"ready": true}'), 5)

    def rpc(self, index, request):
        return json.loads(command(*self.ns(index, "python3", "-B", str(REPO / "rust/lab-client.py"),
                                           str(self.data / str(index)), "-"),
                                  input=json.dumps(request), timeout=38))

    def status(self, index):
        return self.rpc(index, {"method": "_status"})["status"]

    def launch(self):
        for index in range(3):
            release = self.coordinator_release if index == 2 else self.release
            log_path = self.data / f"process-{index}.log"
            with log_path.open("wb") as log:
                self.backends.append(subprocess.Popen(self.ns(
                    index, str(release / "conwu"), "run", "--no-open", "--no-tray",
                    "--data", str(self.data / str(index)), "--components", str(release / "components")),
                    stdout=log, stderr=log, env=dict(os.environ, RUST_LOG="conwu=debug", NO_COLOR="1")))
            marker = self.data / str(index) / "panel.private.json"

            def ready():
                if self.backends[index].poll() is not None:
                    detail = log_path.read_text(errors="replace").strip().splitlines()
                    raise RuntimeError("backend exited: " + " | ".join(detail[-3:]))
                return marker.is_file()

            wait(f"backend {index} ready", ready, 12)
            self.status(index)
        self.rpc(2, {"method": "save-settings", "settingsBatch": {"device": {"settings": {
            "coordinator": {"enabled": True, "listenUrl": "https://0.0.0.0:1145", "tcpStunListen": "0.0.0.0:3478"}
        }}}})

        def ready_coordinator():
            status = self.status(2)["coordinator"]
            return status.get("certificatePin") if status["running"] else None

        return wait("coordinator and TCP STUN startup", ready_coordinator, 10)

    def network(self, side, identifier, action, **settings):
        request = {"method": "network", "network": {"action": action, **settings}}
        if identifier is not None:
            request["networkId"] = identifier
        return self.rpc(side, request)["status"]

    def row(self, side, identifier):
        return next(item["status"] for item in self.status(side)["networks"] if item["id"] == identifier)

    def states(self, identifiers):
        return [self.row(side, identifier) for side, identifier in enumerate(identifiers)]

    @staticmethod
    def view(row):
        peer = next(iter(row.get("peers") or []), {})
        entry = row.get("entryPreparation") or {}
        return {"direct": row["directPeers"], "phase": (row.get("connection") or {}).get("phase"),
                "enabled": row.get("networkEnabled"), "adapter": (row.get("adapter") or {}).get("ready"),
                "receiver": entry.get("receiverReady"), "observedEndpoint": entry.get("endpoint"),
                "connectedSince": peer.get("connectedSince"), "outerTarget": peer.get("outerTarget"),
                "transport": peer.get("actualTransport")}

    def direct(self, identifiers, mode, identity=None):
        states = self.states(identifiers)
        if identity and any(state["networkId"] != identity for state in states):
            raise RuntimeError("saved network identity changed")
        if not all(state["directPeers"] == 1 for state in states):
            return None
        if any(self.view(state)["transport"] != mode for state in states):
            raise RuntimeError("actual transport differs from requested mode")
        return states

    def check_data(self, states):
        addresses = [row["virtualIp"] for row in states]
        for side, source in enumerate(addresses):
            target = addresses[1 - side]
            with ExitStack() as cleanup:
                receiver = self.python_process(cleanup, 1 - side, ECHO, target, source)
                if self.ready(receiver) != "ready":
                    raise RuntimeError("overlay echo not ready")
                command(*self.ns(side, "python3", "-B", "-c", SEND, source, target), timeout=7)
                if receiver.wait(timeout=5) != 0:
                    raise RuntimeError("overlay echo receiver rejected payload")

    def pair(self, mode, pin, phase):
        started = time.monotonic()
        phase["stage"] = "create"
        settings = self.status(0)["networkDefaults"]
        settings.update(pathSelection=mode + "-only", connectionSource="custom",
                        discoveryMode="coordinator", service=COORDINATOR, certificatePin=pin,
                        tcpStun=[STUN], disableGatewayMapping=True, existingEntries=[],
                        listenPort=48000, sourcePort=48001, entryRefreshSeconds=60)
        config = self.rpc(0, {"method": "configuration", "configuration": {
            "action":"save", "id":"", "name":self.identifier, "expectedRevision":0, "settings":settings,
        }})["configurationId"]
        host = self.network(0, None, "create-direct", name=self.identifier, configurationId=config,
                            mode=mode)["selectedNetworkId"]
        phase["createSeconds"] = elapsed(started)
        phase["stage"] = "host_stun"

        def prepared():
            entry = self.row(0, host)["entryPreparation"]
            return entry["endpoint"] if entry["state"] == "Ready" else None

        phase["hostObservedEndpoint"] = wait("host STUN entry ready", prepared, 45)
        if not phase["hostObservedEndpoint"].startswith(WAN[0] + ":"):
            raise RuntimeError("prepared host endpoint did not traverse its NAT")
        phase["stage"] = "coordinator_code"
        code_time = time.monotonic()
        invitation = self.network(0, host, "invite-compact", expectedNetwork=host)
        invite = next(item["status"]["pairing"] for item in invitation["networks"] if item["id"] == host)
        code = invite["shareCode"]
        if not re.match(r"^[0-9A-Z]{4}(?:-[0-9A-Z]{4}){3}@https://", code):
            raise RuntimeError("expected the full 16-character coordinator code")
        phase["codeSeconds"] = elapsed(code_time)
        phase["stage"] = "pairing"
        join_time = time.monotonic()
        guest = self.network(1, None, "join-compact", code=code, coordinatedOnly=True,
                             name=self.identifier)["selectedNetworkId"]

        def verified():
            left = self.row(0, host)["pairing"]
            right = self.row(1, guest)["pairing"]
            if right.get("error"):
                raise RuntimeError(right["error"])
            verification = left.get("verification") or ""
            return left if len(verification) == 6 and right.get("verification") == verification else None

        pending = wait("matching verification codes", verified, JOIN)
        phase["joinToVerificationSeconds"] = elapsed(join_time)
        phase["stage"] = "approval"
        approval = time.monotonic()
        self.network(0, host, "approve", verification=pending["verification"], candidate=pending["candidate"])
        ids = [host, guest]
        states = wait("approved direct connection", lambda: self.direct(ids, mode), RECOVERY)
        identity = states[0]["networkId"]
        if not identity or states[1]["networkId"] != identity:
            raise RuntimeError("approved pair does not share its network identity")
        phase["approvalToDirectSeconds"] = elapsed(approval)
        phase["stage"] = "data"
        self.check_data(states)
        phase.update(passed=True, stage="complete", data=True, seconds=elapsed(started),
                     paths=[self.view(state) for state in states])
        return ids, identity

    def collect(self, mode, result):
        for side, name in enumerate(("host", "guest")):
            path = self.data / str(side) / "conwu.log.jsonl"
            punches = []
            if path.is_file():
                for line in path.read_text(encoding="utf-8").splitlines():
                    try:
                        punch = json.loads(line).get("punch")
                    except json.JSONDecodeError:
                        continue
                    if punch and punch.get("transport") == mode:
                        punches.append(punch)
            result.setdefault("roundCounts", {})[name] = {
                flow: sum(punch.get("flow") == flow for punch in punches) for flow in ("first_pair", "reconnect")
            }
            write_json(self.evidence / f"{name}-rounds.json", punches)
        for side in range(2):
            if side + 3 in self.created:
                try:
                    rules = json.loads(command(*self.ns(side + 3, "nft", "-j", "list", "ruleset")))
                    write_json(self.evidence / f"router-{side}-final.json", rules)
                except (ValueError, subprocess.SubprocessError):
                    continue

    def close(self):
        for process in self.observers:
            self.stop(process)
        for process in reversed(self.backends):
            self.stop(process)
        cleaned = True
        for index in reversed(self.created):
            name = self.names[index]
            for pid in command("ip", "netns", "pids", name).split():
                try:
                    os.kill(int(pid), signal.SIGKILL)
                except ProcessLookupError:
                    continue
            try:
                command("ip", "netns", "delete", name)
            except subprocess.CalledProcessError:
                cleaned = False
        # A veth can remain outside both children if setup failed while moving it.
        for link in self.links:
            subprocess.run(["ip", "link", "delete", link], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return cleaned


def first_rounds(path):
    rows = json.loads(path.read_text(encoding="utf-8"))
    return [row for row in rows if row["flow"] == "first_pair"]


def summarize(trial, result):
    sides = [first_rounds(trial.evidence / f"{side}-rounds.json") for side in ("host", "guest")]
    rounds = [{row["round"] for row in rows} for rows in sides]
    one_round = (len(rounds[0]) == 1 and rounds[0] == rounds[1]
                 and "00000000-0000-0000-0000-000000000000" not in rounds[0])
    syn_counts = []
    for side, address in enumerate(WAN):
        with (trial.evidence / f"wan-{side}.jsonl").open(encoding="utf-8") as capture:
            packets = [json.loads(line) for line in capture if line.strip()]
        syn_counts.append(sum(p.get("source") == address and p.get("syn") is True for p in packets))
    mode = result["mode"]
    hosts = ("host", "guest")
    negotiated = True
    result["rounds"] = {}
    for index, rows in enumerate(sides):
        role = "burst" if trial.kinds[index] == 4 else "dial"
        attempts = sorted({row["attempts"]["0"]["role"] for row in rows if "0" in row["attempts"]})
        result["rounds"][hosts[index]] = {
            "ids": sorted(rounds[index]),
            "firstAttemptRoles": attempts,
            "profileSources": sorted({row["profile_source"] for row in rows}),
        }
        if mode in RAW_MODES:
            has_samples = all(row["profile_source"] != "not_sampled" and row["valid_samples"] > 0 for row in rows)
            negotiated = negotiated and attempts == [role] and has_samples
    result["outboundSyns"] = syn_counts
    result["singleSharedRound"] = one_round
    result["milestoneCasePassed"] = (
        result["namespacesCleaned"] and result["fixtureVerified"] and one_round and negotiated
        and all(syn_counts) and result["first"].get("data") is True and result["first"]["passed"])


def run_case(topology, mode, release, run, *, coordinator_release=None):
    trial = Trial(f"{topology}-{mode}", TOPOLOGIES[topology], release, run, coordinator_release=coordinator_release)
    result = {"topology": topology, "mode": mode, "fixtureVerified": False,
              "first": {"stage": "not_run", "passed": False}}
    try:
        trial.setup()
        result["controls"] = trial.check_nat()
        trial.capture_headers()
        pin = trial.launch()
        result["fixtureVerified"] = True
        trial.pair(mode, pin, result["first"])
    except Exception as error:
        if result["fixtureVerified"]:
            result["first"]["error"] = explain(error)
        else:
            result["fixtureErrorDetail"] = explain(error)
    finally:
        try:
            trial.collect(mode, result)
        finally:
            result["namespacesCleaned"] = trial.close()
            write_json(trial.evidence / "result.json", result)
    if not result["namespacesCleaned"] or not result["fixtureVerified"]:
        raise RuntimeError(f"fixture failed in {trial.identifier}: {result.get('fixtureErrorDetail', '')}")
    summarize(trial, result)
    write_json(trial.evidence / "result.json", result)
    print(f"{trial.identifier}: stage={result['first']['stage']}, "
          f"shared rounds={len(set(result['rounds']['host']['ids']) & set(result['rounds']['guest']['ids']))}, "
          f"data={result['first'].get('data', False)}, milestone={result['milestoneCasePassed']}", flush=True)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", type=Path, required=True)
    parser.add_argument("--archive", type=Path, default=REPO / "out/releases/160n/ConWU-1.6.0-linux-x64.tar.gz")
    parser.add_argument("--sha256", default=PACKAGE_SHA)
    parser.add_argument("--expect", choices=("baseline", "milestone", "legacy-tcpraw"), default="baseline")
    args = parser.parse_args()
    run = args.run.resolve(strict=True)
    live = run / "live"
    if (os.geteuid() != 0 or run.parent != REPO / "out/lab" or not os.path.ismount(live)
            or not os.path.ismount("/run")):
        parser.error("use nat-first-pair.sh to create the private run")
    if args.expect == "baseline" and args.sha256 != PACKAGE_SHA:
        parser.error("the baseline requires the published 160n archive")
    release, build = release_build(args.archive, args.sha256, live)
    if args.expect == "legacy-tcpraw":
        legacy = live / "legacy"
        legacy.mkdir()
        coordinator, _ = release_build(REPO / "out/releases/160n/ConWU-1.6.0-linux-x64.tar.gz", PACKAGE_SHA, legacy)
        row = run_case("3-4", "tcpraw", release, run, coordinator_release=coordinator)
        first = row["first"]
        host, guest = row["rounds"]["host"], row["rounds"]["guest"]
        passed = (first["stage"] == "pairing" and not first["passed"]
                  and "固定的建网端预测角色" in first.get("error", "")
                  and all(row["outboundSyns"]) and bool(host["ids"]) and host["ids"] == guest["ids"]
                  and host["firstAttemptRoles"] == ["burst"] and guest["firstAttemptRoles"] == ["dial"])
        write_json(run / "summary.json", {"expect": args.expect, "passed": passed, "build": build,
                   "archiveSHA256": args.sha256, "coordinatorSHA256": PACKAGE_SHA, "cases": [row]})
        return 0 if passed else 1

    results = []
    for topology in TOPOLOGIES:
        for mode in MODES:
            results.append(run_case(topology, mode, release, run))
    if args.expect == "baseline":
        def expected(row):
            first = row["first"]
            if not all(row["outboundSyns"]):
                return False
            if row["mode"] in RAW_MODES:
                host, guest = row["rounds"]["host"], row["rounds"]["guest"]
                if not (host["ids"] and host["ids"] == guest["ids"]
                        and host["firstAttemptRoles"] == ["burst"] and guest["firstAttemptRoles"] == ["dial"]
                        and guest["profileSources"] == ["not_sampled"]):
                    return False
                if row["topology"] == "3-4":
                    return not first["passed"] and first["stage"] == "pairing" and len(host["ids"]) > 1
                # The 160n forward FakeTCP result varies with its candidate ranking.
                if row["mode"] == "faketcp" and not first["passed"]:
                    return first["stage"] == "pairing"
            return first["passed"] and first.get("data") is True
        passed = all(expected(row) for row in results)
    else:
        passed = all(row["milestoneCasePassed"] for row in results)
    write_json(run / "summary.json", {"expect": args.expect, "passed": passed, "build": build,
               "archiveSHA256": args.sha256, "nat4Stride": STRIDE, "cases": results})
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
