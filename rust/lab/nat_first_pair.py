"""Linux fixtures for NAT first pairing and TCP behavior. Run via nat-first-pair.sh."""
import argparse
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import select
import shutil
import signal
import sys
import subprocess
import tarfile
import time


REPO = Path(__file__).resolve().parents[2]
RAW_MODES = ("faketcp", "phantun", "mimic", "tcpraw")
MODES = (*RAW_MODES, "tcp", "https")
REFLEXIVE_WORKERS = {"mimic": "conwu-raw", "phantun": "conwu-phantun", "tcpraw": "conwu-raw"}
TOPOLOGIES = {"3-4": (3, 4), "4-3": (4, 3)}
PACKAGE_SHA = "0f90ae1341ecd649a1c72bfd38fb70344b253b5bbdc7664d5036dc2d073c1cd6"
WAN = ("192.0.2.1", "198.51.100.1")
LAN = ("10.220.1.2", "10.220.2.2")
GUEST_GATEWAY = "10.220.2.1"
HUB = "192.0.2.2"
STUN = f"{HUB}:3478"
COORDINATOR = f"https://{HUB}:1145"
HOTSPOT_WAN = "100.64.220.2"
HOTSPOT_GATEWAY = "100.64.220.1"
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
MAPPING_NOISE = """
import socket,sys,time
from contextlib import suppress

host,port=sys.argv[1].rsplit(':',1)
print('ready', flush=True)
while True:
    with suppress(OSError):
        with socket.create_connection((host,int(port)), timeout=0.2):
            pass
    time.sleep(0.08)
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
        if source==target or source not in peers or target not in peers or len(frame)<header+14:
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


BINARIES = ("conwu", "components/conwu-raw", "components/conwu-phantun", "components/udp2raw-native")


def binary_tree_digest(directory):
    digest = hashlib.sha256()
    for name in BINARIES:
        with (directory / name).open("rb") as source:
            digest.update(name.encode("ascii") + b"\0" + hashlib.file_digest(source, "sha256").digest())
    return digest.hexdigest()


def release_build(archive, expected_sha, live):
    release = live / "release"
    release.mkdir()
    if archive.is_dir():
        (release / "components").mkdir()
        for name in BINARIES:
            shutil.copy2(archive / name, release / name)
        if binary_tree_digest(release) != expected_sha:
            raise RuntimeError("local test binary digest mismatch")
    else:
        with archive.open("rb") as source:
            if hashlib.file_digest(source, "sha256").hexdigest() != expected_sha:
                raise RuntimeError("release archive digest mismatch")
        with tarfile.open(archive) as bundle:
            bundle.extractall(release, members=[bundle.getmember(name) for name in BINARIES], filter="data")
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
    elif kind == 5:
        snat = (f'ip saddr {local} oifname "{wan}" meta l4proto tcp counter '
                f'snat to {public}:30000-59999 fully-random\n {snat}')
    elif kind in (6, 7):
        pools = []
        for group, base in enumerate((42000, 51000)):
            ports = ", ".join(f"{index} : {base + index * stride}" for index in range(512))
            selector = (f"tcp sport & 1 == {group}" if kind == 6 else
                        f"ip daddr {'==' if group else '!='} 203.0.113.10")
            pools.append(f'ip saddr {local} oifname "{wan}" meta l4proto tcp {selector} counter '
                         f'snat to {public} : numgen inc mod 512 map {{ {ports} }}')
        snat = "\n ".join((*pools, snat))
    else:
        if kind == 1:
            types, outbound, inbound = "inet_service", "tcp sport", "tcp dport"
        elif kind == 2:
            types = "ipv4_addr . inet_service"
            outbound = "ip daddr . tcp sport"
            inbound = "ip saddr . tcp dport"
        else:
            types = "ipv4_addr . inet_service . inet_service"
            outbound = "ip daddr . tcp dport . tcp sport"
            inbound = "ip saddr . tcp sport . tcp dport"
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
    def __init__(self, identifier, kinds, release, run, *, coordinator_release=None, hotspot=None, stride=STRIDE):
        self.identifier = identifier
        self.kinds = kinds
        self.hotspot = hotspot
        self.stride = stride
        self.release = release
        self.coordinator_release = coordinator_release or release
        self.data = run / "live" / identifier
        self.evidence = run / identifier
        self.data.mkdir()
        self.evidence.mkdir()
        self.token = secrets.token_hex(4)
        self.names = [f"cwn-{self.token}-{i}" for i in range(5 + (hotspot is not None))]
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
        links = [(0, "10.220.1.2/30", 5 if self.hotspot is not None else 3, "10.220.1.1/30"),
                 (3, "192.0.2.1/30", 2, "192.0.2.2/30"),
                 (1, f"{LAN[1]}/30", 4, f"{GUEST_GATEWAY}/30"),
                 (4, "198.51.100.1/30", 2, "198.51.100.2/30")]
        gateways = [(0, "10.220.1.1"), (1, GUEST_GATEWAY), (3, HUB), (4, "198.51.100.2")]
        routers = [2, 3, 4]
        if self.hotspot is not None:
            links.append((5, f"{HOTSPOT_WAN}/30", 3, f"{HOTSPOT_GATEWAY}/30"))
            gateways.append((5, HOTSPOT_GATEWAY))
            routers.append(5)
        for i, (left, left_address, right, right_address) in enumerate(links):
            a, b = (f"n{self.token}{i}{side}" for side in ("a", "b"))
            command("ip", "link", "add", a, "type", "veth", "peer", "name", b)
            self.links.append(a)
            for index, address, interface in ((left, left_address, a), (right, right_address, b)):
                command("ip", "link", "set", interface, "netns", self.names[index])
                self.ip(index, "address", "add", address, "dev", interface)
                self.ip(index, "link", "set", interface, "up")
        for index, gateway in gateways:
            self.ip(index, "route", "add", "default", "via", gateway)
        for index in routers:
            command(*self.ns(index, "sysctl", "-q", "-w", "net.ipv4.ip_forward=1"))
        for address in ("203.0.113.10/32", "203.0.113.11/32"):
            self.ip(2, "address", "add", address, "dev", "lo")
        for side, kind in enumerate(self.kinds):
            through_hotspot = side == 0 and self.hotspot is not None
            local = HOTSPOT_WAN if through_hotspot else LAN[side]
            input_link = 4 if through_hotspot else side * 2
            rules = nat_rules(kind, local, WAN[side],
                              f"n{self.token}{input_link}b", f"n{self.token}{side * 2 + 1}a", self.stride)
            (self.evidence / f"router-{side}.nft").write_text(rules, encoding="utf-8")
            command(*self.ns(side + 3, "nft", "-f", "-"), input=rules)
        if self.hotspot is not None:
            rules = nat_rules(self.hotspot, LAN[0], HOTSPOT_WAN,
                              f"n{self.token}0b", f"n{self.token}4a", self.stride)
            (self.evidence / "hotspot.nft").write_text(rules, encoding="utf-8")
            command(*self.ns(5, "nft", "-f", "-"), input=rules)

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
                if kind in (4, 6):
                    ports_ok = observed[1] - observed[0] == self.stride
                    if kind == 6:
                        base = 42000 if port % 2 == 0 else 51000
                        ports_ok &= all(base <= external < base + 512 * self.stride for external in observed)
                elif kind == 5:
                    ports_ok = all(30000 <= external < 60000 for external in observed)
                else:
                    ports_ok = observed == [port, port]
                if not ports_ok or same_ip != (kind in (1, 2)) or unknown_ip != (kind == 1):
                    raise RuntimeError(f"NAT behavior self-check failed: {row}")
        return records

    def capture(self, node, interface, addresses, filename):
        path = self.evidence / filename
        with path.open("wb") as log:
            self.observers.append(subprocess.Popen(
                self.ns(node, "python3", "-B", "-c", WAN_HEADERS, interface, *addresses),
                stdout=log, stderr=log))
        wait("WAN capture ready", lambda: path.read_bytes().startswith(b'{"ready": true}'), 5)
        return path

    def capture_headers(self, audit_allocations=False):
        for side in range(2):
            wan = f"n{self.token}{side * 2 + 1}a"
            self.capture(side + 3, wan, WAN, f"wan-{side}.jsonl")
            if audit_allocations:
                lab_observers = (HUB, "203.0.113.10", "203.0.113.11")
                peer = WAN[1 - side]
                lan = f"n{self.token}{side * 2}a"
                self.capture(side, lan, (LAN[side], peer, *lab_observers), f"allocation-{side}-lan.jsonl")
                self.capture(side + 3, wan, (WAN[side], peer, *lab_observers), f"allocation-{side}-wan.jsonl")

    def rpc(self, index, request):
        return json.loads(command(*self.ns(index, "python3", "-B", str(REPO / "rust/lab-client.py"),
                                           str(self.data / str(index)), "-"),
                                  input=json.dumps(request), timeout=38))

    def status(self, index):
        return self.rpc(index, {"method": "_status"})["status"]

    def launch(self, *, coordinator_only=False, filter_targets=()):
        for index in (2,) if coordinator_only else range(3):
            release = self.coordinator_release if index == 2 else self.release
            log_path = self.data / f"process-{index}.log"
            with log_path.open("wb") as log:
                backend = subprocess.Popen(self.ns(
                    index, str(release / "conwu"), "run", "--no-open", "--no-tray",
                    "--data", str(self.data / str(index)), "--components", str(release / "components")),
                    stdout=log, stderr=log, env=dict(os.environ, RUST_LOG="conwu=debug", NO_COLOR="1"))
                self.backends.append(backend)
            marker = self.data / str(index) / "panel.private.json"

            def ready():
                if backend.poll() is not None:
                    detail = log_path.read_text(errors="replace").strip().splitlines()
                    raise RuntimeError("backend exited: " + " | ".join(detail[-3:]))
                return marker.is_file()

            wait(f"backend {index} ready", ready, 12)
            self.status(index)
        coordinator = {"enabled": True, "listenUrl": "https://0.0.0.0:1145", "tcpStunListen": "0.0.0.0:3478"}
        if filter_targets:
            primary, *sources = (f"{ip}:{port}" for ip, port in filter_targets)
            coordinator["tcpNatFilter"] = {"listen": primary, "sources": sources}
        self.rpc(2, {"method": "save-settings", "settingsBatch": {"device": {"settings": {
            "coordinator": coordinator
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
                try:
                    command(*self.ns(side, "python3", "-B", "-c", SEND, source, target), timeout=7)
                except subprocess.SubprocessError as error:
                    direction = "host-to-guest" if side == 0 else "guest-to-host"
                    raise RuntimeError(f"{direction} overlay exchange: {explain(error)}") from error
                if receiver.wait(timeout=5) != 0:
                    raise RuntimeError("overlay echo receiver rejected payload")

    def pair(self, mode, pin, phase, *, before_approval=None, explicit_entry=False, timeline=None):
        started = time.monotonic()
        phase["stage"] = "create"
        settings = self.status(0)["networkDefaults"]
        settings.update(pathSelection=mode + "-only", connectionSource="custom",
                        discoveryMode="coordinator", service=COORDINATOR, certificatePin=pin,
                        tcpStun=[STUN], disableGatewayMapping=True, existingEntries=[],
                        listenPort=48000, sourcePort=48001, entryRefreshSeconds=60)
        if explicit_entry:
            endpoint = f"{WAN[0]}:48000"
            settings.update(connectionSource="existing", discoveryMode="existing", tcpStun=[],
                            existingEntries=[{"peerSlot": 0, "source": endpoint}])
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

        phase["hostObservedEndpoint"] = wait("host entry ready", prepared, 45)
        if not phase["hostObservedEndpoint"].startswith(WAN[0] + ":"):
            raise RuntimeError("prepared host endpoint did not traverse its NAT")
        phase["stage"] = "coordinator_code"
        code_time = time.monotonic()
        invitation = self.network(0, host, "invite-compact", expectedNetwork=host)
        invite = next(item["status"]["pairing"] for item in invitation["networks"] if item["id"] == host)
        code = invite["shareCode"]
        format_16 = r"[0-9A-Z]{4}(?:-[0-9A-Z]{4}){3}"
        if not re.fullmatch(format_16 if explicit_entry else format_16 + r"@https://.+", code):
            raise RuntimeError("expected the full 16-character coordinator code")
        phase["codeSeconds"] = elapsed(code_time)
        phase["stage"] = "pairing"
        join_time = time.monotonic()
        guest = self.network(1, None, "join-compact", code=code, coordinatedOnly=not explicit_entry,
                             name=self.identifier)["selectedNetworkId"]

        def verified():
            if timeline:
                timeline()
            left = self.row(0, host)["pairing"]
            right = self.row(1, guest)["pairing"]
            if right.get("error"):
                raise RuntimeError(right["error"])
            verification = left.get("verification") or ""
            return left if len(verification) == 6 and right.get("verification") == verification else None

        pending = wait("matching verification codes", verified, 285 if timeline else JOIN)
        phase["joinToVerificationSeconds"] = elapsed(join_time)
        if before_approval is not None:
            phase["foreignSource"] = before_approval()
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

    def verify_recovery(self, mode, ids, identity, result):
        begin = time.monotonic()
        self.network(1, ids[1], "pause-network")
        wait("both peers paused", lambda: all(self.view(row)["phase"] == "Paused" and row["directPeers"] == 0
                                              for row in self.states(ids)), 20)
        self.network(1, ids[1], "reconnect")
        live = wait("ordinary recovery", lambda: self.direct(ids, mode), 35)
        self.check_data(live)
        if any(row["networkId"] != identity for row in live):
            raise RuntimeError("ordinary recovery changed identity")
        result["ordinary"] = {"passed": True, "seconds": elapsed(begin)}

        for side, name in enumerate(("host", "guest")):
            phase = result[name] = {"passed": False, "stage": "cold_stop"}
            begin = time.monotonic()
            prior_address = self.row(side, ids[side])["virtualIp"]
            self.network(side, ids[side], "pause-network", cold=True)

            def released():
                rows = self.states(ids)
                view = self.view(rows[side])
                if view["enabled"] is not False or view["adapter"] or view["receiver"] or rows[1 - side]["directPeers"]:
                    return False
                interfaces = json.loads(self.ip(side, "-j", "address"))
                return not any(addr["local"] == prior_address for device in interfaces for addr in device.get("addr_info", []))

            wait(f"{name} released its adapter and listener", released, 35)
            if mode in RAW_MODES:
                rules = json.loads(command(*self.ns(side, "nft", "-j", "list", "tables")))
                if any(item.get("table", {}).get("name", "").startswith("conwu_rust_") for item in rules["nftables"]):
                    raise RuntimeError("cold stop left a scoped carrier firewall table")
            phase["offlineSeconds"] = elapsed(begin)
            phase["stage"] = "cold_recovery"
            started = time.monotonic()
            self.network(side, ids[side], "reconnect")
            live = wait(f"{name} cold recovery", lambda: self.direct(ids, mode), RECOVERY)
            phase.update(stage="cold_data", directSeconds=elapsed(started), paths=[self.view(row) for row in live])
            self.check_data(live)
            if any(row["networkId"] != identity for row in live):
                raise RuntimeError("cold recovery changed identity")
            phase.update(passed=True, stage="complete", seconds=elapsed(started))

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
        role = "burst" if trial.kinds[index] in (4, 6) else "dial"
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


def run_case(topology, mode, release, run, *, coordinator_release=None, stride=STRIDE):
    trial = Trial(f"{topology}-{mode}", TOPOLOGIES[topology], release, run,
                  coordinator_release=coordinator_release, stride=stride)
    return run_first_pair(trial, topology, mode)


def run_first_pair(trial, topology, mode, *, shifted_host_port=None, before_approval=None, explicit_entry=False,
                   recovery=False, noise_sides=(), audit_allocations=False):
    result = {"topology": topology, "mode": mode, "fixtureVerified": False,
              "first": {"stage": "not_run", "passed": False}}
    try:
        trial.setup()
        if shifted_host_port is not None:
            rule = (f'insert rule ip conwu_nat source ip saddr {HOTSPOT_WAN} ip daddr {WAN[1]} '
                    f'oifname "n{trial.token}1a" meta l4proto tcp counter snat to {WAN[0]}:{shifted_host_port}\n')
            (trial.evidence / "peer-snat.nft").write_text(rule, encoding="utf-8")
            command(*trial.ns(3, "nft", "-f", "-"), input=rule)
        result["controls"] = trial.check_nat()
        if explicit_entry:
            rule = (f'insert rule ip conwu_nat reverse iifname "n{trial.token}1a" '
                    f'ip daddr {WAN[0]} tcp dport 48000 counter dnat to {LAN[0]}:48000\n')
            command(*trial.ns(3, "nft", "-f", "-"), input=rule)
        trial.capture_headers(audit_allocations)
        if shifted_host_port is not None:
            trial.capture(1, f"n{trial.token}2a", (WAN[0], LAN[1], GUEST_GATEWAY), "guest-lan.jsonl")
        pin = trial.launch()
        result["fixtureVerified"] = True
        with ExitStack() as workers:
            for side in noise_sides:
                if trial.ready(trial.python_process(workers, side, MAPPING_NOISE, STUN)) != "ready":
                    raise RuntimeError("mapping noise was not ready")
            ids, identity = trial.pair(mode, pin, result["first"], before_approval=before_approval, explicit_entry=explicit_entry)
        if recovery:
            result["recovery"] = {"passed": False}
            trial.verify_recovery(mode, ids, identity, result["recovery"])
            result["recovery"]["passed"] = True
    except Exception as error:
        if result["first"]["passed"] and recovery:
            result["recovery"]["error"] = explain(error)
        elif result["fixtureVerified"]:
            result["first"]["error"] = explain(error)
            if topology == "random-stop" or len(noise_sides) == 2:
                # Keep capturing during the quiet interval after a terminal diagnostic.
                time.sleep(1.2)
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


TCP_MAPPING_TARGETS = (STUN, f"{HUB}:1145", "203.0.113.10:3478")
TCP_MAPPING_KEYS = ("sameIpDifferentPort", "differentIpSamePort")
TCP_FILTER_TARGETS = ((HUB, 40210), (HUB, 40211), ("203.0.113.10", 40210))


def captured_packets(path):
    for line in path.read_text(encoding="utf-8").splitlines(keepends=True):
        if line.startswith("{") and line.endswith("\n"):
            yield json.loads(line)


def guest_reflexive_socket(trial, mode, actual_port):
    if mode == "faketcp":
        local_ports = {p["dport"] for p in captured_packets(trial.evidence / "guest-lan.jsonl")
                       if p.get("source") == WAN[0] and p["sport"] == actual_port and p["target"] == LAN[1]
                       and p["syn"] and not p["ack"]}
        if len(local_ports) != 1:
            raise RuntimeError("expected one FakeTCP source lease before approval")
        return f"{LAN[1]}:{local_ports.pop()}"
    listeners = []
    for pid in command("ip", "netns", "pids", trial.names[1]).split():
        try:
            args = Path(f"/proc/{int(pid)}/cmdline").read_bytes().decode().rstrip("\0").split("\0")
        except FileNotFoundError:
            continue
        if Path(args[0]).name != REFLEXIVE_WORKERS[mode] or "--server" not in args or "--peer-ip" not in args:
            continue
        if "--carrier" in args and args[args.index("--carrier") + 1] != mode:
            continue
        if args[args.index("--peer-ip") + 1] == WAN[0]:
            listeners.append(args[args.index("--source") + 1])
    if len(listeners) != 1:
        raise RuntimeError("expected one round-scoped guest receiver before approval")
    return listeners[0]


def probe_foreign_source(trial, mode, actual_port):
    host, port = guest_reflexive_socket(trial, mode, actual_port).rsplit(":", 1)
    if host != LAN[1]:
        raise RuntimeError("round-scoped guest receiver used an unexpected address")
    probe = """
import json, socket, sys
with socket.socket() as stream:
    stream.bind((sys.argv[1], 0))
    source = stream.getsockname()[1]
    stream.settimeout(1)
    try:
        stream.connect((sys.argv[2], int(sys.argv[3])))
        outcome = 'connected'
        if sys.argv[4] == 'tcpraw':
            try:
                outcome = 'closed' if not stream.recv(1) else 'data'
            except ConnectionResetError:
                outcome = 'closed'
    except ConnectionRefusedError:
        outcome = 'refused'
    except TimeoutError:
        outcome = 'timeout'
    print(json.dumps({'outcome': outcome, 'sourcePort': source, 'destinationPort': int(sys.argv[3])}))
"""
    return json.loads(command(*trial.ns(4, "python3", "-B", "-c", probe, GUEST_GATEWAY, host, port, mode)))


def run_peer_reflexive(release, run, mode, *, baseline):
    # Keep TCP STUN on the stepped pool and translate only peer traffic beyond it.
    port = 39091
    trial = Trial(f"hotspot-reflexive-{mode}", (4, 2), release, run, hotspot=2)
    before_approval = None if baseline else lambda: probe_foreign_source(trial, mode, port)
    row = run_first_pair(trial, "hotspot-4-2", mode, shifted_host_port=port, before_approval=before_approval)
    guest_rounds = first_rounds(trial.evidence / "guest-rounds.json")
    offered = sorted({port for trace in guest_rounds for attempt in trace["attempts"].values()
                      for port in attempt["ordered_ports"]})
    packets = list(captured_packets(trial.evidence / "guest-lan.jsonl"))
    delivered = [p for p in packets if p.get("source") == WAN[0] and p["sport"] == port
                 and p["syn"] and not p["ack"]]
    sent = [p for p in packets if p.get("source") == LAN[1] and p.get("target") == WAN[0]
            and p["dport"] == port and p["syn"]]
    replied = [p for p in sent if p["ack"]]
    selected = [p for trace in guest_rounds for attempt in trace["attempts"].values()
                for p in attempt["sockets"] if "reflexive_selected" in p["times_ms"]]
    evidence = {"actualHostPort": port, "offeredPorts": offered, "guestLanSyns": len(delivered),
                "guestLanSynAcks": len(replied), "guestLanOutboundSyns": len(sent), "ticketSelected": selected}
    row["peerReflexive"] = evidence
    observed = row["namespacesCleaned"] and bool(offered and port not in offered and delivered)
    if baseline:
        # FakeTCP may exchange SYN-ACKs without completing native pairing.
        row["passed"] = (observed and row["first"]["stage"] == "pairing" and not row["first"]["passed"]
                         and (mode == "faketcp" or not replied))
    else:
        foreign = row["first"].get("foreignSource", {})
        source_port, target_port = foreign.get("sourcePort"), foreign.get("destinationPort")
        foreign_syns = sum(p.get("source") == GUEST_GATEWAY and p["sport"] == source_port
                           and p["dport"] == target_port and p["syn"] and not p["ack"] for p in packets)
        foreign_replies = sum(p.get("source") == LAN[1] and p["dport"] == source_port
                              and p["sport"] == target_port and p["syn"] and p["ack"] for p in packets)
        evidence.update(foreignSyns=foreign_syns, foreignSynAcks=foreign_replies)
        foreign_rejected = (foreign.get("outcome") == "closed" and foreign_replies > 0 if mode == "tcpraw"
                            else foreign.get("outcome") == "refused" and not foreign_replies)
        row["passed"] = (observed and bool(sent if mode == "faketcp" else replied) and row["milestoneCasePassed"]
                         and any(p["remote"] == f"{WAN[0]}:{port}" for p in selected)
                         and row["first"]["paths"][1]["outerTarget"] == f"{WAN[0]}:{port}"
                         and foreign_rejected and foreign_syns > 0)
    write_json(trial.evidence / "result.json", row)
    print(f'{trial.identifier}: reflexive={row["passed"]}, ingress={len(delivered)}, reply={len(replied)}', flush=True)
    return row


def captured_mapping(path, source, targets=TCP_MAPPING_TARGETS):
    ports = {target: set() for target in targets}
    for packet in captured_packets(path):
        if packet.get("source") != source or not packet["syn"] or packet["ack"]:
            continue
        target = f"{packet['target']}:{packet['dport']}"
        if target in ports:
            ports[target].add(packet["sport"])
    if not all(ports.values()):
        return None
    if any(len(observed) != 1 for observed in ports.values()):
        raise RuntimeError(f"multiple TCP source ports for the same target on {path.name}")
    return {target: f"{source}:{next(iter(observed))}" for target, observed in ports.items()}


def check_filtering(trial, captures, report, targets):
    details = report["filteringDetails"]
    sources = dict(zip(targets[1:], TCP_MAPPING_KEYS))
    allowed = {1: set(TCP_MAPPING_KEYS), 2: {TCP_MAPPING_KEYS[0]}, 3: set(), 4: set(), 7: set()}
    requested = set(sources.values())
    upstream = allowed[trial.kinds[0]] & requested
    expected = {"outer": requested, "client": upstream}
    if trial.hotspot is not None:
        expected["hotspot"] = upstream
        expected["client"] = upstream & allowed[trial.hotspot]
    seen = {}
    control_ports = {}
    for layer, (path, destination) in captures.items():
        syns = [p for p in captured_packets(path) if p.get("syn") and not p["ack"]]
        control_ports[layer], = {p["sport"] for p in syns if p["source"] == destination
                                 and (p["target"], p["dport"]) == targets[0]}
        port = control_ports[layer]
        outbound = {(p["target"], p["dport"]) for p in syns if p["source"] == destination and p["sport"] == port}
        if outbound != {targets[0]}:
            raise RuntimeError(f"{layer} filtering lease sent to another target")
        seen[layer] = sorted({sources[endpoint] for p in syns if p["target"] == destination and p["dport"] == port
                              and (endpoint := (p["source"], p["sport"])) in sources})
    expected_seen = {layer: sorted(keys) for layer, keys in expected.items()}
    expected_results = dict.fromkeys(TCP_MAPPING_KEYS, "unknown")
    for key in requested:
        expected_results[key] = "accepted" if key in expected["client"] else "no_callback"
    passed = (details.get("local") == f"{LAN[0]}:{control_ports['client']}"
              and details.get("mapped") == f"{WAN[0]}:{control_ports['outer']}"
              and details["local"] != report["local"]
              and seen == expected_seen and report["filtering"] == expected_results)
    return {"seenOn": seen, "expectedOn": expected_seen, "controlPorts": control_ports, "passed": passed}


def run_tcp_behavior_case(run, release, identifier, outer_nat, hotspot=None, single_ip=False):
    trial = Trial(identifier, (outer_nat, 3), release, run, hotspot=hotspot)
    result = {"topology": identifier, "outerNat": outer_nat, "hotspotNat": hotspot}
    try:
        trial.setup()
        filter_targets = TCP_FILTER_TARGETS[:2] if single_ip else TCP_FILTER_TARGETS
        trial.launch(coordinator_only=True, filter_targets=filter_targets)
        layers = [("client", 0, 0, LAN[0]), ("outer", 3, 1, WAN[0])]
        if hotspot is not None:
            layers.insert(1, ("hotspot", 5, 4, HOTSPOT_WAN))
        captures = {}
        for layer, node, link, source in layers:
            path = trial.capture(node, f"n{trial.token}{link}a", (source, HUB, "203.0.113.10"),
                                 f"{layer}-tcp-syn.jsonl")
            captures[layer] = (path, source)

        def measure(*targets):
            return json.loads(command(*trial.ns(0, str(release / "conwu"), "diagnostics", "--tcp-nat", *targets)))

        mapping_targets = TCP_MAPPING_TARGETS[:2] if single_ip else TCP_MAPPING_TARGETS
        report = measure(*mapping_targets, "--filter", *(f"{ip}:{port}" for ip, port in filter_targets))
        result["full"] = report
        result["filtering"] = check_filtering(trial, captures, report, filter_targets)
        if not result["filtering"]["passed"]:
            raise RuntimeError("actual callback delivery differs from the configured filtering")
        by_layer = {layer: wait(f"{layer} TCP mapping", lambda: captured_mapping(path, source, mapping_targets), 4)
                    for layer, (path, source) in captures.items()}
        result["wire"] = by_layer
        observations = report["observations"]
        measured_keys = TCP_MAPPING_KEYS[:len(mapping_targets) - 1]
        observed = {row["observer"]: row["mapped"] for row in
                    (observations["primary"], *(observations[key] for key in measured_keys))}
        if observed != by_layer["outer"] or set(by_layer["client"].values()) != {report["local"]}:
            raise RuntimeError("reflected TCP endpoints or the probe source differ from the wire")
        if observations["primaryCheck"]["mapped"] != observations["primary"]["mapped"]:
            raise RuntimeError("the original TCP lease changed during observation")
        expected = "different" if outer_nat in (4, 7) else "same"
        expected_mapping = {key: expected if key in measured_keys else "unknown" for key in TCP_MAPPING_KEYS}
        if report["mapping"] != expected_mapping:
            raise RuntimeError("TCP mapping comparison differs from the configured outer NAT")
        if report["ecmp"] != "unknown":
            raise RuntimeError("the probe inferred ECMP from a single mapping comparison")
        if outer_nat in (4, 7) and hotspot is None:
            partition = measure(*TCP_MAPPING_TARGETS, "--ecmp")
            result["targetPools"] = partition
            expected_pools = "independent_pools" if outer_nat == 7 else "unknown"
            evidence = partition.get("ecmpDetails", {})
            if (partition["ecmp"] != expected_pools or not evidence.get("route_confirmed")
                    or len(evidence.get("samples", [])) != 12):
                raise RuntimeError("interleaved target observations classified the wrong port pool")
            if measure(*TCP_MAPPING_TARGETS[:2], "--ecmp")["ecmp"] != "unknown":
                raise RuntimeError("one observer IP classified target port pools")
        if hotspot is not None:
            hotspot_ports = {endpoint.rsplit(":", 1)[1] for endpoint in by_layer["hotspot"].values()}
            outer_ports = [int(by_layer["outer"][target].rsplit(":", 1)[1]) for target in TCP_MAPPING_TARGETS]
            stride = STRIDE if outer_nat == 4 else 0
            if hotspot_ports != {report["local"].rsplit(":", 1)[1]} or [
                second - first for first, second in zip(outer_ports, outer_ports[1:])
            ] != [stride, stride]:
                raise RuntimeError("TCP source-port allocation differs from the configured layers")

        if outer_nat == 3:
            single_ip = measure(*TCP_MAPPING_TARGETS[:2])
            unavailable = measure(STUN, f"{HUB}:3479")
            result.update(singleIP=single_ip, unavailablePort=unavailable)
            if single_ip["mapping"] != dict(zip(TCP_MAPPING_KEYS, ("same", "unknown"))) or single_ip["ecmp"] != "unknown":
                raise RuntimeError("single-IP observation did not retain the port comparison")
            if (unavailable["mapping"] != dict.fromkeys(TCP_MAPPING_KEYS, "unknown")
                    or unavailable["observations"]["primary"]["mapped"] is None
                    or unavailable["observations"][TCP_MAPPING_KEYS[0]]["state"] != "observer_unavailable"):
                raise RuntimeError("unavailable alternate port did not retain the primary observation")

            # Keep the primary route and give only the second observer a different source address.
            client_link = f"n{trial.token}0a"
            other_source = "10.220.3.2"
            other_observer = TCP_MAPPING_TARGETS[2].rsplit(":", 1)[0]
            trial.ip(0, "address", "add", f"{other_source}/32", "dev", client_link)
            trial.ip(0, "route", "add", f"{other_observer}/32", "via", "10.220.1.1", "dev", client_link,
                     "src", other_source)
            differing_route = measure(*TCP_MAPPING_TARGETS)
            result["differentSourceRoute"] = differing_route
            if (differing_route["mapping"] != dict(zip(TCP_MAPPING_KEYS, ("same", "unknown")))
                    or differing_route["observations"][TCP_MAPPING_KEYS[1]]["state"] != "route_changed"
                    or differing_route["ecmp"] != "unknown"):
                raise RuntimeError("alternate local source address was used for a same-source comparison")

    except Exception as error:
        result["error"] = explain(error)
    finally:
        result["namespacesCleaned"] = trial.close()
    result["passed"] = result["namespacesCleaned"] and "error" not in result
    write_json(trial.evidence / "result.json", result)
    print(f"{identifier}: passed={result['passed']} {result.get('error', '')}", flush=True)
    return result


def main():
    reflexive_cases = {f"{mode}-reflexive{suffix}": (mode, bool(suffix))
                       for mode in RAW_MODES for suffix in ("", "-baseline")}
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", type=Path, required=True)
    parser.add_argument("--archive", type=Path, default=REPO / "out/releases/160n/ConWU-1.6.0-linux-x64.tar.gz")
    parser.add_argument("--sha256", default=PACKAGE_SHA)
    parser.add_argument("--expect", choices=("baseline", "milestone", "legacy-tcpraw", "tcp-nat-behavior", "explicit-entry-random", "random-stop", "local-port-pools", "dual-first-pair", "dual-recovery", "dual-noise",
                                             "six-rounds", "absent-host", *reflexive_cases), default="baseline")
    parser.add_argument("--stride", type=int, choices=(-STRIDE, STRIDE), default=STRIDE)
    parser.add_argument("--mode", choices=MODES, action="append", help="only run these matrix modes")
    parser.add_argument("--noise-side", choices=("guest", "both"), default="guest")
    parser.add_argument("--audit-allocations", action="store_true",
                        help="save LAN and WAN TCP headers for the Mimic dual-NAT4 recovery fixture")
    args = parser.parse_args()
    run = args.run.resolve(strict=True)
    live = run / "live"
    if (os.geteuid() != 0 or run.parent != REPO / "out/lab" or not os.path.ismount(live)
            or not os.path.ismount("/run")):
        parser.error("use nat-first-pair.sh to create the private run")
    if args.expect == "baseline" and args.sha256 != PACKAGE_SHA:
        parser.error("the baseline requires the published 160n archive")
    if args.expect == "tcp-nat-behavior" and args.sha256 == PACKAGE_SHA:
        parser.error("TCP mapping diagnostics requires a candidate archive and its SHA-256")
    if args.stride != STRIDE and args.expect != "milestone":
        parser.error("--stride is available for the first-pair milestone")
    if args.mode and args.expect not in ("milestone", "local-port-pools", "explicit-entry-random", "random-stop", "dual-first-pair", "dual-recovery", "dual-noise"):
        parser.error("--mode is available for candidate pairing matrices")
    if args.audit_allocations and (args.expect != "dual-recovery" or args.mode != ["mimic"]):
        parser.error("--audit-allocations requires --expect dual-recovery --mode mimic")
    release, build = release_build(args.archive, args.sha256, live)
    if args.expect in ("six-rounds", "absent-host"):
        import first_pair_rounds
        row = first_pair_rounds.verify(sys.modules[__name__], release, run, args.expect == "absent-host")
        write_json(run / "summary.json", {"expect": args.expect, "passed": row["passed"],
                   "build": build, "inputSha256": args.sha256, "cases": [row]})
        return 0 if row["passed"] else 1
    if args.expect in reflexive_cases:
        mode, baseline = reflexive_cases[args.expect]
        row = run_peer_reflexive(release, run, mode, baseline=baseline)
        write_json(run / "summary.json", {"expect": args.expect, "passed": row["passed"], "build": build,
                   "archiveSHA256": args.sha256, "cases": [row]})
        return 0 if row["passed"] else 1
    if args.expect == "tcp-nat-behavior":
        cases = [run_tcp_behavior_case(run, release, "nat1", 1),
                 run_tcp_behavior_case(run, release, "nat2", 2),
                 run_tcp_behavior_case(run, release, "nat2-single-ip", 2, single_ip=True),
                 run_tcp_behavior_case(run, release, "nat3", 3),
                 run_tcp_behavior_case(run, release, "nat4-step-3", 4),
                 run_tcp_behavior_case(run, release, "nat4-target-pools", 7),
                 run_tcp_behavior_case(run, release, "hotspot-nat2-upstream-nat4", 4, hotspot=2),
                 run_tcp_behavior_case(run, release, "hotspot-nat3-upstream-nat2", 2, hotspot=3)]
        passed = all(row["passed"] for row in cases)
        write_json(run / "summary.json", {"expect": args.expect, "passed": passed, "build": build,
                   "archiveSHA256": args.sha256, "cases": cases})
        return 0 if passed else 1
    if args.expect == "explicit-entry-random":
        rows = []
        for mode in args.mode or MODES:
            trial = Trial(f"explicit-random-{mode}", (3, 5), release, run)
            row = run_first_pair(trial, "explicit-random", mode, explicit_entry=True)
            guest_syns = (p for p in captured_packets(trial.evidence / "wan-1.jsonl") if p.get("syn") and not p["ack"])
            row["usedExplicitEntry"] = any(p["target"] == WAN[0] and p["dport"] == 48000
                                           and 30000 <= p["sport"] < 60000 for p in guest_syns)
            row["passed"] = (row["first"]["passed"] and row["usedExplicitEntry"] and row["namespacesCleaned"]
                             and not any(count["first_pair"] or count["reconnect"] for count in row["roundCounts"].values()))
            write_json(trial.evidence / "result.json", row)
            rows.append(row)
        passed = all(row["passed"] for row in rows)
        write_json(run / "summary.json", {"expect": args.expect, "passed": passed, "build": build,
                   "archiveSHA256": args.sha256, "cases": rows})
        return 0 if passed else 1
    if args.expect == "random-stop":
        rows = []
        for mode in args.mode or MODES:
            trial = Trial(f"random-stop-{mode}", (5, 5), release, run)
            row = run_first_pair(trial, "random-stop", mode)
            selected_targets = [{p["dport"] for p in captured_packets(trial.evidence / f"wan-{side}.jsonl")
                                 if p.get("source") == address and p.get("syn") and not p["ack"]}
                                for side, address in enumerate(WAN)]
            row["wireTargets"] = [sorted(ports) for ports in selected_targets]
            observed = first_rounds(trial.evidence / "guest-rounds.json")
            row["passed"] = (row["namespacesCleaned"] and not row["first"]["passed"]
                             and "重复观测" in row["first"].get("error", "") and row["singleSharedRound"]
                             and all(len(ports) <= 1 for ports in selected_targets)
                             and any(log["profile_source"] == "rechecked_random" and log["valid_samples"] >= 16
                                     and "ipv4_no_reliable_model" in log["stages_ms"] for log in observed))
            write_json(trial.evidence / "result.json", row)
            rows.append(row)
        passed = all(row["passed"] for row in rows)
        write_json(run / "summary.json", {"expect": args.expect, "passed": passed, "build": build,
                   "archiveSHA256": args.sha256, "cases": rows})
        return 0 if passed else 1
    if args.expect == "local-port-pools":
        rows = []
        for pools_side, kinds in (("host", (6, 3)), ("guest", (3, 6))):
            for mode in args.mode or MODES:
                topology = f"pools-{pools_side}"
                trial = Trial(f"{topology}-{mode}", kinds, release, run)
                row = run_first_pair(trial, topology, mode)
                port_sets = []
                for log in first_rounds(trial.evidence / f"{pools_side}-rounds.json"):
                    if log.get("local_port_pools") != "Parity":
                        continue
                    for attempt in log["attempts"].values():
                        ports = [attempt.get(field) for field in ("l1", "l_mid", "l2")]
                        if attempt["role"] == "burst" and all(ports):
                            port_sets.append(ports)
                row["localPortSets"] = port_sets
                row["passed"] = row["milestoneCasePassed"] and bool(port_sets) and all(
                    len(set(port % 2 for port in ports)) == 1 for ports in port_sets)
                write_json(trial.evidence / "result.json", row)
                rows.append(row)
        passed = all(row["passed"] for row in rows)
        write_json(run / "summary.json", {"expect": args.expect, "passed": passed, "build": build,
                   "archiveSHA256": args.sha256, "cases": rows})
        return 0 if passed else 1
    if args.expect in ("dual-first-pair", "dual-recovery", "dual-noise"):
        recovery = args.expect == "dual-recovery"
        noise = (0, 1) if args.noise_side == "both" else (1,)
        noise = noise if args.expect == "dual-noise" else ()
        rows = []
        for mode in args.mode or MODES:
            trial = Trial(f"dual-nat4-{mode}", (4, 4), release, run)
            row = run_first_pair(trial, "dual-nat4", mode, recovery=recovery, noise_sides=noise,
                                 audit_allocations=args.audit_allocations)
            forecasts = []
            deferred = []
            stopped_at = {}
            for side in ("host", "guest"):
                for log in first_rounds(trial.evidence / f"{side}-rounds.json"):
                    if "both_egresses_drifted" in log["stages_ms"]:
                        stopped_at[side] = log["start_unix_ms"] + log["stages_ms"]["both_egresses_drifted"]
                    for attempt_index, attempt in log["attempts"].items():
                        stages = attempt["stages_ms"]
                        if "dual_forecast_used" in stages or "dual_forecast_sent" in stages:
                            forecasts.append((side, log["round"], attempt_index, attempt["role"], attempt["ordered_ports"]))
                        if "dual_attempt_drift" in stages:
                            deferred.append((side, log["round"], attempt_index, attempt["egress_drift"], log["ipv4_recommendation"]
                                             if "both_egresses_drifted" in log["stages_ms"] else None))
            row["forecasts"] = forecasts
            if noise:
                row["deferred"] = deferred
            paired = any(a[1:3] == b[1:3] and a[3] == "burst" and b[3] == "dial" for a in forecasts for b in forecasts)
            row["passed"] = (row["first"]["passed"] and row["singleSharedRound"] and row["namespacesCleaned"]
                             and paired and all(len(offer[-1]) <= 1 for offer in forecasts))
            if recovery:
                row["passed"] = row["passed"] and row.get("recovery", {}).get("passed", False)
                print(f"{mode} recovery: passed={row['passed']} {row.get('recovery', {}).get('error', '')}", flush=True)
            if noise == (1,):
                row["passed"] = row["passed"] and any(trace[2] == "0" for trace in deferred) and any(item[2] == "1" for item in forecasts)
            elif noise == (0, 1):
                after = []
                for index, side in enumerate(("host", "guest")):
                    cutoff = stopped_at.get(side)
                    packets = captured_packets(trial.evidence / f"wan-{index}.jsonl")
                    after.append(None if cutoff is None else sum(p.get("syn") and p.get("source") == WAN[index]
                                 and p["unixNs"] // 1_000_000 > cutoff + 1 for p in packets if "source" in p))
                row["outboundAfterStop"] = after
                row["passed"] = (not row["first"]["passed"] and row["namespacesCleaned"] and after == [0, 0]
                                 and all(count <= 3 for count in row["outboundSyns"])
                                 and {item[0] for item in deferred if item[-1]} == {"host", "guest"})
            write_json(trial.evidence / "result.json", row)
            rows.append(row)
        passed = all(row["passed"] for row in rows)
        write_json(run / "summary.json", {"expect": args.expect, "passed": passed, "build": build,
                   "archiveSHA256": args.sha256, "cases": rows})
        return 0 if passed else 1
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
        for mode in args.mode or MODES:
            results.append(run_case(topology, mode, release, run, stride=args.stride))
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
               "archiveSHA256": args.sha256, "nat4Stride": args.stride, "cases": results})
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
