"""Bounded, header-only IPv4 Phantun first-pair capture on a Windows physical NIC."""
import argparse
import ctypes as c
import ipaddress
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import time
import uuid


SNAPLEN = 54  # Ethernet (14) + minimum IPv4 (20) + minimum TCP (20).
MAX_ROWS = 30000


class PacketHeader(c.Structure):
    _fields_ = [("sec", c.c_long), ("usec", c.c_long), ("caplen", c.c_uint32), ("length", c.c_uint32)]


class Program(c.Structure):
    _fields_ = [("length", c.c_uint), ("instructions", c.c_void_p)]


class CaptureStats(c.Structure):
    _fields_ = [(name, c.c_uint) for name in ("recv", "drop", "ifdrop", "capt", "sent", "netdrop")]


def npcap():
    folder = Path(os.environ["SystemRoot"]) / "System32/Npcap"
    # Load Npcap's own Packet.dll as well as wpcap.dll from the installed directory.
    with os.add_dll_directory(str(folder)):
        lib = c.CDLL(str(folder / "wpcap.dll"))
    handle, string, integer = c.c_void_p, c.c_char_p, c.c_int
    signatures = {
        "open_live": (handle, [string, integer, integer, integer, string]),
        "open_dead": (handle, [integer, integer]),
        "datalink": (integer, [handle]),
        "compile": (integer, [handle, c.POINTER(Program), string, integer, c.c_uint32]),
        "setfilter": (integer, [handle, c.POINTER(Program)]),
        "freecode": (None, [c.POINTER(Program)]),
        "setnonblock": (integer, [handle, integer, string]),
        "next_ex": (integer, [handle, c.POINTER(c.POINTER(PacketHeader)), c.POINTER(handle)]),
        "stats": (integer, [handle, c.POINTER(CaptureStats)]),
        "geterr": (string, [handle]),
        "close": (None, [handle]),
    }
    for name, (result, args) in signatures.items():
        func = getattr(lib, "pcap_" + name)
        func.restype, func.argtypes = result, args
    return lib


def nic(peer, observer):
    # Both inputs have been parsed as IPv4 literals. Never select a tunnel or an aggregate capture.
    script = """
$ErrorActionPreference='Stop'
$routes=foreach($ip in '%s','%s') {
    (Find-NetRoute -RemoteIPAddress $ip | Where-Object DestinationPrefix | Select-Object -First 1).InterfaceIndex
}
$cards=@(Get-NetAdapter -Physical | Where-Object { $_.ifIndex -eq $routes[0] -and $_.Status -eq 'Up' })
if ($routes[0] -ne $routes[1] -or $cards.Count -ne 1) { throw 'Peer and observer must use the same active physical NIC' }
([guid]$cards[0].InterfaceGuid).ToString()
""" % (peer, observer)
    guid = uuid.UUID(subprocess.check_output(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
                                             timeout=20, text=True).strip())
    return (r"\Device\NPF_" + "{" + str(guid).upper() + "}").encode("ascii")


def capture_filter(peer, observer):
    match = (f"ip and tcp and (host {peer} or (src host {observer} and src port 3478)"
             f" or (dst host {observer} and dst port 3478))")
    return f"({match}) or (vlan and ({match}))".encode("ascii")


def decode(frame, peer, observer, ms):
    eth = frame[12:14]
    start = 14
    if eth in (b"\x81\x00", b"\x88\xa8"):
        eth, start = frame[16:18], 18
    if eth != b"\x08\x00" or len(frame) < start + 20 or frame[start] >> 4 != 4:
        return None
    tcp = start + (frame[start] & 15) * 4
    if tcp < start + 20 or len(frame) < tcp + 14 or frame[start + 9] != 6:
        return None
    if int.from_bytes(frame[start + 6:start + 8], "big") & 0x1fff:
        return None
    src, dst = frame[start + 12:start + 16], frame[start + 16:start + 20]
    sport, dport = struct.unpack_from("!HH", frame, tcp)
    if (src == observer and sport == 3478) or (dst == observer and dport == 3478):
        remote, kind = observer, "stun"
    elif peer in (src, dst):
        remote, kind = peer, "peer"
    else:
        return None
    flags = frame[tcp + 13]
    return dict(ms=ms, path=kind, direction="in" if src == remote else "out", sport=sport, dport=dport,
                flags=flags, initialPhantunShape=(flags == 2 and frame[tcp + 4:tcp + 8] == bytes(4)))


def journal_rows(path):
    """Follow just new complete records. Reopen on rotation so the service can replace its journal."""
    with path.open("rb") as f:
        stat = os.fstat(f.fileno())
        offset, inode = stat.st_size, stat.st_ino
        if offset:
            f.seek(offset - 1)
        skip_tail = bool(offset and f.read(1) != b"\n")
    yield []  # Mark the initial checkpoint before the operator starts pairing.
    while True:
        try:
            f = path.open("rb")
        except FileNotFoundError:  # The replacement journal may not exist for one poll.
            yield []
            continue
        with f:
            stat = os.fstat(f.fileno())
            if stat.st_ino != inode or stat.st_size < offset:
                offset, inode = 0, stat.st_ino
                skip_tail = False
            f.seek(offset)
            lines = f.readlines()
        rows = []
        for line in lines:
            if not line.endswith(b"\n"):
                break
            offset += len(line)
            if skip_tail:
                skip_tail = False
            else:
                rows.append(json.loads(line))
        yield rows


def round_addresses(summary):
    def ipv4(endpoint):
        try:
            return ipaddress.IPv4Address(endpoint.rsplit(":", 1)[0])
        except (AttributeError, ValueError):
            return None
    peers = set()
    for attempt in summary.get("attempts", {}).values():
        for sock in attempt.get("sockets", []):
            if {"punch_queued", "syn_confirmed_by_helper"}.intersection(sock.get("times_ms", {})):
                addr = ipv4(sock.get("remote"))
                if addr:
                    peers.add(addr)
    return peers, ipv4((summary.get("stun_lease") or {}).get("observer"))


def previous_round(path, role):
    for file in (path, path.with_suffix(path.suffix + ".previous")):
        try:
            with file.open("rb") as f:
                lines = f.readlines()
        except FileNotFoundError:
            continue
        for line in reversed(lines):
            if b'"punch"' not in line or not line.endswith(b"\n"):
                continue
            entry = json.loads(line).get("punch") or {}
            if (entry.get("transport"), entry.get("flow"), entry.get("role")) == ("phantun", "first_pair", role):
                peers, observer = round_addresses(entry)
                if len(peers) == 1 and observer:
                    return peers.pop(), observer, entry["round"]
                raise ValueError("最近一轮缺少唯一的对端或观测器 IPv4，请显式指定 --peer 和 --observer")
    raise ValueError("缺少可用的同角色 Phantun 首配端点，请显式指定 --peer 和 --observer")


def compact(summary, peer=None, observer=None):
    def port(address):
        return int(address.rsplit(":", 1)[1])
    attempts = []
    for n, a in sorted(summary["attempts"].items(), key=lambda item: int(item[0])):
        attempts.append(dict(attempt=int(n), role=a["role"], startMs=min(a["stages_ms"].values(), default=0),
                             p1=a.get("p1"), p2=a.get("p2"), candidates=a["ordered_ports"],
                             sockets=sorted({(port(s["local"]), port(s["remote"])) for s in a["sockets"]})))
    lease = summary.get("stun_lease") or {}
    peers, recorded_observer = round_addresses(summary)
    return dict(start=summary["start_unix_ms"], elapsed=summary["elapsed_ms"], reason=summary["close_reason"],
                filterCheck=dict(peer=(peers == {peer}) if peer and peers else None,
                                 observer=(observer == recorded_observer) if observer and recorded_observer else None),
                registeredLocal=port(lease["local"]) if lease.get("local") else None,
                registeredPublic=port(lease["mapped"]) if lease.get("mapped") else None,
                attempts=attempts)


def worker_counts(text, rid):
    if rid and f"首配工作器 carrier=phantun round={rid} " in text:
        keys = r"\b(commands|reused|skipped|firstSyn|response|rst|timeout|firstSynMs|lastEventMs)=(\d+)\b"
        return {key: int(value) for key, value in re.findall(keys, text)}
    return None


def collect(args):
    peer, observer = args.peer, args.observer
    if args.out.exists():
        raise ValueError("输出文件已存在，请使用新文件名")
    lib = npcap()
    error = c.create_string_buffer(256)
    adapter = nic(peer, observer)
    if args.check:
        print("已确认两条路由使用同一物理网卡")
    handle = lib.pcap_open_dead(1, SNAPLEN) if args.check else lib.pcap_open_live(adapter, SNAPLEN, 0, 50, error)
    if not handle:
        raise RuntimeError(error.value.decode(errors="replace"))
    packets, dropped, unreadable = [], 0, 0
    rid = summary = worker = end = start = None
    end_reason = "capture_deadline"
    counters = CaptureStats()
    try:
        if lib.pcap_datalink(handle) != 1:
            raise ValueError("只支持提供 Ethernet 链路层的物理网卡")
        program = Program()
        if lib.pcap_compile(handle, c.byref(program), capture_filter(peer, observer), 1, 0xffffffff):
            raise RuntimeError(lib.pcap_geterr(handle))
        try:
            if args.check:
                print("Npcap 包头过滤器编译通过")
                return
            if lib.pcap_setfilter(handle, c.byref(program)) != 0:
                raise RuntimeError(lib.pcap_geterr(handle))
        finally:
            lib.pcap_freecode(c.byref(program))
        if lib.pcap_setnonblock(handle, 1, error):
            raise RuntimeError(error.value)
        journal = journal_rows(args.journal)
        next(journal)
        deadline = time.monotonic() + args.seconds
        header, data = c.POINTER(PacketHeader)(), c.c_void_p()
        print("已就绪，等待本机首配轮次", flush=True)
        drain_until = None
        next_journal = time.monotonic()
        while time.monotonic() < deadline or (drain_until and time.monotonic() < drain_until):
            for _ in range(256):
                code = lib.pcap_next_ex(handle, c.byref(header), c.byref(data))
                if code == 0:
                    break
                if code != 1:
                    raise RuntimeError(lib.pcap_geterr(handle))
                h = header.contents
                row = decode(c.string_at(data, min(h.caplen, SNAPLEN)), peer.packed, observer.packed,
                             h.sec * 1000 + h.usec // 1000)
                if row is None:
                    unreadable += 1
                elif len(packets) == MAX_ROWS:
                    dropped += 1
                else:
                    packets.append(row)
            if time.monotonic() < next_journal:
                time.sleep(0.01 if code == 0 else 0.001)
                continue
            next_journal = time.monotonic() + 0.15
            for event in next(journal):
                msg = event.get("text", "")
                match = re.search(r"首配(?:主机启动|加入端) round=([0-9a-f-]{36})", msg)
                if match and not rid:
                    rid, start = match[1], event["timestamp"]
                elif match and rid != match[1] and end is None:
                    end = event["timestamp"]
                    end_reason = "next_round"
                p = event.get("punch", {})
                if rid and p.get("round") == rid and p.get("flow") == "first_pair":
                    if p["transport"] != "phantun" or p["role"] != args.role:
                        raise ValueError("本轮承载或本机角色与命令不符")
                    summary = compact(p, peer, observer)
                    if args.role == "guest":
                        end = summary["start"] + summary["elapsed"]
                        end_reason = "guest_summary"
                worker = worker_counts(msg, rid) or worker
            if end is None and start and time.time() * 1000 - start >= 33000:
                end, end_reason = start + 33000, "round_time_limit"
            if end is not None:
                if drain_until is None:
                    drain_until = time.monotonic() + 0.25
                elif time.monotonic() >= drain_until:
                    break
            time.sleep(0.02 if code == 0 else 0.001)
        if lib.pcap_stats(handle, c.byref(counters)):
            raise RuntimeError(lib.pcap_geterr(handle))
    finally:
        lib.pcap_close(handle)
    if not rid:
        raise ValueError("等待期间没有发现首配轮次，请确认日志路径与开始时间")
    stopped = int(time.time() * 1000)
    # Host worker totals can be flushed after listener_handoff. No capture handle remains open.
    wait = time.monotonic() + 75
    while (summary is None or worker is None) and time.monotonic() < wait:
        for event in next(journal):
            p = event.get("punch", {})
            if p.get("round") == rid and p.get("flow") == "first_pair" and p.get("transport") == "phantun" and p.get("role") == args.role:
                summary = compact(p, peer, observer)
            msg = event.get("text", "")
            worker = worker_counts(msg, rid) or worker
        if summary is None or worker is None:
            time.sleep(0.5)
    first = summary["start"] if summary else start
    last = min(end or stopped, stopped)
    selected = [r for r in packets if first <= r["ms"] < last]
    for r in selected:
        r["ms"] -= first
    report = dict(round=rid, role=args.role, startUtcMs=first, durationMs=last-first, endReason=end_reason, physical=True,
                  snaplen=SNAPLEN, driverDrops=counters.drop, interfaceDrops=counters.ifdrop,
                  bufferDrops=dropped, undecodable=unreadable, summary=summary, worker=worker, headers=selected)
    with args.out.open("x", encoding="utf-8") as f:
        json.dump(report, f, separators=(",", ":"))
    print(f"已保存轮次 {rid[:8]}，共 {len(selected)} 条脱敏包头")
    if not summary or not all(summary["filterCheck"].values()):
        print("本轮日志未能确认全部过滤地址；请结合 filterCheck 判断零包结果。")


def compare(host, guest):
    if not host.get("round") or host["round"] != guest["round"] or [host["role"], guest["role"]] != ["host", "guest"]:
        raise ValueError("两份文件必须来自同一轮次的 host 和 guest")
    reports = {}
    for sender, receiver in ((host, guest), (guest, host)):
        if not sender["summary"] or not receiver["summary"]:
            raise ValueError("缺少轮次摘要，保留采集文件供人工对账")
        totals = {}
        attempts = receiver["summary"]["attempts"]
        outgoing = [r for r in sender["headers"] if r["path"] == "peer" and r["direction"] == "out" and r["flags"] & 2]
        for row in receiver["headers"]:
            if row["path"] != "peer" or row["direction"] != "in" or not row["flags"] & (2 | 4):
                continue
            a = next((a for a in reversed(attempts) if a["startMs"] <= row["ms"]),
                     {"attempt": None, "role": None, "sockets": []})
            # On the receiving NIC sport is the sender's public port; dport is post-DNAT.
            ports = a["candidates"] if a["role"] == "dial" else []
            registered = sender["summary"]["registeredPublic"]
            local = {receiver["summary"]["registeredLocal"], *(s[0] for s in a["sockets"] if s[1] != 3478)}
            key = (a["attempt"], row["sport"], row["dport"], row["flags"], row["initialPhantunShape"])
            if key not in totals:
                nearest = min(ports, key=lambda p: abs(row["sport"]-p)) if ports else None
                totals[key] = dict(attempt=a["attempt"], firstMs=row["ms"], publicSource=row["sport"], localDestination=row["dport"],
                                   initialPhantunShape=row["initialPhantunShape"],
                                   flags=row["flags"], destinationInRound=row["dport"] in local, expectedPorts=ports,
                                   matchesRegistered=row["sport"] == registered, priorReverseSynMs=None,
                                   closestDelta=None if nearest is None else row["sport"]-nearest, count=0)
            totals[key]["count"] += 1
        # Both timestamps and ports below are observed on one NIC, so no wall-clock alignment or NAT guess is needed.
        latest_syn = {}
        first_arrivals = {(v["firstMs"], v["publicSource"], v["localDestination"], v["flags"], v["initialPhantunShape"]):v for v in totals.values()}
        for r in receiver["headers"]:
            if r["path"] != "peer":
                continue
            if r["direction"] == "out" and r["flags"] & 2:
                latest_syn[(r["sport"], r["dport"])] = r["ms"]
            if r["direction"] == "in":
                arrival = first_arrivals.get((r["ms"], r["sport"], r["dport"], r["flags"], r["initialPhantunShape"]))
                if arrival:
                    arrival["priorReverseSynMs"] = latest_syn.get((r["dport"], r["sport"]))
        local_ports={sender["summary"]["registeredLocal"], *(s[0] for a in sender["summary"]["attempts"] for s in a["sockets"] if s[1] != 3478)}
        initial = [r for r in outgoing if r["sport"] in local_ports and not r["flags"] & 16]
        reports[sender["role"]+"To"+receiver["role"].capitalize()] = dict(
            senderForecasts=[dict(attempt=a["attempt"], p1=a["p1"], p2=a["p2"], candidates=a["candidates"],
                                  anchorDelta=a["p2"]-a["p1"] if a["p1"] is not None and a["p2"] is not None else None)
                             for a in sender["summary"]["attempts"] if a["role"] == "burst"],
            outgoingSynFromRoundPorts=len(initial),
            outgoingInitialPhantunSynFromRoundPorts=sum(r["initialPhantunShape"] for r in initial),
            inbound=list(totals.values()), receiverWorker=receiver["worker"], receiverEnd=receiver["endReason"],
            senderFilterCheck=sender["summary"].get("filterCheck"), receiverFilterCheck=receiver["summary"].get("filterCheck"),
            receiverStunHeaders=sum(r["path"]=="stun" for r in receiver["headers"]),
            captureLoss={k:receiver[k] for k in ("driverDrops","interfaceDrops","bufferDrops","undecodable")})
    return dict(round=host["round"], directions=reports)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    rec = sub.add_parser("capture")
    rec.add_argument("--role", choices=("host","guest"), required=True)
    rec.add_argument("--peer", type=ipaddress.IPv4Address)
    rec.add_argument("--observer", type=ipaddress.IPv4Address)
    rec.add_argument("--last-round", action="store_true", help="use the latest local Phantun first-pair endpoints as defaults")
    rec.add_argument("--out", type=Path, required=True)
    rec.add_argument("--seconds", type=int, choices=range(30,181), default=90, metavar="30..180")
    rec.add_argument("--journal", type=Path, default=Path(os.environ.get("ProgramData","C:/ProgramData"))/"ConWU/conwu.log.jsonl")
    rec.add_argument("--check", action="store_true", help="verify route and compile filter without opening an adapter")
    comp = sub.add_parser("compare")
    comp.add_argument("host", type=Path)
    comp.add_argument("guest", type=Path)
    args = parser.parse_args()
    if args.command == "capture":
        if args.last_round and (not args.peer or not args.observer):
            peer, observer, rid = previous_round(args.journal, args.role)
            args.peer, args.observer = args.peer or peer, args.observer or observer
            print(f"沿用轮次 {rid[:8]} 的地址默认值。实际过滤对端 {args.peer}，TCP STUN {args.observer}:3478", flush=True)
        if not args.peer or not args.observer:
            rec.error("需要 --peer 和 --observer，或 --last-round")
        collect(args)
    else:
        print(json.dumps(compare(json.loads(args.host.read_bytes()), json.loads(args.guest.read_bytes())), indent=2))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as error:
        sys.exit(str(error))
