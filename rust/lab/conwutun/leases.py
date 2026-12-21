"""One disposable inner NAT. Test-only endpoints and no host namespace writes."""

from contextlib import ExitStack
from pathlib import Path
import json
import os
import selectors
import socket
import struct
import subprocess
import sys
import xml.etree.ElementTree as xml

from scope import require

SHORT = {"pcp-short", "pmp-short"}
VALIDATION = {"igd-renew", "igd-permanent", "pcp-malformed", "pmp-malformed"}
STANDBY = {"standby-8": 8, "standby-10": 10, "standby-12": 12}
PCP = {
    *STANDBY,
    "pcp-short",
    "pcp-malformed",
    "pcp",
    "pcp-dual",
    "pcp-renew",
    "pcp-loss",
    "pcp-no-ack",
}
PMP = {"pmp-short", "pmp-malformed", "pmp", "pmp-loss", "pmp-no-ack"}
IGD = {"igd-renew", "igd-permanent", "igd", "igd-loss"}
LOST = {"pcp-loss", "pmp-loss", "igd-loss", "pmp-no-ack", "pcp-no-ack"}
UNCONFIRMED = {"pcp-no-ack", "pmp-no-ack"}
CASES = {*PCP, *PMP, *IGD, "unavailable", "occupied"}
PORT = 30400
SERVICE = "urn:schemas-upnp-org:service:WANIPConnection:1"


def inside():
    require(
        os.readlink("/proc/self/ns/net") != os.readlink("/proc/1/ns/net"),
        "parent netns",
    )
    names = {
        r["ifname"] for r in json.loads(subprocess.check_output(["ip", "-j", "link"]))
    }
    require(names == {"lo", "ctinner", "ctup"}, "wrong gateway namespace")


class Router:
    def __init__(self, index, case, fault_lookup=False):
        self.lookups = 0
        self.fault_lookup = fault_lookup
        self.case = case
        self.source = f"10.221.{index}.2"
        self.router = f"10.221.{index}.1"
        self.external = f"10.222.{index}.2"
        self.token = "other-owner" if case == "occupied" else None
        self.udp_token = None
        self.lost = False
        self.lost_close = False

    def change(self, token, life, udp=False):
        inside()
        previous = self.udp_token if udp else self.token
        require(
            previous in (None, token) and 0 <= life <= 180, "wrong owner or lifetime"
        )
        name = "udp_leases" if udp else "leases"
        if life == 0 and previous is None:
            return
        if life == 0 or previous is None:
            verb = "add" if life else "delete"
            subprocess.run(
                ["nft", verb, "element", "ip", "ct_alloc", name, "{", "30400", "}"],
                check=True,
            )
        if udp:
            self.udp_token = token if life else None
        else:
            self.token = token if life else None
        action = "renew" if previous else "acquire"
        print(("udp-" if udp else "") + (action if life else "revoke"), flush=True)

    def missing_close(self, life):
        # A short positive response and a lost deletion are independent.
        # Only the second gateway discards its first deletion request.
        if (
            self.case in SHORT
            and not life
            and not self.lost_close
            and self.router == "10.221.2.1"
        ):
            self.lost_close = True
            print("drop-close", flush=True)
            return True
        return False

    def datagram(self, payload):
        if payload.startswith(b"M-SEARCH"):
            print("discovery", flush=True)
            if self.case in IGD | {"occupied"}:
                return f"HTTP/1.1 200 OK\r\nLOCATION: http://{self.router}:5011/desc\r\n\r\n".encode()
            return None
        if payload[:2] == bytes([2, 1]):
            print("pcp", flush=True)
            if self.case not in PCP:
                return bytes([2, 129, 0, 1]) + bytes(20)
            require(
                len(payload) == 60
                and (payload[36] == 6 or self.case == "pcp-dual" and payload[36] == 17)
                and int.from_bytes(payload[40:42], "big") == PORT,
                "PCP scope",
            )
            require(
                payload[8:24]
                == socket.inet_pton(socket.AF_INET6, "::ffff:" + self.source),
                "PCP IP",
            )
            life = int.from_bytes(payload[4:8], "big")
            old = self.udp_token if payload[36] == 17 else self.token
            ip = (
                self.external
                if old and (not life or self.case == "pcp-renew")
                else "0.0.0.0"
            )
            if self.case in ("pcp-no-ack", "pcp-malformed", "pcp-short"):
                ip = "0.0.0.0"
            require(
                payload[44:60] == socket.inet_pton(socket.AF_INET6, "::ffff:" + ip),
                "IPv4 PCP suggestion or renewal address",
            )
            if self.missing_close(life):
                return None
            self.change(payload[24:36], life, payload[36] == 17)
            if life and self.case == "pcp-short":
                print("short-header", flush=True)
                return bytes([2, 129])
            if life and (
                self.case == "pcp-no-ack" or not self.lost and self.case == "pcp-loss"
            ):
                self.lost = True
                print("drop-reply", flush=True)
                return None
            if life and self.case == "pcp-malformed":
                print("truncate", flush=True)
                return bytes([2, 129, 0, 0]) + bytes(20)
            grant = 30 if life and self.case == "pcp-renew" else life
            return (
                bytes([2, 129, 0, 0])
                + grant.to_bytes(4, "big")
                + bytes(16)
                + payload[24:44]
                + socket.inet_pton(socket.AF_INET6, "::ffff:" + self.external)
            )
        require(len(payload) == 12 and payload[:2] == bytes([0, 2]), "PMP scope")
        print("pmp", flush=True)
        if self.case not in PMP:
            return bytes([0, 130, 0, 5]) + bytes(12)
        port, ext, life = struct.unpack("!HHI", payload[4:])
        require(port == PORT and ext == (PORT if life else 0), "PMP port")
        if self.missing_close(life):
            return None
        self.change("pmp", life)
        if life and self.case == "pmp-short":
            print("short-header", flush=True)
            return bytes([0, 130])
        if life and (
            self.case == "pmp-no-ack" or not self.lost and self.case == "pmp-loss"
        ):
            self.lost = True
            print("drop-reply", flush=True)
            return None
        if life and self.case == "pmp-malformed":
            print("truncate", flush=True)
            return bytes([0, 130, 0, 0]) + bytes(4)
        return struct.pack("!BBHIHHI", 0, 130, 0, 1, PORT, PORT, life)

    def action(self, request):
        head, body = request.split(b"\r\n\r\n", 1)
        if head.startswith(b"GET /desc "):
            return (
                200,
                f"<root><service><serviceType>{SERVICE}</serviceType><controlURL>/wan</controlURL></service></root>",
            )
        require(head.startswith(b"POST /wan "), "IGD path")
        op = xml.fromstring(body)[0][0]
        name = op.tag.split("}")[-1]
        print(name, flush=True)
        require(
            op.findtext("NewProtocol") == "TCP"
            and op.findtext("NewExternalPort") == str(PORT),
            "IGD port",
        )
        if name == "GetSpecificPortMappingEntry":
            if not self.token:
                return 500, "<fault><errorCode>714</errorCode></fault>"
            self.lookups += 1
            if self.fault_lookup and self.lookups == 2:
                print("transient-lookup-fault", flush=True)
                return 500, "<fault><errorCode>501</errorCode></fault>"
            life = {"igd-renew": 30, "igd-permanent": 0}.get(self.case, 180)
            return (
                200,
                f"<r><NewEnabled>1</NewEnabled><NewLeaseDuration>{life}</NewLeaseDuration><NewInternalClient>{self.source}</NewInternalClient><NewInternalPort>{PORT}</NewInternalPort><NewPortMappingDescription>{self.token}</NewPortMappingDescription></r>",
            )
        if name == "AddPortMapping":
            require(
                op.findtext("NewInternalClient") == self.source
                and op.findtext("NewInternalPort") == str(PORT),
                "IGD IP",
            )
            token = op.findtext("NewPortMappingDescription")
            require(token.startswith("CT1-") and len(token) == 28, "IGD nonce")
            self.change(token, int(op.findtext("NewLeaseDuration")))
        else:
            require(
                name == "DeletePortMapping" and self.token != "other-owner",
                "IGD ownership",
            )
            self.change(self.token, 0)
        return 200, "<ok/>"

    def serve(self):
        inside()
        with ExitStack() as stack:
            events = stack.enter_context(selectors.DefaultSelector())
            for port in (5351, 1900, 5011):
                s = stack.enter_context(
                    socket.socket(
                        type=socket.SOCK_STREAM if port == 5011 else socket.SOCK_DGRAM
                    )
                )
                s.bind((self.router, port))
                if port == 5011:
                    s.listen(3)
                events.register(s, selectors.EVENT_READ)
            print("serving", flush=True)
            while True:
                for key, _ in events.select(timeout=2):
                    s = key.fileobj
                    if s.type == socket.SOCK_DGRAM:
                        pkt, addr = s.recvfrom(2048)
                        require(addr[0] == self.source, "non-local peer")
                        reply = self.datagram(pkt)
                        if reply:
                            s.sendto(reply, addr)
                    else:
                        conn, addr = s.accept()
                        with conn:
                            require(addr[0] == self.source, "non-local SOAP")
                            conn.settimeout(1)
                            pkt = b""
                            while len(pkt) < 8192:
                                chunk = conn.recv(2048)
                                require(chunk, "partial request")
                                pkt += chunk
                                if b"\r\n\r\n" not in pkt:
                                    continue
                                head, body = pkt.split(b"\r\n\r\n", 1)
                                size = [
                                    int(s.split(b":", 1)[1])
                                    for s in head.splitlines()
                                    if s.startswith(b"Content-Length:")
                                ]
                                if not size or len(body) >= size[0]:
                                    break
                            status, body = self.action(pkt)
                            if (
                                self.case == "igd-loss"
                                and b"#AddPortMapping" in pkt
                                and not self.lost
                            ):
                                self.lost = True
                                print("drop-reply", flush=True)
                                continue
                            conn.sendall(
                                f"HTTP/1.1 {status} Result\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n{body}".encode()
                            )


if __name__ == "__main__":
    number, case, *faults = sys.argv[1:]
    require(
        not faults or (case == "igd" and faults == ["fault-lookup"]),
        "unknown injection",
    )
    require(number in ("1", "2") and case in CASES, "named fixture only")
    Router(int(number), case, bool(faults)).serve()
