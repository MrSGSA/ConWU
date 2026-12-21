"""Linux smoke fixtures for Python 3.12+. Every change happens after unshare(2).

Anonymous namespaces own the veth pairs, routing, qdiscs and nftables objects.
Rollback also runs on setup errors, failed handshakes, SIGTERM and SIGINT.
"""

from contextlib import ExitStack, contextmanager
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys


def require(ok, detail):
    if not ok:
        raise RuntimeError(detail)


HOLDER = """
import os,sys
os.unshare(os.CLONE_NEWNET)
print(os.readlink('/proc/self/ns/net'),flush=True)
sys.stdin.buffer.read()
"""


def invoke(argv, *, data=None):
    return subprocess.run(
        argv, text=True, check=True, input=data, stdout=subprocess.PIPE, timeout=8
    ).stdout


def in_ns(prefix, *args):
    return invoke([*prefix, *args])


def current():
    return os.readlink("/proc/self/ns/net")


@contextmanager
def holder(forbidden):
    with subprocess.Popen(
        [sys.executable, "-B", "-c", HOLDER],
        text=True,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
    ) as p:
        try:
            ns = p.stdout.readline().strip()
            require(
                ns.startswith("net:[") and ns not in forbidden, "namespace not fresh"
            )
            yield ["nsenter", "-t", str(p.pid), "-n", "--"], ns
        finally:
            p.stdin.close()
            p.wait(timeout=4)


def no_offloads(prefix, dev):
    # Issue the three standard SIOCETHTOOL requests only on our new veth.
    script = """
import ctypes,fcntl,socket,struct,sys,json
with socket.socket(type=2) as s:
 def call(command):
  args=(ctypes.c_uint32*2)(command,0)
  fcntl.ioctl(s,0x8946,struct.pack("16sP",sys.argv[1].encode(),ctypes.addressof(args)))
  return args[1]
 for command in (31,36,44):call(command)
 print(json.dumps([call(i) for i in (30,35,43)]))
"""
    require(
        json.loads(in_ns(prefix, sys.executable, "-B", "-c", script, dev)) == [0] * 3,
        "TSO/GSO/GRO not disabled",
    )


def inventory():
    """Only read the parent; keep a digest instead of exporting firewall policy."""
    links = json.loads(invoke(["ip", "-j", "-d", "link", "show"]))
    return dict(
        namespace=current(),
        veth=sorted(
            (x["ifindex"], x["ifname"])
            for x in links
            if x.get("linkinfo", {}).get("info_kind") == "veth"
        ),
        named=sorted(invoke(["ip", "netns", "list"]).splitlines()),
        rules=hashlib.sha256(
            invoke(["nft", "-s", "list", "ruleset"]).encode()
        ).hexdigest(),
    )


def verify_gone(names):
    # Anonymous netns do not show up in 'ip netns list'. A live task or a
    # forgotten namespace descriptor in our launcher would keep one alive.
    for p in [*Path("/proc").glob("[0-9]*/ns/net"), *Path("/proc/self/fd").iterdir()]:
        try:
            ns = os.readlink(p)
        except (FileNotFoundError, ProcessLookupError):
            continue
        require(ns not in names, f"fixture namespace still referenced: {ns}")


def reap(job):
    forced = False
    # The normal pair and legacy owners close first. Only a child still
    # running during abnormal teardown reaches this fallback.
    if job.poll() is None:
        try:
            os.killpg(job.pid, signal.SIGTERM)
            job.wait(timeout=3)
        except subprocess.TimeoutExpired:
            os.killpg(job.pid, signal.SIGKILL)
            forced = True
        except ProcessLookupError:
            pass
    job.wait(timeout=3)
    return forced


class Scope:
    def __init__(self):
        self.stack = ExitStack()
        self.ids = set()
        self.cancelled = False
        self.depth = 0
        self.audit = None
        self.started = self.reaped = self.forced = 0

    def cancel(self, *_):
        if not self.cancelled:
            self.cancelled = True
            if not self.depth:
                raise KeyboardInterrupt

    @contextmanager
    def registering(self):
        # Avoid the Popen/unshare -> register cleanup signal race without
        # masking signals in the child. Further Ctrl+C cannot skip cleanup.
        self.depth += 1
        try:
            yield
        finally:
            self.depth -= 1
        if self.cancelled and not self.depth:
            raise KeyboardInterrupt

    def fresh(self):
        with self.registering():
            node, ns = self.stack.enter_context(holder(self.ids | {self.host}))
            self.ids.add(ns)
        return node

    def finish(self, job):
        self.forced += int(reap(job))
        self.reaped += 1

    def spawn(self, args, **kwargs):
        require(current() == self.ns != self.host, "child outside fixture")
        with self.registering():
            job = subprocess.Popen(args, start_new_session=True, **kwargs)
            self.started += 1
            self.stack.callback(self.finish, job)
        return job

    @contextmanager
    def network(self):
        require(
            sys.platform == "linux" and os.geteuid() == 0 and not self.ids,
            "fresh Linux lab required",
        )
        before = inventory()
        self.host = before["namespace"]
        with ExitStack() as handlers, open("/proc/self/ns/net", "rb") as old:
            for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
                handlers.callback(signal.signal, sig, signal.signal(sig, self.cancel))
            try:
                with self.registering():
                    os.unshare(os.CLONE_NEWNET)
                    self.ns = current()
                    require(
                        self.ns != self.host and current() == self.ns,
                        "isolation failed",
                    )
                    self.ids.add(self.ns)
                yield self
            finally:
                self.depth += 1
                try:
                    self.stack.close()
                finally:
                    if current() != self.host:
                        os.setns(old.fileno(), os.CLONE_NEWNET)
                    require(current() == self.host, "namespace restore")
                    verify_gone(self.ids)
                    require(
                        inventory() == before, "parent namespace, veth or rules changed"
                    )
                    require(self.reaped == self.started, "unreaped lab process")
                    self.audit = dict(
                        released=len(self.ids),
                        namespace_holders=max(0, len(self.ids) - 1),
                        children=self.started,
                        reaped=self.reaped,
                        forced_kills=self.forced,
                        parent_restored=True,
                        veth_unchanged=True,
                        rules_unchanged=True,
                        named_unchanged=True,
                    )
        if self.cancelled:
            raise KeyboardInterrupt
