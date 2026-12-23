"""Windows M2 memory-mode CLI, embedded UI and named pipe smoke.

A private backend owns its own validation ID. No SCM command, driver or
production data directory is used. All test network sockets are server-only.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, ExitStack
import ctypes as c
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import uuid


def require(value, detail):
    if not value:
        raise RuntimeError(detail)


class Broker:
    def __init__(self, root, process):
        self.process = process
        self.busy_retries = 0
        self.name = (
            r"\\.\pipe\ConWU.Rust.Control."
            + hashlib.sha256(str(root.resolve()).lower().encode()).hexdigest()[:24]
        )
        kernel = self.kernel = c.WinDLL("kernel32", use_last_error=True)
        kernel.CreateFileW.argtypes = [
            c.c_wchar_p,
            c.c_uint32,
            c.c_uint32,
            c.c_void_p,
            c.c_uint32,
            c.c_uint32,
            c.c_void_p,
        ]
        kernel.CreateFileW.restype = c.c_void_p
        kernel.GetNamedPipeServerProcessId.argtypes = [
            c.c_void_p,
            c.POINTER(c.c_uint32),
        ]
        kernel.ReadFile.argtypes = [
            c.c_void_p,
            c.c_void_p,
            c.c_uint32,
            c.POINTER(c.c_uint32),
            c.c_void_p,
        ]
        kernel.WriteFile.argtypes = kernel.ReadFile.argtypes
        kernel.CloseHandle.argtypes = [c.c_void_p]

    @contextmanager
    def connection(self):
        start = time.perf_counter()
        while True:
            handle = self.kernel.CreateFileW(self.name, 0xC0000000, 0, None, 3, 0, None)
            if handle != c.c_void_p(-1).value:
                break
            err = c.get_last_error()
            if err != 231 or time.perf_counter() - start > 2:
                raise c.WinError(err)
            self.busy_retries += 1
            time.sleep(0.005)
        try:
            pid = c.c_uint32()
            require(
                self.kernel.GetNamedPipeServerProcessId(handle, c.byref(pid))
                and pid.value == self.process.pid
                and self.process.poll() is None,
                "unexpected pipe owner",
            )
            yield handle
        finally:
            self.kernel.CloseHandle(handle)

    def write(self, handle, payload):
        done = c.c_uint32()
        require(
            self.kernel.WriteFile(handle, payload, len(payload), c.byref(done), None)
            and done.value == len(payload),
            "short pipe write",
        )

    def request(self, body):
        with self.connection() as handle:

            def exact(n):
                output = bytearray()
                while len(output) < n:
                    buf = c.create_string_buffer(n - len(output))
                    done = c.c_uint32()
                    require(
                        self.kernel.ReadFile(handle, buf, len(buf), c.byref(done), None)
                        and done.value,
                        "short pipe reply",
                    )
                    output.extend(buf.raw[: done.value])
                return bytes(output)

            payload = json.dumps(body).encode()
            self.write(handle, len(payload).to_bytes(4, "little") + payload)
            size = int.from_bytes(exact(4), "little")
            require(0 < size <= 8 * 1024 * 1024, "wrong pipe length")
            return json.loads(exact(size))

    def status(self, _):
        start = time.perf_counter()
        reply = self.request({"method": "status"})
        require(reply["ok"] and reply["status"]["serviceReady"], "service not ready")
        return round(1000 * (time.perf_counter() - start), 1)

    def partial(self, stack, count=12):
        for _ in range(count):
            handle = stack.enter_context(self.connection())
            self.write(handle, b"\x40\x00")

    def retry(self, network):
        ticket = str(uuid.uuid4())
        response = self.request(
            {
                "method": "network",
                "networkId": network,
                "operationId": ticket,
                "network": {"action": "reconnect", "expectedNetwork": network},
            }
        )
        require(
            response["ok"] and response["operation"]["id"] == ticket,
            "retry was not accepted",
        )
        deadline = time.perf_counter() + 5
        while not response["operation"]["completed"]:
            require(time.perf_counter() < deadline, "retry queue stalled")
            time.sleep(0.03)
            response = self.request({"method": "status", "operationId": ticket})
        require(not response["operation"]["error"], "retry failed")

    def exercise(self, secret, networks):
        require(
            not self.request({"method": "stop", "secret": "invalid"})["ok"],
            "unauthorized stop",
        )
        with ExitStack() as stack:
            self.partial(stack)
            with ThreadPoolExecutor(max_workers=8) as pool:
                retries = [pool.submit(self.retry, network) for network in networks]
                samples = list(pool.map(self.status, range(48)))
                for retry in retries:
                    retry.result()
        require(max(samples) < 2000, "status blocked")
        # Fill the entire kernel instance budget using incomplete headers.
        # The read deadlines must release listeners inside the real client's
        # two-second busy-pipe retry window, even with no voluntary closes.
        with ExitStack() as stack:
            self.partial(stack, 64)
            previous = self.busy_retries
            recovery_ms = self.status(None)
            recovered = self.busy_retries - previous
        require(recovery_ms < 2000, "saturated pipe failed to recover")
        with ExitStack() as stack:
            self.partial(stack)
            start = time.perf_counter()
            require(
                self.request({"method": "stop", "secret": secret})["ok"], "stop refused"
            )
            stop = round((time.perf_counter() - start) * 1000, 1)
        require(
            stop < 1000 and self.process.wait(timeout=12) == 0,
            "slow or unclean shutdown",
        )
        return {
            "slow_clients": 12,
            "saturation_clients": 64,
            "saturation_status_ms": recovery_ms,
            "saturation_busy_retries": recovered,
            "status_count": len(samples),
            "concurrent_retries": len(networks),
            "max_status_ms": max(samples),
            "median_status_ms": sorted(samples)[len(samples) // 2],
            "stop_ms": stop,
            "unprivileged_stop_denied": True,
        }


def browser_smoke(control):
    from playwright.sync_api import sync_playwright

    errors = []
    with sync_playwright() as driver:
        browser = driver.chromium.launch(channel="msedge", headless=True)
        page = browser.new_page(viewport={"width": 1240, "height": 850})
        page.set_default_timeout(7000)
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.route(
            "**/*",
            lambda route: (
                route.continue_()
                if route.request.url.startswith(control["origin"] + "/")
                else route.abort()
            ),
        )
        page.goto(control["url"])
        page.wait_for_function(
            "() => typeof workspaceState !== 'undefined' && workspaceState?.workspaceVersion===1"
        )
        page.locator('.nav[data-page="create"]').click()
        page.locator("#open-network-settings").click()
        page.locator(
            '#network-dialog label.radio-card:has(input[value="conwutun"])'
        ).click()

        def field(key):
            return page.locator('#network-dialog [data-key="' + key + '"]')

        def section(name):
            page.locator(f'#network-settings-nav [data-ui-section="{name}"]').click()

        def choose(profile):
            section("profile")
            cards = field("ctProfile")
            require(
                cards.evaluate_all("items=>items.map(n=>n.value)") == ["d-fast", "d-stealth"],
                "unexpected desktop profile",
            )
            page.locator(f'[data-key="ctProfile"][value="{profile}"]').check()

        def save():
            # Inspect the network request. A JS object can still have keys
            # set to undefined that JSON serialization drops before saving.
            with page.expect_request(
                lambda request: request.url == control["origin"] + "/api/command"
                and request.method == "POST"
                and request.post_data_json.get("method") == "configuration"
            ) as request:
                page.locator('[data-ui-action="save-editor"]').click()
            saved = request.value.post_data_json["configuration"]
            require(saved["action"] == "save", "unexpected configuration action")
            settings = saved["settings"]
            require(
                settings["ctMesh"] and "conwutun" not in settings
                and not settings.get("gatewayMapping"),
                "the editor must not create credentials or enable gateway mapping",
            )
            page.locator("#network-dialog").wait_for(state="hidden")
            page.locator("#open-network-settings").click()
            return settings

        require(page.locator('input[name="mode"][value="custom"]').is_checked(), "default strategy")
        section("profile")
        require(field("ctProfile").first.is_checked(), "missing default profile")
        choose("d-stealth")
        section("discovery")
        field("url").fill("https://coord.example.invalid:24443/owner/stream")
        # Only save to the private backend. No connection to the fixture is made.
        draft = save()
        require(
            draft["connectionSource"] == "custom" and draft["ctProfile"] == "d-stealth",
            "wrong coordinator strategy or profile",
        )
        section("profile")
        require(field("ctProfile").last.is_checked(), "coordinator profile was lost")
        section("discovery")
        require(
            field("url").input_value() == draft["service"],
            "signed coordinator address was lost",
        )
        require(page.evaluate("settingsDto().ctMesh && !settingsDto().conwutun"), "template leaked into network")
        section("network")
        page.locator('input[name="mode"][value="existing"]').check()
        choose("d-fast")
        section("entry")
        entry = page.locator('[data-entry-index="0"]')
        entry.fill("txt://entry.example.org#conwu1")
        field("refresh").fill("73")
        section("port")
        field("listen").fill("45123")
        direct = save()
        require(
            direct["connectionSource"] == "existing" and direct["ctProfile"] == "d-fast"
            and direct["listenPort"] == 45123 and direct["entryRefreshSeconds"] == 73
            and direct["existingEntries"] == [{"peerSlot": 0, "source": "txt://entry.example.org#conwu1"}],
            "the existing entry must use the shared subscription and listener settings",
        )
        require(
            page.locator('input[name="mode"][value="existing"]').is_checked(),
            "existing entry strategy was lost",
        )
        section("profile")
        require(field("ctProfile").first.is_checked(), "direct profile was lost")
        section("entry")
        require(entry.input_value() == "txt://entry.example.org#conwu1", "subscription was lost")
        require(field("refresh").input_value() == "73", "refresh was lost")
        section("port")
        require(field("listen").input_value() == "45123", "listener was lost")
        section("entry")
        entry.fill("2001:db8::5")
        page.locator('[data-ui-action="test-entry"]').click()
        page.get_by_text("[2001:db8::5]:45123", exact=True).first.wait_for()
        entry.fill("txt://entry.example.org#conwu1")
        page.locator('#network-dialog [aria-label="关闭网络设置"]').click()
        browser.close()
    require(not errors, f"panel errors {errors}")
    return {
        "direct_profiles": 2,
        "signed_profiles": 2,
        "entry_port_refresh_persistence": True,
        "persistence": True,
        "page_errors": 0,
    }


def smoke(exe, backend, root):
    validation = uuid.uuid4().hex
    cmd = [str(exe), "--validation-instance", validation]
    data = root / "data"
    require(not data.exists(), "private data must be new")

    def cli(*args):
        r = subprocess.run(
            [*cmd, *args, "--data", data], timeout=15, capture_output=True
        )
        require(
            r.returncode == 0,
            "isolated CLI failed " + r.stderr.decode("utf-8", "replace")[:240],
        )
        return json.loads(r.stdout)

    def config(name, settings):
        path = root / (name + ".json")
        path.write_text(json.dumps(settings), encoding="utf-8")
        return cli("profile", "create", name, path)["configurationId"]

    process = subprocess.Popen(
        [
            str(backend),
            *cmd[1:],
            "run",
            "--data",
            data,
            "--memory",
            "--no-open",
            "--no-tray",
        ],
        creationflags=subprocess.CREATE_NO_WINDOW,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        until = time.perf_counter() + 10
        private = data / "panel.private.json"
        while not private.is_file():
            require(
                process.poll() is None and time.perf_counter() < until,
                "private backend failed",
            )
            time.sleep(0.025)
        control = json.loads(private.read_bytes())
        require(
            control["pid"] == process.pid
            and control["origin"].startswith("http://127.0.0.1:"),
            "panel owner mismatch",
        )
        pipe = Broker(data, process)
        legacy = ["tcp", "phantun", "mimic"]
        for mode in legacy:
            cid = config(mode, {"pathSelection": mode + "-only"})
            old = cli("profile", "export", cid)
            require(
                old["pathSelection"] == mode + "-only" and "conwutun" not in old,
                "legacy config changed",
            )
        templates = Path(__file__).resolve().parents[2] / "deploy" / "conwutun"
        coordinator = json.loads((templates / "server.example.json").read_bytes())
        coordinator["conwutun"]["connection"].update(
            owner="A2sX0fLhLEJH-Lzm5WOkQPJ3A32BLeszoPShOUXYmMKW",
            pre_punch=True, autoMap=True,
        )
        direct = json.loads((templates / "direct-server.example.json").read_bytes())
        direct["conwutun"]["connection"].update(
            local="192.0.2.2:30400", peer="192.0.2.1:30400"
        )
        for filename, template in (("ct-coordinator.json", coordinator), ("ct-direct.json", direct)):
            (data / filename).write_text(json.dumps(template), encoding="utf-8")
        ui = browser_smoke(control)
        key = subprocess.check_output([*cmd, "conwutun", "keygen"], timeout=4)
        (data / "ct-pair.key").write_bytes(key)
        # Server-only memory probes. No client performs a connect, no TUN is opened.
        ids = []
        for i in range(3):
            ct = {
                "role": "server",
                "credential": "ct-pair.key",
                "probe": True,
                "connection": {
                    "mode": "direct",
                    "local": "192.0.2.2:" + str(30400 + 3 * i),
                    "peer": "192.0.2.1:30400",
                    "vip": f"10.233.{i}.1",
                    "peerVip": f"10.233.{i}.2",
                },
            }
            cid = config(
                "server" + str(i), {"pathSelection": "conwutun-only", "conwutun": ct}
            )
            ids.append(
                cli("network", "create", cid, "ct-" + str(i))["status"][
                    "selectedNetworkId"
                ]
            )
        for network in ids:
            cli("retry", network)
        status = pipe.request({"method": "status"})["status"]
        require(
            len(status["networks"]) == 3
            and all(
                n["status"]["adapter"]["ready"] is False and n["status"]["isOwner"]
                for n in status["networks"]
            ),
            "unexpected adapter",
        )
        require(key.strip() not in json.dumps(status).encode(), "key disclosed")
        return {
            "legacy": legacy,
            "probe_networks": len(ids),
            "ui": ui,
            "pipe": pipe.exercise(control["secret"], ids),
        }
    finally:
        if process.poll() is None:
            # Only this Popen handle can ever reach the failure fallback.
            process.terminate()
            process.wait(timeout=10)


def main():
    require(os.name == "nt", "Windows only")
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from live_session import require_idle

    require_idle()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    parser.add_argument(
        "--gui",
        type=Path,
        help="Run the production GUI binary as a private, trayless memory backend",
    )
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    exe = args.exe.resolve(strict=True)
    info = json.loads(subprocess.check_output([exe, "build-info"], timeout=6))
    require(
        info["production"]
        and not info["labApi"]
        and info["desktopCli"]
        and info["conwutun"]
        and info["platform"] == "windows"
        and info["localInstall"]
        and info["architecture"] == "x86_64",
        "M2 production desktop expected",
    )
    backend = exe
    if args.gui:
        backend = args.gui.resolve(strict=True)
        require(backend.name.lower() == "conwu.exe", "use the tray executable only")
        gui = json.loads(subprocess.check_output([backend, "build-info"], timeout=6))
        require(gui == {**info, "desktopCli": False}, "mismatched GUI build")
    out = args.output.resolve()
    out.mkdir(mode=0o700)
    result = smoke(exe, backend, out)
    result["backend_sha256"] = hashlib.sha256(backend.read_bytes()).hexdigest()
    result["sha256"] = hashlib.sha256(exe.read_bytes()).hexdigest()
    (out / "result.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps(result))


if __name__ == "__main__":
    main()
