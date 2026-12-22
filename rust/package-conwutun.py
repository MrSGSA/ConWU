"""Create self-contained M2 portable bundles. No installer, upload or service action."""

import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import struct
import subprocess
import sys
import tarfile
import zipfile

from package import ROOT, dependencies, encode, read, sources, zipped

DEPLOY = ROOT / "rust/deploy/conwutun"
VERSION = read(ROOT / "rust/release-version.txt").decode("ascii").strip()
RELEASE = VERSION + "-M2"
PREFIX = "ConWU-" + RELEASE
TARGET = "x86_64-unknown-linux-musl"
GUID = "{AD076018-A9B8-47F5-B098-97479A363416}"
DLLS = {
    "wintun.dll": (
        "wintun/bin/amd64/wintun.dll",
        "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce",
    ),
    "WinDivert.dll": (
        "WinDivert-2.2.2-A/x64/WinDivert.dll",
        "c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2",
    ),
    "WinDivert64.sys": (
        "WinDivert-2.2.2-A/x64/WinDivert64.sys",
        "8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2",
    ),
}


def require(condition, why):
    if not condition:
        raise ValueError(why)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def checksums(files):
    return "".join(
        f"{digest(data)}  {name}\n" for name, (data, _) in sorted(files.items())
    ).encode()


def check_name(name):
    p = PurePosixPath(name)
    require(
        not p.is_absolute()
        and ".." not in p.parts
        and p.as_posix() == name
        and not any(c in name for c in "\\:\r\n"),
        f"invalid bundle path {name}",
    )


def windows_components(dep):
    files = {}
    for name, (path, expected) in DLLS.items():
        data = read(dep / path)
        require(digest(data) == expected, f"unexpected {name}")
        files["app/components/" + name] = data, 0o644
    native = dep / "xdp-1.4.0/unpacked/runtime/native"
    record = read(native / "xdp-runtime.json")
    package = read(dep / "xdp-1.4.0/microsoft.xdp-for-windows.runtime.x64.1.4.0.nupkg")
    expected = "f78f091c3eda1d17d2bf4f7e0ddc593fbea1daac6a53ca69de2f1854e8070d23"
    require(
        digest(package) == expected == json.loads(record)["packageSha256"].lower(),
        "unsigned XDP input",
    )
    with zipfile.ZipFile(io.BytesIO(package)) as archive:
        pins = {
            name.removeprefix("runtime/native/"): digest(archive.read(name))
            for name in archive.namelist()
            if name.startswith("runtime/native/")
        }
    for name, pin in json.loads(record)["files"].items():
        require(pins[name] == pin.lower(), "inconsistent XDP manifest")
    for name in (
        "xdp.inf",
        "xdp.sys",
        "xdp.cat",
        "xdpapi.dll",
        "xdp-setup.ps1",
        "xdppcw.man",
    ):
        data = read(native / name)
        require(digest(data) == pins[name].lower(), f"unexpected XDP component {name}")
        files["app/components/xdp-runtime/" + name] = data, 0o644
    files["app/components/xdpapi.dll"] = files["app/components/xdp-runtime/xdpapi.dll"]
    files["app/components/xdp-runtime/xdp-runtime.json"] = record, 0o644
    files["app/components/install-xdp.ps1"] = (
        b"\xef\xbb\xbf" + read(ROOT / "rust/install-xdp.ps1"),
        0o644,
    )
    files["licenses/Microsoft-XDP-Runtime-LICENSE.txt"] = (
        read(native / "LICENSE.txt"),
        0o644,
    )
    return files


def licenses():
    pairs = {
        "LICENSE": "LICENSE",
        "Phantun-LICENSE-MIT": "transport/phantun/LICENSE-MIT",
        "Phantun-LICENSE-APACHE": "transport/phantun/LICENSE-APACHE",
        "Mimic-GPL-2.0": "transport/phantun/conwu-raw/LICENSE",
        "XDP-SDK-LICENSE": "transport/phantun/conwu-raw/native/xdp-sdk/LICENSE",
        "Wintun-LICENSE": "third-party/wintun/LICENSE.txt",
        "WinDivert-LICENSE": "third-party/windivert/LICENSE",
    }
    files = {
        "licenses/" + name: (read(ROOT / path), 0o644) for name, path in pairs.items()
    }
    for path in (ROOT / "docs/licenses").iterdir():
        if path.is_file():
            files["licenses/native/" + path.name] = read(path), 0o644
    return files


def tar_gz(files):
    output = io.BytesIO()
    with gzip.GzipFile(fileobj=output, mode="wb", mtime=0, compresslevel=6) as gz:
        with tarfile.open(fileobj=gz, mode="w") as tar:
            for name, (data, mode) in sorted(files.items()):
                item = tarfile.TarInfo(name)
                item.size = len(data)
                item.mode = mode
                tar.addfile(item, io.BytesIO(data))
    return output.getvalue()


def verify_archive(data, files, windows):
    buf = io.BytesIO(data)
    if windows:
        with zipfile.ZipFile(buf) as archive:
            require(
                sorted(archive.namelist()) == sorted(files), "ZIP file list mismatch"
            )
            for name, (blob, _) in files.items():
                require(
                    archive.read(name) == blob, f"ZIP verification failed for {name}"
                )
    else:
        with tarfile.open(fileobj=buf, mode="r:gz") as archive:
            require(
                sorted(archive.getnames()) == sorted(files), "tar file list mismatch"
            )
            for item in archive.getmembers():
                blob, mode = files[item.name]
                require(
                    item.isfile()
                    and item.mode == mode
                    and archive.extractfile(item).read() == blob,
                    f"tar verification failed for {item.name}",
                )


def build_info(file, distro, flag="build-info"):
    path = file.resolve(strict=True)
    args = [str(path), flag]
    if path.suffix != ".exe":
        require(path.drive and distro, "specify a dedicated WSL build distro")
        args = [
            "wsl.exe",
            "-d",
            distro,
            "-u",
            "root",
            "--exec",
            "/mnt/" + path.drive[0].lower() + path.as_posix()[2:],
            flag,
        ]
    return json.loads(subprocess.check_output(args, timeout=30))


def desktop(file, distro, windows, console=False):
    info = build_info(file, distro)
    expected = {
        "version": VERSION,
        "architecture": "x86_64",
        "platform": "windows" if windows else "linux",
        "production": True,
        "labApi": False,
        "localInstall": True,
        "product": GUID,
        "desktopCli": console,
        "conwutun": True,
    }
    require(
        all(info.get(k) == v for k, v in expected.items()),
        f"invalid release properties {info}",
    )
    exe = read(file)
    if windows:
        pe = struct.unpack_from("<I", exe, 0x3C)[0]
        require(
            exe[pe : pe + 6] == b"PE\0\0\x64\x86"
            and struct.unpack_from("<H", exe, pe + 24 + 68)[0] == (3 if console else 2),
            f"invalid x64 PE or subsystem {file}",
        )
    return exe, 0o755


def clients(args, linux, windows):
    target = args.artifacts / "win-target"
    release = target / "release"
    windows.update(windows_components(args.dependency_root))
    # Phantun imports WinDivert.dll at process startup, even for --conwu-info.
    # Validate it in the same adjacent layout shipped in app/components.
    require(release.resolve(strict=True) == release, "linked build directory")
    dll = release / "WinDivert.dll"
    expected = windows["app/components/WinDivert.dll"][0]
    if not dll.exists():
        put(dll, expected)
    require(read(dll) == expected, "unexpected helper import WinDivert.dll")
    windows["ConWU.exe"] = desktop(
        target / "console/conwu.exe", args.distro, True, True
    )
    windows["app/ConWU.exe"] = desktop(release / "conwu.exe", args.distro, True)
    windows["app/ConWU.Service.exe"] = windows["app/ConWU.exe"]
    linux_dir = args.artifacts / "linux-target" / TARGET / "release"
    linux["conwu"] = desktop(linux_dir / "conwu", args.distro, False)
    for bundle, folder, path, suffix in [
        (linux, linux_dir, "components/", ""),
        (windows, release, "app/components/", ".exe"),
    ]:
        for name in ("conwu-raw", "conwu-phantun"):
            helper = folder / (name + suffix)
            info = build_info(helper, args.distro, "--conwu-info")
            require(
                info.get("abi") == 1
                and info.get("platform") == ("windows" if suffix else "linux")
                and info.get("fixedSourcePort") is True
                and info.get("boundedConnections") is True
                and info.get("parentWatchdog") is True
                and info.get("inputStop") is True,
                f"invalid legacy helper ABI {helper}",
            )
            if name == "conwu-raw":
                require(
                    info.get("carriers") == ["mimic-v1-zero-padding"],
                    "invalid legacy raw carrier",
                )
            else:
                require(info.get("wire") == "phantun-0.8", "invalid Phantun wire")
            data = read(helper)
            if suffix:
                pe = struct.unpack_from("<I", data, 0x3C)[0]
                require(
                    data[pe : pe + 6] == b"PE\0\0\x64\x86", f"non-x64 helper {helper}"
                )
            bundle[path + name + suffix] = data, 0o755
        for name in ("client", "server", "direct-client", "direct-server"):
            filename = name + ".example.json"
            bundle["config/" + filename] = read(DEPLOY / filename), 0o644


def put(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as file:
        file.write(data)
    require(read(path) == data, f"write verification failed for {path}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifacts", type=Path, required=True)
    parser.add_argument("--dependency-root", type=Path, required=True)
    parser.add_argument("--distro", required=True)
    args = parser.parse_args()
    args.artifacts = args.artifacts.resolve(strict=True)
    out = args.artifacts / "release"
    require(
        not out.exists() and not out.is_symlink(), "release must be a fresh directory"
    )
    require(os.name == "nt", "package from Windows with a dedicated WSL builder")

    def git(*args):
        return subprocess.check_output(["git", *args], cwd=ROOT).decode().strip()

    require(not git("status", "--porcelain"), "commit release inputs first")
    source = git("rev-parse", "HEAD")
    source_files = sources()
    for name in (".gitattributes", ".gitignore"):
        source_files[name] = read(ROOT / name), 0o644
    for name in (
        "rust/Cargo.lock",
        "rust/crates/conwu/src/main.rs",
        "rust/crates/conwutun/src/bin/conwutun-coordinator.rs",
        "rust/crates/conwutun-platform/src/lib.rs",
        "rust/deploy/conwutun/install-coordinator.sh",
        "rust/package-conwutun.py",
    ):
        require(name in source_files, f"missing release source {name}")
    for name in source_files:
        check_name(name)
    archive = zipped(source_files)
    verify_archive(archive, source_files, True)
    shared = {
        "README.md": (read(ROOT / "docs/conwutun-m2-desktop.md"), 0o644),
        "source/" + PREFIX + "-source.zip": (archive, 0o644),
        "licenses/LICENSE": (read(ROOT / "LICENSE"), 0o644),
    }
    lin_deps = dependencies("linux", TARGET, False, None, None)
    linux = {**shared, **lin_deps, **licenses()}
    windows = {
        **shared,
        **dependencies("windows", TARGET, False, None, None),
        **licenses(),
    }
    coordinator = {**shared, **lin_deps}
    clients(args, linux, windows)
    linux_dir = args.artifacts / "linux-target" / TARGET / "release"
    service = linux_dir / "conwutun-coordinator"
    require(
        build_info(service, args.distro)
        == {
            "package": "conwutun-coordinator",
            "version": VERSION,
            "platform": "linux",
            "architecture": "x86_64",
        },
        "unexpected coordinator",
    )
    subprocess.run(
        [
            sys.executable,
            "-B",
            ROOT / "rust/verify-linux-static.py",
            *[
                linux_dir / name
                for name in (
                    "conwu",
                    "conwu-phantun",
                    "conwu-raw",
                    "conwutun-coordinator",
                )
            ],
        ],
        check=True,
    )
    coordinator["conwutun-coordinator"] = read(service), 0o755
    for name in (
        "provision.example.json",
        "install-coordinator.sh",
        "conwutun-coordinator.service",
    ):
        coordinator[name] = read(DEPLOY / name), (
            0o755 if name.endswith(".sh") else 0o644
        )
    index = {
        "source": source,
        "version": RELEASE,
        "applicationVersion": VERSION,
        "stage": "M2",
        "sourceSha256": digest(archive),
        "templates": {},
        "packages": {},
    }
    bundles = {
        "windows-x64": windows,
        "linux-x86_64": linux,
        "coordinator-linux-x86_64": coordinator,
    }
    outputs = {"README.md": shared["README.md"]}
    for tpl in sorted(DEPLOY.glob("*.example.json")):
        data = read(tpl)
        json.loads(data)
        key = "config/" + tpl.name
        check_name(key)
        outputs[key] = data, 0o644
        index["templates"][key] = {"sha256": digest(data), "bytes": len(data)}
    for name, bundle in bundles.items():
        win = name == "windows-x64"
        archive_name = PREFIX + "-" + name + (".zip" if win else ".tar.gz")
        bundle["M2.json"] = (
            encode(
                {
                    "commit": source,
                    "target": name,
                    "version": RELEASE,
                    "applicationVersion": VERSION,
                    "sourceSha256": digest(archive),
                }
            ),
            0o644,
        )
        bundle["SHA256SUMS"] = checksums(bundle), 0o644
        for item in bundle:
            check_name(item)
        payload = (zipped if win else tar_gz)(bundle)
        verify_archive(payload, bundle, win)
        outputs[archive_name] = payload, 0o644
        index["packages"][name] = {
            "file": archive_name,
            "bytes": len(payload),
            "sha256": digest(payload),
            "files": len(bundle),
            "binaries": {
                path: {"sha256": digest(data), "bytes": len(data)}
                for path, (data, _) in sorted(bundle.items())
                if path.endswith(".exe") or data.startswith(b"\x7fELF")
            },
        }
        print(archive_name, len(bundle), digest(payload), flush=True)
    outputs["manifest.json"] = encode(index), 0o644
    outputs["SHA256SUMS"] = checksums(outputs), 0o644
    out.mkdir()
    for name, bundle in bundles.items():
        for relative, (data, _) in bundle.items():
            put(out / name / relative, data)
    for name, (data, _) in outputs.items():
        put(out / name, data)


if __name__ == "__main__":
    main()
