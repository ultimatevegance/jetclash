#!/usr/bin/env python3
"""Build or statically verify the JetClash Debian package against trusted local release artifacts."""

import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import sys
import tarfile
import tempfile


ROOT = Path(__file__).resolve().parents[1]
V = runpy.run_path(str(ROOT / "scripts/verify-package.py"))
PKG, ENGINE, require = V["PKG"], V["ENGINE"], V["require"]
TARGET = "x86_64-unknown-linux-gnu"
NAME = PKG["package_name"]("linux", "amd64", "deb")
LIB = "usr/lib/jetclash"
UNITS = "usr/lib/systemd/system"
NATIVE = "crates/tun/native/linux"
ADMIN = "jetclash-tun-authorize"
DAEMON = "jetclash-tund"
DESKTOP = b"""[Desktop Entry]
Type=Application
Name=JetClash
Exec=/usr/lib/jetclash/jetclash
Icon=app.justus.JetClash
Terminal=false
Categories=Network;
"""


def binaries():
    return {"jetclash": ROOT / "target/release/jetclash",
            DAEMON: ROOT / "crates/tun/target/release" / DAEMON,
            ADMIN: ROOT / "target/release" / ADMIN,
            "mihomo": ROOT / "engines/mihomo"}


def build(work):
    require(PKG["host"]()[0] == ENGINE["native_target"]() == TARGET, "Requires native Linux amd64")
    PKG["build"](False, "linux")
    env = os.environ.copy()
    env.pop(PKG["CORE_PIN"], None)
    result = subprocess.run(["cargo", "build", "--locked", "--release", "--manifest-path",
                             "crates/tun/Cargo.toml", "--bin", DAEMON, "--message-format=json-render-diagnostics"],
                            env=env, cwd=ROOT, check=True, stdout=subprocess.PIPE)
    require(any(event.get("reason") == "compiler-artifact" and event.get("target", {}).get("name") == DAEMON
                and event.get("executable") == str(binaries()[DAEMON])
                for event in map(json.loads, result.stdout.splitlines())), "Missing Cargo daemon artifact")
    subprocess.run(["rustc", "--edition=2024", "-O", ROOT / NATIVE / "authorize.rs",
                    "-o", work / ADMIN], cwd=ROOT, check=True)
    for name, path in binaries().items():
        check_loader(work / ADMIN if name == ADMIN else path)
    (work / ADMIN).replace(binaries()[ADMIN])


def check_loader(path):
    headers = subprocess.check_output(["/usr/bin/readelf", "-W", "-l", "-d", path],
                                      env={"LC_ALL": "C"}, text=True)
    require(" INTERP " not in headers or
            "[Requesting program interpreter: /lib64/ld-linux-x86-64.so.2]" in headers,
            f"Unexpected ELF interpreter: {path}")
    require(not re.search(r"\((?:RPATH|RUNPATH|AUDIT|DEPAUDIT|FILTER|AUXILIARY)\)", headers)
            and not re.search(r"\(NEEDED\).*/", headers), f"Unexpected ELF search path: {path}")


def payload():
    files = {f"{LIB}/{name}": (0o755, path) for name, path in binaries().items()}
    files["usr/share/icons/hicolor/scalable/apps/app.justus.JetClash.svg"] = (0o644, ROOT / "assets/mark.svg")
    for name in ("jetclash-tund.path", "jetclash-tund.service"):
        files[f"{UNITS}/{name}"] = (0o644, ROOT / NATIVE / name)
    for dest, src in {**PKG["NOTICES"], "JetClash.svg": "assets/mark.svg"}.items():
        files[f"{LIB}/{dest}"] = (0o644, ROOT / src)
    for name in PKG["DATA"] + PKG["ENGINE_LICENSES"]:
        files[f"{LIB}/engines/{name}"] = (0o644, ROOT / "engines" / name)
    for _, path in files.values():
        require(path.is_file() and not path.is_symlink() and path.stat().st_size
                and not any((ROOT / p).is_symlink() for p in path.relative_to(ROOT).parents),
                f"Invalid package input: {path}")
    for path in binaries().values():
        V["check_machine"](path, "linux", "x86_64")
    require(PKG["digest"](binaries()["mihomo"]) == ENGINE["MIHOMO_SHA"][TARGET][1], "Mihomo mismatch")
    for name, digest in {**ENGINE["GEO_SHA"], **ENGINE["LICENSES"]}.items():
        require(ENGINE["matches"](ROOT / "engines" / name, digest), f"Invalid resource: {name}")
    files["usr/share/applications/app.justus.JetClash.desktop"] = (0o644, DESKTOP)
    return files


def controls(files):
    version = PKG["project_version"]()
    control = f"""Package: jetclash
Version: {version}
Architecture: amd64
Maintainer: JetClash <ultimatevegance@users.noreply.github.com>
Section: net
Priority: optional
Pre-Depends: python3 (>= 3.11), systemd-sysv
Depends: libc6, libgcc-s1, libx11-6, libx11-xcb1, libxkbcommon0, libxkbcommon-x11-0, libvulkan1,
 libfontconfig1, libfreetype6, libdbus-1-3, libxcb1, libxcb-composite0, libxcb-shm0,
 libxcb-xinput0, libxcb-xinerama0, libxcb-util1, libxcb-randr0, libxcb-render0,
 libxcb-shape0, libxcb-xfixes0, libxcb-xkb1, libxcursor1, libxi6, libxrandr2,
 iproute2, pkexec, polkitd, polkit-1-auth-agent
Suggests: systemd-resolved
Description: JetClash desktop client with optional user-authorized TUN
 TUN requires an already enabled and active systemd-resolved handling system DNS.
"""
    result = {"control": (0o644, control.encode())}
    source = ROOT / "packaging/deb-guard.py"
    require(not source.is_symlink() and source.is_file(), "Invalid package guard")
    guard = source.read_bytes()
    modes = {"/" + name: mode for name, (mode, _) in files.items()}
    hashes = {"/" + name: hashlib.sha256(src).hexdigest() if isinstance(src, bytes) else PKG["digest"](src)
              for name, (_, src) in files.items()}
    for name in ("preinst", "postinst", "prerm"):
        script = guard + f"\nmain({name!r}, {hashes!r}, {modes!r})\n".encode()
        result[name] = (0o755, script)
    return result


def entries(files, extra=()):
    folders = set(extra)
    for name in (*files, *extra):
        folders.update(parent.as_posix() for parent in Path(name).parents)
    return {**dict.fromkeys(sorted(folders), (0o755, None)), **files}


def write_tar(stream, items):
    with gzip.GzipFile(filename="", mode="wb", fileobj=stream, mtime=0, compresslevel=6) as compressed, \
            tarfile.open(fileobj=compressed, mode="w|", format=tarfile.USTAR_FORMAT) as archive:
        for name, (mode, source) in items.items():
            member = tarfile.TarInfo("." if name == "." else "./" + name)
            member.mode = mode
            member.uname = member.gname = "root"
            if source is None:
                member.type = tarfile.DIRTYPE
                archive.addfile(member)
            else:
                member.size = len(source) if isinstance(source, bytes) else source.stat().st_size
                with (io.BytesIO(source) if isinstance(source, bytes) else source.open("rb")) as src:
                    archive.addfile(member, src)


def write_deb(dest, files):
    # deb(5): three short ar members, even-byte alignment, no extended names.
    dest.write(b"!<arch>\n")
    for name, items in (("debian-binary", None), ("control.tar.gz", entries(controls(files))),
                        ("data.tar.gz", entries(files, ["etc/jetclash-tund"]))):
        with tempfile.TemporaryFile() as member:
            if items is None:
                member.write(b"2.0\n")
            else:
                write_tar(member, items)
            size = member.tell()
            dest.write(f"{name:<16}{0:<12}{0:<6}{0:<6}{'100644':<8}{size:<10}`\n".encode())
            member.seek(0)
            shutil.copyfileobj(member, dest)
            if size % 2:
                dest.write(b"\n")


def verify(path):
    # Compare the complete canonical encoding, including all headers, padding
    # and maintainer scripts. Never extract or execute a candidate package.
    require(not path.is_symlink() and path.is_file(), "Expected a regular Debian package")
    with tempfile.TemporaryFile() as expected, path.open("rb") as actual:
        write_deb(expected, payload())
        expected.seek(0)
        while chunk := expected.read(1024 * 1024):
            require(actual.read(len(chunk)) == chunk, "Debian package mismatch")
        require(not actual.read(1), "Trailing Debian package data")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--verify", action="store_true", help="compare with local build; do not run Cargo")
    action.add_argument("--print-name", action="store_true", help="print the versioned package filename")
    parser.add_argument("--dist", type=Path, default=ROOT / "dist")
    args = parser.parse_args()
    if args.print_name:
        print(NAME)
        return
    output = args.dist.absolute() / NAME
    require(not args.dist.is_symlink() and not output.is_symlink(), "Linked package destination")
    if args.verify:
        verify(output)
    else:
        args.dist.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=args.dist.absolute()) as tmp:
            work = Path(tmp)
            build(work)
            with (work / NAME).open("xb") as out:
                write_deb(out, payload())
            verify(work / NAME)
            (work / NAME).replace(output)
    print(f"Verified {output}")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(f"package-deb: {error}")
