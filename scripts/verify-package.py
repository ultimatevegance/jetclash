#!/usr/bin/env python3
"""Verify the native JetClash directory and matching ZIP offline (Python 3.11+)."""

import argparse
import hashlib
import mmap
from pathlib import Path
import plistlib
import runpy
import shutil
import stat
import subprocess
import sys
import tempfile
import tomllib
import zipfile


ROOT = Path(__file__).resolve().parents[1]
PKG = runpy.run_path(str(ROOT / "scripts/package-jetclash.py"))
ENGINE = runpy.run_path(str(ROOT / "scripts/prepare-engines.py"))
ARCHES = {"arm64": "aarch64", "x86_64": "x86_64"}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def options(description, mac_only=False):
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("--dist", type=Path, default=ROOT / "dist")
    parser.add_argument("--arch", choices=ARCHES, help="defaults to native Python CPU")
    args = parser.parse_args()
    cpu, _, suffix = ENGINE["native_target"]().partition("-")
    system = PKG["SYSTEMS"].get(suffix)
    arch = args.arch or ("arm64" if cpu == "aarch64" else cpu)
    if not system or arch not in ARCHES or (mac_only and system != "macos"):
        parser.error("unsupported host for this command")
    require(not args.dist.is_symlink(), "dist must not be a symlink")
    return args.dist.absolute(), system, arch, f"{ARCHES[arch]}-{suffix}"


def inventory(app):
    require(not app.is_symlink() and app.is_dir(), f"Missing or linked directory: {app}")
    files = {}
    for path in app.rglob("*"):
        require(not path.is_symlink(), f"Unexpected link: {path}")
        if not path.is_dir():
            require(path.is_file() and path.stat().st_size, f"Invalid file: {path}")
            files[path.relative_to(app.parent).as_posix()] = path
    return files


def check_zip(app, archive, *, extract_to=None):
    files = inventory(app)
    if extract_to is not None:
        require(not extract_to.is_symlink() and extract_to.is_dir() and not any(extract_to.iterdir()),
                "Extraction requires an empty private directory")
    require(not archive.is_symlink() and archive.is_file(), f"Invalid archive: {archive}")
    with zipfile.ZipFile(archive) as package:
        require(sorted(package.namelist()) == sorted(files), f"ZIP file list mismatch: {archive}")
        for entry in package.infolist():
            path = files[entry.filename]
            require(entry.orig_filename == entry.filename and not entry.flag_bits & 1,
                    f"Invalid ZIP entry: {path}")
            mode = 0o755 if path.stat().st_mode & 0o111 else 0o644
            require(entry.external_attr >> 16 == stat.S_IFREG | mode, f"ZIP mode mismatch: {path}")
            require(entry.file_size == path.stat().st_size, f"ZIP size mismatch: {path}")
            with package.open(entry) as src:
                if extract_to is None:
                    digest = hashlib.file_digest(src, "sha256").hexdigest()
                else:
                    # Derive destinations only from the verified staging tree.
                    relative = path.relative_to(app.parent)
                    require(not any("\\" in p or ":" in p or p in (".", "..")
                                    for p in relative.parts), f"Unsafe ZIP path: {path}")
                    dest = extract_to / relative
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    with dest.open("xb") as out:
                        shutil.copyfileobj(src, out)
                    dest.chmod(mode)
                    digest = PKG["digest"](dest)
            require(digest == PKG["digest"](path), f"ZIP content mismatch: {path}")
    return set(files.values())


def check_resources(resources):
    notices = PKG["NOTICES"]
    for name, source in notices.items():
        require(PKG["digest"](resources / name) == PKG["digest"](ROOT / source), f"Notice mismatch: {name}")

    engines = resources / "engines"
    for name, digest in ENGINE["LICENSES"].items():
        require(ENGINE["matches"](engines / name, digest), f"Invalid license: {name}")
    geo = {name: PKG["digest"](engines / name) for name in PKG["DATA"]}
    require(geo == ENGINE["GEO_SHA"], "Unexpected or mixed Geo snapshot")
    return ({resources / name for name in notices}
            | {engines / name for name in (*geo, *ENGINE["LICENSES"])})


def check_macos(app, arch, upstream):
    contents = app / "Contents"
    plist = contents / "Info.plist"
    version = tomllib.loads((ROOT / "Cargo.toml").read_text("utf-8"))["package"]["version"]
    require(plistlib.loads(plist.read_bytes()) == PKG["info_plist"](version),
            f"Unexpected bundle metadata (expected JetClash {version})")
    icon = contents / "Resources/JetClash.icns"
    require(icon.read_bytes() == PKG["mac_icon"]().read_bytes(), "JetClash.icns mismatch")
    with tempfile.TemporaryDirectory() as tmp:
        iconset = Path(tmp) / "JetClash.iconset"
        subprocess.run(["/usr/bin/iconutil", "-c", "iconset", icon, "-o", iconset], check=True)
        for size in PKG["ICON_SIZES"]:
            for suffix in (".png", "@2x.png"):
                name = f"icon_{size}x{size}{suffix}"
                require((iconset / name).is_file(), f"Missing {name}")
    executable = contents / "MacOS/jetclash"
    core = contents / "MacOS/mihomo"
    for path in (executable, core):
        actual = subprocess.check_output(["/usr/bin/lipo", "-archs", path], text=True).strip()
        require(actual == arch, f"{path}: expected {arch}, got {actual}")
    for path in (core, app):
        subprocess.run(["/usr/bin/codesign", "--verify", "--strict", "--all-architectures", path],
                       check=True)
    pin = f"jetclash-mihomo:{upstream}:{PKG['digest'](core)}".encode("ascii")
    with executable.open("rb") as src, mmap.mmap(src.fileno(), 0, access=mmap.ACCESS_READ) as image:
        require(image.find(pin) >= 0, "Mihomo service pin mismatch")
    return {plist, icon, executable, core, contents / "_CodeSignature/CodeResources"}


def check_machine(path, system, arch):
    with path.open("rb") as src:
        header = src.read(64)
        require(len(header) == 64, f"Truncated executable: {path}")
        if system == "windows":
            offset = int.from_bytes(header[60:64], "little")
            require(header[:2] == b"MZ" and 64 <= offset <= path.stat().st_size - 26,
                    f"Invalid DOS header: {path}")
            src.seek(offset)
            pe = src.read(26)
            require(pe[:4] == b"PE\0\0" and pe[24:26] == b"\x0b\x02",
                    f"Expected PE32+ executable: {path}")
            machine = int.from_bytes(pe[4:6], "little")
            expected = {"x86_64": 0x8664, "arm64": 0xAA64}
        else:
            require(header[:7] == b"\x7fELF\x02\x01\x01" and
                    int.from_bytes(header[16:18], "little") in (2, 3),
                    f"Expected little-endian ELF64 executable or PIE: {path}")
            machine = int.from_bytes(header[18:20], "little")
            expected = {"x86_64": 62, "arm64": 183}
        require(machine == expected[arch], f"{path}: expected {arch}, got machine {machine:#x}")


def verify(dist, system, arch, target, *, archive=None):
    stem = f"JetClash-{system}-{arch}"
    mac = system == "macos"
    app = dist / ("JetClash.app" if mac else stem)
    files = check_zip(app, archive if archive is not None else dist / (stem + ".zip"))
    resources = app / "Contents/Resources" if mac else app
    expected = check_resources(resources)
    upstream = ENGINE["MIHOMO_SHA"][target][1]
    if mac:
        expected |= check_macos(app, arch, upstream)
    else:
        suffix = ".exe" if system == "windows" else ""
        core = app / "engines" / ("mihomo" + suffix)
        require(PKG["digest"](core) == upstream, "Mihomo digest mismatch")
        executable = app / ("jetclash" + suffix)
        for path in (executable, core):
            check_machine(path, system, arch)
        icon = app / "JetClash.svg"
        require(icon.read_bytes() == (ROOT / "assets/mark.svg").read_bytes(), "SVG mismatch")
        expected |= {core, icon, executable}
    require(files == expected, f"Unexpected or missing files: {files ^ expected}")
    if system != "windows":
        for path in files:
            mode = 0o755 if path.name in ("jetclash", "mihomo") else 0o644
            require(stat.S_IMODE(path.stat().st_mode) == mode, f"Wrong permissions: {path}")
    print(f"Verified {app} and {stem}.zip ({target})")
    return app


if __name__ == "__main__":
    try:
        verify(*options(__doc__))
    except (OSError, ValueError, subprocess.CalledProcessError, zipfile.BadZipFile,
            plistlib.InvalidFileException) as error:
        sys.exit(f"verify-package: {error}")
