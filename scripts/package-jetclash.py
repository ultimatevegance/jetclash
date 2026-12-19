#!/usr/bin/env python3
"""Build a native JetClash portable distribution (Python 3.11+)."""

import argparse
import hashlib
import json
import mmap
import os
from pathlib import Path
import plistlib
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
import zipfile


ROOT = Path(__file__).resolve().parents[1]
APP_ID = "app.justus.JetClash"
DATA = ("Country.mmdb", "geoip.dat", "geosite.dat")
ENGINE_LICENSES = ("MIHOMO-LICENSE", "META-RULES-DAT-LICENSE")
NOTICES = {
    "LICENSE": "LICENSE",
    "JetClash-NOTICES.md": "packaging/NOTICES.md",
    "assets/phosphor/LICENSE": "assets/phosphor/LICENSE",
}
SYSTEMS = {"apple-darwin": "macos", "unknown-linux-gnu": "linux", "pc-windows-msvc": "windows"}
SERVICE_PIN = "JETCLASH_PACKAGED_MIHOMO"
ICON_SIZES = (16, 32, 128, 256, 512)
ICON_SHA256 = "b780ce40101089644cb12cf5141a515041c89af94af93033aebf7052fb69be70"


def host():
    details = subprocess.check_output(["rustc", "-vV"], cwd=ROOT, text=True)
    target = next(line[6:] for line in details.splitlines() if line.startswith("host: "))
    cpu, _, suffix = target.partition("-")
    if cpu not in ("x86_64", "aarch64") or suffix not in SYSTEMS:
        raise ValueError(f"Unsupported Rust host: {target}")
    return target, SYSTEMS[suffix], "arm64" if cpu == "aarch64" else cpu


def build(debug, system, pin=None):
    cmd = ["cargo", "build", "--locked"]
    if not debug:
        cmd.append("--release")
    cmd += ["--bin", "jetclash", "--message-format=json-render-diagnostics"]
    binary = ROOT / "target" / ("debug" if debug else "release") / (
        "jetclash.exe" if system == "windows" else "jetclash")
    # Only accept an artifact from this invocation, including Cargo cache hits.
    env = os.environ.copy()
    env.pop(SERVICE_PIN, None)
    if pin is not None:
        env[SERVICE_PIN] = pin
    result = subprocess.run(cmd, cwd=ROOT, stdout=subprocess.PIPE, check=True, env=env)
    for line in result.stdout.splitlines():
        event = json.loads(line)
        if (event.get("reason") == "compiler-artifact"
                and event.get("executable") and Path(event["executable"]) == binary):
            if "ui-driver" in event["features"]:
                raise ValueError("Refusing to package a ui-driver build")
            return binary
    raise ValueError(f"Cargo did not report {binary}; use the default native Cargo output path")


def copy(src, dest, executable=False):
    if src.is_symlink() or not src.is_file() or not src.stat().st_size:
        raise ValueError(f"Expected a nonempty regular file: {src}")
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(src, dest)
    dest.chmod(0o755 if executable else 0o644)


def info_plist(version):
    if not re.fullmatch(r"\d+\.\d+\.\d+", version):
        raise ValueError(f"Expected a numeric three-part Cargo version, got {version!r}")
    return {
        "CFBundleIdentifier": APP_ID,
        "CFBundleName": "JetClash",
        "CFBundleDisplayName": "JetClash",
        "CFBundleExecutable": "jetclash",
        "CFBundlePackageType": "APPL",
        "CFBundleInfoDictionaryVersion": "6.0",
        "CFBundleVersion": version,
        "CFBundleShortVersionString": version,
        "CFBundleIconFile": "JetClash.icns",
        "LSApplicationCategoryType": "public.app-category.utilities",
        "NSHighResolutionCapable": True,
        "CFBundleURLTypes": [
            {"CFBundleURLName": f"{APP_ID}.{scheme}", "CFBundleTypeRole": "Viewer",
             "CFBundleURLSchemes": [scheme], "LSHandlerRank": "Alternate"}
            for scheme in ("jetclash", "clash-verge", "clash")
        ],
        "CFBundleDocumentTypes": [{
            "CFBundleTypeName": "YAML configuration",
            "CFBundleTypeRole": "Viewer",
            "LSHandlerRank": "Alternate",
            "CFBundleTypeExtensions": ["yml", "yaml"],
            "LSItemContentTypes": ["public.yaml"],
        }],
        "UTImportedTypeDeclarations": [{
            "UTTypeIdentifier": "public.yaml",
            "UTTypeDescription": "YAML",
            "UTTypeConformsTo": ["public.text"],
            "UTTypeTagSpecification": {
                "public.filename-extension": ["yml", "yaml"],
                "public.mime-type": ["application/yaml", "text/yaml"],
            },
        }],
    }


def make_icon(work, output):
    iconset = work / "JetClash.iconset"
    iconset.mkdir()
    for size in ICON_SIZES:
        for scale in (1, 2):
            pixels = str(size * scale)
            name = f"icon_{size}x{size}" + ("@2x.png" if scale == 2 else ".png")
            # Leave the standard macOS optical margin in the Dock. The same
            # master can fill its entire frame in the smaller sidebar.
            edge = round(size * 0.84) * scale
            offset = (size * scale - edge) / 2
            subprocess.run(["rsvg-convert", "-w", str(edge), "-h", str(edge),
                            "--page-width", pixels, "--page-height", pixels,
                            "--left", str(offset), "--top", str(offset), "-o",
                            iconset / name, ROOT / "assets/mark.svg"], check=True)
    subprocess.run(["/usr/bin/iconutil", "-c", "icns", iconset, "-o", output], check=True)


def icon_digest(icon):
    # Bind the rendered bytes to the master across LF and CRLF checkouts.
    svg = (ROOT / "assets/mark.svg").read_bytes().replace(b"\r\n", b"\n")
    return hashlib.sha256(svg + b"\0" + icon.read_bytes()).hexdigest()


def mac_icon():
    icon = ROOT / "packaging/JetClash.icns"
    if icon.is_symlink() or not icon.is_file() or icon_digest(icon) != ICON_SHA256:
        raise ValueError("Missing or stale JetClash.icns; run package-jetclash.py --regenerate-icon")
    return icon


def digest(path):
    with path.open("rb") as src:
        return hashlib.file_digest(src, "sha256").hexdigest()


def sign(app, core, identity, debug, upstream):
    signer = ["/usr/bin/codesign", "--force", "--sign", identity or "-"]
    signer += ["--options", "runtime", "--timestamp"] if identity else ["--timestamp=none"]
    verify = ["/usr/bin/codesign", "--verify", "--strict"]
    if digest(core) != upstream:
        raise ValueError("Mihomo changed after upstream verification")
    preserve = not identity and subprocess.run([*verify, core], check=False).returncode == 0
    if not preserve:
        subprocess.run([*signer, core], check=True)
    subprocess.run([*verify, core], check=True)
    signed = digest(core)
    if preserve and signed != upstream:
        raise ValueError("Signature verification unexpectedly changed Mihomo")
    pin = f"jetclash-mihomo:{upstream}:{signed}"
    executable = core.with_name("jetclash")
    copy(build(debug, "macos", pin), executable, True)
    # Do not use --deep when signing: the service checks the exact core bytes.
    subprocess.run([*signer, app], check=True)
    subprocess.run([*verify, core], check=True)
    subprocess.run([*verify, app], check=True)
    if digest(core) != signed:
        raise ValueError("App signing unexpectedly changed the pinned Mihomo payload")
    # Check the sealed copy, including when Cargo reported a cached artifact.
    with executable.open("rb") as src, mmap.mmap(src.fileno(), 0, access=mmap.ACCESS_READ) as image:
        if image.find(pin.encode("ascii")) < 0:
            raise ValueError("JetClash lacks the matching exclusive service pin for Mihomo")


def notices(resources):
    # Require every attribution even in a partial checkout. Never discover
    # extra release inputs by scanning the maintainer's working directory.
    for destination, source in NOTICES.items():
        copy(ROOT / source, resources / destination)


def stage(work, debug, target, system, arch, identity):
    mac = system == "macos"
    app = work / ("JetClash.app" if mac else f"JetClash-{system}-{arch}")
    resources = app / "Contents/Resources" if mac else app
    executable_dir = app / "Contents/MacOS" if mac else app
    engines = resources / "engines"
    suffix = ".exe" if system == "windows" else ""
    core = engines / ("mihomo" + suffix)
    copy(ROOT / "engines" / core.name, core, True)
    for name in DATA + ENGINE_LICENSES:
        copy(ROOT / "engines" / name, engines / name)
    notices(resources)
    if mac:
        copy(mac_icon(), resources / "JetClash.icns")
        upstream = digest(core)
    subprocess.run([sys.executable, ROOT / "scripts/prepare-engines.py", "--verify",
                    "--target", target, "--output", engines], check=True)
    if mac:
        executable_dir.mkdir()
        core = core.rename(executable_dir / "mihomo")
        version = tomllib.loads((ROOT / "Cargo.toml").read_text("utf-8"))["package"]["version"]
        plist = app / "Contents/Info.plist"
        plist.write_bytes(plistlib.dumps(info_plist(version)))
        subprocess.run(["/usr/bin/plutil", "-lint", plist], check=True)
        sign(app, core, identity, debug, upstream)
    else:
        copy(build(debug, system), executable_dir / ("jetclash" + suffix), True)
        copy(ROOT / "assets/mark.svg", resources / "JetClash.svg")
    return app


def archive(app, output):
    # Stable entry order, timestamp and Unix file modes; no host xattrs.
    with zipfile.ZipFile(output, "w") as dest:
        for path in sorted(app.rglob("*")):
            if path.is_symlink():
                raise ValueError(f"Unexpected symlink in package: {path}")
            if not path.is_file():
                continue
            entry = zipfile.ZipInfo(path.relative_to(app.parent).as_posix())
            entry.create_system = 3
            entry.external_attr = (0o100755 if path.stat().st_mode & 0o111 else 0o100644) << 16
            entry.compress_type = zipfile.ZIP_DEFLATED
            with path.open("rb") as src, dest.open(entry, "w") as dst:
                shutil.copyfileobj(src, dst)
    with zipfile.ZipFile(output) as packaged:
        bad = packaged.testzip()
        if bad:
            raise ValueError(f"ZIP validation failed: {bad}")


def publish(dist, app, zipped):
    # The staging tree is on the destination filesystem. Restore earlier
    # outputs if either rename fails, e.g. an open Windows executable.
    backups = []
    installed = []
    try:
        for item in (app, zipped):
            dest = dist / item.name
            if dest.is_symlink():
                raise ValueError(f"Refusing to replace symlink: {dest}")
            if dest.exists():
                backups.append((dest.rename(item.with_name("old-" + item.name)), dest))
            installed.append((item.rename(dest), item))
    except BaseException:
        for dest, item in reversed(installed):
            dest.rename(item)
        for old, dest in reversed(backups):
            old.rename(dest)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--debug", action="store_true", help="build a local debug package")
    parser.add_argument("--developer-id", metavar="IDENTITY",
                        help="explicit Developer ID Application identity (macOS only)")
    parser.add_argument("--regenerate-icon", action="store_true",
                        help="only regenerate packaging/JetClash.icns and print its source binding")
    args = parser.parse_args()
    if args.regenerate_icon:
        if args.debug or args.developer_id is not None:
            parser.error("--regenerate-icon cannot be combined with packaging options")
        if sys.platform != "darwin" or not shutil.which("rsvg-convert"):
            parser.error("--regenerate-icon requires macOS and rsvg-convert (librsvg)")
        output = ROOT / "packaging/JetClash.icns"
        with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
            icon = Path(tmp) / "JetClash.icns"
            make_icon(Path(tmp), icon)
            icon.replace(output)
        print(f'ICON_SHA256 = "{icon_digest(output)}"')
        return
    target, system, arch = host()
    if args.developer_id is not None and (
            system != "macos" or not args.developer_id.startswith("Developer ID Application: ")):
        parser.error("--developer-id requires macOS and a full Developer ID Application: … name")
    if not (ROOT / "assets/mark.svg").is_file():
        parser.error("missing assets/mark.svg")
    dist = ROOT / "dist"
    if dist.is_symlink():
        parser.error("dist must not be a symlink")
    dist.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".jetclash-", dir=dist) as tmp:
        work = Path(tmp)
        app = stage(work, args.debug, target, system, arch, args.developer_id)
        zipped = work / f"JetClash-{system}-{arch}.zip"
        archive(app, zipped)
        publish(dist, app, zipped)
        print(dist / app.name, dist / zipped.name, sep="\n")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.CalledProcessError, zipfile.BadZipFile) as error:
        sys.exit(f"package-jetclash: {error}")
