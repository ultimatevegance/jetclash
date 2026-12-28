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
import struct
import subprocess
import sys
import tempfile
import tomllib
import zipfile


ROOT = Path(__file__).resolve().parents[1]
APP_ID = "app.justus.JetClash"
TUN_ID = APP_ID + ".tun"
TUN_PLIST = TUN_ID + ".plist"
LOCAL_ID = TUN_ID + ".local"
LOCAL_PLIST = LOCAL_ID + ".plist"
LOCAL_MODE = "JETCLASH_MACOS_TUN"
DEVELOPER = re.compile(r"Developer ID Application: [^\r\n]+ \(([A-Z0-9]{10})\)")
DATA = ("Country.mmdb", "geoip.dat", "geosite.dat")
ENGINE_LICENSES = ("MIHOMO-LICENSE", "META-RULES-DAT-LICENSE")
NOTICES = {
    "LICENSE": "LICENSE",
    "JetClash-NOTICES.md": "packaging/NOTICES.md",
    "assets/phosphor/LICENSE": "assets/phosphor/LICENSE",
}
SYSTEMS = {"apple-darwin": "macos", "unknown-linux-gnu": "linux", "pc-windows-msvc": "windows"}
CORE_PIN = "JETCLASH_PACKAGED_MIHOMO"
SERVICE_PIN = "JETCLASH_PACKAGED_SERVICE"
SERVICE = "jetclash-service"
SHADERS = ("quad", "opaque_quad", "shadow", "path_tile", "underline", "monochrome_sprite",
           "subpixel_sprite", "polychrome_sprite")
ICON_SIZES = (16, 32, 128, 256, 512)
ICON_SHA256 = "5624f9bc0365c7c7c819a47b0413f6a714fa82fd73d79cd59e9915844199a535"


def project_version():
    version = tomllib.loads((ROOT / "Cargo.toml").read_text("utf-8"))["package"]["version"]
    if not re.fullmatch(r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}", version):
        raise ValueError("Invalid package version")
    return version


def package_name(system, arch, extension="zip"):
    # Only the download is versioned. Installed and archived paths stay stable.
    return f"JetClash-v{project_version()}-{system}-{arch}.{extension}"


def host():
    details = subprocess.check_output(["rustc", "-vV"], cwd=ROOT, text=True)
    target = next(line[6:] for line in details.splitlines() if line.startswith("host: "))
    cpu, _, suffix = target.partition("-")
    if (cpu not in ("x86_64", "aarch64") or suffix not in SYSTEMS
            or (suffix == "apple-darwin" and cpu != "aarch64")):
        raise ValueError(f"Unsupported Rust host: {target}")
    return target, SYSTEMS[suffix], "arm64" if cpu == "aarch64" else cpu


def shader_profile(data):
    """Read the shader model from a DXBC program chunk produced by the Windows SDK."""
    if len(data) < 36 or data[:4] != b"DXBC":
        return None
    size, count = struct.unpack_from("<II", data, 24)
    if size != len(data) or not 1 <= count <= (size - 32) // 4:
        return None
    profile = None
    for i in range(count):
        offset, = struct.unpack_from("<I", data, 32 + i * 4)
        if offset < 32 + count * 4 or offset + 8 > size:
            return None
        kind, length = struct.unpack_from("<4sI", data, offset)
        if length > size - offset - 8:
            return None
        if kind in (b"SHDR", b"SHEX"):
            if profile is not None or length < 8:
                return None
            profile, words = struct.unpack_from("<II", data, offset + 8)
            if words * 4 != length:
                return None
    return profile


def check_shaders(binary, outputs):
    # GPUI's cross-host debug build emits empty .cso placeholders. A successful
    # PE link or a headless --verify-install doesn't exercise Direct3D at all.
    if len(outputs) != 1:
        raise ValueError("Expected one GPUI Direct3D shader build from this Cargo invocation")
    folder = outputs[0]
    with binary.open("rb") as src, mmap.mmap(src.fileno(), 0, access=mmap.ACCESS_READ) as image:
        for module in SHADERS:
            for stage, profile in (("vs", 0x10041), ("ps", 0x41)):
                path = folder / f"{module}_{stage}.cso"
                if path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size <= 16 << 20:
                    raise ValueError(f"Missing or invalid GPUI shader: {path.name}")
                code = path.read_bytes()
                if shader_profile(code) != profile or image.find(code) < 0:
                    raise ValueError(f"Invalid or missing embedded GPUI shader: {path.name}")
    print(f"Verified {2 * len(SHADERS)} embedded GPUI shaders (vs_4_1, ps_4_1)")


def build(debug, system, pin=None, *, service=False, service_pin=None, local=False):
    cmd = ["cargo", "build", "--locked"]
    if not debug:
        cmd.append("--release")
    name = SERVICE if service else "jetclash"
    if service:
        cmd += ["--manifest-path", "crates/tun/Cargo.toml", "--target-dir", "target"]
    cmd += ["--bin", name, "--message-format=json-render-diagnostics"]
    binary = ROOT / "target" / ("debug" if debug else "release") / (
        name + (".exe" if system == "windows" else ""))
    # Only accept an artifact from this invocation, including Cargo cache hits.
    env = os.environ.copy()
    env.pop(CORE_PIN, None)
    env.pop(SERVICE_PIN, None)
    env.pop(LOCAL_MODE, None)
    if local:
        if system != "macos" or not pin or (not service and not service_pin):
            raise ValueError("Missing local macOS package pins")
        env[LOCAL_MODE] = "local"
    if system == "windows":
        # Packaging is native: only use the local Windows SDK compiler.
        env.pop("GPUI_SHADERS_DIR", None)
    if service and system == "macos":
        env["MACOSX_DEPLOYMENT_TARGET"] = "13.0"
    if pin is not None:
        env[CORE_PIN] = pin
    if service_pin is not None:
        env[SERVICE_PIN] = service_pin
    result = subprocess.run(cmd, cwd=ROOT, stdout=subprocess.PIPE, check=True, env=env)
    shaders = []
    for line in result.stdout.splitlines():
        event = json.loads(line)
        if (event.get("reason") == "build-script-executed"
                and event["package_id"].endswith("#gpui_renderer_d3d11@0.3.0")):
            shaders.append(Path(event["out_dir"]))
        if (event.get("reason") == "compiler-artifact"
                and event.get("executable") and Path(event["executable"]) == binary):
            if "ui-driver" in event["features"]:
                raise ValueError("Refusing to package a ui-driver build")
            if system == "windows" and not service:
                check_shaders(binary, shaders)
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


def contains_pin(path, pin):
    with path.open("rb") as src, mmap.mmap(src.fileno(), 0, access=mmap.ACCESS_READ) as image:
        return image.find(pin.encode("ascii")) >= 0


def launch_plist(identity=None):
    source = ROOT / "crates/tun/native/macos" / (TUN_PLIST if identity else LOCAL_PLIST)
    if source.is_symlink() or not source.is_file():
        raise ValueError("Invalid TUN launch plist source")
    expected = {
        "Label": TUN_ID,
        "BundleProgram": f"Contents/MacOS/{SERVICE}",
        "MachServices": {TUN_ID: True, TUN_ID + ".maintenance": True},
        "SpawnConstraint": {"signing-identifier": TUN_ID, "team-identifier": "$(DEVELOPMENT_TEAM)"},
    } if identity else {
        "Label": LOCAL_ID,
        "ProgramArguments": [f"/Library/PrivilegedHelperTools/{LOCAL_ID}/{SERVICE}"],
        "MachServices": {LOCAL_ID: True},
    }
    class UniqueKeys(dict):
        def __setitem__(self, key, value):
            if key in self:
                raise ValueError("Duplicate TUN launch plist key")
            super().__setitem__(key, value)

    data = source.read_bytes()
    if (plistlib.dumps(plistlib.loads(data, dict_type=UniqueKeys)) != plistlib.dumps(expected)
            or data.count(b"$(DEVELOPMENT_TEAM)") != int(bool(identity))):
        raise ValueError("Unexpected TUN launch plist")
    if not identity:
        return data
    match = DEVELOPER.fullmatch(identity)
    if not match:
        raise ValueError("Expected a full Developer ID Application identity")
    return data.replace(b"$(DEVELOPMENT_TEAM)", match[1].encode())


def embed_launch_plist(contents, identity):
    if not identity:
        # The local job is compiled into the two binaries, never registered
        # from an app-writable BundleProgram or a placeholder Team ID.
        launch_plist()
        return
    plist = contents / "Library/LaunchDaemons" / TUN_PLIST
    plist.parent.mkdir(parents=True)
    plist.write_bytes(launch_plist(identity))
    plist.chmod(0o644)
    subprocess.run(["/usr/bin/plutil", "-lint", plist], check=True)


def check_entitlements(path):
    entitlements = subprocess.run(["/usr/bin/codesign", "--display", "--entitlements", "-", path],
                                  check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout
    if entitlements and plistlib.loads(entitlements):
        raise ValueError(f"Unexpected signing entitlements: {path}")


def signature(path, identifier, identity=None, *, allow_adhoc=False, disk_image=False):
    result = subprocess.run(["/usr/bin/codesign", "--display", "--verbose=4", path],
                            check=True, stderr=subprocess.PIPE, text=True)
    lines = result.stderr.splitlines()
    if identifier and f"Identifier={identifier}" not in lines:
        raise ValueError(f"Wrong signing identifier: {path}")
    runtime = any(re.search(r"\bflags=0x[0-9a-f]+\([^)]*\bruntime\b", s)
                  for s in lines if s.startswith("CodeDirectory "))
    if allow_adhoc and not identity and "Signature=adhoc" in lines:
        if not runtime or "TeamIdentifier=not set" not in lines or disk_image:
            raise ValueError(f"Expected hardened local signature: {path}")
        check_entitlements(path)
        return None
    authority = next((s[10:] for s in lines if s.startswith("Authority=")), "")
    match = DEVELOPER.fullmatch(authority)
    if (not match or (identity and authority != identity)
            or f"TeamIdentifier={match[1]}" not in lines
            or (not disk_image and not runtime)
            or not any(s.startswith("Timestamp=") and re.search(r"[0-9]", s[10:])
                       for s in lines)):
        kind = "timestamped" if disk_image else "timestamped, hardened"
        raise ValueError(f"Expected {kind} Developer ID signature: {path}")
    # Display strings alone cannot establish Apple trust or certificate type.
    requirement = ('anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists '
                   'and certificate leaf[field.1.2.840.113635.100.6.1.13] exists '
                   f'and certificate leaf[subject.OU] = "{match[1]}"')
    if identifier:
        requirement += f' and identifier "{identifier}"'
    subprocess.run(["/usr/bin/codesign", "--verify", "--strict", "-R=" + requirement, path],
                   check=True)
    if disk_image:
        # A UDIF image has a signature but no executable runtime or entitlements.
        return authority
    check_entitlements(path)
    return authority


def check_signatures(app, identity=None):
    macos = app / "Contents/MacOS"
    core, daemon = macos / "mihomo", macos / SERVICE
    for path in (core, daemon, app):
        subprocess.run(["/usr/bin/codesign", "--verify", "--strict", "--all-architectures", path],
                       check=True)
    signer = signature(app, APP_ID, identity, allow_adhoc=True)
    nested = signature(daemon, TUN_ID, signer, allow_adhoc=True)
    if nested != signer:
        raise ValueError("Mismatched TUN signature")
    if signer:
        signature(core, None, signer)
        launch = app / "Contents/Library/LaunchDaemons" / TUN_PLIST
        if launch.read_bytes() != launch_plist(signer):
            raise ValueError("TUN launch plist mismatch")
    else:
        if signature(core, APP_ID + ".mihomo", allow_adhoc=True) is not None:
            raise ValueError("Mismatched local core signature")
        if (app / "Contents/Library/LaunchDaemons").exists():
            raise ValueError("Unexpected embedded TUN launch plist")
        if not contains_pin(daemon, launch_plist().decode("ascii")):
            raise ValueError("Missing local TUN launch plist")
        if not contains_pin(macos / "jetclash", f"jetclash-service:{digest(daemon)}"):
            raise ValueError("Local macOS service pin mismatch")
    return signer


def sign(app, core, identity, debug, upstream, *, keychain=None):
    signer = ["/usr/bin/codesign", "--force", "--sign", identity or "-"]
    if keychain is not None:
        signer += ["--keychain", keychain]
    signer += ["--options", "runtime", "--timestamp" if identity else "--timestamp=none"]
    verify = ["/usr/bin/codesign", "--verify", "--strict"]
    if digest(core) != upstream:
        raise ValueError("Mihomo changed after upstream verification")
    subprocess.run([*signer, "--identifier", APP_ID + ".mihomo", core], check=True)
    subprocess.run([*verify, core], check=True)
    signed = digest(core)
    # Re-signing changes the executable bytes. Build *both* consumers only
    # after that operation, with the same upstream-to-packaged binding.
    pin = f"jetclash-mihomo:{upstream}:{signed}"
    daemon = core.with_name(SERVICE)
    copy(build(debug, "macos", pin, service=True, local=not identity), daemon, True)
    subprocess.run([*signer, "--identifier", TUN_ID, daemon], check=True)
    subprocess.run([*verify, daemon], check=True)
    sealed_daemon = digest(daemon)
    executable = core.with_name("jetclash")
    service_pin = f"jetclash-service:{sealed_daemon}" if not identity else None
    copy(build(debug, "macos", pin, service_pin=service_pin, local=not identity), executable, True)
    # Do not use --deep when signing: the desktop checks the exact core bytes.
    subprocess.run([*signer, app], check=True)
    check_signatures(app, identity)
    if digest(daemon) != sealed_daemon:
        raise ValueError("App signing unexpectedly changed the TUN daemon")
    if digest(core) != signed:
        raise ValueError("App signing unexpectedly changed the pinned Mihomo payload")
    # Check the sealed copy, including when Cargo reported a cached artifact.
    for consumer in (executable, daemon):
        if not contains_pin(consumer, pin):
            raise ValueError(f"{consumer.name} lacks the matching bundled core pin for Mihomo")


def notices(resources):
    # Require every attribution even in a partial checkout. Never discover
    # extra release inputs by scanning the maintainer's working directory.
    for destination, source in NOTICES.items():
        copy(ROOT / source, resources / destination)


def stage(work, debug, target, system, arch, identity, *, keychain=None):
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
        plist = app / "Contents/Info.plist"
        plist.write_bytes(plistlib.dumps(info_plist(project_version())))
        subprocess.run(["/usr/bin/plutil", "-lint", plist], check=True)
        embed_launch_plist(app / "Contents", identity)
        sign(app, core, identity, debug, upstream, keychain=keychain)
    else:
        service_pin = None
        if system == "windows":
            service = executable_dir / (SERVICE + suffix)
            copy(build(debug, system, service=True), service, True)
            service_pin = f"jetclash-service:{digest(service)}"
        desktop = executable_dir / ("jetclash" + suffix)
        copy(build(debug, system, service_pin=service_pin), desktop, True)
        if service_pin and not contains_pin(desktop, service_pin):
            raise ValueError("JetClash lacks the matching Windows service pin")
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


def publish(dist, app, zipped, *additional):
    # The staging tree is on the destination filesystem. Restore earlier
    # outputs if any rename fails, e.g. an open Windows executable.
    backups = []
    installed = []
    try:
        for item in (app, zipped, *additional):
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
            system != "macos" or not DEVELOPER.fullmatch(args.developer_id)):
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
        zipped = work / package_name(system, arch)
        archive(app, zipped)
        publish(dist, app, zipped)
        print(dist / app.name, dist / zipped.name, sep="\n")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.CalledProcessError, zipfile.BadZipFile) as error:
        sys.exit(f"package-jetclash: {error}")
