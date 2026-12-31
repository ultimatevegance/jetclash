#!/usr/bin/env python3
"""Verify the native JetClash directory and matching ZIP offline (Python 3.11+)."""

import argparse
import hashlib
from pathlib import Path, PurePosixPath, PureWindowsPath
import plistlib
import runpy
import shutil
import stat
import subprocess
import sys
import tempfile
import zipfile


ROOT = Path(__file__).resolve().parents[1]
PKG = runpy.run_path(str(ROOT / "scripts/package-jetclash.py"))
ENGINE = runpy.run_path(str(ROOT / "scripts/prepare-engines.py"))
WINDOWS_ICON = runpy.run_path(str(ROOT / "scripts/windows-icon.py"))
ARCHES = {"arm64": "aarch64", "x86_64": "x86_64"}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def options(description, mac_only=False, *, release=False, pinned_zip=False):
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("--dist", type=Path, default=ROOT / "dist")
    parser.add_argument("--arch", choices=ARCHES, help="defaults to native Python CPU")
    if pinned_zip:
        parser.add_argument("--zip-sha256", help="verify a trusted CI ZIP without a staging tree")
    if release:
        parser.add_argument("--developer-id", help="require this full Developer ID Application identity")
        parser.add_argument("--release", action="store_true",
                            help="check the macOS TUN trust policy; --developer-id also requires notarization")
    args = parser.parse_args()
    cpu, _, suffix = ENGINE["native_target"]().partition("-")
    system = PKG["SYSTEMS"].get(suffix)
    arch = args.arch or ("arm64" if cpu == "aarch64" else cpu)
    if not system or arch not in ARCHES or (mac_only and system != "macos"):
        parser.error("unsupported host for this command")
    require(not args.dist.is_symlink(), "dist must not be a symlink")
    target = f"{ARCHES[arch]}-{suffix}"
    if target not in ENGINE["MIHOMO_SHA"]:
        parser.error(f"unsupported target: {target}")
    result = args.dist.absolute(), system, arch, target
    if pinned_zip:
        return *result, args.zip_sha256
    if release:
        if args.developer_id is not None and (
                system != "macos" or not PKG["DEVELOPER"].fullmatch(args.developer_id)):
            parser.error("expected full macOS Developer ID Application identity")
        if args.release and system != "macos":
            parser.error("--release is a macOS trust check")
        return *result, args.developer_id, args.release
    return result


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


def candidate_files(system, arch):
    """Paths from the checkout, never derived from names in a downloaded ZIP."""
    require((system, arch) in {("macos", "arm64"), ("macos", "x86_64"), ("windows", "x86_64")},
            "Expected a local macOS or Windows x64 package")
    mac = system == "macos"
    app = Path("JetClash.app/Contents" if mac else "JetClash-windows-x86_64")
    resources = app / "Resources" if mac else app
    engines = resources / "engines"
    paths = {resources / name for name in PKG["NOTICES"]}
    paths.update(engines / name for name in (*PKG["DATA"], *PKG["ENGINE_LICENSES"]))
    if mac:
        paths.update([app / "Info.plist", app / "_CodeSignature/CodeResources",
                      resources / "JetClash.icns"])
        programs = {app / "MacOS" / name for name in ("jetclash", PKG["SERVICE"], "mihomo")}
    else:
        paths.add(app / "JetClash.svg")
        programs = {app / "jetclash.exe", app / (PKG["SERVICE"] + ".exe"), engines / "mihomo.exe"}
    return {path.as_posix(): path in programs for path in paths | programs}


def unpack_candidate(archive, expected_sha256, dest, system, arch, target):
    """Check an exact local-distribution archive independently of the build directory."""
    layout = candidate_files(system, arch)
    require(target == ENGINE["native_target"]()
            and PKG["SYSTEMS"].get(target.partition("-")[2]) == system
            and target.partition("-")[0] == ARCHES[arch], "Expected a native distribution")
    require(not dest.is_symlink() and dest.is_dir() and not any(dest.iterdir()),
            "Candidate extraction requires an empty private directory")
    require(archive.name == PKG["package_name"](system, arch)
            and not archive.is_symlink() and archive.is_file()
            and 0 < archive.stat().st_size <= 512 * 1024 * 1024
            and PKG["digest"](archive) == expected_sha256, "Candidate ZIP SHA-256 mismatch")
    # archive() sorts native Path objects before serializing the names with
    # forward slashes. WindowsPath compares components case-insensitively.
    names = sorted(layout, key=PureWindowsPath if system == "windows" else PurePosixPath)
    with zipfile.ZipFile(archive) as package:
        require(package.namelist() == names, "Unexpected candidate contents or order")
        entries = package.infolist()
        require(sum(entry.file_size for entry in entries) <= 512 * 1024 * 1024,
                "Oversized candidate")
        for name, entry in zip(names, entries, strict=True):
            mode = entry.external_attr >> 16
            # Windows stat may report no Unix execute bits even for a PE file.
            modes = {0o755} if layout[name] else {0o644}
            if system == "windows" and layout[name]:
                modes.add(0o644)
            require(entry.orig_filename == name and entry.create_system == 3
                    and mode in {stat.S_IFREG | m for m in modes}
                    and entry.compress_type == zipfile.ZIP_DEFLATED
                    and not entry.flag_bits and 0 < entry.file_size <= 192 * 1024 * 1024,
                    "Invalid candidate entry")
        for name in names:
            path = dest / name
            path.parent.mkdir(parents=True, exist_ok=True)
            with package.open(name) as src, path.open("xb") as out:
                shutil.copyfileobj(src, out)
            path.chmod(0o755 if layout[name] else 0o644)
    app = verify(dest, system, arch, target, release=system == "macos", archive=archive)
    require(PKG["digest"](archive) == expected_sha256, "Candidate changed during verification")
    return app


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


# Compile only this trusted verifier, never source or code from the candidate.
# Reuse the runtime's exact SecStaticCode flags, requirement and entitlement
# checks. The build host may have a different CPU from the inspected bundle.
TRUST_CHECK = r"""
#import "local.h"
static BOOL inspect(NSString *path, NSString *team, NSString *identifier, BOOL nested) {
    SecStaticCodeRef code = NULL;
    NSURL *url = [NSURL fileURLWithPath:path];
    if (SecStaticCodeCreateWithPath((__bridge CFURLRef)url, 0, &code)) return NO;
    NSDictionary *info = signing(code);
    NSData *hash = info[(__bridge id)kSecCodeInfoUnique];
    BOOL ok = hash.length == 20 && hardened(info) && validates(code, identity(team, identifier), nested);
    CFRelease(code);
    return ok;
}
int main(int argc, const char **argv) {
    @autoreleasepool {
        if (argc != 3) return 1;
        NSString *app = @(argv[1]), *team = @(argv[2]);
        NSString *helper = [app stringByAppendingPathComponent:@"Contents/MacOS/jetclash-service"];
        if ([team isEqual:@"-"]) {
            uint8_t a[20], b[20];
            return !(localCode(app, NO, 0, 0, a) && localCode(helper, YES, 0, 0, b)
                     && memcmp(a, b, sizeof(a)));
        }
        NSString *path = [app stringByAppendingPathComponent:@"Contents/Library/LaunchDaemons/" JC_PLIST];
        NSDictionary *job = [NSDictionary dictionaryWithContentsOfURL:[NSURL fileURLWithPath:path] error:NULL];
        return !(correctJob(job, team) && inspect(app, team, @JC_APP, YES)
                 && inspect(helper, team, @JC_SERVICE, NO));
    }
}
"""


def check_trust(app, team):
    with tempfile.TemporaryDirectory() as tmp:
        verifier = Path(tmp) / "verify-trust"
        subprocess.run(["/usr/bin/clang", "-x", "objective-c", "-fobjc-arc", "-fblocks",
                        "-mmacosx-version-min=13.0", "-I", ROOT / "crates/tun/native/macos",
                        "-framework", "Foundation", "-framework", "Security",
                        "-o", verifier, "-"], input=TRUST_CHECK, text=True, cwd=tmp, check=True)
        subprocess.run([verifier, app.resolve(strict=True), team], cwd=tmp, check=True)


def check_notarization(app, identity):
    match = PKG["DEVELOPER"].fullmatch(identity or "")
    require(match, "Notarization requires a Developer ID Application identity")
    ticket = app / "Contents/CodeResources"
    require(ticket.is_file() and not ticket.is_symlink() and ticket.stat().st_size,
            "Missing stapled notarization ticket")
    subprocess.run(["/usr/bin/xcrun", "stapler", "validate", app], check=True)
    check_trust(app, match[1])
    return ticket


def check_macos(app, arch, upstream, identity=None, release=False):
    contents = app / "Contents"
    plist = contents / "Info.plist"
    version = PKG["project_version"]()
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
    daemon = contents / "MacOS" / PKG["SERVICE"]
    launch = contents / "Library/LaunchDaemons" / PKG["TUN_PLIST"]
    for path in (executable, core, daemon):
        require(path.is_file(), f"Missing embedded executable: {path}")
        actual = subprocess.check_output(["/usr/bin/lipo", "-archs", path], text=True).strip()
        require(actual == arch, f"{path}: expected {arch}, got {actual}")
    signer = PKG["check_signatures"](app, identity)
    pin = f"jetclash-mihomo:{upstream}:{PKG['digest'](core)}"
    for consumer in (executable, daemon):
        require(PKG["contains_pin"](consumer, pin), f"{consumer.name}: bundled Mihomo pin mismatch")
    expected = {plist, icon, executable, core, daemon, contents / "_CodeSignature/CodeResources"}
    if signer:
        expected.add(launch)
    if release and identity is None:
        require(not signer and not (contents / "CodeResources").exists(),
                "Expected a local build without a Developer ID or notarization ticket")
        check_trust(app, "-")
    elif release or (contents / "CodeResources").exists():
        expected.add(check_notarization(app, signer))
    return expected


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


def verify(dist, system, arch, target, identity=None, release=False, *, archive=None):
    stem = f"JetClash-{system}-{arch}"
    mac = system == "macos"
    require(not release or mac, "Release verification requires macOS")
    require(identity is None or (mac and PKG["DEVELOPER"].fullmatch(identity)),
            "Expected a full macOS Developer ID Application identity")
    app = dist / ("JetClash.app" if mac else stem)
    if archive is None:
        archive = dist / PKG["package_name"](system, arch)
    files = check_zip(app, archive)
    resources = app / "Contents/Resources" if mac else app
    expected = check_resources(resources)
    upstream = ENGINE["MIHOMO_SHA"][target][1]
    if mac:
        expected |= check_macos(app, arch, upstream, identity, release)
    else:
        suffix = ".exe" if system == "windows" else ""
        core = app / "engines" / ("mihomo" + suffix)
        require(PKG["digest"](core) == upstream, "Mihomo digest mismatch")
        executable = app / ("jetclash" + suffix)
        for path in (executable, core):
            check_machine(path, system, arch)
        if system == "windows":
            service = app / (PKG["SERVICE"] + suffix)
            require(service.is_file(), "Missing Windows TUN service")
            check_machine(service, system, arch)
            pin = f"jetclash-service:{PKG['digest'](service)}"
            require(PKG["contains_pin"](executable, pin), "Windows service pin mismatch")
            WINDOWS_ICON["verify_exe"](executable)
            expected.add(service)
        icon = app / "JetClash.svg"
        require(icon.read_bytes() == (ROOT / "assets/mark.svg").read_bytes(), "SVG mismatch")
        expected |= {core, icon, executable}
    require(files == expected, f"Unexpected or missing files: {files ^ expected}")
    if system != "windows":
        for path in files:
            mode = 0o755 if path.name in ("jetclash", "mihomo", PKG["SERVICE"]) else 0o644
            require(stat.S_IMODE(path.stat().st_mode) == mode, f"Wrong permissions: {path}")
    print(f"Verified {app} and {archive.name} ({target})")
    return app


if __name__ == "__main__":
    try:
        verify(*options(__doc__, release=True))
    except (OSError, ValueError, subprocess.CalledProcessError, zipfile.BadZipFile,
            plistlib.InvalidFileException) as error:
        sys.exit(f"verify-package: {error}")
