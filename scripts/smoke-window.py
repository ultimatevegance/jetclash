#!/usr/bin/env python3
"""Open an isolated, trusted local macOS ZIP in a Metal-capable console session."""

import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]
VERIFY = runpy.run_path(str(ROOT / "scripts/verify-package.py"))
CI = runpy.run_path(str(ROOT / "scripts/ci-service.py"))
PKG = VERIFY["PKG"]


def clean_console():
    if sys.platform != "darwin":
        raise ValueError("Requires macOS")
    import pwd
    # Startup approvals use the account database even if HOME is overridden.
    home = Path(pwd.getpwuid(os.getuid()).pw_dir)
    if (os.geteuid() == 0 or os.geteuid() != os.getuid()
            or os.stat("/dev/console").st_uid != os.geteuid()
            or "GITHUB_ACTIONS" in os.environ or any(k.startswith("JETCLASH_") for k in os.environ)
            or any(os.path.lexists(path) for path in (
                "/Applications/JetClash.app", "/Library/PrivilegedHelperTools/" + PKG["LOCAL_ID"],
                "/Library/LaunchDaemons/" + PKG["LOCAL_PLIST"],
                home / "Library/Application Support/JetClash-Startup"))):
        raise ValueError("Requires a clean, standard-user macOS console without a JetClash installation")


def smoke(dist, system, arch, target, zip_sha256=None):
    clean_console()
    if system != "macos" or target != VERIFY["ENGINE"]["native_target"]():
        raise ValueError("Use a native macOS ZIP")
    os.chdir(ROOT)
    archive = dist / PKG["package_name"]("macos", arch)
    with tempfile.TemporaryDirectory(prefix="jetclash-window-") as tmp:
        root = Path(tmp).resolve(strict=True)
        if zip_sha256 is None:
            app = VERIFY["verify"](dist, system, arch, target, release=True)
            digest = PKG["digest"](archive)
            VERIFY["check_zip"](app, archive, extract_to=root)
            copy = VERIFY["verify"](root, system, arch, target, archive=archive, release=True)
        else:
            app = None
            digest = zip_sha256
            copy = VERIFY["unpack_candidate"](archive, digest, root, system, arch, target)
        binaries = copy / "Contents/MacOS"
        observer = root / "observe"
        subprocess.run(["/usr/bin/clang", "-fobjc-arc", "-fblocks", "-mmacosx-version-min=13.0",
                        "-Wall", "-Wextra", "-Werror", "-framework", "AppKit", "-framework",
                        "CoreGraphics", "-framework", "Metal", ROOT / "packaging/window-observer.m",
                        "-o", observer], check=True, timeout=45)
        if subprocess.run([observer], timeout=10).returncode:
            raise ValueError("A Metal device is required to verify the native window")
        offline = os.environ.get("CARGO_NET_OFFLINE")
        os.environ["CARGO_NET_OFFLINE"] = "true"
        os.environ["JETCLASH_TEST_SCOPE"] = "window"
        try:
            client = CI["client"](binaries / "jetclash-service", True, None, packaged=binaries / "jetclash")
            if not client.resolve().is_relative_to((ROOT / "target").resolve()):
                raise ValueError("Unexpected window test executable")
            if app is not None:
                CI["check_copy"](app, copy)
            VERIFY["check_zip"](copy, archive)
            if PKG["digest"](archive) != digest:
                raise ValueError("Archive changed before window test")
            CI["exercise"](client, "runner::window::macos::packaged_window",
                           CI["baseline"](True), True, None, cwd=root)
        finally:
            del os.environ["JETCLASH_TEST_SCOPE"]
            if offline is None:
                del os.environ["CARGO_NET_OFFLINE"]
            else:
                os.environ["CARGO_NET_OFFLINE"] = offline
            clean_console()
        if app is not None:
            CI["check_copy"](app, copy)
        VERIFY["check_zip"](copy, archive)
        if PKG["digest"](archive) != digest:
            raise ValueError("Archive changed during window test")
    print(f"Verified native GPUI window: {archive.name} SHA-256: {digest}")


if __name__ == "__main__":
    smoke(*VERIFY["options"](__doc__, mac_only=True, pinned_zip=True))
