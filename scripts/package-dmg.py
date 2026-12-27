#!/usr/bin/env python3
"""Build and check a drag-to-install macOS disk image from the verified app and ZIP."""

import plistlib
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile
import zipfile


SMOKE = runpy.run_path(str(Path(__file__).with_name("smoke-package.py")))
VERIFY = SMOKE["VERIFY"]


def hdiutil(*args):
    subprocess.run(["/usr/bin/hdiutil", *args], check=True)


def verify_image(image, app, archive, system, arch, target):
    if target != VERIFY["ENGINE"]["native_target"]() or system != "macos":
        raise ValueError("DMG installation checks require the native architecture")
    if image.is_symlink() or not image.is_file() or not image.stat().st_size:
        raise ValueError("Missing or linked disk image")
    digest = VERIFY["PKG"]["digest"](image)
    hdiutil("verify", "-quiet", image)
    with tempfile.TemporaryDirectory(prefix="jetclash-dmg-") as installation:
        installed = Path(installation).absolute()
        mount = installed / "mounted"
        hdiutil("attach", "-quiet", "-readonly", "-nobrowse", "-noautoopen",
                "-mountpoint", mount, image)
        try:
            if (mount / "Applications").readlink() != Path("/Applications"):
                raise ValueError("Invalid Applications shortcut")
            VERIFY["check_zip"](mount / app.name, archive)
            shutil.copytree(mount / app.name, installed / app.name, symlinks=True)
        finally:
            hdiutil("detach", "-quiet", mount)
        SMOKE["check_copy"](installed, system, arch, target, archive)
    if VERIFY["PKG"]["digest"](image) != digest:
        raise ValueError("Disk image changed during verification")


def build(dist, system, arch, target, *, seal=None):
    if target != VERIFY["ENGINE"]["native_target"]():
        raise ValueError("DMG installation checks require the native architecture")
    app = VERIFY["verify"](dist, system, arch, target)
    output = dist / VERIFY["PKG"]["package_name"]("macos", arch, "dmg")
    if output.is_symlink():
        raise ValueError(f"Refusing to replace symlink: {output}")
    archive = output.with_suffix(".zip")
    with tempfile.TemporaryDirectory(prefix=".dmg-", dir=dist) as tmp:
        work = Path(tmp)
        source = work / "source"
        image = work / output.name
        shutil.copytree(app, source / app.name, symlinks=True, copy_function=shutil.copy)
        (source / "Applications").symlink_to("/Applications")
        hdiutil("create", "-quiet", "-volname", "JetClash", "-fs", "HFS+", "-format", "UDZO",
                "-nospotlight", "-srcfolder", source, image)
        if seal is not None:
            # Sign, notarize and staple before the final mount and smoke test.
            seal(image)
        verify_image(image, app, archive, system, arch, target)
        image.replace(output)
    print(output)
    return output


if __name__ == "__main__":
    try:
        build(*VERIFY["options"](__doc__, mac_only=True))
    except (OSError, ValueError, subprocess.SubprocessError, zipfile.BadZipFile,
            plistlib.InvalidFileException) as error:
        sys.exit(f"package-dmg: {error}")
