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


def build(dist, system, arch, target):
    if target != VERIFY["ENGINE"]["native_target"]():
        raise ValueError("DMG installation checks require the native architecture")
    app = VERIFY["verify"](dist, system, arch, target)
    output = dist / f"JetClash-macos-{arch}.dmg"
    if output.is_symlink():
        raise ValueError(f"Refusing to replace symlink: {output}")
    archive = output.with_suffix(".zip")
    with (tempfile.TemporaryDirectory(prefix=".dmg-", dir=dist) as tmp,
          tempfile.TemporaryDirectory(prefix="jetclash-dmg-") as installation):
        installed = Path(installation).absolute()
        work = Path(tmp)
        source = work / "source"
        image = work / output.name
        mount = work / "mounted"
        shutil.copytree(app, source / app.name, symlinks=True, copy_function=shutil.copy)
        (source / "Applications").symlink_to("/Applications")
        hdiutil("create", "-quiet", "-volname", "JetClash", "-fs", "HFS+", "-format", "UDZO",
                "-nospotlight", "-srcfolder", source, image)
        hdiutil("verify", "-quiet", image)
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
        image.replace(output)
    print(output)


if __name__ == "__main__":
    try:
        build(*VERIFY["options"](__doc__, mac_only=True))
    except (OSError, ValueError, subprocess.SubprocessError, zipfile.BadZipFile,
            plistlib.InvalidFileException) as error:
        sys.exit(f"package-dmg: {error}")
