#!/usr/bin/env python3
"""Verify a trusted native JetClash package and run its offline core check (Python 3.11+)."""

import os
from pathlib import Path
import plistlib
import runpy
import subprocess
import sys
import tempfile
import zipfile


VERIFY = runpy.run_path(str(Path(__file__).with_name("verify-package.py")))


def smoke(dist, system, arch, target):
    if target != VERIFY["ENGINE"]["native_target"]():
        raise ValueError("Smoke testing requires the native architecture")
    app = VERIFY["verify"](dist, system, arch, target)
    archive = dist / f"JetClash-{system}-{arch}.zip"
    with tempfile.TemporaryDirectory(prefix="jetclash-zip-") as tmp:
        installed = Path(tmp).absolute()
        VERIFY["check_zip"](app, archive, extract_to=installed)
        check_copy(installed, system, arch, target, archive)


def check_copy(installed, system, arch, target, archive):
    if target != VERIFY["ENGINE"]["native_target"]():
        raise ValueError("Smoke testing requires the native architecture")
    app = VERIFY["verify"](installed, system, arch, target, archive=archive)
    executable = app / {
        "macos": "Contents/MacOS/jetclash",
        "linux": "jetclash",
        "windows": "jetclash.exe",
    }[system]
    check_install(executable)


def check_install(executable):
    expected = "JetClash verified Mihomo " + VERIFY["ENGINE"]["STABLE"]
    with tempfile.TemporaryDirectory(prefix="jetclash-smoke-") as tmp:
        # Even a regression into normal launch must not open the caller's store.
        env = {key: tmp for key in ("HOME", "USERPROFILE", "TMPDIR", "TEMP", "TMP")}
        env["JETCLASH_HOME"] = str(Path(tmp) / "unused")
        if os.name == "nt":
            env["SystemRoot"] = os.environ["SystemRoot"]
        with tempfile.TemporaryFile() as output:
            subprocess.run([executable, "--verify-install"], cwd=tmp, env=env,
                           stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.DEVNULL,
                           check=True, timeout=60)
            output.seek(0)
            if output.read(128).strip() != expected.encode("ascii") or output.read(1):
                raise ValueError("Missing or unexpected installation check result")
        if any(Path(tmp).iterdir()):
            raise ValueError("Installation check left temporary files")
    print(expected)


if __name__ == "__main__":
    try:
        smoke(*VERIFY["options"](__doc__))
    except (OSError, ValueError, subprocess.SubprocessError, zipfile.BadZipFile,
            plistlib.InvalidFileException) as error:
        sys.exit(f"smoke-package: {error}")
