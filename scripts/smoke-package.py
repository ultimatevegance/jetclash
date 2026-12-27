#!/usr/bin/env python3
"""Verify a trusted native JetClash package and run its offline core check (Python 3.11+)."""

import os
from pathlib import Path
import plistlib
import re
import runpy
import subprocess
import sys
import tempfile
import zipfile


VERIFY = runpy.run_path(str(Path(__file__).with_name("verify-package.py")))
FAILURE = re.compile(
    rb"Error: JetClash verification: ((?:isolation|launch|worker|scratch|home|profile|start|status|"
    rb"authentication|controller|stop|configuration|listeners|cleanup)(?: \(OS error -?[0-9]{1,10}\))?)"
)


def smoke(dist, system, arch, target):
    if target != VERIFY["ENGINE"]["native_target"]():
        raise ValueError("Smoke testing requires the native architecture")
    app = VERIFY["verify"](dist, system, arch, target)
    archive = dist / VERIFY["PKG"]["package_name"](system, arch)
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
    if system != "windows":
        check_install(executable)
        return
    # A later launch exposed the Windows job membership race. Require every
    # round to pass on the extracted path and any distinct long path.
    resolved = executable.resolve(strict=True)
    for _ in range(3):
        check_install(executable)
        if resolved != executable:
            check_install(resolved)


def check_install(executable):
    expected = "JetClash verified Mihomo " + VERIFY["ENGINE"]["STABLE"]
    with tempfile.TemporaryDirectory(prefix="jetclash-smoke-") as tmp:
        # Even a regression into normal launch must not open the caller's store.
        env = {key: tmp for key in ("HOME", "USERPROFILE", "TMPDIR", "TEMP", "TMP")}
        env["JETCLASH_HOME"] = str(Path(tmp) / "unused")
        if os.name == "nt":
            env["SystemRoot"] = os.environ["SystemRoot"]
        with tempfile.TemporaryFile() as output, tempfile.TemporaryFile() as errors:
            try:
                subprocess.run([executable, "--verify-install"], cwd=tmp, env=env,
                               stdin=subprocess.DEVNULL, stdout=output, stderr=errors,
                               check=True, timeout=60)
            except subprocess.TimeoutExpired:
                raise ValueError("Installation check timed out") from None
            except OSError:
                raise ValueError("Could not launch installation check") from None
            except subprocess.CalledProcessError as error:
                # The worker reports its stage before the parent's generic
                # failure. Never relay arbitrary stderr or installation paths.
                errors.seek(0)
                for line in errors.read(1024).split(b"\n")[:-1]:
                    if match := FAILURE.fullmatch(line.removesuffix(b"\r")):
                        phase = match[1].decode("ascii")
                        raise ValueError(f"Installation check failed: {phase}") from None
                raise ValueError(f"Installation check exited with status {error.returncode}") from None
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
