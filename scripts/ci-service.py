"""Manual installation fixture for disposable GitHub-hosted VMs only.

The helper is a normal release build. Its administrator-approved client is a
separate libtest executable. Neither test binaries nor grants leave the VM.
"""

import json
import os
from pathlib import Path
import plistlib
import re
import runpy
import shutil
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]
PKG = runpy.run_path(str(ROOT / "scripts/package-jetclash.py"))
CI = runpy.run_path(str(ROOT / "scripts/ci-native.py"))
TARGETS = {
    "aarch64-apple-darwin": ("darwin", "macOS"),
    "x86_64-apple-darwin": ("darwin", "macOS"),
    "x86_64-pc-windows-msvc": ("win32", "Windows"),
}


def guard():
    target = os.environ.get("NATIVE_TARGET")
    revision = os.environ.get("GITHUB_SHA", "")
    if not (os.environ.get("GITHUB_ACTIONS") == "true"
            and os.environ.get("GITHUB_EVENT_NAME") == "workflow_dispatch"
            and os.environ.get("GITHUB_REPOSITORY") == "ultimatevegance/jetclash"
            and os.environ.get("GITHUB_REF") in ("refs/heads/feat/authorized-tun", "refs/heads/main")
            and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
            and TARGETS.get(target) == (sys.platform, os.environ.get("RUNNER_OS"))
            and os.environ.get("CARGO_NET_OFFLINE") == "true"
            and re.fullmatch("[0-9a-f]{40}", revision)
            and os.environ.get("JETCLASH_SERVICE_CI") == revision):
        raise ValueError("Service tests require a manual run on a disposable hosted VM")
    return target


def client(service, mac):
    env = os.environ.copy()
    for key in (PKG["LOCAL_MODE"], PKG["CORE_PIN"], PKG["SERVICE_PIN"]):
        env.pop(key, None)
    if mac:
        env[PKG["LOCAL_MODE"]] = "local"
        env["MACOSX_DEPLOYMENT_TARGET"] = "13.0"
    pin = "jetclash-service:" + PKG["digest"](service)
    env[PKG["SERVICE_PIN"]] = pin
    command = ["cargo", "test", "--locked", "--manifest-path", "crates/tun/Cargo.toml",
               "--target-dir", "target", "--lib", "--no-run", "--message-format=json-render-diagnostics"]
    artifacts = []
    for line in subprocess.check_output(command, env=env).splitlines():
        item = json.loads(line)
        if (item["reason"] == "compiler-artifact" and item.get("executable")
                and item["target"]["name"] == "jetclash_tun" and item["profile"]["test"]):
            artifacts.append(Path(item["executable"]))
    if len(artifacts) != 1 or not PKG["contains_pin"](artifacts[0], pin):
        raise ValueError("Expected one test client bound to the sealed service")
    return artifacts[0]


def stage(app, mac):
    files = app / "Contents/MacOS" if mac else app
    data = app / "Contents/Resources/engines" if mac else app / "engines"
    ext = "" if mac else ".exe"
    core = (files if mac else data) / ("mihomo" + ext)
    service = files / ("jetclash-service" + ext)
    desktop = files / ("jetclash" + ext)
    for name in PKG["DATA"]:
        PKG["copy"](ROOT / "engines" / name, data / name)
    PKG["copy"](ROOT / "engines" / core.name, core, True)
    if mac:
        sign = ["/usr/bin/codesign", "--force", "--sign", "-", "--options", "runtime", "--timestamp=none"]
        upstream = PKG["digest"](core)
        subprocess.run([*sign, "--identifier", PKG["APP_ID"] + ".mihomo", core], check=True)
        pin = f"jetclash-mihomo:{upstream}:{PKG['digest'](core)}"
        PKG["copy"](PKG["build"](False, "macos", pin, service=True, local=True), service, True)
        subprocess.run([*sign, "--identifier", PKG["TUN_ID"], service], check=True)
    else:
        PKG["copy"](PKG["build"](False, "windows", service=True), service, True)
    PKG["copy"](client(service, mac), desktop, True)
    if mac:
        info = {"CFBundleExecutable": "jetclash", "CFBundleIdentifier": PKG["APP_ID"],
                "CFBundlePackageType": "APPL", "CFBundleVersion": "1", "CFBundleName": "JetClash"}
        (app / "Contents/Info.plist").write_bytes(plistlib.dumps(info))
        subprocess.run([*sign, app], check=True)
        PKG["check_signatures"](app)
    print("Tested helper SHA-256:", PKG["digest"](service), flush=True)
    return desktop.relative_to(app)


def check_result(result):
    # A mistyped exact test filter otherwise returns success with zero tests.
    if result.returncode or not re.search(r"^test result: ok\. 1 passed; 0 failed;", result.stdout, re.M):
        raise ValueError("The service lifecycle test did not pass")


def main():
    target = guard()
    os.chdir(ROOT)
    CI["check_host"](target)
    subprocess.run([sys.executable, "-I", "scripts/prepare-engines.py", "--verify"], check=True)
    mac = sys.platform == "darwin"
    if mac:
        install = Path("/Applications/JetClash.app")
        test = "macos::local::runner::installed_service"
        if (os.geteuid() == 0 or os.stat("/dev/console").st_uid != os.geteuid()
                or any(os.path.lexists(p) for p in [
                    "/private/var/db/jetclash", "/Library/PrivilegedHelperTools/" + PKG["LOCAL_ID"],
                    "/Library/LaunchDaemons/" + PKG["LOCAL_PLIST"]])):
            raise ValueError("Expected a clean console session and no prior installation")
    else:
        install = Path(os.environ["ProgramFiles"]) / "JetClash"
        test = "windows::scm::runner::installed_service"
    if os.path.lexists(install):
        raise ValueError("Refusing to touch an existing installation")
    with tempfile.TemporaryDirectory(prefix="service-ci-") as tmp:
        app = Path(tmp) / install.name
        executable = stage(app, mac)
        # Copy into a newly created tree, inheriting the destination ACL.
        # On failure leave ambiguous state to VM disposal; no forced cleanup.
        shutil.copytree(app, install, copy_function=shutil.copy)
        result = subprocess.run([install / executable, "--ignored", "--exact", test, "--nocapture",
                                 "--test-threads=1", "--color=never"], timeout=240, text=True,
                                encoding="utf-8", errors="replace", stdout=subprocess.PIPE)
        print(result.stdout, end="")
        check_result(result)
        shutil.rmtree(install)


if __name__ == "__main__":
    main()
