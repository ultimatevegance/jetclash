"""Exercise JetClash Setup only on a clean, disposable GitHub Windows runner."""

import argparse
import hashlib
import os
from pathlib import Path
import runpy
import subprocess
import tempfile
import time
import zipfile


ROOT = Path(__file__).resolve().parents[1]
W = runpy.run_path(str(ROOT / "scripts/package-windows.py"))
SMOKE = runpy.run_path(str(ROOT / "scripts/smoke-package.py"))
require, digest = W["require"], W["PKG"]["digest"]
UNINSTALL = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\app.justus.JetClash_is1"
SERVICE = r"SYSTEM\CurrentControlSet\Services\JetClashTun"
# Rehearsal fixtures only. Both SHA-256 values come from signed release manifests.
FIXTURES = {
    "1.0.6": "77df89a1828be87c04693db66de2b0d4a2367b5b6f580c5f560e494e3cd66534",
    "1.0.7": "a04bc1db44286431abf6ae5933445467439d82dfc6b9bd58a5bcdb3ccbb0db6a",
}


def guard():
    require(os.environ.get("GITHUB_ACTIONS") == "true"
            and os.environ.get("GITHUB_REPOSITORY") == "ultimatevegance/jetclash"
            and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
            and os.environ.get("RUNNER_OS") == "Windows"
            and os.environ.get("GITHUB_EVENT_NAME") in ("workflow_dispatch", "push")
            and W["ENGINE"]["native_target"]() == W["TARGET"],
            "Requires a disposable GitHub-hosted Windows x64 packaging runner")


def registry(key, value=None):
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key, 0,
                            winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as opened:
            return winreg.QueryValueEx(opened, value)[0] if value else True
    except FileNotFoundError:
        return None


def fixture(root, version):
    folder = root / version
    folder.mkdir()
    archive = folder / f"JetClash-v{version}-windows-x86_64.zip"
    data = W["ENGINE"]["download"](
        f"https://github.com/ultimatevegance/jetclash/releases/download/v{version}/{archive.name}")
    require(hashlib.sha256(data).hexdigest() == FIXTURES[version], "Wrong Windows fixture digest")
    archive.write_bytes(data)
    with zipfile.ZipFile(archive) as package:
        known = W["VERIFY"]["candidate_files"]("windows", "x86_64")
        require(sorted(package.namelist()) == sorted(known), "Unexpected Windows fixture")
        for name in known:
            package.extract(name, folder)
    return archive


def run(exe, *options, rejected=False, keep_service=False):
    with tempfile.TemporaryDirectory() as tmp:
        log = Path(tmp) / "setup.log"
        result = subprocess.run([exe, "/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART",
                                 "/SP-", f"/LOG={log}", *options], cwd=tmp, timeout=120)
        if keep_service:
            message = log.read_text(encoding="utf-8-sig", errors="replace")
            require("uninstall the TUN service" in message or "卸载 TUN 服务" in message,
                    "Uninstall did not report unfinished TUN removal")
        elif rejected:
            require(result.returncode in (7, 8), f"Expected preflight refusal, got {result.returncode}")
        elif result.returncode != 0:
            if log.is_file():
                print(log.read_text(encoding="utf-8-sig", errors="replace")[-2200:])
            raise ValueError(f"Installer exited with code {result.returncode}")
        # The temporary uninstaller can still hold its log after the launcher
        # exits. Wait for that exact handle, without ignoring cleanup failures.
        deadline = time.monotonic() + 15
        while True:
            try:
                log.unlink(missing_ok=True)
                break
            except PermissionError as error:
                if error.winerror != 32 or time.monotonic() >= deadline:
                    raise
                time.sleep(0.1)


def verify_installed(root, app, version, desktop, menu):
    require(not registry(SERVICE), "Unexpected service registration")
    require(registry(UNINSTALL, "DisplayVersion") == version
            and Path(registry(UNINSTALL, "InstallLocation")) == root
            and registry(UNINSTALL, "UninstallString").strip('"') == str(root / "unins000.exe"),
            "Incorrect Apps & features entry")
    require(menu.is_file() and desktop.is_file(), "Missing shortcuts")
    for path in W["payload"]():
        require(digest(root / path) == digest(app / path), f"Installed bytes differ for {path}")
    subprocess.run(["pwsh.exe", "-NoProfile", "-NonInteractive", "-Command", r"""
        $ErrorActionPreference = 'Stop'
        $app = Join-Path $env:ProgramFiles JetClash
        $shell = New-Object -ComObject WScript.Shell
        foreach ($dir in 'CommonPrograms', 'CommonDesktopDirectory') {
            $link = Join-Path ([Environment]::GetFolderPath($dir)) 'JetClash.lnk'
            if ($shell.CreateShortcut($link).TargetPath -ne "$app\jetclash.exe") { throw 'Bad shortcut' }
        }
        foreach ($file in @((Get-Item $app)) + @(Get-ChildItem $app -Recurse -Force)) {
            $acl = [IO.FileSystemAclExtensions]::GetAccessControl($file)
            $allowed = 'S-1-5-18', 'S-1-5-32-544',
                       'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
            if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $allowed) {
                throw "Unprotected owner on $file"
            }
            foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
                if ($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin $allowed -and
                    !($rule.PropagationFlags -band 2) -and ($rule.FileSystemRights.value__ -band (-bnot 0x1200a9))) {
                    throw "Untrusted write access on $file"
                }
            }
        }
    """], check=True, timeout=45)
    SMOKE["check_install"](root / "jetclash.exe")
    print(f"PASS installed {version}: payload, ACLs, shortcuts, uninstall entry, offline core", flush=True)


def exercise(setup, app, version, previous=None, *, preview=None):
    guard()
    root = Path(os.environ["ProgramFiles"]) / "JetClash"
    menu = Path(os.environ["ProgramData"]) / "Microsoft/Windows/Start Menu/Programs/JetClash.lnk"
    desktop = Path(os.environ["PUBLIC"]) / "Desktop/JetClash.lnk"
    require(not any(os.path.lexists(p) for p in (root, menu, desktop))
            and not registry(UNINSTALL) and not registry(SERVICE), "Existing JetClash installation")
    with tempfile.TemporaryDirectory() as tmp:
        other = Path(tmp) / "untrusted"
        run(setup, f"/DIR={other}", rejected=True)
        require(not other.exists() and not root.exists(), "Setup accepted a custom path")
    root.mkdir()
    marker = root / "keep.txt"
    marker.write_bytes(b"manual installation")
    run(setup, rejected=True)
    require(list(root.iterdir()) == [marker] and marker.read_bytes() == b"manual installation",
            "Overwrote an unmanaged directory")
    marker.unlink()
    root.rmdir()
    print("PASS custom path and unmanaged folder refused", flush=True)
    if previous:
        old_setup, old_app, old_version = previous
        run(old_setup, "/TASKS=desktopicon", "/LANG=zh")
        verify_installed(root, old_app, old_version, desktop, menu)
        marker.write_bytes(b"preserve me")
        run(setup, "/LANG=en")
        run(old_setup, rejected=True)
        require(marker.read_bytes() == b"preserve me", "Lost user file during upgrade")
        print("PASS upgrade and downgrade protection", flush=True)
    else:
        if preview:
            preview.mkdir()
            subprocess.run(["pwsh.exe", "-NoProfile", "-NonInteractive",
                            "-File", ROOT / "scripts/ci-windows-wizard.ps1",
                            "-Setup", setup, "-Output", preview], check=True, timeout=210)
        else:
            run(setup)
        require(menu.exists() and not desktop.exists(), "Desktop shortcut must be opt-in")
        marker.write_bytes(b"preserve me")
        run(setup, "/TASKS=desktopicon")
    verify_installed(root, app, version, desktop, menu)
    (root / ".portable").touch()
    run(setup, rejected=True)
    (root / ".portable").unlink()
    with (root / "jetclash.exe").open("rb"):
        run(setup, rejected=True)
    with tempfile.TemporaryDirectory() as tmp:
        assets = root / "assets"
        original = root / "saved-assets"
        assets.rename(original)
        subprocess.run(["cmd.exe", "/d", "/c", "mklink", "/J", assets, tmp], check=True)
        run(setup, rejected=True)
        require(not list(Path(tmp).iterdir()), "Setup followed a directory junction")
        assets.rmdir()
        original.rename(assets)
    (root / "JetClash.svg").unlink()
    run(setup)
    verify_installed(root, app, version, desktop, menu)
    print("PASS portable, junction and in-use guards, repair, remembered shortcut", flush=True)
    # No real service registration or network state is needed for this check.
    recovery = root / "service-data"
    recovery.mkdir()
    run(root / "unins000.exe", "/LANG=en", keep_service=True)
    require((root / "jetclash.exe").is_file() and recovery.is_dir() and registry(UNINSTALL),
            "Removed an installation with outstanding service data")
    recovery.rmdir()
    print("PASS uninstall blocked with remaining TUN service data", flush=True)
    run(root / "unins000.exe")
    # Inno's temporary uninstaller can briefly outlive the parent process.
    deadline = time.monotonic() + 10
    while list(root.glob("unins*")) and time.monotonic() < deadline:
        time.sleep(0.1)
    require(not registry(UNINSTALL) and not registry(SERVICE) and not desktop.exists() and not menu.exists()
            and list(root.iterdir()) == [marker] and marker.read_bytes() == b"preserve me",
            "Unexpected leftovers or user data loss on uninstall")
    marker.unlink()
    root.rmdir()
    print("PASS clean uninstall preserves unrelated files and leaves no service", flush=True)


def rehearsal():
    guard()
    dist = ROOT / "dist"
    dist.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        old, current = FIXTURES
        first, second = (fixture(work, v) for v in (old, current))
        before = W["build"](first, old, work, work)
        after = W["build"](second, current, dist, work)
        exercise(after, second.parent / W["STEM"], current, (before, first.parent / W["STEM"], old))
        exercise(after, second.parent / W["STEM"], current, preview=dist / "wizard")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rehearsal", action="store_true", help="Use two digest-pinned published ZIPs")
    if parser.parse_args().rehearsal:
        rehearsal()
    else:
        dist = ROOT / "dist"
        exercise(dist / W["filename"](W["VERSION"]), dist / W["STEM"], W["VERSION"])
