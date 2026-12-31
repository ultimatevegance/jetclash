"""Manual installation fixture for disposable GitHub-hosted VMs only.

The helper is a normal release build. The installed and window scopes use the
packaged desktop with an external coordinator. Other scopes authorize a libtest client.
Neither test binaries nor grants leave the VM.
"""

import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import runpy
import shutil
import stat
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
CANDIDATE = "JETCLASH_TEST_CANDIDATE_SHA256"
SERVICE_SOURCE = "JETCLASH_TEST_SERVICE_SOURCE"
SERVICE_MANIFEST = "JETCLASH_TEST_SERVICE_SHA256"


def service_manifest():
    source = os.environ.get(SERVICE_SOURCE, "")
    digest = os.environ.get(SERVICE_MANIFEST, "")
    if not source and not digest:
        return None
    selected = re.fullmatch(r"[1-9][0-9]*:[1-9][0-9]*:([0-9a-f]{64})", source)
    if (not selected or selected[1] != digest or CANDIDATE in os.environ
            or os.environ.get("JETCLASH_TEST_SCOPE") not in ("service", "adapter", "resolver", "desktop", "takeover")):
        raise ValueError("Expected the selected service candidate and its original manifest")
    return digest


def guard():
    service_manifest()
    target = os.environ.get("NATIVE_TARGET")
    revision = os.environ.get("GITHUB_SHA", "")
    scope = os.environ.get("JETCLASH_TEST_SCOPE")
    if not (os.environ.get("GITHUB_ACTIONS") == "true"
            and os.environ.get("GITHUB_EVENT_NAME") == "workflow_dispatch"
            and os.environ.get("GITHUB_REPOSITORY") == "ultimatevegance/jetclash"
            and os.environ.get("GITHUB_REF") in ("refs/heads/feat/authorized-tun", "refs/heads/main")
            and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
            and (scope in ("service", "adapter", "resolver", "desktop", "takeover", "installed")
                 or (scope == "window" and sys.platform == "win32"))
            and (CANDIDATE not in os.environ or (scope in ("installed", "window")
                 and re.fullmatch("[0-9a-f]{64}", os.environ[CANDIDATE])))
            and os.environ.get("JETCLASH_TEST_TAKEOVER", "") == (revision if scope == "takeover" else "")
            and TARGETS.get(target) == (sys.platform, os.environ.get("RUNNER_OS"))
            and os.environ.get("CARGO_NET_OFFLINE") == "true"
            and re.fullmatch("[0-9a-f]{40}", revision)
            and os.environ.get("JETCLASH_SERVICE_CI") == revision):
        raise ValueError("Service tests require a manual run on a disposable hosted VM")
    return target


def client(service, mac, generation, *, worker=False, core_pin=None, packaged=None):
    env = os.environ.copy()
    for key in (PKG["LOCAL_MODE"], PKG["CORE_PIN"], PKG["SERVICE_PIN"],
                "JETCLASH_TEST_GENERATION", "JETCLASH_TEST_DESKTOP"):
        env.pop(key, None)
    scope = env.get("JETCLASH_TEST_SCOPE")
    if (packaged is not None) != (scope in ("installed", "window")):
        raise ValueError("Packaged desktop required only for the installed or window scope")
    if packaged is not None:
        allowed = (None,) if scope == "window" else ("previous", "upgrade")
        if worker or core_pin is not None or generation not in allowed:
            raise ValueError("Invalid package coordinator build")
        env["JETCLASH_TEST_DESKTOP"] = PKG["digest"](packaged)
    if generation is not None:
        env["JETCLASH_TEST_GENERATION"] = generation
    if mac:
        env[PKG["LOCAL_MODE"]] = "local"
        env["MACOSX_DEPLOYMENT_TARGET"] = "13.0"
    pin = "jetclash-service:" + PKG["digest"](service)
    env[PKG["SERVICE_PIN"]] = pin
    command = ["cargo", "test", "--locked", "--no-run", "--message-format=json-render-diagnostics"]
    if worker:
        if (os.environ.get("JETCLASH_TEST_SCOPE") != "desktop" or generation is not None
                or mac != bool(core_pin)):
            raise ValueError("Invalid desktop client build")
        if mac:
            env[PKG["CORE_PIN"]] = core_pin
        name = "tun_desktop"
        command.extend(["--test", name])
    else:
        name = "jetclash_tun"
        command.extend(["--manifest-path", "crates/tun/Cargo.toml", "--target-dir", "target", "--lib"])
    artifacts = []
    for line in subprocess.check_output(command, env=env).splitlines():
        item = json.loads(line)
        if (item["reason"] == "compiler-artifact" and item.get("executable")
                and item["target"]["name"] == name and item["profile"]["test"]
                and "ui-driver" not in item["features"]):
            artifacts.append(Path(item["executable"]))
    if (len(artifacts) != 1 or not PKG["contains_pin"](artifacts[0], pin)
            or (packaged is not None and not PKG["contains_pin"](artifacts[0], env["JETCLASH_TEST_DESKTOP"]))
            or (core_pin and not PKG["contains_pin"](artifacts[0], core_pin))):
        raise ValueError("Expected one test executable bound to the sealed programs")
    return artifacts[0]


def service_from_zip(tmp, mac):
    """Extract the original application separately. Never stage its desktop as a test driver."""
    target = guard()
    if not service_manifest() or mac != (sys.platform == "darwin"):
        raise ValueError("Expected a native service candidate")
    verify = runpy.run_path(str(ROOT / "scripts/verify-package.py"))
    system = "macos" if mac else "windows"
    arch = "arm64" if target.startswith("aarch64-") else "x86_64"
    archive = ROOT / "candidate" / PKG["package_name"](system, arch)
    digest = candidate_digests()[archive.name]
    dest = tmp / "verified"
    dest.mkdir()
    original = verify["unpack_candidate"](archive, digest, dest, system, arch, target)
    print(f"Service source {archive.name} SHA-256: {digest}", flush=True)
    return original


def stage(app, mac, generation=None, *, original=None):
    if (original is not None) != (service_manifest() is not None and generation != "previous"):
        raise ValueError("Missing or unexpected original service package")
    files = app / "Contents/MacOS" if mac else app
    data = app / "Contents/Resources/engines" if mac else app / "engines"
    ext = "" if mac else ".exe"
    core = (files if mac else data) / ("mihomo" + ext)
    service = files / ("jetclash-service" + ext)
    desktop = files / ("jetclash" + ext)
    databases = [data / name for name in PKG["DATA"]]
    if original is not None:
        # Only the client is a libtest fixture. Keep the exact signed Mach-O
        # or PE files, core and databases from the reviewed distribution.
        for path in (service, core, *databases):
            PKG["copy"](original / path.relative_to(app), path, path in (service, core))
    else:
        for path in (*databases, core):
            PKG["copy"](ROOT / "engines" / path.name, path, path == core)
    pin = None
    if mac:
        sign = ["/usr/bin/codesign", "--force", "--sign", "-", "--options", "runtime", "--timestamp=none"]
        upstream = PKG["digest"](ROOT / "engines" / core.name)
        if original is None:
            subprocess.run([*sign, "--identifier", PKG["APP_ID"] + ".mihomo", core], check=True)
        pin = f"jetclash-mihomo:{upstream}:{PKG['digest'](core)}"
        if original is None:
            PKG["copy"](PKG["build"](False, "macos", pin, service=True, local=True), service, True)
            subprocess.run([*sign, "--identifier", PKG["TUN_ID"], service], check=True)
    elif original is None:
        PKG["copy"](PKG["build"](False, "windows", service=True), service, True)
    worker = os.environ["JETCLASH_TEST_SCOPE"] == "desktop"
    binary = client(service, mac, generation, worker=worker, core_pin=pin if worker else None)
    PKG["copy"](binary, desktop, True)
    if mac:
        info = {"CFBundleExecutable": "jetclash", "CFBundleIdentifier": PKG["APP_ID"],
                "CFBundlePackageType": "APPL", "CFBundleVersion": "2" if generation == "upgrade" else "1",
                "CFBundleName": "JetClash"}
        (app / "Contents/Info.plist").write_bytes(plistlib.dumps(info))
        subprocess.run([*sign, app], check=True)
        PKG["check_signatures"](app)
    if original is not None:
        for path in (service, core, *databases):
            if PKG["digest"](path) != PKG["digest"](original / path.relative_to(app)):
                raise ValueError("Service, core or database differs from the candidate")
        print("Tested Mihomo SHA-256:", PKG["digest"](core), flush=True)
    print("Tested helper SHA-256:", PKG["digest"](service), flush=True)
    # The separate coordinator stays outside the application. Only the
    # standard user's Worker client may receive or use a service grant.
    if worker:
        return client(service, mac, generation)
    return desktop.relative_to(app)


def check_result(result, generation=None):
    # A mistyped exact test filter otherwise returns success with zero tests.
    summaries = [s for s in result.stdout.splitlines() if s.startswith("test result:")]
    if result.returncode or len(summaries) != 1 or not summaries[0].startswith("test result: ok. 1 passed; 0 failed;"):
        raise ValueError("The selected lifecycle test did not pass")
    scope = os.environ.get("JETCLASH_TEST_SCOPE")
    reports = [re.sub(r"^test [^ ]+ \.\.\. ", "", line) for line in result.stdout.splitlines()]
    takeovers = [s for s in reports if s.startswith("PASS: default routes:")]
    if scope == "takeover":
        expected = [
            "PASS: default routes: mixed dual-stack, system DNS, TCP/UDP via loopback and recovery",
            "PASS: default routes: strict mixed dual-stack, system DNS, TCP/UDP via loopback and recovery",
        ]
        removed = ("removed service and private workspace" if sys.platform == "win32"
                   else "unregistered and removed service, assets and journals")
        allowed = ["PASS: " + message for message in (
            ("protected installation and elevated desktop rejected",
             "LocalSystem, medium-integrity desktop, protected ACL and authenticated pipe",
             "foreign account and obsolete desktop grant rejected",
             "demand start, disabled service core, busy repair rejected and clean stop")
            if sys.platform == "win32" else
            ("expired installation rejected before registration",
             "unapproved desktop rejected before installation",
             "protected install, system consent, demand start and mutual XPC",
             "unexpected ACL blocked use and replacement of the grant",
             "disabled service core, maintenance exclusion and clean stop")
        )]
        repair = ("verified repair via installed maintenance helper" if sys.platform == "win32"
                  else "repaired generation")
        allowed.extend([*expected, "PASS: " + repair, "PASS: " + removed])
        if (generation is not None or sys.platform not in ("win32", "darwin")
                or [s for s in reports if s.startswith("PASS: ")] != allowed):
            raise ValueError("Incomplete takeover results")
        return
    if takeovers:
        raise ValueError("Unexpected VM default route test")
    if scope == "window":
        expected = [
            "hidden packaged desktop routed loopback traffic",
            "second launch showed the primary native window and kept the ordinary proxy",
            "forced exit released the runtime file, lock and listeners",
            "relaunch replaced the stale launch record and restored loopback traffic",
            "normal quit saved window size and removed the launch record and runtime file",
        ]
        if sys.platform == "win32":
            expected.insert(0, "headless launch rejected, window size preserved and startup cleaned up")
        if (generation is not None or [s for s in reports if s.startswith("PASS: ")]
                != ["PASS: " + s for s in expected]):
            raise ValueError("Incomplete packaged window results")
        return
    if scope == "installed":
        expected = {
            "previous": [
                "first package verified its service and ordinary core",
                "first package left an idle registration for replacement",
            ],
            "upgrade": [
                "upgraded desktop rejected the old grant and required repair",
                "upgraded package verified the replacement service and ordinary core",
                "upgraded desktop verified service removal",
                "fresh installation of the new package verified service and ordinary core",
                "service, authorization and private workspace removed",
            ],
        }
        if (generation not in expected or [s for s in reports if s.startswith("PASS: ")]
                != ["PASS: " + s for s in expected[generation]]):
            raise ValueError("Incomplete installed package results")
        return
    if scope == "desktop":
        expected = [
            "stale and unapproved requests preserved the ordinary proxy",
            "Worker switched to a private service controller on the same mixed port",
            "Worker preserved the selected proxy and adapter across a rule reload",
            "explicit disable returned the same port and selection to ordinary Mihomo",
            "quitting an active session and reopening started only ordinary Mihomo",
            "lost Worker blocked automatic restart and maintenance until explicit recovery",
            "desktop test exited and service removal was verified",
        ]
        if (generation is not None or [s for s in reports if s.startswith("PASS: ")]
                != ["PASS: " + s for s in expected]):
            raise ValueError("Incomplete desktop results")
        return
    if scope not in ("service", "adapter", "resolver"):
        raise ValueError("Unexpected service test scope")
    if scope == "service":
        required = {
            "previous": ["previous generation idle and registered for upgrade"],
            "upgrade": ["upgrade rejected stale authorization and bound both new binaries",
                        "grant revocation stopped the core and retired the lease",
                        "explicit repair restored an interrupted registration"],
        }
        if sys.platform == "win32":
            required["upgrade"].append("failed demand start preserved the owner lock and registration")
            required["upgrade"].append(
                "transient image lock cleared and persistent database lock required explicit recovery")
        if sys.platform == "darwin":
            required["upgrade"].extend([
                "maintenance and owner locks blocked repair and removal",
                "failed uninstall restored the previous grant, job and service",
            ])
        if generation not in required:
            raise ValueError("Missing service generation")
        for report in required[generation]:
            if reports.count("PASS: " + report) != 1:
                raise ValueError("Incomplete service results: " + report)
    if scope in ("adapter", "resolver"):
        for report in (f"isolated {scope} matrix",
                        "desktop termination and explicit recovery, armed=false",
                        "desktop termination and explicit recovery, armed=true",
                        "Core termination and verified cleanup",
                        "Service termination and verified cleanup"):
            if result.stdout.splitlines().count("PASS: " + report) != 1:
                raise ValueError(f"Incomplete {scope} results: " + report)
        cases = {
            "adapter": [("mixed", False, False, False, "disabled"),
                        ("mixed", True, False, False, "disabled"),
                        ("gvisor", True, True, False, "disabled"),
                        ("system", True, True, True, "disabled"),
                        ("mips", True, True, False, "disabled")],
            "resolver": [("mixed", True, False, False, ""),
                         ("mixed", True, True, True, "hijack"),
                         ("mixed", True, False, False, "native")],
        }[scope]
        expected = [
            f'PASS: Case {{ stack: "{stack}", auto: {json.dumps(auto)}, ipv6: {json.dumps(v6)}, '
            f'strict: {json.dumps(strict)}, dns: "{dns}" }}'
            for stack, auto, v6, strict, dns in cases
        ]
        lines = result.stdout.splitlines()
        if sorted(line for line in lines if line.startswith("PASS: Case ")) != sorted(expected):
            raise ValueError(f"Incomplete {scope} results: adapter settings")
        expected = [
            f"PASS: {stack} IPv{family} TCP/UDP loopback SOCKS, chain, DOMAIN, PROCESS-NAME and PROCESS-PATH"
            for stack, auto, v6, _, dns in cases if auto and dns == "disabled"
            for family in ((4, 6) if v6 else (4,))
        ]
        if sorted(line for line in lines if "TCP/UDP loopback" in line) != sorted(expected):
            raise ValueError(f"Incomplete {scope} results: application traffic")
        for report in ("unreadable Wintun proof blocked cleanup and maintenance until explicit retry",
                       "missing and mismatched Wintun proof preserved the device and blocked new sessions"):
            if lines.count("PASS: " + report) != int(sys.platform == "win32" and scope == "adapter"):
                raise ValueError(f"Incomplete {scope} results: Wintun recovery")


def baseline(mac):
    """Keep network settings in memory. Only report the groups that differ."""
    if mac:
        def read(*command):
            return subprocess.check_output(command, timeout=10, stderr=subprocess.DEVNULL)

        routes = read("/usr/sbin/netstat", "-rn").splitlines()
        return {
            "system proxy": read("/usr/sbin/scutil", "--proxy"),
            "system DNS": read("/usr/sbin/scutil", "--dns"),
            "interfaces": sorted(read("/sbin/ifconfig", "-l").split()),
            "default routes": sorted(row.split()[:4] for row in routes if row.startswith(b"default ")),
        }
    script = r"""
$ErrorActionPreference = 'Stop'
$proxy = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
$fw = (New-Object -ComObject HNetCfg.FwPolicy2).Rules
[ordered]@{
    Proxy = @($proxy.ProxyEnable, $proxy.ProxyServer, $proxy.ProxyOverride, $proxy.AutoConfigURL)
    DNS = @(Get-DnsClientServerAddress | ForEach-Object {
        "$($_.InterfaceIndex) $($_.AddressFamily) $($_.ServerAddresses -join ',')"
    } | Sort-Object)
    Interfaces = @(Get-NetAdapter -IncludeHidden | ForEach-Object {
        "$($_.InterfaceGuid) $($_.InterfaceIndex)"
    } | Sort-Object)
    Routes = @(Get-NetRoute -PolicyStore ActiveStore | Where-Object {
        $_.DestinationPrefix -in '0.0.0.0/0','::/0' -or $_.NextHop -in '198.18.0.2','fdfe:dcba:9876::2'
    } | ForEach-Object {
        "$($_.DestinationPrefix) $($_.NextHop) $($_.InterfaceIndex) $($_.RouteMetric)"
    } | Sort-Object)
    Firewall = @($fw | Where-Object { $_.Name -like 'sing-tun (*)' } |
        ForEach-Object { "$($_.Name) $($_.ApplicationName) $($_.Enabled)" } | Sort-Object)
} | ConvertTo-Json -Compress
"""
    return json.loads(subprocess.check_output(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
        timeout=60, stderr=subprocess.DEVNULL))


def restored(before, after, *, local=False):
    changed = sorted(key for key in before.keys() | after.keys() if before.get(key) != after.get(key))
    host = "Local" if local else "VM"
    if changed:
        raise ValueError(f"Changed {host} state: " + ", ".join(changed))
    print(f"PASS: {host} proxy, DNS, interface and routing baseline restored", flush=True)


def replace_build(install, previous, upgrade, mac):
    """Replace only known fixture files, preserving the existing OS grant and journals."""
    prefix = Path("Contents/MacOS") if mac else Path()
    suffix = "" if mac else ".exe"
    programs = {prefix / (name + suffix) for name in ("jetclash", "jetclash-service")}
    changed = set()
    files = {p.relative_to(previous) for p in previous.rglob("*") if p.is_file()}
    if files != {p.relative_to(upgrade) for p in upgrade.rglob("*") if p.is_file()}:
        raise ValueError("Unexpected upgrade contents")
    for file in files:
        old, new, dest = previous / file, upgrade / file, install / file
        if (any(p.is_symlink() or not p.is_file() for p in (old, new, dest))
                or dest.resolve() != install.resolve() / file
                or PKG["digest"](old) != PKG["digest"](dest)):
            raise ValueError("Installation changed during the upgrade test")
        if PKG["digest"](new) != PKG["digest"](old):
            changed.add(file)
    allowed = programs | ({Path("Contents/Info.plist"), Path("Contents/_CodeSignature/CodeResources")}
                          if mac else set())
    if not programs <= changed <= allowed:
        raise ValueError("Expected two different client and service generations with identical assets")
    for file in sorted(changed):
        dest = install / file
        # Create beside the destination to inherit its ACL. Never copy locks
        # or the service-data directory into or out of Program Files.
        with tempfile.NamedTemporaryFile(dir=dest.parent, delete=False) as tmp:
            staged = Path(tmp.name)
        try:
            PKG["copy"](upgrade / file, staged, file in programs)
            staged.replace(dest)
        finally:
            staged.unlink(missing_ok=True)
        if PKG["digest"](dest) != PKG["digest"](upgrade / file):
            raise ValueError("Unexpected installed file after upgrade")
    if mac:
        PKG["check_signatures"](install)


def exercise(executable, test, before, mac, generation, *, cwd=None):
    env = os.environ.copy()
    if env["JETCLASH_TEST_SCOPE"] == "installed":
        if generation not in ("previous", "upgrade") or not test.endswith("::package::installed_package"):
            raise ValueError("Expected a package coordinator")
        env["JETCLASH_TEST_GENERATION"] = generation
    if env["JETCLASH_TEST_SCOPE"] == "window":
        expected = ("runner::window::macos::packaged_window" if mac
                    else "windows::scm::runner::window::packaged_window")
        if generation is not None or test != expected or mac != (cwd is not None):
            raise ValueError("Expected the packaged window test")
    try:
        result = subprocess.run([executable, "--ignored", "--exact", test, "--nocapture",
                                 "--test-threads=1", "--color=never"], timeout=420, text=True,
                                encoding="utf-8", errors="replace", stdout=subprocess.PIPE, env=env, cwd=cwd)
        print(result.stdout, end="")
    finally:
        restored(before, baseline(mac), local=cwd is not None)
    check_result(result, generation)


def package_env(generation):
    """Build ordinary distribution binaries, without any of the fixture flags."""
    if generation not in ("previous", "upgrade", "window") or "CARGO_PROFILE_RELEASE_OPT_LEVEL" in os.environ:
        raise ValueError("Unexpected package generation or build override")
    env = {k: v for k, v in os.environ.items() if not k.startswith("JETCLASH_")}
    if generation == "previous":
        env["CARGO_PROFILE_RELEASE_OPT_LEVEL"] = "2"
    return env


def candidate_digests():
    """Only the complete assembly selected for this guest."""
    guard()
    release = runpy.run_path(str(ROOT / "scripts/release-assets.py"))
    folder = ROOT / "candidate"
    manifest = folder / release["SUMS"]
    expected = service_manifest() or os.environ[CANDIDATE]
    if release["verify"](folder, release["ASSETS"]) != expected:
        raise ValueError("Candidate manifest changed in transit")
    data = manifest.read_bytes()
    if hashlib.sha256(data).hexdigest() != expected:
        raise ValueError("Candidate manifest changed after verification")
    return {name: digest for digest, name in (
        line.split("  ") for line in data.decode("ascii").splitlines())}


def packaged(tmp, generation, target, mac):
    """Only the contents of the verified archive will enter the installation."""
    scope = "window" if generation == "window" else "installed"
    if guard() != target or os.environ["JETCLASH_TEST_SCOPE"] != scope:
        raise ValueError("Not an installed package run")
    env = package_env(generation)
    system = "macos" if mac else "windows"
    arch = "arm64" if target.startswith("aarch64-") else "x86_64"
    # In a candidate run only the previous generation is built here. Never
    # substitute a rebuild for a missing, changed or invalid release archive.
    candidate = CANDIDATE in os.environ and generation != "previous"
    dist = ROOT / ("candidate" if candidate else "dist")
    archive = dist / PKG["package_name"](system, arch)
    smoke = runpy.run_path(str(ROOT / "scripts/smoke-package.py"))
    verify = smoke["VERIFY"]
    extracted = tmp / generation
    extracted.mkdir()
    if candidate:
        expected = candidate_digests()
        digest = expected[archive.name]
        app = verify["unpack_candidate"](archive, digest, extracted, system, arch, target)
    else:
        subprocess.run([sys.executable, "-I", "scripts/package-jetclash.py"], check=True, env=env)
        staged = verify["verify"](dist, system, arch, target, release=mac)
        digest = PKG["digest"](archive)
        verify["check_zip"](staged, archive, extract_to=extracted)
        app = extracted / staged.name
    smoke["check_copy"](extracted, system, arch, target, archive)
    if generation == "upgrade" and mac:
        dmg = runpy.run_path(str(ROOT / "scripts/package-dmg.py"))
        if candidate:
            image = archive.with_suffix(".dmg")
            if PKG["digest"](image) != expected[image.name]:
                raise ValueError("Candidate image changed in transit")
            dmg["verify_image"](image, app, archive, system, arch, target)
        else:
            image = dmg["build"](dist, system, arch, target)
        print(f"{image.name} SHA-256: {PKG['digest'](image)}", flush=True)
    verify["check_zip"](app, archive)
    if digest != PKG["digest"](archive):
        raise ValueError("Archive changed during package verification")
    print(f"{generation} {archive.name} SHA-256: {digest}", flush=True)
    files = app / "Contents/MacOS" if mac else app
    ext = "" if mac else ".exe"
    desktop, service = (files / (name + ext) for name in ("jetclash", "jetclash-service"))
    for file in (desktop, service):
        for marker in ("JETCLASH_SERVICE_CI", "JETCLASH_TEST_", "::runner::package::installed_package",
                       "::window::packaged_window", "::window::macos::packaged_window"):
            if PKG["contains_pin"](file, marker):
                raise ValueError("Unexpected test fixture in a packaged executable")
        print(f"{generation} {file.name} SHA-256: {PKG['digest'](file)}", flush=True)
    binary = client(service, mac, None if scope == "window" else generation, packaged=desktop)
    if not binary.resolve().is_relative_to((ROOT / "target").resolve()):
        raise ValueError("Expected a separate package coordinator")
    # Cargo can reuse this path for the next coordinator. Keep each copy
    # outside the ZIP tree and never re-sign an installed executable.
    coordinator = tmp / (generation + "-coordinator" + ext)
    PKG["copy"](binary, coordinator, True)
    return app, coordinator


def check_copy(source, install, *, journal=False):
    """Allow only the known Windows owner lock between the two transactions."""
    def snapshot(root, allow_owner):
        files = {}
        pending = [root]
        owner = False
        while pending:
            path = pending.pop()
            entry = path.lstat()
            relative = path.relative_to(root)
            if (stat.S_ISLNK(entry.st_mode)
                    or getattr(entry, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
                raise ValueError("Unexpected link in installation")
            if stat.S_ISDIR(entry.st_mode):
                pending.extend(path.iterdir())
                if not (allow_owner and relative == Path("service-data")):
                    files[relative] = None
                continue
            if path == root or not stat.S_ISREG(entry.st_mode):
                raise ValueError("Unexpected package entry")
            if allow_owner and relative == Path("service-data/owner"):
                owner = True
                continue
            if entry.st_nlink != 1:
                raise ValueError("Unexpected link in installation")
            files[relative] = stat.S_IMODE(entry.st_mode), PKG["digest"](path)
        if allow_owner and not owner:
            raise ValueError("Missing service owner lock")
        return files
    if snapshot(source, False) != snapshot(install, journal):
        raise ValueError("Installed package differs from the verified ZIP")


def installed_packages(tmp, target, mac, install, test):
    if guard() != target or os.environ["JETCLASH_TEST_SCOPE"] != "installed":
        raise ValueError("Expected the isolated package scope")
    if os.path.lexists(ROOT / "dist") or os.path.lexists(install):
        raise ValueError("Expected a clean workspace and no installation")
    previous, first = packaged(tmp, "previous", target, mac)
    # Release dependencies for two optimization levels can exhaust a hosted
    # VM's disk. The first verified package and coordinator are outside target.
    subprocess.run(["cargo", "clean", "--locked", "--profile", "release"], check=True)
    current, second = packaged(tmp, "upgrade", target, mac)
    test = test.removesuffix("installed_service") + "package::installed_package"
    shutil.copytree(previous, install, copy_function=shutil.copy)
    check_copy(previous, install)
    before = baseline(mac)
    exercise(first, test, before, mac, "previous")
    check_copy(previous, install, journal=not mac)
    replace_build(install, previous, current, mac)
    check_copy(current, install, journal=not mac)
    exercise(second, test, before, mac, "upgrade")
    check_copy(current, install)
    shutil.rmtree(install)
    print("PASS: installed bytes matched both verified archives", flush=True)


def windows_window(tmp, target, install):
    if (guard() != target or os.environ["JETCLASH_TEST_SCOPE"] != "window"
            or target != "x86_64-pc-windows-msvc" or os.path.lexists(install)
            or os.path.lexists(ROOT / "dist")):
        raise ValueError("Expected a clean Windows package test VM")
    source, coordinator = packaged(tmp, "window", target, False)
    shutil.copytree(source, install, copy_function=shutil.copy)
    check_copy(source, install)
    exercise(coordinator, "windows::scm::runner::window::packaged_window", baseline(False), False, None)
    check_copy(source, install)
    shutil.rmtree(install)
    print("PASS: window test left the verified package unchanged", flush=True)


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
    selected = service_manifest()
    if CANDIDATE in os.environ or selected:
        candidate_digests()
    elif os.path.lexists(ROOT / "candidate"):
        raise ValueError("An assembled candidate requires the original manifest SHA-256")
    with tempfile.TemporaryDirectory(prefix="service-ci-") as tmp:
        scope = os.environ["JETCLASH_TEST_SCOPE"]
        if scope in ("installed", "window"):
            if scope == "window":
                windows_window(Path(tmp), target, install)
            else:
                installed_packages(Path(tmp), target, mac, install, test)
            if CANDIDATE in os.environ:
                candidate_digests()
                print("PASS: tested assembled SHA256SUMS.txt", os.environ[CANDIDATE], flush=True)
            return
        app = Path(tmp) / "current" / install.name
        original = service_from_zip(Path(tmp), mac) if selected else None
        upgrading = os.environ["JETCLASH_TEST_SCOPE"] == "service"
        if upgrading:
            # Two distinct optimized builds from this same checked-out SHA.
            # The real helper has no test switches or generation markers.
            previous = Path(tmp) / "previous" / install.name
            key = "CARGO_PROFILE_RELEASE_OPT_LEVEL"
            if key in os.environ:
                raise ValueError("Unexpected release build override")
            os.environ[key] = "2"
            try:
                old = stage(previous, mac, "previous")
            finally:
                del os.environ[key]
        generation = "upgrade" if upgrading else None
        executable = stage(app, mac, generation, original=original)
        # Copy into a newly created tree, inheriting the destination ACL.
        # On failure leave ambiguous state to VM disposal; no forced cleanup.
        shutil.copytree(previous if upgrading else app, install, copy_function=shutil.copy)
        before = baseline(mac)
        if upgrading:
            exercise(install / old, test, before, mac, "previous")
            replace_build(install, previous, app, mac)
        if selected:
            check_copy(app, install, journal=upgrading and not mac)
        if os.environ["JETCLASH_TEST_SCOPE"] == "desktop":
            if not executable.resolve().is_relative_to((ROOT / "target").resolve()):
                raise ValueError("Expected a separate desktop test coordinator")
            test = test.removesuffix("installed_service") + "installed_desktop"
        else:
            executable = install / executable
        exercise(executable, test, before, mac, generation)
        if selected:
            check_copy(app, install)
            candidate_digests()
        shutil.rmtree(install)
        if selected:
            print("PASS: tested bundled service, core and databases from SHA256SUMS.txt", selected, flush=True)


if __name__ == "__main__":
    main()
