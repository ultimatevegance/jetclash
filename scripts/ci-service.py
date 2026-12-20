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
    scope = os.environ.get("JETCLASH_TEST_SCOPE")
    if not (os.environ.get("GITHUB_ACTIONS") == "true"
            and os.environ.get("GITHUB_EVENT_NAME") == "workflow_dispatch"
            and os.environ.get("GITHUB_REPOSITORY") == "ultimatevegance/jetclash"
            and os.environ.get("GITHUB_REF") in ("refs/heads/feat/authorized-tun", "refs/heads/main")
            and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
            and scope in ("service", "adapter", "resolver", "desktop", "takeover")
            and os.environ.get("JETCLASH_TEST_TAKEOVER", "") == (revision if scope == "takeover" else "")
            and TARGETS.get(target) == (sys.platform, os.environ.get("RUNNER_OS"))
            and os.environ.get("CARGO_NET_OFFLINE") == "true"
            and re.fullmatch("[0-9a-f]{40}", revision)
            and os.environ.get("JETCLASH_SERVICE_CI") == revision):
        raise ValueError("Service tests require a manual run on a disposable hosted VM")
    return target


def client(service, mac, generation, *, worker=False, core_pin=None):
    env = os.environ.copy()
    for key in (PKG["LOCAL_MODE"], PKG["CORE_PIN"], PKG["SERVICE_PIN"], "JETCLASH_TEST_GENERATION"):
        env.pop(key, None)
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
            or (core_pin and not PKG["contains_pin"](artifacts[0], core_pin))):
        raise ValueError("Expected one test client bound to the sealed service")
    return artifacts[0]


def stage(app, mac, generation=None):
    files = app / "Contents/MacOS" if mac else app
    data = app / "Contents/Resources/engines" if mac else app / "engines"
    ext = "" if mac else ".exe"
    core = (files if mac else data) / ("mihomo" + ext)
    service = files / ("jetclash-service" + ext)
    desktop = files / ("jetclash" + ext)
    for name in PKG["DATA"]:
        PKG["copy"](ROOT / "engines" / name, data / name)
    PKG["copy"](ROOT / "engines" / core.name, core, True)
    pin = None
    if mac:
        sign = ["/usr/bin/codesign", "--force", "--sign", "-", "--options", "runtime", "--timestamp=none"]
        upstream = PKG["digest"](core)
        subprocess.run([*sign, "--identifier", PKG["APP_ID"] + ".mihomo", core], check=True)
        pin = f"jetclash-mihomo:{upstream}:{PKG['digest'](core)}"
        PKG["copy"](PKG["build"](False, "macos", pin, service=True, local=True), service, True)
        subprocess.run([*sign, "--identifier", PKG["TUN_ID"], service], check=True)
    else:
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
        raise ValueError("The service lifecycle test did not pass")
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


def restored(before, after):
    changed = sorted(key for key in before.keys() | after.keys() if before.get(key) != after.get(key))
    if changed:
        raise ValueError("Changed VM state: " + ", ".join(changed))
    print("PASS: VM proxy, DNS, interface and routing baseline restored", flush=True)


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


def exercise(executable, test, before, mac, generation):
    try:
        result = subprocess.run([executable, "--ignored", "--exact", test, "--nocapture",
                                 "--test-threads=1", "--color=never"], timeout=420, text=True,
                                encoding="utf-8", errors="replace", stdout=subprocess.PIPE)
        print(result.stdout, end="")
    finally:
        restored(before, baseline(mac))
    check_result(result, generation)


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
        app = Path(tmp) / "current" / install.name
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
        executable = stage(app, mac, generation)
        # Copy into a newly created tree, inheriting the destination ACL.
        # On failure leave ambiguous state to VM disposal; no forced cleanup.
        shutil.copytree(previous if upgrading else app, install, copy_function=shutil.copy)
        before = baseline(mac)
        if upgrading:
            exercise(install / old, test, before, mac, "previous")
            replace_build(install, previous, app, mac)
        if os.environ["JETCLASH_TEST_SCOPE"] == "desktop":
            if not executable.resolve().is_relative_to((ROOT / "target").resolve()):
                raise ValueError("Expected a separate desktop test coordinator")
            test = test.removesuffix("installed_service") + "installed_desktop"
        else:
            executable = install / executable
        exercise(executable, test, before, mac, generation)
        shutil.rmtree(install)


if __name__ == "__main__":
    main()
