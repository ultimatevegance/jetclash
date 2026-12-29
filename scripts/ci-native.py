"""Native runner checks and Cargo commands shared by CI and packaging."""

import argparse
import os
from pathlib import Path
import plistlib
import runpy
import subprocess
import sys
import tempfile
import tomllib


ROOT = Path(__file__).resolve().parents[1]


def check_host(expected):
    if sys.version_info[:2] != (3, 12) or sys.maxsize <= 2**32:
        raise ValueError("Expected 64-bit Python 3.12")
    native_host(expected)


def native_host(expected=None):
    for key in ("CARGO_TARGET_DIR", "CARGO_BUILD_TARGET", "CARGO_BUILD_TARGET_DIR"):
        if key in os.environ:
            raise ValueError(f"Unexpected Cargo override: {key}")
    python = runpy.run_path("scripts/prepare-engines.py")["native_target"]()
    rust = runpy.run_path("scripts/package-jetclash.py")["host"]()[0]
    if python != rust or (expected is not None and python != expected):
        raise ValueError(f"Expected {expected or 'matching hosts'}, got Python {python}, rustc {rust}")
    return python


def mac_headers(target):
    subprocess.run(["cargo", "fetch", "--locked", "--target", target], check=True)
    home = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo"))
    sources = list((home / "registry/src").glob("index.crates.io-*/gpui-0.3.0"))
    if len(sources) != 1 or not (sources[0] / "src/gpui.rs").is_file():
        raise ValueError("Missing or ambiguous GPUI 0.3.0 source")
    source = sources[0]
    sibling = source.with_name("gpui")
    if not sibling.exists():
        sibling.symlink_to(source.name, target_is_directory=True)
    if not sibling.is_symlink() or not sibling.samefile(source):
        raise ValueError("Unexpected GPUI shader header path")


def locked_paths():
    # Only direct local packages, excluding nested benchmark/oracle projects.
    deps = tomllib.loads((ROOT / "Cargo.toml").read_text("utf-8"))["dependencies"]
    paths = sorted(d["path"] for d in deps.values() if isinstance(d, dict) and "path" in d)
    if paths != [f"crates/{name}" for name in (
            "backup", "desktop", "diagnostics", "enhance", "i18n", "subscription", "tun", "updates")]:
        raise ValueError("Review independent package coverage")
    for path in [".", *paths]:
        lock = ROOT / path / "Cargo.lock"
        if lock.is_symlink() or not lock.is_file():
            raise ValueError(f"Missing regular lockfile: {lock}")
    return paths


def crates():
    for path in locked_paths():
        manifest = ["--manifest-path", f"{path}/Cargo.toml"]
        # Share dependency artifacts across the independent lockfiles.
        args = [*manifest, "--locked", "--all-features", "--target-dir", "target"]
        subprocess.run(["cargo", "fmt", *manifest, "--", "--check"], check=True)
        subprocess.run(["cargo", "test", *args], check=True)
        subprocess.run(["cargo", "clippy", *args, "--all-targets", "--", "-D", "warnings"],
                       check=True)


def local_signatures(cmd, source, root):
    """Exercise the direct distribution's exact validation on live temporary binaries."""
    app = root / "JetClash.app"
    contents = app / "Contents"
    macos = contents / "MacOS"
    macos.mkdir(parents=True)
    (contents / "Info.plist").write_bytes(plistlib.dumps({
        "CFBundleExecutable": "jetclash", "CFBundleIdentifier": "app.justus.JetClash",
        "CFBundlePackageType": "APPL", "CFBundleVersion": "1",
    }))
    resource = contents / "Resources/probe"
    resource.parent.mkdir()
    resource.write_bytes(b"original")
    binary = macos / "jetclash"
    helper = macos / "jetclash-service"
    subprocess.run([*cmd, "-mmacosx-version-min=13.0", "local-tests.m",
                    "-framework", "Foundation", "-framework", "Security", "-o", binary],
                   cwd=source, check=True)
    helper.write_bytes(binary.read_bytes())
    helper.chmod(0o755)
    sign = ["/usr/bin/codesign", "--force", "--sign", "-", "--timestamp=none"]
    for runtime in (False, True):
        flags = ["--options", "runtime"] if runtime else []
        subprocess.run([*sign, *flags, "--identifier", "app.justus.JetClash.tun", helper], check=True)
        subprocess.run([*sign, *flags, app], check=True)
        for exe in (binary, helper):
            subprocess.run([exe, "accept" if runtime else "reject"], check=True, timeout=15)
    resource.write_bytes(b"changed")
    subprocess.run([binary, "reject"], check=True, timeout=15)
    print("PASS: ad-hoc runtime, nested code, live process, wrong identity and modified resource")


def tun_native():
    """Exercise native helpers and menus without installing or authorizing anything."""
    source = ROOT / "crates/tun/native"
    with tempfile.TemporaryDirectory() as tmp:
        if sys.platform == "darwin":
            binary = Path(tmp) / "tun-tests"
            cmd = ["xcrun", "clang", "-Wall", "-Wextra", "-Werror", "-fobjc-arc", "-fblocks"]
            menu_tests = Path(tmp) / "menu-tests"
            subprocess.run([*cmd, "-mmacosx-version-min=11.0", "menu-tests.m",
                            "-framework", "AppKit", "-o", menu_tests],
                           cwd=ROOT / "crates/desktop/native/macos", check=True)
            subprocess.run([menu_tests], check=True, timeout=15)
            subprocess.run([*cmd, "-mmacosx-version-min=13.0", "-fsyntax-only",
                            ROOT / "packaging/window-observer.m"], check=True)
            subprocess.run([*cmd, "-mmacosx-version-min=13.0", "-fsyntax-only", "daemon.m"],
                           cwd=source / "macos", check=True)
            subprocess.run([*cmd, "-mmacosx-version-min=11.0", "-DJC_TEST_OLD_SDK",
                            "-fsyntax-only", "client.m"], cwd=source / "macos", check=True)
            subprocess.run([*cmd, "-mmacosx-version-min=11.0", "tests.m", "client.m",
                            "-framework", "Foundation", "-framework", "Security",
                            "-framework", "ServiceManagement", "-o", binary],
                           cwd=source / "macos", check=True)
            subprocess.run([binary], cwd=source / "macos", check=True)
            local_signatures(cmd, source / "macos", Path(tmp))
            snapshots = Path(tmp) / "network-tests"
            subprocess.run([*cmd, "-mmacosx-version-min=13.0", "network-tests.m",
                            "-framework", "Foundation", "-framework", "SystemConfiguration",
                            "-o", snapshots], cwd=source / "macos", check=True)
            subprocess.run([snapshots], cwd=source / "macos", check=True, timeout=15)
            transport = Path(tmp) / "xpc-tests"
            subprocess.run([*cmd, "-mmacosx-version-min=13.0", "xpc-tests.m",
                            "-framework", "Foundation", "-framework", "Security",
                            "-framework", "ServiceManagement", "-o", transport],
                           cwd=source / "macos", check=True)
            # The temporary identity is only for anonymous, process-local
            # endpoints. This executable cannot register a job.
            subprocess.run(["/usr/bin/codesign", "--force", "--sign", "-", "--options", "runtime",
                            "--identifier", "app.justus.JetClash", transport], check=True)
            subprocess.run([transport], cwd=source / "macos", check=True, timeout=30)
        elif sys.platform == "linux":
            program = source / "linux/authorize.rs"
            subprocess.run(["rustfmt", "--edition=2024", "--check", program], check=True)
            subprocess.run(["rustc", "--edition=2024", "-Dwarnings", program,
                            "-o", Path(tmp) / "jetclash-tun-authorize"], check=True)
        else:
            raise ValueError("Unsupported native TUN test host")


def ignored_tests(args, names):
    # libtest exits successfully even when an exact filter selects zero tests.
    command = ["cargo", "test", "--locked", "--all-features", *args, "--",
               "--ignored", "--exact", *names, "--test-threads=1", "--format=pretty", "--color=never"]
    try:
        result = subprocess.run(command, check=True, stdout=subprocess.PIPE, text=True,
                                encoding="utf-8", errors="replace")
    except subprocess.CalledProcessError as error:
        # libtest writes its failure details to stdout, too.
        print(error.stdout or "", end="")
        raise
    print(result.stdout, end="")
    for name in names:
        if f"test {name} ... ok" not in result.stdout.splitlines():
            raise ValueError(f"Missing successful ignored test: {name}")


def service_core():
    """No installer, service registration, adapter, firewall or network changes."""
    if sys.platform == "darwin":
        names = [
            "isolated::a_proxy_snapshot_is_filtered_and_replaced_only_by_a_checked_reload",
            "isolated::another_owners_listener_never_completes_a_partial_start",
            "isolated::disabled_start_private_relay_reload_and_stop",
            "isolated::inherited_lock_and_crash_journal_outlive_the_original_supervisor",
            "isolated::inline_outbound_formats_and_same_name_replacements",
            "isolated::partial_reload_revokes_the_session_even_after_http_success",
        ]
    elif sys.platform == "win32":
        names = ["windows::child::tests::suspended_child_inherits_the_lock_and_dies_with_the_job"]
        if os.environ.get("GITHUB_ACTIONS") == "true":
            # These two tests run only on disposable hosted systems. They
            # inspect the current firewall policy without changing any rule.
            names.extend([
                "windows::isolated::clean_runner_passes_read_only_network_preflight",
                "windows::isolated::disabled_core_checks_its_private_pipe_and_listener_before_and_after_reload",
            ])
    else:
        raise ValueError("No service-owned core on this host")
    ignored_tests(["--manifest-path", "crates/tun/Cargo.toml", "--target-dir", "target",
                   "--bin", "jetclash-service"], names)


def real_core():
    names = [
        "rules::tests::library_real_core_preserves_last_known_good_rules_on_failure",
        "rules::tests::library_stops_uncommitted_rules_when_the_rollback_file_cannot_be_restored",
        "runtime::mihomo::tests::quarantined_stop_retries_process_even_if_proxy_restore_fails",
        "runtime::mihomo::tests::udp_staging_conflict_preserves_the_first_live_flow",
        "runtime::mihomo::routing::tests::forwarding_waits_for_mode_and_selection_commits",
        "runtime::mihomo::routing::tests::nested_selection_commits_once_and_restores_dashboard_choices",
        "runtime::mihomo::dns::tests::listener_changes_replace_the_child_and_failed_saves_restore_both_sockets",
        "runtime::mihomo::tunnel::tests::occupied_mixed_port_after_tun_keeps_a_live_core_and_dashboard_route",
        "runtime::mihomo::tunnel::tests::failed_tun_preparation_and_handoff_preserve_proxy_and_live_route",
        "runtime::mihomo::tunnel::tests::missing_cleanup_receipts_survive_process_exit_and_rollback",
        "runtime::mihomo::tunnel::tests::unknown_and_unapproved_tun_can_always_be_revoked",
    ]
    if sys.platform in ("darwin", "win32"):
        names.append("runtime::mihomo::providers::tests::snapshot_reload_preserves_live_choices_or_restores_the_previous_plan")
    ignored_tests(["--lib"], names)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("task", choices=["setup", "crates", "real_core", "service-core", "mac-headers", "tun-native"],
                        help="mac-headers prepares GPUI Metal headers for local macOS builds")
    task = parser.parse_args().task
    os.chdir(ROOT)
    if task == "mac-headers":
        if sys.platform != "darwin" or sys.version_info[:2] < (3, 11) or sys.maxsize <= 2**32:
            parser.error("mac-headers requires macOS and 64-bit Python 3.11+")
        target = native_host()
        if not target.endswith("-apple-darwin"):
            parser.error("Expected a macOS target")
        mac_headers(target)
        return
    target = os.environ["NATIVE_TARGET"]
    check_host(target)
    if task == "setup":
        locked_paths()
        if target.endswith("-apple-darwin"):
            mac_headers(target)
    elif task == "crates":
        crates()
    elif task == "tun-native":
        tun_native()
    elif task == "service-core":
        service_core()
    else:
        real_core()


if __name__ == "__main__":
    main()
