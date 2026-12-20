"""Native runner checks and Cargo commands shared by CI and packaging."""

import argparse
import os
from pathlib import Path
import runpy
import subprocess
import sys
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
    if len(set(paths)) != 8 or len(paths) != 8:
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


def real_core():
    names = [
        "rules::tests::library_real_core_preserves_last_known_good_rules_on_failure",
        "rules::tests::library_stops_uncommitted_rules_when_the_rollback_file_cannot_be_restored",
        "runtime::mihomo::tests::quarantined_stop_retries_process_even_if_proxy_restore_fails",
        "runtime::mihomo::tests::udp_staging_conflict_preserves_the_first_live_flow",
        "runtime::mihomo::routing::tests::forwarding_waits_for_mode_and_selection_commits",
        "runtime::mihomo::routing::tests::nested_selection_commits_once_and_restores_dashboard_choices",
        "runtime::mihomo::dns::tests::listener_changes_replace_the_child_and_failed_saves_restore_both_sockets",
    ]
    # libtest exits successfully even when an exact filter selects zero tests.
    command = ["cargo", "test", "--locked", "--all-features", "--lib", "--",
               "--ignored", "--exact", *names, "--test-threads=1", "--format=pretty", "--color=never"]
    result = subprocess.run(command, check=True, stdout=subprocess.PIPE, text=True,
                            encoding="utf-8", errors="replace")
    print(result.stdout, end="")
    for name in names:
        if f"test {name} ... ok" not in result.stdout.splitlines():
            raise ValueError(f"Missing successful ignored test: {name}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("task", choices=["setup", "crates", "real_core", "mac-headers"],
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
    else:
        real_core()


if __name__ == "__main__":
    main()
