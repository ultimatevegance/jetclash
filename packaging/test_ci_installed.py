"""Isolated release-package tests. All executables and OS operations are fixtures."""
import contextlib
import io
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch


S = runpy.run_path(str(Path(__file__).resolve().parents[1] / "scripts/ci-service.py"))
G = S["installed_packages"].__globals__
REPORTS = {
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


def result(reports):
    lines = ["PASS: " + s for s in reports]
    lines[0] = "test fixture ... " + lines[0]
    lines.append("test result: ok. 1 passed; 0 failed; 0 ignored")
    return subprocess.CompletedProcess([], 0, stdout="\n".join(lines))


@patch.dict(os.environ, {"JETCLASH_TEST_SCOPE": "installed"}, clear=True)
class InstalledTests(unittest.TestCase):
    def test_each_generation_requires_all_its_own_reports_in_order(self):
        for generation, reports in REPORTS.items():
            S["check_result"](result(reports), generation)
            for other in (None, "previous", "upgrade"):
                if other != generation:
                    with self.assertRaises(ValueError):
                        S["check_result"](result(reports), other)
            for invalid in [reports[::-1], reports + ["isolated adapter matrix"],
                            reports + ["default routes: unexpected"]]:
                with self.assertRaises(ValueError):
                    S["check_result"](result(invalid), generation)
            for i in range(len(reports)):
                for lines in (reports[:i] + reports[i + 1:], reports[:i + 1] + reports[i:]):
                    with self.assertRaises(ValueError):
                        S["check_result"](result(lines), generation)

    def test_builds_strip_fixture_flags_and_only_the_first_overrides_optimization(self):
        os.environ.update(JETCLASH_SERVICE_CI="a" * 40, JETCLASH_TEST_TAKEOVER="",
                          JETCLASH_PACKAGED_SERVICE="invalid", JETCLASH_TEST_GENERATION="upgrade",
                          CARGO_NET_OFFLINE="true", GPUI_FXC_PATH="sdk")
        clean = {"CARGO_NET_OFFLINE": "true", "GPUI_FXC_PATH": "sdk"}
        self.assertEqual(S["package_env"]("upgrade"), clean)
        self.assertEqual(S["package_env"]("previous"), dict(clean, CARGO_PROFILE_RELEASE_OPT_LEVEL="2"))
        with self.assertRaises(ValueError):
            S["package_env"](None)
        with patch.dict(os.environ, CARGO_PROFILE_RELEASE_OPT_LEVEL="2"), self.assertRaises(ValueError):
            S["package_env"]("upgrade")

    def test_external_coordinator_must_embed_both_pins(self):
        with tempfile.TemporaryDirectory() as tmp:
            desktop, helper, binary = [Path(tmp) / n for n in ("desktop", "helper", "coordinator")]
            desktop.write_bytes(b"desktop")
            helper.write_bytes(b"helper")
            app = S["PKG"]["digest"](desktop)
            service = "jetclash-service:" + S["PKG"]["digest"](helper)

            def compile_test(command, env):
                self.assertIn("--lib", command)
                self.assertEqual(env["JETCLASH_TEST_SCOPE"], "installed")
                self.assertEqual(env["JETCLASH_TEST_GENERATION"], "upgrade")
                self.assertEqual(env["JETCLASH_TEST_DESKTOP"], app)
                self.assertEqual(env[S["PKG"]["SERVICE_PIN"]], service)
                return json.dumps(dict(reason="compiler-artifact", executable=str(binary),
                                       target=dict(name="jetclash_tun"), features=[],
                                       profile=dict(test=True))).encode()

            with patch("subprocess.check_output", side_effect=compile_test):
                for missing in (app, service):
                    binary.write_text(missing)
                    with self.assertRaises(ValueError):
                        S["client"](helper, True, "upgrade", packaged=desktop)
                binary.write_text(app + service)
                self.assertEqual(S["client"](helper, True, "upgrade", packaged=desktop), binary)
                for opts in [{}, dict(packaged=desktop, worker=True), dict(packaged=desktop, core_pin="pin")]:
                    with self.assertRaises(ValueError):
                        S["client"](helper, True, "upgrade", **opts)
                with patch.dict(os.environ, JETCLASH_TEST_SCOPE="desktop"), self.assertRaises(ValueError):
                    S["client"](helper, True, "upgrade", packaged=desktop)

    def test_no_unexpected_file_or_link_may_survive_the_installation(self):
        with tempfile.TemporaryDirectory() as tmp:
            source, install = Path(tmp) / "source", Path(tmp) / "install"
            source.mkdir()
            (source / "jetclash").write_bytes(b"desktop")
            shutil.copytree(source, install)
            check = S["check_copy"]
            check(source, install)
            with self.assertRaisesRegex(ValueError, "owner lock"):
                check(source, install, journal=True)
            lock = install / "service-data/owner"
            lock.parent.mkdir()
            lock.touch()
            check(source, install, journal=True)
            with self.assertRaises(ValueError):
                check(source, install)
            extra = lock.with_name("stale")
            extra.touch()
            with self.assertRaises(ValueError):
                check(source, install, journal=True)
            extra.unlink()
            for path in (install / "jetclash", lock, lock.parent):
                with self.subTest(path=path):
                    real = path.rename(Path(tmp) / "saved")
                    path.symlink_to(real, target_is_directory=real.is_dir())
                    with self.assertRaisesRegex(ValueError, "link"):
                        check(source, install, journal=True)
                    path.unlink()
                    real.rename(path)
            exe = install / "jetclash"
            exe.write_bytes(b"changed")
            with self.assertRaises(ValueError):
                check(source, install, journal=True)
            exe.unlink()
            exe.hardlink_to(source / "jetclash")
            with self.assertRaisesRegex(ValueError, "link"):
                check(source, install, journal=True)

    def test_coordinator_failure_still_checks_the_original_baseline(self):
        test = "macos::local::runner::package::installed_package"
        with patch.dict(G, baseline=lambda _: {"proxy": "other"}), \
                patch("subprocess.run", side_effect=subprocess.TimeoutExpired("fixture", 420)) as run:
            with self.assertRaisesRegex(ValueError, "Changed VM state: proxy"):
                S["exercise"]("fixture", test, {"proxy": "original"}, True, "previous")
            self.assertEqual(run.call_args.kwargs["env"]["JETCLASH_TEST_GENERATION"], "previous")
            self.assertNotIn("JETCLASH_TEST_GENERATION", os.environ)
            with self.assertRaisesRegex(ValueError, "package coordinator"):
                S["exercise"]("fixture", "installed_service", {}, True, "upgrade")
            self.assertEqual(run.call_count, 1)

    def test_package_extraction_is_verified_again_after_the_offline_probe(self):
        verify = runpy.run_path(str(S["ROOT"] / "scripts/verify-package.py"))
        for change in ("none", "desktop", "archive", "fixture"):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                staged = root / "dist/JetClash-windows-x86_64"
                staged.mkdir(parents=True)
                archive = staged.parent / S["PKG"]["package_name"]("windows", "x86_64")
                desktop, service = staged / "jetclash.exe", staged / "jetclash-service.exe"
                desktop.write_bytes(b"desktop")
                service.write_bytes(b"JETCLASH_TEST_SCOPE" if change == "fixture" else b"service")
                S["PKG"]["archive"](staged, archive)
                extracted = root / "upgrade" / staged.name

                def smoke(directory, system, arch, target, package):
                    self.assertEqual((directory, system, arch, target, package),
                                     (extracted.parent, "windows", "x86_64", "target", archive))
                    if change == "desktop":
                        (extracted / desktop.name).write_bytes(b"other")
                    elif change == "archive":
                        archive.write_bytes(archive.read_bytes() + b"other")

                def client(helper, mac, generation, *, packaged):
                    self.assertEqual(change, "none")
                    self.assertEqual((helper, mac, generation, packaged),
                                     (extracted / service.name, False, "upgrade", extracted / desktop.name))
                    binary = root / "target/coordinator"
                    binary.parent.mkdir()
                    binary.write_bytes(b"external")
                    return binary

                probe = dict(VERIFY=dict(verify, verify=lambda *args, **kwargs: staged), check_copy=smoke)
                with patch.dict(G, ROOT=root, guard=lambda: "target", client=client), \
                        patch("runpy.run_path", return_value=probe), patch("subprocess.run") as build, \
                        contextlib.redirect_stdout(io.StringIO()):
                    args = (root, "upgrade", "target", False)
                    if change == "none":
                        tree, binary = S["packaged"](*args)
                        self.assertEqual(tree, extracted)
                        self.assertEqual(binary.read_bytes(), b"external")
                        self.assertFalse(binary.is_relative_to(tree))
                    else:
                        with self.assertRaises(ValueError):
                            S["packaged"](*args)
                    self.assertNotIn("JETCLASH_TEST_SCOPE", build.call_args.kwargs["env"])

    def test_real_copy_and_replacement_only_consume_the_extracted_trees(self):
        for mac in (False, True):
            with self.subTest(mac=mac), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                install = root / "install"
                prefix = Path("Contents/MacOS") if mac else Path()
                suffix = "" if mac else ".exe"
                name = "jetclash" + suffix
                calls = []

                def packaged(directory, generation, target, platform):
                    self.assertEqual((directory, target, platform), (root, "target", mac))
                    app = directory / generation
                    (app / prefix).mkdir(parents=True)
                    for file in [name, "jetclash-service" + suffix]:
                        (app / prefix / file).write_text(generation)
                        (app / prefix / file).chmod(0o755)
                    binary = directory / (generation + "-coordinator")
                    binary.write_text("external")
                    return app, binary

                def exercise(binary, test, before, platform, generation):
                    self.assertEqual(binary.read_text(), "external")
                    self.assertFalse(binary.is_relative_to(install))
                    self.assertEqual(test, "runner::package::installed_package")
                    self.assertEqual((before, platform), ({"DNS": 1}, mac))
                    self.assertEqual((install / prefix / name).read_text(), generation)
                    calls.append(generation)
                    if not mac:
                        owner = install / "service-data/owner"
                        if generation == "previous":
                            owner.parent.mkdir()
                            owner.write_bytes(b"held")
                        else:
                            self.assertEqual(owner.read_bytes(), b"held")
                            owner.unlink()
                            owner.parent.rmdir()

                with patch.dict(G, ROOT=root, guard=lambda: "target", packaged=packaged,
                                baseline=lambda _: {"DNS": 1}, exercise=exercise), \
                        patch.dict(S["PKG"], check_signatures=lambda app: self.assertEqual(app, install)), \
                        patch("subprocess.run") as clean, contextlib.redirect_stdout(io.StringIO()):
                    args = (root, "target", mac, install, "runner::installed_service")
                    install.mkdir()
                    with self.assertRaises(ValueError):
                        S["installed_packages"](*args)
                    install.rmdir()
                    S["installed_packages"](*args)
                    self.assertEqual(calls, ["previous", "upgrade"])
                    self.assertFalse(install.exists())
                    clean.assert_called_once_with(["cargo", "clean", "--locked", "--profile", "release"], check=True)
