"""Offline guard tests. Never stage a real service or run an installer here."""
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch


S = runpy.run_path(str(Path(__file__).resolve().parents[1] / "scripts/ci-service.py"))


class ServiceFixtureTests(unittest.TestCase):
    def test_only_opted_in_branch_on_matching_disposable_vm(self):
        for target, (system, runner) in S["TARGETS"].items():
            env = dict(GITHUB_ACTIONS="true", GITHUB_EVENT_NAME="workflow_dispatch",
                       GITHUB_REPOSITORY="ultimatevegance/jetclash", GITHUB_REF="refs/heads/main",
                       RUNNER_ENVIRONMENT="github-hosted", RUNNER_OS=runner,
                       GITHUB_SHA="a" * 40, JETCLASH_SERVICE_CI="a" * 40,
                       CARGO_NET_OFFLINE="true", NATIVE_TARGET=target, JETCLASH_TEST_SCOPE="service")
            with patch.dict(os.environ, env, clear=True), patch("sys.platform", system):
                self.assertEqual(S["guard"](), target)
                for scope in ["adapter", "resolver"]:
                    with patch.dict(os.environ, JETCLASH_TEST_SCOPE=scope):
                        self.assertEqual(S["guard"](), target)
                for key in env:
                    with self.subTest(key=key), patch.dict(os.environ, {key: ""}):
                        with self.assertRaises(ValueError):
                            S["guard"]()
                for key, value in [("GITHUB_EVENT_NAME", "pull_request"),
                                   ("GITHUB_REPOSITORY", "fork/jetclash"),
                                   ("GITHUB_REF", "refs/tags/v0.1.0"),
                                   ("RUNNER_ENVIRONMENT", "self-hosted"),
                                   ("JETCLASH_TEST_SCOPE", "package"),
                                   ("JETCLASH_SERVICE_CI", "b" * 40)]:
                    with patch.dict(os.environ, {key: value}), self.assertRaises(ValueError):
                        S["guard"]()

    @patch("sys.platform", "darwin")
    def test_adapter_requires_its_own_result_and_private_baselines(self):
        line = "test result: ok. 1 passed; 0 failed; 0 ignored"
        for scope in ("adapter", "resolver"):
            reports = [f"PASS: isolated {scope} matrix",
                       "PASS: desktop termination and explicit recovery, armed=false",
                       "PASS: desktop termination and explicit recovery, armed=true",
                       "PASS: Core termination and verified cleanup",
                       "PASS: Service termination and verified cleanup"]
            if scope == "adapter":
                reports += [
                    'PASS: Case { stack: "mixed", auto: false, ipv6: false, strict: false, dns: "disabled" }',
                    'PASS: Case { stack: "mixed", auto: true, ipv6: false, strict: false, dns: "disabled" }',
                    'PASS: Case { stack: "gvisor", auto: true, ipv6: true, strict: false, dns: "disabled" }',
                    'PASS: Case { stack: "system", auto: true, ipv6: true, strict: true, dns: "disabled" }',
                    'PASS: Case { stack: "mips", auto: true, ipv6: true, strict: false, dns: "disabled" }',
                ]
                reports += [
                    f"PASS: {stack} IPv{family} TCP/UDP loopback SOCKS, chain, DOMAIN, PROCESS-NAME and PROCESS-PATH"
                    for stack in ("mixed", "gvisor", "system", "mips")
                    for family in (4, 6) if family == 4 or stack != "mixed"
                ]
            else:
                reports += [
                    'PASS: Case { stack: "mixed", auto: true, ipv6: false, strict: false, dns: "" }',
                    'PASS: Case { stack: "mixed", auto: true, ipv6: true, strict: true, dns: "hijack" }',
                    'PASS: Case { stack: "mixed", auto: true, ipv6: false, strict: false, dns: "native" }',
                ]
            with patch.dict(os.environ, JETCLASH_TEST_SCOPE=scope):
                for item in reports:
                    for partial in (reports + [item], [r for r in reports if r != item]):
                        with self.assertRaisesRegex(ValueError, f"{scope} results"):
                            S["check_result"](subprocess.CompletedProcess([], 0, stdout="\n".join(partial + [line])))
                S["check_result"](subprocess.CompletedProcess([], 0, stdout="\n".join(reports + [line])))
                other = "adapter" if scope == "resolver" else "resolver"
                with self.assertRaisesRegex(ValueError, f"{scope} results"):
                    S["check_result"](subprocess.CompletedProcess(
                        [], 0, stdout="\n".join(reports + [line]).replace(scope, other)))
                with patch("sys.platform", "win32"):
                    withheld = "PASS: unreadable Wintun proof blocked cleanup and maintenance until explicit retry"
                    missing = "PASS: missing and mismatched Wintun proof preserved the device and blocked new sessions"
                    for extras in ([], [withheld], [missing], [withheld, missing],
                                   [withheld, missing, missing], [withheld, withheld, missing]):
                        output = "\n".join(reports + extras + [line])
                        result = subprocess.CompletedProcess([], 0, stdout=output)
                        if extras == ([withheld, missing] if scope == "adapter" else []):
                            S["check_result"](result)
                        else:
                            with self.assertRaisesRegex(ValueError, "Wintun recovery"):
                                S["check_result"](result)
        with self.assertRaises(ValueError) as error:
            S["restored"]({"DNS": "private", "Proxy": "private"}, {"DNS": "other"})
        self.assertEqual(str(error.exception), "Changed VM state: DNS, Proxy")

    @patch("sys.platform", "win32")
    @patch.dict(os.environ, JETCLASH_TEST_SCOPE="service")
    def test_exactly_one_executed_test(self):
        previous = "test fixture ... PASS: previous generation idle and registered for upgrade\n"
        upgrade = ("PASS: upgrade rejected stale authorization and bound both new binaries\n"
                   "PASS: grant revocation stopped the core and retired the lease\n"
                   "PASS: explicit repair restored an interrupted registration\n")
        with patch("sys.platform", "darwin"):
            result = subprocess.CompletedProcess([], 0, stdout=upgrade + "test result: ok. 1 passed; 0 failed;")
            with self.assertRaisesRegex(ValueError, "maintenance and owner locks"):
                S["check_result"](result, "upgrade")
            result.stdout += "\nPASS: maintenance and owner locks blocked repair and removal\n"
            with self.assertRaisesRegex(ValueError, "failed uninstall"):
                S["check_result"](result, "upgrade")
            result.stdout += "PASS: failed uninstall restored the previous grant, job and service\n"
            S["check_result"](result, "upgrade")
        with self.assertRaisesRegex(ValueError, "failed demand start"):
            S["check_result"](result, "upgrade")
        upgrade += "PASS: failed demand start preserved the owner lock and registration\n"
        for status, passed, failed in [(0, 0, 0), (0, 1, 1), (1, 1, 0), (0, 2, 0), (0, 1, 0)]:
            line = f"test result: ok. {passed} passed; {failed} failed; 0 ignored"
            for generation, reports in [("previous", previous), ("upgrade", upgrade)]:
                result = subprocess.CompletedProcess([], status, stdout=reports + line)
                if (status, passed, failed) == (0, 1, 0):
                    S["check_result"](result, generation)
                else:
                    with self.assertRaises(ValueError):
                        S["check_result"](result, generation)
                for wrong in (None, "previous" if generation == "upgrade" else "upgrade"):
                    with self.assertRaises(ValueError):
                        S["check_result"](result, wrong)
                for bad in ("", reports * 2):
                    with self.assertRaises(ValueError):
                        S["check_result"](subprocess.CompletedProcess([], status, stdout=bad + line), generation)

    def test_only_replace_known_programs_and_preserve_the_registration(self):
        for mac in [False, True]:
            with self.subTest(mac=mac), tempfile.TemporaryDirectory() as tmp:
                old, new, install = (Path(tmp) / name for name in ("previous", "upgrade", "install"))
                prefix = Path("Contents/MacOS") if mac else Path()
                desktop, service, core = [prefix / (name if mac else name + ".exe")
                                          for name in ("jetclash", "jetclash-service", "mihomo")]
                (old / prefix).mkdir(parents=True)
                for file in [desktop, service, core]:
                    (old / file).write_bytes(b"old")
                shutil.copytree(old, new)
                shutil.copytree(old, install)
                private = install / "service-data/owner"
                private.parent.mkdir()
                private.write_bytes(b"held")
                args = (install, old, new, mac)
                (new / desktop).write_bytes(b"updated")
                with self.assertRaises(ValueError):
                    S["replace_build"](*args)
                (new / service).write_bytes(b"updated")
                (new / core).write_bytes(b"other")
                with self.assertRaises(ValueError):
                    S["replace_build"](*args)
                (new / core).write_bytes(b"old")
                (install / desktop).write_bytes(b"other")
                with self.assertRaises(ValueError):
                    S["replace_build"](*args)
                (install / desktop).write_bytes(b"old")
                with patch.dict(S["PKG"], check_signatures=lambda path: self.assertEqual(path, install)):
                    S["replace_build"](*args)
                for file in [desktop, service]:
                    self.assertEqual((install / file).read_bytes(), b"updated")
                self.assertEqual((install / core).read_bytes(), b"old")
                self.assertEqual(private.read_bytes(), b"held")
