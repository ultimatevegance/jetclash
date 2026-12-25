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
                with patch.dict(os.environ, JETCLASH_TEST_SCOPE="window"):
                    if system == "win32":
                        self.assertEqual(S["guard"](), target)
                    else:
                        with self.assertRaises(ValueError):
                            S["guard"]()
                    with patch.dict(os.environ, JETCLASH_TEST_TAKEOVER=env["GITHUB_SHA"]), \
                            self.assertRaises(ValueError):
                        S["guard"]()
                for scope in ["adapter", "resolver", "desktop", "installed"]:
                    with patch.dict(os.environ, JETCLASH_TEST_SCOPE=scope):
                        self.assertEqual(S["guard"](), target)
                        with patch.dict(os.environ, JETCLASH_TEST_TAKEOVER=env["GITHUB_SHA"]), \
                                self.assertRaises(ValueError):
                            S["guard"]()
                with patch.dict(os.environ, JETCLASH_TEST_SCOPE="takeover"):
                    for approval in ("", "true", "b" * 40):
                        with patch.dict(os.environ, JETCLASH_TEST_TAKEOVER=approval), self.assertRaises(ValueError):
                            S["guard"]()
                    with patch.dict(os.environ, JETCLASH_TEST_TAKEOVER=env["GITHUB_SHA"]):
                        self.assertEqual(S["guard"](), target)
                for scope in ("service", "adapter", "resolver", "desktop", "takeover", "window", "installed"):
                    approval = env["GITHUB_SHA"] if scope == "takeover" else ""
                    digest = "d" * 64
                    selection = {S["SERVICE_SOURCE"]: "712:345:" + digest, S["SERVICE_MANIFEST"]: digest}
                    with patch.dict(os.environ, selection, JETCLASH_TEST_SCOPE=scope, JETCLASH_TEST_TAKEOVER=approval):
                        if scope in ("installed", "window"):
                            with self.assertRaises(ValueError):
                                S["guard"]()
                        else:
                            self.assertEqual(S["guard"](), target)
                            self.assertEqual(S["service_manifest"](), digest)
                        for key, value in ((S["CANDIDATE"], digest), (S["SERVICE_MANIFEST"], ""),
                                           (S["SERVICE_MANIFEST"], "f" * 64), (S["SERVICE_SOURCE"], ""),
                                           (S["SERVICE_SOURCE"], "1:-3:" + digest),
                                           ("JETCLASH_TEST_TAKEOVER", "" if approval else env["GITHUB_SHA"])):
                            with patch.dict(os.environ, {key: value}), self.assertRaises(ValueError):
                                S["guard"]()
                    with patch.dict(os.environ, JETCLASH_TEST_SCOPE=scope,
                                    JETCLASH_TEST_TAKEOVER=approval,
                                    JETCLASH_TEST_CANDIDATE_SHA256="a" * 64):
                        if scope == "installed" or (system == "win32" and scope == "window"):
                            self.assertEqual(S["guard"](), target)
                            for bad in ("", "0" * 63, "F" * 64, "g" * 64):
                                with patch.dict(os.environ, {S["CANDIDATE"]: bad}), self.assertRaises(ValueError):
                                    S["guard"]()
                        else:
                            with self.assertRaises(ValueError):
                                S["guard"]()
                with patch.dict(os.environ, JETCLASH_TEST_TAKEOVER=env["GITHUB_SHA"]), self.assertRaises(ValueError):
                    S["guard"]()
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

    @patch.dict(os.environ, JETCLASH_TEST_SCOPE="takeover")
    def test_default_routing_is_separate_and_requires_both_sessions_and_removal(self):
        normal = "PASS: default routes: mixed dual-stack, system DNS, TCP/UDP via loopback and recovery"
        strict = "PASS: default routes: strict mixed dual-stack, system DNS, TCP/UDP via loopback and recovery"
        def result(*reports):
            return subprocess.CompletedProcess([], 0, stdout="\n".join(
                [*reports, "test result: ok. 1 passed; 0 failed; 0 ignored"]))
        prefix = {
            "darwin": ["expired installation rejected before registration",
                       "unapproved desktop rejected before installation",
                       "protected install, system consent, demand start and mutual XPC",
                       "unexpected ACL blocked use and replacement of the grant",
                       "disabled service core, maintenance exclusion and clean stop"],
            "win32": ["protected installation and elevated desktop rejected",
                      "LocalSystem, medium-integrity desktop, protected ACL and authenticated pipe",
                      "foreign account and obsolete desktop grant rejected",
                      "demand start, disabled service core, busy repair rejected and clean stop"],
        }
        for system, repair, removed in [
            ("darwin", "repaired generation", "unregistered and removed service, assets and journals"),
            ("win32", "verified repair via installed maintenance helper", "removed service and private workspace"),
        ]:
            with patch("sys.platform", system):
                lines = ["PASS: " + message for message in prefix[system]]
                lines.extend([normal, strict, "PASS: " + repair, "PASS: " + removed])
                valid = result(*lines)
                S["check_result"](valid)
                for i in range(len(lines)):
                    with self.assertRaisesRegex(ValueError, "takeover results"):
                        S["check_result"](result(*lines[:i], *lines[i + 1:]))
                    with self.assertRaisesRegex(ValueError, "takeover results"):
                        S["check_result"](result(*lines[:i + 1], *lines[i:]))
                for items in [lines[::-1], lines + ["PASS: isolated resolver matrix"],
                              [*lines[:-4], strict, normal, *lines[-2:]]]:
                    with self.assertRaisesRegex(ValueError, "takeover results"):
                        S["check_result"](result(*items))
                for scope in ["service", "adapter", "resolver", "desktop", "installed", "window"]:
                    with patch.dict(os.environ, JETCLASH_TEST_SCOPE=scope), self.assertRaises(ValueError):
                        S["check_result"](valid)

    @patch.dict(os.environ, JETCLASH_TEST_SCOPE="desktop")
    def test_separate_desktop_target_and_both_macos_pins(self):
        with tempfile.TemporaryDirectory() as tmp:
            service = Path(tmp) / "jetclash-service"
            service.write_bytes(b"sealed")
            pin = "jetclash-service:" + S["PKG"]["digest"](service)
            core = "jetclash-mihomo:upstream:sealed"
            fixture = Path(tmp) / "tun_desktop"
            def compile_test(command, env):
                import json
                self.assertIn("--test", command)
                self.assertIn("tun_desktop", command)
                self.assertNotIn("--lib", command)
                self.assertEqual(env[S["PKG"]["SERVICE_PIN"]], pin)
                self.assertEqual(env[S["PKG"]["CORE_PIN"]], core)
                return json.dumps(dict(reason="compiler-artifact", executable=str(fixture),
                                       target=dict(name="tun_desktop"), features=[],
                                       profile=dict(test=True))).encode()
            with patch("subprocess.check_output", side_effect=compile_test):
                for missing in (core, pin):
                    fixture.write_text(missing)
                    with self.assertRaises(ValueError):
                        S["client"](service, True, None, worker=True, core_pin=core)
                fixture.write_text(core + pin)
                self.assertEqual(S["client"](service, True, None, worker=True, core_pin=core), fixture)
                for mac, generation, core_pin in [(True, "upgrade", core), (False, None, core), (True, None, None)]:
                    with self.assertRaises(ValueError):
                        S["client"](service, mac, generation, worker=True, core_pin=core_pin)

    @patch.dict(os.environ, JETCLASH_TEST_SCOPE="desktop")
    def test_desktop_requires_ordered_handoff_traffic_and_shutdown(self):
        reports = [
            "test fixture ... PASS: stale and unapproved requests preserved the ordinary proxy",
            "PASS: Worker switched to a private service controller on the same mixed port",
            "PASS: Worker preserved the selected proxy and adapter across a rule reload",
            "PASS: explicit disable returned the same port and selection to ordinary Mihomo",
            "PASS: quitting an active session and reopening started only ordinary Mihomo",
            "PASS: lost Worker blocked automatic restart and maintenance until explicit recovery",
            "PASS: desktop test exited and service removal was verified",
        ]
        line = "test result: ok. 1 passed; 0 failed; 0 ignored"
        def result(items):
            return subprocess.CompletedProcess([], 0, stdout="\n".join(items + [line]))
        S["check_result"](result(reports))
        for item in reports:
            with self.assertRaises(ValueError):
                S["check_result"](result([r for r in reports if r != item]))
            with self.assertRaises(ValueError):
                S["check_result"](result(reports + [item]))
        for wrong in (reports[::-1], reports + ["PASS: isolated adapter matrix"], reports + [line]):
            with self.assertRaises(ValueError):
                S["check_result"](result(wrong))
        with self.assertRaises(ValueError):
            S["check_result"](result(reports), "previous")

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
        with self.assertRaisesRegex(ValueError, "transient image lock"):
            S["check_result"](subprocess.CompletedProcess(
                [], 0, stdout=upgrade + "test result: ok. 1 passed; 0 failed;"), "upgrade")
        upgrade += "PASS: transient image lock cleared and persistent database lock required explicit recovery\n"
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
