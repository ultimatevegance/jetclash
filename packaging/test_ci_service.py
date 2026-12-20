"""Offline guard tests. Never stage a real service or run an installer here."""
import os
from pathlib import Path
import runpy
import subprocess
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

    def test_adapter_requires_its_own_result_and_private_baselines(self):
        line = "test result: ok. 1 passed; 0 failed; 0 ignored"
        reports = ["PASS: isolated adapter matrix",
                   "PASS: desktop termination and explicit recovery, armed=false",
                   "PASS: desktop termination and explicit recovery, armed=true",
                   "PASS: Core termination and verified cleanup",
                   "PASS: Service termination and verified cleanup"]
        with patch.dict(os.environ, JETCLASH_TEST_SCOPE="adapter"):
            for item in reports:
                for partial in (reports + [item], [r for r in reports if r != item]):
                    with self.assertRaisesRegex(ValueError, "adapter results"):
                        S["check_result"](subprocess.CompletedProcess([], 0, stdout="\n".join(partial + [line])))
            S["check_result"](subprocess.CompletedProcess([], 0, stdout="\n".join(reports + [line])))
        with patch.dict(os.environ, JETCLASH_TEST_SCOPE="resolver"):
            with self.assertRaisesRegex(ValueError, "resolver results"):
                S["check_result"](subprocess.CompletedProcess([], 0, stdout="\n".join(reports + [line])))
            S["check_result"](subprocess.CompletedProcess(
                [], 0, stdout="PASS: isolated resolver matrix\n" + line))
        with self.assertRaises(ValueError) as error:
            S["restored"]({"DNS": "private", "Proxy": "private"}, {"DNS": "other"})
        self.assertEqual(str(error.exception), "Changed VM state: DNS, Proxy")

    @patch.dict(os.environ, JETCLASH_TEST_SCOPE="service")
    def test_exactly_one_executed_test(self):
        for status, passed, failed in [(0, 0, 0), (0, 1, 1), (1, 1, 0), (0, 2, 0), (0, 1, 0)]:
            line = f"test result: ok. {passed} passed; {failed} failed; 0 ignored"
            result = subprocess.CompletedProcess([], status, stdout=line)
            if (status, passed, failed) == (0, 1, 0):
                S["check_result"](result)
            else:
                with self.assertRaises(ValueError):
                    S["check_result"](result)
