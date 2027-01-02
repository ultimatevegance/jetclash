"""Offline tests for the Windows Setup wrapper and its disposable-runner guard."""

from pathlib import Path
import re
import runpy
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
CI = runpy.run_path(str(ROOT / "scripts/ci-windows-installer.py"))
W = CI["W"]


class WindowsSetup(unittest.TestCase):
    def test_exact_files_and_all_parents_have_path_guards(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            W["includes"](work)
            files = (work / "PayloadList.iss").read_text("utf-8-sig").splitlines()
            paths = (work / "PathChecks.iss").read_text("utf-8-sig")
            expected = W["payload"]()
            self.assertEqual(len(files), len(expected))
            self.assertIn("Redirected(Root + '')", paths)
            for name, line in zip(expected, files, strict=True):
                self.assertNotRegex(line, r"[*?]")
                self.assertIn(f'Source: "{{#Payload}}\\{name}"', line)
                dest = "" if not name.parent.parts else "\\" + str(name.parent)
                self.assertIn(f'DestDir: "{{app}}{dest}"', line)
                for part in [name, *name.parents]:
                    if part.parts:
                        self.assertIn(f"Redirected(Root + '\\{part}')", paths)

    def test_setup_does_not_run_the_client_or_delete_user_folders(self):
        script = (ROOT / "packaging/JetClash.iss").read_text("utf-8-sig")
        self.assertNotRegex(script.lower(), r"\[(run|uninstallrun|installdelete|uninstalldelete)\]")
        self.assertEqual(re.findall(r"(?im)^AppId=(.*)$", script), ["app.justus.JetClash"])
        self.assertIn("CloseApplications=no", script)
        self.assertIn("PrivilegesRequired=admin", script)
        self.assertIn("JetClashTun", script)

    def test_unknown_or_wrong_host_fails_before_compilation(self):
        for version in ("1", "v1.0.8", "1.1.1.1", "1.0.7/dir", "1.0.7\n"):
            with self.assertRaises(ValueError):
                W["filename"](version)
        with patch.dict(W["ENGINE"], native_target=lambda: "x86_64-apple-darwin"), \
                patch("subprocess.run") as run, self.assertRaisesRegex(ValueError, "Windows x64"):
            W["build"](Path("bogus.zip"), "1.2.3", ROOT, None)
        run.assert_not_called()

    def test_require_hosted_packaging_job(self):
        env = dict(GITHUB_ACTIONS="true", GITHUB_REPOSITORY="ultimatevegance/jetclash",
                   RUNNER_ENVIRONMENT="github-hosted", RUNNER_OS="Windows",
                   GITHUB_EVENT_NAME="workflow_dispatch")
        with patch.dict(W["ENGINE"], native_target=lambda: W["TARGET"]), patch.dict("os.environ", env, clear=True):
            CI["guard"]()
            for key in env:
                with self.subTest(key=key), patch.dict("os.environ", {key: "invalid"}), self.assertRaises(ValueError):
                    CI["guard"]()

    def test_rehearsal_does_not_extract_unverified_bytes(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(W["ENGINE"], download=lambda _: b"wrong"):
            version = next(iter(CI["FIXTURES"]))
            with self.assertRaisesRegex(ValueError, "digest"):
                CI["fixture"](Path(tmp), version)
            self.assertFalse(list((Path(tmp) / version).iterdir()))
