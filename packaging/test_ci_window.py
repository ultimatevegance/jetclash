"""Exercise the window coordinators offline, without running a desktop or installer."""
import contextlib
import io
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch


MAC = runpy.run_path(str(Path(__file__).resolve().parents[1] / "scripts/smoke-window.py"))
S = MAC["CI"]
G = S["windows_window"].__globals__
WINDOWS = "windows::scm::runner::window::packaged_window"
LOCAL = "runner::window::macos::packaged_window"
TARGET = "x86_64-pc-windows-msvc"
HEADLESS = "headless launch rejected, window size preserved and startup cleaned up"
REPORTS = [
    "hidden packaged desktop routed loopback traffic",
    "second launch showed the primary native window and kept the ordinary proxy",
    "forced exit released the runtime file, lock and listeners",
    "relaunch replaced the stale launch record and restored loopback traffic",
    "normal quit saved window size and removed the launch record and runtime file",
]


def result(reports):
    lines = ["PASS: " + s for s in reports]
    lines[0] = "test fixture ... " + lines[0]
    lines.append("test result: ok. 1 passed; 0 failed; 0 ignored")
    return subprocess.CompletedProcess([], 0, stdout="\n".join(lines))


@patch.dict(os.environ, {"JETCLASH_TEST_SCOPE": "window"}, clear=True)
class WindowTests(unittest.TestCase):
    @patch("sys.platform", "darwin")
    def test_all_reports_required_exactly_once_in_order(self):
        S["check_result"](result(REPORTS))
        for i in range(len(REPORTS)):
            for reports in [REPORTS[:i] + REPORTS[i+1:], REPORTS[:i] + REPORTS[i:] + [REPORTS[i]]]:
                with self.assertRaisesRegex(ValueError, "window results"):
                    S["check_result"](result(reports))
        for reports in [REPORTS[::-1], REPORTS + ["isolated adapter matrix"],
                        REPORTS + ["default routes: unexpected"]]:
            with self.assertRaises(ValueError):
                S["check_result"](result(reports))
        for other in ("previous", "upgrade"):
            with self.assertRaises(ValueError):
                S["check_result"](result(REPORTS), other)
            with self.assertRaises(ValueError):
                S["client"](None, False, other, packaged="desktop")
        with self.assertRaises(ValueError):
            S["client"](None, False, None)
        self.assertEqual(S["package_env"]("window"), {})

    def test_only_windows_must_also_reject_a_noninteractive_station(self):
        with patch("sys.platform", "win32"):
            S["check_result"](result([HEADLESS, *REPORTS]))
            for reports in (REPORTS, REPORTS + [HEADLESS], [HEADLESS, HEADLESS, *REPORTS],
                            [HEADLESS, *REPORTS[:-1]]):
                with self.assertRaisesRegex(ValueError, "window results"):
                    S["check_result"](result(reports))
        with patch("sys.platform", "darwin"), self.assertRaisesRegex(ValueError, "window results"):
            S["check_result"](result([HEADLESS, *REPORTS]))

    def test_local_and_hosted_tests_cannot_be_interchanged(self):
        with patch("subprocess.run", return_value=result(REPORTS)) as run, \
                patch.dict(G, baseline=lambda mac: {"mac": mac}), contextlib.redirect_stdout(io.StringIO()):
            for name, mac, cwd in [(LOCAL, True, "private"), (WINDOWS, False, None)]:
                args = ("coordinator", name, {"mac": mac}, mac)
                for other, flag, gen, path in [(name, mac, "upgrade", cwd),
                                               (name, mac, None, None if mac else "private"),
                                               (WINDOWS if mac else LOCAL, mac, None, cwd),
                                               ("runner::package::installed_package", mac, None, cwd)]:
                    with self.assertRaises(ValueError):
                        S["exercise"]("coordinator", other, {}, flag, gen, cwd=path)
                run.return_value = result(REPORTS if mac else [HEADLESS, *REPORTS])
                with patch("sys.platform", "darwin" if mac else "win32"):
                    S["exercise"](*args, None, cwd=cwd)
                self.assertEqual(run.call_args.args[0][1:4], ["--ignored", "--exact", name])
                self.assertEqual(run.call_args.kwargs["cwd"], cwd)
            self.assertEqual(run.call_count, 2)
            run.side_effect = subprocess.TimeoutExpired("fixture", 420)
            with self.assertRaisesRegex(ValueError, "Changed Local state: mac"):
                S["exercise"]("fixture", LOCAL, {"mac": False}, True, None, cwd="private")

    def test_windows_only_the_clean_verified_copy_may_be_removed(self):
        for changed in (True, False):
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                source, install = root / "extracted", root / "install"
                source.mkdir()
                (source / "jetclash.exe").write_bytes(b"release")
                packaged = Mock(return_value=(source, root / "coordinator"))

                def exercise(binary, test, before, mac, generation):
                    self.assertEqual((binary, test, before, mac, generation),
                                     (root / "coordinator", WINDOWS, {}, False, None))
                    self.assertEqual((install / "jetclash.exe").read_bytes(), b"release")
                    if changed:
                        (install / "service-data").mkdir()

                with patch.dict(G, ROOT=root, guard=lambda: TARGET, packaged=packaged,
                                exercise=exercise, baseline=lambda mac: {}), contextlib.redirect_stdout(io.StringIO()):
                    args = (root, TARGET, install)
                    for path in [install, root / "dist"]:
                        path.mkdir()
                        with self.assertRaises(ValueError):
                            S["windows_window"](*args)
                        path.rmdir()
                    with self.assertRaises(ValueError):
                        S["windows_window"](root, "aarch64-apple-darwin", install)
                    packaged.assert_not_called()
                    if changed:
                        with self.assertRaisesRegex(ValueError, "differs"):
                            S["windows_window"](*args)
                    else:
                        S["windows_window"](*args)
                    self.assertEqual(install.exists(), changed)
                    packaged.assert_called_once_with(root, "window", TARGET, False)

    def test_local_requires_unprivileged_console_without_installation_or_startup_script(self):
        account = SimpleNamespace(getpwuid=lambda uid: SimpleNamespace(pw_dir="/account"))
        with patch("sys.platform", "darwin"), patch.dict(sys.modules, pwd=account), \
                patch("os.geteuid", return_value=501, create=True) as uid, \
                patch("os.getuid", return_value=501, create=True), \
                patch("os.stat", return_value=SimpleNamespace(st_uid=501)) as console, \
                patch("os.path.lexists", return_value=False) as existing:
            with self.assertRaises(ValueError):
                MAC["clean_console"]()
            del os.environ["JETCLASH_TEST_SCOPE"]
            os.environ["HOME"] = "/scratch"
            MAC["clean_console"]()
            paths = [call.args[0] for call in existing.call_args_list]
            self.assertIn(Path("/account/Library/Application Support/JetClash-Startup"), paths)
            self.assertIn("/Applications/JetClash.app", paths)
            self.assertEqual(len(paths), 4)
            for path in paths:
                existing.side_effect = lambda p: p == path
                with self.assertRaises(ValueError):
                    MAC["clean_console"]()
            existing.side_effect = None
            console.return_value = SimpleNamespace(st_uid=502)
            with self.assertRaises(ValueError):
                MAC["clean_console"]()
            uid.return_value = 0
            with self.assertRaises(ValueError):
                MAC["clean_console"]()
