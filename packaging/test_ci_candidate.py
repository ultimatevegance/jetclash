"""Offline checks for testing the assembled archives on fresh hosted runners."""

import contextlib
import io
import os
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import Mock, patch


ROOT = Path(__file__).resolve().parents[1]
R = runpy.run_path(str(ROOT / "scripts/release-assets.py"))
S = runpy.run_path(str(ROOT / "scripts/ci-service.py"))
G = S["packaged"].__globals__


class CandidateTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.folder = self.root / "candidate"
        self.folder.mkdir()
        self.manifest = self.folder / R["SUMS"]
        for name in R["ASSETS"]:
            (self.folder / name).write_bytes(name.encode("ascii"))
        self.manifest.write_bytes(R["sums"](self.folder, R["ASSETS"]))
        self.digest = R["digest"](self.manifest)
        self.enterContext(patch.dict(os.environ, {S["CANDIDATE"]: self.digest}, clear=True))
        self.guard = Mock()
        self.enterContext(patch.dict(G, ROOT=self.root, guard=self.guard))
        self.enterContext(contextlib.redirect_stdout(io.StringIO()))

    def test_expected_manifest_authenticates_every_asset(self):
        with patch("runpy.run_path", return_value=R):
            self.assertEqual(S["candidate_digests"](), {
                name: R["digest"](self.folder / name) for name in R["ASSETS"]
            })
            self.guard.assert_called_once()
            (self.folder / "JetClash-linux-amd64.deb").write_bytes(b"other")
            with self.assertRaisesRegex(ValueError, "Asset SHA-256"):
                S["candidate_digests"]()
            self.manifest.write_bytes(R["sums"](self.folder, R["ASSETS"]))
            with self.assertRaisesRegex(ValueError, "manifest changed in transit"):
                S["candidate_digests"]()
            (self.folder / "extra").touch()
            with self.assertRaisesRegex(ValueError, "Unexpected or missing"):
                S["candidate_digests"]()

    def test_recheck_the_bytes_being_parsed(self):
        def changed(*args):
            self.manifest.write_bytes(b"other")
            return self.digest

        with patch("runpy.run_path", return_value=dict(R, verify=changed)), \
                self.assertRaisesRegex(ValueError, "manifest changed after verification"):
            S["candidate_digests"]()

    def test_manifest_is_required_before_and_after_the_guest_check(self):
        self.guard.return_value = "x86_64-pc-windows-msvc"
        window = Mock()
        with patch.dict(os.environ, ProgramFiles=str(self.root), JETCLASH_TEST_SCOPE="window"), \
                patch.dict(G, windows_window=window, CI={"check_host": Mock()}), \
                patch("sys.platform", "win32"), patch("os.chdir"), patch("subprocess.run"), \
                patch("runpy.run_path", return_value=R):
            with patch.dict(os.environ):
                del os.environ[S["CANDIDATE"]]
                with self.assertRaisesRegex(ValueError, "original manifest"):
                    S["main"]()
            with patch.dict(os.environ, {S["CANDIDATE"]: "f" * 64}), \
                    self.assertRaisesRegex(ValueError, "manifest changed"):
                S["main"]()
            window.assert_not_called()
            S["main"]()
            window.assert_called_once()
            window.side_effect = lambda *_: self.manifest.unlink()
            with self.assertRaisesRegex(ValueError, "missing release files"):
                S["main"]()
            self.assertEqual(window.call_count, 2)

    def test_broken_candidate_never_falls_back_to_a_build_or_runs_a_probe(self):
        target = "x86_64-pc-windows-msvc"
        self.guard.return_value = target
        smoke = Mock()
        verify = Mock()
        scripts = [dict(VERIFY={"unpack_candidate": verify}, check_copy=smoke), R]
        (self.folder / "JetClash-windows-x86_64.zip").unlink()
        for scope, generation in (("window", "window"), ("installed", "upgrade")):
            with patch.dict(os.environ, JETCLASH_TEST_SCOPE=scope), \
                    patch("runpy.run_path", side_effect=scripts), patch("subprocess.run") as build:
                with self.assertRaisesRegex(ValueError, "missing release files"):
                    S["packaged"](self.root, generation, target, False)
                build.assert_not_called()
                verify.assert_not_called()
                smoke.assert_not_called()

    def test_existing_archive_and_image_are_rechecked_and_never_rebuilt(self):
        for target, system, arch, generation in (
            ("x86_64-pc-windows-msvc", "windows", "x86_64", "window"),
            ("x86_64-pc-windows-msvc", "windows", "x86_64", "upgrade"),
            ("x86_64-apple-darwin", "macos", "x86_64", "upgrade"),
            ("aarch64-apple-darwin", "macos", "arm64", "upgrade"),
        ):
            with self.subTest(target=target, generation=generation), tempfile.TemporaryDirectory() as tmp:
                self.guard.return_value = target
                mac = system == "macos"
                scope = "window" if generation == "window" else "installed"
                ext = "" if mac else ".exe"
                directory = Path(tmp) / generation
                archive = self.folder / f"JetClash-{system}-{arch}.zip"
                app = directory / ("JetClash.app" if mac else archive.stem)
                binaries = app / "Contents/MacOS" if mac else app
                desktop = binaries / ("jetclash" + ext)
                service = binaries / ("jetclash-service" + ext)

                def unpack(*args):
                    self.assertEqual(args, (archive, R["digest"](archive), directory, system, arch, target))
                    binaries.mkdir(parents=True)
                    desktop.write_bytes(b"desktop")
                    service.write_bytes(b"helper")
                    return app

                binary = self.root / "target" / ("coordinator" + ext)
                binary.parent.mkdir(exist_ok=True)
                binary.write_bytes(b"external")
                client, smoke, check_zip, image = Mock(return_value=binary), Mock(), Mock(), Mock()
                scripts = [dict(VERIFY=dict(unpack_candidate=unpack, check_zip=check_zip),
                                check_copy=smoke), R, dict(verify_image=image)]
                with patch.dict(os.environ, JETCLASH_TEST_SCOPE=scope), patch.dict(G, client=client), \
                        patch("runpy.run_path", side_effect=scripts), patch("subprocess.run") as build:
                    result, coordinator = S["packaged"](Path(tmp), generation, target, mac)
                self.assertEqual(result, app)
                self.assertEqual(coordinator.read_bytes(), b"external")
                build.assert_not_called()
                smoke.assert_called_once_with(directory, system, arch, target, archive)
                check_zip.assert_called_once_with(app, archive)
                if mac:
                    image.assert_called_once_with(archive.with_suffix(".dmg"), app, archive, system, arch, target)
                else:
                    image.assert_not_called()
                client.assert_called_once_with(service, mac, None if scope == "window" else generation,
                                               packaged=desktop)
