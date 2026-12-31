"""Offline package checks with temporary files and simulated platform tools."""

import os
from pathlib import Path, PureWindowsPath
import plistlib
import runpy
import shutil
import subprocess
import tempfile
import tomllib
import unittest
from unittest.mock import Mock, patch
import zipfile


ROOT = Path(__file__).resolve().parents[1]
DMG = runpy.run_path(str(ROOT / "scripts/package-dmg.py"))
V = DMG["VERIFY"]
PKG = V["PKG"]
SMOKE = DMG["SMOKE"]


def machine_fixture(system, arm=False):
    header = bytearray(64)
    if system == "linux":
        header[:7] = b"\x7fELF\x02\x01\x01"
        header[16:18] = b"\x03\x00"
        header[18:20] = (183 if arm else 62).to_bytes(2, "little")
    else:
        header[:2] = b"MZ"
        header[60:] = (64).to_bytes(4, "little")
        header.extend(b"PE\0\0")
        header.extend((0xAA64 if arm else 0x8664).to_bytes(2, "little"))
        header.extend(bytes(18) + b"\x0b\x02")
    return header


class VerificationTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dist = Path(tmp.name)
        self.app = self.dist / "JetClash.app"
        self.contents = self.app / "Contents"
        self.resources = self.contents / "Resources"
        self.zip = self.dist / PKG["package_name"]("macos", "arm64")
        self.output = self.zip.with_suffix(".dmg")
        self.args = self.dist, "macos", "arm64", "aarch64-apple-darwin"
        self.core = self.contents / "MacOS/mihomo"
        self.exe = self.core.with_name("jetclash")
        self.core.parent.mkdir(parents=True)
        self.core.write_bytes(b"signed core")
        upstream = V["ENGINE"]["MIHOMO_SHA"][self.args[-1]][1]
        self.exe.write_text(f"jetclash-mihomo:{upstream}:{PKG['digest'](self.core)}")
        self.daemon = self.core.with_name("jetclash-service")
        self.daemon.write_bytes(b"daemon:" + self.exe.read_bytes() + PKG["launch_plist"]())
        with self.exe.open("ab") as out:
            out.write(f"jetclash-service:{PKG['digest'](self.daemon)}".encode())
        self.launch = self.contents / "Library/LaunchDaemons" / PKG["TUN_PLIST"]
        for binary in (self.core, self.exe, self.daemon):
            binary.chmod(0o755)
        PKG["notices"](self.resources)
        shutil.copyfile(ROOT / "packaging/JetClash.icns", self.resources / "JetClash.icns")
        (self.contents / "_CodeSignature").mkdir()
        (self.contents / "_CodeSignature/CodeResources").write_bytes(b"seal")
        self.plist = self.contents / "Info.plist"
        version = tomllib.loads((ROOT / "Cargo.toml").read_text("utf-8"))["package"]["version"]
        self.plist.write_bytes(plistlib.dumps(PKG["info_plist"](version)))
        engines = self.resources / "engines"
        engines.mkdir()
        for name in PKG["ENGINE_LICENSES"]:
            shutil.copyfile(ROOT / "engines" / name, engines / name)
        geo = {}
        for name in PKG["DATA"]:
            (engines / name).write_text(name)
            geo[name] = PKG["digest"](engines / name)
        self.enterContext(patch.dict(V["ENGINE"], GEO_SHA=geo))
        self.enterContext(patch.dict(V["ENGINE"], native_target=lambda: self.args[-1]))
        self.archs = self.enterContext(patch("subprocess.check_output", return_value="arm64\n"))
        self.run = self.enterContext(patch("subprocess.run", side_effect=self.tool))
        self.calls = []

    def tool(self, cmd, **kwargs):
        self.assertTrue(kwargs["check"])
        self.calls.append(cmd)
        if cmd[1] == "--verify-install":
            exe = cmd[0]
            self.assertTrue(exe.is_file())
            self.assertFalse(exe.is_relative_to(self.dist))
            self.assertEqual(cmd, [exe, "--verify-install"])
            home = Path(kwargs["cwd"])
            self.assertFalse(exe.is_relative_to(home))
            self.assertEqual(list(home.iterdir()), [])
            env = kwargs["env"]
            for key in ("HOME", "USERPROFILE", "TMPDIR", "TMP", "TEMP"):
                self.assertEqual(Path(env[key]), home)
            self.assertEqual(Path(env["JETCLASH_HOME"]), home / "unused")
            self.assertNotIn("JETCLASH_VERIFY_CHILD", env)
            self.assertEqual(kwargs["timeout"], 60)
            self.assertEqual(kwargs["stdin"], subprocess.DEVNULL)
            self.smoke_home = home
            kwargs["stdout"].write(f"JetClash verified Mihomo {V['ENGINE']['STABLE']}\n".encode())
        elif cmd[1] == "--display":
            identifier = PKG["TUN_ID"] if cmd[-1].name == self.daemon.name else PKG["APP_ID"]
            if cmd[-1].name == "mihomo":
                identifier += ".mihomo"
            return subprocess.CompletedProcess(cmd, 0, stderr=(
                f"Identifier={identifier}\nSignature=adhoc\nTeamIdentifier=not set\n"
                "CodeDirectory v=20500 flags=0x10002(adhoc,runtime)"))
        elif cmd[0].endswith("iconutil"):
            cmd[-1].mkdir()
            for size in (16, 32, 128, 256, 512):
                for suffix in (".png", "@2x.png"):
                    (cmd[-1] / f"icon_{size}x{size}{suffix}").touch()
        elif cmd[1] == "create":
            cmd[-1].write_bytes(b"dmg")
        elif cmd[1] == "attach":
            self.assertTrue({"-readonly", "-noautoopen", "-nobrowse"} <= set(cmd))
            shutil.copytree(cmd[-1].parent / "source", cmd[-2], symlinks=True)
        return subprocess.CompletedProcess(cmd, 0)

    def verify(self):
        PKG["archive"](self.app, self.zip)
        V["verify"](*self.args)

    def test_replaced_icon_rejected_even_with_matching_zip(self):
        (self.resources / "JetClash.icns").write_bytes(b"other icon")
        with self.assertRaisesRegex(ValueError, "JetClash.icns mismatch"):
            self.verify()

    def test_missing_small_icon_rejected(self):
        def incomplete(cmd, **kwargs):
            result = self.tool(cmd, **kwargs)
            if str(cmd[0]).endswith("iconutil"):
                (cmd[-1] / "icon_16x16@2x.png").unlink()
            return result

        self.run.side_effect = incomplete
        with self.assertRaisesRegex(ValueError, "Missing icon_16x16@2x.png"):
            self.verify()

    @unittest.skipIf(os.name == "nt", "requires POSIX symlinks and modes")
    def test_image(self):
        PKG["archive"](self.app, self.zip)
        with patch("shutil.copytree", wraps=shutil.copytree) as copytree:
            DMG["build"](*self.args)
        self.assertEqual(self.output.read_bytes(), b"dmg")
        exe, switch = self.calls[-1]
        self.assertEqual(switch, "--verify-install")
        mount = next(c[-2] for c in self.calls if c[1] == "attach")
        copytree.assert_any_call(mount / self.app.name, exe.parents[2], symlinks=True)
        self.assertEqual([c[-1] for c in self.calls if "--all-architectures" in c],
                         [self.core, self.daemon, self.app, exe.with_name("mihomo"),
                           exe.with_name("jetclash-service"), exe.parents[2]])
        self.assertFalse(exe.exists())
        self.assertFalse(self.smoke_home.exists())
        self.assertEqual([c[1] for c in self.calls if str(c[0]).endswith("hdiutil")],
                          ["create", "verify", "attach", "detach"])

    @unittest.skipIf(os.name == "nt", "requires POSIX symlinks and modes")
    def test_failed_install_keeps_old_image(self):
        def fail(cmd, **kwargs):
            if cmd[1] == "--verify-install":
                self.tool(cmd, **kwargs)
                raise subprocess.TimeoutExpired(cmd, 60)
            return self.tool(cmd, **kwargs)

        self.run.side_effect = fail
        self.output.write_bytes(b"old")
        PKG["archive"](self.app, self.zip)
        with self.assertRaisesRegex(ValueError, "^Installation check timed out$"):
            DMG["build"](*self.args)
        self.assertIn("detach", [cmd[1] for cmd in self.calls])
        self.assertFalse(self.calls[-1][0].exists())
        self.assertFalse(self.smoke_home.exists())
        self.assertEqual(self.output.read_bytes(), b"old")

    @unittest.skipIf(os.name == "nt", "requires POSIX symlinks and modes")
    def test_verify_only_checks_the_sealed_image_and_refuses_late_changes(self):
        self.output.write_bytes(b"old")
        PKG["archive"](self.app, self.zip)

        def seal(image):
            self.assertEqual(self.calls[-1][1], "create")
            self.assertEqual(image.read_bytes(), b"dmg")
            image.write_bytes(b"sealed")

        def tool(cmd, **kwargs):
            if cmd[1] in ("verify", "attach"):
                self.assertEqual(cmd[-1].read_bytes(), b"sealed")
            if cmd[1] == "attach":
                self.image = cmd[-1]
            if cmd[1] == "detach":
                self.image.write_bytes(b"changed")
            return self.tool(cmd, **kwargs)

        self.run.side_effect = tool
        with self.assertRaisesRegex(ValueError, "Disk image changed"):
            DMG["build"](*self.args, seal=seal)
        self.assertEqual(self.output.read_bytes(), b"old")
        self.assertFalse(self.image.exists())

    @unittest.skipIf(os.name == "nt", "requires POSIX modes")
    def test_zip_rechecks_installed_signature_before_launch(self):
        def fail(cmd, **kwargs):
            if str(cmd[0]).endswith("codesign") and not cmd[-1].is_relative_to(self.dist):
                self.installed = cmd[-1]
                raise subprocess.CalledProcessError(1, cmd)
            return self.tool(cmd, **kwargs)

        self.run.side_effect = fail
        PKG["archive"](self.app, self.zip)
        with self.assertRaises(subprocess.CalledProcessError):
            SMOKE["smoke"](*self.args)
        self.assertFalse(self.installed.exists())
        self.assertNotIn("--verify-install", [cmd[1] for cmd in self.calls])

    @unittest.skipIf(os.name == "nt", "requires POSIX modes")
    def test_zip_smoke_cleanup_on_bad_output(self):
        def unexpected(cmd, **kwargs):
            result = self.tool(cmd, **kwargs)
            if cmd[1] == "--verify-install":
                kwargs["stdout"].write(b" " * 128 + b"unexpected")
            return result

        self.run.side_effect = unexpected
        PKG["archive"](self.app, self.zip)
        with self.assertRaisesRegex(ValueError, "unexpected installation"):
            SMOKE["smoke"](*self.args)
        self.assertFalse(self.calls[-1][0].exists())
        self.assertFalse(self.smoke_home.exists())

    def test_smoke_only_reports_known_failure_stages_and_numeric_os_errors(self):
        def fail(cmd, **kwargs):
            self.tool(cmd, **kwargs)
            kwargs["stderr"].write(diagnostics)
            raise subprocess.CalledProcessError(1, cmd)

        self.run.side_effect = fail
        generic = "Installation check exited with status 1"
        for diagnostics, expected in (
            (b"Error: JetClash verification: start (OS error 5)\r\n"
             b"Error: JetClash verification: worker\r\n", "Installation check failed: start (OS error 5)"),
            (b"private\nError: JetClash verification: cleanup\n", "Installation check failed: cleanup"),
            (b"Error: JetClash verification: private\n", generic),
            (b"Error: JetClash verification: profile private\n", generic),
            (b"Error: JetClash verification: start (OS error private)\n", generic),
            (b"x" * 1024 + b"\nError: JetClash verification: scratch\n", generic),
            (b"", generic),
        ):
            with self.subTest(expected=expected), self.assertRaises(ValueError) as caught:
                SMOKE["check_install"](Path(__file__).absolute())
            self.assertEqual(str(caught.exception), expected)
            self.assertFalse(self.smoke_home.exists())

    def test_smoke_does_not_print_command_paths_on_launch_failure_or_timeout(self):
        for cause, expected in (
            (subprocess.TimeoutExpired(["private-directory"], 60), "Installation check timed out"),
            (PermissionError(13, "denied", "private-directory"), "Could not launch installation check"),
        ):
            self.run.side_effect = cause
            with self.subTest(expected=expected), self.assertRaises(ValueError) as caught:
                SMOKE["check_install"](Path("private-directory"))
            self.assertEqual(str(caught.exception), expected)
            self.assertFalse(Path(self.run.call_args.kwargs["cwd"]).exists())

    def test_windows_smoke_exercises_alias_and_resolved_installation(self):
        target = "x86_64-pc-windows-msvc"
        original = self.dist / "SHORT~1/JetClash-windows-x86_64"
        resolved = self.dist / "Long Directory/JetClash-windows-x86_64/jetclash.exe"
        args = self.dist, "windows", "x86_64", target, self.zip
        calls = []
        with patch.dict(V["ENGINE"], native_target=lambda: target), \
                patch.dict(V, verify=lambda *args, **kwargs: original), \
                patch.object(Path, "resolve", return_value=resolved), \
                patch.dict(SMOKE["check_copy"].__globals__, check_install=calls.append):
            SMOKE["check_copy"](*args)
            self.assertEqual(calls, [original / "jetclash.exe", resolved] * 3)
            with patch.dict(SMOKE["check_copy"].__globals__, check_install=self.run):
                self.run.side_effect = ValueError("failed alias")
                with self.assertRaisesRegex(ValueError, "failed alias"):
                    SMOKE["check_copy"](*args)
                self.run.assert_called_once_with(original / "jetclash.exe")
                self.run.reset_mock()
                self.run.side_effect = [None, None, None, ValueError("failed later launch")]
                with self.assertRaisesRegex(ValueError, "failed later launch"):
                    SMOKE["check_copy"](*args)
                self.assertEqual(self.run.call_count, 4)
                self.run.assert_called_with(resolved)
            calls.clear()
            with patch.object(Path, "resolve", return_value=original / "jetclash.exe"):
                SMOKE["check_copy"](*args)
            self.assertEqual(calls, [original / "jetclash.exe"] * 3)

    def test_intel_mac_uses_native_layout_and_rejects_arm_candidate(self):
        with patch("sys.argv", ["verify-package.py", "--arch", "x86_64"]):
            self.assertEqual(V["options"]("verify")[1:], ("macos", "x86_64", "x86_64-apple-darwin"))
        self.assertEqual(V["candidate_files"]("macos", "x86_64"), V["candidate_files"]("macos", "arm64"))
        with self.assertRaisesRegex(ValueError, "native distribution"):
            V["unpack_candidate"](None, None, None, "macos", "x86_64", "aarch64-apple-darwin")
        with self.assertRaisesRegex(ValueError, "Expected a local"):
            V["candidate_files"]("macos", "i386")
        self.run.assert_not_called()

    def test_foreign_target_never_runs(self):
        with patch.dict(V["ENGINE"], native_target=lambda: "x86_64-apple-darwin"):
            for task in (SMOKE["smoke"], DMG["build"]):
                with self.assertRaisesRegex(ValueError, "native architecture"):
                    task(*self.args)
        self.run.assert_not_called()

    @unittest.skipIf(os.name == "nt", "requires POSIX symlinks and modes")
    def test_bad_image_detached_and_previous_output_preserved(self):
        def corrupt(cmd, **kwargs):
            result = self.tool(cmd, **kwargs)
            if cmd[1] == "attach":
                (cmd[-2] / "Applications").unlink()
            return result
        self.run.side_effect = corrupt
        self.output.write_bytes(b"old")
        PKG["archive"](self.app, self.zip)
        with self.assertRaises(OSError):
            DMG["build"](*self.args)
        self.assertEqual(self.calls[-1][1], "detach")
        self.assertEqual(self.output.read_bytes(), b"old")

    def test_wrong_core_arch(self):
        self.archs.side_effect = ["arm64", "x86_64"]
        with self.assertRaisesRegex(ValueError, "mihomo: expected arm64"):
            self.verify()

    def test_bad_tun_payload_with_matching_zip(self):
        self.archs.side_effect = ["arm64", "arm64", "x86_64"]
        with self.assertRaisesRegex(ValueError, "jetclash-service: expected"):
            self.verify()
        self.archs.side_effect = None
        self.daemon.unlink()
        with self.assertRaisesRegex(ValueError, "Missing embedded"):
            self.verify()
        self.daemon.write_bytes(b"daemon")
        with self.assertRaisesRegex(ValueError, "local TUN launch plist"):
            self.verify()
        self.daemon.write_bytes(b"daemon" + PKG["launch_plist"]())
        with self.assertRaisesRegex(ValueError, "service pin mismatch"):
            self.verify()
        with self.exe.open("ab") as out:
            out.write(f"jetclash-service:{PKG['digest'](self.daemon)}".encode())
        with self.assertRaisesRegex(ValueError, "jetclash-service: bundled Mihomo pin mismatch"):
            self.verify()
        self.launch.parent.mkdir(parents=True)
        self.launch.write_bytes(b"other")
        with self.assertRaisesRegex(ValueError, "launch plist"):
            self.verify()

    def test_adhoc_cannot_impersonate_a_developer_id_or_swap_identifiers(self):
        with self.assertRaisesRegex(ValueError, "Developer ID"):
            PKG["check_signatures"](self.app, "Developer ID Application: Example (TEST123456)")
        def swapped(cmd, **kwargs):
            result = self.tool(cmd, **kwargs)
            if "--display" in cmd and cmd[-1] == self.daemon:
                result.stderr = result.stderr.replace(PKG["TUN_ID"], PKG["APP_ID"])
            return result
        self.run.side_effect = swapped
        with self.assertRaisesRegex(ValueError, "identifier"):
            self.verify()

    def test_local_release_requires_the_runtime_policy_and_no_ticket(self):
        def local(cmd, **kwargs):
            if Path(cmd[0]).name == "verify-trust":
                self.assertEqual(cmd[1:], [self.app.resolve(), "-"])
                self.calls.append(cmd)
                if failure:
                    raise subprocess.CalledProcessError(1, cmd)
                return subprocess.CompletedProcess(cmd, 0)
            if cmd[0] == "/usr/bin/clang":
                self.assertIn("localCode(app, NO, 0, 0, a)", kwargs["input"])
                self.assertIn("localCode(helper, YES, 0, 0, b)", kwargs["input"])
            return self.tool(cmd, **kwargs)
        self.run.side_effect = local
        PKG["archive"](self.app, self.zip)
        failure = True
        with self.assertRaises(subprocess.CalledProcessError):
            V["verify"](*self.args, release=True)
        failure = False
        V["verify"](*self.args, release=True)
        self.assertEqual(Path(self.calls[-1][0]).name, "verify-trust")
        self.assertFalse(any("stapler" in cmd for cmd in self.calls))

    def test_local_release_rejects_unsigned_runtime_exceptions_and_team_id(self):
        for image in (self.app, self.daemon, self.core):
            for issue in ("runtime", "team", "entitlement"):
                def changed(cmd, **kwargs):
                    result = self.tool(cmd, **kwargs)
                    if cmd[1] == "--display" and cmd[-1] == image:
                        if issue == "runtime":
                            result.stderr = result.stderr.replace(",runtime", "")
                        if issue == "team":
                            result.stderr = result.stderr.replace("not set", "TEAM123456")
                        if issue == "entitlement" and "--entitlements" in cmd:
                            result.stdout = plistlib.dumps({"com.apple.security.get-task-allow": True})
                    return result
                self.run.side_effect = changed
                with self.subTest(image=image, issue=issue), self.assertRaises(ValueError):
                    self.verify()

    def test_release_rejects_adhoc_with_fake_ticket(self):
        (self.contents / "CodeResources").write_bytes(b"ticket")
        PKG["archive"](self.app, self.zip)
        for identity in (None, "Developer ID Application: Example (TEST123456)"):
            with self.assertRaisesRegex(ValueError, "Developer ID"):
                V["verify"](*self.args, identity, release=True)
        self.assertFalse(any("stapler" in cmd for cmd in self.calls))

    def test_release_requires_staple_and_runtime_policy(self):
        identity = "Developer ID Application: Example (TEST123456)"
        self.launch.parent.mkdir(parents=True)
        self.launch.write_bytes(PKG["launch_plist"](identity))
        ticket = self.contents / "CodeResources"
        def signed(cmd, **kwargs):
            if cmd[1] == "--display" and "--entitlements" not in cmd:
                identifier = PKG["TUN_ID"] if cmd[-1] == self.daemon else PKG["APP_ID"]
                return subprocess.CompletedProcess(cmd, 0, stderr=(
                    f"Identifier={identifier}\nAuthority={identity}\nTeamIdentifier=TEST123456\n"
                    "CodeDirectory v=20500 flags=0x10000(runtime)\nTimestamp=Dec 1, 2026"))
            if Path(cmd[0]).name == "verify-trust":
                self.assertEqual(cmd[1:], [self.app.resolve(), "TEST123456"])
                self.calls.append(cmd)
                if failure == "policy":
                    raise subprocess.CalledProcessError(1, cmd)
                return subprocess.CompletedProcess(cmd, 0)
            if cmd[0] == "/usr/bin/clang":
                self.assertIn("inspect(helper, team, @JC_SERVICE, NO)", kwargs["input"])
                self.assertIn("inspect(app, team, @JC_APP, YES)", kwargs["input"])
            if "stapler" in cmd:
                self.assertEqual(cmd[1:], ["stapler", "validate", self.app])
                if failure == "staple":
                    raise subprocess.CalledProcessError(1, cmd)
            return self.tool(cmd, **kwargs)

        self.run.side_effect = signed
        PKG["archive"](self.app, self.zip)
        with self.assertRaisesRegex(ValueError, "Missing stapled"):
            V["verify"](*self.args, identity, release=True)
        ticket.write_bytes(b"fixture ticket")
        ticket.chmod(0o644)
        PKG["archive"](self.app, self.zip)
        for failure in ("staple", "policy"):
            with self.subTest(failure=failure), self.assertRaises(subprocess.CalledProcessError):
                V["verify"](*self.args, identity, release=True)
        failure = None
        V["verify"](*self.args, identity, release=True)
        self.assertEqual(Path(self.calls[-1][0]).name, "verify-trust")

    def test_signature_failure(self):
        def fail(cmd, **kwargs):
            if cmd[0].endswith("codesign"):
                raise subprocess.CalledProcessError(1, cmd)
            return self.tool(cmd, **kwargs)
        self.run.side_effect = fail
        with self.assertRaises(subprocess.CalledProcessError):
            self.verify()

    def test_wrong_pin(self):
        self.core.write_bytes(b"other")
        with self.assertRaisesRegex(ValueError, "pin mismatch"):
            self.verify()

    def test_wrong_bundle_version(self):
        info = plistlib.loads(self.plist.read_bytes())
        info["CFBundleVersion"] = "wrong"
        self.plist.write_bytes(plistlib.dumps(info))
        with self.assertRaisesRegex(ValueError, "metadata"):
            self.verify()

    def test_wrong_resources(self):
        for name in ("LICENSE", "assets/phosphor/LICENSE", "engines/geoip.dat", "engines/MIHOMO-LICENSE"):
            path = self.resources / name
            old = path.read_bytes()
            path.write_bytes(b"wrong")
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.verify()
            path.write_bytes(old)

    def test_complete_legacy_snapshot_rejected(self):
        with patch.dict(V["ENGINE"], LEGACY_GEO_SHA=V["ENGINE"]["GEO_SHA"], GEO_SHA={}):
            with self.assertRaisesRegex(ValueError, "Geo snapshot"):
                self.verify()

    def test_zip_substitution_and_extra_entry(self):
        PKG["archive"](self.app, self.zip)
        self.core.write_bytes(b"Xigned core")
        with self.assertRaisesRegex(ValueError, "ZIP content"):
            V["verify"](*self.args)
        with zipfile.ZipFile(self.zip, "a") as package:
            package.writestr("../unexpected", b"file")
        with self.assertRaisesRegex(ValueError, "ZIP file list"):
            V["verify"](*self.args)

    @unittest.skipIf(os.name == "nt", "requires POSIX modes")
    def test_macos_candidate_needs_only_the_pinned_zip_and_checks_local_trust(self):
        PKG["archive"](self.app, self.zip)
        shutil.rmtree(self.app)
        dest = self.dist / "isolated"
        dest.mkdir()
        args = self.zip, PKG["digest"](self.zip), dest, *self.args[1:]
        for invalid in ("", "0" * 64, args[1].upper()):
            with self.assertRaisesRegex(ValueError, "SHA-256"):
                V["unpack_candidate"](self.zip, invalid, *args[2:])
        with self.assertRaisesRegex(ValueError, "native"):
            V["unpack_candidate"](*args[:-1], "x86_64-apple-darwin")
        self.assertEqual(list(dest.iterdir()), [])
        self.run.assert_not_called()
        trust = Mock()
        with patch.dict(V["unpack_candidate"].__globals__, check_trust=trust):
            app = V["unpack_candidate"](*args)
        trust.assert_called_once_with(app, "-")
        self.assertEqual(app, dest / self.app.name)
        with self.assertRaisesRegex(ValueError, "empty private"):
            V["unpack_candidate"](*args)
        self.assertFalse(self.app.exists())

    def test_candidate_rejects_changed_layout_and_link_before_writing_any_file(self):
        dest = self.dist / "private"
        dest.mkdir()
        names = sorted(V["candidate_files"]("macos", "arm64"))
        for issue in ("missing", "path", "case", "order", "link", "empty", "mode", "method"):
            files = names.copy()
            if issue == "missing":
                files.pop()
            if issue == "path":
                files[-1] = "../unexpected"
            if issue == "case":
                files[-1] = files[-1].lower()
            if issue == "order":
                files.reverse()
            with zipfile.ZipFile(self.zip, "w") as package:
                for name in files:
                    entry = zipfile.ZipInfo(name)
                    entry.create_system = 3
                    entry.compress_type = zipfile.ZIP_DEFLATED
                    entry.external_attr = (0o100755 if "/MacOS/" in name else 0o100644) << 16
                    if name == files[-1]:
                        if issue == "link":
                            entry.external_attr = 0o120777 << 16
                        if issue == "mode":
                            entry.external_attr = 0o100666 << 16
                        if issue == "method":
                            entry.compress_type = zipfile.ZIP_STORED
                    package.writestr(entry, b"" if issue == "empty" and name == files[-1] else b"fixture")
            with self.subTest(issue=issue), self.assertRaisesRegex(ValueError, "candidate"):
                V["unpack_candidate"](self.zip, PKG["digest"](self.zip), dest, *self.args[1:])
            self.assertEqual(list(dest.iterdir()), [])
            self.assertFalse((self.dist / "unexpected").exists())
        self.run.assert_not_called()

    def test_unsafe_zip_rejected_before_extraction(self):
        dest = self.dist / "install"
        dest.mkdir()
        for name in ("../escape", "/abs", "C:/drive", "a\\..\\escape",
                     "JetClash.app/Contents/Info.plist"):
            with self.subTest(name=name):
                PKG["archive"](self.app, self.zip)
                with zipfile.ZipFile(self.zip, "a") as archive:
                    if name.endswith("plist"):
                        with self.assertWarns(UserWarning):
                            archive.writestr(name, b"duplicate")
                    else:
                        archive.writestr(name, b"extra")
                with self.assertRaisesRegex(ValueError, "ZIP file list"):
                    V["check_zip"](self.app, self.zip, extract_to=dest)
                self.assertEqual(list(dest.iterdir()), [])
                self.assertFalse((self.dist / "escape").exists())

    def test_zip_link_and_nonempty_destination_rejected(self):
        app = self.dist / "portable"
        app.mkdir()
        (app / "jetclash").write_bytes(b"../other")
        entry = zipfile.ZipInfo("portable/jetclash")
        entry.create_system = 3
        entry.external_attr = 0o120777 << 16
        with zipfile.ZipFile(self.zip, "w") as archive:
            archive.writestr(entry, b"../other")
        dest = self.dist / "install"
        dest.mkdir()
        with self.assertRaisesRegex(ValueError, "ZIP mode mismatch"):
            V["check_zip"](app, self.zip, extract_to=dest)
        self.assertEqual(list(dest.iterdir()), [])
        (dest / "existing").write_bytes(b"keep")
        with self.assertRaisesRegex(ValueError, "empty private directory"):
            V["check_zip"](app, self.zip, extract_to=dest)
        self.assertEqual((dest / "existing").read_bytes(), b"keep")

    def test_machine_headers(self):
        for system in ("windows", "linux"):
            header = machine_fixture(system, arm=True)
            self.exe.write_bytes(header)
            V["check_machine"](self.exe, system, "arm64")
            for bad in (header[:-1], bytes(len(header)), header[:2]):
                self.exe.write_bytes(bad)
                with self.assertRaises(ValueError):
                    V["check_machine"](self.exe, system, "arm64")

    def test_portable_packages(self):
        for system, suffix, target in (("windows", ".exe", "x86_64-pc-windows-msvc"),
                                       ("linux", "", "x86_64-unknown-linux-gnu")):
            if os.name == "nt" and system == "linux":
                continue
            with self.subTest(system=system):
                app = self.dist / f"JetClash-{system}-x86_64"
                archive = self.dist / PKG["package_name"](system, "x86_64")
                shutil.copytree(self.resources, app)
                (app / "JetClash.icns").unlink()
                shutil.copyfile(ROOT / "assets/mark.svg", app / "JetClash.svg")
                exe = app / ("jetclash" + suffix)
                core = app / "engines" / ("mihomo" + suffix)
                for path in (exe, core):
                    path.write_bytes(machine_fixture(system))
                    path.chmod(0o755)
                if system == "windows":
                    service = app / "jetclash-service.exe"
                    service.write_bytes(machine_fixture(system) + b"service")
                    exe.write_bytes(exe.read_bytes() + f"jetclash-service:{PKG['digest'](service)}".encode())
                with (patch.dict(V["ENGINE"]["MIHOMO_SHA"], {target: ("", PKG["digest"](core))}),
                      patch.dict(V["ENGINE"], native_target=lambda: target)):
                    PKG["archive"](app, archive)
                    if system == "windows":
                        # The minimal PE fixture has the service pin but no icon tree.
                        with self.assertRaisesRegex(ValueError, r"PE32\+ resources"):
                            V["verify"](self.dist, system, "x86_64", target)
                        icons = Mock()
                        self.enterContext(patch.dict(V["WINDOWS_ICON"], verify_exe=icons))
                    SMOKE["smoke"](self.dist, system, "x86_64", target)
                    installed, switch = self.calls[-1]
                    self.assertEqual(switch, "--verify-install")
                    self.assertEqual(installed.name, exe.name)
                    self.assertFalse(installed.exists())
                    self.assertFalse(self.smoke_home.exists())
                    if system == "windows":
                        icons.assert_any_call(exe)
                        # The smoke test may also launch a resolved long path.
                        self.assertIn([icons.call_args.args[0], "--verify-install"], self.calls)
                        # Reproduce native Windows ordering on the POSIX checks runner.
                        ordered = sorted(V["inventory"](app).items(), key=lambda pair: PureWindowsPath(pair[0]))
                        with zipfile.ZipFile(archive, "w") as package:
                            for name, file in ordered:
                                entry = zipfile.ZipInfo(name)
                                entry.create_system = 3
                                entry.external_attr = (0o100755 if name.endswith(".exe") else 0o100644) << 16
                                package.writestr(entry, file.read_bytes(), compress_type=zipfile.ZIP_DEFLATED)
                        dest = self.dist / "candidate-copy"
                        dest.mkdir()
                        copy = V["unpack_candidate"](archive, PKG["digest"](archive), dest, system,
                                                     "x86_64", target)
                        self.assertEqual(copy, dest / app.name)
                        icons.assert_called_with(copy / exe.name)
                        self.assertEqual((copy / service.name).read_bytes(), service.read_bytes())
                        original = service.read_bytes()
                        for data, error in ((None, "Missing Windows TUN service"),
                                             (machine_fixture(system, arm=True), "expected x86_64"),
                                             (original + b"changed", "Windows service pin mismatch")):
                            if data is None:
                                service.unlink()
                            else:
                                service.write_bytes(data)
                            PKG["archive"](app, archive)
                            with self.assertRaisesRegex(ValueError, error):
                                V["verify"](self.dist, system, "x86_64", target)
                        service.write_bytes(original)
                    for path in (exe, core):
                        original = path.read_bytes()
                        path.write_bytes(machine_fixture(system, arm=True))
                        PKG["archive"](app, archive)
                        with (patch.dict(V["ENGINE"]["MIHOMO_SHA"], {target: ("", PKG["digest"](core))}),
                              self.assertRaisesRegex(ValueError, "expected x86_64")):
                            V["verify"](self.dist, system, "x86_64", target)
                        path.write_bytes(original)
                    core.write_bytes(b"other")
                    PKG["archive"](app, archive)
                    with self.assertRaisesRegex(ValueError, "Mihomo digest"):
                        V["verify"](self.dist, system, "x86_64", target)


if __name__ == "__main__":
    unittest.main()
