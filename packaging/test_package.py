"""Fixture tests: no Cargo, Keychain, signatures, registration or app execution."""

import hashlib
import json
import os
from pathlib import Path
import plistlib
import runpy
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile


SCRIPT = Path(__file__).resolve().parents[1] / "scripts/package-jetclash.py"
pkg = runpy.run_path(str(SCRIPT))
IDENTITY = "Developer ID Application: Example (TEST123456)"


def shader(profile, index):
    return b"DXBC" + bytes(16) + struct.pack("<IIII4sIIII", 1, 56, 1, 36, b"SHDR",
                                             12, profile, 3, index)


@unittest.skipUnless(sys.platform == "darwin", "requires macOS iconutil")
class IconTests(unittest.TestCase):
    def test_checked_in_icon_dimensions(self):
        with tempfile.TemporaryDirectory() as tmp:
            iconset = Path(tmp) / "JetClash.iconset"
            subprocess.run(["/usr/bin/iconutil", "-c", "iconset", pkg["mac_icon"](),
                            "-o", iconset], check=True)
            for size in (16, 32, 128, 256, 512):
                for scale, suffix in ((1, ".png"), (2, "@2x.png")):
                    png = iconset / f"icon_{size}x{size}{suffix}"
                    with png.open("rb") as src:
                        header = src.read(24)
                    self.assertEqual(header[:8], b"\x89PNG\r\n\x1a\n")
                    self.assertEqual(header[16:24], (size * scale).to_bytes(4, "big") * 2)


class PackageTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.work = self.root / "stage"
        self.work.mkdir()
        self.enterContext(patch.dict(pkg["stage"].__globals__, ROOT=self.root))
        self.run = self.enterContext(patch("subprocess.run"))
        self.run.side_effect = self.tool
        self.signers = {}
        self.launch = self.root / "crates/tun/native/macos" / pkg["TUN_PLIST"]
        pkg["copy"](SCRIPT.parents[1] / "crates/tun/native/macos" / self.launch.name, self.launch)
        self.local = self.launch.with_name(pkg["LOCAL_PLIST"])
        pkg["copy"](SCRIPT.parents[1] / "crates/tun/native/macos" / self.local.name, self.local)
        self.binary = self.root / "target/release/jetclash"
        self.expected = {"mihomo", "Country.mmdb", "geosite.dat", "geoip.dat",
                         "MIHOMO-LICENSE", "META-RULES-DAT-LICENSE"}
        for name in ("target/release/jetclash", "LICENSE", "NOTICE.txt",
                     "assets/phosphor/LICENSE", "assets/local.yaml",
                     "packaging/NOTICES.md", "engines/extra", "engines/EXTRA-LICENSE",
                     "engines/mihomo.exe", *("engines/" + f for f in self.expected)):
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("dummy " + name)
        for name in ("assets/mark.svg", "packaging/JetClash.icns"):
            pkg["copy"](SCRIPT.parents[1] / name, self.root / name)
        (self.root / "Cargo.toml").write_text('[package]\nversion="1.2.3"')

    def tool(self, cmd, **kwargs):
        if cmd[0] == "cargo":
            name = cmd[cmd.index("--bin") + 1]
            binary = self.binary.with_name(name + self.binary.suffix)
            env = kwargs["env"]
            pin = env.get(pkg["CORE_PIN"], "") + env.get(pkg["SERVICE_PIN"], "")
            binary.write_bytes(b"fixture:" + name.encode() + pin.encode())
            if env.get(pkg["LOCAL_MODE"]) == "local":
                with binary.open("ab") as f:
                    f.write(self.local.read_bytes())
            event = {"reason": "compiler-artifact", "executable": str(binary), "features": []}
            events = [event]
            if binary.name == "jetclash.exe":
                self.assertNotIn("GPUI_SHADERS_DIR", env)
                out = self.root / "shaders"
                out.mkdir(exist_ok=True)
                events.insert(0, {"reason": "build-script-executed",
                                  "package_id": "registry+fixture#gpui_renderer_d3d11@0.3.0",
                                  "out_dir": str(out)})
                with binary.open("ab") as f:
                    for i, module in enumerate(pkg["SHADERS"]):
                        for stage, profile in (("vs", 0x10041), ("ps", 0x41)):
                            code = shader(profile, i)
                            (out / f"{module}_{stage}.cso").write_bytes(code)
                            f.write(code)
            return subprocess.CompletedProcess(cmd, 0, "\n".join(map(json.dumps, events)).encode())
        self.assertNotIn(Path(cmd[0]).name, {"brew", "iconutil", "rsvg-convert", "clang"})
        if "--sign" in cmd:
            self.signers[cmd[-1]] = cmd[cmd.index("--sign") + 1]
            if cmd[-1].name == "mihomo":
                cmd[-1].write_bytes(b"signed")
            elif cmd[-1].is_file():
                cmd[-1].write_bytes(cmd[-1].read_bytes() + b"-signed")
        if "--display" in cmd:
            identity = self.signers[cmd[-1]]
            identifier = pkg["TUN_ID"] if cmd[-1].name == "jetclash-service" else pkg["APP_ID"]
            if cmd[-1].name == "mihomo":
                identifier += ".mihomo"
            details = ("Signature=adhoc\nTeamIdentifier=not set\n"
                       "CodeDirectory v=20500 flags=0x10002(adhoc,runtime)") if identity == "-" else (
                f"Authority={identity}\nTeamIdentifier=TEST123456\n"
                "CodeDirectory v=20500 flags=0x10000(runtime)\nTimestamp=Dec 1, 2026")
            return subprocess.CompletedProcess(cmd, 0, stderr=f"Identifier={identifier}\n{details}")
        return subprocess.CompletedProcess(cmd, 0)

    def mac(self, identity=None):
        return pkg["stage"](self.work, False, "aarch64-apple-darwin", "macos", "arm64", identity)

    def test_desktop_binds_the_packaged_core_to_verified_upstream_bytes(self):
        verifier = runpy.run_path(str(SCRIPT.with_name("prepare-engines.py")))
        runtime = (SCRIPT.parents[1] / "src/runtime/update.rs").read_text("utf-8")
        service = (SCRIPT.parents[1] / "crates/tun/src/service/assets.rs").read_text("utf-8")
        self.assertIn(f'option_env!("{pkg["CORE_PIN"]}")', runtime)
        self.assertIn(f'option_env!("{pkg["CORE_PIN"]}")', service)
        self.assertIn('format!("jetclash-mihomo:{upstream}:{actual}")', runtime)
        for target, (_, payload) in verifier["MIHOMO_SHA"].items():
            self.assertIn(payload, runtime)
            if "windows" in target or "darwin" in target:
                self.assertIn(payload, service)
        for payload in verifier["GEO_SHA"].values():
            self.assertIn(payload, service)

    def test_mac(self):
        app = self.mac()
        contents = app / "Contents"
        resources = contents / "Resources"
        engines = resources / "engines"
        self.assertEqual(app.name, "JetClash.app")
        self.assertTrue((contents / "MacOS/jetclash").is_file())
        self.assertEqual((resources / "JetClash.icns").read_bytes(),
                         (self.root / "packaging/JetClash.icns").read_bytes())
        self.assertEqual({p.name for p in engines.iterdir()}, self.expected - {"mihomo"})
        self.assertTrue((resources / "assets/phosphor/LICENSE").is_file())
        self.assertFalse((resources / "NOTICE.txt").exists())
        self.assertEqual((self.root / "engines/mihomo").read_text(), "dummy engines/mihomo")
        core = contents / "MacOS/mihomo"
        self.assertEqual(list(app.rglob("mihomo")), [core])
        self.assertEqual(core.read_text(), "signed")
        commands = [call.args[0] for call in self.run.call_args_list]
        self.assertIn("--verify", commands[0])
        self.assertEqual(commands[0][-1], engines)
        signing = [cmd for cmd in commands if "--sign" in cmd]
        service = core.with_name("jetclash-service")
        self.assertEqual([cmd[-1] for cmd in signing], [core, service, app])
        self.assertIn(pkg["TUN_ID"], signing[1])
        self.assertFalse((contents / "Library/LaunchDaemons").exists())
        self.assertIn(self.local.read_bytes(), service.read_bytes())
        self.assertIn(f"jetclash-service:{pkg['digest'](service)}".encode(),
                      (contents / "MacOS/jetclash").read_bytes())
        self.assertIn(["/usr/bin/codesign", "--verify", "--strict", core], commands)
        for cmd in signing:
            self.assertIn("--timestamp=none", cmd)
            self.assertIn("runtime", cmd)
            self.assertEqual(cmd[cmd.index("--sign") + 1], "-")
        info = plistlib.loads((contents / "Info.plist").read_bytes())
        self.assertEqual(info["CFBundleIdentifier"], "app.justus.JetClash")
        self.assertEqual(info["CFBundleVersion"], "1.2.3")
        self.assertEqual([item["CFBundleURLSchemes"][0] for item in info["CFBundleURLTypes"]],
                         ["jetclash", "clash-verge", "clash"])
        doc = info["CFBundleDocumentTypes"][0]
        self.assertEqual(doc["LSHandlerRank"], "Alternate")
        self.assertEqual(doc["CFBundleTypeExtensions"], ["yml", "yaml"])

    def test_mac_icon_requires_matching_master_and_render(self):
        for name in ("assets/mark.svg", "packaging/JetClash.icns"):
            with self.subTest(name=name):
                path = self.root / name
                original = path.read_bytes()
                path.write_bytes(original + b"changed")
                with self.assertRaisesRegex(ValueError, "--regenerate-icon"):
                    self.mac()
                path.write_bytes(original)
                self.run.assert_not_called()

    def test_missing_icon_license_prevents_staging(self):
        (self.root / "assets/phosphor/LICENSE").unlink()
        with self.assertRaisesRegex(ValueError, "phosphor"):
            self.mac()
        self.run.assert_not_called()

    def test_explicit_identity_signs_inside_out(self):
        identity = IDENTITY
        keychain = self.root / "temporary.keychain-db"
        with patch.dict(os.environ, {pkg["CORE_PIN"]: "untrusted", pkg["LOCAL_MODE"]: "local",
                                     pkg["SERVICE_PIN"]: "untrusted"}):
            app = pkg["stage"](self.work, False, "aarch64-apple-darwin", "macos", "arm64",
                               identity, keychain=keychain)
        for call in self.run.call_args_list:
            if call.args[0][0] == "cargo":
                self.assertNotIn(pkg["LOCAL_MODE"], call.kwargs["env"])
                self.assertNotIn(pkg["SERVICE_PIN"], call.kwargs["env"])
        core = app / "Contents/MacOS/mihomo"
        commands = [call.args[0] for call in self.run.call_args_list]
        signing = [cmd for cmd in commands if "--sign" in cmd]
        daemon = core.with_name("jetclash-service")
        launch = app / "Contents/Library/LaunchDaemons" / self.launch.name
        self.assertIn(b"<string>TEST123456</string>", launch.read_bytes())
        self.assertEqual([cmd[-1] for cmd in signing], [core, daemon, app])
        for cmd in signing:
            self.assertIn(identity, cmd)
            self.assertEqual(cmd[cmd.index("--keychain") + 1], keychain)
            self.assertIn("runtime", cmd)
            self.assertIn("--timestamp", cmd)
            self.assertNotIn("--deep", cmd)
        helper, cargo = [i for i, cmd in enumerate(commands) if cmd[0] == "cargo"]
        self.assertLess(commands.index(signing[0]), helper)
        self.assertLess(helper, commands.index(signing[1]))
        self.assertIn(["/usr/bin/codesign", "--verify", "--strict", core], commands[:helper])
        self.assertIn(["/usr/bin/codesign", "--verify", "--strict", daemon], commands[:cargo])
        self.assertLess(cargo, commands.index(signing[2]))
        self.assertEqual([cmd[-1] for cmd in commands[cargo:] if "--all-architectures" in cmd],
                         [core, daemon, app])
        requirements = [cmd[-2] for cmd in commands if str(cmd[-2]).startswith("-R=")]
        self.assertEqual(len(requirements), 3)
        self.assertTrue(all("anchor apple generic" in r and "TEST123456" in r for r in requirements))
        original = hashlib.sha256(b"dummy engines/mihomo").hexdigest()
        signed = hashlib.sha256(b"signed").hexdigest()
        for binary in (core.with_name("jetclash"), daemon):
            self.assertIn(f"jetclash-mihomo:{original}:{signed}".encode(), binary.read_bytes())

    def test_adhoc_reseals_core_and_rejects_service_changes(self):
        app = self.mac()
        self.assertIn(hashlib.sha256(b"signed").hexdigest().encode(),
                      (app / "Contents/MacOS/jetclash").read_bytes())
        with (app / "Contents/MacOS/jetclash-service").open("ab") as f:
            f.write(b"changed")
        with self.assertRaisesRegex(ValueError, "service pin"):
            pkg["check_signatures"](app)

    def test_stale_desktop_binary_is_rejected(self):
        def tool(cmd, **kwargs):
            result = self.tool(cmd, **kwargs)
            if cmd[0] == "cargo":
                self.binary.write_bytes(b"old pin")
            return result

        self.run.side_effect = tool
        with self.assertRaisesRegex(ValueError, "bundled core pin"):
            self.mac(IDENTITY)

    def test_nested_verification_failure_prevents_build_and_seal(self):
        def tool(cmd, **kwargs):
            if cmd[0] == "/usr/bin/codesign" and "--verify" in cmd:
                raise subprocess.CalledProcessError(1, cmd)
            return self.tool(cmd, **kwargs)

        self.run.side_effect = tool
        with self.assertRaises(subprocess.CalledProcessError):
            self.mac(IDENTITY)
        commands = [call.args[0] for call in self.run.call_args_list]
        self.assertFalse(any(cmd[0] == "cargo" for cmd in commands))
        self.assertEqual([cmd[-1].name for cmd in commands if "--sign" in cmd], ["mihomo"])

    def assert_sealed_core_unchanged(self, identity):
        def tool(cmd, **kwargs):
            if "--sign" in cmd and cmd[-1].is_dir():
                (cmd[-1] / "Contents/MacOS/mihomo").write_bytes(b"changed")
            return self.tool(cmd, **kwargs)

        self.run.side_effect = tool
        with self.assertRaisesRegex(ValueError, "unexpectedly changed"):
            self.mac(identity)

    def test_valid_core_must_remain_byte_identical(self):
        self.assert_sealed_core_unchanged(None)

    def test_signed_core_must_remain_byte_identical(self):
        self.assert_sealed_core_unchanged(IDENTITY)

    def test_daemon_seal_and_release_metadata(self):
        def change(cmd, **kwargs):
            if "--sign" in cmd and cmd[-1].is_dir():
                (cmd[-1] / "Contents/MacOS/jetclash-service").write_bytes(b"changed")
            return self.tool(cmd, **kwargs)

        self.run.side_effect = change
        with self.assertRaisesRegex(ValueError, "changed the TUN daemon"):
            self.mac(IDENTITY)
        self.run.side_effect = self.tool
        app = self.work / "JetClash.app"
        for path in (app, app / "Contents/MacOS/jetclash-service", app / "Contents/MacOS/mihomo"):
            for field in ("TeamIdentifier", "Authority", "runtime", "Timestamp"):
                def invalid(cmd, **kwargs):
                    result = self.tool(cmd, **kwargs)
                    if "--display" in cmd and cmd[-1] == path:
                        result.stderr = result.stderr.replace(field, "bad")
                    return result
                self.run.side_effect = invalid
                with self.subTest(path=path, field=field), self.assertRaisesRegex(ValueError, "Developer ID"):
                    pkg["check_signatures"](app, IDENTITY)

    def test_unexpected_launch_keys_prevent_signing(self):
        data = plistlib.loads(self.launch.read_bytes())
        for key, value in (("Program", "/bin/sh"), ("RunAtLoad", True),
                           ("MachServices", {"other": True}),
                           ("MachServices", {pkg["TUN_ID"]: True}),
                           ("MachServices", {pkg["TUN_ID"] + ".maintenance": True}),
                           ("BundleProgram", "../bad")):
            self.launch.write_bytes(plistlib.dumps({**data, key: value}))
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "launch plist"):
                pkg["launch_plist"](IDENTITY)

    def test_local_job_is_demand_started_from_the_protected_copy_only(self):
        data = plistlib.loads(self.local.read_bytes())
        for key, value in (("RunAtLoad", True), ("KeepAlive", True), ("Program", "/bin/sh"),
                           ("ProgramArguments", ["/Applications/JetClash.app/Contents/MacOS/jetclash-service"]),
                           ("MachServices", {pkg["TUN_ID"]: True}), ("Label", pkg["TUN_ID"])):
            self.local.write_bytes(plistlib.dumps({**data, key: value}))
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "launch plist"):
                pkg["launch_plist"]()

    def test_wrong_team_in_sealed_plist_and_runtime_exception(self):
        app = self.mac(IDENTITY)
        launch = app / "Contents/Library/LaunchDaemons" / self.launch.name
        data = launch.read_bytes()
        launch.write_bytes(data.replace(b"TEST123456", b"DIFF123456"))
        with self.assertRaisesRegex(ValueError, "launch plist"):
            pkg["check_signatures"](app, IDENTITY)
        launch.write_bytes(data)

        def exception(cmd, **kwargs):
            result = self.tool(cmd, **kwargs)
            if "--entitlements" in cmd and cmd[-1].name == "jetclash-service":
                result.stdout = plistlib.dumps({"com.apple.security.get-task-allow": True})
            return result
        self.run.side_effect = exception
        with self.assertRaisesRegex(ValueError, "entitlements"):
            pkg["check_signatures"](app, IDENTITY)

    def test_macos_packaging_uses_the_native_architecture(self):
        with patch("subprocess.check_output", return_value="host: x86_64-apple-darwin\n"):
            self.assertEqual(pkg["host"](), ("x86_64-apple-darwin", "macos", "x86_64"))
        with patch("subprocess.check_output", return_value="host: aarch64-apple-darwin\n"):
            self.assertEqual(pkg["host"](), ("aarch64-apple-darwin", "macos", "arm64"))

    def test_macos_daemon_compilation(self):
        self.mac()
        self.check_daemon_compilation()

    def test_intel_daemon_compilation(self):
        pkg["stage"](self.work, False, "x86_64-apple-darwin", "macos", "x86_64", None)
        self.check_daemon_compilation()

    def check_daemon_compilation(self):
        helper, desktop = [c for c in self.run.call_args_list if c.args[0][0] == "cargo"]
        cmd = helper.args[0]
        self.assertEqual(cmd[cmd.index("--manifest-path") + 1], "crates/tun/Cargo.toml")
        self.assertEqual(cmd[cmd.index("--bin") + 1], "jetclash-service")
        self.assertIn("--locked", cmd)
        self.assertEqual(helper.kwargs["env"]["MACOSX_DEPLOYMENT_TARGET"], "13.0")
        self.assertEqual(helper.kwargs["env"][pkg["CORE_PIN"]], desktop.kwargs["env"][pkg["CORE_PIN"]])
        for call in (helper, desktop):
            self.assertEqual(call.kwargs["env"][pkg["LOCAL_MODE"]], "local")
        self.assertNotIn(pkg["SERVICE_PIN"], helper.kwargs["env"])
        self.assertRegex(desktop.kwargs["env"][pkg["SERVICE_PIN"]], r"^jetclash-service:[0-9a-f]{64}$")

    def test_failed_publication_restores_prior_outputs(self):
        dist = self.root / "dist"
        dist.mkdir()
        app = self.work / "JetClash.app"
        app.mkdir()
        (dist / app.name).mkdir()
        (dist / app.name / "previous").write_text("previous")
        missing = self.work / "missing.zip"
        (dist / missing.name).write_bytes(b"old zip")
        with self.assertRaises(FileNotFoundError):
            pkg["publish"](dist, app, missing)
        self.assertTrue((dist / app.name / "previous").exists())
        self.assertEqual((dist / missing.name).read_bytes(), b"old zip")

    def test_verification_failure_stops_signing(self):
        self.run.side_effect = subprocess.CalledProcessError(1, "verify")
        with self.assertRaises(subprocess.CalledProcessError):
            self.mac()
        self.run.assert_called_once()

    def test_portable_and_zip(self):
        for system, target in (("windows", "x86_64-pc-windows-msvc"),
                               ("linux", "x86_64-unknown-linux-gnu")):
            if system == "windows":
                self.binary = self.binary.with_suffix(".exe")
            else:
                self.binary = self.binary.with_suffix("")
            app = pkg["stage"](self.work, False, target, system, "x86_64", None)
            exe = ".exe" if system == "windows" else ""
            self.assertEqual({p.name for p in (app / "engines").iterdir()},
                             (self.expected - {"mihomo"}) | {"mihomo" + exe})
            for name in ("jetclash" + exe, "LICENSE", "JetClash-NOTICES.md",
                         "assets/phosphor/LICENSE", "JetClash.svg"):
                self.assertTrue((app / name).is_file())
            self.assertFalse((app / "NOTICE.txt").exists())
            self.assertFalse((app / "assets/local.yaml").exists())
            if system == "windows":
                service = app / "jetclash-service.exe"
                self.assertTrue(service.is_file())
                pin = f"jetclash-service:{pkg['digest'](service)}"
                self.assertTrue(pkg["contains_pin"](app / "jetclash.exe", pin))
            else:
                self.assertFalse((app / "jetclash-service").exists())
            a, b = self.work / "a.zip", self.work / "b.zip"
            pkg["archive"](app, a)
            pkg["archive"](app, b)
            self.assertEqual(a.read_bytes(), b.read_bytes())
            with zipfile.ZipFile(a) as archive:
                self.assertEqual(archive.namelist(), sorted(archive.namelist()))
                self.assertIn(app.name + "/engines/mihomo" + exe, archive.namelist())
        self.assertEqual(self.run.call_count, 5)

    def test_windows_package_needs_all_sixteen_matching_compiled_shaders(self):
        self.binary = self.binary.with_suffix(".exe")
        with patch.dict(os.environ, GPUI_SHADERS_DIR="untrusted"):
            binary = pkg["build"](False, "windows")
        out = self.root / "shaders"
        self.assertEqual(len(list(out.glob("*.cso"))), 16)
        for folders in ([], [out, out]):
            with self.assertRaisesRegex(ValueError, "one GPUI"):
                pkg["check_shaders"](binary, folders)
        path = out / "shadow_vs.cso"
        original = path.read_bytes()
        for data in [b"", bytes(len(original)), original[:-1], original + b"extra",
                     shader(0x41, 2), shader(0x10041, 99),
                     original[:32] + bytes([255] * 4) + original[36:],
                     original[:40] + bytes([255] * 4) + original[44:],
                     original[:48] + bytes(4) + original[52:]]:
            path.write_bytes(data)
            with self.assertRaisesRegex(ValueError, "shadow_vs.cso"):
                pkg["check_shaders"](binary, [out])
        path.unlink()
        with self.assertRaisesRegex(ValueError, "shadow_vs.cso"):
            pkg["check_shaders"](binary, [out])

    def test_cargo_profiles_and_driver_guard(self):
        self.run.side_effect = None
        self.enterContext(patch.dict(os.environ, {pkg["CORE_PIN"]: "untrusted",
                                                  pkg["SERVICE_PIN"]: "untrusted"}))
        for debug in (False, True):
            path = self.root / "target" / ("debug" if debug else "release") / "jetclash"
            event = {"reason": "compiler-artifact", "executable": str(path), "features": []}
            self.run.return_value.stdout = json.dumps(event).encode()
            self.assertEqual(pkg["build"](debug, "linux"), path)
            args = self.run.call_args.args[0]
            self.assertNotIn(pkg["CORE_PIN"], self.run.call_args.kwargs["env"])
            self.assertNotIn(pkg["SERVICE_PIN"], self.run.call_args.kwargs["env"])
            self.assertEqual(args[:3], ["cargo", "build", "--locked"])
            self.assertEqual("--release" in args, not debug)
            self.assertNotIn("--features", args)
            event["features"] = ["ui-driver"]
            self.run.return_value.stdout = json.dumps(event).encode()
            with self.assertRaises(ValueError):
                pkg["build"](debug, "linux")


if __name__ == "__main__":
    unittest.main()
