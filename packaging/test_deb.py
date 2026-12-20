"""Synthetic amd64 files and mocked dpkg/systemd; no installation or elevation."""

import hashlib
import io
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
D = runpy.run_path(str(ROOT / "scripts/package-deb.py"))


def members(package):
    with package.open("rb") as stream:
        if stream.read(8) != b"!<arch>\n":
            raise ValueError("ar header")
        while header := stream.read(60):
            if header[58:] != b"`\n":
                raise ValueError("ar member")
            size = int(header[48:58])
            yield header[:16].rstrip().decode(), stream.read(size)
            stream.read(size % 2)


class DebTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = self.root = Path(tmp.name)
        self.path = root / D["NAME"]
        self.enterContext(patch.dict(D["payload"].__globals__, ROOT=root))
        for name in ("Cargo.toml", "assets/mark.svg", "packaging/deb-guard.py",
                     *D["PKG"]["NOTICES"].values(), *("engines/" + n for n in D["PKG"]["ENGINE_LICENSES"]),
                     *(D["NATIVE"] + "/jetclash-tund." + n for n in ("service", "path"))):
            (root / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / name, root / name)
        for name, path in D["binaries"]().items():
            path.parent.mkdir(parents=True, exist_ok=True)
            header = bytearray(64)
            header[:7] = b"\x7fELF\x02\x01\x01"
            header[16:20] = b"\x03\0\x3e\0"
            path.write_bytes(header + name.encode())
        geo = {}
        for name in D["PKG"]["DATA"]:
            (root / "engines" / name).write_bytes(name.encode())
            geo[name] = hashlib.sha256(name.encode()).hexdigest()
        self.enterContext(patch.dict(D["ENGINE"], GEO_SHA=geo))
        pin = D["PKG"]["digest"](root / "engines/mihomo")
        self.enterContext(patch.dict(D["ENGINE"]["MIHOMO_SHA"], {D["TARGET"]: ("", pin)}))
        self.files = D["payload"]()

    def write(self, files):
        with self.path.open("wb") as dest:
            D["write_deb"](dest, files)

    def test_layout_and_static_verification(self):
        self.write(self.files)
        with patch("subprocess.run") as run:
            D["verify"](self.path)
            run.assert_not_called()
        parts = dict(members(self.path))
        self.assertEqual(list(parts), ["debian-binary", "control.tar.gz", "data.tar.gz"])
        self.assertEqual(parts["debian-binary"], b"2.0\n")
        with tarfile.open(fileobj=io.BytesIO(parts["control.tar.gz"])) as archive:
            self.assertEqual(set(archive.getnames()), {".", "./control", "./preinst", "./prerm", "./postinst"})
            control = archive.extractfile("./control").read()
            self.assertIn(b"Architecture: amd64", control)
            self.assertIn(b"pkexec, polkitd, polkit-1-auth-agent\n", control)
            self.assertIn(b"\nSuggests: systemd-resolved\n", control)
            self.assertNotIn(b"systemd-resolved", control.split(b"\nSuggests:")[0])
            self.assertIn(b"already enabled and active systemd-resolved", control)
            for name in ("./preinst", "./prerm", "./postinst"):
                compile(archive.extractfile(name).read(), name, "exec")
        with tarfile.open(fileobj=io.BytesIO(parts["data.tar.gz"])) as archive:
            self.assertTrue(archive.getmember("./etc/jetclash-tund").isdir())
            self.assertFalse(any(p.startswith("./etc/jetclash-tund/") for p in archive.getnames()))
            for member in archive:
                self.assertEqual((member.uid, member.gid), (0, 0))
                self.assertTrue(member.isdir() or member.isfile())
                executable = Path(member.name).name in D["binaries"]()
                self.assertEqual(member.mode, 0o755 if member.isdir() or executable else 0o644)
            for name in D["binaries"]():
                self.assertTrue(archive.getmember("./usr/lib/jetclash/" + name).isfile())
            desktop = archive.extractfile("./usr/share/applications/app.justus.JetClash.desktop").read()
            self.assertIn(b"\nExec=/usr/lib/jetclash/jetclash\n", desktop)
            self.assertIn(b"\nIcon=app.justus.JetClash\n", desktop)
            self.assertEqual(archive.extractfile("./usr/share/icons/hicolor/scalable/apps/"
                                                 "app.justus.JetClash.svg").read(),
                             (ROOT / "assets/mark.svg").read_bytes())
            for suffix in ("service", "path"):
                name = "jetclash-tund." + suffix
                self.assertEqual(archive.extractfile("./usr/lib/systemd/system/" + name).read(),
                                 (ROOT / D["NATIVE"] / name).read_bytes())
        if shutil.which("dpkg-deb"):
            self.assertEqual(subprocess.check_output(["dpkg-deb", "-f", self.path, "Architecture"]),
                             b"amd64\n")
            subprocess.run(["dpkg-deb", "-c", self.path], stdout=subprocess.DEVNULL, check=True)

    def test_malicious_package_rejected_without_extraction(self):
        key = D["LIB"] + "/jetclash-tund"
        for path, mode, source in (
            ("../outside", 0o644, self.root / "LICENSE"),
            ("etc/jetclash-tund/authorized", 0o644, self.root / "LICENSE"),
            (key, 0o4755, self.files[key][1]),
            (key, 0o755, D["binaries"]()["jetclash"]),
            (D["UNITS"] + "/jetclash-tund.service", 0o644, self.root / "LICENSE"),
        ):
            with self.subTest(path=path, mode=mode):
                self.write({**self.files, path: (mode, source)})
                with self.assertRaisesRegex(ValueError, "mismatch"):
                    D["verify"](self.path)
        self.write(self.files)
        with self.path.open("ab") as dest:
            dest.write(b"extra member")
        with self.assertRaisesRegex(ValueError, "Trailing"):
            D["verify"](self.path)

    def test_invalid_local_inputs(self):
        for path in (D["binaries"]()["mihomo"], D["binaries"]()[D["ADMIN"]],
                     self.root / "engines/geoip.dat"):
            original = path.read_bytes()
            path.write_bytes(b"bad")
            with self.assertRaises(ValueError):
                D["payload"]()
            path.write_bytes(original)

    def test_reject_untrusted_loader_paths(self):
        for output in (" INTERP [Requesting program interpreter: /tmp/ld.so]",
                       "(RUNPATH) Library runpath: [$ORIGIN]", "(RPATH) Library rpath: [/tmp]",
                       "(NEEDED) Shared library: [../lib.so]"):
            with patch("subprocess.check_output", return_value=output), self.assertRaises(ValueError):
                D["check_loader"](self.path)

    def test_reject_changed_maintainer_script(self):
        controls = D["controls"](self.files)
        controls["postinst"] = (0o755, b"#!/bin/sh\nexit 0\n")
        with patch.dict(D["write_deb"].__globals__, controls=lambda files: controls):
            self.write(self.files)
        with self.assertRaisesRegex(ValueError, "mismatch"):
            D["verify"](self.path)

    def test_daemon_build_rejects_stale_artifact(self):
        with patch.dict(D["PKG"], host=lambda: (D["TARGET"],), build=lambda *args: None), \
                patch.dict(D["ENGINE"], native_target=lambda: D["TARGET"]), \
                patch("subprocess.run") as run:
            run.return_value.stdout = b'{"reason":"compiler-artifact","executable":"stale"}'
            with self.assertRaisesRegex(ValueError, "Cargo daemon"):
                D["build"](self.root)
            run.assert_called_once()
            self.assertEqual(run.call_args.args[0][:-1],
                             ["cargo", "build", "--locked", "--release", "--manifest-path",
                              "crates/tun/Cargo.toml", "--bin", "jetclash-tund"])

    @unittest.skipIf(os.name == "nt", "POSIX symlinks")
    def test_linked_input(self):
        path = D["binaries"]()[D["DAEMON"]]
        path.unlink()
        path.symlink_to(D["binaries"]()["jetclash"])
        with self.assertRaisesRegex(ValueError, "Invalid package input"):
            D["payload"]()


@unittest.skipIf(os.name == "nt", "POSIX maintainer scripts")
class GuardTests(unittest.TestCase):
    def setUp(self):
        self.guard = runpy.run_path(str(ROOT / "packaging/deb-guard.py"))
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.link = Path(tmp.name) / self.guard["WATCH"]
        self.calls = []
        self.scope = self.guard["main"].__globals__
        self.enterContext(patch.dict(self.scope, LINK=self.link, systemctl=lambda *args: self.calls.append(args)))

    def test_authorization_required_and_upgrade_keeps_grant(self):
        grant = self.link.with_name("authorized")
        lifecycle = self.guard["lifecycle"]
        lifecycle("postinst", "configure", None)
        self.assertFalse(grant.exists())
        self.assertEqual(self.calls, [("daemon-reload",), ("start", "jetclash-tund.path")])
        grant.write_text("jetclash-tund-v1:1000\n")
        for action in ("upgrade", "remove"):
            self.calls.clear()
            lifecycle("prerm", action, grant)
            self.assertEqual(self.calls[:2], [("stop", "jetclash-tund.path"), ("stop", "jetclash-tund.service")])
            self.assertEqual(grant.exists(), action == "upgrade")
            self.assertEqual(self.link.is_symlink(), action == "upgrade")

    def test_failed_upgrade_forces_old_postinst_to_revalidate_before_restart(self):
        grants = self.link.parent / "grants"
        grants.mkdir(mode=0o755)
        grants.chmod(0o755)
        self.link.symlink_to(self.guard["SYSTEM"] / self.guard["WATCH"])
        main = self.guard["main"]
        with patch("sys.argv", ["prerm", "failed-upgrade"]), self.assertRaises(SystemExit) as caught:
            main("prerm", {}, {})
        self.assertTrue(caught.exception.code)
        self.assertEqual(self.calls, [])
        with patch.dict(self.scope, GRANTS=grants, inspect=lambda p, directory=False: directory,
                        query=lambda *args: str(grants)), patch("sys.argv", ["postinst", "abort-upgrade"]), \
                patch.dict(self.scope, check_files=lambda *args: self.calls.append(("hashes",)),
                           check_units=lambda *args: self.calls.append(("units",))):
            main("postinst", {}, {})
            self.assertEqual(self.calls, [("hashes",), ("daemon-reload",), ("units",),
                                          ("daemon-reload",), ("start", "jetclash-tund.path")])
            self.calls.clear()
            with patch.dict(self.scope, check_units=lambda *args: self.guard["require"](False)), \
                    self.assertRaises(SystemExit):
                main("postinst", {}, {})
            self.assertFalse(any(cmd[0] == "start" for cmd in self.calls))
            self.link.unlink()
            main("postinst", {}, {})
            self.assertFalse(self.link.is_symlink())
            self.assertFalse(any(cmd[0] == "start" for cmd in self.calls))

    def test_foreign_unit_or_alias_blocks_actions(self):
        unit = self.guard["WATCH"]
        canonical = str(self.guard["SYSTEM"] / unit)
        for field, value in (("FragmentPath", "/etc/systemd/system/foreign"),
                             ("Names", unit + " other.path"), ("DropInPaths", "custom.conf"),
                             ("UnitFileState", "masked")):
            info = dict(ActiveState="inactive", FragmentPath=canonical, DropInPaths="",
                        Names=unit, UnitFileState="disabled")
            info[field] = value
            def show(*args):
                self.assertEqual(args[0], "show")
                return "\n".join(f"{k}={v}" for k, v in info.items())
            with patch.dict(self.scope, inspect=lambda *args: True, systemctl=show), \
                    patch("os.path.lexists", return_value=False), patch.object(Path, "glob", return_value=[]), \
                    self.assertRaises(SystemExit):
                self.guard["check_units"]({canonical}, False)
        self.assertEqual(self.calls, [])

    def test_foreign_or_changed_files_block_removal(self):
        path = self.link.with_name("owned")
        path.write_bytes(b"modified")
        path.chmod(0o644)
        name = str(path)
        for owned in (set(), {name}):
            with patch.dict(self.scope, inspect=lambda *args: True, query=lambda *args: ""), \
                    patch("os.listxattr", return_value=[], create=True), self.assertRaises(SystemExit):
                self.guard["check_files"]({name: "bad"}, {name: 0o644}, owned, False)
        self.assertEqual(path.read_bytes(), b"modified")
        self.assertEqual(self.calls, [])
