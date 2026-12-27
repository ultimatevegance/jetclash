"""Exercise the release transaction without a certificate, Keychain or network."""

import base64
import contextlib
import io
import json
import os
from pathlib import Path
import runpy
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import zipfile


ROOT = Path(__file__).resolve().parents[1]
M = runpy.run_path(str(ROOT / "scripts/package-macos-release.py"))
PKG = M["PKG"]
R = M["RELEASE"]
IDENTITY = "Developer ID Application: Example (TEST123456)"
SUBMISSION = "1f07f3b3-4108-404f-90c0-bd9b2fef6cdd"
ACCEPTED = json.dumps({"id": SUBMISSION, "status": "Accepted"}).encode()
KEY = b"-----BEGIN PRIVATE KEY-----\nfixture\n-----END PRIVATE KEY-----\n"
SIGNER = f'  1) {"A" * 40} "{IDENTITY}"\n'


class SigningTests(unittest.TestCase):
    def setUp(self):
        self.tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.root = Path(self.tmp)
        self.keychain = self.root / "signing.keychain-db"
        self.keychain.touch()
        self.listing = self.enterContext(patch("subprocess.check_output", return_value=SIGNER))
        self.run = self.enterContext(patch("subprocess.run"))
        self.out = self.enterContext(contextlib.redirect_stdout(io.StringIO()))
        self.file = self.root / "fixture.zip"
        self.file.write_bytes(b"archive")

    def test_signer_requires_one_exact_valid_identity(self):
        M["check_identity"](IDENTITY, self.keychain)
        self.assertEqual(self.listing.call_args.args[0][-1], self.keychain)
        for listing in ["", SIGNER + SIGNER, SIGNER.replace("Example", "Other"),
                        SIGNER.replace("TEST123456", "TEST123457"), SIGNER.strip() + " (invalid)"]:
            self.listing.return_value = listing
            with self.assertRaisesRegex(ValueError, "one valid matching"):
                M["check_identity"](IDENTITY, None)
        self.keychain.unlink()
        with self.assertRaisesRegex(ValueError, "keychain"):
            M["check_identity"](IDENTITY, self.keychain)
        with self.assertRaisesRegex(ValueError, "Developer ID"):
            M["check_identity"]("-", None)

    def test_only_approved_hosted_push_can_use_notary_key(self):
        version = R["version_tag"]((ROOT / "Cargo.toml").read_text("utf-8"), "refs/heads/main")
        ref = "refs/tags/" + version
        values = dict(GITHUB_EVENT_NAME="push", GITHUB_REPOSITORY=R["REPO"], GITHUB_REF=ref,
                      GITHUB_SHA="a" * 40, RUNNER_OS="macOS", RUNNER_ENVIRONMENT="github-hosted",
                      NOTARY_KEY_ID="ABCDE00123", NOTARY_ISSUER_ID=SUBMISSION,
                      NOTARY_KEY_BASE64=base64.b64encode(KEY).decode())
        for configured, changed in [
            (None, {}), (ref, {"GITHUB_REPOSITORY": "other/repo"}),
            (ref, {"GITHUB_REF": "refs/heads/main"}), (ref, {"GITHUB_SHA": "no"}),
            (ref, {"GITHUB_EVENT_NAME": "workflow_dispatch"}),
            (ref, {"RUNNER_ENVIRONMENT": "self-hosted"}), (ref, {"RUNNER_OS": "Linux"}),
            (ref, {"NOTARY_KEY_ID": "no"}), (ref, {"NOTARY_ISSUER_ID": ""}),
            (ref, {"NOTARY_KEY_BASE64": "not base64"}),
            (ref, {"NOTARY_KEY_BASE64": base64.b64encode(b"other").decode()}),
        ]:
            with patch.dict(os.environ, values | changed), \
                    patch.dict(R["release_push"].__globals__, RELEASE_REF=configured,
                               MACOS_DISTRIBUTION="developer-id"):
                with self.assertRaises(ValueError):
                    M["ci_credentials"]()
                for key in ["NOTARY_KEY_ID", "NOTARY_ISSUER_ID", "NOTARY_KEY_BASE64"]:
                    self.assertNotIn(key, os.environ)
        with patch.dict(os.environ, values), patch.dict(R["release_push"].__globals__,
                                                       RELEASE_REF=ref, MACOS_DISTRIBUTION="local"):
            with self.assertRaisesRegex(ValueError, "signing is disabled"):
                M["ci_credentials"]()
        with patch.dict(os.environ, values), patch.dict(R["release_push"].__globals__,
                                                       RELEASE_REF=ref, MACOS_DISTRIBUTION="developer-id"):
            self.assertEqual(M["ci_credentials"](), (KEY, "ABCDE00123", SUBMISSION))
        self.run.assert_not_called()
        self.listing.assert_not_called()

    def test_notary_receipt_is_mandatory_and_private_file_is_always_removed(self):
        def submit(cmd, **kwargs):
            self.assertEqual(cmd[:4], ["/usr/bin/xcrun", "notarytool", "submit", self.file])
            self.assertTrue({"--wait", "--timeout", "--no-progress", "--output-format", "json"} <= set(cmd))
            self.assertNotIn("--force", cmd)
            self.assertNotIn("PRIVATE KEY", str(cmd))
            self.assertEqual(kwargs["stdin"], subprocess.DEVNULL)
            self.assertTrue(kwargs["capture_output"])
            self.key = cmd[cmd.index("--key") + 1]
            self.assertEqual(self.key.read_bytes(), KEY)
            if os.name != "nt":
                self.assertEqual(self.key.stat().st_mode & 0o777, 0o600)
            if status is None:
                raise subprocess.TimeoutExpired(cmd, 1800)
            return subprocess.CompletedProcess(cmd, status, stdout=stdout, stderr=b"private diagnostic")

        self.run.side_effect = submit
        auth = KEY, "ABCDE00123", SUBMISSION
        for status, stdout in [(0, b"no"), (0, b"{}"), (0, b"null"), (0, b'{"id":null}'),
                               (0, b'{"status":"Accepted","id":"broken"}'), (1, ACCEPTED),
                               (0, ACCEPTED.replace(b"Accepted", b"Invalid")),
                               (0, ACCEPTED.replace(b"Accepted", b"In Progress")), (None, b"")]:
            with self.assertRaises(ValueError) as error:
                M["submit"](self.file, auth)
            self.assertNotIn("private diagnostic", str(error.exception))
            self.assertFalse(self.key.parent.exists())
        status, stdout = 0, ACCEPTED
        M["submit"](self.file, auth)
        self.assertFalse(self.key.parent.exists())
        self.assertNotIn("private diagnostic", self.out.getvalue())
        self.assertIn(SUBMISSION, self.out.getvalue())

    def test_local_profile_and_change_during_submission(self):
        def submit(cmd, **kwargs):
            self.assertEqual(cmd[-2:], ["--keychain-profile", "notary"])
            self.assertNotIn("--key", cmd)
            self.file.write_bytes(b"other")
            return subprocess.CompletedProcess(cmd, 0, stdout=ACCEPTED)
        self.run.side_effect = submit
        for profile in ("", "  ", "--force"):
            with self.assertRaisesRegex(ValueError, "profile"):
                M["submit"](self.file, profile)
        with self.assertRaisesRegex(ValueError, "changed"):
            M["submit"](self.file, "notary")

    def test_disk_image_requires_timestamp_team_and_apple_chain_without_entitlements(self):
        self.file = self.file.with_suffix(".dmg")
        details = (f"Identifier={M['IMAGE_ID']}\nAuthority={IDENTITY}\n"
                   "TeamIdentifier=TEST123456\nTimestamp=Dec 1, 2026\n")
        self.run.return_value.stderr = details
        PKG["signature"](self.file, M["IMAGE_ID"], IDENTITY, disk_image=True)
        self.assertEqual(self.run.call_count, 2)
        self.assertIn("anchor apple generic", self.run.call_args.args[0][-2])
        self.assertIn(M["IMAGE_ID"], self.run.call_args.args[0][-2])
        with self.assertRaisesRegex(ValueError, "hardened"):
            PKG["signature"](self.file, M["IMAGE_ID"], IDENTITY)
        for missing in ("Identifier", "Authority", "TeamIdentifier", "Timestamp"):
            self.run.return_value.stderr = details.replace(missing + "=", "OTHER=")
            with self.assertRaises(ValueError):
                PKG["signature"](self.file, M["IMAGE_ID"], IDENTITY, disk_image=True)


class DistributionTests(unittest.TestCase):
    def setUp(self):
        self.dist = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.args = self.dist, "arm64", "aarch64-apple-darwin", IDENTITY
        self.app = self.dist / "JetClash.app"
        self.zip = self.dist / PKG["package_name"]("macos", "arm64")
        self.dmg = self.zip.with_suffix(".dmg")
        self.keychain = self.dist / "signing.keychain-db"
        self.keychain.touch()
        self.app.mkdir()
        (self.app / "prior").write_bytes(b"old")
        for item in (self.zip, self.dmg):
            item.write_bytes(b"old")
        self.calls = []
        self.failure = None
        self.enterContext(patch("subprocess.check_output", return_value=SIGNER))
        self.enterContext(patch("subprocess.run", side_effect=self.tool))
        self.enterContext(patch.dict(PKG, stage=self.stage, signature=self.signature))
        self.enterContext(patch.dict(M["VERIFY"], verify=self.verify))
        self.enterContext(patch.dict(M["DMG"]["SMOKE"], smoke=lambda *a: self.step("smoke")))
        self.enterContext(patch.dict(M["DMG"], build=self.image, verify_image=self.mounted))
        self.enterContext(contextlib.redirect_stdout(io.StringIO()))

    def step(self, name):
        self.calls.append(name)
        if name == self.failure:
            raise ValueError(name)

    def stage(self, work, debug, target, system, arch, identity, *, keychain):
        self.step("sign app")
        self.assertEqual((debug, system, identity, keychain), (False, "macos", IDENTITY, self.keychain))
        app = work / self.app.name
        (app / "Contents").mkdir(parents=True)
        (app / "Contents/Info.plist").write_bytes(b"fixture")
        return app

    def verify(self, work, system, arch, target, identity, release=False):
        self.step("verify stapled" if release else "verify signed")
        self.assertEqual(identity, IDENTITY)
        app = work / self.app.name
        with zipfile.ZipFile(work / self.zip.name) as z:
            self.assertEqual("JetClash.app/Contents/CodeResources" in z.namelist(), release)
        return app

    def signature(self, path, identifier, identity, *, disk_image):
        self.assertEqual((identifier, identity, disk_image), (M["IMAGE_ID"], IDENTITY, True))
        self.step("verify image signature")

    def image(self, work, *args, seal):
        self.step("create image")
        image = work / self.dmg.name
        image.write_bytes(b"image")
        seal(image)
        self.mounted(image, work / self.app.name, work / self.zip.name, *args)
        return image

    def mounted(self, image, app, archive, *args):
        self.step("mount")
        self.assertEqual(image.read_bytes(), b"image-signed-stapled")
        M["VERIFY"]["check_zip"](app, archive)

    def tool(self, cmd, **kwargs):
        if "notarytool" in cmd:
            self.step("submit " + cmd[3].suffix)
            if cmd[3].suffix == ".dmg":
                self.assertEqual(cmd[3].read_bytes(), b"image-signed")
            return subprocess.CompletedProcess(cmd, 0, stdout=ACCEPTED)
        if "stapler" in cmd:
            self.step(cmd[2] + " " + cmd[-1].suffix)
            if cmd[2] == "staple":
                if cmd[-1].suffix == ".app":
                    (cmd[-1] / "Contents/CodeResources").write_bytes(b"ticket")
                else:
                    cmd[-1].write_bytes(cmd[-1].read_bytes() + b"-stapled")
        elif "--sign" in cmd:
            self.step("sign image")
            self.assertTrue({"--timestamp", "--keychain", self.keychain, IDENTITY, M["IMAGE_ID"]} <= set(cmd))
            cmd[-1].write_bytes(cmd[-1].read_bytes() + b"-signed")
        elif cmd[0] == "/usr/sbin/spctl":
            self.assertIn("context:primary-signature", cmd)
            self.step("assess image")
        else:
            self.assertEqual(cmd[:2], ["/usr/bin/syspolicy_check", "distribution"])
            self.step("assess app")
        self.assertTrue(kwargs["check"])
        return subprocess.CompletedProcess(cmd, 0)

    def test_app_and_image_are_independently_stapled_and_rechecked(self):
        M["build"](*self.args, self.keychain, "notary")
        self.assertEqual(self.calls, [
            "sign app", "verify signed", "submit .zip", "staple .app", "verify stapled",
            "assess app", "smoke", "create image", "sign image", "verify image signature",
            "submit .dmg", "staple .dmg", "verify image signature", "validate .dmg",
            "assess image", "mount",
        ])
        self.calls.clear()
        M["verify_outputs"](*self.args)
        self.assertEqual(self.calls, ["verify stapled", "assess app", "smoke",
                                      "verify image signature", "validate .dmg", "assess image", "mount"])

    def test_failure_anywhere_keeps_all_prior_distributions(self):
        for failure in ["sign app", "verify signed", "submit .zip", "staple .app", "verify stapled",
                        "assess app", "smoke", "create image", "sign image", "verify image signature",
                        "submit .dmg", "staple .dmg", "validate .dmg", "assess image", "mount"]:
            self.failure = failure
            with self.subTest(failure=failure), self.assertRaises(ValueError):
                M["build"](*self.args, self.keychain, "notary")
            self.assertEqual(self.calls[-1], failure)
            self.assertEqual(set(self.dist.iterdir()), {self.zip, self.dmg, self.app, self.keychain})
            for path in [self.app / "prior", self.zip, self.dmg]:
                self.assertEqual(path.read_bytes(), b"old")

    def test_last_rename_failure_restores_app_and_zip(self):
        rename = Path.rename

        def fail(path, destination):
            if destination == self.dmg and path.name == self.dmg.name:
                raise PermissionError
            return rename(path, destination)

        with patch.object(Path, "rename", fail), self.assertRaises(PermissionError):
            M["build"](*self.args, self.keychain, "notary")
        for path in [self.app / "prior", self.zip, self.dmg]:
            self.assertEqual(path.read_bytes(), b"old")


if __name__ == "__main__":
    unittest.main()
