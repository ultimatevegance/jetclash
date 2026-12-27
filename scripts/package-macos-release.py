#!/usr/bin/env python3
"""Sign, notarize and verify the native macOS app, ZIP and disk image together."""

import argparse
import base64
from contextlib import contextmanager
import json
import os
from pathlib import Path
import plistlib
import re
import runpy
import subprocess
import sys
import tempfile
import uuid
import zipfile


ROOT = Path(__file__).resolve().parents[1]
DMG = runpy.run_path(str(ROOT / "scripts/package-dmg.py"))
VERIFY = DMG["VERIFY"]
PKG = VERIFY["PKG"]
RELEASE = runpy.run_path(str(ROOT / "scripts/release-assets.py"))
IMAGE_ID = PKG["APP_ID"] + ".dmg"
XCRUN = "/usr/bin/xcrun"
require = VERIFY["require"]


def check_identity(identity, keychain):
    require(PKG["DEVELOPER"].fullmatch(identity), "Expected a full Developer ID Application identity")
    command = ["/usr/bin/security", "find-identity", "-v", "-p", "codesigning"]
    if keychain:
        require(keychain.is_file() and not keychain.is_symlink(), "Missing temporary signing keychain")
        command.append(keychain)
    listing = subprocess.check_output(command, text=True)
    matches = re.findall(r'^\s*\d+\)\s+[a-fA-F0-9]{40} "([^"\r\n]+)"\s*$', listing, re.M)
    require(matches.count(identity) == 1, "Expected exactly one valid matching Developer ID identity")


def ci_credentials():
    # Remove the API credentials before invoking any build, verifier or smoke
    # process. Only notarytool gets a path to a temporary private-key file.
    encoded = os.environ.pop("NOTARY_KEY_BASE64", "")
    key_id = os.environ.pop("NOTARY_KEY_ID", "")
    issuer = os.environ.pop("NOTARY_ISSUER_ID", "")
    RELEASE["release_push"]()
    require(RELEASE["macos_distribution"](os.environ["GITHUB_REF"]) == "developer-id",
            "Developer ID signing is disabled for this release")
    RELEASE["version_tag"]((ROOT / "Cargo.toml").read_text("utf-8"), os.environ["GITHUB_REF"])
    require(os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
            and os.environ.get("RUNNER_OS") == "macOS", "Expected an isolated hosted macOS runner")
    require(re.fullmatch(r"[A-Z0-9]{10,32}", key_id)
            and re.fullmatch(r"[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}", issuer),
            "Missing or invalid App Store Connect team key identifiers")
    try:
        key = base64.b64decode(encoded, validate=True)
    except ValueError:
        raise ValueError("Invalid notarization key encoding") from None
    require(len(key) <= 16384 and key.startswith(b"-----BEGIN PRIVATE KEY-----")
            and key.rstrip().endswith(b"-----END PRIVATE KEY-----"), "Invalid notarization key")
    return key, key_id, issuer


@contextmanager
def authorization(credentials):
    if isinstance(credentials, str):
        require(credentials.strip() and not credentials.startswith("-"), "Expected a Keychain profile")
        yield ["--keychain-profile", credentials]
        return
    key, key_id, issuer = credentials
    with tempfile.TemporaryDirectory(prefix="jetclash-notary-") as tmp:
        path = Path(tmp) / "AuthKey.p8"
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as out:
            out.write(key)
        yield ["--key", path, "--key-id", key_id, "--issuer", issuer]


def submit(path, credentials):
    original = RELEASE["digest"](path)
    with authorization(credentials) as auth:
        cmd = [XCRUN, "notarytool", "submit", path, "--wait", "--timeout", "25m",
               "--output-format", "json", "--no-progress", *auth]
        try:
            result = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, timeout=1800)
            response = json.loads(result.stdout)
            submission = uuid.UUID(response["id"])
        except (OSError, subprocess.SubprocessError, ValueError, TypeError, KeyError, AttributeError):
            raise ValueError(f"No valid notarization receipt for {path.name}") from None
        print(f"{path.name}: Apple submission {submission}", flush=True)
        require(result.returncode == 0 and response.get("status") == "Accepted",
                f"Notarization not accepted for {path.name}; review submission {submission}")
    require(RELEASE["digest"](path) == original, "Notarization input changed during submission")


def verify_image_signature(image, identity):
    PKG["signature"](image, IMAGE_ID, identity, disk_image=True)
    subprocess.run([XCRUN, "stapler", "validate", image], check=True)
    subprocess.run(["/usr/sbin/spctl", "--assess", "--type", "open", "--context",
                    "context:primary-signature", "--verbose=4", image], check=True)


def seal_image(image, identity, keychain, credentials):
    signer = ["/usr/bin/codesign", "--force", "--sign", identity]
    if keychain:
        signer += ["--keychain", keychain]
    subprocess.run([*signer, "--timestamp", "--identifier", IMAGE_ID, image], check=True)
    PKG["signature"](image, IMAGE_ID, identity, disk_image=True)
    submit(image, credentials)
    subprocess.run([XCRUN, "stapler", "staple", image], check=True)
    verify_image_signature(image, identity)


def verify_app(dist, arch, target, identity):
    args = dist, "macos", arch, target
    app = VERIFY["verify"](*args, identity, release=True)
    subprocess.run(["/usr/bin/syspolicy_check", "distribution", app], check=True)
    DMG["SMOKE"]["smoke"](*args)
    return app


def verify_outputs(dist, arch, target, identity):
    app = verify_app(dist, arch, target, identity)
    image = dist / PKG["package_name"]("macos", arch, "dmg")
    digest = RELEASE["digest"](image)
    verify_image_signature(image, identity)
    DMG["verify_image"](image, app, image.with_suffix(".zip"), "macos", arch, target)
    require(RELEASE["digest"](image) == digest, "Disk image changed during verification")


def build(dist, arch, target, identity, keychain, credentials):
    check_identity(identity, keychain)
    dist.mkdir(exist_ok=True)
    # Keep prior verified outputs until both submissions and both installed
    # copies have passed. The upload ZIP itself never leaves the staging tree.
    with tempfile.TemporaryDirectory(prefix=".signed-", dir=dist) as tmp:
        work = Path(tmp)
        app = PKG["stage"](work, False, target, "macos", arch, identity, keychain=keychain)
        archive = work / PKG["package_name"]("macos", arch)
        PKG["archive"](app, archive)
        VERIFY["verify"](work, "macos", arch, target, identity)
        ticket = app / "Contents/CodeResources"
        require(not ticket.exists() and not ticket.is_symlink(), "Unexpected pre-existing ticket")
        submit(archive, credentials)
        subprocess.run([XCRUN, "stapler", "staple", app], check=True)
        require(ticket.is_file() and not ticket.is_symlink(), "Missing app ticket after stapling")
        ticket.chmod(0o644)
        PKG["archive"](app, archive)
        verify_app(work, arch, target, identity)
        digest = RELEASE["digest"](archive)
        image = DMG["build"](work, "macos", arch, target,
                             seal=lambda path: seal_image(path, identity, keychain, credentials))
        require(RELEASE["digest"](archive) == digest, "ZIP changed during disk image verification")
        VERIFY["check_zip"](app, archive)
        PKG["publish"](dist, app, archive, image)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--developer-id", required=True, help="full Developer ID Application identity")
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--keychain-profile", help="existing notarytool profile on a signing Mac")
    action.add_argument("--ci", action="store_true", help="approved tag push on a hosted macOS runner")
    action.add_argument("--verify-only", action="store_true", help="recheck the signed release without uploading")
    args = parser.parse_args()
    identity = args.developer_id
    require(PKG["DEVELOPER"].fullmatch(identity), "Expected a full Developer ID Application identity")
    require(sys.platform == "darwin", "Expected macOS")
    credentials = ci_credentials() if args.ci else args.keychain_profile
    if not args.verify_only and not args.ci:
        require(credentials.strip() and not credentials.startswith("-")
                and not os.environ.get("GITHUB_ACTIONS"),
                "Hosted signing requires --ci; local signing requires a notarytool Keychain profile")
        RELEASE["version_tag"]((ROOT / "Cargo.toml").read_text("utf-8"), "local")
    target, system, arch = PKG["host"]()
    require(system == "macos" and target == VERIFY["ENGINE"]["native_target"]()
            and target in RELEASE["GROUPS"], "Expected matching native macOS build tools")
    dist = ROOT / "dist"
    require(not dist.is_symlink(), "dist must not be a symlink")
    if args.verify_only:
        verify_outputs(dist, arch, target, identity)
    else:
        keychain = Path.home() / "Library/Keychains/signing_temp.keychain-db" if args.ci else None
        build(dist, arch, target, identity, keychain, credentials)
    for extension in ("dmg", "zip"):
        filename = PKG["package_name"]("macos", arch, extension)
        print(f"{RELEASE['digest'](dist / filename)}  {filename}")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.SubprocessError, zipfile.BadZipFile,
            plistlib.InvalidFileException) as error:
        sys.exit(f"package-macos-release: {error}")
