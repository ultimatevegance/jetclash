"""Offline fixtures: synthetic artifacts and an in-memory GitHub API."""

import base64
from contextlib import redirect_stderr, redirect_stdout
import hashlib
import io
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, call, patch


ROOT = Path(__file__).resolve().parents[1]
R = runpy.run_path(str(ROOT / "scripts/release-assets.py"))
TAG = R["RELEASE_REF"].removeprefix("refs/tags/")
SHA = "a" * 40
CARGO = f'[package]\nversion="{TAG[1:]}"\n'
SIG = "SHA256SUMS.txt.sig"


class NativeTests(unittest.TestCase):
    def test_local_mac_headers(self):
        native = runpy.run_path(str(ROOT / "scripts/ci-native.py"))
        target = "aarch64-apple-darwin"
        calls = []
        with patch.dict(os.environ, clear=True), patch.dict(native["main"].__globals__, mac_headers=calls.append), \
                patch("sys.argv", ["ci-native.py", "mac-headers"]), patch("sys.platform", "darwin"), \
                patch("sys.version_info", (3, 11)), patch("os.chdir"), \
                patch("runpy.run_path", return_value={"native_target": lambda: target,
                                                       "host": lambda: (target,)}) as scripts:
            native["main"]()
            self.assertEqual(calls, [target])
            with self.assertRaisesRegex(ValueError, "Python 3.12"):
                native["check_host"](target)
            scripts.return_value["host"] = lambda: ("x86_64-apple-darwin",)
            with self.assertRaisesRegex(ValueError, "matching hosts"):
                native["main"]()
            self.assertEqual(calls, [target])

    @unittest.skipIf(os.name == "nt", "macOS header preparation uses Unix symlinks")
    def test_mac_header_link_is_reusable_and_preserves_conflicts(self):
        native = runpy.run_path(str(ROOT / "scripts/ci-native.py"))
        target = "aarch64-apple-darwin"
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, CARGO_HOME=tmp), \
                patch("subprocess.run") as run:
            source = Path(tmp) / "registry/src/index.crates.io-test/gpui-0.3.0"
            (source / "src").mkdir(parents=True)
            (source / "src/gpui.rs").touch()
            link = source.with_name("gpui")
            native["mac_headers"](target)
            run.assert_called_once_with(["cargo", "fetch", "--locked", "--target", target], check=True)
            native["mac_headers"](target)
            self.assertTrue(link.is_symlink() and link.samefile(source))
            link.unlink()
            link.mkdir()
            with self.assertRaisesRegex(ValueError, "shader header"):
                native["mac_headers"](target)
            self.assertTrue(link.is_dir())

    def test_missing_lock_stops_before_commands(self):
        native = runpy.run_path(str(ROOT / "scripts/ci-native.py"))
        with tempfile.TemporaryDirectory() as tmp, patch("subprocess.run") as run:
            root = Path(tmp)
            (root / "Cargo.toml").write_bytes((ROOT / "Cargo.toml").read_bytes())
            with patch.dict(native["crates"].__globals__, ROOT=root):
                for path in ("Cargo.lock", "crates/backup/Cargo.lock"):
                    with self.assertRaisesRegex(ValueError, "lockfile") as exc:
                        native["crates"]()
                    self.assertIn(str(root / path), str(exc.exception))
                    (root / path).parent.mkdir(parents=True, exist_ok=True)
                    (root / path).touch()
            run.assert_not_called()

    def test_real_core_exact_filter_must_run(self):
        native = runpy.run_path(str(ROOT / "scripts/ci-native.py"))
        names = [
            "rules::tests::library_real_core_preserves_last_known_good_rules_on_failure",
            "rules::tests::library_stops_uncommitted_rules_when_the_rollback_file_cannot_be_restored",
            "runtime::mihomo::tests::quarantined_stop_retries_process_even_if_proxy_restore_fails",
            "runtime::mihomo::tests::udp_staging_conflict_preserves_the_first_live_flow",
            "runtime::mihomo::routing::tests::forwarding_waits_for_mode_and_selection_commits",
            "runtime::mihomo::routing::tests::nested_selection_commits_once_and_restores_dashboard_choices",
            "runtime::mihomo::dns::tests::listener_changes_replace_the_child_and_failed_saves_restore_both_sockets",
        ]
        tun_names = [
            "runtime::mihomo::tunnel::tests::occupied_mixed_port_after_tun_keeps_a_live_core_and_dashboard_route",
            "runtime::mihomo::tunnel::tests::failed_tun_preparation_and_handoff_preserve_proxy_and_live_route",
            "runtime::mihomo::tunnel::tests::missing_cleanup_receipts_survive_process_exit_and_rollback",
            "runtime::mihomo::tunnel::tests::unknown_and_unapproved_tun_can_always_be_revoked",
        ]
        names.extend(tun_names)
        snapshot = "runtime::mihomo::providers::tests::snapshot_reload_preserves_live_choices_or_restores_the_previous_plan"
        for host in ["darwin", "win32"]:
            with patch("subprocess.run") as run, patch("sys.platform", host):
                run.return_value.stdout = "".join(f"test {n} ... ok\n" for n in names)
                with self.assertRaisesRegex(ValueError, snapshot):
                    native["real_core"]()
                run.return_value.stdout += f"test {snapshot} ... ok\n"
                native["real_core"]()
                args = run.call_args.args[0]
                self.assertEqual(args[args.index("--exact") + 1:args.index("--test-threads=1")], [*names,snapshot])
        with patch("subprocess.run") as run, patch("sys.platform", "linux"):
            for missing in names:
                run.return_value.stdout = "".join(f"test {n} ... ok\n" for n in names if n != missing)
                with self.subTest(missing=missing), self.assertRaisesRegex(ValueError, missing):
                    native["real_core"]()
            run.return_value.stdout = "".join(f"test {n} ... ok\n" for n in names)
            native["real_core"]()
            args = run.call_args.args[0]
            self.assertEqual(args[args.index("--exact") + 1:args.index("--test-threads=1")], names)
            for flag in ("--ignored", "--lib", "--locked", "--all-features"):
                self.assertIn(flag, args)
            self.assertTrue(run.call_args.kwargs["check"])

    def test_service_core_requires_platform_specific_isolated_cases(self):
        native = runpy.run_path(str(ROOT / "scripts/ci-native.py"))
        suspended = "windows::child::tests::suspended_child_inherits_the_lock_and_dies_with_the_job"
        for platform, hosted, cases in [
            ("darwin", True, ["isolated::a_proxy_snapshot_is_filtered_and_replaced_only_by_a_checked_reload",
                        "isolated::another_owners_listener_never_completes_a_partial_start",
                        "isolated::disabled_start_private_relay_reload_and_stop",
                        "isolated::inherited_lock_and_crash_journal_outlive_the_original_supervisor",
                        "isolated::inline_outbound_formats_and_same_name_replacements",
                        "isolated::partial_reload_revokes_the_session_even_after_http_success"]),
            ("win32", False, [suspended]),
            ("win32", True, [suspended,
                "windows::isolated::clean_runner_passes_read_only_network_preflight",
                "windows::isolated::disabled_core_checks_its_private_pipe_and_listener_before_and_after_reload"]),
        ]:
            with self.subTest(platform=platform, hosted=hosted), patch("sys.platform", platform), \
                    patch.dict(os.environ, GITHUB_ACTIONS=str(hosted).lower()), patch("subprocess.run") as run:
                for missing in cases:
                    run.return_value.stdout = "".join(f"test {n} ... ok\n" for n in cases if n != missing)
                    with self.assertRaisesRegex(ValueError, missing):
                        native["service_core"]()
                run.return_value.stdout = "".join(f"test {n} ... ok\n" for n in cases)
                native["service_core"]()
                args = run.call_args.args[0]
                self.assertEqual(args[args.index("--exact") + 1:args.index("--test-threads=1")], cases)
                self.assertEqual(args[args.index("--bin") + 1], "jetclash-service")
                self.assertEqual(args[args.index("--manifest-path") + 1], "crates/tun/Cargo.toml")
                self.assertTrue(run.call_args.kwargs["check"])
        with patch("sys.platform", "linux"), patch("subprocess.run") as run:
            with self.assertRaisesRegex(ValueError, "No service-owned core"):
                native["service_core"]()
            run.assert_not_called()

    def test_notice_inputs_use_selected_upstream_cache(self):
        notices = runpy.run_path(str(ROOT / "scripts/dependency-notices.py"))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cache = root / "upstream"
            cache.mkdir()
            (root / "Cargo.lock").write_text('[[package]]\nname="example"\nversion="1"\n'
                                             'source="registry+test"\nchecksum="expected"\n')
            (cache / "example-1.crate").touch()
            vendor = runpy.run_path(str(ROOT / "scripts/engine-sources.py"))["VENDOR_SHA"]
            def read(path, digest):
                if path.name.endswith(".crate"):
                    self.assertEqual((path, digest), (cache / "example-1.crate", "expected"))
                    return {"Cargo.toml": b'[package]\nname="example"\nversion="1"\nlicense="MIT"'}
                self.assertEqual((path, digest), (cache / "vendor.tar.gz", vendor))
                return {"modules.txt": b"# fixture"}

            with patch.dict(notices["generate"].__globals__, ROOT=root, CARGO=root, read_archive=read), \
                    patch("runpy.run_path", return_value={"VENDOR_SHA": vendor}):
                self.assertIn("# fixture", list(notices["generate"](cache)))

    def test_independent_packages_share_only_target_directory(self):
        native = runpy.run_path(str(ROOT / "scripts/ci-native.py"))
        with patch("subprocess.run") as run:
            native["crates"]()
        commands = [call.args[0] for call in run.call_args_list]
        self.assertEqual(len(commands), 24)  # Eight independent crates, including jetclash-tun.
        for action in ("fmt", "test", "clippy"):
            selected = [args for args in commands if args[1] == action]
            self.assertEqual({args[args.index("--manifest-path") + 1] for args in selected},
                             {p.relative_to(ROOT).as_posix() for p in ROOT.glob("crates/*/Cargo.toml")})
            if action != "fmt":
                for args in selected:
                    self.assertIn("--locked", args)
                    self.assertIn("--all-features", args)
                    self.assertNotIn("--ignored", args)

    def test_native_overrides_rejected(self):
        native = runpy.run_path(str(ROOT / "scripts/ci-native.py"))
        with patch("sys.version_info", (3, 12)), patch.dict(os.environ, CARGO_BUILD_TARGET="other"):
            with self.assertRaisesRegex(ValueError, "override"):
                native["check_host"]("other")


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir=ROOT)
        self.addCleanup(tmp.cleanup)
        work = Path(tmp.name)
        self.incoming = work / "incoming"
        self.incoming.mkdir()
        self.folder = work / "release"
        dist = work / "dist"
        dist.mkdir()
        for target, names in R["GROUPS"].items():
            for name in names:
                (dist / name).write_bytes(b"\x00\xff\r\n" + name.encode())
            R["stage"](dist, self.incoming / ("native-" + target), target)
        self.calls = []
        self.uploads = {}
        self.intel_uploads = {}
        self.setup_uploads = {}
        self.public = bytes(range(32))
        self.history = []
        self.tag_sha = SHA
        self.main_sha = SHA
        self.run = "123456"
        self.artifact = "654321"
        self.annotation = {"tag": TAG, "message": ""}
        self.candidate_source = Mock(return_value="sha256:" + "d" * 64)
        self.publisher = (ROOT / "scripts/release-assets.py").read_bytes().decode()
        self.draft = {"draft": True, "tag_name": TAG, "assets": [], "id": 42, "prerelease": False}
        self.intel_draft = dict(self.draft, id=43, tag_name=TAG + "-intel", assets=[])
        self.setup_draft = dict(self.draft, id=44, tag_name=TAG + "-windows", assets=[])
        self.enterContext(patch.dict(os.environ, GITHUB_EVENT_NAME="push",
                                     GITHUB_REPOSITORY=R["REPO"], GITHUB_SHA=SHA,
                                     GITHUB_REF="refs/tags/" + TAG, CANDIDATE_RUN=self.run,
                                     CANDIDATE_ARTIFACT=self.artifact))
        os.environ.pop("JETCLASH_UPDATE_KEY", None)
        self.enterContext(patch.dict(R["publish"].__globals__, api=self.api, RELEASE_REF="refs/tags/" + TAG,
                                     sign_manifest=self.fake_sign,
                                     text_at=self.text_at, candidate_source=self.candidate_source))

    def fake_sign(self, work, tag, manifest, public, encoded):
        signature = bytes(64)
        (work / SIG).write_bytes(signature)
        return signature

    def signing_fixture(self):
        # Publication runs on Ubuntu; other hosts may only have LibreSSL.
        candidates = [R["OPENSSL"]]
        if sys.platform == "darwin":
            candidates += ["/opt/homebrew/bin/openssl", "/opt/homebrew/opt/openssl@3/bin/openssl",
                           "/usr/local/opt/openssl@3/bin/openssl"]
        if os.name == "nt":
            self.skipTest("Publisher uses Unix stdin")
        candidates.append(shutil.which("openssl"))
        for exe in candidates:
            if exe and Path(exe).is_file() and subprocess.check_output(
                    [exe, "version"], env={}).startswith((b"OpenSSL 3.", b"OpenSSL 4.")):
                break
        else:
            if sys.platform.startswith("linux"):
                self.fail("OpenSSL 3+ required on the publishing platform")
            self.skipTest("OpenSSL 3+ unavailable")
        self.enterContext(patch.dict(R["publish"].__globals__, OPENSSL=exe, sign_manifest=R["sign_manifest"]))
        private = subprocess.check_output([exe, "genpkey", "-algorithm", "Ed25519", "-outform", "DER"], env={})
        self.spki = subprocess.check_output([exe, "pkey", "-inform", "DER", "-pubout", "-outform", "DER"],
                                            input=private, env={})
        self.public = self.spki[-32:]
        os.environ["JETCLASH_UPDATE_KEY"] = base64.b64encode(private).decode("ascii")
        return exe

    def text_at(self, path, sha):
        self.assertEqual(sha, SHA)
        return {"Cargo.toml": CARGO, f"docs/releases/{TAG}.md": "版本 + $()",
                "scripts/release-assets.py": self.publisher}[path]

    def api(self, endpoint, method="GET", *, payload=None, upload=None):
        self.calls.append((method, endpoint))
        blob_sha = R["git_blob_sha"](self.public)
        if endpoint == f"contents/crates/update-key.bin?ref={SHA}":
            # GitHub's contents API may re-encode binary bytes without NULs as UTF-8.
            mangled = self.public.decode("latin1").encode("utf-8")
            return {"type": "file", "size": len(self.public), "sha": blob_sha,
                    "encoding": "base64", "content": base64.encodebytes(mangled).decode()}
        if endpoint == f"git/blobs/{blob_sha}":
            return {"sha": blob_sha, "size": len(self.public), "encoding": "base64",
                    "content": base64.encodebytes(self.public).decode()}
        if endpoint == "releases?per_page=100&page=1":
            return self.history
        if endpoint == "git/ref/heads/main":
            return {"object": {"type": "commit", "sha": self.main_sha}}
        if endpoint == "git/ref/tags/" + TAG:
            return {"object": {"type": "tag", "sha": "b" * 40}}
        if endpoint == "git/tags/" + "b" * 40:
            return dict(self.annotation, object={"type": "commit", "sha": self.tag_sha})
        for suffix, sha in (("-intel", "c" * 40), ("-windows", "d" * 40)):
            if endpoint == "git/ref/tags/" + TAG + suffix:
                return {"object": {"type": "tag", "sha": sha}}
            if endpoint == "git/tags/" + sha:
                return dict(self.annotation, object={"type": "commit", "sha": self.tag_sha},
                            tag=TAG + suffix, message=self.annotation["message"].replace(TAG, TAG + suffix))
        drafts = [(self.draft, self.uploads), (self.intel_draft, self.intel_uploads),
                  (self.setup_draft, self.setup_uploads)]
        if endpoint == "releases" and method == "POST":
            self.assertTrue(payload["draft"])
            self.assertEqual(payload["body"], "版本 + $()")
            return next(d for d, _ in drafts if d["tag_name"] == payload["tag_name"])
        draft, uploads = next((d, u) for d, u in drafts if endpoint.startswith(f"releases/{d['id']}"))
        release = f"releases/{draft['id']}"
        if upload:
            self.assertEqual(method, "POST")
            self.assertEqual(endpoint, release + "/assets?name=" + upload.name)
            data = upload.read_bytes()
            self.assertNotIn(upload.name, uploads)
            uploads[upload.name] = data
            draft["assets"].append({"name": upload.name, "size": len(data), "state": "uploaded",
                                    "digest": "sha256:" + hashlib.sha256(data).hexdigest()})
            return draft["assets"][-1]
        self.assertEqual(endpoint, release)
        if method == "PATCH":
            self.assertEqual(payload, {"draft": False, "make_latest": "true" if draft is self.draft else "false"})
            return dict(draft, draft=False)
        self.assertEqual(method, "GET")
        return draft

    def assemble(self):
        os.environ["MANIFEST_SHA256"] = R["assemble"](self.incoming, self.folder)
        self.annotation["message"] = (f"JetClash {TAG}\n\nCandidate-Run: {self.run}\n"
                                      f"Candidate-Artifact: {self.artifact}\n"
                                      f"Manifest-SHA256: {os.environ['MANIFEST_SHA256']}\n")

    def test_unbound_candidate_is_never_published(self):
        self.assemble()
        message = self.annotation["message"]
        for bad in ("", message + "\n", message + "extra", message.replace(TAG, "v0.0.1"),
                    message.replace(self.run, "0"), message.replace(self.run, "01"),
                    message.replace(self.run, "123\nrun=234"), message.replace(self.artifact, "other"),
                    message.replace(os.environ["MANIFEST_SHA256"], "A" * 64)):
            with self.subTest(bad=bad), patch.dict(self.annotation, message=bad), \
                    self.assertRaisesRegex(ValueError, "annotation"):
                R["publish"](self.folder)
        for key, other in (("CANDIDATE_RUN", "987"), ("CANDIDATE_ARTIFACT", ""),
                           ("CANDIDATE_ARTIFACT", "456")):
            with patch.dict(os.environ, {key: other}), self.assertRaisesRegex(ValueError, "Candidate changed"):
                R["publish"](self.folder)
        with patch.dict(self.annotation, message=message.replace(os.environ["MANIFEST_SHA256"], "c" * 64)), \
                self.assertRaisesRegex(ValueError, "Candidate changed"):
            R["publish"](self.folder)
        with patch.dict(self.annotation, tag="v0.0.2"), self.assertRaisesRegex(ValueError, "annotated"):
            R["publish"](self.folder)
        self.assertEqual({method for method, _ in self.calls}, {"GET"})

    def test_annotation_cannot_switch_during_upload_even_on_the_same_commit(self):
        self.assemble()
        def changed(endpoint, *args, **kwargs):
            if kwargs.get("upload"):
                self.annotation["message"] = self.annotation["message"].replace(self.run, "777")
            return self.api(endpoint, *args, **kwargs)

        with patch.dict(R["publish"].__globals__, api=changed), self.assertRaisesRegex(ValueError, "changed"):
            R["publish"](self.folder)
        self.assertEqual(len(self.draft["assets"]), 8)
        self.assertNotIn("PATCH", {method for method, _ in self.calls})

    def test_lightweight_tag_is_insufficient_for_local_distribution(self):
        self.assemble()
        def lightweight(endpoint, *args, **kwargs):
            if endpoint == "git/ref/tags/" + TAG:
                return {"object": {"type": "commit", "sha": SHA}}
            return self.api(endpoint, *args, **kwargs)

        with patch.dict(R["publish"].__globals__, api=lightweight):
            with self.assertRaisesRegex(ValueError, "annotated"):
                R["publish"](self.folder)
            self.assertEqual({method for method, _ in self.calls}, {"GET"})
            with patch.dict(R["publish"].__globals__, MACOS_DISTRIBUTION="developer-id"):
                R["publish"](self.folder)
                self.assertEqual(self.calls[-1], ("PATCH", "releases/42"))
        self.candidate_source.assert_not_called()

    def test_tag_uses_only_the_verified_candidate_without_regenerating_any_files(self):
        self.assemble()
        before = {p.name: p.read_bytes() for p in self.folder.iterdir()}
        manifest = os.environ["MANIFEST_SHA256"]
        with patch.dict(os.environ, CANDIDATE_MANIFEST=manifest):
            self.assertEqual(R["release_assembly"](self.incoming, self.folder), manifest)
            self.assertEqual({p.name: p.read_bytes() for p in self.folder.iterdir()}, before)
            with patch.dict(os.environ, GITHUB_REF="refs/heads/main"), \
                    self.assertRaisesRegex(ValueError, "Unexpected promotion"):
                R["release_assembly"](self.incoming, self.folder)
            with patch.dict(R["publish"].__globals__, MACOS_DISTRIBUTION="developer-id"), \
                    self.assertRaisesRegex(ValueError, "Unexpected promotion"):
                R["release_assembly"](self.incoming, self.folder)
        for bad in ("", "0" * 64):
            with patch.dict(os.environ, CANDIDATE_MANIFEST=bad), self.assertRaisesRegex(ValueError, "differs"):
                R["release_assembly"](self.incoming, self.folder)
        with patch.dict(os.environ, CANDIDATE_MANIFEST=manifest):
            (self.folder / f"JetClash-{TAG}-macos-arm64.dmg").write_bytes(b"rebuilt")
            with self.assertRaisesRegex(ValueError, "SHA-256"):
                R["release_assembly"](self.incoming, self.folder)
            (self.folder / R["SUMS"]).write_bytes(R["sums"](self.folder, R["ASSETS"]))
            with self.assertRaisesRegex(ValueError, "differs"):
                R["release_assembly"](self.incoming, self.folder)
            (self.folder / R["SUMS"]).unlink()
            with self.assertRaisesRegex(ValueError, "missing"):
                R["release_assembly"](self.incoming, self.folder)
            self.assertFalse((self.folder / R["SUMS"]).exists())

    def test_manual_assembly_still_uses_the_native_jobs(self):
        with patch.dict(os.environ, GITHUB_EVENT_NAME="workflow_dispatch", GITHUB_REF="refs/heads/main",
                        CANDIDATE_MANIFEST=""):
            digest = R["release_assembly"](self.incoming, self.folder)
            self.assertEqual(digest, R["verify"](self.folder, R["ASSETS"]))
            with self.assertRaisesRegex(ValueError, "tag push"):
                R["select_candidate"]()
        self.assertFalse(self.calls)

    def test_download_names_match_cargo_and_trusted_tag(self):
        package = runpy.run_path(str(ROOT / "scripts/package-jetclash.py"))
        self.assertEqual(TAG, "v" + package["project_version"]())
        self.assertIn(f"tags: [{TAG}]", (ROOT / ".github/workflows/ci.yml").read_text("utf-8"))
        downloads = {f"JetClash-{TAG}-{suffix}" for suffix in (
            "macos-arm64.dmg", "macos-arm64.zip",
            "windows-x86_64.zip", "linux-x86_64.zip", "linux-amd64.deb")}
        sources = {"JetClash-engine-sources.tar.gz"}
        intel = {f"JetClash-{TAG}-macos-x86_64.{ext}" for ext in ("zip", "dmg")}
        self.assertEqual(R["PRIMARY_ASSETS"], downloads | sources)
        self.assertEqual(R["INTEL_ASSETS"], intel | sources)
        setup = {f"JetClash-{TAG}-windows-x86_64-setup.exe"}
        self.assertEqual(R["SETUP_ASSETS"], setup | sources)
        self.assertEqual(R["ASSETS"], downloads | sources | intel | setup)
        windows = runpy.run_path(str(ROOT / "scripts/package-windows.py"))
        self.assertEqual({windows["filename"](windows["VERSION"])}, setup)
        self.assertEqual((R["SUMS"], R["SIGNATURE"]), ("SHA256SUMS.txt", SIG))
        self.assertEqual(runpy.run_path(str(ROOT / "scripts/package-deb.py"))["NAME"],
                         f"JetClash-{TAG}-linux-amd64.deb")
        with patch.dict(package["package_name"].__globals__, ROOT=self.incoming):
            cargo = self.incoming / "Cargo.toml"
            cargo.write_text('[package]\nversion="2.10.3"')
            self.assertEqual(package["package_name"]("windows", "x86_64"), "JetClash-v2.10.3-windows-x86_64.zip")
            cargo.write_text('[package]\nversion="../bad"')
            with self.assertRaisesRegex(ValueError, "package version"):
                package["package_name"]("windows", "x86_64")

    def test_version(self):
        self.assertEqual(R["version_tag"](CARGO, "refs/heads/main"), TAG)
        for bad in ("v0.0.2", TAG + "\n", TAG + "-rc1", "v00.0.1", TAG + "/path"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                R["version_tag"](CARGO, "refs/tags/" + bad)
        with self.assertRaises(ValueError):
            R["version_tag"](CARGO.replace(TAG[1:], TAG[1:] + "+dev"), "refs/heads/main")

    def test_macos_distribution_is_fixed_by_the_approved_source(self):
        ref = "refs/tags/" + TAG
        select = R["macos_distribution"]
        self.assertEqual(select(ref), "local")
        with patch.dict(os.environ, DEVELOPER_ID="present", MACOS_DISTRIBUTION="developer-id"):
            self.assertEqual(select(ref), "local")
        with patch.dict(select.__globals__, MACOS_DISTRIBUTION="developer-id"):
            self.assertEqual(select(ref), "developer-id")
            self.assertEqual(select("refs/heads/main"), "local")
            with patch.dict(os.environ, GITHUB_EVENT_NAME="workflow_dispatch"):
                with self.assertRaisesRegex(ValueError, "tag push"):
                    select(ref)
        with patch.dict(select.__globals__, MACOS_DISTRIBUTION="auto"):
            with self.assertRaisesRegex(ValueError, "distribution"):
                select(ref)
        with patch.dict(select.__globals__, RELEASE_REF=None):
            with self.assertRaisesRegex(ValueError, "tag push"):
                select(ref)
        with self.assertRaisesRegex(ValueError, "branch"):
            select("refs/pull/10/merge")

    def test_other_tag_cannot_publish_even_with_matching_manifest(self):
        self.assemble()
        os.environ["GITHUB_REF"] = "refs/tags/v0.0.2"
        with patch.dict(R["publish"].__globals__, text_at=lambda *_: '[package]\nversion="0.0.2"'):
            with self.assertRaisesRegex(ValueError, "tag push"):
                R["publish"](self.folder)
        self.assertFalse(self.calls)

    def test_withdrawn_release_cannot_be_republished(self):
        self.assemble()
        os.environ["GITHUB_REF"] = "refs/tags/v0.0.1"
        for configured in [None, R["RELEASE_REF"], os.environ["GITHUB_REF"]]:
            with patch.dict(R["publish"].__globals__, RELEASE_REF=configured):
                with self.assertRaisesRegex(ValueError, "tag push"):
                    R["publish"](self.folder)
        with self.assertRaisesRegex(ValueError, "Withdrawn"):
            R["version_tag"]('[package]\nversion="0.0.1"\n', "refs/heads/main")
        self.assertFalse(self.calls)

    def test_publisher_drift_fails_before_draft(self):
        self.assemble()
        self.publisher += "\n"
        with self.assertRaisesRegex(ValueError, "Publisher differs"):
            R["publish"](self.folder)
        self.assertFalse(self.calls)

    def test_bytes_at_reads_verified_git_blob_without_contents_transcoding(self):
        self.public = (ROOT / "crates/update-key.bin").read_bytes()
        self.assertEqual(len(self.public), 32)
        self.assertEqual(R["bytes_at"]("crates/update-key.bin", SHA), self.public)
        blob_sha = R["git_blob_sha"](self.public)
        good_meta = {"type": "file", "size": 32, "sha": blob_sha}
        good_blob = {"sha": blob_sha, "encoding": "base64",
                     "content": base64.encodebytes(self.public).decode()}
        for bad_meta in ({"type": "symlink", "size": 32, "sha": blob_sha},
                         {"type": "file", "size": "32", "sha": blob_sha},
                         {"type": "file", "size": 32, "sha": "z" * 40}):
            with patch.dict(R["bytes_at"].__globals__, api=lambda *_: bad_meta), \
                    self.assertRaisesRegex(ValueError, "Invalid release metadata"):
                R["bytes_at"]("crates/update-key.bin", SHA)
        for bad_blob, msg in (
            ({"sha": blob_sha, "encoding": "utf-8", "content": ""}, "Invalid release blob"),
            ({"sha": "0" * 40, "encoding": "base64", "content": good_blob["content"]}, "Invalid release blob"),
            (dict(good_blob, content=base64.encodebytes(bytes(32)).decode()), "Corrupted release blob"),
            (dict(good_blob, content=base64.encodebytes(self.public[:-1]).decode()), "Corrupted release blob"),
        ):
            def fake(ep):
                return good_meta if ep.startswith("contents/") else bad_blob
            with patch.dict(R["bytes_at"].__globals__, api=fake), self.assertRaisesRegex(ValueError, msg):
                R["bytes_at"]("crates/update-key.bin", SHA)

    def test_draft_then_publish(self):
        self.assemble()
        self.assertEqual(len(list(self.folder.iterdir())), 10)
        self.assertIn(f"JetClash-{TAG}-linux-amd64.deb", R["GROUPS"]["x86_64-unknown-linux-gnu"])
        for path in self.folder.iterdir():
            if path.name != R["SUMS"]:
                self.assertEqual(path.read_bytes(), b"\x00\xff\r\n" + path.name.encode())
        R["publish"](self.folder)
        self.assertEqual(self.candidate_source.call_args_list, [call(self.run, self.artifact, SHA)] * 2)
        self.assertEqual(len(self.draft["assets"]), 8)
        self.assertEqual(len(self.intel_draft["assets"]), 5)
        self.assertEqual(len(self.setup_draft["assets"]), 4)
        self.assertEqual(self.calls[-6:], [(action, f"releases/{release}")
                                           for action in ("GET", "PATCH") for release in (43, 44, 42)])

    def test_only_verified_publish_step_receives_key(self):
        workflow = (ROOT / ".github/workflows/ci.yml").read_text("utf-8")
        publish = workflow.split("\n  publish:\n")[1]
        self.assertIn("environment: release-approval", publish)
        self.assertIn("sparse-checkout: /scripts/release-assets.py", publish)
        self.assertLess(publish.index("sha256sum --check --strict"), publish.index("JETCLASH_UPDATE_KEY"))
        self.assertEqual(workflow.count("JETCLASH_UPDATE_KEY"), 2)
        self.assertIn("- run: python -I scripts/release-assets.py publish\n        env:\n"
                      "          GH_TOKEN: ${{ github.token }}\n"
                      "          JETCLASH_UPDATE_KEY: ${{ secrets.JETCLASH_UPDATE_KEY }}", publish)

    def test_real_signature_binds_exact_candidate_and_tag(self):
        self.assemble()
        before = {p.name: p.read_bytes() for p in self.folder.iterdir()}
        exe = self.signing_fixture()
        secret = os.environ["JETCLASH_UPDATE_KEY"]
        with patch("subprocess.run", wraps=subprocess.run) as run:
            R["publish"](self.folder)
        for invocation in run.call_args_list:
            self.assertEqual(invocation.kwargs["env"], {})
            self.assertTrue(invocation.kwargs["capture_output"])
            self.assertNotIn(secret, str(invocation.args))
        self.assertEqual({p.name: p.read_bytes() for p in self.folder.iterdir()}, before)
        self.assertEqual(self.calls[-1], ("PATCH", "releases/42"))
        message = self.incoming / "message"
        key = self.incoming / "public"
        sig = self.incoming / SIG
        key.write_bytes(self.spki)
        combined = set()
        for tag, uploads, names in ((TAG, self.uploads, R["PRIMARY_ASSETS"]),
                                    (TAG + "-intel", self.intel_uploads, R["INTEL_ASSETS"]),
                                    (TAG + "-windows", self.setup_uploads, R["SETUP_ASSETS"])):
            with self.subTest(tag=tag):
                signature = uploads.pop(SIG)
                self.assertEqual(len(signature), 64)
                manifest = uploads.pop("SHA256SUMS.txt")
                self.assertEqual(uploads, {name: before[name] for name in names})
                self.assertEqual(manifest, R["sums"](self.folder, names))
                combined.update(manifest.splitlines(keepends=True))
                sig.write_bytes(signature)
                original = f"JetClash update v1\n{tag}\n".encode("ascii") + manifest
                other_tag = TAG if tag != TAG else TAG + "-intel"
                replay = f"JetClash update v1\n{other_tag}\n".encode("ascii") + manifest
                for data in (original, replay, original[1:], original.replace(TAG.encode(), b"v0.1.1"), original[:-1]):
                    message.write_bytes(data)
                    result = subprocess.run([exe, "pkeyutl", "-verify", "-rawin", "-pubin", "-keyform", "DER",
                                             "-inkey", key, "-sigfile", sig, "-in", message], env={}, capture_output=True)
                    self.assertEqual(result.returncode == 0, data == original)
        self.assertEqual(b"".join(sorted(combined, key=lambda line: line[66:])), before["SHA256SUMS.txt"])

    def test_unrelated_intel_tag_fails_before_drafts(self):
        self.assemble()

        def mismatched(endpoint, *args, **kwargs):
            result = self.api(endpoint, *args, **kwargs)
            if endpoint == "git/tags/" + "c" * 40:
                result["message"] = result["message"].replace(self.run, "777")
            return result

        with patch.dict(R["publish"].__globals__, api=mismatched), self.assertRaisesRegex(ValueError, "Intel tag"):
            R["publish"](self.folder)
        self.assertEqual({method for method, _ in self.calls}, {"GET"})

    def test_mismatched_windows_tag_stops_before_drafts(self):
        self.assemble()

        def mismatched(endpoint, *args, **kwargs):
            result = self.api(endpoint, *args, **kwargs)
            if endpoint == "git/tags/" + "d" * 40:
                result["message"] = result["message"].replace(self.artifact, "888")
            return result

        with patch.dict(R["publish"].__globals__, api=mismatched), self.assertRaisesRegex(ValueError, "Windows tag"):
            R["publish"](self.folder)
        self.assertEqual({method for method, _ in self.calls}, {"GET"})

    def test_bad_intel_upload_prevents_all_publications(self):
        self.assemble()

        def mismatched(endpoint, *args, **kwargs):
            result = self.api(endpoint, *args, **kwargs)
            if endpoint == "releases/43":
                result["assets"][0]["size"] += 1
            return result

        with patch.dict(R["publish"].__globals__, api=mismatched), self.assertRaisesRegex(ValueError, "SHA-256"):
            R["publish"](self.folder)
        self.assertNotIn("PATCH", {method for method, _ in self.calls})

    def test_invalid_keys_or_signature_never_create_draft(self):
        self.assemble()
        self.signing_fixture()
        secret = os.environ.pop("JETCLASH_UPDATE_KEY")
        public = self.public
        log = io.StringIO()
        with redirect_stdout(log), redirect_stderr(log):
            for encoded, self.public in [(None, public), ("", public), (secret + "\n", public),
                                         ("!" * 64, public), ("A" * 64, public),
                                         (secret, public[:-1]), (secret, bytes(32))]:
                with patch.dict(os.environ, {} if encoded is None else {"JETCLASH_UPDATE_KEY": encoded}), \
                        self.assertRaises(ValueError) as exc:
                    R["publish"](self.folder)
                self.assertNotIn(secret, str(exc.exception))
            self.public = public
            for bad in (bytes(63), bytes(64)):
                def corrupt(*args, **kwargs):
                    if "-sign" in args:
                        return bad
                    return R["openssl"](*args, **kwargs)

                with patch.dict(os.environ, JETCLASH_UPDATE_KEY=secret), \
                        patch.dict(R["publish"].__globals__, openssl=corrupt), \
                        self.assertRaisesRegex(ValueError, "length|verification"):
                    R["publish"](self.folder)
        self.assertEqual(log.getvalue(), "")
        self.assertEqual({method for method, _ in self.calls}, {"GET"})

    def test_candidate_cannot_supply_signature(self):
        self.assemble()
        signature = self.folder / SIG
        signature.write_bytes(b"existing")
        with self.assertRaisesRegex(ValueError, "Unexpected"):
            R["publish"](self.folder)
        self.assertEqual(signature.read_bytes(), b"existing")
        self.assertFalse(self.calls)

    def test_candidate_must_still_be_valid_after_approval_and_after_upload(self):
        self.assemble()
        self.candidate_source.side_effect = ValueError("expired")
        with self.assertRaisesRegex(ValueError, "expired"):
            R["publish"](self.folder)
        self.assertEqual({method for method, _ in self.calls}, {"GET"})
        self.candidate_source.side_effect = ["sha256:" + "d" * 64, ValueError("rerun")]
        with self.assertRaisesRegex(ValueError, "rerun"):
            R["publish"](self.folder)
        self.assertEqual(len(self.draft["assets"]), 8)
        self.assertNotIn("PATCH", {method for method, _ in self.calls})

    def test_publisher_rejects_empty_large_or_linked_manifests(self):
        self.assemble()
        path = self.folder / R["SUMS"]
        original = path.read_bytes()
        for data in (b"", b"0" * 4096):
            path.write_bytes(data)
            with self.assertRaisesRegex(ValueError, "Invalid release manifest"):
                R["publish"](self.folder)
        path.unlink()
        other = self.incoming / "other"
        other.write_bytes(original)
        path.symlink_to(other)
        with self.assertRaisesRegex(ValueError, "Invalid release manifest"):
            R["publish"](self.folder)
        self.assertFalse(self.calls)

    def test_corrupt_native_upload(self):
        next(self.incoming.rglob("*.zip")).write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            self.assemble()

    def test_missing_debian_package_blocks_assembly(self):
        next(self.incoming.rglob("*.deb")).unlink()
        with self.assertRaisesRegex(ValueError, "missing release files"):
            self.assemble()

    def test_unexpected_asset(self):
        (next(self.incoming.iterdir()) / "extra").touch()
        with self.assertRaisesRegex(ValueError, "Unexpected"):
            self.assemble()

    def test_replaced_manifest_and_asset(self):
        self.assemble()
        next(self.folder.glob("*.zip")).write_bytes(b"changed")
        (self.folder / R["SUMS"]).write_bytes(R["sums"](self.folder, R["ASSETS"]))
        with self.assertRaisesRegex(ValueError, "Manifest"):
            R["publish"](self.folder)
        self.assertFalse(self.calls)

    def test_dispatch_cannot_publish(self):
        self.assemble()
        os.environ["GITHUB_EVENT_NAME"] = "workflow_dispatch"
        with self.assertRaises(ValueError):
            R["publish"](self.folder)
        self.assertFalse(self.calls)

    def test_existing_release_or_draft(self):
        self.assemble()
        for tag in (TAG, TAG + "-intel", TAG + "-windows"):
            for draft in (True, False):
                self.history = [{"tag_name": tag, "draft": draft}]
                with self.assertRaisesRegex(ValueError, "already exists"):
                    R["publish"](self.folder)
        self.assertEqual({method for method, _ in self.calls}, {"GET"})

    def test_moved_tag(self):
        self.assemble()
        self.tag_sha = "c" * 40
        with self.assertRaisesRegex(ValueError, "Tag moved"):
            R["publish"](self.folder)
        self.assertEqual({method for method, _ in self.calls}, {"GET"})

    def test_main_must_still_match_before_draft_and_after_upload(self):
        self.assemble()
        self.main_sha = "d" * 40
        with self.assertRaisesRegex(ValueError, "Main moved"):
            R["publish"](self.folder)
        self.assertEqual({method for method, _ in self.calls}, {"GET"})
        self.main_sha = SHA

        def moved(endpoint, *args, **kwargs):
            if kwargs.get("upload"):
                self.main_sha = "e" * 40
            return self.api(endpoint, *args, **kwargs)

        with patch.dict(R["publish"].__globals__, api=moved), self.assertRaisesRegex(ValueError, "Main moved"):
            R["publish"](self.folder)
        self.assertNotIn("PATCH", {method for method, _ in self.calls})

    def test_bad_remote_asset_stays_draft(self):
        self.assemble()
        real_api = self.api

        def corrupt(endpoint, *args, **kwargs):
            response = real_api(endpoint, *args, **kwargs)
            if endpoint == "releases/42":
                signature = next(item for item in response["assets"] if item["name"] == SIG)
                signature["digest"] = "sha256:" + "0" * 64
            return response

        with patch.dict(R["publish"].__globals__, api=corrupt):
            with self.assertRaisesRegex(ValueError, "SHA-256"):
                R["publish"](self.folder)
        self.assertNotIn("PATCH", {method for method, _ in self.calls})

    def test_missing_remote_signature_stays_draft(self):
        self.assemble()

        def missing(endpoint, *args, **kwargs):
            response = self.api(endpoint, *args, **kwargs)
            if endpoint == "releases/42":
                response["assets"] = [item for item in response["assets"] if item["name"] != SIG]
            return response

        with patch.dict(R["publish"].__globals__, api=missing), self.assertRaisesRegex(ValueError, "inventory"):
            R["publish"](self.folder)
        self.assertNotIn("PATCH", {method for method, _ in self.calls})


if __name__ == "__main__":
    unittest.main()
