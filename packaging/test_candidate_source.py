"""Candidate provenance and local inspection with synthetic GitHub responses."""

import contextlib
import io
import json
import os
from pathlib import Path
import runpy
import stat
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import zipfile


ROOT = Path(__file__).resolve().parents[1]
REVIEW = runpy.run_path(str(ROOT / "scripts/review-candidate.py"))
R = REVIEW["R"]
SHA = "a" * 40
RUN, ARTIFACT = "12345", "67890"
TAG = R["RELEASE_REF"].removeprefix("refs/tags/")
BRANCH = "feat/authorized-tun"


class CandidateSourceTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        assets = self.root / "assets"
        assets.mkdir()
        for name in R["ASSETS"]:
            (assets / name).write_bytes(b"test-" + name.encode())
        (assets / R["SUMS"]).write_bytes(R["sums"](assets, R["ASSETS"]))
        self.manifest = R["verify"](assets, R["ASSETS"])
        self.archive = self.root / "artifact.zip"
        with zipfile.ZipFile(self.archive, "w") as z:
            for path in assets.iterdir():
                z.writestr(path.name, path.read_bytes())
        self.digest = "sha256:" + R["digest"](self.archive)
        self.run = dict(id=int(RUN), workflow_id=R["WORKFLOW_ID"], path=".github/workflows/ci.yml",
                        event="workflow_dispatch", head_branch=BRANCH, head_sha=SHA, run_attempt=1,
                        repository={"id": R["REPO_ID"]}, head_repository={"id": R["REPO_ID"]},
                        status="completed", conclusion="success")
        self.source = dict(id=int(RUN), repository_id=R["REPO_ID"], head_repository_id=R["REPO_ID"],
                           head_branch=BRANCH, head_sha=SHA)
        self.item = dict(id=int(ARTIFACT), name="JetClash-release-1", expired=False, workflow_run=self.source,
                         digest=self.digest, size_in_bytes=self.archive.stat().st_size)
        self.jobs = [dict(name=name, run_id=int(RUN), run_attempt=1, head_sha=SHA, head_branch=BRANCH,
                          labels=[runner], status="completed", conclusion="success") for name, runner in [
            ("checks", "ubuntu-24.04"),
            ("native (macos-15, aarch64-apple-darwin)", "macos-15"),
            ("native (macos-15-intel, x86_64-apple-darwin)", "macos-15-intel"),
            ("native (windows-2025, x86_64-pc-windows-msvc)", "windows-2025"),
            ("native (ubuntu-24.04, x86_64-unknown-linux-gnu)", "ubuntu-24.04"),
            ("assemble", "ubuntu-24.04"),
            ("candidate (installed, aarch64-apple-darwin)", "macos-15"),
            ("candidate (installed, x86_64-apple-darwin)", "macos-15-intel"),
            ("candidate (installed, x86_64-pc-windows-msvc)", "windows-2025"),
            ("candidate (window, x86_64-pc-windows-msvc)", "windows-2025"),
        ]]
        self.responses = {
            f"actions/runs/{RUN}": self.run,
            f"actions/runs/{RUN}/attempts/1/jobs?per_page=100": dict(total_count=len(self.jobs), jobs=self.jobs),
            f"actions/artifacts/{ARTIFACT}": self.item,
            "git/ref/tags/" + TAG: {"object": {"type": "tag", "sha": "b" * 40}},
            "git/tags/" + "b" * 40: {
                "object": {"type": "commit", "sha": SHA}, "tag": TAG,
                "message": (f"JetClash {TAG}\n\nCandidate-Run: {RUN}\nCandidate-Artifact: {ARTIFACT}\n"
                            f"Manifest-SHA256: {self.manifest}\n"),
            },
        }
        self.enterContext(patch.dict(R["candidate_source"].__globals__, api=self.responses.__getitem__))
        self.enterContext(contextlib.redirect_stdout(io.StringIO()))

    def test_only_the_reviewed_tag_can_select_a_verified_download(self):
        output = self.root / "output"
        with patch.dict(os.environ, GITHUB_REF="refs/tags/" + TAG, GITHUB_EVENT_NAME="push", GITHUB_SHA=SHA,
                        GITHUB_REPOSITORY=R["REPO"], GITHUB_OUTPUT=str(output)), \
                patch.dict(R["select_candidate"].__globals__, RELEASE_REF="refs/tags/" + TAG):
            for key, val in [("GITHUB_EVENT_NAME", "workflow_dispatch"), ("GITHUB_REPOSITORY", "fork/test"),
                             ("GITHUB_REF", "refs/tags/v0.0.1"), ("GITHUB_SHA", "e" * 40)]:
                with patch.dict(os.environ, {key: val}), self.assertRaises(ValueError):
                    R["select_candidate"]()
            with patch.dict(R["select_candidate"].__globals__, MACOS_DISTRIBUTION="developer-id"), \
                    self.assertRaisesRegex(ValueError, "notarization"):
                R["select_candidate"]()
            with patch.dict(self.item, expired=True), self.assertRaisesRegex(ValueError, "unexpired"):
                R["select_candidate"]()
            self.assertFalse(output.exists())
            R["select_candidate"]()
        self.assertEqual(output.read_text(), f"run={RUN}\nartifact={ARTIFACT}\nmanifest={self.manifest}\n")

    def test_invalid_origin_attempt_conclusion_or_artifact_is_rejected(self):
        for entry, fields in [
            (self.run, dict(id=0, workflow_id=2, path="another.yml", event="pull_request",
                            head_branch="unreviewed", head_sha="b" * 40, run_attempt=2,
                            repository={"id": 0}, head_repository={"id": 1},
                            status="in_progress", conclusion="failure")),
            (self.item, dict(id=0, name="JetClash-release-2", expired=True, size_in_bytes=0, digest="bad")),
            (self.source, dict(id=0, head_sha="d" * 40, head_branch="main", repository_id=0,
                               head_repository_id=0)),
            (self.jobs[-1], dict(run_id=3, run_attempt=2, head_sha="f" * 40, head_branch="main",
                                 status="queued", labels=["self-hosted"], conclusion="skipped")),
        ]:
            for key, val in fields.items():
                with self.subTest(key=key, val=val), patch.dict(entry, {key: val}), self.assertRaises(ValueError):
                    R["candidate_source"](RUN, ARTIFACT, SHA)
        for bad in ("../123", "0", "01", "42\n", "123?all"):
            with self.assertRaisesRegex(ValueError, "identity"):
                R["candidate_source"](bad, ARTIFACT, SHA)
            with self.assertRaisesRegex(ValueError, "identity"):
                R["candidate_source"](RUN, bad, SHA)
        self.assertEqual(R["candidate_source"](RUN, ARTIFACT, SHA), self.digest)

    def test_a_service_guest_may_only_read_a_verified_candidate_for_its_own_commit(self):
        output = self.root / "selection"
        selected = f"{RUN}:{ARTIFACT}:{self.manifest}"
        with patch.dict(os.environ, GITHUB_EVENT_NAME="workflow_dispatch", GITHUB_REPOSITORY=R["REPO"],
                        GITHUB_REF="refs/heads/" + BRANCH, GITHUB_SHA=SHA, RUNNER_ENVIRONMENT="github-hosted",
                        SERVICE_SCOPE="adapter", SERVICE_CANDIDATE=selected, GITHUB_OUTPUT=str(output)):
            for key, bad in [
                ("GITHUB_EVENT_NAME", "push"), ("GITHUB_REPOSITORY", "example/test"),
                ("GITHUB_REF", "refs/tags/" + TAG), ("GITHUB_SHA", "c" * 40),
                ("RUNNER_ENVIRONMENT", "self-hosted"), ("SERVICE_SCOPE", "installed"),
                ("SERVICE_SCOPE", "candidate"), ("SERVICE_SCOPE", "window"), ("SERVICE_SCOPE", "check"),
                ("SERVICE_CANDIDATE", ""), ("SERVICE_CANDIDATE", "0" + selected),
                ("SERVICE_CANDIDATE", selected.upper()), ("SERVICE_CANDIDATE", selected + "\nrun=1"),
            ]:
                with self.subTest(key=key), patch.dict(os.environ, {key: bad}), self.assertRaises(ValueError):
                    R["select_service_candidate"]()
            with patch.dict(self.jobs[-1], conclusion="skipped"), self.assertRaisesRegex(ValueError, "job"):
                R["select_service_candidate"]()
            with patch.dict(self.item, expired=True), self.assertRaisesRegex(ValueError, "unexpired"):
                R["select_service_candidate"]()
            self.assertFalse(output.exists())
            for scope in ("service", "adapter", "resolver", "desktop", "takeover"):
                with patch.dict(os.environ, SERVICE_SCOPE=scope):
                    R["select_service_candidate"]()
                self.assertEqual(output.read_text(), f"run={RUN}\nartifact={ARTIFACT}\nmanifest={self.manifest}\n")
                output.unlink()

    def test_apple_silicon_builder_and_installed_guest_require_the_pinned_arm_runner(self):
        self.assertEqual(R["candidate_source"](RUN, ARTIFACT, SHA), self.digest)
        for job in self.jobs:
            if "aarch64-apple-darwin" not in job["name"]:
                continue
            for label in ("macos-26", "macos-15-intel"):
                with self.subTest(job=job["name"], label=label), patch.dict(job, labels=[label]), \
                        self.assertRaisesRegex(ValueError, "Invalid candidate job"):
                    R["candidate_source"](RUN, ARTIFACT, SHA)

    def test_missing_duplicate_skipped_or_truncated_jobs_fail(self):
        for job in self.jobs:
            for key, val in (("name", "skipped"), ("name", self.jobs[1]["name"] if job == self.jobs[0]
                                                   else "checks"), ("conclusion", "skipped")):
                with self.subTest(job=job["name"]), patch.dict(job, {key: val}), self.assertRaises(ValueError):
                    R["candidate_source"](RUN, ARTIFACT, SHA)
        self.jobs.pop()
        with self.assertRaisesRegex(ValueError, "Incomplete"):
            R["candidate_source"](RUN, ARTIFACT, SHA)

    def test_local_review_checks_all_bytes_and_never_overwrites(self):
        def github(url, *, output=None):
            if output is not None:
                self.assertEqual(url, f"actions/artifacts/{ARTIFACT}/zip")
                return output.write(self.archive.read_bytes())
            return json.dumps(self.responses[url])

        dist = self.root / "target/candidates" / ARTIFACT
        with patch.dict(REVIEW["review"].__globals__, ROOT=self.root, github=github), \
                patch("subprocess.check_output", return_value=SHA + "\n"):
            for sha, manifest in (("0" * 40, self.manifest), (SHA, "0" * 64), (SHA, "bad")):
                with self.assertRaises(ValueError):
                    REVIEW["review"](sha, RUN, ARTIFACT, manifest)
                self.assertFalse(dist.exists())
            with patch.dict(self.item, digest="sha256:" + "c" * 64), self.assertRaisesRegex(ValueError, "archive"):
                REVIEW["review"](SHA, RUN, ARTIFACT, self.manifest)
            self.assertFalse(dist.exists())
            REVIEW["review"](SHA, RUN, ARTIFACT, self.manifest)
            self.assertEqual(R["verify"](dist, R["ASSETS"]), self.manifest)
            with self.assertRaisesRegex(ValueError, "already exists"):
                REVIEW["review"](SHA, RUN, ARTIFACT, self.manifest)

    def test_outer_archive_rejects_extra_entries_links_and_changed_payloads(self):
        dest = self.root / "files"
        source = self.root / "assets"
        for bad in ("../other", "link", "change"):
            archive = self.root / "bad.zip"
            with zipfile.ZipFile(archive, "w") as package:
                for path in source.iterdir():
                    info = zipfile.ZipInfo(path.name)
                    data = path.read_bytes()
                    if path.suffix == ".dmg":
                        if bad == "link":
                            info.external_attr = (stat.S_IFLNK | 0o777) << 16
                        elif bad == "change":
                            data += b"modified"
                    package.writestr(info, data)
                if bad == "../other":
                    package.writestr(bad, "untrusted")
            with self.assertRaises(ValueError):
                REVIEW["unpack"](archive, dest, "sha256:" + R["digest"](archive), self.manifest)
            self.assertFalse((self.root / "other").exists())

    def test_duplicate_entries_fail_even_with_a_valid_inventory_and_digest(self):
        dest = self.root / "files"
        with zipfile.ZipFile(self.archive, "a") as package, self.assertWarns(UserWarning):
            package.writestr(R["SUMS"], package.read(R["SUMS"]))
        with self.assertRaisesRegex(ValueError, "inventory"):
            REVIEW["unpack"](self.archive, dest, "sha256:" + R["digest"](self.archive), self.manifest)
        self.assertFalse(dest.exists())

    def test_interrupted_download_or_destination_created_in_flight_leaves_no_partial_copy(self):
        parent = self.root / "target/candidates"
        dist = parent / ARTIFACT
        for failure in ("interrupted", "truncated", "collision"):
            def github(url, *, output=None):
                if output is None:
                    return json.dumps(self.responses[url])
                if failure == "collision":
                    dist.mkdir()
                    (dist / "existing").write_bytes(b"unchanged")
                    return output.write(self.archive.read_bytes())
                output.write(self.archive.read_bytes()[:25])
                if failure == "interrupted":
                    raise subprocess.TimeoutExpired("gh", 600)

            with self.subTest(failure=failure), patch.dict(REVIEW["review"].__globals__, ROOT=self.root,
                                                            github=github), \
                    patch("subprocess.check_output", return_value=SHA), \
                    self.assertRaises((ValueError, subprocess.TimeoutExpired)):
                REVIEW["review"](SHA, RUN, ARTIFACT, self.manifest)
            if failure == "collision":
                self.assertEqual(list(parent.iterdir()), [dist])
                self.assertEqual((dist / "existing").read_bytes(), b"unchanged")
            else:
                self.assertEqual(list(parent.iterdir()), [])

    def test_no_download_into_redirected_directories_or_dangling_links(self):
        other = self.root / "other"
        other.mkdir()
        dest = self.root / "target/candidates" / ARTIFACT
        for path in (dest.parent.parent, dest.parent, dest):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.symlink_to(other if path != dest else other / "missing", target_is_directory=True)
            with self.subTest(link=path.name), self.assertRaises(ValueError):
                REVIEW["check_destination"](dest)
            path.unlink()
        self.assertFalse(list(other.iterdir()))

    def test_github_errors_do_not_echo_raw_download_output(self):
        for error in (subprocess.CalledProcessError(1, "private"), subprocess.TimeoutExpired("private", 600)):
            with patch("subprocess.run", side_effect=error) as request, \
                    self.assertRaisesRegex(ValueError, "^GitHub download failed") as failure:
                REVIEW["github"]("actions/runs/1")
            self.assertNotIn("private", str(failure.exception))
            self.assertEqual(request.call_args.kwargs["stderr"], subprocess.DEVNULL)
