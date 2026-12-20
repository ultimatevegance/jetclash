#!/usr/bin/env python3
"""Fetch a complete, verified candidate for local review. Never install or execute it."""

import argparse
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import stat
import subprocess
import tempfile
import zipfile


ROOT = Path(__file__).resolve().parents[1]
R = runpy.run_path(str(ROOT / "scripts/release-assets.py"))
require = R["require"]


def github(endpoint, *, output=subprocess.PIPE):
    # Keep GitHub credentials out of command lines, URLs and downloaded data.
    try:
        return subprocess.run(["gh", "api", "--hostname", "github.com", "--method", "GET",
                               f"repos/{R['REPO']}/{endpoint}"], stdout=output, stderr=subprocess.DEVNULL,
                              check=True, timeout=600).stdout
    except subprocess.SubprocessError:
        raise ValueError("GitHub download failed; check access, artifact expiry and connectivity") from None


def unpack(archive, folder, digest, manifest):
    require("sha256:" + R["digest"](archive) == digest, "Artifact archive SHA-256 mismatch")
    names = R["ASSETS"] | {R["SUMS"]}
    with zipfile.ZipFile(archive) as package:
        entries = package.infolist()
        require(len(entries) == len(names) and {e.orig_filename for e in entries} == names
                and all(e.filename == e.orig_filename and not e.flag_bits & 1
                        and stat.S_IFMT(e.external_attr >> 16) in (0, stat.S_IFREG)
                        and 0 < e.file_size <= 512 * 1024 * 1024 for e in entries)
                and package.getinfo(R["SUMS"]).file_size < 4096, "Invalid artifact inventory")
        folder.mkdir(mode=0o700)
        # Only create flat filenames from the trusted checkout.
        for name in sorted(names):
            with package.open(name) as src, (folder / name).open("xb") as dest:
                shutil.copyfileobj(src, dest)
    require(R["verify"](folder, R["ASSETS"]) == manifest, "Candidate manifest SHA-256 mismatch")


def check_destination(dist):
    for directory in (dist.parent.parent, dist.parent):
        if os.path.lexists(directory):
            info = directory.lstat()
            require(stat.S_ISDIR(info.st_mode)
                    and not getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT,
                    "Linked or invalid output directory")
    require(not os.path.lexists(dist), "Candidate destination already exists")


def review(commit, run, artifact, manifest):
    require(re.fullmatch("[0-9a-f]{64}", manifest), "Expected the original manifest SHA-256")
    require(subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT,
                                    text=True).strip() == commit, "Check out the exact candidate commit")
    digest = R["candidate_source"](run, artifact, commit, get=lambda url: json.loads(github(url)))
    parent = ROOT / "target/candidates"
    dist = parent / artifact
    check_destination(dist)
    parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=parent) as tmp:
        scratch = Path(tmp)
        archive = scratch / "candidate.zip"
        with archive.open("xb") as out:
            github(f"actions/artifacts/{artifact}/zip", output=out)
        unpack(archive, scratch / "files", digest, manifest)
        check_destination(dist)
        (scratch / "files").rename(dist)
    print(f"Verified {commit} run {run} artifact {artifact} {digest}")
    print(f"{R['SUMS']} SHA-256: {manifest}")
    print((dist / R["SUMS"]).read_text("ascii"), end="")
    print(f"Review directory: {dist}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--run", required=True)
    parser.add_argument("--artifact", required=True)
    parser.add_argument("--manifest-sha256", required=True)
    args = parser.parse_args()
    review(args.commit, args.run, args.artifact, args.manifest_sha256)
