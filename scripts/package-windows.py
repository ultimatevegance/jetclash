#!/usr/bin/env python3
"""Wrap the verified Windows x64 ZIP in an Inno Setup 6 installer."""

import argparse
import os
from pathlib import Path, PureWindowsPath
import re
import runpy
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]
VERIFY = runpy.run_path(str(ROOT / "scripts/verify-package.py"))
PKG, ENGINE, require = VERIFY["PKG"], VERIFY["ENGINE"], VERIFY["require"]
TARGET = "x86_64-pc-windows-msvc"
STEM = "JetClash-windows-x86_64"
VERSION = PKG["project_version"]()
CHINESE = ENGINE["Asset"](
    "ChineseSimplified.isl",
    "https://raw.githubusercontent.com/jrsoftware/issrc/cfdf48923178df4b4f040e038b423aa555a61ffc/"
    "Files/Languages/Unofficial/ChineseSimplified.isl",
    "7d544b9bb1d142cfa11f2e5d3cc8abe2e55f8e066c5124e3772675aa236e1278",
)


def filename(version):
    require(re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version), "Expected a numeric version")
    return f"JetClash-v{version}-windows-x86_64-setup.exe"


def payload():
    # Never enumerate a staging directory to decide what to ship.
    return sorted(PureWindowsPath(name).relative_to(STEM)
                  for name in VERIFY["candidate_files"]("windows", "x86_64"))


def includes(work):
    files = []
    checks = set()
    for path in payload():
        dest = "" if path.parent == PureWindowsPath(".") else "\\" + str(path.parent)
        files.append(f'Source: "{{#Payload}}\\{path}"; DestDir: "{{app}}{dest}"; Flags: ignoreversion')
        checks.update([path, *path.parents])
    paths = []
    for path in sorted(checks, key=lambda p: (len(p.parts), p)):
        relative = "\\" + str(path) if path.parts else ""
        paths.append(f"  if Redirected(Root + '{relative}') then Exit;")
    for name, lines in (("PayloadList", files), ("PathChecks", paths)):
        (work / (name + ".iss")).write_text("\n".join(lines) + "\n", encoding="utf-8-sig")


def build(archive, version, output, cache):
    """Reverify and compile only a private copy of the exact ZIP contents."""
    name = filename(version)
    require(ENGINE["native_target"]() == TARGET, "Requires native Windows x64")
    require(archive.name == name.removesuffix("-setup.exe") + ".zip", "Wrong archive version")
    require(not output.is_symlink() and output.is_dir(), "Expected an output directory")
    compiler = Path(os.environ["ProgramFiles(x86)"]) / "Inno Setup 6/ISCC.exe"
    require(compiler.is_file(), "Install Inno Setup 6.7 in its default location")
    sha = PKG["digest"](archive)
    with tempfile.TemporaryDirectory(prefix="jetclash-setup-") as tmp:
        work = Path(tmp)
        staged = archive.parent / STEM
        VERIFY["verify"](archive.parent, "windows", "x86_64", TARGET, archive=archive)
        VERIFY["check_zip"](staged, archive, extract_to=work)
        require(PKG["digest"](archive) == sha, "Windows ZIP changed during verification")
        includes(work)
        messages = work / CHINESE.name
        messages.write_bytes(ENGINE["fetch"](CHINESE, cache))
        subprocess.run([
            compiler, "/Qp", f"/O{work}", f"/DAppVersion={version}", f"/DPayload={work / STEM}",
            f"/DChineseMessages={messages}", f"/DPayloadList={work / 'PayloadList.iss'}",
            f"/DPathChecks={work / 'PathChecks.iss'}", ROOT / "packaging/JetClash.iss",
        ], cwd=work, check=True, timeout=300)
        setup = work / name
        require(setup.is_file() and not setup.is_symlink() and setup.stat().st_size > 0,
                "Expected a new Windows installer")
        with setup.open("rb") as stream:
            require(stream.read(2) == b"MZ", "Missing Windows executable header")
        digest = PKG["digest"](setup)
        result = output / name
        # A build must never replace an existing or signed artifact.
        with result.open("xb") as out, setup.open("rb") as source:
            while block := source.read(1024 * 1024):
                out.write(block)
        require(PKG["digest"](result) == digest, "Windows installer changed during transfer")
    print(f"{name} SHA-256: {digest}", flush=True)
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dist", type=Path, default=ROOT / "dist")
    parser.add_argument("--cache-dir", type=Path)
    args = parser.parse_args()
    build(args.dist / PKG["package_name"]("windows", "x86_64"), VERSION, args.dist, args.cache_dir)
