"""Reduce GitHub Releases data to public desktop download totals for the static site."""

from datetime import datetime, timezone
import json
from pathlib import Path
import re
import sys


SNAPSHOT = Path(__file__).resolve().parents[1] / "website/downloads.json"
PLATFORMS = ("macOS", "Windows", "Linux")
TAG = re.compile(r"(v[0-9]+\.[0-9]+\.[0-9]+)(-intel|-windows)?")
PACKAGES = {
    "macos-arm64.dmg": "macOS", "macos-arm64.zip": "macOS",
    "macos-x86_64.dmg": "macOS", "macos-x86_64.zip": "macOS",
    "windows-x86_64.zip": "Windows", "windows-x86_64-setup.exe": "Windows",
    "linux-amd64.deb": "Linux", "linux-x86_64.zip": "Linux",
}


def count(value):
    if type(value) is not int or not 0 <= value < 2**53:
        raise ValueError("Expected a download count")
    return value


def aggregate(releases):
    published = {}
    for release in releases:
        tag = release["tag_name"]
        match = TAG.fullmatch(tag)
        if not match or release["draft"] or release["prerelease"] or match[1] == "v0.0.1":
            continue
        if tag in published:
            raise ValueError("Duplicate release")
        published[tag] = release["assets"]

    versions = {}
    for tag, assets in published.items():
        version, companion = TAG.fullmatch(tag).groups()
        # A companion can appear briefly before the matching stable release.
        if version not in published:
            continue
        seen = set()
        for asset in assets:
            if asset["state"] != "uploaded" or asset["size"] <= 0:
                continue
            name = asset["name"]
            # Releases through v1.0.3 used unversioned package names.
            prefix = "JetClash-" if version in ("v1.0.1", "v1.0.2", "v1.0.3") else f"JetClash-{version}-"
            suffix = name.removeprefix(prefix)
            if (suffix == name or suffix not in PACKAGES
                    or companion == "-intel" and not suffix.startswith("macos-x86_64.")
                    or companion == "-windows" and suffix != "windows-x86_64-setup.exe"):
                continue
            if name in seen:
                raise ValueError("Duplicate release asset")
            seen.add(name)
            totals = versions.setdefault(version, dict.fromkeys(PLATFORMS, 0))
            totals[PACKAGES[suffix]] += count(asset["download_count"])
    if not versions:
        raise ValueError("No stable JetClash package downloads found")
    return versions


def read_snapshot():
    snapshot = json.loads(SNAPSHOT.read_text(encoding="utf8"))
    updated = datetime.strptime(snapshot["updated"], "%Y-%m-%dT%H:%MZ")
    versions = snapshot["versions"]
    if not versions:
        raise ValueError("Empty download inventory")
    for version, totals in versions.items():
        if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", version) or set(totals) != set(PLATFORMS):
            raise ValueError("Invalid version or platform totals")
        for value in totals.values():
            count(value)
    return updated, versions


if __name__ == "__main__":
    versions = aggregate(json.loads(Path(sys.argv[1]).read_text(encoding="utf8")))
    snapshot = {"updated": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%MZ"), "versions": versions}
    SNAPSHOT.write_text(json.dumps(snapshot, ensure_ascii=False, indent=2) + "\n", encoding="utf8")
