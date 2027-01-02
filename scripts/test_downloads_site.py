"""The page reports package downloads without tracking site visitors or clients."""

from pathlib import Path
import runpy
import unittest
from unittest.mock import patch


STATS = runpy.run_path(str(Path(__file__).with_name("downloads-site.py")))
aggregate = STATS["aggregate"]


def release(tag, *files, **fields):
    result = dict(tag_name=tag, draft=False, prerelease=False, assets=[
        dict(name=name, size=20, state="uploaded", download_count=value) for name, value in files
    ])
    return dict(result, **fields)


class DownloadStats(unittest.TestCase):
    def test_current_legacy_and_companion_packages(self):
        counts = aggregate([
            release("v1.0.3", ("JetClash-macos-x86_64.zip", 1), ("JetClash-linux-amd64.deb", 4)),
            release("v1.0.7-intel", ("JetClash-v1.0.7-macos-x86_64.dmg", 5),
                    ("JetClash-v1.0.7-windows-x86_64.zip", 100)),
            release("v1.0.7", ("JetClash-v1.0.7-macos-arm64.zip", 3), ("JetClash-v1.0.7-linux-x86_64.zip", 0),
                    ("JetClash-v1.0.7-windows-x86_64.zip", 7), ("JetClash-engine-sources.tar.gz", 500),
                    ("SHA256SUMS.txt", 900), ("SHA256SUMS.txt.sig", 300), ("symbols.zip", 10)),
            release("v1.0.7-windows", ("JetClash-v1.0.7-windows-x86_64-setup.exe", 8)),
        ])
        self.assertEqual(counts, {
            "v1.0.3": {"macOS": 1, "Windows": 0, "Linux": 4},
            "v1.0.7": {"macOS": 8, "Windows": 15, "Linux": 0},
        })

    def test_private_incomplete_unrelated_and_unreleased_files_are_ignored(self):
        data = [release("v1.0.4", ("JetClash-v1.0.4-macos-arm64.dmg", 6))]
        for tag, fields in (("v0.0.1", {}), ("v1.0.5", {"draft": True}), ("v1.0.6", {"prerelease": True}),
                            ("nightly", {}), ("v1.0.8-rc.1", {})):
            data.append(release(tag, (f"JetClash-{tag}-macos-arm64.dmg", 30), **fields))
        data.append(release("v2.0.0-windows", ("JetClash-v2.0.0-windows-x86_64-setup.exe", 5)))
        data.append(release("v1.0.7", ("JetClash-v1.0.4-macos-arm64.dmg", 33),
                            ("JetClash-v1.0.7-linux-amd64.deb", 12), ("JetClash-v1.0.7-windows-x86_64.zip", 3)))
        data[-1]["assets"][1]["state"] = "open"
        data[-1]["assets"][2]["size"] = 0
        self.assertEqual(aggregate(data), {"v1.0.4": {"macOS": 6, "Windows": 0, "Linux": 0}})

    def test_missing_bad_or_duplicate_counts_never_become_a_zero_snapshot(self):
        name = "JetClash-v1.0.7-windows-x86_64.zip"
        valid = release("v1.0.7", (name, 0))
        self.assertEqual(aggregate([valid])["v1.0.7"]["Windows"], 0)
        invalid = [[], [valid, valid], [release("v1.0.7", (name, 1), (name, 1))]]
        for value in (None, True, -2, 3.1, "3", 2**53):
            invalid.append([release("v1.0.7", (name, value))])
        for releases in invalid:
            with self.subTest(releases=releases), self.assertRaises(ValueError):
                aggregate(releases)

    def test_missing_new_version_hides_its_filter_without_discarding_historical_counts(self):
        site = runpy.run_path(str(Path(__file__).with_name("build-site.py")))
        with patch.dict(site["pages"].__globals__, VERSION="v99.0.0"):
            page = next(site["pages"]())[1]
            self.assertIn('data-latest=""', page)
            self.assertIn('id="stats"', page)
        with patch.dict(site["pages"].__globals__, VERSION=None):
            self.assertNotIn('id="stats"', next(site["pages"]())[1])
