"""The download page must never advertise a partial release."""

from copy import deepcopy
from pathlib import Path
import runpy
from string import Template
import unittest
from unittest.mock import patch


site = runpy.run_path(str(Path(__file__).with_name("check-site.py")))


@unittest.skipUnless(site["VERSION"], "No release downloads in preview mode")
class ReleaseDownloads(unittest.TestCase):
    def setUp(self):
        self.releases = [
            dict(tag_name=tag, draft=False, prerelease=False,
                 assets=[dict(browser_download_url=url, size=10, state="uploaded")
                         for url in sorted(urls)])
            for tag, urls in site["DOWNLOADS"].items()
        ]

    def test_requires_every_exact_inventory(self):
        missing = site["missing_downloads"]
        self.assertFalse(missing(self.releases))
        for index in range(len(self.releases)):
            self.assertTrue(missing([self.releases[index]]))
            for field in ("draft", "prerelease"):
                changed = deepcopy(self.releases)
                changed[index][field] = True
                self.assertTrue(missing(changed))
            changed = deepcopy(self.releases)
            changed[index]["assets"][0]["size"] = 0
            self.assertTrue(missing(changed))
            changed = deepcopy(self.releases)
            changed[index]["assets"].append(changed[index]["assets"][0])
            self.assertTrue(missing(changed))

    def test_intel_dmg_and_zip_only_use_the_companion_tag(self):
        tag = site["VERSION"]
        urls = site["LINKS"]
        for ext in ("dmg", "zip"):
            name = f"JetClash-{tag}-macos-x86_64.{ext}"
            self.assertEqual([url for url in urls if url.endswith("/" + name)],
                             [f'{site["build"]["REPO"]}/releases/download/{tag}-intel/{name}'])
        self.releases[0]["assets"], self.releases[1]["assets"] = (
            self.releases[1]["assets"], self.releases[0]["assets"])
        self.assertTrue(site["missing_downloads"](self.releases))

    def test_windows_setup_is_separate_and_never_advertised_for_zip_only_versions(self):
        build = site["build"]
        panels = (build["SRC"] / "release.html").read_text(encoding="utf8")
        setup = "windows-x86_64-setup.exe"
        for enabled in (False, True):
            installers = tuple(name for name in build["INSTALLERS"] if name != setup)
            if enabled:
                installers += (setup,)
            with patch.dict(build["release_panels"].__globals__, WINDOWS_SETUP=enabled, INSTALLERS=installers):
                html = Template(build["release_panels"](panels)).safe_substitute(
                    version="v2.0.0", windows="https://example.com/v2.0.0-windows",
                    release="https://example.com/v2.0.0")
            self.assertEqual(setup in html, enabled)
            self.assertIn("https://example.com/v2.0.0/JetClash-v2.0.0-windows-x86_64.zip", html)
            if enabled:
                self.assertIn(f"https://example.com/v2.0.0-windows/JetClash-v2.0.0-{setup}", html)
                self.assertIn("https://example.com/v2.0.0-windows/SHA256SUMS.txt.sig", html)
            else:
                self.assertNotIn("v2.0.0-windows/SHA", html)
