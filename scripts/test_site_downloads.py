"""The download page must never advertise a partial release."""

from copy import deepcopy
from pathlib import Path
import runpy
import unittest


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

    def test_requires_both_exact_inventories(self):
        missing = site["missing_downloads"]
        self.assertFalse(missing(self.releases))
        for index in (0, 1):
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
