"""Network-free checks for prepare-engines.py."""

import gzip
import io
import ipaddress
from pathlib import Path
import re
import runpy
import socket
import ssl
import sys
import tempfile
import unittest
from unittest.mock import call, patch
from urllib.error import HTTPError, URLError
import zipfile


module = runpy.run_path(str(Path(__file__).with_name("prepare-engines.py")))
Asset = module["Asset"]
sha = module["sha"]
converter = runpy.run_path(str(module["CONVERTER"]))


def entry(code, *cidrs):
    body = b"\x0a" + bytes([len(code)]) + code.encode()
    for cidr in cidrs:
        net = ipaddress.ip_network(cidr)
        addr = net.network_address.packed
        prefix = b"\x80\x01" if net.prefixlen == 128 else bytes([net.prefixlen])
        field = b"\x0a" + bytes([len(addr)]) + addr + b"\x10" + prefix
        body += b"\x12" + bytes([len(field)]) + field
    return b"\x0a" + bytes([len(body)]) + body


def lookup(db, address):
    start = db.rindex(b"node_count\xc4") + 11
    count = int.from_bytes(db[start:start+4], "big")
    node = 0
    for bit in f"{int(ipaddress.ip_address(address)):0128b}":
        pos = node * 6 + int(bit) * 3
        node = int.from_bytes(db[pos:pos+3], "big")
        if node == count:
            return None
        if node > count:
            pos = 6 * count + node - count
            return db[pos+1:pos+1+(db[pos] & 31)].decode()
    raise AssertionError("Unterminated MMDB search")


class PreparationTests(unittest.TestCase):
    def test_transient_download_retries_are_bounded(self):
        asset = Asset("file", "https://example.org/file", sha(b"ok"))
        with patch("urllib.request.urlopen") as request, patch("time.sleep") as sleep:
            request.side_effect = [URLError(TimeoutError()),
                                   HTTPError(asset.url, 503, "busy", {}, None),
                                   ConnectionResetError()]
            with self.assertRaisesRegex(OSError, "file:"):
                module["fetch"](asset, None)
            self.assertEqual(request.call_count, 3)
            self.assertEqual(sleep.call_args_list, [call(1), call(2)])
        with patch("urllib.request.urlopen") as request, patch("time.sleep") as sleep:
            response = request.return_value.__enter__.return_value
            response.headers = {"Content-Length": "2"}
            response.read.side_effect = [b"o", b"ok"]
            self.assertEqual(module["fetch"](asset, None), b"ok")
            sleep.assert_called_once_with(1)

    def test_pinned_dns_failure_recovers(self):
        url = next(module["assets"]("aarch64-apple-darwin", {})).url
        with patch("urllib.request.urlopen") as request, patch("time.sleep") as sleep:
            response = request.return_value.__enter__.return_value
            response.headers = {}
            response.read.return_value = b"ok"
            request.side_effect = [URLError(socket.gaierror(socket.EAI_NONAME, "no host")),
                                   request.return_value]
            self.assertEqual(module["download"](url), b"ok")
            self.assertEqual(request.call_args_list, [call(url, timeout=120)] * 2)
            sleep.assert_called_once_with(1)

    def test_pinned_dns_failure_stops_after_three_attempts(self):
        with patch("urllib.request.urlopen") as request, patch("time.sleep") as sleep:
            request.side_effect = URLError(socket.gaierror(socket.EAI_NONAME, "no host"))
            with self.assertRaises(URLError):
                module["download"](module["GEOIP_URL"])
            self.assertEqual(request.call_count, 3)
            self.assertEqual(sleep.call_args_list, [call(1), call(2)])

    def test_unpinned_dns_failure_never_retries(self):
        for url in ("https://example.org/file", module["GEOIP_URL"] + ".other"):
            with self.subTest(url=url), patch("urllib.request.urlopen") as request, \
                    patch("time.sleep") as sleep:
                request.side_effect = URLError(socket.gaierror(socket.EAI_NONAME, "no host"))
                with self.assertRaises(URLError):
                    module["download"](url)
                request.assert_called_once()
                sleep.assert_not_called()

    def test_permanent_errors_and_bad_digest_never_retry(self):
        asset = Asset("geoip.dat", module["GEOIP_URL"], sha(b"ok"))
        for failure in (HTTPError(asset.url, 404, "missing", {}, None),
                        URLError(ssl.SSLCertVerificationError("certificate")),
                        OSError(), None):
            with self.subTest(failure=failure), patch("urllib.request.urlopen") as request, \
                    patch("time.sleep") as sleep, tempfile.TemporaryDirectory() as tmp:
                request.side_effect = failure
                response = request.return_value.__enter__.return_value
                response.headers = {}
                response.read.return_value = b"wrong"
                with self.assertRaises(OSError if failure else ValueError):
                    module["fetch"](asset, Path(tmp))
                request.assert_called_once()
                sleep.assert_not_called()
                self.assertEqual(list(Path(tmp).iterdir()), [])

    def test_geoip_conversion(self):
        data = (entry("PRIVATE", "0.0.0.0/8", "127.0.0.0/8", "::/127", "fc00::/7")
                + entry("TEST", "127.0.0.0/8") + entry("ZZ", "127.0.0.0/24")
                + entry("US", "8.8.8.0/24") + entry("CN", "2400:3200::1/128"))
        db = converter["build"](data)
        self.assertEqual(db, converter["build"](data))
        self.assertIn(b"sing-geoip", db)
        self.assertNotIn(b"Bzz", db)
        for ip, expected in [("8.8.8.8", "us"), ("::ffff:8.8.8.8", "us"),
                             ("2400:3200::1", "cn"), ("2400:3200::2", None),
                             ("::1", "private"), ("127.0.0.1", "private"),
                             ("127.255.255.255", "private"), ("fd00::1", "private")]:
            self.assertEqual(lookup(db, ip), expected, ip)
        with self.assertRaises(ValueError):
            converter["build"](data[:-1])
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            module["country_mmdb"](data)

    def test_geoip_cache_isolation(self):
        self.assertEqual(converter["DAT_SHA"], module["GEO_SHA"]["geoip.dat"])
        with tempfile.TemporaryDirectory() as tmp, patch("urllib.request.urlopen") as request:
            cache = Path(tmp)
            (cache / "geoip.dat").write_bytes(b"legacy")
            (cache / module["GEOIP_CACHE"]).write_bytes(b"pinned")
            asset = Asset("geoip.dat", module["GEOIP_URL"], sha(b"pinned"))
            self.assertEqual(module["fetch"](asset, cache), b"pinned")
            request.assert_not_called()
        sources = runpy.run_path(str(Path(__file__).with_name("engine-sources.py")))
        inputs = {name: (url, digest) for name, url, digest in sources["inputs"]()}
        self.assertEqual(inputs[module["GEOIP_CACHE"]], (asset.url, converter["DAT_SHA"]))
        self.assertFalse({"country.mmdb", "geoip.dat"} & inputs.keys())

    def test_release_pins_are_consistent(self):
        root = Path(__file__).resolve().parents[1]
        for path in ("crates/updates/src/lib.rs", "crates/tun/src/service/api.rs",
                     "packaging/NOTICES.md", "engines/README.md"):
            self.assertIn(module["STABLE"], (root / path).read_text(), path)
        runtime = (root / "src/runtime/update.rs").read_text()
        service = (root / "crates/tun/src/service/assets.rs").read_text()
        for target, (_, payload) in module["MIHOMO_SHA"].items():
            cpu = target.split("-")[0]
            system = "macos" if "darwin" in target else "windows" if "windows" in target else "linux"
            arm = re.escape(f'("{system}", "{cpu}") =>')
            pin = arm + r'\s*(?:\{\s*)?"' + payload + '"'
            self.assertRegex(runtime, pin, target)
            if system in ("macos", "windows"):
                self.assertRegex(service, pin, f"TUN service for {target}")

    def test_bundled_license_pins(self):
        for name, digest in module["LICENSES"].items():
            with self.subTest(name=name):
                self.assertEqual(sha(module["fetch"](Asset(name, "", digest), None)), digest)

    def test_intel_mac_downloads_the_pinned_v2_build(self):
        asset = next(module["assets"]("x86_64-apple-darwin", {}))
        self.assertTrue(asset.url.endswith(f"/mihomo-darwin-amd64-v2-go122-{module['STABLE']}.gz"))

    def test_release_matrix(self):
        self.assertEqual(set(module["MIHOMO_SHA"]), {
            "aarch64-apple-darwin", "x86_64-apple-darwin",
            "aarch64-unknown-linux-gnu", "x86_64-unknown-linux-gnu",
            "aarch64-pc-windows-msvc", "x86_64-pc-windows-msvc",
        })
        for target in module["MIHOMO_SHA"]:
            with self.subTest(target=target):
                files = list(module["assets"](target, module["GEO_SHA"]))
                core = "mihomo.exe" if "windows" in target else "mihomo"
                self.assertEqual([a.name for a in files], [
                    core, "Country.mmdb", "geoip.dat", "geosite.dat",
                    "MIHOMO-LICENSE", "META-RULES-DAT-LICENSE"])
                for asset in files:
                    self.assertRegex(asset.digest, r"^[a-f0-9]{64}$")
                self.assertRegex(files[0].archive_digest, r"^[a-f0-9]{64}$")
                self.assertEqual(files[0].url.endswith(".zip"), "windows" in target)

    def test_cached_archive_and_payload_pins(self):
        payload = b"test"
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as archive:
            archive.writestr("example.exe", payload)
        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp)
            for member, raw in [("", gzip.compress(payload)), ("example.exe", buf.getvalue())]:
                (cache / "archive").write_bytes(raw)
                asset = Asset("example", "https://example.org/archive", sha(payload), True, sha(raw), member)
                self.assertEqual(module["fetch"](asset, cache), payload)
                with self.assertRaisesRegex(ValueError, "payload"):
                    module["fetch"](asset._replace(digest=sha(b"wrong")), cache)
                (cache / "archive").write_bytes(b"corrupt")
                with self.assertRaisesRegex(ValueError, "download/cache"):
                    module["fetch"](asset, cache)

    def test_verify_never_downloads_or_changes_files(self):
        with tempfile.TemporaryDirectory() as tmp, patch("urllib.request.urlopen") as request:
            dest = Path(tmp) / "mihomo"
            dest.write_bytes(b"wrong")
            with patch.object(sys, "argv", ["prepare", "--verify", "--output", tmp]):
                with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
                    module["main"]()
            request.assert_not_called()
            self.assertEqual(dest.read_bytes(), b"wrong")
            self.assertEqual(list(Path(tmp).iterdir()), [dest])


if __name__ == "__main__":
    unittest.main()
