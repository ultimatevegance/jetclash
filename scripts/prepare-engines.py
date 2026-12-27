#!/usr/bin/env python3
"""Install or verify JetClash's pinned stable Mihomo and geographic databases."""

import argparse
import errno
import gzip
import hashlib
import io
import os
from pathlib import Path
import platform
import runpy
import socket
import sys
import tempfile
import time
import urllib.error
import urllib.request
import zipfile
from http.client import HTTPException, IncompleteRead
from typing import NamedTuple


ROOT = Path(__file__).resolve().parents[1] / "engines"
MIHOMO = "https://github.com/MetaCubeX/mihomo/releases/download/"
DATA = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/3fb74e1cd36cfcd3aa11a01ba60a6533899a20c8/"
GEOIP_URL = "https://github.com/v2fly/geoip/releases/download/202612050636/geoip.dat"
GEOIP_CACHE = "v2fly-202612050636-geoip.dat"
CONVERTER = Path(__file__).resolve().with_name("geoip-mmdb.py")
STABLE = "v1.19.35"
GPL_SHA = "3972dc9744f6499f0f9b2dbf76696f2ae7ad8af9b23dde66d6af86c9dfb36986"
LICENSES = {
    "MIHOMO-LICENSE": GPL_SHA,
    "META-RULES-DAT-LICENSE": GPL_SHA,
}

# Each pair: GitHub release archive digest, then digest of its verified payload.
MIHOMO_SHA = {
    "aarch64-apple-darwin": (
        "01db91d0727da71f1b99dec4601307e4897f36b73c36c64717865ff04f824798",
        "24601096e9fbee0c4917c5deb78b998c255308bce107727f65f7f92034e8e071",
    ),
    "x86_64-apple-darwin": (
        "adaa3d0b8cd5448d3dbd8aa939cd5c1b90856d5b1889d4bf3d7dff2ed729e6ac",
        "550d3e66540dc99b2344633fab65132e4546aad5b3dde4f687db672c611a4a3e",
    ),
    "aarch64-unknown-linux-gnu": (
        "c905e5b269be631c0b0335ea23e26693d168f01ffc6bedcd818f6e7fa86fcf94",
        "482a2c247334e892356598d956d492067d100cc7cc874145b0e0c96e4529db13",
    ),
    "x86_64-unknown-linux-gnu": (
        "26a8e371e4332edf8e1800e884ed26cadd91e1851c3b992bd189781e9edafc02",
        "ab320356310bc646eb157cb0ad6e1778c7d3e7de3451d0e320ccf8f98e9d5031",
    ),
    "aarch64-pc-windows-msvc": (
        "1c97ca17a867bad9a5052cb3a3e2773c7ae6da814acb662c6047549ed7c243d2",
        "3e673a3fe151bc27648a04a48067512fc51cf2995703869d4d0ce4045b9a4d16",
    ),
    "x86_64-pc-windows-msvc": (
        "51fbb44fc87c9a2f0f39b2734525114599120e9b2a0c604b921dc26a1c041186",
        "ab30f18dbe4daa7923ce119287e6493c190a63eb18ca12ecbc00ab2549ae7a89",
    ),
}

GEO_SHA = {
    "Country.mmdb": "d6cdab811a93347bd21553e097a849b9a824ed47922342f284cf9126680e11ec",
    "geoip.dat": "abfb82e23d03573848fd58c2504813a95ad409abec6e2b234f287a69bae54579",
    "geosite.dat": "a2649047390a543369f7b48e473a18ee0074fb034e15f1a3fecb2d593988016a",
}


class Asset(NamedTuple):
    name: str
    url: str
    digest: str
    executable: bool = False
    archive_digest: str = ""
    member: str = ""


def native_target():
    machine = platform.machine().lower()
    arch = {"arm64": "aarch64", "amd64": "x86_64", "x64": "x86_64"}.get(machine, machine)
    system = platform.system()
    suffix = {"Darwin": "apple-darwin", "Linux": "unknown-linux-gnu",
              "Windows": "pc-windows-msvc"}.get(system, system)
    return f"{arch}-{suffix}"


def assets(target, geo):
    windows = "windows" in target
    exe = ".exe" if windows else ""
    system = "windows" if windows else ("darwin" if "darwin" in target else "linux")
    archive, digest = MIHOMO_SHA[target]
    arch = "arm64" if target.startswith("aarch64") else "amd64-v2"
    if system == "darwin":
        arch += "-go122"
    stem = f"mihomo-{system}-{arch}"
    url = f"{MIHOMO}{STABLE}/{stem}-{STABLE}." + ("zip" if windows else "gz")
    yield Asset("mihomo" + exe, url, digest, True, archive, stem + exe if windows else "")
    if geo:
        yield Asset("Country.mmdb", "", geo["Country.mmdb"])
        yield Asset("geoip.dat", GEOIP_URL, geo["geoip.dat"])
        yield Asset("geosite.dat", DATA + "geosite.dat", geo["geosite.dat"])
    for name, digest in LICENSES.items():
        yield Asset(name, "", digest)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def matches(path, digest):
    if path.is_symlink() or not path.is_file():
        return False
    data = path.read_bytes()
    if path.name in LICENSES:
        data = data.replace(b"\r\n", b"\n")
    return sha(data) == digest


PINNED_URLS = {
    asset.url for target in MIHOMO_SHA for asset in assets(target, GEO_SHA) if asset.url
}


def transient(error, url=None):
    if isinstance(error, urllib.error.HTTPError):
        return error.code in (408, 429, 500, 502, 503, 504)
    if isinstance(error, urllib.error.URLError):
        error = error.reason
    if isinstance(error, socket.gaierror):
        # macOS can report EAI_NONAME during a temporary DNS outage.
        return error.errno == socket.EAI_AGAIN or (
            error.errno == socket.EAI_NONAME and url in PINNED_URLS)
    return isinstance(error, (TimeoutError, ConnectionResetError, ConnectionAbortedError,
                              IncompleteRead)) or (
        isinstance(error, OSError) and error.errno in (errno.ETIMEDOUT, errno.ENETRESET))


def download(url):
    limit = 128 * 1024 * 1024
    for attempt in range(3):
        try:
            with urllib.request.urlopen(url, timeout=120) as response:
                size = int(response.headers.get("Content-Length", 0))
                if size > limit:
                    raise ValueError("Download exceeds size limit")
                data = response.read(limit + 1)
                if len(data) > limit:
                    raise ValueError("Download exceeds size limit")
                if len(data) < size:
                    raise IncompleteRead(data, size - len(data))
                return data
        except (OSError, HTTPException) as exc:
            if attempt == 2 or not transient(exc, url):
                raise
            if isinstance(exc, urllib.error.HTTPError):
                exc.close()
            print(f"Transient download failure ({exc}); retrying", flush=True)
            time.sleep(2 ** attempt)


def fetch(asset, cache):
    if asset.name in LICENSES:
        source = ROOT / asset.name
        if not matches(source, asset.digest):
            raise ValueError(f"restore {source} from the checkout")
        return source.read_bytes().replace(b"\r\n", b"\n")
    filename = GEOIP_CACHE if asset.url == GEOIP_URL else asset.url.rsplit("/", 1)[1]
    cached = cache / filename if cache else None
    if cached and cached.is_file():
        raw = cached.read_bytes()
    else:
        print("Downloading", asset.url, flush=True)
        try:
            raw = download(asset.url)
        except (OSError, HTTPException) as exc:
            raise OSError(f"{filename}: {exc}; see engines/README.md for --cache-dir") from exc
    if sha(raw) != (asset.archive_digest or asset.digest):
        raise ValueError(f"{filename}: download/cache SHA-256 mismatch")
    if cached and not cached.exists():
        cache.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=cache) as tmp:
            copy = Path(tmp) / filename
            copy.write_bytes(raw)
            copy.replace(cached)
    if asset.member:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            raw = archive.read(asset.member)
    elif asset.archive_digest:
        raw = gzip.decompress(raw)
    if sha(raw) != asset.digest:
        raise ValueError(f"{asset.name}: payload SHA-256 mismatch")
    return raw


def country_mmdb(dat):
    result = runpy.run_path(str(CONVERTER))["convert"](dat)
    if sha(result) != GEO_SHA["Country.mmdb"]:
        raise ValueError("Generated Country.mmdb SHA-256 mismatch")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", choices=sorted(MIHOMO_SHA), default=native_target())
    parser.add_argument("--output", type=Path, default=ROOT, help="destination (default: engines)")
    parser.add_argument("--cache-dir", type=Path, help="read/write verified upstream downloads")
    parser.add_argument("--verify", "--offline", "--check", action="store_true",
                        help="only verify installed files; no network or writes")
    args = parser.parse_args()
    if args.target not in MIHOMO_SHA:
        parser.error(f"unsupported target: {args.target}")
    root = args.output
    print(args.target, "GeoIP: v2fly 202612050636; GeoSite: MetaCubeX 2026-12-19")
    missing = []
    for asset in assets(args.target, GEO_SHA):
        dest = root / asset.name
        if not matches(dest, asset.digest):
            missing.append(asset)
        elif asset.executable and os.name != "nt" and not os.access(dest, os.X_OK):
            if args.verify:
                raise ValueError(f"{dest}: missing execute permission")
            dest.chmod(0o755)
        else:
            print("Verified", dest)
    if missing and args.verify:
        raise ValueError("missing or SHA-256 mismatch: " + ", ".join(a.name for a in missing))
    if missing:
        root.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=root) as tmp:
            # Stage the DAT before its derived MMDB. A verified installed DAT
            # also suffices when only the MMDB needs repair.
            for asset in sorted(missing, key=lambda a: a.name == "Country.mmdb"):
                staged = Path(tmp) / asset.name
                if asset.name == "Country.mmdb":
                    dat = Path(tmp) / "geoip.dat"
                    staged.write_bytes(country_mmdb((dat if dat.exists() else root / dat.name).read_bytes()))
                else:
                    staged.write_bytes(fetch(asset, args.cache_dir))
                staged.chmod(0o755 if asset.executable else 0o644)
            for asset in missing:
                (Path(tmp) / asset.name).replace(root / asset.name)
                print("Installed", root / asset.name)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, zipfile.BadZipFile, KeyError) as error:
        sys.exit(f"prepare-engines: {error}")
