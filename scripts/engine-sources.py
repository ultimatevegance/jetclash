#!/usr/bin/env python3
"""Python 3.11+: assemble checked upstream archives without executing upstream code."""

import argparse
import gzip
import hashlib
import io
from pathlib import Path
import re
import runpy
import subprocess
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[1]
CACHE = ROOT / "target/licenses"
OUTPUT = "JetClash-engine-sources.tar.gz"
REV = "af0c8cd6fe314e01cad8bb6bfbe3df717262a1a0"
GEO = "3fb74e1cd36cfcd3aa11a01ba60a6533899a20c8"
V2FLY = "dcb3001639b418c8cacbfb9a8b9422db12839cb7"
V2FLY_SOURCE = "v2fly-202612050636.tar.gz"
GENERATOR = "d5c07fe6e90ce163e73b52e74e03965cf03b9f3a"
VENDOR_SHA = "656ef72051b6a7580e260c72574843489ee8fcb454bacfefdd32f92609916da6"


def inputs():
    pins = runpy.run_path(str(ROOT / "scripts/prepare-engines.py"))
    if (pins["STABLE"] != "v1.19.35" or
            pins["GEOIP_URL"] != "https://github.com/v2fly/geoip/releases/download/202612050636/geoip.dat" or
            pins["DATA"] != f"https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/{GEO}/"):
        raise ValueError("Recheck upstream sources, vendor archive and notices for the new pins")
    yield ("mihomo.tar.gz", "https://codeload.github.com/MetaCubeX/mihomo/tar.gz/refs/tags/v1.19.35",
           "e12ba99db5c0d551c32d1701e86e06827942c2e87e675570cdcffacc08fa5647")
    yield ("vendor.tar.gz", "https://github.com/MetaCubeX/mihomo/releases/download/v1.19.35/vendor.tar.gz",
           VENDOR_SHA)
    yield ("generator.tar.gz", f"https://codeload.github.com/MetaCubeX/meta-rules-dat/tar.gz/{GENERATOR}",
           "f3a5070e77955ae87c987950ae3c93a2d340f0cff498f995d351e9dbb2ab42cb")
    yield (V2FLY_SOURCE, f"https://codeload.github.com/v2fly/geoip/tar.gz/{V2FLY}",
           "a2113840a8e4094c8cf12f69801bacaa35f292f4a69c6bbc51f0aa4c4a8881ab")
    yield pins["GEOIP_CACHE"], pins["GEOIP_URL"], pins["GEO_SHA"]["geoip.dat"]
    yield "geosite.dat", pins["DATA"] + "geosite.dat", pins["GEO_SHA"]["geosite.dat"]


def checked(name, url, digest, offline, cache):
    path = cache / name
    if not path.exists() and not offline:
        with tempfile.TemporaryDirectory(dir=cache) as tmp:
            download = Path(tmp) / name
            subprocess.run(["curl", "-qfsSL", "--proto", "=https", "--retry", "3",
                            "--max-time", "300", "-o", download, url], check=True)
            if hashlib.sha256(download.read_bytes()).hexdigest() != digest:
                raise ValueError(f"SHA-256 mismatch: {url}")
            download.replace(path)
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError(f"SHA-256 mismatch: {name}")
    return data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--offline", action="store_true", help="use cached downloads only")
    parser.add_argument("--cache-dir", type=Path, default=CACHE)
    parser.add_argument("--output-dir", type=Path, default=ROOT / "dist")
    args = parser.parse_args()
    args.cache_dir.mkdir(parents=True, exist_ok=True)
    pins = runpy.run_path(str(ROOT / "scripts/prepare-engines.py"))
    files = {}
    origins = []
    for name, url, digest in inputs():
        dest = "geoip.dat" if name == pins["GEOIP_CACHE"] else name
        files[dest] = checked(name, url, digest, args.offline, args.cache_dir)
        origins.append(f"{dest}  {url}")
    files["geoip-mmdb.py"] = pins["CONVERTER"].read_bytes().replace(b"\r\n", b"\n")
    files["country.mmdb"] = pins["country_mmdb"](files["geoip.dat"])
    origins.extend(["geoip-mmdb.py  JetClash scripts/geoip-mmdb.py",
                    "country.mmdb  python3 geoip-mmdb.py geoip.dat country.mmdb"])
    # Upstream CI replaces the empty tracked CA file before compiling.
    # Recover this public build input from a pinned release without running it.
    asset = next(pins["assets"]("aarch64-unknown-linux-gnu", {}))
    binary = gzip.decompress(checked(asset.url.split("/")[-1], asset.url, asset.archive_digest,
                                     args.offline, args.cache_dir))
    if hashlib.sha256(binary).hexdigest() != asset.digest:
        raise ValueError("Unexpected release executable")
    ca = max(re.findall(rb"(?:-----BEGIN CERTIFICATE-----\n[A-Za-z0-9+/=\n]+-----END CERTIFICATE-----\n)+",
                        binary), key=len)
    if hashlib.sha256(ca).hexdigest() != "27d413297de224e5934b43bc8232649295c8987ba71679f0259de8c665790698":
        raise ValueError("Unexpected CA bundle")
    files["ca-certificates.crt"] = ca
    origins.append(f"ca-certificates.crt  embedded in {asset.url} (archive SHA-256 {asset.archive_digest})")
    for name, rev, prefix in [("mihomo.tar.gz", REV, "mihomo-1.19.35"),
                              (V2FLY_SOURCE, V2FLY, "geoip-" + V2FLY),
                              ("generator.tar.gz", GENERATOR, "meta-rules-dat-" + GENERATOR)]:
        with tarfile.open(fileobj=io.BytesIO(files[name])) as upstream:
            if upstream.pax_headers.get("comment") != rev:
                raise ValueError(f"Unexpected Git revision: {name}")
            files[prefix + "-LICENSE"] = upstream.extractfile(prefix + "/LICENSE").read()
    files["ORIGINS.txt"] = ("\n".join(origins) + "\n").encode()
    files["README.md"] = (ROOT / "packaging/NOTICES.md").read_bytes().replace(b"\r\n", b"\n")
    files["SHA256SUMS"] = "".join(
        f"{hashlib.sha256(data).hexdigest()}  {name}\n" for name, data in sorted(files.items())
    ).encode()
    args.output_dir.mkdir(parents=True, exist_ok=True)
    dest = args.output_dir / OUTPUT
    with tempfile.TemporaryDirectory(dir=args.output_dir) as tmp:
        path = Path(tmp) / OUTPUT
        with path.open("wb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw,
                                                  mtime=0, compresslevel=9) as gz:
            with tarfile.open(fileobj=gz, mode="w|") as out:
                for name, data in sorted(files.items()):
                    entry = tarfile.TarInfo("JetClash-engine-sources/" + name)
                    entry.size = len(data)
                    out.addfile(entry, io.BytesIO(data))
        path.replace(dest)
    print(hashlib.sha256(dest.read_bytes()).hexdigest(), dest.name)


if __name__ == "__main__":
    main()
