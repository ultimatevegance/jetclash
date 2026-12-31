# JetClash stable Mihomo preparation

From the repository root, use Python 3.11+ (standard library only):

```sh
python3 scripts/prepare-engines.py
python3 scripts/prepare-engines.py --verify
python3 scripts/test_prepare_engines.py
```

Preparation downloads missing or mismatched files, checks SHA-256 before
decompression, checks the installed payload against a separate pin, and
stages all downloads before replacing files individually. It never launches
Mihomo. `--verify` (also `--offline` or `--check`) checks local hashes,
license texts and Unix execute permissions without network access or writes.
The two license files in this directory are part of the checkout. Keep them
with the script. Generated binaries and data are ignored by Git.

JetClash v1.0.7 ships separate Apple Silicon and Intel Mac builds alongside Windows x64 and
Linux x86_64. The Intel Mac package uses the pinned Darwin amd64-v2 Go 1.22 engine. The preparation script also pins Linux and Windows ARM64
engines. The source archive uses the Linux ARM64 engine for its CA bundle.

The default target follows Python's OS and machine architecture. Use native
arm64 or x86_64 Python on macOS. Use a separate destination for each cross-target build:

```sh
python3 scripts/prepare-engines.py --target x86_64-pc-windows-msvc --output dist/win64 --cache-dir .cache/engine-downloads
python3 scripts/prepare-engines.py --target x86_64-pc-windows-msvc --output dist/win64 --verify
```

| Rust target | Mihomo release suffix before version |
| --- | --- |
| `aarch64-apple-darwin` | `darwin-arm64-go122` |
| `aarch64-unknown-linux-gnu` | `linux-arm64` |
| `x86_64-unknown-linux-gnu` | `linux-amd64-v2` |
| `aarch64-pc-windows-msvc` | `windows-arm64` |
| `x86_64-pc-windows-msvc` | `windows-amd64-v2` |

Outputs are `mihomo` (`mihomo.exe` on Windows), `Country.mmdb`, `geoip.dat`,
`geosite.dat`, `MIHOMO-LICENSE` and `META-RULES-DAT-LICENSE`. The x86_64
builds require x86-64-v2 CPU support. Cross-preparation checks file integrity only.
When staging Unix builds on Windows, restore executable bits on the Unix host.

## Sources, retention and licenses

* [Mihomo v1.19.36](https://github.com/MetaCubeX/mihomo/releases/tag/v1.19.36):
  GPLv3 (`MIHOMO-LICENSE`). The five target archives are pinned to their
  official release digests. Extracted executables have separate SHA-256 pins.
* `geosite.dat`: [MetaCubeX/meta-rules-dat, 2026-12-19](https://github.com/MetaCubeX/meta-rules-dat/tree/3fb74e1cd36cfcd3aa11a01ba60a6533899a20c8).
  The [generator](https://github.com/MetaCubeX/meta-rules-dat/tree/d5c07fe6e90ce163e73b52e74e03965cf03b9f3a)
  is GPLv3 (`META-RULES-DAT-LICENSE`).
* `geoip.dat`: [v2fly/geoip 202612050636](https://github.com/v2fly/geoip/releases/tag/202612050636),
  [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/).
  [IP Geolocation by DB-IP](https://db-ip.com), Country Lite,
  [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
  The [upstream configuration](https://github.com/v2fly/geoip/blob/dcb3001639b418c8cacbfb9a8b9422db12839cb7/config.json)
  adds PRIVATE and TEST. JetClash distributes its MMDB adaptation under
  CC BY-SA 4.0. Keep `packaging/NOTICES.md` with the distribution.

Preparation replaces older snapshots. Verification and release builds reject
them. Compared with the previous December DAT, this DAT adds TEST and ZZ and
drops CLOUDFLARE, CLOUDFRONT, CN-WITHOUT-BGP, FACEBOOK, FASTLY, GOOGLE,
NETFLIX, TELEGRAM, TOR and TWITTER. Review rules that reference these names.
The PRIVATE list also differs. `Country.mmdb` stores one lowercase sing-geoip
code per match. PRIVATE overrides overlapping records, including TEST and ZZ.
IPv4 and IPv4-mapped IPv6 share the IPv4 tree. To reproduce the conversion:

```sh
python3 scripts/geoip-mmdb.py engines/geoip.dat engines/Country.mmdb
python3 scripts/prepare-engines.py --verify
```

**Archive the downloads for repeat builds.** Pass `--cache-dir DIR` when
preparing an empty destination. Keep that directory alongside your build
artifacts. Existing installs skip downloads and do not populate a cache.
GitHub may remove release assets or prune unreferenced data commits.
If a URL expires, supply the original upstream files under their original
filenames in `DIR`, except `geoip.dat` must be named
`v2fly-202612050636-geoip.dat`. The MMDB is generated locally; cached
`country.mmdb` and `geoip.dat` are ignored. Rerun with `--cache-dir DIR`.
`scripts/engine-sources.py --cache-dir DIR` can share these downloads.
All cache hits must
match the pins. No automatic substitution of newer versions occurs.

For updates, review the release source and license, obtain the SHA-256 values
from GitHub's release asset listings, verify the downloads before unpacking,
and compute the payload pins from those verified archives. Refresh the whole
matrix together. Before redistributing, review upstream data attributions and
provide corresponding source and notices as required by the licenses.
