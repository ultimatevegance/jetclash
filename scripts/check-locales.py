#!/usr/bin/env python3
"""Audit JetClash's embedded gettext-style UI messages. No network access."""

import argparse
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
LOCALES = ROOT / "crates" / "i18n" / "locales"
TAGS = "zh-TW ja ko de es ru id tr ar fa tt".split()
STRING = r'("(?:[^"\\]|\\.)*")'
PAIR = rf'\bt\(\s*{STRING}\s*,\s*{STRING}\s*,?\s*\)'
TRIPLE = rf'\(\s*{STRING}\s*,\s*{STRING}\s*,\s*{STRING}\s*,?\s*\)'


def messages():
    source = {}
    for path in sorted((ROOT / "src" / "ui").rglob("*.rs")):
        for zh, en in re.findall(PAIR, path.read_text()):
            source[json.loads(en)] = json.loads(zh)
    # Embedded transports can return localized errors through the same
    # worker event as the main crate. Exclude examples, tests and build output.
    paths = [*(ROOT / "src").rglob("*.rs"), *(ROOT / "crates").glob("*/src/**/*.rs")]
    for path in sorted(paths):
        if "ui" in path.parts:
            continue
        for zh, en in re.findall(r'"([^"{}\n]+) · ([^"{}\n]+)"', path.read_text()):
            if re.search("[\u4e00-\u9fff]", zh) and "·" not in en and "\\" not in en:
                source[en] = zh
    desktop = ROOT / "crates" / "desktop" / "src"
    keys = (desktop / "lib.rs").read_text().split("pub const HOTKEYS:")[1].split("];")[0]
    for _, zh, en in re.findall(TRIPLE, keys):
        source[json.loads(en)] = json.loads(zh)
    for en, zh, _ in re.findall(r"\bt" + TRIPLE, (desktop / "tray.rs").read_text()):
        source[json.loads(en)] = json.loads(zh)
    return dict(sorted(source.items()))


def unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate translation keys")
    return result


def check(tags, template):
    source = messages()
    if template:
        print(json.dumps(source, indent=2, ensure_ascii=False))
        return 0
    errors = 0
    for tag in tags:
        path = LOCALES / f"{tag}.json"
        data = json.loads(path.read_text(), object_pairs_hook=unique)
        for msg in sorted(set(data) | set(source)):
            value = data.get(msg)
            if msg not in source:
                print(f"{tag}: unused: {msg!r}")
            elif not isinstance(value, str) or not value.strip():
                print(f"{tag}: missing: {msg!r}")
            elif sorted(re.findall(r"\{[\w-]+\}", msg)) != sorted(re.findall(r"\{[\w-]+\}", value)):
                print(f"{tag}: placeholders differ: {msg!r}")
            else:
                continue
            errors += 1
    print(f"{len(source)} messages, {len(tags)} catalogs, {errors} issues")
    return int(errors != 0)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--template", action="store_true", help="English keys and Simplified Chinese context")
    parser.add_argument("tags", nargs="*", help="Only check selected language tags")
    args = parser.parse_args()
    sys.exit(check(args.tags or TAGS, args.template))
