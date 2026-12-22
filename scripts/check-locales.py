#!/usr/bin/env python3
"""Audit JetClash's externalized gettext locale catalogs and enforce zero hardcoded CJK in Rust source."""

import argparse
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
LOCALES = ROOT / "crates" / "i18n" / "locales"
TAGS = "zh-CN zh-TW ja ko de es ru id tr ar fa tt".split()
STRING = r'("(?:[^"\\]|\\.)*")'
SINGLE_T = re.compile(rf'\bt\(\s*{STRING}\s*,?\s*\)', re.S)
MSGID_1 = re.compile(rf'\bmsgid!\(\s*{STRING}\s*,?\s*\)', re.S)
MSGID_2 = re.compile(rf'\bmsgid!\(\s*{STRING}\s*,\s*{STRING}\s*,?\s*\)', re.S)
PAIR_TUPLE = re.compile(rf'\(\s*{STRING}\s*,\s*{STRING}\s*,?\s*\)', re.S)
CTX_PREFIX = re.compile(r'^[a-z0-9_]+::(.*)$', re.S)
CJK = re.compile(r'[\u3400-\u4dbf\u4e00-\u9fff]')

# Explicit allowlist for non-UI CJK literals in production Rust code:
# 1. Native language autonyms in crates/i18n/src/lib.rs ("简体中文", "繁體中文", "日本語").
# 2. Bahamut HTTP response body markers in crates/diagnostics/src/unlock.rs ("地區限制", "地區無法").
CJK_ALLOWLIST = {
    Path("crates/i18n/src/lib.rs"),
    Path("crates/diagnostics/src/unlock.rs"),
}


def default_text(key: str) -> str:
    m = CTX_PREFIX.match(key)
    return m.group(1) if m else key


def strip_test_mod(text: str) -> str:
    m = re.search(r'^#\[cfg\([^\n]*\btest\b[^\n]*\)\]\s*\n\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+\w+\s*\{', text, re.M)
    if m:
        return text[:m.start()]
    # Also strip individual #[cfg(test)] fn blocks at end of UI files
    m2 = re.search(r'^#\[cfg\(test\)\]\s*\n\s*#\[(?:::core::prelude::v1::)?test\]', text, re.M)
    return text[:m2.start()] if m2 else text


def messages():
    source = {}
    for path in sorted((ROOT / "src" / "ui").rglob("*.rs")):
        for raw in SINGLE_T.findall(path.read_text(encoding="utf-8")):
            key = json.loads(raw)
            source[key] = default_text(key)

    paths = [*(ROOT / "src").rglob("*.rs"), *(ROOT / "crates").glob("*/src/**/*.rs")]
    for path in sorted(paths):
        text = path.read_text(encoding="utf-8")
        for raw in MSGID_1.findall(text):
            key = json.loads(raw)
            source[key] = default_text(key)
        for ctx_raw, en_raw in MSGID_2.findall(text):
            key = f"{json.loads(ctx_raw)}::{json.loads(en_raw)}"
            source[key] = default_text(key)

    desktop = ROOT / "crates" / "desktop" / "src"
    keys = (desktop / "lib.rs").read_text(encoding="utf-8").split("pub const HOTKEYS:")[1].split("];")[0]
    for _, en_raw in PAIR_TUPLE.findall(keys):
        key = json.loads(en_raw)
        source[key] = default_text(key)
    for raw in SINGLE_T.findall((desktop / "tray.rs").read_text(encoding="utf-8")):
        key = json.loads(raw)
        source[key] = default_text(key)
    return dict(sorted(source.items()))


def check_no_hardcoded_cjk() -> int:
    issues = 0
    paths = [*(ROOT / "src").rglob("*.rs"), *(ROOT / "crates").glob("*/src/**/*.rs")]
    for path in sorted(paths):
        rel = path.relative_to(ROOT)
        if (
            rel in CJK_ALLOWLIST
            or "tests" in rel.parts
            or rel.name.endswith("_tests.rs")
            or (rel.name == "tests.rs" and rel != Path("src/ui/tests.rs"))
        ):
            continue
        prod = strip_test_mod(path.read_text(encoding="utf-8"))
        for lineno, line in enumerate(prod.splitlines(), 1):
            stripped = line.lstrip()
            if stripped.startswith("//"):
                continue
            for m in re.finditer(STRING, stripped):
                if CJK.search(m.group(0)):
                    print(f"{rel}:{lineno}: hardcoded CJK string literal: {m.group(0)}")
                    issues += 1
    return issues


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
    errors = check_no_hardcoded_cjk()
    for tag in tags:
        path = LOCALES / f"{tag}.json"
        data = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique)
        for msg in sorted(set(data) | set(source)):
            value = data.get(msg)
            expected_en = source.get(msg, "")
            if msg not in source:
                print(f"{tag}: unused: {msg!r}")
            elif not isinstance(value, str) or not value.strip():
                print(f"{tag}: missing: {msg!r}")
            elif sorted(re.findall(r"\{[\w-]+\}", expected_en)) != sorted(re.findall(r"\{[\w-]+\}", value)):
                print(f"{tag}: placeholders differ: {msg!r}")
            else:
                continue
            errors += 1
    print(f"{len(source)} messages, {len(tags)} catalogs, {errors} issues")
    return int(errors != 0)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--template", action="store_true", help="Canonical keys and fallback English text")
    parser.add_argument("tags", nargs="*", help="Only check selected language tags")
    args = parser.parse_args()
    sys.exit(check(args.tags or TAGS, args.template))
