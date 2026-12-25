"""Render the checked-in Pages tree. No dependencies or network access."""
from html import escape
from pathlib import Path
import re
from string import Template

ROOT = Path(__file__).resolve().parents[1]
SITE = ROOT / "site"
SRC = ROOT / "website"
BASE = "https://ultimatevegance.github.io/jetclash/"
REPO = "https://github.com/ultimatevegance/jetclash"
# Published release version advertised on the static website.
VERSION = "v1.0.2"
KEYS = """language theme system light dark features download help title intro mac other
home profiles proxies connections impact zoom close
cap_home cap_profiles cap_proxies cap_connections cap_impact
stack_platforms stack_locales features_heading features_intro
f1_title f1_body f2_title f2_body f3_title f3_body f4_title f4_body f5_title f5_body f6_title f6_body
scenario before after guide packages requirements signing
windows_runtime linux_runtime
start setup service supply difference controls profile choices privacy local""".split()


def pages():
    languages = {}
    for block in (SRC / "copy.txt").read_text(encoding="utf8").strip().split("\n\n"):
        header, *lines = block.splitlines()
        code, name = header.split(" ", 1)
        words = [word.strip() for line in lines for word in line.split("|")]
        if len(words) != len(KEYS) or not all(words) or code in languages:
            raise ValueError(f"Check translation for {code}: expected {len(KEYS)}, got {len(words)}")
        languages[code] = (name, dict(zip(KEYS, map(escape, words))))

    status = {}
    for line in (SRC / "status.txt").read_text(encoding="utf8").splitlines():
        code, badge, source, heading, notice = line.split("|")
        if code in status or not all([badge, source, heading, notice]):
            raise ValueError(f"Check release status translation for {code}")
        status[code] = dict(badge=escape(badge), source=escape(source),
                            heading=escape(heading), notice=escape(notice))
    if status.keys() != languages.keys():
        raise ValueError("Missing or unexpected release status languages")
    if VERSION is not None and not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", VERSION):
        raise ValueError("Invalid release version")
    links = "\n".join(f'<link rel="alternate" hreflang="{code}" href="{BASE}{code}/">'
                      for code in languages)
    template = Template((SRC / "page.html").read_text(encoding="utf8"))
    mode = "release" if VERSION else "preview"
    panels = (SRC / f"{mode}.html").read_text(encoding="utf8").strip().split("\n\n")
    if len(panels) != 3:
        raise ValueError("Expected a badge, actions and an availability section")
    for folder in ["", *languages]:
        lang = folder or "en"
        prefix = "../" if folder else "./"
        options = "".join(
            f'<option lang="{code}" dir="auto" value="{code}"{" selected" if code == lang else ""}>{name}</option>'
            for code, (name, _) in languages.items())
        fallback = " ".join(
            f'<a lang="{code}" dir="auto" href="{prefix}{code}/">{name}</a>'
            for code, (name, _) in languages.items())
        fields = dict(
            languages[lang][1], **status[lang], lang=lang, dir="rtl" if lang in ("ar", "fa") else "ltr",
            prefix=prefix, canonical=f"{BASE}{lang}/", base=BASE, repo=REPO, version=VERSION or "",
            release=f"{REPO}/releases/download/{VERSION}" if VERSION else "",
            mode=mode, ref=VERSION or "main", links=links, options=options, fallback=fallback,
            shot="zh" if lang.startswith("zh") else "en")
        if not VERSION:
            fields["download"] = fields["heading"]
        announcement, actions, availability = (Template(p).substitute(fields) for p in panels)
        yield SITE / folder / "index.html", template.substitute(
            fields, announcement=announcement, actions=actions, availability=availability)


if __name__ == "__main__":
    for path, html in pages():
        path.parent.mkdir(exist_ok=True)
        path.write_text(html, encoding="utf8")
