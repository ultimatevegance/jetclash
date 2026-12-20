"""Render the checked-in Pages tree. No dependencies or network access."""
from html import escape
from pathlib import Path
from string import Template

ROOT = Path(__file__).resolve().parents[1]
SITE = ROOT / "site"
SRC = ROOT / "website"
BASE = "https://ultimatevegance.github.io/jetclash/"
REPO = "https://github.com/ultimatevegance/jetclash"
VERSION = "v0.0.1"
KEYS = """language theme system light dark download help title intro mac other
home profiles proxies connections impact zoom close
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

    links = "\n".join(f'<link rel="alternate" hreflang="{code}" href="{BASE}{code}/">'
                      for code in languages)
    template = Template((SRC / "page.html").read_text(encoding="utf8"))
    for folder in ["", *languages]:
        lang = folder or "en"
        prefix = "../" if folder else "./"
        options = "".join(
            f'<option lang="{code}" dir="auto" value="{code}"{" selected" if code == lang else ""}>{name}</option>'
            for code, (name, _) in languages.items())
        fallback = " ".join(
            f'<a lang="{code}" dir="auto" href="{prefix}{code}/">{name}</a>'
            for code, (name, _) in languages.items())
        yield SITE / folder / "index.html", template.substitute(
            languages[lang][1], lang=lang, dir="rtl" if lang in ("ar", "fa") else "ltr",
            prefix=prefix, canonical=f"{BASE}{lang}/", base=BASE, repo=REPO, version=VERSION,
            release=f"{REPO}/releases/download/{VERSION}", links=links, options=options, fallback=fallback,
            shot="zh" if lang.startswith("zh") else "en")


if __name__ == "__main__":
    for path, html in pages():
        path.parent.mkdir(exist_ok=True)
        path.write_text(html, encoding="utf8")
