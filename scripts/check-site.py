"""python3 scripts/check-site.py
Optional browser pass (temporary Chrome profile, loopback only):
uv run --no-project --with playwright python scripts/check-site.py --browser --screens /path/to/output
uv run --no-project --with axe-playwright-python python scripts/check-site.py --axe
"""
import argparse
import re
from functools import partial
from html import unescape
from html.parser import HTMLParser
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from runpy import run_path
from threading import Thread
from urllib.parse import unquote, urlsplit

build = run_path(str(Path(__file__).with_name("build-site.py")))
SITE = build["SITE"]
BASE = build["BASE"]
LANGS = "en zh-CN zh-TW ja ko de es ru id tr ar fa tt".split()
SHOTS = "home ai media profiles proxies connections traffic impact".split()
VERSION = build["VERSION"]
RELEASE = run_path(str(Path(__file__).with_name("release-assets.py")))
DOWNLOADS = {}
LINKS = set()
if VERSION:
    verification = {RELEASE["SUMS"], RELEASE["SIGNATURE"]}
    groups = {VERSION: RELEASE["PRIMARY_ASSETS"], VERSION + "-intel": RELEASE["INTEL_ASSETS"]}
    if build["WINDOWS_SETUP"]:
        groups[VERSION + "-windows"] = RELEASE["SETUP_ASSETS"]
    for tag, files in groups.items():
        DOWNLOADS[tag] = {f'{build["REPO"]}/releases/download/{tag}/{name}' for name in files | verification}
    assert [len(group) for group in DOWNLOADS.values()] == ([8, 5, 4] if build["WINDOWS_SETUP"] else [8, 5])
    # Link to the shared sources only once.
    LINKS = set.union(*DOWNLOADS.values()) - {
        f'{build["REPO"]}/releases/download/{tag}/JetClash-engine-sources.tar.gz' for tag in groups if tag != VERSION
    }
    assert {f"JetClash-{VERSION}-{suffix}" for suffix in build["INSTALLERS"]} == (
        set.union(*groups.values()) - RELEASE["SOURCES"])
PREVIEW_FORBIDDEN = re.compile(
    r"/releases(?:[/?#]|$)|v[0-9]+\.[0-9]+\.[0-9]+|JetClash-(?:macos|windows|linux|engine-sources)|SHA256SUMS\.txt",
    re.IGNORECASE,
)


def missing_downloads(releases):
    if not VERSION:
        return set()
    missing = set()
    for tag, expected in DOWNLOADS.items():
        matches = [r for r in releases if r["tag_name"] == tag and not r["draft"] and not r["prerelease"]]
        if len(matches) != 1:
            missing.update(expected)
            continue
        assets = matches[0]["assets"]
        available = {a["browser_download_url"] for a in assets if a["state"] == "uploaded" and a["size"] > 0}
        if available != expected or len(assets) != len(expected):
            missing.update(expected - available or {tag + " (unexpected asset inventory)"})
    return missing


class Page(HTMLParser):
    def __init__(self, path):
        super().__init__()
        self.path = path
        self.tags = []
        self.feed(path.read_text(encoding="utf8"))
        self.close()

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))

    def check(self, lang):
        ids = [a["id"] for _, a in self.tags if "id" in a]
        assert len(ids) == len(set(ids))
        assert self.tags[0][1]["lang"] == lang
        assert self.tags[0][1]["data-publication"] == ("release" if VERSION else "preview")
        assert self.tags[0][1]["dir"] == ("rtl" if lang in ("ar", "fa") else "ltr")
        assert [a["data-shot"] for _, a in self.tags if "data-shot" in a] == SHOTS
        assert "features" in ids and "rule-changes" in ids and sum(tag == "details" for tag, _ in self.tags) == 5
        sections = [attrs["id"] for tag, attrs in self.tags if tag == "section"]
        if VERSION:
            assert sections[-2:] == ["help", "stats"]
            counts = [a for _, a in self.tags if "data-all" in a]
            assert len(counts) == 4
            for field in ("data-all", "data-latest"):
                if field == "data-latest" and not counts[0][field]:
                    assert all(not c[field] for c in counts)
                else:
                    assert int(counts[0][field]) == sum(int(c[field]) for c in counts[1:])
        else:
            assert "stats" not in ids
        assert [a["href"] for tag, a in self.tags if tag == "a" and "rule-library" in a["href"]] == [
            build["REPO"] + f"/blob/{VERSION or 'main'}/docs/rule-library.md"]
        assert [a["href"] for t, a in self.tags if a.get("rel") == "canonical"] == [BASE + lang + "/"]
        assert {a["hreflang"]: a["href"] for t, a in self.tags if "hreflang" in a} == {
            "x-default": BASE, **{code: BASE + code + "/" for code in LANGS}}
        downloads = set()
        for tag, attrs in self.tags:
            if tag == "img":
                assert "alt" in attrs
            if tag == "script":
                assert "src" in attrs
            for key in ("href", "src", "srcset"):
                if key not in attrs:
                    continue
                url = attrs[key]
                if url.startswith("#"):
                    assert url[1:] in ids
                elif urlsplit(url).netloc:
                    if tag == "link":
                        assert url.startswith(BASE)
                    else:
                        assert tag == "a" and (url == build["REPO"] or url.startswith(build["REPO"] + "/"))
                        if "/releases/download/" in url:
                            assert url in LINKS, url
                            downloads.add(url)
                else:
                    file = (self.path.parent / url).resolve()
                    if file.is_dir():
                        file = file / "index.html"
                    assert SITE in file.parents and file.is_file(), file
        assert downloads == LINKS, downloads


def static():
    # README images are kept outside the deployed gallery. Their window chrome
    # and wallpaper are rendered once, so they also work without CSS on GitHub.
    banners = set()
    for readme, lang in (("README.md", "en"), ("README.zh-CN.md", "zh")):
        banner = f"docs/overview-{lang}.png"
        markdown = (SITE.parent / readme).read_text(encoding="utf8")
        assert f"]({banner})" in markdown
        if not VERSION:
            assert build["REPO"] + "/releases/" not in markdown
        path = SITE.parent / banner
        assert path.is_file() and not path.is_symlink()
        data = path.read_bytes()
        assert data[:16] == b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"
        assert int.from_bytes(data[16:20], "big") == 2432 and int.from_bytes(data[20:24], "big") == 1932
        assert data[24:26] == b"\x08\x02" and data[-8:] == b"IEND\xaeB`\x82"
        banners.add(data)
    assert len(banners) == 2
    pages = dict(build["pages"]())
    assert set(pages) == {SITE / folder / "index.html" for folder in ["", *LANGS]}
    assert set(SITE.rglob("*.html")) == set(pages)
    for path, html in pages.items():
        assert path.read_text(encoding="utf8") == html, f"Run scripts/build-site.py: {path}"
        Page(path).check(path.parent.name if path.parent != SITE else "en")
        if not VERSION:
            assert not PREVIEW_FORBIDDEN.search(unquote(unescape(html))), path
            assert f'class="primary" href="{build["REPO"]}"' in html
        required = (VERSION, "Apple Silicon", "Intel", "x86-64-v2", "Visual C++ v14", "x64", "glibc 2.38",
                    f"JetClash-{VERSION}-linux-amd64.deb", "JetClash-engine-sources.tar.gz",
                    "SHA256SUMS.txt.sig", "Ed25519", "/Applications/JetClash.app",
                    "GPL-3.0", "CC BY-SA 4.0") if VERSION else ()
        for text in (*required, "Mihomo", "TUN", "Rust", "GPUI", "SOCKS5", "GNOME", "D-Bus", "dconf", "GIO",
                     "Claude", "ChatGPT", "IPv4", "IPv6"):
            assert text in html
        assert "v1.19.35" not in html and "clash-verge/" not in html, path
    shots = set()
    for view in SHOTS:
        for mode in ("dark", "light"):
            for lang in ("en", "zh"):
                path = SITE / "assets/shots" / f"{view}-{mode}-{lang}.webp"
                image = path.read_bytes()
                assert image[:4] == b"RIFF" and image[8:16] == b"WEBPVP8 ", path
                assert int.from_bytes(image[4:8], "little") == len(image) - 8, path
                assert image[23:26] == b"\x9d\x01\x2a", path
                assert int.from_bytes(image[26:28], "little") == 2384, path
                assert int.from_bytes(image[28:30], "little") == 1542, path
                shots.add(path)
    assert len(shots) == 4 * len(SHOTS) and shots == set((SITE / "assets/shots").iterdir())
    assert len({path.read_bytes() for path in shots}) == len(shots)
    for file in SITE.rglob("*"):
        assert not file.is_symlink() and (file.is_dir() or file.stat().st_size), file
    print("Static pages, publication state and screenshot inventory OK")


class Quiet(SimpleHTTPRequestHandler):
    def do_GET(self):
        if not self.path.startswith("/jetclash/"):
            self.send_error(404)
            return
        self.path = self.path[len("/jetclash"):]
        super().do_GET()

    def log_message(self, *args):
        pass


def browser(screens, axe):
    from playwright.sync_api import sync_playwright
    if axe:
        from axe_playwright_python.sync_playwright import Axe
        audit = Axe()
    errors = []
    with ThreadingHTTPServer(("127.0.0.1", 0), partial(Quiet, directory=str(SITE))) as server, sync_playwright() as pw:
        Thread(target=server.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{server.server_port}/jetclash/"
        chrome = pw.chromium.launch(channel="chrome", args=["--disable-background-networking", "--no-proxy-server"])
        for locale, lang in (("zh-HK", "zh-TW"), ("zh-Hans", "zh-CN"), ("fr-FR", "en"), ("de-DE", "de")):
            page = chrome.new_page(locale=locale, color_scheme="light", reduced_motion="reduce")
            page.set_default_timeout(5000)
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.on("response", lambda response: errors.append(response.url) if response.status >= 400 else None)
            def route(request):
                if request.request.url.startswith(base):
                    request.continue_()
                else:
                    errors.append(request.request.url)
                    request.abort()
            page.route("**/*", route)
            page.goto(base + "#help")
            page.wait_for_url(base + lang + "/#help")
            if lang != "de":
                page.close()
        page.select_option("#language", "ja")
        page.wait_for_url(base + "ja/#help")
        page.select_option("#theme", "dark")
        page.goto(base)
        page.wait_for_url(base + "ja/")
        assert page.input_value("#theme") == "dark"
        page.wait_for_function("document.querySelector('.frame img').currentSrc.endsWith('home-dark-en.webp')")
        page.emulate_media(color_scheme="dark")
        page.select_option("#theme", "light")
        page.wait_for_function("document.querySelector('.frame img').currentSrc.endsWith('home-light-en.webp')")
        page.select_option("#theme", "system")
        for lang in LANGS:
            page.goto(base + lang + "/")
            assert page.input_value("#language") == lang
            assert page.locator("h1").count() == 1
            if VERSION and not page.locator(".stats-switch").is_hidden():
                for period in ("latest", "all"):
                    change = page.locator(f'#stats [data-period="{period}"]')
                    change.press("Enter")
                    assert change.get_attribute("aria-pressed") == "true"
                    assert page.locator("#stats").evaluate("""(section, mode) => {
                      const numbers = new Intl.NumberFormat(document.documentElement.lang);
                      const total = section.querySelector('.stats-total');
                      const sum = Number(total.dataset[mode]);
                      const rows = [...section.querySelectorAll('dd')];
                      return total.textContent === numbers.format(sum) && rows.length === 3 && rows.every(row => {
                        const count = Number(row.dataset[mode]);
                        const width = parseFloat(row.querySelector('.stats-track span').style.width);
                        return row.querySelector('bdi').textContent === numbers.format(count) &&
                          Math.abs(width - (sum ? 100 * count / sum : 0)) < .001;
                      });
                    }""", period)
            assert not page.locator("button, select, a").evaluate_all(
                "els => els.some(el => !(el.ariaLabel || el.textContent.trim()))")
            page.evaluate("document.querySelectorAll('details').forEach(d=>d.open=true)")
            for width, height, mode in ((1440, 1000, "light"), (320, 720, "dark"), (390, 844, "light"), (900, 800, "dark")):
                page.set_viewport_size(dict(width=width, height=height))
                page.emulate_media(color_scheme=mode)
                shot = "zh" if lang.startswith("zh") else "en"
                page.wait_for_function("""suffix => {
                  const img = document.querySelector('.frame img');
                  return img.currentSrc.endsWith(suffix) && img.complete && img.naturalWidth;
                }""", arg=f"home-{mode}-{shot}.webp")
                assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), (lang, width)
                assert page.evaluate("""[...document.querySelectorAll('h1,h2,h3,a,button,summary,p,label,.row small,#stats dd,#stats small')].
                    every(e => e.getBoundingClientRect().left >= -1 && e.getBoundingClientRect().right <= innerWidth+1)"""), (lang, width)
                if screens and lang in ("en", "zh-CN", "fa", "de", "tt"):
                    page.screenshot(path=screens / f"{lang}-{width}.png", full_page=True)
                if axe and lang in ("en", "fa") and width in (320, 1440):
                    for issue in audit.run(page).response["violations"]:
                        errors.append((lang, width, issue["id"], issue["nodes"][0]["failureSummary"]))
            for view in SHOTS:
                page.click(f'[data-shot="{view}"]')
                page.wait_for_function("""suffix => {
                  const img = document.querySelector('.frame img');
                  const tab = document.querySelector('[data-shot][aria-pressed="true"]');
                  return img.currentSrc.endsWith(suffix) && img.complete && img.naturalWidth &&
                    tab.dataset.caption && document.querySelector('.shot-caption').textContent === tab.dataset.caption;
                }""", arg=f"{view}-dark-{shot}.webp")
            page.click('[data-shot="home"]')
            page.click(".show-impact")
            assert page.evaluate("""document.activeElement.matches('[data-shot="impact"][aria-pressed="true"]')""")
            page.wait_for_function("s => document.querySelector('.frame img').currentSrc.endsWith(s)",
                                   arg=f"impact-dark-{shot}.webp")
            page.focus(".frame")
            page.keyboard.press("Enter")
            page.locator("dialog img").evaluate("img => img.decode()")
            # The window overlay must scale with the screenshot itself, including
            # when the enlarged window scrolls inside a narrow viewport.
            for selector in (".frame picture", "dialog picture"):
                assert page.locator(selector).evaluate("""p => {
                  const img = p.querySelector('img');
                  const lights = getComputedStyle(p, '::after');
                  return p.offsetWidth === img.offsetWidth && p.offsetHeight === img.offsetHeight &&
                    Math.abs(parseFloat(lights.left) - img.width * 20 / 1192) < 1 &&
                    Math.abs(parseFloat(lights.top) - img.height * 19 / 771) < 1;
                }"""), (lang, selector)
            page.locator("dialog div").evaluate("d => d.scrollLeft = d.scrollWidth")
            page.keyboard.press("Escape")
            assert page.evaluate("document.activeElement.matches('.frame')")
            page.keyboard.press("Enter")
            assert page.locator("dialog div").evaluate("d => d.scrollLeft === 0 && d.scrollTop === 0")
            page.keyboard.press("Escape")
            page.click("summary")
            assert not page.locator("details").first.evaluate("d => d.open")
        page.goto(base + "zh-CN/#ai")
        page.wait_for_selector('[data-shot="ai"][aria-pressed="true"]')
        page.select_option("#language", "en")
        page.wait_for_url(base + "en/#ai")
        page.wait_for_function("document.querySelector('.frame img').currentSrc.endsWith('ai-dark-en.webp')")
        page.click('[data-shot="media"]')
        page.wait_for_url(base + "en/#media")
        page.select_option("#language", "ja")
        page.wait_for_url(base + "ja/#media")
        page.wait_for_selector('[data-shot="media"][aria-pressed="true"]')
        page.goto(base + "ar/#download")
        assert page.input_value("#language") == "ar"
        page.goto(base)
        page.wait_for_url(base + "ja/")
        page.add_init_script("""Object.defineProperty(window, 'localStorage', {
          get() { throw new DOMException("Blocked", "SecurityError"); }
        })""")
        page.goto(base)
        page.wait_for_url(base + "de/")
        page.select_option("#language", "fa")
        page.wait_for_url(base + "fa/")
        page.select_option("#theme", "light")
        assert page.locator("html").get_attribute("data-theme") == "light"
        page.close()
        fallback = chrome.new_page(java_script_enabled=False)
        fallback.route("**/*", route)
        fallback.goto(base)
        assert fallback.locator(".fallback a").count() == len(LANGS)
        fallback.click('.fallback a[lang="tt"]')
        fallback.wait_for_url(base + "tt/")
        assert fallback.locator("h1").is_visible()
        assert not fallback.locator(".show-impact").is_visible()
        assert fallback.locator("#rule-changes a").is_visible()
        chrome.close()
        server.shutdown()
    assert not errors, errors
    print("Isolated Chrome: locale, appearance, layout, images, dialog, FAQ and request checks OK")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--browser", action="store_true")
    parser.add_argument("--axe", action="store_true", help="Include axe-playwright-python accessibility checks")
    parser.add_argument("--screens", type=Path)
    args = parser.parse_args()
    static()
    if args.browser or args.axe:
        browser(args.screens, args.axe)
