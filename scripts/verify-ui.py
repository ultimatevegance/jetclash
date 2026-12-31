#!/usr/bin/env python3
"""Exercise the native debug build, a disposable profile and loopback Mihomo.

Run `cargo build --locked --features ui-driver` first. No system proxy, TUN,
external servers, credentials or clipboard are needed. The desktop compositor
and native titlebar buttons are outside GPUI's captured surface.
JETCLASH_UI_BINARY can pin a previously built debug driver. --extended needs
the driver with the offline GitHub rule preview and IP lookup fixtures.
--traffic-only uses reserved names mapped to one loopback echo server and
exercises the three charts, search, sorting and related connections.
--app-update-only runs the offline update preview and IP privacy checks without
starting the core or any test servers. It never clicks Install or a release URL.
--tray-icon-only checks single-choice tray icons, previews and persistence offline.
--tray-menu-only checks live menu drafts, visibility, reordering and relaunch offline.
--profiles-only checks pinned order, partial failure, retry and filtered refresh on loopback.
--diagnostics-only exercises offline IP and media fixtures and six local sites.
--ai-only checks both AI services with fixed addresses and no provider traffic.
"""
import argparse
import base64
import contextlib
import hashlib
import http.server
import json
import math
import mmap
import os
from pathlib import Path
import re
import shutil
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time
import uuid


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_BINARY = ROOT / "target" / "debug" / ("jetclash.exe" if os.name == "nt" else "jetclash")
BINARY = Path(os.environ.get("JETCLASH_UI_BINARY") or DEFAULT_BINARY).expanduser().resolve()
LOCAL = "127.0.0.1"
TRAFFIC_HOSTS = ("media.invalid", "updates.invalid", "sync.invalid", "chat.invalid", "mail.invalid")
# Must match the debug-only, network-free branch of rules::fetch.
RULE_FIXTURE = b"+.example.invalid\napi.example.invalid\n"
IP_FIXTURE = b"https://geo.jetclash.invalid/ip-ui-fixture"
MEDIA_FIXTURE = b"Missing offline media fixture"
AI_FIXTURE = b"offline AI health fixture"
THEMES = ("default", "sky", "lavender", "mint", "netflix", "uber", "brutalism", "glass", "mouve")
PAGES = ("proxies", "profiles", "connections", "traffic", "rules", "logs", "tests", "settings", "home")


class FixtureServer(http.server.ThreadingHTTPServer):
    # A site batch can open all six connections before serve_forever accepts
    # its first one. The default backlog of five can drop the sixth on macOS.
    request_queue_size = 32


class Profiles(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_HEAD(self):
        # Activating an imported profile runs Mihomo's automatic delay sweep.
        # An immediate loopback reply may round down to a timeout (0 ms).
        if self.path != "/node-delay":
            self.send_error(404)
            return
        time.sleep(.035)
        self.send_response(204)
        self.end_headers()

    def do_GET(self):
        if self.path == "/node-delay":
            self.do_HEAD()
            return
        self.server.paths.append(self.path)
        if self.path.startswith("/diagnostics/"):
            if gate := getattr(self.server, "probe_gate", None):
                gate[0].set()
                gate[1].wait(5)
            time.sleep(getattr(self.server, "probe_delays", {}).get(self.path, 0))
            self.send_response(504 if self.path == self.server.failed_probe else 204)
            self.end_headers()
            return
        if self.path != "/profile":
            self.send_error(404)
            return
        self.server.count += 1
        if self.server.fail:
            self.send_error(503)
            return
        content = self.server.profile
        used = (35 + self.server.count) * 2**30
        self.send_response(200)
        self.send_header("Content-Type", "text/yaml")
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Profile-Title", "base64:" + base64.b64encode("Loopback Lab".encode()).decode())
        self.send_header("Profile-Update-Interval", "6")
        self.send_header("Profile-Web-Page-URL", "https://provider.invalid/dashboard")
        self.send_header("Subscription-Userinfo",
                         f"upload={3 * 2**30}; download={used}; total={100 * 2**30}; "
                         f"expire={int(time.time()) + 30 * 86400}")
        self.end_headers()
        self.wfile.write(content)


def read_exact(sock, size):
    data = bytearray()
    while len(data) < size:
        block = sock.recv(size - len(data))
        if not block:
            raise EOFError
        data.extend(block)
    return data


class Echo(socketserver.BaseRequestHandler):
    """Local application protocol: upload size, response size, then bytes."""
    def handle(self):
        self.request.settimeout(5)
        try:
            while True:
                up, down = struct.unpack("!II", read_exact(self.request, 8))
                if max(up, down) > 512 * 1024:
                    return
                read_exact(self.request, up)
                self.request.sendall(bytes(down))
        except (EOFError, OSError):
            pass


def transfer(port, destination, stop, result, index, host):
    # Every connection crosses the app's actual SOCKS listener. Vary both
    # directions and the concurrency so all three graphs get real samples.
    started = time.monotonic()
    if host is None:
        address = b"\x01" + socket.inet_aton(LOCAL)
    else:
        assert host in TRAFFIC_HOSTS
        address = b"\x03" + bytes([len(host)]) + host.encode("ascii")
    try:
        while not stop.is_set():
            if index > 0 and math.sin((time.monotonic() - started) / (1.9 + index) + index) < 0:
                stop.wait(0.2)
                continue
            with socket.create_connection((LOCAL, port), timeout=3) as stream:
                stream.sendall(b"\x05\x01\x00")
                assert read_exact(stream, 2) == b"\x05\x00"
                stream.sendall(b"\x05\x01\x00" + address + struct.pack("!H", destination))
                reply = read_exact(stream, 4)
                assert reply[:2] == b"\x05\x00" and reply[3] in (1, 4), reply
                read_exact(stream, 6 if reply[3] == 1 else 18)
                while not stop.is_set():
                    t = time.monotonic() - started
                    if index > 0 and math.sin(t / (1.9 + index) + index) < 0:
                        break
                    up = int(20 + 13 * math.sin(t / 2.5 + 1) + 5 * math.cos(t / 1.4)) * 1024
                    down = int(96 + 53 * math.sin(t / 3.6) + 32 * math.sin(t / 1.65)) * 1024
                    if host:
                        up *= (1, 2, 3, 2, 1)[index]
                        down //= index + 1
                    stream.sendall(struct.pack("!II", up, down) + bytes(up))
                    read_exact(stream, down)
                    result["bytes"] += up + down
                    stop.wait(0.2)
    except (OSError, EOFError, AssertionError) as exc:
        if not stop.is_set():
            result["error"] = repr(exc)


@contextlib.contextmanager
def traffic(port, destination, *, named=False):
    stop = threading.Event()
    result = {"bytes": 0}
    threads = [threading.Thread(target=transfer,
               args=(port, destination, stop, result, i, name if named else None), daemon=True)
               for i, name in enumerate(TRAFFIC_HOSTS)]
    for thread in threads:
        thread.start()
    try:
        yield
    finally:
        stop.set()
        for thread in threads:
            thread.join(4)
    assert "error" not in result and result["bytes"] > 0, result
    print(f"Transferred {result['bytes']:,} application bytes through the local listener.")


class Driver:
    def __init__(self, home, language, output, executable=BINARY, *, preview_update=False):
        with executable.open("rb") as binary, mmap.mmap(binary.fileno(), 0, access=mmap.ACCESS_READ) as image:
            if image.find(b"GPUI_KIT_DRIVER_SIZE") < 0:
                raise RuntimeError("Missing UI driver. Run cargo build --locked --features ui-driver.")
            if preview_update and image.find(b"JETCLASH_UI_UPDATE") < 0:
                raise RuntimeError("Missing offline app update preview in the debug driver")
        env = dict(os.environ, HOME=str(home), JETCLASH_HOME=str(home), JETCLASH_LANG=language,
                    GPUI_KIT_DRIVER="stdin", GPUI_KIT_DRIVER_SIZE="1192x770")
        for key in list(env):
            if key.lower() in {"http_proxy", "https_proxy", "all_proxy", "no_proxy"}:
                del env[key]
        env["NO_PROXY"] = "*"
        env.pop("GPUI_KIT_DRIVER_FOREGROUND", None)
        env.pop("JETCLASH_UI_UPDATE", None)
        if preview_update:
            env["JETCLASH_UI_UPDATE"] = "1"
        self.process = subprocess.Popen([executable], cwd=ROOT, env=env, text=True,
                                        stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        self.output = output
        self.state = home / "state.json"
        self.watchdog = threading.Timer(300, self.process.kill)
        self.watchdog.start()

    def run(self, command):
        self.process.stdin.write(command + "\n")
        self.process.stdin.flush()
        reply = self.process.stdout.readline()
        if not reply:
            raise RuntimeError(f"Driver exited ({self.process.poll()}) while running {command!r}. "
                               "Check the ui-driver build.")
        data = json.loads(reply)
        if not data["ok"]:
            raise RuntimeError(f"{command}: {data}")
        return data

    def __enter__(self):
        try:
            self.run("wait 650")
        except BaseException:
            # A failed __enter__ does not invoke __exit__.
            self.watchdog.cancel()
            if self.process.poll() is None:
                self.process.kill()
            self.process.wait()
            raise
        return self

    def __exit__(self, error, *_):
        try:
            if self.process.poll() is None:
                if error:
                    with contextlib.suppress(Exception):
                        self.shot("error")
                self.run("quit")
            if self.process.wait(timeout=10) and not error:
                raise RuntimeError("JetClash terminated unexpectedly")
        finally:
            self.watchdog.cancel()
            if self.process.poll() is None:
                self.process.kill()
                self.process.wait()

    def click(self, key):
        return self.run(f"click id:{key}")

    def element(self, key, present=True):
        data = self.run(f"find id:{key}")
        if not present:
            assert data["count"] == 0, key
            return None
        assert data["count"] == 1 and data["elements"][0]["visible"], (key, data)
        return data["elements"][0]

    def wait_visible(self, key, timeout=6):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            data = self.run(f"find id:{key}")
            if data["count"] == 1 and data["elements"][0]["visible"]:
                return data["elements"][0]
            self.run("wait 100")
        return self.element(key)

    def cancel(self):
        self.click("cancel")
        self.run("wait 350")
        self.element("submit", False)

    def shot(self, name, ms=320):
        self.run("move 520 46")
        self.run(f"wait {ms}")
        path = self.output / f"{name}.png"
        self.run(f"screenshot {path.relative_to(ROOT)}")
        assert path.is_file() and path.stat().st_size > 5000, path

    def dismiss(self):
        if self.run("find id:dismiss")["count"]:
            self.click("dismiss")
            self.run("wait 275")

    def close_modal(self):
        self.run("key escape")
        self.run("wait 350")

    def preferences(self):
        return json.loads(self.state.read_text())["preferences"]

    def appearance(self):
        self.click("settings")
        self.click("section-3")

    def fields(self, role="text_input"):
        return [x for x in self.run(f"find role:{role}")["elements"] if "modal" in x["path"]]

    def replace(self, field, value):
        self.click(field["path"][-1])
        self.run("key cmd-a" if sys.platform == "darwin" else "key ctrl-a")
        self.run(f"type {value}")

    def save(self):
        self.click("submit")
        # Recovery hashes and runs the packaged executable before committing.
        # Its completion can take longer than a typical form save in debug.
        deadline = time.monotonic() + 12
        while self.run("find id:submit")["count"] and time.monotonic() < deadline:
            self.run("wait 100")
        self.element("submit", False)
        self.run("wait 250")
        self.dismiss()


def launch_preferences(app, first):
    # A missing app preference is on by default. Both explicit choices must
    # survive relaunch independently of the core update switch.
    prefs = app.preferences()
    assert prefs["check_app_on_launch"] == first
    assert prefs["auto_check_update"] != first
    for key, section in (("auto-check", 2), ("app-on-launch", 0)):
        app.click(f"section-{section}")
        enabled = first if section == 2 else not first
        assert app.element(key)["checked"] != enabled
        app.click(key)
        app.run("wait 400")
        assert app.element(key)["checked"] == enabled
        prefs = app.preferences()
        assert prefs["auto_check_update"] == first
        assert prefs["check_app_on_launch"] == (first if section == 2 else not first)
        if first:
            app.shot(key)
    if first:
        app.click("check-app")
        app.shot("settings-app-check")
        app.element("check-version")
        app.element("open-release", False)
        app.close_modal()
    else:
        app.click("app-on-launch")
        app.run("wait 400")
        assert not app.element("app-on-launch")["checked"]


def traffic_statistics(app, *, named=False, narrow=False):
    """Use the live SOCKS fixture, including unassigned bytes on hosts without process lookup."""
    app.wait_visible("traffic-chart")
    app.wait_visible("usage-row-0")
    assert app.element("span-300")["selected"]
    assert app.element("chart-rates")["selected"]
    app.click("usage-group-1")
    target = TRAFFIC_HOSTS[0] if named else LOCAL
    assert target in app.wait_visible("usage-row-0")["label"]
    app.click("chart-volume")
    for seconds, interval in ((3600, "2m"), (21600, "15m"), (86400, "1h"), (300, "10s")):
        app.click(f"span-{seconds}")
        app.run("wait 270")
        assert app.element(f"span-{seconds}")["selected"]
        assert app.element("chart-volume")["selected"]
        assert interval in app.element("traffic-chart")["label"]
        assert "%" in app.element("usage-row-0")["label"]
    app.shot("traffic-volume")
    chart = app.element("traffic-chart")
    bounds = chart["bounds"]
    app.run(f"move {int(bounds['x'])+2} {int(bounds['y']+bounds['height']/2)}")
    app.run("wait 120")
    assert app.element("traffic-chart")["label"] != chart["label"]
    app.click("chart-share")
    assert app.element("span-300")["selected"]
    assert target in app.wait_visible("share-label-0")["label"]
    app.shot("traffic-share")
    for order in ("upload", "download", "total"):
        app.click("usage-" + order)
        assert app.element("usage-" + order)["selected"]
        assert target in app.element("share-label-0")["label"]
    app.click("usage-group-2")
    assert "DIRECT" in app.wait_visible("usage-row-0")["label"]
    app.click("usage-group-3")
    assert "TCP" in app.wait_visible("usage-row-0")["label"]
    app.click("usage-group-0")
    assert app.element("usage-group-0")["selected"]
    app.click("usage-group-1")
    app.run("key cmd-f" if sys.platform == "darwin" else "key ctrl-f")
    app.run("type never-matches.invalid")
    app.wait_visible("clear-query")
    app.element("usage-row-0", False)
    app.element("share-label-0", False)
    app.click("clear-query")
    app.run("key cmd-f" if sys.platform == "darwin" else "key ctrl-f")
    app.run(f"type {target}")
    assert target in app.wait_visible("share-label-0")["label"]
    app.element("usage-row-1", False)
    app.click("share-label-0")
    app.wait_visible("traffic-back")
    assert app.element("connections")["selected"]
    assert app.element("connection-tab-0")["selected"]
    app.element("close-connections", False)
    app.element("connection-overview", False)
    app.element("connection-columns", False)
    app.element("connection-density", False)
    app.element("clear-query", False)
    app.shot("traffic-connections")
    app.click("connection-tab-1")
    app.element("clear-history", False)
    app.click("traffic-back")
    assert app.wait_visible("chart-share")["selected"]
    app.element("clear-query")
    app.element("usage-row-1", False)
    app.click("clear-query")
    app.click("usage-row-0")
    app.wait_visible("traffic-reset")
    app.click("traffic-reset")
    app.element("traffic-back", False)
    app.click("traffic")
    app.wait_visible("usage-clear")
    app.click("usage-clear")
    app.click("usage-cancel")
    app.element("usage-confirm", False)
    assert target in app.element("share-label-0")["label"]
    if narrow:
        app.run("resize 820 560")
        for chart in ("share", "volume", "rates"):
            app.click("chart-" + chart)
            app.shot("narrow-traffic-" + chart)
            assert app.element("chart-" + chart)["selected"]
        app.run("resize 1192 770")
    app.click("chart-rates")
    app.click("span-21600")
    app.click("home")
    assert app.wait_visible("span-60")["selected"]
    if named:
        assert app.wait_visible("overview-bars")["selected"]
        assert not app.element("overview-line")["selected"]
    app.click("traffic")
    assert app.wait_visible("span-21600")["selected"]
    app.click("span-300")
    if named:
        app.click("usage-clear")
        app.click("usage-confirm")
        app.element("usage-confirm", False)
        app.element("usage-row-0", False)
        # A burst from any stream can lead the first interval after a reset.
        # The always-open destination must reappear with newly measured traffic.
        app.run("key cmd-f" if sys.platform == "darwin" else "key ctrl-f")
        app.run(f"type {target}")
        app.wait_visible("clear-query")
        assert target in app.wait_visible("usage-row-0")["label"]
        app.click("clear-query")
    print("Traffic: three charts, four ranges, grouping, sorting, search, drill-down and return passed.")


def traffic_only(home, executable, args, output, sink):
    with socket.socket() as listener:
        listener.bind((LOCAL, 0))
        port = listener.getsockname()[1]
    hosts = "hosts:\n" + "".join(f"  {name}: {LOCAL}\n" for name in TRAFFIC_HOSTS)
    profile = dict(id=str(uuid.uuid4()), name="Loopback", source=None, updated=0,
                   yaml=hosts + (ROOT / "assets/local.yaml").read_text())
    seed = dict(format=1, profiles=[profile], active=profile["id"],
                network=dict(mixed_port=port, tun=False, allow_lan=False, dns_enabled=False,
                             extra_yaml="find-process-mode: 'off'"),
                preferences=dict(design_theme="mouve", accent="8451C9", appearance="dark",
                                 start_core=True, check_app_on_launch=False, auto_check_update=False,
                                 hotkeys_enabled=False, home_ip=False, test_sites=[], live_interval_ms=500))
    (home / "state.json").write_text(json.dumps(seed))
    with Driver(home, args.lang, output, executable) as app:
        app.wait_visible("copy-port")
        runtime = (home / "runtime/config.yaml").read_text()
        expected_hosts = "hosts:\n" + "".join(f'  {name}: "{LOCAL}"\n' for name in TRAFFIC_HOSTS)
        assert "\n" + expected_hosts in "\n" + runtime
        assert re.search(rf"^mixed-port:\s*{port}\s*$", runtime, re.MULTILINE)
        with traffic(port, sink.server_address[1], named=True):
            assert app.wait_visible("overview-line")["selected"]
            assert not app.element("overview-bars")["selected"]
            app.shot("overview-line", max(args.seconds, 3) * 1000)
            app.click("overview-bars")
            assert app.element("overview-bars")["selected"]
            assert not app.element("overview-line")["selected"]
            app.shot("overview-bars")
            assert app.preferences()["overview_chart"] == "bars"
            bounds = app.wait_visible("traffic-chart")["bounds"]
            app.run(f"move {int(bounds['x']+bounds['width']-3)} {int(bounds['y']+bounds['height']/2)}")
            app.run("wait 150")
            assert re.search(r"\d\d:\d\d:\d\d", app.element("traffic-chart")["label"])
            for seconds in (300, 3600, 86400, 60):
                app.click(f"span-{seconds}")
                assert app.element(f"span-{seconds}")["selected"]
                assert app.element("overview-bars")["selected"]
            if args.narrow:
                app.run("resize 820 560")
                app.shot("narrow-overview-bars")
                app.click("overview-line")
                assert app.element("overview-line")["selected"]
                app.click("overview-bars")
                app.run("resize 1192 770")
            app.click("traffic")
            app.element("overview-bars", False)
            app.shot("traffic")
            assert app.element("usage-group-1")["selected"]
            assert ".invalid" in app.wait_visible("usage-row-1")["label"]
            traffic_statistics(app, named=True, narrow=args.narrow)
            app.appearance()
            app.click("appearance-light")
            app.click("traffic")
            app.click("chart-share")
            app.shot("light")
            app.click("home")
            assert app.element("overview-bars")["selected"]
            app.shot("light-overview-bars")
    with Driver(home, args.lang, output, executable) as app:
        app.wait_visible("copy-port")
        assert app.wait_visible("overview-bars")["selected"]
        app.click("overview-line")
        app.run("wait 350")
        assert app.preferences()["overview_chart"] == "line"
        assert app.element("overview-line")["selected"]
        print("Overview: default line, bars, hover, time range, chart independence and restart passed.")


def sidebar(app, collapsed):
    """Check both layouts against the space reserved for native window controls."""
    assert app.preferences()["collapsed"] is collapsed
    about = app.element("about-app")
    settings = app.element("settings")["bounds"]
    assert "JetClash" in about["label"]
    assert about["bounds"]["y"] >= settings["y"] + settings["height"]
    assert about["bounds"]["x"] == settings["x"]
    app.element("brand", False)
    app.element("find-proxy", not collapsed)
    app.element("quick-search", collapsed)
    search_key = "quick-search" if collapsed else "find-proxy"
    search = app.element(search_key)["bounds"]
    toggle = app.element("collapse")["bounds"]
    left, right = sorted((search, toggle), key=lambda b: b["x"])
    assert left["x"] + left["width"] <= right["x"]
    if sys.platform == "darwin":
        assert left["x"] >= 88
    app.click(search_key)
    app.run("wait 350")
    assert app.fields()
    app.close_modal()
    assert not app.fields()


def sidebar_shortcuts(app):
    modifier = "cmd" if sys.platform == "darwin" else "ctrl"
    app.run(f"key {modifier}-b")
    for delay in (30, 60, 80, 180):
        app.run(f"wait {delay}")
        button = app.element("collapse")["bounds"]
        assert button["width"] >= 32 and button["height"] >= 32
        if sys.platform == "darwin":
            assert button["x"] >= 88
    sidebar(app, True)
    app.run(f"key {modifier}-k")
    app.run("wait 350")
    assert app.fields()
    app.close_modal()
    app.run(f"key {modifier}-b")
    app.run("wait 350")
    assert not app.preferences()["collapsed"]
    app.element("find-proxy")


def app_version():
    version = re.search(r'^version\s*=\s*"([^"]+)"', (ROOT / "Cargo.toml").read_text(), re.M)[1]
    return f"v{version}"


def about(app, prefix=""):
    assert app.element("about-app")["label"].endswith(app_version())
    app.click("about-app")
    app.shot(prefix + "about")
    assert not app.element("release-notes")["checked"]
    idle = app.element("app-update-status")["label"]
    assert "GitHub" in idle or prefix
    # The debug driver returns Unavailable locally. No release link or core probe.
    app.click("check-version")
    app.shot(prefix + "app-unavailable")
    unavailable = app.element("app-update-status")["label"]
    assert unavailable and "GitHub" not in unavailable
    app.element("open-release", False)
    app.click("release-notes")
    app.shot(prefix + "release-notes")
    assert app.element("release-notes")["checked"]
    app.click("release-notes")
    assert not app.element("release-notes")["checked"]
    app.click("check-version")
    app.shot(prefix + "app-retry")
    assert app.element("app-update-status")["label"] == unavailable
    app.element("open-release", False)
    app.element("check-version")
    app.click("about-core")
    app.shot(prefix + "about-core", 500)
    app.element("check-version", False)
    assert app.element("section-2")["selected"]
    app.element("auto-check")


def language(app, index, expected):
    app.click("language")
    app.run("wait 350")
    assert app.element(f"language-{index}")["selected"] is False
    app.click(f"language-{index}")
    app.save()
    assert app.preferences()["language"] == expected


def transparency(app):
    initial = app.preferences()["glass"]
    slider, = [x for x in app.run("find role:slider")["elements"] if "glass" in x["path"]]
    b = slider["bounds"]
    y = b["y"] + b["height"] / 2
    start, end = (b["x"] + b["width"] * fraction for fraction in (0.35, 0.88))
    app.run(f"drag {start} {y} {end} {y} steps=10")
    app.shot("transparency-drag", 500)
    # The 0–80 scale may be mirrored in RTL layouts.
    value = app.preferences()["glass"]
    assert value != initial and (value < 15 or value > 65), value
    app.click("reset-glass")
    app.shot("transparency-reset", 500)
    assert app.preferences()["glass"] == initial


def sites(app, url):
    original = app.preferences()["test_sites"]
    app.click("tests")
    app.click("test-tab-1")
    app.click("edit-sites")
    app.click("site-add")
    app.run("wait 350")
    name, address = app.fields()
    app.replace(name, original[-1]["name"])
    app.replace(address, url)
    app.save()
    added = app.preferences()["test_sites"][-1]
    key = added["id"]
    assert added == dict(id=key, name=original[-1]["name"], url=url)
    assert key not in {s["id"] for s in original}
    app.click(f"site-edit-{key}")
    app.run("wait 350")
    name, address = app.fields()
    assert name["value"] == added["name"] and address["value"] == url
    added["url"] += "/edited"
    app.replace(address, added["url"])
    app.shot("site-edit")
    app.save()
    assert app.preferences()["test_sites"] == original + [added]
    app.click(f"site-up-{key}")
    app.shot("sites-reordered", 450)
    assert app.preferences()["test_sites"] == original[:-1] + [added, original[-1]]
    app.click(f"site-down-{key}")
    app.run("wait 450")
    assert app.preferences()["test_sites"] == original + [added]
    app.click(f"site-delete-{key}")
    app.run("wait 350")
    app.save()
    assert app.preferences()["test_sites"] == original
    app.click("sites-done")


def import_retry(app, server):
    url = f"http://{LOCAL}:{server.server_port}/profile"
    server.fail = True
    app.click("new-profile")
    app.run("wait 325")
    app.run(f"type {url}")
    app.shot("import")
    app.click("advanced")
    app.run("wait 350")
    assert app.element("proxy-0")["selected"]
    app.click("advanced")
    app.run("wait 350")
    for attempt in (1, 2):
        app.click("submit")
        app.run("wait 700")
        app.dismiss()
        app.element("retry-import")
        field, = app.fields("multiline_text_input")
        assert field["value"] == url and server.paths == ["/profile"] * attempt
        if attempt == 1:
            app.shot("import-503")
            app.replace(field, url + "/changed")
            app.shot("import-edited")
            app.element("retry-import", False)
            assert server.paths == ["/profile"]
            app.dismiss()
            field, = app.fields("multiline_text_input")
            assert field["value"] == url + "/changed"
            app.replace(field, url)
            app.element("retry-import", False)
    server.fail = False
    app.click("retry-import")
    app.run("wait 1400")
    app.element("submit", False)
    app.dismiss()
    assert server.paths == ["/profile"] * 3
    source = json.loads(app.state.read_text())["profiles"][-1]["source"]
    assert source["url"] == url and not source["use_proxy"] and not source["system_proxy"]


def overview(app):
    deadline = time.monotonic() + 6
    while not re.search(r"[1-9]\d*$", app.element("connection-tab-0")["label"]):
        if time.monotonic() >= deadline:
            raise AssertionError("No active loopback connections for overview")
        app.run("wait 150")
    app.click("connection-overview")
    app.wait_visible("overview-group-0")
    for i, name in enumerate(("app", "host", "rule", "chain")):
        app.click(f"overview-group-{i}")
        app.shot(f"overview-{name}")
        for j in range(4):
            assert app.element(f"overview-group-{j}")["selected"] == (i == j)
    app.click("back-connection-overview")
    app.element("connection-overview")
    app.element("overview-group-3", False)
    assert app.element("connection-tab-0")["selected"]


def quick_groups(app):
    # Picking a dashboard group changes only the view. Never click a proxy.
    before = json.loads(app.state.read_text())["profiles"]
    assert app.wait_visible("quick-groups")["label"].endswith("Route")
    app.click("quick-groups")
    app.shot("quick-groups")
    groups = {app.element(f"quick-group-{i}")["label"]: i for i in range(2)}
    app.click(f"quick-group-{groups['Lab']}")
    app.run("wait 350")
    assert app.element("quick-groups")["label"].endswith("Lab")
    app.click("quick-switch")
    app.run("wait 350")
    for i in (0, 1, 2, 0):
        app.click(f"quick-sort-{i}")
        app.run("wait 150")
        assert app.element(f"quick-sort-{i}")["selected"]
        rows = [app.element(f"quick-proxy-{n}") for n in range(2)]
        order = [r["label"] for r in sorted(rows, key=lambda r: r["bounds"]["y"])]
        # The import sweep measures DIRECT on our loopback endpoint. REJECT
        # cannot return a successful measurement. Default order stays intact.
        if i == 2:
            labels = [app.element(f"quick-delay-{n}")["label"] for n in range(2)]
            assert not re.search(r"\d+ ms", labels[0]) and re.search(r"\d+ ms", labels[1]), labels
        assert order == (["REJECT", "DIRECT"] if i == 0 else ["DIRECT", "REJECT"]), (i, order)
        if i == 1:
            app.shot("quick-name")
    app.close_modal()
    app.click("quick-groups")
    app.run("wait 350")
    app.click(f"quick-group-{groups['Route']}")
    app.run("wait 350")
    assert app.element("quick-groups")["label"].endswith("Route")
    assert json.loads(app.state.read_text())["profiles"] == before


def dashboard_cards(app, server):
    # Only check the cards and their settings. Never run IP or site probes.
    count = server.count
    keys = ("home-ip", "home-sites", "home-system")
    for key in keys:
        app.element(key, False)
    for enable in (True, False):
        app.appearance()
        app.run("key cmd-f" if sys.platform == "darwin" else "key ctrl-f")
        app.run("type layout")
        app.wait_visible("layout")
        app.click("layout")
        app.run("wait 350")
        for index in range(4, 7):
            flag = f"flag-{index}"
            assert app.element(flag)["checked"] != enable
            app.click(flag)
            assert app.element(flag)["checked"] == enable
        app.save()
        app.click("home")
        app.run("wait 350")
        for key in keys:
            assert app.preferences()[key.replace("-", "_")] == enable
            app.element(key, enable)
        if enable:
            app.shot("dashboard-diagnostics")
            app.click("home-system")
            app.wait_visible("dismiss-dialog")
            app.close_modal()
            app.run("resize 820 560")
            app.shot("dashboard-diagnostics-narrow")
            # At minimum height the last row starts below the viewport.
            # Verify real wheel input, fully visible targets and a local action.
            app.run("scroll 440 328 0 -380")
            app.shot("dashboard-diagnostics-scrolled")
            for key in keys:
                bounds = app.element(key)["bounds"]
                assert 0 <= bounds["y"] < bounds["y"] + bounds["height"] <= 560, bounds
            app.click("home-system")
            app.wait_visible("dismiss-dialog")
            app.close_modal()
            app.run("resize 1192 770")
            app.run("wait 350")
            app.click("tests")
            for index in (1, 2, 3, 0):
                app.click(f"path-choice-{index}")
                assert app.element(f"path-choice-{index}")["selected"]
                app.click("test-route")
                app.wait_visible("dismiss-dialog")
                app.close_modal()
            app.click("home")
    assert server.count == count


def diagnostics_page(app, server, paths):
    """All external services are fixtures. Only the six loopback URLs can be contacted."""
    offset = len(server.paths)
    app.run("resize 1192 770")
    app.click("tests")
    app.wait_visible("copy-ip")
    assert "13" in app.element("test-summary")["label"]
    app.click("test-all")
    assert "(4)" in app.wait_visible("test-issues")["label"]
    media = app.element("test-summary")["label"]
    assert re.findall(r"\d+", media)[:5] == ["5", "4", "2", "1", "1"], media
    assert "JP" in app.element("test-detail-4")["label"]
    app.shot("diagnostics-media")
    app.click("test-issues")
    assert app.element("test-issues")["selected"]
    for index in (0, 2, 7, 9):
        app.element(f"test-detail-{index}")
    for index in (1, 3, 4, 5):
        app.element(f"test-detail-{index}", False)
    app.shot("diagnostics-media-issues")
    app.run("key cmd-f" if sys.platform == "darwin" else "key ctrl-f")
    app.run("type ChatGPT")
    app.wait_visible("clear-query")
    app.element("test-detail-2")
    app.element("test-detail-0", False)
    app.element("test-detail-3", False)
    app.click("clear-query")
    app.click("path-choice-1")
    app.element("test-issues", False)
    app.element("test-detail-0", False)
    app.element("copy-ip", False)
    app.click("path-choice-0")
    assert not app.wait_visible("test-issues")["selected"]
    app.element("copy-ip")
    app.run("resize 820 560")
    app.shot("diagnostics-compact")
    app.run("resize 1192 770")
    app.click("test-tab-1")
    assert "5/6" in app.wait_visible("test-summary")["label"]
    assert "504" in app.element("test-detail-4")["label"]
    app.shot("diagnostics-sites")
    app.click("test-issues")
    app.element("run-test-0", False)
    app.element("run-test-4")
    app.click("test-issues")
    assert len(server.paths) == offset, server.paths[offset:]
    # An outstanding individual request must leave all other row controls usable.
    started, release = server.probe_gate = threading.Event(), threading.Event()
    server.failed_probe = None
    try:
        app.click("run-test-4")
        assert started.wait(3)
        app.run("wait 100")
        app.element("run-test-4", False)
        app.element("test-running-4")
        assert "504" in app.element("test-detail-4")["label"]
        app.element("run-test-0")
        app.element("test-all", False)
    finally:
        release.set()
        server.probe_gate = None
    app.wait_visible("test-all")
    assert server.paths[offset:] == [paths[4]], server.paths[offset:]
    assert "6/6" in app.element("test-summary")["label"]
    app.element("test-issues", False)
    app.click("test-tab-2")
    app.click("test-issues")
    assert "(5)" in app.element("test-issues")["label"]
    app.shot("diagnostics-history-issues")
    app.click("test-issues")
    # Search the entire session. The previously recorded fixture must be
    # removed from text, controls and accessibility labels when hidden.
    app.run("key cmd-f" if sys.platform == "darwin" else "key ctrl-f")
    app.run("type Tokyo")
    app.wait_visible("clear-query")
    ip_entry = "history-entry-26"  # IP, two site runs, media, one retry
    assert "192.0.2.42" in app.wait_visible(ip_entry)["label"]
    app.click("test-ip-visibility")
    app.run("wait 400")
    assert app.preferences()["hide_public_ip"]
    for name in (ip_entry, "ip-info", "copy-ip"):
        app.element(name, False)
    app.click("clear-query")
    app.click("home")
    hidden = app.wait_visible("home-ip")["label"]
    assert all(secret not in hidden for secret in ("192.0.2.42", "Tokyo", "64512", "🇯🇵")), hidden
    app.click("tests")
    app.click("test-tab-0")
    app.shot("diagnostics-hidden")
    assert app.element("test-summary")["label"] == media
    assert server.paths[offset:] == [paths[4]], server.paths[offset:]
    app.click("test-tab-1")
    return media, [app.element(f"test-detail-{i}")["label"] for i in range(len(paths))]


def diagnostics_restart(home, language, output, executable, server, paths, previous):
    """Check the same data directory in fresh processes, without re-running probes on load."""
    media, results = previous
    saved = home / "diagnostics-v1.json"
    data = saved.read_text()
    assert "192.0.2.42" in data and "Example Network" in data and paths[4] not in data
    assert len(json.loads(data)) == 20  # one IP + 13 services + six sites, no duplicate runs
    if os.name == "posix":
        assert saved.stat().st_mode & 0o077 == 0
    offset = len(server.paths)
    with Driver(home, language, output, executable) as app:
        app.wait_visible("copy-port")
        assert app.preferences()["hide_public_ip"]
        hidden = app.element("home-ip")["label"]
        assert all(s not in hidden for s in ("192.0.2.42", "64512", "Tokyo", "🇯🇵", "Example Network"))
        assert "6/6" in app.element("home-sites")["label"]
        app.click("tests")
        assert app.wait_visible("test-summary")["label"] == media
        app.element("copy-ip", False)
        app.element("ip-info", False)
        app.click("test-tab-2")
        assert "20/200" in app.wait_visible("test-summary")["label"]
        app.run("key cmd-f" if sys.platform == "darwin" else "key ctrl-f")
        app.run("type Tokyo")
        app.wait_visible("clear-query")
        app.element("history-entry-19", False)
        app.click("test-ip-visibility")
        assert "192.0.2.42" in app.wait_visible("history-entry-19")["label"]
        app.click("clear-query")
        app.wait_visible("copy-ip")
        app.click("test-tab-1")
        assert results == [app.element(f"test-detail-{i}")["label"] for i in range(len(paths))]
        assert len(server.paths) == offset, server.paths[offset:]
        app.shot("diagnostics-restored")
        started, release = server.probe_gate = threading.Event(), threading.Event()
        server.failed_probe = paths[4]
        try:
            app.click("run-test-4")
            assert started.wait(3)
            app.wait_visible("test-running-4")
            assert app.element("test-detail-4")["label"] == results[4]
            assert saved.read_text() == data
            app.shot("diagnostics-retesting")
        finally:
            release.set()
            server.probe_gate = None
        app.wait_visible("run-test-4")
        assert "504" in app.element("test-detail-4")["label"]
        assert app.element("test-detail-3")["label"] == results[3]
        assert "5/6" in app.element("test-summary")["label"]
        assert server.paths[offset:] == [paths[4]]
        app.shot("diagnostics-updated")
    offset = len(server.paths)
    with Driver(home, language, output, executable) as app:
        app.wait_visible("copy-port")
        assert "192.0.2.42" in app.element("home-ip")["label"]
        assert "5/6" in app.element("home-sites")["label"]
        app.click("tests")
        app.click("test-tab-1")
        assert "504" in app.wait_visible("test-detail-4")["label"]
        app.click("test-tab-2")
        app.click("clear-tests")
        app.click("cancel-clear-tests")
        assert saved.is_file() and "20/200" in app.element("test-summary")["label"]
        app.click("clear-tests")
        app.click("confirm-clear-tests")
        app.element("history-entry-0", False)
        app.element("test-summary", False)
        app.element("copy-ip", False)
        assert not saved.exists()
    with Driver(home, language, output, executable) as app:
        app.wait_visible("copy-port")
        app.click("tests")
        assert "13" in app.wait_visible("test-summary")["label"]
        for control in ("copy-ip", "ip-info", "test-detail-0", "test-issues"):
            app.element(control, False)
        app.click("test-tab-1")
        app.element("test-detail-4", False)
        assert not saved.exists()
    assert len(server.paths) == offset, server.paths[offset:]
    print("Verified last results, IP privacy, retest, replacement and clearing across four launches.")


def dashboard_loopback(home, language, output, executable, server, profile, *, diagnostics=False):
    """Test the cards through a fresh local core. Never probe default sites or a public IP."""
    with executable.open("rb") as binary, mmap.mmap(binary.fileno(), 0, access=mmap.ACCESS_READ) as image:
        if image.find(IP_FIXTURE) < 0:
            raise RuntimeError("Dashboard IP checks require the offline IP lookup fixture")
        if diagnostics and image.find(MEDIA_FIXTURE) < 0:
            raise RuntimeError("Diagnostics require a debug driver with an offline media fixture")
    home.mkdir(mode=0o700)
    names = ("Apple", "Baidu", "Cloudflare", "GitHub", "Google", "YouTube")
    paths = [f"/diagnostics/{i}" for i in range(len(names))]
    if diagnostics:
        server.probe_delays = dict(zip(paths, (.030, .160, .054, .087, .005, .240)))
    sites = [dict(id=f"s{i}", name=name, url=f"http://{LOCAL}:{server.server_port}{paths[i]}")
             for i, name in enumerate(names)]
    with socket.socket() as listener:
        listener.bind((LOCAL, 0))
        port = listener.getsockname()[1]
    prefs = dict(start_core=True, auto_restart=False, auto_check_update=False,
                 check_app_on_launch=False, hotkeys_enabled=False, backup_on_change=False,
                 test_sites=sites, home_ip=True, home_sites=True, home_system=True,
                 show_memory=True, hide_public_ip=False)
    seed = dict(format=1, profiles=[profile], active=profile["id"], preferences=prefs,
                network=dict(mixed_port=port, allow_lan=False, tun=False, dns_enabled=False))
    (home / "state.json").write_text(json.dumps(seed))
    with Driver(home, language, output, executable) as app:
        app.wait_visible("copy-port")
        app.click("home-ip")
        deadline = time.monotonic() + 6
        while True:
            app.run("wait 100")
            location = app.element("home-ip")["label"]
            if "192.0.2.42" in location:
                break
            assert time.monotonic() < deadline, location
        assert location.count("🇯🇵") == 1 and "Kanto · Tokyo" in location, location
        if sys.platform == "darwin" and language == "zh-CN":
            assert "🇯🇵 日本 · Kanto · Tokyo" in location, location
        app.click("tests")
        app.wait_visible("ip-info")
        app.shot("diagnostics-ip-location")
        app.click("home")
        app.run("wait 250")
        app.click("home-ip-visibility")
        app.run("wait 400")
        assert app.preferences()["hide_public_ip"]
        hidden = app.element("home-ip")["label"]
        for secret in ("192.0.2.42", "🇯🇵", "Japan", "日本", "Tokyo", "Kanto", "64512", "Example Network"):
            assert secret not in hidden, hidden
        app.click("tests")
        app.run("wait 250")
        app.element("copy-ip", False)
        app.element("ip-info", False)
        app.click("home")
        app.run("wait 250")
        app.click("home-ip-visibility")
        app.run("wait 400")
        assert app.element("home-ip")["label"] == location
        assert app.preferences()["test_sites"] == sites
        system = app.element("home-system")["label"]
        assert "Mihomo" in system and system.count(f"{LOCAL}:{port}") == 1, system
        preview = app.element("home-sites")["label"]
        assert all(name in preview for name in names), preview
        for failed, expected in ((None, "6/6"), (paths[4], "5/6")):
            server.failed_probe = failed
            offset = len(server.paths)
            app.click("home-sites")
            deadline = time.monotonic() + 8
            while True:
                app.run("wait 100")
                label = app.element("home-sites")["label"]
                if expected in label:
                    break
                assert time.monotonic() < deadline, label
            assert sorted(server.paths[offset:]) == paths, server.paths[offset:]
            assert all(name in label for name in names), label
            assert not failed or "504" in label, label
            if not failed:
                app.shot("dashboard-sites-complete")
                app.run("resize 820 560")
                app.run("wait 250")
                app.run("scroll 440 328 0 -380")
                app.run("wait 250")
            else:
                app.shot("dashboard-sites-failure-narrow")
        if diagnostics:
            previous = diagnostics_page(app, server, paths)
    if diagnostics:
        diagnostics_restart(home, language, output, executable, server, paths, previous)


def cancel_settings(app):
    app.click("settings")
    app.click("section-4")
    before = app.preferences()
    app.click("hotkeys")
    app.run("wait 350")
    first = "record-open_or_close_dashboard"
    second = "record-clash_mode_rule"

    def spacing():
        # Inline warnings are plain text; the first warning pushes row two
        # down even if the scroll offset or the modal's origin changes.
        return app.element(second)["bounds"]["y"] - app.element(first)["bounds"]["y"]

    app.click(first)
    app.run("key ctrl-alt-p")
    assert app.element(first)["label"].endswith("Ctrl+Alt+P")
    gap = spacing()
    app.click(second)
    app.run("key ctrl-alt-p")
    app.shot("hotkey-conflict")
    assert app.element(second)["label"].endswith("Ctrl+Alt+P")
    assert spacing() > gap + 5
    app.click("clear-clash_mode_rule")
    app.run("wait 200")
    assert abs(spacing() - gap) < 2
    app.click(first)
    assert not app.element(first)["label"].endswith("Ctrl+Alt+P")
    app.run("key escape")
    assert app.element(first)["label"].endswith("Ctrl+Alt+P")
    # A reserved window shortcut must become a conflict, never close the app.
    app.click(second)
    app.run("key cmd-w" if sys.platform == "darwin" else "key ctrl-w")
    assert app.element(second)["label"].endswith("Super+W" if sys.platform == "darwin" else "Ctrl+W")
    app.click("clear-clash_mode_rule")
    app.cancel()
    assert app.preferences() == before

    app.click("section-1")
    network = json.loads(app.state.read_text())["network"]
    assert not network["tun"] and not network["dns_enabled"]
    for key, choice in (("tun-config", "stack"), ("dns", "enhanced-mode")):
        app.click(key)
        app.shot(f"form-{key}")
        assert app.element(f"{choice}-0")["selected"]
        app.click(f"{choice}-1")
        assert app.element(f"{choice}-1")["selected"]
        app.cancel()
        assert json.loads(app.state.read_text())["network"] == network


def port_forwarding(app, sink):
    """Exercise the forwarding editor and reach only the disposable echo server."""
    def network():
        return json.loads(app.state.read_text())["network"]

    previous = network()
    assert not previous.get("forwards") and not previous["allow_lan"] and not previous["tun"]
    app.run("key cmd-f" if sys.platform == "darwin" else "key ctrl-f")
    app.run("type port forwarding")
    app.wait_visible("forward-add")
    with socket.socket() as reserved:
        reserved.bind((LOCAL, 0))
        reserved.listen()
        local = reserved.getsockname()[1]
        dest = sink.server_address[1]
        app.click("forward-add")
        app.run("wait 320")
        assert app.element("forward-protocol-0")["selected"]
        app.element("choice-hint-1", False)
        for protocol in (1, 2, 0):
            app.click(f"forward-protocol-{protocol}")
            assert app.element(f"forward-protocol-{protocol}")["selected"]
            if sys.platform == "darwin" and protocol:
                hint = app.wait_visible("choice-hint-1")["label"]
                assert all(label in hint for label in ("VLESS", "Shadowsocks", "IPv6"))
                if protocol == 1:
                    app.shot("forward-udp")
            else:
                app.element("choice-hint-1", False)
        port, host, target, proxy = app.fields()
        picker = app.element("forward-picker")
        rtl = app.output.name in ("ar", "fa")
        assert (picker["bounds"]["x"] < proxy["bounds"]["x"]) == rtl
        for field, value in zip((port, host, target, proxy), (local, "bad/host", dest, "Manual")):
            app.replace(field, str(value))
        app.click("forward-picker")
        app.run("type missing-policy")
        app.run("key enter")
        assert len(app.fields()) == 5
        app.run("key escape")
        assert app.fields()[3]["value"] == "Manual"
        app.click("forward-picker")
        app.run("type lAb")
        app.shot("forward-policy-search")
        assert app.element("forward-option-0")["label"] == "Lab"
        app.click("forward-option-0")
        assert app.fields()[3]["value"] == "Lab"
        app.click("forward-picker")
        app.click("forward-option-0")
        assert not app.fields()[3]["value"]
        app.click("forward-picker")
        app.run("key down")
        app.run("key enter")
        assert [f["value"] for f in app.fields()] == [str(local), "bad/host", str(dest), "DIRECT"]
        assert network() == previous
        app.click("submit")
        app.wait_visible("dialog-error")
        assert network() == previous
        app.replace(host, LOCAL)
        app.shot("forward-edit")
        app.save()
        draft = dict(enabled=False, protocol="tcp", local_port=local, target_host=LOCAL,
                     target_port=dest, proxy="DIRECT")
        assert network() == dict(previous, forwards=[draft])
        assert not app.element("forward-toggle-0")["checked"]
        app.click("forward-toggle-0")
        app.run("wait 320")
        app.click("submit")
        app.wait_visible("dialog-error")
        app.shot("forward-conflict")
        app.cancel()
        assert network() == dict(previous, forwards=[draft])
    app.click("forward-edit-0")
    app.run("wait 320")
    assert [f["value"] for f in app.fields()] == [str(local), LOCAL, str(dest), "DIRECT"]
    app.cancel()
    app.click("forward-toggle-0")
    app.shot("forward-enable")
    app.cancel()
    assert not app.element("forward-toggle-0")["checked"]
    app.click("forward-toggle-0")
    app.run("wait 320")
    app.save()
    assert app.element("forward-toggle-0")["checked"]
    assert network() == dict(previous, forwards=[dict(draft, enabled=True)])
    with socket.create_connection((LOCAL, local), timeout=3) as stream:
        stream.sendall(struct.pack("!II", 4, 12) + b"test")
        assert read_exact(stream, 12) == bytes(12)
    app.run("resize 820 560")
    app.shot("forward-list-narrow")
    if sys.platform == "darwin":
        # Replacing the live TCP listener with direct IPv4 UDP must fail
        # before disturbing the original listener or committing the edit.
        app.click("forward-edit-0")
        app.run("wait 320")
        app.click("forward-protocol-2")
        app.wait_visible("choice-hint-1")
        app.shot("forward-udp-narrow")
        app.click("submit")
        message = app.wait_visible("dialog-error")["label"]
        assert "macOS" in message and "IPv6" in message
        app.shot("forward-udp-rejected")
        app.cancel()
        assert network() == dict(previous, forwards=[dict(draft, enabled=True)])
        with socket.create_connection((LOCAL, local), timeout=3) as stream:
            stream.sendall(struct.pack("!II", 4, 12) + b"test")
            assert read_exact(stream, 12) == bytes(12)
    app.click("forward-edit-0")
    app.run("wait 320")
    app.run("scroll 410 300 0 -380")
    app.wait_visible("forward-picker")
    app.click("forward-picker")
    app.shot("forward-policy-narrow")
    assert app.element("forward-option-1")["selected"]
    assert app.element("forward-option-2")["label"] == "REJECT"
    app.click("forward-option-2")
    assert app.fields()[3]["value"] == "REJECT"
    app.cancel()
    assert network() == dict(previous, forwards=[dict(draft, enabled=True)])
    app.click("forward-toggle-0")
    app.shot("forward-pause-narrow")
    app.save()
    assert not app.element("forward-toggle-0")["checked"]
    with socket.socket() as probe:
        probe.settimeout(1)
        assert probe.connect_ex((LOCAL, local)) != 0
    app.click("forward-delete-0")
    app.run("wait 320")
    app.cancel()
    assert network() == dict(previous, forwards=[draft])
    app.click("forward-delete-0")
    app.run("wait 320")
    app.save()
    assert network() == previous
    app.element("forward-edit-0", False)
    app.click("clear-query")
    app.run("resize 1192 770")
    app.run("wait 320")


def forwarding_lifecycle(language):
    """Run only synthetic loopback forwarding checks across two native launches."""
    parent = ROOT / "target" / "ui"
    parent.mkdir(parents=True, exist_ok=True)
    output = Path(tempfile.mkdtemp(prefix=f"forwarding-{language}-", dir=parent))
    print(f"Forwarding screenshots: {output.relative_to(ROOT)}", flush=True)

    def search(app, query):
        mod = "cmd" if sys.platform == "darwin" else "ctrl"
        app.run(f"key {mod}-f")
        app.run(f"key {mod}-a")
        app.run(f"type {query}")
        app.run("wait 200")

    def core(app, running):
        deadline = time.monotonic() + 12
        while app.element("run")["checked"] != running:
            assert time.monotonic() < deadline, f"Expected core running={running}"
            app.run("wait 150")
        app.dismiss()

    def closed(port):
        # Binding proves the port is free without sending data to an unknown listener.
        with socket.socket() as probe:
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            probe.bind((LOCAL, port))
            probe.listen()

    def echo(port):
        with socket.create_connection((LOCAL, port), timeout=3) as stream:
            stream.sendall(struct.pack("!II", 4, 12) + b"test")
            assert read_exact(stream, 12) == bytes(12)

    def confirm(app, key):
        app.click(key)
        app.run("wait 320")
        app.save()

    with (tempfile.TemporaryDirectory(dir=output) as temp,
          socketserver.ThreadingTCPServer((LOCAL, 0), Echo) as sink):
        home = Path(temp) / "home"
        home.mkdir(mode=0o700)
        executable = Path(temp) / DEFAULT_BINARY.name
        shutil.copy(BINARY, executable)
        state = home / "state.json"
        profile = dict(id=str(uuid.uuid4()), name="Loopback", source=None, updated=int(time.time()),
                       yaml=(ROOT / "assets/local.yaml").read_text())
        with socket.socket() as mixed, socket.socket() as first, socket.socket() as second:
            for sock in (mixed, first, second):
                sock.bind((LOCAL, 0))
                sock.listen()
            mixed_port, a, b = (sock.getsockname()[1] for sock in (mixed, first, second))
        state.write_text(json.dumps(dict(
            format=1, profiles=[profile], active=profile["id"],
            network=dict(mixed_port=mixed_port, allow_lan=False, tun=False),
            preferences=dict(start_core=True, check_app_on_launch=False, auto_check_update=False))))
        dest = sink.server_address[1]
        draft = dict(enabled=False, protocol="tcp", local_port=a, target_host=LOCAL,
                     target_port=dest, proxy="DIRECT")
        other = dict(draft, local_port=b, proxy="Route")

        def check(*expected):
            network = json.loads(state.read_text())["network"]
            assert network["forwards"] == list(expected), network["forwards"]
            assert not network["tun"] and not network["allow_lan"]

        sink.daemon_threads = True
        threading.Thread(target=sink.serve_forever, daemon=True).start()
        try:
            with Driver(home, language, output, executable) as app:
                app.click("settings")
                app.click("section-2")
                core(app, True)
                app.click("run")
                core(app, False)
                search(app, "port forwarding")
                for item in (draft, other):
                    app.click("forward-add")
                    app.run("wait 320")
                    port, host, target, proxy = app.fields()
                    app.replace(port, str(item["local_port"]))
                    app.replace(host, LOCAL)
                    app.replace(target, str(dest))
                    app.click("forward-picker")
                    assert app.element("forward-option-1")["label"] == "DIRECT"
                    assert app.element("forward-option-2")["label"] == "REJECT"
                    app.element("forward-option-3", False)
                    app.run("type Route")
                    app.element("forward-option-0", False)
                    app.run("key escape")
                    app.replace(proxy, item["proxy"])
                    assert app.fields()[3]["value"] == item["proxy"]
                    if item is other:
                        app.shot("manual-stopped")
                    app.save()
                check(draft, other)
                app.click("clear-query")
                app.click("section-2")
                core(app, False)
                app.click("run")
                core(app, True)
                search(app, "port forwarding")
                check(draft, other)
                for i, port in enumerate((a, b)):
                    assert not app.element(f"forward-toggle-{i}")["checked"]
                    closed(port)
                confirm(app, "forward-toggle-0")
                confirm(app, "forward-toggle-1")
                active = dict(draft, enabled=True)
                check(active, dict(other, enabled=True))
                echo(a)
                echo(b)
                app.shot("both-active")
                search(app, f"{LOCAL}:{b}")
                app.element("forward-delete-0", False)
                assert f"{LOCAL}:{b}" in app.element("forward-delete-1")["label"]
                app.shot("filtered-second")
                confirm(app, "forward-delete-1")
                check(active)
                closed(b)
                echo(a)
                search(app, "port forwarding")
                app.element("forward-toggle-1", False)
                assert app.element("forward-toggle-0")["checked"]
                confirm(app, "forward-toggle-0")
                check(draft)
                closed(a)
            with Driver(home, language, output, executable) as app:
                app.click("settings")
                app.click("section-2")
                core(app, True)
                search(app, "port forwarding")
                check(draft)
                assert not app.element("forward-toggle-0")["checked"]
                app.element("forward-toggle-1", False)
                closed(a)
                closed(b)
                app.shot("paused-after-relaunch")
        finally:
            sink.shutdown()
    print("Native forwarding lifecycle passed.")


def batch_profiles(app):
    before = json.loads(app.state.read_text())
    assert len(before["profiles"]) == 2 and before["profiles"][1]["id"] == before["active"]
    app.click("profile-manage")
    app.element("profile-select-1", False)
    app.element("profile-delete-selected", False)
    app.click("profile-select-0")
    app.element("profile-delete-selected")
    app.click("profile-select-0")
    app.element("profile-delete-selected", False)
    app.click("profile-select-all")
    assert app.element("profile-delete-selected")["label"].endswith("(1)")
    app.click("profile-delete-selected")
    app.shot("batch-confirm")
    app.element("submit")
    app.cancel()
    app.click("profile-selection-cancel")
    app.element("profile-select-0", False)
    app.element("profile-delete-selected", False)
    app.element("profile-manage")
    after = json.loads(app.state.read_text())
    assert after["profiles"] == before["profiles"] and after["active"] == before["active"]


def rule_library(app, server):
    initial = json.loads(app.state.read_text())
    original = initial["profiles"][1]
    assert original["id"] == initial["active"]
    assert original["source"]["url"] == f"http://{LOCAL}:{server.server_port}/profile"
    assert original["yaml"].encode() == server.profile

    def profile():
        state = json.loads(app.state.read_text())
        assert state["active"] == original["id"]
        assert state["profiles"][0] == initial["profiles"][0]
        current = state["profiles"][1]
        assert current["id"] == original["id"] and current["yaml"] == original["yaml"]
        return current

    def confirm(action):
        app.click(f"library-{action}")
        app.run("wait 350")
        app.element("submit")
        app.save()
        app.wait_visible("library-category-1")

    app.click("rules")
    app.click("rule-tab-2")
    assert app.element("rule-tab-2")["selected"]
    app.click("library-category-2")
    app.element("library-github", False)
    app.click("library-category-3")
    app.element("library-gitlab")
    app.run("key cmd-f" if sys.platform == "darwin" else "key ctrl-f")
    app.run("type github")
    app.shot("library-search")
    app.element("library-gitlab", False)
    assert app.element("library-github")["label"] == "GitHub"
    app.click("library-github")
    app.wait_visible("library-policies")
    app.element("library-apply", False)
    app.click("library-back")
    app.click("clear-query")
    app.click("library-github")
    app.wait_visible("library-policies")
    app.click("library-policies")
    assert app.wait_visible("library-policy-2")["label"] == "Route"
    app.click("library-policy-2")
    assert app.element("library-policies")["label"] == "Route"
    app.click("library-placement-1")
    assert app.element("library-placement-1")["selected"]
    assert app.element("library-route-0")["selected"]
    app.shot("library-policy")
    # Only this source has an offline driver fixture. Discard a late result
    # before retrying; a cancelled request must never make Apply available.
    app.click("library-download")
    app.click("library-cancel")
    app.run("wait 650")
    app.element("library-download")
    app.element("library-copy-digest", False)
    app.element("library-apply", False)
    app.click("library-download")
    app.wait_visible("library-apply")
    app.element("library-copy-digest")
    app.shot("library-preview")
    app.click("library-apply")
    app.shot("library-confirm")
    app.cancel()
    assert profile() == original
    confirm("apply")
    binding, = profile()["rule_library"]
    assert binding["enabled"] and binding["target"] == "Route" and binding["placement"] == "first"
    snapshot = binding["snapshot"]
    assert snapshot["source"] == "github"
    assert snapshot["body"].encode() == RULE_FIXTURE
    assert hashlib.sha256(RULE_FIXTURE).hexdigest() == snapshot["sha256"]
    app.click("library-category-1")
    app.shot("library-installed")
    app.element("library-github")

    app.click("profiles")
    count = server.count
    app.click("update-1")
    deadline = time.monotonic() + 12
    while profile()["source"]["usage"] == original["source"]["usage"] and time.monotonic() < deadline:
        app.run("wait 150")
    app.dismiss()
    refreshed = profile()
    assert server.count == count + 1 and server.paths == ["/profile"] * server.count
    assert refreshed["source"]["usage"]["download"] > original["source"]["usage"]["download"]
    assert refreshed["rule_library"] == [binding]

    app.click("rules")
    app.click("rule-tab-2")
    app.click("library-category-1")
    for action, enabled in (("disable", False), ("apply", True), ("remove", None)):
        app.click("library-github")
        app.wait_visible("library-apply")
        app.element("library-copy-digest")
        app.element("library-disable", action != "apply")
        if action == "apply":
            app.shot("library-disabled")
        confirm(action)
        expected = [] if enabled is None else [dict(binding, enabled=enabled)]
        assert profile().get("rule_library", []) == expected
    app.element("library-github", False)
    app.click("library-category-0")
    app.click("rule-tab-0")


def smoke(app, server, sink, seconds, themes, narrow, extended=False):
    import_retry(app, server)
    state = json.loads(app.state.read_text())
    assert state["profiles"][-1]["id"] == state["active"]
    source = state["profiles"][-1]["source"]
    assert source["usage"]["total"] == 100 * 2**30
    assert source["interval"] == 360 and source["refreshed"] > 0
    assert app.preferences()["design_theme"] == "mouve"
    assert not state["network"]["tun"] and not state["network"]["allow_lan"]
    app.click("profiles")
    app.shot("subscription")
    app.click("website-1")
    app.shot("website")
    app.close_modal()
    app.click("expand-1")
    app.shot("actions")
    app.click("share")
    app.shot("masked")
    app.click("share-reveal")
    app.element("share-reveal", False)
    app.element("share-hide")
    app.click("share-hide")
    app.element("share-copy", False)
    app.click("share-reveal")
    app.element("share-copy")
    app.close_modal()
    app.element("share-close", False)
    app.click("expand-1")
    app.run("wait 170")
    app.click("structured")
    app.shot("editor", 550)
    app.element("structured-add")
    app.close_modal()
    app.element("structured-close", False)
    server.fail = True
    app.click("update-1")
    app.run("wait 600")
    app.dismiss()
    app.shot("retry")
    assert server.count == 4 and json.loads(app.state.read_text())["profiles"][-1]["source"] == source
    server.fail = False
    app.click("update-all")
    app.run("wait 1200")
    app.dismiss()
    refreshed = json.loads(app.state.read_text())["profiles"][-1]["source"]
    assert server.count == 5 and refreshed["refreshed"] > source["refreshed"]
    assert refreshed["usage"]["download"] > source["usage"]["download"]
    if extended:
        batch_profiles(app)
        cancel_settings(app)
        port_forwarding(app, sink)
        rule_library(app, server)
    sites(app, source["url"])
    app.appearance()
    app.shot("appearance")
    transparency(app)
    if themes:
        for i, theme in enumerate(THEMES):
            app.click(f"theme-{i}")
            app.shot(f"picker-{theme}")
            assert app.preferences()["design_theme"] == theme, theme
            assert app.element(f"theme-{i}")["selected"]
        for key in ("vibrant-palette", "window-blur"):
            field = key.replace("-", "_")
            before = app.preferences()[field]
            app.click(key)
            app.run("wait 350")
            assert app.preferences()[field] != before
            app.click(key)
            app.run("wait 350")
            assert app.preferences()[field] == before
    app.click("home")
    app.run("wait 350")
    mixed = state["network"]["mixed_port"]
    runtime = (app.state.parent / "runtime" / "config.yaml").read_text()
    assert re.search(rf"^mixed-port:\s*{mixed}\s*$", runtime, re.MULTILINE)
    if extended:
        quick_groups(app)
        dashboard_cards(app, server)
    with traffic(mixed, sink.server_address[1]):
        app.shot("mouve", seconds * 1000)
        sidebar(app, False)
        app.click("collapse")
        app.shot("collapsed")
        sidebar(app, True)
        app.click("about-app")
        app.wait_visible("check-version")
        app.close_modal()
        app.click("collapse")
        app.run("wait 320")
        for key in PAGES:
            app.click(key)
            app.shot(key)
            assert app.element(key)["selected"], key
            if extended and key == "connections":
                overview(app)
            if key == "traffic":
                traffic_statistics(app)
        app.appearance()
        app.click("theme-7")
        app.click("home")
        app.shot("glass")
        app.appearance()
        app.click("theme-8")
        app.click("appearance-light")
        app.click("home")
        app.shot("light")
        app.appearance()
        app.click("appearance-dark")
        if narrow:
            app.run("resize 820 560")
            app.shot("narrow-appearance")
            for key in PAGES:
                app.click(key)
                app.shot(f"narrow-{key}")
                assert app.element(key)["selected"], key
            sidebar(app, False)
            sidebar_shortcuts(app)
            about(app, "narrow-")
    app.click("logs")
    app.click("pause-logs")
    app.run("wait 400")
    assert app.preferences()["log_paused"]


def recover_stopped(home, language, output, executable):
    state = home / "state.json"
    data = json.loads(state.read_text())
    data["preferences"]["start_core"] = False
    state.write_text(json.dumps(data))
    slots = home / "core-updates"
    slots.mkdir(mode=0o700, exist_ok=True)
    selection = slots / "selection.json"
    selection.write_bytes(b"truncated")
    selection.chmod(0o600)
    with Driver(home, language, output, executable) as app:
        app.click("settings")
        app.click("section-2")
        assert not app.element("run")["checked"]
        app.click("reset-core")
        app.shot("core-recovery")
        app.click("cancel")
        app.run("wait 320")
        assert selection.read_bytes() == b"truncated"
        app.click("reset-core")
        app.run("wait 320")
        app.save()
        assert json.loads(selection.read_bytes())["current"] == "Bundled"
        assert not app.element("run")["checked"]
        app.element("reset-core", False)
        assert json.loads(state.read_text())["profiles"] == data["profiles"]


def preview_progress(app, previous=0):
    """The driven fixture advances 512 KiB per percent, sampled on desktop ticks."""
    deadline = time.monotonic() + 4
    while True:
        label = app.wait_visible("download-progress")["label"]
        match = re.fullmatch(r"(\d+)% · ([\d.]+) MB / 50\.0 MB", label)
        if match and int(match[1]) > previous:
            percent = int(match[1])
            assert percent < 100 and float(match[2]) == percent / 2, label
            print(label, flush=True)
            return percent
        assert time.monotonic() < deadline, (previous, label)
        app.run("wait 100")


def preview_transfer(app, tr, check_action):
    current = app_version()
    family, patch = current.rsplit(".", 1)
    upcoming = f"{family}.{int(patch) + 1}"
    assert app.element("about-app")["label"].endswith(current)
    app.click("about-app")
    app.wait_visible("check-version")
    app.click("check-version")
    app.wait_visible("download-app")
    offer = tr("Update available") + " " + upcoming
    assert app.element("app-update-status")["label"] == offer
    app.save()
    app.element("app-update-status", False)
    # NEW is decorative. Check the accessible summary on its sidebar button.
    assert app.element("about-app")["label"].endswith(" · " + offer)
    app.run("wait 500")
    app.shot("sidebar-new")
    app.run("resize 820 560")
    app.shot("sidebar-new-compact")
    assert app.element("about-app")["label"].endswith(" · " + offer)
    app.run("resize 1192 770")
    app.click("about-app")
    app.wait_visible("download-app")
    app.shot("update-available")
    app.click("download-app")
    preview_progress(app)
    app.shot("download")
    app.click("cancel-app")
    app.wait_visible("download-app")
    app.element("download-progress", False)
    app.element("cancel-app", False)
    app.click("download-app")
    started = preview_progress(app)
    app.click("background-app")
    notice = app.wait_visible("show-app-download")
    assert notice["label"] == f"JetClash {upcoming} · " + tr("Downloading…")
    app.element("background-app", False)
    app.element("cancel-app")
    background = preview_progress(app, started)
    app.shot("background")
    app.click("show-app-download")
    app.wait_visible("background-app")
    app.element("show-app-download", False)
    preview_progress(app, background)
    app.shot("reopened")
    app.click("background-app")
    app.wait_visible("dismiss-app")
    app.click("dismiss-app")
    app.shot("dismissed")
    manual = sys.platform == "win32"
    action = "show-app-zip" if manual else "install-app"
    for key in ("show-app-download", "download-progress", "cancel-app", "dismiss-app", action):
        app.element(key, False)
    # Completion must bring back the notice without another download request.
    install = app.wait_visible(action, timeout=16)
    check_action(install, "Show in folder" if manual else "Install and restart")
    app.element("install-app" if manual else "show-app-zip", False)
    app.element("dismiss-app")
    app.element("app-update-status", False)
    app.shot("ready-notice")
    app.click("dismiss-app")
    app.click("about-app")
    app.wait_visible(action)
    app.element("download-app", False)
    app.shot("ready-dialog")
    check_action(app.wait_visible("discard-app"), "Dismiss" if manual else "Discard download")
    app.click("discard-app")
    app.wait_visible("download-app")
    app.element(action, False)
    app.element("discard-app", False)
    app.click("recheck-app")
    app.wait_visible("download-app")
    assert app.element("app-update-status")["label"] == offer


def app_update_only(language, output):
    output.mkdir(parents=True, exist_ok=True)
    print(f"Offline update screenshots: {output.relative_to(ROOT)}", flush=True)
    translations = {}
    if language != "en":
        translations = json.loads((ROOT / f"crates/i18n/locales/{language}.json").read_text())

    def tr(key):
        return translations.get(key, key)

    def check_action(button, key):
        assert button["label"] == tr(key), (key, button["label"])

    with tempfile.TemporaryDirectory(dir=output) as temp:
        home = Path(temp)
        local = dict(id=str(uuid.uuid4()), name="Offline", source=None, updated=0,
                     yaml=(ROOT / "assets/local.yaml").read_text())
        seed = dict(format=1, profiles=[local], active=local["id"],
                    network=dict(allow_lan=False, tun=False, dns_enabled=False),
                    preferences=dict(start_core=False, auto_restart=False, hotkeys_enabled=False,
                                     check_app_on_launch=False, auto_check_update=False,
                                     home_ip=True, hide_public_ip=False, test_sites=[]))
        (home / "state.json").write_text(json.dumps(seed))
        with Driver(home, language, output, preview_update=True) as app:
            check_action(app.element("home-ip-visibility"), "Hide public IP")
            app.click("home-ip-visibility")
            app.shot("ip-hidden")
            hidden = app.element("home-ip-visibility")
            check_action(hidden, "Show public IP")
            assert app.preferences()["hide_public_ip"]
        with Driver(home, language, output, preview_update=True) as app:
            assert app.preferences()["hide_public_ip"] and not app.preferences()["start_core"]
            assert app.element("home-ip-visibility")["label"] == hidden["label"]
            app.shot("ip-relaunched")
            preview_transfer(app, tr, check_action)
    print("Offline app update and public IP visibility passed.")


def profiles_only(language, output):
    class Feeds(Profiles):
        def do_GET(self):
            self.server.requests.append(self.path)
            if self.path == "/studio" and self.server.unavailable:
                self.send_error(503)
                return
            self.server.ready.wait(6)
            self.path = "/profile"
            super().do_GET()

    def position(app, index):
        return app.element(f"expand-{index}")["bounds"]["y"]

    with (tempfile.TemporaryDirectory(dir=output) as temp,
          FixtureServer((LOCAL, 0), Feeds) as server):
        home = Path(temp)
        server.count, server.paths, server.requests = 0, [], []
        server.profile = (ROOT / "assets/local.yaml").read_bytes()
        server.fail, server.unavailable = False, True
        server.ready = threading.Event()
        server.ready.set()
        now = int(time.time())
        profiles = []
        for name in ("Local", "Studio", "Travel"):
            source = None if not profiles else dict(
                url=f"http://{LOCAL}:{server.server_port}/{name.lower()}", interval=0, timeout_secs=10,
                refreshed=now - 300, usage=dict(upload=0, download=704 * 2**30 // 10,
                                                total=200 * 2**30, expire=now + 2 * 86400))
            profiles.append(dict(id=str(uuid.uuid4()), name=name, updated=now - 7200,
                                 yaml=server.profile.decode(), source=source))
        seed = dict(format=1, profiles=profiles, active=profiles[1]["id"],
                    network=dict(allow_lan=False, tun=False, dns_enabled=False),
                    preferences=dict(start_core=False, auto_restart=False, hotkeys_enabled=False,
                                     check_app_on_launch=False, auto_check_update=False,
                                     home_ip=False, home_sites=False, test_sites=[]))
        state = home / "state.json"
        state.write_text(json.dumps(seed))
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            with Driver(home, language, output) as app:
                app.click("profiles")
                app.wait_visible("unpin-1")
                assert position(app, 1) < position(app, 0) < position(app, 2)
                app.click("profile-tools")
                app.element("edit-global")
                app.shot("profiles-pinned")
                app.click("profile-tools")
                app.click("update-all")
                app.wait_visible("retry-failed")
                assert app.element("driver-notice")["label"].count("1") == 2
                assert server.requests == ["/travel", "/studio"]
                saved = json.loads(state.read_text())["profiles"][1]
                assert saved["source"]["usage"] == profiles[1]["source"]["usage"]
                app.dismiss()
                app.click("retry-via-1")
                app.element("refresh-direct")
                app.shot("profiles-retry")
                app.click("retry-via-1")
                server.unavailable = False
                app.click("retry-failed")
                app.wait_visible("update-all")
                app.element("retry-via-1", False)
                app.element("retry-failed", False)
                assert server.requests == ["/travel", "/studio", "/studio"]
                app.dismiss()
                app.run("key cmd-f" if sys.platform == "darwin" else "key ctrl-f")
                app.run("type Travel")
                app.run("wait 200")
                app.element("expand-1", False)
                app.element("expand-2")
                server.ready.clear()
                app.run("key cmd-r" if sys.platform == "darwin" else "key ctrl-r")
                app.wait_visible("profiles-busy")
                app.element("update-all", False)
                server.ready.set()
                app.wait_visible("update-all")
                assert server.requests == ["/travel", "/studio", "/studio", "/travel"]
                app.dismiss()
                app.click("clear-query")
                app.click("activate-2")
                app.wait_visible("unpin-2")
                assert position(app, 2) < position(app, 0) < position(app, 1)
                app.click("unpin-2")
                app.run("wait 320")
                assert position(app, 0) < position(app, 1) < position(app, 2)
                app.element("unpin-2", False)
                # The handle appears only when the pointer is on this card.
                bounds = app.element("expand-2")["bounds"]
                app.run(f"move {bounds['x'] + 5} {bounds['y'] + 5}")
                app.wait_visible("profile-drag-2")
            with Driver(home, language, output) as app:
                app.click("profiles")
                app.wait_visible("expand-2")
                assert position(app, 0) < position(app, 1) < position(app, 2)
                assert not app.preferences()["pin_active_subscription"]
                stored = json.loads(state.read_text())["profiles"]
                assert [p["id"] for p in stored] == [p["id"] for p in profiles]
        finally:
            server.ready.set()
            server.shutdown()


def tray_menu_only(language, output):
    tr = {} if language == "en" else json.loads(
        (ROOT / f"crates/i18n/locales/{language}.json").read_text())
    more = tr.get("More actions", "More actions")
    show = tr.get("Show JetClash", "Show JetClash")
    modes = [tr.get(key, key) for key in ("Rule", "Global", "Direct")]

    def preview(app):
        app.run("wait 120")
        return app.wait_visible("tray-menu-preview")["label"].splitlines()

    def open_menu(app):
        app.click("settings")
        app.click("section-4")
        app.click("tray")
        app.run("wait 300")
        return preview(app)

    with tempfile.TemporaryDirectory(dir=output) as temp:
        home = Path(temp)
        local = dict(id=str(uuid.uuid4()), name="Offline", source=None, updated=0,
                     yaml=(ROOT / "assets/local.yaml").read_text())
        seed = dict(format=1, profiles=[local], active=local["id"],
                    network=dict(allow_lan=False, tun=False, dns_enabled=False),
                    preferences=dict(start_core=False, auto_restart=False, hotkeys_enabled=False,
                                     check_app_on_launch=False, auto_check_update=False,
                                     home_ip=False, home_sites=False, test_sites=[], tray_menu=[]))
        (home / "state.json").write_text(json.dumps(seed))
        with Driver(home, language, output) as app:
            initial = open_menu(app)
            assert show in initial and more in initial, initial
            assert app.element("event-0" if sys.platform == "darwin" else "event-1")["selected"]
            app.shot("tray-menu-default")
            app.click("groups-2")
            assert not app.element("menu-5-visible")["selected"]
            app.click("menu-5-visible")
            assert app.element("groups-0")["selected"]
            app.click("menu-3-visible")
            hidden = preview(app)
            assert more not in hidden and not any("Offline" in s for s in hidden), hidden
            app.click("flag-2")
            assert all(mode in preview(app) for mode in modes)
            app.cancel()
            assert app.preferences()["tray_menu"] == []
            app.click("tray")
            assert preview(app) == initial
            app.run("wait 240")
            origin = app.element("menu-3-drag")["bounds"]
            target = app.element("menu-2-drag")["bounds"]
            x = origin["x"] + origin["width"] / 2
            y = origin["y"] + origin["height"] / 2
            to_y = target["y"] + target["height"] / 2
            app.run(f"drag {x} {y} {x} {to_y} steps=12")
            assert "Offline" in preview(app)[1]
            app.click("menu-3-visible")
            assert not any("Offline" in s for s in preview(app))
            app.run("key space")
            assert "Offline" in preview(app)[1]
            app.run("key down")
            assert "Offline" in preview(app)[2]
            app.click("menu-2-down")
            app.click("menu-0-visible")
            app.click("flag-2")
            edited = preview(app)
            assert show not in edited and "Offline" in edited[0], edited
            assert edited[1:4] == modes, edited
            app.shot("tray-menu-draft")
            app.save()
            saved = app.preferences()
            assert saved["tray_menu"][:3] == ["separator", "profiles", "outbound_modes"]
            assert saved["tray_inline_outbound_modes"] and not saved.get("tray_event")

        with Driver(home, language, output) as app:
            assert open_menu(app) == edited
            app.click("menu-reset")
            assert more in preview(app)
            app.click("flag-2")
            assert preview(app) == initial
            app.run("resize 820 560")
            app.shot("tray-menu-narrow")
            app.save()
            assert app.preferences()["tray_menu"] == []
            assert not app.preferences()["tray_inline_outbound_modes"]
    print(f"Offline tray menu checks passed. Screenshots: {output.relative_to(ROOT)}")


def tray_icon_only(language, output):
    styles = ("fly_cat", "purple_jet", "paper_plane", "paw", "rocket", "cat")
    translations = {} if language == "en" else json.loads(
        (ROOT / f"crates/i18n/locales/{language}.json").read_text())
    title = "Menu bar icon" if sys.platform == "darwin" else "Tray icon"

    def desktop(app):
        app.click("settings")
        app.click("section-4")
        app.wait_visible("tray-icon-preview")

    def bar(app, labeled, speed):
        app.run("wait 220")
        sample = app.element("tray-status-sample", labeled or speed)
        sample = sample["label"] if sample else ""
        assert (translations.get("Rule", "Rule") in sample) == labeled
        assert ("↓" in sample and "↑" in sample) == speed
        prefs = app.preferences()
        assert prefs.get("tray_mode_label", False) == labeled and prefs.get("tray_speed", False) == speed

    def check(app, style):
        assert app.element("tray-icon-preview")["label"] == translations.get(title, title)
        for mode in ("Rule", "Global", "Direct"):
            assert app.element("tray-sample-" + mode.lower())["label"] == translations.get(mode, mode)
        for name in styles:
            key = "tray-style-" + name.replace("_", "-")
            assert app.element(key)["selected"] == (style == name), key
        for name in ("mono", "colored", "status"):
            app.element("tray-color-" + name, False)
        for key in ("tray-style-custom", "tray-icon-import", "tray-icon-remove"):
            app.element(key, False)
        deadline = time.monotonic() + 5
        while True:
            prefs = app.preferences()
            saved = prefs.get("tray_style"), prefs.get("tray_color")
            assert "tray_custom" not in prefs
            # Preserve legacy color data for a downgrade. It is no longer a choice.
            if saved == (style, "mono"):
                return
            assert time.monotonic() < deadline, (saved, style)
            app.run("wait 100")

    def dock(app, shown):
        if sys.platform != "darwin":
            app.element("dock", False)
            return
        app.wait_visible("dock")
        deadline = time.monotonic() + 5
        while app.preferences().get("show_in_dock", True) != shown:
            assert time.monotonic() < deadline, "Dock visibility was not saved"
            app.run("wait 100")

    with tempfile.TemporaryDirectory(dir=output) as temp:
        home = Path(temp)
        local = dict(id=str(uuid.uuid4()), name="Offline", source=None, updated=0,
                     yaml=(ROOT / "assets/local.yaml").read_text())
        seed = dict(format=1, profiles=[local], active=local["id"],
                    network=dict(allow_lan=False, tun=False, dns_enabled=False),
                    preferences=dict(start_core=False, auto_restart=False, hotkeys_enabled=False,
                                     check_app_on_launch=False, auto_check_update=False,
                                     home_ip=False, home_sites=False, test_sites=[],
                                     tray_style="fly_cat", tray_color="mono"))
        state = home / "state.json"
        state.write_text(json.dumps(seed))
        with Driver(home, language, output) as app:
            desktop(app)
            check(app, "fly_cat")
            dock(app, True)
            app.shot("tray-presets")
            if sys.platform == "darwin":
                app.click("dock")
                dock(app, False)
                bar(app, False, False)
                app.click("speed")
                bar(app, False, True)
                app.shot("tray-icon-and-speed")
                app.click("tray-mode-label")
                bar(app, True, True)
                app.shot("tray-mode-and-speed")
                app.click("speed")
                bar(app, True, False)
            for style in ("purple_jet", "fly_cat", "paper_plane", "paw", "rocket", "cat"):
                app.click("tray-style-" + style.replace("_", "-"))
                check(app, style)
                if style == "rocket":
                    app.shot("tray-rocket")
            assert json.loads(state.read_text())["network"]["mode"] == "rule"

        with Driver(home, language, output) as app:
            desktop(app)
            check(app, "cat")
            dock(app, False)
            if sys.platform == "darwin":
                app.click("dock")
                dock(app, True)
                bar(app, True, False)
                app.click("tray-mode-label")
                bar(app, False, False)
            app.shot("tray-cat-reopened")
            app.run("resize 820 560")
            app.click("tray-style-rocket")
            check(app, "rocket")
            app.shot("tray-rocket-narrow")

        with Driver(home, language, output) as app:
            desktop(app)
            check(app, "rocket")
            dock(app, True)
    print(f"Offline tray icon checks passed. Screenshots: {output.relative_to(ROOT)}")


def ai_lifecycle(home, language, output, executable, server):
    """Exercise the driven window and persisted AI results without public requests."""
    with executable.open("rb") as binary, mmap.mmap(binary.fileno(), 0, access=mmap.ACCESS_READ) as image:
        if image.find(AI_FIXTURE) < 0:
            raise RuntimeError("--ai-only requires the debug ui-driver with offline AI checks")
    with socket.socket() as listener:
        listener.bind((LOCAL, 0))
        port = listener.getsockname()[1]
    profile = dict(id=str(uuid.uuid4()), name="Fixture Network", source=None, updated=0,
                   yaml=server.profile.decode(), selected={"Route": "DIRECT"})
    prefs = dict(start_core=True, auto_restart=False, auto_check_update=False,
                 check_app_on_launch=False, hotkeys_enabled=False, backup_on_change=False,
                 auto_delay_minutes=0, test_url=f"http://{LOCAL}:{server.server_port}/unused",
                 test_sites=[], home_ip=True, home_sites=False, hide_public_ip=False)
    seed = dict(format=1, profiles=[profile], active=profile["id"], preferences=prefs,
                network=dict(mixed_port=port, allow_lan=False, tun=False, dns_enabled=False))
    (home / "state.json").write_text(json.dumps(seed))
    saved = home / "diagnostics-v1.json"
    private = ("192.0.2.", "Tokyo", "🇯🇵", "JP", "SG", "64512", "Example Network")

    def open_page(app):
        app.wait_visible("copy-port")
        app.click("tests")
        app.click("test-tab-3")
        app.wait_visible("ai-all")

    def reading(key):
        return app.wait_visible(f"ai-result-{key}")["label"]

    def search(query):
        app.run("key cmd-f" if sys.platform == "darwin" else "key ctrl-f")
        app.run(f"type {query}")
        app.wait_visible("clear-query")
        app.run("wait 200")

    def scores(label):
        # Keep a real zero distinct from the trailing zero in 100/100.
        return [int(n) for n in re.findall(r"(\d+)/100", label)]

    def check_health(risk):
        label = reading("reputation")
        assert scores(label) == [100 - risk, risk], label
        assert "IPQuery" in label
        app.wait_visible("ai-health-score")

    def check_hidden(risk=28):
        check_health(risk)
        for key in ("reputation", "dual-stack", "claude-region", "chatgpt-region"):
            # In a compact window the second service can be below the fold.
            # Its accessibility label must still be redacted.
            result = app.run(f"find id:ai-result-{key}")
            assert result["count"] == 1, key
            value = result["elements"][0]["label"]
            assert not any(secret in value for secret in private), value

    with Driver(home, language, output, executable) as app:
        open_page(app)
        app.element("ai-copy", False)
        app.element("ai-health-score", False)
        assert not scores(reading("reputation"))
        assert not saved.exists()
        app.shot("ai-initial")
        app.click("ai-all")
        app.wait_visible("ai-copy")
        baseline = reading("reputation")
        check_health(28)
        assert all(s in baseline for s in ("192.0.2.42", "Tokyo", "AS64512", "VPN", "Tor")), baseline
        assert "IPv4 JP" in reading("dual-stack") and "IPv6 SG" in reading("dual-stack")
        assert "HTTP 403" in reading("chatgpt-web") and "HTTP 200" in reading("claude-web")
        for slug in ("chatgpt", "claude"):
            assert "401" in reading(f"{slug}-api") and "302" in reading(f"{slug}-login")
            assert "192.0.2.42" in reading(f"{slug}-region")
        app.shot("ai-health")
        app.click("ai-result-chatgpt-web")
        app.shot("ai-http-detail")
        app.close_modal()
        app.click("ai-about")
        app.shot("ai-profile-detail")
        app.close_modal()
        search("HTTP 403")
        assert "HTTP 403" in reading("chatgpt-web")
        app.element("ai-result-claude-web", False)
        app.element("ai-result-reputation", False)
        app.shot("ai-search")
        app.click("clear-query")
        search("api.anthropic.com")
        app.wait_visible("ai-result-claude-api")
        app.element("ai-result-chatgpt-api", False)
        app.click("clear-query")
        app.click("ai-copy")
        report = app.wait_visible("driver-clipboard")["label"]
        assert scores(report) == [72], report
        assert all(s in report for s in ("Claude", "ChatGPT", "HTTP 401", "HTTP 403", "173 ms"))
        assert not any(s in report for s in (*private, LOCAL, "Fixture Network", "DIRECT", "127.0.0.1:")), report
        app.dismiss()
        app.click("ai-run-chatgpt-web")
        app.wait_visible("ai-busy-chatgpt-web")
        assert "403" in reading("chatgpt-web")
        app.element("ai-all", False)
        app.element("ai-service-ChatGPT", False)
        app.element("ai-service-Claude")
        app.shot("ai-retest", 100)
        app.wait_visible("ai-run-chatgpt-web")
        updated = reading("chatgpt-web")
        assert "HTTP 200" in updated and "HTTP 403" not in updated and baseline == reading("reputation")
        app.click("path-choice-1")
        app.element("ai-copy", False)
        app.click("ai-service-ChatGPT")
        app.wait_visible("ai-copy")
        assert "403" in reading("chatgpt-web")
        assert "HTTP 200" not in reading("claude-web") and not scores(reading("reputation"))
        app.element("ai-health-score", False)
        app.click("path-choice-0")
        assert reading("chatgpt-web") == updated
        app.click("test-ip-visibility")
        app.run("wait 400")
        assert app.preferences()["hide_public_ip"]
        check_hidden()
        app.shot("ai-hidden")
        search("Tokyo")
        app.element("ai-result-reputation", False)
        app.click("clear-query")
    snapshot = saved.read_bytes()
    assert len(json.loads(snapshot)) == 21 and b"192.0.2.42" in snapshot
    if os.name == "posix":
        assert saved.stat().st_mode & 0o077 == 0
    with Driver(home, language, output, executable) as app:
        open_page(app)
        check_hidden()
        assert reading("chatgpt-web") == updated and saved.read_bytes() == snapshot
        app.click("test-ip-visibility")
        assert reading("reputation") == baseline
        search("Tokyo")
        assert reading("reputation") == baseline
        app.click("clear-query")
        app.click("ai-run-reputation")
        app.wait_visible("ai-busy-reputation")
        assert reading("reputation") == baseline
        app.wait_visible("ai-run-reputation")
        check_health(0)
        assert reading("chatgpt-web") == updated
        app.click("ai-run-dual-stack")
        app.wait_visible("ai-busy-dual-stack")
        app.wait_visible("ai-run-dual-stack")
        assert "IPv6 JP" in reading("dual-stack")
        app.shot("ai-updated")
        app.run("resize 820 560")
        app.shot("ai-narrow")
        app.click("test-ip-visibility")
        check_hidden(0)
        app.shot("ai-narrow-hidden")
        app.click("test-ip-visibility")
        app.run("wait 400")
    with Driver(home, language, output, executable) as app:
        open_page(app)
        check_health(0)
        assert "IPv6 JP" in reading("dual-stack")
        assert reading("chatgpt-web") == updated
        app.click("test-tab-2")
        assert "21/200" in app.wait_visible("test-summary")["label"]
        for index in range(6):
            line = app.wait_visible(f"history-entry-{index}")["label"]
            assert len(line.splitlines()) == 1, line
        assert "IPv6 JP" in app.element("history-entry-0")["label"]
        assert "192.0.2.42" in app.element("history-entry-1")["label"]
        assert scores(app.element("history-entry-1")["label"]) == [100]
        app.shot("ai-history")
        app.click("history-entry-1")
        app.shot("ai-history-detail")
        app.close_modal()
        app.run("resize 820 560")
        app.shot("ai-history-narrow")
        app.run("resize 1192 770")
        app.run("wait 300")
        app.click("clear-tests")
        app.click("confirm-clear-tests")
        app.click("test-tab-3")
        app.element("ai-copy", False)
        assert not saved.exists()
    with Driver(home, language, output, executable) as app:
        open_page(app)
        app.element("ai-copy", False)
        assert "192.0.2." not in reading("reputation") and not saved.exists()
    assert not server.paths, server.paths
    print("Verified 15 AI checks, service scope, private report, rechecks, relaunches and clearing.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lang", choices="zh-CN en zh-TW ja ko de es ru id tr ar fa tt".split(), default="zh-CN")
    parser.add_argument("--seconds", type=int, default=6, help="Loopback history to collect, 1–70 seconds")
    parser.add_argument("--themes", action="store_true", help="Exercise all nine presets")
    parser.add_argument("--narrow", action="store_true", help="Also inspect pages at 820x560")
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--tray-icon-only", action="store_true",
                       help="Only test offline tray icon choices, previews and persistence")
    modes.add_argument("--tray-menu-only", action="store_true",
                       help="Only test offline tray menu customization and persistence")
    modes.add_argument("--profiles-only", action="store_true",
                       help="Only test profile ordering and loopback subscription refresh")
    modes.add_argument("--app-update-only", action="store_true",
                        help="Only exercise offline app updates and IP visibility across two launches")
    modes.add_argument("--traffic-only", action="store_true",
                       help="Only test the traffic page against named loopback destinations")
    modes.add_argument("--diagnostics-only", action="store_true",
                       help="Check route isolation, IP privacy, results, filters and a local site retry")
    modes.add_argument("--ai-only", action="store_true",
                       help="Check offline AI diagnostics, privacy and persistence across four launches")
    modes.add_argument("--forwarding-only", action="store_true",
                        help="Only test two loopback forwards, core stop/start and app relaunch")
    parser.add_argument("--extended", action="store_true",
                        help="Also exercise dashboard, overview, forms, local forwarding, batch selection and offline rules")
    args = parser.parse_args()
    if not __debug__:
        parser.error("Verification needs Python assertions; disable -O and PYTHONOPTIMIZE")
    if args.forwarding_only:
        forwarding_lifecycle(args.lang)
        return
    if not 1 <= args.seconds <= 70:
        parser.error("Use --seconds 1 to 70")
    output = ROOT / "target" / "ui" / args.lang
    if args.app_update_only:
        output = ROOT / "target/release-review" / app_version() / "ui" / args.lang
    if dest := os.environ.get("JETCLASH_UI_OUTPUT"):
        output = (ROOT / dest).resolve() / args.lang
        if not output.is_relative_to((ROOT / "target").resolve()):
            parser.error("JETCLASH_UI_OUTPUT must be inside target/")
    if args.app_update_only:
        app_update_only(args.lang, output)
        return
    output.mkdir(parents=True, exist_ok=True)
    if args.profiles_only:
        profiles_only(args.lang, output)
        finish_screenshots(output)
        return
    if args.tray_menu_only:
        tray_menu_only(args.lang, output)
        finish_screenshots(output)
        return
    if args.tray_icon_only:
        tray_icon_only(args.lang, output)
        return
    with (tempfile.TemporaryDirectory(dir=output) as temp,
          FixtureServer((LOCAL, 0), Profiles) as server,
          socketserver.ThreadingTCPServer((LOCAL, 0), Echo) as sink):
        sink.daemon_threads = True
        server.count = 0
        server.paths = []
        server.failed_probe = None
        server.fail = False
        server.profile = (ROOT / "assets/local.yaml").read_bytes()
        if args.extended:
            # A second policy on a reserved domain makes ordering observable
            # while keeping all loopback traffic on the original route.
            server.profile = server.profile.replace(
                b"\nrules:\n", b"\n  - name: Lab\n    type: select\n"
                b"    proxies: [REJECT, DIRECT]\nrules:\n  - DOMAIN,lab.invalid,Lab\n", 1)
        home = Path(temp) / "home"
        home.mkdir(mode=0o700)
        # Cargo replaces target/debug/jetclash during concurrent builds.
        # Pin all launches to the same driver while verifying both switches.
        executable = Path(temp) / DEFAULT_BINARY.name
        shutil.copy(BINARY, executable)
        if args.extended:
            # Reject stale drivers before any UI launch: their download button
            # could still reach the upstream catalog.
            with executable.open("rb") as binary, mmap.mmap(binary.fileno(), 0, access=mmap.ACCESS_READ) as image:
                if image.find(RULE_FIXTURE) < 0 or image.find(IP_FIXTURE) < 0:
                    parser.error("--extended requires a debug ui-driver build with the offline rule and IP fixtures")
        if args.ai_only:
            ai_lifecycle(home, args.lang, output, executable, server)
            finish_screenshots(output)
            return
        if args.diagnostics_only:
            starter = dict(id=str(uuid.uuid4()), name="Local · DIRECT", source=None,
                           updated=0, yaml=server.profile.decode())
            threading.Thread(target=server.serve_forever, daemon=True).start()
            try:
                dashboard_loopback(Path(temp) / "cards", args.lang, output, executable, server,
                                   starter, diagnostics=True)
            finally:
                server.shutdown()
            finish_screenshots(output)
            return
        if args.traffic_only:
            threading.Thread(target=sink.serve_forever, daemon=True).start()
            try:
                traffic_only(home, executable, args, output, sink)
            finally:
                sink.shutdown()
            finish_screenshots(output)
            return
        choice, tag = (2, "zh-CN") if args.lang == "en" else (1, "en")
        for service in (server, sink):
            threading.Thread(target=service.serve_forever, daemon=True).start()
        try:
            # Trigger the port-conflict notice using our own loopback socket.
            # Settings must remain clickable on the left and on the RTL right.
            with socket.socket() as occupied:
                occupied.bind((LOCAL, 0))
                occupied.listen()
                # Exercise a missing modification time beside a freshly downloaded profile.
                starter = dict(id=str(uuid.uuid4()), name="Local · DIRECT", source=None,
                               updated=0, yaml=(ROOT / "assets/local.yaml").read_text())
                seed = dict(format=1, profiles=[starter], active=starter["id"],
                            network=dict(mixed_port=occupied.getsockname()[1], allow_lan=False, tun=False),
                            preferences=dict(design_theme="mouve", accent="8451C9",
                                             test_url=f"http://{LOCAL}:{server.server_port}/node-delay"))
                (home / "state.json").write_text(json.dumps(seed))
                with Driver(home, args.lang, output, executable) as app:
                    app.wait_visible("dismiss")
                    app.appearance()
                    app.dismiss()
                    app.click("appearance-dark")
                    app.run("wait 450")
                    about(app)
                    launch_preferences(app, True)
                    language(app, choice, tag)
            state = json.loads(app.state.read_text())
            with socket.socket() as listener:
                listener.bind((LOCAL, 0))
                state["network"]["mixed_port"] = listener.getsockname()[1]
            state["preferences"]["live_interval_ms"] = 500
            app.state.write_text(json.dumps(state))
            with Driver(home, args.lang, output, executable) as app:
                assert app.preferences()["language"] == tag
                app.click("settings")
                app.click("section-0")
                app.click("language")
                app.shot("language-restart")
                assert app.element(f"language-{choice}")["selected"]
                app.close_modal()
                language(app, 0, "system")
                launch_preferences(app, False)
                app.click("home")
                smoke(app, server, sink, args.seconds, args.themes, args.narrow, args.extended)
            with Driver(home, args.lang, output, executable) as app:
                prefs = app.preferences()
                assert prefs["appearance"] == "dark" and prefs["design_theme"] == "mouve"
                assert prefs["log_paused"] and not prefs["collapsed"]
                assert prefs["language"] == "system"
                assert not prefs["check_app_on_launch"] and not prefs["auto_check_update"]
                app.element("refresh-current")
            recover_stopped(home, args.lang, output, executable)
            if args.extended:
                dashboard_loopback(Path(temp) / "cards", args.lang, output, executable, server, starter)
        finally:
            server.shutdown()
            sink.shutdown()
    finish_screenshots(output)


def finish_screenshots(output):
    if shutil.which("magick"):
        for path in output.glob("*.png"):
            if path.stem.endswith("-small"):
                continue
            # The native macOS GPUI surface is captured with premultiplied alpha.
            bg = "#f1eef7" if path.stem == "light" else "#110e17"
            subprocess.run(["magick", path, "-resize", "50%", "-alpha", "disassociate", "-alpha", "on",
                            "-background", bg, "-alpha", "remove", path.with_stem(path.stem + "-small")],
                           check=True)
    print(f"Native checks passed. Screenshots: {output.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
