#!/usr/bin/env python3
"""Capture native JetClash pages using only disposable loopback fixtures.

Place a trusted ui-driver build in target/site-capture/driver before running.
Use --preview for a short layout check without publishing any assets.
--overview, --traffic and --impact select just one page. --diagnostics
captures AI and media using the offline driver only. --readme takes the
compact dark Overview with diagnostics. All traffic ends at local fixtures.
"""
import base64
import contextlib
import hashlib
import http.server
import importlib.util
import json
import math
import mmap
import os
from pathlib import Path
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time
import uuid

spec = importlib.util.spec_from_file_location("verify", Path(__file__).with_name("verify-ui.py"))
ui = importlib.util.module_from_spec(spec)
sys.dont_write_bytecode = True
spec.loader.exec_module(ui)
WORK = ui.ROOT / "target/site-capture"
SHOTS = ui.ROOT / "site/assets/shots"
PLANS = [("Aurora Global", 187, 500, 136), ("Pacific Link", 138, 200, 48),
         ("Atlas Reserve", 91, 100, 12)]
CITIES = ["🇯🇵 Tokyo", "🇭🇰 Hong Kong", "🇸🇬 Singapore", "🇰🇷 Seoul", "🇯🇵 Osaka",
          "🇺🇸 Seattle", "🇺🇸 Los Angeles", "🇨🇦 Vancouver", "🇦🇺 Sydney",
          "🇬🇧 London", "🇩🇪 Frankfurt", "🇳🇱 Amsterdam"]
HOSTS = [name + ".test" for name in
         "sync.atlas video.orbit api.studio images.lens git.forge music.wave "
         "docs.paper cdn.motion chat.team files.vault live.radio mail.post".split()]
REVIEW_HOSTS = ("api.example.invalid", "git.example.invalid", "assets.example.invalid",
                "archive.forge.test", "docs.studio.test", "cdn.team.test")


class Plans(ui.Profiles):
    def do_GET(self):
        if self.path not in [f"/plan/{i}" for i in range(len(PLANS))]:
            self.send_error(404)
            return
        name, used, total, days = PLANS[int(self.path[-1])]
        payload = self.server.payload
        self.send_response(200)
        self.send_header("Content-Type", "text/yaml")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Profile-Title", "base64:" + base64.b64encode(name.encode()).decode())
        self.send_header("Profile-Update-Interval", "12")
        self.send_header("Subscription-Userinfo",
                         f"upload={used * 2**27}; download={used * 7 * 2**27}; "
                         f"total={total * 2**30}; expire={int(time.time()) + days * 86400}")
        self.end_headers()
        self.wfile.write(payload)


class Node(ui.Echo):
    """Terminal SOCKS fixture. Never resolves names or opens outbound sockets."""
    def handle(self):
        s = self.request
        s.settimeout(5)
        try:
            hello = ui.read_exact(s, 2)
            ui.read_exact(s, hello[1])
            s.sendall(b"\x05\x00")
            kind = ui.read_exact(s, 4)[3]
            if kind == 3:
                host = ui.read_exact(s, ui.read_exact(s, 1)[0]).decode()
            elif kind == 1:
                host = socket.inet_ntoa(ui.read_exact(s, 4))
            else:
                return
            port, = struct.unpack("!H", ui.read_exact(s, 2))
            s.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
            if host in REVIEW_HOSTS and port == 443:
                # Keep these exact synthetic connections open across the reload.
                s.settimeout(45)
                while data := s.recv(32):
                    s.sendall(data)
            elif host in HOSTS and port == 443:
                super().handle()
            elif host == ui.LOCAL and port == self.server.probe:
                while s.recv(4096):
                    time.sleep(self.server.delay / 1000)
                    s.sendall(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
        except (EOFError, OSError):
            pass


def fixture(stack):
    def serve(cls, handler):
        server = stack.enter_context(cls((ui.LOCAL, 0), handler))
        server.daemon_threads = True
        threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True).start()
        stack.callback(server.shutdown)
        return server

    plans = serve(http.server.ThreadingHTTPServer, Plans)
    nodes = []
    for city, delay in zip(CITIES, [22, 34, 47, 39, 31, 104, 118, 109, 86, 163, 152, 158]):
        node = serve(socketserver.ThreadingTCPServer, Node)
        node.delay, node.probe = delay, plans.server_port
        nodes.append(dict(name=city, type="socks5", server=ui.LOCAL, port=node.server_address[1]))
    groups = ["Global", "Streaming", "Workspace", "Cloud Sync", "Asia Pacific", "Americas", "Europe"]
    members = [CITIES, CITIES[2:6], CITIES[5:8], CITIES[9:], CITIES[:5], CITIES[5:8], CITIES[9:]]
    url = f"http://{ui.LOCAL}:{plans.server_port}"
    config = {"find-process-mode": "off", "proxies": nodes,
              "proxy-groups": [dict(name=g, type="select", proxies=m, url=url + "/probe")
                               for g, m in zip(groups, members)],
              "rules": [f"DOMAIN,{h},{groups[i % 4]}" for i, h in enumerate(HOSTS)] + ["MATCH,REJECT"]}
    plans.payload = json.dumps(config, ensure_ascii=False).encode()
    return url, plans.payload.decode()


def seed(home, url, yaml, review=None, *, readme=False):
    if review:
        config = json.loads(yaml)
        config["rules"] = ["MATCH,Global"]
        yaml = json.dumps(config, ensure_ascii=False)
    profiles = [dict(id=str(uuid.uuid4()), name=plan[0], updated=int(time.time()), yaml=yaml,
                     source=dict(url=f"{url}/plan/{i}", interval=720, timeout_secs=10))
                for i, plan in enumerate(PLANS)]
    if review:
        old = "api.example.invalid\narchive.forge.test\n"
        profiles[0]["rule_library"] = [dict(
            snapshot=dict(source="github", downloaded=int(time.time()) - 86400,
                          sha256=hashlib.sha256(old.encode()).hexdigest(), body=old),
            enabled=True, placement="first", target="Workspace")]
    with socket.socket() as sock:
        sock.bind((ui.LOCAL, 0))
        mixed = sock.getsockname()[1]
    preferences = dict(appearance=review or "dark", design_theme="mouve", accent="8451C9", test_url=url + "/probe",
                       test_sites=[], live_interval_ms=500, pause_on_blur=False,
                       hotkeys_enabled=False, check_app_on_launch=False, auto_check_update=False,
                       connection_secondary="rule",
                       connection_columns="host chains ulSpeed dlSpeed upload download time".split())
    if readme:
        sites = [dict(id=str(i), name=host, url=f"{url}/probe/{i}")
                 for i, host in enumerate(HOSTS[:6])]
        preferences.update(home_ip=True, home_sites=True, home_system=True, test_sites=sites)
    state = dict(format=1, profiles=profiles, active=profiles[0]["id"], preferences=preferences,
                 network=dict(mixed_port=mixed, builtins=False, tun=False, allow_lan=False))
    (home / "state.json").write_text(json.dumps(state))
    return mixed


def connect(s, host):
    host = host.encode()
    s.sendall(b"\x05\x01\x00")
    assert ui.read_exact(s, 2) == b"\x05\x00"
    s.sendall(b"\x05\x01\x00\x03" + bytes([len(host)]) + host + struct.pack("!H", 443))
    reply = ui.read_exact(s, 4)
    assert reply[:2] == b"\x05\x00", reply
    ui.read_exact(s, 6 if reply[3] == 1 else 18)


def stream(index, mixed, start, stop, table):
    while not stop.is_set():
        def active(t):
            if table.is_set():
                return index < 9
            return index < 5 or math.sin(t / (1.8 + index / 6) + index * .48) > -.14
        if not active(time.monotonic() - start):
            stop.wait(.15)
            continue
        with socket.create_connection((ui.LOCAL, mixed), timeout=4) as s:
            connect(s, HOSTS[index])
            while not stop.is_set():
                t = time.monotonic() - start
                if not active(t):
                    break
                gain = 1.6 / (1 + index * .24)
                up = int(gain * (13 + 7 * math.sin(t / 2.1) + 4 * math.cos(t / .87)) * 1024)
                down = int(gain * (65 + 32 * math.sin(t / 3.7) + 23 * math.sin(t / 1.28)) * 1024)
                s.sendall(struct.pack("!II", up, down) + bytes(up))
                ui.read_exact(s, down)
                stop.wait(.1)


def capture(app, page, theme, lang, preview):
    if page == "readme":
        app.run("resize 944 656")
        for key in ("home-ip", "home-sites", "home-system", "overview-line"):
            app.wait_visible(key)
        assert app.element("overview-line")["selected"]
        app.dismiss()
        app.shot(f"readme-{lang}", 500)
        print(f"readme-{lang}", flush=True)
        return
    if page in ("ai", "media"):
        app.click("tests")
        app.click("test-tab-3" if page == "ai" else "test-tab-0")
        if page == "ai":
            app.click("ai-all")
            app.wait_visible("ai-copy")
            assert "192.0.2.42" in app.wait_visible("ai-result-reputation")["label"]
            assert "403" in app.wait_visible("ai-result-chatgpt-web")["label"]
        else:
            app.click("test-ip")
            app.wait_visible("copy-ip")
            app.click("test-all")
            assert "(4)" in app.wait_visible("test-issues")["label"]
    elif page != "impact":
        app.click(page)
    if page == "home":
        # The README uses the default curves. Show the alternate view in
        # the light gallery so both layouts are visible in each language.
        chart = "overview-line" if theme == "dark" else "overview-bars"
        if not app.wait_visible(chart)["selected"]:
            app.click(chart)
        assert app.element(chart)["selected"]
    if page == "traffic":
        app.click("usage-group-1")
        app.click("chart-share")
        for i in range(4):
            assert ".test" in app.wait_visible(f"share-label-{i}")["label"]
    app.run("wait 350")
    app.dismiss()
    name = f"{page}-{theme}-{lang}"
    app.shot(name, 500)
    bg = "#110e17" if theme == "dark" else "#f1eef7"
    cmd = ["magick", WORK / f"{name}.png", "-alpha", "disassociate", "-alpha", "on",
           "-background", bg, "-alpha", "remove", "-alpha", "off", "-strip"]
    subprocess.run(cmd + ["-resize", "50%", WORK / f"{name}-small.png"], check=True)
    if not preview:
        subprocess.run(cmd + ["-quality", "84", "-define", "webp:method=6", SHOTS / f"{name}.webp"],
                       check=True)
    print(name, flush=True)


def comparison(app, mixed, lang, theme, preview):
    app.run("resize 1192 771")
    app.wait_visible("quick-switch", 12)
    app.click("rules")
    app.click("rule-tab-2")
    app.click("library-category-1")
    app.click("library-github")
    app.wait_visible("library-download")
    app.click("library-download")
    app.wait_visible("library-compare")
    with contextlib.ExitStack() as live:
        def open_targets(hosts):
            for host in hosts:
                s = live.enter_context(socket.create_connection((ui.LOCAL, mixed), timeout=4))
                connect(s, host)
                s.sendall(b"sample")
                assert ui.read_exact(s, 6) == b"sample"

        open_targets(REVIEW_HOSTS)
        app.click("library-compare")
        app.wait_visible("impact-apply")
        app.click("impact-apply")
        app.wait_visible("submit")
        app.save()
        app.wait_visible("impact-undo")
        binding, = json.loads(app.state.read_text())["profiles"][0]["rule_library"]
        assert binding["snapshot"]["body"].encode() == ui.RULE_FIXTURE
        assert binding["target"] == "Workspace"
        open_targets(REVIEW_HOSTS[:-1])
        app.click("impact-read")
        app.wait_visible("impact-undo")
        app.click("impact-copy")
        assert app.wait_visible("driver-clipboard")["label"] == (
            "Rule list comparison\nBaseline: 6 connections, 6 targets\n"
            "Membership (targets): added 2, removed 1, retained 1, outside 2, unknown 0\n"
            "New trackers for baseline targets: 5\n"
            "Routes (targets): changed 4, same 1, mixed 0, old only 1, none 0, unknown 0\n"
            "Matches (targets): this list 3, other rules 2, both 0\n")
        app.dismiss()
        capture(app, "impact", theme, lang, preview)


def shoot(app, mixed, lang, preview, only=None):
    # Window restoration can override the driver's initial size on macOS.
    # Keep the published gallery at a single aspect ratio across languages.
    app.run("resize 1192 771")
    app.click("profiles")
    app.click("update-all")
    app.run("wait 2000")
    app.dismiss()
    state = json.loads(app.state.read_text())
    assert all(p["source"]["usage"] for p in state["profiles"])
    app.click("proxies")
    app.run("wait 600")
    if app.run("find id:proxy-test")["count"]:
        app.click("proxy-test")
        app.run("wait 1750")
    else:
        for gi in range(4):
            key = f"proxy-acc-test-{gi}"
            if app.run(f"find id:{key}")["count"]:
                app.click(key)
                app.run("wait 1200")
    app.dismiss()
    app.click("home")
    start, stop, table = time.monotonic(), threading.Event(), threading.Event()
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=len(HOSTS)) as pool:
        jobs = [pool.submit(stream, i, mixed, start, stop, table) for i in range(len(HOSTS))]
        try:
            warmup = {"traffic": 12000, "diagnostics": 500}.get(only, 66500)
            app.run(f"wait {3500 if preview else warmup}")
            dark_only = only == "readme" or (preview and not only)
            for theme in (["dark"] if dark_only else ["dark", "light"]):
                if theme == "light":
                    app.appearance()
                    app.click("appearance-light")
                    app.run("wait 450")
                app.run("resize 1192 771")
                app.run("wait 300")
                pages = ("home", "profiles", "proxies", "connections", "traffic", "ai", "media")
                if only:
                    pages = ("ai", "media") if only == "diagnostics" else (only,)
                for page in pages:
                    if page == "proxies":
                        table.set()
                    capture(app, page, theme, lang, preview)
                table.clear()
        finally:
            stop.set()
        for job in jobs:
            job.result()


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Assertions are required")
    for key in list(os.environ):
        if key.lower().endswith("_proxy"):
            del os.environ[key]
    os.environ["NO_PROXY"] = "*"
    WORK.mkdir(exist_ok=True, parents=True)
    SHOTS.mkdir(exist_ok=True, parents=True)
    executable = ui.BINARY if os.environ.get("JETCLASH_UI_BINARY") else WORK / "driver"
    with executable.open("rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as image:
        for marker in (b"driver-clipboard", ui.RULE_FIXTURE, b"GPUI_KIT_DRIVER_SIZE",
                       ui.AI_FIXTURE, ui.MEDIA_FIXTURE, ui.IP_FIXTURE):
            if image.find(marker) < 0:
                raise SystemExit("A current offline driver with in-memory clipboard is required")
    with contextlib.ExitStack() as stack:
        plans = fixture(stack)
        preview = "--preview" in sys.argv
        only = "home" if "--overview" in sys.argv else "traffic" if "--traffic" in sys.argv else None
        if "--diagnostics" in sys.argv:
            only = "diagnostics"
        if "--readme" in sys.argv:
            if only or "--impact" in sys.argv:
                raise SystemExit("--readme captures a separate window; select one mode")
            only = "readme"
        for lang in (["zh"] if "--zh-only" in sys.argv else ["en"] if ("--en-only" in sys.argv or preview) else ["en", "zh"]):
            modes = [] if "--impact" in sys.argv else [None]
            if not only and "--no-impact" not in sys.argv:
                modes.extend(["dark"] if preview else ["dark", "light"])
            for theme in modes:
                home = Path(stack.enter_context(tempfile.TemporaryDirectory(dir=WORK)))
                mixed = seed(home, *plans, review=theme, readme=only == "readme")
                with ui.Driver(home, "zh-CN" if lang == "zh" else "en", WORK, executable) as app:
                    if theme:
                        comparison(app, mixed, lang, theme, preview)
                    else:
                        shoot(app, mixed, lang, preview, only)
