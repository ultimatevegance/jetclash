#!/usr/bin/env python3
"""Exercise node, group and dashboard delays across four loopback-only UI launches."""

import argparse
import http.server
import json
import os
import re
import runpy
import shutil
import socket
import tempfile
import threading
import time
import uuid
from pathlib import Path

ui = runpy.run_path(str(Path(__file__).with_name("verify-ui.py")))
LOCAL = ui["LOCAL"]
PROBE = "/probe?token=private-fixture"
ROUTES = """proxies:
  - {name: Lab-A, type: direct}
  - {name: Lab-B, type: direct}
proxy-groups:
  - name: Route
    type: select
    proxies: [Lab-A, Lab-B, Fallback]
  - name: Fallback
    type: select
    proxies: [Lab-B, Lab-A]
rules:
  - MATCH,Route
"""


class Probe(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        self.server.paths.append(self.path)
        self.server.started.set()
        self.server.release.wait(6)
        time.sleep(self.server.delay)
        self.send_response(204)
        self.end_headers()

    do_HEAD = do_GET  # Mihomo measures HEAD. The site test uses GET.


def seed(home, url):
    with socket.socket() as sock:
        sock.bind((LOCAL, 0))
        port = sock.getsockname()[1]
    profile = dict(id=str(uuid.uuid4()), name="Loopback", source=None, updated=0, yaml=ROUTES,
                   selected={"Route": "Lab-A", "Fallback": "Lab-B"}, group_test_urls={"Route": url})
    prefs = dict(test_url=url, timeout_ms=5000, auto_delay_minutes=0, start_core=True,
                 auto_restart=False, auto_check_update=False, check_app_on_launch=False,
                 hotkeys_enabled=False, backup_on_change=False, home_ip=False, home_sites=True,
                 test_sites=[dict(id="main", name="Loopback", url=url)])
    state = dict(format=1, profiles=[profile], active=profile["id"], preferences=prefs,
                 network=dict(mixed_port=port, allow_lan=False, tun=False, dns_enabled=False))
    (home / "state.json").write_text(json.dumps(state))


def wait_label(app, key, text="Last test"):
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        match = app.run(f"find id:{key}")
        if match["count"] == 1:
            item = match["elements"][0]
            if item["visible"] and text in item["label"]:
                return item["label"]
        app.run("wait 100")
    raise AssertionError((key, text, match))


def ms(label):
    return int(re.search(r"(\d+) ms", label)[1])


def snapshot(path, expected):
    raw = path.read_text()
    rows = json.loads(raw)
    assert len(rows) == 3 and all(re.fullmatch("[0-9a-f]{64}", key) for key in rows)
    assert all(0 < when <= time.time() for when, _ in rows.values())
    assert sorted(result["ms"] for _, result in rows.values()) == sorted(map(ms, expected))
    assert all(private not in raw for private in ("Lab-A", "Route", LOCAL, "private-fixture"))
    if os.name == "posix":
        assert path.stat().st_mode & 0o077 == 0
    return raw


def exercise(temp, output, server):
    home = temp / "home"
    home.mkdir(mode=0o700)
    binary = temp / ui["DEFAULT_BINARY"].name
    shutil.copy(ui["BINARY"], binary)
    seed(home, f"http://{LOCAL}:{server.server_port}{PROBE}")
    saved, sites = home / "latency-v1.json", home / "diagnostics-v1.json"

    def launch():
        return ui["Driver"](home, "en", output, binary)

    with launch() as app:
        app.wait_visible("copy-port")
        assert "Last test" not in app.wait_visible("current-proxy-delay")["label"]
        assert not server.paths
        app.click("proxies")
        app.wait_visible("proxy-acc-test-0")
        app.click("proxy-acc-test-0")
        group = [wait_label(app, f"proxy-delay-{i}") for i in range(3)]
        app.click("home")
        prior = wait_label(app, "current-proxy-delay")
        assert ms(prior) == ms(group[0])
        app.click("tests")
        app.click("test-tab-2")
        assert "(3)" in app.wait_visible("history-proxies")["label"]
        app.click("history-proxies")
        assert wait_label(app, "proxy-delay-0") == group[0]
        app.click("home")
        app.click("home-sites")
        site_ms = ms(wait_label(app, "home-sites", " ms"))
    original = snapshot(saved, group)
    assert sites.is_file() and len(server.paths) == 4, server.paths

    with launch() as app:
        app.wait_visible("copy-port")
        assert wait_label(app, "current-proxy-delay") == prior
        assert ms(app.element("home-sites")["label"]) == site_ms
        app.click("quick-switch")
        assert ms(wait_label(app, "quick-delay-0")) == ms(prior)
        app.close_modal()
        app.click("proxies")
        assert [wait_label(app, f"proxy-delay-{i}") for i in range(3)] == group
        assert len(server.paths) == 4, server.paths
        # Wait until the fixture actually receives the request. Keep the reply
        # gated until both the old UI value and the on-disk snapshot are checked.
        server.started.clear()
        server.release.clear()
        server.delay = 0.25
        try:
            app.click("proxy-delay-0")
            assert server.started.wait(3)
            busy = wait_label(app, "proxy-delay-reading-0", "Testing")
            app.element("proxy-delay-0", False)
            assert ms(busy) == ms(prior) and saved.read_text() == original, busy
        finally:
            server.release.set()
        group[0] = wait_label(app, "proxy-delay-0")
        assert ms(group[0]) > ms(prior), group
        app.click("home")
        updated = wait_label(app, "current-proxy-delay")
        assert ms(updated) == ms(group[0])
    snapshot(saved, group)

    with launch() as app:
        app.wait_visible("copy-port")
        assert wait_label(app, "current-proxy-delay") == updated
        app.click("tests")
        app.click("test-tab-2")
        app.click("clear-tests")
        assert saved.exists() and sites.exists()
        app.click("confirm-clear-tests")
        assert not saved.exists() and not sites.exists()
        app.click("home")
        assert "Last test" not in app.wait_visible("current-proxy-delay")["label"]

    with launch() as app:
        app.wait_visible("copy-port")
        assert "Last test" not in app.wait_visible("current-proxy-delay")["label"]
        assert " ms" not in app.element("home-sites")["label"]
        assert not saved.exists() and not sites.exists()
    assert server.paths == [PROBE] * 5, server.paths
    print(f"Passed four launches, restored three group rows, retested {ms(prior)} → {ms(updated)} ms "
          "and cleared both files. No probes on restart.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_args()
    if not __debug__:
        parser.error("Verification needs Python assertions. Disable -O and PYTHONOPTIMIZE.")
    output = ui["ROOT"] / "target/ui/latency"
    output.mkdir(parents=True, exist_ok=True)
    with (tempfile.TemporaryDirectory(dir=output) as temp,
          ui["FixtureServer"]((LOCAL, 0), Probe) as server):
        server.paths = []
        server.started = threading.Event()
        server.release = threading.Event()
        server.release.set()
        server.delay = 0.06
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            exercise(Path(temp), output, server)
        finally:
            server.shutdown()


if __name__ == "__main__":
    main()
