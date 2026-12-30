#!/usr/bin/env python3
"""Check the real launch path on macOS without contacting GitHub.

Run after cargo build --locked. A disposable Mihomo routes the release host
to a loopback HTTP proxy which closes at the TLS handshake. The app and its
children are also sandboxed to loopback. No driver or OS proxy is involved.
"""

import json
import os
from pathlib import Path
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import uuid


ROOT = Path(__file__).resolve().parents[1]
LOCAL = "127.0.0.1"
POLICY = """(version 1) (allow default)
(deny network-outbound (remote ip "*:*"))
(allow network-outbound (remote ip "localhost:*"))"""


class Observe(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(2)
        self.server.requests.append(self.rfile.readline(4096).split()[:2])
        while self.rfile.readline(4096) not in (b"", b"\r\n"):
            pass
        # Rejecting CONNECT would exercise Mihomo's upstream retry policy.
        # Terminate this tunnel locally after the first TLS record instead.
        self.wfile.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        self.rfile.read(1)


def check(binary, home, server, preference):
    with socket.socket() as reserve:
        reserve.bind((LOCAL, 0))
        port = reserve.getsockname()[1]
    profile = dict(id=str(uuid.uuid4()), name="Loopback", updated=0, yaml=f"""
proxies:
  - {{name: Observe, type: http, server: {LOCAL}, port: {server.server_address[1]}}}
rules:
  - DOMAIN,api.github.com,Observe
  - MATCH,REJECT
""")
    prefs = dict(silent=True, start_core=True, hotkeys_enabled=False, test_sites=[],
                 auto_check_update=False, auto_restart=False, home_ip=False)
    if preference is not None:
        prefs["check_app_on_launch"] = preference
    state = dict(format=1, profiles=[profile], active=profile["id"], preferences=prefs,
                 network=dict(mixed_port=port, builtins=False, allow_lan=False, tun=False))
    (home / "state.json").write_text(json.dumps(state))
    env = {key: val for key, val in os.environ.items()
           if not key.startswith(("GPUI_", "JETCLASH_")) and not key.lower().endswith("_proxy")}
    env.update(HOME=str(home), JETCLASH_HOME=str(home))
    server.requests = []
    command = ["/usr/bin/sandbox-exec", "-p", POLICY, binary]
    with subprocess.Popen(command, env=env, cwd=ROOT, stdin=subprocess.DEVNULL) as app:
        try:
            deadline = time.monotonic() + 12
            while True:
                assert app.poll() is None, "JetClash exited during startup"
                with socket.socket() as probe:
                    if probe.connect_ex((LOCAL, port)) == 0:
                        break
                assert time.monotonic() < deadline, "No loopback core"
                time.sleep(0.05)
            deadline = time.monotonic() + (3 if preference is False else 8)
            while time.monotonic() < deadline and not server.requests:
                time.sleep(0.05)
            time.sleep(0.5)
            assert app.poll() is None
            expected = [] if preference is False else [[b"CONNECT", b"api.github.com:443"]]
            assert server.requests == expected, (preference, server.requests)
            print("PASS", "missing" if preference is None else preference,
                  len(server.requests), "release host CONNECT", flush=True)
        finally:
            if app.poll() is None:
                app.terminate()
                try:
                    app.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    app.kill()
    deadline = time.monotonic() + 7
    while (home / "runtime/config.yaml").exists():
        assert time.monotonic() < deadline, "Core did not retire its runtime config"
        time.sleep(0.05)


def main():
    if not __debug__ or sys.platform != "darwin":
        raise SystemExit("Use macOS with Python assertions enabled")
    binary = ROOT / "target/debug/jetclash"
    with socketserver.TCPServer((LOCAL, 0), Observe) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            for preference in (None, False, True):
                with tempfile.TemporaryDirectory() as temp:
                    check(binary, Path(temp).resolve(), server, preference)
        finally:
            server.shutdown()
            thread.join()


if __name__ == "__main__":
    main()
