#!/usr/bin/env python3
"""Drive the native rule-list workflow using a disposable, loopback-only core.

Build with `cargo build --locked --features ui-driver`. The fixture driver
must intercept both catalog downloads and clipboard writes in memory.
"""
import argparse
import contextlib
import hashlib
import http.client
import importlib.util
import json
import mmap
from pathlib import Path
import shutil
import socket
import sys
import tempfile
import time
import uuid


ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("ui", ROOT / "scripts/verify-ui.py")
ui = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ui)
LOCAL = ui.LOCAL
BEFORE = "payload:\n  - 127.0.0.2/32\n"
AFTER = "payload:\n  - 127.0.0.1/32\n"
# Same CIDR as the driver download, different snapshot digest. Numeric
# CONNECT destinations keep both retained-target cases independent of DNS.
QUOTED = "payload:\n  - '127.0.0.1/32'\n"
PROFILE = """proxies: []
proxy-groups:
  - {name: LabParent, type: select, proxies: [LabChild, DIRECT]}
  - {name: LabChild, type: select, proxies: [DIRECT, REJECT]}
rules: ['MATCH,DIRECT']
"""
NESTED = """proxies: []
proxy-groups:
  - {name: LabParent, type: select, proxies: [LabChild, LabSibling]}
  - {name: LabChild, type: select, proxies: [DIRECT]}
  - {name: LabSibling, type: select, proxies: [DIRECT]}
rules: ['DOMAIN,unused.invalid,REJECT', 'MATCH,DIRECT']
"""


def digest(text):
    return hashlib.sha256(text.encode()).hexdigest()


def provider(text):
    return f"jetclash-lan-{digest(text)[:16]}"


class Fixture:
    def __init__(self, home, mixed, controller, baseline, profile_yaml):
        self.port = mixed
        self.controller = controller
        self.secret = uuid.uuid4().hex
        self.profile_yaml = profile_yaml
        self.previous = dict(
            snapshot=dict(source="lan", downloaded=int(time.time()) - 1800,
                          sha256=digest(baseline), body=baseline),
            enabled=True, placement="first", target="LabParent")
        profile = dict(id=str(uuid.uuid4()), name="Loopback", source=None,
                       updated=int(time.time()), yaml=profile_yaml, rule_library=[self.previous])
        network = dict(mixed_port=mixed, controller_port=controller,
                       controller_secret=self.secret, allow_lan=False, pac=False, tun=False)
        preferences = dict(start_core=True, check_app_on_launch=False, auto_check_update=False,
                           pause_on_blur=False, hotkeys_enabled=False, auto_delay_minutes=0)
        self.state = home / "state.json"
        self.state.write_text(json.dumps(dict(format=1, profiles=[profile], active=profile["id"],
                                              network=network, preferences=preferences)))

    def saved(self):
        state = json.loads(self.state.read_text())
        profile, = state["profiles"]
        assert profile["id"] == state["active"] and profile["yaml"] == self.profile_yaml
        row, = profile["rule_library"]
        return row

    def request(self, path, mode=None, authenticated=True, *, sibling=False):
        headers = {"Authorization": f"Bearer {self.secret}"} if authenticated else {}
        with contextlib.closing(http.client.HTTPConnection(LOCAL, self.controller, timeout=3)) as api:
            if sibling:
                assert authenticated and path == "/proxies/LabParent" and mode is None
                headers["Content-Type"] = "application/json"
                api.request("PUT", path, json.dumps(dict(name="LabSibling")), headers=headers)
            elif mode is None:
                api.request("GET", path, headers=headers)
            else:
                assert path == "/configs" and mode in {"rule", "direct"}
                api.request("PATCH", path, json.dumps(dict(mode=mode)), headers=headers)
            response = api.getresponse()
            if not authenticated:
                assert response.status == 401
                return
            assert response.status in (200, 204), response.status
            body = response.read(1 << 20)
            return json.loads(body) if body else None

    def verify(self):
        self.request("/configs", authenticated=False)
        self.request("/connections", authenticated=False)
        config = self.request("/configs")
        assert config["mixed-port"] == self.port and config["mode"] == "rule"
        assert not config["allow-lan"] and not config.get("tun", {}).get("enable")
        providers = self.request("/providers/rules")["providers"]
        baseline = provider(self.previous["snapshot"]["body"])
        assert baseline in providers
        if baseline != provider(AFTER):
            assert provider(AFTER) not in providers
        first = self.request("/rules")["rules"][0]
        assert first["payload"] == baseline and first["proxy"] == "LabParent"
        assert self.saved() == self.previous

    def records(self):
        return self.request("/connections")["connections"] or []

    @contextlib.contextmanager
    def session(self, sink):
        with socket.create_connection((LOCAL, self.port), timeout=3) as client:
            addr = f"{LOCAL}:{sink.getsockname()[1]}"
            client.sendall(f"CONNECT {addr} HTTP/1.1\r\nHost: {addr}\r\n\r\n".encode())
            with client.makefile("rb") as stream:
                assert b" 200 " in stream.readline(1024)
                for _ in range(16):
                    if stream.readline(1024) == b"\r\n":
                        break
                else:
                    raise AssertionError("Unexpected CONNECT response")
                client.sendall(b"ping")
                with sink.accept()[0] as peer:
                    peer.settimeout(3)
                    assert ui.read_exact(peer, 4) == b"ping"
                    peer.sendall(b"pong")
                    assert stream.read(4) == b"pong"
                    yield


def search(app, query):
    app.run("key cmd-f" if sys.platform == "darwin" else "key ctrl-f")
    app.run(f"type {query}")
    app.wait_visible("clear-query")


def copied(app, total, changed=None, *, retained=0):
    app.click("impact-copy")
    value = app.wait_visible("driver-clipboard")["label"]
    expected = (
        f"Rule list comparison\nBaseline: {total} connections, {total} targets\n"
        f"Membership (targets): added {total - retained}, removed 0, retained {retained}, outside 0, unknown 0\n"
    )
    if changed is not None:
        expected += (
            f"New trackers for baseline targets: {changed}\n"
            f"Routes (targets): changed {changed}, same 0, mixed 0, old only {1 - changed}, none 0, unknown 0\n"
            f"Matches (targets): this list {changed}, other rules 0, both 0\n"
        )
    # Exact equality is stronger than testing for selected sensitive fields.
    assert value == expected, "Unexpected data or counts in copy output"
    app.dismiss()


def exercise(app, lab, sink, lang):
    app.wait_visible("quick-members", 15)
    lab.verify()
    assert not lab.records()
    app.click("rules")
    app.click("rule-tab-2")
    search(app, "lan")
    app.click("matcher-0")
    app.click("library-lan")
    app.wait_visible("library-apply")
    app.element("library-compare", False)
    app.click("library-download")
    app.wait_visible("library-compare")
    # Fail the first read. Unavailable routing evidence and a verified
    # empty table must not share the same actions.
    lab.request("/configs", "direct")
    try:
        app.click("library-compare")
        app.wait_visible("impact-read")
        for key in ["impact-copy", "impact-target-0", "impact-apply", "impact-undo"]:
            app.element(key, False)
        app.shot("unavailable")
    finally:
        lab.request("/configs", "rule")
    app.click("impact-read")
    app.wait_visible("impact-read")
    app.element("impact-apply", False)
    app.element("clear-query", False)
    copied(app, 0)
    app.shot("empty")
    app.click("impact-back")
    app.wait_visible("library-compare")
    assert app.element("matcher-0")["checked"]
    app.click("library-compare")
    app.wait_visible("impact-read")
    with lab.session(sink):
        old, = lab.records()
        assert old["rule"] == "Match" and old["chains"] == ["DIRECT"]
        assert len(old["providerChains"]) == len(old["chains"])
        app.click("impact-read")
        app.wait_visible("impact-apply")
        assert "127.0.0.1/32" in app.element("impact-target-0")["label"]
        app.click("impact-filter-1")
        assert app.element("impact-filter-1")["selected"]
        copied(app, 1)
        app.shot("before")
        app.click("impact-target-0")
        assert app.wait_visible("impact-chain-0")["label"] == "1. DIRECT"
        app.element("impact-chain-1", False)
        app.run("key escape")
        app.wait_visible("impact-apply")
        before = lab.state.read_bytes()
        app.click("impact-apply")
        app.wait_visible("submit")
        app.cancel()
        assert lab.state.read_bytes() == before
        lab.verify()
        app.click("impact-apply")
        app.wait_visible("submit")
        app.save()
        app.wait_visible("impact-undo")
        row = lab.saved()
        assert row["snapshot"]["body"] == AFTER and row["target"] == "LabParent"
        assert provider(AFTER) in lab.request("/providers/rules")["providers"]
        app.click("impact-read")
        app.wait_visible("impact-undo")
        copied(app, 1, 0)
        app.shot("old-only")
        with lab.session(sink):
            rows = lab.records()
            assert len(rows) == 2 and any(r["id"] == old["id"] for r in rows)
            fresh, = [r for r in rows if r["id"] != old["id"]]
            assert fresh["rule"] == "RuleSet" and fresh["rulePayload"] == provider(AFTER)
            assert fresh["chains"] == ["DIRECT", "LabChild", "LabParent"]
            assert len(fresh["providerChains"]) == len(fresh["chains"])
            app.click("impact-read")
            app.wait_visible("impact-undo")
            copied(app, 1, 1)
            if lang == "en":
                label = app.element("impact-target-0")["label"]
                assert "Route changed" in label and "Matched this list" in label
            app.shot("changed")
            app.click("impact-target-0")
            app.wait_visible("impact-chain-0")
            app.run("scroll 475 355 0 -510")
            assert app.wait_visible("impact-chain-1")["label"] == "1. LabParent\n2. LabChild\n3. DIRECT"
            app.shot("chain")
            copied(app, 1, 1)
            app.click("impact-back")
            app.wait_visible("impact-undo")
            # A read after an out-of-band mode change must hide the old
            # observations, preserve Undo and allow a clean retry.
            lab.request("/configs", "direct")
            try:
                app.click("impact-read")
                app.wait_visible("impact-undo")
                for key in ["impact-target-0", "impact-copy", "impact-apply"]:
                    app.element(key, False)
                app.shot("failed")
            finally:
                lab.request("/configs", "rule")
            app.click("impact-read")
            app.wait_visible("impact-target-0")
            app.run("resize 820 560")
            app.run("wait 300")
            for key in ["impact-copy", "impact-target-0", "impact-read", "impact-undo"]:
                app.element(key)
            app.shot("narrow")
            app.click("impact-undo")
            app.wait_visible("submit")
            app.cancel()
            assert lab.saved() == row
            app.click("impact-undo")
            app.wait_visible("submit")
            app.save()
            app.wait_visible("library-lan")
            assert app.element("matcher-0")["checked"]
            app.element("impact-undo", False)
            lab.verify()
        app.run("resize 1192 770")
        app.run("wait 300")
        app.click("library-lan")
        app.wait_visible("library-download")
        app.click("library-download")
        app.wait_visible("library-compare")
        app.click("library-compare")
        app.click("connections")
        app.element("clear-query", False)
        search(app, "synthetic-query")
        app.click("matcher-2")
        app.click("logs")
        app.element("clear-query", False)
        search(app, "synthetic-log")
        app.click("matcher-1")
        for page, flag in (("rules", 0), ("connections", 2), ("logs", 1)):
            app.click(page)
            app.wait_visible("clear-query")
            assert [app.element(f"matcher-{i}")["checked"] for i in range(3)] == [
                i == flag for i in range(3)
            ]
            app.element("impact-copy", False)
            app.element("impact-target-0", False)
            app.element("impact-apply", False)
        lab.verify()
        assert "synthetic-query" not in app.state.read_text()
        assert "synthetic-log" not in app.state.read_text()


def failed_apply(app, lab):
    before = lab.state.read_bytes()
    rules = lab.request("/rules")["rules"]
    app.click("impact-apply")
    app.wait_visible("submit")
    lab.request("/configs", "direct")
    try:
        assert lab.request("/configs")["mode"] == "direct"
        # save() dismisses the error notice we want to capture.
        app.click("submit")
        app.wait_visible("dismiss", 12)
        app.wait_visible("library-compare")
        for key in ("submit", "impact-apply", "impact-undo", "impact-copy", "impact-target-0"):
            app.element(key, False)
        app.shot("apply-failed")
        assert lab.state.read_bytes() == before
        assert lab.request("/configs")["mode"] == "direct"
        assert lab.request("/rules")["rules"] == rules
    finally:
        lab.request("/configs", "rule")
    app.dismiss()
    lab.verify()
    app.click("library-compare")
    app.wait_visible("impact-apply")


def difference_label(lang, middle):
    key = "Chain" if middle else "Rule payload"
    if lang == "en":
        return key
    if lang == "zh-CN":
        return "代理链" if middle else "规则内容"
    return json.loads((ROOT / "crates/i18n/locales" / f"{lang}.json").read_text(encoding="utf-8"))[key]


def retained_change(app, lab, sink, lang, middle):
    app.wait_visible("quick-members", 15)
    lab.verify()
    assert not lab.records()
    app.click("rules")
    app.click("rule-tab-2")
    search(app, "lan")
    app.click("library-lan")
    app.wait_visible("library-apply")
    app.element("library-compare", False)
    if middle:
        app.click("library-placement-0")
        assert app.element("library-placement-0")["selected"]
    else:
        app.click("library-download")
    app.wait_visible("library-compare")
    with lab.session(sink):
        old, = lab.records()
        assert old["rule"] == "RuleSet" and old["rulePayload"] == provider(AFTER if middle else QUOTED)
        assert old["chains"] == ["DIRECT", "LabChild", "LabParent"]
        app.click("library-compare")
        app.wait_visible("impact-apply")
        if not middle:
            failed_apply(app, lab)
        copied(app, 1, retained=1)
        app.click("impact-apply")
        app.wait_visible("submit")
        app.save()
        app.wait_visible("impact-undo")
        row = lab.saved()
        assert row["snapshot"]["body"] == AFTER and row["target"] == "LabParent"
        assert row["placement"] == ("before-match" if middle else "first")
        rules = lab.request("/rules")["rules"]
        if middle:
            unused, moved, fallback = rules
            assert unused["payload"] == "unused.invalid" and fallback["type"] == "Match"
            assert moved["payload"] == provider(AFTER) and moved["proxy"] == "LabParent"
            lab.request("/proxies/LabParent", sibling=True)
            assert lab.request("/proxies/LabParent")["now"] == "LabSibling"
        with lab.session(sink):
            rows = lab.records()
            assert len(rows) == 2 and old["id"] in {r["id"] for r in rows}
            fresh, = [r for r in rows if r["id"] != old["id"]]
            assert fresh["rule"] == "RuleSet" and fresh["rulePayload"] == provider(AFTER)
            assert fresh["chains"] == ["DIRECT", "LabSibling" if middle else "LabChild", "LabParent"]
            assert fresh["providerChains"] == old["providerChains"]
            assert len(old["providerChains"]) == len(old["chains"]) == len(fresh["chains"])
            app.click("impact-read")
            app.wait_visible("impact-undo")
            copied(app, 1, 1, retained=1)
            app.click("impact-target-0")
            assert app.wait_visible("impact-differences")["label"] == difference_label(lang, middle)
            for side, record in enumerate((old, fresh)):
                if side:
                    app.run("scroll 475 355 0 -510")
                chain = "\n".join(f"{i}. {hop}" for i, hop in enumerate(reversed(record["chains"]), 1))
                assert app.wait_visible(f"impact-payload-{side}")["label"] == record["rulePayload"]
                assert app.wait_visible(f"impact-chain-{side}")["label"] == chain
            app.shot("middle-only" if middle else "payload-only")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lang", choices="zh-CN en zh-TW ja ko de es ru id tr ar fa tt".split(), default="en")
    args = parser.parse_args()
    if not __debug__:
        parser.error("Assertions are required")
    output = ROOT / "target" / "rule-impact" / args.lang
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output) as folder, socket.socket() as sink:
        tmp = Path(folder)
        binary = tmp / ui.DEFAULT_BINARY.name
        shutil.copy(ui.BINARY, binary)
        with binary.open("rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as image:
            for marker in [b"driver-clipboard", AFTER.encode(), b"GPUI_KIT_DRIVER_SIZE"]:
                if image.find(marker) < 0:
                    parser.error("Requires a current offline debug driver with an in-memory clipboard")
            print("Driver SHA-256:", hashlib.sha256(image).hexdigest())
        sink.bind((LOCAL, 0))
        sink.listen()
        sink.settimeout(4)
        for scenario, baseline, profile in (
            ("home", BEFORE, PROFILE),
            ("payload-only", QUOTED, PROFILE),
            ("middle-only", AFTER, NESTED),
        ):
            home = tmp / scenario
            home.mkdir(mode=0o700)
            with socket.socket() as mixed, socket.socket() as controller, socket.socket(type=socket.SOCK_DGRAM) as udp:
                mixed.bind((LOCAL, 0))
                udp.bind(mixed.getsockname())
                controller.bind((LOCAL, 0))
                lab = Fixture(home, mixed.getsockname()[1], controller.getsockname()[1], baseline, profile)
            with ui.Driver(home, args.lang, output, binary) as app:
                if scenario == "home":
                    exercise(app, lab, sink, args.lang)
                else:
                    retained_change(app, lab, sink, args.lang, middle=scenario == "middle-only")
            for port in lab.port, lab.controller:
                with socket.socket() as probe:
                    assert probe.connect_ex((LOCAL, port)) != 0
    print(f"{args.lang}: PASS empty, preview, cancellation, old-only, new tracker, full chain, "
          "read failure, retry, exact copy, undo, narrow view, page searches, payload-only, "
          "middle-only, apply-failed and cleanup")


if __name__ == "__main__":
    main()
