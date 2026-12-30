#!/usr/bin/env python3
"""Drive the native TUN consent UI with in-memory replies and a disposable profile.

Run after `cargo build --locked --features ui-driver`. No OS registration, tray,
global hotkey, service call, core, adapter or network is used in this test.
"""

import argparse
import json
import mmap
import os
from pathlib import Path
import runpy
import shutil
import sys
import tempfile
import uuid
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
UI = runpy.run_path(str(ROOT / "scripts/verify-ui.py"))
LANGUAGES = ("en", "zh-CN", "zh-TW", "ja", "ko", "de", "es", "ru", "id", "tr", "ar", "fa", "tt")


def seed(home, legacy):
    home.mkdir(mode=0o700)
    profile = dict(id=str(uuid.uuid4()), name="Local", updated=0,
                   yaml=(ROOT / "assets/local.yaml").read_text())
    network = dict(allow_lan=False, tun=False)
    if legacy:
        network.update(tun_yaml="file-descriptor: 9\nauto-route: false\nmtu: 1400\n")
    prefs = dict(start_core=False, check_app_on_launch=False, auto_check_update=False,
                 hotkeys_enabled=False, backup_on_change=False)
    state = dict(format=1, profiles=[profile], active=profile["id"], network=network, preferences=prefs)
    (home / "state.json").write_text(json.dumps(state))


def visible(app, name, width, height):
    item = app.wait_visible(name)
    b = item["bounds"]
    assert 0 <= b["x"] < b["x"] + b["width"] <= width, (name, b)
    assert 0 <= b["y"] < b["y"] + b["height"] <= height, (name, b)
    return item


def consent(app, name, width, height):
    app.run("wait 640")
    button = visible(app, "submit", width, height)
    cancel = visible(app, "cancel", width, height)
    assert not button["focused"] and button["label"] != cancel["label"]
    app.shot(name, 100)
    return button["label"]


def settings(app):
    app.click("settings")
    app.click("section-1")
    app.run("wait 350")


def check(app):
    app.click("tun-check")
    app.run("wait 550")
    app.dismiss()
    app.element("submit", False)


def network(app):
    data = json.loads(app.state.read_text())["network"]
    assert not data["tun"] and not data["allow_lan"]
    return data


def dispatched(app, enabled):
    # An enabled or disabled command must reach the driver's hard stop.
    # An absent dialog alone would also pass for a dead switch.
    notice = app.wait_visible("driver-notice")
    assert notice["label"] == ("TUN enable blocked" if enabled else "TUN cleanup blocked"), notice
    app.element("submit", False)
    app.dismiss()
    network(app)


def interrupted_session(app, width, height):
    # The actual Worker reports an unreadable receipt even with auto-start
    # off. Never submit a recovery action to an installed service.
    marker = app.state.parent / "tun-recovery.json"
    label = visible(app, "core-recover", width, height)["label"]

    def retry(source):
        if source in ("f8", "f9"):
            app.run(f"key ctrl-alt-shift-{source}")
        else:
            assert visible(app, source, width, height)["label"] == label
            app.click(source)
        dispatched(app, False)
        assert marker.read_bytes() == b"{"
        assert not (app.state.parent / "runtime/config.yaml").exists()
        network(app)

    for key in ("start-core", "toggle-core", "toggle-tun"):
        app.element(key, False)
    app.shot("cleanup-overview")
    for key in ("core-recover", "retry-tun", "f8", "f9"):
        retry(key)
    app.run("key ctrl-alt-shift-f10")
    app.run("key ctrl-alt-shift-f8")
    app.run("wait 350")
    app.element("submit", False)
    app.run("key ctrl-alt-shift-f11")
    dispatched(app, False)
    app.click("proxies")
    app.element("proxy-start", False)
    retry("proxy-recover")
    settings(app)
    app.element("tun", False)
    retry("tun-recover")
    check(app)
    for name in ("tun-install", "tun-repair", "tun-uninstall", "tun-approve"):
        app.element(name, False)
    app.click("section-2")
    app.element("run", False)
    app.element("restart", False)
    retry("run-recover")


def edit(app, legacy):
    before = network(app)
    app.click("tun-config")
    app.run("wait 350")
    assert app.element("stack-0")["selected"]
    field, = app.fields()
    assert field["value"] == ("1400" if legacy else "")
    assert not app.fields("multiline_text_input")
    app.shot("legacy-adapter" if legacy else "adapter")
    for index in (1, 2, 3):
        app.click(f"stack-{index}")
        assert app.element(f"stack-{index}")["selected"]
    if legacy:
        app.click("submit")
        app.run("wait 300")
        app.element("submit")
        assert network(app) == before
        assert not app.element("flag-2")["checked"]
        app.click("flag-2")
        assert app.element("flag-2")["checked"]
    else:
        if sys.platform == "linux":
            app.element("flag-2", False)
        else:
            assert app.element("flag-2")["checked"]
    app.replace(field, "1279")
    app.click("submit")
    app.run("wait 300")
    app.element("submit")
    assert network(app) == before
    app.replace(app.fields()[0], "1280")
    app.save()
    after = network(app)
    assert after["tun_stack"] == "mips" and "1280" in after["tun_yaml"]
    assert "file-descriptor" not in after["tun_yaml"]
    assert "auto-route: false" not in after["tun_yaml"]
    app.click("tun-config")
    app.run("wait 320")
    assert app.fields()[0]["value"] == "1280" and app.element("stack-3")["selected"]
    app.cancel()
    assert network(app) == after
    if sys.platform != "linux" and app.output.name in ("en", "zh-CN", "ar", "fa") and not legacy:
        native_adapter(app, after)


def native_adapter(app, before):
    app.click("tun-config")
    app.run("wait 320")
    assert app.element("dns-mode-0")["selected"]
    for index in (1, 3, 2):
        app.click(f"dns-mode-{index}")
        assert app.element(f"dns-mode-{index}")["selected"]
    app.click("advanced")
    app.run("wait 350")
    app.shot("adapter-advanced")
    assert not app.element("flag-5")["checked"] and app.element("flag-6")["checked"]
    app.click("flag-5")
    app.click("flag-6")
    _, device = app.fields()
    name = "JetClash-1" if os.name == "nt" else "utun2048"
    app.replace(device, name)
    hijack, exclude = app.fields("multiline_text_input")
    assert hijack["value"] == "any:53" and not exclude["value"]
    app.replace(hijack, "tcp://any:53")
    # On a short window the center of the last field may lie behind the
    # sticky footer. Scroll over its label, outside the multiline input.
    def set_exclusion(value):
        first, last = app.fields("multiline_text_input")
        assert first["value"] == "tcp://any:53"
        area = first["bounds"]
        app.run(f'scroll {int(area["x"] + 40)} {int(area["y"] - 15)} 0 -240')
        app.run("wait 300")
        last = app.fields("multiline_text_input")[1]
        box = last["bounds"]
        assert box["y"] + box["height"] <= app.element("submit")["bounds"]["y"], box
        app.replace(last, value)
        assert app.fields("multiline_text_input")[1]["value"] == value

    set_exclusion("192.0.2.1/24")
    app.click("submit")
    app.run("wait 300")
    app.element("dialog-error")
    assert network(app) == before
    set_exclusion("192.0.2.0/24")
    app.shot("adapter-routes")
    app.save()
    after = network(app)
    assert all(item in after["tun_yaml"] for item in (
        name, "native", "strict-route: true", "auto-detect-interface: false",
        "tcp://any:53", "192.0.2.0/24"))
    app.click("tun-config")
    app.run("wait 320")
    assert app.element("dns-mode-2")["selected"]
    app.click("flag-2")
    app.click("submit")
    app.run("wait 300")
    app.element("dialog-error")
    assert network(app) == after
    app.click("advanced")
    app.run("wait 320")
    assert app.element("flag-5")["checked"] and not app.element("flag-6")["checked"]
    app.click("flag-5")
    app.save()
    assert "auto-route: false" in network(app)["tun_yaml"]


def exercise(app, mode, narrow):
    width, height = (820, 560) if narrow else (1192, 770)
    if narrow:
        app.run(f"resize {width} {height}")
        app.run("wait 350")
    if mode in ("update-repair", "update-decline"):
        consent(app, "update-repair", width, height)
        if mode == "update-repair":
            app.click("submit")
            dispatched(app, True)
        else:
            app.cancel()
        app.run("wait 750")
        app.element("submit", False)
        app.element("driver-notice", False)
        assert not app.element("toggle-tun")["checked"]
    elif mode in ("update-missing", "update-ready"):
        app.run("wait 750")
        app.element("submit", False)
        app.element("driver-notice", mode == "update-missing")
    elif mode == "interrupted":
        interrupted_session(app, width, height)
    elif mode == "install":
        # The tray and shortcut converge on the same desktop action. The
        # driver delivers that action locally without invoking a window manager.
        app.run("key ctrl-alt-shift-f9")
        install = consent(app, "install", width, height)
        app.cancel()
        assert not app.element("toggle-tun")["checked"]
        app.click("toggle-tun")
        assert consent(app, "overview-install", width, height) == install
        app.click("submit")
        dispatched(app, True)
        assert not app.element("toggle-tun")["checked"]
        settings(app)
        check(app)
        app.element("tun-install", False)
        app.shot("authorized")
        if narrow:
            app.run("scroll 440 328 0 -230")
            app.run("wait 320")
        app.click("tun-repair")
        consent(app, "repair", width, height)
        app.click("submit")
        assert "blocked" not in app.wait_visible("driver-notice")["label"]
        app.element("submit", False)
        app.dismiss()
        app.click("tun-uninstall")
        consent(app, "uninstall", width, height)
        app.click("submit")
        app.run("wait 550")
        app.dismiss()
        app.element("submit", False)
        app.element("tun-install")
        app.element("tun-repair", False)
        app.element("tun-uninstall", False)
        edit(app, False)
    elif mode == "cancel":
        app.click("toggle-tun")
        consent(app, "before-cancel", width, height)
        app.click("submit")
        app.wait_visible("dismiss")
        app.shot("declined")
        app.element("submit", False)
        assert not app.element("toggle-tun")["checked"]
        app.dismiss()
        settings(app)
        check(app)
        app.element("tun-install")
        edit(app, True)
    elif mode == "ready":
        # A queued recovery event from a previous menu must be inert.
        app.run("key ctrl-alt-shift-f8")
        app.run("wait 560")
        app.element("submit", False)
        assert not app.element("toggle-tun")["checked"]
        app.run("key ctrl-alt-shift-f9")
        dispatched(app, True)
        app.click("toggle-tun")
        app.click("settings")
        app.run("wait 600")
        app.element("submit", False)
        assert "blocked" not in app.wait_visible("driver-notice")["label"]
        app.dismiss()
        app.click("section-1")
        app.click("tun")
        dispatched(app, True)
        app.click("tun")
        app.run("key ctrl-alt-shift-f10")
        app.run("wait 560")
        app.run("key ctrl-alt-shift-f11")
        app.run("wait 350")
        app.element("submit", False)
        app.element("driver-notice", False)
    elif mode == "incompatible":
        settings(app)
        check(app)
        app.element("tun-install", False)
        app.element("tun-repair", False)
        app.click("tun-uninstall")
        consent(app, "revoke", width, height)
        app.cancel()
    elif mode == "approval":
        settings(app)
        check(app)
        app.element("tun-uninstall")
        app.click("tun-approve")
        consent(app, "approval", width, height)
        app.click("submit")
        app.run("wait 600")
        app.element("submit", False)
        app.dismiss()
        app.element("tun-approve")
    elif mode == "repair":
        app.click("toggle-tun")
        consent(app, "failed-service", width, height)
        app.click("submit")
        dispatched(app, True)
    elif mode in ("untrusted", "relocate"):
        app.click("toggle-tun")
        app.wait_visible("dismiss")
        app.element("submit", False)
        assert not app.element("toggle-tun")["checked"]
        app.shot(mode)
        app.dismiss()
        settings(app)
        check(app)
        for name in ("tun-install", "tun-repair", "tun-uninstall", "tun-approve"):
            app.element(name, False)
        app.shot(mode + "-settings")
    else:
        raise ValueError(mode)
    network(app)
    assert not (app.state.parent / "runtime/config.yaml").exists()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lang", nargs="+", choices=LANGUAGES, default=["en", "zh-CN", "ar"])
    parser.add_argument("--all", action="store_true")
    args = parser.parse_args()
    if not __debug__ or sys.platform not in ("linux", "darwin", "win32"):
        parser.error("Run with assertions on a supported native desktop")
    output = ROOT / "target/ui/tun"
    if dest := os.environ.get("JETCLASH_UI_OUTPUT"):
        output = (ROOT / dest).resolve() / "tun"
        if not output.is_relative_to((ROOT / "target").resolve()):
            parser.error("JETCLASH_UI_OUTPUT must be inside target/")
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output) as temp:
        program = Path(temp) / ("jetclash.exe" if os.name == "nt" else "jetclash")
        shutil.copy(UI["BINARY"], program)
        with program.open("rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as image:
            if image.find(b"JETCLASH_DRIVER_TUN") < 0:
                parser.error("Rebuild the native debug ui-driver")
        for lang in LANGUAGES if args.all else args.lang:
            cases = ["install", "untrusted", "relocate"]
            if sys.platform in ("darwin", "win32"):
                cases.append("interrupted")
            if lang in ("en", "zh-CN", "ar", "fa"):
                cases.extend(["cancel", "ready", "incompatible", "repair",
                              "update-repair", "update-decline", "update-missing", "update-ready"])
                if sys.platform == "darwin":
                    cases.append("approval")
            folder = output / lang
            folder.mkdir(exist_ok=True)
            for case in cases:
                home = Path(temp) / f"{lang}-{case}"
                seed(home, case == "cancel")
                if case == "interrupted":
                    (home / "tun-recovery.json").write_bytes(b"{")
                status = {"interrupted": "ready", "update-decline": "update-repair"}.get(case, case)
                with patch.dict(os.environ, JETCLASH_DRIVER_TUN=status), \
                        UI["Driver"](home, lang, folder, program) as app:
                    exercise(app, case, lang != "en" and case in ("install", "untrusted", "relocate", "interrupted"))
                if case == "interrupted":
                    assert (home / "tun-recovery.json").read_bytes() == b"{"
                print("PASS", lang, case, flush=True)


if __name__ == "__main__":
    main()
