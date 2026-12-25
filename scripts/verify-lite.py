#!/usr/bin/env python3
"""macOS: run after cargo build --locked --features ui-driver.

Compare the same JetClash PID on Rules, in hidden lite mode and after wake.
Only the local core runs alongside it; no traffic generator or subscription.
The driver injects keys in-process, without activating the desktop window.
"""
import argparse
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import socket
import statistics
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch


ui = runpy.run_path(str(Path(__file__).with_name("verify-ui.py")))
RULES = 20_000
PROFILE = "a5129c55-1678-48f8-b2c6-f0d7a3b55491"


def domain(i):
    return f"lite-{i:05d}.invalid"


def fixture(port):
    yaml = ("proxies: []\nproxy-groups:\n  - name: LiteLab\n    type: select\n"
            "    proxies: [REJECT, DIRECT]\nrules:\n")
    yaml += "".join(f"  - DOMAIN,{domain(i)},REJECT\n" for i in range(RULES))
    # Overview only offers groups reachable from the active rules. Keep the
    # selector local to loopback and the indexed domain rows unchanged.
    yaml += "  - IP-CIDR,127.0.0.1/32,LiteLab,no-resolve\n"
    yaml += "  - MATCH,REJECT\n"
    return dict(format=1, active=PROFILE,
                profiles=[dict(id=PROFILE, name="LiteLab", updated=1, source=None, yaml=yaml)],
                network=dict(mixed_port=port, allow_lan=False, tun=False, dns_enabled=False,
                             builtins=False, pac=False, guard_seconds=0),
                preferences=dict(start_core=True, start_page="rules", language="en",
                                 live_interval_ms=500, auto_delay_minutes=0, auto_lite_minutes=0,
                                 check_app_on_launch=False, auto_check_update=False,
                                 hotkeys_enabled=False, hotkeys={}, auto_backup_hours=0))


def cpu_seconds(value):
    # Darwin ps time: [[days-]hours:]minutes:seconds.hundredths.
    days, _, clock = value.rpartition("-")
    total = int(days or 0) * 86400
    return total + sum(float(part) * 60**i for i, part in enumerate(reversed(clock.split(":"))))


def sample(process):
    if process.poll() is not None:
        raise RuntimeError("JetClash exited during measurement")
    start = time.monotonic()
    cpu, rss = subprocess.check_output(
        ["/bin/ps", "-p", str(process.pid), "-o", "time=", "-o", "rss="],
        text=True, env={"LC_ALL": "C"}, timeout=5).split()
    return (start + time.monotonic()) / 2, cpu_seconds(cpu), int(rss) / 1024


def measure(process, seconds):
    # No driver commands during settling or sampling: even find can force a frame.
    time.sleep(2)
    start, cpu, rss = sample(process)
    memory = [rss]
    for i in range(1, seconds + 1):
        time.sleep(max(0, start + i - time.monotonic()))
        end, current, rss = sample(process)
        memory.append(rss)
    elapsed = end - start
    assert current >= cpu and min(memory) > 0
    return dict(wall_s=round(elapsed, 3), cpu_s=round(current - cpu, 3),
                cpu_pct_one_core=round(100 * (current - cpu) / elapsed, 3),
                rss_median_mib=round(statistics.median(memory), 2),
                rss_range_mib=[round(min(memory), 2), round(max(memory), 2)])


def check_rules(app):
    first = app.wait_visible("rule-0", timeout=20)
    ready = time.monotonic()
    assert app.element("rules")["selected"] and app.element("rule-tab-0")["selected"]
    rows = [first["label"], app.element("rule-1")["label"]]
    for i, label in enumerate(rows):
        assert label.endswith(f",{domain(i)},REJECT"), label
    return ready, rows


def check_tail(app):
    # Virtualized rows retain their original rule index when filtered.
    app.run("key cmd-f")
    app.run(f"type {domain(RULES - 1)}")
    label = app.wait_visible(f"rule-{RULES - 1}")["label"]
    assert label.endswith(f",{domain(RULES - 1)},REJECT"), label
    app.click("clear-query")
    check_rules(app)
    return label


def check_hidden(app):
    deadline = time.monotonic() + 5
    while app.run("find id:rule-0")["count"]:
        if time.monotonic() >= deadline:
            raise RuntimeError("F10 did not clear the rendered rules; check the lite driver hook")
        app.run("wait 100")


def verify(app, seconds, state):
    check_rules(app)
    tail = check_tail(app)
    runtime = app.state.parent / "runtime" / "config.yaml"
    port = state["network"]["mixed_port"]
    assert re.search(rf"^mixed-port:\s*{port}\s*$", runtime.read_text(), re.M)
    before = json.loads(app.state.read_text())
    assert before["active"] == PROFILE and before["network"]["mixed_port"] == port
    assert before["profiles"][0]["yaml"] == state["profiles"][0]["yaml"]
    result = dict(app_pid=app.process.pid, domain_rules=RULES)
    result["visible"] = measure(app.process, seconds)
    _, rows = check_rules(app)
    start = time.monotonic()
    app.run("key ctrl-alt-shift-f10")
    check_hidden(app)
    result["hide_to_rows_cleared_ms"] = round((time.monotonic() - start) * 1000)
    result["hidden_lite"] = measure(app.process, seconds)
    app.element("rule-0", False)
    start = time.monotonic()
    app.run("key ctrl-alt-shift-f11")
    ready, restored = check_rules(app)
    result["wake_to_first_row_ms"] = round((ready - start) * 1000)
    assert restored == rows and check_tail(app) == tail
    result["resumed"] = measure(app.process, seconds)
    check_rules(app)
    app.click("home")
    app.click("quick-switch")
    assert {app.wait_visible(f"quick-proxy-{i}")["label"] for i in range(2)} == {"REJECT", "DIRECT"}
    app.close_modal()
    assert json.loads(app.state.read_text()) == before, "Persistent state changed across lite mode"
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seconds", type=int, default=15, help="Seconds per phase (5–60)")
    args = parser.parse_args()
    if sys.platform != "darwin" or not __debug__ or not 5 <= args.seconds <= 60:
        parser.error("Requires macOS, Python assertions enabled and --seconds 5–60")
    started = time.monotonic()
    output = ui["ROOT"] / "target" / "ui"
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="lite-", dir=output) as tmp:
        root = Path(tmp)
        home = root / "home"
        home.mkdir(mode=0o700)
        binary = root / "jetclash"
        shutil.copy(ui["BINARY"], binary)
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            state = fixture(sock.getsockname()[1])
            (home / "state.json").write_text(json.dumps(state))
        # Driver supplies HOME, JETCLASH_HOME, NO_PROXY and stdin driver flags.
        # Do not inherit user overrides, proxy variables or startup scripts.
        env = dict(PATH="/usr/bin:/bin:/usr/sbin:/sbin", TMPDIR=tmp,
                   CFFIXED_USER_HOME=str(home), LANG="en_US.UTF-8")
        with patch.dict(os.environ, env, clear=True):
            with ui["Driver"](home, "en", root, binary) as app:
                report = verify(app, args.seconds, state)
    report["total_s"] = round(time.monotonic() - started, 3)
    print(json.dumps(report, indent=2))
    print("App only; excludes Mihomo. CPU time has ~10 ms resolution; RSS includes retained "
          "allocator pages and varies under memory pressure. Wake includes driver polling "
          "(~100 ms). Repeat on an idle Mac; resource deltas are descriptive, not thresholds.",
          file=sys.stderr)


if __name__ == "__main__":
    main()
