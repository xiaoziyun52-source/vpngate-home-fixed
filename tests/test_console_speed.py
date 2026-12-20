#!/usr/bin/env python3
"""Offline tests: console single/batch speed test via a mock Clash API.

No live Mihomo/Clash and no network beyond loopback: the Clash client
gets an injected fetcher, and the HTTP integration part runs the real
console handler on an ephemeral 127.0.0.1 port.

Covers: concurrency cap 4, group-outside skip (never probed),
disabled-without-Clash (page + API), secret absent from page/JS/JSON/
log, non-loopback Clash API refusal (function + CLI), node-name
URL-encoding, progress snapshots, one-job-at-a-time, token required.
Run: python3 tests/test_console_speed.py
"""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import pathlib
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import ThreadingHTTPServer

ROOT = pathlib.Path(__file__).resolve().parent.parent
SECRET = "TEST-CLASH-SECRET-DO-NOT-LEAK"
TOKEN = "test-console-token"


def load_console():
    spec = importlib.util.spec_from_file_location(
        "console_speed", ROOT / "scripts/console.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["console_speed"] = mod
    spec.loader.exec_module(mod)
    return mod


console = load_console()
WEIRD = "a/b?x=1#frag z"
GROUP_NODES = [f"node-{i}" for i in range(10)] + [WEIRD, "slow-1", "err-1"]
PROXIES = {"proxies": {
    "家宽优选": {"type": "URLTest", "all": GROUP_NODES + ["DIRECT", "家宽备胎"]},
    "家宽备胎": {"type": "URLTest", "all": ["backup-1"]},
    "总出口": {"type": "Selector", "all": ["outside-1", "FRONT", "家宽优选"]},
    **{name: {"type": "OpenVPN"}
       for name in GROUP_NODES + ["backup-1", "outside-1", "FRONT"]},
}}
REPORT_NAMES = GROUP_NODES + ["backup-1", "outside-1", "FRONT"]


class MockClash:
    """Injected fetcher: records URLs/auth, tracks delay concurrency."""

    def __init__(self, delay_sleep=0.03):
        self.urls: list[str] = []
        self.auth: list = []
        self.delay_sleep = delay_sleep
        self._lock = threading.Lock()
        self._inflight = 0
        self.max_inflight = 0

    def __call__(self, url, headers, timeout):
        with self._lock:
            self.urls.append(url)
            self.auth.append(headers.get("Authorization"))
        path = urllib.parse.urlparse(url).path
        if path == "/version":
            return 200, {"version": "mock-1"}
        if path == "/proxies":
            return 200, PROXIES
        if path.startswith("/proxies/") and path.endswith("/delay"):
            name = urllib.parse.unquote(path[len("/proxies/"):-len("/delay")])
            with self._lock:
                self._inflight += 1
                self.max_inflight = max(self.max_inflight, self._inflight)
            try:
                time.sleep(self.delay_sleep)
                if name == "slow-1":
                    return 408, {"message": "Timeout"}
                if name == "err-1":
                    return 503, {"message": "unavailable"}
                return 200, {"delay": 42}
            finally:
                with self._lock:
                    self._inflight -= 1
        return 404, {"message": "not found"}


def expect_raises(fn, what):
    try:
        fn()
    except Exception:
        return
    raise AssertionError(f"{what} should have been refused")


def http(method, url, token=None, payload=None):
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    if token:
        req.add_header("X-Console-Token", token)
    if data:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, resp.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8")


def poll_job(base, job_id):
    seen_done = []
    for _ in range(200):
        status, body = http("GET", f"{base}/api/speed-test/{job_id}", TOKEN)
        assert status == 200, body
        snap = json.loads(body)
        seen_done.append(snap["done"])
        if snap["status"] != "running":
            assert seen_done == sorted(seen_done), "progress must not go backwards"
            return snap
        time.sleep(0.02)
    raise AssertionError("speed-test job did not finish")


def serve(handler):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{server.server_address[1]}"


def main() -> int:
    # 1. Loopback-only Clash API (incl. ::1), everything else refused.
    assert console.validate_clash_api("http://127.0.0.1:9090")
    assert console.validate_clash_api("http://localhost:9090")
    assert console.validate_clash_api("http://[::1]:9090")
    for bad in ("http://203.0.113.9:9090", "http://192.168.1.10:9090",
                "http://127.0.0.2:9090", "http://0.0.0.0:9090",
                "http://user:pass@127.0.0.1:9090",
                "http://127.0.0.1:9090/?x=1", "http://example.com:9090"):
        expect_raises(lambda b=bad: console.validate_clash_api(b),
                      f"clash api {bad}")

    # CLI refuses a non-loopback Clash API promptly, without echoing secret.
    proc = subprocess.run(
        [sys.executable, str(ROOT / "scripts/console.py"),
         "--clash-api", "http://203.0.113.9:9090",
         "--clash-secret", SECRET, "--port", "0"],
        capture_output=True, text=True, timeout=15)
    assert proc.returncode != 0, "non-loopback --clash-api must exit nonzero"
    assert SECRET not in proc.stdout + proc.stderr
    help_out = subprocess.run(
        [sys.executable, str(ROOT / "scripts/console.py"), "--help"],
        capture_output=True, text=True, timeout=15).stdout
    assert "--clash-group" in help_out and "--speed-timeout-ms" in help_out

    # 2. Node-name validation + URL encoding (path-injection defence).
    assert console.delay_path(WEIRD, 5000).startswith(
        "/proxies/a%2Fb%3Fx%3D1%23frag%20z/delay?")
    assert "/proxies/%2E%2E%2Fversion/delay?" in \
        console.delay_path("../version", 5000)
    for bad_name in ("", ".", "..", "bad\nname", "x" * 257):
        expect_raises(lambda b=bad_name: console.validate_node_name(b),
                      f"node name {bad_name!r}")
    for bad_ms in (0, 499, 10001):
        expect_raises(lambda b=bad_ms: console.validate_speed_timeout_ms(b),
                      f"timeout {bad_ms}")

    # 3. Engine: concurrency cap, group-outside skip, progress, secret.
    mock = MockClash()
    client = console.ClashClient("http://127.0.0.1:9090", SECRET, fetcher=mock)
    progress = []
    outcome = console.run_speed_test(
        client, REPORT_NAMES + ["bad\nname"], REPORT_NAMES,
        max_concurrency=99,  # must clamp to 4
        progress=lambda d, t, r: progress.append((d, t)))
    by_name = {r["name"]: r for r in outcome["results"]}
    assert 2 <= mock.max_inflight <= 4, mock.max_inflight
    assert by_name["outside-1"]["status"] == "skipped"  # 组外
    assert by_name["FRONT"]["status"] == "skipped"
    assert not any("outside-1" in u or "FRONT" in u for u in mock.urls), \
        "skipped nodes must never be probed"
    assert by_name["slow-1"]["status"] == "timeout"
    assert by_name["err-1"]["status"] == "error"
    assert by_name["node-0"] == {"name": "node-0", "status": "ok",
                                 "delay_ms": 42, "reason": ""}
    assert progress[-1] == (outcome["total"], outcome["total"])
    assert any("/proxies/a%2Fb%3Fx%3D1%23frag%20z/delay?" in u
               for u in mock.urls)
    assert mock.auth and all(a == f"Bearer {SECRET}" for a in mock.auth)
    assert SECRET not in json.dumps(outcome, ensure_ascii=False)

    # Explicit group: outside-1 becomes testable, FRONT still never tested.
    mock2 = MockClash(delay_sleep=0)
    client2 = console.ClashClient("http://127.0.0.1:9090", SECRET, fetcher=mock2)
    outcome2 = console.run_speed_test(
        client2, ["outside-1", "FRONT"], REPORT_NAMES, groups=["总出口"])
    by2 = {r["name"]: r for r in outcome2["results"]}
    assert by2["outside-1"]["status"] == "ok"
    assert by2["FRONT"]["status"] == "skipped"
    expect_raises(
        lambda: console.run_speed_test(client2, ["node-0"], REPORT_NAMES,
                                       groups=["不存在的组"]),
        "missing explicit group")

    # Batch cap: 105 in-group report nodes -> 100 tested, 5 skipped.
    many = [f"bulk-{i}" for i in range(105)]
    bulk_proxies = {"proxies": {
        "家宽优选": {"type": "URLTest", "all": many},
        **{n: {"type": "OpenVPN"} for n in many}}}

    def bulk_fetcher(url, headers, timeout):
        if urllib.parse.urlparse(url).path == "/proxies":
            return 200, bulk_proxies
        return 200, {"delay": 1}

    bulk_client = console.ClashClient(
        "http://127.0.0.1:9090", SECRET, fetcher=bulk_fetcher)
    bulk = console.run_speed_test(bulk_client, many, many, timeout_ms=500)
    assert bulk["counts"] == {"ok": 100, "timeout": 0, "error": 0,
                              "skipped": 5}, bulk["counts"]

    # 4. HTTP integration with mock Clash (real handler, ephemeral port).
    nodes = console.parse_report(
        [{"name": n, "country": "US", "proto": "tcp", "score": 100}
         for n in REPORT_NAMES])
    mock3 = MockClash(delay_sleep=0.05)
    handler = console.make_handler(
        nodes, "报告文件 report.json", "sub.yaml",
        console.clash_status("http://127.0.0.1:9090", SECRET, fetcher=mock3),
        TOKEN, clash_api="http://127.0.0.1:9090", clash_secret=SECRET,
        fetcher=mock3)
    server, base = serve(handler)
    log_buf = io.StringIO()
    try:
        with contextlib.redirect_stderr(log_buf):
            status, _ = http("GET", f"{base}/")  # no token
            assert status == 403
            status, _ = http("POST", f"{base}/api/speed-test",
                             payload={"names": ["node-0"]})
            assert status == 403
            status, page = http("GET", f"{base}/?token={TOKEN}")
            assert status == 200
            assert 'id="batchSpeed">' in page and 'id="speedProgress"' in page
            assert "批量测速（当前显示）" in page and "测速已禁用" not in page
            assert SECRET not in page

            # Batch job + a concurrent second job must be refused (409).
            status, body = http("POST", f"{base}/api/speed-test", TOKEN,
                                {"names": REPORT_NAMES})
            assert status == 202, body
            job = json.loads(body)
            assert SECRET not in body
            status, body = http("POST", f"{base}/api/speed-test", TOKEN,
                                {"name": "node-0"})
            assert status == 409, body
            snap = poll_job(base, job["job_id"])
            assert snap["status"] == "done" and snap["done"] == snap["total"]
            assert snap["counts"]["skipped"] == 2  # outside-1 + FRONT
            assert snap["counts"]["ok"] == 12
            assert SECRET not in json.dumps(snap, ensure_ascii=False)

            # Single-node job.
            status, body = http("POST", f"{base}/api/speed-test", TOKEN,
                                {"name": "backup-1"})
            assert status == 202, body
            snap = poll_job(base, json.loads(body)["job_id"])
            assert snap["counts"] == {"ok": 1, "timeout": 0, "error": 0,
                                      "skipped": 0}
            # Bad requests.
            status, _ = http("POST", f"{base}/api/speed-test", TOKEN,
                             {"names": "node-0"})
            assert status == 400
            status, _ = http("GET", f"{base}/api/speed-test/nope1234", TOKEN)
            assert status == 404
    finally:
        server.shutdown()
        server.server_close()
    log_text = log_buf.getvalue()
    assert SECRET not in log_text and TOKEN not in log_text, log_text
    assert "console POST /api/speed-test" in log_text

    # 5. No Clash: page read-only with disabled controls, API refuses.
    handler_off = console.make_handler(
        nodes, "报告文件 report.json", "sub.yaml",
        console.clash_status(None, SECRET), TOKEN)
    server_off, base_off = serve(handler_off)
    try:
        with contextlib.redirect_stderr(io.StringIO()):
            status, page = http("GET", f"{base_off}/?token={TOKEN}")
            assert status == 200
            assert 'id="batchSpeed" disabled' in page
            assert "测速已禁用" in page and SECRET not in page
            status, body = http("POST", f"{base_off}/api/speed-test", TOKEN,
                                {"names": ["node-0"]})
            assert status == 503, body
            assert SECRET not in body
    finally:
        server_off.shutdown()
        server_off.server_close()

    print("test_console_speed: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
