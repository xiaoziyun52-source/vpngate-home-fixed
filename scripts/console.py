#!/usr/bin/env python3
"""Local web console for the vpngate-home skill (stdlib only).

Clean-room implementation, written from scratch for this package.

What it does:
- Serves a single status page on 127.0.0.1 only (default port 8787).
  Any other --host is refused outright; there is no LAN/WAN mode.
- Access requires a token (--token, $CONSOLE_TOKEN, or auto-generated).
  The startup message prints only the local URL containing the token.
  Missing/wrong token gets HTTP 403 and no page content.
- Shows status cards (node count, countries, protocols, average
  score/speed, report source) and a node table with client-side
  filtering (keyword / country / protocol / minimum score) and
  click-to-sort column headers.
- --report report.json accepts a JSON array, {"nodes": [...]}, or
  {"report": [...]}. A missing/unreadable report file degrades to an
  empty state with a visible warning instead of crashing.
- --config sub.yaml is optional; only its basename and an approximate
  proxy count are shown. The file content is never rendered (it may
  contain subscription URLs or credentials).
- Optional --clash-api http://127.0.0.1:9090 enables single-node and
  batch delay tests through that already-configured local Clash /
  Mihomo API only (GET /proxies to find group membership, then
  GET /proxies/{name}/delay per node). The API URL must be loopback
  (127.0.0.1 / localhost / [::1]); anything else is refused so the
  secret can never be sent to a remote host. The secret comes from
  --clash-secret or $CLASH_SECRET and is only ever sent as an
  Authorization header to that loopback API: it is never written
  into the page, the frontend JS, the JSON API, or the access log.
  Without --clash-api the page stays read-only and the speed-test
  controls are visibly disabled.
- Speed-test safety bounds: at most 4 concurrent delay requests
  (and only one batch job at a time), at most 100 nodes per batch,
  per-node timeout --speed-timeout-ms (500-10000, default 5000).
  Only nodes that are both in the report (when a report is loaded)
  and members of a speed group are tested; group-outside nodes are
  skipped, never probed. Speed groups default to groups whose name
  contains 优选/备胎, else URLTest groups; --clash-group NAME
  (repeatable) pins explicit group(s). Node names are validated and
  URL-encoded as a single path segment, so a name cannot inject
  extra path/query into the Clash API request. Results only update
  the delay column in the page; nothing here mutates a config,
  switches a node, or writes any file.

All node-supplied strings are HTML-escaped before rendering.

Not end-to-end tested against a live Mihomo/Clash API; the offline
--self-test covers token checks, host refusal, report parsing,
filter/sort pure functions, escaping, secret non-disclosure, and
the speed-test engine against a mock Clash fetcher (concurrency
cap, group-outside skip, disabled-without-Clash, non-loopback
refusal, node-name encoding).
"""

from __future__ import annotations

import argparse
import html
import json
import os
import re
import secrets
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ALLOWED_HOSTS = {"127.0.0.1", "localhost"}
ALLOWED_CLASH_HOSTS = {"127.0.0.1", "localhost", "::1"}
DEFAULT_PORT = 8787

# Speed-test bounds (hard caps; the browser cannot raise them).
MAX_SPEED_CONCURRENCY = 4
MAX_SPEED_BATCH = 100
MAX_SPEED_REQUEST_NAMES = 500
DEFAULT_SPEED_TIMEOUT_MS = 5000
MIN_SPEED_TIMEOUT_MS = 500
MAX_SPEED_TIMEOUT_MS = 10000
# Fixed probe URL handed to Clash's delay endpoint (same target the
# generated url-test groups use). Not browser-supplied.
DELAY_TEST_URL = "https://www.gstatic.com/generate_204"
# Group-name markers for the default speed groups in this package
# (家宽优选 / 家宽备胎, also multi-country US家宽优选 etc.).
SPEED_GROUP_MARKERS = ("优选", "备胎")
# Members that must never be delay-tested even if a group lists them.
NEVER_TEST = {"DIRECT", "REJECT", "GLOBAL", "FRONT"}


# --------------------------------------------------------------------------
# Pure helpers (unit-tested by --self-test)
# --------------------------------------------------------------------------

def validate_host(host: str) -> str:
    """Return the bind address, or raise ValueError for non-loopback hosts."""
    h = (host or "").strip().lower()
    if h not in ALLOWED_HOSTS:
        raise ValueError(
            f"refusing to bind non-loopback host {host!r}: "
            "console only supports 127.0.0.1 / localhost"
        )
    return "127.0.0.1"


def token_ok(provided: str | None, expected: str) -> bool:
    if not provided or not expected:
        return False
    return secrets.compare_digest(str(provided), str(expected))


def _num(value, default=0.0) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def normalize_node(raw) -> dict:
    """Coerce one report entry into a fixed, display-safe shape."""
    if not isinstance(raw, dict):
        raw = {"name": str(raw)}
    name = raw.get("name") or raw.get("hostname") or raw.get("host") or "(unnamed)"
    country = raw.get("country") or raw.get("CountryShort") or raw.get("country_code") or ""
    proto = raw.get("proto") or raw.get("protocol") or raw.get("type") or ""
    return {
        "name": str(name),
        "country": str(country).upper(),
        "proto": str(proto).lower(),
        "server": str(raw.get("server") or raw.get("ip") or ""),
        "port": int(_num(raw.get("port"))),
        "score": _num(raw.get("score")),
        "speed": _num(raw.get("speed")),
        "ping": _num(raw.get("ping", raw.get("latency"))),
    }


def parse_report(data) -> list[dict]:
    """Accept a list, {"nodes": [...]}, or {"report": [...]}."""
    if isinstance(data, dict):
        for key in ("nodes", "report"):
            if isinstance(data.get(key), list):
                data = data[key]
                break
        else:
            raise ValueError("report object must contain a 'nodes' or 'report' array")
    if not isinstance(data, list):
        raise ValueError("report must be a JSON array or an object with nodes/report")
    return [normalize_node(item) for item in data]


def load_report(path: str | None) -> tuple[list[dict], str]:
    """Return (nodes, source_label). Missing/bad file -> empty + warning label."""
    if not path:
        return [], "未提供 --report（空状态）"
    p = Path(path)
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        return parse_report(data), f"报告文件 {p.name}"
    except FileNotFoundError:
        return [], f"报告文件不存在：{p.name}（空状态，未崩溃）"
    except (ValueError, OSError) as exc:
        return [], f"报告文件无法解析：{p.name}（{type(exc).__name__}，空状态）"


def filter_nodes(nodes, keyword="", country="", proto="", min_score=0.0) -> list[dict]:
    kw = (keyword or "").strip().lower()
    country = (country or "").strip().upper()
    proto = (proto or "").strip().lower()
    out = []
    for n in nodes:
        if kw and kw not in n["name"].lower() and kw not in n["server"].lower():
            continue
        if country and n["country"] != country:
            continue
        if proto and n["proto"] != proto:
            continue
        if n["score"] < float(min_score or 0):
            continue
        out.append(n)
    return out


def sort_nodes(nodes, key="score", reverse=True) -> list[dict]:
    allowed = {"name", "country", "proto", "score", "speed", "ping"}
    k = key if key in allowed else "score"
    return sorted(nodes, key=lambda n: n[k], reverse=bool(reverse))


def summarize(nodes) -> dict:
    countries = sorted({n["country"] for n in nodes if n["country"]})
    protos = sorted({n["proto"] for n in nodes if n["proto"]})
    count = len(nodes)
    return {
        "count": count,
        "countries": countries,
        "protos": protos,
        "avg_score": (sum(n["score"] for n in nodes) / count) if count else 0.0,
        "avg_speed": (sum(n["speed"] for n in nodes) / count) if count else 0.0,
    }


def config_summary(path: str | None) -> str:
    """Basename + approximate proxy count only; content is never rendered."""
    if not path:
        return "未提供 --config"
    p = Path(path)
    try:
        text = p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return f"配置文件不存在：{p.name}"
    count = sum(1 for line in text.splitlines() if line.strip().startswith("- name:"))
    return f"{p.name}（约 {count} 个 proxies 条目，内容不展示）"


# --------------------------------------------------------------------------
# Clash / Mihomo API client (loopback only) + speed-test engine
# --------------------------------------------------------------------------

class SpeedTestError(Exception):
    """Generic, secret-free speed-test failure (safe to show the user)."""


def validate_clash_api(url: str) -> str:
    """Only loopback http(s) API bases are allowed (secret must stay local)."""
    raw = (url or "").strip()
    if not raw or any(ord(c) < 0x21 or ord(c) == 0x7F for c in raw):
        raise ValueError("refusing malformed --clash-api value")
    parsed = urllib.parse.urlparse(raw)
    try:
        _port = parsed.port  # raises ValueError on a bogus port
    except ValueError:
        raise ValueError("refusing --clash-api with an invalid port") from None
    if (
        parsed.scheme not in ("http", "https")
        or (parsed.hostname or "").lower() not in ALLOWED_CLASH_HOSTS
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError(
            "refusing non-loopback --clash-api: only http(s)://127.0.0.1[:port], "
            "http(s)://localhost[:port] or http(s)://[::1][:port] without "
            "userinfo/query (the secret must never leave this host)"
        )
    return raw.rstrip("/")


def validate_node_name(name) -> str:
    """Validate one node/group name before it reaches a Clash API path.

    Rejects empty/overlong/control-character names and bare "." / ".."
    segments. Everything else (including "/" "?" "#") is allowed here
    and neutralised by URL-encoding in delay_path(), so a name always
    stays a single path segment.
    """
    if not isinstance(name, str) or not name or len(name) > 256:
        raise ValueError("invalid node name")
    if name in (".", ".."):
        raise ValueError("invalid node name")
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in name):
        raise ValueError("invalid node name")
    return name


def validate_speed_timeout_ms(value) -> int:
    try:
        ms = int(value)
    except (TypeError, ValueError):
        raise ValueError("--speed-timeout-ms must be an integer") from None
    if not MIN_SPEED_TIMEOUT_MS <= ms <= MAX_SPEED_TIMEOUT_MS:
        raise ValueError(
            f"--speed-timeout-ms must be {MIN_SPEED_TIMEOUT_MS}-{MAX_SPEED_TIMEOUT_MS}"
        )
    return ms


def delay_path(name: str, timeout_ms: int) -> str:
    """Clash delay endpoint path with the node name as one encoded segment."""
    validate_node_name(name)
    query = urllib.parse.urlencode(
        {"timeout": validate_speed_timeout_ms(timeout_ms), "url": DELAY_TEST_URL}
    )
    # quote() never encodes "."; encode it too so "..%2F" style names
    # cannot become a dot-segment after server-side unescaping.
    encoded = urllib.parse.quote(name, safe="").replace(".", "%2E")
    return f"/proxies/{encoded}/delay?{query}"


def _default_fetcher(url: str, headers: dict, timeout: float) -> tuple[int, dict]:
    """GET url -> (status, parsed JSON dict). Raises OSError on transport errors."""
    req = urllib.request.Request(url, method="GET")
    for key, value in headers.items():
        req.add_header(key, value)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status, body = resp.status, resp.read(1 << 20)
    except urllib.error.HTTPError as exc:
        status, body = exc.code, exc.read(1 << 20)
    try:
        payload = json.loads(body.decode("utf-8", "replace"))
    except ValueError:
        payload = {}
    return status, payload if isinstance(payload, dict) else {}


class ClashClient:
    """Minimal read-only Clash/Mihomo client pinned to a loopback base URL.

    fetcher(url, headers, timeout_seconds) -> (status, payload dict)
    is injectable for offline tests; the default uses urllib. The
    secret only ever travels in the Authorization header to the
    validated loopback base.
    """

    def __init__(self, api_url: str, secret: str | None = None, fetcher=None):
        self.api_url = validate_clash_api(api_url)
        self._secret = secret or None
        self._fetcher = fetcher or _default_fetcher

    def _get(self, path: str, timeout: float) -> tuple[int, dict]:
        headers = {"Accept": "application/json"}
        if self._secret:
            headers["Authorization"] = f"Bearer {self._secret}"
        try:
            return self._fetcher(self.api_url + path, headers, timeout)
        except SpeedTestError:
            raise
        except Exception as exc:  # transport error: report type only, no URL/secret
            raise SpeedTestError(
                f"Clash API 请求失败（{type(exc).__name__}）"
            ) from None

    def version(self) -> str:
        status, payload = self._get("/version", timeout=2.0)
        if status != 200:
            raise SpeedTestError(f"Clash API /version 返回 HTTP {status}")
        return str(payload.get("version", "?"))[:64]

    def proxies(self) -> dict:
        status, payload = self._get("/proxies", timeout=3.0)
        if status != 200 or not isinstance(payload.get("proxies"), dict):
            raise SpeedTestError(f"Clash API /proxies 返回 HTTP {status}")
        return payload["proxies"]

    def delay(self, name: str, timeout_ms: int) -> dict:
        """One node's delay result; never raises for per-node failures."""
        path = delay_path(name, timeout_ms)  # validates + encodes the name
        # HTTP wait is bounded: Clash's own timeout plus a small grace.
        http_timeout = min(timeout_ms / 1000.0 + 2.0, MAX_SPEED_TIMEOUT_MS / 1000.0 + 2.0)
        try:
            status, payload = self._get(path, timeout=http_timeout)
        except SpeedTestError as exc:
            return {"name": name, "status": "error", "delay_ms": None,
                    "reason": str(exc)}
        if status == 200:
            delay = payload.get("delay")
            if isinstance(delay, (int, float)) and 0 <= delay <= 60000:
                return {"name": name, "status": "ok",
                        "delay_ms": int(round(delay)), "reason": ""}
            return {"name": name, "status": "error", "delay_ms": None,
                    "reason": "Clash API 未返回有效延迟"}
        message = str(payload.get("message", "")).lower()
        if status == 408 or "timeout" in message or "deadline" in message:
            return {"name": name, "status": "timeout", "delay_ms": None,
                    "reason": f"超过 {timeout_ms} ms 未响应"}
        return {"name": name, "status": "error", "delay_ms": None,
                "reason": f"Clash API 返回 HTTP {status}"}


def clash_status(api_url: str | None, secret: str | None, fetcher=None) -> str:
    """One read-only GET /version at startup. Never returns the secret."""
    if not api_url:
        return "未配置 Clash API（只读展示报告数据，测速已禁用）"
    try:
        version = ClashClient(api_url, secret, fetcher=fetcher).version()
        return f"Clash API 可达（version={version}，测速仅测延迟）"
    except Exception as exc:  # noqa: BLE001 - status text only, no secret involved
        label = str(exc) if isinstance(exc, SpeedTestError) else type(exc).__name__
        return f"Clash API 不可达（{label}，只读展示报告数据）"


def extract_group_members(proxies: dict, groups=None) -> tuple[set, list]:
    """Return (member names, group names used) for the speed groups.

    Explicit groups must exist and be groups. Otherwise prefer this
    package's 优选/备胎 groups, then any URLTest group. Members that
    are themselves groups, or in NEVER_TEST, are excluded.
    """
    group_infos = {
        name: info for name, info in proxies.items()
        if isinstance(info, dict) and isinstance(info.get("all"), list)
    }
    if groups:
        used = []
        for group in groups:
            validate_node_name(group)
            if group not in group_infos:
                raise SpeedTestError(f"Clash 中不存在测速组：{group}")
            used.append(group)
    else:
        used = [g for g in group_infos
                if any(marker in g for marker in SPEED_GROUP_MARKERS)]
        if not used:
            used = [g for g, info in group_infos.items()
                    if str(info.get("type", "")).lower() in ("urltest", "url-test")]
        if not used:
            raise SpeedTestError(
                "Clash 中未找到测速组（优选/备胎或 URLTest），"
                "请用 --clash-group 指定组名"
            )
    members = set()
    for group in used:
        for member in group_infos[group]["all"]:
            if isinstance(member, str) and member not in group_infos \
                    and member not in NEVER_TEST:
                members.add(member)
    return members, used


def run_speed_test(client: ClashClient, requested_names, report_names=(),
                   groups=None, timeout_ms: int = DEFAULT_SPEED_TIMEOUT_MS,
                   max_concurrency: int = MAX_SPEED_CONCURRENCY,
                   progress=None) -> dict:
    """Test requested nodes' delay via Clash; skip anything out of scope.

    Scope: a node is probed only if it is a member of a speed group
    and (when a report is loaded) present in the report. Everything
    else comes back as status="skipped" with a reason and is never
    sent to Clash. progress(done, total, result) is called as each
    result lands (skipped results first). Concurrency is clamped to
    MAX_SPEED_CONCURRENCY no matter what the caller asks for.
    """
    timeout_ms = validate_speed_timeout_ms(timeout_ms)
    workers = max(1, min(int(max_concurrency or 1), MAX_SPEED_CONCURRENCY))
    members, used_groups = extract_group_members(client.proxies(), groups)

    if requested_names is None:
        candidates = list(report_names) if report_names else sorted(members)
    else:
        candidates = list(requested_names)
    # Dedupe, preserving order.
    seen, ordered = set(), []
    for name in candidates:
        key = name if isinstance(name, str) else repr(name)
        if key not in seen:
            seen.add(key)
            ordered.append(name)

    report_set = set(report_names or ())
    results: dict[str, dict] = {}
    to_test: list[str] = []
    for index, name in enumerate(ordered):
        reason = None
        try:
            validate_node_name(name)
        except ValueError:
            reason = "节点名不合法，已跳过"
        if reason is None and index >= MAX_SPEED_BATCH:
            reason = f"超过单批上限 {MAX_SPEED_BATCH}，已跳过"
        if reason is None and report_set and name not in report_set:
            reason = "不在报告节点中，已跳过"
        if reason is None and name not in members:
            reason = "组外节点，已跳过"
        if reason is None:
            to_test.append(name)
        else:
            results[name if isinstance(name, str) else str(name)] = {
                "name": name if isinstance(name, str) else str(name),
                "status": "skipped", "delay_ms": None, "reason": reason,
            }

    total = len(ordered)
    done = 0

    def emit(result):
        nonlocal done
        done += 1
        if progress is not None:
            progress(done, total, result)

    for name in ordered:
        key = name if isinstance(name, str) else str(name)
        if key in results:
            emit(results[key])

    if to_test:
        with ThreadPoolExecutor(max_workers=min(workers, len(to_test))) as pool:
            futures = {pool.submit(client.delay, name, timeout_ms): name
                       for name in to_test}
            for future in as_completed(futures):
                name = futures[future]
                try:
                    result = future.result()
                except Exception as exc:  # noqa: BLE001 - per-node isolation
                    result = {"name": name, "status": "error", "delay_ms": None,
                              "reason": f"测速失败（{type(exc).__name__}）"}
                results[name] = result
                emit(result)

    final = [results[name if isinstance(name, str) else str(name)]
             for name in ordered]
    return {
        "groups": used_groups,
        "total": total,
        "done": total,
        "results": final,
        "counts": {
            status: sum(1 for r in final if r["status"] == status)
            for status in ("ok", "timeout", "error", "skipped")
        },
    }


class SpeedJobStore:
    """One-at-a-time background speed-test jobs with progress snapshots."""

    def __init__(self, client: ClashClient | None, report_names=(),
                 groups=None, timeout_ms: int = DEFAULT_SPEED_TIMEOUT_MS):
        self.client = client
        self.report_names = list(report_names or ())
        self.groups = list(groups) if groups else None
        self.timeout_ms = validate_speed_timeout_ms(timeout_ms)
        self._lock = threading.Lock()
        self._jobs: dict[str, dict] = {}
        self._active_id: str | None = None

    @property
    def enabled(self) -> bool:
        return self.client is not None

    def start(self, requested_names) -> dict:
        """Start a job; returns its snapshot. Raises SpeedTestError if busy/off."""
        if not self.enabled:
            raise SpeedTestError("未配置 Clash API，测速已禁用（只读模式）")
        with self._lock:
            if self._active_id is not None:
                raise SpeedTestError("已有测速任务在运行，请等它完成")
            job_id = secrets.token_urlsafe(16)
            job = {"job_id": job_id, "status": "running",
                   "total": len(set(requested_names)) if requested_names else 0,
                   "done": 0, "groups": [], "results": [], "message": ""}
            self._jobs[job_id] = job
            self._active_id = job_id
            # Keep only the newest few finished jobs.
            finished = [j for j in self._jobs if j != job_id]
            for old in finished[:-9]:
                del self._jobs[old]
        thread = threading.Thread(
            target=self._run, args=(job_id, requested_names), daemon=True,
            name="console-speed-test",
        )
        thread.start()
        return self.snapshot(job_id)

    def _run(self, job_id: str, requested_names) -> None:
        def progress(done, total, result):
            with self._lock:
                job = self._jobs.get(job_id)
                if job is None:
                    return
                job["done"], job["total"] = done, total
                job["results"] = [r for r in job["results"]
                                  if r["name"] != result["name"]] + [result]

        try:
            outcome = run_speed_test(
                self.client, requested_names, self.report_names,
                groups=self.groups, timeout_ms=self.timeout_ms,
                progress=progress,
            )
            with self._lock:
                job = self._jobs[job_id]
                job.update(status="done", total=outcome["total"],
                           done=outcome["done"], groups=outcome["groups"],
                           results=outcome["results"],
                           counts=outcome["counts"])
        except Exception as exc:  # noqa: BLE001 - generic message, no secret
            message = str(exc) if isinstance(exc, SpeedTestError) \
                else f"测速失败（{type(exc).__name__}）"
            with self._lock:
                job = self._jobs.get(job_id)
                if job is not None:
                    job.update(status="error", message=message)
        finally:
            with self._lock:
                if self._active_id == job_id:
                    self._active_id = None

    def snapshot(self, job_id: str) -> dict | None:
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                return None
            snap = dict(job)
            snap["results"] = [dict(r) for r in job["results"]]
            snap["groups"] = list(job["groups"])
            return snap


# --------------------------------------------------------------------------
# Page rendering (everything node-supplied is escaped; no secret here)
# --------------------------------------------------------------------------

def render_page(nodes, source: str, config_label: str, clash_label: str,
                speed_enabled: bool = False) -> str:
    s = summarize(nodes)
    e = html.escape
    country_opts = "".join(
        f'<option value="{e(c, quote=True)}">{e(c)}</option>' for c in s["countries"]
    )
    proto_opts = "".join(
        f'<option value="{e(p, quote=True)}">{e(p)}</option>' for p in s["protos"]
    )
    disabled = "" if speed_enabled else " disabled"
    rows = []
    for n in sort_nodes(nodes, "score", True):
        rows.append(
            "<tr data-name=\"{name}\" data-node=\"{node}\" data-server=\"{server}\" "
            "data-country=\"{country}\" data-proto=\"{proto}\" data-score=\"{score}\">"
            "<td>{name_t}</td><td>{country_t}</td><td>{proto_t}</td>"
            "<td>{server_t}</td><td>{port}</td><td>{score:.0f}</td>"
            "<td>{speed:.0f}</td><td>{ping:.0f}</td>"
            "<td class=\"delay\">-</td>"
            "<td><button type=\"button\" class=\"speed-one\" "
            "data-node=\"{node}\"{disabled}>测速</button></td></tr>".format(
                name=e(n["name"].lower(), quote=True),
                node=e(n["name"], quote=True),
                server=e(n["server"].lower(), quote=True),
                country=e(n["country"], quote=True),
                proto=e(n["proto"], quote=True),
                score=n["score"],
                name_t=e(n["name"]),
                country_t=e(n["country"]),
                proto_t=e(n["proto"]),
                server_t=e(n["server"]),
                port=n["port"],
                speed=n["speed"],
                ping=n["ping"],
                disabled=disabled,
            )
        )
    empty_row = (
        '<tr><td colspan="10">暂无节点数据（检查 --report 路径/格式）</td></tr>'
        if not nodes else ""
    )
    if speed_enabled:
        speed_note = (
            "测速经本机已配置的 Clash/Mihomo API 测延迟：并发上限 "
            f"{MAX_SPEED_CONCURRENCY}、单批上限 {MAX_SPEED_BATCH}，"
            "只测测速组内节点，组外节点跳过；结果只更新本页延迟列，"
            "不修改配置、不切换节点。评分/速度为报告中的列表值，IP 质量未知。"
            "节点存活以官方清单在册 + 实际导入测试为准。"
        )
        speed_status = "可测速：单节点点行内「测速」，或批量测当前显示节点。"
    else:
        speed_note = (
            "只读页面：未配置 Clash API，测速已禁用，不修改配置、不切换节点。"
            "评分/速度为报告中的列表值，IP 质量未知。"
            "节点存活以官方清单在册 + 实际导入测试为准。"
        )
        speed_status = "未配置 Clash API，测速已禁用（只读）。"
    return f"""<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>vpngate-home 本地控制台</title>
<style>
body{{font-family:system-ui,sans-serif;margin:1.2rem;background:#111;color:#eee}}
.cards{{display:flex;flex-wrap:wrap;gap:.8rem}}
.card{{background:#1d1d1d;border:1px solid #333;border-radius:.6rem;padding:.8rem 1rem;min-width:9rem}}
.card b{{font-size:1.4rem;display:block}}
.card span{{color:#aaa;font-size:.85rem}}
table{{border-collapse:collapse;width:100%;margin-top:1rem}}
th,td{{border-bottom:1px solid #333;padding:.35rem .5rem;text-align:left;font-size:.9rem}}
th[data-k]{{cursor:pointer;user-select:none}}
input,select,button{{background:#1d1d1d;color:#eee;border:1px solid #444;border-radius:.4rem;padding:.35rem}}
button:disabled{{color:#777;cursor:not-allowed}}
.note{{color:#aaa;font-size:.85rem;margin-top:1rem}}
progress{{width:14rem;vertical-align:middle}}
</style></head><body>
<h1>vpngate-home 本地控制台</h1>
<div class="cards">
  <div class="card"><b>{s['count']}</b><span>节点数</span></div>
  <div class="card"><b>{e(', '.join(s['countries']) or '-')}</b><span>国家</span></div>
  <div class="card"><b>{e(', '.join(s['protos']) or '-')}</b><span>协议</span></div>
  <div class="card"><b>{s['avg_score']:.0f}</b><span>平均评分（列表值）</span></div>
  <div class="card"><b>{s['avg_speed']:.0f}</b><span>平均速度 B/s（列表值）</span></div>
  <div class="card"><b>{e(source)}</b><span>报告来源</span></div>
  <div class="card"><b>{e(config_label)}</b><span>配置</span></div>
  <div class="card"><b>{e(clash_label)}</b><span>Clash 状态</span></div>
</div>
<p>
  <input id="kw" type="search" placeholder="关键词（名称/服务器）">
  <select id="country"><option value="">全部国家</option>{country_opts}</select>
  <select id="proto"><option value="">全部协议</option>{proto_opts}</select>
  <input id="minScore" type="number" min="0" placeholder="最低评分" style="width:7rem">
  <span id="shown"></span>
</p>
<p>
  <button type="button" id="batchSpeed"{disabled}>批量测速（当前显示）</button>
  <progress id="speedProgress" max="1" value="0" hidden></progress>
  <span id="speedStatus">{e(speed_status)}</span>
</p>
<table id="nodes"><thead><tr>
<th data-k="0">名称</th><th data-k="1">国家</th><th data-k="2">协议</th>
<th data-k="3">服务器</th><th data-k="4">端口</th><th data-k="5">评分</th>
<th data-k="6">速度</th><th data-k="7">Ping</th><th data-k="8">延迟</th><th>操作</th>
</tr></thead><tbody>{''.join(rows)}{empty_row}</tbody></table>
<p class="note">{e(speed_note)}</p>
<script>
const rows=[...document.querySelectorAll('#nodes tbody tr[data-name]')];
function apply(){{
  const kw=document.getElementById('kw').value.toLowerCase();
  const c=document.getElementById('country').value;
  const p=document.getElementById('proto').value;
  const ms=parseFloat(document.getElementById('minScore').value||'0');
  let n=0;
  for(const r of rows){{
    const ok=(!kw||r.dataset.name.includes(kw)||r.dataset.server.includes(kw))
      &&(!c||r.dataset.country===c)&&(!p||r.dataset.proto===p)
      &&(parseFloat(r.dataset.score)>=ms);
    r.style.display=ok?'':'none'; if(ok)n++;
  }}
  document.getElementById('shown').textContent='显示 '+n+' / '+rows.length;
}}
for(const id of ['kw','country','proto','minScore'])
  document.getElementById(id).addEventListener('input',apply);
apply();
let asc=false;
document.querySelectorAll('#nodes th[data-k]').forEach(th=>th.addEventListener('click',()=>{{
  const k=+th.dataset.k; asc=!asc;
  const tbody=document.querySelector('#nodes tbody');
  rows.sort((a,b)=>{{
    const x=a.children[k].textContent, y=b.children[k].textContent;
    const nx=parseFloat(x), ny=parseFloat(y);
    const cmp=(!isNaN(nx)&&!isNaN(ny))?nx-ny:x.localeCompare(y);
    return asc?cmp:-cmp;
  }});
  rows.forEach(r=>tbody.appendChild(r));
}}));

// --- speed test (delay only; token from this page URL, no Clash secret here) ---
const token=new URLSearchParams(location.search).get('token')||'';
const batchBtn=document.getElementById('batchSpeed');
const progressEl=document.getElementById('speedProgress');
const statusEl=document.getElementById('speedStatus');
const oneBtns=[...document.querySelectorAll('.speed-one')];
let speedRunning=false;
function setSpeedBusy(busy){{
  speedRunning=busy;
  if(batchBtn&&!batchBtn.dataset.disabledForever)batchBtn.disabled=busy;
  for(const b of oneBtns)if(!b.dataset.disabledForever)b.disabled=busy;
}}
if(batchBtn&&batchBtn.disabled)batchBtn.dataset.disabledForever='1';
for(const b of oneBtns)if(b.disabled)b.dataset.disabledForever='1';
function showResult(r){{
  let text='-';
  if(r.status==='ok')text=r.delay_ms+' ms';
  else if(r.status==='timeout')text='超时';
  else if(r.status==='skipped')text='跳过';
  else text='失败';
  for(const row of rows){{
    if(row.dataset.node!==r.name)continue;
    const cell=row.querySelector('.delay');
    cell.textContent=text;
    cell.title=r.reason||'';
  }}
}}
async function startSpeed(names){{
  if(speedRunning||!names.length)return;
  setSpeedBusy(true);
  progressEl.hidden=false; progressEl.max=names.length; progressEl.value=0;
  statusEl.textContent='测速中 0 / '+names.length+' …';
  try{{
    const resp=await fetch('/api/speed-test',{{
      method:'POST',
      headers:{{'Content-Type':'application/json','X-Console-Token':token}},
      body:JSON.stringify({{names:names}})
    }});
    const job=await resp.json().catch(()=>({{}}));
    if(!resp.ok||!job.job_id){{
      statusEl.textContent='测速未启动：'+(job.message||('HTTP '+resp.status));
      progressEl.hidden=true; return;
    }}
    for(;;){{
      await new Promise(res=>setTimeout(res,300));
      const poll=await fetch('/api/speed-test/'+encodeURIComponent(job.job_id),
        {{headers:{{'X-Console-Token':token}}}});
      const snap=await poll.json().catch(()=>({{}}));
      if(!poll.ok){{statusEl.textContent='测速进度查询失败（HTTP '+poll.status+'）';return;}}
      progressEl.max=Math.max(snap.total||names.length,1);
      progressEl.value=snap.done||0;
      for(const r of (snap.results||[]))showResult(r);
      if(snap.status==='running'){{
        statusEl.textContent='测速中 '+(snap.done||0)+' / '+(snap.total||names.length)+' …';
        continue;
      }}
      if(snap.status==='error'){{
        statusEl.textContent='测速失败：'+(snap.message||'未知错误');
        return;
      }}
      const c=snap.counts||{{}};
      statusEl.textContent='测速完成：成功 '+(c.ok||0)+'、超时 '+(c.timeout||0)
        +'、失败 '+(c.error||0)+'、跳过 '+(c.skipped||0)
        +'（组：'+((snap.groups||[]).join('、')||'-')+'）';
      return;
    }}
  }}catch(err){{
    statusEl.textContent='测速请求失败（网络错误）';
  }}finally{{
    setSpeedBusy(false);
  }}
}}
if(batchBtn)batchBtn.addEventListener('click',()=>{{
  const names=rows.filter(r=>r.style.display!=='none').map(r=>r.dataset.node);
  if(!names.length){{statusEl.textContent='当前没有显示的节点可测。';return;}}
  startSpeed(names);
}});
for(const b of oneBtns)b.addEventListener('click',()=>startSpeed([b.dataset.node]));
</script></body></html>"""


# --------------------------------------------------------------------------
# HTTP server (127.0.0.1 + token; speed-test job API)
# --------------------------------------------------------------------------

_JOB_ID_RE = re.compile(r"^[A-Za-z0-9_-]{8,64}$")
_MAX_BODY_BYTES = 65536


def make_handler(nodes, source, config_label, clash_label, token,
                 clash_api=None, clash_secret=None, clash_groups=None,
                 speed_timeout_ms: int = DEFAULT_SPEED_TIMEOUT_MS,
                 fetcher=None):
    client = ClashClient(clash_api, clash_secret, fetcher=fetcher) \
        if clash_api else None
    jobs = SpeedJobStore(
        client, report_names=[n["name"] for n in nodes],
        groups=clash_groups, timeout_ms=speed_timeout_ms,
    )

    class Handler(BaseHTTPRequestHandler):
        server_version = "vpngate-console/2"
        speed_jobs = jobs  # exposed for tests / introspection

        def log_message(self, fmt, *args):  # path only: no query, no body, no secret
            path = urllib.parse.urlparse(self.path).path
            sys.stderr.write(f"console {self.command} {path} "
                             f"{self.responses.get(getattr(self, '_code', 0), ('',))[0]}\n")

        def _send(self, code, body: bytes, ctype="text/html; charset=utf-8"):
            self._code = code
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.end_headers()
            self.wfile.write(body)

        def _send_json(self, code, payload: dict):
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self._send(code, body, "application/json; charset=utf-8")

        def _authorized(self, qs) -> bool:
            provided = (qs.get("token") or [None])[0] \
                or self.headers.get("X-Console-Token") \
                or (self.headers.get("Authorization", "")[7:]
                    if self.headers.get("Authorization", "").startswith("Bearer ") else None)
            return token_ok(provided, token)

        def do_GET(self):  # noqa: N802 - BaseHTTPRequestHandler API
            parsed = urllib.parse.urlparse(self.path)
            qs = urllib.parse.parse_qs(parsed.query)
            if not self._authorized(qs):
                self._send(403, b"403 forbidden: valid token required\n",
                           "text/plain; charset=utf-8")
                return
            if parsed.path == "/api/nodes.json":
                try:
                    min_score = float((qs.get("min_score") or ["0"])[0])
                except ValueError:
                    min_score = 0.0
                result = filter_nodes(
                    nodes,
                    keyword=(qs.get("keyword") or [""])[0],
                    country=(qs.get("country") or [""])[0],
                    proto=(qs.get("proto") or [""])[0],
                    min_score=min_score,
                )
                result = sort_nodes(result, (qs.get("sort") or ["score"])[0], True)
                self._send_json(200, {"source": source, "count": len(result),
                                      "nodes": result,
                                      "speed_enabled": jobs.enabled})
                return
            if parsed.path.startswith("/api/speed-test/"):
                job_id = parsed.path[len("/api/speed-test/"):]
                snap = jobs.snapshot(job_id) if _JOB_ID_RE.match(job_id) else None
                if snap is None:
                    self._send_json(404, {"error": "job_not_found",
                                          "message": "测速任务不存在"})
                    return
                self._send_json(200, snap)
                return
            if parsed.path in ("/", "/index.html"):
                page = render_page(nodes, source, config_label, clash_label,
                                   speed_enabled=jobs.enabled)
                self._send(200, page.encode("utf-8"))
                return
            self._send(404, b"404 not found\n", "text/plain; charset=utf-8")

        def do_POST(self):  # noqa: N802 - BaseHTTPRequestHandler API
            parsed = urllib.parse.urlparse(self.path)
            qs = urllib.parse.parse_qs(parsed.query)
            if not self._authorized(qs):
                self._send(403, b"403 forbidden: valid token required\n",
                           "text/plain; charset=utf-8")
                return
            if parsed.path != "/api/speed-test":
                self._send(404, b"404 not found\n", "text/plain; charset=utf-8")
                return
            if not jobs.enabled:
                self._send_json(503, {
                    "error": "clash_not_configured",
                    "message": "未配置 Clash API，测速已禁用（只读模式）",
                })
                return
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                length = -1
            if length < 0 or length > _MAX_BODY_BYTES:
                self._send_json(413, {"error": "body_too_large",
                                      "message": "请求体过大"})
                return
            try:
                payload = json.loads(self.rfile.read(length).decode("utf-8")) \
                    if length else {}
            except (ValueError, UnicodeDecodeError):
                self._send_json(400, {"error": "bad_json",
                                      "message": "请求体不是有效 JSON"})
                return
            if not isinstance(payload, dict):
                self._send_json(400, {"error": "bad_request",
                                      "message": "请求体必须是 JSON 对象"})
                return
            names = payload.get("names")
            if names is None and isinstance(payload.get("name"), str):
                names = [payload["name"]]
            if names is not None and (
                not isinstance(names, list)
                or len(names) > MAX_SPEED_REQUEST_NAMES
                or not all(isinstance(n, str) for n in names)
            ):
                self._send_json(400, {
                    "error": "bad_names",
                    "message": f"names 必须是至多 {MAX_SPEED_REQUEST_NAMES} 个字符串的数组",
                })
                return
            try:
                snap = jobs.start(names)  # None = all report / group nodes
            except SpeedTestError as exc:
                code = 409 if "已有测速任务" in str(exc) else 503
                self._send_json(code, {"error": "speed_test_unavailable",
                                       "message": str(exc)})
                return
            self._send_json(202, snap)

    return Handler


# --------------------------------------------------------------------------
# Self-test (offline; mock Clash fetcher, no live Mihomo)
# --------------------------------------------------------------------------

def self_test() -> int:
    import time

    checks = []

    def check(name, cond):
        checks.append((name, bool(cond)))
        print(f"{'PASS' if cond else 'FAIL'} console self-test: {name}")

    check("host 127.0.0.1 accepted", validate_host("127.0.0.1") == "127.0.0.1")
    check("host localhost accepted", validate_host("localhost") == "127.0.0.1")
    for bad in ("0.0.0.0", "192.168.1.10", "::", "example.com", ""):
        try:
            validate_host(bad)
            check(f"host {bad!r} refused", False)
        except ValueError:
            check(f"host {bad!r} refused", True)

    check("token match", token_ok("abc123", "abc123"))
    check("token mismatch refused", not token_ok("abc124", "abc123"))
    check("missing token refused", not token_ok(None, "abc123"))
    check("empty token refused", not token_ok("", "abc123"))

    sample = [
        {"name": "US-TCP-a", "country": "US", "proto": "tcp", "score": 900,
         "speed": 5000, "ping": 30, "server": "203.0.113.1", "port": 443},
        {"name": "<script>alert(1)</script>", "country": "JP", "proto": "udp",
         "score": 100, "speed": 1000, "ping": 90, "server": "203.0.113.2", "port": 1194},
        {"hostname": "public-vpn-x", "CountryShort": "US", "protocol": "UDP",
         "score": "300", "speed": "2000"},
    ]
    check("parse array report", len(parse_report(sample)) == 3)
    check("parse {nodes: [...]}", len(parse_report({"nodes": sample})) == 3)
    check("parse {report: [...]}", len(parse_report({"report": sample})) == 3)
    try:
        parse_report({"nope": []})
        check("parse invalid report raises", False)
    except ValueError:
        check("parse invalid report raises", True)

    nodes = parse_report(sample)
    check("filter by country", len(filter_nodes(nodes, country="US")) == 2)
    check("filter by proto", len(filter_nodes(nodes, proto="udp")) == 2)
    check("filter by min_score", len(filter_nodes(nodes, min_score=500)) == 1)
    check("filter by keyword", len(filter_nodes(nodes, keyword="public")) == 1)
    check("sort by score desc", sort_nodes(nodes)[0]["score"] == 900)
    check("summary counts", summarize(nodes)["count"] == 3
          and summarize(nodes)["countries"] == ["JP", "US"])

    secret = "SELFTEST-SECRET-DO-NOT-LEAK"
    page_off = render_page(nodes, "报告文件 report.json", "sub.yaml",
                           clash_status(None, secret), speed_enabled=False)
    check("page has status cards", "节点数" in page_off and "报告来源" in page_off)
    check("page escapes node names", "<script>alert(1)</script>" not in page_off
          and "&lt;script&gt;" in page_off)
    check("page does not contain secret", secret not in page_off)
    check("no-clash page disables speed test",
          'id="batchSpeed" disabled' in page_off and "测速已禁用" in page_off
          and 'class="speed-one"' in page_off and "disabled>测速</button>" in page_off)
    check("no-clash state is explicit", "未配置 Clash API" in page_off)
    page_on = render_page(nodes, "报告文件 report.json", "sub.yaml",
                          "Clash API 可达（version=mock，测速仅测延迟）",
                          speed_enabled=True)
    check("clash page enables batch + single speed test with progress",
          'id="batchSpeed">' in page_on and 'id="speedProgress"' in page_on
          and "批量测速（当前显示）" in page_on and secret not in page_on)

    check("clash loopback url accepted",
          validate_clash_api("http://127.0.0.1:9090") == "http://127.0.0.1:9090")
    check("clash localhost url accepted",
          validate_clash_api("http://localhost:9090/") == "http://localhost:9090")
    check("clash ::1 url accepted",
          validate_clash_api("http://[::1]:9090") == "http://[::1]:9090")
    for bad_url in ("http://203.0.113.9:9090", "http://192.168.1.10:9090",
                    "http://127.0.0.2:9090", "http://0.0.0.0:9090",
                    "http://user:pass@127.0.0.1:9090",
                    "http://127.0.0.1:9090/?x=1", "ftp://127.0.0.1:9090",
                    "http://example.com:9090"):
        try:
            validate_clash_api(bad_url)
            check(f"clash url {bad_url!r} refused", False)
        except ValueError:
            check(f"clash url {bad_url!r} refused", True)

    # Node-name validation + encoding (path-injection defence).
    weird = "a/b?x=1#frag z"
    check("delay path encodes node name as one segment",
          delay_path(weird, 5000).startswith(
              "/proxies/a%2Fb%3Fx%3D1%23frag%20z/delay?"))
    check("delay path encodes percent and dot-dot inside name",
          "%25" in delay_path("a%2e%2e/b", 5000))
    for bad_name in ("", ".", "..", "bad\nname", "bad\x00name", "x" * 257, None):
        try:
            validate_node_name(bad_name)
            check(f"node name {bad_name!r} refused", False)
        except ValueError:
            check(f"node name {bad_name!r} refused", True)
    check("speed timeout bounds",
          validate_speed_timeout_ms(500) == 500
          and validate_speed_timeout_ms(10000) == 10000)
    for bad_ms in (0, 499, 10001):
        try:
            validate_speed_timeout_ms(bad_ms)
            check(f"speed timeout {bad_ms} refused", False)
        except ValueError:
            check(f"speed timeout {bad_ms} refused", True)

    # Mock Clash: speed groups + a non-speed group + special members.
    group_nodes = [f"node-{i}" for i in range(10)] + [weird, "slow-1", "err-1",
                                                      "group-only"]
    proxies_payload = {"proxies": {
        "家宽优选": {"type": "URLTest", "all": group_nodes + ["DIRECT", "家宽备胎"]},
        "家宽备胎": {"type": "URLTest", "all": ["backup-1"]},
        "总出口": {"type": "Selector", "all": ["outside-1", "FRONT", "家宽优选"]},
        **{name: {"type": "OpenVPN"} for name in group_nodes + ["backup-1",
                                                                "outside-1"]},
    }}
    seen = {"urls": [], "auth": [], "inflight": 0, "max_inflight": 0}
    seen_lock = threading.Lock()

    def mock_fetcher(url, headers, timeout):
        with seen_lock:
            seen["urls"].append(url)
            seen["auth"].append(headers.get("Authorization"))
        path = urllib.parse.urlparse(url).path
        if path == "/version":
            return 200, {"version": "mock-1"}
        if path == "/proxies":
            return 200, proxies_payload
        if path.startswith("/proxies/") and path.endswith("/delay"):
            name = urllib.parse.unquote(path[len("/proxies/"):-len("/delay")])
            with seen_lock:
                seen["inflight"] += 1
                seen["max_inflight"] = max(seen["max_inflight"], seen["inflight"])
            try:
                time.sleep(0.03)
                if name == "slow-1":
                    return 408, {"message": "Timeout"}
                if name == "err-1":
                    return 503, {"message": "unavailable"}
                return 200, {"delay": 42}
            finally:
                with seen_lock:
                    seen["inflight"] -= 1
        return 404, {"message": "not found"}

    client = ClashClient("http://127.0.0.1:9090", secret, fetcher=mock_fetcher)
    check("clash status via mock, secret not in label",
          "mock-1" in clash_status("http://127.0.0.1:9090", secret,
                                   fetcher=mock_fetcher)
          and secret not in clash_status("http://127.0.0.1:9090", secret,
                                         fetcher=mock_fetcher))
    members, used = extract_group_members(proxies_payload["proxies"])
    check("auto speed groups are 优选/备胎 only",
          used == ["家宽优选", "家宽备胎"] or set(used) == {"家宽优选", "家宽备胎"})
    check("group members exclude DIRECT/groups/outside",
          "DIRECT" not in members and "家宽备胎" not in members
          and "outside-1" not in members and "backup-1" in members)
    try:
        extract_group_members(proxies_payload["proxies"], groups=["不存在的组"])
        check("missing explicit group refused", False)
    except SpeedTestError:
        check("missing explicit group refused", True)

    report_names = [f"node-{i}" for i in range(10)] + \
        [weird, "slow-1", "err-1", "backup-1", "outside-1"]
    requested = report_names + ["group-only", "bad\nname", "node-0"]  # + dup
    progress_calls = []
    outcome = run_speed_test(
        client, requested, report_names, timeout_ms=5000,
        max_concurrency=99,  # must be clamped to 4
        progress=lambda d, t, r: progress_calls.append((d, t)),
    )
    by_name = {r["name"]: r for r in outcome["results"]}
    check("batch dedupes and counts",
          outcome["total"] == len(report_names) + 2
          and outcome["counts"] == {"ok": 12, "timeout": 1, "error": 1,
                                    "skipped": 3})
    check("group-outside node skipped, never probed",
          by_name["outside-1"]["status"] == "skipped"
          and not any("outside-1" in u for u in seen["urls"]))
    check("not-in-report node skipped, never probed",
          by_name["group-only"]["status"] == "skipped"
          and not any("group-only" in u for u in seen["urls"]))
    check("invalid name skipped, never probed",
          by_name["bad\nname"]["status"] == "skipped")
    check("timeout and error mapped",
          by_name["slow-1"]["status"] == "timeout"
          and by_name["err-1"]["status"] == "error"
          and by_name["node-0"]["delay_ms"] == 42)
    check("concurrency capped at 4 (and actually parallel)",
          2 <= seen["max_inflight"] <= MAX_SPEED_CONCURRENCY)
    check("progress reaches total",
          progress_calls and progress_calls[-1] == (outcome["total"],
                                                   outcome["total"])
          and len(progress_calls) == outcome["total"])
    check("weird name reached Clash URL-encoded",
          any("/proxies/a%2Fb%3Fx%3D1%23frag%20z/delay?" in u
              for u in seen["urls"]))
    check("secret sent only as Authorization to loopback mock",
          seen["auth"] and all(a == f"Bearer {secret}" for a in seen["auth"]))
    check("secret absent from speed results JSON",
          secret not in json.dumps(outcome, ensure_ascii=False))

    # Single-node run + job store (progress snapshot) + disabled store.
    single = run_speed_test(client, ["backup-1"], report_names)
    check("single-node speed test", single["counts"]["ok"] == 1
          and single["total"] == 1)
    store = SpeedJobStore(client, report_names=report_names)
    snap = store.start(["node-1", "outside-1"])
    for _ in range(100):
        snap = store.snapshot(snap["job_id"])
        if snap["status"] != "running":
            break
        time.sleep(0.02)
    check("job completes with progress snapshot",
          snap["status"] == "done" and snap["done"] == snap["total"] == 2
          and snap["counts"]["skipped"] == 1
          and secret not in json.dumps(snap, ensure_ascii=False))
    try:
        SpeedJobStore(None).start(["node-1"])
        check("no-clash job store refuses to start", False)
    except SpeedTestError:
        check("no-clash job store refuses to start", True)

    failed = [n for n, ok in checks if not ok]
    print(f"console self-test: {len(checks) - len(failed)}/{len(checks)} passed")
    return 1 if failed else 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="vpngate-home 本地控制台（仅 127.0.0.1；测速需回环 Clash API）")
    parser.add_argument("--host", default="127.0.0.1",
                        help="bind host; only 127.0.0.1/localhost (default 127.0.0.1)")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--token", default=None,
                        help="access token (default: $CONSOLE_TOKEN or auto-generated)")
    parser.add_argument("--report", default=None, help="report.json path")
    parser.add_argument("--config", default=None, help="sub.yaml path (summary only)")
    parser.add_argument("--clash-api", default=None,
                        help="loopback Clash/Mihomo API base, e.g. "
                             "http://127.0.0.1:9090 (enables delay speed test)")
    parser.add_argument("--clash-secret", default=None,
                        help="Clash API secret (or $CLASH_SECRET); never rendered/logged")
    parser.add_argument("--clash-group", action="append", default=None,
                        metavar="NAME",
                        help="speed-test group name (repeatable or comma-separated; "
                             "default: 优选/备胎 groups, else URLTest groups)")
    parser.add_argument("--speed-timeout-ms", type=int,
                        default=DEFAULT_SPEED_TIMEOUT_MS,
                        help=f"per-node delay timeout {MIN_SPEED_TIMEOUT_MS}-"
                             f"{MAX_SPEED_TIMEOUT_MS} ms "
                             f"(default {DEFAULT_SPEED_TIMEOUT_MS})")
    parser.add_argument("--self-test", action="store_true", help="offline self-test and exit")
    args = parser.parse_args(argv)

    if args.self_test:
        return self_test()

    clash_groups = []
    for item in args.clash_group or []:
        clash_groups += [g.strip() for g in item.split(",") if g.strip()]
    try:
        bind = validate_host(args.host)
        clash_api = validate_clash_api(args.clash_api) if args.clash_api else None
        speed_timeout_ms = validate_speed_timeout_ms(args.speed_timeout_ms)
        for group in clash_groups:
            validate_node_name(group)
    except ValueError as exc:
        parser.error(str(exc))

    token = args.token or os.environ.get("CONSOLE_TOKEN") or secrets.token_urlsafe(24)
    clash_secret = args.clash_secret or os.environ.get("CLASH_SECRET")
    nodes, source = load_report(args.report)
    handler = make_handler(
        nodes, source, config_summary(args.config),
        clash_status(clash_api, clash_secret), token,
        clash_api=clash_api, clash_secret=clash_secret,
        clash_groups=clash_groups or None,
        speed_timeout_ms=speed_timeout_ms,
    )
    server = ThreadingHTTPServer((bind, args.port), handler)
    print(f"console listening on http://127.0.0.1:{args.port}/?token={token}", flush=True)
    if clash_api:
        print(f"测速已启用：经回环 Clash API 测延迟，并发上限 {MAX_SPEED_CONCURRENCY}，"
              "只测测速组内节点，结果只更新页面延迟列。", flush=True)
    else:
        print("未配置 --clash-api：只读模式，测速已禁用。", flush=True)
    print("仅本机可访问；token 不要外传。Ctrl-C 退出。", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nconsole stopped")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
