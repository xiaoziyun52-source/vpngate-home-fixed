#!/usr/bin/env python3
"""Local read-only web console for the vpngate-home skill (stdlib only).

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
  click-to-sort column headers. Read-only: nothing here mutates a
  config, a service, or a node pool.
- --report report.json accepts a JSON array, {"nodes": [...]}, or
  {"report": [...]}. A missing/unreadable report file degrades to an
  empty state with a visible warning instead of crashing.
- --config sub.yaml is optional; only its basename and an approximate
  proxy count are shown. The file content is never rendered (it may
  contain subscription URLs or credentials).
- Optional --clash-api http://127.0.0.1:9090 reads /version once at
  startup (read-only). The API URL must be loopback; anything else is
  refused so the secret can never be sent to a remote host. The secret
  comes from --clash-secret or $CLASH_SECRET and is never written into
  the page, the JSON API, or the access log. Without Clash the page
  says so and stays read-only.
- Batch speed testing is NOT implemented (by design for now); the page
  states this instead of pretending. Scores/speeds shown are whatever
  the report file contains (list-reported values, quality unknown).

All node-supplied strings are HTML-escaped before rendering.

Not end-to-end tested against a live Mihomo/Clash API; the offline
--self-test covers token checks, host refusal, report parsing,
filter/sort pure functions, escaping, and secret non-disclosure.
"""

from __future__ import annotations

import argparse
import html
import json
import os
import secrets
import sys
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ALLOWED_HOSTS = {"127.0.0.1", "localhost"}
DEFAULT_PORT = 8787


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


def validate_clash_api(url: str) -> str:
    """Only loopback http(s) API bases are allowed (secret must stay local)."""
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https") or (parsed.hostname or "") not in ALLOWED_HOSTS:
        raise ValueError(
            "refusing non-loopback --clash-api: only http(s)://127.0.0.1[:port] "
            "or http(s)://localhost[:port] (the secret must never leave this host)"
        )
    return url.rstrip("/")


def clash_status(api_url: str | None, secret: str | None) -> str:
    """One read-only GET /version at startup. Never returns the secret."""
    if not api_url:
        return "未配置 Clash API（只读展示报告数据）"
    req = urllib.request.Request(api_url + "/version", method="GET")
    if secret:
        req.add_header("Authorization", f"Bearer {secret}")
    try:
        with urllib.request.urlopen(req, timeout=2) as resp:
            payload = json.loads(resp.read(65536).decode("utf-8", "replace"))
        version = str(payload.get("version", "?"))[:64]
        return f"Clash API 可达（只读，version={version}）"
    except Exception as exc:  # noqa: BLE001 - status text only, no secret involved
        return f"Clash API 不可达（{type(exc).__name__}，只读展示报告数据）"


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
# Page rendering (everything node-supplied is escaped)
# --------------------------------------------------------------------------

def render_page(nodes, source: str, config_label: str, clash_label: str) -> str:
    s = summarize(nodes)
    e = html.escape
    country_opts = "".join(
        f'<option value="{e(c, quote=True)}">{e(c)}</option>' for c in s["countries"]
    )
    proto_opts = "".join(
        f'<option value="{e(p, quote=True)}">{e(p)}</option>' for p in s["protos"]
    )
    rows = []
    for n in sort_nodes(nodes, "score", True):
        rows.append(
            "<tr data-name=\"{name}\" data-server=\"{server}\" data-country=\"{country}\" "
            "data-proto=\"{proto}\" data-score=\"{score}\">"
            "<td>{name_t}</td><td>{country_t}</td><td>{proto_t}</td>"
            "<td>{server_t}</td><td>{port}</td><td>{score:.0f}</td>"
            "<td>{speed:.0f}</td><td>{ping:.0f}</td></tr>".format(
                name=e(n["name"].lower(), quote=True),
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
            )
        )
    empty_row = (
        '<tr><td colspan="8">暂无节点数据（检查 --report 路径/格式）</td></tr>'
        if not nodes else ""
    )
    return f"""<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>vpngate-home 本地控制台（只读）</title>
<style>
body{{font-family:system-ui,sans-serif;margin:1.2rem;background:#111;color:#eee}}
.cards{{display:flex;flex-wrap:wrap;gap:.8rem}}
.card{{background:#1d1d1d;border:1px solid #333;border-radius:.6rem;padding:.8rem 1rem;min-width:9rem}}
.card b{{font-size:1.4rem;display:block}}
.card span{{color:#aaa;font-size:.85rem}}
table{{border-collapse:collapse;width:100%;margin-top:1rem}}
th,td{{border-bottom:1px solid #333;padding:.35rem .5rem;text-align:left;font-size:.9rem}}
th{{cursor:pointer;user-select:none}}
input,select{{background:#1d1d1d;color:#eee;border:1px solid #444;border-radius:.4rem;padding:.35rem}}
.note{{color:#aaa;font-size:.85rem;margin-top:1rem}}
</style></head><body>
<h1>vpngate-home 本地控制台（只读）</h1>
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
<table id="nodes"><thead><tr>
<th data-k="0">名称</th><th data-k="1">国家</th><th data-k="2">协议</th>
<th data-k="3">服务器</th><th data-k="4">端口</th><th data-k="5">评分</th>
<th data-k="6">速度</th><th data-k="7">Ping</th>
</tr></thead><tbody>{''.join(rows)}{empty_row}</tbody></table>
<p class="note">只读页面：不修改配置、不切换节点。批量测速未实现（避免对志愿者节点
造成批量连接压力，也未做实测验证）；评分/速度为报告中的列表值，IP 质量未知。
节点存活以官方清单在册 + 实际导入测试为准。</p>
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
document.querySelectorAll('#nodes th').forEach(th=>th.addEventListener('click',()=>{{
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
</script></body></html>"""


# --------------------------------------------------------------------------
# HTTP server
# --------------------------------------------------------------------------

def make_handler(nodes, source, config_label, clash_label, token):
    class Handler(BaseHTTPRequestHandler):
        server_version = "vpngate-console/1"

        def log_message(self, fmt, *args):  # strip query (may hold token)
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

        def do_GET(self):  # noqa: N802 - BaseHTTPRequestHandler API
            parsed = urllib.parse.urlparse(self.path)
            qs = urllib.parse.parse_qs(parsed.query)
            provided = (qs.get("token") or [None])[0] \
                or self.headers.get("X-Console-Token") \
                or (self.headers.get("Authorization", "")[7:]
                    if self.headers.get("Authorization", "").startswith("Bearer ") else None)
            if not token_ok(provided, token):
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
                body = json.dumps(
                    {"source": source, "count": len(result), "nodes": result},
                    ensure_ascii=False,
                ).encode("utf-8")
                self._send(200, body, "application/json; charset=utf-8")
                return
            if parsed.path in ("/", "/index.html"):
                page = render_page(nodes, source, config_label, clash_label)
                self._send(200, page.encode("utf-8"))
                return
            self._send(404, b"404 not found\n", "text/plain; charset=utf-8")

    return Handler


# --------------------------------------------------------------------------
# Self-test (offline)
# --------------------------------------------------------------------------

def self_test() -> int:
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
    page = render_page(nodes, "报告文件 report.json", "sub.yaml", clash_status(None, secret))
    check("page has status cards", "节点数" in page and "报告来源" in page)
    check("page escapes node names", "<script>alert(1)</script>" not in page
          and "&lt;script&gt;" in page)
    check("page does not contain secret", secret not in page)
    check("page states batch speed test not implemented", "批量测速未实现" in page)
    check("no-clash state is explicit", "未配置 Clash API" in page)

    check("clash loopback url accepted",
          validate_clash_api("http://127.0.0.1:9090") == "http://127.0.0.1:9090")
    try:
        validate_clash_api("http://203.0.113.9:9090")
        check("clash remote url refused", False)
    except ValueError:
        check("clash remote url refused", True)

    failed = [n for n, ok in checks if not ok]
    print(f"console self-test: {len(checks) - len(failed)}/{len(checks)} passed")
    return 1 if failed else 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="vpngate-home 本地只读控制台（仅 127.0.0.1）")
    parser.add_argument("--host", default="127.0.0.1",
                        help="bind host; only 127.0.0.1/localhost (default 127.0.0.1)")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--token", default=None,
                        help="access token (default: $CONSOLE_TOKEN or auto-generated)")
    parser.add_argument("--report", default=None, help="report.json path")
    parser.add_argument("--config", default=None, help="sub.yaml path (summary only)")
    parser.add_argument("--clash-api", default=None,
                        help="loopback Clash/Mihomo API base, e.g. http://127.0.0.1:9090")
    parser.add_argument("--clash-secret", default=None,
                        help="Clash API secret (or $CLASH_SECRET); never rendered/logged")
    parser.add_argument("--self-test", action="store_true", help="offline self-test and exit")
    args = parser.parse_args(argv)

    if args.self_test:
        return self_test()

    try:
        bind = validate_host(args.host)
        clash_api = validate_clash_api(args.clash_api) if args.clash_api else None
    except ValueError as exc:
        parser.error(str(exc))

    token = args.token or os.environ.get("CONSOLE_TOKEN") or secrets.token_urlsafe(24)
    clash_secret = args.clash_secret or os.environ.get("CLASH_SECRET")
    nodes, source = load_report(args.report)
    handler = make_handler(
        nodes, source, config_summary(args.config),
        clash_status(clash_api, clash_secret), token,
    )
    server = ThreadingHTTPServer((bind, args.port), handler)
    print(f"console (read-only) listening on http://127.0.0.1:{args.port}/?token={token}")
    print("仅本机可访问；token 不要外传。Ctrl-C 退出。")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nconsole stopped")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
