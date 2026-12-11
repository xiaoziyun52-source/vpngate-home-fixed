#!/usr/bin/env python3
"""Build a Mihomo config using VPN Gate volunteer nodes as a home exit.

Clean-room implementation (written from scratch for this skill package;
no external repository code was run, copied, edited, or imported).

Modes (--mode):
- airport (default): OpenVPN nodes dial out through an airport
  subscription provider (group "前置", placeholder URL to replace).
- direct: OpenVPN nodes connect directly, no front proxy at all.
- worker: OpenVPN nodes dial out through a placeholder VLESS/WS/TLS
  front node named FRONT (e.g. a Cloudflare Worker front). Worker mode
  forces --tcp-only because a WebSocket front cannot carry UDP.

Pool logic:
- Rows for the requested country whose hostname starts with
  "public-vpn" form the backup pool ("家宽备胎"); all other rows form
  the main pool ("家宽优选"). Backup nodes never enter the main pool
  unless the main pool cannot reach --min-main nodes, in which case
  the best backup nodes are promoted into the main pool just enough
  to reach --min-main (a promoted public-vpn node is better than an
  empty/too-small main pool). Remaining backup nodes stay in the
  backup pool. If the main pool already has >= --min-main nodes, no
  promotion happens even if it has fewer than --top-n.
- --top-n caps the main pool. The backup pool is capped at
  max(--min-main, --top-n // 2) to bound config size.
- If the backup pool ends up empty, the "家宽备胎" group is omitted
  entirely (an empty proxies list is not importable, and putting
  DIRECT in a url-test backup group would silently leak traffic
  direct through the fallback chain). "家宽出口" then falls back
  over just "家宽优选".

Security properties:
- The node list is fetched only over HTTPS with certificate
  verification. Redirects to non-HTTPS are rejected; there is no
  plaintext fallback.
- OpenVPN configs from the public list are treated as untrusted
  input and parsed with a strict allowlist. Only remote / proto /
  cipher / auth / comp-lzo / key-direction and ca / cert / key /
  tls-auth / tls-crypt blocks (PEM-framing validated) can reach the
  output. Every other directive is dropped, including anything that
  could execute commands, load plugins, open a management
  interface, or alter routing.
- OpenVPN itself is never executed. At most, plain TCP connects are
  made to candidate server:port pairs to check reachability and
  rank TCP nodes; UDP nodes are explicitly marked untested.
- No third-party IP-reputation lookup is performed (and certainly
  no plaintext one), so residential/clean status is reported as
  "unknown" rather than asserted.
- Output is written atomically with mode 0600. If there are no
  usable candidates, any existing output file is left untouched.
- The generated config contains no real subscription URL, token, or
  front-node credential: only placeholders the user replaces.
  Node data in the output is generated at runtime from the list.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import concurrent.futures
import ipaddress
import json
import os
import re
import socket
import ssl
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

LIST_URL = "https://www.vpngate.net/api/iphone/"
MAX_LIST_BYTES = 16 * 1024 * 1024

AIRPORT_PLACEHOLDER = "__YOUR_AIRPORT_SUBSCRIPTION_URL__"
FRONT_DOMAIN_PLACEHOLDER = "__FRONT_DOMAIN__"
FRONT_UUID_PLACEHOLDER = "__FRONT_UUID__"

GROUP_PREFERRED = "家宽优选"
GROUP_BACKUP = "家宽备胎"
GROUP_HOME = "家宽出口"
GROUP_TOTAL = "总出口"
GROUP_FRONT = "前置"
FRONT_NAME = "FRONT"

ALLOWED_SCALARS = {"remote", "proto", "cipher", "auth", "comp-lzo", "key-direction"}
ALLOWED_BLOCKS = {"ca", "cert", "key", "tls-auth", "tls-crypt"}

# Expected PEM/static-key framing per block. Body lines are validated too.
BLOCK_FRAMING = {
    "ca": ({"-----BEGIN CERTIFICATE-----"}, {"-----END CERTIFICATE-----"}),
    "cert": ({"-----BEGIN CERTIFICATE-----"}, {"-----END CERTIFICATE-----"}),
    "key": (
        {
            "-----BEGIN PRIVATE KEY-----",
            "-----BEGIN RSA PRIVATE KEY-----",
            "-----BEGIN EC PRIVATE KEY-----",
        },
        {
            "-----END PRIVATE KEY-----",
            "-----END RSA PRIVATE KEY-----",
            "-----END EC PRIVATE KEY-----",
        },
    ),
    "tls-auth": (
        {"-----BEGIN OpenVPN Static key V1-----"},
        {"-----END OpenVPN Static key V1-----"},
    ),
    "tls-crypt": (
        {"-----BEGIN OpenVPN Static key V1-----"},
        {"-----END OpenVPN Static key V1-----"},
    ),
}

HOST_RE = re.compile(r"^[A-Za-z0-9.-]{1,253}$")
# Cipher/auth values are restricted to well-known algorithm names so an
# arbitrary token from an untrusted config cannot ride into the output.
CIPHER_RE = re.compile(
    r"^(AES|CHACHA20|CAMELLIA|ARIA|SEED|SM4|BF|DES|DES-EDE3|CAST5)"
    r"(-[0-9]+)?(-(CBC|CFB|OFB|CTR|GCM|POLY1305))?$",
    re.IGNORECASE,
)
AUTH_RE = re.compile(r"^(SHA1|SHA224|SHA256|SHA384|SHA512|MD5|none)$", re.IGNORECASE)
PEM_BODY_RE = re.compile(r"^[A-Za-z0-9+/=:_-]+$")

# Directive names that must never appear in generated output.
DANGEROUS_TOKENS = [
    "script-security",
    "plugin",
    "management",
    "redirect-gateway",
    "client-connect",
    "client-disconnect",
    "learn-address",
    "iproute",
    "route-up",
    "route-pre-down",
    "auth-user-pass",
    "ip-api",
]


class HttpsOnlyRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Reject any redirect that would leave HTTPS."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urllib.parse.urlsplit(newurl).scheme != "https":
            raise urllib.error.URLError("refusing non-HTTPS redirect")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch_list(url: str = LIST_URL, timeout: float = 60.0) -> str:
    """Fetch the node list over HTTPS only, with certificate checks."""
    if urllib.parse.urlsplit(url).scheme != "https":
        raise ValueError("node list URL must be HTTPS")
    context = ssl.create_default_context()  # certificate verification on
    opener = urllib.request.build_opener(
        HttpsOnlyRedirectHandler(),
        urllib.request.HTTPSHandler(context=context),
    )
    request = urllib.request.Request(
        url,
        headers={"User-Agent": "Mozilla/5.0 (compatible; vpngate-home-pool/1.0)"},
    )
    with opener.open(request, timeout=timeout) as response:
        if urllib.parse.urlsplit(response.geturl()).scheme != "https":
            raise ValueError("node list response was not HTTPS")
        data = response.read(MAX_LIST_BYTES + 1)
    if len(data) > MAX_LIST_BYTES:
        raise ValueError("node list response too large")
    return data.decode("utf-8", errors="replace")


def validate_block(name: str, lines: list[str]) -> str | None:
    """Basic PEM/static-key framing and body validation."""
    cleaned = [line.strip() for line in lines if line.strip()]
    if not (3 <= len(cleaned) <= 400):
        return None
    begins, ends = BLOCK_FRAMING[name]
    if cleaned[0] not in begins or cleaned[-1] not in ends:
        return None
    # BEGIN/END labels must agree in kind (e.g. RSA with RSA).
    if cleaned[0].replace("BEGIN", "END") != cleaned[-1]:
        return None
    body = cleaned[1:-1]
    if not body or sum(len(line) for line in body) > 65536:
        return None
    for line in body:
        if line.startswith("#"):
            continue  # static-key files carry comment lines
        if not PEM_BODY_RE.match(line):
            return None
    return "\n".join(cleaned) + "\n"


@dataclass
class ParsedConfig:
    server: str = ""
    port: int = 0
    proto: str = "udp"
    cipher: str = ""
    auth: str = ""
    comp_lzo: str = ""
    key_direction: str = ""
    blocks: dict[str, str] = field(default_factory=dict)


def normalize_proto(value: str) -> str:
    value = value.lower()
    if value.startswith("tcp"):
        return "tcp"
    if value.startswith("udp"):
        return "udp"
    return ""


def _valid_host(host: str) -> bool:
    if not HOST_RE.match(host) or ".." in host:
        return False
    if host.startswith((".", "-")) or host.endswith((".", "-")):
        return False
    # A server name containing a dangerous-directive token would trip
    # the output safety assertion; drop such a candidate instead of
    # failing the whole run.
    lowered = host.lower()
    if any(token in lowered for token in DANGEROUS_TOKENS):
        return False
    return True


def parse_openvpn_config(text: str) -> ParsedConfig | None:
    """Allowlist-parse an untrusted .ovpn text. Everything else is dropped."""
    parsed = ParsedConfig()
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i].strip()
        i += 1
        if not line or line.startswith(("#", ";")):
            continue
        block_match = re.match(r"^<([a-z0-9-]+)>$", line, re.IGNORECASE)
        if block_match:
            name = block_match.group(1).lower()
            body: list[str] = []
            closed = False
            while i < len(lines):
                inner = lines[i].strip()
                i += 1
                if inner.lower() == f"</{name}>":
                    closed = True
                    break
                body.append(inner)
            if not closed:
                return None
            if name in ALLOWED_BLOCKS and name not in parsed.blocks:
                validated = validate_block(name, body)
                if validated is None:
                    return None
                parsed.blocks[name] = validated
            # Non-allowlisted blocks are consumed and discarded.
            continue

        parts = line.split()
        directive = parts[0].lower().lstrip("-")
        if directive not in ALLOWED_SCALARS:
            continue  # dropped: never reaches output, never executed
        args = parts[1:]

        if directive == "remote" and not parsed.server and len(args) >= 2:
            host, port_text = args[0], args[1]
            if not _valid_host(host):
                continue
            try:
                port = int(port_text)
            except ValueError:
                continue
            if 1 <= port <= 65535:
                parsed.server, parsed.port = host, port
                if len(args) >= 3:
                    proto = normalize_proto(args[2])
                    if proto:
                        parsed.proto = proto
        elif directive == "proto" and args:
            proto = normalize_proto(args[0])
            if proto:
                parsed.proto = proto
        elif directive == "cipher" and args and CIPHER_RE.match(args[0]):
            parsed.cipher = args[0]
        elif directive == "auth" and args and AUTH_RE.match(args[0]):
            parsed.auth = args[0]
        elif directive == "comp-lzo":
            value = args[0].lower() if args else "yes"
            if value in {"yes", "no", "adaptive"}:
                parsed.comp_lzo = value
        elif directive == "key-direction" and args and args[0] in {"0", "1"}:
            parsed.key_direction = args[0]

    if not parsed.server or not parsed.port:
        return None
    if "ca" not in parsed.blocks:
        return None
    # cert/key must come as a pair; tls-auth and tls-crypt are exclusive.
    if ("cert" in parsed.blocks) != ("key" in parsed.blocks):
        return None
    if "tls-auth" in parsed.blocks and "tls-crypt" in parsed.blocks:
        return None
    return parsed


@dataclass
class Candidate:
    hostname: str
    ip: str
    score: int
    ping: int
    speed: int
    config: ParsedConfig
    origin: str = "main"  # "main" or "public-vpn"
    promoted: bool = False  # backup node promoted into the main pool
    tcp_reachable: bool | None = None  # None = not tested (UDP)


def _int(value: str) -> int:
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return 0


def _clean_ip(value: str) -> str:
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return ""


def parse_list(
    text: str, country: str = "US"
) -> tuple[list[Candidate], list[Candidate], dict[str, int]]:
    """Split the list into (main, backup, stats) for one country.

    Backup = hostname starting with "public-vpn" (the shared/public
    segment); everything else for the country is main pool material.
    """
    stats = {
        "rows": 0,
        "country_rows": 0,
        "public_vpn_rows": 0,
        "invalid": 0,
        "duplicates": 0,
    }
    main: list[Candidate] = []
    backup: list[Candidate] = []
    seen: set[tuple[str, int, str]] = set()
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(("*", "#")):
            continue
        stats["rows"] += 1
        # Config (base64, comma-free) is the last field; Message may
        # contain commas, so split it off from the right first.
        head, sep, config_b64 = line.rpartition(",")
        if not sep:
            stats["invalid"] += 1
            continue
        fields = head.split(",", 13)
        if len(fields) < 14:
            stats["invalid"] += 1
            continue
        hostname, ip = fields[0].strip(), fields[1].strip()
        row_country = fields[6].strip().upper()
        if row_country != country:
            continue
        stats["country_rows"] += 1
        is_public = hostname.lower().startswith("public-vpn")
        if is_public:
            stats["public_vpn_rows"] += 1
        try:
            config_text = base64.b64decode(config_b64, validate=True).decode(
                "utf-8", errors="strict"
            )
        except (binascii.Error, ValueError, UnicodeDecodeError):
            stats["invalid"] += 1
            continue
        parsed = parse_openvpn_config(config_text)
        if parsed is None:
            stats["invalid"] += 1
            continue
        key = (parsed.server, parsed.port, parsed.proto)
        if key in seen:
            stats["duplicates"] += 1
            continue
        seen.add(key)
        cand = Candidate(
            hostname=hostname,
            ip=_clean_ip(ip),
            score=_int(fields[2]),
            ping=_int(fields[3]),
            speed=_int(fields[4]),
            config=parsed,
            origin="public-vpn" if is_public else "main",
        )
        (backup if is_public else main).append(cand)
    stats["main_candidates"] = len(main)
    stats["backup_candidates"] = len(backup)
    return main, backup, stats


def tcp_reachable(server: str, port: int, timeout: float) -> bool:
    try:
        with socket.create_connection((server, port), timeout=timeout):
            return True
    except OSError:
        return False


def rank_key(c: Candidate) -> tuple:
    # TCP first (front-proxy forwarding needs TCP), then TCP-reachable,
    # then Score desc, Ping asc (missing ping last), Speed desc.
    return (
        0 if c.config.proto == "tcp" else 1,
        0 if c.tcp_reachable else 1,
        -c.score,
        c.ping if c.ping > 0 else 10**9,
        -c.speed,
    )


def order_candidates(
    candidates: list[Candidate],
    check_budget: int,
    timeout: float,
    tcp_only: bool,
) -> list[Candidate]:
    """Rank candidates, TCP-connect-checking a generous shortlist.

    UDP candidates are never probed; they keep tcp_reachable=None and
    are annotated as untested in the output.
    """
    pool = [c for c in candidates if c.config.proto == "tcp" or not tcp_only]
    tcp = sorted((c for c in pool if c.config.proto == "tcp"), key=rank_key)
    udp = sorted((c for c in pool if c.config.proto != "tcp"), key=rank_key)
    shortlist = tcp[: max(check_budget, 0)]
    if shortlist:
        with concurrent.futures.ThreadPoolExecutor(max_workers=16) as executor:
            results = executor.map(
                lambda c: tcp_reachable(c.config.server, c.config.port, timeout),
                shortlist,
            )
            for cand, ok in zip(shortlist, results):
                cand.tcp_reachable = ok
    return sorted(shortlist, key=rank_key) + tcp[len(shortlist):] + udp


def backup_cap(top_n: int, min_main: int) -> int:
    return max(min_main, top_n // 2)


def select_pools(
    main_candidates: list[Candidate],
    backup_candidates: list[Candidate],
    top_n: int,
    min_main: int,
    tcp_only: bool,
    timeout: float,
) -> tuple[list[Candidate], list[Candidate]]:
    """Select (main_pool, backup_pool); see module docstring for logic."""
    cap = backup_cap(top_n, min_main)
    ordered_main = order_candidates(
        main_candidates, check_budget=top_n * 5, timeout=timeout, tcp_only=tcp_only
    )
    ordered_backup = order_candidates(
        backup_candidates,
        check_budget=max(cap, min_main) * 5,
        timeout=timeout,
        tcp_only=tcp_only,
    )
    main_pool = ordered_main[:top_n]
    remaining_backup = ordered_backup
    if len(main_pool) < min_main:
        # Main pool too small: promote the best backup nodes just
        # enough to reach min_main. Having a public-vpn node in the
        # main pool beats having no (or too few) nodes at all.
        need = min_main - len(main_pool)
        promoted = ordered_backup[:need]
        for cand in promoted:
            cand.promoted = True
        main_pool = main_pool + promoted
        remaining_backup = ordered_backup[need:]
    backup_pool = remaining_backup[:cap]
    return main_pool, backup_pool


def effective_tcp_only(mode: str, tcp_only_flag: bool) -> bool:
    # A WebSocket front cannot carry UDP OpenVPN, so worker mode
    # always restricts to TCP nodes.
    return tcp_only_flag or mode == "worker"


def q(value: str) -> str:
    """YAML double-quoted scalar via JSON string escaping (valid YAML)."""
    return json.dumps(value, ensure_ascii=False)


def block_scalar(indent: str, text: str) -> list[str]:
    return [indent + line for line in text.rstrip("\n").splitlines()]


def safe_label(hostname: str) -> str:
    label = re.sub(r"[^A-Za-z0-9-]", "-", hostname)[:32].strip("-") or "node"
    lowered = label.lower()
    for token in DANGEROUS_TOKENS:
        if token in lowered:
            label = re.sub(re.escape(token), "x", label, flags=re.IGNORECASE)
            lowered = label.lower()
    return label


def node_name(index: int, cand: Candidate, country: str) -> str:
    return f"{country}-{cand.config.proto.upper()}-{index:02d}-{safe_label(cand.hostname)}"


def render_config(
    main_pool: list[Candidate],
    backup_pool: list[Candidate],
    country: str = "US",
    mode: str = "airport",
) -> str:
    if not main_pool:
        raise ValueError("main pool is empty; nothing to render")
    all_nodes = main_pool + backup_pool
    backup_ids = {id(c) for c in backup_pool}
    names = [node_name(i + 1, c, country) for i, c in enumerate(all_nodes)]
    main_names = names[: len(main_pool)]
    backup_names = names[len(main_pool):]
    dialer = {"airport": GROUP_FRONT, "worker": FRONT_NAME}.get(mode)

    out: list[str] = [
        f"# VPN Gate {country} 家宽出口（{mode} 模式，修复版生成器输出）",
        "# 客户端内核必须 Mihomo >= 1.19.34，旧版不认 OpenVPN 出站。",
    ]
    if mode == "airport":
        out.append(
            f"# 只替换一处：把 {AIRPORT_PLACEHOLDER} 换成你自己的机场订阅链接。"
        )
    elif mode == "worker":
        out += [
            f"# 替换两处占位符：{FRONT_DOMAIN_PLACEHOLDER}（前置域名）"
            f"与 {FRONT_UUID_PLACEHOLDER}（前置 UUID）。",
            "# FRONT 只是前置跳板，不进任何测速/选择组，不要直接选它出站。",
        ]
    else:
        out.append("# direct 模式：节点直连，无前置跳板。")
    out += [
        f"# 注册、登录前请在「{GROUP_TOTAL}」里手动钉住单个节点，全程不换 IP，不要用自动组。",
        "# 重要账号、密码、支付不要走这条线；节点是志愿者节点，出口质量不保证。",
        f"# 节点为 VPN Gate 自报的 {country} 志愿者节点，住宅属性与 IP 干净度未经核实（unknown）。",
        f"# 「{GROUP_PREFERRED}」为主池；public-vpn 段单独作「{GROUP_BACKUP}」，"
        "仅主池不足时才补位进主池。",
        f"# 生成时间（UTC）：{datetime.now(timezone.utc).isoformat(timespec='seconds')}",
        "",
        "mixed-port: 7890",
        "allow-lan: false",
        "mode: rule",
        "log-level: info",
        "ipv6: false",
        "",
        "dns:",
        "  enable: true",
        "  listen: 127.0.0.1:1053",
        "  ipv6: false",
        "  enhanced-mode: fake-ip",
        "  fake-ip-range: 198.18.0.1/16",
        "  respect-rules: false",
        "  default-nameserver:",
        "    - 1.1.1.1",
        "    - 8.8.8.8",
        "  proxy-server-nameserver:",
        "    - https://1.1.1.1/dns-query",
        "    - https://8.8.8.8/dns-query",
        "  nameserver:",
        f"    - {q(f'https://1.1.1.1/dns-query#{GROUP_HOME}')}",
        f"    - {q(f'https://8.8.8.8/dns-query#{GROUP_HOME}')}",
        "",
    ]

    if mode == "airport":
        out += [
            "proxy-providers:",
            "  airport:",
            "    type: http",
            f"    url: {q(AIRPORT_PLACEHOLDER)}",
            "    path: ./proxy_providers/airport.yaml",
            "    interval: 3600",
            "    health-check:",
            "      enable: true",
            "      url: https://www.gstatic.com/generate_204",
            "      interval: 300",
            "      timeout: 5000",
            "      lazy: true",
            "",
        ]

    out.append("proxies:")
    if mode == "worker":
        out += [
            "  # 前置跳板（占位符，替换后使用）；不进任何组",
            f"  - name: {q(FRONT_NAME)}",
            "    type: vless",
            f"    server: {q(FRONT_DOMAIN_PLACEHOLDER)}",
            "    port: 443",
            f"    uuid: {q(FRONT_UUID_PLACEHOLDER)}",
            "    network: ws",
            "    tls: true",
            "    udp: false",
            f"    servername: {q(FRONT_DOMAIN_PLACEHOLDER)}",
            "    ws-opts:",
            f"      path: {q('/?ed=2048')}",
            "      headers:",
            f"        Host: {q(FRONT_DOMAIN_PLACEHOLDER)}",
        ]
    for name, cand in zip(names, all_nodes):
        cfg = cand.config
        if cfg.proto == "tcp":
            reach = (
                "TCP 可达（仅连接检查，未跑 OpenVPN）"
                if cand.tcp_reachable
                else "TCP 未确认可达"
            )
        else:
            reach = "UDP 未实测"
        pool_note = "备胎池" if id(cand) in backup_ids else (
            "主池（public-vpn 补位）" if cand.promoted else "主池"
        )
        out += [
            f"  # {safe_label(cand.hostname)} {pool_note} score={cand.score} "
            f"ping={cand.ping}ms speed={cand.speed}B/s {reach} ip_cleanliness=unknown",
            f"  - name: {q(name)}",
            "    type: openvpn",
            f"    server: {q(cfg.server)}",
            f"    port: {cfg.port}",
            f"    proto: {cfg.proto}",
            '    username: "vpn"',
            '    password: "vpn"',
            "    udp: true",
        ]
        if dialer:
            out.append(f"    dialer-proxy: {q(dialer)}")
        if cfg.cipher:
            out.append(f"    cipher: {q(cfg.cipher)}")
        if cfg.auth:
            out.append(f"    auth: {q(cfg.auth)}")
        if cfg.comp_lzo:
            out.append(f"    comp-lzo: {q(cfg.comp_lzo)}")
        if cfg.key_direction:
            out.append(f"    key-direction: {q(cfg.key_direction)}")
        for block in ("ca", "cert", "key", "tls-auth", "tls-crypt"):
            if block in cfg.blocks:
                out.append(f"    {block}: |")
                out += block_scalar("      ", cfg.blocks[block])

    out += ["", "proxy-groups:"]
    if mode == "airport":
        out += [
            f"  - name: {q(GROUP_FRONT)}",
            "    type: select",
            "    use:",
            "      - airport",
            "    url: https://www.gstatic.com/generate_204",
            "    interval: 300",
        ]
    out += [
        f"  - name: {q(GROUP_PREFERRED)}",
        "    type: url-test",
        "    proxies:",
    ]
    out += [f"      - {q(name)}" for name in main_names]
    out += [
        "    url: https://www.gstatic.com/generate_204",
        "    interval: 300",
        "    tolerance: 50",
        "    lazy: false",
    ]
    if backup_names:
        out += [
            f"  - name: {q(GROUP_BACKUP)}",
            "    type: url-test",
            "    proxies:",
        ]
        out += [f"      - {q(name)}" for name in backup_names]
        out += [
            "    url: https://www.gstatic.com/generate_204",
            "    interval: 300",
            "    tolerance: 50",
            "    lazy: false",
        ]
    # Empty backup pool: the backup group is omitted (see docstring),
    # so the fallback chain contains only the preferred group.
    out += [
        f"  - name: {q(GROUP_HOME)}",
        "    type: fallback",
        "    proxies:",
        f"      - {q(GROUP_PREFERRED)}",
    ]
    if backup_names:
        out.append(f"      - {q(GROUP_BACKUP)}")
    out += [
        "    url: https://www.gstatic.com/generate_204",
        "    interval: 300",
        "    lazy: false",
        f"  - name: {q(GROUP_TOTAL)}",
        "    type: select",
        "    proxies:",
        f"      - {q(GROUP_HOME)}",
    ]
    out += [f"      - {q(name)}" for name in names]
    if mode == "airport":
        out.append(f"      - {q(GROUP_FRONT)}")
    out += [
        "      - DIRECT",
        "",
        "rules:",
        f"  - {q(f'MATCH,{GROUP_TOTAL}')}",
        "",
    ]
    return "\n".join(out)


def _is_pem_line(stripped: str) -> bool:
    if stripped.startswith(("-----BEGIN ", "-----END ")):
        return True
    # Long base64-ish body lines cannot carry a directive; exempt them
    # from the token scan so a coincidental substring cannot fail a run.
    return len(stripped) >= 20 and bool(re.fullmatch(r"[A-Za-z0-9+/=]+", stripped))


def assert_output_safe(text: str, mode: str | None = None) -> None:
    """Fail closed if anything dangerous or mode-inconsistent leaked."""
    lowered = text.lower()
    if "http://" in lowered:
        raise ValueError("plaintext http URL leaked into output")
    for line in text.splitlines():
        stripped = line.strip()
        if _is_pem_line(stripped):
            continue
        low = stripped.lower()
        for token in DANGEROUS_TOKENS:
            if token in low:
                raise ValueError(f"dangerous token leaked into output: {token}")
        if re.match(r"^(up|down|route)\s", low):
            raise ValueError(f"dangerous directive leaked into output: {stripped[:40]}")
    if mode == "airport":
        if AIRPORT_PLACEHOLDER not in text:
            raise ValueError("airport placeholder missing")
        if f'dialer-proxy: {q(GROUP_FRONT)}' not in text:
            raise ValueError("airport dialer-proxy missing")
    elif mode == "direct":
        if (
            "dialer-proxy" in text
            or f"name: {q(GROUP_FRONT)}" in text
            or f"name: {q(FRONT_NAME)}" in text
        ):
            raise ValueError("direct mode must have no front proxy")
        if "proxy-providers" in text:
            raise ValueError("direct mode must have no proxy provider")
    elif mode == "worker":
        for placeholder in (FRONT_DOMAIN_PLACEHOLDER, FRONT_UUID_PLACEHOLDER):
            if placeholder not in text:
                raise ValueError(f"worker placeholder missing: {placeholder}")
        if f'dialer-proxy: {q(FRONT_NAME)}' not in text:
            raise ValueError("worker dialer-proxy missing")
        groups_section = text.split("proxy-groups:", 1)[-1]
        if re.search(rf"-\s+{re.escape(q(FRONT_NAME))}\s*$", groups_section, re.M):
            raise ValueError("FRONT must not appear in any proxy group")


def write_output_atomic(out_path: Path, text: str) -> None:
    """Atomically replace out_path with text, mode 0600."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(out_path.parent), suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_name, 0o600)
        os.replace(tmp_name, out_path)
    except BaseException:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise


# ---------------------------------------------------------------- self-test

_TEST_PEM = "-----BEGIN CERTIFICATE-----\nTUlJQg==\n-----END CERTIFICATE-----\n"
_TEST_KEY = "-----BEGIN PRIVATE KEY-----\nTUlJQg==\n-----END PRIVATE KEY-----\n"


def _evil_config() -> str:
    return "\n".join(
        [
            "client",
            "dev tun",
            "proto tcp-client",
            "remote 203.0.113.7 443",
            "cipher AES-128-CBC",
            "auth SHA1",
            "script-security 2",
            "up /tmp/pwn.sh",
            "down /tmp/pwn.sh",
            "plugin /tmp/pwn.so",
            "management 127.0.0.1 7505",
            "route 0.0.0.0 0.0.0.0",
            "redirect-gateway def1",
            "client-connect /tmp/pwn.sh",
            "learn-address /tmp/pwn.sh",
            "iproute /tmp/pwn",
            "auth-user-pass /etc/passwd",
            "<ca>", _TEST_PEM.rstrip(), "</ca>",
            "<cert>", _TEST_PEM.rstrip(), "</cert>",
            "<key>", _TEST_KEY.rstrip(), "</key>",
            "<extra>", "script-security 2", "</extra>",
        ]
    )


def _test_candidate(hostname: str, proto: str, origin: str, score: int = 100) -> Candidate:
    parsed = ParsedConfig(
        server="203.0.113.7",
        port=443,
        proto=proto,
        cipher="AES-128-CBC",
        auth="SHA1",
        blocks={"ca": _TEST_PEM, "cert": _TEST_PEM, "key": _TEST_KEY},
    )
    cand = Candidate(hostname, "203.0.113.7", score, 10, 1000, parsed, origin=origin)
    cand.tcp_reachable = True if proto == "tcp" else None
    return cand


def _test_row(hostname: str, country: str, config_text: str) -> str:
    b64 = base64.b64encode(config_text.encode()).decode()
    fields = [
        hostname, "203.0.113.7", "100", "10", "1000000", "Country", country,
        "1", "1000", "10", "100000", "2weeks", "operator", "message", b64,
    ]
    return ",".join(fields)


def self_test() -> None:
    # 1. Malicious OpenVPN config is allowlist-cleaned.
    parsed = parse_openvpn_config(_evil_config())
    assert parsed is not None, "self-test config should parse"
    assert parsed.server == "203.0.113.7" and parsed.port == 443
    assert parsed.proto == "tcp" and parsed.cipher == "AES-128-CBC"
    assert parse_openvpn_config("remote 203.0.113.7 443\n") is None  # no CA
    bad_pem = _evil_config().replace("TUlJQg==", "not base64!!", 1)
    assert parse_openvpn_config(bad_pem) is None
    no_key = _evil_config().replace(
        "<key>\n" + _TEST_KEY.rstrip() + "\n</key>\n", ""
    )
    assert parse_openvpn_config(no_key) is None  # cert without key

    # 2. Plaintext list URL and downgrade redirects are rejected.
    try:
        fetch_list("http://www.vpngate.net/api/iphone/", timeout=0.01)
    except ValueError:
        pass
    else:
        raise AssertionError("plaintext list URL must be rejected")
    try:
        HttpsOnlyRedirectHandler().redirect_request(
            None, None, 302, "", {}, "http://example.invalid/list"
        )
    except urllib.error.URLError:
        pass
    else:
        raise AssertionError("non-HTTPS redirect must be rejected")

    # 3. List parsing: country filter + public-vpn goes to backup only.
    udp_config = _evil_config().replace("proto tcp-client", "proto udp")
    list_text = "\n".join(
        [
            "*vpn_servers",
            "#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,"
            "NumVpnSessions,Uptime,TotalUsers,TotalTraffic,LogType,"
            "Operator,Message,OpenVPN_ConfigData_Base64",
            _test_row("host-main", "US", _evil_config()),
            _test_row("public-vpn-1", "US", udp_config.replace("203.0.113.7", "203.0.113.8")),
            _test_row("host-jp", "JP", _evil_config().replace("203.0.113.7", "203.0.113.9")),
        ]
    )
    main_c, backup_c, stats = parse_list(list_text, "US")
    assert len(main_c) == 1 and main_c[0].hostname == "host-main", stats
    assert len(backup_c) == 1 and backup_c[0].origin == "public-vpn", stats
    assert stats["country_rows"] == 2 and stats["public_vpn_rows"] == 1, stats

    # 4. Promotion logic (UDP candidates: no network probing in tests).
    def udp_pool(prefix: str, count: int, origin: str) -> list[Candidate]:
        return [
            _test_candidate(f"{prefix}-{i}", "udp", origin, score=100 - i)
            for i in range(count)
        ]

    main_pool, backup_pool = select_pools(
        udp_pool("main", 1, "main"), udp_pool("public-vpn", 4, "public-vpn"),
        top_n=12, min_main=3, tcp_only=False, timeout=0.01,
    )
    assert len(main_pool) == 3, "backup must promote to reach min-main"
    assert sum(1 for c in main_pool if c.promoted) == 2
    assert len(backup_pool) == 2, "remaining backup stays in backup pool"

    main_pool, backup_pool = select_pools(
        udp_pool("main", 5, "main"), udp_pool("public-vpn", 4, "public-vpn"),
        top_n=12, min_main=3, tcp_only=False, timeout=0.01,
    )
    assert len(main_pool) == 5 and not any(c.promoted for c in main_pool), (
        "no promotion when main pool already meets min-main"
    )
    assert len(backup_pool) == 4

    # 5. Worker mode forces tcp-only; UDP-only input yields no pool.
    assert effective_tcp_only("worker", False) is True
    assert effective_tcp_only("airport", False) is False
    main_pool, backup_pool = select_pools(
        udp_pool("main", 3, "main"), [],
        top_n=12, min_main=3,
        tcp_only=effective_tcp_only("worker", False), timeout=0.01,
    )
    assert main_pool == [] and backup_pool == []

    # 6. Render all three modes from a cleaned malicious config.
    main_nodes = [_test_candidate("host-main", "tcp", "main")]
    main_nodes[0].config = parsed
    backup_nodes = [_test_candidate("public-vpn-1", "tcp", "public-vpn")]

    airport = render_config(main_nodes, backup_nodes, "US", "airport")
    assert_output_safe(airport, "airport")
    assert "/tmp/pwn" not in airport and "/etc/passwd" not in airport
    assert AIRPORT_PLACEHOLDER in airport
    assert "use:\n      - airport" in airport
    assert f'dialer-proxy: {q(GROUP_FRONT)}' in airport
    for group in (GROUP_PREFERRED, GROUP_BACKUP, GROUP_HOME, GROUP_TOTAL, GROUP_FRONT):
        assert f'name: {q(group)}' in airport, group
    assert "type: url-test" in airport and "type: fallback" in airport
    assert f"https://1.1.1.1/dns-query#{GROUP_HOME}" in airport
    assert "enhanced-mode: fake-ip" in airport
    assert "Mihomo >= 1.19.34" in airport

    direct = render_config(main_nodes, backup_nodes, "US", "direct")
    assert_output_safe(direct, "direct")
    assert "dialer-proxy" not in direct and f'name: {q(GROUP_FRONT)}' not in direct
    assert f'name: {q(FRONT_NAME)}' not in direct and "proxy-providers" not in direct

    worker = render_config(main_nodes, backup_nodes, "JP", "worker")
    assert_output_safe(worker, "worker")
    assert FRONT_DOMAIN_PLACEHOLDER in worker and FRONT_UUID_PLACEHOLDER in worker
    assert "type: vless" in worker and "network: ws" in worker and "tls: true" in worker
    assert 'path: "/?ed=2048"' in worker
    assert f'dialer-proxy: {q(FRONT_NAME)}' in worker
    assert FRONT_NAME not in worker.split("proxy-groups:", 1)[-1]

    # 7. Empty backup pool: group omitted, still importable structure.
    no_backup = render_config(main_nodes, [], "US", "airport")
    assert_output_safe(no_backup, "airport")
    assert f'name: {q(GROUP_BACKUP)}' not in no_backup
    assert f'name: {q(GROUP_HOME)}' in no_backup

    # 8. Safety assertion itself fails closed.
    for poisoned in (
        airport + "\nscript-security 2\n",
        airport + "\n# http://example.invalid/\n",
        direct + f'\n  - name: {q(GROUP_FRONT)}\n',
    ):
        try:
            assert_output_safe(poisoned, "direct" if poisoned.startswith(direct[:20]) else None)
        except ValueError:
            pass
        else:
            raise AssertionError("assert_output_safe must reject poisoned output")

    # 9. YAML structure, when PyYAML is available.
    try:
        import yaml  # type: ignore
    except ImportError:
        yaml = None
    if yaml is not None:
        for mode, text in (
            ("airport", airport), ("direct", direct), ("worker", worker),
            ("airport", no_backup),
        ):
            doc = yaml.safe_load(text)
            groups = {g["name"]: g for g in doc["proxy-groups"]}
            assert groups[GROUP_PREFERRED]["type"] == "url-test"
            assert groups[GROUP_HOME]["type"] == "fallback"
            assert groups[GROUP_TOTAL]["type"] == "select"
            assert "DIRECT" in groups[GROUP_TOTAL]["proxies"]
            assert doc["dns"]["enhanced-mode"] == "fake-ip"
            if mode == "airport":
                assert doc["proxy-providers"]["airport"]["url"] == AIRPORT_PLACEHOLDER
                assert groups[GROUP_FRONT]["use"] == ["airport"]
                assert GROUP_FRONT in groups[GROUP_TOTAL]["proxies"]
            if mode == "direct":
                assert "proxy-providers" not in doc
                assert all("dialer-proxy" not in p for p in doc["proxies"])
            if mode == "worker":
                front = [p for p in doc["proxies"] if p["name"] == FRONT_NAME]
                assert len(front) == 1 and front[0]["type"] == "vless"
                assert front[0]["ws-opts"]["path"] == "/?ed=2048"
                for group in doc["proxy-groups"]:
                    assert FRONT_NAME not in group.get("proxies", [])
                    assert FRONT_NAME not in group.get("use", [])

    # 10. Atomic 0600 write; no-candidate run must not overwrite.
    with tempfile.TemporaryDirectory() as tmp:
        target = Path(tmp) / "out.yaml"
        write_output_atomic(target, "sentinel: true\n")
        assert target.read_text(encoding="utf-8") == "sentinel: true\n"
        assert (target.stat().st_mode & 0o777) == 0o600

        original_fetch = globals()["fetch_list"]
        globals()["fetch_list"] = lambda *a, **k: "*vpn_servers\n"
        try:
            rc = main(["--country", "US", "--out", str(target)])
        finally:
            globals()["fetch_list"] = original_fetch
        assert rc == 1, "no candidates must exit nonzero"
        assert target.read_text(encoding="utf-8") == "sentinel: true\n", (
            "existing output must be untouched when there are no candidates"
        )

    print("self-test: OK")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Build a Mihomo VPN Gate home-exit config "
        "(airport / direct / worker front modes)."
    )
    parser.add_argument("--country", default="US", help="country code, e.g. US, JP (default US)")
    parser.add_argument("--top-n", type=int, default=12, help="main pool size cap (default 12)")
    parser.add_argument(
        "--min-main", type=int, default=3,
        help="minimum main pool size; backup nodes promote only below this (default 3)",
    )
    parser.add_argument("--tcp-only", action="store_true", help="only TCP nodes (forced in worker mode)")
    parser.add_argument(
        "--mode", choices=("airport", "direct", "worker"), default="airport",
        help="front mode (default airport)",
    )
    parser.add_argument("--out", default="vpngate-home.yaml", help="output YAML path")
    parser.add_argument("--check-timeout", type=float, default=3.0, help="TCP check timeout seconds")
    parser.add_argument("--self-test", action="store_true", help="run offline self-tests and exit")
    args = parser.parse_args(argv)

    if args.self_test:
        self_test()
        return 0

    country = args.country.strip().upper()
    if not re.fullmatch(r"[A-Z]{2}", country):
        parser.error("--country must be a 2-letter code")
    if not 1 <= args.top_n <= 50:
        parser.error("--top-n must be between 1 and 50")
    if not 1 <= args.min_main <= args.top_n:
        parser.error("--min-main must be between 1 and --top-n")
    if not 0.1 <= args.check_timeout <= 30:
        parser.error("--check-timeout must be between 0.1 and 30 seconds")

    tcp_only = effective_tcp_only(args.mode, args.tcp_only)

    try:
        text = fetch_list()
    except (ValueError, urllib.error.URLError, OSError) as exc:
        print(f"failed to fetch node list over HTTPS: {exc}; output untouched",
              file=sys.stderr)
        return 1

    main_candidates, backup_candidates, stats = parse_list(text, country)
    main_pool, backup_pool = select_pools(
        main_candidates,
        backup_candidates,
        top_n=args.top_n,
        min_main=args.min_main,
        tcp_only=tcp_only,
        timeout=args.check_timeout,
    )
    if not main_pool:
        print(
            f"no usable {country} candidates "
            f"(mode={args.mode}, tcp_only={tcp_only}); refusing to overwrite output",
            file=sys.stderr,
        )
        return 1

    rendered = render_config(main_pool, backup_pool, country, args.mode)
    assert_output_safe(rendered, args.mode)

    out_path = Path(args.out).expanduser()
    write_output_atomic(out_path, rendered)

    all_nodes = main_pool + backup_pool
    names = [node_name(i + 1, c, country) for i, c in enumerate(all_nodes)]
    summary = {
        "country": country,
        "mode": args.mode,
        "tcp_only": tcp_only,
        "top_n": args.top_n,
        "min_main": args.min_main,
        "backup_cap": backup_cap(args.top_n, args.min_main),
        **stats,
        "main_selected": len(main_pool),
        "backup_selected": len(backup_pool),
        "promoted_from_backup": sum(1 for c in main_pool if c.promoted),
        "min_main_met": len(main_pool) >= args.min_main,
        "selected_tcp": sum(1 for c in all_nodes if c.config.proto == "tcp"),
        "selected_tcp_reachable": sum(1 for c in all_nodes if c.tcp_reachable),
        "selected_udp_untested": sum(1 for c in all_nodes if c.config.proto != "tcp"),
        "ip_cleanliness": "unknown",
        "placeholders": (
            [AIRPORT_PLACEHOLDER]
            if args.mode == "airport"
            else [FRONT_DOMAIN_PLACEHOLDER, FRONT_UUID_PLACEHOLDER]
            if args.mode == "worker"
            else []
        ),
        "nodes": [
            {
                "name": name,
                "pool": "backup" if id(cand) in {id(c) for c in backup_pool} else "main",
                "origin": cand.origin,
                "promoted": cand.promoted,
                "hostname": cand.hostname,
                "ip": cand.ip,
                "server": cand.config.server,
                "port": cand.config.port,
                "proto": cand.config.proto,
                "tcp_reachable": cand.tcp_reachable,
                "score": cand.score,
                "ping_ms": cand.ping,
                "speed_bps": cand.speed,
                "ip_cleanliness": "unknown",
            }
            for name, cand in zip(names, all_nodes)
        ],
        "out": str(out_path),
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
