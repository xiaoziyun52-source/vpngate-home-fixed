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

Countries / quality / optional extras:
- --country CC (single country, backward compatible) or
  --preset JP,KR / --countries JP,KR for a multi-country pool. Each
  country gets its own preferred (url-test) group, backup group (when
  non-empty), exit (fallback) group and pinned group (select, ending
  in REJECT: fail-closed, never DIRECT/UR). The total exit group lets
  the user pick a country exit, a pinned group, or a single node.
  All three front modes support multiple countries; worker mode
  still forces TCP-only.
- --quality clean|balanced|fast (default balanced). clean prefers
  low ping / high score (and low risk first when risk scoring is
  on); fast prefers speed; balanced keeps the original ranking.
  Thin pools degrade explicitly: when a country cannot reach
  --min-main from strict candidates, the score floor (--min-score)
  is relaxed, UDP nodes may fill in (never under --tcp-only or
  worker mode) and public-vpn backup nodes are promoted; every such
  country is reported under "degraded" with reasons.
- --risk-scoring is OFF by default. When enabled it requires
  VPNGATE_RISK_API_URL (must be https://) and VPNGATE_RISK_API_KEY
  in the environment; a missing key or non-HTTPS URL is a hard
  error (no plaintext fallback, no silent skip). The endpoint is
  queried per node IP (``{ip}`` placeholder in the URL, or an
  ``ip=`` query parameter is appended) with a Bearer key and must
  return JSON with a numeric risk_score/risk/score/fraud_score.
  Scores only affect ordering; residential/clean status stays
  "unknown" (never asserted from a score).
- --ur-fallback-file PATH optionally adds the user's own hosted
  URnetwork-style proxy URL as a last-resort fallback. The file
  must be mode 0600 (wider permissions are refused). The URL is
  written only into the generated 0600 config, never into logs or
  the JSON report (report says ur_fallback: enabled/redacted).
  Pinned groups never contain it; the home-exit fallback group
  reaches it only after every country pool is dead, and the config
  comments say so. Only https:// and socks5:// / socks5h:// URLs
  are accepted; quotes/newlines/control characters are rejected.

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
  made to candidate server:port pairs as a ranking hint; UDP nodes
  are explicitly marked untested. A TCP connect result is NOT
  liveness evidence (it can false-positive behind intercepting
  sandboxes/proxies): reports carry tcp_check_unreliable=true and
  liveness_basis="official-list-presence-only".
- No plaintext IP-reputation lookup is ever performed. The optional
  risk scoring above is HTTPS-only with a user-supplied key, and
  residential/clean status is still reported as "unknown".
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
UR_PROXY_NAME = "URnetwork兜底"
GROUP_UR = "UR兜底"
QUALITIES = ("clean", "balanced", "fast")
RISK_URL_ENV = "VPNGATE_RISK_API_URL"
RISK_KEY_ENV = "VPNGATE_RISK_API_KEY"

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
    # Ranking hint only, NOT liveness evidence (see module docstring);
    # None = not checked (UDP).
    tcp_reachable: bool | None = None
    country: str = ""
    risk_score: float | None = None  # only when --risk-scoring is on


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
            country=country,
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


def rank_key(
    c: Candidate, quality: str = "balanced", risk_scoring: bool = False
) -> tuple:
    """Ordering key per --quality. TCP first always (front-proxy
    forwarding needs TCP); the TCP-connect result is only a ranking
    hint, never liveness evidence (tcp_check_unreliable)."""
    proto_rank = 0 if c.config.proto == "tcp" else 1
    tcp_hint = 0 if c.tcp_reachable else 1
    ping = c.ping if c.ping > 0 else 10**9
    risk = c.risk_score if (risk_scoring and c.risk_score is not None) else float("inf")
    if quality == "clean":
        # Low risk first (when scoring), then low ping, then score.
        return (proto_rank, risk, ping, -c.score, tcp_hint, -c.speed)
    if quality == "fast":
        return (proto_rank, -c.speed, ping, -c.score, tcp_hint, risk)
    # balanced: original ranking (score desc, ping asc, speed desc),
    # risk only as a late tie-breaker when scoring is on.
    return (proto_rank, tcp_hint, -c.score, ping, -c.speed, risk)


def order_candidates(
    candidates: list[Candidate],
    check_budget: int,
    timeout: float,
    tcp_only: bool,
    quality: str = "balanced",
    risk_scoring: bool = False,
) -> list[Candidate]:
    """Rank candidates, TCP-connect-checking a generous shortlist.

    UDP candidates are never probed; they keep tcp_reachable=None and
    are annotated as untested in the output. The TCP result only
    re-ranks the shortlist; it is not liveness evidence.
    """
    key = lambda c: rank_key(c, quality, risk_scoring)  # noqa: E731
    pool = [c for c in candidates if c.config.proto == "tcp" or not tcp_only]
    tcp = sorted((c for c in pool if c.config.proto == "tcp"), key=key)
    udp = sorted((c for c in pool if c.config.proto != "tcp"), key=key)
    shortlist = tcp[: max(check_budget, 0)]
    if shortlist:
        with concurrent.futures.ThreadPoolExecutor(max_workers=16) as executor:
            results = executor.map(
                lambda c: tcp_reachable(c.config.server, c.config.port, timeout),
                shortlist,
            )
            for cand, ok in zip(shortlist, results):
                cand.tcp_reachable = ok
    return sorted(shortlist, key=key) + tcp[len(shortlist):] + udp


def backup_cap(top_n: int, min_main: int) -> int:
    return max(min_main, top_n // 2)


def select_pools_report(
    main_candidates: list[Candidate],
    backup_candidates: list[Candidate],
    top_n: int,
    min_main: int,
    tcp_only: bool,
    timeout: float,
    quality: str = "balanced",
    risk_scoring: bool = False,
    min_score: int = 0,
) -> tuple[list[Candidate], list[Candidate], dict]:
    """Select (main_pool, backup_pool, info); see module docstring.

    Thin-pool degradation, in order: relax --min-score, let UDP fill
    in (never when tcp_only, which worker mode forces), then promote
    public-vpn backup nodes. info["degraded"]/["reasons"] say exactly
    which relaxations a country needed.
    """
    cap = backup_cap(top_n, min_main)
    ordered_main_all = order_candidates(
        main_candidates, check_budget=top_n * 5, timeout=timeout,
        tcp_only=tcp_only, quality=quality, risk_scoring=risk_scoring,
    )
    ordered_backup_all = order_candidates(
        backup_candidates,
        check_budget=max(cap, min_main) * 5,
        timeout=timeout, tcp_only=tcp_only,
        quality=quality, risk_scoring=risk_scoring,
    )
    reasons: list[str] = []
    ordered_main = [c for c in ordered_main_all if c.score >= min_score]
    ordered_backup = [c for c in ordered_backup_all if c.score >= min_score]
    if len(ordered_main) < min_main and (
        len(ordered_main_all) > len(ordered_main)
        or len(ordered_backup_all) > len(ordered_backup)
    ):
        # Strict score floor leaves the pool thin: relax it.
        ordered_main, ordered_backup = ordered_main_all, ordered_backup_all
        reasons.append(f"min_score_relaxed (floor {min_score} dropped)")
    if not tcp_only:
        tcp_main = [c for c in ordered_main if c.config.proto == "tcp"]
        if len(tcp_main) < min_main and any(
            c.config.proto != "tcp" for c in ordered_main[:min_main]
        ):
            reasons.append("udp_fallback (TCP main candidates below min_main)")
    main_pool = ordered_main[:top_n]
    remaining_backup = ordered_backup
    promoted_n = 0
    if len(main_pool) < min_main:
        # Main pool too small: promote the best backup nodes just
        # enough to reach min_main. Having a public-vpn node in the
        # main pool beats having no (or too few) nodes at all.
        need = min_main - len(main_pool)
        promoted = ordered_backup[:need]
        promoted_n = len(promoted)
        for cand in promoted:
            cand.promoted = True
        main_pool = main_pool + promoted
        remaining_backup = ordered_backup[need:]
        if promoted_n:
            reasons.append(
                f"backup_promoted ({promoted_n} public-vpn node(s) into main pool)"
            )
    backup_pool = remaining_backup[:cap]
    if len(main_pool) < min_main:
        reasons.append(
            f"below_min_main ({len(main_pool)} < {min_main} after all fallbacks)"
        )
    info = {
        "degraded": bool(reasons),
        "reasons": reasons,
        "promoted_from_backup": promoted_n,
        "backup_fallback_used": promoted_n > 0,
        "main_candidates_eligible": len(ordered_main_all),
        "backup_candidates_eligible": len(ordered_backup_all),
    }
    return main_pool, backup_pool, info


def select_pools(
    main_candidates: list[Candidate],
    backup_candidates: list[Candidate],
    top_n: int,
    min_main: int,
    tcp_only: bool,
    timeout: float,
    quality: str = "balanced",
    risk_scoring: bool = False,
    min_score: int = 0,
) -> tuple[list[Candidate], list[Candidate]]:
    main_pool, backup_pool, _info = select_pools_report(
        main_candidates, backup_candidates, top_n, min_main, tcp_only,
        timeout, quality=quality, risk_scoring=risk_scoring,
        min_score=min_score,
    )
    return main_pool, backup_pool


def effective_tcp_only(mode: str, tcp_only_flag: bool) -> bool:
    # A WebSocket front cannot carry UDP OpenVPN, so worker mode
    # always restricts to TCP nodes.
    return tcp_only_flag or mode == "worker"


def parse_countries(spec: str) -> list[str]:
    """Parse 'JP,KR' into ['JP', 'KR'] (deduped, order preserved)."""
    countries: list[str] = []
    for part in spec.split(","):
        code = part.strip().upper()
        if not code:
            continue
        if not re.fullmatch(r"[A-Z]{2}", code):
            raise ValueError(f"invalid country code in list: {part!r}")
        if code not in countries:
            countries.append(code)
    if not countries:
        raise ValueError("country list is empty")
    if len(countries) > 8:
        raise ValueError("at most 8 countries per pool")
    return countries


# ---------------------------------------------------------- risk scoring

def validate_risk_env(env: dict | None = None) -> tuple[str, str]:
    """Return (url, key) for --risk-scoring or raise ValueError.

    HTTPS-only, key required: no plaintext fallback, no silent skip.
    The key value is never logged or reported by callers.
    """
    env = os.environ if env is None else env
    url = (env.get(RISK_URL_ENV) or "").strip()
    key = (env.get(RISK_KEY_ENV) or "").strip()
    if not url:
        raise ValueError(
            f"--risk-scoring requires {RISK_URL_ENV} (https:// endpoint); "
            "refusing to fall back to any plaintext lookup"
        )
    if urllib.parse.urlsplit(url).scheme != "https" or not urllib.parse.urlsplit(url).hostname:
        raise ValueError(
            f"{RISK_URL_ENV} must be an https:// URL; plaintext risk "
            "lookup is refused"
        )
    if not key:
        raise ValueError(
            f"--risk-scoring requires {RISK_KEY_ENV}; refusing to run "
            "risk scoring without a key (no silent skip)"
        )
    return url, key


def _risk_fetch_json(url: str, key: str, timeout: float) -> dict:
    """One HTTPS risk query. Key travels in the Authorization header
    only (never in the URL, logs, or report)."""
    if urllib.parse.urlsplit(url).scheme != "https":
        raise ValueError("risk endpoint must be HTTPS")
    context = ssl.create_default_context()
    opener = urllib.request.build_opener(
        HttpsOnlyRedirectHandler(),
        urllib.request.HTTPSHandler(context=context),
    )
    request = urllib.request.Request(
        url,
        headers={
            "Authorization": f"Bearer {key}",
            "Accept": "application/json",
            "User-Agent": "Mozilla/5.0 (compatible; vpngate-home-pool/1.0)",
        },
    )
    with opener.open(request, timeout=timeout) as response:
        if urllib.parse.urlsplit(response.geturl()).scheme != "https":
            raise ValueError("risk endpoint response was not HTTPS")
        data = response.read(1024 * 1024 + 1)
    if len(data) > 1024 * 1024:
        raise ValueError("risk endpoint response too large")
    parsed = json.loads(data.decode("utf-8", errors="strict"))
    if not isinstance(parsed, dict):
        raise ValueError("risk endpoint did not return a JSON object")
    return parsed


def apply_risk_scores(
    candidates: list[Candidate],
    url: str,
    key: str,
    timeout: float = 5.0,
    fetch_fn=None,
) -> None:
    """Fill cand.risk_score for every candidate (unique IPs cached).

    Any endpoint/parse failure raises: scoring was explicitly
    requested, so it must not silently degrade. Scores only affect
    ordering; ip cleanliness/residential status stays "unknown".
    fetch_fn(url, key, timeout) -> dict is injectable for offline
    tests.
    """
    if urllib.parse.urlsplit(url).scheme != "https":
        raise ValueError("risk endpoint must be HTTPS; plaintext refused")
    if not key:
        raise ValueError("risk scoring requires a key; refusing silent skip")
    fetch = fetch_fn or _risk_fetch_json
    cache: dict[str, float] = {}

    def score_for(ip: str) -> float:
        if ip in cache:
            return cache[ip]
        if "{ip}" in url:
            query_url = url.replace("{ip}", urllib.parse.quote(ip, safe=""))
        else:
            sep = "&" if "?" in url else "?"
            query_url = f"{url}{sep}ip={urllib.parse.quote(ip, safe='')}"
        try:
            payload = fetch(query_url, key, timeout)
        except Exception as exc:  # endpoint failure = hard error
            raise ValueError(f"risk scoring request failed: {exc}") from exc
        value = None
        for field_name in ("risk_score", "risk", "fraud_score", "score"):
            if isinstance(payload, dict) and payload.get(field_name) is not None:
                value = payload[field_name]
                break
        try:
            score = float(value)  # type: ignore[arg-type]
        except (TypeError, ValueError) as exc:
            raise ValueError(
                "risk endpoint response has no numeric "
                "risk_score/risk/fraud_score/score field"
            ) from exc
        cache[ip] = score
        return score

    ips = sorted({c.ip for c in candidates if c.ip})
    if ips:
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as executor:
            list(executor.map(score_for, ips))
    for cand in candidates:
        cand.risk_score = cache.get(cand.ip) if cand.ip else None


# ---------------------------------------------------------- UR fallback

_UR_SCHEMES = {"https", "socks5", "socks5h"}


def validate_ur_url(url: str) -> urllib.parse.SplitResult:
    """Validate a user-hosted fallback proxy URL. Raises ValueError.

    The URL itself is a credential: callers must never log/report it.
    """
    if not url or url != url.strip():
        raise ValueError("UR fallback URL is empty or padded")
    if any(ch in url for ch in ('"', "'", "\\", " ", "\t", "\r", "\n")) or any(
        ord(ch) < 0x20 for ch in url
    ):
        raise ValueError("UR fallback URL contains quote/whitespace/control injection")
    parts = urllib.parse.urlsplit(url)
    if parts.scheme.lower() not in _UR_SCHEMES:
        raise ValueError(
            "UR fallback URL scheme must be https:// or socks5:// / socks5h://"
        )
    if not parts.hostname or not HOST_RE.match(parts.hostname):
        raise ValueError("UR fallback URL has no valid hostname")
    try:
        port = parts.port
    except ValueError as exc:
        raise ValueError("UR fallback URL has an invalid port") from exc
    if port is not None and not 1 <= port <= 65535:
        raise ValueError("UR fallback URL port out of range")
    if parts.path not in ("", "/") or parts.query or parts.fragment:
        raise ValueError("UR fallback URL must not carry path/query/fragment")
    return parts


def load_ur_fallback(path: Path) -> str:
    """Read the UR fallback URL from a 0600 file. Wider permissions
    are refused outright (the URL is a credential)."""
    try:
        mode = path.stat().st_mode & 0o777
    except OSError as exc:
        raise ValueError(f"cannot stat UR fallback file: {exc}") from exc
    if mode & 0o077:
        raise ValueError(
            f"UR fallback file permissions {mode:04o} are too wide; "
            "chmod 600 it first (refusing to read a credential from a "
            "group/world-readable file)"
        )
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"cannot read UR fallback file: {exc}") from exc
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if len(lines) != 1:
        raise ValueError("UR fallback file must contain exactly one URL line")
    validate_ur_url(lines[0])
    return lines[0]


def render_ur_proxy(url: str) -> list[str]:
    """Render the UR fallback as one Mihomo proxy (config is 0600;
    the URL/credentials never enter logs or the JSON report)."""
    parts = validate_ur_url(url)
    scheme = parts.scheme.lower()
    username = urllib.parse.unquote(parts.username or "")
    password = urllib.parse.unquote(parts.password or "")
    for secret in (username, password):
        if any(ch in secret for ch in ('"', "'", "\\")) or any(
            ord(ch) < 0x20 for ch in secret
        ):
            raise ValueError("UR fallback credentials contain injection characters")
    out = [
        "  # URnetwork 兜底（用户自备托管代理；仅池全灭时降级，钉死组永不包含）",
        f"  - name: {q(UR_PROXY_NAME)}",
    ]
    if scheme == "https":
        out += [
            "    type: http",
            f"    server: {q(parts.hostname or '')}",
            f"    port: {parts.port or 443}",
            "    tls: true",
        ]
    else:
        out += [
            "    type: socks5",
            f"    server: {q(parts.hostname or '')}",
            f"    port: {parts.port or 1080}",
        ]
    if username:
        out.append(f"    username: {q(username)}")
    if password:
        out.append(f"    password: {q(password)}")
    out.append("    udp: true")
    return out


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


def _group_names(country: str, multi: bool) -> dict[str, str]:
    if multi:
        return {
            "preferred": f"{country}{GROUP_PREFERRED}",
            "backup": f"{country}{GROUP_BACKUP}",
            "home": f"{country}{GROUP_HOME}",
            "pinned": f"{country}钉死",
        }
    return {
        "preferred": GROUP_PREFERRED,
        "backup": GROUP_BACKUP,
        "home": GROUP_HOME,
        "pinned": f"{country}钉死",
    }


def render_config_multi(
    pools: list[tuple[str, list[Candidate], list[Candidate]]],
    mode: str = "airport",
    ur_fallback_url: str | None = None,
    quality: str = "balanced",
) -> str:
    """Render one config for one or more country pools.

    Per country: preferred url-test group, backup url-test group
    (omitted when empty), home fallback group, pinned select group
    ending in REJECT (fail-closed; never DIRECT, never UR). The
    overall 家宽出口 fallback walks country exits in order and only
    reaches the optional UR fallback after every pool is dead.
    总出口 (select) offers the overall exit, each country exit,
    each pinned group and every single node.
    """
    pools = [(cc, main, backup) for cc, main, backup in pools if main]
    if not pools:
        raise ValueError("all country pools are empty; nothing to render")
    multi = len(pools) > 1
    countries = [cc for cc, _m, _b in pools]
    dialer = {"airport": GROUP_FRONT, "worker": FRONT_NAME}.get(mode)

    # Assign node names per country (index restarts per country).
    per_country: list[dict] = []
    all_names: list[str] = []
    for country, main_pool, backup_pool in pools:
        nodes = main_pool + backup_pool
        names = [node_name(i + 1, c, country) for i, c in enumerate(nodes)]
        pinned_names = [
            name for name, c in zip(names, main_pool) if not c.promoted
        ] or names[: len(main_pool)]
        per_country.append({
            "country": country,
            "main": main_pool,
            "backup": backup_pool,
            "nodes": nodes,
            "names": names,
            "main_names": names[: len(main_pool)],
            "backup_names": names[len(main_pool):],
            "pinned_names": pinned_names,
            "groups": _group_names(country, multi),
        })
        all_names += names

    out: list[str] = [
        f"# VPN Gate {','.join(countries)} 家宽出口（{mode} 模式，quality={quality}，修复版生成器输出）",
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
            "# worker 模式强制 TCP 节点（WebSocket 前置不能载 UDP）。",
        ]
    else:
        out.append("# direct 模式：节点直连，无前置跳板。")
    out += [
        "# 注册、登录前请在对应国家钉死组里手动钉住单个节点，全程不换 IP，不要用自动组。",
        "# 钉死组末尾 REJECT：钉死节点死了就断，不自动换 IP、不降级 DIRECT/UR（fail-closed）。",
        "# 重要账号、密码、支付不要走这条线；节点是志愿者节点，出口质量不保证。",
        f"# 节点为 VPN Gate 自报的 {','.join(countries)} 志愿者节点，住宅属性与 IP 干净度未经核实（unknown）。",
        "# 存活依据仅为官方名单在册（liveness_basis=official-list-presence-only）；"
        "TCP 连接检查不可靠（tcp_check_unreliable），阳性不等于节点存活。",
        "# public-vpn 段单独作备胎组，仅主池不足时才补位进主池。",
    ]
    if ur_fallback_url:
        out.append(
            f"# 已启用 URnetwork 兜底：仅当全部国家池都不可用时「{GROUP_HOME}」"
            "才降级到 UR 兜底组（降级出口，非家宽）；钉死组永不包含 UR。"
        )
    out += [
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
    if ur_fallback_url:
        out += render_ur_proxy(ur_fallback_url)
    for entry in per_country:
        backup_ids = {id(c) for c in entry["backup"]}
        for name, cand in zip(entry["names"], entry["nodes"]):
            cfg = cand.config
            if cfg.proto == "tcp":
                reach = (
                    "tcp_check=positive-unreliable-not-liveness"
                    if cand.tcp_reachable
                    else "tcp_check=negative-or-unchecked-unreliable"
                )
            else:
                reach = "udp_untested"
            pool_note = "备胎池" if id(cand) in backup_ids else (
                "主池（public-vpn 补位）" if cand.promoted else "主池"
            )
            risk_note = (
                f" risk_score={cand.risk_score:g}" if cand.risk_score is not None else ""
            )
            out += [
                f"  # {safe_label(cand.hostname)} {pool_note} score={cand.score} "
                f"ping={cand.ping}ms speed={cand.speed}B/s {reach}{risk_note} "
                "ip_cleanliness=unknown",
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

    def url_test_group(name: str, members: list[str]) -> list[str]:
        lines = [
            f"  - name: {q(name)}",
            "    type: url-test",
            "    proxies:",
        ]
        lines += [f"      - {q(member)}" for member in members]
        lines += [
            "    url: https://www.gstatic.com/generate_204",
            "    interval: 300",
            "    tolerance: 50",
            "    lazy: false",
        ]
        return lines

    def fallback_group(name: str, members: list[str]) -> list[str]:
        lines = [
            f"  - name: {q(name)}",
            "    type: fallback",
            "    proxies:",
        ]
        lines += [f"      - {q(member)}" for member in members]
        lines += [
            "    url: https://www.gstatic.com/generate_204",
            "    interval: 300",
            "    lazy: false",
        ]
        return lines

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
    if ur_fallback_url:
        out += [
            "  # UR 兜底组：仅全部国家池不可用时经家宽出口降级到达；钉死组永不包含",
            f"  - name: {q(GROUP_UR)}",
            "    type: fallback",
            "    proxies:",
            f"      - {q(UR_PROXY_NAME)}",
            "    url: https://www.gstatic.com/generate_204",
            "    interval: 300",
            "    lazy: false",
        ]
    for entry in per_country:
        groups = entry["groups"]
        out += url_test_group(groups["preferred"], entry["main_names"])
        # Empty backup pool: group omitted (empty proxies list is not
        # importable; DIRECT there would silently leak).
        if entry["backup_names"]:
            out += url_test_group(groups["backup"], entry["backup_names"])
        home_members = [groups["preferred"]]
        if entry["backup_names"]:
            home_members.append(groups["backup"])
        if not multi and ur_fallback_url:
            home_members.append(GROUP_UR)  # degradation: pools dead only
        out += fallback_group(groups["home"], home_members)
        # Pinned group: manual single-node choice, REJECT last.
        out += [
            f"  - name: {q(groups['pinned'])}",
            "    type: select",
            "    proxies:",
        ]
        out += [f"      - {q(name)}" for name in entry["pinned_names"]]
        out.append("      - REJECT")
    if multi:
        overall_members = [entry["groups"]["home"] for entry in per_country]
        if ur_fallback_url:
            overall_members.append(GROUP_UR)  # degradation: pools dead only
        out += fallback_group(GROUP_HOME, overall_members)
    out += [
        f"  - name: {q(GROUP_TOTAL)}",
        "    type: select",
        "    proxies:",
        f"      - {q(GROUP_HOME)}",
    ]
    if multi:
        out += [f"      - {q(entry['groups']['home'])}" for entry in per_country]
    out += [f"      - {q(entry['groups']['pinned'])}" for entry in per_country]
    out += [f"      - {q(name)}" for name in all_names]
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


def render_config(
    main_pool: list[Candidate],
    backup_pool: list[Candidate],
    country: str = "US",
    mode: str = "airport",
    ur_fallback_url: str | None = None,
    quality: str = "balanced",
) -> str:
    """Single-country rendering (backward-compatible group names)."""
    if not main_pool:
        raise ValueError("main pool is empty; nothing to render")
    return render_config_multi(
        [(country, main_pool, backup_pool)],
        mode=mode,
        ur_fallback_url=ur_fallback_url,
        quality=quality,
    )


def _is_pem_line(stripped: str) -> bool:
    if stripped.startswith(("-----BEGIN ", "-----END ")):
        return True
    # Long base64-ish body lines cannot carry a directive; exempt them
    # from the token scan so a coincidental substring cannot fail a run.
    return len(stripped) >= 20 and bool(re.fullmatch(r"[A-Za-z0-9+/=]+", stripped))


def assert_output_safe(
    text: str, mode: str | None = None, ur_enabled: bool | None = None
) -> None:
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
    if ur_enabled is True:
        if f"name: {q(UR_PROXY_NAME)}" not in text or f"name: {q(GROUP_UR)}" not in text:
            raise ValueError("UR fallback enabled but proxy/group missing")
    elif ur_enabled is False:
        if UR_PROXY_NAME in text or GROUP_UR in text:
            raise ValueError("UR fallback present but not enabled")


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

    # 11. Multi-country pools: per-country groups + pinned REJECT,
    # all three modes; UR only as last fallback, never in pinned.
    assert parse_countries("JP, kr,JP") == ["JP", "KR"]
    for bad_spec in ("JPN", "", "JP,,XX1"):
        try:
            parse_countries(bad_spec)
        except ValueError:
            pass
        else:
            raise AssertionError(f"parse_countries must reject {bad_spec!r}")
    jp_main = [_test_candidate("jp-a", "tcp", "main"), _test_candidate("jp-b", "tcp", "main")]
    jp_backup = [_test_candidate("public-vpn-jp", "tcp", "public-vpn")]
    kr_main = [_test_candidate("kr-a", "tcp", "main")]
    ur_url = "socks5://uruser:urpass@203.0.113.50:1080"
    for mode in ("airport", "direct", "worker"):
        multi_text = render_config_multi(
            [("JP", jp_main, jp_backup), ("KR", kr_main, [])],
            mode=mode, ur_fallback_url=ur_url, quality="clean",
        )
        assert_output_safe(multi_text, mode, ur_enabled=True)
        for group in (
            "JP家宽优选", "JP家宽备胎", "JP家宽出口", "JP钉死",
            "KR家宽优选", "KR家宽出口", "KR钉死", GROUP_HOME, GROUP_TOTAL, GROUP_UR,
        ):
            assert f'name: {q(group)}' in multi_text, (mode, group)
        assert f'name: {q("KR家宽备胎")}' not in multi_text  # empty backup omitted
        assert "liveness_basis=official-list-presence-only" in multi_text
        assert "tcp_check_unreliable" in multi_text
        try:
            import yaml  # type: ignore
        except ImportError:
            yaml = None
        if yaml is not None:
            doc = yaml.safe_load(multi_text)
            groups = {g["name"]: g for g in doc["proxy-groups"]}
            for pinned_group in ("JP钉死", "KR钉死"):
                members = groups[pinned_group]["proxies"]
                assert members[-1] == "REJECT", (mode, pinned_group, members)
                assert UR_PROXY_NAME not in members and GROUP_UR not in members
                assert "DIRECT" not in members
            assert groups[GROUP_HOME]["type"] == "fallback"
            assert groups[GROUP_HOME]["proxies"] == ["JP家宽出口", "KR家宽出口", GROUP_UR]
            assert groups["JP家宽出口"]["proxies"] == ["JP家宽优选", "JP家宽备胎"]
            total = groups[GROUP_TOTAL]["proxies"]
            assert "JP家宽出口" in total and "KR家宽出口" in total
            assert "JP钉死" in total and "KR钉死" in total
            assert GROUP_UR not in total and UR_PROXY_NAME not in total
            ur_proxy = [p for p in doc["proxies"] if p["name"] == UR_PROXY_NAME]
            assert len(ur_proxy) == 1 and ur_proxy[0]["type"] == "socks5"
            if mode == "worker":
                assert all(
                    p.get("proto") == "tcp"
                    for p in doc["proxies"] if p["type"] == "openvpn"
                )

    # 12. Quality ranking differences (UDP: no network probing).
    def quality_cand(name: str, score: int, ping: int, speed: int) -> Candidate:
        cand = _test_candidate(name, "udp", "main", score=score)
        cand.ping, cand.speed = ping, speed
        return cand

    trio = [
        quality_cand("high-score", 1000, 500, 100),
        quality_cand("low-ping", 100, 10, 100),
        quality_cand("high-speed", 100, 100, 999999),
    ]
    first = {
        quality: order_candidates(
            list(trio), check_budget=0, timeout=0.01, tcp_only=False, quality=quality
        )[0].hostname
        for quality in QUALITIES
    }
    assert first == {
        "balanced": "high-score", "clean": "low-ping", "fast": "high-speed",
    }, first

    # 13. Risk scoring: env validation, mock scoring, clean priority.
    for env in (
        {},
        {RISK_URL_ENV: "https://risk.example/check"},
        {RISK_URL_ENV: "http://risk.example/check", RISK_KEY_ENV: "k"},
        {RISK_KEY_ENV: "k"},
    ):
        try:
            validate_risk_env(env)
        except ValueError:
            pass
        else:
            raise AssertionError(f"validate_risk_env must reject {sorted(env)}")
    assert validate_risk_env(
        {RISK_URL_ENV: "https://risk.example/check?ip={ip}", RISK_KEY_ENV: "k"}
    )[0].startswith("https://")
    risky = quality_cand("risky", 1000, 1, 100)
    risky.ip = "203.0.113.10"
    clean_cand = quality_cand("clean", 100, 999, 100)
    clean_cand.ip = "203.0.113.11"
    seen_urls: list[str] = []

    def fake_risk_fetch(url: str, key: str, timeout: float) -> dict:
        assert url.startswith("https://") and key == "test-key"
        seen_urls.append(url)
        return {"risk_score": 90 if "203.0.113.10" in url else 5}

    apply_risk_scores(
        [risky, clean_cand], "https://risk.example/check", "test-key",
        fetch_fn=fake_risk_fetch,
    )
    assert risky.risk_score == 90 and clean_cand.risk_score == 5
    assert all("test-key" not in u for u in seen_urls)  # key never in URL
    ordered = order_candidates(
        [risky, clean_cand], check_budget=0, timeout=0.01, tcp_only=False,
        quality="clean", risk_scoring=True,
    )
    assert ordered[0].hostname == "clean", "clean+risk must prefer low risk"
    try:
        apply_risk_scores([risky], "http://risk.example/check", "k",
                          fetch_fn=fake_risk_fetch)
    except ValueError:
        pass
    else:
        raise AssertionError("plaintext risk endpoint must be refused")
    with tempfile.TemporaryDirectory() as tmp:
        target = Path(tmp) / "out.yaml"
        write_output_atomic(target, "sentinel: true\n")
        saved_env = {k: os.environ.pop(k, None) for k in (RISK_URL_ENV, RISK_KEY_ENV)}
        try:
            rc = main(["--risk-scoring", "--out", str(target)])
        finally:
            for k, v in saved_env.items():
                if v is not None:
                    os.environ[k] = v
        assert rc == 2, "risk scoring without env must error out"
        assert target.read_text(encoding="utf-8") == "sentinel: true\n"

    # 14. UR fallback file: 0600 enforced, injection/scheme refused.
    with tempfile.TemporaryDirectory() as tmp:
        ur_file = Path(tmp) / "ur.txt"
        ur_file.write_text(ur_url + "\n", encoding="utf-8")
        os.chmod(ur_file, 0o644)
        try:
            load_ur_fallback(ur_file)
        except ValueError:
            pass
        else:
            raise AssertionError("world-readable UR file must be refused")
        os.chmod(ur_file, 0o600)
        assert load_ur_fallback(ur_file) == ur_url
    for bad_url in (
        'socks5://u"p@203.0.113.50:1080',
        "socks5://u:p@203.0.113.50:1080\nscript-security 2",
        "http://203.0.113.50:8080",
        "socks5://203.0.113.50:1080/path",
        "not-a-url",
    ):
        try:
            validate_ur_url(bad_url)
        except ValueError:
            pass
        else:
            raise AssertionError(f"validate_ur_url must reject {bad_url!r}")
    assert validate_ur_url("https://203.0.113.50:8443").scheme == "https"

    # 15. Thin-pool degradation is explicit (score relax, UDP fill,
    # backup promotion); worker/tcp-only never fills with UDP.
    thin_main = [quality_cand("thin-a", 10, 10, 100), quality_cand("thin-b", 10, 10, 100)]
    thin_backup = [quality_cand("public-vpn-thin", 10, 10, 100)]
    thin_backup[0].origin = "public-vpn"
    pool_main, pool_backup, info = select_pools_report(
        thin_main, thin_backup, top_n=12, min_main=3, tcp_only=False,
        timeout=0.01, min_score=100,
    )
    assert len(pool_main) == 3 and info["degraded"] and info["backup_fallback_used"]
    joined = " ".join(info["reasons"])
    assert "min_score_relaxed" in joined and "backup_promoted" in joined, info
    assert "udp_fallback" in joined, info
    pool_main, _b, info = select_pools_report(
        [quality_cand(f"udp-{i}", 100, 10, 100) for i in range(3)], [],
        top_n=12, min_main=3,
        tcp_only=effective_tcp_only("worker", False), timeout=0.01,
    )
    assert pool_main == [] and info["degraded"], "worker must never UDP-fill"

    print("self-test: OK")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Build a Mihomo VPN Gate home-exit config "
        "(airport / direct / worker front modes; single or multi country)."
    )
    parser.add_argument(
        "--country", default=None,
        help="single country code, e.g. US, JP (default US when no "
        "--preset/--countries given)",
    )
    parser.add_argument(
        "--preset", default=None, metavar="JP,KR",
        help="multi-country preset, comma-separated country codes",
    )
    parser.add_argument(
        "--countries", default=None, metavar="JP,KR",
        help="multi-country pool, comma-separated country codes "
        "(alias of --preset)",
    )
    parser.add_argument("--top-n", type=int, default=12, help="per-country main pool size cap (default 12)")
    parser.add_argument(
        "--min-main", type=int, default=3,
        help="minimum main pool size per country; backup nodes promote only below this (default 3)",
    )
    parser.add_argument(
        "--min-score", type=int, default=0,
        help="strict score floor; relaxed automatically for thin pools (default 0 = off)",
    )
    parser.add_argument(
        "--quality", choices=QUALITIES, default="balanced",
        help="ranking preference: clean (low ping/score, low risk first "
        "when scoring), balanced (default), fast (speed first)",
    )
    parser.add_argument("--tcp-only", action="store_true", help="only TCP nodes (forced in worker mode)")
    parser.add_argument(
        "--mode", choices=("airport", "direct", "worker"), default="airport",
        help="front mode (default airport)",
    )
    parser.add_argument(
        "--risk-scoring", action="store_true",
        help="optional IP risk scoring for ordering only (default off); "
        f"requires {RISK_URL_ENV} (https://) and {RISK_KEY_ENV} env vars",
    )
    parser.add_argument(
        "--risk-timeout", type=float, default=5.0,
        help="risk endpoint timeout seconds (default 5)",
    )
    parser.add_argument(
        "--ur-fallback-file", default=None, metavar="PATH",
        help="0600 file holding your own hosted fallback proxy URL "
        "(https:// or socks5://); default off, never logged/reported",
    )
    parser.add_argument("--out", default="vpngate-home.yaml", help="output YAML path")
    parser.add_argument("--check-timeout", type=float, default=3.0, help="TCP check timeout seconds")
    parser.add_argument("--self-test", action="store_true", help="run offline self-tests and exit")
    args = parser.parse_args(argv)

    if args.self_test:
        self_test()
        return 0

    multi_spec = args.preset or args.countries
    if args.preset and args.countries and args.preset != args.countries:
        parser.error("--preset and --countries disagree; pass only one")
    if multi_spec and args.country:
        parser.error("pass either --country or --preset/--countries, not both")
    try:
        countries = parse_countries(multi_spec) if multi_spec else [
            (args.country or "US").strip().upper()
        ]
    except ValueError as exc:
        parser.error(str(exc))
    if not re.fullmatch(r"[A-Z]{2}", countries[0]):
        parser.error("--country must be a 2-letter code")
    if not 1 <= args.top_n <= 50:
        parser.error("--top-n must be between 1 and 50")
    if not 1 <= args.min_main <= args.top_n:
        parser.error("--min-main must be between 1 and --top-n")
    if args.min_score < 0:
        parser.error("--min-score must be >= 0")
    if not 0.1 <= args.check_timeout <= 30:
        parser.error("--check-timeout must be between 0.1 and 30 seconds")
    if not 0.1 <= args.risk_timeout <= 60:
        parser.error("--risk-timeout must be between 0.1 and 60 seconds")

    # Fail fast on optional-feature misconfiguration, before any
    # network fetch and before touching the existing output.
    risk_url = risk_key = None
    if args.risk_scoring:
        try:
            risk_url, risk_key = validate_risk_env()
        except ValueError as exc:
            print(f"risk scoring refused: {exc}; output untouched", file=sys.stderr)
            return 2
    ur_url = None
    if args.ur_fallback_file:
        try:
            ur_url = load_ur_fallback(Path(args.ur_fallback_file).expanduser())
        except ValueError as exc:
            print(f"UR fallback refused: {exc}; output untouched", file=sys.stderr)
            return 2

    tcp_only = effective_tcp_only(args.mode, args.tcp_only)

    try:
        text = fetch_list()
    except (ValueError, urllib.error.URLError, OSError) as exc:
        print(f"failed to fetch node list over HTTPS: {exc}; output untouched",
              file=sys.stderr)
        return 1

    per_country: dict[str, dict] = {}
    pools: list[tuple[str, list[Candidate], list[Candidate]]] = []
    all_candidates: list[Candidate] = []
    parsed_by_country: dict[str, tuple[list[Candidate], list[Candidate], dict]] = {}
    for country in countries:
        main_candidates, backup_candidates, stats = parse_list(text, country)
        parsed_by_country[country] = (main_candidates, backup_candidates, stats)
        all_candidates += main_candidates + backup_candidates

    if args.risk_scoring:
        assert risk_url is not None and risk_key is not None
        try:
            apply_risk_scores(
                all_candidates, risk_url, risk_key, timeout=args.risk_timeout
            )
        except ValueError as exc:
            print(f"risk scoring failed: {exc}; output untouched", file=sys.stderr)
            return 1

    degraded: dict[str, dict] = {}
    for country in countries:
        main_candidates, backup_candidates, stats = parsed_by_country[country]
        main_pool, backup_pool, info = select_pools_report(
            main_candidates,
            backup_candidates,
            top_n=args.top_n,
            min_main=args.min_main,
            tcp_only=tcp_only,
            timeout=args.check_timeout,
            quality=args.quality,
            risk_scoring=args.risk_scoring,
            min_score=args.min_score,
        )
        per_country[country] = {
            "stats": stats,
            "main_pool": main_pool,
            "backup_pool": backup_pool,
            "info": info,
        }
        if info["degraded"] or not main_pool:
            reasons = list(info["reasons"])
            if not main_pool:
                reasons.append("no_usable_candidates (country omitted from config)")
            degraded[country] = {"degraded": True, "reasons": reasons}
        if main_pool:
            pools.append((country, main_pool, backup_pool))

    if not pools:
        print(
            f"no usable candidates for {','.join(countries)} "
            f"(mode={args.mode}, tcp_only={tcp_only}); refusing to overwrite output",
            file=sys.stderr,
        )
        return 1

    rendered = render_config_multi(
        pools, mode=args.mode, ur_fallback_url=ur_url, quality=args.quality
    )
    assert_output_safe(rendered, args.mode, ur_enabled=bool(ur_url))

    out_path = Path(args.out).expanduser()
    write_output_atomic(out_path, rendered)

    nodes_report: list[dict] = []
    for country, main_pool, backup_pool in pools:
        all_nodes = main_pool + backup_pool
        names = [node_name(i + 1, c, country) for i, c in enumerate(all_nodes)]
        backup_ids = {id(c) for c in backup_pool}
        for name, cand in zip(names, all_nodes):
            nodes_report.append({
                "name": name,
                "country": country,
                "pool": "backup" if id(cand) in backup_ids else "main",
                "origin": cand.origin,
                "promoted": cand.promoted,
                "hostname": cand.hostname,
                "ip": cand.ip,
                "server": cand.config.server,
                "port": cand.config.port,
                "proto": cand.config.proto,
                # Ranking hint only; see tcp_check_unreliable below.
                "tcp_reachable": cand.tcp_reachable,
                "tcp_check_unreliable": True,
                "score": cand.score,
                "ping_ms": cand.ping,
                "speed_bps": cand.speed,
                "risk_score": cand.risk_score if args.risk_scoring else None,
                "ip_cleanliness": "unknown",
            })
    selected = [c for _cc, m, b in pools for c in m + b]
    summary = {
        "countries": countries,
        "country": countries[0] if len(countries) == 1 else None,
        "mode": args.mode,
        "quality": args.quality,
        "tcp_only": tcp_only,
        "top_n": args.top_n,
        "min_main": args.min_main,
        "min_score": args.min_score,
        "backup_cap": backup_cap(args.top_n, args.min_main),
        "liveness_basis": "official-list-presence-only",
        "tcp_check_unreliable": True,
        "risk_scoring": "enabled" if args.risk_scoring else "disabled",
        "ur_fallback": "enabled/redacted" if ur_url else "disabled",
        "degraded": degraded,
        "per_country": {
            country: {
                **per_country[country]["stats"],
                "main_selected": len(per_country[country]["main_pool"]),
                "backup_selected": len(per_country[country]["backup_pool"]),
                "promoted_from_backup": per_country[country]["info"]["promoted_from_backup"],
                "backup_fallback_used": per_country[country]["info"]["backup_fallback_used"],
                "min_main_met": len(per_country[country]["main_pool"]) >= args.min_main,
                "degraded": country in degraded,
                "degraded_reasons": degraded.get(country, {}).get("reasons", []),
            }
            for country in countries
        },
        "main_selected": sum(len(m) for _cc, m, _b in pools),
        "backup_selected": sum(len(b) for _cc, _m, b in pools),
        "promoted_from_backup": sum(1 for c in selected if c.promoted),
        "selected_tcp": sum(1 for c in selected if c.config.proto == "tcp"),
        "selected_tcp_check_positive_unreliable": sum(
            1 for c in selected if c.tcp_reachable
        ),
        "selected_udp_untested": sum(1 for c in selected if c.config.proto != "tcp"),
        "ip_cleanliness": "unknown",
        "placeholders": (
            [AIRPORT_PLACEHOLDER]
            if args.mode == "airport"
            else [FRONT_DOMAIN_PLACEHOLDER, FRONT_UUID_PLACEHOLDER]
            if args.mode == "worker"
            else []
        ),
        "nodes": nodes_report,
        "out": str(out_path),
    }
    # Single-country backward-compatible top-level stats.
    if len(countries) == 1:
        summary.update(per_country[countries[0]]["stats"])
        summary["min_main_met"] = (
            len(per_country[countries[0]]["main_pool"]) >= args.min_main
        )
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
