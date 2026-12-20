#!/usr/bin/env python3
"""Harvest VPN Gate volunteer nodes into a Mihomo gateway config.

Deployment shape (clean-room implementation, self-contained: this file can
be copied on its own to the overseas gateway host):

- Mihomo on the gateway exposes two Shadowsocks listeners:
  an automatic entry (forwarded to the fallback exit group) and a pinned
  entry (forwarded straight to one pinned node, fail-closed).
- This harvester periodically fetches the VPN Gate list, liveness-tests
  candidates with a real OpenVPN handshake, ranks them by liveness,
  cumulative successful tests and list score, then regenerates the
  gateway config plus two client configs.

Security properties:
- The node list is fetched only over HTTPS with certificate verification.
  Redirects that would leave HTTPS are rejected; there is no plaintext
  fallback of any kind.
- OpenVPN configs from the public list are untrusted input and are parsed
  with a strict allowlist (remote/proto/cipher/auth/comp-lzo/key-direction
  plus ca/cert/key/tls-auth/tls-crypt blocks). Every other directive is
  dropped, so script-security/up/down/plugin/management/route/
  redirect-gateway/client-connect/learn-address/iproute and friends can
  never reach a reconstructed config.
- Liveness tests run real openvpn against the reconstructed config only,
  forced with --script-security 0 --route-nopull --route-noexec, a
  connect timeout, an overall timeout after which the process group is
  killed, and `--dev null` so no TUN device or route is ever created.
  When started as root, the openvpn child is dropped to user `nobody`
  (subprocess user=/group=); if that drop is impossible the test is
  refused rather than run as root.
- Temporary files are 0600 and removed. Password/client/state files are
  written 0600. No third-party IP-reputation lookup is performed (no
  plaintext ip-api or similar): node quality is reported as "unknown".
- `public-vpn*` hosts are only ever placed in the backup group, never in
  the preferred group and never chosen as the pinned node.
- The pinned node only switches when it is proven dead by the OpenVPN
  test or disappears from the list; ranking changes alone never move it.
  Switches are logged as `PINNED SWITCH: old -> new, reason: ...`.
- A new gateway config is validated first (mihomo -t when a mihomo
  binary is available, otherwise structural/YAML checks) and only then
  atomically replaces the old one. Validation or service-restart
  failure rolls back to the previous config.

With --skip-openvpn-test no OpenVPN handshake is performed: TCP nodes get
a plain TCP connect check, UDP nodes are untested, and the log/summary
explicitly say the pool was not really tested (未实测). A TCP connect
result is never liveness evidence (tcp_check_unreliable); in skip mode
liveness_basis is "official-list-presence-only".

Optional extras (all default off / safe):
- --recovery-seconds N (default 60): post-switch recovery window,
  recorded in state/report and used as the watchdog grace period.
  The harvester does not block for it (hot reload stays hot).
- --watchdog: evaluate group availability / config staleness from
  the previous state (pure function watchdog_decision). A group with
  no available node past the recovery window, or a stale config,
  triggers re-harvest (this run); all groups dead past the stale
  threshold triggers rollback to config.yaml.bak before harvesting.
- --verify-exit-ip: verify the pinned entry's exit IP over HTTPS
  only (https://api.ipify.org). The probe request must be routed
  through the pinned entry by the deployment; any mismatch/failure
  is fail-closed: loud ERROR log, no pinned switch, old config
  preserved. Expected IP defaults to the pinned node's list IP
  (--expected-exit-ip overrides).
- --risk-scoring: optional HTTPS-only IP risk scoring for pinned/
  pool ordering. Requires VPNGATE_RISK_API_URL (https://) and
  VPNGATE_RISK_API_KEY; missing key / non-HTTPS is a hard error.
  No plaintext ip-api, ever; quality stays "unknown".
- Data-plane pool validation + no-drop hot reload: the new config
  is validated (mihomo -t when available, else structural/YAML)
  before an atomic replace; the previous config is kept as
  config.yaml.bak (0600) and restored on validation/restart
  failure. This path is reported, not end-to-end tested here
  (data_plane.end_to_end_tested=false).
"""

from __future__ import annotations

import argparse
import base64
import binascii
import concurrent.futures
import hashlib
import ipaddress
import json
import os
import pwd
import re
import secrets
import select
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

LIST_URL = "https://www.vpngate.net/api/iphone/"
MAX_LIST_BYTES = 16 * 1024 * 1024
SS_CIPHER = "aes-256-gcm"
GROUP_MAIN = "家宽优选"
GROUP_BACKUP = "家宽备胎"
GROUP_EXIT = "家宽出口"
SUCCESS_MARKER = "Initialization Sequence Completed"
FAILURE_MARKERS = ("AUTH_FAILED", "TLS Error", "Exiting due to fatal error")

ALLOWED_SCALARS = {"remote", "proto", "cipher", "auth", "comp-lzo", "key-direction"}
ALLOWED_BLOCKS = {"ca", "cert", "key", "tls-auth", "tls-crypt"}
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
TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$")
PEM_BODY_RE = re.compile(r"^[A-Za-z0-9+/=:_-]+$")
SERVICE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.@-]*$")
DANGEROUS_TOKENS = [
    "plugin", "management", "redirect-gateway", "client-connect",
    "learn-address", "iproute", "route-up", "route-pre-down",
    "auth-user-pass-verify", "tls-verify", "client-disconnect",
]


class HarvestError(RuntimeError):
    """Fatal harvest failure; the previous gateway config is preserved."""


# --------------------------------------------------------------------------
# Logging
# --------------------------------------------------------------------------

class Logger:
    def __init__(self, log_path: Path | None = None):
        self.log_path = log_path

    def log(self, message: str) -> None:
        stamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
        line = f"[{stamp}] {message}"
        print(line, flush=True)
        if self.log_path is not None:
            try:
                fd = os.open(self.log_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
                try:
                    os.fchmod(fd, 0o600)
                    os.write(fd, (line + "\n").encode("utf-8"))
                finally:
                    os.close(fd)
            except OSError as exc:  # logging must not kill the harvest
                print(f"warning: cannot write log {self.log_path}: {exc}", file=sys.stderr)


# --------------------------------------------------------------------------
# HTTPS-only list fetch
# --------------------------------------------------------------------------

class HttpsOnlyRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Reject any redirect that would leave HTTPS (no downgrade)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urllib.parse.urlsplit(newurl).scheme != "https":
            raise urllib.error.URLError("refusing non-HTTPS redirect")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch_list(url: str = LIST_URL, timeout: float = 60.0) -> str:
    if urllib.parse.urlsplit(url).scheme != "https":
        raise ValueError("node list URL must be HTTPS; plaintext fetch refused")
    context = ssl.create_default_context()  # certificate verification on
    opener = urllib.request.build_opener(
        HttpsOnlyRedirectHandler(),
        urllib.request.HTTPSHandler(context=context),
    )
    request = urllib.request.Request(
        url,
        headers={"User-Agent": "Mozilla/5.0 (compatible; vpngate-home-harvest/1.0)"},
    )
    with opener.open(request, timeout=timeout) as response:
        if urllib.parse.urlsplit(response.geturl()).scheme != "https":
            raise ValueError("node list response was not HTTPS")
        data = response.read(MAX_LIST_BYTES + 1)
    if len(data) > MAX_LIST_BYTES:
        raise ValueError("node list response too large")
    return data.decode("utf-8", errors="replace")


# --------------------------------------------------------------------------
# Allowlist OpenVPN config parsing / reconstruction
# --------------------------------------------------------------------------

def validate_block(name: str, lines: list[str]) -> str | None:
    cleaned = [line.strip() for line in lines if line.strip()]
    if not (3 <= len(cleaned) <= 400):
        return None
    begins, ends = BLOCK_FRAMING[name]
    if cleaned[0] not in begins or cleaned[-1] not in ends:
        return None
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
            continue  # non-allowlisted blocks are consumed and discarded

        parts = line.split()
        directive = parts[0].lower().lstrip("-")
        if directive not in ALLOWED_SCALARS:
            continue  # dropped: never reaches output, never executed
        args = parts[1:]
        if directive == "remote" and not parsed.server and len(args) >= 2:
            host, port_text = args[0], args[1]
            if not HOST_RE.match(host) or ".." in host:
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
        elif directive == "cipher" and args and TOKEN_RE.match(args[0]):
            parsed.cipher = args[0]
        elif directive == "auth" and args and TOKEN_RE.match(args[0]):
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
    if ("cert" in parsed.blocks) != ("key" in parsed.blocks):
        return None
    if "tls-auth" in parsed.blocks and "tls-crypt" in parsed.blocks:
        return None
    return parsed


def render_test_config(cfg: ParsedConfig, cred_path: str, connect_timeout: int) -> str:
    """Reconstruct a minimal, safe client config for the liveness test.

    Only allowlisted fields from the untrusted config are emitted; the
    rest is our own fixed scaffolding (dev null, script-security 0,
    route-nopull, ...). Credentials come from our own 0600 temp file.
    """
    proto = "tcp-client" if cfg.proto == "tcp" else "udp"
    out = [
        "client",
        "dev null",
        f"proto {proto}",
        f"remote {cfg.server} {cfg.port}",
        "resolv-retry 5",
        "nobind",
        "persist-key",
        "verb 3",
        "script-security 0",
        "route-nopull",
        "route-noexec",
        'pull-filter ignore "dhcp-option"',
        f"connect-timeout {int(connect_timeout)}",
        "connect-retry-max 1",
        "auth-nocache",
        f"auth-user-pass {cred_path}",
    ]
    if cfg.cipher:
        out.append(f"cipher {cfg.cipher}")
    if cfg.auth:
        out.append(f"auth {cfg.auth}")
    if cfg.comp_lzo:
        out.append(f"comp-lzo {cfg.comp_lzo}")
    if cfg.key_direction:
        out.append(f"key-direction {cfg.key_direction}")
    for block in ("ca", "cert", "key", "tls-auth", "tls-crypt"):
        if block in cfg.blocks:
            out.append(f"<{block}>")
            out.append(cfg.blocks[block].rstrip("\n"))
            out.append(f"</{block}>")
    return "\n".join(out) + "\n"


def assert_no_dangerous(text: str, *, allow_script_security_zero: bool = False) -> None:
    lowered = text.lower()
    for token in DANGEROUS_TOKENS:
        if token in lowered:
            raise HarvestError(f"dangerous token leaked into output: {token}")
    for line in lowered.splitlines():
        stripped = line.strip()
        if stripped.startswith("#"):
            continue
        if re.match(r"^(up|down|route)\s", stripped):
            raise HarvestError(f"dangerous directive leaked into output: {stripped[:40]}")
        if stripped.startswith("script-security"):
            if not (allow_script_security_zero and stripped == "script-security 0"):
                raise HarvestError("script-security leaked into output")
    if "http://" in lowered:
        raise HarvestError("plaintext http URL leaked into output")


# --------------------------------------------------------------------------
# Candidates
# --------------------------------------------------------------------------

@dataclass
class Candidate:
    hostname: str
    ip: str
    score: int
    ping: int
    speed: int
    config: ParsedConfig
    public_vpn: bool = False
    shortlisted: bool = False
    alive: bool | None = None       # None = untested/unknown
    tested: bool = False            # True only for a real OpenVPN test
    detail: str = ""
    risk_score: float | None = None  # only when --risk-scoring is on

    @property
    def key(self) -> str:
        return f"{self.config.server}:{self.config.port}/{self.config.proto}"

    def node_name(self, country: str) -> str:
        host = re.sub(r"[^A-Za-z0-9-]", "-", self.hostname)[:28].strip("-") or "node"
        digest = hashlib.sha256(self.key.encode()).hexdigest()[:6]
        return f"{country}-{self.config.proto.upper()}-{host}-{self.config.port}-{digest}"


def _int(value: str) -> int:
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return 0


def parse_list(text: str, country: str = "US") -> tuple[list[Candidate], dict[str, int]]:
    stats = {"rows": 0, "country_rows": 0, "public_vpn": 0, "invalid": 0}
    candidates: list[Candidate] = []
    seen: set[str] = set()
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(("*", "#")):
            continue
        stats["rows"] += 1
        head, sep, config_b64 = line.rpartition(",")
        if not sep:
            stats["invalid"] += 1
            continue
        fields = head.split(",", 13)
        if len(fields) < 14:
            stats["invalid"] += 1
            continue
        hostname, ip = fields[0].strip(), fields[1].strip()
        if fields[6].strip().upper() != country:
            continue
        stats["country_rows"] += 1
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
        cand = Candidate(
            hostname=hostname,
            ip=ip,
            score=_int(fields[2]),
            ping=_int(fields[3]),
            speed=_int(fields[4]),
            config=parsed,
            public_vpn=hostname.lower().startswith("public-vpn"),
        )
        if cand.key in seen:
            continue
        seen.add(cand.key)
        if cand.public_vpn:
            stats["public_vpn"] += 1
        candidates.append(cand)
    stats["valid_candidates"] = len(candidates)
    return candidates, stats


# --------------------------------------------------------------------------
# Liveness testing
# --------------------------------------------------------------------------

def drop_privilege_ids() -> tuple[int, int] | None:
    """(uid, gid) to drop the openvpn child to, or None if not root.

    Raises HarvestError when running as root but the drop to `nobody`
    is impossible: root liveness testing is refused, never performed.
    """
    if os.geteuid() != 0:
        return None
    try:
        entry = pwd.getpwnam("nobody")
    except KeyError as exc:
        raise HarvestError(
            "running as root but user 'nobody' does not exist; "
            "refusing to run openvpn liveness tests as root"
        ) from exc
    if entry.pw_uid == 0:
        raise HarvestError("user 'nobody' has uid 0; refusing root liveness test")
    return entry.pw_uid, entry.pw_gid


def _write_temp_0600(path: Path, text: str, owner: tuple[int, int] | None) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, text.encode("utf-8"))
    finally:
        os.close(fd)
    if owner is not None:
        os.chown(path, owner[0], owner[1])  # still 0600, readable by nobody only


def _kill_process_group(proc: subprocess.Popen) -> None:
    if proc.poll() is not None:
        return
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except (ProcessLookupError, PermissionError):
        proc.terminate()
    try:
        proc.wait(timeout=2)
        return
    except subprocess.TimeoutExpired:
        pass
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        proc.kill()
    try:
        proc.wait(timeout=2)
    except subprocess.TimeoutExpired:
        pass


def test_openvpn_one(
    cand: Candidate, binary: str, timeout: float, drop: tuple[int, int] | None
) -> Candidate:
    """Real OpenVPN handshake against the reconstructed config only."""
    cand.tested = True
    tmpdir = Path(tempfile.mkdtemp(prefix="harvest-ovpn-"))
    proc: subprocess.Popen | None = None
    try:
        os.chmod(tmpdir, 0o700)
        if drop is not None:
            os.chown(tmpdir, drop[0], drop[1])
        cred_path = tmpdir / "creds.txt"
        conf_path = tmpdir / "test.ovpn"
        _write_temp_0600(cred_path, "vpn\nvpn\n", drop)
        _write_temp_0600(
            conf_path,
            render_test_config(cand.config, str(cred_path), max(1, int(timeout))),
            drop,
        )
        args = [
            binary,
            "--config", str(conf_path),
            "--script-security", "0",
            "--route-nopull",
            "--route-noexec",
            "--dev", "null",
            "--connect-timeout", str(max(1, int(timeout))),
            "--connect-retry-max", "1",
        ]
        popen_kwargs: dict = {
            "stdout": subprocess.PIPE,
            "stderr": subprocess.STDOUT,
            "stdin": subprocess.DEVNULL,
            "cwd": str(tmpdir),
            "env": {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": str(tmpdir), "LANG": "C"},
            "start_new_session": True,
        }
        if drop is not None:
            popen_kwargs.update(user=drop[0], group=drop[1], extra_groups=[])
        try:
            proc = subprocess.Popen(args, **popen_kwargs)
        except (PermissionError, OSError) as exc:
            if drop is not None:
                raise HarvestError(
                    f"cannot drop openvpn child to nobody ({exc}); "
                    "refusing to run liveness tests as root"
                ) from exc
            cand.alive, cand.detail = False, f"cannot start openvpn: {exc}"
            return cand

        assert proc.stdout is not None
        fd = proc.stdout.fileno()
        os.set_blocking(fd, False)
        deadline = time.monotonic() + timeout
        buffer = b""
        tail = ""
        verdict: bool | None = None
        detail = ""
        while time.monotonic() < deadline:
            ready, _, _ = select.select([fd], [], [], 0.25)
            if ready:
                try:
                    chunk = os.read(fd, 65536)
                except BlockingIOError:
                    chunk = b""
                if chunk:
                    buffer += chunk
                    text = buffer.decode("utf-8", errors="replace")
                    tail = text[-500:]
                    if SUCCESS_MARKER in text:
                        verdict, detail = True, SUCCESS_MARKER
                        break
                    hit = next((m for m in FAILURE_MARKERS if m in text), None)
                    if hit:
                        verdict, detail = False, hit
                        break
                    if len(buffer) > 262144:
                        buffer = buffer[-65536:]
                elif proc.poll() is not None:
                    break
            elif proc.poll() is not None:
                # Drain whatever is left, then decide.
                try:
                    rest = os.read(fd, 65536)
                except OSError:
                    rest = b""
                if rest:
                    tail = (tail + rest.decode("utf-8", errors="replace"))[-500:]
                break
        if verdict is None:
            if SUCCESS_MARKER in tail:
                verdict, detail = True, SUCCESS_MARKER
            elif proc.poll() is None:
                verdict, detail = False, f"timeout after {timeout:.0f}s (killed)"
            else:
                last = tail.strip().splitlines()[-1][:160] if tail.strip() else ""
                verdict = False
                detail = f"openvpn exited rc={proc.returncode}: {last}"
        cand.alive, cand.detail = verdict, detail
        return cand
    finally:
        if proc is not None:
            _kill_process_group(proc)
            if proc.stdout is not None:
                proc.stdout.close()
        shutil.rmtree(tmpdir, ignore_errors=True)


def test_tcp_one(cand: Candidate, timeout: float) -> Candidate:
    """--skip-openvpn-test path: plain TCP connect only, never 'tested'."""
    cand.tested = False
    if cand.config.proto != "tcp":
        cand.alive = None
        cand.detail = "未实测（--skip-openvpn-test，UDP 无 TCP 检查）"
        return cand
    try:
        with socket.create_connection(
            (cand.config.server, cand.config.port), timeout=min(timeout, 10.0)
        ):
            cand.alive = True
            cand.detail = ("TCP 连接检查阳性（不可靠，非存活证据；未实测 OpenVPN，"
                           "tcp_check_unreliable）")
    except OSError as exc:
        cand.alive = False
        cand.detail = (f"TCP 连接检查阴性（不可靠；未实测 OpenVPN）: "
                       f"{exc.__class__.__name__}")
    return cand


def run_tests(
    shortlist: list[Candidate],
    *,
    skip_openvpn: bool,
    binary: str | None,
    timeout: float,
    concurrency: int,
    drop: tuple[int, int] | None,
) -> None:
    if not shortlist:
        return
    workers = max(1, min(concurrency, len(shortlist)))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        if skip_openvpn:
            list(pool.map(lambda c: test_tcp_one(c, timeout), shortlist))
        else:
            assert binary is not None
            list(pool.map(lambda c: test_openvpn_one(c, binary, timeout, drop), shortlist))


# --------------------------------------------------------------------------
# Ranking, pool selection, pinned decision (pure functions)
# --------------------------------------------------------------------------

def rank_key(
    cand: Candidate, alive_counts: dict[str, int], risk_scoring: bool = False
) -> tuple:
    alive_rank = 0 if cand.alive is True else (1 if cand.alive is None else 2)
    # Risk only re-orders within the same liveness class (pinned/pool
    # selection); it never overrides a proven-alive/dead verdict.
    risk = cand.risk_score if (risk_scoring and cand.risk_score is not None) else float("inf")
    return (
        alive_rank,
        risk,
        -alive_counts.get(cand.key, 0),
        -cand.score,
        cand.ping if cand.ping > 0 else 10**9,
        -cand.speed,
    )


def eligible(cand: Candidate, *, skip_openvpn: bool) -> bool:
    if not cand.shortlisted:
        return False
    if skip_openvpn:
        return cand.alive is not False  # TCP reachable, or UDP untested
    return cand.alive is True


def select_pool(
    candidates: list[Candidate],
    *,
    top_n: int,
    min_main: int,
    skip_openvpn: bool,
    alive_counts: dict[str, int],
    risk_scoring: bool = False,
) -> tuple[list[Candidate], list[Candidate]]:
    """Return (preferred, backup). public-vpn only ever lands in backup.

    With risk_scoring, lower risk ranks first inside each liveness
    class, so the head of the preferred pool (the pinned candidate
    on a switch) is the lowest-risk proven node.
    """
    main_pool = sorted(
        (c for c in candidates if not c.public_vpn and eligible(c, skip_openvpn=skip_openvpn)),
        key=lambda c: rank_key(c, alive_counts, risk_scoring),
    )
    public_pool = sorted(
        (c for c in candidates if c.public_vpn and eligible(c, skip_openvpn=skip_openvpn)),
        key=lambda c: rank_key(c, alive_counts, risk_scoring),
    )
    main_target = min(len(main_pool), top_n, max(min_main, (top_n * 2 + 2) // 3))
    main = main_pool[:main_target]
    backup = main_pool[main_target:top_n]
    if len(main) + len(backup) < top_n:
        backup = backup + public_pool[: top_n - len(main) - len(backup)]
    return main, backup


def decide_pinned(
    pinned_key: str | None,
    present_keys: set[str],
    results: dict[str, tuple[bool | None, bool]],
    main_keys: list[str],
) -> tuple[str, bool, str]:
    """Fail-closed pinned decision.

    Returns (pinned_key, switched, reason). The pinned node is kept
    unless it is absent from the current list (offline) or a real
    OpenVPN test proved it dead. Untested (skip mode) never switches.
    """
    if not main_keys:
        raise ValueError("no eligible preferred node to pin")
    if not pinned_key:
        return main_keys[0], True, "initial selection (no pinned node in state)"
    if pinned_key not in present_keys:
        return main_keys[0], True, "pinned node offline (absent from current list)"
    alive, tested = results.get(pinned_key, (None, False))
    if tested and alive is False:
        return main_keys[0], True, "pinned node failed OpenVPN liveness test"
    return pinned_key, False, ""


# --------------------------------------------------------------------------
# Optional risk scoring (HTTPS-only, default off; same spec as build_pool)
# --------------------------------------------------------------------------

RISK_URL_ENV = "VPNGATE_RISK_API_URL"
RISK_KEY_ENV = "VPNGATE_RISK_API_KEY"
EXIT_IP_URL = "https://api.ipify.org?format=json"


def validate_risk_env(env: dict | None = None) -> tuple[str, str]:
    """Return (url, key) for --risk-scoring or raise HarvestError.

    HTTPS-only, key required: no plaintext fallback, no silent skip.
    The key value is never logged or reported by callers.
    """
    env = os.environ if env is None else env
    url = (env.get(RISK_URL_ENV) or "").strip()
    key = (env.get(RISK_KEY_ENV) or "").strip()
    if not url:
        raise HarvestError(
            f"--risk-scoring requires {RISK_URL_ENV} (https:// endpoint); "
            "refusing to fall back to any plaintext lookup"
        )
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "https" or not parts.hostname:
        raise HarvestError(
            f"{RISK_URL_ENV} must be an https:// URL; plaintext risk "
            "lookup is refused"
        )
    if not key:
        raise HarvestError(
            f"--risk-scoring requires {RISK_KEY_ENV}; refusing to run "
            "risk scoring without a key (no silent skip)"
        )
    return url, key


def _https_get_json(url: str, timeout: float, headers: dict | None = None) -> dict:
    """HTTPS-only JSON GET with certificate verification and no
    downgrade redirects. Shared by risk scoring and exit-IP verify."""
    if urllib.parse.urlsplit(url).scheme != "https":
        raise HarvestError("refusing non-HTTPS request (plaintext refused)")
    context = ssl.create_default_context()
    opener = urllib.request.build_opener(
        HttpsOnlyRedirectHandler(),
        urllib.request.HTTPSHandler(context=context),
    )
    request = urllib.request.Request(
        url,
        headers={
            "Accept": "application/json",
            "User-Agent": "Mozilla/5.0 (compatible; vpngate-home-harvest/1.0)",
            **(headers or {}),
        },
    )
    with opener.open(request, timeout=timeout) as response:
        if urllib.parse.urlsplit(response.geturl()).scheme != "https":
            raise HarvestError("response was not HTTPS; refusing")
        data = response.read(1024 * 1024 + 1)
    if len(data) > 1024 * 1024:
        raise HarvestError("response too large")
    parsed = json.loads(data.decode("utf-8", errors="strict"))
    if not isinstance(parsed, dict):
        raise HarvestError("endpoint did not return a JSON object")
    return parsed


def apply_risk_scores(
    candidates: list[Candidate],
    url: str,
    key: str,
    timeout: float = 5.0,
    fetch_fn=None,
) -> None:
    """Fill cand.risk_score (unique IPs cached). Any failure raises:
    scoring was explicitly requested, so it must not silently
    degrade. fetch_fn(url, key, timeout) -> dict is injectable."""
    if urllib.parse.urlsplit(url).scheme != "https":
        raise HarvestError("risk endpoint must be HTTPS; plaintext refused")
    if not key:
        raise HarvestError("risk scoring requires a key; refusing silent skip")

    def default_fetch(query_url: str, api_key: str, fetch_timeout: float) -> dict:
        return _https_get_json(
            query_url, fetch_timeout, {"Authorization": f"Bearer {api_key}"}
        )

    fetch = fetch_fn or default_fetch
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
        except HarvestError:
            raise
        except Exception as exc:
            raise HarvestError(f"risk scoring request failed: {exc}") from exc
        value = None
        for field_name in ("risk_score", "risk", "fraud_score", "score"):
            if isinstance(payload, dict) and payload.get(field_name) is not None:
                value = payload[field_name]
                break
        try:
            score = float(value)  # type: ignore[arg-type]
        except (TypeError, ValueError) as exc:
            raise HarvestError(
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


# --------------------------------------------------------------------------
# Watchdog (pure decision function; runtime wiring in harvest())
# --------------------------------------------------------------------------

def watchdog_decision(
    *,
    now: float,
    last_config_update: float | None,
    group_last_available: dict[str, float | None],
    recovery_seconds: float = 60,
    stale_after_seconds: float = 3600,
) -> dict:
    """Decide none / reharvest / rollback from group availability.

    - A group whose last available node is older than the recovery
      window (or never available) is "stuck": re-harvest.
    - A config older than stale_after_seconds is stale: re-harvest.
    - ALL groups stuck past stale_after_seconds means the running
      config itself is presumed bad: roll back to the previous
      config first, then re-harvest.
    Pure and offline-testable; timestamps are epoch seconds.
    """
    reasons: list[str] = []
    stuck: list[str] = []
    long_dead: list[str] = []
    for group, last_ok in sorted(group_last_available.items()):
        if last_ok is None:
            stuck.append(group)
            reasons.append(f"group {group} has no recorded available node")
            continue
        age = now - last_ok
        if age > stale_after_seconds:
            long_dead.append(group)
            stuck.append(group)
            reasons.append(
                f"group {group} no available node for {age:.0f}s "
                f"(> stale {stale_after_seconds:.0f}s)"
            )
        elif age > recovery_seconds:
            stuck.append(group)
            reasons.append(
                f"group {group} no available node for {age:.0f}s "
                f"(> recovery window {recovery_seconds:.0f}s)"
            )
    config_stale = (
        last_config_update is None or (now - last_config_update) > stale_after_seconds
    )
    if config_stale:
        reasons.append("config missing or stale (not updated within "
                       f"{stale_after_seconds:.0f}s)")
    if group_last_available and len(long_dead) == len(group_last_available):
        action = "rollback"
    elif stuck or config_stale:
        action = "reharvest"
    else:
        action = "none"
        reasons = []
    return {
        "action": action,
        "stuck_groups": stuck,
        "config_stale": config_stale,
        "reasons": reasons,
        "recovery_seconds": recovery_seconds,
        "stale_after_seconds": stale_after_seconds,
    }


def _iso_to_epoch(value: object) -> float | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        return datetime.fromisoformat(value).timestamp()
    except ValueError:
        return None


# --------------------------------------------------------------------------
# Pinned exit-IP verification (HTTPS-only, fail-closed)
# --------------------------------------------------------------------------

def fetch_exit_ip(
    timeout: float = 10.0, url: str = EXIT_IP_URL, fetch_fn=None
) -> str:
    """Fetch the observed exit IP over HTTPS only.

    The caller/deployment must route this request through the pinned
    entry; this function only guarantees transport safety (HTTPS,
    certificate verification, no downgrade). fetch_fn(url, timeout)
    -> dict is injectable for offline tests.
    """
    if urllib.parse.urlsplit(url).scheme != "https":
        raise HarvestError("exit-IP check must be HTTPS; plaintext refused")
    if fetch_fn is not None:
        payload = fetch_fn(url, timeout)
    else:
        payload = _https_get_json(url, timeout)
    observed = str(payload.get("ip", "")).strip() if isinstance(payload, dict) else ""
    try:
        return str(ipaddress.ip_address(observed))
    except ValueError as exc:
        raise HarvestError("exit-IP endpoint returned no valid IP") from exc


def verify_pinned_exit_ip(
    expected_ip: str,
    timeout: float = 10.0,
    url: str = EXIT_IP_URL,
    fetch_fn=None,
) -> dict:
    """Fail-closed verdict dict; never raises for probe failures.

    ok=True only when the HTTPS-observed exit IP equals the expected
    pinned IP. Any error/mismatch -> ok=False, action=
    "reject_no_switch" (caller keeps the old pinned node/config and
    logs loudly)."""
    try:
        observed = fetch_exit_ip(timeout=timeout, url=url, fetch_fn=fetch_fn)
    except Exception as exc:
        return {
            "ok": False,
            "action": "reject_no_switch",
            "expected_ip": expected_ip,
            "observed_ip": None,
            "detail": f"exit-IP probe failed: {exc}",
        }
    if observed != expected_ip:
        return {
            "ok": False,
            "action": "reject_no_switch",
            "expected_ip": expected_ip,
            "observed_ip": observed,
            "detail": "observed exit IP does not match pinned node IP",
        }
    return {
        "ok": True,
        "action": "keep",
        "expected_ip": expected_ip,
        "observed_ip": observed,
        "detail": "exit IP matches pinned node",
    }


# --------------------------------------------------------------------------
# State
# --------------------------------------------------------------------------

def load_state(path: Path) -> dict:
    if not path.exists():
        return {"version": 1, "nodes": {}, "pinned": None}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise HarvestError(
            f"state file {path} is unreadable/corrupt ({exc}); "
            "refusing to guess the pinned node, old config preserved"
        ) from exc
    if not isinstance(data, dict) or not isinstance(data.get("nodes", {}), dict):
        raise HarvestError(f"state file {path} has unexpected shape; old config preserved")
    data.setdefault("nodes", {})
    data.setdefault("pinned", None)
    return data


def build_state(
    old: dict,
    candidates: list[Candidate],
    country: str,
    pinned_record: dict | None,
    *,
    recovery_seconds: float = 60,
    watchdog: dict | None = None,
    verify_exit_ip: dict | None = None,
    risk_scoring: bool = False,
) -> dict:
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    nodes: dict[str, dict] = {}
    for key, rec in (old.get("nodes") or {}).items():
        if isinstance(rec, dict):
            nodes[key] = dict(rec)
    for cand in candidates:
        rec = nodes.setdefault(
            cand.key,
            {"alive_count": 0, "dead_count": 0, "first_seen": now, "last_alive": None},
        )
        rec.update(
            hostname=cand.hostname,
            server=cand.config.server,
            port=cand.config.port,
            proto=cand.config.proto,
            public_vpn=cand.public_vpn,
            last_seen=now,
            last_score=cand.score,
        )
        if cand.tested:  # only real OpenVPN tests move the cumulative counts
            if cand.alive:
                rec["alive_count"] = int(rec.get("alive_count", 0)) + 1
                rec["last_alive"] = now
            else:
                rec["dead_count"] = int(rec.get("dead_count", 0)) + 1
    # Prune long-gone nodes (never the pinned one).
    pinned_key = (pinned_record or {}).get("key")
    cutoff = time.time() - 180 * 86400
    for key in list(nodes):
        if key == pinned_key:
            continue
        last_seen = nodes[key].get("last_seen", "")
        try:
            seen_ts = datetime.fromisoformat(last_seen).timestamp()
        except (TypeError, ValueError):
            seen_ts = time.time()
        if seen_ts < cutoff:
            del nodes[key]
    return {
        "version": 1,
        "country": country,
        "updated_at": now,
        "quality": "unknown",
        "recovery_seconds": recovery_seconds,
        "watchdog": watchdog if watchdog is not None else old.get("watchdog"),
        "verify_exit_ip": (
            verify_exit_ip if verify_exit_ip is not None
            else old.get("verify_exit_ip")
        ),
        "risk_scoring": "enabled" if risk_scoring else "disabled",
        "pinned": pinned_record,
        "nodes": nodes,
    }


# --------------------------------------------------------------------------
# Atomic file writes / passwords
# --------------------------------------------------------------------------

def atomic_write(path: Path, text: str, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp")
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, path)
        os.chmod(path, mode)
    except BaseException:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise


def resolve_password(path: Path, provided: str | None, logger: Logger) -> str:
    if provided:
        if len(provided) < 8:
            raise HarvestError("provided SS password is too short (minimum 8 characters)")
        atomic_write(path, provided + "\n")
        return provided
    if path.exists():
        existing = path.read_text(encoding="utf-8").strip()
        if existing:
            os.chmod(path, 0o600)
            return existing
    password = secrets.token_urlsafe(24)
    atomic_write(path, password + "\n")
    logger.log(f"generated new SS password in {path} (0600)")
    return password


# --------------------------------------------------------------------------
# Mihomo config rendering
# --------------------------------------------------------------------------

def q(value: str) -> str:
    """YAML double-quoted scalar via JSON string escaping (valid YAML)."""
    return json.dumps(value, ensure_ascii=False)


def _safe_comment(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]", "-", text)[:64]


def render_proxy(cand: Candidate, country: str) -> list[str]:
    cfg = cand.config
    out = [
        f"  # {_safe_comment(cand.hostname)} score={cand.score} ping={cand.ping}ms "
        f"speed={cand.speed}B/s quality=unknown"
        + (" public-vpn(backup only)" if cand.public_vpn else ""),
        f"  - name: {q(cand.node_name(country))}",
        "    type: openvpn",
        f"    server: {q(cfg.server)}",
        f"    port: {cfg.port}",
        f"    proto: {cfg.proto}",
        '    username: "vpn"',
        '    password: "vpn"',
        "    udp: true",
    ]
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
            out += ["      " + line for line in cfg.blocks[block].rstrip("\n").splitlines()]
    return out


def render_gateway_config(
    *,
    country: str,
    main: list[Candidate],
    backup: list[Candidate],
    pinned: Candidate,
    ss_port: int,
    pin_port: int,
    ss_password: str,
    pin_password: str,
    skip_openvpn: bool,
) -> str:
    proxies: list[Candidate] = []
    seen: set[str] = set()
    for cand in [*main, *backup, pinned]:
        if cand.key not in seen:
            seen.add(cand.key)
            proxies.append(cand)
    main_names = [c.node_name(country) for c in main]
    backup_names = [c.node_name(country) for c in backup] or list(main_names)
    pinned_name = pinned.node_name(country)
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    out = [
        f"# VPN Gate {country} 家宽网关（Mihomo，harvest.py 生成 {now} UTC）",
        "# 入口: SS 自动入口 -> 家宽出口组; SS 钉死入口 -> 钉死节点 (fail-closed)。",
        "# 节点为志愿者节点，住宅属性与干净度未经核实（quality=unknown）。",
        "# 重要账号、密码、支付不要走这条线。",
    ]
    if skip_openvpn:
        out.append("# 警告: 本轮 --skip-openvpn-test，节点未实测 OpenVPN 存活。")
    out += [
        "",
        "mixed-port: 7890",
        "allow-lan: false",
        "mode: rule",
        "log-level: info",
        "ipv6: false",
        "unified-delay: true",
        "",
        "listeners:",
        "  - name: ss-auto",
        "    type: shadowsocks",
        "    listen: 0.0.0.0",
        f"    port: {ss_port}",
        f"    cipher: {SS_CIPHER}",
        f"    password: {q(ss_password)}",
        "    udp: true",
        f"    proxy: {q(GROUP_EXIT)}",
        "  - name: ss-pinned",
        "    type: shadowsocks",
        "    listen: 0.0.0.0",
        f"    port: {pin_port}",
        f"    cipher: {SS_CIPHER}",
        f"    password: {q(pin_password)}",
        "    udp: true",
        f"    proxy: {q(pinned_name)}",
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
        f"    - {q(f'https://1.1.1.1/dns-query#{GROUP_EXIT}')}",
        f"    - {q(f'https://8.8.8.8/dns-query#{GROUP_EXIT}')}",
        "",
        "proxies:",
    ]
    for cand in proxies:
        out += render_proxy(cand, country)
    out += [
        "",
        "proxy-groups:",
        f"  - name: {q(GROUP_MAIN)}",
        "    type: fallback",
        "    proxies:",
    ]
    out += [f"      - {q(name)}" for name in main_names]
    out += [
        "    url: https://www.gstatic.com/generate_204",
        "    interval: 300",
        "    lazy: false",
        f"  - name: {q(GROUP_BACKUP)}",
        "    type: fallback",
        "    proxies:",
    ]
    out += [f"      - {q(name)}" for name in backup_names]
    out += [
        "    url: https://www.gstatic.com/generate_204",
        "    interval: 300",
        "    lazy: true",
        f"  - name: {q(GROUP_EXIT)}",
        "    type: fallback",
        "    proxies:",
        f"      - {q(GROUP_MAIN)}",
        f"      - {q(GROUP_BACKUP)}",
        "    url: https://www.gstatic.com/generate_204",
        "    interval: 300",
        "    lazy: false",
        "",
        "rules:",
        f"  - {q(f'MATCH,{GROUP_EXIT}')}",
        "",
    ]
    return "\n".join(out)


def render_client_config(*, label: str, public_host: str, port: int, password: str) -> str:
    group = label
    out = [
        f"# {label} 客户端配置（harvest.py 生成，含密码，勿外传）",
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
        "  default-nameserver:",
        "    - 1.1.1.1",
        "    - 8.8.8.8",
        "  proxy-server-nameserver:",
        "    - https://1.1.1.1/dns-query",
        "    - https://8.8.8.8/dns-query",
        "  nameserver:",
        f"    - {q(f'https://1.1.1.1/dns-query#{group}')}",
        f"    - {q(f'https://8.8.8.8/dns-query#{group}')}",
        "",
        "proxies:",
        f"  - name: {q(label)}",
        "    type: ss",
        f"    server: {q(public_host)}",
        f"    port: {port}",
        f"    cipher: {SS_CIPHER}",
        f"    password: {q(password)}",
        "    udp: true",
        "",
        "proxy-groups:",
        f"  - name: {q(group)}",
        "    type: select",
        "    proxies:",
        f"      - {q(label)}",
        "      - DIRECT",
        "",
        "rules:",
        f"  - {q(f'MATCH,{group}')}",
        "",
    ]
    return "\n".join(out)


def validate_gateway_structure(text: str, *, ss_port: int, pin_port: int) -> str:
    """Structural validation; uses PyYAML when available. Returns method."""
    assert_no_dangerous(text)
    for needle in (
        "listeners:", "type: shadowsocks", "enhanced-mode: fake-ip",
        f"port: {ss_port}", f"port: {pin_port}",
        f"proxy: {q(GROUP_EXIT)}", f"MATCH,{GROUP_EXIT}",
        "https://1.1.1.1/dns-query#",
    ):
        if needle not in text:
            raise HarvestError(f"generated config missing required element: {needle}")
    try:
        import yaml  # type: ignore
    except ImportError:
        return "structural (no PyYAML available)"
    try:
        data = yaml.safe_load(text)
    except Exception as exc:  # yaml.YAMLError without importing the name
        raise HarvestError(f"generated config is not valid YAML: {exc}") from exc
    listeners = data.get("listeners") or []
    if len(listeners) != 2:
        raise HarvestError("generated config must have exactly two SS listeners")
    proxy_names = [p.get("name") for p in (data.get("proxies") or [])]
    if not proxy_names or len(set(proxy_names)) != len(proxy_names):
        raise HarvestError("generated config has missing/duplicate proxy names")
    groups = {g.get("name"): g for g in (data.get("proxy-groups") or [])}
    for name in (GROUP_MAIN, GROUP_BACKUP, GROUP_EXIT):
        if name not in groups or not groups[name].get("proxies"):
            raise HarvestError(f"generated config missing/empty group: {name}")
    if groups[GROUP_EXIT].get("type") != "fallback":
        raise HarvestError("exit group must be type fallback")
    known = set(proxy_names) | set(groups)
    for listener in listeners:
        if listener.get("proxy") not in known:
            raise HarvestError(f"listener proxy target unknown: {listener.get('proxy')}")
        if not listener.get("password"):
            raise HarvestError("listener missing password")
    for group in groups.values():
        for ref in group.get("proxies") or []:
            if ref not in known:
                raise HarvestError(f"group {group.get('name')} references unknown {ref}")
    if (data.get("dns") or {}).get("enhanced-mode") != "fake-ip":
        raise HarvestError("dns enhanced-mode must be fake-ip")
    if data.get("rules") != [f"MATCH,{GROUP_EXIT}"]:
        raise HarvestError("rules must be exactly MATCH to the exit group")
    return "structural + PyYAML"


def validate_with_mihomo(binary: str, config_text: str, workdir: Path, logger: Logger) -> bool:
    """Run `mihomo -t` on a temp copy. Returns False if binary not found."""
    resolved = binary if "/" in binary else shutil.which(binary)
    if not resolved or not os.access(resolved, os.X_OK):
        logger.log(f"mihomo binary {binary!r} not found; falling back to structural validation")
        return False
    fd, tmp_name = tempfile.mkstemp(dir=str(workdir), prefix=".config-validate.", suffix=".yaml")
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(config_text)
        proc = subprocess.run(
            [resolved, "-t", "-f", tmp_name, "-d", str(workdir)],
            capture_output=True, text=True, timeout=60,
            env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": str(workdir)},
        )
        if proc.returncode != 0:
            output = (proc.stdout + proc.stderr).strip()[-2000:]
            raise HarvestError(f"mihomo -t rejected the new config: {output}")
        logger.log("mihomo -t validation passed")
        return True
    finally:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)


# --------------------------------------------------------------------------
# Self-test (pure functions, no network)
# --------------------------------------------------------------------------

def self_test() -> None:
    pem = "-----BEGIN CERTIFICATE-----\nTUlJQg==\n-----END CERTIFICATE-----\n"
    key = "-----BEGIN PRIVATE KEY-----\nTUlJQg==\n-----END PRIVATE KEY-----\n"
    evil = "\n".join([
        "client", "dev tun", "proto tcp-client", "remote 203.0.113.7 443",
        "cipher AES-128-CBC", "auth SHA1",
        "script-security 2", "up /tmp/pwn.sh", "down /tmp/pwn.sh",
        "plugin /tmp/pwn.so", "management 127.0.0.1 7505",
        "route 0.0.0.0 0.0.0.0", "redirect-gateway def1",
        "client-connect /tmp/pwn.sh", "learn-address /tmp/pwn.sh",
        "iproute /tmp/pwn", "auth-user-pass /etc/passwd",
        "<ca>", pem.rstrip(), "</ca>",
        "<cert>", pem.rstrip(), "</cert>",
        "<key>", key.rstrip(), "</key>",
        "<extra>", "script-security 2", "</extra>",
    ])
    parsed = parse_openvpn_config(evil)
    assert parsed is not None and parsed.server == "203.0.113.7" and parsed.port == 443
    assert parsed.proto == "tcp" and parsed.cipher == "AES-128-CBC"

    test_conf = render_test_config(parsed, "/tmp/creds.txt", 20)
    assert "script-security 0" in test_conf and "route-nopull" in test_conf
    assert "dev null" in test_conf and "/tmp/pwn" not in test_conf
    assert "/etc/passwd" not in test_conf
    assert_no_dangerous(test_conf, allow_script_security_zero=True)

    assert parse_openvpn_config("remote 203.0.113.7 443\n") is None  # no CA
    assert parse_openvpn_config(evil.replace("TUlJQg==", "not base64!!", 1)) is None

    # Plaintext list URL and downgrade redirects are refused.
    try:
        fetch_list("http://www.vpngate.net/api/iphone/", timeout=0.01)
    except ValueError:
        pass
    else:
        raise AssertionError("plaintext list URL must be rejected")
    handler = HttpsOnlyRedirectHandler()
    req = urllib.request.Request("https://www.vpngate.net/api/iphone/")
    try:
        handler.redirect_request(req, None, 302, "Found", {}, "http://evil.example/x")
    except urllib.error.URLError:
        pass
    else:
        raise AssertionError("downgrade redirect must be rejected")

    # Pinned fail-closed logic.
    main_keys = ["a:443/tcp", "b:443/tcp"]
    assert decide_pinned(None, set(main_keys), {}, main_keys)[1] is True
    keep = decide_pinned("b:443/tcp", set(main_keys), {"b:443/tcp": (True, True)}, main_keys)
    assert keep == ("b:443/tcp", False, ""), keep  # alive: ranking never moves it
    untested = decide_pinned("b:443/tcp", set(main_keys), {"b:443/tcp": (None, False)}, main_keys)
    assert untested[0] == "b:443/tcp" and untested[1] is False  # skip mode: no switch
    dead = decide_pinned("b:443/tcp", set(main_keys), {"b:443/tcp": (False, True)}, main_keys)
    assert dead[0] == "a:443/tcp" and dead[1] is True and "failed" in dead[2]
    offline = decide_pinned("b:443/tcp", {"a:443/tcp"}, {}, main_keys)
    assert offline[0] == "a:443/tcp" and offline[1] is True and "offline" in offline[2]

    # Gateway rendering: listeners, groups, public-vpn only in backup.
    def fake(host: str, server: str, score: int, public: bool = False) -> Candidate:
        cfg = ParsedConfig(server=server, port=443, proto="tcp",
                           cipher="AES-128-CBC", auth="SHA1", blocks={"ca": pem})
        cand = Candidate(host, server, score, 10, 1000, cfg, public_vpn=public)
        cand.shortlisted, cand.alive, cand.tested = True, True, True
        return cand

    cands = [fake(f"host{i}", f"203.0.113.{i}", 100 - i) for i in range(1, 5)]
    cands.append(fake("public-vpn-1", "203.0.113.99", 999, public=True))
    main, backup = select_pool(cands, top_n=5, min_main=2, skip_openvpn=False, alive_counts={})
    assert all(not c.public_vpn for c in main), "public-vpn must never be preferred"
    assert any(c.public_vpn for c in backup), "public-vpn should fill backup"
    gateway = render_gateway_config(
        country="US", main=main, backup=backup, pinned=main[0],
        ss_port=443, pin_port=2053, ss_password="x" * 16, pin_password="y" * 16,
        skip_openvpn=False,
    )
    assert_no_dangerous(gateway)
    assert f"proxy: {q(GROUP_EXIT)}" in gateway
    assert f"proxy: {q(main[0].node_name('US'))}" in gateway
    validate_gateway_structure(gateway, ss_port=443, pin_port=2053)
    client = render_client_config(label="US家宽自动入口", public_host="example.com",
                                  port=443, password="x" * 16)
    assert "example.com" in client and "type: ss" in client
    assert_no_dangerous(client)

    drop = drop_privilege_ids() if os.geteuid() == 0 else None
    if os.geteuid() == 0:
        assert drop is not None and drop[0] != 0, "root must drop to nobody"
    # Watchdog pure function: healthy / stuck group / stale config /
    # all groups long-dead -> rollback.
    now = 1_000_000.0
    healthy = watchdog_decision(
        now=now, last_config_update=now - 10,
        group_last_available={GROUP_MAIN: now - 10, GROUP_BACKUP: now - 20},
        recovery_seconds=60, stale_after_seconds=3600,
    )
    assert healthy["action"] == "none" and healthy["reasons"] == [], healthy
    stuck = watchdog_decision(
        now=now, last_config_update=now - 10,
        group_last_available={GROUP_MAIN: now - 600, GROUP_BACKUP: now - 10},
        recovery_seconds=60, stale_after_seconds=3600,
    )
    assert stuck["action"] == "reharvest" and stuck["stuck_groups"] == [GROUP_MAIN], stuck
    grace = watchdog_decision(
        now=now, last_config_update=now - 10,
        group_last_available={GROUP_MAIN: now - 30, GROUP_BACKUP: now - 10},
        recovery_seconds=60, stale_after_seconds=3600,
    )
    assert grace["action"] == "none", "recovery window is a grace period"
    stale_cfg = watchdog_decision(
        now=now, last_config_update=now - 7200,
        group_last_available={GROUP_MAIN: now - 10, GROUP_BACKUP: now - 10},
        recovery_seconds=60, stale_after_seconds=3600,
    )
    assert stale_cfg["action"] == "reharvest" and stale_cfg["config_stale"], stale_cfg
    dead = watchdog_decision(
        now=now, last_config_update=now - 10,
        group_last_available={GROUP_MAIN: now - 7200, GROUP_BACKUP: None},
        recovery_seconds=60, stale_after_seconds=3600,
    )
    # GROUP_BACKUP never-available counts stuck but not long-dead, so
    # this is reharvest; both long-dead is rollback.
    assert dead["action"] == "reharvest", dead
    rollback = watchdog_decision(
        now=now, last_config_update=now - 10,
        group_last_available={GROUP_MAIN: now - 7200, GROUP_BACKUP: now - 9000},
        recovery_seconds=60, stale_after_seconds=3600,
    )
    assert rollback["action"] == "rollback", rollback

    # Exit-IP verification: mock probe, fail-closed on mismatch,
    # probe failure, and plaintext URL refusal. No network.
    ok = verify_pinned_exit_ip(
        "203.0.113.7", fetch_fn=lambda url, timeout: {"ip": "203.0.113.7"}
    )
    assert ok["ok"] and ok["action"] == "keep", ok
    mismatch = verify_pinned_exit_ip(
        "203.0.113.7", fetch_fn=lambda url, timeout: {"ip": "198.51.100.9"}
    )
    assert not mismatch["ok"] and mismatch["action"] == "reject_no_switch", mismatch

    def boom(url: str, timeout: float) -> dict:
        raise OSError("probe unreachable")

    failed = verify_pinned_exit_ip("203.0.113.7", fetch_fn=boom)
    assert not failed["ok"] and failed["action"] == "reject_no_switch", failed
    plain = verify_pinned_exit_ip(
        "203.0.113.7", url="http://api.ipify.org?format=json",
        fetch_fn=lambda url, timeout: {"ip": "203.0.113.7"},
    )
    assert not plain["ok"], "plaintext exit-IP probe must be refused"

    # Risk scoring: env validation + mock scoring + pinned ordering.
    for env in (
        {},
        {RISK_URL_ENV: "https://risk.example/check"},
        {RISK_URL_ENV: "http://risk.example/check", RISK_KEY_ENV: "k"},
    ):
        try:
            validate_risk_env(env)
        except HarvestError:
            pass
        else:
            raise AssertionError(f"validate_risk_env must reject {sorted(env)}")
    risk_cands = [fake("risky", "203.0.113.10", 1000), fake("clean", "203.0.113.11", 100)]
    apply_risk_scores(
        risk_cands, "https://risk.example/check", "test-key",
        fetch_fn=lambda url, key, timeout: {
            "risk_score": 90 if "203.0.113.10" in url else 5
        },
    )
    assert risk_cands[0].risk_score == 90 and risk_cands[1].risk_score == 5
    risk_main, _risk_backup = select_pool(
        risk_cands, top_n=2, min_main=1, skip_openvpn=False,
        alive_counts={}, risk_scoring=True,
    )
    assert risk_main[0].hostname == "clean", "lowest risk heads pinned candidates"
    plain_main, _b = select_pool(
        risk_cands, top_n=2, min_main=1, skip_openvpn=False, alive_counts={}
    )
    assert plain_main[0].hostname == "risky", "without scoring, score order stands"
    try:
        apply_risk_scores(risk_cands, "http://risk.example/check", "k",
                          fetch_fn=lambda url, key, timeout: {"risk_score": 1})
    except HarvestError:
        pass
    else:
        raise AssertionError("plaintext risk endpoint must be refused")

    # CLI defaults / state fields: recovery window + watchdog state.
    parser = build_parser()
    parsed_args = parser.parse_args(["--self-test"])
    assert parsed_args.recovery_seconds == 60
    assert parsed_args.watchdog is False and parsed_args.verify_exit_ip is False
    assert parsed_args.risk_scoring is False
    state_doc = build_state(
        {}, cands, "US", {"key": main[0].key},
        recovery_seconds=120,
        watchdog={"enabled": True, "group_last_available": {GROUP_MAIN: "x"}},
        verify_exit_ip=ok, risk_scoring=True,
    )
    assert state_doc["recovery_seconds"] == 120
    assert state_doc["watchdog"]["enabled"] is True
    assert state_doc["verify_exit_ip"]["ok"] is True
    assert state_doc["risk_scoring"] == "enabled"
    assert state_doc["quality"] == "unknown"

    print("self-test: OK")


# --------------------------------------------------------------------------
# Main harvest flow
# --------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Harvest VPN Gate nodes into a Mihomo gateway config (see module docstring)."
    )
    parser.add_argument("--dir", default=".", help="gateway config directory (default: .)")
    parser.add_argument("--mihomo", default="mihomo", help="mihomo binary for -t validation")
    parser.add_argument("--service", default="mihomo", help="systemd service to restart")
    parser.add_argument("--public-host", help="public hostname/IP clients use to reach the SS entries")
    parser.add_argument("--country", default="US", help="country code (default: US)")
    parser.add_argument("--ss-port", type=int, default=443, help="automatic SS entry port")
    parser.add_argument("--pin-port", type=int, default=2053, help="pinned SS entry port")
    parser.add_argument("--top-n", type=int, default=12, help="total pool size")
    parser.add_argument("--min-main", type=int, default=5, help="minimum preferred-group size")
    parser.add_argument("--concurrency", type=int, default=8, help="parallel liveness tests")
    parser.add_argument("--test-timeout", type=float, default=20.0, help="per-node test timeout (s)")
    parser.add_argument("--ss-password", help="automatic entry password (default: reuse/generate)")
    parser.add_argument("--pin-password", help="pinned entry password (default: reuse/generate)")
    parser.add_argument("--no-restart", action="store_true", help="write config but do not restart service")
    parser.add_argument("--recovery-seconds", type=float, default=60,
                        help="post-switch recovery window recorded in state/report "
                        "and used as watchdog grace (default 60; harvester does not block)")
    parser.add_argument("--watchdog", action="store_true",
                        help="evaluate stuck groups / stale config from previous state; "
                        "re-harvest, or roll back to config.yaml.bak if all groups long-dead")
    parser.add_argument("--watchdog-stale-seconds", type=float, default=3600,
                        help="watchdog staleness threshold seconds (default 3600)")
    parser.add_argument("--verify-exit-ip", action="store_true",
                        help="verify pinned exit IP over HTTPS only "
                        "(https://api.ipify.org; probe must be routed through the "
                        "pinned entry); failure is fail-closed, no pinned switch")
    parser.add_argument("--expected-exit-ip", default=None,
                        help="expected pinned exit IP (default: pinned node's list IP)")
    parser.add_argument("--verify-timeout", type=float, default=10.0,
                        help="exit-IP probe timeout seconds (default 10)")
    parser.add_argument("--risk-scoring", action="store_true",
                        help="optional HTTPS-only IP risk scoring for pinned/pool "
                        f"ordering (default off); requires {RISK_URL_ENV} (https://) "
                        f"and {RISK_KEY_ENV}")
    parser.add_argument("--risk-timeout", type=float, default=5.0,
                        help="risk endpoint timeout seconds (default 5)")
    parser.add_argument("--skip-openvpn-test", action="store_true",
                        help="TCP connect check only; pool is NOT really tested (未实测)")
    parser.add_argument("--self-test", action="store_true", help="run pure-function self-tests and exit")
    return parser


def validate_args(args: argparse.Namespace, parser: argparse.ArgumentParser) -> None:
    args.country = args.country.strip().upper()
    if not re.fullmatch(r"[A-Z]{2}", args.country):
        parser.error("--country must be a 2-letter code")
    if not args.public_host or not HOST_RE.match(args.public_host) or ".." in args.public_host:
        parser.error("--public-host is required and must be a hostname or IP")
    for name in ("ss_port", "pin_port"):
        if not 1 <= getattr(args, name) <= 65535:
            parser.error(f"--{name.replace('_', '-')} must be 1-65535")
    if args.ss_port == args.pin_port:
        parser.error("--ss-port and --pin-port must differ")
    if args.top_n < 1 or args.min_main < 1:
        parser.error("--top-n/--min-main must be positive")
    if args.min_main > args.top_n:
        parser.error("--min-main must not exceed --top-n")
    if not 1 <= args.concurrency <= 64:
        parser.error("--concurrency must be 1-64")
    if not 3 <= args.test_timeout <= 120:
        parser.error("--test-timeout must be 3-120 seconds")
    if not SERVICE_RE.match(args.service):
        parser.error("--service contains invalid characters")
    if not 0 <= args.recovery_seconds <= 3600:
        parser.error("--recovery-seconds must be 0-3600")
    if not 60 <= args.watchdog_stale_seconds <= 7 * 86400:
        parser.error("--watchdog-stale-seconds must be 60 to 7 days")
    if not 0.1 <= args.verify_timeout <= 60:
        parser.error("--verify-timeout must be 0.1-60 seconds")
    if not 0.1 <= args.risk_timeout <= 60:
        parser.error("--risk-timeout must be 0.1-60 seconds")
    if args.expected_exit_ip:
        try:
            args.expected_exit_ip = str(ipaddress.ip_address(args.expected_exit_ip))
        except ValueError:
            parser.error("--expected-exit-ip must be a valid IP address")


def harvest(args: argparse.Namespace) -> dict:
    workdir = Path(args.dir).expanduser()
    workdir.mkdir(parents=True, exist_ok=True)
    logger = Logger(workdir / "harvest.log")
    config_path = workdir / "config.yaml"
    state_path = workdir / "harvest_state.json"

    binary: str | None = None
    drop: tuple[int, int] | None = None
    if args.skip_openvpn_test:
        logger.log("WARNING: --skip-openvpn-test: nodes are NOT really tested "
                   "(TCP connect check only, UDP untested) 未实测")
    else:
        binary = shutil.which("openvpn")
        if not binary:
            raise HarvestError(
                "openvpn binary not found in PATH; install openvpn for real "
                "liveness tests, or pass --skip-openvpn-test (pool then 未实测)"
            )
        drop = drop_privilege_ids()  # refuses root testing if drop impossible
        if drop is not None:
            logger.log(f"running as root: openvpn test children drop to nobody (uid={drop[0]})")

    state = load_state(state_path)
    old_pinned = state.get("pinned") if isinstance(state.get("pinned"), dict) else None
    old_pinned_key = (old_pinned or {}).get("key")

    recovery_seconds = float(getattr(args, "recovery_seconds", 60) or 0)
    risk_enabled = bool(getattr(args, "risk_scoring", False))
    risk_url = risk_key = None
    if risk_enabled:
        # Fail fast, before fetching or touching the running config.
        risk_url, risk_key = validate_risk_env()
    verify_result: dict | None = None
    watchdog_state: dict | None = (
        state.get("watchdog") if isinstance(state.get("watchdog"), dict) else None
    )
    watchdog_decision_result: dict | None = None
    if getattr(args, "watchdog", False):
        prev = watchdog_state or {}
        prev_groups = prev.get("group_last_available") or {}
        group_epochs = {
            group: _iso_to_epoch(prev_groups.get(group))
            for group in (GROUP_MAIN, GROUP_BACKUP)
        }
        last_update = _iso_to_epoch(prev.get("config_updated_at"))
        if last_update is None and config_path.exists():
            last_update = config_path.stat().st_mtime
        watchdog_decision_result = watchdog_decision(
            now=time.time(),
            last_config_update=last_update,
            group_last_available=group_epochs,
            recovery_seconds=recovery_seconds,
            stale_after_seconds=float(getattr(args, "watchdog_stale_seconds", 3600)),
        )
        logger.log(f"WATCHDOG decision={watchdog_decision_result['action']} "
                   f"reasons={watchdog_decision_result['reasons']}")
        if watchdog_decision_result["action"] == "rollback":
            backup_path = workdir / "config.yaml.bak"
            if backup_path.exists():
                atomic_write(
                    config_path,
                    backup_path.read_text(encoding="utf-8", errors="replace"),
                )
                logger.log("ERROR: WATCHDOG ROLLBACK restored config.yaml.bak "
                           "(all groups long-dead); re-harvesting next")
                if not args.no_restart:
                    systemctl = shutil.which("systemctl")
                    if systemctl:
                        subprocess.run(
                            [systemctl, "restart", args.service],
                            capture_output=True, text=True, timeout=60,
                        )
            else:
                logger.log("ERROR: WATCHDOG wants rollback but config.yaml.bak "
                           "does not exist; proceeding with re-harvest only")

    logger.log(f"fetching VPN Gate list over HTTPS (country={args.country})")
    try:
        text = fetch_list()
    except (urllib.error.URLError, ValueError, OSError) as exc:
        raise HarvestError(f"failed to fetch node list over HTTPS: {exc}") from exc
    candidates, stats = parse_list(text, args.country)
    logger.log(f"list stats: {stats}")
    if not candidates:
        raise HarvestError(f"no valid {args.country} candidates; old config preserved")

    # Shortlist for testing: best scores first; pinned always tested.
    by_score = sorted(candidates, key=lambda c: -c.score)
    shortlist: list[Candidate] = []
    main_cap = max(args.top_n * 8, 80)
    public_cap = max(args.top_n * 2, 20)
    n_main = n_public = 0
    for cand in by_score:
        if cand.public_vpn and n_public < public_cap:
            shortlist.append(cand)
            n_public += 1
        elif not cand.public_vpn and n_main < main_cap:
            shortlist.append(cand)
            n_main += 1
    by_key = {c.key: c for c in candidates}
    if old_pinned_key in by_key and by_key[old_pinned_key] not in shortlist:
        shortlist.append(by_key[old_pinned_key])
    for cand in shortlist:
        cand.shortlisted = True
    logger.log(f"testing {len(shortlist)} shortlisted candidates "
               f"(concurrency={args.concurrency}, timeout={args.test_timeout:.0f}s, "
               f"mode={'skip-openvpn/TCP-only 未实测' if args.skip_openvpn_test else 'openvpn'})")
    run_tests(
        shortlist,
        skip_openvpn=args.skip_openvpn_test,
        binary=binary,
        timeout=args.test_timeout,
        concurrency=args.concurrency,
        drop=drop,
    )
    alive_n = sum(1 for c in shortlist if c.alive is True)
    untested_n = sum(1 for c in shortlist if c.alive is None)
    logger.log(f"test results: alive/reachable={alive_n} dead/unreachable="
               f"{len(shortlist) - alive_n - untested_n} untested={untested_n}")

    alive_counts = {
        key: int(rec.get("alive_count", 0))
        for key, rec in (state.get("nodes") or {}).items() if isinstance(rec, dict)
    }
    # Counts from this round join the ranking (cumulative判活).
    for cand in shortlist:
        if cand.tested and cand.alive:
            alive_counts[cand.key] = alive_counts.get(cand.key, 0) + 1

    def persist_counts_state() -> None:
        """Record cumulative counts without moving the pinned node."""
        try:
            atomic_write(
                state_path,
                json.dumps(build_state(
                    state, candidates, args.country, old_pinned,
                    recovery_seconds=recovery_seconds,
                    watchdog=watchdog_state,
                    verify_exit_ip=verify_result,
                    risk_scoring=risk_enabled,
                ), ensure_ascii=False, indent=2, sort_keys=True) + "\n",
            )
        except OSError as exc:
            logger.log(f"warning: cannot write state file: {exc}")

    try:
        if risk_enabled:
            assert risk_url is not None and risk_key is not None
            apply_risk_scores(
                shortlist, risk_url, risk_key,
                timeout=float(getattr(args, "risk_timeout", 5.0)),
            )
            logger.log("risk scoring applied to shortlist (ordering only; "
                       "quality stays unknown)")
        main, backup = select_pool(
            candidates, top_n=args.top_n, min_main=args.min_main,
            skip_openvpn=args.skip_openvpn_test, alive_counts=alive_counts,
            risk_scoring=risk_enabled,
        )
        if not main:
            raise HarvestError(
                "no eligible non-public-vpn node "
                f"({'TCP-reachable/untested' if args.skip_openvpn_test else 'proven alive'}); "
                "old config preserved (fail-closed)"
            )
        if len(main) < args.min_main:
            logger.log(f"warning: preferred group has {len(main)} nodes, "
                       f"below --min-main {args.min_main}; proceeding with what is alive")

        results = {c.key: (c.alive, c.tested) for c in candidates}
        pinned_key, switched, reason = decide_pinned(
            old_pinned_key, set(by_key), results, [c.key for c in main]
        )
        pinned = by_key[pinned_key]
        if switched:
            old_label = old_pinned_key or "none"
            logger.log(f"PINNED SWITCH: {old_label} -> {pinned_key} "
                       f"({pinned.hostname}), reason: {reason}")
            pinned_record = {
                "key": pinned.key, "hostname": pinned.hostname,
                "server": pinned.config.server, "port": pinned.config.port,
                "proto": pinned.config.proto,
                "since": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "reason": reason,
            }
        else:
            logger.log(f"pinned node kept: {pinned_key} ({pinned.hostname})")
            pinned_record = old_pinned or {
                "key": pinned.key, "hostname": pinned.hostname,
                "server": pinned.config.server, "port": pinned.config.port,
                "proto": pinned.config.proto,
                "since": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            }

        ss_password = resolve_password(workdir / "sspass.txt", args.ss_password, logger)
        pin_password = resolve_password(workdir / "sspass-pinned.txt", args.pin_password, logger)
        if switched:
            logger.log(f"pinned recovery window: {recovery_seconds:.0f}s "
                       "(recorded; hot reload does not block)")
        if getattr(args, "verify_exit_ip", False):
            expected_ip = getattr(args, "expected_exit_ip", None) or pinned.ip
            verify_result = verify_pinned_exit_ip(
                expected_ip,
                timeout=float(getattr(args, "verify_timeout", 10.0)),
            )
            if not verify_result["ok"]:
                logger.log(
                    "ERROR: EXIT-IP VERIFY FAILED "
                    f"expected={expected_ip} "
                    f"observed={verify_result['observed_ip']} "
                    f"detail={verify_result['detail']}; "
                    "FAIL-CLOSED: PINNED NOT SWITCHED, OLD CONFIG PRESERVED"
                )
                raise HarvestError(
                    "exit-IP verification failed (fail-closed): "
                    f"{verify_result['detail']}; pinned not switched, "
                    "old config preserved"
                )
            logger.log(f"exit-IP verified: {verify_result['observed_ip']} "
                       "matches pinned node")

        config_text = render_gateway_config(
            country=args.country, main=main, backup=backup, pinned=pinned,
            ss_port=args.ss_port, pin_port=args.pin_port,
            ss_password=ss_password, pin_password=pin_password,
            skip_openvpn=args.skip_openvpn_test,
        )
        method = validate_gateway_structure(config_text, ss_port=args.ss_port, pin_port=args.pin_port)
        if validate_with_mihomo(args.mihomo, config_text, workdir, logger):
            method += " + mihomo -t"
        logger.log(f"new config validated ({method}); pool main={len(main)} backup={len(backup)}")

        # Data-plane hot reload: validate first (above), keep the
        # previous config as config.yaml.bak (0600), then atomically
        # replace. Any failure below rolls back to the previous
        # config. Not end-to-end tested in this environment.
        old_config = config_path.read_bytes() if config_path.exists() else None
        if old_config is not None:
            atomic_write(
                workdir / "config.yaml.bak",
                old_config.decode("utf-8", errors="replace"),
            )
        atomic_write(config_path, config_text)
        restarted = False
        if args.no_restart:
            logger.log("--no-restart: config written, service not restarted")
        else:
            systemctl = shutil.which("systemctl")
            try:
                if not systemctl:
                    raise HarvestError("systemctl not found; cannot restart service")
                proc = subprocess.run(
                    [systemctl, "restart", args.service],
                    capture_output=True, text=True, timeout=60,
                )
                if proc.returncode != 0:
                    raise HarvestError(
                        f"systemctl restart {args.service} failed: "
                        f"{(proc.stdout + proc.stderr).strip()[-1000:]}"
                    )
                restarted = True
                logger.log(f"service {args.service} restarted")
            except (HarvestError, subprocess.TimeoutExpired, OSError) as exc:
                # Roll back to the previous config and try to restore service.
                if old_config is None:
                    config_path.unlink(missing_ok=True)
                else:
                    atomic_write(config_path, old_config.decode("utf-8", errors="replace"))
                logger.log(f"ERROR: restart failed, rolled back previous config: {exc}")
                if systemctl and old_config is not None:
                    subprocess.run([systemctl, "restart", args.service],
                                   capture_output=True, text=True, timeout=60)
                raise HarvestError(f"service restart failed, config rolled back: {exc}") from exc
    except HarvestError:
        persist_counts_state()
        raise

    client_path = workdir / "client.yaml"
    client_pinned_path = workdir / "client-pinned.yaml"
    atomic_write(client_path, render_client_config(
        label=f"{args.country}家宽自动入口", public_host=args.public_host,
        port=args.ss_port, password=ss_password))
    atomic_write(client_pinned_path, render_client_config(
        label=f"{args.country}家宽钉死入口", public_host=args.public_host,
        port=args.pin_port, password=pin_password))
    now_iso = datetime.now(timezone.utc).isoformat(timespec="seconds")
    prev_groups = (watchdog_state or {}).get("group_last_available") or {}

    def group_available(pool: list[Candidate]) -> bool:
        if args.skip_openvpn_test:
            return bool(pool)  # presence only; TCP check unreliable
        return any(c.alive is True for c in pool)

    watchdog_state = {
        "enabled": bool(getattr(args, "watchdog", False)),
        "last_decision": watchdog_decision_result,
        "group_last_available": {
            GROUP_MAIN: now_iso if group_available(main) else prev_groups.get(GROUP_MAIN),
            GROUP_BACKUP: now_iso if group_available(backup) else prev_groups.get(GROUP_BACKUP),
        },
        "config_updated_at": now_iso,
        "recovery_seconds": recovery_seconds,
    }
    atomic_write(
        state_path,
        json.dumps(build_state(
            state, candidates, args.country, pinned_record,
            recovery_seconds=recovery_seconds,
            watchdog=watchdog_state,
            verify_exit_ip=verify_result,
            risk_scoring=risk_enabled,
        ), ensure_ascii=False, indent=2, sort_keys=True) + "\n",
    )
    logger.log(f"done: main={len(main)} backup={len(backup)} pinned={pinned.key} "
               f"restarted={restarted} quality=unknown"
               + (" 未实测(--skip-openvpn-test)" if args.skip_openvpn_test else ""))

    return {
        "country": args.country,
        "tested_mode": "skip-openvpn-test (未实测, TCP only)" if args.skip_openvpn_test else "openvpn",
        "stats": stats,
        "shortlisted": len(shortlist),
        "alive_or_reachable": alive_n,
        "untested": untested_n,
        "main": [c.node_name(args.country) for c in main],
        "backup": [c.node_name(args.country) for c in backup],
        "backup_public_vpn": sum(1 for c in backup if c.public_vpn),
        "pinned": {
            "key": pinned.key, "hostname": pinned.hostname,
            "name": pinned.node_name(args.country),
            "switched": switched, "reason": reason or None,
        },
        "quality": "unknown",
        "liveness_basis": (
            "official-list-presence-only" if args.skip_openvpn_test
            else "openvpn-handshake"
        ),
        "tcp_check_unreliable": bool(args.skip_openvpn_test),
        "recovery_seconds": recovery_seconds,
        "watchdog": {
            "enabled": bool(getattr(args, "watchdog", False)),
            "decision": watchdog_decision_result,
            "state": watchdog_state,
        },
        "verify_exit_ip": verify_result or {"enabled": False},
        "risk_scoring": "enabled" if risk_enabled else "disabled",
        "pinned_risk_score": pinned.risk_score if risk_enabled else None,
        "data_plane": {
            "validation": method,
            "atomic_replace": True,
            "rollback_on_failure": True,
            "backup_config": str(workdir / "config.yaml.bak"),
            "end_to_end_tested": False,
            "note": "validated-then-atomic-replace with rollback; "
                    "hot reload not end-to-end tested here (未端到端实测)",
        },
        "validation": method,
        "restarted": restarted,
        "files": {
            "config": str(config_path),
            "config_backup": str(workdir / "config.yaml.bak"),
            "client": str(client_path),
            "client_pinned": str(client_pinned_path),
            "state": str(state_path),
            "log": str(workdir / "harvest.log"),
            "sspass": str(workdir / "sspass.txt"),
            "sspass_pinned": str(workdir / "sspass-pinned.txt"),
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.self_test:
        self_test()
        return 0
    validate_args(args, parser)
    try:
        summary = harvest(args)
    except HarvestError as exc:
        print(f"harvest failed: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
