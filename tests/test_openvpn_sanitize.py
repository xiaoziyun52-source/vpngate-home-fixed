#!/usr/bin/env python3
"""Offline tests: malicious OpenVPN configs are allowlist-cleaned.

Calls build_pool.parse_openvpn_config / render functions directly.
No network. Run: python3 tests/test_openvpn_sanitize.py
"""
from __future__ import annotations

import importlib.util
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SKIPS: list[str] = []


def load_module(name: str, rel: str):
    path = ROOT / rel
    if not path.exists():
        SKIPS.append(f"{rel} 不存在，跳过依赖它的检查")
        return None
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


PEM = "-----BEGIN CERTIFICATE-----\nTUlJQg==\n-----END CERTIFICATE-----"
KEY = "-----BEGIN PRIVATE KEY-----\nTUlJQg==\n-----END PRIVATE KEY-----"

DANGEROUS = [
    "script-security", "up /tmp", "down /tmp", "plugin", "management",
    "redirect-gateway", "client-connect", "learn-address", "iproute",
    "route-up", "auth-user-pass", "/tmp/pwn",
]


def evil_config() -> str:
    return "\n".join([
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
        "route-up /tmp/pwn.sh",
        "auth-user-pass /etc/passwd",
        "setenv FOO bar",
        "<ca>", PEM, "</ca>",
        "<cert>", PEM, "</cert>",
        "<key>", KEY, "</key>",
        "<extra>", "script-security 2", "up /tmp/pwn.sh", "</extra>",
    ])


def main() -> int:
    bp = load_module("build_pool", "scripts/build_pool.py")
    if bp is None:
        for s in SKIPS:
            print(f"SKIP: {s}")
        print("test_openvpn_sanitize: SKIPPED (no build_pool.py)")
        return 0

    parse = bp.parse_openvpn_config

    # 1. Malicious config: allowlisted fields survive, dangerous ones drop.
    parsed = parse(evil_config())
    assert parsed is not None, "evil config should still parse after cleaning"
    assert parsed.server == "203.0.113.7" and parsed.port == 443, parsed
    assert parsed.proto == "tcp" and parsed.cipher == "AES-128-CBC", parsed
    blob = repr(parsed).lower()
    for token in DANGEROUS:
        assert token not in blob, f"dangerous token survived cleaning: {token}"

    # 2. Structurally invalid configs are rejected outright.
    assert parse("remote 203.0.113.7 443\n") is None, "no CA must reject"
    bad_pem = evil_config().replace("TUlJQg==", "not base64!!", 1)
    assert parse(bad_pem) is None, "bad PEM body must reject"
    no_key = evil_config().replace(f"<key>\n{KEY}\n</key>\n", "")
    assert parse(no_key) is None, "cert without key must reject"
    assert parse("") is None
    assert parse("script-security 2\nup /tmp/pwn.sh\n") is None

    # 3. Rendered output carries no dangerous directive (when render exists).
    render = getattr(bp, "render_config", None)
    cand_cls = getattr(bp, "Candidate", None)
    if render is None or cand_cls is None:
        SKIPS.append("build_pool 无 render_config/Candidate，跳过渲染清洗检查")
    else:
        try:
            cand = cand_cls(
                hostname="evil-node", ip="203.0.113.7", score=100, ping=10,
                speed=1000, config=parsed, origin="main",
            )
        except TypeError:
            cand = cand_cls("evil-node", "203.0.113.7", 100, 10, 1000, parsed)
        cand.tcp_reachable = True
        text = render([cand], [], "US", "airport")
        lowered = text.lower()
        for token in DANGEROUS:
            assert token not in lowered, f"dangerous token in output: {token}"
        assert "__YOUR_AIRPORT_SUBSCRIPTION_URL__" in text, \
            "airport output must keep subscription placeholder only"

    # 4. harvest.py parser, if present, cleans the same way.
    hv = load_module("harvest", "scripts/harvest.py")
    if hv is not None and hasattr(hv, "parse_openvpn_config"):
        hp = hv.parse_openvpn_config(evil_config())
        assert hp is not None and hp.server == "203.0.113.7"
        hblob = repr(hp).lower()
        for token in DANGEROUS:
            assert token not in hblob, f"harvest kept dangerous token: {token}"
    elif hv is not None:
        SKIPS.append("harvest.py 无 parse_openvpn_config，跳过其清洗检查")

    for s in SKIPS:
        print(f"SKIP: {s}")
    print("test_openvpn_sanitize: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
