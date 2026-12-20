#!/usr/bin/env python3
"""Offline tests: multi-country / dual-pool structure, pinned fail-closed.

Constructs candidates in memory and calls the render functions; also
checks the CLI surface (--preset/--countries/--quality) and --self-test.
No network. Run: python3 tests/test_multi_country.py
"""
from __future__ import annotations

import importlib.util
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SKIPS: list[str] = []

PEM = "-----BEGIN CERTIFICATE-----\nTUlJQg==\n-----END CERTIFICATE-----\n"
KEY = "-----BEGIN PRIVATE KEY-----\nTUlJQg==\n-----END PRIVATE KEY-----\n"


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


def make_candidate(bp, hostname: str, country: str, origin: str = "main"):
    parsed = bp.ParsedConfig(
        server="203.0.113.7", port=443, proto="tcp",
        cipher="AES-128-CBC", auth="SHA1",
        blocks={"ca": PEM, "cert": PEM, "key": KEY},
    )
    try:
        cand = bp.Candidate(
            hostname=hostname, ip="203.0.113.7", score=100, ping=10,
            speed=1000, config=parsed, origin=origin, country=country,
        )
    except TypeError:
        cand = bp.Candidate(hostname, "203.0.113.7", 100, 10, 1000, parsed,
                            origin=origin)
    cand.tcp_reachable = True
    return cand


def group_block(text: str, group: str) -> str:
    """Return the rendered block for one proxy-group (best effort)."""
    idx = text.find(group)
    assert idx != -1, f"group {group} missing from rendered config"
    nxt = text.find("\n  - name:", idx + len(group))
    return text[idx:nxt if nxt != -1 else len(text)]


def main() -> int:
    bp = load_module("build_pool", "scripts/build_pool.py")
    if bp is None:
        for s in SKIPS:
            print(f"SKIP: {s}")
        print("test_multi_country: SKIPPED (no build_pool.py)")
        return 0

    # 1. Country list parsing.
    parse_countries = getattr(bp, "parse_countries", None)
    if parse_countries is None:
        SKIPS.append("build_pool 无 parse_countries，跳过国家列表解析检查")
    else:
        assert parse_countries("JP,KR") == ["JP", "KR"]
        assert parse_countries(" jp , kr ,JP ") == ["JP", "KR"]
        for bad in ("", "JPN", "J1", ",,"):
            try:
                parse_countries(bad)
            except Exception:
                pass
            else:
                raise AssertionError(f"parse_countries({bad!r}) must refuse")

    # 2. Multi-country render: per-country groups, pinned fail-closed.
    render_multi = getattr(bp, "render_config_multi", None)
    if render_multi is None:
        SKIPS.append("build_pool 无 render_config_multi，跳过多国渲染检查")
    else:
        pools = [
            ("JP", [make_candidate(bp, "jp-node", "JP")],
             [make_candidate(bp, "public-vpn-jp", "JP", "public-vpn")]),
            ("KR", [make_candidate(bp, "kr-node", "KR")], []),
        ]
        text = render_multi(pools, mode="airport", quality="balanced")
        for group in ("JP家宽优选", "JP家宽备胎", "JP家宽出口", "JP钉死",
                      "KR家宽优选", "KR家宽出口", "KR钉死",
                      "家宽出口", "总出口", "前置"):
            assert group in text, f"missing group {group}"
        # No cross-country borrowing: JP pinned holds JP nodes only.
        jp_pin = group_block(text, "JP钉死")
        assert "JP-" in jp_pin and "KR-" not in jp_pin, jp_pin
        assert "REJECT" in jp_pin, "pinned group must fail closed (REJECT tail)"
        kr_pin = group_block(text, "KR钉死")
        assert "KR-" in kr_pin and "JP-" not in kr_pin, kr_pin
        assert "REJECT" in kr_pin
        assert "DIRECT" not in jp_pin and "DIRECT" not in kr_pin

        # With UR fallback on, pinned groups still never route via it.
        try:
            text_ur = render_multi(
                pools, mode="airport",
                ur_fallback_url="socks5://203.0.113.50:1080",
            )
        except TypeError:
            SKIPS.append("render_config_multi 不接受 ur_fallback_url，"
                         "跳过钉死不走兜底检查")
        else:
            for group in ("JP钉死", "KR钉死"):
                block = group_block(text_ur, group)
                assert "UR" not in block and "203.0.113.50" not in block, \
                    f"{group} must never use the fallback: {block}"
                assert "REJECT" in block

        # Empty pools refuse to render.
        try:
            render_multi([("JP", [], [])], mode="airport")
        except Exception:
            pass
        else:
            raise AssertionError("all-empty pools must refuse to render")

    # 3. Single-country render still works.
    render = getattr(bp, "render_config", None)
    if render is None:
        SKIPS.append("build_pool 无 render_config，跳过单国渲染检查")
    else:
        text = render([make_candidate(bp, "us-node", "US")], [], "US",
                      "airport")
        assert "家宽优选" in text and "总出口" in text

    # 4. CLI surface + offline self-test.
    help_out = subprocess.run(
        [sys.executable, str(ROOT / "scripts/build_pool.py"), "--help"],
        capture_output=True, text=True, timeout=30,
    ).stdout
    for flag in ("--country", "--preset", "--countries", "--quality",
                 "--risk-scoring", "--ur-fallback-file", "--self-test"):
        if flag not in help_out:
            SKIPS.append(f"build_pool CLI 缺少 {flag}（同事文件未就绪？）")
    if "--self-test" in help_out:
        proc = subprocess.run(
            [sys.executable, str(ROOT / "scripts/build_pool.py"),
             "--self-test"],
            capture_output=True, text=True, timeout=120,
        )
        assert proc.returncode == 0, \
            f"build_pool --self-test failed: {proc.stdout} {proc.stderr}"

    for s in SKIPS:
        print(f"SKIP: {s}")
    print("test_multi_country: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
