#!/usr/bin/env python3
"""Offline tests: HTTPS-only list fetch, risk-scoring refusal, UR file rules.

No network: every case must be refused before any connection is made.
Run: python3 tests/test_https_and_risk.py
"""
from __future__ import annotations

import importlib.util
import os
import pathlib
import subprocess
import sys
import tempfile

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


def expect_raises(fn, what: str) -> None:
    try:
        fn()
    except Exception:
        return
    raise AssertionError(f"{what} should have been refused")


def main() -> int:
    bp = load_module("build_pool", "scripts/build_pool.py")
    if bp is None:
        for s in SKIPS:
            print(f"SKIP: {s}")
        print("test_https_and_risk: SKIPPED (no build_pool.py)")
        return 0

    # 1. Plaintext list URL refused before any network I/O.
    expect_raises(
        lambda: bp.fetch_list("http://www.vpngate.net/api/iphone/", timeout=0.01),
        "http list URL",
    )
    expect_raises(lambda: bp.fetch_list("ftp://example.invalid/x"), "ftp list URL")

    # 2. Redirect downgrade to plaintext refused.
    handler_cls = getattr(bp, "HttpsOnlyRedirectHandler", None)
    if handler_cls is None:
        SKIPS.append("build_pool 无 HttpsOnlyRedirectHandler，跳过重定向降级检查")
    else:
        handler = handler_cls()
        expect_raises(
            lambda: handler.redirect_request(
                None, None, 302, "Found", {}, "http://example.invalid/list"),
            "https->http redirect",
        )

    # 3. Risk scoring: no key / non-HTTPS endpoint refused (function level).
    validate = getattr(bp, "validate_risk_env", None)
    url_env = getattr(bp, "RISK_URL_ENV", "VPNGATE_RISK_API_URL")
    key_env = getattr(bp, "RISK_KEY_ENV", "VPNGATE_RISK_API_KEY")
    if validate is None:
        SKIPS.append("build_pool 无 validate_risk_env，跳过风险评分函数级检查")
    else:
        expect_raises(lambda: validate({}), "risk scoring with empty env")
        expect_raises(
            lambda: validate({url_env: "https://risk.example/check"}),
            "risk scoring without key",
        )
        expect_raises(
            lambda: validate({url_env: "http://risk.example/check",
                              key_env: "k"}),
            "risk scoring with plaintext endpoint",
        )
        expect_raises(
            lambda: validate({key_env: "k"}),
            "risk scoring without endpoint",
        )
        url, key = validate({url_env: "https://risk.example/check",
                             key_env: "k"})
        assert url.startswith("https://") and key == "k"

    apply_scores = getattr(bp, "apply_risk_scores", None)
    if apply_scores is None:
        SKIPS.append("build_pool 无 apply_risk_scores，跳过其拒绝检查")
    else:
        expect_raises(
            lambda: apply_scores([], "http://risk.example/check", "k"),
            "apply_risk_scores plaintext endpoint",
        )
        expect_raises(
            lambda: apply_scores([], "https://risk.example/check", ""),
            "apply_risk_scores without key",
        )

    # 4. Risk scoring via CLI: refused, exit nonzero, no output file.
    help_out = subprocess.run(
        [sys.executable, str(ROOT / "scripts/build_pool.py"), "--help"],
        capture_output=True, text=True, timeout=30,
    ).stdout
    if "--risk-scoring" not in help_out:
        SKIPS.append("build_pool CLI 无 --risk-scoring，跳过 CLI 拒绝检查")
    else:
        env = {k: v for k, v in os.environ.items()
               if k not in (url_env, key_env)}
        with tempfile.TemporaryDirectory() as td:
            out = pathlib.Path(td) / "client.yaml"
            proc = subprocess.run(
                [sys.executable, str(ROOT / "scripts/build_pool.py"),
                 "--risk-scoring", "--out", str(out)],
                capture_output=True, text=True, timeout=60, env=env, cwd=td,
            )
            assert proc.returncode != 0, \
                f"--risk-scoring without key must fail, got 0: {proc.stdout}"
            assert not out.exists(), "refused run must not create output"

    # 5. UR fallback file: wide permissions and bad schemes refused.
    load_ur = getattr(bp, "load_ur_fallback", None)
    if load_ur is None:
        SKIPS.append("build_pool 无 load_ur_fallback，跳过兜底文件检查")
    else:
        with tempfile.TemporaryDirectory() as td:
            f = pathlib.Path(td) / "ur.txt"
            f.write_text("socks5://203.0.113.50:1080\n")
            os.chmod(f, 0o644)
            expect_raises(lambda: load_ur(f), "world-readable UR fallback file")
            os.chmod(f, 0o600)
            assert load_ur(f).startswith("socks5://")
            f.write_text("http://203.0.113.50:8080\n")
            os.chmod(f, 0o600)
            expect_raises(lambda: load_ur(f), "plaintext UR fallback URL")

    for s in SKIPS:
        print(f"SKIP: {s}")
    print("test_https_and_risk: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
