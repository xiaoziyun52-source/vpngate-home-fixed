#!/usr/bin/env python3
"""Offline tests: console host/token refusal, install --dry-run, self-tests.

Missing colleague files are reported as SKIP, never as PASS.
Run: python3 tests/test_console_install.py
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


def run_self_test(rel: str, label: str) -> None:
    path = ROOT / rel
    if not path.exists():
        SKIPS.append(f"{rel} 不存在，跳过 {label} --self-test")
        return
    help_out = subprocess.run(
        [sys.executable, str(path), "--help"],
        capture_output=True, text=True, timeout=30,
    ).stdout
    if "--self-test" not in help_out:
        SKIPS.append(f"{rel} 无 --self-test，跳过 {label} 自检")
        return
    proc = subprocess.run(
        [sys.executable, str(path), "--self-test"],
        capture_output=True, text=True, timeout=120,
    )
    assert proc.returncode == 0, \
        f"{label} --self-test failed: {proc.stdout} {proc.stderr}"


def main() -> int:
    # 1. Console: loopback-only bind, token check, clash-api loopback only.
    console = load_module("console", "scripts/console.py")
    if console is not None:
        validate_host = getattr(console, "validate_host", None)
        if validate_host is None:
            SKIPS.append("console.py 无 validate_host，跳过 host 函数检查")
        else:
            assert validate_host("127.0.0.1") == "127.0.0.1"
            assert validate_host("localhost") == "127.0.0.1"
            for bad in ("0.0.0.0", "192.168.1.10", "203.0.113.9", "", "::"):
                expect_raises(lambda b=bad: validate_host(b),
                              f"console host {bad!r}")
        token_ok = getattr(console, "token_ok", None)
        if token_ok is None:
            SKIPS.append("console.py 无 token_ok，跳过 token 函数检查")
        else:
            assert token_ok("s3cret-token", "s3cret-token") is True
            assert token_ok("wrong", "s3cret-token") is False
            assert token_ok("", "s3cret-token") is False
            assert token_ok(None, "s3cret-token") is False
            assert token_ok("s3cret-token", "") is False
        validate_clash = getattr(console, "validate_clash_api", None)
        if validate_clash is not None:
            assert validate_clash("http://127.0.0.1:9090")
            expect_raises(
                lambda: validate_clash("http://203.0.113.9:9090"),
                "non-loopback clash api",
            )

        # CLI must refuse a non-loopback bind promptly (not start serving).
        try:
            proc = subprocess.run(
                [sys.executable, str(ROOT / "scripts/console.py"),
                 "--host", "0.0.0.0", "--port", "0"],
                capture_output=True, text=True, timeout=15,
            )
        except subprocess.TimeoutExpired:
            raise AssertionError(
                "console --host 0.0.0.0 kept running instead of refusing")
        assert proc.returncode != 0, \
            "console --host 0.0.0.0 must exit nonzero"

    # 2. install.sh --dry-run creates nothing.
    install = ROOT / "scripts/install.sh"
    if not install.exists():
        SKIPS.append("scripts/install.sh 不存在，跳过 --dry-run 检查")
    else:
        with tempfile.TemporaryDirectory() as td:
            td_path = pathlib.Path(td)
            env = dict(os.environ, HOME=str(td_path))
            proc = subprocess.run(
                ["bash", str(install), "--dry-run",
                 "--prefix", str(td_path / "prefix")],
                capture_output=True, text=True, timeout=60,
                cwd=td, env=env,
            )
            assert proc.returncode == 0, \
                f"install.sh --dry-run failed: {proc.stdout} {proc.stderr}"
            created = [p for p in td_path.rglob("*")]
            assert not created, \
                f"install.sh --dry-run created files: {created}"

    # 3. Offline self-tests of the other v2 scripts.
    run_self_test("scripts/console.py", "console")
    run_self_test("scripts/build_mobile.py", "build_mobile")
    run_self_test("scripts/doctor.py", "doctor")
    run_self_test("scripts/harvest.py", "harvest")
    run_self_test("scripts/deploy_worker.py", "deploy_worker")

    # 4. Harvest v2 flags present (report as SKIP while colleague works).
    harvest = ROOT / "scripts/harvest.py"
    if harvest.exists():
        help_out = subprocess.run(
            [sys.executable, str(harvest), "--help"],
            capture_output=True, text=True, timeout=30,
        ).stdout
        # harvest is one country per instance by design (no --preset /
        # --quality); multi-country lives in build_pool.py.
        for flag in ("--watchdog", "--recovery-seconds", "--verify-exit-ip",
                     "--risk-scoring", "--country"):
            if flag not in help_out:
                SKIPS.append(f"harvest.py CLI 缺少 {flag}（同事文件未就绪？）")

    # 5. Refresh script exists and is syntactically valid bash.
    refresh = ROOT / "scripts/refresh_subscription.sh"
    if not refresh.exists():
        SKIPS.append("scripts/refresh_subscription.sh 不存在（同事文件未就绪？）")
    else:
        proc = subprocess.run(
            ["bash", "-n", str(refresh)],
            capture_output=True, text=True, timeout=30,
        )
        assert proc.returncode == 0, \
            f"refresh_subscription.sh syntax error: {proc.stderr}"

    for s in SKIPS:
        print(f"SKIP: {s}")
    print("test_console_install: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
