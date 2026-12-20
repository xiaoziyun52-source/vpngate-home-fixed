#!/usr/bin/env python3
"""Run every offline test in tests/ and summarise PASS / FAIL / SKIP.

Each test_*.py is an independent script (stdlib only, no pytest
assumption, no network). A test reports tolerated gaps (e.g. a script
that has not landed yet) as `SKIP: ...` lines and still exits 0;
run_all surfaces those lines so a skip is never mistaken for a pass.

Usage: python3 tests/run_all.py
Exit code: 0 when no test failed, 1 otherwise.
"""
from __future__ import annotations

import pathlib
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent


def main() -> int:
    tests = sorted(HERE.glob("test_*.py"))
    if not tests:
        print("run_all: no test_*.py found")
        return 1

    passed: list[str] = []
    failed: list[str] = []
    skipped_items: list[str] = []

    for test in tests:
        print(f"=== {test.name} ===")
        try:
            proc = subprocess.run(
                [sys.executable, str(test)],
                capture_output=True, text=True, timeout=300,
                cwd=str(HERE.parent),
            )
        except subprocess.TimeoutExpired:
            failed.append(test.name)
            print(f"FAIL: {test.name} timed out after 300s")
            continue
        output = (proc.stdout or "") + (proc.stderr or "")
        print(output.rstrip())
        for line in output.splitlines():
            if line.startswith("SKIP:"):
                skipped_items.append(f"{test.name}: {line[5:].strip()}")
        if proc.returncode == 0:
            passed.append(test.name)
        else:
            failed.append(test.name)
            print(f"FAIL: {test.name} exited {proc.returncode}")

    print("=== summary ===")
    print(f"passed: {len(passed)}/{len(tests)} "
          f"({', '.join(passed) if passed else 'none'})")
    print(f"failed: {len(failed)}"
          + (f" ({', '.join(failed)})" if failed else ""))
    print(f"skipped items: {len(skipped_items)}")
    for item in skipped_items:
        print(f"  SKIP: {item}")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
