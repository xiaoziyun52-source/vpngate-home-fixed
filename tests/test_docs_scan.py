#!/usr/bin/env python3
"""Offline tests: documentation claims scan + plaintext URL scan.

1. Exaggerated-claim phrases must not appear in the user-facing docs.
2. Plaintext http:// URLs must not appear in docs/templates/scripts,
   except the itemised allowlist below:
   a. Loopback URLs (http://127.0.0.1 / http://localhost): the local
      console, the loopback Clash API and container health checks.
      Loopback plaintext never leaves the machine.
   b. The output-safety guard itself (`if "http://" in lowered:`),
      which exists to reject plaintext URLs in generated configs.
   c. Rejection fixtures inside self-test functions of scripts/*.py:
      literals that the self-test feeds to validators expecting refusal
      (plaintext list URL, redirect downgrade, plaintext risk endpoint,
      non-loopback clash API, plaintext fallback URL, foreign API URL).
      These are test inputs, never fetched.
   tests/ itself is excluded: it necessarily contains the banned
   phrases and plaintext literals as scan patterns / refusal inputs.

Run: python3 tests/test_docs_scan.py
"""
from __future__ import annotations

import ast
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parent.parent
SKIPS: list[str] = []

BANNED_PHRASES = ["不断线", "长期可用", "干净家宽", "风控认不出", "整链已跑通"]
CLAIM_DOCS = ["README.md", "SKILL.md", "SECURITY.md",
              "MOBILE.md", "CHANGELOG.md", "examples/README.md"]

LOOPBACK_RE = re.compile(r"http://(127\.0\.0\.1|localhost)([:/\"'\s]|$)")
HTTP_RE = re.compile(r"http://[^\s\"'\)\]]*")


def self_test_line_ranges(path: pathlib.Path) -> list[tuple[int, int]]:
    """Line ranges of self-test functions in a Python script."""
    try:
        tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"))
    except SyntaxError:
        return []
    ranges = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if "self_test" in node.name or node.name.startswith("test_"):
                ranges.append((node.lineno, node.end_lineno or node.lineno))
    return ranges


def scan_http(path: pathlib.Path) -> list[str]:
    rel = path.relative_to(ROOT).as_posix()
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    ranges = self_test_line_ranges(path) if path.suffix == ".py" else []
    problems = []
    for lineno, line in enumerate(lines, start=1):
        for match in HTTP_RE.finditer(line):
            url = match.group(0)
            if LOOPBACK_RE.match(url):
                continue  # allowlist (a): loopback console/api/healthcheck
            if '"http://" in lowered' in line or "'http://' in lowered" in line:
                continue  # allowlist (b): the rejection guard itself
            if any(start <= lineno <= end for start, end in ranges):
                continue  # allowlist (c): self-test rejection fixture
            problems.append(f"{rel}:{lineno}: {url} :: {line.strip()[:100]}")
    return problems


def main() -> int:
    # 1. Exaggerated claims.
    for rel in CLAIM_DOCS:
        path = ROOT / rel
        if not path.exists():
            SKIPS.append(f"{rel} 不存在，跳过话术扫描")
            continue
        text = path.read_text(encoding="utf-8")
        for phrase in BANNED_PHRASES:
            assert phrase not in text, \
                f"{rel} contains banned exaggerated phrase: {phrase}"

    # Required honesty markers: unknown IP status + untested disclosure.
    for rel, markers in (
        ("README.md", ["unknown", "未做端到端实测", "SECURITY.md"]),
        ("SKILL.md", ["unknown", "未做端到端实测", "fail-closed"]),
        ("SECURITY.md", ["unknown", "0600", "127.0.0.1"]),
    ):
        path = ROOT / rel
        if not path.exists():
            continue
        text = path.read_text(encoding="utf-8")
        for marker in markers:
            assert marker in text, f"{rel} missing required marker: {marker}"

    # 2. Plaintext URL scan over docs, templates and scripts.
    targets: list[pathlib.Path] = []
    for pattern in ("*.md", "LICENSE", "examples/README.md",
                    "templates/*", "scripts/*.py", "scripts/*.sh"):
        targets.extend(p for p in ROOT.glob(pattern) if p.is_file())
    problems: list[str] = []
    for path in sorted(set(targets)):
        problems.extend(scan_http(path))
    assert not problems, \
        "plaintext http:// outside allowlist:\n" + "\n".join(problems)

    for s in SKIPS:
        print(f"SKIP: {s}")
    print(f"test_docs_scan: PASS ({len(set(targets))} files scanned)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
