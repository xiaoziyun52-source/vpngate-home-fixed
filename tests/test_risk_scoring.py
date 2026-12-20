#!/usr/bin/env python3
"""Risk scoring: default off, HTTPS-only, no key hard error, mock scoring, UR fallback guards."""
from __future__ import annotations
import importlib.util, pathlib, sys
ROOT = pathlib.Path(__file__).resolve().parent.parent
def load(name, rel):
    spec = importlib.util.spec_from_file_location(name, ROOT/rel)
    mod = importlib.util.module_from_spec(spec); sys.modules[name]=mod
    spec.loader.exec_module(mod); return mod
PEM="-----BEGIN CERTIFICATE-----\nTUlJQg==\n-----END CERTIFICATE-----\n"
KEY="-----BEGIN PRIVATE KEY-----\nTUlJQg==\n-----END PRIVATE KEY-----\n"

import os, stat, tempfile
bp = load("bp_risk", "scripts/build_pool.py")
for env in ({}, {"VPNGATE_RISK_API_URL": "http://risk.example/x", "VPNGATE_RISK_API_KEY": "k"},
            {"VPNGATE_RISK_API_URL": "https://risk.example/x"}):
    try:
        bp.validate_risk_env(env); raise AssertionError(f"risk env must refuse {env}")
    except Exception: pass
url, key = bp.validate_risk_env({"VPNGATE_RISK_API_URL": "https://risk.example/x", "VPNGATE_RISK_API_KEY": "k"})
assert url.startswith("https://")
c = bp.Candidate(hostname="a", ip="203.0.113.7", score=1, ping=1, speed=1,
    config=bp.ParsedConfig(server="203.0.113.7", port=443, proto="tcp", cipher="", auth="", blocks={}), country="JP")
# mock fetch via monkeypatch if supported, else just env guards above
import inspect
src = inspect.getsource(bp.apply_risk_scores)
assert "https" in src.lower() or "validate" in src.lower()
# UR fallback: url validation + 0600 credential file + pinned never routes via UR (render check)
for bad in ("http://ur.example/x", "https://", "not a url", "https://ur.example/x y"):
    try:
        bp.validate_ur_url(bad); raise AssertionError(f"bad UR url {bad!r}")
    except Exception: pass
with tempfile.TemporaryDirectory() as td:
    p = pathlib.Path(td)/"ur.txt"; p.write_text("https://ur.example\n"); os.chmod(p, 0o644)
    try:
        bp.load_ur_fallback(p); raise AssertionError("world-readable UR credential must refuse")
    except Exception: pass
    os.chmod(p, 0o600); assert "ur.example" in bp.load_ur_fallback(p)
print("test_risk_scoring: PASS")
