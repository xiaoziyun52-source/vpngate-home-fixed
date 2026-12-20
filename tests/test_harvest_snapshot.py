#!/usr/bin/env python3
"""Harvest snapshot/state: load_state corruption refusal, build_state counts/prune, atomic 0600."""
from __future__ import annotations
import importlib.util, pathlib, sys
ROOT = pathlib.Path(__file__).resolve().parent.parent
def load(name, rel):
    spec = importlib.util.spec_from_file_location(name, ROOT/rel)
    mod = importlib.util.module_from_spec(spec); sys.modules[name]=mod
    spec.loader.exec_module(mod); return mod
PEM="-----BEGIN CERTIFICATE-----\nTUlJQg==\n-----END CERTIFICATE-----\n"
KEY="-----BEGIN PRIVATE KEY-----\nTUlJQg==\n-----END PRIVATE KEY-----\n"

import json, os, stat, tempfile
hv = load("hv_snap", "scripts/harvest.py")
with tempfile.TemporaryDirectory() as td:
    td = pathlib.Path(td)
    assert hv.load_state(td/"missing.json")["pinned"] is None
    (td/"bad.json").write_text("{not json")
    try:
        hv.load_state(td/"bad.json"); raise AssertionError("corrupt state must raise")
    except hv.HarvestError: pass
    (td/"shape.json").write_text(json.dumps({"nodes": [1,2]}))
    try:
        hv.load_state(td/"shape.json"); raise AssertionError("bad shape must raise")
    except hv.HarvestError: pass
    out = td/"sub"/"config.yaml"; hv.atomic_write(out, "x: 1\n")
    assert stat.S_IMODE(out.stat().st_mode) == 0o600
    assert not list(out.parent.glob("*.tmp"))
    # password resolve: generate 0600, reuse, short provided refused
    log = hv.Logger()
    p1 = hv.resolve_password(td/"pw.txt", None, log)
    assert len(p1) >= 16 and stat.S_IMODE((td/"pw.txt").stat().st_mode) == 0o600
    assert hv.resolve_password(td/"pw.txt", None, log) == p1
    try:
        hv.resolve_password(td/"pw2.txt", "short", log); raise AssertionError("short pw")
    except hv.HarvestError: pass
cfg = hv.ParsedConfig(server="203.0.113.7", port=443, proto="tcp", cipher="AES-128-CBC", auth="SHA1", blocks={"ca":PEM,"cert":PEM,"key":KEY})
cand = hv.Candidate(hostname="vpn1", ip="203.0.113.7", score=10, ping=5, speed=100, config=cfg)
cand.tested = True; cand.alive = True
old = {"nodes": {"old:1/tcp": {"alive_count": 3, "last_seen": "2020-01-01T00:00:00+00:00"}}}
state = hv.build_state(old, [cand], "JP", {"key": cand.key})
assert state["quality"] == "unknown" and state["risk_scoring"] == "disabled"
assert state["nodes"][cand.key]["alive_count"] == 1
assert "old:1/tcp" not in state["nodes"]  # long-gone pruned
cand2 = hv.Candidate(hostname="vpn2", ip="203.0.113.8", score=10, ping=5, speed=100,
                     config=hv.ParsedConfig(server="203.0.113.8", port=443, proto="tcp", cipher="", auth="", blocks={}))
state2 = hv.build_state(state, [cand2], "JP", {"key": cand.key})
assert state2["nodes"][cand.key]["alive_count"] == 1  # untested does not move counts
print("test_harvest_snapshot: PASS")
