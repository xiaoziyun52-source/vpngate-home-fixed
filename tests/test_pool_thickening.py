#!/usr/bin/env python3
"""Pool thickening + presets/quality: backup promotion, min-score relax, udp fallback, quality ordering."""
from __future__ import annotations
import importlib.util, pathlib, sys
ROOT = pathlib.Path(__file__).resolve().parent.parent
def load(name, rel):
    spec = importlib.util.spec_from_file_location(name, ROOT/rel)
    mod = importlib.util.module_from_spec(spec); sys.modules[name]=mod
    spec.loader.exec_module(mod); return mod
PEM="-----BEGIN CERTIFICATE-----\nTUlJQg==\n-----END CERTIFICATE-----\n"
KEY="-----BEGIN PRIVATE KEY-----\nTUlJQg==\n-----END PRIVATE KEY-----\n"

bp = load("bp_pool", "scripts/build_pool.py")
def cand(host, proto="tcp", score=100, ping=10, speed=1000, origin="main", risk=None):
    c = bp.Candidate(hostname=host, ip="203.0.113.7", score=score, ping=ping, speed=speed,
        config=bp.ParsedConfig(server="203.0.113.7", port=443, proto=proto, cipher="", auth="", blocks={}),
        origin=origin, country="JP", risk_score=risk)
    c.tcp_reachable = True; return c
# thin main -> backup promoted to min_main, degraded reason recorded
main, backup, info = bp.select_pools_report([cand("a")], [cand("public-vpn-1", origin="public-vpn"), cand("public-vpn-2", origin="public-vpn")],
    top_n=6, min_main=3, tcp_only=True, timeout=0.01)
assert len(main) == 3 and info["promoted_from_backup"] == 2 and info["degraded"]
# min-score floor relaxed when it would starve the pool
main, backup, info = bp.select_pools_report([cand("a", score=10), cand("b", score=20), cand("c", score=30)], [],
    top_n=6, min_main=3, tcp_only=True, timeout=0.01, min_score=1000)
assert len(main) == 3 and any("min_score_relaxed" in r for r in info["reasons"])
# udp fallback reason only when not tcp_only; worker forces tcp_only
main, backup, info = bp.select_pools_report([cand("a"), cand("u1", proto="udp"), cand("u2", proto="udp")], [],
    top_n=6, min_main=3, tcp_only=False, timeout=0.01)
assert any("udp_fallback" in r for r in info["reasons"])
assert bp.effective_tcp_only("worker", False) is True and bp.effective_tcp_only("airport", False) is False
# quality ordering: fast by speed, clean by risk, balanced by score; tcp always before udp
pool = [cand("slow", speed=10, score=999), cand("fast", speed=9999, score=1), cand("udp", proto="udp", speed=99999)]
assert sorted(pool, key=lambda c: bp.rank_key(c, "fast"))[0].hostname == "fast"
assert sorted(pool, key=lambda c: bp.rank_key(c, "balanced"))[0].hostname == "slow"
risky = [cand("hi", risk=90.0), cand("lo", risk=1.0)]
assert sorted(risky, key=lambda c: bp.rank_key(c, "clean", risk_scoring=True))[0].hostname == "lo"
print("test_pool_thickening: PASS")
