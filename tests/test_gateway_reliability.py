#!/usr/bin/env python3
"""Gateway reliability: pinned fail-closed, watchdog, exit-IP verify (mock), recovery params."""
from __future__ import annotations
import importlib.util, pathlib, sys
ROOT = pathlib.Path(__file__).resolve().parent.parent
def load(name, rel):
    spec = importlib.util.spec_from_file_location(name, ROOT/rel)
    mod = importlib.util.module_from_spec(spec); sys.modules[name]=mod
    spec.loader.exec_module(mod); return mod
PEM="-----BEGIN CERTIFICATE-----\nTUlJQg==\n-----END CERTIFICATE-----\n"
KEY="-----BEGIN PRIVATE KEY-----\nTUlJQg==\n-----END PRIVATE KEY-----\n"

hv = load("hv_gw", "scripts/harvest.py")
# pinned: keep when untested, switch when offline/dead, initial pick
assert hv.decide_pinned("a", {"a","b"}, {}, ["a","b"]) == ("a", False, "")
assert hv.decide_pinned("a", {"b"}, {}, ["b"])[0] == "b"
assert hv.decide_pinned("a", {"a","b"}, {"a": (False, True)}, ["b","a"])[0] == "b"
assert hv.decide_pinned("a", {"a","b"}, {"a": (None, False)}, ["b","a"])[0] == "a"
assert hv.decide_pinned(None, {"a"}, {}, ["a"])[1] is True
try:
    hv.decide_pinned("a", set(), {}, []); raise AssertionError("empty main must raise")
except ValueError: pass
# watchdog / recovery params
now = 1_000_000.0
d = hv.watchdog_decision(now=now, last_config_update=now-10, group_last_available={"g": now-5})
assert d["action"] == "none" and d["recovery_seconds"] == 60
d = hv.watchdog_decision(now=now, last_config_update=now-10, group_last_available={"g": now-120})
assert d["action"] == "reharvest" and d["stuck_groups"] == ["g"]
d = hv.watchdog_decision(now=now, last_config_update=now-10, group_last_available={"g": now-7200, "h": now-7200})
assert d["action"] == "rollback"
d = hv.watchdog_decision(now=now, last_config_update=None, group_last_available={"g": now-5})
assert d["action"] == "reharvest" and d["config_stale"]
d = hv.watchdog_decision(now=now, last_config_update=now-10, group_last_available={"g": None}, recovery_seconds=30, stale_after_seconds=600)
assert d["action"] == "reharvest" and d["recovery_seconds"] == 30
# exit-IP verify with mock fetcher; plaintext refused; mismatch fail-closed
ok = hv.verify_pinned_exit_ip("203.0.113.9", fetch_fn=lambda u,t: {"ip":"203.0.113.9"})
assert ok["ok"] and ok["action"] == "keep"
bad = hv.verify_pinned_exit_ip("203.0.113.9", fetch_fn=lambda u,t: {"ip":"198.51.100.2"})
assert not bad["ok"] and bad["action"] == "reject_no_switch"
err = hv.verify_pinned_exit_ip("203.0.113.9", fetch_fn=lambda u,t: (_ for _ in ()).throw(OSError("down")))
assert not err["ok"] and err["action"] == "reject_no_switch"
try:
    hv.fetch_exit_ip(url="http://api.ipify.org?format=json", fetch_fn=lambda u,t: {"ip":"203.0.113.9"})
    raise AssertionError("plaintext exit check must be refused")
except hv.HarvestError: pass
print("test_gateway_reliability: PASS")
